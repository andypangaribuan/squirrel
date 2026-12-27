/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! `sq linux users` — show & review login accounts, passwords, sudo rights and SSH keys (review only).

use super::ssh;
use super::ssh_keys::{self, KeyReport};
use super::sudoers::{self, Sudoers};
use super::sys::{self, Finding, PasswdEntry};
use crate::{color, util};
use std::collections::BTreeMap;

const CMD: &str = "sq linux users";
/// Groups that usually grant sudo on Debian / Ubuntu / RHEL, plus Google Cloud's: the guest agent adds every account
/// created from project or instance SSH keys to `google-sudoers` and writes `%google-sudoers ALL=(ALL:ALL)
/// NOPASSWD:ALL` to /etc/sudoers.d/google_sudoers. They count as long as the rules can't be read (that needs root). With the
/// rules known, a group grants what they say: Debian has none for `wheel` or `admin`.
pub const SUDO_GROUPS: &[&str] = &["sudo", "admin", "wheel", GCP_SUDO_GROUP];
/// Google Cloud's guest agent manages this group and its NOPASSWD rule: editing it by hand is undone.
pub const GCP_SUDO_GROUP: &str = "google-sudoers";
/// Google OS Login writes one NOPASSWD rule per administrator here (granted through the IAM role, not on the server).
const GCP_OSLOGIN_SUDOERS: &str = "/var/google-sudoers.d/";
/// Where cloud images write the rule of their default user (`debian`, `ubuntu`, `azureuser`).
const CLOUD_IMAGE_SUDOERS: &[&str] = &["/etc/sudoers.d/90-cloud-init-users", "/etc/sudoers.d/90-cloudimg-ubuntu", "/etc/sudoers.d/waagent"];
/// Groups whose members reach root's data or root itself without sudo. (`docker` is reported by the docker topic.)
pub const ROOT_GROUPS: &[(&str, &str)] = &[
    ("lxd", "can start a privileged container"),
    ("incus-admin", "can start a privileged container"),
    ("libvirt", "can run virtual machines on the host's disks"),
    ("disk", "reads and writes the disks directly"),
    ("shadow", "reads the password hashes"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PwStatus {
    Usable,
    Locked,
    Empty,
    Unknown,
}

impl PwStatus {
    fn label(self) -> String {
        match self {
            PwStatus::Usable => "set".to_string(),
            PwStatus::Locked => color::gray("locked"),
            PwStatus::Empty => color::red("EMPTY"),
            PwStatus::Unknown => color::gray("?"),
        }
    }
}

/// Classify a `/etc/shadow` password field.
pub fn pw_status(hash: &str) -> PwStatus {
    if hash.is_empty() {
        PwStatus::Empty
    } else if hash.starts_with('!') || hash.starts_with('*') {
        PwStatus::Locked
    } else {
        PwStatus::Usable
    }
}

pub fn parse_shadow(content: &str) -> BTreeMap<String, PwStatus> {
    content
        .lines()
        .filter_map(|l| {
            let mut f = l.split(':');
            let name = f.next()?.to_string();
            let hash = f.next()?;
            (!name.is_empty()).then(|| (name, pw_status(hash)))
        })
        .collect()
}

/// Passwords that `/etc/passwd` itself holds: `x` there means that the password is in `/etc/shadow`. An empty field is an
/// account without any password, whatever `/etc/shadow` says.
pub fn passwd_passwords(content: &str) -> BTreeMap<String, PwStatus> {
    content
        .lines()
        .filter_map(|l| {
            let mut f = l.split(':');
            let (name, field) = (f.next()?, f.next()?);
            (!name.is_empty() && !name.starts_with(['+', '-']) && field != "x").then(|| (name.to_string(), pw_status(field)))
        })
        .collect()
}

/// user → the group that gives it sudo: members (supplementary or primary) of the groups with a rule for everything
/// (`%group`, `%#gid`). `None`: the rules could not be read, the usual groups (`SUDO_GROUPS`) count. The first matching
/// group wins.
pub fn sudo_group_members(
    groups: &[sys::GroupEntry],
    passwd: &[sys::PasswdEntry],
    sudoers_groups: Option<&[String]>,
) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for g in groups {
        let named = match sudoers_groups {
            Some(list) => list.iter().any(|sg| *sg == g.name || sg.strip_prefix('#').is_some_and(|id| id == g.gid.to_string())),
            None => SUDO_GROUPS.contains(&g.name.as_str()),
        };
        if named {
            for m in g.all_members(passwd) {
                map.entry(m).or_insert_with(|| g.name.clone());
            }
        }
    }
    map
}

/// The groups of this server, plus those that only the rules name: a directory's (`%domain admins`).
fn groups_with(sudoers: Option<&Sudoers>, mut groups: Vec<sys::GroupEntry>) -> Vec<sys::GroupEntry> {
    let Some(s) = sudoers else { return groups };
    let named = s.groups.iter().map(String::as_str).chain(s.limited.iter().filter_map(|p| p.strip_prefix('%')));
    let missing: Vec<&str> = named.filter(|n| !n.starts_with(['#', ':']) && !groups.iter().any(|g| g.name == **n)).collect();
    groups.extend(sys::groups_of_other_sources(&missing));
    groups
}

/// Non-root accounts with sudo for every command: named in sudoers or members of a sudo group. `None` when the
/// sudoers rules can't be read (they need root): who has sudo is not known then, and "has none" can't be said.
pub fn sudo_users() -> Option<Vec<String>> {
    let (passwd, groups) = (sys::read_all_passwd(), sys::read_group());
    let sudoers = sudoers::read_sudoers(&passwd, &groups)?;
    let groups = groups_with(Some(&sudoers), groups);
    let by_group = sudo_group_members(&groups, &passwd, Some(&sudoers.groups));
    // (a rule can name accounts that are gone, or a netgroup)
    let has_sudo =
        |p: &&PasswdEntry| p.uid != 0 && (sudoers.everyone.is_some() || by_group.contains_key(&p.name) || sudoers.users.contains(&p.name));
    Some(passwd.iter().filter(has_sudo).map(|p| p.name.clone()).collect())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub entry: PasswdEntry,
    pub password: PwStatus,
    /// The password field is in `/etc/passwd` itself, where `passwd -l` does not change it.
    pub password_in_passwd: bool,
    /// Where sudo for every command comes from: `root`, `sudoers` (named in a rule) or the group (`sudo`,
    /// `google-sudoers`).
    pub sudo: Option<String>,
    /// Without full sudo, but sudoers rules let the account run some commands.
    pub sudo_limited: bool,
    /// `None`: the key files could not be read.
    pub keys: Option<KeyReport>,
}

impl Account {
    /// Keys that let somebody in, with or without a limit.
    fn working_keys(&self) -> Option<usize> {
        self.keys.as_ref().map(KeyReport::working)
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UsersState {
    /// Accounts with a login shell, plus every UID 0 account.
    pub accounts: Vec<Account>,
    /// Accounts of services (no login shell) that have SSH keys all the same, with the number of keys.
    pub service_keys: Vec<(String, usize)>,
    /// Accounts whose key files could not be read: how many keys they accept is not known.
    pub unread_keys: Vec<String>,
    pub shadow_readable: bool,
    pub sudoers: Option<Sudoers>,
    /// Principal of a sudoers rule → the accounts behind it (`%ops` → its members).
    pub members: BTreeMap<String, Vec<String>>,
    /// sshd allows root to log in with a password (PermitRootLogin yes, and password logins are on).
    pub ssh_root_password_login: bool,
    /// sshd also takes keys from elsewhere than the accounts' key files (a login agent, certificates).
    pub other_key_sources: bool,
    /// (user, group) of accounts without sudo in a group that gives root-level access (`ROOT_GROUPS`).
    pub root_groups: Vec<(String, String)>,
    /// The sudo package is not installed (Debian with a password for root, small container images).
    pub no_sudo_command: bool,
    /// sudo asks everybody for the password of their own account and takes nothing else (unless a rule asks for none).
    pub own_passwords: bool,
    /// The group that makes an administrator here: one of `SUDO_GROUPS` with a rule for everything, or another one.
    pub admin_group: Option<String>,
}

pub fn load_state() -> UsersState {
    let shadow = sys::read_file_maybe_root("/etc/shadow").map(|c| parse_shadow(&c));
    let in_passwd = passwd_passwords(&sys::read_text("/etc/passwd").unwrap_or_default());
    // accounts of a cloud login service or a directory count too: they log in and hold sudo like local ones
    let passwd = sys::read_all_passwd();
    let all_groups = sys::read_group();
    let no_sudo_command = !sys::command_exists("sudo");
    // the rules of a removed sudo stay on disk, and count for nobody
    let sudoers = if no_sudo_command { Some(Sudoers::default()) } else { sudoers::read_sudoers(&passwd, &all_groups) };
    let all_groups = groups_with(sudoers.as_ref(), all_groups);
    let groups = sudo_group_members(&all_groups, &passwd, sudoers.as_ref().map(|s| s.groups.as_slice()));
    let everyone = sudoers.as_ref().is_some_and(|s| s.everyone.is_some());
    let behind = |principals: &[String]| sudoers::limited_accounts(principals, &all_groups, &passwd);
    let limited = sudoers.as_ref().map(|s| behind(&s.limited)).unwrap_or_default();
    let ssh_state = std::path::Path::new("/etc/ssh/sshd_config").exists().then(ssh::load_config);
    let ssh_root_password_login =
        ssh_state.as_ref().is_some_and(|s| s.installed && !s.unsure() && s.value("permitrootlogin") == "yes" && s.password_logins());

    let is_login = |e: &PasswdEntry| e.has_login_shell() || e.uid == 0;
    let mut keys: BTreeMap<String, Option<KeyReport>> = BTreeMap::new();
    for (entry, report) in passwd.iter().zip(ssh::key_reports(&passwd, ssh_state.as_ref().unwrap_or(&ssh::SshState::default()))) {
        keys.insert(entry.name.clone(), report);
    }
    // two accounts of a service may share one home directory: the keys are named once
    let mut seen_homes: Vec<&str> = Vec::new();
    let mut service_keys = Vec::new();
    let unread_keys = passwd.iter().filter(|e| keys.get(&e.name) == Some(&None)).map(|e| e.name.clone()).collect();
    for e in passwd.iter().filter(|e| !is_login(e)) {
        let n = keys.get(&e.name).and_then(Option::as_ref).map_or(0, KeyReport::working);
        if n > 0 && !seen_homes.contains(&e.home.as_str()) {
            seen_homes.push(&e.home);
            service_keys.push((e.name.clone(), n));
        }
    }

    let accounts: Vec<Account> = passwd
        .iter()
        .filter(|e| is_login(e))
        .cloned()
        .map(|entry| {
            let own = in_passwd.get(&entry.name).copied();
            let password = own.or_else(|| shadow.as_ref().and_then(|m| m.get(&entry.name)).copied()).unwrap_or(PwStatus::Unknown);
            let sudo = if entry.uid == 0 {
                Some("root".to_string())
            } else if everyone || sudoers.as_ref().is_some_and(|s| s.users.contains(&entry.name)) {
                Some("sudoers".to_string())
            } else {
                groups.get(&entry.name).cloned()
            };
            let sudo_limited = sudo.is_none() && limited.contains(&entry.name);
            let keys = keys.remove(&entry.name).flatten();
            Account { entry, password, password_in_passwd: own.is_some(), sudo, sudo_limited, keys }
        })
        .collect();
    let mut root_groups = Vec::new();
    for g in all_groups.iter().filter(|g| ROOT_GROUPS.iter().any(|(name, _)| *name == g.name)) {
        for member in g.all_members(&passwd) {
            // a service account counts as well (whoever breaks into the service has its groups), but not the one the
            // group was made for
            let has_sudo = accounts.iter().any(|a| a.entry.name == member && a.sudo.is_some());
            if !has_sudo && member != g.name && passwd.iter().any(|p| p.name == member) {
                root_groups.push((member, g.name.clone()));
            }
        }
    }
    let mut members = BTreeMap::new();
    for (principal, _) in sudoers.iter().flat_map(|s| s.nopasswd.iter().chain(&s.no_auth)) {
        members.insert(principal.clone(), behind(std::slice::from_ref(principal)));
    }
    UsersState {
        accounts,
        service_keys,
        unread_keys,
        shadow_readable: shadow.is_some(),
        admin_group: sudoers.as_ref().and_then(|s| admin_group(&s.groups, &all_groups)),
        own_passwords: sudoers.as_ref().is_some_and(|s| !s.other_password) && sudoers::asks_for_a_password(),
        sudoers,
        members,
        ssh_root_password_login,
        other_key_sources: ssh_state.as_ref().is_some_and(|s| !s.other_key_sources().is_empty()),
        root_groups,
        no_sudo_command,
    }
}

impl UsersState {
    /// The account has sudo and can't use it: sudo asks for a password that does not exist.
    fn stuck(&self, a: &Account) -> bool {
        let Some(su) = &self.sudoers else { return false };
        let is_free = |who: &String| {
            who == "ALL" || who == "everyone" || *who == a.entry.name || self.members.get(who).is_some_and(|m| m.contains(&a.entry.name))
        };
        let free = su.nopasswd.iter().chain(&su.no_auth).any(|(who, _)| is_free(who));
        self.own_passwords && !free && a.password == PwStatus::Locked && a.sudo.is_some() && a.entry.uid != 0
    }
}

/// The group to put a new administrator in: one that exists and has a rule for everything, the usual ones first. Google's
/// is not for people to edit.
fn admin_group(named: &[String], groups: &[sys::GroupEntry]) -> Option<String> {
    let usual = SUDO_GROUPS.iter().copied().filter(|g| named.iter().any(|n| n == g));
    usual.chain(named.iter().map(String::as_str)).find(|n| *n != GCP_SUDO_GROUP && groups.iter().any(|g| g.name == *n)).map(String::from)
}

// ---------------------------------------------------------------------------------------------------------------------
// Rendering & review (pure)
// ---------------------------------------------------------------------------------------------------------------------

pub fn render_show(s: &UsersState) -> String {
    let mut lines = vec![format!("{} {}", color::bold_green("users"), color::gray("accounts with a login shell"))];
    let rows: Vec<Vec<String>> = s
        .accounts
        .iter()
        .map(|a| {
            vec![
                a.entry.name.clone(),
                a.entry.uid.to_string(),
                match &a.sudo {
                    Some(via) if via == "root" => color::cyan("yes"),
                    Some(via) => format!("{} {}", color::cyan("yes"), color::gray(&format!("({})", via))),
                    None if a.sudo_limited => color::gray("some commands"),
                    None => color::gray("-"),
                },
                a.password.label(),
                match (&a.keys, a.working_keys()) {
                    (Some(k), Some(n)) if k.broken.count == 0 => n.to_string(),
                    (Some(k), Some(n)) => format!("{} {}", n, color::yellow(&format!("+{} not usable", k.broken.count))),
                    _ => color::gray("?"),
                },
                color::gray(&a.entry.shell),
            ]
        })
        .collect();
    lines.extend(sys::table(&["user", "uid", "sudo", "password", "ssh keys", "shell"], &rows));
    lines.push(String::new());
    for (name, n) in &s.service_keys {
        lines.push(sys::row("service account", format!("{} accepts {} SSH key{}", name, n, if *n == 1 { "" } else { "s" })));
    }
    if !s.unread_keys.is_empty() {
        lines.push(sys::row("ssh keys", color::gray(&format!("unknown for {}: {}", few(&s.unread_keys), unread_why(s)))));
    }
    match &s.sudoers {
        Some(su) if su.nopasswd.is_empty() && su.nopasswd_limited.is_empty() && su.no_auth.is_empty() => {
            lines.push(sys::row("NOPASSWD sudo", color::gray("none")))
        }
        Some(su) => {
            let mut rows: Vec<String> = Vec::new();
            for (who, file) in &su.no_auth {
                rows.push(format!("{} {}", who, color::gray(&format!("(Defaults !authenticate in {})", file))));
            }
            for (who, file) in &su.nopasswd {
                let managed = if gcp_managed(who, file) { color::gray(" managed by Google") } else { String::new() };
                rows.push(format!("{} {}{}", who, color::gray(&format!("({})", file)), managed));
            }
            for (who, file, what) in &su.nopasswd_limited {
                rows.push(format!("{} {}", who, color::gray(&format!("only {} ({})", what, file))));
            }
            for (i, row) in rows.iter().enumerate() {
                lines.push(sys::row(if i == 0 { "NOPASSWD sudo" } else { "" }, row));
            }
        }
        None => lines.push(sys::row("NOPASSWD sudo", color::gray("unknown (sudoers needs root)"))),
    }
    if !s.shadow_readable {
        lines.push(sys::row("passwords", color::gray("unknown (/etc/shadow needs root)")));
    }
    lines.join("\n")
}

/// The first names of a list that can be long.
fn few(names: &[String]) -> String {
    let more = names.len().saturating_sub(5);
    let list = names[..names.len() - more].join(", ");
    if more == 0 { list } else { format!("{} and {} more", list, more) }
}

fn unread_why(s: &UsersState) -> &'static str {
    if s.shadow_readable { ssh_keys::UNREAD } else { "their files need root to read (run without --no-sudo)" }
}

/// Rules Google Cloud writes and rewrites, so review doesn't flag them: `%google-sudoers` (the guest agent, for
/// accounts created from SSH keys in the metadata) and the per-user files of OS Login (the IAM admin-login role).
fn gcp_managed(principal: &str, file: &str) -> bool {
    principal.strip_prefix('%') == Some(GCP_SUDO_GROUP) || file.starts_with(GCP_OSLOGIN_SUDOERS)
}

/// A NOPASSWD rule for everything. How to end it depends on whether sudo has a password to ask for: taking the rule away
/// from an account without one leaves nobody who can become root.
fn nopasswd_finding(s: &UsersState, who: &str, file: &str) -> Finding {
    let accounts = s.members.get(who).cloned().unwrap_or_else(|| vec![who.to_string()]);
    let with = |status: PwStatus| -> Vec<&str> {
        s.accounts.iter().filter(|a| accounts.contains(&a.entry.name) && a.password == status).map(|a| a.entry.name.as_str()).collect()
    };
    let (locked, unknown) = (with(PwStatus::Locked), with(PwStatus::Unknown));
    let edit = visudo(file);
    let passwd = |args: &str| sys::sudo(&format!("passwd {}", args));
    if !locked.is_empty() && CLOUD_IMAGE_SUDOERS.contains(&file) {
        return sys::info(format!(
            "NOPASSWD sudo for {} ({}): the default of cloud images, whose account has no password that sudo could ask for",
            who, file
        ));
    }
    let finding = sys::warn(
        format!("nopasswd:{}", who),
        format!("NOPASSWD sudo for {} ({}): whoever holds this account's SSH key gets root without a password", who, file),
    );
    if let Some(name) = locked.first() {
        finding.with_details(vec![
            color::gray(&format!("{} has no password: without this rule, sudo would stop working for it", locked.join(", "))),
            color::gray(&format!(
                "first set one: {}   then change the rule: {}   and try sudo in a new session",
                passwd(&util::shell_word(name)),
                edit
            )),
        ])
    } else if let Some(name) = unknown.first() {
        finding.with_details(vec![color::gray(&format!(
            "check that the account has a password ({}) before you change the rule: {}",
            passwd(&format!("-S {}", util::shell_word(name))),
            edit
        ))])
    } else {
        finding.with_fix(&edit)
    }
}

fn visudo(file: &str) -> String {
    sys::sudo(&format!("visudo -f {}", util::shell_word(file)))
}

/// How to get an administrator other than root.
fn new_admin(s: &UsersState) -> Finding {
    let finding = sys::warn("no-sudo-user", "no non-root sudo user: you administer this server as root");
    let add = |group: &str| format!("{} && {}", sys::sudo("adduser NAME"), sys::sudo(&format!("usermod -aG {} NAME", group)));
    match &s.admin_group {
        // the package brings the group and its rule
        _ if s.no_sudo_command => {
            let cmd = "apt-get install sudo && adduser NAME && usermod -aG sudo NAME";
            finding.with_fix(&if sys::typed_by_root() { cmd.to_string() } else { format!("su - -c {}", util::shell_single_quote(cmd)) })
        }
        Some(group) => finding.with_fix(&add(&util::shell_word(group))),
        None => finding.with_details(vec![color::gray(&format!(
            "no group here has a sudo rule: create the account ({}) and give it one ({}): NAME ALL=(ALL:ALL) ALL",
            sys::sudo("adduser NAME"),
            visudo("/etc/sudoers.d/NAME")
        ))]),
    }
}

pub fn review(s: &UsersState) -> Vec<Finding> {
    if s.accounts.is_empty() {
        // there is always root
        return vec![sys::unchecked("the accounts of this server could not be read (/etc/passwd)")];
    }
    let mut f = Vec::new();
    let names = |pred: &dyn Fn(&Account) -> bool| s.accounts.iter().filter(|a| pred(a)).map(|a| a.entry.name.clone()).collect::<Vec<_>>();

    let extra_root = names(&|a| a.entry.uid == 0 && a.entry.name != "root");
    if extra_root.is_empty() {
        f.push(sys::ok("root is the only UID 0 account"));
    }
    for name in extra_root {
        f.push(sys::fail(
            format!("uid-0:{}", name),
            format!("{} has UID 0: it is root under another name. Remove it unless you created it on purpose", name),
        ));
    }

    let empty: Vec<&Account> = s.accounts.iter().filter(|a| a.password == PwStatus::Empty).collect();
    for a in &empty {
        let name = &a.entry.name;
        // `passwd -l` changes /etc/shadow only: what is in /etc/passwd has to move there first
        let first = if a.password_in_passwd { format!("{} && ", sys::sudo("pwconv")) } else { String::new() };
        f.push(sys::fail(format!("empty-password:{}", name), format!("{} has an EMPTY password: lock it", name)).with_fix(&format!(
            "{}{}",
            first,
            sys::sudo(&format!("passwd -l {}", util::shell_word(name)))
        )));
    }
    if s.shadow_readable && empty.is_empty() {
        f.push(sys::ok("no account has an empty password"));
    }

    match s.accounts.iter().find(|a| a.entry.name == "root").map(|a| a.password) {
        Some(PwStatus::Usable) if s.ssh_root_password_login => f.push(
            sys::fail("root-password-ssh", "root has a password and sshd accepts root password logins").with_fix("sq linux ssh update"),
        ),
        Some(PwStatus::Usable) => f.push(sys::info("root has a password (usable on the console / su; not over SSH)")),
        Some(PwStatus::Locked) => f.push(sys::ok("root password is locked")),
        _ => {}
    }

    let admins = names(&|a| a.sudo.is_some() && a.entry.uid != 0 && !s.stuck(a));
    let stuck = names(&|a| s.stuck(a));
    if !admins.is_empty() {
        f.push(sys::ok(format!("sudo users: {}", admins.join(", "))));
    } else if s.sudoers.is_some() && stuck.is_empty() {
        // (with sudoers unread, the rules may name one: the note below says what is missing)
        f.push(new_admin(s));
    }
    for name in stuck {
        f.push(
            sys::warn(
                format!("sudo-no-password:{}", name),
                format!("{} has sudo but no password: sudo asks for one that does not exist, so {} can't become root", name, name),
            )
            .with_fix(&sys::sudo(&format!("passwd {}", util::shell_word(&name)))),
        );
    }
    let elsewhere = |su: &Sudoers| -> Vec<String> {
        let groups = su.groups.iter().filter(|g| g.starts_with(':')).map(|g| format!("%{}", g));
        su.users.iter().filter(|u| u.starts_with('+')).cloned().chain(groups).collect()
    };
    let elsewhere = s.sudoers.as_ref().map(elsewhere).unwrap_or_default();
    if !elsewhere.is_empty() {
        f.push(sys::info(format!("full sudo also for {}: sq does not look up who is in it", elsewhere.join(", "))));
    }
    let some = names(&|a| a.sudo_limited);
    if !some.is_empty() {
        f.push(sys::info(format!("sudo for some commands only: {} (what exactly: sudo -l -U <user>)", some.join(", "))));
    }

    match &s.sudoers {
        Some(su) => {
            if let Some(file) = &su.everyone {
                f.push(
                    sys::warn(
                        "sudo-everyone",
                        format!("a sudoers rule is written for ALL users ({}): every account on this server can use sudo", file),
                    )
                    .with_fix(&visudo(file)),
                );
            }
            for (who, file) in &su.no_auth {
                f.push(
                    sys::warn(
                        format!("sudo-no-auth:{}", who),
                        format!(
                            "Defaults !authenticate ({}): sudo never asks {} for a password, whatever the rules say",
                            file,
                            if who == "everyone" { "anyone" } else { who.as_str() }
                        ),
                    )
                    .with_details(vec![color::gray(&format!(
                        "check that the accounts have a password ({}) before you remove it: {}",
                        sys::sudo("passwd -S NAME"),
                        visudo(file)
                    ))]),
                );
            }
            let (google, others): (Vec<_>, Vec<_>) = su.nopasswd.iter().partition(|(who, file)| gcp_managed(who, file));
            if let Some((who, file)) = google.iter().find(|(who, _)| who.starts_with('%')) {
                let members = names(&|a| a.sudo.as_deref() == Some(GCP_SUDO_GROUP));
                let members = if members.is_empty() { String::new() } else { format!(" ({})", members.join(", ")) };
                f.push(sys::info(format!(
                    "NOPASSWD sudo for {}{} comes from Google Cloud's guest agent ({}): not flagged",
                    who, members, file
                )));
            }
            let os_login: Vec<&str> = google.iter().filter(|(who, _)| !who.starts_with('%')).map(|(who, _)| who.as_str()).collect();
            if !os_login.is_empty() {
                f.push(sys::info(format!(
                    "NOPASSWD sudo for {} comes from Google OS Login ({}, granted by an IAM role): not flagged",
                    os_login.join(", "),
                    GCP_OSLOGIN_SUDOERS.trim_end_matches('/')
                )));
            }
            for (who, file, command) in &su.nopasswd_shell {
                f.push(sys::warn(
                    format!("nopasswd-root-tool:{}", who),
                    format!(
                        "NOPASSWD sudo for {} includes {} ({}): with that program anyone can get a root shell, so the rule is as good as ALL",
                        who, command, file
                    ),
                ));
            }
            for (who, file, what) in &su.nopasswd_limited {
                f.push(sys::info(format!("NOPASSWD sudo for {}, only for: {} ({})", who, what, file)));
            }
            f.extend(others.into_iter().map(|(who, file)| nopasswd_finding(s, who, file)));
        }
        None => f.push(sys::unchecked("sudoers rules need root to check (run without --no-sudo)")),
    }

    for (user, group) in &s.root_groups {
        let why = ROOT_GROUPS.iter().find(|(g, _)| g == group).map(|(_, why)| *why).unwrap_or("");
        // with sudoers unread, the account may have sudo as well: the group alone is what is known
        let lead =
            if s.sudoers.is_some() { "root-level access without sudo, through a group" } else { "root-level access through a group" };
        f.push(
            sys::warn(format!("root-group:{}:{}", group, user), format!("{}: {} ({}: {})", lead, user, group, why))
                .with_fix(&sys::sudo(&format!("gpasswd -d {} {}", util::shell_word(user), group))),
        );
    }

    for (name, n) in &s.service_keys {
        f.push(
            sys::warn(
                format!("service-key:{}", name),
                format!(
                    "{} is the account of a service, but accepts {} SSH key{}: without a login shell too, a key opens tunnels into this server",
                    name,
                    n,
                    if *n == 1 { "" } else { "s" }
                ),
            )
            .with_details(vec![color::gray("fine when a tool uses it on purpose (git, a backup); remove the key otherwise")]),
        );
    }
    let with_keys: Vec<String> =
        s.accounts.iter().filter_map(|a| a.working_keys().filter(|n| *n > 0).map(|n| format!("{} ({})", a.entry.name, n))).collect();
    if !with_keys.is_empty() {
        f.push(sys::info(format!("accounts that accept SSH keys (key count): {}", with_keys.join(", "))));
    }
    if !s.unread_keys.is_empty() {
        f.push(sys::unchecked(format!("the SSH keys of {} are not known: {}", few(&s.unread_keys), unread_why(s))));
    }
    let broken: Vec<String> = s
        .accounts
        .iter()
        .flat_map(|a| a.keys.iter().flat_map(|k| &k.broken.first).map(|b| color::gray(&format!("{}: {}", a.entry.name, b))))
        .collect();
    if !broken.is_empty() {
        f.push(sys::info("SSH keys that don't work").with_details(broken.into_iter().take(6).collect()));
    }
    // a known state only: with /etc/shadow unread the password is unknown, and a login agent or certificates can
    // let an account in without a key file
    let keyless = names(&|a| a.working_keys() == Some(0) && a.password == PwStatus::Locked && a.entry.uid != 0);
    if !keyless.is_empty() && !s.other_key_sources {
        f.push(sys::info(format!("login shell but no password and no SSH key (can't log in remotely): {}", keyless.join(", "))));
    }
    if !s.shadow_readable {
        f.push(sys::unchecked("password checks need root: /etc/shadow (run without --no-sudo)"));
    }
    f
}

/// Review entry used by `sq linux review` (all topics).
pub fn collect_review() -> Vec<Finding> {
    review(&load_state())
}

// ---------------------------------------------------------------------------------------------------------------------
// Actions
// ---------------------------------------------------------------------------------------------------------------------

pub fn run(args: &[String]) {
    match args.first().map(String::as_str) {
        None => run_show(&[]),
        Some("-h" | "--help" | "help") => print_help(),
        Some("show") => run_show(&args[1..]),
        Some("review") => run_review(&args[1..]),
        // options without an action belong to the default one: `sq linux users --no-sudo`
        Some(a) if a.starts_with('-') => run_show(args),
        Some(other) => sys::unknown_action(CMD, other),
    }
}

fn run_show(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &[], &["--no-sudo"]);
    if opts.help {
        return print_help();
    }
    sys::require_linux(false);
    sys::prepare_root_reads(opts.has("--no-sudo"));
    util::print(render_show(&load_state()));
}

fn run_review(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &[], sys::REVIEW_FLAGS);
    if opts.help {
        return print_help();
    }
    sys::require_linux(false);
    sys::prepare_root_reads(opts.has("--no-sudo"));
    sys::finish_topic_review("users", collect_review(), &opts);
}

pub fn print_help() {
    let actions = color::bold_green("actions:");
    let options = color::bold_green("options:");
    let examples = color::bold_green("examples:");
    util::print(format!(
        r#"
info : show & review login accounts, passwords, sudo rights and SSH keys (review only, changes nothing)
usage: sq linux users [show|review] [options]

{actions}
  show      (default) accounts with a login shell: uid, sudo (and the group giving it), password state,
            SSH key count; NOPASSWD rules
  review    extra UID 0 accounts, empty passwords, root password vs sshd, missing non-root sudo user (or one
            whose sudo asks for a password that does not exist),
            NOPASSWD sudo rules (also Defaults !authenticate, rules for ALL users, and commands that open a
            root shell), groups that give root-level access without sudo (lxd, libvirt, disk, shadow; docker:
            sq linux docker review), which accounts accept SSH keys, service accounts with a key or in one of
            those groups

note: sudo comes from a rule for the user or for one of its groups (%sudo, %google-sudoers, also through a
      User_Alias). Where the rules can't be read (--no-sudo), the groups sudo, admin, wheel and google-sudoers
      count instead. Google Cloud's google-sudoers group and its NOPASSWD rule
      (/etc/sudoers.d/google_sudoers) and the OS Login rules (/var/google-sudoers.d) are managed by Google:
      they count as sudo but are not flagged; the NOPASSWD rule a cloud image creates for its first user
      (90-cloud-init-users) is a note as long as that user has no password. Accounts of other sources than
      /etc/passwd (getent passwd: OS Login, a directory) are listed too. A NOPASSWD rule for some commands
      only is a note, unless one of them can open a root shell.

{options}
  --no-sudo     never ask for the sudo password (/etc/shadow and sudoers checks are skipped)
  -h, --help    show this help message

{examples}
  sq linux users
  sq linux users review"#
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(name: &str, uid: u32, password: PwStatus, sudo: Option<&str>, keys: Option<usize>) -> Account {
        Account {
            entry: PasswdEntry { name: name.into(), uid, gid: uid, home: format!("/home/{}", name), shell: "/bin/bash".into() },
            password,
            password_in_passwd: false,
            sudo: sudo.map(String::from),
            sudo_limited: false,
            keys: keys.map(|usable| KeyReport { usable, ..Default::default() }),
        }
    }

    #[test]
    fn test_pw_status_and_shadow() {
        assert_eq!(pw_status(""), PwStatus::Empty);
        assert_eq!(pw_status("!"), PwStatus::Locked);
        assert_eq!(pw_status("*"), PwStatus::Locked);
        assert_eq!(pw_status("!$y$j9T$abc"), PwStatus::Locked);
        assert_eq!(pw_status("$y$j9T$abc"), PwStatus::Usable);
        let m = parse_shadow("root:*:19000:0:99999:7:::\nandy:$y$abc:19000:0:99999:7:::\nbob::19000::::::\n");
        assert_eq!(m.get("root"), Some(&PwStatus::Locked));
        assert_eq!(m.get("andy"), Some(&PwStatus::Usable));
        assert_eq!(m.get("bob"), Some(&PwStatus::Empty));
    }

    #[test]
    fn test_sudo_groups() {
        let groups = sys::parse_group("root:x:0:\nsudo:x:27:andy,bob\nwheel:x:10:andy,eve\nusers:x:100:carl\nops:x:1500:dave\n");
        // the rules can't be read: the usual groups count
        let m = sudo_group_members(&groups, &[], None);
        assert_eq!(m.keys().collect::<Vec<_>>(), vec!["andy", "bob", "eve"]);
        assert_eq!(m["andy"], "sudo");
        // with the rules read, only a group they name (by name or by gid) grants sudo: nothing says `wheel` on Debian
        let with = |named: &[&str]| -> Vec<String> {
            let named: Vec<String> = named.iter().map(|g| g.to_string()).collect();
            sudo_group_members(&groups, &[], Some(&named)).into_keys().collect()
        };
        assert_eq!(with(&["sudo"]), ["andy", "bob"]);
        assert_eq!(with(&["ops"]), ["dave"]);
        assert_eq!(with(&["#1500"]), ["dave"]);
        assert!(with(&[]).is_empty());
        // the group for a new administrator: one with a rule, not Google's
        let group = |named: &[&str]| admin_group(&named.iter().map(|g| g.to_string()).collect::<Vec<_>>(), &groups);
        assert_eq!(group(&["ops", GCP_SUDO_GROUP, "admin", "sudo"]).as_deref(), Some("sudo"));
        assert_eq!(group(&["admin", "ops"]).as_deref(), Some("ops"), "there is no group `admin`");
        assert_eq!(group(&["admin", GCP_SUDO_GROUP]), None);
    }

    #[test]
    fn test_google_cloud_sudoers_group() {
        // GCE: the guest agent puts SSH-key accounts in google-sudoers (no `sudo` group) with a NOPASSWD rule
        let groups = sys::parse_group("sudo:x:27:\ndocker:x:998:apangaribuan\ngoogle-sudoers:x:1001:apangaribuan\n");
        let su = sudoers::parse_sudoers(
            "### FILE /etc/sudoers\n%sudo ALL=(ALL:ALL) ALL\n### FILE /etc/sudoers.d/google_sudoers\n%google-sudoers ALL=(ALL:ALL) NOPASSWD:ALL\n",
        );
        let m = sudo_group_members(&groups, &[], Some(&su.groups));
        assert_eq!(m.get("apangaribuan").map(String::as_str), Some(GCP_SUDO_GROUP));
        // google-sudoers counts even when sudoers can't be read (no root)
        assert!(sudo_group_members(&groups, &[], None).contains_key("apangaribuan"));

        let s = UsersState {
            accounts: vec![
                account("root", 0, PwStatus::Locked, Some("root"), Some(0)),
                account("apangaribuan", 1000, PwStatus::Locked, Some(GCP_SUDO_GROUP), Some(2)),
            ],
            shadow_readable: true,
            sudoers: Some(su),
            ..Default::default()
        };
        let f = review(&s);
        assert_eq!(sys::worst_level(&f), sys::Level::Info, "{:?}", f);
        assert!(f.iter().any(|x| x.message == "sudo users: apangaribuan"));
        assert!(f.iter().any(|x| x.level == sys::Level::Info && x.message.contains("%google-sudoers (apangaribuan) comes from Google")));
        assert!(!sys::render_findings(&f).join("\n").contains("visudo"));
        let show = render_show(&s);
        assert!(show.contains("google-sudoers") && show.contains("managed by Google"));
    }

    #[test]
    fn test_review_findings() {
        let s = UsersState {
            accounts: vec![
                account("root", 0, PwStatus::Usable, Some("root"), Some(1)),
                account("toor", 0, PwStatus::Locked, Some("root"), Some(0)),
                account("bob", 1001, PwStatus::Empty, None, Some(0)),
            ],
            shadow_readable: true,
            sudoers: Some(Sudoers { nopasswd: vec![("debian".into(), "/etc/sudoers.d/90-cloud-init-users".into())], ..Default::default() }),
            ssh_root_password_login: true,
            ..Default::default()
        };
        let f = review(&s);
        assert!(f.iter().any(|x| x.level == sys::Level::Fail && x.message.contains("toor")));
        assert!(f.iter().any(|x| x.level == sys::Level::Fail && x.message.contains("bob has an EMPTY password")));
        assert!(f.iter().any(|x| x.level == sys::Level::Fail && x.message.contains("root password logins")));
        assert!(f.iter().any(|x| x.level == sys::Level::Warn && x.message.starts_with("no non-root sudo user")));
        assert!(f.iter().any(|x| x.level == sys::Level::Warn && x.key == "nopasswd:debian"));
        let fix = |s: &UsersState, key: &str| review(s).into_iter().find(|x| x.key == key).and_then(|x| x.fix).unwrap_or_default();
        assert_eq!(fix(&s, "empty-password:bob"), sys::sudo("passwd -l bob"));
        assert_eq!(fix(&s, "nopasswd:debian"), sys::sudo("visudo -f /etc/sudoers.d/90-cloud-init-users"));
        // an empty field in /etc/passwd itself: `passwd -l` alone would leave it as it is
        let mut old = s.clone();
        old.accounts[2].password_in_passwd = true;
        assert_eq!(fix(&old, "empty-password:bob"), format!("{} && {}", sys::sudo("pwconv"), sys::sudo("passwd -l bob")));

        // a new administrator: in the group that has a rule here; the package first where sudo is missing
        let add = |group: &str| format!("{} && {}", sys::sudo("adduser NAME"), sys::sudo(&format!("usermod -aG {} NAME", group)));
        let wheel = UsersState { admin_group: Some("wheel".into()), ..s.clone() };
        assert_eq!(fix(&wheel, "no-sudo-user"), add("wheel"));
        let none = UsersState { no_sudo_command: true, ..s.clone() };
        let first = "apt-get install sudo && adduser NAME && usermod -aG sudo NAME";
        assert_eq!(fix(&none, "no-sudo-user"), if sys::typed_by_root() { first.into() } else { format!("su - -c '{}'", first) });
        let no_group = f.iter().find(|x| x.key == "no-sudo-user").unwrap();
        assert!(no_group.fix.is_none() && no_group.details[0].contains("NAME ALL=(ALL:ALL) ALL"), "{:?}", no_group);
        // nothing read is not the same as nothing wrong
        let f = review(&UsersState { accounts: Vec::new(), ..s });
        assert!(f.len() == 1 && f[0].unchecked, "{:?}", f);
    }

    #[test]
    fn test_rules_for_accounts_of_a_directory() {
        let su =
            sudoers::parse_sudoers("### FILE /etc/sudoers\n+admins ALL=(ALL) ALL\n%:Domain\\ Admins ALL=(ALL) ALL\n%ops ALL=(ALL) ALL\n");
        let s = UsersState {
            accounts: vec![account("root", 0, PwStatus::Locked, Some("root"), Some(0))],
            shadow_readable: true,
            sudoers: Some(su),
            ..Default::default()
        };
        let f = review(&s);
        assert!(f.iter().any(|x| x.message.starts_with("full sudo also for +admins, %:Domain Admins: ")), "{:#?}", f);
    }

    #[test]
    fn test_nopasswd_advice_never_costs_root() {
        let rule = |who: &str, file: &str| Sudoers { nopasswd: vec![(who.into(), file.into())], ..Default::default() };
        let state = |password: PwStatus, sudoers: Sudoers| UsersState {
            accounts: vec![
                account("root", 0, PwStatus::Locked, Some("root"), Some(0)),
                account("ops", 1000, password, Some("sudoers"), Some(1)),
            ],
            shadow_readable: true,
            members: [("%admins".to_string(), vec!["ops".to_string()])].into(),
            sudoers: Some(sudoers),
            ..Default::default()
        };
        let finding = |s: &UsersState| review(s).into_iter().find(|x| x.message.starts_with("NOPASSWD sudo for")).unwrap();
        // the cloud image's own account has no password: a note, nothing to fix
        let f = finding(&state(PwStatus::Locked, rule("ops", "/etc/sudoers.d/90-cloud-init-users")));
        assert_eq!((f.level, f.fix.clone()), (sys::Level::Info, None), "{:?}", f);
        // the same without a password elsewhere: first the password, then the rule, and no bare command to copy
        for who in ["ops", "%admins"] {
            let f = finding(&state(PwStatus::Locked, rule(who, "/etc/sudoers.d/ops")));
            assert_eq!((f.level, f.fix.clone()), (sys::Level::Warn, None), "{:?}", f);
            let detail = &f.details[1];
            assert!(detail.contains(&format!("first set one: {} ", sys::sudo("passwd ops"))), "{}", detail);
            assert!(detail.contains(&sys::sudo("visudo -f /etc/sudoers.d/ops")), "{}", detail);
        }
        let f = finding(&state(PwStatus::Unknown, rule("ops", "/etc/sudoers.d/ops")));
        assert!(f.fix.is_none() && f.details[0].contains(&sys::sudo("passwd -S ops")));
        let f = finding(&state(PwStatus::Usable, rule("ops", "/etc/sudoers.d/ops")));
        assert_eq!(f.fix, Some(sys::sudo("visudo -f /etc/sudoers.d/ops")));
        // "only" for a program that opens a root shell
        let shell =
            Sudoers { nopasswd_shell: vec![("ops".into(), "/etc/sudoers.d/ops".into(), "/usr/bin/docker".into())], ..Default::default() };
        let f = finding(&state(PwStatus::Usable, shell));
        assert_eq!((f.level, f.key.as_str()), (sys::Level::Warn, "nopasswd-root-tool:ops"));
    }

    #[test]
    fn test_sudo_without_a_password() {
        // `adduser --disabled-password deploy`, `usermod -aG sudo deploy`: root is still the only administrator
        let s = UsersState {
            accounts: vec![
                account("root", 0, PwStatus::Locked, Some("root"), Some(1)),
                account("deploy", 1000, PwStatus::Locked, Some("sudo"), Some(1)),
            ],
            shadow_readable: true,
            sudoers: Some(Sudoers { groups: vec!["sudo".into()], ..Default::default() }),
            own_passwords: true,
            ..Default::default()
        };
        let f = review(&s);
        let open: Vec<&Finding> = f.iter().filter(|x| x.is_open()).collect();
        assert_eq!((open.len(), open[0].key.as_str()), (1, "sudo-no-password:deploy"), "{:#?}", f);
        assert_eq!(open[0].fix, Some(sys::sudo("passwd deploy")));
        assert!(!f.iter().any(|x| x.message.starts_with("sudo users")));
        // a rule that asks for none, a second administrator, another way to answer sudo
        let sudoers = |nopasswd: &str, no_auth: &str| {
            let list = |who: &str| if who.is_empty() { Vec::new() } else { vec![(who.to_string(), "/etc/sudoers".to_string())] };
            Some(Sudoers { groups: vec!["sudo".into()], nopasswd: list(nopasswd), no_auth: list(no_auth), ..Default::default() })
        };
        let members: BTreeMap<String, Vec<String>> = [("%sudo".to_string(), vec!["deploy".to_string()])].into();
        for (nopasswd, no_auth) in [("deploy", ""), ("%sudo", ""), ("ALL", ""), ("", "everyone"), ("", "%sudo")] {
            let f = review(&UsersState { sudoers: sudoers(nopasswd, no_auth), members: members.clone(), ..s.clone() });
            assert!(f.iter().any(|x| x.message == "sudo users: deploy"), "{} {}: {:#?}", nopasswd, no_auth, f);
        }
        let agent = review(&UsersState { own_passwords: false, ..s.clone() });
        assert!(agent.iter().any(|x| x.message == "sudo users: deploy") && !agent.iter().any(|x| x.key.starts_with("sudo-no-password")));
        let mut two = s;
        two.accounts.push(account("andy", 1001, PwStatus::Usable, Some("sudo"), Some(1)));
        assert!(review(&two).iter().any(|x| x.message == "sudo users: andy"));
    }

    #[test]
    fn test_empty_password_field_and_service_accounts() {
        let own = passwd_passwords(
            "root:x:0:0::/root:/bin/sh\nguest::1005:1005::/home/guest:/bin/sh\nold:$1$abc:1006:1006::/:/bin/sh\n+::::::\n",
        );
        assert_eq!(own, [("guest".to_string(), PwStatus::Empty), ("old".to_string(), PwStatus::Usable)].into());
        let s = UsersState {
            accounts: vec![
                account("root", 0, PwStatus::Locked, Some("root"), Some(0)),
                account("andy", 1000, PwStatus::Usable, Some("sudo"), Some(1)),
            ],
            service_keys: vec![("www-data".into(), 1)],
            root_groups: vec![("www-data".into(), "disk".into())],
            shadow_readable: true,
            sudoers: Some(Sudoers::default()),
            ..Default::default()
        };
        let f = review(&s);
        let keys: Vec<&str> = f.iter().filter(|x| x.is_open()).map(|x| x.key.as_str()).collect();
        assert_eq!(keys, ["root-group:disk:www-data", "service-key:www-data"]);
        assert!(render_show(&s).contains("www-data accepts 1 SSH key"));
        // an account can make its key file one that sq does not read: said, never "no keys"
        let hidden = UsersState { service_keys: Vec::new(), unread_keys: ["a", "b", "c", "d", "e", "f"].map(String::from).to_vec(), ..s };
        let f = review(&hidden);
        let unread = f.iter().find(|x| x.unchecked).expect("the unread keys");
        assert!(unread.message.starts_with("the SSH keys of a, b, c, d, e and 1 more are not known: a key file is larger"), "{:?}", unread);
        assert!(render_show(&hidden).contains("unknown for a, b, c, d, e and 1 more"));
    }

    #[test]
    fn test_review_clean_host() {
        let s = UsersState {
            accounts: vec![
                account("root", 0, PwStatus::Locked, Some("root"), Some(0)),
                account("andy", 1000, PwStatus::Usable, Some("sudo"), Some(2)),
            ],
            shadow_readable: true,
            sudoers: Some(Sudoers::default()),
            ..Default::default()
        };
        let f = review(&s);
        assert_eq!(sys::worst_level(&f), sys::Level::Info, "{:?}", f);
        assert!(f.iter().any(|x| x.message == "sudo users: andy"));
        assert!(f.iter().any(|x| x.level == sys::Level::Info && x.message == "accounts that accept SSH keys (key count): andy (2)"));
    }

    #[test]
    fn test_review_of_sudoers_rules() {
        let extra = || "/etc/sudoers.d/extra".to_string();
        let su = Sudoers {
            users: vec!["andy".into(), "bob".into()],
            no_auth: vec![("everyone".into(), "/etc/sudoers".into()), ("backup".into(), extra())],
            everyone: Some(extra()),
            nopasswd: vec![("bob".into(), extra())],
            nopasswd_limited: vec![
                ("carl".into(), "/etc/sudoers".into(), "/usr/bin/systemctl restart app, /usr/bin/journalctl -u app".into()),
                ("web".into(), extra(), "ALL as www-data".into()),
            ],
            ..Default::default()
        };

        let s = UsersState {
            accounts: vec![
                account("root", 0, PwStatus::Locked, Some("root"), Some(0)),
                account("andy", 1000, PwStatus::Usable, Some("sudoers"), Some(1)),
                account("carl", 1001, PwStatus::Locked, Some("sudoers"), Some(0)),
                account("dora", 1002, PwStatus::Unknown, None, Some(0)),
                account("lena", 1003, PwStatus::Locked, None, Some(0)),
            ],
            shadow_readable: true,
            sudoers: Some(su),
            root_groups: vec![("lena".into(), "lxd".into())],
            ..Default::default()
        };
        let f = review(&s);
        let warn = |start: &str| f.iter().find(|x| x.level == sys::Level::Warn && x.message.starts_with(start));
        assert!(warn("a sudoers rule is written for ALL users (/etc/sudoers.d/extra)").is_some(), "{:?}", f);
        assert!(warn("Defaults !authenticate (/etc/sudoers): sudo never asks anyone for a password").is_some());
        assert!(warn("Defaults !authenticate (/etc/sudoers.d/extra): sudo never asks backup for a password").is_some());
        assert!(warn("NOPASSWD sudo for bob").is_some() && warn("NOPASSWD sudo for carl").is_none());
        assert!(
            f.iter().any(|x| x.level == sys::Level::Info
                && x.message.starts_with("NOPASSWD sudo for carl, only for: /usr/bin/systemctl restart app"))
        );
        let groups = warn("root-level access without sudo, through a group: lena (lxd: can start a privileged container)").unwrap();
        assert_eq!(groups.fix, Some(sys::sudo("gpasswd -d lena lxd")));
        // "no password and no key" is only said of what is known: dora's password state is unknown
        let keyless = f.iter().find(|x| x.message.starts_with("login shell but no password and no SSH key")).unwrap();
        assert!(keyless.message.ends_with(": carl, lena"), "{}", keyless.message);
        // a login agent or certificates may let them in without a key file: not said then
        let f = review(&UsersState { other_key_sources: true, ..s.clone() });
        assert!(!f.iter().any(|x| x.message.starts_with("login shell but no password")));
        let show = render_show(&s);
        assert!(show.contains("Defaults !authenticate in /etc/sudoers") && show.contains("only ALL as www-data"), "{}", show);

        // an account with rules for some commands is no administrator: not among the sudo users, named apart
        let mut s = s;
        s.accounts[2].sudo = None;
        s.accounts[2].sudo_limited = true;
        let f = review(&s);
        assert!(f.iter().any(|x| x.message == "sudo users: andy"), "{:#?}", f);
        assert!(f.iter().any(|x| x.message.starts_with("sudo for some commands only: carl (")), "{:#?}", f);
        assert!(render_show(&s).contains("some commands"));
        // sudoers unread (--no-sudo): "no sudo user" is not known then, and not claimed
        s.accounts.retain(|a| a.entry.name != "andy");
        s.sudoers = None;
        let f = review(&s);
        assert!(!f.iter().any(|x| x.message.starts_with("no non-root sudo user")), "{:#?}", f);
        assert!(f.iter().any(|x| x.message.starts_with("sudoers rules need root to check")));
        s.sudoers = Some(Sudoers::default());
        assert!(review(&s).iter().any(|x| x.level == sys::Level::Warn && x.message.starts_with("no non-root sudo user")));
    }

    #[test]
    fn test_google_os_login_rules_are_not_flagged() {
        let su = sudoers::parse_sudoers(
            "### FILE /etc/sudoers.d/google-oslogin\n#includedir /var/google-sudoers.d\n### FILE /var/google-sudoers.d/andy_example_com\n\
             andy_example_com ALL=(ALL) NOPASSWD: ALL\n",
        );
        assert_eq!(su.nopasswd, vec![("andy_example_com".to_string(), "/var/google-sudoers.d/andy_example_com".to_string())]);
        let s = UsersState {
            accounts: vec![
                account("root", 0, PwStatus::Locked, Some("root"), Some(0)),
                account("andy_example_com", 12345, PwStatus::Unknown, Some("sudoers"), Some(0)),
            ],
            shadow_readable: true,
            sudoers: Some(su),
            other_key_sources: true,
            ..Default::default()
        };
        let f = review(&s);
        assert_eq!(sys::worst_level(&f), sys::Level::Info, "{:?}", f);
        assert!(f.iter().any(|x| x.message.starts_with("NOPASSWD sudo for andy_example_com comes from Google OS Login")));
        assert!(render_show(&s).contains("managed by Google"));
        // an account another source lists is merged in; the local file wins for a name both have
        let local = sys::parse_passwd("root:x:0:0:root:/root:/bin/bash\nandy:x:1000:1000::/home/andy:/bin/bash\n");
        let extra =
            sys::parse_passwd("andy:x:2000:2000::/home/other:/bin/sh\nandy_example_com:x:12345:12345::/home/andy_example_com:/bin/bash\n");
        let all = sys::merge_passwd(local, extra);
        assert_eq!(
            all.iter().map(|p| (p.name.as_str(), p.uid)).collect::<Vec<_>>(),
            vec![("root", 0), ("andy", 1000), ("andy_example_com", 12345)]
        );
    }
}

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
use super::sys::{self, Finding, PasswdEntry};
use crate::{color, util};
use std::collections::BTreeMap;

const CMD: &str = "sq linux users";
/// Groups that grant sudo on Debian / Ubuntu / RHEL, plus Google Cloud's: the guest agent adds every account
/// created from project or instance SSH keys to `google-sudoers` and writes `%google-sudoers ALL=(ALL:ALL)
/// NOPASSWD:ALL` to /etc/sudoers.d/google_sudoers. Counted even when sudoers can't be read (needs root).
const SUDO_GROUPS: &[&str] = &["sudo", "admin", "wheel", GCP_SUDO_GROUP];
/// Google Cloud's guest agent manages this group and its NOPASSWD rule: editing it by hand is undone.
pub const GCP_SUDO_GROUP: &str = "google-sudoers";
const DEFAULT_AUTHORIZED_KEYS: &str = ".ssh/authorized_keys .ssh/authorized_keys2";
/// Google OS Login writes one NOPASSWD rule per administrator here (granted through the IAM role, not on the server).
const GCP_OSLOGIN_SUDOERS: &str = "/var/google-sudoers.d/";
/// Groups whose members reach root's data or root itself without sudo. (`docker` is reported by the docker topic.)
const ROOT_GROUPS: &[(&str, &str)] = &[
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

/// user → the group that gives it sudo: members (supplementary or primary) of `SUDO_GROUPS` and of the groups
/// named in sudoers rules (`%group`, `%#gid`). The first matching group wins.
pub fn sudo_group_members(groups: &[sys::GroupEntry], passwd: &[sys::PasswdEntry], sudoers_groups: &[String]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for g in groups {
        let named = SUDO_GROUPS.contains(&g.name.as_str())
            || sudoers_groups.iter().any(|sg| *sg == g.name || sg.strip_prefix('#').is_some_and(|id| id == g.gid.to_string()));
        if named {
            for m in g.all_members(passwd) {
                map.entry(m).or_insert_with(|| g.name.clone());
            }
        }
    }
    map
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Sudoers {
    /// Users with a rule for every command as root (`ALL=(ALL) ALL`), named directly or through a `User_Alias`.
    pub users: Vec<String>,
    /// Groups with such a rule (`%sudo` → `sudo`, `%#1001` → `#1001`).
    pub groups: Vec<String>,
    /// Users and groups (`%name`) whose rules cover some commands only, or another account than root: they can't
    /// administer the server with sudo.
    pub limited: Vec<String>,
    /// (principal, file) of rules that run anything as root without a password (`NOPASSWD: ALL`).
    pub nopasswd: Vec<(String, String)>,
    /// (principal, file, what) of NOPASSWD rules for some commands only, or as another account than root.
    pub nopasswd_limited: Vec<(String, String, String)>,
    /// (who, file) of `Defaults !authenticate`: sudo never asks them for a password. `everyone`, or users / groups.
    pub no_auth: Vec<(String, String)>,
    /// The file of a rule for `ALL` users: every account has sudo.
    pub everyone: Option<String>,
}

/// The user list at the start of a rule: `andy, %ops ALL` → `andy,%ops` (spaces around the commas are allowed).
fn first_list(head: &str) -> String {
    let mut out = String::new();
    for tok in head.split_whitespace() {
        if out.is_empty() || out.ends_with(',') || tok.starts_with(',') {
            out.push_str(tok);
        } else {
            break;
        }
    }
    out
}

/// A command list without its tags: `SETENV: /usr/bin/apt, /usr/bin/systemctl restart app` → the commands.
fn command_items(list: &str) -> Vec<String> {
    list.split(',')
        .map(|c| {
            let mut c = c.trim();
            // leading tags: `NOEXEC:`, `SETENV:`, …
            while let Some((tag, rest)) = c.split_once(':') {
                if tag.is_empty() || !tag.chars().all(|ch| ch.is_ascii_uppercase() || ch == '_') {
                    break;
                }
                c = rest.trim();
            }
            c.to_string()
        })
        .filter(|c| !c.is_empty())
        .collect()
}

/// Parse concatenated sudoers files, each introduced by a `### FILE <path>` marker line.
pub fn parse_sudoers(text: &str) -> Sudoers {
    let mut s = Sudoers::default();
    // a line ending in a backslash continues on the next one
    let mut lines: Vec<String> = Vec::new();
    let mut open = false;
    for raw in text.lines() {
        let marker = raw.trim_start().starts_with("### FILE ");
        let (body, more) = match raw.trim_end().strip_suffix('\\') {
            Some(b) if !marker => (b, true),
            _ => (raw, false),
        };
        match lines.last_mut() {
            Some(last) if open && !marker => last.push_str(body),
            _ => lines.push(body.to_string()),
        }
        open = more;
    }
    let content = |t: &str| !(t.is_empty() || t.starts_with('#') || t.starts_with('@'));

    // `User_Alias ADMINS = andy, %ops : DEPLOY = carl`: a rule may use the name before the line that defines it
    let mut aliases: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for t in lines.iter().map(|l| l.trim()).filter(|t| t.starts_with("User_Alias")) {
        for def in t["User_Alias".len()..].split(':') {
            if let Some((name, members)) = def.split_once('=') {
                let members =
                    members.split(',').map(str::trim).filter(|m| !m.is_empty() && !m.starts_with('!')).map(String::from).collect();
                aliases.insert(name.trim().to_string(), members);
            }
        }
    }

    let mut file = String::new();
    for line in &lines {
        let t = line.trim();
        if let Some(path) = t.strip_prefix("### FILE ") {
            file = path.to_string();
            continue;
        }
        if !content(t) {
            continue;
        }
        let first = t.split_whitespace().next().unwrap_or("");
        if let Some(scope) = first.strip_prefix("Defaults") {
            // `Defaults !authenticate`, `Defaults:andy !authenticate`: no password, whatever the rules say.
            // (`Defaults@host`, `Defaults>runas`, `Defaults!command` are narrower: left out.)
            let off = t[first.len()..].split(',').any(|flag| flag.trim() == "!authenticate");
            let who = match scope.strip_prefix(':') {
                Some(list) if !list.is_empty() => Some(list.to_string()),
                None if scope.is_empty() => Some("everyone".to_string()),
                _ => None,
            };
            if let (true, Some(who)) = (off, who) {
                s.no_auth.push((who, file.clone()));
            }
            continue;
        }
        if first.ends_with("_Alias") {
            continue;
        }
        // `User_List Host_List = [(Runas)] [TAG:] Cmnd_List`
        let Some((head, spec)) = t.split_once('=') else {
            continue;
        };
        let spec = spec.trim_start();
        let (as_root, runas, commands) = match spec.strip_prefix('(').and_then(|r| r.split_once(')')) {
            Some((runas, rest)) => {
                let users = runas.split(':').next().unwrap_or("").trim();
                (users.split(',').map(str::trim).any(|u| matches!(u, "ALL" | "root" | "#0")), users.to_string(), rest)
            }
            None => (true, "root".to_string(), spec),
        };
        // commands after NOPASSWD:, up to a later PASSWD: tag
        let free = commands.find("NOPASSWD").map(|i| {
            let list = commands[i + "NOPASSWD".len()..].trim_start().trim_start_matches(':');
            let list = list.find(" PASSWD:").or_else(|| list.find(",PASSWD:")).map_or(list, |end| &list[..end]);
            command_items(list)
        });
        let mut principals: Vec<String> = Vec::new();
        for p in first_list(head).split(',').filter(|p| !p.is_empty() && !p.starts_with('!')) {
            match aliases.get(p) {
                Some(members) => principals.extend(members.iter().cloned()),
                None => principals.push(p.to_string()),
            }
        }
        // every command, as root: the rule that makes an administrator (with or without a password)
        let full = as_root && command_items(commands).iter().any(|c| c == "ALL");
        for p in principals {
            if !full {
                if !s.limited.contains(&p) {
                    s.limited.push(p.clone());
                }
            } else if p == "ALL" {
                s.everyone.get_or_insert_with(|| file.clone());
            } else if let Some(g) = p.strip_prefix('%') {
                if !s.groups.iter().any(|x| x == g) {
                    s.groups.push(g.to_string());
                }
            } else if !s.users.contains(&p) {
                s.users.push(p.clone());
            }
            match &free {
                Some(items) if as_root && items.iter().any(|c| c == "ALL") => s.nopasswd.push((p, file.clone())),
                Some(items) => {
                    let mut what = items.join(", ");
                    if what.chars().count() > 90 {
                        what = format!("{}…", what.chars().take(90).collect::<String>());
                    }
                    if !as_root {
                        what = format!("{} as {}", what, if runas.is_empty() { "the same user" } else { runas.as_str() });
                    }
                    s.nopasswd_limited.push((p, file.clone(), what));
                }
                None => {}
            }
        }
    }
    // a full rule elsewhere wins: what stays here has limited rules only
    let (users, groups, everyone) = (s.users.clone(), s.groups.clone(), s.everyone.is_some());
    s.limited.retain(|p| match p.strip_prefix('%') {
        Some(g) => !groups.iter().any(|x| x == g),
        None => !everyone && p != "ALL" && !users.contains(p),
    });
    s
}

/// `@includedir /var/google-sudoers.d`, `#include /etc/sudoers.local`: the paths other than `/etc/sudoers.d`.
/// (`%h` and other escapes aren't expanded: such a path just isn't found.)
pub fn sudoers_includes(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for t in text.lines().map(str::trim) {
        let Some(rest) = t.strip_prefix('@').or_else(|| t.strip_prefix('#')) else {
            continue;
        };
        let Some(path) = rest.strip_prefix("includedir").or_else(|| rest.strip_prefix("include")) else {
            continue;
        };
        if !path.starts_with(char::is_whitespace) {
            continue;
        }
        let path = path.trim().trim_matches('"').trim_end_matches('/').to_string();
        if path.starts_with('/') && path != "/etc/sudoers.d" && path != "/etc/sudoers" && !out.contains(&path) {
            out.push(path);
        }
    }
    out
}

/// The sudoers files under these paths (a file, or every file of a directory), each after a `### FILE` marker.
fn read_sudoers_paths(paths: &[String]) -> Option<String> {
    // sudo ignores files in an include directory whose name contains '.' or ends with '~'
    let script = r#"for p in "$@"; do if [ -d "$p" ]; then for f in "$p"/*; do case "${f##*/}" in *.*|*~) continue;; esac; [ -f "$f" ] && printf '### FILE %s\n' "$f" && cat "$f" && echo; done; elif [ -f "$p" ]; then printf '### FILE %s\n' "$p"; cat "$p"; echo; fi; done; exit 0"#;
    let args = paths.iter().map(|p| util::shell_single_quote(p)).collect::<Vec<_>>().join(" ");
    sys::exec_root_noninteractive(&format!("sh -c {} sh {}", util::shell_single_quote(script), args))
}

fn read_sudoers() -> Option<Sudoers> {
    let mut text = read_sudoers_paths(&["/etc/sudoers".to_string(), "/etc/sudoers.d".to_string()])?;
    // files and directories the rules include from elsewhere (Google OS Login keeps its own): one level
    let more = sudoers_includes(&text);
    if !more.is_empty() {
        text.push_str(&read_sudoers_paths(&more).unwrap_or_default());
    }
    Some(parse_sudoers(&text))
}

/// Non-root accounts with sudo for every command: named in sudoers or members of a sudo group. `None` when the
/// sudoers rules can't be read (they need root): who has sudo is not known then, and "has none" can't be said.
pub fn sudo_users() -> Option<Vec<String>> {
    let sudoers = read_sudoers()?;
    let passwd = sys::read_passwd();
    if sudoers.everyone.is_some() {
        return Some(passwd.iter().filter(|p| p.uid != 0).map(|p| p.name.clone()).collect());
    }
    let mut list: Vec<String> = sudo_group_members(&sys::read_group(), &passwd, &sudoers.groups).into_keys().collect();
    for u in sudoers.users {
        if u != "root" && !list.contains(&u) {
            list.push(u);
        }
    }
    Some(list)
}

/// The accounts behind the principals of limited rules: the users named, and the members of the groups (`%name`,
/// `%#gid`).
pub fn limited_accounts(limited: &[String], groups: &[sys::GroupEntry], passwd: &[sys::PasswdEntry]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for p in limited {
        let members = match p.strip_prefix('%') {
            Some(g) => groups
                .iter()
                .filter(|x| x.name == g || g.strip_prefix('#').is_some_and(|id| id == x.gid.to_string()))
                .flat_map(|x| x.all_members(passwd))
                .collect(),
            None => vec![p.clone()],
        };
        for m in members {
            if !out.contains(&m) {
                out.push(m);
            }
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub entry: PasswdEntry,
    pub password: PwStatus,
    /// Where sudo for every command comes from: `root`, `sudoers` (named in a rule) or the group (`sudo`,
    /// `google-sudoers`).
    pub sudo: Option<String>,
    /// Without full sudo, but sudoers rules let the account run some commands.
    pub sudo_limited: bool,
    pub keys: Option<usize>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UsersState {
    /// Accounts with a login shell, plus every UID 0 account.
    pub accounts: Vec<Account>,
    pub shadow_readable: bool,
    pub sudoers: Option<Sudoers>,
    /// sshd allows root to log in with a password (PermitRootLogin yes, and password logins are on).
    pub ssh_root_password_login: bool,
    /// sshd also takes keys from elsewhere than the accounts' key files (a login agent, certificates).
    pub other_key_sources: bool,
    /// (user, group) of accounts without sudo in a group that gives root-level access (`ROOT_GROUPS`).
    pub root_groups: Vec<(String, String)>,
}

pub fn load_state() -> UsersState {
    let shadow = sys::read_file_maybe_root("/etc/shadow").map(|c| parse_shadow(&c));
    let sudoers = read_sudoers();
    // accounts of a cloud login service or a directory count too: they log in and hold sudo like local ones
    let passwd = sys::read_all_passwd();
    let all_groups = sys::read_group();
    let groups = sudo_group_members(&all_groups, &passwd, &sudoers.as_ref().map(|s| s.groups.clone()).unwrap_or_default());
    let everyone = sudoers.as_ref().is_some_and(|s| s.everyone.is_some());
    let limited = sudoers.as_ref().map(|s| limited_accounts(&s.limited, &all_groups, &passwd)).unwrap_or_default();
    let ssh_state = std::path::Path::new("/etc/ssh/sshd_config").exists().then(ssh::load_state);
    let akf = ssh_state.as_ref().map(|s| s.value("authorizedkeysfile")).unwrap_or_else(|| DEFAULT_AUTHORIZED_KEYS.to_string());
    let ssh_root_password_login =
        ssh_state.as_ref().is_some_and(|s| s.installed && s.value("permitrootlogin") == "yes" && s.password_logins());

    let accounts: Vec<Account> = passwd
        .iter()
        .filter(|e| e.has_login_shell() || e.uid == 0)
        .cloned()
        .map(|entry| {
            let password = shadow.as_ref().and_then(|m| m.get(&entry.name).copied()).unwrap_or(PwStatus::Unknown);
            let sudo = if entry.uid == 0 {
                Some("root".to_string())
            } else if everyone || sudoers.as_ref().is_some_and(|s| s.users.contains(&entry.name)) {
                Some("sudoers".to_string())
            } else {
                groups.get(&entry.name).cloned()
            };
            let keys = ssh::authorized_keys_count(&entry, &akf);
            let sudo_limited = sudo.is_none() && limited.contains(&entry.name);
            Account { entry, password, sudo, sudo_limited, keys }
        })
        .collect();
    let mut root_groups = Vec::new();
    for g in all_groups.iter().filter(|g| ROOT_GROUPS.iter().any(|(name, _)| *name == g.name)) {
        for member in g.all_members(&passwd) {
            if accounts.iter().any(|a| a.entry.name == member && a.sudo.is_none()) {
                root_groups.push((member, g.name.clone()));
            }
        }
    }
    UsersState {
        accounts,
        shadow_readable: shadow.is_some(),
        sudoers,
        ssh_root_password_login,
        other_key_sources: ssh_state.as_ref().is_some_and(|s| !s.other_key_sources().is_empty()),
        root_groups,
    }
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
                a.keys.map(|k| k.to_string()).unwrap_or_else(|| color::gray("?")),
                color::gray(&a.entry.shell),
            ]
        })
        .collect();
    lines.extend(sys::table(&["user", "uid", "sudo", "password", "ssh keys", "shell"], &rows));
    lines.push(String::new());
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

/// Rules Google Cloud writes and rewrites, so review doesn't flag them: `%google-sudoers` (the guest agent, for
/// accounts created from SSH keys in the metadata) and the per-user files of OS Login (the IAM admin-login role).
fn gcp_managed(principal: &str, file: &str) -> bool {
    principal.strip_prefix('%') == Some(GCP_SUDO_GROUP) || file.starts_with(GCP_OSLOGIN_SUDOERS)
}

pub fn review(s: &UsersState) -> Vec<Finding> {
    let mut f = Vec::new();
    let names = |pred: &dyn Fn(&Account) -> bool| s.accounts.iter().filter(|a| pred(a)).map(|a| a.entry.name.clone()).collect::<Vec<_>>();

    let extra_root = names(&|a| a.entry.uid == 0 && a.entry.name != "root");
    if extra_root.is_empty() {
        f.push(sys::ok("root is the only UID 0 account"));
    } else {
        f.push(sys::fail(format!(
            "other accounts with UID 0 (full root): {} — remove them unless you created them on purpose",
            extra_root.join(", ")
        )));
    }

    let empty = names(&|a| a.password == PwStatus::Empty);
    for name in &empty {
        f.push(sys::fail(format!("{} has an EMPTY password: lock it", name)).with_fix(&format!("sudo passwd -l {}", name)));
    }
    if s.shadow_readable && empty.is_empty() {
        f.push(sys::ok("no account has an empty password"));
    }

    match s.accounts.iter().find(|a| a.entry.name == "root").map(|a| a.password) {
        Some(PwStatus::Usable) if s.ssh_root_password_login => {
            f.push(sys::fail("root has a password and sshd accepts root password logins").with_fix("sq linux ssh update"))
        }
        Some(PwStatus::Usable) => f.push(sys::info("root has a password (usable on the console / su; not over SSH)")),
        Some(PwStatus::Locked) => f.push(sys::ok("root password is locked")),
        _ => {}
    }

    let admins = names(&|a| a.sudo.is_some() && a.entry.uid != 0);
    if !admins.is_empty() {
        f.push(sys::ok(format!("sudo users: {}", admins.join(", "))));
    } else if s.sudoers.is_some() {
        // (with sudoers unread, the rules may name one: the note below says what is missing)
        f.push(
            sys::warn("no non-root sudo user: you administer this server as root")
                .with_fix("sudo adduser NAME && sudo usermod -aG sudo NAME"),
        );
    }
    let some = names(&|a| a.sudo_limited);
    if !some.is_empty() {
        f.push(sys::info(format!("sudo for some commands only: {} (what exactly: sudo -l -U <user>)", some.join(", "))));
    }

    match &s.sudoers {
        Some(su) => {
            if let Some(file) = &su.everyone {
                f.push(
                    sys::warn(format!("a sudoers rule is written for ALL users ({}): every account on this server can use sudo", file))
                        .with_fix(&format!("sudo visudo -f {}", file)),
                );
            }
            for (who, file) in &su.no_auth {
                f.push(
                    sys::warn(format!(
                        "Defaults !authenticate ({}): sudo never asks {} for a password, whatever the rules say",
                        file,
                        if who == "everyone" { "anyone" } else { who.as_str() }
                    ))
                    .with_fix(&format!("sudo visudo -f {}", file)),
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
            for (who, file, what) in &su.nopasswd_limited {
                f.push(sys::info(format!("NOPASSWD sudo for {}, only for: {} ({})", who, what, file)));
            }
            for (who, file) in others {
                f.push(
                    sys::warn(format!(
                        "NOPASSWD sudo for {} ({}): whoever holds this account's SSH key gets root without a password",
                        who, file
                    ))
                    .with_fix(&format!("sudo visudo -f {}", file)),
                );
            }
        }
        None => f.push(sys::info("sudoers rules need root to check (run without --no-sudo)")),
    }

    if !s.root_groups.is_empty() {
        let who: Vec<String> = s
            .root_groups
            .iter()
            .map(|(user, group)| {
                let why = ROOT_GROUPS.iter().find(|(g, _)| g == group).map(|(_, why)| *why).unwrap_or("");
                format!("{} ({}: {})", user, group, why)
            })
            .collect();
        let fix = s.root_groups.iter().map(|(user, group)| format!("sudo gpasswd -d {} {}", user, group)).collect::<Vec<_>>().join(" && ");
        // with sudoers unread, some of them may have sudo as well: the group alone is what is known
        let lead =
            if s.sudoers.is_some() { "root-level access without sudo, through a group" } else { "root-level access through a group" };
        f.push(sys::warn(format!("{}: {}", lead, who.join(", "))).with_fix(&fix));
    }

    let with_keys: Vec<String> =
        s.accounts.iter().filter_map(|a| a.keys.filter(|n| *n > 0).map(|n| format!("{} ({})", a.entry.name, n))).collect();
    if !with_keys.is_empty() {
        f.push(sys::info(format!("accounts that accept SSH keys (key count): {}", with_keys.join(", "))));
    }
    // a known state only: with /etc/shadow unread the password is unknown, and a login agent or certificates can
    // let an account in without a key file
    let keyless = names(&|a| a.keys == Some(0) && a.password == PwStatus::Locked && a.entry.uid != 0);
    if !keyless.is_empty() && !s.other_key_sources {
        f.push(sys::info(format!("login shell but no password and no SSH key (can't log in remotely): {}", keyless.join(", "))));
    }
    if !s.shadow_readable {
        f.push(sys::info("password checks need root: /etc/shadow (run without --no-sudo)"));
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
    let opts = sys::parse_or_exit(CMD, args, &[], &["--no-sudo"]);
    if opts.help {
        return print_help();
    }
    sys::require_linux(false);
    sys::prepare_root_reads(opts.has("--no-sudo"));
    sys::print_review("users", &collect_review());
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
  review    extra UID 0 accounts, empty passwords, root password vs sshd, missing non-root sudo user,
            NOPASSWD sudo rules (also Defaults !authenticate, rules for ALL users), groups that give
            root-level access without sudo (lxd, libvirt, disk, shadow), which accounts accept SSH keys

note: sudo comes from the sudo / admin / wheel groups, any group named in sudoers (%group), or a rule naming
      the user (also through a User_Alias). Google Cloud's google-sudoers group and its NOPASSWD rule
      (/etc/sudoers.d/google_sudoers) and the OS Login rules (/var/google-sudoers.d) are managed by Google:
      they count as sudo but are not flagged. Accounts of other sources than /etc/passwd (getent passwd:
      OS Login, a directory) are listed too. A NOPASSWD rule for some commands only is a note, not a warning.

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
            sudo: sudo.map(String::from),
            sudo_limited: false,
            keys,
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
    fn test_parse_sudo_groups_and_sudoers() {
        let groups = sys::parse_group("root:x:0:\nsudo:x:27:andy,bob\nwheel:x:10:andy\nusers:x:100:carl\nops:x:1500:dave\n");
        let m = sudo_group_members(&groups, &[], &[]);
        assert_eq!(m.keys().collect::<Vec<_>>(), vec!["andy", "bob"]);
        assert_eq!(m["andy"], "sudo");
        // a group named in sudoers (by name or by gid) grants sudo too
        assert!(sudo_group_members(&groups, &[], &["ops".into()]).contains_key("dave"));
        assert!(sudo_group_members(&groups, &[], &["#1500".into()]).contains_key("dave"));
        let su = parse_sudoers(
            "### FILE /etc/sudoers\nDefaults env_reset\nroot ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n\
             ### FILE /etc/sudoers.d/90-cloud-init-users\n# Created by cloud-init\ndebian ALL=(ALL) NOPASSWD:ALL\n",
        );
        assert_eq!(su.users, vec!["root", "debian"]);
        assert_eq!(su.groups, vec!["sudo"]);
        assert_eq!(su.nopasswd, vec![("debian".to_string(), "/etc/sudoers.d/90-cloud-init-users".to_string())]);

        let su = parse_sudoers("### FILE /etc/sudoers.d/ops\nandy, %ops ALL=(ALL) NOPASSWD: ALL\n!bob,carl ALL=(ALL) ALL\n");
        assert_eq!((su.users.clone(), su.groups.clone()), (vec!["andy".to_string(), "carl".to_string()], vec!["ops".to_string()]));
        assert_eq!(su.nopasswd.len(), 2);
    }

    #[test]
    fn test_google_cloud_sudoers_group() {
        // GCE: the guest agent puts SSH-key accounts in google-sudoers (no `sudo` group) with a NOPASSWD rule
        let groups = sys::parse_group("sudo:x:27:\ndocker:x:998:apangaribuan\ngoogle-sudoers:x:1001:apangaribuan\n");
        let su = parse_sudoers(
            "### FILE /etc/sudoers\n%sudo ALL=(ALL:ALL) ALL\n### FILE /etc/sudoers.d/google_sudoers\n%google-sudoers ALL=(ALL:ALL) NOPASSWD:ALL\n",
        );
        let m = sudo_group_members(&groups, &[], &su.groups);
        assert_eq!(m.get("apangaribuan").map(String::as_str), Some(GCP_SUDO_GROUP));
        // google-sudoers counts even when sudoers can't be read (no root)
        assert!(sudo_group_members(&groups, &[], &[]).contains_key("apangaribuan"));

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
        assert!(f.iter().any(|x| x.level == sys::Level::Warn && x.message.contains("NOPASSWD sudo for debian")));
        let fixes = sys::render_findings(&f).join("\n");
        assert!(fixes.contains("sudo passwd -l bob") && fixes.contains("sudo visudo -f /etc/sudoers.d/90-cloud-init-users"));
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
    fn test_sudoers_aliases_defaults_and_limited_rules() {
        let text = "### FILE /etc/sudoers\nDefaults env_reset, !authenticate\nUser_Alias ADMINS = andy, %ops : DEPLOY = carl\n\
             ADMINS ALL=(ALL:ALL) ALL\nDEPLOY ALL=(root) NOPASSWD: /usr/bin/systemctl restart app, \\\n    /usr/bin/journalctl -u app\n\
             ### FILE /etc/sudoers.d/extra\nDefaults:backup !authenticate\nDefaults!/usr/bin/top !authenticate\n\
             web ALL=(www-data) NOPASSWD: ALL\nbob ALL = NOPASSWD:SETENV: ALL\neve  ,  mallory ALL=(ALL) NOPASSWD: /bin/a, PASSWD: ALL\n\
             %lxd ALL=(ALL) /usr/bin/lxc\n%ops ALL=(root) /usr/bin/true\nALL ALL=(ALL) ALL\n";
        let su = parse_sudoers(text);
        // every command as root makes a sudo user: alias members (not the alias name), no stray words; carl (two
        // commands) and web (everything, but as www-data) are not
        assert_eq!(su.users, vec!["andy", "bob", "eve", "mallory"]);
        assert_eq!(su.groups, vec!["ops"]);
        assert_eq!(su.everyone.as_deref(), Some("/etc/sudoers.d/extra"));
        assert_eq!(su.limited, vec!["%lxd"], "the rule for ALL users gives every account the full set");
        // without that rule: who is left with some commands only (ops has a full rule too, so it is not)
        let some = parse_sudoers(&text.replace("ALL ALL=(ALL) ALL\n", ""));
        assert_eq!((some.everyone.clone(), some.limited.clone()), (None, vec!["carl".to_string(), "web".to_string(), "%lxd".to_string()]));
        let groups = sys::parse_group("lxd:x:110:lena\nops:x:1500:dave\nstaff:x:50:\n");
        assert_eq!(limited_accounts(&some.limited, &groups, &[]), vec!["carl", "web", "lena"]);
        assert_eq!(limited_accounts(&["%#110".to_string()], &groups, &[]), vec!["lena"]);
        // a rule for some commands for ALL users is no sudo for everyone
        let tool = parse_sudoers("### FILE /etc/sudoers.d/tool\nALL ALL=(root) NOPASSWD: /usr/bin/tool\n");
        assert_eq!((tool.everyone.clone(), tool.users.len(), tool.limited.len()), (None, 0, 0));
        assert_eq!(
            su.no_auth,
            vec![("everyone".to_string(), "/etc/sudoers".to_string()), ("backup".to_string(), "/etc/sudoers.d/extra".to_string())]
        );
        // everything as root without a password
        assert_eq!(su.nopasswd, vec![("bob".to_string(), "/etc/sudoers.d/extra".to_string())]);
        // some commands only (a continued line is one rule), or not as root
        let limited: Vec<(&str, &str)> = su.nopasswd_limited.iter().map(|(who, _, what)| (who.as_str(), what.as_str())).collect();
        assert_eq!(
            limited,
            vec![
                ("carl", "/usr/bin/systemctl restart app, /usr/bin/journalctl -u app"),
                ("web", "ALL as www-data"),
                ("eve", "/bin/a"),
                ("mallory", "/bin/a")
            ]
        );
        assert_eq!(
            sudoers_includes(
                "#includedir /etc/sudoers.d\n@includedir /var/google-sudoers.d\n#include /etc/sudoers.local\n# include me\n#included\n"
            ),
            vec!["/var/google-sudoers.d", "/etc/sudoers.local"]
        );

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
        assert_eq!(groups.fix.as_deref(), Some("sudo gpasswd -d lena lxd"));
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
        let su = parse_sudoers(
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

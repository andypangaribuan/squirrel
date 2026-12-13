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
    /// Users named directly in a sudoers rule.
    pub users: Vec<String>,
    /// Groups named in a sudoers rule (`%sudo` → `sudo`, `%#1001` → `#1001`).
    pub groups: Vec<String>,
    /// (principal, file) of rules with NOPASSWD.
    pub nopasswd: Vec<(String, String)>,
}

/// Parse concatenated sudoers files, each introduced by a `### FILE <path>` marker line.
pub fn parse_sudoers(text: &str) -> Sudoers {
    let mut s = Sudoers::default();
    let mut file = String::new();
    for line in text.lines() {
        let t = line.trim();
        if let Some(path) = t.strip_prefix("### FILE ") {
            file = path.to_string();
            continue;
        }
        if t.is_empty() || t.starts_with('#') || t.starts_with('@') {
            continue;
        }
        let first = t.split_whitespace().next().unwrap_or("");
        if first.starts_with("Defaults") || first.ends_with("_Alias") {
            continue;
        }
        // `User_List Host_List = Cmnd_Spec`: the user list is comma separated (`andy, %ops ALL=…`)
        let head = t.split('=').next().unwrap_or("").replace(", ", ",").replace(" ,", ",");
        let principals = head.split_whitespace().next().unwrap_or("");
        for p in principals.split(',').filter(|p| !p.is_empty() && !p.starts_with('!')) {
            if let Some(g) = p.strip_prefix('%') {
                if !s.groups.iter().any(|x| x == g) {
                    s.groups.push(g.to_string());
                }
            } else if !s.users.iter().any(|u| u == p) {
                s.users.push(p.to_string());
            }
            if t.contains("NOPASSWD") {
                s.nopasswd.push((p.to_string(), file.clone()));
            }
        }
    }
    s
}

fn read_sudoers() -> Option<Sudoers> {
    // sudo ignores sudoers.d files whose name contains '.' or ends with '~'
    let script = r#"for f in /etc/sudoers /etc/sudoers.d/*; do case "${f##*/}" in *.*|*~) [ "$f" = /etc/sudoers ] || continue;; esac; [ -f "$f" ] && printf '### FILE %s\n' "$f" && cat "$f"; done; exit 0"#;
    sys::exec_root_noninteractive(&format!("sh -c {}", util::shell_single_quote(script))).map(|o| parse_sudoers(&o))
}

/// Non-root accounts with sudo: named in sudoers (when readable) or members of a sudo group.
pub fn sudo_users() -> Vec<String> {
    let sudoers = read_sudoers();
    let passwd = sys::read_passwd();
    let groups = sudoers.as_ref().map(|s| s.groups.clone()).unwrap_or_default();
    let mut list: Vec<String> = sudo_group_members(&sys::read_group(), &passwd, &groups).into_keys().collect();
    for u in sudoers.map(|s| s.users).unwrap_or_default() {
        if u != "root" && !list.contains(&u) {
            list.push(u);
        }
    }
    list
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub entry: PasswdEntry,
    pub password: PwStatus,
    /// Where sudo comes from: `root`, `sudoers` (named in a rule) or the group (`sudo`, `google-sudoers`).
    pub sudo: Option<String>,
    pub keys: Option<usize>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UsersState {
    /// Accounts with a login shell, plus every UID 0 account.
    pub accounts: Vec<Account>,
    pub shadow_readable: bool,
    pub sudoers: Option<Sudoers>,
    /// sshd allows root to log in with a password (PermitRootLogin yes + PasswordAuthentication yes).
    pub ssh_root_password_login: bool,
}

pub fn load_state() -> UsersState {
    let shadow = sys::read_file_maybe_root("/etc/shadow").map(|c| parse_shadow(&c));
    let sudoers = read_sudoers();
    let passwd = sys::read_passwd();
    let groups = sudo_group_members(&sys::read_group(), &passwd, &sudoers.as_ref().map(|s| s.groups.clone()).unwrap_or_default());
    let ssh_state = std::path::Path::new("/etc/ssh/sshd_config").exists().then(ssh::load_state);
    let akf = ssh_state.as_ref().map(|s| s.value("authorizedkeysfile")).unwrap_or_else(|| DEFAULT_AUTHORIZED_KEYS.to_string());
    let ssh_root_password_login = ssh_state
        .as_ref()
        .is_some_and(|s| s.installed && s.value("permitrootlogin") == "yes" && s.value("passwordauthentication") == "yes");

    let accounts = passwd
        .into_iter()
        .filter(|e| e.has_login_shell() || e.uid == 0)
        .map(|entry| {
            let password = shadow.as_ref().and_then(|m| m.get(&entry.name).copied()).unwrap_or(PwStatus::Unknown);
            let sudo = if entry.uid == 0 {
                Some("root".to_string())
            } else if sudoers.as_ref().is_some_and(|s| s.users.contains(&entry.name)) {
                Some("sudoers".to_string())
            } else {
                groups.get(&entry.name).cloned()
            };
            let keys = ssh::authorized_keys_count(&entry, &akf);
            Account { entry, password, sudo, keys }
        })
        .collect();
    UsersState { accounts, shadow_readable: shadow.is_some(), sudoers, ssh_root_password_login }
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
        Some(su) if su.nopasswd.is_empty() => lines.push(sys::row("NOPASSWD sudo", color::gray("none"))),
        Some(su) => {
            for (i, (who, file)) in su.nopasswd.iter().enumerate() {
                let managed = if gcp_managed(who) { color::gray(" managed by Google's guest agent") } else { String::new() };
                lines.push(sys::row(
                    if i == 0 { "NOPASSWD sudo" } else { "" },
                    format!("{} {}{}", who, color::gray(&format!("({})", file)), managed),
                ));
            }
        }
        None => lines.push(sys::row("NOPASSWD sudo", color::gray("unknown (sudoers needs root)"))),
    }
    if !s.shadow_readable {
        lines.push(sys::row("passwords", color::gray("unknown (/etc/shadow needs root)")));
    }
    lines.join("\n")
}

/// `%google-sudoers`: Google Cloud's guest agent owns this rule (and rewrites it), so review doesn't flag it.
fn gcp_managed(principal: &str) -> bool {
    principal.strip_prefix('%') == Some(GCP_SUDO_GROUP)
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
    if admins.is_empty() {
        f.push(
            sys::warn("no non-root sudo user: you administer this server as root")
                .with_fix("sudo adduser NAME && sudo usermod -aG sudo NAME"),
        );
    } else {
        f.push(sys::ok(format!("sudo users: {}", admins.join(", "))));
    }

    match &s.sudoers {
        Some(su) => {
            let (google, others): (Vec<_>, Vec<_>) = su.nopasswd.iter().partition(|(who, _)| gcp_managed(who));
            if let Some((who, file)) = google.first() {
                let members = names(&|a| a.sudo.as_deref() == Some(GCP_SUDO_GROUP));
                let members = if members.is_empty() { String::new() } else { format!(" ({})", members.join(", ")) };
                f.push(sys::info(format!(
                    "NOPASSWD sudo for {}{} comes from Google Cloud's guest agent ({}): not flagged",
                    who, members, file
                )));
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

    let keyless = names(&|a| a.keys == Some(0) && a.password != PwStatus::Usable && a.entry.uid != 0);
    if !keyless.is_empty() {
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
            NOPASSWD sudo rules

note: sudo comes from the sudo / admin / wheel groups, any group named in sudoers (%group), or a rule naming
      the user. Google Cloud's google-sudoers group and its NOPASSWD rule (/etc/sudoers.d/google_sudoers)
      are managed by the guest agent: they count as sudo but are not flagged.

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
            ssh_root_password_login: false,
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
            ssh_root_password_login: false,
        };
        let f = review(&s);
        assert_eq!(sys::worst_level(&f), sys::Level::Ok, "{:?}", f);
        assert!(f.iter().any(|x| x.message == "sudo users: andy"));
    }
}

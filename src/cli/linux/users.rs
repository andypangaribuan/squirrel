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
const SUDO_GROUPS: &[&str] = &["sudo", "admin", "wheel"];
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

/// Members of the sudo-capable groups (`sudo`, `admin`, `wheel`).
pub fn parse_sudo_groups(group_content: &str) -> Vec<String> {
    let mut members = Vec::new();
    for line in group_content.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() >= 4 && SUDO_GROUPS.contains(&f[0]) {
            for m in f[3].split(',').map(str::trim).filter(|m| !m.is_empty()) {
                if !members.iter().any(|x: &String| x == m) {
                    members.push(m.to_string());
                }
            }
        }
    }
    members
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Sudoers {
    /// Users named directly in a sudoers rule.
    pub users: Vec<String>,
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
        if !first.starts_with('%') && !s.users.iter().any(|u| u == first) {
            s.users.push(first.to_string());
        }
        if t.contains("NOPASSWD") {
            s.nopasswd.push((first.to_string(), file.clone()));
        }
    }
    s
}

fn read_sudoers() -> Option<Sudoers> {
    // sudo ignores sudoers.d files whose name contains '.' or ends with '~'
    let script = r#"for f in /etc/sudoers /etc/sudoers.d/*; do case "${f##*/}" in *.*|*~) [ "$f" = /etc/sudoers ] || continue;; esac; [ -f "$f" ] && printf '### FILE %s\n' "$f" && cat "$f"; done; exit 0"#;
    sys::exec_root_noninteractive(&format!("sh -c {}", util::shell_single_quote(script))).map(|o| parse_sudoers(&o))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub entry: PasswdEntry,
    pub password: PwStatus,
    pub sudo: bool,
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
    let groups = std::fs::read_to_string("/etc/group").map(|c| parse_sudo_groups(&c)).unwrap_or_default();
    let sudoers = read_sudoers();
    let ssh_state = std::path::Path::new("/etc/ssh/sshd_config").exists().then(ssh::load_state);
    let akf = ssh_state.as_ref().map(|s| s.value("authorizedkeysfile")).unwrap_or_else(|| DEFAULT_AUTHORIZED_KEYS.to_string());
    let ssh_root_password_login = ssh_state
        .as_ref()
        .is_some_and(|s| s.installed && s.value("permitrootlogin") == "yes" && s.value("passwordauthentication") == "yes");

    let accounts = sys::read_passwd()
        .into_iter()
        .filter(|e| e.has_login_shell() || e.uid == 0)
        .map(|entry| {
            let password = shadow.as_ref().and_then(|m| m.get(&entry.name).copied()).unwrap_or(PwStatus::Unknown);
            let sudo = entry.uid == 0 || groups.contains(&entry.name) || sudoers.as_ref().is_some_and(|s| s.users.contains(&entry.name));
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
                if a.sudo { color::cyan("yes") } else { color::gray("-") },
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
                lines.push(sys::row(if i == 0 { "NOPASSWD sudo" } else { "" }, format!("{} {}", who, color::gray(&format!("({})", file)))));
            }
        }
        None => lines.push(sys::row("NOPASSWD sudo", color::gray("unknown (sudoers needs root)"))),
    }
    if !s.shadow_readable {
        lines.push(sys::row("passwords", color::gray("unknown (/etc/shadow needs root)")));
    }
    lines.join("\n")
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

    let admins = names(&|a| a.sudo && a.entry.uid != 0);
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
            for (who, file) in &su.nopasswd {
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
  show      (default) accounts with a login shell: uid, sudo, password state, SSH key count; NOPASSWD rules
  review    extra UID 0 accounts, empty passwords, root password vs sshd, missing non-root sudo user,
            NOPASSWD sudo rules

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

    fn account(name: &str, uid: u32, password: PwStatus, sudo: bool, keys: Option<usize>) -> Account {
        Account {
            entry: PasswdEntry { name: name.into(), uid, home: format!("/home/{}", name), shell: "/bin/bash".into() },
            password,
            sudo,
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
        assert_eq!(parse_sudo_groups("root:x:0:\nsudo:x:27:andy,bob\nwheel:x:10:andy\nusers:x:100:carl\n"), vec!["andy", "bob"]);
        let su = parse_sudoers(
            "### FILE /etc/sudoers\nDefaults env_reset\nroot ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n\
             ### FILE /etc/sudoers.d/90-cloud-init-users\n# Created by cloud-init\ndebian ALL=(ALL) NOPASSWD:ALL\n",
        );
        assert_eq!(su.users, vec!["root", "debian"]);
        assert_eq!(su.nopasswd, vec![("debian".to_string(), "/etc/sudoers.d/90-cloud-init-users".to_string())]);
    }

    #[test]
    fn test_review_findings() {
        let s = UsersState {
            accounts: vec![
                account("root", 0, PwStatus::Usable, true, Some(1)),
                account("toor", 0, PwStatus::Locked, true, Some(0)),
                account("bob", 1001, PwStatus::Empty, false, Some(0)),
            ],
            shadow_readable: true,
            sudoers: Some(Sudoers { users: vec![], nopasswd: vec![("debian".into(), "/etc/sudoers.d/90-cloud-init-users".into())] }),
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
            accounts: vec![account("root", 0, PwStatus::Locked, true, Some(0)), account("andy", 1000, PwStatus::Usable, true, Some(2))],
            shadow_readable: true,
            sudoers: Some(Sudoers::default()),
            ssh_root_password_login: false,
        };
        let f = review(&s);
        assert_eq!(sys::worst_level(&f), sys::Level::Ok, "{:?}", f);
        assert!(f.iter().any(|x| x.message == "sudo users: andy"));
    }
}

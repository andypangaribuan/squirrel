/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! `sq linux logins` — who logged in, failed SSH login attempts and sudo use, read from the journal (review only).
//!
//! Lines come from `journalctl -t sshd -t sshd-session -t sudo` (OpenSSH 9.8+ logs as `sshd-session`). A failed
//! attempt is one connection (address + source port) that ended in an authentication failure and never logged
//! in: OpenSSH logs several lines per connection (`Invalid user`, `Connection closed by invalid user`, …).
//! `sudo -n` without cached credentials ("a password is required", e.g. sq's own root reads) is not a refusal, and
//! sq's own read-only checks (`COMMAND=/usr/bin/env SQ_READ=1 …`) are not counted as sudo use.

use super::ssh;
use super::sys::{self, Finding};
use crate::{color, util};
use std::collections::{BTreeMap, BTreeSet};

const CMD: &str = "sq linux logins";
const DEFAULT_DAYS: u32 = 7;
/// Addresses listed in `show` (review lists 3).
const TOP: usize = 10;
const FIX_SSH: &str = "sq linux ssh update";

/// Accepted SSH logins grouped by (user, address, method).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Login {
    pub user: String,
    pub from: String,
    pub method: String,
    pub count: usize,
    pub last: String,
}

/// Failed SSH connections from one address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedFrom {
    pub address: String,
    pub attempts: usize,
    /// Account names tried, most frequent first.
    pub users: Vec<String>,
    pub last: String,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SudoUse {
    pub user: String,
    pub commands: usize,
    /// (reason, count): `incorrect password attempts`, `not in sudoers`, `command not allowed`.
    pub refused: Vec<(String, usize)>,
    pub last: String,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AuthLog {
    pub accepted: Vec<Login>,
    pub failed: Vec<FailedFrom>,
    pub sudo: Vec<SudoUse>,
}

impl AuthLog {
    pub fn failed_total(&self) -> usize {
        self.failed.iter().map(|f| f.attempts).sum()
    }
}

/// `address port N` → (address, port), from the token before `port`.
fn endpoint(tokens: &[&str]) -> Option<(String, String)> {
    let i = tokens.iter().position(|t| *t == "port")?;
    let port = tokens.get(i + 1)?.trim_end_matches(':');
    let addr = *tokens.get(i.checked_sub(1)?)?;
    (port.parse::<u16>().is_ok() && (addr.contains('.') || addr.contains(':'))).then(|| (addr.to_string(), port.to_string()))
}

/// The account in `… for root from …`, `Invalid user admin from …`, `… authenticating user root 1.2.3.4 …`.
fn tried_user(tokens: &[&str]) -> String {
    let after = |word: &str| tokens.iter().position(|t| *t == word).and_then(|i| tokens.get(i + 1)).copied();
    let user = after("user").or_else(|| after("for")).unwrap_or("");
    if user == "from" || user == "invalid" { String::new() } else { user.to_string() }
}

fn is_auth_failure(msg: &str) -> bool {
    let m = msg.strip_prefix("error: ").unwrap_or(msg);
    m.starts_with("Failed ")
        || m.starts_with("Invalid user ")
        || m.starts_with("Connection closed by authenticating user ")
        || m.starts_with("Connection closed by invalid user ")
        || m.starts_with("Disconnected from authenticating user ")
        || m.starts_with("Disconnected from invalid user ")
        || m.starts_with("maximum authentication attempts exceeded")
}

/// Parse `journalctl -o short-iso -t sshd -t sshd-session -t sudo` output.
pub fn parse_auth_log(text: &str) -> AuthLog {
    // (user, from, method) → (count, last)
    let mut accepted: BTreeMap<(String, String, String), (usize, String)> = BTreeMap::new();
    let mut accepted_conn: BTreeSet<(String, String)> = BTreeSet::new();
    // (address, port) → (user tried, time)
    let mut failed_conn: BTreeMap<(String, String), (String, String)> = BTreeMap::new();
    let mut sudo: BTreeMap<String, SudoUse> = BTreeMap::new();

    for line in text.lines() {
        let Some((ts, ident, msg)) = sys::parse_journal_line(line) else {
            continue;
        };
        match ident {
            "sshd" | "sshd-session" => {
                let tokens: Vec<&str> = msg.split_whitespace().collect();
                if let Some(rest) = msg.strip_prefix("Accepted ") {
                    // Accepted publickey for andy from 203.0.113.5 port 51234 ssh2: ED25519 SHA256:…
                    let method = rest.split_whitespace().next().unwrap_or("").to_string();
                    if let (Some(user), Some((from, port))) = (tokens.get(3), endpoint(&tokens)) {
                        let e = accepted.entry((user.to_string(), from.clone(), method)).or_insert((0, String::new()));
                        e.0 += 1;
                        e.1 = ts.to_string();
                        accepted_conn.insert((from, port));
                    }
                } else if is_auth_failure(msg)
                    && let Some(conn) = endpoint(&tokens)
                {
                    let user = tried_user(&tokens);
                    let e = failed_conn.entry(conn).or_insert((String::new(), String::new()));
                    if e.0.is_empty() {
                        e.0 = user;
                    }
                    e.1 = ts.to_string();
                }
            }
            "sudo" => {
                let m = msg.trim();
                if m.starts_with("pam_") {
                    continue;
                }
                // `andy : TTY=pts/0 ; PWD=/home/andy ; USER=root ; COMMAND=/usr/bin/apt update`
                // `bob : user NOT in sudoers ; TTY=pts/0 ; …`, `andy : 3 incorrect password attempts ; …`
                let Some((user, rest)) = m.split_once(" : ") else {
                    continue;
                };
                let user = user.trim().to_string();
                let first = rest.split(" ; ").next().unwrap_or("").trim();
                let entry = sudo.entry(user.clone()).or_insert_with(|| SudoUse { user, ..Default::default() });
                if first.starts_with("TTY=") || first.starts_with("PWD=") {
                    let sq_read = rest.split_once("COMMAND=").is_some_and(|(_, c)| c.contains(sys::SUDO_READ_TAG));
                    if rest.contains("COMMAND=") && !sq_read {
                        entry.commands += 1;
                        entry.last = ts.to_string();
                    }
                    continue;
                }
                let reason = if first.contains("incorrect password attempt") {
                    "incorrect password"
                } else if first.contains("NOT in sudoers") || first.contains("not in the sudoers file") {
                    "not in sudoers"
                } else if first.contains("command not allowed") || first.contains("not allowed to execute") {
                    "command not allowed"
                } else {
                    // `a password is required`: `sudo -n` without cached credentials, not a refusal
                    continue;
                };
                match entry.refused.iter_mut().find(|(r, _)| r == reason) {
                    Some((_, n)) => *n += 1,
                    None => entry.refused.push((reason.to_string(), 1)),
                }
                entry.last = ts.to_string();
            }
            _ => {}
        }
    }

    let mut log = AuthLog {
        accepted: accepted.into_iter().map(|((user, from, method), (count, last))| Login { user, from, method, count, last }).collect(),
        ..Default::default()
    };
    log.accepted.sort_by(|a, b| b.last.cmp(&a.last));

    // address → (attempts, user → count, last)
    let mut by_addr: BTreeMap<String, (usize, BTreeMap<String, usize>, String)> = BTreeMap::new();
    for ((addr, port), (user, ts)) in failed_conn {
        if accepted_conn.contains(&(addr.clone(), port)) {
            continue; // a mistyped password, then a login on the same connection
        }
        let e = by_addr.entry(addr).or_default();
        e.0 += 1;
        if !user.is_empty() {
            *e.1.entry(user).or_insert(0) += 1;
        }
        if ts > e.2 {
            e.2 = ts;
        }
    }
    log.failed = by_addr
        .into_iter()
        .map(|(address, (attempts, users, last))| {
            let mut users: Vec<(String, usize)> = users.into_iter().collect();
            users.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            FailedFrom { address, attempts, users: users.into_iter().map(|(u, _)| u).collect(), last }
        })
        .collect();
    log.failed.sort_by(|a, b| b.attempts.cmp(&a.attempts).then_with(|| b.last.cmp(&a.last)));

    log.sudo = sudo.into_values().filter(|s| s.commands > 0 || !s.refused.is_empty()).collect();
    log.sudo.sort_by_key(|a| std::cmp::Reverse(a.commands));
    log
}

/// `who` → `andy pts/0 from 203.0.113.5 (since 2026-12-13 09:58)`.
pub fn parse_who(out: &str) -> Vec<String> {
    out.lines()
        .filter_map(|l| {
            let t: Vec<&str> = l.split_whitespace().collect();
            if t.len() < 4 {
                return None;
            }
            let from = t.iter().find(|x| x.starts_with('(')).map(|x| format!(" from {}", x.trim_matches(|c| c == '(' || c == ')')));
            Some(format!("{} {}{} (since {} {})", t[0], t[1], from.unwrap_or_default(), t[2], t[3]))
        })
        .collect()
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LoginsState {
    pub days: u32,
    /// `None`: the journal can't be read; `Some(false)`: only part of it (no root, not in adm / systemd-journal).
    pub complete: Option<bool>,
    pub log: AuthLog,
    pub now: Vec<String>,
    /// sshd accepts passwords: failed attempts are then real password guessing.
    pub password_auth: bool,
}

pub fn load_state(days: u32) -> LoginsState {
    let mut s = LoginsState { days, ..Default::default() };
    if let Some((out, complete)) = sys::read_journal(&format!("-o short-iso --since=-{}d -t sshd -t sshd-session -t sudo", days)) {
        s.complete = Some(complete);
        s.log = parse_auth_log(&out);
    }
    s.now = parse_who(&util::exec("who 2>/dev/null", false, false).1);
    let ssh_state = std::path::Path::new("/etc/ssh/sshd_config").exists().then(ssh::load_state);
    s.password_auth = ssh_state.is_some_and(|st| st.installed && st.value("passwordauthentication") == "yes");
    s
}

// ---------------------------------------------------------------------------------------------------------------------
// Rendering & review (pure)
// ---------------------------------------------------------------------------------------------------------------------

fn thousands(n: usize) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn top_addresses(failed: &[FailedFrom], n: usize) -> String {
    let mut list: Vec<String> = failed.iter().take(n).map(|f| format!("{} ×{}", f.address, thousands(f.attempts))).collect();
    if failed.len() > n {
        list.push("…".to_string());
    }
    list.join(", ")
}

pub fn review(s: &LoginsState) -> Vec<Finding> {
    let mut f = Vec::new();
    let Some(complete) = s.complete else {
        f.push(sys::info("the journal can't be read: logins need root or the adm group (run without --no-sudo)"));
        return f;
    };
    let days = format!("{}d", s.days);

    // logins, per user
    let mut users: BTreeMap<&str, (usize, BTreeSet<&str>, &str)> = BTreeMap::new();
    for l in &s.log.accepted {
        let e = users.entry(l.user.as_str()).or_insert((0, BTreeSet::new(), ""));
        e.0 += l.count;
        e.1.insert(l.from.as_str());
        if l.last.as_str() > e.2 {
            e.2 = l.last.as_str();
        }
    }
    if users.is_empty() {
        f.push(sys::info(format!("no SSH logins in the last {}", days)));
    } else {
        let list: Vec<String> = users
            .iter()
            .map(|(u, (n, from, last))| {
                let addrs = if from.len() == 1 {
                    from.iter().next().map(|a| a.to_string()).unwrap_or_default()
                } else {
                    format!("{} addresses", from.len())
                };
                format!("{} ×{} from {} (last {})", u, n, addrs, sys::short_time(last))
            })
            .collect();
        f.push(sys::info(format!("SSH logins ({}): {}", days, list.join("; "))));
    }
    let mut password: Vec<String> = s
        .log
        .accepted
        .iter()
        .filter(|l| l.method == "password" || l.method == "keyboard-interactive/pam")
        .map(|l| l.user.clone())
        .collect();
    password.sort();
    password.dedup();
    if !password.is_empty() {
        f.push(
            sys::warn(format!("password logins accepted: {} (a stolen or guessed password is enough; keys are not)", password.join(", ")))
                .with_fix(FIX_SSH),
        );
    }
    if let Some(root) = users.get("root") {
        f.push(sys::info(format!("root logged in over SSH ×{}: a personal account + sudo leaves a trail of who did what", root.0)));
    }

    // failed attempts
    let total = s.log.failed_total();
    if total == 0 && !complete {
        f.push(sys::info(format!("no failed SSH login attempts visible ({})", days)));
    } else if total == 0 {
        f.push(sys::ok(format!("no failed SSH login attempts ({})", days)));
    } else {
        let msg = format!(
            "{} failed SSH login attempts from {} addresses ({}): {}",
            thousands(total),
            thousands(s.log.failed.len()),
            days,
            top_addresses(&s.log.failed, 3)
        );
        if s.password_auth {
            f.push(sys::warn(format!("{}: password login is on, so these are guessing passwords", msg)).with_fix(FIX_SSH));
        } else {
            f.push(sys::info(format!("{}: harmless with key-only login", msg)));
        }
    }

    // sudo
    let not_allowed: Vec<String> = s
        .log
        .sudo
        .iter()
        .filter_map(|u| {
            let n: usize = u.refused.iter().filter(|(r, _)| r != "incorrect password").map(|(_, n)| n).sum();
            (n > 0).then(|| format!("{} ×{}", u.user, n))
        })
        .collect();
    if !not_allowed.is_empty() {
        f.push(sys::warn(format!("sudo refused (not allowed): {}: someone tried to get root without the right", not_allowed.join(", "))));
    }
    let bad_pw: Vec<String> = s
        .log
        .sudo
        .iter()
        .filter_map(|u| u.refused.iter().find(|(r, _)| r == "incorrect password").map(|(_, n)| format!("{} ×{}", u.user, n)))
        .collect();
    if !bad_pw.is_empty() {
        f.push(sys::info(format!("sudo wrong password: {}", bad_pw.join(", "))));
    }
    let used: Vec<String> =
        s.log.sudo.iter().filter(|u| u.commands > 0).map(|u| format!("{} ×{}", u.user, thousands(u.commands))).collect();
    if !used.is_empty() {
        f.push(sys::info(format!("sudo used ({}): {}", days, used.join(", "))));
    }

    if !s.now.is_empty() {
        f.push(sys::info(format!("logged in now: {}", s.now.join("; "))));
    }
    if !complete {
        f.push(sys::info("partial view: only root or members of adm / systemd-journal see every entry (run without --no-sudo)"));
    }
    f
}

pub fn render_show(s: &LoginsState) -> String {
    let mut lines = vec![format!("{} {}", color::bold_green("logins"), color::gray(&format!("last {} days · journal", s.days)))];
    let Some(complete) = s.complete else {
        lines.push(sys::row("journal", color::gray("unreadable (needs root or the adm group)")));
        return lines.join("\n");
    };
    if !complete {
        lines.push(sys::row("journal", color::yellow("partial view (needs root or the adm / systemd-journal group)")));
    }
    for (i, who) in s.now.iter().enumerate() {
        lines.push(sys::row(if i == 0 { "logged in now" } else { "" }, who));
    }

    lines.push(String::new());
    if s.log.accepted.is_empty() {
        lines.push(sys::row("ssh logins", color::gray("none")));
    } else {
        lines.push(format!("  {}", color::cyan("ssh logins")));
        let rows: Vec<Vec<String>> = s
            .log
            .accepted
            .iter()
            .map(|l| {
                let method = if l.method == "publickey" { l.method.clone() } else { color::yellow(&l.method) };
                vec![l.user.clone(), l.from.clone(), method, l.count.to_string(), sys::short_time(&l.last)]
            })
            .collect();
        lines.extend(sys::table(&["user", "from", "method", "count", "last"], &rows));
    }

    lines.push(String::new());
    let total = s.log.failed_total();
    if total == 0 {
        lines.push(sys::row("failed ssh", color::gray("none")));
    } else {
        lines.push(format!(
            "  {} {}",
            color::cyan("failed ssh"),
            color::gray(&format!("{} attempts from {} addresses", thousands(total), thousands(s.log.failed.len())))
        ));
        let rows: Vec<Vec<String>> = s
            .log
            .failed
            .iter()
            .take(TOP)
            .map(|x| {
                let mut tried: Vec<String> = x.users.iter().take(4).cloned().collect();
                if x.users.len() > 4 {
                    tried.push("…".into());
                }
                vec![x.address.clone(), thousands(x.attempts), tried.join(", "), sys::short_time(&x.last)]
            })
            .collect();
        lines.extend(sys::table(&["address", "attempts", "accounts tried", "last"], &rows));
        if s.log.failed.len() > TOP {
            lines.push(color::gray(&format!("  … {} more addresses", s.log.failed.len() - TOP)));
        }
    }

    lines.push(String::new());
    if s.log.sudo.is_empty() {
        lines.push(sys::row("sudo", color::gray("not used")));
    } else {
        lines.push(format!("  {}", color::cyan("sudo")));
        let rows: Vec<Vec<String>> = s
            .log
            .sudo
            .iter()
            .map(|u| {
                let refused = if u.refused.is_empty() {
                    color::gray("-")
                } else {
                    color::yellow(&u.refused.iter().map(|(r, n)| format!("{} ×{}", r, n)).collect::<Vec<_>>().join(", "))
                };
                vec![u.user.clone(), thousands(u.commands), refused, sys::short_time(&u.last)]
            })
            .collect();
        lines.extend(sys::table(&["user", "commands", "refused", "last"], &rows));
    }
    lines.join("\n")
}

/// Review entry used by `sq linux review` (all topics).
pub fn collect_review() -> Vec<Finding> {
    review(&load_state(DEFAULT_DAYS))
}

// ---------------------------------------------------------------------------------------------------------------------
// Actions
// ---------------------------------------------------------------------------------------------------------------------

pub fn run(args: &[String]) {
    match args.first().map(String::as_str) {
        None => run_action(&[], false),
        Some("-h" | "--help" | "help") => print_help(),
        Some("show") => run_action(&args[1..], false),
        Some("review") => run_action(&args[1..], true),
        Some(a) if a.starts_with("--") => run_action(args, false),
        Some(other) => sys::unknown_action(CMD, other),
    }
}

fn run_action(args: &[String], review_only: bool) {
    let opts = sys::parse_or_exit(CMD, args, &["--days"], &["--no-sudo"]);
    if opts.help {
        return print_help();
    }
    let days = match opts.value("--days").map(|v| sys::normalize_int(v, 1, 365)) {
        None => DEFAULT_DAYS,
        Some(Ok(v)) => v.parse().unwrap_or(DEFAULT_DAYS),
        Some(Err(e)) => {
            eprintln!("{} --days: {}", color::bold_red("error:"), e);
            std::process::exit(1);
        }
    };
    sys::require_linux(false);
    sys::prepare_root_reads(opts.has("--no-sudo"));
    let state = load_state(days);
    if review_only { sys::print_review("logins", &review(&state)) } else { util::print(render_show(&state)) }
}

pub fn print_help() {
    let actions = color::bold_green("actions:");
    let options = color::bold_green("options:");
    let examples = color::bold_green("examples:");
    util::print(format!(
        r#"
info : who logged in over SSH, failed SSH login attempts and sudo use, from the journal (review only)
usage: sq linux logins [show|review] [options]

{actions}
  show      (default) logged in now; SSH logins by user, address and method; failed attempts per address
            with the accounts tried; sudo commands and refusals per user
  review    summary: logins per user, password logins (warn), failed attempts (warn only when sshd accepts
            passwords), sudo refused for users without the right (warn)

{options}
  --days <1-365>   how far back to read the journal                          (default: {DEFAULT_DAYS})
  --no-sudo        never ask for the sudo password (needs the adm / systemd-journal group then)
  -h, --help       show this help message

note: a failed attempt is one connection that failed to log in (OpenSSH logs several lines for it).
      sq's own read-only root checks run as `sudo -n env SQ_READ=1 …`: they are not counted as sudo use,
      and `sudo -n` without cached credentials is not counted as refused.

{examples}
  sq linux logins
  sq linux logins --days 30
  sq linux logins review"#
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOG: &str = "\
2026-12-12T01:00:00+0000 vps sshd[10]: Invalid user admin from 198.51.100.9 port 40000
2026-12-12T01:00:01+0000 vps sshd[10]: Connection closed by invalid user admin 198.51.100.9 port 40000 [preauth]
2026-12-12T01:00:02+0000 vps sshd[11]: Connection closed by authenticating user root 198.51.100.9 port 40001 [preauth]
2026-12-12T01:00:03+0000 vps sshd[12]: error: maximum authentication attempts exceeded for root from 198.51.100.9 port 40002 ssh2 [preauth]
2026-12-12T01:00:04+0000 vps sshd[12]: Disconnecting authenticating user root 198.51.100.9 port 40002: Too many authentication failures [preauth]
2026-12-12T02:00:00+0000 vps sshd-session[13]: Failed password for invalid user ubuntu from 2001:db8::7 port 50000 ssh2
2026-12-12T02:00:01+0000 vps sshd[14]: Received disconnect from 192.0.2.1 port 1: 11: Bye Bye [preauth]
2026-12-12T03:00:00+0000 vps sshd[15]: Failed password for andy from 203.0.113.5 port 51000 ssh2
2026-12-12T03:00:05+0000 vps sshd[15]: Accepted password for andy from 203.0.113.5 port 51000 ssh2
2026-12-13T09:58:01+0000 vps sshd[16]: Accepted publickey for andy from 203.0.113.5 port 51234 ssh2: ED25519 SHA256:abc
2026-12-13T09:59:01+0000 vps sshd[17]: Accepted publickey for andy from 203.0.113.6 port 51235 ssh2: ED25519 SHA256:abc
2026-12-13T10:00:00+0000 vps sudo[20]:     andy : TTY=pts/0 ; PWD=/home/andy ; USER=root ; COMMAND=/usr/bin/apt update
2026-12-13T10:00:01+0000 vps sudo[20]: pam_unix(sudo:session): session opened for user root(uid=0) by andy(uid=1000)
2026-12-13T10:01:00+0000 vps sudo[21]:     andy : PWD=/ ; USER=root ; COMMAND=/usr/bin/true
2026-12-13T10:01:30+0000 vps sudo[25]:     andy : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/env SQ_READ=1 cat /etc/shadow
2026-12-13T10:02:00+0000 vps sudo[22]:     andy : a password is required ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/true
2026-12-13T10:03:00+0000 vps sudo[23]:      bob : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/sh
2026-12-13T10:04:00+0000 vps sudo[24]:     andy : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls
";

    #[test]
    fn test_parse_auth_log() {
        let log = parse_auth_log(LOG);
        // 3 connections from 198.51.100.9 (several lines each), 1 from 2001:db8::7; andy's typo then login is not a failure
        assert_eq!(log.failed_total(), 4);
        assert_eq!(log.failed[0].address, "198.51.100.9");
        assert_eq!(log.failed[0].attempts, 3);
        assert_eq!(log.failed[0].users, vec!["root", "admin"]);
        assert_eq!(log.failed[0].last, "2026-12-12T01:00:03+0000");
        assert_eq!((log.failed[1].address.as_str(), log.failed[1].users.clone()), ("2001:db8::7", vec!["ubuntu".to_string()]));

        assert_eq!(log.accepted.len(), 3);
        assert_eq!((log.accepted[0].from.as_str(), log.accepted[0].method.as_str()), ("203.0.113.6", "publickey"));
        assert!(log.accepted.iter().any(|l| l.method == "password" && l.user == "andy"));

        let andy = log.sudo.iter().find(|u| u.user == "andy").unwrap();
        assert_eq!(andy.commands, 2, "pam lines, `a password is required` and sq's own reads are not commands");
        assert_eq!(andy.last, "2026-12-13T10:04:00+0000");
        assert_eq!(andy.refused, vec![("incorrect password".to_string(), 1)]);
        let bob = log.sudo.iter().find(|u| u.user == "bob").unwrap();
        assert_eq!((bob.commands, bob.refused.clone()), (0, vec![("not in sudoers".to_string(), 1)]));
    }

    #[test]
    fn test_review_logins() {
        let mut s = LoginsState { days: 7, complete: Some(true), log: parse_auth_log(LOG), ..Default::default() };
        let f = review(&s);
        assert!(f.iter().any(|x| x.level == sys::Level::Info && x.message.starts_with("SSH logins (7d): andy ×3 from 2 addresses")));
        assert!(f.iter().any(|x| x.level == sys::Level::Warn && x.message.starts_with("password logins accepted: andy")));
        let failed = f.iter().find(|x| x.message.starts_with("4 failed SSH login attempts from 2 addresses")).unwrap();
        assert_eq!(failed.level, sys::Level::Info);
        assert!(failed.message.contains("198.51.100.9 ×3, 2001:db8::7 ×1") && failed.message.ends_with("harmless with key-only login"));
        assert!(f.iter().any(|x| x.level == sys::Level::Warn && x.message.starts_with("sudo refused (not allowed): bob ×1")));
        assert!(f.iter().any(|x| x.level == sys::Level::Info && x.message == "sudo wrong password: andy ×1"));

        s.password_auth = true;
        let f = review(&s);
        let failed = f.iter().find(|x| x.message.contains("failed SSH login attempts")).unwrap();
        assert_eq!((failed.level, failed.fix.as_deref()), (sys::Level::Warn, Some(FIX_SSH)));

        let quiet = LoginsState { days: 7, complete: Some(false), ..Default::default() };
        let f = review(&quiet);
        assert!(f.iter().any(|x| x.level == sys::Level::Info && x.message == "no failed SSH login attempts visible (7d)"));
        assert!(f.iter().any(|x| x.message.starts_with("partial view")));
        let full = LoginsState { complete: Some(true), ..quiet };
        assert!(review(&full).iter().any(|x| x.level == sys::Level::Ok && x.message == "no failed SSH login attempts (7d)"));
        assert_eq!(review(&LoginsState::default())[0].level, sys::Level::Info);

        let show = render_show(&s);
        assert!(show.contains("198.51.100.9") && show.contains("root, admin") && show.contains("not in sudoers ×1"));
    }

    #[test]
    fn test_parse_who_and_thousands() {
        assert_eq!(
            parse_who("andy     pts/0        2026-12-13 09:58 (203.0.113.5)\nroot     tty1         2026-12-13 08:00\n"),
            vec!["andy pts/0 from 203.0.113.5 (since 2026-12-13 09:58)", "root tty1 (since 2026-12-13 08:00)"]
        );
        assert_eq!(thousands(1234567), "1,234,567");
        assert_eq!(thousands(999), "999");
    }
}

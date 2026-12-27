/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! `sq linux logins` — who logged in, failed SSH login attempts and sudo use (review only), and the signs of somebody
//! else in it: a login after many failures from the same address, a key or an address that was not used before.
//!
//! What sshd and sudo wrote is read in `auth_log.rs`. A failed attempt is one connection that asked for an account and
//! did not get in. Where the log is shorter than the period asked for, every line says since when, never "7 days".

use super::auth_log::{self, AuthLog, Failure, Login};
use super::sys::{self, Finding};
use super::{ssh, ssh_keys, sudoers};
use crate::{color, util};
use std::collections::{BTreeMap, BTreeSet, HashMap};

const CMD: &str = "sq linux logins";
const DEFAULT_DAYS: u32 = 7;
/// Addresses listed in `show` (review lists 3).
const TOP: usize = 10;
const FIX_SSH: &str = "sq linux ssh update";
const DAY: i64 = 86_400;
/// This many failed connections from one address within a day before a login from it: that login needs a look.
const MANY_FAILURES: usize = 10;
/// What is usual for an account is only known when the log reaches back this many days before the period.
const USUAL_DAYS: i64 = 7;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LoginsState {
    pub days: u32,
    pub now: i64,
    pub log: AuthLog,
    /// Neither journalctl nor a file of rsyslog here: nothing to read, whoever asks.
    pub no_log: bool,
    pub sessions: Vec<String>,
    /// sshd lets a password alone open a session (PasswordAuthentication, or keyboard-interactive through PAM):
    /// failed attempts are then real password guessing. `None`: its settings could not all be read.
    pub password_auth: Option<bool>,
    /// sshd is told not to log logins (`LogLevel QUIET`).
    pub logins_hidden: bool,
    /// sudo is sudo-rs, which logs no refusals.
    pub sudo_rs: bool,
    /// Tailscale lets people in by itself: those logins never reach sshd.
    pub tailscale_ssh: bool,
    /// Fingerprint → comment of the keys in `authorized_keys`.
    pub key_names: BTreeMap<String, String>,
    /// The accounts of this server → their home folders. A name in the log can be anything: every program may write there.
    pub homes: BTreeMap<String, String>,
}

/// `who` → `andy pts/0 from 203.0.113.5 (since 2026-12-13 09:58)`, or `(since Dec 13 09:58)` as the C locale shows it.
pub fn parse_who(out: &str) -> Vec<String> {
    out.lines()
        .filter_map(|l| {
            let (l, from) = match l.split_once(" (") {
                Some((l, from)) => (l, format!(" from {}", from.trim_end().trim_end_matches(')'))),
                None => (l, String::new()),
            };
            let t: Vec<&str> = l.split_whitespace().collect();
            (t.len() >= 4).then(|| format!("{} {}{} (since {})", t[0], t[1], from, t[2..].join(" ")))
        })
        .collect()
}

/// The comments of the keys that may open these accounts, by fingerprint.
fn key_names(accounts: &[sys::PasswdEntry], ssh: &ssh::SshState) -> BTreeMap<String, String> {
    let files = ssh_keys::read_key_files(accounts, &ssh.value("authorizedkeysfile"));
    let keys = files.iter().flatten().flatten().flat_map(|f| f.content.lines()).filter_map(ssh_keys::parse_key_line);
    let named = keys.filter(|k| !k.comment.is_empty());
    named.filter_map(|k| Some((ssh_keys::fingerprint(&k.key?), k.comment.chars().take(30).collect()))).collect()
}

pub fn load_state(days: u32) -> LoginsState {
    let has_file = |f: &str| std::path::Path::new(f).exists();
    let mut s = LoginsState {
        days,
        now: sys::epoch_now() as i64,
        no_log: !sys::command_exists("journalctl") && !has_file("/var/log/auth.log") && !has_file("/var/log/secure"),
        ..Default::default()
    };
    if s.no_log {
        return s;
    }
    s.log = auth_log::read(days);
    s.sessions = parse_who(&util::exec("who 2>/dev/null", false, false).1);
    s.sudo_rs = sudoers::is_sudo_rs();
    let mut accounts = sys::read_all_passwd();
    s.homes = accounts.iter().map(|a| (a.name.clone(), a.home.clone())).collect();
    s.tailscale_ssh =
        sys::command_exists("tailscale") && util::exec("tailscale debug prefs 2>/dev/null", false, false).1.contains("\"RunSSH\": true");
    if has_file("/etc/ssh/sshd_config") {
        let ssh = ssh::load_config();
        s.password_auth = (!ssh.unsure()).then(|| ssh.installed && ssh.password_logins());
        s.logins_hidden = ssh.installed && !ssh.logins_logged();
        let users: BTreeSet<&str> = s.log.logins.iter().filter(|l| !l.key.is_empty()).map(|l| l.user.as_str()).collect();
        accounts.retain(|a| users.contains(a.name.as_str()));
        if !accounts.is_empty() {
            s.key_names = key_names(&accounts, &ssh);
        }
    }
    s
}

impl LoginsState {
    /// Since when the log says anything, when that is later than the period asked for (an hour of slack).
    fn gap(&self) -> Option<auth_log::Stamp> {
        self.log.start.filter(|s| s.at > self.now - i64::from(self.days) * DAY + 3_600)
    }

    /// The time these numbers are about: `7d`, or `since 2026-12-11 08:30` when the log does not go back that far.
    fn period(&self) -> String {
        self.gap().map_or_else(|| format!("{}d", self.days), |s| format!("since {}", s.short()))
    }

    /// The same for sudo, whose lines can be gone sooner.
    fn sudo_gap(&self) -> Option<auth_log::Stamp> {
        self.log.sudo_start.filter(|s| s.at > self.now - i64::from(self.days) * DAY + 3_600)
    }

    /// `ED25519 SHA256:AbCdEfGh… (andy@laptop)`
    fn key_label(&self, l: &Login) -> String {
        let name = self.key_names.get(&l.key).map(|n| format!(" ({})", n)).unwrap_or_default();
        format!("{} {}{}", l.key_type, l.key, name)
    }

    fn knows_usual(&self) -> bool {
        self.log.known_days >= USUAL_DAYS
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Signs of somebody else
// ---------------------------------------------------------------------------------------------------------------------

/// A login from an address that failed many times in the day before it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AfterFailures<'a> {
    login: &'a Login,
    failures: usize,
    accounts: usize,
}

/// The worst such login per account and address.
fn after_failures(log: &AuthLog) -> Vec<AfterFailures<'_>> {
    let mut by_addr: HashMap<&str, Vec<&Failure>> = HashMap::new();
    for f in &log.failed {
        by_addr.entry(&f.from).or_default().push(f);
    }
    let mut worst: BTreeMap<(&str, &str), AfterFailures> = BTreeMap::new();
    // behind a tunnel (cloudflared, a reverse proxy) everybody comes from the loopback address
    for login in log.logins.iter().filter(|l| !auth_log::is_loopback(&l.from)) {
        let Some(list) = by_addr.get(login.from.as_str()) else { continue };
        let until = list.partition_point(|f| f.time.at <= login.time.at);
        let since = list.partition_point(|f| f.time.at < login.time.at - DAY);
        let failures = until.saturating_sub(since);
        let known = worst.get(&(login.user.as_str(), login.from.as_str()));
        if failures < MANY_FAILURES || known.is_some_and(|k| (k.login.password_only(), k.failures) >= (login.password_only(), failures)) {
            continue;
        }
        let accounts = list[since..until].iter().map(|f| f.user.as_str()).collect::<BTreeSet<_>>().len();
        worst.insert((&login.user, &login.from), AfterFailures { login, failures, accounts });
    }
    worst.into_values().collect()
}

/// What an account did in the time before the period.
#[derive(Debug, Default)]
struct Usual<'a> {
    logins: usize,
    keys: BTreeSet<&'a str>,
    addresses: BTreeSet<&'a str>,
}

fn usual(log: &AuthLog) -> BTreeMap<&str, Usual<'_>> {
    let mut users: BTreeMap<&str, Usual> = BTreeMap::new();
    for l in &log.before {
        let u = users.entry(&l.user).or_default();
        u.logins += 1;
        u.addresses.insert(&l.from);
        if !l.key.is_empty() {
            u.keys.insert(&l.key);
        }
    }
    users
}

/// The first login with each key an account did not use before; `true` when that stands out. An account that comes with
/// another key every time (the web console of a cloud provider) says nothing by a new one.
fn new_keys<'a>(log: &'a AuthLog, usual: &BTreeMap<&str, Usual>) -> Vec<(&'a Login, bool)> {
    let mut seen: BTreeSet<(&str, &str)> = BTreeSet::new();
    let mut out = Vec::new();
    for l in log.logins.iter().filter(|l| !l.key.is_empty()) {
        let Some(u) = usual.get(l.user.as_str()) else { continue };
        if !u.keys.contains(l.key.as_str()) && seen.insert((&l.user, &l.key)) {
            out.push((l, u.logins >= 3 && u.logins >= 2 * u.keys.len()));
        }
    }
    out
}

/// The first login from each address an account did not come from before.
fn new_addresses<'a>(log: &'a AuthLog, usual: &BTreeMap<&str, Usual>) -> Vec<&'a Login> {
    let mut seen: BTreeSet<(&str, &str)> = BTreeSet::new();
    let known = |l: &Login| usual.get(l.user.as_str()).is_some_and(|u| u.addresses.contains(l.from.as_str()));
    log.logins.iter().filter(|l| !known(l) && seen.insert((&l.user, &l.from))).collect()
}

// ---------------------------------------------------------------------------------------------------------------------
// Rendering & review (pure)
// ---------------------------------------------------------------------------------------------------------------------

/// `1,204 failed SSH login attempts from 1 address`
fn attempts_from(what: &str, attempts: usize, addresses: usize) -> String {
    let (s, es) = (if attempts == 1 { "" } else { "s" }, if addresses == 1 { "" } else { "es" });
    format!("{} {}{} from {} address{}", thousands(attempts), what, s, thousands(addresses), es)
}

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

/// Failed SSH connections from one address.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FailedFrom<'a> {
    address: &'a str,
    attempts: usize,
    /// Account names tried, most frequent first.
    users: Vec<&'a str>,
    last: auth_log::Stamp,
}

/// Most attempts first.
fn failed_by_address(failed: &[Failure]) -> Vec<FailedFrom<'_>> {
    let mut by_addr: HashMap<&str, (usize, BTreeMap<&str, usize>, auth_log::Stamp)> = HashMap::new();
    for f in failed {
        let e = by_addr.entry(&f.from).or_default();
        e.0 += 1;
        if !f.user.is_empty() {
            *e.1.entry(&f.user).or_insert(0) += 1;
        }
        e.2 = e.2.max(f.time);
    }
    let mut list: Vec<FailedFrom> = by_addr
        .into_iter()
        .map(|(address, (attempts, users, last))| {
            let mut users: Vec<(&str, usize)> = users.into_iter().collect();
            users.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
            FailedFrom { address, attempts, users: users.into_iter().map(|(u, _)| u).collect(), last }
        })
        .collect();
    list.sort_by(|a, b| b.attempts.cmp(&a.attempts).then_with(|| b.last.cmp(&a.last)).then_with(|| a.address.cmp(b.address)));
    list
}

fn top_addresses(failed: &[FailedFrom], n: usize) -> String {
    let mut list: Vec<String> = failed.iter().take(n).map(|f| format!("{} ×{}", f.address, thousands(f.attempts))).collect();
    if failed.len() > n {
        list.push("…".to_string());
    }
    list.join(", ")
}

/// Why there is nothing to say; `None` when the log could be read.
fn unread(s: &LoginsState) -> Option<&'static str> {
    if s.no_log {
        Some("no log to read: this host has neither systemd's journal nor /var/log/auth.log")
    } else if s.log.start.is_some() {
        None
    } else if s.log.cut {
        Some(TOO_LARGE)
    } else if s.log.complete {
        Some("the log is empty: journald keeps nothing here, and there is no /var/log/auth.log")
    } else {
        Some("the log can't be read: logins need root or the adm group (run without --no-sudo)")
    }
}

const TOO_LARGE: &str =
    "the log is too large to read in time: logins and failed attempts are missing here (its size limit: sq linux journal)";

pub fn review(s: &LoginsState) -> Vec<Finding> {
    if let Some(why) = unread(s) {
        return vec![sys::unchecked(why)];
    }
    let mut f = Vec::new();
    let period = s.period();
    review_logins(s, &period, &mut f);
    review_failures(s, &period, &mut f);
    review_sudo(s, &mut f);
    if !s.sessions.is_empty() {
        f.push(sys::info(format!("logged in now: {}", s.sessions.join("; "))));
    }
    if s.tailscale_ssh {
        f.push(sys::info(
            "Tailscale SSH is on: logins through it don't go through sshd and are not in this list (journalctl -u tailscaled)",
        ));
    }
    if let Some(from) = s.gap() {
        f.push(sys::info(format!(
            "the log starts {}: nothing is known about the time before (its size limit: sq linux journal)",
            from.short()
        )));
    }
    if s.log.cut {
        f.push(sys::unchecked(TOO_LARGE));
    }
    if !s.log.complete {
        f.push(sys::unchecked("partial view: only root or members of adm / systemd-journal see every entry (run without --no-sudo)"));
    }
    f
}

fn review_logins(s: &LoginsState, period: &str, f: &mut Vec<Finding>) {
    let mut users: BTreeMap<&str, Vec<&Login>> = BTreeMap::new();
    for l in &s.log.logins {
        users.entry(&l.user).or_default().push(l);
    }
    if s.logins_hidden {
        let message = "sshd writes no logins to the log (LogLevel): nobody can tell later who was here";
        f.push(sys::warn("not-logged", message).with_details(vec![format!(
            "remove the LogLevel line from /etc/ssh/sshd_config or its .d files (INFO is the default), then: {}",
            sys::sudo("systemctl reload ssh")
        )]));
    }
    if !users.is_empty() {
        let list: Vec<String> = users
            .iter()
            .map(|(user, logins)| {
                let from: BTreeSet<&str> = logins.iter().map(|l| l.from.as_str()).collect();
                let from = if from.len() == 1 { logins[0].from.clone() } else { format!("{} addresses", from.len()) };
                let last = logins.iter().map(|l| l.time).max().unwrap_or_default();
                format!("{} ×{} from {} (last {})", user, thousands(logins.len()), from, last.short())
            })
            .collect();
        f.push(sys::info(format!("SSH logins ({}): {}", period, list.join("; "))));
    } else if !s.logins_hidden {
        f.push(sys::info(format!("no SSH logins ({})", period)));
    }

    for a in after_failures(&s.log) {
        let l = a.login;
        let failed = format!("{} failed attempts from there in the day before", thousands(a.failures));
        let when = l.time.short();
        if l.password_only() {
            let msg = format!(
                "{} logged in with a password from {} ({}) after {}: this is how a guessed password looks",
                l.user, l.from, when, failed
            );
            let mut x = sys::fail(format!("login-after-failures:{}@{}", l.user, l.from), msg).with_details(vec![
                "if this was not you, somebody else is in: take the server off the network, then look at what the account did".into(),
                match s.homes.get(&l.user) {
                    Some(home) => format!(
                        "({}, its crontab, and .bash_history and .ssh/authorized_keys in {})",
                        sys::sudo(&format!("journalctl _UID=$(id -u {})", util::shell_word(&l.user))),
                        home
                    ),
                    None => "(there is no account of that name now: it was removed, or something else wrote that line)".into(),
                },
            ]);
            if s.password_auth == Some(true) {
                x = x.with_fix(FIX_SSH);
            }
            f.push(x);
        } else if a.accounts >= 3 {
            f.push(sys::warn(
                format!("login-after-failures:{}@{}", l.user, l.from),
                format!(
                    "{} logged in with a key from {} ({}) after {} for {} accounts: make sure this was you",
                    l.user, l.from, when, failed, a.accounts
                ),
            ));
        } else {
            f.push(sys::info(format!("{} logged in with a key from {} ({}) after {}", l.user, l.from, when, failed)));
        }
    }

    for (user, logins) in &users {
        let by_password: Vec<&&Login> = logins.iter().filter(|l| l.password_only()).collect();
        let Some(last) = by_password.iter().map(|l| l.time).max() else { continue };
        let msg = format!("{} logged in with only a password ×{} (last {})", user, thousands(by_password.len()), last.short());
        f.push(match s.password_auth {
            Some(true) => {
                sys::warn(format!("password-login:{}", user), format!("{}: a guessed or stolen one is enough", msg)).with_fix(FIX_SSH)
            }
            Some(false) => sys::info(format!("{}; password logins are off now", msg)),
            None => sys::info(msg),
        });
    }

    if s.knows_usual() {
        let usual = usual(&s.log);
        let before = s.log.known_days;
        for (l, stands_out) in new_keys(&s.log, &usual) {
            let msg = format!(
                "{} logged in with a key it did not use in the {} days before: {}, first {} from {}",
                l.user,
                before,
                s.key_label(l),
                l.time.short(),
                l.from
            );
            f.push(if stands_out {
                let finding = sys::warn(format!("new-key:{}:{}", l.user, l.key), format!("{}: make sure it is yours", msg));
                match s.homes.get(&l.user) {
                    Some(home) => finding.with_details(vec![format!(
                        "the keys that open this account: {}",
                        sys::sudo(&format!("ssh-keygen -lf {}", util::shell_word(&format!("{}/.ssh/authorized_keys", home))))
                    )]),
                    None => finding,
                }
            } else {
                sys::info(msg)
            });
        }
        let new = new_addresses(&s.log, &usual);
        if !new.is_empty() {
            let mut list: Vec<String> = new.iter().take(4).map(|l| format!("{} ({}, {})", l.from, l.user, l.time.short())).collect();
            if new.len() > 4 {
                list.push(format!("… {} more", new.len() - 4));
            }
            f.push(sys::info(format!("first login from there in {} days: {}", before, list.join(", "))));
        }
    }
    if let Some(root) = users.get("root") {
        f.push(sys::info(format!("root logged in over SSH ×{}: a personal account + sudo leaves a trail of who did what", root.len())));
    }
}

fn review_failures(s: &LoginsState, period: &str, f: &mut Vec<Finding>) {
    if s.logins_hidden {
        return;
    }
    let failed = failed_by_address(&s.log.failed);
    if failed.is_empty() {
        let msg = format!("no failed SSH login attempts ({})", period);
        // only a log that covers the whole period, read in full, shows that there were none
        f.push(if s.log.complete && !s.log.cut && s.gap().is_none() { sys::ok(msg) } else { sys::info(msg) });
        return;
    }
    let msg = format!(
        "{} ({}): {}",
        attempts_from("failed SSH login attempt", s.log.failed.len(), failed.len()),
        period,
        top_addresses(&failed, 3)
    );
    f.push(match s.password_auth {
        Some(true) => sys::warn("guessing", format!("{}: password login is on, so these are guessing passwords", msg)).with_fix(FIX_SSH),
        Some(false) => sys::info(format!("{}: harmless with key-only login", msg)),
        None => sys::unchecked(format!("{}: whether sshd accepts passwords could not be read (run without --no-sudo)", msg)),
    });
}

fn review_sudo(s: &LoginsState, f: &mut Vec<Finding>) {
    let period = s.sudo_gap().map_or_else(|| format!("{}d", s.days), |s| format!("since {}", s.short()));
    for u in &s.log.sudo {
        let refused: Vec<String> =
            u.refused.iter().filter(|(r, _)| r != auth_log::WRONG_PASSWORD).map(|(r, n)| format!("{} ×{}", r, n)).collect();
        if !refused.is_empty() {
            let msg = format!(
                "sudo refused {} ({}): somebody tried to get root with an account that has no right to",
                u.user,
                refused.join(", ")
            );
            f.push(sys::warn(format!("sudo-refused:{}", u.user), msg));
        }
    }
    let wrong =
        |u: &auth_log::SudoUse| u.refused.iter().find(|(r, _)| r == auth_log::WRONG_PASSWORD).map(|(_, n)| format!("{} ×{}", u.user, n));
    let wrong: Vec<String> = s.log.sudo.iter().filter_map(wrong).collect();
    if !wrong.is_empty() {
        f.push(sys::info(format!("sudo wrong password: {}", wrong.join(", "))));
    }
    let used: Vec<String> = s
        .log
        .sudo
        .iter()
        .filter(|u| u.commands + u.own > 0)
        .map(|u| {
            let own = if u.own > 0 { format!(" (+ {} checks of sq)", thousands(u.own)) } else { String::new() };
            format!("{} ×{}{}", u.user, thousands(u.commands), own)
        })
        .collect();
    if !used.is_empty() {
        f.push(sys::info(format!("sudo used ({}): {}", period, used.join(", "))));
    }
    if s.sudo_rs {
        f.push(sys::info("sudo here is sudo-rs: it logs no refusals, so tries of accounts without the right are not in this list"));
    }
}

/// `yes, 12, …` of the tables: the accounts tried, the most frequent first.
fn tried_accounts(users: &[&str]) -> String {
    let mut tried: Vec<&str> = users.iter().take(4).copied().collect();
    if users.len() > 4 {
        tried.push("…");
    }
    tried.join(", ")
}

fn login_table(s: &LoginsState) -> Vec<String> {
    let usual = usual(&s.log);
    let new_key: BTreeSet<(&str, &str)> = new_keys(&s.log, &usual).iter().map(|(l, _)| (l.user.as_str(), l.key.as_str())).collect();
    let new_from: BTreeSet<(&str, &str)> = new_addresses(&s.log, &usual).iter().map(|l| (l.user.as_str(), l.from.as_str())).collect();
    let mark = |new: bool| if new && s.knows_usual() { color::yellow(" new") } else { String::new() };
    let mut groups: BTreeMap<(&str, &str, &str, &str), (usize, &Login)> = BTreeMap::new();
    for l in &s.log.logins {
        let e = groups.entry((&l.user, &l.from, &l.method, &l.key)).or_insert((0, l));
        *e = (e.0 + 1, if l.time >= e.1.time { l } else { e.1 });
    }
    let mut groups: Vec<(usize, &Login)> = groups.into_values().collect();
    groups.sort_by_key(|(_, l)| std::cmp::Reverse(l.time));
    let rows: Vec<Vec<String>> = groups
        .iter()
        .map(|(count, l)| {
            let method = if l.password_only() { color::yellow(&l.method) } else { l.method.clone() };
            let key = match s.key_names.get(&l.key) {
                Some(name) => name.clone(),
                None if l.key.is_empty() => color::gray("-"),
                None => l.key.chars().take(15).chain(['…']).collect(),
            };
            vec![
                l.user.clone(),
                format!("{}{}", l.from, mark(new_from.contains(&(l.user.as_str(), l.from.as_str())))),
                method,
                format!("{}{}", key, mark(new_key.contains(&(l.user.as_str(), l.key.as_str())))),
                thousands(*count),
                l.time.short(),
            ]
        })
        .collect();
    sys::table(&["user", "from", "method", "key", "count", "last"], &rows)
}

pub fn render_show(s: &LoginsState) -> String {
    let sources = if s.log.sources.is_empty() { String::new() } else { format!(" · {}", s.log.sources.join(" and ")) };
    let mut lines = vec![format!("{} {}", color::bold_green("logins"), color::gray(&format!("last {} days{}", s.days, sources)))];
    if let Some(why) = unread(s) {
        lines.push(sys::row("log", color::yellow(why)));
        return lines.join("\n");
    }
    if s.log.cut {
        lines.push(sys::row("log", color::yellow(TOO_LARGE)));
    }
    if !s.log.complete {
        lines.push(sys::row("log", color::yellow("partial view (needs root or the adm / systemd-journal group)")));
    }
    if let Some(from) = s.gap() {
        lines.push(sys::row("log", color::yellow(&format!("starts {}: shorter than the {} days asked for", from.short(), s.days))));
    }
    if s.logins_hidden {
        lines.push(sys::row("log", color::yellow("sshd is told not to log logins (LogLevel)")));
    }
    if s.tailscale_ssh {
        lines.push(sys::row("tailscale ssh", color::yellow("on: its logins are not in this list (journalctl -u tailscaled)")));
    }
    for (i, who) in s.sessions.iter().enumerate() {
        lines.push(sys::row(if i == 0 { "logged in now" } else { "" }, who));
    }

    lines.push(String::new());
    if s.log.logins.is_empty() {
        lines.push(sys::row("ssh logins", color::gray("none")));
    } else {
        lines.push(format!("  {}", color::cyan("ssh logins")));
        lines.extend(login_table(s));
    }

    lines.push(String::new());
    let failed = failed_by_address(&s.log.failed);
    if failed.is_empty() {
        lines.push(sys::row("failed ssh", color::gray("none")));
    } else {
        lines.push(format!("  {} {}", color::cyan("failed ssh"), color::gray(&attempts_from("attempt", s.log.failed.len(), failed.len()))));
        let rows: Vec<Vec<String>> = failed
            .iter()
            .take(TOP)
            .map(|x| vec![x.address.to_string(), thousands(x.attempts), tried_accounts(&x.users), x.last.short()])
            .collect();
        lines.extend(sys::table(&["address", "attempts", "accounts tried", "last"], &rows));
        if failed.len() > TOP {
            lines.push(color::gray(&format!("  … {} more addresses", failed.len() - TOP)));
        }
    }

    lines.push(String::new());
    if s.log.sudo.is_empty() {
        lines.push(sys::row("sudo", color::gray("not used")));
    } else {
        let since = s.sudo_gap().map(|s| color::gray(&format!(" since {}", s.short()))).unwrap_or_default();
        lines.push(format!("  {}{}", color::cyan("sudo"), since));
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
                let last = if u.last == Default::default() { color::gray("-") } else { u.last.short() };
                vec![u.user.clone(), thousands(u.commands), thousands(u.own), refused, last]
            })
            .collect();
        lines.extend(sys::table(&["user", "commands", "checks of sq", "refused", "last"], &rows));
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
    let opts = sys::parse_or_exit(CMD, args, &["--days"], if review_only { sys::REVIEW_FLAGS } else { &["--no-sudo"] });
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
    if review_only { sys::finish_topic_review("logins", review(&state), &opts) } else { util::print(render_show(&state)) }
}

pub fn print_help() {
    let actions = color::bold_green("actions:");
    let options = color::bold_green("options:");
    let examples = color::bold_green("examples:");
    util::print(format!(
        r#"
info : who logged in over SSH, failed SSH login attempts and sudo use, from the log (review only)
usage: sq linux logins [show|review] [options]

{actions}
  show      (default) logged in now; SSH logins by user, address, method and key; failed attempts per address
            with the accounts tried; sudo commands and refusals per user
  review    summary, and the signs of somebody else:
              ✗ a login with a password after {MANY_FAILURES}+ failed attempts from the same address within a day
              ⚠ the same with a key after tries for 3+ accounts; a key the account did not use before; logins
                with only a password and password guessing (while sshd accepts passwords); sudo refused for
                accounts without the right; sshd told not to log logins
              · addresses an account did not come from before

{options}
  --days <1-365>   how far back to look                                       (default: {DEFAULT_DAYS})
  --no-sudo        never ask for the sudo password (needs the adm / systemd-journal group then)
  -h, --help       show this help message

note: the log is systemd's journal, and /var/log/auth.log* (or secure*) for the time before the journal starts.
      Where both are shorter than the period asked for, every line says since when.
      "Did not use before" compares with the 30 days before the period, and needs at least {USUAL_DAYS} of them in the log.
      A failed attempt is one connection that failed to log in (OpenSSH logs several lines for it).
      sq's own read-only root checks run as `sudo -n env SQ_READ=1 …`: they are counted apart.

{examples}
  sq linux logins
  sq linux logins --days 30
  sq linux logins review"#
    ));
}

#[cfg(test)]
mod tests {
    use super::auth_log::Stamp;
    use super::*;

    const NOW: i64 = 1_786_622_400; // 2026-08-13 12:00 UTC

    fn stamp(hours_ago: i64) -> Stamp {
        auth_log::stamp_for_tests(NOW - hours_ago * 3_600)
    }

    fn login(user: &str, from: &str, method: &str, key: &str, hours_ago: i64) -> Login {
        let key_type = if key.is_empty() { "" } else { "ED25519" };
        let text = |t: &str| t.to_string();
        Login { user: text(user), from: text(from), method: text(method), key_type: text(key_type), key: text(key), time: stamp(hours_ago) }
    }

    fn failures(from: &str, users: &[&str], hours_ago: i64) -> Vec<Failure> {
        users.iter().map(|u| Failure { from: from.to_string(), user: u.to_string(), time: stamp(hours_ago) }).collect()
    }

    /// A log that reaches back 40 days, with these logins, oldest first.
    fn state(logins: Vec<Login>, before: Vec<Login>, failed: Vec<Failure>) -> LoginsState {
        let log = AuthLog {
            complete: true,
            sources: vec!["journal".into()],
            start: Some(stamp(40 * 24)),
            sudo_start: Some(stamp(40 * 24)),
            logins,
            before,
            known_days: 30,
            cut: false,
            failed,
            sudo: Vec::new(),
        };
        let homes = [("andy".to_string(), "/home/andy".to_string())].into();
        LoginsState { days: 7, now: NOW, log, homes, password_auth: Some(false), ..Default::default() }
    }

    fn find<'a>(f: &'a [Finding], text: &str) -> &'a Finding {
        f.iter().find(|x| x.message.contains(text)).unwrap_or_else(|| panic!("{:?} not in {:#?}", text, f))
    }

    #[test]
    fn test_summary_and_password_logins() {
        let logins = vec![
            login("andy", "203.0.113.5", "password", "", 50),
            login("andy", "203.0.113.5", "publickey", "SHA256:abc", 20),
            login("andy", "203.0.113.6", "publickey", "SHA256:abc", 10),
            login("root", "203.0.113.6", "publickey", "SHA256:abc", 5),
        ];
        let failed = [failures("198.51.100.9", &["root", "root", "admin"], 30), failures("2001:db8::7", &["ubuntu"], 29)].concat();
        let mut s = state(logins.clone(), logins, failed);
        let f = review(&s);
        assert_eq!(
            f[0].message,
            "SSH logins (7d): andy ×3 from 2 addresses (last 2026-08-13 02:00); root ×1 from 203.0.113.6 (last 2026-08-13 07:00)"
        );
        // passwords are off now: what happened is only told
        let pw = find(&f, "with only a password");
        assert_eq!((pw.level, pw.message.ends_with("password logins are off now")), (sys::Level::Info, true));
        let failed = find(&f, "4 failed SSH login attempts from 2 addresses (7d): 198.51.100.9 ×3, 2001:db8::7 ×1");
        assert!(failed.level == sys::Level::Info && failed.message.ends_with("harmless with key-only login"));
        assert!(f.iter().all(|x| x.level < sys::Level::Warn), "{:#?}", f);
        find(&f, "root logged in over SSH ×1");

        // a file of sshd that only root can read may say anything
        s.password_auth = None;
        let f = review(&s);
        assert!(find(&f, "with only a password").message.ends_with("(last 2026-08-11 10:00)"));
        let failed = find(&f, "failed SSH login attempts");
        assert!(failed.unchecked && failed.fix.is_none() && failed.message.contains("could not be read"), "{:?}", failed);

        s.password_auth = Some(true);
        let f = review(&s);
        let pw = find(&f, "andy logged in with only a password ×1 (last 2026-08-11 10:00)");
        assert_eq!(
            (pw.id("logins").as_str(), pw.level, pw.fix.as_deref()),
            ("logins:password-login:andy", sys::Level::Warn, Some(FIX_SSH))
        );
        let failed = find(&f, "failed SSH login attempts");
        assert_eq!(
            (failed.id("logins").as_str(), failed.level, failed.fix.as_deref()),
            ("logins:guessing", sys::Level::Warn, Some(FIX_SSH))
        );

        let show = render_show(&s);
        assert!(show.contains("198.51.100.9") && show.contains("root, admin") && show.contains("SHA256:abc"), "{}", show);
        assert!(!show.contains(" new"), "nothing here is new:\n{}", show);
    }

    #[test]
    fn test_login_after_many_failures() {
        let names = ["root", "admin", "ubuntu", "test", "oracle", "git", "andy", "andy", "andy", "andy"];
        let levels = |s: &LoginsState| -> Vec<(sys::Level, String)> {
            review(s).iter().filter(|x| x.message.contains("failed attempts from there")).map(|x| (x.level, x.id("logins"))).collect()
        };
        // a password, guessed
        let mut s = state(vec![login("andy", "198.51.100.9", "password", "", 5)], vec![], failures("198.51.100.9", &names, 6));
        assert_eq!(levels(&s), [(sys::Level::Fail, "logins:login-after-failures:andy@198.51.100.9".to_string())]);
        let f = review(&s);
        let x = find(&f, "this is how a guessed password looks");
        assert!(
            x.message.starts_with("andy logged in with a password from 198.51.100.9 (2026-08-13 07:00) after 10 failed attempts"),
            "{}",
            x.message
        );
        assert_eq!((x.fix.as_deref(), x.details.len()), (None, 2), "password logins are off by now");
        assert!(x.details[1].contains(&sys::sudo("journalctl _UID=$(id -u andy)")), "{:?}", x.details);
        // a name that is no account here (anything can write to the log) is never part of a command
        let mut odd = s.clone();
        odd.log.logins[0].user = "$(reboot)".into();
        let f = review(&odd);
        let x = find(&f, "this is how a guessed password looks");
        assert!(x.details.iter().all(|d| !d.contains("reboot") && !d.contains("journalctl")), "{:?}", x.details);
        assert!(!x.id("logins").contains(['$', '(']), "{}", x.id("logins"));
        // a key after tries for many accounts, and after tries for the same account (a broken backup job at home)
        s.log.logins[0] = login("andy", "198.51.100.9", "publickey", "SHA256:abc", 5);
        assert_eq!(levels(&s), [(sys::Level::Warn, "logins:login-after-failures:andy@198.51.100.9".to_string())]);
        s.log.failed = failures("198.51.100.9", &["andy"; 14], 6);
        assert_eq!(levels(&s), [(sys::Level::Info, String::new())]);
        // the worst one counts, whichever came first
        s.log.logins.insert(0, login("andy", "198.51.100.9", "password", "", 5));
        assert_eq!(levels(&s)[0].0, sys::Level::Fail);

        // too few, too long ago, after the login, from elsewhere, or everybody comes through a tunnel
        let quiet =
            |from: &str, failed: Vec<Failure>| levels(&state(vec![login("andy", from, "password", "", 5)], vec![], failed)).is_empty();
        assert!(quiet("198.51.100.9", failures("198.51.100.9", &names[1..], 6)));
        assert!(quiet("198.51.100.9", failures("198.51.100.9", &names, 5 + 25)));
        assert!(quiet("198.51.100.9", failures("198.51.100.9", &names, 4)));
        assert!(quiet("198.51.100.9", failures("198.51.100.8", &names, 6)));
        assert!(quiet("127.0.0.1", failures("127.0.0.1", &names, 6)));
    }

    #[test]
    fn test_new_keys_and_addresses() {
        let usual: Vec<Login> = (0..5).map(|i| login("andy", "203.0.113.5", "publickey", "SHA256:abc", 200 + i * 24)).collect();
        let now = vec![
            login("andy", "203.0.113.5", "publickey", "SHA256:abc", 30),
            login("andy", "192.0.2.44", "publickey", "SHA256:new", 20),
            login("andy", "192.0.2.44", "publickey", "SHA256:new", 10),
        ];
        let mut s = state(now, usual.clone(), vec![]);
        s.key_names.insert("SHA256:new".into(), "andy@laptop".into());
        let f = review(&s);
        let key = find(&f, "andy logged in with a key it did not use in the 30 days before");
        assert_eq!((key.level, key.id("logins").as_str()), (sys::Level::Warn, "logins:new-key:andy:SHA256:new"));
        assert!(key.details[0].ends_with(&sys::sudo("ssh-keygen -lf /home/andy/.ssh/authorized_keys")), "{:?}", key.details);
        assert!(key.message.contains("ED25519 SHA256:new (andy@laptop), first 2026-08-12 16:00 from 192.0.2.44"), "{}", key.message);
        let from = find(&f, "first login from there in 30 days: 192.0.2.44 (andy, 2026-08-12 16:00)");
        assert_eq!(from.level, sys::Level::Info);
        let show = render_show(&s);
        assert_eq!(show.matches(" new").count(), 2, "the address and the key:\n{}", show);
        assert!(show.contains("andy@laptop"));

        // the web console of a cloud provider brings another key every time
        s.log.before = (0..5).map(|i| login("andy", "203.0.113.5", "publickey", &format!("SHA256:{}", i), 200 + i * 24)).collect();
        assert_eq!(find(&review(&s), "a key it did not use").level, sys::Level::Info);
        // an account that never logged in before: nothing to compare with, only the address is told
        s.log.before.clear();
        let f = review(&s);
        assert!(f.iter().all(|x| !x.message.contains("a key it did not use")));
        find(&f, "first login from there in 30 days: 203.0.113.5 (andy, 2026-08-12 06:00), 192.0.2.44 (andy, 2026-08-12 16:00)");
        // the log does not reach back far enough to know what is usual
        s.log.before = usual;
        s.log.known_days = 6;
        let f = review(&s);
        assert!(f.iter().all(|x| !x.message.contains("days before") && !x.message.contains("first login")), "{:#?}", f);
        assert!(!render_show(&s).contains(" new"));
    }

    #[test]
    fn test_says_what_the_log_covers() {
        let mut s = state(vec![], vec![], vec![]);
        assert_eq!(find(&review(&s), "no failed SSH login attempts (7d)").level, sys::Level::Ok);
        find(&review(&s), "no SSH logins (7d)");
        // the log of a busy server holds two days: no ✓ for a week nobody knows anything about
        s.log.start = Some(stamp(50));
        let f = review(&s);
        assert_eq!(find(&f, "no failed SSH login attempts (since 2026-08-11 10:00)").level, sys::Level::Info);
        assert!(find(&f, "the log starts 2026-08-11 10:00").level == sys::Level::Info && f.iter().all(|x| x.level != sys::Level::Ok));
        assert!(render_show(&s).contains("starts 2026-08-11 10:00: shorter than the 7 days asked for"));
        // not everything can be seen
        s = LoginsState { log: AuthLog { complete: false, ..state(vec![], vec![], vec![]).log }, ..s };
        let f = review(&s);
        assert_eq!(find(&f, "no failed SSH login attempts (7d)").level, sys::Level::Info);
        assert!(find(&f, "partial view").unchecked);

        // nothing read: no log at all, an empty one, or no right to
        let none = LoginsState { days: 7, now: NOW, ..Default::default() };
        for (state, why) in [
            (LoginsState { no_log: true, ..none.clone() }, "no log to read"),
            (LoginsState { log: AuthLog { complete: true, ..Default::default() }, ..none.clone() }, "the log is empty"),
            (none, "the log can't be read: logins need root"),
        ] {
            let f = review(&state);
            assert!(f.len() == 1 && f[0].unchecked && f[0].message.starts_with(why), "{:#?}", f);
            assert!(render_show(&state).contains(why));
        }
    }

    #[test]
    fn test_logs_that_miss_something() {
        let mut s = state(vec![], vec![], vec![]);
        s.logins_hidden = true;
        s.tailscale_ssh = true;
        s.sudo_rs = true;
        let f = review(&s);
        assert_eq!(find(&f, "sshd writes no logins to the log").id("logins"), "logins:not-logged");
        assert!(f.iter().all(|x| !x.message.starts_with("no ")), "silence of the log proves nothing: {:#?}", f);
        find(&f, "Tailscale SSH is on");
        find(&f, "sudo-rs: it logs no refusals");
        // reading was stopped before a failure came through: that is not "none"
        let mut s = state(vec![], vec![], vec![]);
        assert_eq!(find(&review(&s), "no failed SSH login attempts").level, sys::Level::Ok);
        s.log.cut = true;
        let f = review(&s);
        assert_eq!(find(&f, "no failed SSH login attempts").level, sys::Level::Info);
        assert!(find(&f, "the log is too large to read in time").unchecked);
        // so much that nothing of it arrived
        s.log.start = None;
        let f = review(&s);
        assert!(f.len() == 1 && f[0].unchecked && f[0].message == TOO_LARGE, "{:#?}", f);
    }

    #[test]
    fn test_sudo_findings() {
        let mut s = state(vec![], vec![], vec![]);
        let used = |user: &str, commands, own, refused: &[(&str, usize)]| auth_log::SudoUse {
            user: user.to_string(),
            commands,
            own,
            refused: refused.iter().map(|(r, n)| (r.to_string(), *n)).collect(),
            last: if commands + refused.len() > 0 { stamp(3) } else { Default::default() },
        };
        s.log.sudo = vec![
            used("andy", 1_200, 40, &[(auth_log::WRONG_PASSWORD, 2)]),
            used("bob", 0, 0, &[("not in sudoers", 1)]),
            used("ci", 0, 3, &[]),
        ];
        let f = review(&s);
        let bob = find(&f, "sudo refused bob (not in sudoers ×1)");
        assert_eq!((bob.level, bob.id("logins").as_str()), (sys::Level::Warn, "logins:sudo-refused:bob"));
        assert_eq!(find(&f, "sudo wrong password").message, "sudo wrong password: andy ×2");
        assert_eq!(find(&f, "sudo used").message, "sudo used (7d): andy ×1,200 (+ 40 checks of sq), ci ×0 (+ 3 checks of sq)");
        s.log.sudo_start = Some(stamp(20));
        find(&review(&s), "sudo used (since 2026-08-12 16:00): andy");
        let show = render_show(&s);
        assert!(show.contains(" since 2026-08-12 16:00"), "{}", show);
        assert!(show.contains("wrong password ×2") && show.contains("not in sudoers ×1") && show.contains("checks of sq"), "{}", show);
    }

    #[test]
    fn test_parse_who_and_thousands() {
        assert_eq!(
            parse_who("andy     pts/0        2026-12-13 09:58 (203.0.113.5)\nroot     tty1         2026-12-13 08:00\n"),
            vec!["andy pts/0 from 203.0.113.5 (since 2026-12-13 09:58)", "root tty1 (since 2026-12-13 08:00)"]
        );
        let c_locale = "andy     sshd         Dec 24 21:16 (203.0.113.5)\nandy     pts/1        Dec  4 09:03 (tmux(12).%0)\n";
        assert_eq!(
            parse_who(c_locale),
            ["andy sshd from 203.0.113.5 (since Dec 24 21:16)", "andy pts/1 from tmux(12).%0 (since Dec 4 09:03)"]
        );
        assert_eq!(thousands(1234567), "1,234,567");
        assert_eq!(thousands(999), "999");
    }
}

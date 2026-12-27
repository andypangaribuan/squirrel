/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! What sshd and sudo wrote to the log: who got in, which connections failed, who used sudo.
//!
//! Two sources: the journal, and for the time before it starts the files rsyslog keeps (`/var/log/auth.log*`,
//! `/var/log/secure*`), because the journal of a busy server often reaches back only a day or two.
//! In the journal, sshd's lines count only when root wrote them (`_UID=0`), so nobody can add a login with
//! `logger -t sshd`. sudo runs as the user who typed it: journald keeps those lines in that user's own journal, which is
//! rotated by itself, so it can hold hours where the system's holds days.

use super::{net, revert, sys};
use crate::util;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

const DAY: i64 = 86_400;
/// How much further back the logins are read, to know which addresses and keys are usual.
const BEFORE_DAYS: u32 = 30;
/// The same address and source port again within this time is the same connection; later than that, the port was
/// used again by a new one (a busy scanner comes back to the same port within days).
const SAME_CONNECTION_SECS: i64 = 600;

/// The lines that say how a login ended.
const SSHD_LINES: &str = "(sshd|sshd-session|sshd-auth)(\\[[0-9]+\\])?: (error: )?(message repeated |Accepted |Partial |Failed |Invalid user |maximum authentication attempts |Connection (closed|reset) by (authenticating|invalid) user |Disconnect(ed from|ing) (authenticating|invalid) user )";
const LOGIN_LINES: &str = "(sshd|sshd-session)(\\[[0-9]+\\])?: Accepted ";
const SUDO_LINES: &str = "sudo(-rs)?(\\[[0-9]+\\])?: +(message repeated |pam_[a-z0-9_]+\\(sudo[a-z-]*:auth\\): |[^ ]+ : )";

// ---------------------------------------------------------------------------------------------------------------------
// Lines
// ---------------------------------------------------------------------------------------------------------------------

/// A moment in the log, and the server's wall-clock time the log shows for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Stamp {
    pub at: i64,
    wall: i64,
}

impl Stamp {
    /// `2026-12-13 09:58`
    pub fn short(self) -> String {
        sys::format_utc_calendar(self.wall.max(0) as u64).chars().take(16).collect()
    }
}

#[cfg(test)]
pub fn stamp_for_tests(at: i64) -> Stamp {
    Stamp { at, wall: at }
}

/// What the log of this server is read with.
struct Here<'a> {
    now: i64,
    /// Its wall-clock time (seconds, read as if it were UTC) → the moment.
    to_epoch: &'a dyn Fn(i64) -> i64,
    /// Its own addresses.
    addrs: Vec<IpAddr>,
}

impl Here<'_> {
    fn new(addrs: Vec<IpAddr>) -> Self {
        Here { now: sys::epoch_now() as i64, to_epoch: &local_to_epoch, addrs }
    }
}

fn local_to_epoch(wall: i64) -> i64 {
    let (y, m, d) = sys::civil_from_days(wall.div_euclid(DAY));
    let secs = wall.rem_euclid(DAY) as libc::c_int;
    // SAFETY: `tm` is a plain C struct for which all zeroes is a valid value; mktime reads and normalizes it
    let epoch = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        tm.tm_year = (y - 1900) as libc::c_int;
        tm.tm_mon = m as libc::c_int - 1;
        tm.tm_mday = d as libc::c_int;
        tm.tm_hour = secs / 3_600;
        tm.tm_min = secs % 3_600 / 60;
        tm.tm_sec = secs % 60;
        tm.tm_isdst = -1;
        libc::mktime(&mut tm)
    };
    if epoch == -1 { wall } else { epoch }
}

/// `2026-12-13T09:58:01+0700`, `2026-12-13T09:58:01.123456+07:00`
fn iso_stamp(ts: &str) -> Option<Stamp> {
    Some(Stamp { at: sys::parse_iso_epoch(ts)?, wall: sys::parse_iso_epoch(ts.get(..19)?)? })
}

/// `Dec 13 09:58:01`: the classic format has no year. It is the last such day that is not in the future.
fn classic_stamp(ts: &str, here: &Here) -> Option<Stamp> {
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let month = MONTHS.iter().position(|m| ts.get(..3) == Some(m))? as u32 + 1;
    let day: u32 = ts.get(4..6)?.trim().parse().ok()?;
    let num = |r: std::ops::Range<usize>| ts.get(r)?.parse::<i64>().ok();
    let secs = num(7..9)? * 3_600 + num(10..12)? * 60 + num(13..15)?;
    let year = sys::civil_from_days(here.now.div_euclid(DAY)).0;
    let in_year = |y: i64| {
        let wall = sys::days_from_civil(y, month, day) * DAY + secs;
        Stamp { at: (here.to_epoch)(wall), wall }
    };
    // the first hours of a new year can be "tomorrow" in UTC already
    [year + 1, year, year - 1].into_iter().map(in_year).find(|s| s.at <= here.now + 3_600)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entry<'a> {
    time: Stamp,
    ident: &'a str,
    pid: Option<u32>,
    msg: &'a str,
    /// rsyslog writes a line that comes again as `message repeated 3 times: [ … ]`.
    times: usize,
}

/// `<time> <host> <program>[<pid>]: <message>`, from the journal (`-o short-iso`) or a file of rsyslog.
fn parse_line<'a>(line: &'a str, here: &Here) -> Option<Entry<'a>> {
    let (time, rest) = if line.starts_with(|c: char| c.is_ascii_digit()) {
        let (ts, rest) = line.split_once(' ')?;
        (iso_stamp(ts)?, rest)
    } else {
        (classic_stamp(line.get(..15)?, here)?, line.get(15..)?.strip_prefix(' ')?)
    };
    let (_host, rest) = rest.split_once(' ')?;
    let (tag, msg) = rest.split_once(": ")?;
    let (ident, pid) = match tag.split_once('[') {
        Some((ident, pid)) => (ident, pid.trim_end_matches(']').parse().ok()),
        None => (tag, None),
    };
    let msg = msg.trim();
    let (msg, times) = match msg.strip_prefix("message repeated ").and_then(|r| r.split_once(" times: [")) {
        Some((n, inner)) => (inner.strip_suffix(']').unwrap_or(inner).trim(), n.parse().ok()?),
        None => (msg, 1),
    };
    Some(Entry { time, ident, pid, msg, times })
}

// ---------------------------------------------------------------------------------------------------------------------
// sshd
// ---------------------------------------------------------------------------------------------------------------------

/// A login sshd accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Login {
    pub user: String,
    pub from: String,
    /// `publickey`, `password`, `publickey+keyboard-interactive/pam` for a login in two steps.
    pub method: String,
    /// The key it used: `ED25519`, `SHA256:…`; empty without a key.
    pub key_type: String,
    pub key: String,
    pub time: Stamp,
}

impl Login {
    /// A password alone opened the session (`password`, `keyboard-interactive/pam`): no key, not even as the first step.
    pub fn password_only(&self) -> bool {
        self.method.split('+').all(|m| m == "password" || m.starts_with("keyboard-interactive"))
    }
}

/// A connection that asked for an account and did not get in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub from: String,
    pub user: String,
    pub time: Stamp,
}

/// `<head> <address> port <n>[ ssh2[: <key type> <fingerprint>]][ [preauth]]` → (head, address, port). Only the end of
/// the line can be trusted: the client chooses the account name in front of it, and that may look like an address too.
fn endpoint(msg: &str) -> Option<(&str, &str, u16)> {
    let m = msg.strip_suffix(" [preauth]").unwrap_or(msg);
    let m = match m.rsplit_once(" ssh2: ") {
        Some((head, key)) if key.split(' ').count() == 2 => head,
        _ => m.strip_suffix(" ssh2").unwrap_or(m),
    };
    let (head, port) = m.rsplit_once(" port ")?;
    let (head, addr) = head.rsplit_once(' ')?;
    net::parse_ip(addr)?;
    Some((head, addr, port.parse().ok()?))
}

/// What a line about a failed login says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Tried<'a> {
    user: &'a str,
    /// `None` when the line names no address that can be trusted.
    from: Option<(&'a str, u16)>,
    /// The connection only asked for an account and went away.
    looked: bool,
}

/// sshd's words in front of `<account> <address> port <n>`.
const CLOSED: &[&str] = &[
    "Connection closed by authenticating user ",
    "Connection closed by invalid user ",
    "Connection reset by authenticating user ",
    "Connection reset by invalid user ",
    "Disconnected from authenticating user ",
    "Disconnected from invalid user ",
];

fn tried(msg: &str) -> Option<Tried<'_>> {
    let m = msg.strip_prefix("error: ").unwrap_or(msg);
    // the reason stands behind the address here, and it can repeat the name the client chose:
    // `Disconnecting invalid user x 198.51.100.9 port 40002: Too many authentication failures [preauth]`
    if let Some(rest) = m.strip_prefix("Disconnecting authenticating user ") {
        let w: Vec<&str> = rest.splitn(5, ' ').collect(); // an account that exists: no space in its name
        let port = (w.get(2) == Some(&"port")).then(|| w.get(3)?.trim_end_matches(':').parse().ok()).flatten()?;
        net::parse_ip(w[1])?;
        return Some(Tried { user: w[0], from: Some((w[1], port)), looked: false });
    }
    if m.starts_with("Disconnecting invalid user ") {
        return Some(Tried { user: "", from: None, looked: false });
    }
    let (head, addr, port) = endpoint(m)?;
    let from = Some((addr, port));
    if let Some(user) = CLOSED.iter().find_map(|p| head.strip_prefix(p)) {
        return Some(Tried { user: user.trim(), from, looked: head.contains(" by authenticating user ") });
    }
    let name = if let Some(name) = head.strip_prefix("Invalid user ") {
        name
    } else if head.starts_with("Failed ") || head.starts_with("maximum authentication attempts exceeded ") {
        let (_, name) = head.split_once(" for ")?;
        name.strip_prefix("invalid user ").unwrap_or(name)
    } else {
        return None;
    };
    Some(Tried { user: name.strip_suffix("from").unwrap_or(name).trim(), from, looked: false })
}

#[derive(Debug, Default)]
struct Connection<'a> {
    user: &'a str,
    last: Stamp,
    looked: bool,
    got_in: bool,
    /// Steps passed so far when sshd asks for several (`AuthenticationMethods`): `Partial publickey for …`.
    steps: String,
    key: (&'a str, &'a str),
}

/// The logins and the failed connections in these entries (sorted by time).
fn ssh_logins(entries: &[Entry], own_addrs: &[IpAddr]) -> (Vec<Login>, Vec<Failure>) {
    let mut logins = Vec::new();
    let mut all: HashMap<(&str, u16), Vec<Connection>> = HashMap::new();
    let mut by_pid: HashMap<u32, (&str, u16, i64)> = HashMap::new();
    for e in entries.iter().filter(|e| e.ident.starts_with("sshd")) {
        let accepted = e.msg.starts_with("Accepted ").then(|| revert::parse_accepted(e.msg)).flatten();
        let step = e.msg.strip_prefix("Partial ").and_then(|r| r.split_once(' ')).map(|(method, _)| method);
        let found = if accepted.is_some() || step.is_some() {
            // the account exists, so nothing in front of the address is a stranger's choice of words
            endpoint(e.msg.split(" ssh2").next().unwrap_or(e.msg)).map(|(_, addr, port)| (addr, port))
        } else {
            match tried(e.msg) {
                Some(t) => t
                    .from
                    .or_else(|| by_pid.get(&e.pid?).filter(|(_, _, at)| e.time.at - at <= SAME_CONNECTION_SECS).map(|(a, p, _)| (*a, *p))),
                None => continue,
            }
        };
        let Some((addr, port)) = found else { continue };
        if let Some(pid) = e.pid {
            by_pid.insert(pid, (addr, port, e.time.at));
        }
        let list = all.entry((addr, port)).or_default();
        if list.last().is_none_or(|c| e.time.at - c.last.at > SAME_CONNECTION_SECS) {
            list.push(Connection { looked: true, ..Default::default() });
        }
        let Some(c) = list.last_mut() else { continue };
        c.last = e.time;
        let key = e.msg.split_once(" ssh2: ").and_then(|(_, k)| k.split_once(' ')).unwrap_or_default();
        if let Some(login) = accepted {
            let method = if c.steps.is_empty() { login.method } else { format!("{}+{}", c.steps, login.method) };
            let (key_type, key) = if key.1.is_empty() { c.key } else { key };
            c.got_in = true;
            logins.push(Login {
                user: login.user,
                from: login.from,
                method,
                key_type: key_type.to_string(),
                key: key.split(' ').next().unwrap_or_default().to_string(),
                time: e.time,
            });
        } else if let Some(method) = step {
            if !c.steps.is_empty() {
                c.steps.push('+');
            }
            c.steps.push_str(method);
            c.key = key;
            c.looked = false;
        } else if let Some(t) = tried(e.msg) {
            if c.user.is_empty() {
                c.user = t.user;
            }
            c.looked &= t.looked;
        }
    }
    let mut failed: Vec<Failure> = Vec::new();
    for ((addr, _), connections) in all {
        // sq asks sshd which login methods it offers, then hangs up: over the loopback address, or over the only address
        // sshd listens on, which is this server's own and so the source as well
        let is_here = net::parse_ip(addr).is_some_and(|ip| ip.is_loopback() || own_addrs.contains(&ip));
        let own = |c: &Connection| c.looked && is_here;
        let of_addr = connections.into_iter().filter(|c| !c.got_in && !own(c));
        failed.extend(of_addr.map(|c| Failure { from: addr.to_string(), user: short_name(c.user), time: c.last }));
    }
    failed.sort_by(|a, b| (a.time, &a.from, &a.user).cmp(&(b.time, &b.from, &b.user)));
    (logins, failed)
}

pub fn is_loopback(addr: &str) -> bool {
    net::parse_ip(addr).is_some_and(|ip| ip.is_loopback())
}

/// Account names are whatever the client sent: keep the tables readable.
fn short_name(user: &str) -> String {
    if user.chars().count() <= 32 { user.to_string() } else { user.chars().take(31).chain(['…']).collect() }
}

// ---------------------------------------------------------------------------------------------------------------------
// sudo
// ---------------------------------------------------------------------------------------------------------------------

pub const WRONG_PASSWORD: &str = "wrong password";

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SudoUse {
    pub user: String,
    pub commands: usize,
    /// sq's own read-only checks (`sudo -n env SQ_READ=1 …`), counted apart.
    pub own: usize,
    /// (reason, count): `wrong password`, `not in sudoers`, `command not allowed`.
    pub refused: Vec<(String, usize)>,
    /// The last command or refusal, sq's own checks left out.
    pub last: Stamp,
}

impl SudoUse {
    fn refuse(&mut self, reason: &str, n: usize) {
        match self.refused.iter_mut().find(|(r, _)| r == reason) {
            Some((_, count)) => *count += n,
            None => self.refused.push((reason.to_string(), n)),
        }
    }
}

/// `pam_unix(sudo:auth): authentication failure; logname=andy uid=1000 … ruser=andy rhost=  user=andy` → (user, count);
/// further failures of the same prompt come as `2 more authentication failures; …`.
fn pam_failure(msg: &str) -> Option<(&str, usize)> {
    let (_, text) = msg.strip_prefix("pam_")?.split_once(":auth): ")?;
    let (what, fields) = text.split_once("; ")?;
    if !what.contains("authentication failure") {
        return None;
    }
    let field = |name: &str| fields.split(' ').find_map(|f| f.strip_prefix(name)).filter(|v| !v.is_empty());
    Some((field("ruser=").or_else(|| field("user="))?, what.split(' ').next()?.parse().unwrap_or(1)))
}

/// Who called sudo, from any of its lines.
fn sudo_user(msg: &str) -> Option<&str> {
    if msg.starts_with("pam_") { pam_failure(msg).map(|(user, _)| user) } else { msg.split_once(" : ").map(|(user, _)| user.trim()) }
}

/// `<path>/env SQ_READ=1 …`
fn is_own_check(command: &str) -> bool {
    let mut w = command.split(' ');
    w.next().is_some_and(|bin| bin.rsplit('/').next() == Some("env")) && w.next() == Some("SQ_READ=1")
}

fn sudo_use(entries: &[Entry]) -> Vec<SudoUse> {
    let mut users: BTreeMap<&str, SudoUse> = BTreeMap::new();
    // wrong passwords as PAM reports them; sudo itself writes one line when it gives up, sudo-rs none at all
    let mut typos: Vec<(&str, Stamp, usize)> = Vec::new();
    for e in entries.iter().filter(|e| e.ident.starts_with("sudo")) {
        if e.msg.starts_with("pam_") {
            if let Some((user, n)) = pam_failure(e.msg) {
                typos.push((user, e.time, n * e.times));
            }
            continue;
        }
        // `andy : TTY=pts/0 ; PWD=/home/andy ; USER=root ; COMMAND=/usr/bin/apt update`
        // `bob : user NOT in sudoers ; TTY=pts/0 ; …`, `andy : 3 incorrect password attempts ; …`
        let Some((user, rest)) = e.msg.split_once(" : ") else { continue };
        let (user, rest) = (user.trim(), rest.trim_start());
        let first = rest.split(" ; ").next().unwrap_or("");
        let entry = users.entry(user).or_insert_with(|| SudoUse { user: user.to_string(), ..Default::default() });
        if first.starts_with("TTY=") || first.starts_with("PWD=") {
            match rest.split_once("COMMAND=") {
                Some((_, command)) if is_own_check(command) => entry.own += e.times,
                Some(_) => {
                    entry.commands += e.times;
                    entry.last = entry.last.max(e.time);
                }
                None => {}
            }
            continue;
        }
        if first.contains("incorrect password attempt") {
            let n: usize = first.split(' ').next().and_then(|n| n.parse().ok()).unwrap_or(1);
            entry.refuse(WRONG_PASSWORD, n * e.times);
            // PAM's lines for the same prompt
            typos.retain(|(u, t, _)| *u != user || t.at < e.time.at - SAME_CONNECTION_SECS);
        } else if first.contains("NOT in sudoers") || first.contains("not in the sudoers file") {
            entry.refuse("not in sudoers", e.times);
        } else if first.contains("command not allowed") || first.contains("not allowed to execute") {
            entry.refuse("command not allowed", e.times);
        } else {
            continue; // `a password is required`: `sudo -n` without a password typed before, nobody was refused
        }
        entry.last = entry.last.max(e.time);
    }
    for (user, time, n) in typos {
        let entry = users.entry(user).or_insert_with(|| SudoUse { user: user.to_string(), ..Default::default() });
        entry.refuse(WRONG_PASSWORD, n);
        entry.last = entry.last.max(time);
    }
    let mut list: Vec<SudoUse> = users.into_values().filter(|u| u.commands + u.own > 0 || !u.refused.is_empty()).collect();
    list.sort_by_key(|u| std::cmp::Reverse((u.commands, u.own)));
    list
}

// ---------------------------------------------------------------------------------------------------------------------
// Sources
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AuthLog {
    /// Everybody's entries could be read (as root, or as a member of `adm` / `systemd-journal`).
    pub complete: bool,
    /// What was read: `journal`, `auth.log`.
    pub sources: Vec<String>,
    /// The oldest entry of the log, whatever it is about. `None`: there is no log, or it can't be read.
    pub start: Option<Stamp>,
    /// Since when all of sudo's lines are there: a user's own journal can start much later than the system's.
    pub sudo_start: Option<Stamp>,
    /// The logins of the period asked for, oldest first.
    pub logins: Vec<Login>,
    /// The logins of the time before it. Only meaningful when `known_days` is not 0.
    pub before: Vec<Login>,
    /// How many days before the period the log covers.
    pub known_days: i64,
    /// Reading took too long and was stopped: entries of the period are missing.
    pub cut: bool,
    pub failed: Vec<Failure>,
    pub sudo: Vec<SudoUse>,
}

/// An account's own journal counts for the start of sudo's lines when a part of it was put away (`user-1000@….journal`):
/// only then can older parts be gone. A single file starts with the first line there ever was.
fn journal_script(days: u32) -> String {
    let j = "journalctl -q --no-pager -o short-iso";
    let sshd = "_UID=0 -t sshd -t sshd-session -t sshd-auth";
    let all = days + BEFORE_DAYS;
    format!(
        "command -v journalctl >/dev/null || {{ echo '@@ end'; exit 0; }}\n\
         echo '@@ start'; {j} --system | head -n 1\n\
         for u in $(ls /var/log/journal/*/ 2>/dev/null | sed -n 's/^user-\\([0-9]*\\)@.*/\\1/p' | sort -u); do \
         echo \"@@ user $(id -nu \"$u\")\"; {j} _UID=$u | head -n 1; done\n\
         echo '@@ period'; {j} --system --since=-{days}d {sshd} | grep -aE '{SSHD_LINES}'\n\
         {j} --since=-{days}d -t sudo -t sudo-rs | grep -aE '{SUDO_LINES}'\n\
         echo '@@ before'; {{ timeout 20 {j} --system --since=-{all}d --until=-{days}d {sshd}; [ $? != 124 ] || echo '@@ cut'; }} \
         | grep -aE '^@@ |{LOGIN_LINES}'\n\
         echo '@@ end'; exit 0"
    )
}

/// The files rsyslog keeps, the rotated ones too. A file that ends before the period only shows which logins were usual.
fn files_script(days: u32) -> String {
    let (period, all) = (days * 1_440, (days + BEFORE_DAYS) * 1_440);
    format!(
        "for f in /var/log/auth.log /var/log/auth.log.* /var/log/auth.log-* /var/log/secure /var/log/secure.* /var/log/secure-*; do\n\
         [ -f \"$f\" ] && [ -r \"$f\" ] && [ -s \"$f\" ] && [ -z \"$(find \"$f\" -mmin +{all})\" ] || continue\n\
         case $f in *.gz) c=zcat;; *.xz) c=xzcat;; *.zst) c=zstdcat;; *.bz2) c=bzcat;; *) c=cat;; esac\n\
         command -v $c >/dev/null || continue\n\
         want='{SSHD_LINES}|{SUDO_LINES}'; [ -z \"$(find \"$f\" -mmin +{period})\" ] || want='{LOGIN_LINES}'\n\
         echo \"@@ file $(stat -c %Y \"$f\") $f\"; $c \"$f\" | head -n 5\n\
         echo '@@ lines'; $c \"$f\" | grep -aE \"$want\"\n\
         done; echo '@@ end'; exit 0"
    )
}

/// The longest one of the scripts may read: seconds.
const READ_SECONDS: u32 = 170;

/// The script came to its end. One that printed too much was stopped, and what it said is gone.
fn is_whole(out: &str) -> bool {
    out.trim_end().ends_with("@@ end")
}

/// The parts of a script's output, each after a line `@@ <name>`.
fn sections(out: &str) -> Vec<(&str, Vec<&str>)> {
    let mut parts: Vec<(&str, Vec<&str>)> = Vec::new();
    for line in out.lines() {
        if let Some(name) = line.strip_prefix("@@ ") {
            parts.push((name, Vec::new()));
        } else if let Some((_, lines)) = parts.last_mut() {
            lines.push(line);
        }
    }
    parts
}

fn collect(journal: &str, files: &str, days: u32, here: &Here) -> AuthLog {
    let entry = |line: &&'_ str| parse_line(line, here).map(|e| e.time);
    let from = here.now - i64::from(days) * DAY;
    let (journal, files) = (sections(journal), sections(files));
    let journal_start = journal.iter().find(|(name, _)| *name == "start").and_then(|(_, l)| l.iter().find_map(entry));
    let mut entries: Vec<Entry> = Vec::new();
    for (_, lines) in journal.iter().filter(|(name, _)| ["period", "before"].contains(name)) {
        entries.extend(lines.iter().filter_map(|l| parse_line(l, here)));
    }

    // the files count for the time before the journal; when they end long before it starts, nobody knows what was between
    let mut files_start: Option<Stamp> = None;
    let (mut written, mut path) = (0, "");
    for (name, lines) in &files {
        let Some((mtime, file)) = name.strip_prefix("file ").and_then(|r| r.split_once(' ')) else { continue };
        written = written.max(mtime.parse().unwrap_or(0));
        let first = lines.iter().find_map(entry);
        if first.is_some_and(|f| files_start.is_none_or(|s| f < s)) {
            files_start = first;
            path = file;
        }
    }
    let end = journal_start.map_or(here.now, |s| s.at);
    let files_start = files_start.filter(|s| s.at < end && written > end - 2 * DAY);
    if files_start.is_some() {
        let lines = files.iter().filter(|(name, _)| *name == "lines").flat_map(|(_, lines)| lines);
        let missing = not_in_journal(lines.filter_map(|l| parse_line(l, here)).collect(), &entries, end);
        entries.extend(missing);
    }
    entries.sort_by_key(|e| e.time.at);

    let start = files_start.or(journal_start);
    let cut = journal.iter().any(|(name, _)| *name == "cut");
    let known_days = start.map_or(0, |s| (from - s.at) / DAY).clamp(0, i64::from(BEFORE_DAYS));
    let first = entries.partition_point(|e| e.time.at < from);
    let mut log = AuthLog { start, known_days: if cut { 0 } else { known_days }, ..Default::default() };
    log.sources.extend(journal_start.map(|_| "journal".to_string()));
    log.sources.extend(files_start.map(|_| if path.contains("secure") { "/var/log/secure" } else { "auth.log" }.to_string()));
    (log.before, _) = ssh_logins(&entries[..first], &here.addrs);
    (log.logins, log.failed) = ssh_logins(&entries[first..], &here.addrs);
    log.sudo = sudo_use(&entries[first..]);
    let own_journal = |user: &str| journal.iter().find(|(n, _)| n.strip_prefix("user ") == Some(user))?.1.iter().find_map(entry);
    let latest = log.sudo.iter().filter_map(|u| own_journal(&u.user)).max();
    log.sudo_start = if files_start.is_some() { start } else { start.max(latest) };
    log
}

/// The entries of the files that the journal does not have: those from before it starts. sshd's lines are in the system
/// journal; sudo's are in the journal of the user who called it, which is rotated by itself and can start later.
fn not_in_journal<'a>(files: Vec<Entry<'a>>, journal: &[Entry<'a>], system_start: i64) -> Vec<Entry<'a>> {
    let mut sudo_start: HashMap<&str, i64> = HashMap::new();
    for e in journal.iter().filter(|e| e.ident.starts_with("sudo")) {
        if let Some(user) = sudo_user(e.msg) {
            sudo_start.entry(user).or_insert(e.time.at);
        }
    }
    let missing = |e: &Entry| {
        let start = match e.ident.starts_with("sudo") {
            true => sudo_user(e.msg).and_then(|u| sudo_start.get(u).copied()).unwrap_or(i64::MAX - 1),
            false => system_start,
        };
        // the first seconds can hold lines from before the first entry of the journal, and the clocks of both differ a bit
        let there = |j: &Entry| j.msg == e.msg && (j.time.at - e.time.at).abs() <= 2 && (j.pid == e.pid || e.pid.is_none());
        e.time.at < start - 1 || (e.time.at <= start + 1 && !journal.iter().any(there))
    };
    files.into_iter().filter(missing).collect()
}

/// When a line of the log was written, and its message: from the journal (`-o short-iso`) or a file of rsyslog.
pub fn moment_and_message(line: &str) -> Option<(i64, &str)> {
    parse_line(line, &Here::new(Vec::new())).map(|e| (e.time.at, e.msg))
}

/// Read the logins, failed logins and sudo use of the last `days` days.
pub fn read(days: u32) -> AuthLog {
    let here = Here::new(net::read_interfaces().iter().flat_map(|i| &i.nets).map(|n| n.addr).collect());
    let (journal, root) = sys::read_script(&journal_script(days), &[], READ_SECONDS);
    let start = sections(&journal).iter().find(|(n, _)| *n == "start").and_then(|(_, l)| l.iter().find_map(|l| parse_line(l, &here)));
    // the journal reaches back far enough on many servers: the files can be large
    let wanted = here.now - i64::from(days + BEFORE_DAYS) * DAY;
    let read_files = || sys::read_script(&files_script(days), &[], READ_SECONDS).0;
    let files = if start.is_some_and(|e| e.time.at <= wanted) { "@@ end".to_string() } else { read_files() };
    let mut log = collect(&journal, &files, days, &here);
    let groups = || util::exec("id -Gn 2>/dev/null", false, false).1;
    log.cut = !is_whole(&journal) || !is_whole(&files);
    log.complete = root || groups().split_whitespace().any(|g| g == "adm" || g == "systemd-journal");
    log
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: &str = "2026-12-13T12:00:00+0000";

    fn utc(now: &str) -> Here<'static> {
        Here { now: sys::parse_iso_epoch(now).unwrap(), to_epoch: &|wall| wall, addrs: vec!["10.8.0.1".parse().unwrap()] }
    }

    /// Everything in the journal, which starts at the first line.
    fn parse(lines: &str) -> AuthLog {
        let start = lines.lines().next().unwrap_or("");
        collect(&format!("@@ start\n{}\n@@ period\n{}", start, lines), "", 7, &utc(NOW))
    }

    fn failures(log: &AuthLog, addr: &str) -> Vec<String> {
        log.failed.iter().filter(|f| f.from == addr).map(|f| f.user.clone()).collect()
    }

    #[test]
    fn test_line_formats() {
        let here = utc(NOW);
        let line = |l: &'static str| parse_line(l, &here);
        let e = line("2026-12-12T01:00:00+0700 vps sshd-session[10]: Invalid user admin from 198.51.100.9 port 40000").unwrap();
        assert_eq!((e.ident, e.pid, e.msg), ("sshd-session", Some(10), "Invalid user admin from 198.51.100.9 port 40000"));
        assert_eq!((e.time.at, e.time.short()), (sys::parse_iso_epoch("2026-12-11T18:00:00Z").unwrap(), "2026-12-12 01:00".into()));
        // rsyslog with precise timestamps, and the classic format (no year, day padded with a space)
        let e = line("2026-12-12T01:00:00.072852+07:00 vps sudo:     andy : TTY=pts/0 ; COMMAND=/usr/bin/true").unwrap();
        assert_eq!((e.ident, e.pid, e.msg), ("sudo", None, "andy : TTY=pts/0 ; COMMAND=/usr/bin/true"));
        assert_eq!(e.time.short(), "2026-12-12 01:00");
        assert_eq!(line("Dec 13 09:58:01 vps sshd[42]: x").unwrap().time.short(), "2026-12-13 09:58");
        assert_eq!(line("Dec  6 00:17:01 vps sshd[42]: x").unwrap().time.short(), "2026-12-06 00:17");
        assert_eq!(line("Dec 31 23:00:00 vps sshd[42]: x").unwrap().time.short(), "2025-12-31 23:00", "not in the future");
        let new_year = utc("2027-01-01T00:10:00+0000");
        assert_eq!(parse_line("Dec 31 23:00:00 vps sshd[42]: x", &new_year).unwrap().time.short(), "2026-12-31 23:00");
        // a repeated line
        let e = line("Dec 13 09:58:01 vps sshd[42]: message repeated 2 times: [ Failed password for root from 192.0.2.7 port 1001 ssh2]");
        assert_eq!(e.map(|e| (e.msg, e.times)), Some(("Failed password for root from 192.0.2.7 port 1001 ssh2", 2)));
        for junk in ["", "@@ start", "Dec", "-- Boot 1234 --", "2026-12-12T01:00:00+0000", "ünïcode line that is long enough"] {
            assert_eq!(parse_line(junk, &here), None, "{}", junk);
        }
        // the C library turns wall-clock time into a moment and back
        let wall = sys::parse_iso_epoch("2026-12-13T09:58:01Z").unwrap();
        assert!((local_to_epoch(wall) - wall).abs() <= 14 * 3_600);
    }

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
2026-12-13T09:59:01+0000 vps sshd[17]: Accepted publickey for andy from 203.0.113.6 port 51235 ssh2: RSA-CERT SHA256:def ID x (serial 0) CA ED25519 SHA256:ca
";

    #[test]
    fn test_logins_and_failures() {
        let log = parse(LOG);
        // several lines are one connection; andy's typo, then a login on the same connection, is no failure
        assert_eq!(failures(&log, "198.51.100.9"), ["admin", "root", "root"]);
        assert_eq!(failures(&log, "2001:db8::7"), ["ubuntu"]);
        assert_eq!(log.failed.len(), 4);
        assert_eq!(log.failed[2].time.at, sys::parse_iso_epoch("2026-12-12T01:00:04Z").unwrap(), "the last line of the connection");

        let got: Vec<_> = log.logins.iter().map(|l| (l.from.as_str(), l.method.as_str(), l.key_type.as_str(), l.key.as_str())).collect();
        assert_eq!(
            got,
            [
                ("203.0.113.5", "password", "", ""),
                ("203.0.113.5", "publickey", "ED25519", "SHA256:abc"),
                ("203.0.113.6", "publickey", "RSA-CERT", "SHA256:def")
            ]
        );
        assert!(log.logins[0].password_only() && !log.logins[1].password_only());
    }

    #[test]
    fn test_port_used_again() {
        // the same address and source port days apart are two connections; a login on that port later cancels neither
        let log = parse(
            "2026-12-10T01:00:00+0000 vps sshd[1]: Invalid user admin from 198.51.100.9 port 40000\n\
             2026-12-10T01:00:02+0000 vps sshd[1]: Connection closed by invalid user admin 198.51.100.9 port 40000 [preauth]\n\
             2026-12-11T05:00:00+0000 vps sshd[3]: Failed password for andy from 203.0.113.5 port 51000 ssh2\n\
             2026-12-12T07:00:00+0000 vps sshd[2]: Failed password for root from 198.51.100.9 port 40000 ssh2\n\
             2026-12-13T09:00:00+0000 vps sshd[4]: Accepted publickey for andy from 203.0.113.5 port 51000 ssh2: ED25519 SHA256:abc\n\
             2026-12-13T10:00:00+0000 vps sshd[5]: Failed password for invalid user port from 192.0.2.7 port 2222 ssh2\n",
        );
        assert_eq!(failures(&log, "198.51.100.9"), ["admin", "root"]);
        assert_eq!(failures(&log, "203.0.113.5"), ["andy"], "the login two days later was another connection");
        assert_eq!(failures(&log, "192.0.2.7"), ["port"], "an account called port");
    }

    #[test]
    fn test_failure_forms_and_login_steps() {
        let log = parse(
            "2026-12-13T01:00:00+0000 vps sshd[1]: Connection reset by authenticating user root 198.51.100.9 port 40001 [preauth]\n\
             2026-12-13T01:00:05+0000 vps sshd[2]: Connection reset by invalid user oracle 198.51.100.9 port 40002 [preauth]\n\
             2026-12-13T01:00:09+0000 vps sshd[3]: Disconnecting authenticating user root 198.51.100.9 port 40003: Too many authentication failures [preauth]\n\
             2026-12-13T01:00:12+0000 vps sshd[4]: Connection reset by 198.51.100.9 port 40004 [preauth]\n\
             2026-12-13T02:00:00+0000 vps sshd[5]: Failed password for user from 192.0.2.7 port 1001 ssh2\n\
             2026-12-13T02:00:01+0000 vps sshd[6]: Invalid user from from 192.0.2.7 port 1002\n\
             2026-12-13T02:00:02+0000 vps sshd[7]: Failed password for invalid user a b from 192.0.2.7 port 1003 ssh2\n\
             2026-12-13T02:00:03+0000 vps sshd[8]: Invalid user  from 192.0.2.7 port 1004\n\
             2026-12-13T02:00:04+0000 vps sshd[9]: Connection closed by invalid user for 192.0.2.7 port 1005 [preauth]\n\
             2026-12-13T03:00:00+0000 vps sshd[10]: Partial publickey for andy from 203.0.113.5 port 51000 ssh2: ED25519 SHA256:abc\n\
             2026-12-13T03:00:08+0000 vps sshd[10]: Accepted keyboard-interactive/pam for andy from 203.0.113.5 port 51000 ssh2\n\
             2026-12-13T04:00:00+0000 vps sshd[11]: Accepted keyboard-interactive/pam for ops from 203.0.113.6 port 52000 ssh2\n",
        );
        assert_eq!(failures(&log, "198.51.100.9"), ["root", "oracle", "root"], "resets and disconnects count, a bare probe doesn't");
        assert_eq!(failures(&log, "192.0.2.7"), ["user", "from", "a b", "", "for"], "odd account names are read whole");
        // a key first, then a code: not a password login, and the key is known
        let andy = &log.logins[0];
        assert_eq!((andy.method.as_str(), andy.key.as_str()), ("publickey+keyboard-interactive/pam", "SHA256:abc"));
        assert!(!andy.password_only() && log.logins[1].password_only());
    }

    #[test]
    fn test_a_client_cannot_name_another_address() {
        let log = parse(
            "2026-12-13T01:00:00+0000 vps sshd[1]: Invalid user x from 192.0.2.1 port 1 from 198.51.100.9 port 40001\n\
             2026-12-13T01:00:01+0000 vps sshd[1]: Failed password for invalid user x from 192.0.2.1 port 1 from 198.51.100.9 port 40001 ssh2\n\
             2026-12-13T01:00:02+0000 vps sshd[2]: Failed publickey for invalid user y from 192.0.2.1 port 1 ssh2: RSA SHA256:a from 198.51.100.9 port 40002 ssh2: RSA SHA256:b\n\
             2026-12-13T01:00:03+0000 vps sshd[3]: Invalid user z 192.0.2.1 port 1: b from 198.51.100.9 port 40003\n\
             2026-12-13T01:00:04+0000 vps sshd[3]: Disconnecting invalid user z 192.0.2.1 port 1: b 198.51.100.9 port 40003: Change of username or service not allowed: (z,ssh-connection) -> (w from 192.0.2.1 port 1,ssh-connection) [preauth]\n\
             2026-12-13T01:00:05+0000 vps sshd[4]: Disconnecting invalid user w 192.0.2.1 port 1: Too many authentication failures [preauth]\n\
             2026-12-13T01:00:06+0000 vps sshd[5]: Failed password for root from UNKNOWN port 65535 ssh2\n\
             2026-12-13T01:00:07+0000 vps logger[6]: sshd[1]: Accepted password for root from 192.0.2.1 port 1 ssh2\n",
        );
        assert_eq!(failures(&log, "192.0.2.1"), Vec::<String>::new());
        assert_eq!(
            failures(&log, "198.51.100.9"),
            ["x from 192.0.2.1 port 1", "y from 192.0.2.1 port 1 ssh2: R…", "z 192.0.2.1 port 1: b"],
            "names stay what they are, only shorter"
        );
        assert_eq!((log.failed.len(), log.logins.len()), (3, 0));
    }

    #[test]
    fn test_own_probe_is_no_attack() {
        let log = parse(
            "2026-12-13T01:00:00+0000 vps sshd[1]: Connection closed by authenticating user andy 127.0.0.1 port 40001 [preauth]\n\
             2026-12-13T01:00:01+0000 vps sshd[2]: Connection closed by authenticating user andy ::1 port 40002 [preauth]\n\
             2026-12-13T01:00:02+0000 vps sshd[3]: Failed password for andy from 127.0.0.1 port 40003 ssh2\n\
             2026-12-13T01:00:03+0000 vps sshd[3]: Connection closed by authenticating user andy 127.0.0.1 port 40003 [preauth]\n\
             2026-12-13T01:00:04+0000 vps sshd[4]: Connection closed by authenticating user andy 198.51.100.9 port 40004 [preauth]\n\
             2026-12-13T01:00:05+0000 vps sshd[5]: Connection closed by authenticating user andy 10.8.0.1 port 40005 [preauth]\n\
             2026-12-13T01:00:06+0000 vps sshd[6]: Failed password for andy from 10.8.0.1 port 40006 ssh2\n",
        );
        assert_eq!((failures(&log, "127.0.0.1").len(), failures(&log, "::1").len()), (1, 0), "a password was tried in one of them");
        assert_eq!(failures(&log, "198.51.100.9"), ["andy"]);
        assert_eq!(failures(&log, "10.8.0.1").len(), 1, "sshd listens on this address of the server only: sq asks there");
    }

    #[test]
    fn test_sudo_use() {
        let log = parse(
            "2026-12-13T10:00:00+0000 vps sudo[20]:     andy : TTY=pts/0 ; PWD=/home/andy ; USER=root ; COMMAND=/usr/bin/apt update\n\
             2026-12-13T10:00:01+0000 vps sudo[20]: pam_unix(sudo:session): session opened for user root(uid=0) by andy(uid=1000)\n\
             2026-12-13T10:01:00+0000 vps sudo[21]:     andy : PWD=/ ; USER=root ; COMMAND=/usr/bin/true\n\
             2026-12-13T10:01:30+0000 vps sudo[25]:     andy : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/env SQ_READ=1 sh\n\
             2026-12-13T10:01:31+0000 vps sudo[26]:     andy : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh -c 'evil; env SQ_READ=1'\n\
             2026-12-13T10:02:00+0000 vps sudo[22]:     andy : a password is required ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/true\n\
             2026-12-13T10:03:00+0000 vps sudo[23]:      bob : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/sh\n\
             2026-12-13T10:03:50+0000 vps sudo[24]: pam_unix(sudo:auth): authentication failure; logname=andy uid=1000 euid=0 tty=/dev/pts/0 ruser=andy rhost=  user=andy\n\
             2026-12-13T10:04:00+0000 vps sudo[24]:     andy : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls\n\
             2026-12-13T10:05:00+0000 vps sudo:      eve : command not allowed ; TTY=pts/2 ; PWD=/ ; USER=root ; COMMAND=/bin/bash\n",
        );
        let by = |user: &str| log.sudo.iter().find(|u| u.user == user).unwrap();
        let andy = by("andy");
        assert_eq!((andy.commands, andy.own), (3, 1), "sq's own check is counted apart, a command that only names it is not one");
        assert_eq!(andy.refused, vec![(WRONG_PASSWORD.to_string(), 3)], "PAM's line is about the same prompt");
        assert_eq!(andy.last.short(), "2026-12-13 10:04");
        assert_eq!(by("bob").refused, vec![("not in sudoers".to_string(), 1)]);
        assert_eq!(by("eve").refused, vec![("command not allowed".to_string(), 1)]);

        // sudo-rs: no TTY, two spaces, and a wrong password shows only in PAM's line
        let log = parse(
            "2026-12-13T10:00:00+0000 vps sudo[30]: andy :  PWD=/home/andy ; USER=root ; COMMAND=/usr/bin/id\n\
             2026-12-13T10:01:00+0000 vps sudo[31]: pam_unix(sudo:auth): authentication failure; logname= uid=0 euid=0 tty=/dev/pts/0 ruser=andy rhost=  user=andy\n\
             2026-12-13T10:01:09+0000 vps sudo[31]: pam_unix(sudo:auth): 2 more authentication failures; logname= uid=0 euid=0 tty=/dev/pts/0 ruser=andy rhost=  user=andy\n",
        );
        assert_eq!((log.sudo[0].commands, log.sudo[0].refused.clone()), (1, vec![(WRONG_PASSWORD.to_string(), 3)]));
    }

    #[test]
    fn test_files_for_the_time_before_the_journal() {
        let here = utc(NOW);
        let mtime = |ts: &str| sys::parse_iso_epoch(ts).unwrap();
        let journal = "@@ start\n2026-12-11T08:30:00+0000 vps systemd[1]: Started something.\n@@ period\n\
            2026-12-12T09:00:00+0000 vps sshd[4]: Accepted publickey for andy from 203.0.113.5 port 51000 ssh2: ED25519 SHA256:abc\n@@ before\n";
        let files = format!(
            "@@ file {} /var/log/auth.log\n2026-12-07T00:17:01.5+00:00 vps CRON[1]: x\n@@ lines\n\
             2026-12-08T09:00:00.1+00:00 vps sshd[2]: Accepted publickey for andy from 203.0.113.7 port 51001 ssh2: ED25519 SHA256:abc\n\
             2026-12-09T09:00:00.1+00:00 vps sshd[2]: Invalid user admin from 198.51.100.9 port 40000\n\
             2026-12-12T09:00:00.1+00:00 vps sshd[4]: Accepted publickey for andy from 203.0.113.5 port 51000 ssh2: ED25519 SHA256:abc\n\
             @@ file {} /var/log/auth.log.1.gz\nNov 20 00:17:01 vps CRON[1]: x\n@@ lines\n\
             Nov 21 09:00:00 vps sshd[2]: Accepted publickey for andy from 203.0.113.9 port 51001 ssh2: ED25519 SHA256:old\n",
            mtime("2026-12-13T11:59:00Z"),
            mtime("2026-12-07T00:17:00Z")
        );
        let log = collect(journal, &files, 7, &here);
        assert_eq!(log.start.unwrap().short(), "2026-11-20 00:17");
        assert_eq!(log.sources, ["journal", "auth.log"]);
        let from: Vec<&str> = log.logins.iter().map(|l| l.from.as_str()).collect();
        assert_eq!(from, ["203.0.113.7", "203.0.113.5"], "each login once, the file only for the time before the journal");
        assert_eq!(log.failed.len(), 1);
        assert_eq!((log.before.len(), log.known_days), (1, 16));

        // the journal alone: it knows only two days
        let log = collect(journal, "", 7, &here);
        assert_eq!((log.start.unwrap().short().as_str(), log.known_days, log.logins.len()), ("2026-12-11 08:30", 0, 1));
        // files nobody writes to any more leave a hole before the journal: they don't count
        let stale = files.replace(&mtime("2026-12-13T11:59:00Z").to_string(), &mtime("2026-12-01T00:00:00Z").to_string());
        let stale = stale.replace(&mtime("2026-12-07T00:17:00Z").to_string(), &mtime("2026-12-01T00:00:00Z").to_string());
        let log = collect(journal, &stale, 7, &here);
        assert_eq!((log.start.unwrap().short().as_str(), log.sources.len()), ("2026-12-11 08:30", 1));
        // no journal at all, only files
        let log = collect("", &files, 7, &here);
        assert_eq!((log.sources.clone(), log.logins.len()), (vec!["auth.log".to_string()], 2));
        assert_eq!(collect("", "", 7, &here), AuthLog::default());
        assert!(!is_whole("") && is_whole("@@ start\n@@ end\n") && !is_whole("@@ start\n2026-10-01T00:00:00+0000 vps a[1]: x\n"));
        // the search for older logins was cut short: nothing is known about what is usual
        assert_eq!(collect("@@ start\n2026-10-01T00:00:00+0000 vps a[1]: x\n@@ before\n@@ cut\n", "", 7, &here).known_days, 0);
    }

    #[test]
    fn test_each_line_once_where_file_and_journal_meet() {
        let here = utc(NOW);
        let mtime = sys::parse_iso_epoch("2026-12-13T11:59:00Z").unwrap();
        // the journal starts in the middle of a second, and andy's own journal hours after the system's
        let journal = "@@ start\n2026-12-11T03:01:54+0000 vps sshd[2]: pam_unix(sshd:session): session opened\n\
            @@ user andy\n2026-12-13T10:00:00+0000 vps sudo[8]: x\n@@ user bob\n2026-12-12T10:00:00+0000 vps systemd[9]: x\n@@ period\n\
            2026-12-11T03:01:54+0000 vps sshd[3]: Accepted publickey for andy from 203.0.113.5 port 3 ssh2: ED25519 SHA256:abc\n\
            2026-12-13T10:00:00+0000 vps sudo[8]:     andy : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/c\n@@ before\n";
        let files = format!(
            "@@ file {} /var/log/auth.log\n2026-11-07T00:17:01.5+00:00 vps CRON[1]: x\n@@ lines\n\
             2026-12-11T03:01:54.1+00:00 vps sshd[2]: Accepted publickey for andy from 203.0.113.5 port 2 ssh2: ED25519 SHA256:abc\n\
             2026-12-11T03:01:55.0+00:00 vps sshd[3]: Accepted publickey for andy from 203.0.113.5 port 3 ssh2: ED25519 SHA256:abc\n\
             2026-12-12T09:00:00.0+00:00 vps sudo:     andy : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/a\n\
             2026-12-13T09:59:59.9+00:00 vps sudo:     andy : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/b\n\
             2026-12-13T10:00:00.0+00:00 vps sudo:     andy : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/c\n",
            mtime
        );
        let log = collect(journal, &files, 7, &here);
        assert_eq!((log.logins.len(), log.sudo[0].commands), (2, 3));
        assert_eq!((log.sudo_start, log.known_days), (log.start, 29), "the files reach back further than any journal");
        // without the files, sudo's lines are only complete since andy's journal starts; bob did not use sudo
        let log = collect(journal, "", 7, &here);
        assert_eq!((log.logins.len(), log.sudo[0].commands), (1, 1));
        assert_eq!(log.start.map(Stamp::short).as_deref(), Some("2026-12-11 03:01"));
        assert_eq!(log.sudo_start.map(Stamp::short).as_deref(), Some("2026-12-13 10:00"));
    }

    #[test]
    fn test_scripts_are_valid_shell() {
        for script in [journal_script(7), files_script(7)] {
            let (is_err, out) = util::exec(&format!("sh -n -c {}", util::shell_single_quote(&script)), false, false);
            assert!(!is_err, "{}\n{}", out, script);
        }
    }
}

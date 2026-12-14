/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! `sq linux services` — what should be running and is not (review only).
//!
//! A server breaks quietly: a service crashes at night, a scheduled job stops running, a container restarts in a
//! loop, and nothing says so until something else fails because of it. This topic reads what systemd, cron and Docker
//! already know and puts it in one place:
//! - failed units, with the reason systemd recorded and the last lines the unit wrote itself;
//! - services systemd keeps restarting (`NRestarts`), and services enabled at boot that are stopped;
//! - scheduled jobs: timers that are enabled but off, jobs that never end, cron not running, cron jobs that fail;
//! - containers that restart in a loop, stopped with an error, or fail their health check;
//! - services a VPS does not need (a mail server for local mail only, rpcbind, avahi, cups, ModemManager).
//!
//! Nothing is changed here: every finding names the command that shows the log, starts the unit, or switches it off.
//!
//! Timestamps: `systemctl show` prints them in the caller's time zone (`Sun 2026-12-13 08:18:01 UTC`), so "now" is
//! read from `date` the same way and the two are compared as local wall-clock seconds. That needs no time zone table,
//! and a daylight-saving change is an hour off at most.
//!
//! `systemctl show '*.service'` only expands to units that are active, failed or busy; `--all` adds the loaded ones
//! that are stopped, which is where "enabled but stopped" is found.
//!
//! cron: Debian's cron logs the start of every job and, only with `-L 4` in its options (`EXTRA_OPTS="-L 5"` in
//! /etc/default/cron), the jobs that end with an error. Without it nothing on the system records a failed job, and
//! this topic says so instead of reporting "no failures".

use super::sys::{self, Finding, Level};
use super::{docker, firewall};
use crate::{color, util};
use std::collections::BTreeMap;
use std::path::Path;

const CMD: &str = "sq linux services";
/// Properties read for every unit (services and timers share the list; a property a unit type lacks is left out).
const PROPS: &str = "Id,Description,LoadState,ActiveState,SubState,UnitFileState,Type,Result,ExecMainStatus,MainPID,NRestarts,\
                     ActiveEnterTimestamp,InactiveEnterTimestamp,InactiveExitTimestamp,ConditionResult,ConditionTimestamp,TriggeredBy,\
                     Unit,LastTriggerUSec,NextElapseUSecRealtime,NextElapseUSecMonotonic";
/// Automatic restarts from which a unit "keeps restarting" …
const LOOP_RESTARTS: u64 = 3;
/// … when the last one was within this many seconds.
const LOOP_WINDOW: i64 = 3_600;
/// A job (`Type=oneshot`) that has been running this long probably hangs.
const STUCK_SECS: i64 = 86_400;
/// A daemon that ends this soon after it started ended on purpose (irqbalance on one CPU), or never worked.
const QUICK_EXIT: i64 = 60;
/// Containers that stopped with an error longer ago than this are leftovers, not news.
const RECENT_SECS: i64 = 7 * 86_400;
/// Lines of a failed unit's own output kept from this many seconds before it failed.
const OUTPUT_WINDOW: i64 = 900;
const MAX_LISTED: usize = 8;
/// Service types that are meant to keep running.
const DAEMON_TYPES: &[&str] = &["simple", "exec", "notify", "notify-reload", "forking", "dbus"];
const CRON_UNITS: &[&str] = &["cron.service", "cronie.service", "crond.service"];
/// cron's `-L` bit for "log the start of every job": the line that says which job a process id belongs to.
const CRON_LOG_START: u32 = 1;
/// cron's `-L` bit for "log jobs that end with an error".
const CRON_LOG_FAILED: u32 = 4;
/// cron's journal lines read at most: the latest ones. A job every minute writes about 1,500 a day.
const CRON_LINES: usize = 20_000;
/// Where job files live besides the crontabs: a file no package owns in one of these is a job of your own.
const CRON_DIRS: &[&str] = &["/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"];

/// How much a failure of a known unit matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Weight {
    /// The server misses something: `✗`.
    Major,
    /// Rarely matters for a server: `⚠`.
    Minor,
    /// Needs hardware or a console: `⚠` on a machine of its own, expected inside a container.
    HostOnly,
}

/// A unit sq can say something about in plain words.
struct Known {
    /// Unit name without its type (`logrotate`), or the template part of an instance (`getty@`).
    unit: &'static str,
    what: &'static str,
    weight: Weight,
}

const fn major(unit: &'static str, what: &'static str) -> Known {
    Known { unit, what, weight: Weight::Major }
}

const fn minor(unit: &'static str, what: &'static str) -> Known {
    Known { unit, what, weight: Weight::Minor }
}

const fn host_only(unit: &'static str, what: &'static str) -> Known {
    Known { unit, what, weight: Weight::HostOnly }
}

const SSHD: &str = "the SSH server: without it nobody logs in over the network";
const WAIT_ONLINE: &str = "waits at boot until the network is up: harmless while the network works";
const CONSOLE: &str = "the login prompt on the console (the provider's web console uses it, SSH does not)";
const E2SCRUB: &str = "checks ext4 filesystems on LVM volumes: without LVM there is nothing to check";
const SMART: &str = "watches the health of physical disks: a virtual disk has nothing to report";
const UBUNTU_NEWS: &str = "downloads Ubuntu's news for the login message";

const KNOWN: &[Known] = &[
    major("ssh", SSHD),
    major("sshd", SSHD),
    major("cron", "runs the scheduled jobs in the crontabs"),
    major("docker", "runs the containers"),
    major("containerd", "starts and stops the containers for Docker"),
    major("ufw", "loads the firewall rules at boot: while it fails, the firewall is off after a reboot (sq linux firewall)"),
    major("apparmor", "loads the AppArmor profiles at boot: while it fails, programs run unconfined (sq linux sysctl)"),
    major("logrotate", "rotates the log files under /var/log: while it fails, they grow without limit"),
    major("certbot", "renews the HTTPS certificates (Let's Encrypt): while it fails, they run out"),
    major("apt-daily", "downloads the package lists for the automatic security updates (sq linux updates)"),
    major("apt-daily-upgrade", "installs the automatic security updates (sq linux updates)"),
    major("unattended-upgrades", "installs the automatic security updates (sq linux updates)"),
    major("systemd-resolved", "answers the DNS lookups of this server"),
    major("systemd-timesyncd", "keeps the clock in sync (sq linux time)"),
    major("chrony", "keeps the clock in sync (sq linux time)"),
    major("systemd-journald", "collects the logs (sq linux journal)"),
    major("networking", "brings up the network interfaces at boot"),
    major("systemd-networkd", "configures the network"),
    major("fail2ban", "bans addresses after repeated failed logins"),
    minor("systemd-networkd-wait-online", WAIT_ONLINE),
    minor("NetworkManager-wait-online", WAIT_ONLINE),
    minor("ifupdown-wait-online", WAIT_ONLINE),
    minor("container-getty@", CONSOLE),
    minor("man-db", "rebuilds the index of the manual pages"),
    minor("systemd-tmpfiles-clean", "removes old temporary files"),
    minor("dpkg-db-backup", "keeps a daily copy of the package database"),
    minor("fwupd-refresh", "looks for firmware updates: a virtual machine has no firmware to update"),
    minor("motd-news", UBUNTU_NEWS),
    minor("apt-news", UBUNTU_NEWS),
    minor("esm-cache", UBUNTU_NEWS),
    host_only("getty@", CONSOLE),
    host_only("serial-getty@", CONSOLE),
    host_only("console-getty", CONSOLE),
    host_only("systemd-modules-load", "loads extra kernel modules at boot"),
    host_only("systemd-binfmt", "registers extra program formats with the kernel"),
    host_only("smartmontools", SMART),
    host_only("smartd", SMART),
    host_only("fstrim", "tells the disk which blocks are free again"),
    host_only("e2scrub_all", E2SCRUB),
    host_only("e2scrub_reap", E2SCRUB),
];

fn known(id: &str) -> Option<&'static Known> {
    let name = id.rsplit_once('.').map(|(n, _)| n).unwrap_or(id);
    let template = name.split_once('@').map(|(t, _)| format!("{}@", t));
    KNOWN.iter().find(|k| k.unit == name || template.as_deref() == Some(k.unit))
}

/// A console login prompt: systemd starts a new one after every logout, by design.
fn is_getty(id: &str) -> bool {
    ["getty@", "serial-getty@", "container-getty@", "console-getty."].iter().any(|p| id.starts_with(p))
}

/// Timers whose job matters when they are switched off: (unit file, what then happens).
const WATCHED_TIMERS: &[(&str, &str)] = &[
    ("logrotate.timer", "the log files under /var/log are no longer rotated: they grow without limit"),
    ("certbot.timer", "the HTTPS certificates (Let's Encrypt) are no longer renewed: they run out"),
];

/// A service that a server in a data centre has no use for.
struct Unneeded {
    /// The service, without `.service`.
    unit: &'static str,
    /// Other units of it, and the ones that would start it again (sockets, paths): switched off with it.
    related: &'static [&'static str],
    /// The processes that hold its listening sockets.
    processes: &'static [&'static str],
    /// Its ports: a socket systemd holds for it (socket activation) shows no process of its own.
    ports: &'static [u16],
    what: &'static str,
}

const UNNEEDED: &[Unneeded] = &[
    Unneeded {
        unit: "exim4",
        related: &[],
        processes: &["exim4"],
        ports: &[25],
        what: "the mail server Debian installs by default, set up for mail inside this server only: nothing here can send mail \
               to the outside through it",
    },
    Unneeded {
        unit: "rpcbind",
        related: &["rpcbind.socket"],
        processes: &["rpcbind"],
        ports: &[111],
        what: "the port mapper for NFS file shares: without NFS nothing uses it, and it is misused to amplify attack traffic",
    },
    Unneeded {
        unit: "avahi-daemon",
        related: &["avahi-daemon.socket"],
        processes: &["avahi-daemon"],
        ports: &[5353],
        what: "it announces this machine on the local network (zeroconf): made for desktops and home networks",
    },
    Unneeded {
        unit: "cups",
        related: &["cups.socket", "cups.path", "cups-browsed.service"],
        processes: &["cupsd", "cups-browsed"],
        ports: &[631],
        what: "the printing service: a server has no printer",
    },
    Unneeded {
        unit: "ModemManager",
        related: &[],
        processes: &[],
        ports: &[],
        what: "it manages mobile broadband modems (3G/4G sticks): a server has none",
    },
];

// ---------------------------------------------------------------------------------------------------------------------
// Units (`systemctl show`)
// ---------------------------------------------------------------------------------------------------------------------

/// One unit as `systemctl show` describes it. Timestamps are local wall-clock seconds (see `stamp`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Unit {
    /// `nginx.service`, `logrotate.timer`.
    pub id: String,
    pub description: String,
    /// `loaded`, `not-found`, `masked`, …
    pub load: String,
    /// `active`, `inactive`, `failed`, `activating`, `deactivating`.
    pub active: String,
    /// `running`, `exited`, `dead`, `failed`, `auto-restart`, `start`, `waiting`, …
    pub sub: String,
    /// `enabled`, `disabled`, `static`, `masked`, `generated`, …
    pub file_state: String,
    /// `Type=` of a service: `simple`, `notify`, `forking`, `oneshot`, …
    pub kind: String,
    /// `success`, `exit-code`, `signal`, `core-dump`, `timeout`, `start-limit-hit`, `oom-kill`, …
    pub result: String,
    /// `ExecMainStatus`: the exit code, or the signal number when a signal ended it.
    pub main_status: i64,
    /// `MainPID` of a running service (0: none).
    pub main_pid: u32,
    /// `NRestarts`: automatic restarts (`Restart=`) since the unit was last started by hand or at boot.
    pub restarts: u64,
    pub active_enter: Option<i64>,
    pub inactive_enter: Option<i64>,
    pub inactive_exit: Option<i64>,
    /// `ConditionResult=yes`: the unit's conditions held when it was last started.
    pub condition: bool,
    /// A start was attempted since boot (`ConditionTimestamp` is set).
    pub condition_checked: bool,
    /// The units that start this one (`docker.socket`, `logrotate.timer`).
    pub triggered_by: Vec<String>,
    /// Timers: the unit they start.
    pub activates: String,
    pub last_trigger: Option<i64>,
    /// Timers on the calendar: the next run.
    pub next_realtime: Option<i64>,
    /// Timers that count from boot: the next run, in seconds since boot.
    pub next_monotonic: Option<u64>,
}

impl Unit {
    pub fn is_service(&self) -> bool {
        self.id.ends_with(".service")
    }

    /// `nginx` for `nginx.service`.
    pub fn name(&self) -> &str {
        self.id.rsplit_once('.').map(|(n, _)| n).unwrap_or(&self.id)
    }

    /// The timer that starts this unit: it is a scheduled job.
    pub fn timer(&self) -> Option<&str> {
        self.triggered_by.iter().find(|t| t.ends_with(".timer")).map(String::as_str)
    }

    fn running(&self) -> bool {
        self.active == "active" && self.sub == "running"
    }

    /// Seconds until a timer's next run (`None`: none is planned).
    pub fn next_in(&self, now: i64, uptime: u64) -> Option<i64> {
        let calendar = self.next_realtime.map(|t| t - now);
        let since_boot = self.next_monotonic.map(|m| m as i64 - uptime as i64);
        // a time that is long past is a run that will not come (a timer that fired once after boot)
        let next = match (calendar, since_boot) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        next.filter(|d| *d > -300)
    }
}

/// `Sun 2026-12-13 08:18:01 UTC` (systemctl) or `2026-12-13 08:18:01+0000` (the journal) → local wall-clock seconds:
/// the date and time as written, without the zone. `None` for an empty value or `n/a`.
pub fn stamp(text: &str) -> Option<i64> {
    let mut words = text.split_whitespace().skip_while(|w| !(w.len() == 10 && w.as_bytes()[4] == b'-' && w.as_bytes()[7] == b'-'));
    let days = sys::parse_date_days(words.next()?)?;
    let mut clock = words.next()?.get(..8)?.split(':').map(|p| p.parse::<i64>().ok());
    let (hours, minutes, seconds) = (clock.next()??, clock.next()??, clock.next()??);
    Some(days * 86_400 + hours * 3_600 + minutes * 60 + seconds)
}

/// A systemd time span (`4d 13h 15min 18.628970s`) in whole seconds. `None` for `infinity`, `0` or an empty value,
/// which is how systemd prints "not set".
pub fn span_secs(text: &str) -> Option<u64> {
    let mut total = 0f64;
    for word in text.split_whitespace() {
        let split = word.find(|c: char| c.is_ascii_alphabetic() || c == 'μ')?;
        let (number, unit) = word.split_at(split);
        let scale = match unit {
            "y" => 31_557_600.0,
            "month" => 2_629_800.0,
            "w" => 604_800.0,
            "d" => 86_400.0,
            "h" => 3_600.0,
            "min" => 60.0,
            "s" => 1.0,
            "ms" => 0.001,
            "us" | "μs" => 0.000_001,
            _ => return None,
        };
        total += number.parse::<f64>().ok()? * scale;
    }
    (total >= 1.0).then_some(total as u64)
}

/// Parse `systemctl show <units> -p <props>`: `Key=Value` lines, one block per unit, blocks separated by an empty line.
pub fn parse_units(out: &str) -> Vec<Unit> {
    let mut units = Vec::new();
    let mut unit = Unit::default();
    for line in out.lines().chain(std::iter::once("")) {
        if line.trim().is_empty() {
            let done = std::mem::take(&mut unit);
            if !done.id.is_empty() {
                units.push(done);
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        match key {
            "Id" => unit.id = value.to_string(),
            "Description" => unit.description = value.to_string(),
            "LoadState" => unit.load = value.to_string(),
            "ActiveState" => unit.active = value.to_string(),
            "SubState" => unit.sub = value.to_string(),
            "UnitFileState" => unit.file_state = value.to_string(),
            "Type" => unit.kind = value.to_string(),
            "Result" => unit.result = value.to_string(),
            "ExecMainStatus" => unit.main_status = value.parse().unwrap_or(0),
            "MainPID" => unit.main_pid = value.parse().unwrap_or(0),
            "NRestarts" => unit.restarts = value.parse().unwrap_or(0),
            "ActiveEnterTimestamp" => unit.active_enter = stamp(value),
            "InactiveEnterTimestamp" => unit.inactive_enter = stamp(value),
            "InactiveExitTimestamp" => unit.inactive_exit = stamp(value),
            "ConditionResult" => unit.condition = value == "yes",
            "ConditionTimestamp" => unit.condition_checked = stamp(value).is_some(),
            "TriggeredBy" => unit.triggered_by = value.split_whitespace().map(String::from).collect(),
            "Unit" => unit.activates = value.to_string(),
            "LastTriggerUSec" => unit.last_trigger = stamp(value),
            "NextElapseUSecRealtime" => unit.next_realtime = stamp(value),
            "NextElapseUSecMonotonic" => unit.next_monotonic = span_secs(value),
            _ => {}
        }
    }
    units
}

fn signal_name(number: i64) -> String {
    let name = match number {
        1 => "HUP",
        2 => "INT",
        3 => "QUIT",
        4 => "ILL",
        6 => "ABRT",
        7 => "BUS",
        8 => "FPE",
        9 => "KILL",
        11 => "SEGV",
        13 => "PIPE",
        14 => "ALRM",
        15 => "TERM",
        _ => return format!("signal {}", number),
    };
    format!("SIG{}", name)
}

/// Why a unit failed, from the `Result` systemd recorded.
pub fn failure_reason(u: &Unit) -> String {
    let reason = match u.result.as_str() {
        "exit-code" if u.is_service() => format!("it ended with an error (exit code {})", u.main_status),
        "exit-code" => "it ended with an error".to_string(),
        "signal" if u.is_service() => format!("it was killed ({})", signal_name(u.main_status)),
        "signal" => "it was killed".to_string(),
        "core-dump" if u.is_service() => format!("it crashed ({})", signal_name(u.main_status)),
        "core-dump" => "it crashed".to_string(),
        "oom-kill" => "it was killed for lack of memory (sq linux memory)".to_string(),
        "timeout" => "it did not start or stop in time".to_string(),
        "watchdog" => "it stopped answering (watchdog)".to_string(),
        "start-limit-hit" if u.restarts > 0 => return format!("systemd restarted it {} times in a short time, then gave up", u.restarts),
        "start-limit-hit" => "it was started too often in a short time, so systemd gave up".to_string(),
        // a socket, path or timer: the unit it starts is the one to look at
        "service-start-limit-hit" | "unit-start-limit-hit" => "the service it starts failed too often in a short time".to_string(),
        "trigger-limit-hit" => "it started its service too often in a short time, so systemd stopped it".to_string(),
        "resources" => "systemd could not give it a resource it needs".to_string(),
        "protocol" => "it did not start the way its unit file says".to_string(),
        "" | "success" => "the reason is in its log".to_string(),
        other => format!("{} (see its log)", other),
    };
    match u.restarts {
        0 => reason,
        1 => format!("{}, also after 1 automatic restart", reason),
        n => format!("{}, also after {} automatic restarts", reason, n),
    }
}

/// A unit name as a command argument: quoted when it holds more than the usual characters (`dev-disk-by\x2duuid…`).
fn unit_arg(id: &str) -> String {
    if id.chars().all(|c| c.is_ascii_alphanumeric() || "@._:-".contains(c)) { id.to_string() } else { util::shell_single_quote(id) }
}

/// Text from a log or a unit file, safe to print: terminal escape sequences and control characters are dropped, a
/// long line is cut.
pub fn printable(text: &str, max: usize) -> String {
    let mut out = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // ESC [ … letter: a colour or cursor sequence
            if chars.peek() == Some(&'[') {
                chars.next();
                for x in chars.by_ref() {
                    if ('@'..='~').contains(&x) {
                        break;
                    }
                }
            }
        } else if c == '\t' {
            out.push(' ');
        } else if !c.is_control() {
            out.push(c);
        }
    }
    let out = out.trim();
    if out.chars().count() > max { format!("{}…", out.chars().take(max.saturating_sub(1)).collect::<String>()) } else { out.to_string() }
}

/// The last lines a unit wrote itself, from `journalctl -u <unit> -o short-iso`. systemd's own lines about the unit
/// ("Failed with result 'exit-code'") are left out, and with `until` (when the unit failed) so is everything that is
/// not from the minutes before: lines of an earlier run would explain the wrong failure.
pub fn own_output(journal: &str, until: Option<i64>, keep: usize) -> Vec<String> {
    let mut lines: Vec<String> = journal
        .lines()
        .filter_map(|l| {
            let (ts, ident, msg) = sys::parse_journal_line(l)?;
            if ident == "systemd" || msg.trim().is_empty() {
                return None;
            }
            if let (Some(until), Some(at)) = (until, stamp(&ts.replacen('T', " ", 1)))
                && !(until - OUTPUT_WINDOW..=until + 60).contains(&at)
            {
                return None;
            }
            Some(printable(msg, 160))
        })
        .collect();
    // a unit that fails the same way on every restart writes the same line every time
    lines.dedup();
    lines[lines.len().saturating_sub(keep)..].to_vec()
}

/// `label command` under a finding. This topic changes nothing itself: every finding names its own command, and
/// they are not chained into one `fix:` line, because each is a decision of its own.
fn cmd_line(label: &str, command: &str) -> String {
    format!("{} {}", color::gray(label), color::yellow(command))
}

fn journal_hint(id: &str) -> String {
    cmd_line("the log:", &sys::sudo(&format!("journalctl -u {} -n 30 --no-pager", unit_arg(id))))
}

// ---------------------------------------------------------------------------------------------------------------------
// cron
// ---------------------------------------------------------------------------------------------------------------------

/// A cron job whose last run failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronFailure {
    pub user: String,
    pub command: String,
    /// `exit status 1`, `signal 9`.
    pub status: String,
    /// How many runs in a row failed, up to the last one.
    pub streak: usize,
    /// When it last failed (`2026-12-13 03:00`).
    pub last: String,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Cron {
    /// The cron daemon is installed (`cron.service`; cronie's units count too).
    pub installed: bool,
    pub unit: String,
    pub active: bool,
    pub enabled: bool,
    /// Job lines in /etc/crontab and /etc/cron.d.
    pub entries: usize,
    /// Accounts with a crontab of their own (`None`: the folder needs root).
    pub user_tabs: Option<usize>,
    /// Job files no package owns, in /etc/cron.d and the /etc/cron.{hourly,daily,weekly,monthly} folders.
    pub own_files: usize,
    /// The running cron's `-L` value. Debian's default, 1, logs only that a job started.
    pub log_level: u32,
    /// cron writes the jobs that end with an error to the journal, and which job each one was (`-L` with 4 and 1 in
    /// it, e.g. 5).
    pub logs_failures: bool,
    /// Since when this cron runs (local wall-clock seconds): only its own runs are read. An earlier cron may have
    /// been started without that option, and every run it logged would look fine.
    pub since: Option<i64>,
    /// Set when more lines exist than were read: the time of the oldest one read (`2026-12-10 03:00`). Runs before it
    /// were not looked at.
    pub read_from: Option<String>,
    /// Jobs whose last run failed (`None`: not known, because failures are not logged or the journal needs root).
    pub failures: Option<Vec<CronFailure>>,
}

/// Job lines of a system crontab (`/etc/crontab`, `/etc/cron.d/*`): they start with the minute field or an `@when`.
/// Comments and `NAME=value` settings are not jobs.
pub fn cron_job_lines(content: &str) -> usize {
    content.lines().map(str::trim_start).filter(|l| l.starts_with(|c: char| c.is_ascii_digit() || c == '*' || c == '@')).count()
}

/// The `-L` value among cron's arguments (`-L 5`, `-L5`); 1 without one, which logs only the start of each job.
pub fn cron_log_level(args: &[&str]) -> u32 {
    let mut level = 1;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if let Some(rest) = arg.strip_prefix("-L") {
            let value = if rest.is_empty() { args.next().copied().unwrap_or("") } else { rest };
            level = value.parse().unwrap_or(level);
        }
    }
    level
}

/// `test -x /usr/bin/certbot -a ! -d /run/systemd/system && …`: a job that begins with a test ends with status 1
/// whenever the test says no. Several of Debian's own jobs are written that way, and it is no failure.
fn starts_with_test(command: &str) -> bool {
    let c = command.trim_start();
    ["test ", "[ ", "[[ ", "command -v ", "which "].iter().any(|p| c.starts_with(p))
}

/// The jobs whose last run failed, from cron's own journal lines (`journalctl -t CRON SYSLOG_FACILITY=9`).
///
/// A job logs its start under its own process id, and cron logs the failure under the id of the process that
/// waited for it, naming the job's id in the text:
/// `… CRON[1712]: (root) CMD (/usr/local/bin/backup.sh)`
/// `… CRON[1704]: (CRON) error (grandchild #1712 failed with exit status 3)`
pub fn parse_cron_journal(out: &str) -> Vec<CronFailure> {
    struct Job {
        user: String,
        command: String,
        last_pid: String,
        last_failed: bool,
        streak: usize,
        status: String,
        last: String,
    }
    let mut jobs: Vec<Job> = Vec::new();
    for line in out.lines() {
        let mut words = line.splitn(4, ' ');
        let (Some(ts), Some(_host), Some(ident), Some(msg)) = (words.next(), words.next(), words.next(), words.next()) else {
            continue;
        };
        let Some(logger) = ident.strip_prefix("CRON[").and_then(|r| r.strip_suffix("]:")) else {
            continue;
        };
        let Some((who, rest)) = msg.strip_prefix('(').and_then(|m| m.split_once(") ")) else {
            continue;
        };
        if let Some(command) = rest.strip_prefix("CMD (").and_then(|c| c.strip_suffix(')')) {
            // with 8 in `-L`, cron itself logs the start and puts the job's id in front: `CMD ([1712] /bin/true)`
            let (pid, command) = match command.strip_prefix('[').and_then(|c| c.split_once("] ")) {
                Some((pid, command)) if !pid.is_empty() && pid.chars().all(|c| c.is_ascii_digit()) => (pid, command),
                _ => (logger, command),
            };
            // the system uses a process id again after a while: from here on it belongs to this run only
            for other in jobs.iter_mut().filter(|j| j.last_pid == pid) {
                other.last_pid.clear();
            }
            match jobs.iter_mut().find(|j| j.user == who && j.command == command) {
                Some(job) => {
                    // the run before this one ended without an error line: the row of failures is over
                    if !job.last_failed {
                        job.streak = 0;
                    }
                    job.last_pid = pid.to_string();
                    job.last_failed = false;
                }
                None => jobs.push(Job {
                    user: who.to_string(),
                    command: command.to_string(),
                    last_pid: pid.to_string(),
                    last_failed: false,
                    streak: 0,
                    status: String::new(),
                    last: String::new(),
                }),
            }
        } else if who == "CRON"
            && let Some((pid, what)) = rest.strip_prefix("error (grandchild #").and_then(|d| d.split_once(' '))
        {
            // `failed with exit status 3)`, `terminated by signal 9, dumped core)`
            let status = what.trim_end_matches(')').trim_start_matches("failed with ").trim_start_matches("terminated by ");
            let Some(job) = jobs.iter_mut().find(|j| !pid.is_empty() && j.last_pid == pid) else {
                continue;
            };
            if status == "exit status 1" && starts_with_test(&job.command) {
                continue;
            }
            job.last_failed = true;
            job.streak += 1;
            job.status = status.to_string();
            job.last = sys::short_time(ts);
        }
    }
    jobs.into_iter()
        .filter(|j| j.last_failed)
        .map(|j| CronFailure { user: j.user, command: j.command, status: j.status, streak: j.streak, last: j.last })
        .collect()
}

/// As many lines came back as were asked for, so older runs were cut off: the time of the oldest line read.
pub fn cron_read_from(out: &str, cap: usize) -> Option<String> {
    if out.lines().count() < cap {
        return None;
    }
    out.lines().next().and_then(|l| l.split(' ').next()).map(sys::short_time)
}

/// `exit status 137` → `exit status 137, killed by SIGKILL`: the shell that ran the job reports a signal as 128 + its number.
fn cron_status(status: &str) -> String {
    match status.strip_prefix("exit status ").and_then(|n| n.parse::<i64>().ok()) {
        Some(n) if (129..=159).contains(&n) => format!("{}, killed by {}", status, signal_name(n - 128)),
        _ => status.to_string(),
    }
}

/// How many of `files` no package owns, given `dpkg-query -S <files>` (`cron: /etc/cron.d/.placeholder`).
pub fn unowned_files(files: &[String], dpkg: &str) -> usize {
    files.iter().filter(|f| !dpkg.lines().any(|l| l.rsplit_once(": ").is_some_and(|(_, path)| path == f.as_str()))).count()
}

fn own_cron_files() -> usize {
    let mut files: Vec<String> = Vec::new();
    for dir in CRON_DIRS {
        if let Ok(entries) = std::fs::read_dir(dir) {
            files.extend(
                entries
                    .flatten()
                    .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
                    .map(|e| e.path().to_string_lossy().into_owned()),
            );
        }
    }
    if files.is_empty() {
        return 0;
    }
    let args: Vec<String> = files.iter().map(|f| util::shell_single_quote(f)).collect();
    unowned_files(&files, &util::exec(&format!("dpkg-query -S {} 2>/dev/null", args.join(" ")), false, false).1)
}

/// cron's `-L` value: from the running daemon's command line, or from `EXTRA_OPTS` in /etc/default/cron.
fn running_cron_log_level(unit: &Unit) -> u32 {
    if unit.main_pid > 0
        && let Ok(raw) = std::fs::read(format!("/proc/{}/cmdline", unit.main_pid))
    {
        let text = String::from_utf8_lossy(&raw).into_owned();
        return cron_log_level(&text.split('\0').collect::<Vec<_>>());
    }
    let defaults = std::fs::read_to_string("/etc/default/cron").unwrap_or_default();
    let opts = defaults.lines().filter_map(|l| l.trim().strip_prefix("EXTRA_OPTS=")).next_back().unwrap_or("");
    cron_log_level(&opts.trim_matches(|c| c == '"' || c == '\'').split_whitespace().collect::<Vec<_>>())
}

fn load_cron(unit: &Unit) -> Cron {
    let mut entries = std::fs::read_to_string("/etc/crontab").map(|c| cron_job_lines(&c)).unwrap_or(0);
    if let Ok(dir) = std::fs::read_dir("/etc/cron.d") {
        entries += dir.flatten().filter_map(|e| std::fs::read_to_string(e.path()).ok()).map(|c| cron_job_lines(&c)).sum::<usize>();
    }
    let active = unit.active == "active";
    // only Debian's cron writes these lines; cronie (`cronie.service`, `crond.service`) has no such option
    let log_level = if active && unit.id == "cron.service" { running_cron_log_level(unit) } else { 0 };
    // a failure line names a process id only: without the start lines nothing says which job that was
    let logs_failures = log_level & CRON_LOG_FAILED != 0 && log_level & CRON_LOG_START != 0;
    // facility 9 is cron itself: the PAM session lines of every run (authpriv) would fill the lines read
    let since = unit.active_enter.map(|t| format!("'{}'", stamp_full(t))).unwrap_or_else(|| "-31d".to_string());
    let journal = if logs_failures {
        sys::read_journal(&format!("-t CRON SYSLOG_FACILITY=9 --since={} -n {} -o short-iso", since, CRON_LINES))
            .filter(|(_, complete)| *complete)
            .map(|(out, _)| out)
    } else {
        None
    };
    Cron {
        installed: true,
        unit: unit.id.clone(),
        active,
        enabled: unit.file_state == "enabled",
        entries,
        user_tabs: sys::exec_root_noninteractive("ls -A /var/spool/cron/crontabs")
            .map(|o| o.lines().filter(|l| !l.trim().is_empty()).count()),
        own_files: own_cron_files(),
        log_level,
        logs_failures,
        since: unit.active_enter,
        read_from: journal.as_deref().and_then(|out| cron_read_from(out, CRON_LINES)),
        failures: journal.as_deref().map(parse_cron_journal),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Default, Clone, PartialEq)]
pub struct ServicesState {
    /// systemd runs this system (`/run/systemd/system` exists).
    pub systemd: bool,
    /// `systemctl is-system-running`: `running`, `degraded` (a unit failed), `starting`, `maintenance`, …
    pub system: String,
    /// Local wall-clock seconds: the clock the unit timestamps are in.
    pub now: i64,
    /// Seconds since boot (some timers count from there).
    pub uptime: u64,
    /// Unix time (Docker's timestamps).
    pub epoch: i64,
    /// Every loaded service, the stopped ones too.
    pub services: Vec<Unit>,
    /// Every loaded timer.
    pub timers: Vec<Unit>,
    /// Sockets and paths of the services a VPS does not need, and failed units that are neither service nor timer.
    pub others: Vec<Unit>,
    /// Failed units of every type.
    pub failed: Vec<Unit>,
    /// The last lines a failed service wrote itself, per unit.
    pub output: BTreeMap<String, Vec<String>>,
    /// (unit file, state) of every timer: `enabled`, `disabled`, `static`, `masked`.
    pub timer_files: Vec<(String, String)>,
    pub listeners: Vec<firewall::Listener>,
    pub cron: Cron,
    /// Certificates certbot has to renew (`/etc/letsencrypt/renewal/*.conf`).
    pub certbot_renewals: usize,
    /// NFS is in use here (a mount, an fstab line, the NFS server): rpcbind is needed then.
    pub nfs: bool,
    /// exim4 as Debian installs it: mail inside this server only (`dc_eximconfig_configtype='local'`).
    pub exim_local: bool,
    pub docker_installed: bool,
    pub docker_running: bool,
    /// `None`: Docker is not running, or can't be asked (root or the docker group).
    pub containers: Option<Vec<docker::Container>>,
    /// Container guest (docker, lxc, …).
    pub container: Option<String>,
}

fn systemctl(args: &str) -> String {
    util::exec(&format!("systemctl {} 2>/dev/null", args), false, false).1
}

/// The loaded units among `names` and those matching `glob`, each once. `--all`: a glob alone leaves out the loaded
/// units that are stopped.
fn show_units(names: &[String], glob: Option<&str>) -> Vec<Unit> {
    // `name@.timer` is a template, not a unit: systemctl refuses the whole command for it
    let mut args: Vec<String> = names.iter().filter(|n| !n.contains("@.")).map(|n| util::shell_single_quote(n)).collect();
    args.extend(glob.map(util::shell_single_quote));
    if args.is_empty() {
        return Vec::new();
    }
    let mut units: Vec<Unit> = Vec::new();
    for u in parse_units(&systemctl(&format!("show --all {} -p {} --no-pager", args.join(" "), PROPS))) {
        if u.load == "loaded" && !units.iter().any(|x| x.id == u.id) {
            units.push(u);
        }
    }
    units
}

/// `/proc/mounts` and `/etc/fstab` lines of type nfs, nfs4 or nfsd.
pub fn nfs_in_use(mounts: &str, fstab: &str) -> bool {
    mounts
        .lines()
        .chain(fstab.lines())
        .filter(|l| !l.trim_start().starts_with('#'))
        .any(|l| l.split_whitespace().nth(2).is_some_and(|t| t.starts_with("nfs")))
}

/// `/etc/exim4/update-exim4.conf.conf` says `dc_eximconfig_configtype='local'`: local delivery only, Debian's default.
pub fn exim_local_only(conf: &str) -> bool {
    conf.lines()
        .filter_map(|l| l.trim().strip_prefix("dc_eximconfig_configtype="))
        .next_back()
        .is_some_and(|v| v.trim_matches(|c| c == '\'' || c == '"') == "local")
}

pub fn load_state() -> ServicesState {
    let mut s = ServicesState { container: sys::container_guest(), ..Default::default() };
    s.systemd = Path::new("/run/systemd/system").exists() && sys::command_exists("systemctl");
    if !s.systemd {
        return s;
    }
    s.system = systemctl("is-system-running").trim().to_string();
    s.now = stamp(&util::exec("date '+%Y-%m-%d %H:%M:%S'", false, false).1).unwrap_or(0);
    s.uptime = std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|u| u.split_whitespace().next().and_then(|v| v.parse::<f64>().ok()))
        .map(|u| u as u64)
        .unwrap_or(0);
    s.epoch = sys::epoch_now() as i64;

    let failed: Vec<String> = systemctl("list-units --state=failed --all --plain --no-legend --no-pager")
        .lines()
        .filter_map(|l| l.split_whitespace().find(|w| w.contains('.')))
        .map(String::from)
        .collect();

    // units that may not be in memory are named: a disabled cron, a stopped Docker, what a VPS does not need
    let mut named: Vec<String> = UNNEEDED.iter().map(|x| format!("{}.service", x.unit)).collect();
    named.extend(UNNEEDED.iter().flat_map(|x| x.related.iter()).filter(|r| r.ends_with(".service")).map(|r| r.to_string()));
    named.extend(CRON_UNITS.iter().map(|u| u.to_string()));
    named.extend(["docker.service", "nfs-server.service", "nfs-kernel-server.service"].map(String::from));
    s.services = show_units(&named, Some("*.service"));

    s.timer_files = systemctl("list-unit-files --type=timer --no-legend --no-pager")
        .lines()
        .filter_map(|l| {
            let mut words = l.split_whitespace();
            Some((words.next()?.to_string(), words.next()?.to_string()))
        })
        .collect();
    let enabled: Vec<String> = s.timer_files.iter().filter(|(_, state)| state == "enabled").map(|(name, _)| name.clone()).collect();
    s.timers = show_units(&enabled, Some("*.timer"));

    let mut other: Vec<String> =
        UNNEEDED.iter().flat_map(|x| x.related.iter()).filter(|r| !r.ends_with(".service")).map(|r| r.to_string()).collect();
    other.extend(failed.iter().filter(|n| !n.ends_with(".service") && !n.ends_with(".timer")).cloned());
    s.others = show_units(&other, None);

    s.failed = failed
        .iter()
        .map(|name| {
            let found = s.services.iter().chain(&s.timers).chain(&s.others).find(|u| u.id == *name).cloned();
            found.unwrap_or_else(|| Unit { id: name.clone(), load: "loaded".into(), active: "failed".into(), ..Default::default() })
        })
        .collect();
    for u in s.failed.iter().filter(|u| u.is_service()).take(5) {
        if let Some((out, _)) = sys::read_journal(&format!("-u {} -n 40 -o short-iso", util::shell_single_quote(&u.id))) {
            let lines = own_output(&out, u.inactive_enter, 2);
            if !lines.is_empty() {
                s.output.insert(u.id.clone(), lines);
            }
        }
    }

    if let Some(unit) = s.services.iter().find(|u| CRON_UNITS.contains(&u.id.as_str())) {
        s.cron = load_cron(unit);
    }
    s.listeners = firewall::listening_sockets();
    s.certbot_renewals = std::fs::read_dir("/etc/letsencrypt/renewal")
        .map(|d| d.flatten().filter(|e| e.file_name().to_string_lossy().ends_with(".conf")).count())
        .unwrap_or(0);
    let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
    s.nfs = nfs_in_use(&read("/proc/mounts"), &read("/etc/fstab"))
        || s.services.iter().any(|u| u.id.starts_with("nfs-") && u.id.contains("server") && u.active == "active");
    s.exim_local = exim_local_only(&read("/etc/exim4/update-exim4.conf.conf"));

    s.docker_installed = docker::installed();
    // asking a stopped Docker would start it (socket activation): only a running one is asked
    s.docker_running = s.docker_installed && s.services.iter().any(|u| u.id == "docker.service" && u.active == "active");
    s.containers = if s.docker_running { docker::list_containers() } else { None };
    s
}

// ---------------------------------------------------------------------------------------------------------------------
// Rendering & review (pure)
// ---------------------------------------------------------------------------------------------------------------------

/// `2026-12-13 08:18` for local wall-clock seconds.
fn stamp_label(t: i64) -> String {
    let (days, rest) = (t.div_euclid(86_400), t.rem_euclid(86_400));
    format!("{} {:02}:{:02}", sys::format_date(days), rest / 3_600, rest % 3_600 / 60)
}

/// `2026-12-13 08:18:01`, the form `journalctl --since` reads as local time.
fn stamp_full(t: i64) -> String {
    format!("{}:{:02}", stamp_label(t), t.rem_euclid(60))
}

/// `in 12 min`, `in 5 hours`, `in 3 days`.
fn in_label(secs: i64) -> String {
    match secs {
        s if s < 120 => "in a moment".to_string(),
        s if s < 7_200 => format!("in {} min", s / 60),
        s if s < 172_800 => format!("in {} hours", s / 3_600),
        s => format!("in {} days", s / 86_400),
    }
}

/// `40 min`, `5 hours`, `3 days`: how long something has been going on.
fn span_label(secs: i64) -> String {
    match secs.max(0) {
        s if s < 7_200 => format!("{} min", s / 60),
        s if s < 172_800 => format!("{} hours", s / 3_600),
        s => format!("{} days", s / 86_400),
    }
}

fn failed_finding(s: &ServicesState, u: &Unit) -> Finding {
    let k = known(&u.id);
    let weight = k.map(|k| k.weight).unwrap_or(Weight::Major);
    let when = u.inactive_enter.map(|t| format!(" {}", sys::ago(s.now - t))).unwrap_or_default();
    let job = u.timer().map(|t| format!(", the job of {},", t)).unwrap_or_default();
    let headline = format!("{}{} failed{}: {}", u.id, job, when, failure_reason(u));
    // the table describes services; a socket or timer of the same name is described by its own unit file
    let description = printable(&u.description, 90);
    let what = k
        .filter(|_| u.is_service())
        .map(|k| k.what.to_string())
        .or_else(|| (!description.is_empty() && description != u.id).then_some(description));
    let mut details: Vec<String> = what.iter().map(|w| color::gray(w)).collect();
    if weight == Weight::HostOnly && s.container.is_some() {
        details.push(color::gray("expected inside a container, which has no console, kernel modules or disks of its own"));
        return sys::info(headline).with_details(details);
    }
    let with: Vec<&str> = s.failed.iter().filter(|t| !t.is_service() && u.triggered_by.contains(&t.id)).map(|t| t.id.as_str()).collect();
    if !with.is_empty() {
        details.push(color::gray(&format!("{}, which starts it on demand, is marked as failed with it", with.join(", "))));
    }
    details.extend(s.output.get(&u.id).into_iter().flatten().map(|line| format!("{} {}", color::gray("last output:"), line)));
    details.push(journal_hint(&u.id));
    let id = unit_arg(&u.id);
    details.push(if !u.is_service() || u.kind == "oneshot" || u.timer().is_some() {
        cmd_line("run it again:", &sys::sudo(&format!("systemctl start {}", id)))
    } else {
        cmd_line("after fixing the cause:", &sys::sudo(&format!("systemctl restart {}", id)))
    });
    Finding::new(if weight == Weight::Major { Level::Fail } else { Level::Warn }, headline).with_details(details)
}

fn review_failed(s: &ServicesState, f: &mut Vec<Finding>) {
    match s.system.as_str() {
        "maintenance" => f.push(
            sys::fail("the system is in rescue or emergency mode: most services are not running")
                .with_details(vec![cmd_line("leave it:", &sys::sudo("systemctl default"))]),
        ),
        "starting" if s.uptime > 900 => f.push(
            sys::warn(format!("the system has not finished starting {} after boot: a start job hangs", span_label(s.uptime as i64)))
                .with_details(vec![cmd_line("which one:", "systemctl list-jobs")]),
        ),
        _ => {}
    }
    // a socket or path that is marked failed because the service it starts failed is said under that service
    let listed: Vec<&Unit> =
        s.failed.iter().filter(|t| t.is_service() || !s.failed.iter().any(|u| u.is_service() && u.triggered_by.contains(&t.id))).collect();
    if listed.is_empty() {
        let running = s.services.iter().filter(|u| u.running()).count();
        f.push(sys::ok(format!("no failed units: {} services are running", running)));
        return;
    }
    let found: Vec<Finding> = listed.iter().take(MAX_LISTED).map(|u| failed_finding(s, u)).collect();
    let serious = found.iter().any(|x| x.level >= Level::Warn);
    f.extend(found);
    if listed.len() > MAX_LISTED {
        f.push(sys::info(format!("… and {} more failed units: systemctl --failed", listed.len() - MAX_LISTED)));
    }
    if serious {
        f.push(sys::info(format!(
            "a unit stays marked as failed until it starts again; to clear the mark of one you no longer need: {}",
            sys::sudo("systemctl reset-failed <unit>")
        )));
    }
}

fn review_restarts(s: &ServicesState, f: &mut Vec<Finding>) {
    let mut earlier: Vec<String> = Vec::new();
    for u in s.services.iter().filter(|u| u.restarts > 0 && u.active != "failed" && !is_getty(&u.id)) {
        let last = u.active_enter.map(|t| s.now - t);
        if u.active == "activating" {
            // down right now, between two attempts
            let level = if u.restarts >= LOOP_RESTARTS { Level::Fail } else { Level::Warn };
            let msg = format!("{} keeps crashing: systemd restarted it {} time(s) and it is down again", u.id, u.restarts);
            f.push(Finding::new(level, msg).with_details(vec![journal_hint(&u.id)]));
        } else if u.active == "active" && u.restarts >= LOOP_RESTARTS && last.is_some_and(|d| d < LOOP_WINDOW) {
            let msg = format!(
                "{} keeps restarting: systemd restarted it {} times, the last time {}",
                u.id,
                u.restarts,
                sys::ago(last.unwrap_or(0))
            );
            f.push(sys::warn(msg).with_details(vec![journal_hint(&u.id)]));
        } else if u.active == "active" {
            let when = u.active_enter.map(|t| format!(", last {}", stamp_label(t))).unwrap_or_default();
            earlier.push(format!("{} ({}×{})", u.name(), u.restarts, when));
        }
    }
    if !earlier.is_empty() {
        f.push(sys::info(format!("restarted by systemd after they stopped: {}", earlier.join(", "))));
    }
}

/// Enabled at boot, a daemon, was running since boot, and is stopped now without an error.
fn review_stopped(s: &ServicesState, f: &mut Vec<Finding>) {
    let unneeded = |u: &Unit| UNNEEDED.iter().any(|x| u.name() == x.unit);
    let mut quick: Vec<&str> = Vec::new();
    for u in &s.services {
        // a unit a socket, path or timer starts runs on demand: stopped is its normal state (Docker is looked at below)
        let on_demand = !u.triggered_by.is_empty();
        if u.file_state != "enabled"
            || u.active != "inactive"
            || !DAEMON_TYPES.contains(&u.kind.as_str())
            || on_demand
            || is_getty(&u.id)
            || unneeded(u)
        {
            continue;
        }
        let (Some(started), Some(ended)) = (u.active_enter, u.inactive_enter) else {
            continue;
        };
        if ended < started {
            continue;
        }
        if ended - started < QUICK_EXIT {
            quick.push(u.name());
            continue;
        }
        let id = unit_arg(&u.id);
        f.push(
            sys::warn(format!(
                "{} is enabled but stopped since {} ({}): it was stopped by hand, or ended without an error",
                u.id,
                stamp_label(ended),
                sys::ago(s.now - ended)
            ))
            .with_details(vec![
                cmd_line("start it:", &sys::sudo(&format!("systemctl start {}", id))),
                cmd_line("no longer needed:", &sys::sudo(&format!("systemctl disable {}", id))),
            ]),
        );
    }
    if !quick.is_empty() {
        f.push(sys::info(format!("enabled, but ended on their own right after starting (without an error): {}", quick.join(", "))));
    }
}

/// Scheduled jobs (systemd timers): jobs that never end, timers that are enabled but off, timers switched off for good.
fn review_timers(s: &ServicesState, f: &mut Vec<Finding>) {
    let before = f.len();
    for u in s.services.iter().filter(|u| u.kind == "oneshot" && u.active == "activating" && u.restarts == 0) {
        if let Some(run) = u.inactive_exit.map(|t| s.now - t).filter(|d| *d > STUCK_SECS) {
            f.push(
                sys::warn(format!("{} has been running for {}: a job like this normally ends (it may hang)", u.id, span_label(run)))
                    .with_details(vec![
                        journal_hint(&u.id),
                        cmd_line("stop it:", &sys::sudo(&format!("systemctl stop {}", unit_arg(&u.id)))),
                    ]),
            );
        }
    }
    // enabled means "start at boot": one that was enabled without --now, or stopped by hand, waits for the next reboot
    let off: Vec<&Unit> = s
        .timer_files
        .iter()
        .filter(|(_, state)| state == "enabled")
        .filter_map(|(file, _)| s.timers.iter().find(|t| t.id == *file))
        // waiting for its next run, already reported as failed, or kept off by a condition (fstrim in a container)
        .filter(|t| !matches!(t.active.as_str(), "active" | "failed") && !(t.condition_checked && !t.condition))
        .collect();
    let job = |t: &Unit| if t.activates.is_empty() { "its job".to_string() } else { t.activates.clone() };
    let start =
        |list: &[&Unit]| sys::sudo(&format!("systemctl start {}", list.iter().map(|t| unit_arg(&t.id)).collect::<Vec<_>>().join(" ")));
    match off.as_slice() {
        [] => {}
        [t] => f.push(
            sys::warn(format!("{} is enabled but not running: {} does not run before the next reboot", t.id, job(t)))
                .with_details(vec![cmd_line("start it:", &start(&off))]),
        ),
        list => f.push(
            sys::warn(format!(
                "{} timers are enabled but not running, so their jobs do not run before the next reboot: {}",
                list.len(),
                list.iter().map(|t| format!("{} ({})", t.id, job(t))).collect::<Vec<_>>().join(", ")
            ))
            .with_details(vec![cmd_line("start them:", &start(&off))]),
        ),
    }
    for (timer, consequence) in WATCHED_TIMERS {
        let Some((_, state)) = s.timer_files.iter().find(|(file, _)| file == timer) else {
            continue;
        };
        // certbot without a certificate to renew has no job to miss
        if !matches!(state.as_str(), "disabled" | "masked") || (*timer == "certbot.timer" && s.certbot_renewals == 0) {
            continue;
        }
        let enable = sys::sudo(&format!("systemctl enable --now {}", timer));
        let command =
            if state == "masked" { format!("{} && {}", sys::sudo(&format!("systemctl unmask {}", timer)), enable) } else { enable };
        f.push(
            sys::warn(format!("{} is switched off ({}): {}", timer, state, consequence))
                .with_details(vec![cmd_line("switch it on:", &command)]),
        );
    }
    let active: Vec<&Unit> = s.timers.iter().filter(|t| t.active == "active").collect();
    if f.len() == before && !active.is_empty() {
        let next = active
            .iter()
            .filter_map(|t| t.next_in(s.now, s.uptime).map(|d| (d, *t)))
            .min_by_key(|(d, _)| *d)
            .map(|(d, t)| format!(" (next: {} {})", t.name(), in_label(d)))
            .unwrap_or_default();
        f.push(sys::ok(format!("{} timers wait for their next run{}", active.len(), next)));
    }
}

fn review_cron(s: &ServicesState, f: &mut Vec<Finding>) {
    let c = &s.cron;
    if !c.installed {
        return;
    }
    let tabs = c.user_tabs.map(|n| format!(", {} user crontab(s)", n)).unwrap_or_default();
    let jobs = format!("{} entries in /etc/crontab and /etc/cron.d{}", c.entries, tabs);
    if !c.active {
        // switched off on purpose and nobody has a crontab: Debian's own jobs have timers
        if !c.enabled && c.user_tabs.unwrap_or(0) == 0 {
            f.push(sys::info(format!("cron is switched off: its jobs do not run ({})", jobs)));
        } else {
            f.push(
                sys::warn(format!("cron is installed but not running: its jobs do not run ({})", jobs))
                    .with_details(vec![cmd_line("start it:", &sys::sudo(&format!("systemctl enable --now {}", c.unit)))]),
            );
        }
        return;
    }
    match &c.failures {
        Some(list) if list.is_empty() => {
            // say how far back the answer reaches: a cron that was started a moment ago has seen few runs, and a
            // busy one wrote more lines than were read
            let fine = match (&c.read_from, c.since.map(|t| s.now - t).filter(|d| *d < 86_400)) {
                (Some(from), _) => format!("no job failed on its last run (cron's log was read from {} on)", from),
                (None, Some(d)) => format!("no job failed since cron was started {}", sys::ago(d)),
                (None, None) => "no job failed on its last run".to_string(),
            };
            f.push(sys::ok(format!("cron runs ({}): {}", jobs, fine)));
        }
        Some(list) => {
            for (i, x) in list.iter().take(5).enumerate() {
                let status = cron_status(&x.status);
                let runs = if x.streak > 1 {
                    format!("failed on its last {} runs (the latest {}, {})", x.streak, x.last, status)
                } else {
                    format!("failed on its last run ({}, {})", x.last, status)
                };
                // where the answer is, once
                let details = if i == 0 {
                    vec![color::gray(
                        "what a job prints, cron mails to its user when a mail server is installed and throws away otherwise: to keep \
                         it, end the job's line with  >> /var/log/NAME.log 2>&1",
                    )]
                } else {
                    Vec::new()
                };
                f.push(sys::warn(format!("a cron job of {} {}: {}", x.user, runs, printable(&x.command, 120))).with_details(details));
            }
            if list.len() > 5 {
                f.push(sys::info(format!(
                    "… and {} more cron jobs that failed: {}",
                    list.len() - 5,
                    sys::sudo("journalctl -t CRON SYSLOG_FACILITY=9 -n 200")
                )));
            }
        }
        None if c.logs_failures => {
            f.push(sys::info(format!("cron runs ({}); whether its jobs fail is in the journal, which needs root", jobs)))
        }
        None => {
            f.push(sys::ok(format!("cron runs ({})", jobs)));
            // nothing on the system records a failed job: said only when there are jobs of your own to care about
            let own = c.own_files + c.user_tabs.unwrap_or(0);
            if own > 0 && c.unit == "cron.service" {
                let message = if c.log_level & CRON_LOG_FAILED != 0 {
                    format!(
                        "cron logs that a job failed, but not which job it was (-L {}): failures of your own jobs ({} crontab file(s)) \
                         can't be reported here",
                        c.log_level, own
                    )
                } else {
                    format!(
                        "cron does not record whether a job fails (its default): your own jobs ({} crontab file(s)) can fail unnoticed",
                        own
                    )
                };
                f.push(sys::info(message).with_details(vec![color::gray(&format!(
                    "to have failed jobs reported here: set EXTRA_OPTS=\"-L 5\" in /etc/default/cron, then: {}",
                    sys::sudo("systemctl restart cron")
                ))]));
            }
        }
    }
}

/// Why a container's last run ended.
fn exit_reason(c: &docker::Container) -> String {
    if c.oom_killed {
        return "killed for lack of memory (sq linux memory)".to_string();
    }
    match c.exit_code {
        125 => "exit code 125: Docker could not start it".to_string(),
        126 => "exit code 126: its command cannot be run".to_string(),
        127 => "exit code 127: its command was not found".to_string(),
        134 => "exit code 134: it aborted (SIGABRT)".to_string(),
        137 => "exit code 137: it was killed (SIGKILL)".to_string(),
        139 => "exit code 139: it crashed (SIGSEGV)".to_string(),
        143 => "exit code 143: it was stopped (SIGTERM)".to_string(),
        code => format!("exit code {}", code),
    }
}

/// `docker stop` and a shutdown leave 0, 137 or 143 behind: only other codes, and a kill for lack of memory, mean
/// the container ended by an error of its own.
fn ended_with_error(c: &docker::Container) -> bool {
    c.oom_killed || !matches!(c.exit_code, 0 | 137 | 143)
}

fn review_containers(s: &ServicesState, f: &mut Vec<Finding>) {
    if !s.docker_installed {
        return;
    }
    if !s.docker_running {
        // docker.socket starts it on demand, so the general rule for stopped services leaves it out
        if let Some(u) = s.services.iter().find(|u| u.id == "docker.service")
            && u.file_state == "enabled"
            && u.active == "inactive"
            && let Some(ended) = u.inactive_enter
        {
            f.push(
                sys::warn(format!(
                    "docker.service is enabled but stopped since {} ({}): no container runs",
                    stamp_label(ended),
                    sys::ago(s.now - ended)
                ))
                .with_details(vec![cmd_line("start it:", &sys::sudo("systemctl start docker"))]),
            );
        }
        return;
    }
    let Some(list) = &s.containers else {
        f.push(sys::info("container states need root or the docker group (run without --no-sudo)"));
        return;
    };
    let docker = |args: String| sys::sudo(&format!("docker {}", args));
    let mut found: Vec<Finding> = Vec::new();
    let (mut leftovers, mut restarted): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
    for c in list {
        let log = cmd_line("the log:", &docker(format!("logs --tail 30 {}", c.name)));
        match c.status.as_str() {
            "restarting" => found.push(
                sys::fail(format!(
                    "container {} keeps crashing: Docker restarted it {} time(s), {}",
                    c.name,
                    c.restart_count,
                    exit_reason(c)
                ))
                .with_details(vec![log]),
            ),
            "running" => {
                let since = c.started.map(|t| s.epoch - t);
                if c.restart_count >= LOOP_RESTARTS && since.is_some_and(|d| d < LOOP_WINDOW) {
                    found.push(
                        sys::warn(format!(
                            "container {} keeps restarting: Docker restarted it {} times, the last time {}",
                            c.name,
                            c.restart_count,
                            sys::ago(since.unwrap_or(0))
                        ))
                        .with_details(vec![log.clone()]),
                    );
                } else if c.restart_count > 0 {
                    restarted.push(format!("{} ({}×)", c.name, c.restart_count));
                }
                if c.health == "unhealthy" {
                    found.push(
                        sys::warn(format!(
                            "container {} runs, but its health check fails: the app inside does not answer the way it should",
                            c.name
                        ))
                        .with_details(vec![
                            cmd_line("what the check says:", &docker(format!("inspect --format '{{{{json .State.Health}}}}' {}", c.name))),
                            log,
                        ]),
                    );
                }
            }
            "exited" | "dead" if ended_with_error(c) => {
                let ago = c.finished.map(|t| s.epoch - t);
                let when = ago.map(|d| format!(" {}", sys::ago(d))).unwrap_or_default();
                if ago.is_some_and(|d| d > RECENT_SECS) {
                    leftovers.push(format!("{} ({},{})", c.name, exit_reason(c), when));
                    continue;
                }
                let policy = match c.restart.as_str() {
                    "" | "no" => "it has no restart policy, so it stays down",
                    "on-failure" => "its restart policy (on-failure) gave up",
                    _ => "it was not started again",
                };
                found.push(
                    sys::warn(format!("container {} stopped with an error{}: {}; {}", c.name, when, exit_reason(c), policy)).with_details(
                        vec![
                            log,
                            format!(
                                "{} {} {}",
                                cmd_line("start it:", &docker(format!("start {}", c.name))),
                                color::gray("·"),
                                cmd_line("no longer needed:", &docker(format!("rm {}", c.name)))
                            ),
                        ],
                    ),
                );
            }
            "paused" => found.push(
                sys::info(format!("container {} is paused: it answers nothing until it is unpaused", c.name))
                    .with_details(vec![cmd_line("unpause it:", &docker(format!("unpause {}", c.name)))]),
            ),
            _ => {}
        }
    }
    let quiet = found.is_empty();
    // the worst first, whatever order Docker lists them in
    found.sort_by_key(|x| std::cmp::Reverse(x.level));
    f.extend(found);
    if !restarted.is_empty() {
        f.push(sys::info(format!("restarted by Docker after they stopped: {}", restarted.join(", "))));
    }
    if !leftovers.is_empty() {
        f.push(sys::info(format!(
            "stopped with an error more than 7 days ago: {}: remove what is no longer needed ({})",
            leftovers.join(", "),
            docker("rm <name>".to_string())
        )));
    }
    let running = list.iter().filter(|c| c.running).count();
    if quiet && running > 0 {
        f.push(sys::ok(format!("{} container(s) running, none crashing or unhealthy", running)));
    } else if quiet && !list.is_empty() {
        f.push(sys::info(format!("no container is running ({} stopped)", list.len())));
    }
}

/// Services a VPS has no use for: a warning when they listen for other machines, a note otherwise.
fn review_unneeded(s: &ServicesState, f: &mut Vec<Finding>) {
    for x in UNNEEDED {
        let main = format!("{}.service", x.unit);
        let units: Vec<&Unit> = s.services.iter().chain(&s.others).filter(|u| u.id == main || x.related.contains(&u.id.as_str())).collect();
        let up = |u: &Unit| matches!(u.active.as_str(), "active" | "activating");
        // rpcbind with NFS in use is needed; an exim4 somebody set up to send mail is a mail server on purpose
        if !units.iter().any(|u| up(u)) || (x.unit == "rpcbind" && s.nfs) || (x.unit == "exim4" && !s.exim_local) {
            continue;
        }
        let off: Vec<String> = units.iter().filter(|u| up(u) || u.file_state == "enabled").map(|u| unit_arg(&u.id)).collect();
        let command = sys::sudo(&format!("systemctl disable --now {}", off.join(" ")));
        let mut ports: Vec<u16> = s
            .listeners
            .iter()
            .filter(|l| l.is_public())
            .filter(|l| {
                x.processes.contains(&l.process.as_str()) || (matches!(l.process.as_str(), "" | "systemd") && x.ports.contains(&l.port))
            })
            .map(|l| l.port)
            .collect();
        ports.sort();
        ports.dedup();
        if ports.is_empty() || x.unit == "exim4" {
            f.push(
                sys::info(format!("{} runs: {}", x.unit, x.what))
                    .with_details(vec![cmd_line("if nothing here uses it, switch it off:", &command)]),
            );
        } else {
            let word = if ports.len() == 1 { "port" } else { "ports" };
            let list = ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ");
            f.push(
                sys::warn(format!("{} listens for other machines ({} {}): {}", x.unit, word, list, x.what))
                    .with_details(vec![cmd_line("switch it off:", &command)]),
            );
        }
    }
}

pub fn review(s: &ServicesState) -> Vec<Finding> {
    if !s.systemd {
        return vec![sys::info(match &s.container {
            Some(kind) => format!("systemd does not run here ({} container): services are not checked", kind),
            None => "systemd does not run here: services are not checked".to_string(),
        })];
    }
    let mut f = Vec::new();
    review_failed(s, &mut f);
    review_restarts(s, &mut f);
    review_stopped(s, &mut f);
    review_timers(s, &mut f);
    review_cron(s, &mut f);
    review_containers(s, &mut f);
    review_unneeded(s, &mut f);
    f
}

fn or_dash(text: Option<String>) -> String {
    text.unwrap_or_else(|| color::gray("-"))
}

pub fn render_show(s: &ServicesState) -> String {
    let mut lines = vec![format!("{} {}", color::bold_green("services"), color::gray("background services, scheduled jobs & containers"))];
    if !s.systemd {
        lines.push(sys::row("systemd", color::gray("does not run here: nothing to show")));
        return lines.join("\n");
    }
    lines.push(sys::row(
        "system state",
        match s.system.as_str() {
            "running" => color::green("running"),
            "degraded" => color::yellow(&format!("degraded ({} failed unit(s))", s.failed.len())),
            "" => color::gray("unknown"),
            other => color::yellow(other),
        },
    ));
    let running = s.services.iter().filter(|u| u.running()).count();
    let restarted = s.services.iter().filter(|u| u.restarts > 0 && u.active != "failed" && !is_getty(&u.id)).count();
    let mut summary = format!("{} running", running);
    if !s.failed.is_empty() {
        summary.push_str(&format!(" · {}", color::red(&format!("{} failed", s.failed.len()))));
    }
    if restarted > 0 {
        summary.push_str(&format!(" · {}", color::yellow(&format!("{} restarted by systemd", restarted))));
    }
    lines.push(sys::row("services", summary));
    let active = s.timers.iter().filter(|t| t.active == "active").count();
    lines.push(sys::row("timers", format!("{} waiting for their next run", active)));
    let c = &s.cron;
    lines.push(sys::row(
        "cron",
        match (c.installed, c.active) {
            (false, _) => color::gray("not installed"),
            (true, false) => color::yellow("installed, not running"),
            (true, true) => {
                let tabs = c.user_tabs.map(|n| format!(", {} user crontab(s)", n)).unwrap_or_default();
                let failures = if c.logs_failures { "failed jobs are logged" } else { "failed jobs are not logged" };
                format!(
                    "running {}",
                    color::gray(&format!("· {} entries in /etc/crontab and /etc/cron.d{} · {}", c.entries, tabs, failures))
                )
            }
        },
    ));
    if s.docker_installed {
        lines.push(sys::row(
            "containers",
            match (&s.containers, s.docker_running) {
                (_, false) => color::gray("Docker is not running"),
                (None, true) => color::gray("need root or the docker group"),
                (Some(list), true) => {
                    let up = list.iter().filter(|c| c.running).count();
                    format!("{} running · {} stopped", up, list.len() - up)
                }
            },
        ));
    }

    if !s.failed.is_empty() {
        let rows: Vec<Vec<String>> = s
            .failed
            .iter()
            .map(|u| vec![color::red(&u.id), or_dash(u.inactive_enter.map(|t| sys::ago(s.now - t))), failure_reason(u)])
            .collect();
        lines.push(String::new());
        lines.extend(sys::table(&["failed unit", "since", "why"], &rows));
    }

    let mut shown: Vec<&Unit> = s.services.iter().filter(|u| u.running() || u.active == "activating").collect();
    shown.sort_by(|a, b| a.id.cmp(&b.id));
    if !shown.is_empty() {
        let rows: Vec<Vec<String>> = shown
            .iter()
            .map(|u| {
                let state = if u.running() { color::green("running") } else { color::yellow("starting") };
                let restarts = if u.restarts > 0 { color::yellow(&u.restarts.to_string()) } else { color::gray("-") };
                vec![
                    u.name().to_string(),
                    state,
                    or_dash(u.active_enter.map(|t| sys::ago(s.now - t))),
                    restarts,
                    color::gray(&printable(&u.description, 56)),
                ]
            })
            .collect();
        lines.push(String::new());
        lines.extend(sys::table(&["service", "state", "since", "restarts", "what it is"], &rows));
    }

    if !s.timers.is_empty() {
        let mut timers: Vec<&Unit> = s.timers.iter().collect();
        timers.sort_by(|a, b| a.id.cmp(&b.id));
        let rows: Vec<Vec<String>> = timers
            .iter()
            .map(|t| {
                let state = match t.active.as_str() {
                    "active" => String::new(),
                    "failed" => color::red("failed"),
                    _ if t.condition_checked && !t.condition => color::gray("off here (a condition of the unit)"),
                    _ if t.file_state == "enabled" => color::yellow("enabled, not running"),
                    _ => color::gray("off"),
                };
                vec![
                    t.name().to_string(),
                    t.activates.clone(),
                    or_dash(t.last_trigger.map(|at| sys::ago(s.now - at))),
                    or_dash(t.next_in(s.now, s.uptime).filter(|_| t.active == "active").map(in_label)),
                    state,
                ]
            })
            .collect();
        lines.push(String::new());
        lines.extend(sys::table(&["timer", "starts", "last run", "next run", ""], &rows));
    }

    if let Some(list) = s.containers.as_ref().filter(|l| !l.is_empty()) {
        let rows: Vec<Vec<String>> = list
            .iter()
            .map(|c| {
                let (state, at) = match c.status.as_str() {
                    "running" => (color::green("running"), c.started),
                    "restarting" => (color::red("restarting"), c.finished),
                    "exited" | "dead" if ended_with_error(c) => (color::yellow(&format!("{} ({})", c.status, c.exit_code)), c.finished),
                    "exited" | "dead" => (color::gray(&format!("{} ({})", c.status, c.exit_code)), c.finished),
                    other => (color::gray(other), None),
                };
                let health = match c.health.as_str() {
                    "healthy" => color::green("healthy"),
                    "unhealthy" => color::red("unhealthy"),
                    "" => color::gray("-"),
                    other => color::yellow(other),
                };
                let restarts = if c.restart_count > 0 { color::yellow(&c.restart_count.to_string()) } else { color::gray("-") };
                vec![c.name.clone(), state, or_dash(at.map(|t| sys::ago(s.epoch - t))), restarts, health]
            })
            .collect();
        lines.push(String::new());
        lines.extend(sys::table(&["container", "state", "since", "restarts", "health check"], &rows));
    }
    lines.join("\n")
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
        // options without an action belong to the default one: `sq linux services --no-sudo`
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
    sys::print_review("services", &collect_review());
}

pub fn print_help() {
    let actions = color::bold_green("actions:");
    let common = color::bold_green("common options:");
    let examples = color::bold_green("examples:");
    util::print(format!(
        r#"
info : what should be running and is not: failed services, restart loops, scheduled jobs, containers
usage: sq linux services [show|review] [options]

{actions}
  show      (default) the system state, every running service (since when, automatic restarts), the
            timers with their last and next run, cron, and the containers with their state
  review    failed units, with the reason and the last lines they wrote; services and containers that
            keep restarting; services enabled at boot that are stopped; containers that stopped with an
            error or fail their health check; scheduled jobs: timers that are enabled but not running,
            logrotate / certbot timers switched off, jobs that never end, cron not running, cron jobs
            that fail; services a VPS does not need (rpcbind, avahi, cups, ModemManager, a mail server
            for local mail only)

{common}
  --no-sudo          never ask for the sudo password (the journal, crontabs and containers may be skipped)
  -h, --help         show this help message

note: review only, sq changes nothing here. Each finding names its own command: the one that shows the
      log, starts the unit again, or switches it off. A failed unit stays marked until it starts again
      (or: sudo systemctl reset-failed <unit>).

cron: Debian's cron does not record a job that fails. To have failed jobs reported here, set
      EXTRA_OPTS="-L 5" in /etc/default/cron, then: sudo systemctl restart cron

{examples}
  sq linux services
  sq linux services review
  sq linux review services docker"#
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use firewall::Listener;

    /// 2026-12-14 03:28:40, the "now" of every test.
    fn now() -> i64 {
        stamp("Mon 2026-12-14 03:28:40 UTC").unwrap()
    }

    fn state() -> ServicesState {
        ServicesState { systemd: true, system: "running".into(), now: now(), uptime: 345_165, epoch: 1_797_218_920, ..Default::default() }
    }

    fn service(id: &str, active: &str, sub: &str) -> Unit {
        Unit {
            id: id.into(),
            load: "loaded".into(),
            active: active.into(),
            sub: sub.into(),
            file_state: "enabled".into(),
            kind: "simple".into(),
            result: "success".into(),
            condition: true,
            condition_checked: true,
            active_enter: Some(now() - 86_400),
            ..Default::default()
        }
    }

    fn failed(id: &str, result: &str, status: i64) -> Unit {
        Unit {
            active: "failed".into(),
            sub: "failed".into(),
            result: result.into(),
            main_status: status,
            inactive_enter: Some(now() - 3 * 3_600),
            ..service(id, "failed", "failed")
        }
    }

    fn find<'a>(f: &'a [Finding], start: &str) -> &'a Finding {
        f.iter().find(|x| x.message.starts_with(start)).unwrap_or_else(|| panic!("no finding starts with {:?} in {:#?}", start, f))
    }

    /// The detail lines of a finding, as one text.
    fn details(x: &Finding) -> String {
        x.details.join("\n")
    }

    /// `systemctl show --all` of a Debian 12 server (systemd 252), trimmed.
    const SHOW: &str = "Type=idle\nRestart=always\nResult=start-limit-hit\nNRestarts=20\nMainPID=0\nExecMainStatus=1\n\
Id=getty@tty1.service\nTriggeredBy=\nDescription=Getty on tty1\nLoadState=loaded\nActiveState=failed\nSubState=failed\n\
UnitFileState=enabled\nInactiveExitTimestamp=Sun 2026-12-13 13:11:38 UTC\nActiveEnterTimestamp=Sun 2026-12-13 13:11:38 UTC\n\
InactiveEnterTimestamp=Sun 2026-12-13 13:11:38 UTC\nConditionResult=yes\nConditionTimestamp=Sun 2026-12-13 13:11:38 UTC\n\
\n\
Type=notify\nResult=success\nNRestarts=0\nMainPID=722\nExecMainStatus=0\nId=docker.service\nTriggeredBy=docker.socket\n\
Description=Docker Application Container Engine\nLoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled\n\
InactiveExitTimestamp=Sun 2026-12-13 12:22:05 UTC\nActiveEnterTimestamp=Sun 2026-12-13 12:22:06 UTC\n\
InactiveEnterTimestamp=Sun 2026-12-13 12:22:05 UTC\nConditionResult=yes\nConditionTimestamp=Sat 2026-12-12 15:56:00 UTC\n\
\n\
Id=nosuch.service\nLoadState=not-found\nActiveState=inactive\nUnitFileState=\nConditionResult=no\nConditionTimestamp=\n\
\n\
Unit=systemd-tmpfiles-clean.service\nNextElapseUSecRealtime=\nNextElapseUSecMonotonic=4d 13h 15min 18.628970s\n\
LastTriggerUSec=Sun 2026-12-13 16:11:27 UTC\nResult=success\nId=systemd-tmpfiles-clean.timer\n\
Description=Daily Cleanup of Temporary Directories\nLoadState=loaded\nActiveState=active\nSubState=waiting\nUnitFileState=static\n\
ConditionResult=yes\nConditionTimestamp=Sat 2026-12-12 15:56:00 UTC\n\
\n\
Unit=apt-daily-upgrade.service\nNextElapseUSecRealtime=Mon 2026-12-14 06:04:11 UTC\nNextElapseUSecMonotonic=0\n\
LastTriggerUSec=Sun 2026-12-13 06:36:18 UTC\nResult=success\nId=apt-daily-upgrade.timer\nLoadState=loaded\nActiveState=active\n\
SubState=waiting\nUnitFileState=enabled\nConditionResult=yes\nConditionTimestamp=Sat 2026-12-12 15:56:00 UTC\n\
\n\
Unit=fstrim.service\nId=fstrim.timer\nLoadState=loaded\nActiveState=inactive\nUnitFileState=enabled\nConditionResult=no\n\
ConditionTimestamp=Sat 2026-12-12 15:56:00 UTC\n";

    #[test]
    fn test_stamps_and_spans() {
        let day = sys::parse_date_days("2026-12-13").unwrap() * 86_400;
        assert_eq!(stamp("Sun 2026-12-13 08:18:01 UTC"), Some(day + 8 * 3_600 + 18 * 60 + 1));
        assert_eq!(stamp("Sun 2026-12-13 08:18:01 WIB"), stamp("2026-12-13 08:18:01"), "the zone name is not read");
        assert_eq!(stamp("2026-12-13 08:18:01+0000"), stamp("Sun 2026-12-13 08:18:01 UTC"), "the journal's form");
        assert_eq!((stamp(""), stamp("n/a"), stamp("infinity"), stamp("2026-12-13")), (None, None, None, None));
        assert_eq!(stamp_label(day + 8 * 3_600 + 18 * 60 + 1), "2026-12-13 08:18");
        assert_eq!(stamp_full(day + 8 * 3_600 + 18 * 60 + 1), "2026-12-13 08:18:01");

        assert_eq!(span_secs("4d 13h 15min 18.628970s"), Some(4 * 86_400 + 13 * 3_600 + 15 * 60 + 18));
        assert_eq!(span_secs("1min 30s"), Some(90));
        assert_eq!(span_secs("1w 2d"), Some(9 * 86_400));
        assert_eq!((span_secs("0"), span_secs("infinity"), span_secs(""), span_secs("100ms")), (None, None, None, None));
        assert_eq!(in_label(30), "in a moment");
        assert_eq!(
            (in_label(600), in_label(3 * 3_600), in_label(5 * 86_400)),
            ("in 10 min".into(), "in 3 hours".into(), "in 5 days".into())
        );
        assert_eq!((span_label(2_400), span_label(18_000), span_label(259_200)), ("40 min".into(), "5 hours".into(), "3 days".into()));
    }

    #[test]
    fn test_parse_units() {
        let units = parse_units(SHOW);
        assert_eq!(units.len(), 6);
        let getty = &units[0];
        assert_eq!((getty.id.as_str(), getty.active.as_str(), getty.kind.as_str()), ("getty@tty1.service", "failed", "idle"));
        assert_eq!((getty.result.as_str(), getty.restarts, getty.main_status), ("start-limit-hit", 20, 1));
        assert_eq!(getty.inactive_enter, stamp("2026-12-13 13:11:38"));
        assert!(getty.is_service() && getty.timer().is_none() && getty.triggered_by.is_empty());
        let docker = &units[1];
        assert_eq!((docker.name(), docker.running(), docker.triggered_by.clone()), ("docker", true, vec!["docker.socket".to_string()]));
        assert_eq!((docker.description.as_str(), docker.main_pid), ("Docker Application Container Engine", 722));
        assert!(docker.condition && docker.condition_checked);
        assert_eq!((units[2].load.as_str(), units[2].condition_checked), ("not-found", false));

        // a timer that counts from boot, one on the calendar, one a condition keeps off
        let (tmp, apt, fstrim) = (&units[3], &units[4], &units[5]);
        assert_eq!(
            (tmp.activates.as_str(), tmp.next_realtime, tmp.next_monotonic),
            ("systemd-tmpfiles-clean.service", None, Some(393_318))
        );
        assert_eq!(tmp.next_in(now(), 345_165), Some(393_318 - 345_165));
        assert_eq!(tmp.next_in(now(), 400_000), None, "long past: that run will not come");
        assert_eq!(tmp.last_trigger, stamp("2026-12-13 16:11:27"));
        assert_eq!((apt.next_monotonic, apt.next_in(now(), 345_165)), (None, Some(2 * 3_600 + 35 * 60 + 31)));
        assert!(fstrim.condition_checked && !fstrim.condition && fstrim.next_in(now(), 345_165).is_none());
        assert!(parse_units("").is_empty() && parse_units("no units here").is_empty());
    }

    #[test]
    fn test_failure_reasons() {
        assert_eq!(failure_reason(&failed("a.service", "exit-code", 1)), "it ended with an error (exit code 1)");
        assert_eq!(failure_reason(&failed("a.service", "signal", 9)), "it was killed (SIGKILL)");
        assert_eq!(failure_reason(&failed("a.service", "core-dump", 11)), "it crashed (SIGSEGV)");
        assert_eq!(failure_reason(&failed("a.service", "signal", 44)), "it was killed (signal 44)");
        assert_eq!(failure_reason(&failed("a.service", "oom-kill", 9)), "it was killed for lack of memory (sq linux memory)");
        assert_eq!(failure_reason(&failed("a.service", "timeout", 0)), "it did not start or stop in time");
        // a mount has no main process: its exit code is not known here
        assert_eq!(failure_reason(&failed("mnt-data.mount", "exit-code", 0)), "it ended with an error");
        let socket = failed("docker.socket", "service-start-limit-hit", 0);
        assert_eq!(failure_reason(&socket), "the service it starts failed too often in a short time");
        let mut again = failed("a.service", "exit-code", 1);
        again.restarts = 1;
        assert_eq!(failure_reason(&again), "it ended with an error (exit code 1), also after 1 automatic restart");
        again.restarts = 3;
        assert_eq!(failure_reason(&again), "it ended with an error (exit code 1), also after 3 automatic restarts");
        let mut limit = failed("a.service", "start-limit-hit", 1);
        assert_eq!(failure_reason(&limit), "it was started too often in a short time, so systemd gave up");
        limit.restarts = 20;
        assert_eq!(failure_reason(&limit), "systemd restarted it 20 times in a short time, then gave up");
        assert_eq!(failure_reason(&failed("a.service", "", 0)), "the reason is in its log");
        assert_eq!(failure_reason(&failed("a.service", "exec-condition", 0)), "exec-condition (see its log)");
        assert_eq!(unit_arg("getty@tty1.service"), "getty@tty1.service");
        assert_eq!(unit_arg("dev-disk-by\\x2duuid-1.device"), "'dev-disk-by\\x2duuid-1.device'");
    }

    #[test]
    fn test_review_failed_units() {
        let mut s = state();
        s.services = vec![service("ssh.service", "active", "running"), service("nginx.service", "active", "running")];
        let f = review(&s);
        assert_eq!((f[0].level, f[0].message.as_str()), (Level::Ok, "no failed units: 2 services are running"));
        assert_eq!(sys::worst_level(&f), Level::Ok);

        // a service of yours: the reason, what it is, what it wrote, where to look
        let mut nginx = failed("nginx.service", "exit-code", 1);
        nginx.description = "A high performance web server and a reverse proxy server".into();
        nginx.kind = "forking".into();
        let mut rotate = failed("logrotate.service", "exit-code", 1);
        rotate.kind = "oneshot".into();
        rotate.triggered_by = vec!["logrotate.timer".into()];
        s.failed = vec![nginx, rotate, failed("mnt-data.mount", "exit-code", 0)];
        s.output.insert("nginx.service".into(), vec!["nginx: [emerg] bind() to 0.0.0.0:80 failed (98: Address already in use)".into()]);
        let f = review(&s);
        assert_eq!(f[0].level, Level::Fail);
        assert_eq!(f[0].message, "nginx.service failed 3 hours ago: it ended with an error (exit code 1)");
        assert!(f[0].details[0].contains("A high performance web server"), "{:?}", f[0].details);
        assert!(f[0].details[1].contains("last output:") && f[0].details[1].contains("Address already in use"));
        assert!(f[0].details[2].contains(&sys::sudo("journalctl -u nginx.service -n 30 --no-pager")));
        assert!(
            f[0].details[3].contains("after fixing the cause:") && f[0].details[3].contains(&sys::sudo("systemctl restart nginx.service"))
        );
        assert!(f.iter().all(|x| x.fix.is_none()), "every finding names its own command: no chained fix line");
        // a scheduled job: named as one, explained, and started (not restarted) again
        assert_eq!(f[1].message, "logrotate.service, the job of logrotate.timer, failed 3 hours ago: it ended with an error (exit code 1)");
        assert!(f[1].details[0].contains("rotates the log files under /var/log"));
        assert!(details(&f[1]).contains("run it again:") && details(&f[1]).contains(&sys::sudo("systemctl start logrotate.service")));
        assert_eq!(f[2].message, "mnt-data.mount failed 3 hours ago: it ended with an error");
        assert!(f.iter().any(|x| x.level == Level::Info && x.message.contains("systemctl reset-failed <unit>")));
        assert!(!f.iter().any(|x| x.message.starts_with("no failed units")));

        // more than fits: the rest is counted
        s.failed = (0..11).map(|i| failed(&format!("app{}.service", i), "exit-code", 2)).collect();
        let f = review(&s);
        assert_eq!(f.iter().filter(|x| x.level == Level::Fail).count(), MAX_LISTED);
        assert!(f.iter().any(|x| x.message == "… and 3 more failed units: systemctl --failed"));
    }

    #[test]
    fn test_review_failed_service_with_its_socket() {
        // Docker cannot start: its socket is marked failed with it, and is said under the service
        let mut s = state();
        let mut docker = failed("docker.service", "exit-code", 1);
        docker.restarts = 3;
        docker.kind = "notify".into();
        docker.triggered_by = vec!["docker.socket".into()];
        let mut socket = failed("docker.socket", "service-start-limit-hit", 0);
        socket.description = "Docker Socket for the API".into();
        s.failed = vec![docker, socket.clone()];
        let f = review(&s);
        assert_eq!(f.iter().filter(|x| x.level == Level::Fail).count(), 1, "{:#?}", f);
        assert_eq!(
            f[0].message,
            "docker.service failed 3 hours ago: it ended with an error (exit code 1), also after 3 automatic restarts"
        );
        assert!(f[0].details[0].contains("runs the containers"));
        assert!(f[0].details[1].contains("docker.socket, which starts it on demand, is marked as failed with it"));
        assert!(details(&f[0]).contains(&sys::sudo("systemctl restart docker.service")));

        // the socket alone (the service was cleared): its own unit file describes it, not the service's line
        s.failed = vec![socket];
        let f = review(&s);
        assert_eq!(f[0].message, "docker.socket failed 3 hours ago: the service it starts failed too often in a short time");
        assert!(f[0].details[0].contains("Docker Socket for the API"));
        assert!(details(&f[0]).contains("run it again:") && details(&f[0]).contains(&sys::sudo("systemctl start docker.socket")));
    }

    #[test]
    fn test_review_failed_minor_units() {
        let mut s = state();
        let mut getty = failed("getty@tty1.service", "start-limit-hit", 1);
        getty.restarts = 20;
        s.failed = vec![getty, failed("man-db.service", "exit-code", 1)];
        // on a server of its own: worth a look, not an alarm
        let f = review(&s);
        assert_eq!((f[0].level, f[1].level), (Level::Warn, Level::Warn));
        assert!(f[0].message.starts_with("getty@tty1.service failed 3 hours ago: systemd restarted it 20 times"));
        assert!(f[0].details[0].contains("the login prompt on the console"));
        assert!(f[1].details[0].contains("rebuilds the index of the manual pages"));
        // in a container there is no console: a note. A job that needs no hardware stays a warning
        s.container = Some("docker".into());
        let f = review(&s);
        assert_eq!((f[0].level, f[1].level), (Level::Info, Level::Warn));
        assert!(f[0].details[1].contains("expected inside a container"));
        s.failed.truncate(1);
        let f = review(&s);
        assert!(!f.iter().any(|x| x.message.contains("reset-failed")), "nothing to clear: {:?}", f);
        assert!(sys::worst_level(&f) < Level::Warn);

        assert!(known("systemd-networkd-wait-online.service").is_some_and(|k| k.weight == Weight::Minor));
        assert!(known("serial-getty@ttyS0.service").is_some_and(|k| k.weight == Weight::HostOnly));
        assert!(known("nginx.service").is_none() && known("docker.socket").is_some_and(|k| k.weight == Weight::Major));
    }

    #[test]
    fn test_review_system_state() {
        let mut s = state();
        s.system = "starting".into();
        s.uptime = 300;
        assert!(!review(&s).iter().any(|x| x.message.contains("has not finished starting")), "still booting");
        s.uptime = 7_200;
        let f = review(&s);
        assert!(f[0].level == Level::Warn && f[0].message.starts_with("the system has not finished starting 2 hours after boot"));
        s.system = "maintenance".into();
        assert_eq!(review(&s)[0].level, Level::Fail);
    }

    #[test]
    fn test_review_restart_loops() {
        let mut s = state();
        let mut down = service("api.service", "activating", "auto-restart");
        down.restarts = 14;
        let mut once = service("worker.service", "activating", "auto-restart");
        once.restarts = 1;
        let mut flapping = service("web.service", "active", "running");
        flapping.restarts = 5;
        flapping.active_enter = Some(now() - 600);
        let mut old = service("redis-server.service", "active", "running");
        old.restarts = 2;
        old.active_enter = stamp("2026-12-01 10:11:00");
        // a login prompt is started again after every logout
        let mut getty = service("getty@tty1.service", "active", "running");
        getty.restarts = 9;
        s.services = vec![down, once, flapping, old, getty];
        let f = review(&s);
        let down = find(&f, "api.service keeps crashing: systemd restarted it 14 time(s) and it is down again");
        assert_eq!(down.level, Level::Fail);
        assert!(down.details[0].contains(&sys::sudo("journalctl -u api.service")));
        assert_eq!(find(&f, "worker.service keeps crashing").level, Level::Warn);
        assert_eq!(find(&f, "web.service keeps restarting: systemd restarted it 5 times, the last time 10 min ago").level, Level::Warn);
        let earlier = find(&f, "restarted by systemd after they stopped:");
        assert_eq!(earlier.level, Level::Info);
        assert_eq!(earlier.message, "restarted by systemd after they stopped: redis-server (2×, last 2026-12-01 10:11)");
        assert!(!f.iter().any(|x| x.message.contains("getty")));
    }

    #[test]
    fn test_review_stopped_services() {
        let mut s = state();
        let stopped = |id: &str, ran: i64| Unit {
            active_enter: Some(now() - 2 * 86_400 - ran),
            inactive_enter: Some(now() - 2 * 86_400),
            ..service(id, "inactive", "dead")
        };
        let mut on_demand = stopped("ssh.service", 5_000);
        on_demand.triggered_by = vec!["ssh.socket".into()];
        let mut job = stopped("setup.service", 5_000);
        job.kind = "oneshot".into();
        let mut disabled = stopped("old.service", 5_000);
        disabled.file_state = "disabled".into();
        let mut never = stopped("waiting.service", 5_000);
        never.active_enter = None;
        s.services = vec![
            stopped("redis-server.service", 5_000),
            stopped("irqbalance.service", 2),
            on_demand,
            job,
            disabled,
            never,
            stopped("cups.service", 5_000),
        ];
        let f = review(&s);
        let warned: Vec<&Finding> = f.iter().filter(|x| x.level == Level::Warn).collect();
        assert_eq!(warned.len(), 1, "{:?}", f);
        assert_eq!(
            warned[0].message,
            "redis-server.service is enabled but stopped since 2026-12-12 03:28 (2 days ago): it was stopped by hand, or ended without an error"
        );
        assert!(
            warned[0].details[0].contains("start it:") && warned[0].details[0].contains(&sys::sudo("systemctl start redis-server.service"))
        );
        assert!(
            warned[0].details[1].contains("no longer needed:") && warned[0].details[1].contains("systemctl disable redis-server.service")
        );
        // gone two seconds after it started: by its own choice
        let quick = "enabled, but ended on their own right after starting (without an error): irqbalance";
        assert!(f.iter().any(|x| x.level == Level::Info && x.message == quick));
    }

    #[test]
    fn test_review_timers() {
        let mut s = state();
        s.timers = parse_units(SHOW).into_iter().filter(|u| u.id.ends_with(".timer")).collect();
        s.timer_files = vec![
            ("apt-daily-upgrade.timer".into(), "enabled".into()),
            ("fstrim.timer".into(), "enabled".into()),
            ("systemd-tmpfiles-clean.timer".into(), "static".into()),
        ];
        // all fine: fstrim is kept off by a condition of its unit, which is no finding
        let f = review(&s);
        let waiting = "2 timers wait for their next run (next: apt-daily-upgrade in 2 hours)";
        assert!(f.iter().any(|x| x.level == Level::Ok && x.message == waiting), "{:?}", f);
        assert_eq!(sys::worst_level(&f), Level::Ok);

        // enabled, but stopped by hand or never started
        let timer = |id: &str| Unit {
            id: id.into(),
            load: "loaded".into(),
            active: "inactive".into(),
            file_state: "enabled".into(),
            activates: id.replace(".timer", ".service"),
            ..Default::default()
        };
        s.timers.push(timer("backup.timer"));
        s.timer_files.push(("backup.timer".into(), "enabled".into()));
        let f = review(&s);
        let one = find(&f, "backup.timer is enabled but not running: backup.service does not run before the next reboot");
        assert_eq!(one.level, Level::Warn);
        assert!(one.details[0].contains("start it:") && one.details[0].contains(&sys::sudo("systemctl start backup.timer")));
        assert!(!f.iter().any(|x| x.level == Level::Ok && x.message.contains("timers wait")));
        // several: one finding, one command
        s.timers.push(timer("report.timer"));
        s.timer_files.push(("report.timer".into(), "enabled".into()));
        let f = review(&s);
        let both = find(&f, "2 timers are enabled but not running, so their jobs do not run before the next reboot:");
        assert!(both.message.ends_with("backup.timer (backup.service), report.timer (report.service)"));
        assert!(both.details[0].contains(&sys::sudo("systemctl start backup.timer report.timer")));

        // switched off for good: log rotation always matters, certbot only with a certificate to renew
        s.timer_files
            .extend([("logrotate.timer".to_string(), "disabled".to_string()), ("certbot.timer".to_string(), "masked".to_string())]);
        let f = review(&s);
        let rotate = find(&f, "logrotate.timer is switched off (disabled): the log files under /var/log are no longer rotated");
        assert!(
            rotate.details[0].contains("switch it on:") && rotate.details[0].contains(&sys::sudo("systemctl enable --now logrotate.timer"))
        );
        assert!(!f.iter().any(|x| x.message.starts_with("certbot.timer")), "no certificate, no job to miss");
        s.certbot_renewals = 2;
        let f = review(&s);
        let certbot = find(&f, "certbot.timer is switched off (masked)");
        assert!(certbot.details[0].contains("systemctl unmask certbot.timer && "));
        assert!(certbot.details[0].contains("systemctl enable --now certbot.timer"));

        // a job that never ends
        let mut s = state();
        let mut hung = service("backup.service", "activating", "start");
        hung.kind = "oneshot".into();
        hung.inactive_exit = Some(now() - 3 * 86_400);
        let mut busy = service("apt-daily.service", "activating", "start");
        busy.kind = "oneshot".into();
        busy.inactive_exit = Some(now() - 600);
        s.services = vec![hung, busy];
        let f = review(&s);
        let stuck: Vec<&Finding> = f.iter().filter(|x| x.message.contains("has been running for")).collect();
        assert_eq!(stuck.len(), 1);
        assert_eq!(stuck[0].message, "backup.service has been running for 3 days: a job like this normally ends (it may hang)");
        assert!(stuck[0].details[1].contains("stop it:") && stuck[0].details[1].contains(&sys::sudo("systemctl stop backup.service")));
    }

    /// cron's own journal lines (`-t CRON SYSLOG_FACILITY=9`) of a Debian 12 server running `cron -f -L 5`.
    const CRON_JOURNAL: &str = r#"2026-12-14T03:59:01+0000 vps CRON[1706]: (dev) CMD (/bin/sh -c 'kill -9 $$')
2026-12-14T03:59:01+0000 vps CRON[1707]: (dev) CMD (/srv/report.sh)
2026-12-14T03:59:01+0000 vps CRON[1701]: (CRON) error (grandchild #1706 failed with exit status 137)
2026-12-14T03:59:01+0000 vps CRON[1710]: (root) CMD (/bin/true)
2026-12-14T03:59:01+0000 vps CRON[1712]: (root) CMD (/usr/local/bin/backup.sh --all)
2026-12-14T03:59:01+0000 vps CRON[1714]: (root) CMD (test -x /usr/bin/certbot -a \! -d /run/systemd/system && certbot -q renew)
2026-12-14T03:59:01+0000 vps CRON[1705]: (CRON) error (grandchild #1707 failed with exit status 1)
2026-12-14T03:59:01+0000 vps CRON[1702]: (CRON) error (grandchild #1714 failed with exit status 1)
2026-12-14T03:59:01+0000 vps CRON[1704]: (CRON) error (grandchild #1712 failed with exit status 3)
2026-12-14T03:59:02+0000 vps CRON[1704]: (CRON) info (No MTA installed, discarding output)
2026-12-14T04:00:01+0000 vps CRON[1759]: (root) CMD (/usr/local/bin/backup.sh --all)
2026-12-14T04:00:01+0000 vps CRON[1757]: (dev) CMD (/srv/report.sh)
2026-12-14T04:00:01+0000 vps CRON[1758]: (dev) CMD (/bin/sh -c 'kill -9 $$')
2026-12-14T04:00:01+0000 vps CRON[1761]: (root) CMD (test -x /usr/bin/certbot -a \! -d /run/systemd/system && certbot -q renew)
2026-12-14T04:00:01+0000 vps CRON[1753]: (CRON) error (grandchild #1761 failed with exit status 1)
2026-12-14T04:00:01+0000 vps CRON[1755]: (CRON) error (grandchild #1759 failed with exit status 3)
2026-12-14T04:00:01+0000 vps CRON[1765]: (root) CMD (/bin/true)
2026-12-14T04:00:01+0000 vps CRON[1752]: (CRON) error (grandchild #1758 terminated by signal 9, dumped core)
"#;

    #[test]
    fn test_cron_journal() {
        let job_lines = "# m h dom mon dow user command\nSHELL=/bin/sh\nPATH=/usr/bin\n\n17 * * * * root cd / && run-parts /etc/cron.hourly\n\
                         */5 * * * * www-data php /srv/cron.php\n@reboot root /usr/local/bin/up.sh\n";
        assert_eq!(cron_job_lines(job_lines), 3);
        assert_eq!(cron_job_lines("MAILTO=root\n"), 0);

        // the failure line names the job's process id; the id in front of it is the process that waited
        let failures = parse_cron_journal(CRON_JOURNAL);
        assert_eq!(failures.len(), 2, "{:#?}", failures);
        let killed = &failures[0];
        assert_eq!((killed.user.as_str(), killed.command.as_str()), ("dev", "/bin/sh -c 'kill -9 $$'"));
        assert_eq!((killed.status.as_str(), killed.streak, killed.last.as_str()), ("signal 9, dumped core", 2, "2026-12-14 04:00"));
        let backup = &failures[1];
        assert_eq!((backup.user.as_str(), backup.command.as_str()), ("root", "/usr/local/bin/backup.sh --all"));
        assert_eq!((backup.status.as_str(), backup.streak, backup.last.as_str()), ("exit status 3", 2, "2026-12-14 04:00"));
        // report.sh failed at 03:59 and ran fine at 04:00; /bin/true never failed; a job that begins with a test ends
        // with status 1 when the test says no, which is how Debian's own jobs skip their work under systemd
        assert!(!failures.iter().any(|x| x.command.contains("report.sh") || x.command.contains("certbot") || x.command == "/bin/true"));
        assert!(starts_with_test("[ -x /usr/lib/php/sessionclean ] && /usr/lib/php/sessionclean") && !starts_with_test("/bin/false"));
        // a job that begins with a test and ends with another status did fail
        let tested = "2026-12-14T04:00:01+0000 vps CRON[10]: (root) CMD (test -x /usr/bin/x && /usr/bin/x)\n\
                      2026-12-14T04:00:09+0000 vps CRON[9]: (CRON) error (grandchild #10 failed with exit status 2)\n";
        assert_eq!(parse_cron_journal(tested)[0].status, "exit status 2");
        // with 8 in -L, cron writes the job's id in front of the command
        let with_pid = "2026-12-14T04:00:01+0000 vps CRON[20]: (root) CMD ([21] /bin/false)\n\
                        2026-12-14T04:00:01+0000 vps CRON[20]: (CRON) error (grandchild #21 failed with exit status 1)\n";
        let f = parse_cron_journal(with_pid);
        assert_eq!((f[0].command.as_str(), f[0].streak), ("/bin/false", 1));
        // a streak ends with a run that leaves no error line
        let recovered = "2026-12-14T04:00:01+0000 vps CRON[30]: (root) CMD (/bin/x)\n\
                         2026-12-14T04:00:01+0000 vps CRON[29]: (CRON) error (grandchild #30 failed with exit status 1)\n\
                         2026-12-14T04:01:01+0000 vps CRON[40]: (root) CMD (/bin/x)\n\
                         2026-12-14T04:02:01+0000 vps CRON[50]: (root) CMD (/bin/x)\n\
                         2026-12-14T04:02:01+0000 vps CRON[49]: (CRON) error (grandchild #50 failed with exit status 1)\n";
        assert_eq!(parse_cron_journal(recovered)[0].streak, 1);
        assert!(parse_cron_journal("").is_empty());
        // a process id comes around again: the failure belongs to the run that has it now, not to the job that had
        // it last week
        let reused = "2026-12-07T03:00:01+0000 vps CRON[1712]: (root) CMD (/srv/weekly.sh)\n\
                      2026-12-14T04:00:01+0000 vps CRON[1712]: (root) CMD (/srv/hourly.sh)\n\
                      2026-12-14T04:00:05+0000 vps CRON[1700]: (CRON) error (grandchild #1712 failed with exit status 2)\n";
        let f = parse_cron_journal(reused);
        assert_eq!(f.len(), 1, "{:#?}", f);
        assert_eq!((f[0].command.as_str(), f[0].last.as_str()), ("/srv/hourly.sh", "2026-12-14 04:00"));
        // a failure line without a start line (cut off, or `-L 4` alone) names no job: it is not pinned on another one
        assert!(
            parse_cron_journal("2026-12-14T04:00:05+0000 vps CRON[1700]: (CRON) error (grandchild #99 failed with exit status 2)\n")
                .is_empty()
        );

        // fewer lines than asked for: everything since cron started was read
        assert_eq!(cron_read_from(CRON_JOURNAL, 20_000), None);
        assert_eq!(cron_read_from(CRON_JOURNAL, 18).as_deref(), Some("2026-12-14 03:59"));
        assert_eq!(cron_read_from("", 0), None);

        assert_eq!(cron_log_level(&["/usr/sbin/cron", "-f"]), 1);
        assert_eq!((cron_log_level(&["/usr/sbin/cron", "-f", "-L", "5", ""]), cron_log_level(&["cron", "-L15"])), (5, 15));
        assert_eq!((cron_log_level(&["-L", "0"]), cron_log_level(&["-L"]), cron_log_level(&["-l"])), (0, 1, 1));

        let files = vec!["/etc/cron.d/e2scrub_all".to_string(), "/etc/cron.d/backup".to_string(), "/etc/cron.daily/dpkg".to_string()];
        assert_eq!(unowned_files(&files, "e2fsprogs: /etc/cron.d/e2scrub_all\ndpkg: /etc/cron.daily/dpkg\n"), 1);
        assert_eq!(unowned_files(&files, ""), 3);
    }

    #[test]
    fn test_review_cron() {
        let mut s = state();
        assert!(!review(&s).iter().any(|x| x.message.contains("cron")), "no cron installed, nothing to say");
        // Debian's default: nothing records a failed job. No claim, and no hint without jobs of your own
        s.cron = Cron {
            installed: true,
            unit: "cron.service".into(),
            active: true,
            enabled: true,
            entries: 6,
            user_tabs: Some(0),
            ..Default::default()
        };
        let f = review(&s);
        let runs = "cron runs (6 entries in /etc/crontab and /etc/cron.d, 0 user crontab(s))";
        assert!(f.iter().any(|x| x.level == Level::Ok && x.message == runs));
        assert!(!f.iter().any(|x| x.message.contains("does not record")), "{:?}", f);
        s.cron.user_tabs = Some(1);
        s.cron.own_files = 2;
        let f = review(&s);
        let hint = find(&f, "cron does not record whether a job fails (its default): your own jobs (3 crontab file(s)) can fail unnoticed");
        assert_eq!(hint.level, Level::Info);
        assert!(hint.details[0].contains("EXTRA_OPTS=\"-L 5\" in /etc/default/cron") && hint.details[0].contains("systemctl restart cron"));
        assert!(!f.iter().any(|x| x.message.contains("no job failed")), "that would be a guess: {:?}", f);
        // `-L 4` alone logs the failures, but not which job a process id was: no claim either, and the same way out
        s.cron.log_level = 4;
        let f = review(&s);
        let blind = find(&f, "cron logs that a job failed, but not which job it was (-L 4)");
        assert!(blind.level == Level::Info && blind.message.contains("(3 crontab file(s))") && blind.details[0].contains("-L 5"));
        assert!(!f.iter().any(|x| x.message.contains("no job failed") || x.message.contains("its default")), "{:?}", f);

        // with -L 5: the journal says which jobs fail
        s.cron.log_level = 5;
        s.cron.logs_failures = true;
        s.cron.failures = Some(vec![]);
        let f = review(&s);
        let fine = "cron runs (6 entries in /etc/crontab and /etc/cron.d, 1 user crontab(s)): no job failed on its last run";
        assert!(f.iter().any(|x| x.level == Level::Ok && x.message == fine), "{:?}", f);
        // a cron that was just restarted with the option has seen few runs: the answer says how far back it reaches
        s.cron.since = Some(now() - 600);
        let fresh =
            "cron runs (6 entries in /etc/crontab and /etc/cron.d, 1 user crontab(s)): no job failed since cron was started 10 min ago";
        assert!(review(&s).iter().any(|x| x.level == Level::Ok && x.message == fresh));
        s.cron.since = Some(now() - 40 * 86_400);
        assert!(review(&s).iter().any(|x| x.message == fine));
        // a busy cron wrote more lines than were read: the claim says from when
        s.cron.read_from = Some("2026-12-10 03:00".into());
        let from = format!("{} (cron's log was read from 2026-12-10 03:00 on)", fine);
        assert!(review(&s).iter().any(|x| x.level == Level::Ok && x.message == from), "{:?}", review(&s));
        s.cron.read_from = None;
        s.cron.failures = Some(parse_cron_journal(CRON_JOURNAL));
        let f = review(&s);
        let first = find(&f, "a cron job of dev failed on its last 2 runs (the latest 2026-12-14 04:00, signal 9, dumped core)");
        assert_eq!(first.level, Level::Warn);
        assert!(first.message.ends_with(": /bin/sh -c 'kill -9 $$'") && first.details[0].contains(">> /var/log/NAME.log 2>&1"));
        let second =
            find(&f, "a cron job of root failed on its last 2 runs (the latest 2026-12-14 04:00, exit status 3): /usr/local/bin/backup.sh");
        assert!(second.details.is_empty());
        s.cron.failures = Some(vec![CronFailure {
            user: "root".into(),
            command: "/srv/x.sh".into(),
            status: "exit status 2".into(),
            streak: 1,
            last: "2026-12-14 03:00".into(),
        }]);
        let once = "a cron job of root failed on its last run (2026-12-14 03:00, exit status 2): /srv/x.sh";
        assert_eq!(find(&review(&s), "a cron job of root").message, once);
        assert_eq!(cron_status("exit status 137"), "exit status 137, killed by SIGKILL");
        assert_eq!((cron_status("exit status 3"), cron_status("signal 9")), ("exit status 3".to_string(), "signal 9".to_string()));
        // the journal is closed to this user: no claim either way
        s.cron.failures = None;
        s.cron.user_tabs = None;
        let f = review(&s);
        let closed = "cron runs (6 entries in /etc/crontab and /etc/cron.d); whether its jobs fail is in the journal, which needs root";
        assert!(f.iter().any(|x| x.level == Level::Info && x.message == closed));

        // not running: a warning when it is meant to run or somebody has a crontab, a note when it was switched off
        s.cron.active = false;
        s.cron.user_tabs = Some(0);
        let f = review(&s);
        let down = find(&f, "cron is installed but not running");
        assert_eq!(down.level, Level::Warn);
        assert!(down.details[0].contains("start it:") && down.details[0].contains(&sys::sudo("systemctl enable --now cron.service")));
        s.cron.enabled = false;
        assert_eq!(find(&review(&s), "cron is switched off").level, Level::Info);
        s.cron.user_tabs = Some(2);
        assert_eq!(find(&review(&s), "cron is installed but not running").level, Level::Warn);
    }

    fn container(name: &str, status: &str) -> docker::Container {
        docker::Container {
            name: name.into(),
            status: status.into(),
            running: status == "running",
            restart: "unless-stopped".into(),
            ..Default::default()
        }
    }

    #[test]
    fn test_review_containers() {
        let mut s = state();
        s.docker_installed = true;
        s.docker_running = true;
        let epoch = s.epoch;
        assert!(review(&s).iter().any(|x| x.message == "container states need root or the docker group (run without --no-sudo)"));

        let up = |name: &str| docker::Container { started: Some(epoch - 5 * 86_400), ..container(name, "running") };
        s.containers = Some(vec![up("web"), up("db"), container("job", "created")]);
        let f = review(&s);
        assert!(f.iter().any(|x| x.level == Level::Ok && x.message == "2 container(s) running, none crashing or unhealthy"), "{:?}", f);
        assert_eq!(sys::worst_level(&f), Level::Ok);

        let looping = docker::Container { restart_count: 37, exit_code: 1, ..container("api", "restarting") };
        let flapping = docker::Container { restart_count: 4, started: Some(epoch - 300), ..container("queue", "running") };
        let once = docker::Container { restart_count: 1, ..up("cache") };
        let sick = docker::Container { health: "unhealthy".into(), ..up("db") };
        let crashed =
            docker::Container { exit_code: 1, restart: "no".into(), finished: Some(epoch - 5 * 3_600), ..container("worker", "exited") };
        let oom = docker::Container {
            exit_code: 137,
            oom_killed: true,
            restart: "on-failure".into(),
            finished: Some(epoch - 86_400),
            ..container("report", "exited")
        };
        let stopped = docker::Container { exit_code: 143, finished: Some(epoch - 600), ..container("maint", "exited") };
        let clean = docker::Container { exit_code: 0, finished: Some(epoch - 600), ..container("migrate", "exited") };
        let ancient = docker::Container { exit_code: 127, finished: Some(epoch - 40 * 86_400), ..container("try", "exited") };
        let frozen = container("batch", "paused");
        // Docker lists the newest first: the crash loop is not on top
        s.containers = Some(vec![flapping, once, sick, crashed, oom, stopped, clean, ancient, frozen, looping]);
        let f = review(&s);
        let api = find(&f, "container api keeps crashing: Docker restarted it 37 time(s), exit code 1");
        assert_eq!(api.level, Level::Fail);
        assert!(api.details[0].contains("the log:") && api.details[0].contains(&sys::sudo("docker logs --tail 30 api")));
        let first_container = f.iter().position(|x| x.message.starts_with("container ")).unwrap();
        assert_eq!(f[first_container].level, Level::Fail, "the worst first: {:#?}", f);
        assert_eq!(find(&f, "container queue keeps restarting: Docker restarted it 4 times, the last time 5 min ago").level, Level::Warn);
        let db = find(&f, "container db runs, but its health check fails");
        assert!(db.level == Level::Warn && db.details[0].contains("--format '{{json .State.Health}}' db"));
        let worker =
            find(&f, "container worker stopped with an error 5 hours ago: exit code 1; it has no restart policy, so it stays down");
        assert!(worker.level == Level::Warn && worker.details[1].contains(&sys::sudo("docker start worker")));
        assert_eq!(
            find(&f, "container report stopped with an error").message,
            "container report stopped with an error 24 hours ago: killed for lack of memory (sq linux memory); its restart policy (on-failure) gave up"
        );
        assert_eq!(find(&f, "restarted by Docker after they stopped:").message, "restarted by Docker after they stopped: cache (1×)");
        let old = "stopped with an error more than 7 days ago: try (exit code 127: its command was not found, 40 days ago): remove";
        assert!(find(&f, "stopped with an error more than 7 days ago:").message.starts_with(old));
        let paused = find(&f, "container batch is paused");
        assert!(paused.level == Level::Info && paused.details[0].contains(&sys::sudo("docker unpause batch")));
        // stopped by hand (143) or ended fine (0): nothing to say
        assert!(!f.iter().any(|x| x.message.contains("maint") || x.message.contains("migrate")));
        assert!(!f.iter().any(|x| x.level == Level::Ok && x.message.contains("container(s) running")));

        // nothing runs: a note, not a claim that all is well
        s.containers = Some(vec![container("old", "exited")]);
        assert!(review(&s).iter().any(|x| x.level == Level::Info && x.message == "no container is running (1 stopped)"));

        // Docker itself is down although it is enabled
        s.docker_running = false;
        s.containers = None;
        s.services = vec![Unit {
            triggered_by: vec!["docker.socket".into()],
            inactive_enter: Some(now() - 7_200),
            ..service("docker.service", "inactive", "dead")
        }];
        let f = review(&s);
        let down = find(&f, "docker.service is enabled but stopped since 2026-12-14 01:28 (2 hours ago)");
        assert!(down.level == Level::Warn && down.details[0].contains(&sys::sudo("systemctl start docker")));
    }

    #[test]
    fn test_review_unneeded_services() {
        let listener =
            |addr: &str, port: u16, process: &str| Listener { proto: "tcp".into(), addr: addr.into(), port, process: process.into() };
        let socket = |id: &str| Unit {
            id: id.into(),
            load: "loaded".into(),
            active: "active".into(),
            file_state: "enabled".into(),
            ..Default::default()
        };
        let mut s = state();
        // exim4 on Debian 12 is a unit systemd generates from its init script: "generated", not "enabled"
        let mut exim = service("exim4.service", "active", "running");
        exim.file_state = "generated".into();
        s.services = vec![
            service("rpcbind.service", "active", "running"),
            exim,
            service("ModemManager.service", "active", "running"),
            service("nginx.service", "active", "running"),
        ];
        s.others = vec![socket("rpcbind.socket"), socket("avahi-daemon.socket")];
        s.listeners = vec![
            listener("0.0.0.0", 111, "rpcbind"),
            listener("[::]", 111, "rpcbind"),
            listener("127.0.0.1", 25, "exim4"),
            listener("0.0.0.0", 5353, "systemd"),
            listener("0.0.0.0", 39966, "avahi-daemon"),
            listener("0.0.0.0", 80, "nginx"),
        ];
        s.exim_local = true;
        let f = review(&s);
        let rpc = find(&f, "rpcbind listens for other machines (port 111): the port mapper for NFS file shares");
        assert_eq!(rpc.level, Level::Warn);
        assert!(rpc.details[0].contains("switch it off:"));
        assert!(rpc.details[0].contains(&sys::sudo("systemctl disable --now rpcbind.service rpcbind.socket")));
        // only its socket is up, held by systemd: the port tells whose it is
        let avahi = find(&f, "avahi-daemon listens for other machines (ports 5353, 39966)");
        assert!(avahi.details[0].contains(&sys::sudo("systemctl disable --now avahi-daemon.socket")));
        let exim = find(&f, "exim4 runs: the mail server Debian installs by default");
        assert_eq!(exim.level, Level::Info);
        assert!(
            exim.details[0].contains("if nothing here uses it, switch it off:") && exim.details[0].contains("disable --now exim4.service")
        );
        assert_eq!(find(&f, "ModemManager runs:").level, Level::Info);
        assert!(!f.iter().any(|x| x.message.starts_with("nginx") || x.message.starts_with("cups")));
        assert!(f.iter().all(|x| x.fix.is_none()));

        // NFS is in use: rpcbind belongs to it. An exim4 that was set up to send mail is a mail server on purpose
        s.nfs = true;
        s.exim_local = false;
        let f = review(&s);
        assert!(!f.iter().any(|x| x.message.starts_with("rpcbind") || x.message.starts_with("exim4")), "{:?}", f);

        assert!(nfs_in_use("/dev/vda1 / ext4 rw 0 0\n10.0.0.2:/data /mnt/data nfs4 rw 0 0\n", ""));
        assert!(nfs_in_use("", "# comment\nfiler:/x /mnt/x nfs defaults 0 0\n"));
        assert!(!nfs_in_use("/dev/vda1 / ext4 rw 0 0\ntmpfs /run tmpfs rw 0 0\n", "# 10.0.0.2:/data /mnt nfs defaults 0 0\n"));
        assert!(exim_local_only("dc_eximconfig_configtype='local'\ndc_other_hostnames='vps'\n"));
        assert!(!exim_local_only("dc_eximconfig_configtype='internet'\n") && !exim_local_only(""));
    }

    #[test]
    fn test_own_output_and_printable() {
        let journal = "\
2026-12-13T08:00:01+0000 vps nginx[90]: old line from an earlier run
2026-12-13T13:11:36+0000 vps nginx[101]: nginx: [emerg] bind() to 0.0.0.0:80 failed (98: Address already in use)
2026-12-13T13:11:37+0000 vps nginx[101]: \u{1b}[31mnginx: configuration file /etc/nginx/nginx.conf test failed\u{1b}[0m
2026-12-13T13:11:38+0000 vps systemd[1]: nginx.service: Control process exited, code=exited, status=1/FAILURE
2026-12-13T13:11:38+0000 vps systemd[1]: nginx.service: Failed with result 'exit-code'.
2026-12-13T13:11:38+0000 vps systemd[1]: Failed to start nginx.service - A high performance web server.
";
        let until = stamp("2026-12-13 13:11:38");
        let lines = own_output(journal, until, 2);
        assert_eq!(
            lines,
            vec![
                "nginx: [emerg] bind() to 0.0.0.0:80 failed (98: Address already in use)".to_string(),
                "nginx: configuration file /etc/nginx/nginx.conf test failed".to_string(),
            ]
        );
        assert_eq!(own_output(journal, until, 1).len(), 1);
        // the same line from every restart is said once
        let repeated = "2026-12-13T13:11:30+0000 vps dockerd[7]: unable to configure the Docker daemon: unexpected EOF\n".repeat(3);
        assert_eq!(own_output(&repeated, until, 2), vec!["unable to configure the Docker daemon: unexpected EOF".to_string()]);
        // without a time of failure every line of the unit counts
        assert_eq!(own_output(journal, None, 5).len(), 3);
        // a unit that wrote nothing itself (getty): systemd's lines are not its output
        let systemd_only = "2026-12-13T13:11:38+0000 vps systemd[1]: getty@tty1.service: Failed with result 'start-limit-hit'.\n";
        assert!(own_output(systemd_only, until, 2).is_empty());

        assert_eq!(printable("  plain\ttext \u{7}", 80), "plain text");
        assert_eq!(printable("\u{1b}[1;31mred\u{1b}[0m and \u{1b}]0;title", 80), "red and ]0;title");
        assert_eq!(printable("abcdefghij", 5), "abcd…");
    }

    #[test]
    fn test_render_show() {
        let mut s = state();
        s.system = "degraded".into();
        let mut ssh = service("ssh.service", "active", "running");
        ssh.description = "OpenBSD Secure Shell server".into();
        let mut web = service("web.service", "active", "running");
        web.restarts = 3;
        let mut broken = failed("nginx.service", "exit-code", 1);
        broken.restarts = 2;
        s.services =
            vec![ssh, web, service("setup.service", "active", "exited"), service("old.service", "inactive", "dead"), broken.clone()];
        s.failed = vec![broken];
        s.timers = parse_units(SHOW).into_iter().filter(|u| u.id.ends_with(".timer")).collect();
        s.timers.push(Unit { id: "backup.timer".into(), active: "inactive".into(), file_state: "enabled".into(), ..Default::default() });
        s.timers.push(Unit { id: "spare.timer".into(), active: "inactive".into(), file_state: "disabled".into(), ..Default::default() });
        s.cron = Cron {
            installed: true,
            unit: "cron.service".into(),
            active: true,
            enabled: true,
            entries: 4,
            user_tabs: Some(1),
            ..Default::default()
        };
        s.docker_installed = true;
        s.docker_running = true;
        s.containers = Some(vec![
            docker::Container { started: Some(s.epoch - 3 * 86_400), health: "healthy".into(), ..container("db", "running") },
            docker::Container { exit_code: 1, finished: Some(s.epoch - 7_200), ..container("worker", "exited") },
        ]);
        let out = render_show(&s);
        assert!(out.contains("degraded (1 failed unit(s))"), "{}", out);
        // a failed unit that was restarted first is counted as failed, not also as restarted
        assert!(out.contains("2 running") && out.contains("1 failed") && out.contains("1 restarted by systemd"), "{}", out);
        assert!(out.contains("2 waiting for their next run"));
        assert!(out.contains("4 entries in /etc/crontab and /etc/cron.d, 1 user crontab(s) · failed jobs are not logged"));
        assert!(out.contains("1 running · 1 stopped"));
        assert!(out.contains("it ended with an error (exit code 1), also after 2 automatic restarts"));
        assert!(out.contains("OpenBSD Secure Shell server"));
        assert!(!out.contains("setup") && !out.contains("old "), "only what runs is in the service table: {}", out);
        // timers: last and next run, and why one is off
        assert!(out.contains("apt-daily-upgrade.service") && out.contains("in 2 hours") && out.contains("20 hours ago"), "{}", out);
        assert!(out.contains("off here (a condition of the unit)") && out.contains("enabled, not running"));
        assert!(out.contains("healthy") && out.contains("exited (1)") && out.contains("3 days ago"));

        let none = ServicesState { container: Some("docker".into()), ..Default::default() };
        assert!(render_show(&none).contains("does not run here"));
        let f = review(&none);
        assert_eq!((f.len(), f[0].level), (1, Level::Info));
        assert_eq!(f[0].message, "systemd does not run here (docker container): services are not checked");
    }
}

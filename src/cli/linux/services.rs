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
//! - what systemd does not call "failed": a service that hangs while it starts or stops, a unit file with an error or
//!   one that is gone, a service that requires a missing one, a boot that never finished;
//! - the services of each account's own systemd (`systemctl --user`), which the system's lists leave out;
//! - scheduled jobs: timers that are enabled but off or have no next run, jobs that never end, cron not running, cron
//!   jobs that fail, files cron never reads;
//! - containers that restart in a loop, stopped with an error, never started, or fail their health check;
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
//! this topic says so instead of reporting "no failures". A job file it does not like it skips without a word (a dot in
//! the name) or with one line in the log at its start: the rules were checked with the cron of Debian 11 to 13 and
//! Ubuntu 22.04 to 26.04, which all behave the same (what it reads in a line is in crontab.rs).
//!
//! Accounts: each one with a running session, or with lingering on, has a systemd of its own. Root reaches it as that
//! account (`setpriv`) through its runtime folder: no login session, nothing in the login log.

use super::crontab::{self, Kind, Problem};
use super::jobs::CRON_UNITS;
use super::proc::{Found, read_files};
use super::sys::{self, Finding, Level};
use super::{docker, firewall};
use crate::util::printable;
use crate::{color, util};
use std::collections::BTreeMap;
use std::path::Path;

const CMD: &str = "sq linux services";
/// Properties read for every unit (services and timers share the list; a property a unit type lacks is left out).
const PROPS: &str = "Id,Description,LoadState,ActiveState,SubState,FragmentPath,UnitFileState,NeedDaemonReload,Type,Result,\
                     ExecMainStatus,MainPID,NRestarts,StateChangeTimestamp,ActiveEnterTimestamp,ActiveExitTimestamp,\
                     InactiveEnterTimestamp,InactiveExitTimestamp,ConditionResult,ConditionTimestamp,TriggeredBy,WantedBy,RequiredBy,\
                     BoundBy,Unit,LastTriggerUSec,NextElapseUSecRealtime,NextElapseUSecMonotonic,TimersCalendar,TimersMonotonic,\
                     TimeoutStopUSec,SendSIGKILL";
/// Automatic restarts from which a unit "keeps restarting" …
const LOOP_RESTARTS: u64 = 3;
/// … when the last one was within this many seconds.
const LOOP_WINDOW: i64 = 3_600;
/// A job (`Type=oneshot`) that has been running this long probably hangs.
const STUCK_SECS: i64 = 86_400;
/// A daemon that takes this long to start or stop is worth a look: systemd's own limit, 90 seconds, is off for it …
const SLOW_SECS: i64 = 120;
/// … and one that is still starting after this long is down.
const HUNG_SECS: i64 = 300;
/// The boot is normally over long before.
const BOOT_SECS: u64 = 900;
/// A daemon that ends this soon after it started ended on purpose (irqbalance on one CPU), or never worked.
const QUICK_EXIT: i64 = 60;
/// Containers that stopped with an error longer ago than this are leftovers, not news.
const RECENT_SECS: i64 = 7 * 86_400;
/// Lines of a failed unit's own output kept from this many seconds before it failed.
const OUTPUT_WINDOW: i64 = 900;
/// Findings of one kind that get their details. The ones after that are one line each, but none is left out: each has a
/// key of its own, and one that is only counted could never be accepted, or noticed when it is new.
const MAX_DETAILED: usize = 8;
/// Service types that are meant to keep running.
const DAEMON_TYPES: &[&str] = &["simple", "exec", "notify", "notify-reload", "forking", "dbus"];
/// cron's `-L` bit for "log the start of every job": the line that says which job a process id belongs to.
const CRON_LOG_START: u32 = 1;
/// cron's `-L` bit for "log jobs that end with an error".
const CRON_LOG_FAILED: u32 = 4;
/// Cron itself writes the start then, with the process id of the job in front of the command.
const CRON_LOG_PID: u32 = 8;
/// cron's journal lines read at most: the latest ones. A job every minute writes about 1,500 a day.
const CRON_LINES: usize = 20_000;
/// A cron that has been running for this long has started something: Debian's /etc/crontab has a job every hour.
const CRON_QUIET: i64 = 7_200;
/// Where cron keeps the crontabs of the accounts.
const USER_TABS: &str = "/var/spool/cron/crontabs";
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
const CLOCK: &str = "keeps the clock in sync (sq linux time)";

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
    major("systemd-timesyncd", CLOCK),
    major("chrony", CLOCK),
    major("ntpd-rs", CLOCK),
    major("ntpsec", CLOCK),
    major("ntp", CLOCK),
    major("openntpd", CLOCK),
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
/// (Whether something renews the certificates is judged by the `certs` topic, which knows more than one way to do it.)
const WATCHED_TIMERS: &[(&str, &str)] =
    &[("logrotate.timer", "the log files under /var/log are no longer rotated: they grow without limit")];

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
    /// `loaded`, `not-found`, `masked`, `bad-setting` (an error in the unit file), `error`.
    pub load: String,
    /// `active`, `inactive`, `failed`, `activating`, `deactivating`, `reloading`.
    pub active: String,
    /// `running`, `exited`, `dead`, `failed`, `auto-restart`, `start`, `waiting`, …
    pub sub: String,
    /// The unit file (`/usr/lib/systemd/system/nginx.service`); empty when there is none.
    pub file: String,
    /// `enabled`, `disabled`, `static`, `masked`, `generated`, …
    pub file_state: String,
    /// The unit file on disk is newer than what systemd read.
    pub needs_reload: bool,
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
    /// `TimeoutStopUSec` of a service in seconds: how long systemd waits in each step of a stop. `None`: as long as it takes.
    pub stop_limit: Option<i64>,
    /// `SendSIGKILL=no`: systemd never ends it by force.
    pub no_kill: bool,
    pub state_change: Option<i64>,
    pub active_enter: Option<i64>,
    pub active_exit: Option<i64>,
    pub inactive_enter: Option<i64>,
    pub inactive_exit: Option<i64>,
    /// `ConditionResult=yes`: the unit's conditions held when it was last started.
    pub condition: bool,
    /// A start was attempted since boot (`ConditionTimestamp` is set).
    pub condition_checked: bool,
    /// The units that start this one (`docker.socket`, `logrotate.timer`).
    pub triggered_by: Vec<String>,
    /// The units that start it along with themselves (`multi-user.target`, `timers.target`).
    pub wanted_by: Vec<String>,
    /// The units that cannot start without it.
    pub required_by: Vec<String>,
    /// Timers: the unit they start.
    pub activates: String,
    pub last_trigger: Option<i64>,
    /// Timers on the calendar: the next run.
    pub next_realtime: Option<i64>,
    /// Timers that count from boot: the next run, in seconds since boot.
    pub next_monotonic: Option<u64>,
    /// Timers on the calendar (`OnCalendar=`): they come around again and again.
    pub on_calendar: bool,
    /// Timers that count from the last run of their job: `OnUnitActiveSec=6h`.
    pub counts_from_job: Vec<String>,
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

    /// A service that is reading its configuration again runs too.
    fn running(&self) -> bool {
        (self.active == "active" && self.sub == "running") || self.active == "reloading"
    }

    /// Between two attempts of an automatic restart.
    fn waits_for_restart(&self) -> bool {
        self.sub.starts_with("auto-restart")
    }

    /// It starts at boot: by a link in /etc/systemd/system, or because a program makes one at each boot (the clusters of
    /// PostgreSQL are `enabled-runtime`).
    fn is_enabled(&self) -> bool {
        matches!(self.file_state.as_str(), "enabled" | "enabled-runtime")
    }

    /// Nothing has tried to start it since boot, or what it needs was not there: systemd then leaves it inactive, without
    /// a word. A condition that doesn't hold is a reason of its own.
    fn never_started(&self) -> bool {
        self.active == "inactive"
            && self.active_enter.is_none()
            && self.inactive_exit.is_none()
            && (self.condition || !self.condition_checked)
    }

    /// The units that start it along with themselves, or need it.
    fn wanters(&self) -> impl Iterator<Item = &String> {
        self.wanted_by.iter().chain(&self.required_by)
    }

    /// A daemon, not a job that ends by itself.
    fn is_daemon(&self) -> bool {
        DAEMON_TYPES.contains(&self.kind.as_str())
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
    span_micros(text).map(|us| us / 1_000_000).filter(|secs| *secs > 0)
}

/// The same in microseconds, for short ones (`17us`, `1min 2.5s`). `None` when it is no time span; `0` is one.
pub fn span_micros(text: &str) -> Option<u64> {
    if text.trim() == "0" {
        return Some(0);
    }
    let mut total = 0f64;
    let mut found = false;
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
        found = true;
    }
    found.then_some((total * 1e6).round() as u64)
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
            "FragmentPath" => unit.file = value.to_string(),
            "UnitFileState" => unit.file_state = value.to_string(),
            "NeedDaemonReload" => unit.needs_reload = value == "yes",
            "Type" => unit.kind = value.to_string(),
            "Result" => unit.result = value.to_string(),
            "ExecMainStatus" => unit.main_status = value.parse().unwrap_or(0),
            "MainPID" => unit.main_pid = value.parse().unwrap_or(0),
            "NRestarts" => unit.restarts = value.parse().unwrap_or(0),
            "TimeoutStopUSec" => unit.stop_limit = span_secs(value).map(|secs| secs as i64),
            "SendSIGKILL" => unit.no_kill = value == "no",
            "StateChangeTimestamp" => unit.state_change = stamp(value),
            "ActiveEnterTimestamp" => unit.active_enter = stamp(value),
            "ActiveExitTimestamp" => unit.active_exit = stamp(value),
            "InactiveEnterTimestamp" => unit.inactive_enter = stamp(value),
            "InactiveExitTimestamp" => unit.inactive_exit = stamp(value),
            "ConditionResult" => unit.condition = value == "yes",
            "ConditionTimestamp" => unit.condition_checked = stamp(value).is_some(),
            "TriggeredBy" => unit.triggered_by = value.split_whitespace().map(String::from).collect(),
            "WantedBy" => unit.wanted_by = value.split_whitespace().map(String::from).collect(),
            "RequiredBy" | "BoundBy" => unit.required_by.extend(value.split_whitespace().map(String::from)),
            "Unit" => unit.activates = value.to_string(),
            "LastTriggerUSec" => unit.last_trigger = stamp(value),
            "NextElapseUSecRealtime" => unit.next_realtime = stamp(value),
            "NextElapseUSecMonotonic" => unit.next_monotonic = span_secs(value),
            "TimersCalendar" => unit.on_calendar |= value.contains("OnCalendar="),
            // one line per setting: `TimersMonotonic={ OnUnitActiveUSec=6h ; next_elapse=1w 12h 7min 34.830908s }`
            "TimersMonotonic" => {
                let setting = value.trim_start_matches(['{', ' ']).split(" ;").next().unwrap_or("").trim();
                if setting.starts_with("OnUnit") {
                    unit.counts_from_job.push(setting.replacen("USec=", "Sec=", 1));
                }
            }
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

/// What systemd itself could not do before the program ran (its own exit codes, see systemd.exec(5)). On older releases
/// nothing in the unit's log says so.
fn setup_problem(code: i64) -> Option<&'static str> {
    Some(match code {
        200 => "the folder in WorkingDirectory= is missing or closed to it",
        203 => "the program in ExecStart= is missing or can't be run",
        209 => "the file in StandardOutput= can't be opened",
        216 => "the group in Group= does not exist",
        217 => "the account in User= does not exist",
        226 => "a folder in its settings is missing, e.g. the one in ReadWritePaths=",
        233 | 238..=241 => "a folder of its own could not be made, e.g. the one in StateDirectory=",
        _ => return None,
    })
}

/// Why a unit failed, from the `Result` systemd recorded.
pub fn failure_reason(u: &Unit) -> String {
    let reason = match u.result.as_str() {
        "exit-code" if u.is_service() => match setup_problem(u.main_status) {
            Some(problem) => format!("{} (exit code {})", problem, u.main_status),
            None => format!("it ended with an error (exit code {})", u.main_status),
        },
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

/// A unit name or a path as a command argument: quoted when it holds more than the usual characters
/// (`dev-disk-by\x2duuid…`).
fn unit_arg(id: &str) -> String {
    if id.chars().all(|c| c.is_ascii_alphanumeric() || "@._:/-".contains(c)) { id.to_string() } else { util::shell_single_quote(id) }
}

/// A short, stable mark for a text (FNV-1a), for the key of something that has no name of its own.
fn short_hash(text: &str) -> String {
    let hash = text.bytes().fold(0x811c_9dc5u32, |h, b| (h ^ u32::from(b)).wrapping_mul(0x0100_0193));
    format!("{:08x}", hash)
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

/// A server in deep trouble must not fill screens: see `MAX_DETAILED`.
fn shorten(found: Vec<Finding>) -> impl Iterator<Item = Finding> {
    found.into_iter().enumerate().map(|(i, x)| if i < MAX_DETAILED { x } else { Finding { details: Vec::new(), ..x } })
}

/// `a, b, c, d, e and 3 more`.
fn short_list<T: AsRef<str>>(names: &[T]) -> String {
    let shown = names.iter().take(5).map(AsRef::as_ref).collect::<Vec<_>>().join(", ");
    if names.len() > 5 { format!("{} and {} more", shown, names.len() - 5) } else { shown }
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
    /// Job files no package owns and cron runs, in /etc/cron.d and the /etc/cron.{hourly,daily,weekly,monthly} folders.
    pub own_files: usize,
    /// Job files cron passes over: their jobs never run.
    pub ignored: Vec<CronIgnored>,
    /// Without a cron: job files and crontabs that wait for one (`/etc/cron.d/backup`, `the crontab of root`).
    pub waiting: Vec<String>,
    /// Job files and folders only root can read (without root): not counted and not judged.
    pub unread: usize,
    /// The running cron's `-L` value. Debian's default, 1, logs only that a job started.
    pub log_level: u32,
    /// cron writes the jobs that end with an error to the journal, and which job each one was (`-L` with 4 and 1 in
    /// it, e.g. 5).
    pub logs_failures: bool,
    /// Since when this cron runs (local wall-clock seconds): only its own runs are read. An earlier cron may have
    /// been started without that option, and every run it logged would look fine.
    pub since: Option<i64>,
    /// Set when the log doesn't reach back to the start of this cron, or has more lines than were read: the time of the
    /// oldest one read (`2026-12-10 03:00`). Runs before it were not looked at.
    pub read_from: Option<String>,
    /// The journal has no line of a job since this cron was started.
    pub log_empty: bool,
    /// Jobs whose last run failed (`None`: not known, because failures are not logged or the journal needs root).
    pub failures: Option<Vec<CronFailure>>,
}

/// A job file: a system crontab, which cron reads itself (/etc/crontab, /etc/cron.d), or a script that run-parts starts
/// (/etc/cron.daily and the like).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CronFile {
    pub path: String,
    pub script: bool,
    /// A package brought it.
    pub packaged: bool,
    pub uid: u32,
    pub mode: u32,
    pub links: u64,
    /// A crontab's text, the start of a script. `None`: only root can read it.
    pub text: Option<String>,
}

impl CronFile {
    fn name(&self) -> &str {
        self.path.rsplit('/').next().unwrap_or(&self.path)
    }

    fn jobs(&self) -> usize {
        if self.script { 1 } else { self.text.as_deref().map_or(0, crontab::jobs) }
    }
}

/// The crontab of an account, in /var/spool/cron/crontabs.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UserTab {
    pub user: String,
    /// A file of its own: no link, no folder.
    pub regular: bool,
    pub uid: u32,
    pub mode: u32,
    pub links: u64,
    /// `None`: it could not be read.
    pub text: Option<String>,
}

/// What becomes of the jobs in a file that has a mistake.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum Effect {
    /// None of them runs: cron passes over the file.
    #[default]
    NoneRuns,
    /// cron does run them, but not as they are written: the lines end the Windows way.
    OtherWay,
    /// The jobs in these lines never run, the others do.
    Never(Vec<usize>),
    /// A job runs less often than it is written.
    LessOften,
}

/// A job file with jobs that cron does not run, or not as they are written, and what lets them run.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CronIgnored {
    pub path: String,
    pub script: bool,
    pub effect: Effect,
    pub why: String,
    /// `label` + command, or words when there is no single command.
    pub way_out: (String, Option<String>),
}

impl CronIgnored {
    /// `the jobs in /etc/cron.d/backup never run`
    fn headline(&self) -> String {
        let place = match self.path.strip_prefix(USER_TABS).and_then(|p| p.strip_prefix('/')) {
            Some(user) => format!("the crontab of {}", user),
            None if self.script => return format!("the script {} never runs", self.path),
            None => self.path.clone(),
        };
        match &self.effect {
            Effect::NoneRuns => format!("the jobs in {} never run", place),
            Effect::OtherWay => format!("the jobs in {} don't run as written", place),
            Effect::Never(lines) if lines.len() > 1 => format!("{} jobs in {} never run", lines.len(), place),
            Effect::Never(_) => format!("a job in {} never runs", place),
            Effect::LessOften => format!("a job in {} runs less often than it is written", place),
        }
    }

    pub fn key(&self) -> String {
        let what = match self.effect {
            Effect::NoneRuns | Effect::OtherWay => "cron-never-runs",
            Effect::Never(_) | Effect::LessOften => "cron-job-time",
        };
        format!("{}:{}", what, self.path)
    }

    pub fn way_out_line(&self) -> String {
        let (label, command) = &self.way_out;
        command.as_ref().map_or_else(|| color::gray(label), |command| cmd_line(label, command))
    }
}

/// The name says that the file is no job: hidden, a copy an editor or dpkg made, or switched off by renaming it.
pub fn set_aside(name: &str) -> bool {
    const ENDINGS: &[&str] = &[
        "~",
        ".bak",
        ".backup",
        ".old",
        ".orig",
        ".save",
        ".disabled",
        ".off",
        ".swp",
        ".sample",
        ".example",
        ".rpmsave",
        ".rpmnew",
        ".md",
        ".txt",
    ];
    name.starts_with('.')
        || name.starts_with("README")
        || name.contains(".dpkg-")
        || name.contains(".ucf-")
        || ENDINGS.iter().any(|e| name.ends_with(e))
}

/// The names cron takes in /etc/cron.d, and run-parts in /etc/cron.daily and the like. Any other file is skipped
/// without a word, also in the log.
fn cron_name_ok(name: &str) -> bool {
    !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Why the jobs of this file never run; `None` when cron runs them, or when there is no job in it. The rules of
/// Debian's cron (`any_name`: it runs with `-l`, which takes more names) and of run-parts.
pub fn cron_ignores(f: &CronFile, any_name: bool, user_exists: &dyn Fn(&str) -> bool) -> Option<CronIgnored> {
    let name = f.name();
    let path = unit_arg(&f.path);
    if set_aside(name) || (f.text.is_some() && f.jobs() == 0) || (f.script && f.packaged) {
        return None;
    }
    let found = |why: &str, label: &str, command: String| {
        let way_out = (label.to_string(), Some(command));
        Some(CronIgnored { path: f.path.clone(), script: f.script, why: why.to_string(), way_out, effect: Effect::NoneRuns })
    };
    let words = |why: String, way_out: &str| {
        Some(CronIgnored { path: f.path.clone(), script: f.script, why, way_out: (way_out.to_string(), None), effect: Effect::NoneRuns })
    };
    if !cron_name_ok(name) && f.path != "/etc/crontab" && (f.script || !any_name) {
        let better: String = name.chars().map(|c| if cron_name_ok(&c.to_string()) { c } else { '-' }).collect();
        let to = f.path.strip_suffix(name).unwrap_or("").to_string() + better.trim_matches('-');
        let why = if f.script { "run-parts" } else { "cron" };
        return found(
            &format!("{} skips a file whose name has more than letters, digits, - and _", why),
            "to let it run:",
            // -n: a file that has that name already stays as it is
            sys::sudo(&format!("mv -n {} {}", path, to)),
        );
    }
    let text = f.text.as_deref();
    if f.script {
        if f.mode & 0o111 == 0 {
            return found("run-parts skips a file that is not executable", "to let it run:", sys::sudo(&format!("chmod +x {}", path)));
        }
        let first = text?.lines().next().unwrap_or("");
        if !first.starts_with("#!") && !first.starts_with("\u{7f}ELF") {
            return words(
                "its first line does not name the program that runs it, so it cannot be started".to_string(),
                "to let it run: put #!/bin/sh (or the program it is written for) in its first line",
            );
        }
        if first.starts_with("#!") && text.is_some_and(|t| t.split('\n').next().is_some_and(|l| l.ends_with('\r'))) {
            return found(
                "its lines end the Windows way (CRLF), so it cannot be started",
                "to let it run:",
                sys::sudo(&format!("sed -i 's/\\r$//' {}", path)),
            );
        }
        return None;
    }
    if f.uid != 0 {
        return found(
            "cron ignores a file that does not belong to root",
            "to let it run:",
            sys::sudo(&format!("chown root:root {}", path)),
        );
    }
    if f.mode & 0o022 != 0 {
        return found("cron ignores a file that others than root can change", "to let it run:", sys::sudo(&format!("chmod go-w {}", path)));
    }
    if f.links > 1 {
        return words(
            "cron ignores a file with more than one name (a hard link)".to_string(),
            "to let it run: replace it with a copy of its own",
        );
    }
    let (number, problem) = crontab::first_problem(text?, Kind::System, user_exists)?;
    let why = problem.why(number);
    match problem {
        Problem::NoLineBreak => found(&why, "to let it run:", format!("echo | {} > /dev/null", sys::sudo(&format!("tee -a {}", path)))),
        Problem::Windows | Problem::WindowsJob => found(&why, "to let it run:", sys::sudo(&format!("sed -i 's/\\r$//' {}", path))),
        Problem::Mark | Problem::MarkedSetting => {
            found(&why, "to let it run:", sys::sudo(&format!("sed -i '1s/^\\xef\\xbb\\xbf//' {}", path)))
        }
        _ => words(why, problem.way_out(Kind::System)),
    }
    .map(|x| CronIgnored { effect: effect_of(&problem), ..x })
}

/// The same for the crontab of an account. `crontab` puts a file there the right way; one that was copied by hand from
/// another server or a backup often belongs to somebody else, or others can read it.
fn user_tab_ignored(t: &UserTab, account: &dyn Fn(&str) -> Option<u32>) -> Option<CronIgnored> {
    let path = format!("{}/{}", USER_TABS, t.user);
    if t.text.as_deref().is_some_and(|text| crontab::jobs(text) == 0) {
        return None;
    }
    let found = |why: String, label: &str, command: Option<String>| {
        Some(CronIgnored { path: path.clone(), why, way_out: (label.to_string(), command), ..Default::default() })
    };
    let Some(uid) = account(&t.user) else {
        return found("there is no account of that name".to_string(), "to let it run: create the account", None);
    };
    let wrong = match t {
        _ if !t.regular => Some("cron ignores a crontab that is a link".to_string()),
        _ if t.uid != uid && t.uid != 0 => Some("cron ignores a crontab that belongs to another account".to_string()),
        _ if t.mode != 0o600 => Some(format!("cron ignores a crontab with another mode than 600 (it has {:o})", t.mode)),
        _ if t.links > 1 => Some("cron ignores a file with more than one name (a hard link)".to_string()),
        _ => None,
    };
    let crontab = |args: &str| Some(sys::sudo(&format!("crontab -u {} {}", unit_arg(&t.user), args)));
    if let Some(why) = wrong {
        return found(why, "to let it run (this puts it there the right way):", crontab(&unit_arg(&path)));
    }
    let (number, problem) = crontab::first_problem(t.text.as_deref()?, Kind::User, &|name| account(name).is_some())?;
    let line = found(problem.why(number), &format!("{}; it is checked when you save it:", problem.way_out(Kind::User)), crontab("-e"));
    line.map(|x| CronIgnored { effect: effect_of(&problem), ..x })
}

fn effect_of(problem: &Problem) -> Effect {
    if problem.other_way() { Effect::OtherWay } else { Effect::NoneRuns }
}

/// The jobs of a crontab that never run, or less often than they are written, because of a time that cron takes without a
/// word: one finding for all of them. `edit`: what opens it.
fn wrong_times(path: &str, text: &str, edit: Option<String>) -> Option<CronIgnored> {
    let mut found = crontab::wrong_times(text);
    found.sort_by_key(|x| !x.never);
    let never: Vec<usize> = found.iter().filter(|x| x.never).map(|x| x.line).collect();
    let first = found.first()?;
    let more = match found.len() - 1 {
        0 => String::new(),
        1 => " (and there is another line like it)".to_string(),
        n => format!(" (and there are {} other lines like it)", n),
    };
    let way_out = if found.len() == 1 {
        format!("to let it run: write {}", first.instead())
    } else {
        let lines: Vec<String> = found.iter().take(5).map(|x| format!("in line {} {}", x.line, x.instead())).collect();
        format!("to let them run: write {}", lines.join(", "))
    };
    Some(CronIgnored {
        path: path.to_string(),
        script: false,
        effect: if never.is_empty() { Effect::LessOften } else { Effect::Never(never) },
        why: first.why() + &more,
        way_out: (if edit.is_some() { way_out + ":" } else { way_out }, edit),
    })
}

/// Everything about a job file that keeps cron from running its jobs as they are written.
fn cron_file_problems(f: &CronFile, any_name: bool, user_exists: &dyn Fn(&str) -> bool) -> Vec<CronIgnored> {
    let whole = cron_ignores(f, any_name, user_exists);
    let ignored = whole.as_ref().is_some_and(|x| x.effect == Effect::NoneRuns);
    let text = f.text.as_deref().filter(|_| !ignored && !f.script && !set_aside(f.name()));
    whole.into_iter().chain(text.and_then(|text| wrong_times(&f.path, text, None))).collect()
}

fn user_tab_problems(t: &UserTab, account: &dyn Fn(&str) -> Option<u32>) -> Vec<CronIgnored> {
    let whole = user_tab_ignored(t, account);
    let ignored = whole.as_ref().is_some_and(|x| x.effect == Effect::NoneRuns);
    let edit = sys::sudo(&format!("crontab -u {} -e", unit_arg(&t.user)));
    let text = t.text.as_deref().filter(|_| !ignored);
    whole.into_iter().chain(text.and_then(|text| wrong_times(&format!("{}/{}", USER_TABS, t.user), text, Some(edit)))).collect()
}

/// `stat -c '%u %a %h %F|%n'` of the crontabs of the accounts, and what is in them.
pub fn parse_user_tabs(stat: &str, texts: &[Found]) -> Vec<UserTab> {
    stat.lines()
        .filter_map(|l| {
            let (facts, path) = l.split_once('|')?;
            let user = path.strip_prefix(USER_TABS)?.strip_prefix('/')?;
            let mut words = facts.splitn(4, ' ');
            let (uid, mode, links) = (words.next()?.parse().ok()?, words.next()?, words.next()?.parse().ok()?);
            // `crontab` keeps the file it is working on there for a moment
            if user.starts_with("tmp.") || user.is_empty() {
                return None;
            }
            Some(UserTab {
                user: printable(user, 40),
                regular: words.next()?.starts_with("regular"),
                uid,
                mode: u32::from_str_radix(mode, 8).ok()?,
                links,
                text: texts.iter().find(|f| f.path == path).map(|f| f.content.clone()),
            })
        })
        .collect()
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
///
/// `numbered`: cron writes that id in front of the command. Else a job that begins with `[1712]` was only written that way:
/// it must not pass for another one.
pub fn parse_cron_journal(out: &str, numbered: bool) -> Vec<CronFailure> {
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
            // `CMD ([1712] /bin/true)`
            let (pid, command) = match command.strip_prefix('[').filter(|_| numbered).and_then(|c| c.split_once("] ")) {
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

/// The time of the oldest line read, when runs before it are missing: as many lines came back as were asked for, or cron
/// has been running for longer than the journal goes back. (Debian's own /etc/crontab starts something every hour.)
pub fn cron_read_from(out: &str, since: Option<i64>, cap: usize) -> Option<String> {
    let first = out.lines().next()?.split(' ').next()?;
    let late = || since.zip(stamp(&first.replacen('T', " ", 1))).is_some_and(|(since, first)| first - since > CRON_QUIET);
    (out.lines().count() >= cap || late()).then(|| sys::short_time(first))
}

/// `exit status 137` → `exit status 137, killed by SIGKILL`: the shell that ran the job reports a signal as 128 + its number.
fn cron_status(status: &str) -> String {
    match status.strip_prefix("exit status ").and_then(|n| n.parse::<i64>().ok()) {
        Some(n) if (129..=159).contains(&n) => format!("{}, killed by {}", status, signal_name(n - 128)),
        _ => status.to_string(),
    }
}

/// `dpkg-query -S <files>` (`cron: /etc/cron.d/.placeholder`) names this file: a package brought it.
fn packaged(path: &str, dpkg: &str) -> bool {
    dpkg.lines().any(|l| l.rsplit_once(": ").is_some_and(|(_, p)| p == path))
}

/// `stat -L -c '%u %a %h %F|%n'` lines: `0 644 1 regular file|/etc/cron.d/backup`. Only files count, also behind a link.
pub fn parse_cron_stat(out: &str) -> Vec<CronFile> {
    out.lines()
        .filter_map(|l| {
            let (facts, path) = l.split_once('|')?;
            let mut words = facts.splitn(4, ' ');
            let (uid, mode, links) = (words.next()?.parse().ok()?, words.next()?, words.next()?.parse().ok()?);
            if !words.next()?.starts_with("regular") {
                return None;
            }
            let script = !path.starts_with("/etc/cron.d/") && path != "/etc/crontab";
            Some(CronFile { path: path.to_string(), script, uid, mode: u32::from_str_radix(mode, 8).ok()?, links, ..Default::default() })
        })
        .collect()
}

/// Every job file with what cron looks at, and how many folders only root can list (hardening guides close /etc/cron.d).
/// `packages`: ask dpkg, too, which of them a package brought.
fn load_cron_files(packages: bool) -> (Vec<CronFile>, usize) {
    let closed = |dir: &&&str| std::fs::read_dir(dir).is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied);
    let closed = CRON_DIRS.iter().filter(closed).count();
    let globs: Vec<String> = CRON_DIRS.iter().map(|d| format!("{}/*", d)).collect();
    let list = format!("stat -L -c \"%u %a %h %F|%n\" /etc/crontab {} 2>/dev/null; true", globs.join(" "));
    let as_root = if closed > 0 { sys::exec_root_noninteractive(&list) } else { None };
    let unread = if as_root.is_some() { 0 } else { closed };
    let mut files = parse_cron_stat(&as_root.unwrap_or_else(|| util::exec(&list, false, false).1));
    if files.is_empty() {
        return (files, unread);
    }
    let args: Vec<String> = files.iter().map(|f| util::shell_single_quote(&f.path)).collect();
    let ask = format!("dpkg-query -S {} 2>/dev/null", args.join(" "));
    let dpkg = if packages { util::exec(&ask, false, false).1 } else { String::new() };
    for f in &mut files {
        f.packaged = packaged(&f.path, &dpkg);
        // of a script only the start is needed, and it may be a program: read as bytes, not as text
        f.text = if !f.script {
            sys::read_file_maybe_root(&f.path)
        } else if set_aside(f.name()) {
            None
        } else {
            script_start(&f.path)
        };
    }
    (files, unread)
}

fn script_start(path: &str) -> Option<String> {
    use std::io::Read;
    let mut start = [0u8; 256];
    match std::fs::File::open(path).and_then(|mut f| f.read(&mut start)) {
        Ok(n) => Some(String::from_utf8_lossy(&start[..n]).into_owned()),
        Err(_) => sys::exec_root_noninteractive(&format!("head -c 256 {}", util::shell_single_quote(path))),
    }
}

/// The arguments of the running cron, or those /etc/default/cron gives it (`EXTRA_OPTS`).
fn cron_args(unit: &Unit) -> Vec<String> {
    if unit.main_pid > 0
        && let Ok(raw) = std::fs::read(format!("/proc/{}/cmdline", unit.main_pid))
    {
        return String::from_utf8_lossy(&raw).split('\0').map(String::from).collect();
    }
    let defaults = sys::read_text("/etc/default/cron").unwrap_or_default();
    let opts = defaults.lines().filter_map(|l| l.trim().strip_prefix("EXTRA_OPTS=")).next_back().unwrap_or("");
    opts.trim_matches(|c| c == '"' || c == '\'').split_whitespace().map(String::from).collect()
}

/// The accounts with a crontab of their own. `None`: only root can list them.
fn load_user_tabs() -> Option<Vec<UserTab>> {
    let list = sys::exec_root_noninteractive(&format!("stat -c '%u %a %h %F|%n' {}/* 2>/dev/null; true", USER_TABS))?;
    Some(parse_user_tabs(&list, &read_files("", "text", &[format!("{}/*", USER_TABS)]).list))
}

/// What waits for a cron that is not there. The jobs that packages bring have a timer next to them, and anacron runs the
/// scripts of /etc/cron.daily and its like without cron.
fn waiting_for_cron(files: &[CronFile], crontabs: &[UserTab], anacron: bool) -> Vec<String> {
    let own = files.iter().filter(|f| !f.packaged && !set_aside(f.name()) && f.jobs() > 0 && !(anacron && f.script));
    own.map(|f| printable(&f.path, 100)).chain(crontabs.iter().map(|t| format!("the crontab of {}", t.user))).collect()
}

fn load_without_cron(anacron: bool) -> Cron {
    let (files, _) = load_cron_files(true);
    Cron { waiting: waiting_for_cron(&files, &load_user_tabs().unwrap_or_default(), anacron), ..Default::default() }
}

/// The job files and crontabs of this server.
struct JobFiles {
    files: Vec<CronFile>,
    /// Folders that only root can list.
    unread: usize,
    tabs: Option<Vec<UserTab>>,
    /// What keeps Debian's cron from running their jobs as they are written.
    problems: Vec<CronIgnored>,
}

/// `debian`: with the problems that Debian's cron has with them. `any_name`: it runs with `-l`.
fn load_job_files(debian: bool, any_name: bool, packages: bool) -> JobFiles {
    let (files, unread) = load_cron_files(packages);
    let tabs = load_user_tabs();
    let mut problems = Vec::new();
    if debian {
        let accounts = sys::read_all_passwd();
        // an account of a directory service (LDAP) is not in the list, but it can be asked for
        let account = |name: &str| {
            let ask = || util::exec(&format!("timeout 5 id -u -- {} 2>/dev/null", util::shell_single_quote(name)), false, false).1;
            let listed = accounts.iter().find(|p| p.name == name).map(|p| p.uid);
            listed.or_else(|| if name.is_empty() { None } else { ask().trim().parse().ok() })
        };
        let user_exists = |name: &str| account(name).is_some();
        problems.extend(files.iter().flat_map(|f| cron_file_problems(f, any_name, &user_exists)));
        problems.extend(tabs.iter().flatten().flat_map(|t| user_tab_problems(t, &account)));
    }
    JobFiles { files, unread, tabs, problems }
}

/// What Debian's cron makes of the job files and crontabs of this server, for the reviews that look for jobs.
pub struct CronVerdict {
    /// It runs with `-l`, which takes more names of files.
    pub any_name: bool,
    pub problems: Vec<CronIgnored>,
}

/// `None`: another cron runs the jobs, or none.
pub fn cron_verdict() -> Option<CronVerdict> {
    let units = show_units(&["cron.service".to_string()], None);
    let args = cron_args(units.iter().find(|u| u.id == "cron.service")?);
    let any_name = args.iter().any(|a| a == "-l");
    Some(CronVerdict { any_name, problems: load_job_files(true, any_name, false).problems })
}

fn load_cron(unit: &Unit) -> Cron {
    let active = unit.active == "active";
    // only Debian's cron writes these lines; cronie (`cronie.service`, `crond.service`) has no such option
    let debian = unit.id == "cron.service";
    let args = cron_args(unit);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let log_level = if active && debian { cron_log_level(&args) } else { 0 };

    let JobFiles { files, mut unread, tabs, problems } = load_job_files(debian, args.contains(&"-l"), true);
    let ignored = |f: &CronFile| problems.iter().any(|x| x.path == f.path && x.effect == Effect::NoneRuns);
    let (mut entries, mut own_files) = (0, 0);
    for f in files.iter().filter(|f| !ignored(f) && !set_aside(f.name())) {
        unread += usize::from(!f.script && f.text.is_none());
        entries += if f.script { 0 } else { f.jobs() };
        own_files += usize::from(!f.packaged);
    }

    // a failure line names a process id only: without the start lines nothing says which job that was
    let logs_failures = log_level & CRON_LOG_FAILED != 0 && log_level & CRON_LOG_START != 0;
    // facility 9 is cron itself: the PAM session lines of every run (authpriv) would fill the lines read. And only root's:
    // any account can write a line that looks like one of cron's (`logger -t CRON`)
    let since = unit.active_enter.map(|t| format!("'{}'", stamp_full(t))).unwrap_or_else(|| "-31d".to_string());
    let journal = if logs_failures {
        sys::read_journal(&format!("-t CRON SYSLOG_FACILITY=9 _UID=0 --since={} -n {} -o short-iso", since, CRON_LINES))
            .filter(|(_, complete)| *complete)
            .map(|(out, _)| out)
    } else {
        None
    };
    Cron {
        installed: true,
        waiting: Vec::new(),
        unit: unit.id.clone(),
        active,
        enabled: unit.file_state == "enabled",
        entries,
        user_tabs: tabs.map(|tabs| tabs.len()),
        own_files,
        ignored: problems,
        unread,
        log_level,
        logs_failures,
        since: unit.active_enter,
        read_from: journal.as_deref().and_then(|out| cron_read_from(out, unit.active_enter, CRON_LINES)),
        log_empty: journal.as_deref().is_some_and(|out| out.trim().is_empty()),
        failures: journal.as_deref().map(|out| parse_cron_journal(out, log_level & CRON_LOG_PID != 0)),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------------------------------------------------

/// A job in systemd's queue (`systemctl list-jobs`): while the server boots, what it still waits for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedJob {
    pub unit: String,
    /// `start`, `stop`, `restart`, …
    pub kind: String,
    /// In progress; otherwise it waits for another one.
    pub running: bool,
}

/// The services of one account's own systemd (`systemctl --user`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UserManager {
    pub user: String,
    pub uid: u32,
    /// The account sq runs as: its systemd answers without sudo.
    pub own: bool,
    /// Its systemd runs: somebody is logged in with it, or lingering is on.
    pub running: bool,
    /// `loginctl enable-linger`: its services start at boot and stay up without a login.
    pub linger: bool,
    /// Its loaded services; `None`: could not be read.
    pub services: Option<Vec<Unit>>,
    /// Services and timers the account switched on for itself, to run whenever its systemd does.
    pub enabled: Vec<String>,
    /// The last lines a failed service wrote itself, per unit.
    pub output: BTreeMap<String, Vec<String>>,
}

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
    /// What systemd still has to do.
    pub jobs: Vec<QueuedJob>,
    /// Units of every type systemd knows by name and cannot use: no file, an error in it, or masked.
    pub unusable: Vec<Unit>,
    /// Units that are switched on (a link in a `.wants` folder under /etc/systemd/system) and have no file anymore.
    pub dangling: Vec<String>,
    /// Those of `dangling` that a removed package left behind.
    pub leftovers: Vec<String>,
    /// The units that are active, among those that start a timer or service that is off.
    pub active_wanters: Vec<String>,
    /// The accounts with a systemd of their own, or with services switched on for it.
    pub users: Vec<UserManager>,
    /// What only root can read was read as root.
    pub root_reads: bool,
    /// The last lines a failed service wrote itself, per unit.
    pub output: BTreeMap<String, Vec<String>>,
    /// (unit file, state) of every timer: `enabled`, `disabled`, `static`, `masked`.
    pub timer_files: Vec<(String, String)>,
    pub listeners: Vec<firewall::Listener>,
    pub cron: Cron,
    /// NFS is in use here (a mount, an fstab line, the NFS server): rpcbind is needed then.
    pub nfs: bool,
    /// exim4 as Debian installs it: mail inside this server only (`dc_eximconfig_configtype='local'`).
    pub exim_local: bool,
    pub docker_installed: bool,
    pub docker_running: bool,
    /// `None`: Docker is not running, or can't be asked (root or the docker group).
    pub containers: Option<Vec<docker::Container>>,
    /// Docker runs, but gave no answer in time.
    pub docker_silent: bool,
    /// Container guest (docker, lxc, …).
    pub container: Option<String>,
}

fn systemctl(args: &str) -> String {
    util::exec(&format!("systemctl {} 2>/dev/null", args), false, false).1
}

/// The arguments of `systemctl show` for these units.
fn show_args(names: &[String], glob: Option<&str>) -> Option<String> {
    // `name@.timer` is a template, not a unit: systemctl refuses the whole command for it
    let mut args: Vec<String> = names.iter().filter(|n| !n.contains("@.")).map(|n| util::shell_single_quote(n)).collect();
    args.extend(glob.map(util::shell_single_quote));
    (!args.is_empty()).then(|| format!("show --all {} -p {} --no-pager", args.join(" "), PROPS))
}

/// The units of an answer, each once.
fn unique_units(out: &str) -> Vec<Unit> {
    let mut units: Vec<Unit> = Vec::new();
    for u in parse_units(out) {
        if !units.iter().any(|x| x.id == u.id) {
            units.push(u);
        }
    }
    units
}

/// The loaded units among `names` and those matching `glob`, each once. `--all`: a glob alone leaves out the loaded
/// units that are stopped.
fn show_units(names: &[String], glob: Option<&str>) -> Vec<Unit> {
    let mut units = show_args(names, glob).map(|args| unique_units(&systemctl(&args))).unwrap_or_default();
    units.retain(|u| u.load == "loaded");
    units
}

/// `systemctl list-units --plain --no-legend`: the unit is the first word with a dot in it.
fn unit_names(out: &str) -> Vec<String> {
    out.lines().filter_map(|l| l.split_whitespace().find(|w| w.contains('.'))).map(String::from).collect()
}

/// `systemctl list-jobs`: `  274 network-online.target  start waiting` (without a queue: `No jobs running.`).
pub fn parse_jobs(out: &str) -> Vec<QueuedJob> {
    out.lines()
        .filter_map(|l| {
            let words: Vec<&str> = l.split_whitespace().collect();
            let [number, unit, kind, state, ..] = words.as_slice() else { return None };
            let is_job = number.parse::<u64>().is_ok() && matches!(*state, "running" | "waiting");
            is_job.then(|| QueuedJob { unit: unit.to_string(), kind: kind.to_string(), running: *state == "running" })
        })
        .collect()
}

/// Units switched on in /etc/systemd/system whose link leads nowhere.
fn dangling_units() -> Vec<String> {
    let mut units: Vec<String> = Vec::new();
    for dir in std::fs::read_dir("/etc/systemd/system").into_iter().flatten().flatten() {
        let name = dir.file_name().to_string_lossy().into_owned();
        if !name.ends_with(".wants") && !name.ends_with(".requires") {
            continue;
        }
        for link in std::fs::read_dir(dir.path()).into_iter().flatten().flatten() {
            let unit = link.file_name().to_string_lossy().into_owned();
            let gone = link.path().symlink_metadata().is_ok() && std::fs::metadata(link.path()).is_err();
            if gone && !units.contains(&unit) {
                units.push(unit);
            }
        }
    }
    units
}

/// A file of an account with `~/.config/systemd/user` is its own work; the ones under /usr belong to packages.
fn from_package(u: &Unit) -> bool {
    u.file.starts_with("/usr/lib/") || u.file.starts_with("/lib/")
}

/// Text that belongs to an account (names of its files, answers of its systemd) without control characters: it must not
/// be able to write to the terminal of the admin who reads the review.
fn without_control(text: String) -> String {
    text.replace(|c: char| c.is_control() && c != '\n', "")
}

/// Ask the systemd of an account. For another one that takes root, which then becomes that account for this one command:
/// no login session, so no line in the login log.
fn user_systemctl(p: &sys::PasswdEntry, own: bool, args: &str) -> Option<String> {
    if own {
        let command = format!("XDG_RUNTIME_DIR=/run/user/{} timeout -k 2 12 systemctl --user {} 2>/dev/null", p.uid, args);
        let (is_err, out) = util::exec(&command, false, false);
        return (!is_err).then(|| without_control(out));
    }
    let zone = std::env::var("TZ").unwrap_or_default();
    sys::exec_root_noninteractive(&as_account(p.uid, p.gid, &zone, &format!("systemctl --user {}", args))).map(without_control)
}

/// Asked for by name with the services of an account: every systemd has it. On a fresh Debian 12 the one of an account
/// has no service at all, and an answer without this unit is none.
const ALWAYS_THERE: &str = "basic.target";

/// The answer of an account's systemd → its services. `None`: it did not answer.
fn user_services(answer: &str) -> Option<Vec<Unit>> {
    let units = unique_units(answer);
    if units.is_empty() {
        return None;
    }
    Some(units.into_iter().filter(|u| u.id.ends_with(".service") && (u.load == "loaded" || u.active == "failed")).collect())
}

/// A command that root runs as another account, which could try to turn that against the server: the time limit stays with
/// root (the account could stop a `timeout` of its own, and sq would wait forever), the command gets a session of its own
/// (none of its processes reaches the terminal root sits at), and its answer has a limit.
fn as_account(uid: u32, gid: u32, zone: &str, command: &str) -> String {
    // times are compared with the ones this run reads itself: the same time zone, also when the shell sets its own
    let zone = if zone.is_empty() { String::new() } else { format!("TZ={} ", util::shell_single_quote(zone)) };
    format!(
        "timeout -k 2 12 setsid -w setpriv --reuid={0} --regid={1} --clear-groups env -i PATH=/usr/bin:/bin LC_ALL=C {2}\
         XDG_RUNTIME_DIR=/run/user/{0} {3} | head -c 4194304",
        uid, gid, zone, command
    )
}

/// Folders with what an account switched on for itself: everything in them starts with its systemd.
const USER_WANTS: &[&str] = &["default.target.wants", "timers.target.wants", "sockets.target.wants"];

/// `ls -1d <home>/.config/systemd/user/*.wants/*` lines → the units in the folders of `home`.
pub fn enabled_for_user(list: &str, home: &str) -> Vec<String> {
    let base = format!("{}/.config/systemd/user/", home.trim_end_matches('/'));
    let mut units: Vec<String> = list
        .lines()
        .filter_map(|l| l.strip_prefix(&base)?.split_once('/'))
        .filter(|(folder, unit)| USER_WANTS.contains(folder) && !unit.contains('*'))
        .map(|(_, unit)| unit.to_string())
        .collect();
    units.sort();
    units.dedup();
    units
}

/// Whose systemd is looked at: people, root, and service accounts that are kept up without a login (rootless Podman is
/// set up that way). A display manager has a systemd of its own too, with nothing of the admin's in it.
fn has_own_services(uid: u32, me: u32, linger: bool) -> bool {
    uid == 0 || uid == me || uid >= 1_000 || linger
}

/// The accounts whose systemd runs, and those that switched services on for it.
fn load_users(services: &[Unit]) -> Vec<UserManager> {
    let me = std::fs::metadata("/proc/self").map(|m| std::os::unix::fs::MetadataExt::uid(&m)).unwrap_or(0);
    let running: Vec<u32> = services
        .iter()
        .filter(|u| u.active == "active")
        .filter_map(|u| u.id.strip_prefix("user@")?.strip_suffix(".service")?.parse().ok())
        .collect();
    let lingers = |p: &sys::PasswdEntry| Path::new("/var/lib/systemd/linger").join(&p.name).exists();
    let mut known = sys::read_all_passwd();
    // a directory service may leave an account out of the list, but it can be asked for by its number
    for uid in &running {
        if !known.iter().any(|p| p.uid == *uid) {
            known.extend(sys::parse_passwd(&util::exec(&format!("timeout 5 getent passwd {} 2>/dev/null", uid), false, false).1));
        }
    }
    // the homes of accounts from a directory service are left alone unless they are in use: a look can mount each of them
    let local = sys::read_passwd();
    let has_home = |p: &sys::PasswdEntry| (p.has_login_shell() || lingers(p)) && p.home.len() > 1 && local.iter().any(|l| l.uid == p.uid);
    let accounts: Vec<sys::PasswdEntry> =
        known.into_iter().filter(|p| has_own_services(p.uid, me, lingers(p)) && (running.contains(&p.uid) || has_home(p))).collect();
    let list = |homes: Vec<&str>| {
        format!(
            "for h in {}; do for w in {}; do ls -1d \"$h/.config/systemd/user/$w\"/*; done; done 2>/dev/null; true",
            homes.iter().map(|h| util::shell_single_quote(h.trim_end_matches('/'))).collect::<Vec<_>>().join(" "),
            USER_WANTS.join(" ")
        )
    };
    // homes are closed to other accounts: one listing as root for all of them, otherwise one's own only
    let everyone = list(accounts.iter().map(|p| p.home.as_str()).collect());
    let wants = sys::exec_root_noninteractive(&everyone).unwrap_or_else(|| {
        let mine = list(accounts.iter().filter(|p| p.uid == me).map(|p| p.home.as_str()).collect());
        util::exec(&mine, false, false).1
    });
    let wants = without_control(wants);
    let mut users: Vec<UserManager> = Vec::new();
    for p in &accounts {
        let mut m = UserManager {
            user: p.name.clone(),
            uid: p.uid,
            own: p.uid == me,
            running: running.contains(&p.uid),
            linger: lingers(p),
            enabled: enabled_for_user(&wants, &p.home),
            ..Default::default()
        };
        if (!m.running && m.enabled.is_empty()) || users.iter().any(|x| x.uid == m.uid) {
            continue;
        }
        if m.running {
            m.services = show_args(&[ALWAYS_THERE.to_string()], Some("*.service"))
                .and_then(|args| user_systemctl(p, m.own, &args))
                .and_then(|out| user_services(&out));
        }
        for u in m.services.iter().flatten().filter(|u| u.active == "failed").take(5) {
            let args = format!("_UID={} _SYSTEMD_USER_UNIT={} -n 40 -o short-iso", m.uid, util::shell_single_quote(&u.id));
            let lines = sys::read_journal(&args).map(|(out, _)| own_output(&out, u.inactive_enter, 2)).unwrap_or_default();
            if !lines.is_empty() {
                m.output.insert(u.id.clone(), lines);
            }
        }
        users.push(m);
    }
    users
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

    let failed = unit_names(&systemctl("list-units --state=failed --all --plain --no-legend --no-pager"));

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
    // who would have started what is off: a target that is up, or a service that never ran here
    let off = s.timers.iter().filter(|t| t.active != "active").chain(s.services.iter().filter(|u| u.is_enabled() && u.never_started()));
    let mut wanters: Vec<String> = off.flat_map(Unit::wanters).cloned().collect();
    wanters.sort();
    wanters.dedup();
    s.active_wanters = show_units(&wanters, None).into_iter().filter(|u| u.active == "active").map(|u| u.id).collect();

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
    s.jobs = parse_jobs(&systemctl("list-jobs --no-legend --no-pager"));
    // this may be its run: a review does not wait for itself
    s.jobs.retain(|j| j.unit != "sq-watch.service");
    let unusable = unit_names(&systemctl("list-units --state=not-found,bad-setting,error,masked --all --plain --no-legend --no-pager"));
    s.unusable = show_args(&unusable, None).map(|args| unique_units(&systemctl(&args))).unwrap_or_default();
    s.dangling = dangling_units();
    let helper = Path::new("/var/lib/systemd/deb-systemd-helper-enabled");
    s.leftovers = s.dangling.iter().filter(|u| helper.join(format!("{}.dsh-also", u)).exists()).cloned().collect();
    s.root_reads = sys::root_reads_available();
    s.users = load_users(&s.services);
    for u in s.failed.iter().filter(|u| u.is_service()).take(5) {
        if let Some((out, _)) = sys::read_journal(&format!("-u {} -n 40 -o short-iso", util::shell_single_quote(&u.id))) {
            let lines = own_output(&out, u.inactive_enter, 2);
            if !lines.is_empty() {
                s.output.insert(u.id.clone(), lines);
            }
        }
    }

    let crons = s.services.iter().filter(|u| CRON_UNITS.contains(&u.id.as_str()));
    s.cron = match crons.max_by_key(|u| u.active == "active") {
        Some(unit) => load_cron(unit),
        // anacron starts the scripts in /etc/cron.daily and the like, with or without cron
        None => load_without_cron(s.timers.iter().any(|t| t.id == "anacron.timer" && t.active == "active")),
    };
    s.listeners = firewall::listening_sockets();
    let read = |path: &str| sys::read_text(path).unwrap_or_default();
    s.nfs = nfs_in_use(&read("/proc/mounts"), &read("/etc/fstab"))
        || s.services.iter().any(|u| u.id.starts_with("nfs-") && u.id.contains("server") && u.active == "active");
    s.exim_local = exim_local_only(&read("/etc/exim4/update-exim4.conf.conf"));

    s.docker_installed = docker::installed();
    // asking a stopped Docker would start it (socket activation): only a running one is asked
    s.docker_running = s.docker_installed && s.services.iter().any(|u| u.id == "docker.service" && u.active == "active");
    s.containers = if s.docker_running { docker::list_containers() } else { None };
    s.docker_silent = docker::is_silent();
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

/// Whose units a check looks at: the system's, or those of one account (`systemctl --user`).
#[derive(Clone, Copy)]
struct Scope<'a> {
    user: Option<&'a UserManager>,
}

const SYSTEM: Scope<'static> = Scope { user: None };

impl Scope<'_> {
    /// `api.service`, `api.service of alice`.
    fn name(&self, id: &str) -> String {
        self.user.map_or_else(|| id.to_string(), |m| format!("{} of {}", id, m.user))
    }

    /// `failed-unit:nginx.service`, `failed-unit:alice/api.service` (a unit name has no slash).
    fn key(&self, what: &str, id: &str) -> String {
        self.user.map_or_else(|| format!("{}:{}", what, id), |m| format!("{}:{}/{}", what, m.user, id))
    }

    /// The command for these units, the way it has to be typed here.
    fn systemctl(&self, args: &str) -> String {
        match self.user {
            None => sys::sudo(&format!("systemctl {}", args)),
            Some(m) if m.own => format!("systemctl --user {}", args),
            Some(m) => {
                let command = format!("env XDG_RUNTIME_DIR=/run/user/{} systemctl --user {}", m.uid, args);
                // root may have no sudo installed; runuser is always there
                let become_user = if sys::typed_by_root() {
                    format!("runuser -u {} --", unit_arg(&m.user))
                } else {
                    format!("sudo -u {}", unit_arg(&m.user))
                };
                format!("{} {}", become_user, command)
            }
        }
    }

    fn journal_hint(&self, id: &str) -> String {
        match self.user {
            None => cmd_line("the log:", &sys::sudo(&format!("journalctl -u {} -n 30 --no-pager", unit_arg(id)))),
            Some(m) if m.own => cmd_line("the log:", &format!("journalctl --user -u {} -n 30 --no-pager", unit_arg(id))),
            Some(m) => {
                cmd_line("the log:", &sys::sudo(&format!("journalctl _UID={} _SYSTEMD_USER_UNIT={} -n 30 --no-pager", m.uid, unit_arg(id))))
            }
        }
    }
}

fn failed_finding(s: &ServicesState, u: &Unit, scope: Scope) -> Finding {
    let k = known(&u.id);
    let weight = match scope.user {
        // a file the account did not write came with a package, for a desktop or a session: rarely matters here. A command
        // started once with systemd-run stays marked as failed until its mark is cleared
        Some(_) if from_package(u) || u.file_state == "transient" => Weight::Minor,
        Some(_) => Weight::Major,
        None => k.map(|k| k.weight).unwrap_or(Weight::Major),
    };
    let when = u.inactive_enter.map(|t| format!(" {}", sys::ago(s.now - t))).unwrap_or_default();
    let job = u.timer().map(|t| format!(", the job of {},", t)).unwrap_or_default();
    let headline = format!("{}{} failed{}: {}", scope.name(&u.id), job, when, failure_reason(u));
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
    if scope.user.is_none() && !with.is_empty() {
        details.push(color::gray(&format!("{}, which starts it on demand, is marked as failed with it", with.join(", "))));
    }
    let output = scope.user.map_or(&s.output, |m| &m.output);
    details.extend(output.get(&u.id).into_iter().flatten().map(|line| format!("{} {}", color::gray("last output:"), line)));
    details.push(scope.journal_hint(&u.id));
    let id = unit_arg(&u.id);
    details.push(if !u.is_service() || u.kind == "oneshot" || u.timer().is_some() {
        cmd_line("run it again:", &scope.systemctl(&format!("start {}", id)))
    } else {
        cmd_line("after fixing the cause:", &scope.systemctl(&format!("restart {}", id)))
    });
    let level = if weight == Weight::Major { Level::Fail } else { Level::Warn };
    Finding::new(level, headline).named(scope.key("failed-unit", &u.id)).with_details(details)
}

/// What systemd says about the whole system. Its word and the lists below have to fit together: "degraded" without a
/// failed unit in the list, or no answer at all, is no reason for a ✓.
fn review_system(s: &ServicesState, f: &mut Vec<Finding>) {
    if s.services.is_empty() {
        f.push(sys::unchecked("systemctl gave no list of services: failed and stopped services were not checked"));
        return;
    }
    match s.system.as_str() {
        "running" => {}
        "degraded" if !s.failed.is_empty() => {}
        "degraded" => f.push(sys::unchecked("systemd says that a unit failed (degraded), but lists none: look with  systemctl --failed")),
        "maintenance" => f.push(
            sys::fail("rescue-mode", "the system is in rescue or emergency mode: most services are not running")
                .with_details(vec![cmd_line("leave it:", &sys::sudo("systemctl default"))]),
        ),
        "initializing" | "starting" => review_boot(s, f),
        "stopping" => f.push(sys::unchecked("the system is shutting down: its services are being stopped")),
        _ => f.push(sys::unchecked("systemd did not say whether the system is up (systemctl is-system-running)")),
    }
}

/// The boot is not over: some start jobs are in progress, and others wait for them.
fn review_boot(s: &ServicesState, f: &mut Vec<Finding>) {
    let starting: Vec<&str> = s.jobs.iter().filter(|j| j.running && j.kind == "start").map(|j| j.unit.as_str()).collect();
    let waiting: Vec<&str> = s.jobs.iter().filter(|j| !j.running && j.kind == "start").map(|j| j.unit.as_str()).collect();
    let on = if starting.is_empty() { String::new() } else { format!(": it waits for {}", short_list(&starting)) };
    if s.uptime <= BOOT_SECS {
        let up = span_label(s.uptime as i64);
        f.push(sys::unchecked(format!("the server is still starting (up {}){}: look again when it is done", up, on)));
        return;
    }
    let mut details = Vec::new();
    if !waiting.is_empty() {
        details.push(color::gray(&format!("these start only after that: {}", short_list(&waiting))));
    }
    details.push(cmd_line("the queue:", "systemctl list-jobs"));
    details.extend(starting.iter().take(2).map(|unit| SYSTEM.journal_hint(unit)));
    let message = format!("the system has not finished starting {} after boot{}", span_label(s.uptime as i64), on);
    f.push(sys::warn("boot-not-finished", message).with_details(details));
}

fn review_failed(s: &ServicesState, f: &mut Vec<Finding>) {
    // a socket or path that is marked failed because the service it starts failed is said under that service
    let listed: Vec<&Unit> =
        s.failed.iter().filter(|t| t.is_service() || !s.failed.iter().any(|u| u.is_service() && u.triggered_by.contains(&t.id))).collect();
    let found: Vec<Finding> = listed.iter().map(|u| failed_finding(s, u, SYSTEM)).collect();
    let serious = found.iter().any(|x| x.level >= Level::Warn);
    f.extend(shorten(found));
    if serious {
        f.push(sys::info(format!(
            "a unit stays marked as failed until it starts again; to clear the mark of one you no longer need: {}",
            sys::sudo("systemctl reset-failed <unit>")
        )));
    }
}

/// Services systemd starts again and again. `earlier` collects those that came back and stayed up.
fn review_restarts(units: &[Unit], now: i64, scope: Scope, f: &mut Vec<Finding>, earlier: &mut Vec<String>) {
    for u in units.iter().filter(|u| (u.restarts > 0 || u.waits_for_restart()) && u.active != "failed" && !is_getty(&u.id)) {
        let last = u.active_enter.map(|t| now - t);
        let name = scope.name(&u.id);
        let key = scope.key("service-crashing", &u.id);
        let times = match u.restarts {
            1 => "once".to_string(),
            n => format!("{} times", n),
        };
        // it ends as if its work was done: a program that puts itself in the background, or a job run in a loop
        let clean = matches!(u.result.as_str(), "" | "success") && u.waits_for_restart();
        if u.active == "activating" && !hangs(u, now) {
            // down right now, between two attempts, or a job that is at its next one
            let now = if u.waits_for_restart() || u.is_daemon() { "it is down again" } else { "it tries again right now" };
            let message = match (u.restarts, clean) {
                (0, false) => format!("{} just stopped: {}; systemd starts it again", name, failure_reason(u)),
                (0, true) => continue,
                (_, true) => format!("{} keeps ending without an error: systemd started it again {} and {}", name, times, now),
                (_, false) => format!("{} keeps crashing: systemd restarted it {} and {}", name, times, now),
            };
            let level = if u.restarts >= LOOP_RESTARTS && !clean { Level::Fail } else { Level::Warn };
            f.push(Finding::new(level, message).named(key).with_details(vec![scope.journal_hint(&u.id)]));
        } else if u.active == "active" && u.restarts >= LOOP_RESTARTS && last.is_some_and(|d| d < LOOP_WINDOW) {
            let when = sys::ago(last.unwrap_or(0));
            let message = format!("{} keeps restarting: systemd restarted it {}, the last time {}", name, times, when);
            f.push(sys::warn(key, message).with_details(vec![scope.journal_hint(&u.id)]));
        } else if u.active == "active" && u.restarts > 0 {
            let when = u.active_enter.map(|t| format!(", last {}", stamp_label(t))).unwrap_or_default();
            let of = scope.user.map(|m| format!(" of {}", m.user)).unwrap_or_default();
            earlier.push(format!("{}{} ({}×{})", u.name(), of, u.restarts, when));
        }
    }
}

/// How long a unit has been starting: since it left "inactive".
fn starting_for(u: &Unit, now: i64) -> i64 {
    u.inactive_exit.map_or(0, |t| now - t)
}

/// A daemon that has been starting for minutes. Jobs (`oneshot`) may take hours: they have a limit of their own.
fn hangs(u: &Unit, now: i64) -> bool {
    u.active == "activating" && u.kind != "oneshot" && !u.waits_for_restart() && starting_for(u, now) >= SLOW_SECS
}

/// Neither running nor failed: services that hang while they start, stop or read their configuration again.
fn review_hanging(units: &[Unit], now: i64, scope: Scope, f: &mut Vec<Finding>) {
    for u in units.iter().filter(|u| u.is_service()) {
        let id = unit_arg(&u.id);
        let name = scope.name(&u.id);
        if hangs(u, now) {
            let since = starting_for(u, now);
            let what = match u.sub.as_str() {
                "start-pre" => "a command that runs before it (ExecStartPre) has not finished",
                "start-post" => "it runs, but a command that runs after its start (ExecStartPost) has not finished",
                "start" if u.kind.starts_with("notify") => "it runs, but it has not told systemd that it is ready (Type=notify)",
                "start" if u.kind == "forking" => "its start command has not come back (Type=forking)",
                _ => "it is not ready yet",
            };
            let level = if since >= HUNG_SECS { Level::Fail } else { Level::Warn };
            f.push(
                Finding::new(level, format!("{} has been starting for {}: {}", name, span_label(since), what))
                    .named(scope.key("start-hangs", &u.id))
                    .with_details(vec![
                        color::gray("a database can need this long after a crash; its log says so then"),
                        scope.journal_hint(&u.id),
                        cmd_line("start it again:", &scope.systemctl(&format!("restart {}", id))),
                    ]),
            );
        } else if u.active == "deactivating"
            && let Some(since) = u.active_exit.or(u.state_change).map(|t| now - t).filter(|d| *d >= SLOW_SECS)
        {
            // each step of a stop (its command, the signal, the KILL) has the whole limit
            let left = u.stop_limit.map(|limit| limit - u.state_change.map_or(since, |t| now - t));
            let forced = u.sub.ends_with("sigkill");
            let what = match left {
                _ if forced => "systemd has sent it a KILL, and it is still there".to_string(),
                _ if u.no_kill => "systemd waits for it and never ends it by force (SendSIGKILL=no)".to_string(),
                None => "systemd waits for it as long as it takes (TimeoutStopSec: no limit)".to_string(),
                Some(left) if left >= 120 => format!("systemd ends it by force in {} (TimeoutStopSec)", span_label(left)),
                Some(left) if left > 0 => format!("systemd ends it by force in {} s (TimeoutStopSec)", left),
                Some(_) => "it does not end when it is told to".to_string(),
            };
            let why = if forced {
                "a process that survives a KILL waits for a disk or a network share that does not answer"
            } else {
                "a database can need this long to save its data, and a KILL loses what is not on disk yet: its log says how far it is"
            };
            let mut lines = vec![color::gray(why), scope.journal_hint(&u.id)];
            // systemd's own limit is over: before that, a KILL by hand only does harm
            if !forced && !u.no_kill && left.is_some_and(|left| left <= 0) {
                lines.push(cmd_line("end it the hard way:", &scope.systemctl(&format!("kill -s KILL {}", id))));
            }
            let message = format!("{} has been stopping for {}: {}", name, span_label(since), what);
            f.push(sys::warn(scope.key("stop-hangs", &u.id), message).with_details(lines));
        } else if u.active == "reloading"
            && let Some(since) = u.state_change.map(|t| now - t).filter(|d| *d >= SLOW_SECS)
        {
            f.push(
                sys::warn(
                    scope.key("reload-hangs", &u.id),
                    format!("{} runs, but has been reading its configuration again for {}: that hangs", name, span_label(since)),
                )
                .with_details(vec![scope.journal_hint(&u.id), cmd_line("start it again:", &scope.systemctl(&format!("restart {}", id)))]),
            );
        }
    }
}

/// The unit requires another one that does not exist or is switched off for good.
fn cannot_start_without(unit: &Unit, other: &Unit) -> bool {
    matches!(other.load.as_str(), "not-found" | "masked") && other.required_by.contains(&unit.id)
}

/// Units systemd knows by name and cannot use. None of them is ever marked as failed: systemd leaves them out at boot,
/// with a line in the log.
fn review_unit_files(s: &ServicesState, f: &mut Vec<Finding>) {
    let up = |u: &Unit| matches!(u.active.as_str(), "active" | "activating" | "reloading");
    let mut leftovers: Vec<&str> = Vec::new();
    for u in &s.unusable {
        let id = unit_arg(&u.id);
        let wanted = !u.wanted_by.is_empty() || !u.required_by.is_empty() || !u.triggered_by.is_empty() || u.file_state == "enabled";
        let file = if u.file.is_empty() { id.clone() } else { unit_arg(&u.file) };
        match u.load.as_str() {
            "bad-setting" | "error" => {
                let details = vec![
                    color::gray(&format!("its file: {}", file)),
                    cmd_line("what is wrong with it:", &format!("systemd-analyze verify {}", file)),
                    cmd_line(
                        "after fixing it:",
                        &sys::sudo(&format!("systemctl daemon-reload && {}", sys::sudo(&format!("systemctl restart {}", id)))),
                    ),
                ];
                let (level, what) = match (up(u), wanted) {
                    (true, _) => (Level::Warn, "runs, but its unit file has an error by now: once it stops, it cannot be started again"),
                    (false, true) => (Level::Fail, "cannot start: its unit file has an error, so systemd leaves it out"),
                    (false, false) => (Level::Warn, "cannot start: its unit file has an error"),
                };
                f.push(Finding::new(level, format!("{} {}", u.id, what)).named(format!("unit-file-error:{}", u.id)).with_details(details));
            }
            "not-found" if up(u) => f.push(
                sys::warn(
                    format!("unit-file-missing:{}", u.id),
                    format!("{} runs, but its unit file is gone: once it stops, or after a reboot, it does not come back", u.id),
                )
                .with_details(vec![cmd_line("no longer needed:", &sys::sudo(&format!("systemctl stop {}", id)))]),
            ),
            "not-found" if s.leftovers.contains(&u.id) => leftovers.push(&u.id),
            "not-found" if s.dangling.contains(&u.id) => f.push(
                sys::warn(
                    format!("unit-file-missing:{}", u.id),
                    format!("{} is enabled, but its unit file is gone: nothing starts it at boot", u.id),
                )
                .with_details(vec![cmd_line("no longer needed:", &sys::sudo(&format!("systemctl disable {}", id)))]),
            ),
            _ => {}
        }
        // a service that requires this one is never started either, and nothing marks it as failed
        let why = if u.load == "masked" { "is switched off for good (masked)" } else { "does not exist" };
        for x in s.services.iter().filter(|x| x.is_enabled() && x.active == "inactive" && cannot_start_without(x, u)) {
            let edit = sys::sudo(&format!("systemctl edit --full {}", unit_arg(&x.id)));
            let details = if u.load == "masked" {
                vec![
                    cmd_line("allow it again:", &sys::sudo(&format!("systemctl unmask {}", id))),
                    cmd_line("or take it out of the Requires= / BindsTo= line:", &edit),
                ]
            } else {
                vec![cmd_line("bring it back (often a package that is missing), or take it out of the Requires= / BindsTo= line:", &edit)]
            };
            f.push(
                sys::fail(
                    format!("cannot-start:{}", x.id),
                    format!("{} is enabled but cannot start: it requires {}, which {}", x.id, u.id, why),
                )
                .with_details(details),
            );
        }
    }
    if !leftovers.is_empty() {
        let names = leftovers.iter().map(|u| unit_arg(u)).collect::<Vec<_>>().join(" ");
        f.push(
            sys::info(format!("still switched on, but removed with their package: {} (harmless)", leftovers.join(", ")))
                .with_details(vec![cmd_line("to tidy up:", &sys::sudo(&format!("systemctl disable {}", names)))]),
        );
    }
    let changed: Vec<&str> = s
        .services
        .iter()
        .chain(&s.timers)
        .chain(&s.others)
        // (sq deletes the units of its own auto-revert as soon as a change is kept)
        .filter(|u| u.needs_reload && !u.file.starts_with("/run/") && !u.id.starts_with("sq-revert-"))
        .map(|u| u.id.as_str())
        .collect();
    if !changed.is_empty() {
        f.push(
            sys::info(format!("unit files changed on disk, but systemd still uses the old ones: {}", short_list(&changed)))
                .with_details(vec![cmd_line("read them again (nothing restarts):", &sys::sudo("systemctl daemon-reload"))]),
        );
    }
}

/// The services of the accounts (`systemctl --user`): the system's lists never show them.
fn review_users(s: &ServicesState, f: &mut Vec<Finding>, earlier: &mut Vec<String>) {
    let mut fine: Vec<String> = Vec::new();
    for m in &s.users {
        let scope = Scope { user: Some(m) };
        if let Some(units) = &m.services {
            let before = f.len();
            f.extend(shorten(units.iter().filter(|u| u.active == "failed").map(|u| failed_finding(s, u, scope)).collect()));
            review_hanging(units, s.now, scope, f);
            review_restarts(units, s.now, scope, f, earlier);
            let own = units.iter().filter(|u| u.running() && !from_package(u)).count();
            if f.len() == before && own > 0 {
                fine.push(format!("{} of {}", own, m.user));
            }
        } else if m.running {
            let why = if m.own || s.root_reads { "its systemd did not answer" } else { "that needs root" };
            f.push(sys::unchecked(format!("the services {} runs with systemctl --user were not checked: {}", m.user, why)));
        } else if m.linger && !m.enabled.is_empty() && matches!(s.system.as_str(), "running" | "degraded") {
            let unit = format!("user@{}.service", m.uid);
            // one that failed is in the list of failed units
            if !s.failed.iter().any(|u| u.id == unit) {
                f.push(
                    sys::warn(
                        format!("user-services-off:{}", m.user),
                        format!(
                            "what {} enabled with systemctl --user ({}) is down: lingering is on, but the systemd of {} does not run",
                            m.user,
                            short_list(&m.enabled),
                            m.user
                        ),
                    )
                    .with_details(vec![cmd_line("start it:", &sys::sudo(&format!("systemctl start {}", unit)))]),
                );
            }
        }
        if !m.linger && !m.enabled.is_empty() {
            f.push(
                sys::info(format!(
                    "what {} enabled with systemctl --user ({}) only runs while {} is logged in, not after a reboot: lingering is off",
                    m.user,
                    short_list(&m.enabled),
                    m.user
                ))
                .with_details(vec![cmd_line(
                    "to start them at boot and keep them up:",
                    &sys::sudo(&format!("loginctl enable-linger {}", unit_arg(&m.user))),
                )]),
            );
        }
    }
    if !fine.is_empty() {
        f.push(sys::ok(format!("no failed services of user accounts (systemctl --user), running: {}", fine.join(", "))));
    }
}

/// How to keep an enabled service off for good.
fn keep_off(u: &Unit) -> String {
    if u.file_state == "enabled" {
        return cmd_line("no longer needed:", &sys::sudo(&format!("systemctl disable {}", unit_arg(&u.id))));
    }
    // it has no link to remove: a program switches it on at each boot
    if let Some((version, cluster)) = u.name().strip_prefix("postgresql@").and_then(|c| c.split_once('-')) {
        let file = printable(&format!("/etc/postgresql/{}/{}/start.conf", version, cluster), 100);
        return color::gray(&format!("no longer needed: write  manual  in place of  auto  into {}", file));
    }
    cmd_line("no longer needed:", &sys::sudo(&format!("systemctl mask {}", unit_arg(&u.id))))
}

/// Meant to run since boot, and nothing started it: what it needs was not there while the server started, or it was
/// enabled without `--now`. systemd does not call that failed.
fn waits_for_boot(s: &ServicesState, u: &Unit) -> bool {
    matches!(s.system.as_str(), "running" | "degraded")
        && u.never_started()
        && u.wanters().any(|w| s.active_wanters.contains(w))
        && !s.jobs.iter().any(|j| j.unit == u.id)
        && !s.unusable.iter().any(|x| cannot_start_without(u, x))
}

/// Why a unit was never started, as far as systemd still knows.
fn why_not_started(s: &ServicesState, u: &Unit) -> String {
    let failed: Vec<&str> = s.failed.iter().filter(|x| x.required_by.contains(&u.id)).map(|x| x.id.as_str()).collect();
    color::gray(&if failed.is_empty() {
        "often something it needs was missing while the server started, or it was enabled without --now".to_string()
    } else {
        format!("it needs {}, which failed", short_list(&failed))
    })
}

/// Enabled at boot, a daemon, and not running: it stopped without an error, or was never started.
fn review_stopped(s: &ServicesState, f: &mut Vec<Finding>) {
    let unneeded = |u: &Unit| UNNEEDED.iter().any(|x| u.name() == x.unit);
    let mut quick: Vec<&str> = Vec::new();
    for u in &s.services {
        // a unit a socket, path or timer starts runs on demand: stopped is its normal state (Docker is looked at below)
        let on_demand = !u.triggered_by.is_empty();
        if !u.is_enabled() || u.active != "inactive" || !u.is_daemon() || on_demand || is_getty(&u.id) || unneeded(u) {
            continue;
        }
        // sets the server up at boot and ends (Debian 13)
        if u.id == "cloud-init-main.service" {
            continue;
        }
        let start = cmd_line("start it:", &sys::sudo(&format!("systemctl start {}", unit_arg(&u.id))));
        let key = format!("service-stopped:{}", u.id);
        let (Some(started), Some(ended)) = (u.active_enter, u.inactive_enter) else {
            if waits_for_boot(s, u) {
                let message = format!("{} is enabled but has not been started since the server booted", u.id);
                f.push(sys::warn(key, message).with_details(vec![why_not_started(s, u), start, keep_off(u)]));
            }
            continue;
        };
        if ended < started {
            continue;
        }
        if ended - started < QUICK_EXIT {
            quick.push(u.name());
            continue;
        }
        let message = format!(
            "{} is enabled but stopped since {} ({}): it was stopped by hand, or ended without an error",
            u.id,
            stamp_label(ended),
            sys::ago(s.now - ended)
        );
        f.push(sys::warn(key, message).with_details(vec![start, keep_off(u)]));
    }
    if !quick.is_empty() {
        f.push(sys::info(format!("enabled, but they ended or were stopped right after starting, without an error: {}", quick.join(", "))));
    }
}

/// A timer that is meant to come around again, but its job has ended and still counts as active: systemd waits for it to
/// become inactive before it plans the next run. Nothing says so, and the first run after each boot looks fine.
fn stays_active(s: &ServicesState, t: &Unit) -> bool {
    let ended = |u: &Unit| u.id == t.activates && u.active == "active" && u.sub == "exited";
    t.active == "active" && t.sub == "running" && (t.on_calendar || !t.counts_from_job.is_empty()) && s.services.iter().any(ended)
}

/// The timers that are up and have a next run (or whose job is at work right now).
fn waiting_timers(s: &ServicesState) -> Vec<&Unit> {
    s.timers.iter().filter(|t| t.active == "active" && t.sub != "elapsed" && !stays_active(s, t)).collect()
}

/// Scheduled jobs (systemd timers): jobs that never end, timers that are enabled but off, timers without a next run,
/// timers switched off for good.
fn review_timers(s: &ServicesState, f: &mut Vec<Finding>) {
    let before = f.len();
    for u in s.services.iter().filter(|u| u.kind == "oneshot" && u.active == "activating" && u.restarts == 0) {
        let run = starting_for(u, s.now);
        if run > STUCK_SECS {
            f.push(
                sys::warn(
                    format!("job-hangs:{}", u.id),
                    format!("{} has been running for {}: a job like this normally ends (it may hang)", u.id, span_label(run)),
                )
                .with_details(vec![
                    SYSTEM.journal_hint(&u.id),
                    cmd_line("stop it:", &sys::sudo(&format!("systemctl stop {}", unit_arg(&u.id)))),
                ]),
            );
        }
    }
    let job = |t: &Unit| if t.activates.is_empty() { "its job".to_string() } else { t.activates.clone() };
    let unusable = |t: &Unit| s.unusable.iter().any(|u| u.id == t.activates && u.load != "loaded");
    for t in s.timers.iter().filter(|t| s.timer_files.iter().any(|(file, state)| *file == t.id && state == "enabled")) {
        // waiting for its next run, already reported as failed, or kept off by a condition (fstrim in a container)
        if matches!(t.active.as_str(), "active" | "failed") || (t.condition_checked && !t.condition) {
            continue;
        }
        // enabled means "start it together with that unit". The RAID timers of mdadm belong to a service that only runs
        // on a server with an array: off is right everywhere else
        if !t.wanters().any(|w| s.active_wanters.contains(w)) {
            continue;
        }
        let details = if unusable(t) {
            vec![color::gray(&format!("{} is missing or its unit file has an error: until that is fixed, the timer cannot start", job(t)))]
        } else {
            vec![cmd_line("start it:", &sys::sudo(&format!("systemctl start {}", unit_arg(&t.id))))]
        };
        f.push(
            sys::warn(
                format!("timer-off:{}", t.id),
                format!("{} is enabled but not running: {} does not run before the next reboot", t.id, job(t)),
            )
            .with_details(details),
        );
    }
    for t in s.timers.iter().filter(|t| stays_active(s, t)) {
        let id = unit_arg(&job(t));
        f.push(
            sys::warn(
                format!("timer-never-runs:{}", t.id),
                format!(
                    "{} has no next run: {} still counts as running since its last one (RemainAfterExit=yes), so it is not started \
                     again before the next reboot",
                    t.id,
                    job(t)
                ),
            )
            .with_details(vec![
                cmd_line("run it again now:", &sys::sudo(&format!("systemctl restart {}", id))),
                cmd_line("for good: take RemainAfterExit=yes out of its file:", &sys::sudo(&format!("systemctl edit --full {}", id))),
            ]),
        );
    }
    for t in s.timers.iter().filter(|t| t.active == "active" && t.sub == "elapsed") {
        // a timer with a date or "once after boot" is done when that is over. One that counts from the last run of its
        // job has nothing to count from as long as the job never ran: it waits forever
        let busy = s.services.iter().any(|u| u.id == t.activates && matches!(u.active.as_str(), "active" | "activating" | "deactivating"));
        if t.counts_from_job.is_empty() || busy {
            continue;
        }
        f.push(
            sys::warn(
                format!("timer-never-runs:{}", t.id),
                format!(
                    "{} has no next run: it counts from the last run of {} ({}), and that has not run since the server started",
                    t.id,
                    job(t),
                    t.counts_from_job.join(", ")
                ),
            )
            .with_details(vec![
                cmd_line("start the count now:", &sys::sudo(&format!("systemctl start {}", unit_arg(&job(t))))),
                color::gray("and for the next reboot: add a line like OnBootSec=5min to the [Timer] part of its file"),
            ]),
        );
    }
    for (timer, consequence) in WATCHED_TIMERS {
        let Some((_, state)) = s.timer_files.iter().find(|(file, _)| file == timer) else {
            continue;
        };
        if !matches!(state.as_str(), "disabled" | "masked") {
            continue;
        }
        let enable = sys::sudo(&format!("systemctl enable --now {}", timer));
        let command =
            if state == "masked" { format!("{} && {}", sys::sudo(&format!("systemctl unmask {}", timer)), enable) } else { enable };
        f.push(
            sys::warn(format!("timer-disabled:{}", timer), format!("{} is switched off ({}): {}", timer, state, consequence))
                .with_details(vec![cmd_line("switch it on:", &command)]),
        );
    }
    let active = waiting_timers(s);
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

/// `cron-job-failed:root:backup.sh-3f1c9a7e`: the program's name to recognize it by, and a mark of the whole command,
/// because two jobs can start the same program.
fn cron_job_key(x: &CronFailure) -> String {
    format!("cron-job-failed:{}:{}-{}", x.user, crontab::program(&x.command).unwrap_or_default(), short_hash(&x.command))
}

/// Job files cron passes over. Nothing says so: at best there is one line in the log when cron reads the file.
fn review_cron_files(c: &Cron, f: &mut Vec<Finding>) {
    let mut found = Vec::new();
    for x in &c.ignored {
        let mut details = vec![x.way_out_line()];
        // the other jobs in the file do run
        if matches!(x.effect, Effect::NoneRuns | Effect::OtherWay) {
            details.push(cmd_line("no longer needed:", &sys::sudo(&format!("rm {}", unit_arg(&x.path)))));
        }
        found.push(sys::warn(x.key(), format!("{}: {}", x.headline(), x.why)).with_details(details));
    }
    f.extend(shorten(found));
    if c.unread > 0 {
        f.push(sys::unchecked(format!("{} of cron's job files or folders can only be read by root: not checked", c.unread)));
    }
}

fn review_cron(s: &ServicesState, f: &mut Vec<Finding>) {
    let c = &s.cron;
    if !c.installed {
        if !c.waiting.is_empty() {
            let waiting: Vec<&str> = c.waiting.iter().map(String::as_str).collect();
            f.push(
                sys::warn("cron-missing", format!("cron is not installed, so nothing starts the jobs in {}", short_list(&waiting)))
                    .with_fix(&sys::apt_install_cmd(&["cron"])),
            );
        }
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
                sys::warn("cron-off", format!("cron is installed but not running: its jobs do not run ({})", jobs))
                    .with_details(vec![cmd_line("start it:", &sys::sudo(&format!("systemctl enable --now {}", c.unit)))]),
            );
        }
        return;
    }
    review_cron_files(c, f);
    let runs_for = c.since.map(|t| s.now - t);
    match &c.failures {
        // the journal was cleared, or lies in memory: an empty log is no proof that every job worked
        Some(_) if c.log_empty && runs_for.is_none_or(|d| d > CRON_QUIET) => {
            let since = c.since.map(|t| format!(" since it was started {}", sys::ago(s.now - t))).unwrap_or_default();
            f.push(sys::unchecked(format!("cron runs ({}), but its log has no line of a job{}: failed jobs can't be seen", jobs, since)));
        }
        Some(list) if list.is_empty() => {
            // say how far back the answer reaches: a cron that was started a moment ago has seen few runs, and a
            // busy one wrote more lines than were read
            let fine = match (&c.read_from, runs_for.filter(|d| *d < 86_400)) {
                (Some(from), _) => format!("no job failed on its last run (cron's log was read from {} on)", from),
                (None, Some(d)) => format!("no job failed since cron was started {}", sys::ago(d)),
                (None, None) => "no job failed on its last run".to_string(),
            };
            f.push(sys::ok(format!("cron runs ({}): {}", jobs, fine)));
        }
        Some(list) => {
            for (i, x) in list.iter().enumerate() {
                let status = cron_status(&x.status);
                let runs = if x.streak > 1 {
                    format!("failed on its last {} runs (the latest {}, {})", x.streak, x.last, status)
                } else {
                    format!("failed on its last run ({}, {})", x.last, status)
                };
                // never its command: that can hold a password (`mysqldump -p…`), and `watch` sends findings to other places
                let program = crontab::program(&x.command);
                let search = |name: &String| format!("grep -rn {} /etc/crontab /etc/cron.d {}", unit_arg(name), USER_TABS);
                let mut details: Vec<String> = program.iter().map(|p| cmd_line("its line:", &sys::sudo(&search(p)))).collect();
                // where the answer is, once
                if i == 0 {
                    details.push(color::gray(
                        "what a job prints, cron mails to its user when a mail server is installed and throws away otherwise: to keep \
                         it, end the job's line with  >> /var/log/NAME.log 2>&1",
                    ));
                }
                let message = format!("a cron job of {} {}: {}", x.user, runs, program.as_deref().unwrap_or("sq can't name it"));
                f.push(sys::warn(cron_job_key(x), message).with_details(details));
            }
        }
        None if c.logs_failures => {
            f.push(sys::unchecked(format!("cron runs ({}); whether its jobs fail is in the journal, which needs root", jobs)))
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

/// Other containers of the same compose project run: the project is in use, so each of its containers is meant to be.
fn project_runs(c: &docker::Container, list: &[docker::Container]) -> bool {
    let project = |x: &docker::Container| x.compose.as_ref().map(|(files, _)| files.clone()).filter(|files| !files.is_empty());
    project(c).is_some_and(|files| list.iter().any(|x| x.running && x.name != c.name && project(x).as_ref() == Some(&files)))
}

/// `failed to create task for container: … runc create failed: unable to start container process: exec: "/app": stat
/// /app: no such file or directory: unknown` → the end of it: what comes before only names Docker's own layers.
fn start_error(error: &str) -> String {
    let text = printable(error, 2_000);
    let text = text.strip_suffix(": unknown").unwrap_or(&text);
    let cut = ["unable to start container process: ", "error during container init: ", "runc create failed: ", "on endpoint "];
    let text = cut.iter().fold(text, |t, mark| t.split_once(mark).map_or(t, |(_, rest)| rest));
    printable(text, 200)
}

/// Made by Docker and never ran: its first start failed, or the compose project never got to it.
fn container_never_started(s: &ServicesState, c: &docker::Container, list: &[docker::Container]) -> Option<Finding> {
    let age = c.created.map(|t| s.epoch - t);
    let when = age.map(|d| format!(" (made {})", sys::ago(d))).unwrap_or_default();
    let compose = project_runs(c, list);
    let docker = |args: String| sys::sudo(&format!("docker {}", args));
    let ways = vec![
        cmd_line("try again:", &docker(format!("start {}", c.name))),
        cmd_line("no longer needed:", &docker(format!("rm {}", c.name))),
    ];
    let key = format!("container-not-started:{}", c.name);
    if c.exit_code != 0 || !c.error.is_empty() {
        let why = if c.error.is_empty() { exit_reason(c) } else { start_error(&c.error) };
        // the restart policy only counts for a container that ran once: Docker does not try again
        let meant = compose || c.compose.is_some() || !matches!(c.restart.as_str(), "" | "no");
        let message = format!("container {} never started{}: {}", c.name, when, why);
        return Some(if meant { sys::warn(key, message) } else { sys::info(message) }.with_details(ways));
    }
    // `docker create` alone is no problem; `docker compose up` may be at it right now
    (compose && age.is_some_and(|d| d > 600)).then(|| {
        let message = format!("container {} never started{}, although the other containers of its compose project run", c.name, when);
        let waits = color::gray(&format!(
            "often another container it waits for (depends_on) did not become healthy; this waits for it again: {}",
            // the bare command would create the ones again that a newer image waits for, or a change in the file
            c.compose_in(&[&format!("up -d --no-recreate {}", c.compose.as_ref().map_or(String::new(), |(_, s)| util::shell_word(s)))])
        ));
        sys::warn(key, message).with_details(std::iter::once(waits).chain(ways).collect())
    })
}

fn review_containers(s: &ServicesState, f: &mut Vec<Finding>) {
    if !s.docker_installed {
        return;
    }
    if !s.docker_running {
        // docker.socket starts it on demand, so the general rule for stopped services leaves it out
        if let Some(u) = s.services.iter().find(|u| u.id == "docker.service")
            && u.is_enabled()
            && u.active == "inactive"
        {
            let start = cmd_line("start it:", &sys::sudo("systemctl start docker"));
            let key = "service-stopped:docker.service";
            if let Some(ended) = u.inactive_enter {
                let when = format!("{} ({})", stamp_label(ended), sys::ago(s.now - ended));
                f.push(
                    sys::warn(key, format!("docker.service is enabled but stopped since {}: no container runs", when))
                        .with_details(vec![start]),
                );
            } else if waits_for_boot(s, u) {
                let message = "docker.service is enabled but has not been started since the server booted: no container runs";
                f.push(sys::warn(key, message).with_details(vec![why_not_started(s, u), start]));
            }
        }
        return;
    }
    let Some(list) = &s.containers else {
        f.push(sys::unchecked(if s.docker_silent {
            "container states not checked: Docker gives no answer (sq linux docker review)"
        } else {
            "container states need root or the docker group (run without --no-sudo)"
        }));
        return;
    };
    let docker = |args: String| sys::sudo(&format!("docker {}", args));
    let mut found: Vec<Finding> = Vec::new();
    let (mut leftovers, mut restarted): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
    for c in list {
        let log = cmd_line("the log:", &docker(format!("logs --tail 30 {}", c.name)));
        match c.status.as_str() {
            "restarting" => found.push(
                sys::fail(
                    format!("container-crashing:{}", c.name),
                    format!("container {} keeps crashing: Docker restarted it {} time(s), {}", c.name, c.restart_count, exit_reason(c)),
                )
                .with_details(vec![log]),
            ),
            "running" => {
                let since = c.started.map(|t| s.epoch - t);
                if c.restart_count >= LOOP_RESTARTS && since.is_some_and(|d| d < LOOP_WINDOW) {
                    found.push(
                        sys::warn(
                            format!("container-crashing:{}", c.name),
                            format!(
                                "container {} keeps restarting: Docker restarted it {} times, the last time {}",
                                c.name,
                                c.restart_count,
                                sys::ago(since.unwrap_or(0))
                            ),
                        )
                        .with_details(vec![log.clone()]),
                    );
                } else if c.restart_count > 0 {
                    restarted.push(format!("{} ({}×)", c.name, c.restart_count));
                }
                if c.health == "unhealthy" {
                    found.push(
                        sys::warn(
                            format!("container-unhealthy:{}", c.name),
                            format!(
                                "container {} runs, but its health check fails: the app inside does not answer the way it should",
                                c.name
                            ),
                        )
                        .with_details(vec![
                            cmd_line("what the check says:", &docker(format!("inspect --format '{{{{json .State.Health}}}}' {}", c.name))),
                            log,
                        ]),
                    );
                }
            }
            // Swarm and Kubernetes put a new one in the place of a container that ended, and `docker compose run` or a shell
            // somebody left is done: to start one of these again would run its job twice
            "exited" | "dead" if ended_with_error(c) && !c.managed() => {
                let ago = c.finished.map(|t| s.epoch - t);
                let when = ago.map(|d| format!(" {}", sys::ago(d))).unwrap_or_default();
                // an old one that nobody needs is a leftover, unless something is meant to keep it running
                let meant = c.restart == "on-failure" || project_runs(c, list);
                if !meant && ago.is_some_and(|d| d > RECENT_SECS) {
                    leftovers.push(format!("{} ({},{})", c.name, exit_reason(c), when));
                    continue;
                }
                let policy = match c.restart.as_str() {
                    "" | "no" => "it has no restart policy, so it stays down",
                    "on-failure" => "its restart policy (on-failure) gave up",
                    _ => "it was not started again",
                };
                found.push(
                    sys::warn(
                        format!("container-failed:{}", c.name),
                        format!("container {} stopped with an error{}: {}; {}", c.name, when, exit_reason(c), policy),
                    )
                    .with_details(vec![
                        log,
                        format!(
                            "{} {} {}",
                            cmd_line("start it:", &docker(format!("start {}", c.name))),
                            color::gray("·"),
                            cmd_line("no longer needed:", &docker(format!("rm {}", c.name)))
                        ),
                    ]),
                );
            }
            "created" if !c.managed() => found.extend(container_never_started(s, c, list)),
            "paused" => found.push(
                sys::info(format!("container {} is paused: it answers nothing until it is unpaused", c.name))
                    .with_details(vec![cmd_line("unpause it:", &docker(format!("unpause {}", c.name)))]),
            ),
            _ => {}
        }
    }
    let quiet = !found.iter().any(Finding::is_open);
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
                sys::warn(
                    format!("unneeded-service:{}", x.unit),
                    format!("{} listens for other machines ({} {}): {}", x.unit, word, list, x.what),
                )
                .with_details(vec![cmd_line("switch it off:", &command)]),
            );
        }
    }
}

pub fn review(s: &ServicesState) -> Vec<Finding> {
    if !s.systemd {
        return vec![match &s.container {
            Some(kind) => sys::info(format!("systemd does not run here ({} container): there are no services to check", kind)),
            None => sys::unchecked("systemd does not run here: services are not checked"),
        }];
    }
    let mut f = Vec::new();
    let mut earlier: Vec<String> = Vec::new();
    review_system(s, &mut f);
    review_failed(s, &mut f);
    review_hanging(&s.services, s.now, SYSTEM, &mut f);
    review_restarts(&s.services, s.now, SYSTEM, &mut f, &mut earlier);
    review_unit_files(s, &mut f);
    // a ✓ only when systemd answered and everything it said is good: "no failed units" next to a service that hangs, or
    // while the server still boots, would be read as "all is well"
    if s.failed.is_empty() && !f.iter().any(|x| x.is_open() || x.unchecked) {
        let running = s.services.iter().filter(|u| u.running()).count();
        f.insert(0, sys::ok(format!("no failed units: {} services are running", running)));
    }
    review_stopped(s, &mut f);
    review_users(s, &mut f, &mut earlier);
    if !earlier.is_empty() {
        f.push(sys::info(format!("restarted by systemd after they stopped: {}", earlier.join(", "))));
    }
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
            "initializing" | "starting" => {
                let on: Vec<&str> = s.jobs.iter().filter(|j| j.running).take(4).map(|j| j.unit.as_str()).collect();
                let on = if on.is_empty() { String::new() } else { format!(": waits for {}", on.join(", ")) };
                color::yellow(&format!("still starting{}", on))
            }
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
    if !s.users.is_empty() {
        let of = |m: &UserManager| {
            let Some(units) = &m.services else {
                let why = match (m.running, m.own || s.root_reads) {
                    (false, _) => "(not running)",
                    (true, true) => "(did not answer)",
                    (true, false) => "(needs root)",
                };
                return format!("{} {}", m.user, color::gray(why));
            };
            let failed = units.iter().filter(|u| u.active == "failed").count();
            let up = units.iter().filter(|u| u.running() && !from_package(u)).count();
            let failed = if failed > 0 { format!(", {}", color::red(&format!("{} failed", failed))) } else { String::new() };
            format!("{} {} running{}", m.user, up, failed)
        };
        lines.push(sys::row("user services", s.users.iter().map(of).collect::<Vec<_>>().join(" · ")));
    }
    lines.push(sys::row("timers", format!("{} waiting for their next run", waiting_timers(s).len())));
    let c = &s.cron;
    lines.push(sys::row(
        "cron",
        match (c.installed, c.active) {
            (false, _) if c.waiting.is_empty() => color::gray("not installed"),
            (false, _) => color::yellow(&format!("not installed, but there are jobs for it: {}", c.waiting.join(", "))),
            (true, false) => color::yellow("installed, not running"),
            (true, true) => {
                let tabs = c.user_tabs.map(|n| format!(", {} user crontab(s)", n)).unwrap_or_default();
                let failures = if c.logs_failures { "failed jobs are logged" } else { "failed jobs are not logged" };
                let count = |of: &dyn Fn(&Effect) -> bool, what: &str| match c.ignored.iter().filter(|x| of(&x.effect)).count() {
                    0 => String::new(),
                    n => format!(" · {}", color::yellow(&format!("{} job file(s) {}", n, what))),
                };
                let ignored = count(&|e| *e == Effect::NoneRuns, "never run")
                    + &count(&|e| *e == Effect::OtherWay, "don't run as written")
                    + &count(&|e| matches!(e, Effect::Never(_) | Effect::LessOften), "with a time that is a mistake");
                format!(
                    "running {}{}",
                    color::gray(&format!("· {} entries in /etc/crontab and /etc/cron.d{} · {}", c.entries, tabs, failures)),
                    ignored
                )
            }
        },
    ));
    if s.docker_installed {
        lines.push(sys::row(
            "containers",
            match (&s.containers, s.docker_running) {
                (_, false) => color::gray("Docker is not running"),
                (None, true) if s.docker_silent => color::yellow("Docker gives no answer"),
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

    let table = |units: &[Unit], title: &str, wanted: &dyn Fn(&Unit) -> bool| -> Vec<String> {
        let mut shown: Vec<&Unit> = units
            .iter()
            .filter(|u| u.running() || matches!(u.active.as_str(), "activating" | "deactivating"))
            .filter(|u| wanted(u))
            .collect();
        shown.sort_by(|a, b| a.id.cmp(&b.id));
        let rows: Vec<Vec<String>> = shown
            .iter()
            .map(|u| {
                let (state, since) = match u.active.as_str() {
                    "activating" => (color::yellow("starting"), u.inactive_exit),
                    "deactivating" => (color::yellow("stopping"), u.active_exit),
                    _ => (color::green("running"), u.active_enter),
                };
                let restarts = if u.restarts > 0 { color::yellow(&u.restarts.to_string()) } else { color::gray("-") };
                vec![
                    u.name().to_string(),
                    state,
                    or_dash(since.map(|t| sys::ago(s.now - t))),
                    restarts,
                    color::gray(&printable(&u.description, 56)),
                ]
            })
            .collect();
        if rows.is_empty() {
            return Vec::new();
        }
        let mut lines = vec![String::new()];
        lines.extend(sys::table(&[title, "state", "since", "restarts", "what it is"], &rows));
        lines
    };
    lines.extend(table(&s.services, "service", &|_| true));
    for m in &s.users {
        lines.extend(table(m.services.as_deref().unwrap_or_default(), &format!("service of {}", m.user), &|u| !from_package(u)));
    }

    if !s.timers.is_empty() {
        let mut timers: Vec<&Unit> = s.timers.iter().collect();
        timers.sort_by(|a, b| a.id.cmp(&b.id));
        let rows: Vec<Vec<String>> = timers
            .iter()
            .map(|t| {
                let state = match t.active.as_str() {
                    "active" if stays_active(s, t) => color::yellow("no next run"),
                    "active" if t.sub == "elapsed" => color::gray("no next run"),
                    "active" => String::new(),
                    "failed" => color::red("failed"),
                    _ if t.condition_checked && !t.condition => color::gray("off here (a condition of the unit)"),
                    _ if t.file_state == "enabled" && t.wanters().any(|w| s.active_wanters.contains(w)) => {
                        color::yellow("enabled, not running")
                    }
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
                    "created" => {
                        let failed = c.exit_code != 0 || !c.error.is_empty();
                        (if failed { color::yellow("never started") } else { color::gray("never started") }, None)
                    }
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
    let opts = sys::parse_or_exit(CMD, args, &[], sys::REVIEW_FLAGS);
    if opts.help {
        return print_help();
    }
    sys::require_linux(false);
    sys::prepare_root_reads(opts.has("--no-sudo"));
    sys::finish_topic_review("services", collect_review(), &opts);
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
  show      (default) the system state, every running service (since when, automatic restarts), those of
            the user accounts, the timers with their last and next run, cron, and the containers
  review    failed units, with the reason and the last lines they wrote; services and containers that
            keep restarting; services that hang while they start or stop, a boot that never finished;
            unit files with an error or gone, services that require a missing one; services enabled at
            boot that are stopped or never started; those of user accounts (systemctl --user); containers that
            stopped with an error, never started, or fail their health check; scheduled jobs: timers
            that are enabled but not running or have no next run, the logrotate timer switched off, jobs
            that never end, cron missing or not running, cron jobs that fail, job files cron passes over;
            services a VPS does not need (rpcbind, avahi, cups, ModemManager, a local mail server)

{common}
  --no-sudo          never ask for the sudo password (the journal, crontabs, containers and the services
                     of other accounts may be skipped)
  -h, --help         show this help message

note: review only, sq changes nothing here. Each finding names its own command: the one that shows the
      log, starts the unit again, or switches it off. A failed unit stays marked until it starts again
      (or: sudo systemctl reset-failed <unit>).

cron: Debian's cron does not record a job that fails. To have failed jobs reported here, set
      EXTRA_OPTS="-L 5" in /etc/default/cron, then: sudo systemctl restart cron
      It also passes over a file without a word when its name has a dot, it does not belong to root,
      others can write to it, or one line in it is wrong; run-parts (cron.daily and the like) when the
      name has a dot or the file is not executable. A range that goes backwards (22-6, sat-sun) is an
      empty one for cron: that job never runs. The review names those files and lines.

user services: systemctl --user services of an account only run while it is logged in, unless lingering
      is on (sudo loginctl enable-linger <user>). Those of other accounts take root to read.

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

    /// A server that is up, with one service running: an empty list would mean that systemctl did not answer.
    fn state() -> ServicesState {
        ServicesState {
            systemd: true,
            system: "running".into(),
            now: now(),
            uptime: 345_165,
            epoch: 1_797_218_920,
            services: vec![service("ssh.service", "active", "running")],
            active_wanters: vec!["timers.target".into(), "multi-user.target".into()],
            ..Default::default()
        }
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
            wanted_by: vec!["multi-user.target".into()],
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

    fn keys(f: &[Finding]) -> Vec<&str> {
        f.iter().filter(|x| x.is_open()).map(|x| x.key.as_str()).collect()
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
        assert_eq!((span_micros("17us"), span_micros("1min 2.5s"), span_micros("0")), (Some(17), Some(62_500_000), Some(0)));
        assert_eq!((span_micros("infinity"), span_micros(""), span_micros("12")), (None, None, None));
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

        // a timer with two settings, one of which counts from the last run of its job (systemd 257)
        let clean = &parse_units(
            "TimersMonotonic={ OnUnitActiveUSec=1d ; next_elapse=1w 1d 16min 50.337323s }\nTimersMonotonic={ OnBootUSec=15min ; next_elapse=15min }\n\
             Id=systemd-tmpfiles-clean.timer\nRequiredBy=\nWantedBy=timers.target multi-user.target\nBoundBy=\nActiveState=active\n\
             FragmentPath=/usr/lib/systemd/system/systemd-tmpfiles-clean.timer\nStateChangeTimestamp=Thu 2026-12-24 14:20:00 WIB\n\
             ActiveExitTimestamp=\nNeedDaemonReload=yes\n",
        )[0];
        assert_eq!((clean.counts_from_job.clone(), clean.on_calendar), (vec!["OnUnitActiveSec=1d".to_string()], false));
        let apt = "TimersCalendar={ OnCalendar=*-*-* 06,18:00:00 ; next_elapse=Thu 2026-12-24 18:00:00 WIB }\nId=apt-daily.timer\n";
        assert!(parse_units(apt)[0].on_calendar);
        assert_eq!((clean.wanted_by.len(), clean.required_by.len(), clean.needs_reload), (2, 0, true));
        assert_eq!(clean.file, "/usr/lib/systemd/system/systemd-tmpfiles-clean.timer");
        assert_eq!((clean.state_change, clean.active_exit), (stamp("2026-12-24 14:20:00"), None));
        let store = &parse_units("Id=store.service\nRequiredBy=app.service\nBoundBy=web.service\nNeedDaemonReload=no\n")[0];
        assert_eq!((store.required_by.clone(), store.needs_reload), (vec!["app.service".to_string(), "web.service".to_string()], false));
        let stops = |props: &str| {
            let u = parse_units(&format!("Id=db.service\n{}\n", props)).remove(0);
            (u.stop_limit, u.no_kill)
        };
        assert_eq!(stops("TimeoutStopUSec=1min 30s\nSendSIGKILL=yes"), (Some(90), false));
        assert_eq!((stops("TimeoutStopUSec=infinity"), stops("TimeoutStopUSec=0\nSendSIGKILL=no")), ((None, false), (None, true)));
    }

    #[test]
    fn test_failure_reasons() {
        assert_eq!(failure_reason(&failed("a.service", "exit-code", 1)), "it ended with an error (exit code 1)");
        assert_eq!(
            failure_reason(&failed("a.service", "exit-code", 203)),
            "the program in ExecStart= is missing or can't be run (exit code 203)"
        );
        assert!(failure_reason(&failed("a.service", "exit-code", 217)).starts_with("the account in User= does not exist"));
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
        assert_eq!(keys(&f), ["failed-unit:nginx.service", "failed-unit:logrotate.service", "failed-unit:mnt-data.mount"]);
        assert!(f.iter().any(|x| x.level == Level::Info && x.message.contains("systemctl reset-failed <unit>")));
        assert!(!f.iter().any(|x| x.message.starts_with("no failed units")));

        // a server in deep trouble: every unit is a finding of its own (one that is only counted could not be accepted), but
        // only the first ones come with their details
        s.failed = (0..11).map(|i| failed(&format!("app{}.service", i), "exit-code", 2)).collect();
        let f = review(&s);
        assert_eq!(keys(&f).len(), 11);
        assert_eq!(f.iter().filter(|x| x.level == Level::Fail && !x.details.is_empty()).count(), MAX_DETAILED);
        assert!(keys(&f).contains(&"failed-unit:app10.service"));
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
        let all_well = |f: &[Finding]| f.iter().any(|x| x.message.starts_with("no failed units"));
        let mut s = state();
        assert!(all_well(&review(&s)));

        // a server that was started a moment ago: too early for a verdict, and no ✓ either
        let job = |unit: &str, running: bool| QueuedJob { unit: unit.into(), kind: "start".into(), running };
        s.system = "starting".into();
        s.uptime = 300;
        s.jobs = vec![job("network-wait.service", true), job("network-online.target", false), job("app.service", false)];
        let f = review(&s);
        let booting = find(&f, "the server is still starting (up 5 min): it waits for network-wait.service: look again when it is done");
        assert!(booting.unchecked && keys(&f).is_empty() && !all_well(&f), "{:#?}", f);

        // hours later it still is: something hangs, and the services behind it never start
        s.uptime = 7_200;
        let f = review(&s);
        assert_eq!(f[0].message, "the system has not finished starting 2 hours after boot: it waits for network-wait.service");
        assert_eq!((f[0].level, f[0].key.as_str()), (Level::Warn, "boot-not-finished"));
        assert!(f[0].details[0].contains("these start only after that: network-online.target, app.service"));
        assert!(details(&f[0]).contains("systemctl list-jobs") && details(&f[0]).contains("journalctl -u network-wait.service"));
        assert!(!all_well(&f));
        s.jobs = Vec::new();
        assert_eq!(review(&s)[0].message, "the system has not finished starting 2 hours after boot");

        s.system = "maintenance".into();
        assert_eq!((review(&s)[0].level, review(&s)[0].key.as_str()), (Level::Fail, "rescue-mode"));

        // what systemd says and what its lists say have to fit together, otherwise there is no ✓
        for (word, says) in [
            ("degraded", "systemd says that a unit failed (degraded), but lists none"),
            ("", "systemd did not say whether the system is up"),
            ("stopping", "the system is shutting down"),
        ] {
            s.system = word.into();
            let f = review(&s);
            assert!(find(&f, says).unchecked && !all_well(&f), "{}: {:#?}", word, f);
        }
        s.system = "degraded".into();
        s.failed = vec![failed("nginx.service", "exit-code", 1)];
        let f = review(&s);
        assert!(!f.iter().any(|x| x.unchecked) && keys(&f) == ["failed-unit:nginx.service"], "degraded, and that is why: {:#?}", f);
        // no answer at all is no good news
        s = ServicesState { services: Vec::new(), ..state() };
        let f = review(&s);
        assert!(f[0].unchecked && f[0].message.starts_with("systemctl gave no list of services") && !all_well(&f), "{:#?}", f);
    }

    #[test]
    fn test_short_list() {
        assert_eq!(short_list(&["a", "b"]), "a, b");
        assert_eq!(short_list(&["a", "b", "c", "d", "e"]), "a, b, c, d, e");
        assert_eq!(short_list(&["a", "b", "c", "d", "e", "f", "g"]), "a, b, c, d, e and 2 more");
    }

    #[test]
    fn test_parse_jobs() {
        let out = " 2847 network-online.target       start waiting\n 2846 systemd-wait.service        start running\n\
                   12 old.service stop running\n";
        let jobs = parse_jobs(out);
        assert_eq!(jobs.len(), 3);
        assert_eq!((jobs[0].unit.as_str(), jobs[0].kind.as_str(), jobs[0].running), ("network-online.target", "start", false));
        assert!(jobs[1].running && jobs[2].kind == "stop");
        assert!(parse_jobs("No jobs running.\n").is_empty() && parse_jobs("").is_empty());
    }

    #[test]
    fn test_review_restart_loops() {
        let mut s = state();
        let crashed = |id: &str, restarts: u64| Unit {
            restarts,
            result: "exit-code".into(),
            main_status: 1,
            ..service(id, "activating", "auto-restart")
        };
        let down = crashed("api.service", 14);
        let once = crashed("worker.service", 1);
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
        let down = find(&f, "api.service keeps crashing: systemd restarted it 14 times and it is down again");
        assert_eq!((down.level, down.key.as_str()), (Level::Fail, "service-crashing:api.service"));
        assert!(down.details[0].contains(&sys::sudo("journalctl -u api.service")));
        assert_eq!(find(&f, "worker.service keeps crashing: systemd restarted it once and it is down again").level, Level::Warn);
        assert_eq!(find(&f, "web.service keeps restarting: systemd restarted it 5 times, the last time 10 min ago").level, Level::Warn);
        let earlier = find(&f, "restarted by systemd after they stopped:");
        assert_eq!(earlier.level, Level::Info);
        assert_eq!(earlier.message, "restarted by systemd after they stopped: redis-server (2×, last 2026-12-01 10:11)");
        assert!(!f.iter().any(|x| x.message.contains("getty")));
        assert!(!f.iter().any(|x| x.message.starts_with("no failed units")), "not next to a crash loop: {:#?}", f);

        // seen between its first crash and the first restart: nothing is counted yet, but it is down
        s.services = vec![crashed("api.service", 0)];
        let f = review(&s);
        assert_eq!(f[0].message, "api.service just stopped: it ended with an error (exit code 1); systemd starts it again");
        assert_eq!((f[0].level, f[0].key.as_str()), (Level::Warn, "service-crashing:api.service"));
        // a job run in a loop (Restart=always) ends without an error every time: said, but it is no crash
        s.services = vec![Unit { result: "success".into(), ..crashed("poll.service", 400) }];
        let f = review(&s);
        assert_eq!(f[0].message, "poll.service keeps ending without an error: systemd started it again 400 times and it is down again");
        assert_eq!(f[0].level, Level::Warn);
        s.services = vec![Unit { result: "success".into(), ..crashed("poll.service", 0) }];
        assert!(keys(&review(&s)).is_empty(), "{:#?}", review(&s));
        // a job (oneshot) with Restart=on-failure that is at its next try is not "down"
        s.services = vec![Unit { sub: "start".into(), kind: "oneshot".into(), ..crashed("sync.service", 5) }];
        assert_eq!(review(&s)[0].message, "sync.service keeps crashing: systemd restarted it 5 times and it tries again right now");
    }

    #[test]
    fn test_review_hanging_services() {
        // Type=notify and the program never says that it is ready (or TimeoutStartSec=infinity): systemd neither calls it
        // running nor failed
        let mut s = state();
        let starting = |id: &str, kind: &str, sub: &str, secs: i64| Unit {
            kind: kind.into(),
            inactive_exit: Some(now() - secs),
            active_enter: None,
            ..service(id, "activating", sub)
        };
        s.services.push(starting("db.service", "notify", "start", 130));
        let f = review(&s);
        assert_eq!(
            f[0].message,
            "db.service has been starting for 2 min: it runs, but it has not told systemd that it is ready (Type=notify)"
        );
        assert_eq!((f[0].level, f[0].key.as_str()), (Level::Warn, "start-hangs:db.service"));
        assert!(details(&f[0]).contains(&sys::sudo("journalctl -u db.service")));
        assert!(details(&f[0]).contains("start it again:") && details(&f[0]).contains(&sys::sudo("systemctl restart db.service")));
        assert!(!f.iter().any(|x| x.message.starts_with("no failed units")), "{:#?}", f);

        // longer than any normal start: whatever needs it is down
        for (kind, sub, says) in [
            ("notify-reload", "start", "it has not told systemd that it is ready"),
            ("forking", "start", "its start command has not come back (Type=forking)"),
            ("simple", "start-pre", "a command that runs before it (ExecStartPre) has not finished"),
            ("simple", "start-post", "it runs, but a command that runs after its start (ExecStartPost) has not finished"),
            ("dbus", "start", "it is not ready yet"),
        ] {
            s.services = vec![starting("db.service", kind, sub, 40 * 60)];
            let f = review(&s);
            assert!(f[0].level == Level::Fail && f[0].message.starts_with("db.service has been starting for 40 min: "), "{:#?}", f);
            assert!(f[0].message.contains(says), "{}: {}", sub, f[0].message);
            assert_eq!(keys(&f), ["start-hangs:db.service"], "one finding, also with restarts before it");
        }
        // it hangs in a restart: said once, as what it is now
        s.services = vec![Unit { restarts: 3, ..starting("db.service", "notify", "start", 600) }];
        assert_eq!(keys(&review(&s)), ["start-hangs:db.service"]);

        // a start of a minute is normal, and a job (oneshot) may take hours
        s.services = vec![
            service("ssh.service", "active", "running"),
            starting("db.service", "notify", "start", 60),
            starting("backup.service", "oneshot", "start", 5 * 3_600),
        ];
        let f = review(&s);
        assert!(keys(&f).is_empty() && f[0].message == "no failed units: 1 services are running", "{:#?}", f);

        // it does not end when it is told to
        let stopping = |sub: &str, in_step: i64, limit: Option<i64>| Unit {
            active_exit: Some(now() - 200),
            state_change: Some(now() - in_step),
            stop_limit: limit,
            ..service("app.service", "deactivating", sub)
        };
        s.services = vec![stopping("stop-sigterm", 200, Some(90))];
        let f = review(&s);
        assert_eq!(f[0].message, "app.service has been stopping for 3 min: it does not end when it is told to");
        assert_eq!((f[0].level, f[0].key.as_str()), (Level::Warn, "stop-hangs:app.service"));
        assert!(details(&f[0]).contains(&sys::sudo("systemctl kill -s KILL app.service")));
        // systemd still waits, has no limit, or may not use force: Redis, PostgreSQL and MariaDB save their data then
        for (unit, what) in [
            (stopping("stop-sigterm", 200, None), "systemd waits for it as long as it takes (TimeoutStopSec: no limit)"),
            (stopping("stop-sigterm", 200, Some(3_600)), "systemd ends it by force in 56 min (TimeoutStopSec)"),
            // the stop command had its 90 seconds, now the signal has them
            (stopping("stop-sigterm", 50, Some(90)), "systemd ends it by force in 40 s (TimeoutStopSec)"),
            (
                Unit { no_kill: true, ..stopping("stop-sigterm", 200, Some(90)) },
                "systemd waits for it and never ends it by force (SendSIGKILL=no)",
            ),
        ] {
            s.services = vec![unit];
            let f = review(&s);
            assert_eq!(f[0].message, format!("app.service has been stopping for 3 min: {}", what));
            assert!(details(&f[0]).contains("a KILL loses what is not on disk yet") && !details(&f[0]).contains("kill -s KILL"));
            assert!(details(&f[0]).contains(&sys::sudo("journalctl -u app.service")));
        }
        s.services = vec![stopping("stop-sigkill", 200, Some(90))];
        let f = review(&s);
        assert!(f[0].message.ends_with(": systemd has sent it a KILL, and it is still there"));
        assert!(details(&f[0]).contains("a disk or a network share") && !details(&f[0]).contains("kill -s KILL"));
        s.services = vec![Unit { active_exit: Some(now() - 30), ..service("app.service", "deactivating", "stop-sigterm") }];
        assert!(keys(&review(&s)).is_empty());

        // a reload that never ends: the service runs, but it takes no new configuration
        s.services = vec![Unit { state_change: Some(now() - 1_200), ..service("proxy.service", "reloading", "reload") }];
        let f = review(&s);
        assert_eq!(f[0].message, "proxy.service runs, but has been reading its configuration again for 20 min: that hangs");
        assert_eq!((f[0].level, f[0].key.as_str()), (Level::Warn, "reload-hangs:proxy.service"));
        s.services = vec![Unit { state_change: Some(now() - 3), ..service("proxy.service", "reloading", "reload") }];
        assert_eq!(review(&s)[0].message, "no failed units: 1 services are running");
    }

    #[test]
    fn test_review_unit_files() {
        let broken = |id: &str, load: &str, active: &str| Unit {
            id: id.into(),
            load: load.into(),
            active: active.into(),
            file: format!("/etc/systemd/system/{}", id),
            ..Default::default()
        };
        // an error in the file: systemd leaves the unit out at boot, and nothing marks it as failed
        let mut s = state();
        let wanted = Unit { wanted_by: vec!["multi-user.target".into()], ..broken("app.service", "bad-setting", "inactive") };
        s.unusable = vec![wanted, broken("spare.service", "error", "inactive"), broken("web.service", "bad-setting", "active")];
        let f = review(&s);
        assert_eq!(f[0].message, "app.service cannot start: its unit file has an error, so systemd leaves it out");
        assert_eq!((f[0].level, f[0].key.as_str()), (Level::Fail, "unit-file-error:app.service"));
        assert!(details(&f[0]).contains("systemd-analyze verify /etc/systemd/system/app.service"));
        let again = format!("{} && {}", sys::sudo("systemctl daemon-reload"), sys::sudo("systemctl restart app.service"));
        assert!(details(&f[0]).contains(&again), "{:?}", f[0].details);
        assert_eq!((f[1].level, f[1].message.as_str()), (Level::Warn, "spare.service cannot start: its unit file has an error"));
        assert_eq!(f[2].level, Level::Warn);
        assert_eq!(f[2].message, "web.service runs, but its unit file has an error by now: once it stops, it cannot be started again");
        assert!(!f.iter().any(|x| x.message.starts_with("no failed units")), "{:#?}", f);

        // units that others name and that are not there are normal (`After=`, `Wants=`), and so is a masked one
        let named = |id: &str, by: &str| Unit { file: String::new(), wanted_by: vec![by.into()], ..broken(id, "not-found", "inactive") };
        s.unusable = vec![
            named("display-manager.service", "graphical.target"),
            named("tmp.mount", "systemd-logind.service"),
            Unit { load: "masked".into(), ..named("cryptsetup.service", "sysinit.target") },
        ];
        assert_eq!(review(&s)[0].message, "no failed units: 1 services are running", "{:#?}", review(&s));

        // gone while it runs, switched on without a file, and what a removed package leaves behind
        s.unusable = vec![
            Unit { active: "active".into(), ..named("app.service", "multi-user.target") },
            named("lost.service", "multi-user.target"),
            named("ntp.service", "multi-user.target"),
        ];
        s.dangling = vec!["lost.service".into(), "ntp.service".into()];
        s.leftovers = vec!["ntp.service".into()];
        let f = review(&s);
        assert_eq!(keys(&f), ["unit-file-missing:app.service", "unit-file-missing:lost.service"]);
        assert!(
            f[0].message
                .starts_with("app.service runs, but its unit file is gone: once it stops, or after a reboot, it does not come back")
        );
        assert_eq!(f[1].message, "lost.service is enabled, but its unit file is gone: nothing starts it at boot");
        assert!(details(&f[1]).contains(&sys::sudo("systemctl disable lost.service")));
        let left = find(&f, "still switched on, but removed with their package: ntp.service (harmless)");
        assert!(left.level == Level::Info && details(left).contains(&sys::sudo("systemctl disable ntp.service")));

        // the file on disk is newer than what systemd uses: a note, and the ✓ stays
        let mut s = state();
        s.services.push(Unit { needs_reload: true, ..service("app.service", "active", "running") });
        let f = review(&s);
        assert_eq!(f[0].message, "no failed units: 2 services are running");
        let note = find(&f, "unit files changed on disk, but systemd still uses the old ones: app.service");
        assert!(note.level == Level::Info && details(note).contains(&sys::sudo("systemctl daemon-reload")));
        // the unit of a change that was kept is gone, and nothing to look after
        s.services = vec![Unit { needs_reload: true, ..service("sq-revert-boot.service", "inactive", "dead") }];
        assert!(!review(&s).iter().any(|x| x.message.contains("changed on disk")));
    }

    #[test]
    fn test_review_services_that_require_a_missing_one() {
        // `Requires=` on a unit that is not there: the service stays "inactive", without a failed mark
        let mut s = state();
        let missing = Unit {
            id: "store.service".into(),
            load: "not-found".into(),
            active: "inactive".into(),
            required_by: vec!["app.service".into(), "spare.service".into()],
            ..Default::default()
        };
        let app = service("app.service", "inactive", "dead");
        let spare = Unit { file_state: "disabled".into(), ..service("spare.service", "inactive", "dead") };
        s.services.extend([app.clone(), spare]);
        s.unusable = vec![missing.clone()];
        let f = review(&s);
        assert_eq!(f[0].message, "app.service is enabled but cannot start: it requires store.service, which does not exist");
        assert_eq!((f[0].level, keys(&f)), (Level::Fail, vec!["cannot-start:app.service"]));
        assert!(f[0].details[0].contains("bring it back") && f[0].details[0].contains(&sys::sudo("systemctl edit --full app.service")));
        // masked: the way out is one command
        s.unusable = vec![Unit { load: "masked".into(), ..missing.clone() }];
        let f = review(&s);
        assert_eq!(
            f[0].message,
            "app.service is enabled but cannot start: it requires store.service, which is switched off for good (masked)"
        );
        assert!(f[0].details[0].contains("allow it again:") && f[0].details[0].contains(&sys::sudo("systemctl unmask store.service")));
        // it runs all the same (it was started before the other one went away): not down
        s.services = vec![service("app.service", "active", "running")];
        s.unusable = vec![missing];
        assert!(keys(&review(&s)).is_empty());
    }

    #[test]
    fn test_review_user_services() {
        let unit = |id: &str, file: &str, active: &str, sub: &str| Unit { file: file.into(), ..service(id, active, sub) };
        let mine = "/home/alice/.config/systemd/user/api.service";
        let alice = UserManager {
            user: "alice".into(),
            uid: 1001,
            running: true,
            linger: true,
            services: Some(vec![
                unit("api.service", mine, "active", "running"),
                unit("dbus.service", "/usr/lib/systemd/user/dbus.service", "active", "running"),
            ]),
            ..Default::default()
        };
        let mut s = state();
        s.root_reads = true;
        s.users = vec![alice.clone()];
        let f = review(&s);
        assert!(keys(&f).is_empty(), "{:#?}", f);
        // dbus came with a package and runs for everybody: not one of alice's
        assert_eq!(
            find(&f, "no failed services of user accounts").message,
            "no failed services of user accounts (systemctl --user), running: 1 of alice"
        );

        // the system's own lists say nothing about this one
        let down = Unit { file: mine.into(), ..failed("api.service", "exit-code", 1) };
        let mut m = alice.clone();
        m.services = Some(vec![down.clone()]);
        m.output.insert("api.service".into(), vec!["listen: address already in use".into()]);
        s.users = vec![m.clone()];
        let f = review(&s);
        assert_eq!(f[0].message, "no failed units: 1 services are running", "that line is about the system's units");
        let api = find(&f, "api.service of alice failed 3 hours ago: it ended with an error (exit code 1)");
        assert_eq!((api.level, api.key.as_str()), (Level::Fail, "failed-unit:alice/api.service"));
        assert!(details(api).contains("last output:") && details(api).contains("listen: address already in use"));
        assert!(
            details(api).contains(&sys::sudo("journalctl _UID=1001 _SYSTEMD_USER_UNIT=api.service -n 30 --no-pager")),
            "{:?}",
            api.details
        );
        assert!(
            details(api).contains("-u alice")
                && details(api).contains("env XDG_RUNTIME_DIR=/run/user/1001 systemctl --user restart api.service")
        );
        assert!(!f.iter().any(|x| x.message.starts_with("no failed services of user")));
        // one's own services need no sudo
        m.own = true;
        s.users = vec![m];
        let f = review(&s);
        let api = find(&f, "api.service of alice failed");
        assert!(details(api).contains("journalctl --user -u api.service -n 30 --no-pager"));
        assert!(details(api).contains("systemctl --user restart api.service") && !details(api).contains("sudo"), "{:?}", api.details);

        // a file of a package (for a desktop session), or a command started once with systemd-run: worth a look, no alarm
        let package = Unit { file: "/usr/lib/systemd/user/portal.service".into(), ..failed("portal.service", "exit-code", 1) };
        let once = Unit { file_state: "transient".into(), ..failed("run-u7.service", "exit-code", 1) };
        s.users = vec![UserManager { services: Some(vec![package, once]), ..alice.clone() }];
        let f = review(&s);
        assert_eq!(find(&f, "portal.service of alice failed").level, Level::Warn);
        assert_eq!(find(&f, "run-u7.service of alice failed").level, Level::Warn);

        // crash loops and hanging starts, like those of the system
        let looping =
            Unit { restarts: 8, result: "exit-code".into(), main_status: 1, ..service("api.service", "activating", "auto-restart") };
        let hanging = Unit { kind: "notify".into(), inactive_exit: Some(now() - 600), ..service("bot.service", "activating", "start") };
        let earlier = Unit { restarts: 1, ..service("feed.service", "active", "running") };
        s.users = vec![UserManager { services: Some(vec![looping, hanging, earlier]), ..alice.clone() }];
        let f = review(&s);
        assert_eq!(find(&f, "api.service of alice keeps crashing: systemd restarted it 8 times").key, "service-crashing:alice/api.service");
        assert_eq!(find(&f, "bot.service of alice has been starting for 10 min").key, "start-hangs:alice/bot.service");
        assert!(find(&f, "restarted by systemd after they stopped:").message.contains("feed of alice (1×"));

        // a systemd that runs nothing answers too (a fresh Debian 12), and has nothing to say about
        let nothing = "Id=basic.target\nLoadState=loaded\nActiveState=active\nSubState=active\n";
        assert_eq!(user_services(nothing).as_deref(), Some(&[][..]));
        assert_eq!((user_services(""), user_services("Failed to connect to bus\n")), (None, None));
        let answer = format!("{}\nId=api.service\nLoadState=loaded\n\nId=old.service\nLoadState=not-found\n", nothing);
        assert_eq!(user_services(&answer).unwrap().iter().map(|u| u.id.as_str()).collect::<Vec<_>>(), vec!["api.service"]);
        s.users = vec![UserManager { services: Some(Vec::new()), ..alice.clone() }];
        assert!(!review(&s).iter().any(|x| x.message.contains("alice") || x.unchecked));
        // not readable: said, never counted as fine
        s.users = vec![UserManager { services: None, ..alice.clone() }];
        s.root_reads = false;
        let f = review(&s);
        assert!(find(&f, "the services alice runs with systemctl --user were not checked: that needs root").unchecked);
        s.root_reads = true;
        assert!(find(&review(&s), "the services alice runs with systemctl --user were not checked: its systemd did not answer").unchecked);

        // switched on, but without lingering they are gone after a reboot
        let enabled = vec!["api.service".to_string(), "backup.timer".to_string()];
        s.users = vec![UserManager { linger: false, enabled: enabled.clone(), ..alice.clone() }];
        let f = review(&s);
        let linger = find(&f, "what alice enabled with systemctl --user (api.service, backup.timer) only runs while alice is logged in");
        assert!(linger.level == Level::Info && details(linger).contains(&sys::sudo("loginctl enable-linger alice")));
        // nobody is logged in and lingering is off: its systemd does not run, which is no failed read
        s.users = vec![UserManager { running: false, linger: false, services: None, enabled: enabled.clone(), ..alice.clone() }];
        let f = review(&s);
        assert!(!f.iter().any(|x| x.unchecked) && f.iter().any(|x| x.message.contains("lingering is off")), "{:#?}", f);
        s.users = vec![UserManager { enabled: enabled.clone(), ..alice.clone() }];
        assert!(!review(&s).iter().any(|x| x.message.contains("lingering")));

        // lingering is on and nothing runs: these services are down, and no list of systemd's says so
        s.users = vec![UserManager { running: false, services: None, enabled, ..alice }];
        let f = review(&s);
        let off = find(&f, "what alice enabled with systemctl --user (api.service, backup.timer) is down: lingering is on");
        assert_eq!((off.level, off.key.as_str()), (Level::Warn, "user-services-off:alice"));
        assert!(details(off).contains(&sys::sudo("systemctl start user@1001.service")));
        // said once when that systemd failed, and not at all while the server still boots
        s.failed = vec![failed("user@1001.service", "exit-code", 1)];
        s.system = "degraded".into();
        assert_eq!(keys(&review(&s)), ["failed-unit:user@1001.service"]);
        s.failed.clear();
        s.system = "starting".into();
        s.uptime = 40;
        assert!(keys(&review(&s)).is_empty(), "{:#?}", review(&s));
    }

    #[test]
    fn test_whose_systemd_is_looked_at() {
        assert!(has_own_services(0, 1000, false) && has_own_services(1001, 1000, false));
        // a login service such as an LDAP directory gives out large numbers
        assert!(has_own_services(1_234_600_500, 1000, false));
        // rootless Podman under an account of its own, and the login screen of a desktop
        assert!(has_own_services(997, 1000, true) && !has_own_services(116, 1000, false));
        assert!(has_own_services(116, 116, false), "sq runs as this one");
    }

    #[test]
    fn test_services_an_account_enabled() {
        let list = "/home/alice/.config/systemd/user/default.target.wants/api.service\n\
                    /home/alice/.config/systemd/user/timers.target.wants/backup.timer\n\
                    /home/alice/.config/systemd/user/graphical-session.target.wants/tray.service\n\
                    /home/alicia/.config/systemd/user/default.target.wants/other.service\n";
        assert_eq!(enabled_for_user(list, "/home/alice"), ["api.service", "backup.timer"]);
        assert_eq!(enabled_for_user(list, "/home/alice/"), ["api.service", "backup.timer"]);
        assert_eq!(enabled_for_user(list, "/home/alicia"), ["other.service"]);
        assert!(enabled_for_user(list, "/root").is_empty() && enabled_for_user("", "/home/alice").is_empty());
        // a shell that finds nothing leaves the pattern as it is
        assert!(enabled_for_user("/root/.config/systemd/user/default.target.wants/*\n", "/root").is_empty());
        // a name with a terminal sequence in it (window title, clear screen) is only text in the review
        assert_eq!(without_control("a\u{1b}]0;x\u{7}b\u{1b}[2J\nc\r\u{9b}d".into()), "a]0;xb[2J\ncd");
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
        // a condition of the unit keeps it off
        never.active_enter = None;
        never.condition = false;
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
        let quick = "enabled, but they ended or were stopped right after starting, without an error: irqbalance";
        assert!(f.iter().any(|x| x.level == Level::Info && x.message == quick));
    }

    #[test]
    fn test_review_services_that_never_started() {
        // its start job ended with "dependency" at boot: systemd leaves it inactive, and nothing is marked as failed
        let waiting = |id: &str| Unit { active_enter: None, condition: false, condition_checked: false, ..service(id, "inactive", "dead") };
        let mut s = state();
        s.services.push(waiting("app.service"));
        let f = review(&s);
        let app = find(&f, "app.service is enabled but has not been started since the server booted");
        assert_eq!((app.level, app.key.as_str()), (Level::Warn, "service-stopped:app.service"));
        assert!(app.details[0].contains("enabled without --now") && app.details[1].contains(&sys::sudo("systemctl start app.service")));
        // what it needs failed: that is the reason
        s.failed = vec![Unit { required_by: vec!["app.service".into()], ..failed("srv-data.mount", "exit-code", 32) }];
        assert!(find(&review(&s), "app.service is enabled but has not").details[0].contains("it needs srv-data.mount, which failed"));
        s.failed.clear();

        let quiet = |s: &ServicesState| !review(s).iter().any(|x| x.message.contains("has not been started"));
        // the server still boots, a start is on its way, nothing that is up wants it, or a condition keeps it off
        assert!(quiet(&ServicesState { system: "starting".into(), ..s.clone() }));
        let job = QueuedJob { unit: "app.service".into(), kind: "start".into(), running: false };
        assert!(quiet(&ServicesState { jobs: vec![job], ..s.clone() }));
        assert!(quiet(&ServicesState { active_wanters: vec!["timers.target".into()], ..s.clone() }));
        let with = |u: Unit| ServicesState { services: vec![service("ssh.service", "active", "running"), u], ..s.clone() };
        assert!(quiet(&with(Unit { condition_checked: true, ..waiting("app.service") })));
        assert!(quiet(&with(Unit { file_state: "disabled".into(), ..waiting("app.service") })));
        assert!(quiet(&with(Unit { kind: "oneshot".into(), ..waiting("app.service") })));
        assert!(quiet(&with(Unit { triggered_by: vec!["app.socket".into()], ..waiting("app.service") })));
        // it requires a unit that does not exist: said once, as the reason why it cannot start
        let missing =
            Unit { load: "not-found".into(), required_by: vec!["app.service".into()], ..service("store.service", "inactive", "dead") };
        let f = review(&ServicesState { unusable: vec![missing], ..s.clone() });
        assert_eq!(keys(&f), ["cannot-start:app.service"]);

        // Docker is looked at with its containers
        let mut s = ServicesState { docker_installed: true, ..state() };
        s.services.push(Unit { triggered_by: vec!["docker.socket".into()], ..waiting("docker.service") });
        let f = review(&s);
        let docker = find(&f, "docker.service is enabled but has not been started since the server booted: no container runs");
        assert_eq!(docker.key, "service-stopped:docker.service");
    }

    #[test]
    fn test_review_stopped_postgresql() {
        // the clusters of Debian and Ubuntu are switched on by a program at each boot
        let cluster = Unit {
            file_state: "enabled-runtime".into(),
            kind: "forking".into(),
            active_enter: Some(now() - 9 * 86_400),
            inactive_enter: Some(now() - 86_400),
            ..service("postgresql@16-main.service", "inactive", "dead")
        };
        let mut s = state();
        s.services.push(cluster.clone());
        let f = review(&s);
        let stopped = find(&f, "postgresql@16-main.service is enabled but stopped since 2026-12-13 03:28 (24 hours ago)");
        assert!(stopped.level == Level::Warn && stopped.details[0].contains("systemctl start postgresql@16-main.service"));
        let off = super::super::finding::plain(&stopped.details[1]);
        assert_eq!(off, "no longer needed: write  manual  in place of  auto  into /etc/postgresql/16/main/start.conf");
        // others of that kind have no such file, and no link that `systemctl disable` could remove
        s.services = vec![Unit { id: "tor@default.service".into(), ..cluster }];
        assert!(find(&review(&s), "tor@default.service is enabled").details[1].contains(&sys::sudo("systemctl mask tor@default.service")));
        // one that requires a missing unit cannot start, however it was switched on
        s.unusable = vec![Unit {
            load: "masked".into(),
            required_by: vec!["tor@default.service".into()],
            ..service("x.service", "inactive", "dead")
        }];
        assert!(keys(&review(&s)).contains(&"cannot-start:tor@default.service"));
    }

    #[test]
    fn test_leftovers_with_an_escape_in_the_name() {
        let id = "dev-disk-by\\x2duuid-1234.service";
        let mut s = state();
        s.unusable = vec![Unit { load: "not-found".into(), ..service(id, "inactive", "dead") }];
        s.leftovers = vec![id.into()];
        let f = review(&s);
        let left = find(&f, "still switched on, but removed with their package: dev-disk-by\\x2duuid-1234.service (harmless)");
        assert!(left.details[0].contains(&sys::sudo("systemctl disable 'dev-disk-by\\x2duuid-1234.service'")), "{:?}", left);
    }

    #[test]
    fn test_command_as_another_account() {
        // the account could stop a `timeout` that runs as itself: the one that counts stands in front of setpriv
        let command = as_account(1001, 1002, "Asia/Jakarta", "systemctl --user show");
        assert_eq!(
            command,
            "timeout -k 2 12 setsid -w setpriv --reuid=1001 --regid=1002 --clear-groups env -i PATH=/usr/bin:/bin LC_ALL=C \
             TZ='Asia/Jakarta' XDG_RUNTIME_DIR=/run/user/1001 systemctl --user show | head -c 4194304"
        );
        assert!(as_account(1, 1, "", "x").contains("LC_ALL=C XDG_RUNTIME_DIR=/run/user/1 x |"));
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
        let timer = |id: &str, wanted_by: &str| Unit {
            id: id.into(),
            load: "loaded".into(),
            active: "inactive".into(),
            sub: "dead".into(),
            file_state: "enabled".into(),
            activates: id.replace(".timer", ".service"),
            wanted_by: vec![wanted_by.into()],
            ..Default::default()
        };
        s.timers.push(timer("backup.timer", "timers.target"));
        s.timer_files.push(("backup.timer".into(), "enabled".into()));
        let f = review(&s);
        let one = find(&f, "backup.timer is enabled but not running: backup.service does not run before the next reboot");
        assert_eq!((one.level, one.key.as_str()), (Level::Warn, "timer-off:backup.timer"));
        assert!(one.details[0].contains("start it:") && one.details[0].contains(&sys::sudo("systemctl start backup.timer")));
        assert!(!f.iter().any(|x| x.level == Level::Ok && x.message.contains("timers wait")));
        // several: a finding for each, to be fixed or accepted one by one
        s.timers.push(timer("report.timer", "timers.target"));
        s.timer_files.push(("report.timer".into(), "enabled".into()));
        assert_eq!(keys(&review(&s)), ["timer-off:backup.timer", "timer-off:report.timer"]);
        // its job is missing: starting the timer would only fail
        s.unusable = vec![Unit { id: "report.service".into(), load: "not-found".into(), active: "inactive".into(), ..Default::default() }];
        let f = review(&s);
        assert!(details(find(&f, "report.timer is enabled")).contains("report.service is missing or its unit file has an error"));
        s.timers.truncate(3);
        s.timer_files.truncate(3);
        s.unusable.clear();

        // the RAID timers of a stock Ubuntu: enabled, but they belong to a service that only runs with an array
        for id in ["mdcheck_start.timer", "mdcheck_continue.timer", "mdmonitor-oneshot.timer"] {
            s.timers.push(timer(id, "mdmonitor.service"));
            s.timer_files.push((id.into(), "enabled".into()));
        }
        let f = review(&s);
        assert!(keys(&f).is_empty() && f.iter().any(|x| x.message == waiting), "{:#?}", f);
        // with an array the service runs, and the same timers have to
        s.active_wanters.push("mdmonitor.service".into());
        assert_eq!(
            keys(&review(&s)),
            ["timer-off:mdcheck_start.timer", "timer-off:mdcheck_continue.timer", "timer-off:mdmonitor-oneshot.timer"]
        );
        s.timers.truncate(3);
        s.timer_files.truncate(3);

        // switched off for good: log rotation always matters (certbot's timer belongs to the certs topic)
        s.timer_files
            .extend([("logrotate.timer".to_string(), "disabled".to_string()), ("certbot.timer".to_string(), "masked".to_string())]);
        let f = review(&s);
        let rotate = find(&f, "logrotate.timer is switched off (disabled): the log files under /var/log are no longer rotated");
        assert!(
            rotate.details[0].contains("switch it on:") && rotate.details[0].contains(&sys::sudo("systemctl enable --now logrotate.timer"))
        );
        assert!(!f.iter().any(|x| x.message.starts_with("certbot.timer")), "{:#?}", f);
        s.timer_files[3].1 = "masked".into();
        let f = review(&s);
        let rotate = find(&f, "logrotate.timer is switched off (masked)");
        assert!(rotate.details[0].contains("systemctl unmask logrotate.timer && "), "{:?}", rotate.details);

        // OnUnitActiveSec= counts from the last run of the job: when that never ran, no run is ever planned
        let mut s = state();
        let elapsed = |id: &str, counts: &[&str]| Unit {
            active: "active".into(),
            sub: "elapsed".into(),
            counts_from_job: counts.iter().map(|c| c.to_string()).collect(),
            ..timer(id, "timers.target")
        };
        s.timers = vec![elapsed("sync.timer", &["OnUnitActiveSec=6h"]), elapsed("once.timer", &[])];
        s.timer_files = vec![("sync.timer".into(), "enabled".into()), ("once.timer".into(), "enabled".into())];
        let f = review(&s);
        // the other one had its date or its "15 minutes after boot": done, as planned
        assert_eq!(keys(&f), ["timer-never-runs:sync.timer"]);
        let never =
            find(&f, "sync.timer has no next run: it counts from the last run of sync.service (OnUnitActiveSec=6h), and that has not run");
        assert!(never.level == Level::Warn && never.details[0].contains(&sys::sudo("systemctl start sync.service")));
        assert!(never.details[1].contains("OnBootSec=5min"));
        assert!(!f.iter().any(|x| x.message.contains("wait for their next run")), "{:#?}", f);
        // its job is at work: the count starts when it is done
        s.services.push(Unit { kind: "oneshot".into(), ..service("sync.service", "activating", "start") });
        assert!(keys(&review(&s)).is_empty());

        // the job has ended, but still counts as active (RemainAfterExit=yes): it ran once, and never again until a reboot
        let mut s = state();
        let daily = Unit { active: "active".into(), sub: "running".into(), on_calendar: true, ..timer("backup.timer", "timers.target") };
        s.timers = vec![daily.clone()];
        s.timer_files = vec![("backup.timer".into(), "enabled".into())];
        s.services.push(Unit { kind: "oneshot".into(), ..service("backup.service", "active", "exited") });
        let f = review(&s);
        assert_eq!(keys(&f), ["timer-never-runs:backup.timer"]);
        let once =
            find(&f, "backup.timer has no next run: backup.service still counts as running since its last one (RemainAfterExit=yes)");
        assert!(once.details[0].contains(&sys::sudo("systemctl restart backup.service")), "{:?}", once.details);
        assert!(once.details[1].contains(&sys::sudo("systemctl edit --full backup.service")));
        assert!(render_show(&s).contains("0 waiting for their next run") && render_show(&s).contains("no next run"));
        // "once after boot" is meant that way, and a job that is at work right now ends some day
        s.timers = vec![Unit { on_calendar: false, ..daily.clone() }];
        assert!(keys(&review(&s)).is_empty());
        s.timers = vec![daily];
        s.services = vec![Unit { kind: "oneshot".into(), ..service("backup.service", "activating", "start") }];
        assert!(keys(&review(&s)).is_empty() && review(&s).iter().any(|x| x.message.starts_with("1 timers wait")), "{:#?}", review(&s));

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
        assert_eq!(stuck[0].key, "job-hangs:backup.service");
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
        // the failure line names the job's process id; the id in front of it is the process that waited
        let failures = parse_cron_journal(CRON_JOURNAL, false);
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
        assert_eq!(parse_cron_journal(tested, false)[0].status, "exit status 2");
        // with 8 in -L, cron writes the job's id in front of the command
        let with_pid = "2026-12-14T04:00:01+0000 vps CRON[20]: (root) CMD ([21] /bin/false)\n\
                        2026-12-14T04:00:01+0000 vps CRON[20]: (CRON) error (grandchild #21 failed with exit status 1)\n";
        let f = parse_cron_journal(with_pid, true);
        assert_eq!((f[0].command.as_str(), f[0].streak), ("/bin/false", 1));
        // without it nobody hides the failure of another job behind such a command
        let forged = "2026-12-14T04:00:01+0000 vps CRON[21]: (root) CMD (/srv/dump.sh)\n\
                      2026-12-14T04:00:01+0000 vps CRON[30]: (alice) CMD ([21] true)\n\
                      2026-12-14T04:00:09+0000 vps CRON[20]: (CRON) error (grandchild #21 failed with exit status 1)\n";
        let f = parse_cron_journal(forged, false);
        assert_eq!((f.len(), f[0].user.as_str(), f[0].command.as_str()), (1, "root", "/srv/dump.sh"));
        // a streak ends with a run that leaves no error line
        let recovered = "2026-12-14T04:00:01+0000 vps CRON[30]: (root) CMD (/bin/x)\n\
                         2026-12-14T04:00:01+0000 vps CRON[29]: (CRON) error (grandchild #30 failed with exit status 1)\n\
                         2026-12-14T04:01:01+0000 vps CRON[40]: (root) CMD (/bin/x)\n\
                         2026-12-14T04:02:01+0000 vps CRON[50]: (root) CMD (/bin/x)\n\
                         2026-12-14T04:02:01+0000 vps CRON[49]: (CRON) error (grandchild #50 failed with exit status 1)\n";
        assert_eq!(parse_cron_journal(recovered, false)[0].streak, 1);
        assert!(parse_cron_journal("", false).is_empty());
        // a process id comes around again: the failure belongs to the run that has it now, not to the job that had
        // it last week
        let reused = "2026-12-07T03:00:01+0000 vps CRON[1712]: (root) CMD (/srv/weekly.sh)\n\
                      2026-12-14T04:00:01+0000 vps CRON[1712]: (root) CMD (/srv/hourly.sh)\n\
                      2026-12-14T04:00:05+0000 vps CRON[1700]: (CRON) error (grandchild #1712 failed with exit status 2)\n";
        let f = parse_cron_journal(reused, false);
        assert_eq!(f.len(), 1, "{:#?}", f);
        assert_eq!((f[0].command.as_str(), f[0].last.as_str()), ("/srv/hourly.sh", "2026-12-14 04:00"));
        // a failure line without a start line (cut off, or `-L 4` alone) names no job: it is not pinned on another one
        assert!(
            parse_cron_journal("2026-12-14T04:00:05+0000 vps CRON[1700]: (CRON) error (grandchild #99 failed with exit status 2)\n", false)
                .is_empty()
        );

        // fewer lines than asked for: everything since cron started was read, unless the journal begins later than that
        let first = stamp("2026-12-14 03:59:01").unwrap();
        assert_eq!(cron_read_from(CRON_JOURNAL, None, 20_000), None);
        assert_eq!(cron_read_from(CRON_JOURNAL, Some(first - 3_000), 20_000), None, "Debian's own first job came an hour later");
        assert_eq!(cron_read_from(CRON_JOURNAL, Some(first - 40 * 86_400), 20_000).as_deref(), Some("2026-12-14 03:59"));
        assert_eq!(cron_read_from(CRON_JOURNAL, None, 18).as_deref(), Some("2026-12-14 03:59"));
        assert_eq!(cron_read_from("", None, 0), None);

        assert_eq!(cron_log_level(&["/usr/sbin/cron", "-f"]), 1);
        assert_eq!((cron_log_level(&["/usr/sbin/cron", "-f", "-L", "5", ""]), cron_log_level(&["cron", "-L15"])), (5, 15));
        assert_eq!((cron_log_level(&["-L", "0"]), cron_log_level(&["-L"]), cron_log_level(&["-l"])), (0, 1, 1));

        let dpkg = "e2fsprogs: /etc/cron.d/e2scrub_all\nman-db, dpkg: /etc/cron.daily/dpkg\n";
        assert!(packaged("/etc/cron.d/e2scrub_all", dpkg) && packaged("/etc/cron.daily/dpkg", dpkg));
        assert!(!packaged("/etc/cron.d/backup", dpkg) && !packaged("/etc/cron.d/e2scrub_all", ""));
    }

    #[test]
    fn test_cron_files() {
        let stat = "0 644 1 regular file|/etc/crontab\n0 644 1 regular file|/etc/cron.d/backup\n1000 664 2 regular file|/etc/cron.d/two words\n\
                    0 755 2 directory|/etc/cron.d/old\n0 755 1 regular empty file|/etc/cron.daily/empty\n0 4755 1 regular file|/etc/cron.daily/x\n\
                    stat: cannot stat\n";
        let files = parse_cron_stat(stat);
        assert_eq!(
            files.iter().map(|f| f.path.as_str()).collect::<Vec<_>>(),
            ["/etc/crontab", "/etc/cron.d/backup", "/etc/cron.d/two words", "/etc/cron.daily/empty", "/etc/cron.daily/x"]
        );
        assert_eq!((files[2].uid, files[2].mode, files[2].links, files[2].script), (1000, 0o664, 2, false));
        assert!(files[3].script && files[4].mode == 0o4755 && parse_cron_stat("").is_empty());

        // what cron and run-parts pass over, each rule tried with the cron of Debian 11 to 13 and Ubuntu 22.04 to 26.04
        let users = |name: &str| matches!(name, "root" | "www-data");
        let tab =
            |path: &str, text: &str| CronFile { path: path.into(), mode: 0o644, links: 1, text: Some(text.into()), ..Default::default() };
        let job = "SHELL=/bin/sh\n0 3 * * * root /usr/local/bin/backup\n";
        let why = |f: &CronFile| cron_ignores(f, false, &users).map(|x| x.why);
        let fine = tab("/etc/cron.d/backup", job);
        assert_eq!(why(&fine), None);
        // other modes and an `@when` line are fine too
        assert_eq!(why(&CronFile { mode: 0o600, ..fine.clone() }), None);
        assert_eq!(why(&CronFile { mode: 0o755, ..fine.clone() }), None);
        assert_eq!(why(&tab("/etc/cron.d/up", "@reboot www-data /srv/up.sh\n")), None);

        let dotted = cron_ignores(&tab("/etc/cron.d/backup.cron", job), false, &users).unwrap();
        assert_eq!(dotted.why, "cron skips a file whose name has more than letters, digits, - and _");
        assert_eq!(dotted.way_out.1.unwrap(), sys::sudo("mv -n /etc/cron.d/backup.cron /etc/cron.d/backup-cron"));
        assert_eq!(cron_ignores(&tab("/etc/cron.d/backup.cron", job), true, &users), None, "cron -l takes other names too");
        let foreign = cron_ignores(&CronFile { uid: 1000, ..fine.clone() }, false, &users).unwrap();
        assert_eq!(foreign.why, "cron ignores a file that does not belong to root");
        assert_eq!(foreign.way_out.1.unwrap(), sys::sudo("chown root:root /etc/cron.d/backup"));
        let open = cron_ignores(&CronFile { mode: 0o664, ..fine.clone() }, false, &users).unwrap();
        assert_eq!(open.why, "cron ignores a file that others than root can change");
        assert_eq!(open.way_out.1.unwrap(), sys::sudo("chmod go-w /etc/cron.d/backup"));
        assert_eq!(why(&CronFile { links: 2, ..fine.clone() }).unwrap(), "cron ignores a file with more than one name (a hard link)");
        let cut = cron_ignores(&tab("/etc/cron.d/backup", job.trim_end()), false, &users).unwrap();
        assert_eq!(cut.why, "its last line has no line break at the end: cron then ignores the whole file");
        assert_eq!(cut.way_out.1.unwrap(), format!("echo | {} > /dev/null", sys::sudo("tee -a /etc/cron.d/backup")));
        // the user column was forgotten: the command stands in its place
        let no_user = why(&tab("/etc/cron.d/backup", "# nightly\n0 3 * * * /usr/local/bin/backup --all\n")).unwrap();
        assert_eq!(no_user, "line 2 runs as the user \"/usr/local/bin/backup\", who does not exist: cron then ignores the whole file");
        assert!(why(&tab("/etc/cron.d/up", "@daily gone /srv/up.sh\n")).unwrap().starts_with("line 1 runs as the user \"gone\""));
        // one line cron can't read, and none of the jobs run; what each line may hold is tested in crontab.rs
        let hour = cron_ignores(&tab("/etc/cron.d/backup", &format!("{}0 25 * * * root /srv/x\n", job)), false, &users).unwrap();
        assert_eq!(hour.why, "line 3 has a time cron can't read (its hour): cron then ignores the whole file");
        assert!(hour.way_out.0.contains("hour (0-23)") && hour.way_out.1.is_none());
        let windows = cron_ignores(&tab("/etc/cron.d/backup", "0 3 * * * root /srv/x\r\n"), false, &users).unwrap();
        assert_eq!(windows.way_out.1.unwrap(), sys::sudo("sed -i 's/\\r$//' /etc/cron.d/backup"));
        assert_eq!(windows.effect, Effect::OtherWay);
        // cron takes these times without a word, and the job never runs, or less often: the other jobs do run
        let problems = |text: &str| cron_file_problems(&tab("/etc/cron.d/backup", text), false, &users);
        let [never] = &problems(&format!("{}0 22-6 * * * root /srv/x\n", job))[..] else {
            panic!("one finding");
        };
        assert_eq!((never.key().as_str(), &never.effect), ("cron-job-time:/etc/cron.d/backup", &Effect::Never(vec![3])));
        assert_eq!(never.headline(), "a job in /etc/cron.d/backup never runs");
        assert_eq!(never.why, "the hour in line 3 goes backwards (22-6), and that is no hour at all for cron");
        assert_eq!(never.way_out, ("to let it run: write 22-23,0-6 instead of 22-6".to_string(), None));
        let [less] = &problems("0 22-6,12 * * * root /srv/x\n")[..] else {
            panic!("one finding");
        };
        assert_eq!(less.headline(), "a job in /etc/cron.d/backup runs less often than it is written");
        // those that never run come first
        let [both] = &problems("0 22-6,12 * * * root x\n0 3 * * sat-sun root x\n0 3 31 4 * root x\n")[..] else {
            panic!("one finding");
        };
        assert_eq!((both.headline().as_str(), &both.effect), ("2 jobs in /etc/cron.d/backup never run", &Effect::Never(vec![2, 3])));
        assert!(both.why.starts_with("the weekday in line 2 goes") && both.why.ends_with(" (and there are 2 other lines like it)"));
        assert!(
            both.way_out.0.starts_with("to let them run: write in line 2 sat,sun instead of sat-sun, in line 3 a day that the month has")
        );
        assert!(both.way_out.0.ends_with(", in line 1 22-23,0-6 instead of 22-6"));
        // it ends the Windows way too: two findings. A file that cron ignores as a whole has one
        let keys: Vec<String> = problems("0 22-6 * * * root x\r\n").iter().map(CronIgnored::key).collect();
        assert_eq!(keys, ["cron-never-runs:/etc/cron.d/backup", "cron-job-time:/etc/cron.d/backup"]);
        assert_eq!(problems("0 22-6 * * * root x").iter().map(CronIgnored::key).collect::<Vec<_>>(), keys[..1]);
        assert!(cron_file_problems(&tab("/etc/cron.d/backup.bak", "0 22-6 * * * root x\n"), true, &users).is_empty());
        assert_eq!(why(&tab("/etc/cron.d/backup", &format!("{}# the end", job))), None, "a comment needs no line break");
        // /etc/crontab has the same rules, except for its name
        assert_eq!(why(&tab("/etc/crontab", job)), None);
        assert!(why(&CronFile { mode: 0o666, ..tab("/etc/crontab", job) }).is_some());

        // files that are no job: set aside, without a job line, or only root can read them
        for name in [".placeholder", "backup.bak", "backup~", "backup.dpkg-old", "backup.disabled", "README"] {
            assert_eq!(why(&CronFile { uid: 1000, ..tab(&format!("/etc/cron.d/{}", name), job) }), None, "{}", name);
        }
        assert_eq!(why(&tab("/etc/cron.d/notes.v2", "# 0 3 * * * root /usr/local/bin/backup\n")), None);
        assert_eq!(why(&CronFile { text: None, ..fine.clone() }), None);
        assert!(why(&CronFile { text: None, uid: 1000, ..fine }).is_some(), "the owner is known without reading it");

        // run-parts: /etc/cron.daily and the like
        let script = |path: &str, mode: u32, text: &str| CronFile {
            path: path.into(),
            script: true,
            mode,
            links: 1,
            text: Some(text.into()),
            ..Default::default()
        };
        let sh = "#!/bin/sh\nexec /usr/local/bin/backup\n";
        assert_eq!(why(&script("/etc/cron.daily/backup", 0o755, sh)), None);
        assert_eq!(
            why(&CronFile { uid: 1000, links: 3, ..script("/etc/cron.daily/backup", 0o777, sh) }),
            None,
            "run-parts looks at neither"
        );
        assert_eq!(why(&script("/etc/cron.daily/tool", 0o755, "\u{7f}ELF\u{2}\u{1}")), None);
        let dotted = cron_ignores(&script("/etc/cron.daily/backup.sh", 0o755, sh), true, &users).unwrap();
        assert_eq!(dotted.why, "run-parts skips a file whose name has more than letters, digits, - and _");
        assert_eq!(dotted.way_out.1.unwrap(), sys::sudo("mv -n /etc/cron.daily/backup.sh /etc/cron.daily/backup-sh"));
        let plain = cron_ignores(&script("/etc/cron.daily/backup", 0o644, sh), false, &users).unwrap();
        assert_eq!(plain.why, "run-parts skips a file that is not executable");
        assert_eq!(plain.way_out.1.unwrap(), sys::sudo("chmod +x /etc/cron.daily/backup"));
        assert!(
            why(&script("/etc/cron.daily/backup", 0o755, "exec /usr/local/bin/backup\n")).unwrap().contains("does not name the program")
        );
        let windows = cron_ignores(&script("/etc/cron.daily/backup", 0o755, "#!/bin/sh\r\ntrue\r\n"), false, &users).unwrap();
        assert!(windows.why.contains("CRLF") && windows.way_out.1.unwrap().contains("sed -i 's/\\r$//' /etc/cron.daily/backup"));
        // Debian ships one without the execute bit now and then, for a job that has a timer
        assert_eq!(why(&CronFile { packaged: true, ..script("/etc/cron.daily/mdadm", 0o644, sh) }), None);
    }

    #[test]
    fn test_crontabs_of_accounts() {
        let dir = "/var/spool/cron/crontabs";
        let stat = format!(
            "1001 600 1 regular file|{0}/deploy\n0 644 1 regular file|{0}/shop\n1002 777 1 symbolic link|{0}/link\n\
             0 600 1 regular file|{0}/tmp.aB3x\nstat: cannot stat\n0 600 1 regular file|/etc/crontab\n",
            dir
        );
        let texts = [Found { pattern: String::new(), path: format!("{}/deploy", dir), content: "0 3 * * * /srv/x\n".into() }];
        let tabs = parse_user_tabs(&stat, &texts);
        assert_eq!(tabs.iter().map(|t| t.user.as_str()).collect::<Vec<_>>(), ["deploy", "shop", "link"]);
        assert_eq!((tabs[0].uid, tabs[0].mode, tabs[0].regular, tabs[0].text.as_deref()), (1001, 0o600, true, Some("0 3 * * * /srv/x\n")));
        assert_eq!((tabs[1].mode, tabs[1].text.as_deref(), tabs[2].regular), (0o644, None, false));

        // each rule tried with the cron of Debian 11 to 13
        let account = |name: &str| match name {
            "root" => Some(0),
            "deploy" => Some(1001),
            _ => None,
        };
        let fine = tabs[0].clone();
        let ignored = |t: UserTab| user_tab_ignored(&t, &account);
        assert_eq!(ignored(fine.clone()), None);
        assert_eq!(ignored(UserTab { uid: 0, ..fine.clone() }), None, "root may own it too");
        let put = sys::sudo("crontab -u deploy /var/spool/cron/crontabs/deploy");
        for (t, why) in [
            (UserTab { uid: 1007, ..fine.clone() }, "cron ignores a crontab that belongs to another account"),
            (UserTab { mode: 0o644, ..fine.clone() }, "cron ignores a crontab with another mode than 600 (it has 644)"),
            (UserTab { links: 2, ..fine.clone() }, "cron ignores a file with more than one name (a hard link)"),
            (UserTab { regular: false, ..fine.clone() }, "cron ignores a crontab that is a link"),
            (UserTab { mode: 0o640, text: None, ..fine.clone() }, "cron ignores a crontab with another mode than 600 (it has 640)"),
        ] {
            let found = ignored(t).unwrap();
            assert_eq!((found.why.as_str(), found.way_out.1.as_deref()), (why, Some(put.as_str())));
            assert_eq!(found.headline(), "the jobs in the crontab of deploy never run");
        }
        let broken = ignored(UserTab { text: Some("0 25 * * * /srv/x\n".into()), ..fine.clone() }).unwrap();
        assert!(broken.why.starts_with("line 1 has a time cron can't read (its hour)"));
        assert_eq!(broken.way_out.1.unwrap(), sys::sudo("crontab -u deploy -e"));
        let gone = ignored(UserTab { user: "gone".into(), ..fine.clone() }).unwrap();
        assert!(gone.why == "there is no account of that name" && gone.way_out.1.is_none());
        // nothing in it that could run
        assert_eq!(ignored(UserTab { uid: 1007, text: Some("# 0 3 * * * /srv/x\n".into()), ..fine.clone() }), None);
        // a time that never comes: `crontab -e` takes it without a word, too
        let backwards = user_tab_problems(&UserTab { text: Some("0 3 * * fri-mon /srv/x\n".into()), ..fine.clone() }, &account);
        assert_eq!((backwards.len(), backwards[0].headline().as_str()), (1, "a job in the crontab of deploy never runs"));
        assert_eq!(backwards[0].way_out.0, "to let it run: write fri-sat,sun-mon instead of fri-mon:");
        assert_eq!(backwards[0].way_out.1, Some(sys::sudo("crontab -u deploy -e")));
        assert_eq!(user_tab_problems(&UserTab { uid: 1007, text: Some("0 3 * * fri-mon /srv/x\n".into()), ..fine }, &account).len(), 1);
    }

    #[test]
    fn test_review_cron() {
        let mut s = state();
        assert!(!review(&s).iter().any(|x| x.message.contains("cron")), "no cron installed, nothing to say");
        // stock Debian 13 has none: the jobs of its packages have timers, but a job of your own would wait forever
        let file = |path: &str, text: &str| CronFile { path: path.into(), text: Some(text.into()), ..Default::default() };
        let script = |path: &str| CronFile { script: true, ..file(path, "#!/bin/sh\n") };
        let files = [
            CronFile { packaged: true, ..file("/etc/cron.d/e2scrub_all", "30 3 * * 0 root test -e /run/systemd/system || e2scrub_all\n") },
            file("/etc/cron.d/empty", "# no job\nMAILTO=root\n"),
            file("/etc/cron.d/dump.bak", "0 2 * * * root /srv/dump.sh\n"),
            file("/etc/cron.d/dump", "0 2 * * * root /srv/dump.sh\n"),
            script("/etc/cron.daily/sync"),
        ];
        assert_eq!(waiting_for_cron(&files[..3], &[], false), [""; 0]);
        assert_eq!(waiting_for_cron(&files, &[], true), ["/etc/cron.d/dump"], "anacron runs the scripts");
        s.cron.waiting = waiting_for_cron(&files, &[UserTab { user: "deploy".into(), ..Default::default() }], false);
        let f = review(&s);
        let missing =
            find(&f, "cron is not installed, so nothing starts the jobs in /etc/cron.d/dump, /etc/cron.daily/sync, the crontab of deploy");
        assert_eq!((missing.level, missing.key.as_str()), (Level::Warn, "cron-missing"));
        assert_eq!(missing.fix, Some(sys::apt_install_cmd(&["cron"])));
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
        // a journal without a line of cron says nothing about its jobs, except in the first hour
        s.cron.log_empty = true;
        let empty = "cron runs (6 entries in /etc/crontab and /etc/cron.d, 1 user crontab(s)), but its log has no line of a job since it was \
                     started 40 days ago: failed jobs can't be seen";
        let f = review(&s);
        assert!(find(&f, empty).unchecked && !f.iter().any(|x| x.message.contains("no job failed")), "{:?}", f);
        s.cron.since = Some(now() - 600);
        assert!(review(&s).iter().any(|x| x.message == fresh));
        s.cron.log_empty = false;
        s.cron.since = Some(now() - 40 * 86_400);
        // a busy cron wrote more lines than were read: the claim says from when
        s.cron.read_from = Some("2026-12-10 03:00".into());
        let from = format!("{} (cron's log was read from 2026-12-10 03:00 on)", fine);
        assert!(review(&s).iter().any(|x| x.level == Level::Ok && x.message == from), "{:?}", review(&s));
        s.cron.read_from = None;
        s.cron.failures = Some(parse_cron_journal(CRON_JOURNAL, false));
        let f = review(&s);
        let marks = keys(&f);
        assert!(marks[0].starts_with("cron-job-failed:dev:sh-") && marks[1].starts_with("cron-job-failed:root:backup.sh-"), "{:?}", marks);
        let first = find(&f, "a cron job of dev failed on its last 2 runs (the latest 2026-12-14 04:00, signal 9, dumped core)");
        assert_eq!(first.level, Level::Warn);
        assert!(first.message.ends_with("): sh") && first.details[1].contains(">> /var/log/NAME.log 2>&1"));
        let second = find(&f, "a cron job of root failed on its last 2 runs (the latest 2026-12-14 04:00, exit status 3): backup.sh");
        assert_eq!(second.details.len(), 1);
        assert!(second.details[0].contains(&sys::sudo("grep -rn backup.sh /etc/crontab /etc/cron.d /var/spool/cron/crontabs")));
        // the command stays out of the finding: `watch` sends it to other places
        let secret = "mysqldump -u backup -pHunter2 shop | gzip > /srv/shop.gz";
        let journal = format!(
            "2026-12-14T03:00:01+0000 vps CRON[10]: (root) CMD ({})\n\
             2026-12-14T03:00:09+0000 vps CRON[9]: (CRON) error (grandchild #10 failed with exit status 2)\n",
            secret
        );
        s.cron.failures = Some(parse_cron_journal(&journal, false));
        let f = review(&s);
        let dump = find(&f, "a cron job of root failed on its last run (2026-12-14 03:00, exit status 2): mysqldump");
        assert!(dump.key.starts_with("cron-job-failed:root:mysqldump-") && !format!("{:?}", dump).contains("Hunter2"), "{:?}", dump);
        s.cron.failures = Some(vec![CronFailure {
            user: "root".into(),
            command: "/srv/x.sh".into(),
            status: "exit status 2".into(),
            streak: 1,
            last: "2026-12-14 03:00".into(),
        }]);
        let once = "a cron job of root failed on its last run (2026-12-14 03:00, exit status 2): x.sh";
        assert_eq!(find(&review(&s), "a cron job of root").message, once);
        assert_eq!(cron_status("exit status 137"), "exit status 137, killed by SIGKILL");
        assert_eq!((cron_status("exit status 3"), cron_status("signal 9")), ("exit status 3".to_string(), "signal 9".to_string()));
        // the journal is closed to this user: no claim either way
        s.cron.failures = None;
        s.cron.user_tabs = None;
        let f = review(&s);
        let closed = "cron runs (6 entries in /etc/crontab and /etc/cron.d); whether its jobs fail is in the journal, which needs root";
        assert!(find(&f, closed).unchecked);

        // files cron passes over: a finding for each, with its own way out
        s.cron.ignored = vec![
            CronIgnored {
                path: "/etc/cron.d/backup.cron".into(),
                script: false,
                why: "cron skips it".into(),
                way_out: ("to let it run:".into(), Some(sys::sudo("mv a b"))),
                ..Default::default()
            },
            CronIgnored {
                path: "/etc/cron.daily/x".into(),
                script: true,
                why: "it cannot be started".into(),
                way_out: ("put it right".into(), None),
                ..Default::default()
            },
        ];
        s.cron.unread = 1;
        let f = review(&s);
        let tab = find(&f, "the jobs in /etc/cron.d/backup.cron never run: cron skips it");
        assert_eq!((tab.level, tab.key.as_str()), (Level::Warn, "cron-never-runs:/etc/cron.d/backup.cron"));
        assert!(tab.details[0].contains("to let it run:") && tab.details[0].contains(&sys::sudo("mv a b")));
        assert!(tab.details[1].contains(&sys::sudo("rm /etc/cron.d/backup.cron")));
        let script = find(&f, "the script /etc/cron.daily/x never runs: it cannot be started");
        assert!(script.details[0].contains("put it right"));
        assert!(find(&f, "1 of cron's job files or folders can only be read by root: not checked").unchecked);
        assert_eq!(keys(&f), ["cron-never-runs:/etc/cron.d/backup.cron", "cron-never-runs:/etc/cron.daily/x"]);
        let of_user = CronIgnored { path: "/var/spool/cron/crontabs/deploy".into(), ..s.cron.ignored[0].clone() };
        assert_eq!(of_user.headline(), "the jobs in the crontab of deploy never run");
        let windows = CronIgnored { effect: Effect::OtherWay, ..s.cron.ignored[0].clone() };
        assert_eq!(windows.headline(), "the jobs in /etc/cron.d/backup.cron don't run as written");
        // the other jobs in the file do run: nobody is told to delete it
        let one = CronIgnored { effect: Effect::Never(vec![2]), ..s.cron.ignored[0].clone() };
        let f = review(&ServicesState { cron: Cron { ignored: vec![one], ..s.cron.clone() }, ..s.clone() });
        let one = find(&f, "a job in /etc/cron.d/backup.cron never runs: cron skips it");
        assert_eq!((one.key.as_str(), one.details.len()), ("cron-job-time:/etc/cron.d/backup.cron", 1));
        // none of them is only counted, however many there are
        s.cron.ignored = (0..12).map(|i| CronIgnored { path: format!("/etc/cron.d/a.{}", i), ..s.cron.ignored[0].clone() }).collect();
        assert_eq!(keys(&review(&s)).len(), 12);
        s.cron.ignored.clear();
        s.cron.unread = 0;
        // the key names the program, and tells two jobs apart that start the same one
        let job = |command: &str| CronFailure {
            user: "root".into(),
            command: command.into(),
            status: String::new(),
            streak: 1,
            last: String::new(),
        };
        let (one, two) = (cron_job_key(&job("/srv/backup.sh --db")), cron_job_key(&job("/srv/backup.sh --files")));
        assert!(one.starts_with("cron-job-failed:root:backup.sh-") && one != two && one == cron_job_key(&job("/srv/backup.sh --db")));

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
        // how to get it depends on whether this machine has sudo (`finding::unchecked`)
        assert!(find(&review(&s), "container states need root or the docker group (run ").unchecked);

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

        // more than a week ago, but meant to run: its policy gave up, or the rest of its compose project runs
        let compose = Some(("/srv/shop/compose.yml".to_string(), "/srv/shop".to_string()));
        let old = |name: &str, policy: &str| docker::Container {
            exit_code: 1,
            restart: policy.into(),
            finished: Some(epoch - 40 * 86_400),
            ..container(name, "exited")
        };
        s.containers = Some(vec![
            docker::Container { compose: compose.clone(), ..up("shop-web") },
            docker::Container { compose: compose.clone(), ..old("shop-worker", "no") },
            old("feed", "on-failure"),
            old("try", "no"),
        ]);
        assert_eq!(keys(&review(&s)), ["container-failed:shop-worker", "container-failed:feed"], "{:#?}", review(&s));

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
    fn test_containers_that_something_else_starts() {
        let mut s = ServicesState { docker_installed: true, docker_running: true, ..state() };
        let epoch = s.epoch;
        let compose = Some(("/srv/shop/compose.yml".to_string(), "/srv/shop".to_string()));
        let web = docker::Container { started: Some(epoch - 5 * 86_400), compose: compose.clone(), ..container("shop-web-1", "running") };
        let ended = |name: &str, code: i64| docker::Container {
            exit_code: code,
            restart: "no".into(),
            finished: Some(epoch - 3_600),
            ..container(name, "exited")
        };
        // `docker compose run`, a shell somebody left, a Swarm task that was replaced, a container of Kubernetes: to start
        // one of them again would run its job twice
        s.containers = Some(vec![
            web,
            docker::Container { one_off: true, compose, ..ended("shop-web-run-3f1c9b", 1) },
            docker::Container { one_off: true, ..ended("tender_bohr", 130) },
            docker::Container { service: "api".into(), ..ended("api.1.q2w3", 1) },
            docker::Container { pod: true, ..ended("k8s_app_web-0_shop_1", 2) },
            docker::Container { service: "api".into(), error: "no such image".into(), ..container("api.2.x7", "created") },
        ]);
        let f = review(&s);
        assert!(keys(&f).is_empty() && !f.iter().any(|x| x.message.contains("stopped with an error")), "{:?}", f);
        assert!(f.iter().any(|x| x.message == "1 container(s) running, none crashing or unhealthy"));
    }

    #[test]
    fn test_review_containers_that_never_started() {
        let mut s = state();
        s.docker_installed = true;
        s.docker_running = true;
        // Docker's own words, for a command that is not in the image
        let error = "failed to create task for container: failed to create shim task: OCI runtime create failed: runc create failed: \
                     unable to start container process: error during container init: exec: \"/app/server\": stat /app/server: no such file \
                     or directory: unknown";
        let created = sys::parse_iso_epoch("2026-12-14T03:18:40Z");
        let epoch = created.unwrap() + 600;
        s.epoch = epoch;

        // the first start failed. Its restart policy does not help: Docker only applies it after a start that worked
        let api = docker::Container { exit_code: 127, error: error.into(), created, ..container("api", "created") };
        s.containers = Some(vec![api.clone()]);
        let f = review(&s);
        let first =
            find(&f, "container api never started (made 10 min ago): exec: \"/app/server\": stat /app/server: no such file or directory");
        assert_eq!((first.level, first.key.as_str()), (Level::Warn, "container-not-started:api"));
        assert!(!first.message.contains("unknown") && !first.message.contains("runc"));
        assert!(first.details[0].contains(&sys::sudo("docker start api")) && first.details[1].contains(&sys::sudo("docker rm api")));
        // a container somebody tried once by hand, without a restart policy: a note
        s.containers = Some(vec![docker::Container { restart: "no".into(), ..api.clone() }]);
        assert_eq!(find(&review(&s), "container api never started").level, Level::Info);
        s.containers =
            Some(vec![docker::Container { restart: "no".into(), compose: Some(("/srv/a.yml".into(), "/srv".into())), ..api.clone() }]);
        assert_eq!(find(&review(&s), "container api never started").level, Level::Warn, "a compose project is meant to run");
        // Docker did not tell why: the exit code is what is left
        s.containers = Some(vec![docker::Container { error: String::new(), created: None, ..api }]);
        let f = review(&s);
        assert_eq!(
            find(&f, "container api never started").message,
            "container api never started: exit code 127: its command was not found"
        );

        // made with `docker create`: nobody tried to start it
        let spare = docker::Container { created, ..container("spare", "created") };
        s.containers = Some(vec![spare.clone()]);
        assert!(keys(&review(&s)).is_empty());
        // in a compose project that runs, somebody meant it to: `depends_on` waited for a health check that never came
        let shop = Some(("/srv/shop/compose.yml".to_string(), "web".to_string()));
        let web = docker::Container { compose: shop.clone(), started: Some(epoch), ..container("shop-web", "running") };
        s.containers = Some(vec![web.clone(), docker::Container { compose: shop.clone(), ..spare.clone() }]);
        assert!(keys(&review(&s)).is_empty(), "ten minutes: docker compose up may still be at it");
        s.epoch += 600;
        let f = review(&s);
        let waits = "container spare never started (made 20 min ago), although the other containers of its compose project run";
        assert_eq!(find(&f, waits).key, "container-not-started:spare");
        let text = details(find(&f, waits));
        // never `up -d` alone: that replaces the ones whose image is newer by now
        assert!(text.contains("depends_on") && text.contains(": docker compose up -d --no-recreate web"), "{}", text);
        // the rest of the project is down as well: it was stopped
        let down = docker::Container { running: false, ..docker::Container { status: "exited".into(), ..web } };
        s.containers = Some(vec![down, docker::Container { compose: shop, ..spare }]);
        assert!(keys(&review(&s)).is_empty());

        assert_eq!(
            start_error(
                "driver failed programming external connectivity on endpoint web (a1b2): Bind for 0.0.0.0:80 failed: port is already allocated"
            ),
            "web (a1b2): Bind for 0.0.0.0:80 failed: port is already allocated"
        );
        assert_eq!(start_error("something new"), "something new");
    }

    #[test]
    fn test_review_unneeded_services() {
        let listener = |addr: &str, port: u16, process: &str| Listener {
            proto: "tcp".into(),
            addr: addr.into(),
            port,
            process: process.into(),
            ..Default::default()
        };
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
        assert_eq!(keys(&f), ["unneeded-service:rpcbind", "unneeded-service:avahi-daemon"]);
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
        let off = |id: &str, wanter: &str| Unit {
            id: id.into(),
            active: "inactive".into(),
            file_state: "enabled".into(),
            wanted_by: vec![wanter.into()],
            ..Default::default()
        };
        s.timers.push(off("backup.timer", "timers.target"));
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

        // the RAID timers of a server without an array are off, not in trouble
        s.timers = vec![
            off("mdcheck_start.timer", "mdmonitor.service"),
            Unit { active: "active".into(), sub: "elapsed".into(), ..off("once.timer", "x") },
        ];
        s.failed.clear();
        s.system = "starting".into();
        s.jobs = vec![QueuedJob { unit: "network-wait.service".into(), kind: "start".into(), running: true }];
        s.services.push(Unit { inactive_exit: Some(now() - 1_200), ..service("db.service", "activating", "start") });
        s.cron.ignored = vec![CronIgnored { path: "/etc/cron.d/a.b".into(), ..Default::default() }];
        s.containers = Some(vec![docker::Container { error: "no such file".into(), ..container("api", "created") }]);
        let own = Unit { file: "/home/alice/.config/systemd/user/bot.service".into(), ..service("bot.service", "active", "running") };
        let package = Unit { file: "/usr/lib/systemd/user/dbus.service".into(), ..service("dbus.service", "active", "running") };
        s.users = vec![
            UserManager { user: "alice".into(), running: true, services: Some(vec![own, package]), ..Default::default() },
            UserManager { user: "bob".into(), running: true, ..Default::default() },
            UserManager { user: "carol".into(), enabled: vec!["x.service".into()], ..Default::default() },
        ];
        let as_root = render_show(&ServicesState { root_reads: true, ..s.clone() });
        assert!(as_root.contains("(did not answer)") && !as_root.contains("(needs root)"), "{}", as_root);
        let out = render_show(&s);
        assert!(
            !out.contains("enabled, not running") && out.contains("no next run") && out.contains("0 waiting for their next run"),
            "{}",
            out
        );
        assert!(out.contains("still starting: waits for network-wait.service") && out.contains("starting") && out.contains("20 min ago"));
        assert!(out.contains("1 job file(s) never run") && out.contains("never started"));
        assert!(out.contains("alice 1 running · bob ") && out.contains("(needs root)") && out.contains("(not running)"), "{}", out);
        assert!(out.contains("service of alice") && out.contains("bot") && !out.contains("dbus"), "{}", out);

        let none = ServicesState { container: Some("docker".into()), ..Default::default() };
        assert!(render_show(&none).contains("does not run here"));
        let f = review(&none);
        assert_eq!((f.len(), f[0].level), (1, Level::Info));
        assert_eq!(f[0].message, "systemd does not run here (docker container): there are no services to check");
        assert!(!f[0].unchecked, "nothing is left out there");
        // a machine of its own with another init (sysvinit, runit): its services exist, and nobody looked at them
        let other_init = review(&ServicesState::default());
        assert!(other_init[0].unchecked && other_init[0].message == "systemd does not run here: services are not checked");
    }
}

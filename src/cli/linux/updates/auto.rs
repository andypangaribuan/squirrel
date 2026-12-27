/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! unattended-upgrades: are security updates really going to install themselves here?
//!
//! "Enabled" proves little. A second switch can turn the daily job off, its timers can be stopped, its patterns can
//! miss the security archive (Debian renamed it with release 11, and a configuration file kept from before still asks
//! for the old name: it runs every day and installs nothing), and every run can fail. `judge` follows the whole way and
//! names the first thing that is in it.

use super::sources::{AptSource, display_all};
use super::{
    DROPIN_PATH, FIX_UPDATE, FIX_UPGRADE, apt_bool, apt_config_list, apt_option, days_ago, listed, parse_apt_config, rel, sys, unused,
};
use crate::{color, util};
use std::collections::BTreeMap;
use std::path::Path;

/// The first refreshes the package lists, the second installs.
pub const TIMERS: &[&str] = &["apt-daily.timer", "apt-daily-upgrade.timer"];
/// What they start. Many instructions for switching the daily job off mask these instead of the timers.
const SERVICES: &[&str] = &["apt-daily.service", "apt-daily-upgrade.service"];
/// Written by unattended-upgrades at the end of every run, also of one that could not install anything.
const RUN_STAMP: &str = "/var/lib/apt/periodic/unattended-upgrades-stamp";
/// Written by apt's daily job only after a run without an error.
const SUCCESS_STAMP: &str = "/var/lib/apt/periodic/upgrade-stamp";
const LOG: &str = "/var/log/unattended-upgrades/unattended-upgrades.log";
/// The youngest of these tells how long unattended-upgrades can have been running here at all.
const SETUP_FILES: &[&str] = &[DROPIN_PATH, "/var/lib/dpkg/info/unattended-upgrades.list", "/etc/machine-id"];

const ENABLE: &str = "APT::Periodic::Enable";
const REFRESH: &str = "APT::Periodic::Update-Package-Lists";
const INSTALL: &str = "APT::Periodic::Unattended-Upgrade";
/// How the drop-in adds a source to what is there already (`::` at the end appends to an apt list).
const ADD_PATTERN: &str = "Unattended-Upgrade::Origins-Pattern:: ";

/// One of apt's timers or services, as `systemctl show` describes it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Unit {
    pub name: String,
    /// `loaded`, `masked`, `not-found`.
    pub load: String,
    /// `active` (it waits for its time), `inactive`.
    pub active: String,
    /// `enabled` (it starts at boot), `disabled`, `masked`; `static` for the services.
    pub enabled: String,
}

impl Unit {
    fn timer(&self) -> bool {
        self.name.ends_with(".timer")
    }

    /// A timer: running now, and again after a reboot. A service: its timer can start it.
    pub fn on(&self) -> bool {
        if self.timer() { self.active == "active" && self.enabled == "enabled" } else { self.load != "masked" }
    }

    fn problem(&self) -> &'static str {
        match (self.load.as_str(), self.enabled.as_str()) {
            ("masked", _) | (_, "masked") => "masked",
            ("not-found", _) => "missing",
            (_, "enabled") => "stopped",
            _ => "disabled",
        }
    }
}

/// `systemctl show -p Id,LoadState,ActiveState,UnitFileState <units>`: `Key=value` blocks with an empty line between.
pub fn parse_timers(out: &str) -> Vec<Unit> {
    out.split("\n\n")
        .filter_map(|block| {
            let get = |key: &str| block.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix('=')).unwrap_or("").to_string();
            let name = get("Id");
            (!name.is_empty()).then(|| Unit { name, load: get("LoadState"), active: get("ActiveState"), enabled: get("UnitFileState") })
        })
        .collect()
}

/// One run in unattended-upgrades' log.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Run {
    /// `2026-12-24 06:12`, in the server's own time.
    pub when: String,
    pub errors: Vec<String>,
    /// Packages it left out because one of their configuration files was changed by hand: they need an answer.
    pub needs_answer: Vec<String>,
    /// How many lines it wrote, without the one about the battery.
    pub lines: usize,
}

impl Run {
    /// It got no further than its first four lines (start, origins, blacklist, whitelist): a run that only downloads, as
    /// apt's daily job starts one with every refresh of the lists. It says nothing about the installing.
    fn without_result(&self) -> bool {
        self.lines == 4 && self.errors.is_empty() && self.needs_answer.is_empty()
    }

    /// It only met another package tool at work. The next run is as good as this one would have been.
    fn only_busy(&self) -> bool {
        !self.errors.is_empty() && self.errors.iter().all(|e| e.starts_with("Lock could not be acquired"))
    }
}

/// The runs in the log (`2026-12-24 13:57:54,570 INFO Starting unattended upgrades script`), oldest first. The texts
/// follow the server's language, the levels do not: a pause of an hour starts a new run too. Where the package
/// powermgmt-base is missing, a line about the battery comes before the start of every run.
pub fn parse_log(log: &str) -> Vec<Run> {
    let mut runs: Vec<Run> = Vec::new();
    let mut last: Option<i64> = None;
    let mut after_battery = false;
    for line in log.lines() {
        let mut f = line.splitn(4, ' ');
        let (Some(date), Some(clock), Some(level), Some(text)) = (f.next(), f.next(), f.next(), f.next()) else {
            continue;
        };
        let Some(at) = clock.get(..8).and_then(|c| sys::parse_iso_epoch(&format!("{}T{}", date, c))) else {
            continue; // the second line of a longer message
        };
        let battery = text.contains("powermgmt-base");
        let start = battery || (text.starts_with("Starting unattended upgrades script") && !after_battery);
        if runs.is_empty() || start || last.is_some_and(|l| at - l > 3_600) {
            runs.push(Run { when: format!("{} {}", date, &clock[..5]), ..Default::default() });
        }
        (last, after_battery) = (Some(at), battery);
        let Some(run) = runs.last_mut().filter(|_| !battery) else {
            continue;
        };
        run.lines += 1;
        match level {
            // the list of mirrors of Debian's cloud images: it takes that for a package too, and goes on
            "ERROR" if text.contains("/var/lib/apt/lists/auxfiles/") => {}
            "ERROR" | "CRITICAL" => run.errors.push(text.trim().to_string()),
            "WARNING" => {
                if let Some((name, _)) = text.strip_prefix("Package ").and_then(|t| t.split_once(" has conffile prompt")) {
                    run.needs_answer.push(name.to_string());
                }
            }
            _ => {}
        }
    }
    runs
}

/// How often a job of apt's daily script runs, in days: `1`, `7`, `12h`, `always` (0). `None`: never (`0` or not set).
pub fn interval_days(value: &str) -> Option<i64> {
    let v = value.trim();
    if v == "always" {
        return Some(0);
    }
    let digits = v.trim_end_matches(['s', 'm', 'h', 'd']);
    let n = digits.parse::<i64>().ok().filter(|n| *n > 0)?;
    Some(match v[digits.len()..].chars().next() {
        Some('s') => n / 86_400,
        Some('m') => n / 1_440,
        Some('h') => n / 24,
        _ => n,
    })
}

// ---------------------------------------------------------------------------------------------------------------------
// What it installs from
// ---------------------------------------------------------------------------------------------------------------------

/// What unattended-upgrades installs from: its `Origins-Pattern` entries, plus `Allowed-Origins` (`origin:archive` or
/// `origin archive`) written as patterns.
pub fn uu_patterns(apt_config_dump: &str) -> Vec<String> {
    let mut list = apt_config_list(apt_config_dump, "Unattended-Upgrade::Origins-Pattern");
    for pair in apt_config_list(apt_config_dump, "Unattended-Upgrade::Allowed-Origins") {
        let escaped = pair.replace("\\:", "\u{1}");
        if let Some((o, a)) = escaped.split_once(':').or_else(|| escaped.split_once(' ')) {
            let clean = |v: &str| v.trim().replace('\u{1}', ":").replace(',', "\\,");
            list.push(format!("o={},a={}", clean(o), clean(a)));
        }
    }
    list
}

/// One unattended-upgrades pattern (`origin=Debian,codename=${distro_codename},label=Debian-Security`) against a
/// source: every `key=glob` must match, as in unattended-upgrades' own `match_whitelist_string`. An entry it cannot
/// read stops its whole run, so that one matches nothing.
pub fn pattern_matches(pattern: &str, src: &AptSource, distro_id: &str, codename: &str) -> bool {
    let p = pattern.trim().replace("\\,", "\u{1}");
    !p.is_empty()
        && p.split(',').all(|token| {
            let Some((key, value)) = token.split_once('=') else {
                return false;
            };
            let value = value.trim().replace('\u{1}', ",");
            let value = value.replace("${distro_id}", distro_id).replace("$distro_id", distro_id);
            let value = value.replace("${distro_codename}", codename).replace("$distro_codename", codename);
            let field = match key.trim() {
                "o" | "origin" => &src.origin,
                "l" | "label" => &src.label,
                "a" | "archive" | "suite" => &src.archive,
                "n" | "codename" => &src.codename,
                "site" => &src.site,
                "c" | "component" => return src.components.iter().any(|c| sys::wildcard_match(&value, c)),
                _ => return false,
            };
            sys::wildcard_match(&value, field)
        })
}

/// The pattern that covers one source, for the drop-in. `${distro_codename}` keeps it right after a release upgrade.
fn pattern_for(s: &AptSource, codename: &str) -> String {
    let follow = |v: &str| v.replacen(codename, "${distro_codename}", 1);
    if s.codename.is_empty() || s.codename == codename {
        // Ubuntu: every pocket has the release's codename, only the archive tells them apart
        format!("origin={},archive={}", s.origin, follow(&s.archive))
    } else {
        format!("origin={},codename={},label={}", s.origin, follow(&s.codename), s.label)
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// State & verdict
// ---------------------------------------------------------------------------------------------------------------------

/// Everything that decides whether unattended-upgrades installs security updates on this server.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Auto {
    pub installed: bool,
    pub config: BTreeMap<String, String>,
    /// `apt-config dump` failed, or had to leave a file out: nothing is certain about unattended-upgrades.
    pub config_error: Option<String>,
    pub patterns: Vec<String>,
    /// The file with the setting that switches it off or lets it run too rarely, when it is read after sq's own: `update`
    /// cannot change that.
    pub set_in: Option<String>,
    /// `Package-Blacklist`: regular expressions of names it never touches.
    pub blacklist: Vec<String>,
    /// `Package-Whitelist`: with one, it touches nothing else.
    pub whitelist: Vec<String>,
    /// `Update-Days`: it only installs on these.
    pub update_days: Vec<String>,
    /// apt's two timers and the services they start; `None` on a system that was not started by systemd.
    pub timers: Option<Vec<Unit>>,
    /// Days since its last run, and since the last one without an error.
    pub last_run: Option<i64>,
    pub last_success: Option<i64>,
    /// Its last run already had the package lists that are here now: what still waits, it did not install.
    pub saw_lists: bool,
    /// The runs in its log; `None` when the log can't be read (it belongs to root).
    pub runs: Option<Vec<Run>>,
    /// How long it can have been set up here: tells "enabled today, no run yet" from "never ran".
    pub setup_days: Option<i64>,
    pub uptime_days: Option<i64>,
    /// `docker`, `lxc`, …; empty on a server.
    pub container: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// apt's configuration can't be read.
    Unknown(String),
    Missing,
    /// This setting switches the daily job off.
    Off(&'static str),
    /// It installs, but not from these security archives.
    NoSecurity(Vec<String>),
    /// Only the packages of a whitelist.
    Limited,
    /// Nothing starts it: `apt-daily.timer (masked)`.
    TimersOff(Vec<String>),
    /// No systemd here, and no recent run that shows that something else starts it.
    NoTimers,
    /// Only while the server shuts down.
    AtShutdown,
    /// Only every so many days.
    Seldom(i64),
    /// The last run ended with an error: when (empty: only the stamps tell), and which.
    Failing(String, String),
    /// Days since the last run; `None`: it never ran.
    NotRunning(Option<i64>),
    /// Set up in the last days: the first run is still to come.
    FirstRun,
    /// The server was off for a while, or it was switched on again just now: the next run comes within a day.
    Resumed(i64),
    On(i64),
}

impl Auto {
    fn conf(&self, key: &str) -> &str {
        apt_option(&self.config, key)
    }

    /// The setting that switches the daily job off. `Enable` is only off with a zero, whatever else is written there.
    pub fn off_by(&self) -> Option<&'static str> {
        if self.conf(ENABLE).trim().parse::<i64>() == Ok(0) {
            return Some(ENABLE);
        }
        [REFRESH, INSTALL].into_iter().find(|k| interval_days(self.conf(k)).is_none())
    }

    /// The setting that lets it run less than once a week, and its days.
    pub fn slowed_by(&self) -> Option<(&'static str, i64)> {
        let every = |k| Some((k, interval_days(self.conf(k))?));
        [REFRESH, INSTALL].into_iter().filter_map(every).filter(|(_, days)| *days > 7).max_by_key(|(_, days)| *days)
    }

    pub fn auto_reboot(&self) -> bool {
        apt_bool(self.conf("Unattended-Upgrade::Automatic-Reboot"))
    }

    pub fn reboot_time(&self) -> String {
        let t = self.conf("Unattended-Upgrade::Automatic-Reboot-Time");
        if t.is_empty() { "now".to_string() } else { t.to_string() }
    }

    /// A container that runs an application (Docker, Podman): it gets its updates with a new image.
    pub fn app_container(&self) -> bool {
        !matches!(self.container.as_str(), "" | "lxc" | "lxc-libvirt" | "systemd-nspawn" | "openvz" | "wsl")
    }

    pub fn installs_from(&self, s: &AptSource, os: &sys::OsRelease) -> bool {
        self.patterns.iter().any(|p| pattern_matches(p, s, &rel::distro_id(os), &os.version_codename))
    }

    /// The security archives of this release (the paid ones too) that no pattern covers.
    pub fn uncovered_security<'a>(&self, sources: &'a [AptSource], os: &sys::OsRelease) -> Vec<&'a AptSource> {
        sources
            .iter()
            .filter(|s| s.security() && (s.official() || s.paid()) && s.of_release(&os.version_codename))
            .filter(|s| !self.installs_from(s, os))
            .collect()
    }

    /// Third-party sources it does not install from: their packages only move with a manual upgrade.
    pub fn manual_only<'a>(&self, sources: &'a [AptSource], os: &sys::OsRelease) -> Vec<&'a AptSource> {
        sources.iter().filter(|s| !s.official() && !s.paid() && !self.installs_from(s, os)).collect()
    }

    /// Those of these packages it leaves to the admin: names on its blacklist, and packages whose configuration file
    /// was changed by hand.
    pub fn leaves_out(&self, names: &[String]) -> Vec<(String, &'static str)> {
        let asks = self.last_runs().next().map(|r| r.needs_answer.as_slice()).unwrap_or_default();
        names
            .iter()
            .filter_map(|n| {
                if self.blacklist.iter().any(|b| unused::entry_matches(b, n)) {
                    Some((n.clone(), "on its blacklist"))
                } else {
                    asks.contains(n).then(|| (n.clone(), "one of its configuration files was changed by hand, so it asks"))
                }
            })
            .collect()
    }

    /// Those of apt's two timers that start nothing, and services that can't be started: `apt-daily.timer (masked)`. `None`
    /// without systemd.
    pub fn timers_off(&self) -> Option<Vec<String>> {
        let timers = self.timers.as_ref()?;
        let missing = |name: &&&str| !timers.iter().any(|t| t.name == **name);
        let mut off: Vec<String> = timers.iter().filter(|t| !t.on()).map(|t| format!("{} ({})", t.name, t.problem())).collect();
        off.extend(TIMERS.iter().filter(missing).map(|t| format!("{} (missing)", t)));
        Some(off)
    }

    /// Longest pause between two runs that is still normal, in days.
    fn patience(&self) -> i64 {
        let every = interval_days(self.conf(INSTALL)).unwrap_or(1);
        let days = if self.update_days.is_empty() { every } else { every.max(7) };
        (days + 2).max(7)
    }

    pub fn judge(&self, sources: &[AptSource], os: &sys::OsRelease) -> Verdict {
        if let Some(e) = &self.config_error {
            return Verdict::Unknown(e.clone());
        }
        if !self.installed {
            return Verdict::Missing;
        }
        if let Some(setting) = self.off_by() {
            return Verdict::Off(setting);
        }
        let uncovered = self.uncovered_security(sources, os);
        if !uncovered.is_empty() {
            return Verdict::NoSecurity(uncovered.iter().map(|s| s.suite_name()).collect());
        }
        if !self.whitelist.is_empty() {
            return Verdict::Limited;
        }
        let recent = self.last_run.is_some_and(|d| d <= self.patience());
        match self.timers_off() {
            Some(off) if !off.is_empty() => return Verdict::TimersOff(off),
            None if !recent => return Verdict::NoTimers,
            _ => {}
        }
        if apt_bool(self.conf("Unattended-Upgrade::InstallOnShutdown")) {
            return Verdict::AtShutdown;
        }
        if let Some((_, days)) = self.slowed_by() {
            return Verdict::Seldom(days);
        }
        if let Some((when, why)) = self.failure() {
            return Verdict::Failing(when, why);
        }
        let fresh = self.setup_days.is_some_and(|d| d <= 2) || self.uptime_days == Some(0);
        match self.last_run {
            Some(d) if recent => Verdict::On(d),
            Some(d) if fresh => Verdict::Resumed(d),
            None if fresh => Verdict::FirstRun,
            d => Verdict::NotRunning(d),
        }
    }

    /// The runs in the log that were to install something, the newest first.
    fn last_runs(&self) -> impl Iterator<Item = &Run> {
        self.runs.iter().flatten().rev().filter(|r| !r.without_result())
    }

    /// The last run's error. A run that only met another package tool counts when the one before failed as well.
    /// Without the log, apt's two stamps tell: runs go on, but none ended well for days.
    fn failure(&self) -> Option<(String, String)> {
        let mut runs = self.last_runs();
        if let Some(last) = runs.next() {
            if last.only_busy() && runs.next().is_none_or(|before| before.errors.is_empty()) {
                return None;
            }
            return Some((last.when.clone(), last.errors.first()?.clone()));
        }
        let (run, success) = (self.last_run?, self.last_success?);
        (success - run > self.patience()).then(|| (String::new(), format!("the last run without an error was {}", days_ago(success))))
    }
}

impl Verdict {
    /// For the `show` row: (it protects this server, what to say).
    pub fn short(&self) -> (bool, String) {
        let text = match self {
            Verdict::Unknown(_) => "unknown (apt's configuration can't be read)".to_string(),
            Verdict::Missing => "not installed".to_string(),
            Verdict::Off(setting) => format!("off ({})", setting),
            Verdict::NoSecurity(_) => "on, but it leaves out the security archive".to_string(),
            Verdict::Limited => "on, only for the packages of its whitelist".to_string(),
            Verdict::TimersOff(off) => format!("off: {}", off.join(", ")),
            Verdict::NoTimers => "set up; what starts it is unknown (no systemd)".to_string(),
            Verdict::AtShutdown => "only while the server shuts down".to_string(),
            Verdict::Seldom(days) => format!("on, but only every {} days", days),
            Verdict::Failing(..) => "on, but its last run failed".to_string(),
            Verdict::NotRunning(Some(d)) => format!("on, but its last run was {}", days_ago(*d)),
            Verdict::NotRunning(None) => "on, but it never ran".to_string(),
            Verdict::FirstRun => return (true, "on, first run within a day".to_string()),
            Verdict::Resumed(d) => return (true, format!("on, last run {}; the next within a day", days_ago(*d))),
            Verdict::On(d) => return (true, format!("on, last run {}", days_ago(*d))),
        };
        (false, text)
    }
}

/// Will the next security update install itself? `but`: why it would not, although unattended-upgrades is fine (no
/// security archive, an end-of-life release, a pin).
pub fn findings(a: &Auto, sources: &[AptSource], os: &sys::OsRelease, but: Option<&str>) -> Vec<sys::Finding> {
    let gray = |t: &str| color::gray(t);
    let see = "see: systemctl status apt-daily-upgrade.service · sudo tail -n 40 /var/log/unattended-upgrades/unattended-upgrades.log";
    let once = "run it once and watch it: sudo unattended-upgrade -v";
    let last = a.last_run.map(|d| format!(" (last run: {})", days_ago(d))).unwrap_or_default();
    // apt's way is the only one sq knows: an admin can start it at another time instead
    let own_job = if a.last_run.is_some_and(|d| d <= a.patience()) {
        vec![gray("if a job of your own does this (cron), it is fine")]
    } else {
        Vec::new()
    };
    let by_update = |f: sys::Finding| match &a.set_in {
        Some(file) => {
            let mut details = f.details.clone();
            details.push(gray(&format!("{} has the last word about it: take the setting out there, then run {}", file, FIX_UPDATE)));
            f.with_details(details)
        }
        None => f.with_fix(FIX_UPDATE),
    };
    let verdict = a.judge(sources, os);
    let mut out = Vec::new();
    out.push(match &verdict {
        Verdict::Unknown(e) => {
            sys::unchecked(format!("apt's configuration can't be read ({}): the unattended-upgrades state is unknown", e))
        }
        Verdict::Missing | Verdict::Off(_) if a.app_container() => {
            return vec![sys::info(format!("no automatic updates in this container ({}): it gets them with a new image", a.container))];
        }
        Verdict::Missing => {
            sys::warn("no-unattended-upgrades", "security updates do not install themselves here: unattended-upgrades is not installed")
                .with_fix(FIX_UPDATE)
        }
        Verdict::Off(setting) => {
            let why = match *setting {
                REFRESH => "the package lists are never refreshed, so it sees nothing new",
                _ => "security updates wait until you install them",
            };
            let message = format!("unattended-upgrades is installed but switched off by {}{}: {}", setting, last, why);
            by_update(sys::warn("unattended-upgrades-off", message).with_details(own_job))
        }
        Verdict::NoSecurity(suites) => sys::fail(
            "unattended-upgrades-no-security",
            format!(
                "unattended-upgrades runs, but never installs from the security archive ({}): its patterns do not match it",
                suites.join(", ")
            ),
        )
        .with_details(vec![gray(
            "usually /etc/apt/apt.conf.d/50unattended-upgrades is still the file of an older release. The command below adds the \
             missing pattern",
        )])
        .with_fix(FIX_UPDATE),
        Verdict::Limited => sys::warn(
            "unattended-upgrades-limited",
            format!("unattended-upgrades only updates the packages on its whitelist: {}", listed(&a.whitelist, 6)),
        )
        .with_details(vec![gray("security updates of every other package wait for you (Unattended-Upgrade::Package-Whitelist)")]),
        Verdict::TimersOff(off) => {
            let what = if off.iter().any(|unit| unit.starts_with("apt-daily-upgrade")) {
                format!("apt's timers do not start unattended-upgrades{}", last)
            } else {
                "apt's timers do not refresh the package lists, so unattended-upgrades sees nothing new".to_string()
            };
            sys::warn("unattended-upgrades-timers-off", format!("{}: {}", what, off.join(", "))).with_details(own_job).with_fix(FIX_UPDATE)
        }
        Verdict::NoTimers => sys::unchecked(
            "unattended-upgrades is set up, but this system does not run systemd: whether cron starts it (/etc/cron.daily/apt-compat) \
             is not known",
        ),
        Verdict::AtShutdown => sys::warn(
            "unattended-upgrades-at-shutdown",
            "updates only install while the server shuts down (InstallOnShutdown): on a server that rarely reboots, security updates wait",
        )
        .with_details(vec![gray("remove Unattended-Upgrade::InstallOnShutdown from /etc/apt/apt.conf.d to install them every day")]),
        Verdict::Seldom(days) => by_update(sys::warn(
            "unattended-upgrades-seldom",
            format!("unattended-upgrades only runs every {} days: a security update can wait that long", days),
        )),
        Verdict::Failing(when, why) => {
            let when = if when.is_empty() { String::new() } else { format!(" ({})", when) };
            sys::warn("unattended-upgrades-failed", format!("the last run of unattended-upgrades{} failed: {}", when, why))
                .with_details(vec![gray(see), gray(once)])
        }
        Verdict::NotRunning(Some(d)) => sys::warn(
            "unattended-upgrades-not-running",
            format!("unattended-upgrades is on, but its last run was {}: it should run every day", days_ago(*d)),
        )
        .with_details(vec![gray(see), gray(once)]),
        Verdict::NotRunning(None) => {
            sys::warn("unattended-upgrades-not-running", "unattended-upgrades is on, but it has never completed a run")
                .with_details(vec![gray(see), gray(once)])
        }
        Verdict::FirstRun | Verdict::Resumed(_) | Verdict::On(_) => {
            let run = verdict.short().1;
            let run = run.strip_prefix("on, ").unwrap_or(&run);
            let except = if a.blacklist.is_empty() { "" } else { ", except for the packages on its blacklist" };
            match but {
                Some(but) => sys::info(format!("unattended-upgrades is on ({}), but {}", run, but)),
                None => sys::ok(format!("security updates install themselves{}: unattended-upgrades is on, {}", except, run)),
            }
        }
    });
    if matches!(verdict, Verdict::Unknown(_) | Verdict::Missing | Verdict::Off(_)) {
        return out;
    }
    if !a.blacklist.is_empty() {
        out.push(sys::info(format!("unattended-upgrades never touches what is on its blacklist: {}", listed(&a.blacklist, 6))));
    }
    if !a.update_days.is_empty() {
        out.push(sys::info(format!("unattended-upgrades only installs on: {}", a.update_days.join(", "))));
    }
    out.push(sys::info(if a.auto_reboot() {
        format!("automatic reboot after updates: on at {}", a.reboot_time())
    } else {
        "automatic reboot after updates: off (reboot yourself when required)".to_string()
    }));
    let manual = a.manual_only(sources, os);
    if !manual.is_empty() {
        out.push(sys::info(format!(
            "not updated automatically (unattended-upgrades only installs from the distribution's archives): {}. Update them with {}",
            listed(&display_all(manual), 4),
            FIX_UPGRADE
        )));
    }
    out
}

/// What makes unattended-upgrades reboot the server (`Automatic-Reboot`): only packages that ask for it, by leaving
/// /run/reboot-required. On Debian these are the kernel and dbus; a new C library does not ask there. Ubuntu's does (and
/// 22.04's OpenSSL, but only on a server without needrestart).
pub fn reboot_about(os: &sys::OsRelease) -> &'static str {
    if os.id == "ubuntu" {
        "unattended-upgrades reboots the server by itself when an installed update asks for it: a new kernel, the C library, \
         dbus. Other libraries (OpenSSL) mostly do not ask: services keep the old code until they restart, and sq linux updates \
         review lists them"
    } else {
        "unattended-upgrades reboots the server by itself when an installed update asks for it: a new kernel, or dbus. A \
         library (libc, OpenSSL) does not ask: services keep the old code until they restart, and sq linux updates review \
         lists them"
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The drop-in
// ---------------------------------------------------------------------------------------------------------------------

/// `patterns`: security archives the other files leave out.
pub fn render_dropin(auto_reboot: bool, reboot_time: &str, patterns: &[String]) -> String {
    let mut out = String::from("// managed by sq: `sq linux updates update` rewrites this file, delete it to revert\n");
    out.push_str(&format!("{} \"1\";\n{} \"1\";\n{} \"1\";\n", ENABLE, REFRESH, INSTALL));
    for p in patterns {
        out.push_str(&format!("{}\"{}\";\n", ADD_PATTERN, p));
    }
    out.push_str(&format!("Unattended-Upgrade::Automatic-Reboot \"{}\";\n", auto_reboot));
    if auto_reboot {
        out.push_str(&format!("Unattended-Upgrade::Automatic-Reboot-Time \"{}\";\n", reboot_time));
    }
    out
}

/// The security archives the drop-in has to name: those it names already (the other files still leave them out), and
/// those nothing covers.
pub fn needed_patterns(a: &Auto, dropin: Option<&str>, sources: &[AptSource], os: &sys::OsRelease) -> Vec<String> {
    let mut list: Vec<String> = dropin
        .unwrap_or("")
        .lines()
        .filter_map(|l| l.trim().strip_prefix(ADD_PATTERN))
        .map(|v| v.trim_end_matches(';').trim_matches('"').to_string())
        .collect();
    for s in a.uncovered_security(sources, os) {
        let p = pattern_for(s, &os.version_codename);
        if !list.contains(&p) {
            list.push(p);
        }
    }
    list
}

/// The drop-in on disk says the same as the wanted one. One written before sq knew the `Enable` switch does not have
/// that line: it is only missed where another file switches the job off.
pub fn same_dropin(on_disk: Option<&str>, wanted: &str) -> bool {
    let core = |t: &str| t.lines().map(str::trim).filter(|l| !l.starts_with(ENABLE)).map(String::from).collect::<Vec<_>>();
    on_disk.is_some_and(|t| core(t) == core(wanted))
}

/// The commands that bring apt's timers back. What is masked has to be unmasked first, the services too: systemd does not
/// start a timer that has nothing to start.
pub fn timer_commands(timers: Option<&[Unit]>) -> Vec<String> {
    let Some(timers) = timers else {
        return Vec::new();
    };
    let names = |keep: &dyn Fn(&&Unit) -> bool| timers.iter().filter(|t| keep(t)).map(|t| t.name.as_str()).collect::<Vec<_>>().join(" ");
    let masked = names(&|t| t.problem() == "masked");
    let off = names(&|t| t.timer() && !t.on());
    let mut cmds = Vec::new();
    if !masked.is_empty() {
        cmds.push(sys::sudo(&format!("systemctl unmask {}", masked)));
    }
    if !off.is_empty() {
        cmds.push(sys::sudo(&format!("systemctl enable --now {}", off)));
    }
    cmds
}

// ---------------------------------------------------------------------------------------------------------------------
// Loading
// ---------------------------------------------------------------------------------------------------------------------

fn load_timers() -> Option<Vec<Unit>> {
    if !Path::new("/run/systemd/system").exists() {
        return None;
    }
    let units = [TIMERS, SERVICES].concat().join(" ");
    let cmd = format!("systemctl show -p Id,LoadState,ActiveState,UnitFileState {} 2>/dev/null", units);
    let (is_err, out) = util::exec(&cmd, false, false);
    (!is_err).then(|| parse_timers(&out))
}

/// The end of the log. After logrotate has moved it away, the last run is in the older file.
fn load_runs() -> Option<Vec<Run>> {
    let tail = |path: &str| {
        let cmd = format!("tail -n 500 {}", path);
        let (is_err, out) = util::exec(&format!("{} 2>/dev/null", cmd), false, false);
        if is_err { sys::exec_root_noninteractive(&cmd) } else { Some(out) }
    };
    let runs = parse_log(&tail(LOG)?);
    if !runs.is_empty() {
        return Some(runs);
    }
    Some(tail(&format!("{}.1", LOG)).map(|t| parse_log(&t)).unwrap_or_default())
}

/// The last of these files (path, text) that sets an option, whichever way it is written: `APT::Periodic::Enable "0";`
/// or `APT { Periodic { Enable "0"; }; };`.
fn last_to_set(files: &[(String, String)], key: &str) -> Option<String> {
    let comment = |l: &str| l.starts_with("//") || (l.starts_with('#') && !l.starts_with("#clear"));
    let sets = |text: &str| {
        let code: Vec<&str> = text.lines().map(str::trim).filter(|l| !comment(l)).collect();
        let code = code.join("\n").to_ascii_lowercase();
        key.to_ascii_lowercase().split("::").all(|part| code.contains(part))
    };
    files.iter().rfind(|(_, text)| sets(text)).map(|(path, _)| path.clone())
}

/// The file that has the last word about an option, when apt reads it after sq's drop-in: the later names in
/// /etc/apt/apt.conf.d, then /etc/apt/apt.conf.
pub fn overridden_in(key: &str) -> Option<String> {
    let later = |p: &String| p.as_str() > DROPIN_PATH || !p.contains("/apt.conf.d/");
    let paths = super::apt_files(super::APT_DIR, super::APT_CONF).into_iter().filter(later);
    let files: Vec<(String, String)> = paths.filter_map(|p| Some((p.clone(), sys::read_text(&p).ok()?))).collect();
    last_to_set(&files, key)
}

pub fn load(dump: &str, config_error: Option<String>) -> Auto {
    let list = |key: &str| apt_config_list(dump, &format!("Unattended-Upgrade::{}", key));
    let installed = super::installed("unattended-upgrades");
    let changed = |path: &str| std::fs::metadata(path).and_then(|m| m.modified()).ok();
    let uptime = std::fs::read_to_string("/proc/uptime").ok();
    let auto = Auto {
        config: parse_apt_config(dump),
        config_error,
        patterns: uu_patterns(dump),
        blacklist: list("Package-Blacklist"),
        whitelist: list("Package-Whitelist"),
        update_days: list("Update-Days"),
        timers: load_timers(),
        last_run: sys::file_age_days(RUN_STAMP).or_else(|| sys::file_age_days(SUCCESS_STAMP)),
        last_success: sys::file_age_days(SUCCESS_STAMP),
        saw_lists: changed(RUN_STAMP).zip(changed(super::LISTS_DIR)).is_some_and(|(run, lists)| run >= lists),
        runs: if installed { load_runs() } else { None },
        setup_days: SETUP_FILES.iter().filter_map(|p| sys::file_age_days(p)).min(),
        uptime_days: uptime.and_then(|u| u.split('.').next()?.parse::<i64>().ok()).map(|s| s / 86_400),
        container: sys::container_guest().unwrap_or_default(),
        installed,
        set_in: None,
    };
    let setting = auto.off_by().or_else(|| auto.slowed_by().map(|(k, _)| k));
    Auto { set_in: setting.and_then(overridden_in), ..auto }
}

#[cfg(test)]
pub mod tests {
    use super::super::sources::parse_policy_sources;
    use super::super::sys::Level;
    use super::*;

    /// `apt-config dump` of a Debian 13 with the package's own configuration.
    pub const DEBIAN_DUMP: &str = "APT::Periodic \"\";
APT::Periodic::Update-Package-Lists \"1\";
APT::Periodic::Unattended-Upgrade \"1\";
Unattended-Upgrade \"\";
Unattended-Upgrade::Origins-Pattern \"\";
Unattended-Upgrade::Origins-Pattern:: \"origin=Debian,codename=${distro_codename},label=Debian\";
Unattended-Upgrade::Origins-Pattern:: \"origin=Debian,codename=${distro_codename},label=Debian-Security\";
Unattended-Upgrade::Origins-Pattern:: \"origin=Debian,codename=${distro_codename}-security,label=Debian-Security\";
";

    /// Ubuntu 24.04; a container image adds `Enable "0"`.
    const UBUNTU_DUMP: &str = "APT::Periodic \"\";
APT::Periodic::Update-Package-Lists \"1\";
APT::Periodic::Unattended-Upgrade \"1\";
Unattended-Upgrade \"\";
Unattended-Upgrade::Allowed-Origins \"\";
Unattended-Upgrade::Allowed-Origins:: \"${distro_id}:${distro_codename}\";
Unattended-Upgrade::Allowed-Origins:: \"${distro_id}:${distro_codename}-security\";
Unattended-Upgrade::Allowed-Origins:: \"${distro_id}ESMApps:${distro_codename}-apps-security\";
Unattended-Upgrade::Allowed-Origins:: \"${distro_id}ESM:${distro_codename}-infra-security\";
Unattended-Upgrade::DevRelease \"auto\";
";

    pub fn debian() -> sys::OsRelease {
        sys::parse_os_release("ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\n")
    }

    fn timers_on() -> Vec<Unit> {
        TIMERS
            .iter()
            .map(|t| Unit { name: t.to_string(), load: "loaded".into(), active: "active".into(), enabled: "enabled".into() })
            .collect()
    }

    /// Set up as Debian ships it, with a run today.
    pub fn healthy(dump: &str) -> Auto {
        Auto {
            installed: true,
            config: parse_apt_config(dump),
            patterns: uu_patterns(dump),
            timers: Some(timers_on()),
            last_run: Some(0),
            last_success: Some(0),
            runs: Some(parse_log(GOOD_RUN)),
            setup_days: Some(200),
            uptime_days: Some(40),
            ..Default::default()
        }
    }

    const GOOD_RUN: &str = "2026-12-23 06:41:12,020 INFO Starting unattended upgrades script
2026-12-23 06:41:12,021 INFO Allowed origins are: origin=Debian,codename=trixie,label=Debian, origin=Debian,codename=trixie-security,label=Debian-Security
2026-12-23 06:41:12,021 INFO Initial blacklist:
2026-12-23 06:41:12,021 INFO Initial whitelist (not strict):
2026-12-23 06:41:20,533 INFO Packages that will be upgraded: libssl3t64 openssl
2026-12-23 06:41:20,534 INFO Writing dpkg log to /var/log/unattended-upgrades/unattended-upgrades-dpkg.log
2026-12-23 06:41:52,110 INFO All upgrades installed
2026-12-24 06:12:02,020 INFO Starting unattended upgrades script
2026-12-24 06:12:03,533 INFO No packages found that can be upgraded unattended and no pending auto-removals
";

    const FAILED_RUN: &str = "2026-12-24 06:12:02,020 INFO Starting unattended upgrades script
2026-12-24 06:12:09,001 WARNING Package nginx-common has conffile prompt and needs to be upgraded manually
2026-12-24 06:12:10,100 INFO Packages that will be upgraded: slowpkg
2026-12-24 06:12:15,870 ERROR Installing the upgrades failed!
2026-12-24 06:12:15,870 ERROR error message: installArchives() failed
2026-12-24 06:12:15,871 ERROR dpkg returned a error! See /var/log/unattended-upgrades/unattended-upgrades-dpkg.log for details
";

    const DEBIAN_POLICY: &str = " 500 http://deb.debian.org/debian-security trixie-security/main amd64 Packages
     release v=13,o=Debian,a=stable-security,n=trixie-security,l=Debian-Security,c=main,b=amd64
     origin deb.debian.org
 500 http://deb.debian.org/debian trixie-updates/main amd64 Packages
     release v=13-updates,o=Debian,a=stable-updates,n=trixie-updates,l=Debian,c=main,b=amd64
     origin deb.debian.org
 500 http://deb.debian.org/debian trixie/main amd64 Packages
     release v=13.7,o=Debian,a=stable,n=trixie,l=Debian,c=main,b=amd64
     origin deb.debian.org
 500 https://download.docker.com/linux/debian trixie/stable amd64 Packages
     release o=Docker,a=trixie,l=Docker CE,c=stable,b=amd64
     origin download.docker.com
";

    fn level_and_key(f: &sys::Finding) -> (Level, &str) {
        (f.level, f.key.as_str())
    }

    #[test]
    fn test_on_as_shipped() {
        let sources = parse_policy_sources(DEBIAN_POLICY);
        let a = healthy(DEBIAN_DUMP);
        assert_eq!(a.judge(&sources, &debian()), Verdict::On(0));
        let f = findings(&a, &sources, &debian(), None);
        assert_eq!(f[0].level, Level::Ok);
        assert_eq!(f[0].message, "security updates install themselves: unattended-upgrades is on, last run today");
        assert!(f.iter().any(|x| x.message == "automatic reboot after updates: off (reboot yourself when required)"));
        assert!(f.iter().any(|x| x.message.contains("not updated automatically") && x.message.contains("Docker (download.docker.com)")));
        let f = findings(&Auto { blacklist: vec!["linux-".into()], ..a.clone() }, &sources, &debian(), None);
        assert!(f[0].message.starts_with("security updates install themselves, except for the packages on its blacklist: "), "{:?}", f[0]);
        // on, but nothing can come: no green mark
        let f = findings(&a, &sources, &debian(), Some("this release gets no more security updates"));
        assert_eq!((f[0].level, f[0].message.ends_with("but this release gets no more security updates")), (Level::Info, true));
        // Ubuntu writes its archives as Allowed-Origins
        let ubuntu = sys::parse_os_release("ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n");
        let noble = parse_policy_sources(
            " 500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages\n     release v=24.04,o=Ubuntu,a=noble-security,n=noble,l=Ubuntu,c=main,b=amd64\n     origin security.ubuntu.com\n 500 https://esm.ubuntu.com/apps/ubuntu noble-apps-security/main amd64 Packages\n     release v=24.04,o=UbuntuESMApps,a=noble-apps-security,n=noble,l=UbuntuESMApps,c=main,b=amd64\n     origin esm.ubuntu.com\n",
        );
        assert_eq!(healthy(UBUNTU_DUMP).judge(&noble, &ubuntu), Verdict::On(0));
        assert_eq!(
            healthy(&UBUNTU_DUMP.replace("ESMApps:", "Other:")).judge(&noble, &ubuntu),
            Verdict::NoSecurity(vec!["noble-apps-security".into()])
        );
    }

    #[test]
    fn test_patterns_that_miss_the_security_archive() {
        // F11: 50unattended-upgrades as Debian 10 shipped it, kept through the release upgrades. The security archive's
        // codename is `trixie-security` since Debian 11, so this runs every day and installs no security update.
        let dump = DEBIAN_DUMP.replace(
            "Unattended-Upgrade::Origins-Pattern:: \"origin=Debian,codename=${distro_codename}-security,label=Debian-Security\";\n",
            "",
        );
        let sources = parse_policy_sources(DEBIAN_POLICY);
        let a = healthy(&dump);
        assert_eq!(a.judge(&sources, &debian()), Verdict::NoSecurity(vec!["trixie-security".into()]));
        let f = findings(&a, &sources, &debian(), None);
        assert_eq!(level_and_key(&f[0]), (Level::Fail, "unattended-upgrades-no-security"));
        assert_eq!(f[0].fix.as_deref(), Some("sq linux updates update"));
        // the drop-in adds what is missing, and keeps it at the next `update`
        let patterns = needed_patterns(&a, None, &sources, &debian());
        assert_eq!(patterns, ["origin=Debian,codename=${distro_codename}-security,label=Debian-Security"]);
        let dropin = render_dropin(false, "", &patterns);
        let repaired = healthy(&format!("{}{}", dump, dropin));
        assert_eq!(repaired.judge(&sources, &debian()), Verdict::On(0), "{}", dropin);
        let again = render_dropin(false, "", &needed_patterns(&repaired, Some(&dropin), &sources, &debian()));
        assert_eq!(again, dropin, "a second update changes nothing");
        // Ubuntu's pockets differ in the archive only
        let noble = AptSource { origin: "Ubuntu".into(), archive: "noble-security".into(), codename: "noble".into(), ..Default::default() };
        assert_eq!(pattern_for(&noble, "noble"), "origin=Ubuntu,archive=${distro_codename}-security");
        assert!(pattern_matches(&pattern_for(&noble, "noble"), &noble, "Ubuntu", "noble"));
    }

    #[test]
    fn test_switched_off_and_not_started() {
        let sources = parse_policy_sources(DEBIAN_POLICY);
        let first = |a: &Auto| findings(a, &sources, &debian(), None).remove(0);
        // F11: the third switch, which `enabled` never looked at
        let a = healthy(&format!("{}APT::Periodic::Enable \"0\";\n", DEBIAN_DUMP));
        assert_eq!(a.judge(&sources, &debian()), Verdict::Off(ENABLE));
        assert_eq!(level_and_key(&first(&a)), (Level::Warn, "unattended-upgrades-off"));
        assert_eq!(first(&a).fix.as_deref(), Some(FIX_UPDATE));
        // it ran today: switched off since then, or a cron job of the admin's starts it
        assert!(first(&a).message.contains("switched off by APT::Periodic::Enable (last run: today)"), "{}", first(&a).message);
        assert!(first(&a).details[0].contains("if a job of your own does this (cron), it is fine"), "{:?}", first(&a));
        let long_ago = first(&Auto { last_run: Some(90), ..a.clone() });
        assert!(long_ago.details.is_empty() && long_ago.message.contains("(last run: 90 days ago)"), "{:?}", long_ago);
        // sq's file cannot win against one that is read later: its command would change nothing
        let a = Auto { set_in: Some("/etc/apt/apt.conf.d/99local".into()), last_run: None, ..a };
        let f = first(&a);
        assert!(f.fix.is_none() && f.details[0].contains("/etc/apt/apt.conf.d/99local has the last word"), "{:?}", f);
        let file = |name: &str, text: &str| (name.to_string(), text.to_string());
        let files = [
            file("60a", "apt::periodic::enable \"0\";\n"),
            file("70b", "APT { Periodic { Enable \"0\"; }; };\n"),
            file("80c", "// APT::Periodic::Enable \"1\";\n#APT::Periodic::Enable \"1\";\nAPT::Periodic::Verbose \"1\";\n"),
        ];
        assert_eq!(last_to_set(&files, ENABLE).as_deref(), Some("70b"));
        assert_eq!(last_to_set(&files[2..], ENABLE), None);
        assert_eq!(last_to_set(&[file("90d", "#clear APT::Periodic::Enable;\n")], ENABLE).as_deref(), Some("90d"));
        let a = healthy(&DEBIAN_DUMP.replace("Unattended-Upgrade \"1\"", "Unattended-Upgrade \"0\""));
        assert_eq!(a.judge(&sources, &debian()), Verdict::Off(INSTALL));
        let a = healthy(&DEBIAN_DUMP.replace("Update-Package-Lists \"1\"", "Update-Package-Lists \"0\""));
        assert!(first(&a).message.contains("the package lists are never refreshed"), "{}", first(&a).message);

        let show = "Id=apt-daily.timer\nLoadState=loaded\nActiveState=active\nUnitFileState=enabled\n\nId=apt-daily-upgrade.timer\nLoadState=masked\nActiveState=inactive\nUnitFileState=masked\n";
        let a = Auto { timers: Some(parse_timers(show)), last_run: Some(3), ..healthy(DEBIAN_DUMP) };
        assert_eq!(a.judge(&sources, &debian()), Verdict::TimersOff(vec!["apt-daily-upgrade.timer (masked)".into()]));
        assert_eq!(
            first(&a).message,
            "apt's timers do not start unattended-upgrades (last run: 3 days ago): apt-daily-upgrade.timer (masked)"
        );
        let cmds = timer_commands(a.timers.as_deref());
        assert!(cmds[0].ends_with("systemctl unmask apt-daily-upgrade.timer") && cmds[1].contains("enable --now apt-daily-upgrade.timer"));
        // stopped by hand: it comes back only with the next reboot
        let stopped = show.replace("masked", "loaded").replace("UnitFileState=loaded", "UnitFileState=enabled");
        let a = Auto { timers: Some(parse_timers(&stopped)), ..healthy(DEBIAN_DUMP) };
        assert_eq!(a.judge(&sources, &debian()), Verdict::TimersOff(vec!["apt-daily-upgrade.timer (stopped)".into()]));
        assert!(timer_commands(Some(&timers_on())).is_empty() && timer_commands(None).is_empty());
        // the services are masked, the timers look fine: they wait for their time and then have nothing to start
        let service = |name: &str, load: &str, file: &str| Unit {
            name: name.into(),
            load: load.into(),
            active: "inactive".into(),
            enabled: file.into(),
        };
        let mut units = timers_on();
        units.extend([service(SERVICES[0], "loaded", "static"), service(SERVICES[1], "masked", "masked")]);
        let a = Auto { timers: Some(units.clone()), ..healthy(DEBIAN_DUMP) };
        assert_eq!(a.judge(&sources, &debian()), Verdict::TimersOff(vec!["apt-daily-upgrade.service (masked)".into()]));
        assert!(first(&a).message.starts_with("apt's timers do not start unattended-upgrades"), "{}", first(&a).message);
        let cmds = timer_commands(a.timers.as_deref());
        assert!(cmds.len() == 1 && cmds[0].ends_with("systemctl unmask apt-daily-upgrade.service"), "{:?}", cmds);
        units[3].load = "loaded".into();
        assert_eq!(Auto { timers: Some(units.clone()), ..healthy(DEBIAN_DUMP) }.judge(&sources, &debian()), Verdict::On(0));
        // the refresh alone is off: unattended-upgrades still runs every day, on lists that get older
        (units[0].active, units[0].enabled) = ("inactive".into(), "disabled".into());
        let f = first(&Auto { timers: Some(units), ..healthy(DEBIAN_DUMP) });
        assert_eq!(
            f.message,
            "apt's timers do not refresh the package lists, so unattended-upgrades sees nothing new: apt-daily.timer (disabled)"
        );

        let a = Auto { installed: false, ..healthy(DEBIAN_DUMP) };
        assert_eq!(level_and_key(&first(&a)), (Level::Warn, "no-unattended-upgrades"));
        // an application container is not a server without updates
        let a = Auto { installed: false, container: "docker".into(), ..Default::default() };
        assert_eq!(first(&a).level, Level::Info);
        let a = Auto { installed: false, container: "lxc".into(), ..Default::default() };
        assert_eq!(first(&a).level, Level::Warn, "an LXC container is a server like any other");
        // no systemd: a recent run proves that something starts it
        let a = Auto { timers: None, ..healthy(DEBIAN_DUMP) };
        assert_eq!(a.judge(&sources, &debian()), Verdict::On(0));
        let a = Auto { timers: None, last_run: None, ..healthy(DEBIAN_DUMP) };
        assert!(first(&a).unchecked, "not known is not ok");
        // apt-config itself failed: nothing is known, and nothing is called off
        let a = Auto { config_error: Some("Opening configuration file … Permission denied".into()), ..Default::default() };
        assert!(first(&a).unchecked && findings(&a, &sources, &debian(), None).len() == 1);
    }

    #[test]
    fn test_runs_in_the_log() {
        let runs = parse_log(GOOD_RUN);
        assert_eq!(runs.len(), 2);
        assert!(runs[1].when == "2026-12-24 06:12" && runs[1].errors.is_empty());

        let sources = parse_policy_sources(DEBIAN_POLICY);
        let with_log = |log: &str| Auto { runs: Some(parse_log(log)), ..healthy(DEBIAN_DUMP) };
        // F11: it runs every day, and fails every day
        let a = with_log(FAILED_RUN);
        assert_eq!(a.judge(&sources, &debian()), Verdict::Failing("2026-12-24 06:12".into(), "Installing the upgrades failed!".into()));
        assert_eq!(level_and_key(&findings(&a, &sources, &debian(), None)[0]), (Level::Warn, "unattended-upgrades-failed"));
        assert_eq!(a.leaves_out(&["nginx-common".to_string(), "openssl".to_string()]).len(), 1);

        // once in the way of another package tool is no failure, twice is
        let busy = "2026-12-24 06:12:02,020 INFO Starting unattended upgrades script\n2026-12-24 06:12:02,500 ERROR Lock could not be acquired (another package manager running?)\n";
        assert_eq!(with_log(&format!("{}{}", GOOD_RUN, busy)).judge(&sources, &debian()), Verdict::On(0));
        let again = busy.replace("12-24", "12-25");
        assert!(matches!(with_log(&format!("{}{}", busy, again)).judge(&sources, &debian()), Verdict::Failing(..)));
        // a server in another language: the levels and the pause between the runs still tell
        let german = "2026-12-23 06:41:12,020 INFO Skript für unbeaufsichtigte Aktualisierungen wird gestartet\n2026-12-23 06:41:13,020 ERROR Installation fehlgeschlagen\n2026-12-24 06:12:02,020 INFO Skript für unbeaufsichtigte Aktualisierungen wird gestartet\n2026-12-24 06:12:03,020 INFO Alle Aktualisierungen installiert\n";
        let runs = parse_log(german);
        assert!(runs.len() == 2 && runs[0].errors.len() == 1 && runs[1].errors.is_empty(), "{:?}", runs);

        // apt's daily job starts a run that only downloads with every refresh: it ends without a result, and takes the
        // one before it neither away nor for a success. Without powermgmt-base every run begins with the battery
        let battery = "2026-12-24 06:12:01,453 INFO Checking if system is running on battery is skipped. Please install powermgmt-base package to check power status and skip installing updates when the system is running on battery.\n";
        let begin = "2026-12-24 06:12:01,455 INFO Starting unattended upgrades script\n2026-12-24 06:12:01,455 INFO Allowed origins are: origin=Debian,codename=trixie,label=Debian\n2026-12-24 06:12:01,455 INFO Initial blacklist: \n2026-12-24 06:12:01,455 INFO Initial whitelist (not strict): \n";
        let result = "2026-12-24 06:12:02,888 INFO No packages found that can be upgraded unattended and no pending auto-removals\n";
        let failed = format!(
            "{}2026-12-24 06:12:02,020 WARNING Package nginx-common has conffile prompt and needs to be upgraded manually\n\
             2026-12-24 06:12:03,020 ERROR Installing the upgrades failed!\n",
            begin
        );
        for before in ["", battery] {
            let download_only = format!("{}{}", before, begin).replace(" 06:12", " 14:25");
            let a = with_log(&format!("{}{}{}", before, failed, download_only));
            assert_eq!(a.runs.as_ref().map(Vec::len), Some(2), "{:?}", a.runs);
            assert!(matches!(a.judge(&sources, &debian()), Verdict::Failing(..)), "{:?}", a.runs);
            assert_eq!(a.leaves_out(&["nginx-common".to_string()]).len(), 1);
            let good = format!("{}{}{}", before, begin, result).replace("12-24", "12-25");
            assert_eq!(with_log(&format!("{}{}{}{}", before, failed, download_only, good)).judge(&sources, &debian()), Verdict::On(0));
            // twice in the way of another package tool
            let late = format!("{}{}", before, busy).replace("12-24", "12-25");
            assert!(matches!(with_log(&format!("{}{}{}", before, busy, late)).judge(&sources, &debian()), Verdict::Failing(..)));
        }
        // nothing but such runs since the log was rotated: the stamps tell
        let a = Auto { last_run: Some(0), last_success: Some(12), ..with_log(&format!("{}{}", battery, begin)) };
        assert!(matches!(a.judge(&sources, &debian()), Verdict::Failing(..)));
        // Debian's cloud images: it stumbles over the list of mirrors with every download, and everything gets installed
        let stumbled = format!(
            "{}{}2026-12-24 06:12:02,317 ERROR failed to read deb file /var/lib/apt/lists/auxfiles/_etc_apt_mirrors_debian-security.list (E:Invalid archive signature)\n\
             2026-12-24 06:12:02,583 INFO Packages that will be upgraded: sudo\n2026-12-24 06:12:04,403 INFO All upgrades installed\n",
            battery, begin
        );
        assert_eq!(with_log(&stumbled).judge(&sources, &debian()), Verdict::On(0));

        // without root there is no log: runs go on (the first stamp), none succeeded (the second)
        let a = Auto { runs: None, last_run: Some(0), last_success: Some(12), ..healthy(DEBIAN_DUMP) };
        assert!(matches!(a.judge(&sources, &debian()), Verdict::Failing(..)));
        let a = Auto { runs: None, last_run: Some(0), last_success: Some(1), ..healthy(DEBIAN_DUMP) };
        assert_eq!(a.judge(&sources, &debian()), Verdict::On(0));
    }

    #[test]
    fn test_how_often_it_runs() {
        assert_eq!([interval_days("1"), interval_days("7"), interval_days("always")], [Some(1), Some(7), Some(0)]);
        assert_eq!([interval_days("12h"), interval_days("3d"), interval_days("90m")], [Some(0), Some(3), Some(0)]);
        assert_eq!([interval_days("0"), interval_days(""), interval_days("false")], [None, None, None]);

        let sources = parse_policy_sources(DEBIAN_POLICY);
        let judge = |a: Auto| a.judge(&sources, &debian());
        assert_eq!(judge(Auto { last_run: Some(41), ..healthy(DEBIAN_DUMP) }), Verdict::NotRunning(Some(41)));
        assert_eq!(judge(Auto { last_run: None, ..healthy(DEBIAN_DUMP) }), Verdict::NotRunning(None));
        assert_eq!(judge(Auto { last_run: None, setup_days: Some(0), ..healthy(DEBIAN_DUMP) }), Verdict::FirstRun);
        // switched on again after three weeks: the timers catch up by themselves
        assert_eq!(judge(Auto { last_run: Some(21), uptime_days: Some(0), ..healthy(DEBIAN_DUMP) }), Verdict::Resumed(21));
        // `update` has just brought the timers back: the old date is no problem any more
        assert_eq!(judge(Auto { last_run: Some(41), setup_days: Some(0), ..healthy(DEBIAN_DUMP) }), Verdict::Resumed(41));
        let monthly = healthy(&DEBIAN_DUMP.replace("Unattended-Upgrade \"1\"", "Unattended-Upgrade \"30\""));
        assert_eq!((monthly.judge(&sources, &debian()), monthly.slowed_by()), (Verdict::Seldom(30), Some((INSTALL, 30))));
        assert_eq!(findings(&monthly, &sources, &debian(), None)[0].fix.as_deref(), Some(FIX_UPDATE));
        let f = findings(&Auto { set_in: Some("/etc/apt/apt.conf.d/99local".into()), ..monthly }, &sources, &debian(), None).remove(0);
        assert!(f.fix.is_none() && f.details[0].contains("99local has the last word"), "`update` would change nothing: {:?}", f);
        assert_eq!(judge(healthy(&DEBIAN_DUMP.replace("Lists \"1\"", "Lists \"14\""))), Verdict::Seldom(14));
        assert!(healthy(DEBIAN_DUMP).slowed_by().is_none());
        assert_eq!(judge(healthy(&format!("{}Unattended-Upgrade::InstallOnShutdown \"true\";\n", DEBIAN_DUMP))), Verdict::AtShutdown);
        assert_eq!(judge(Auto { whitelist: vec!["nginx".into()], ..healthy(DEBIAN_DUMP) }), Verdict::Limited);
        // one install day a week is a choice, not a problem
        let a = Auto { update_days: vec!["Sun".into()], last_run: Some(6), ..healthy(DEBIAN_DUMP) };
        assert_eq!(a.judge(&sources, &debian()), Verdict::On(6));
        assert!(findings(&a, &sources, &debian(), None).iter().any(|f| f.message.ends_with("only installs on: Sun")));
    }

    #[test]
    fn test_patterns() {
        let src = &parse_policy_sources(DEBIAN_POLICY)[0];
        let matches = |p: &str| pattern_matches(p, src, "Debian", "trixie");
        assert!(matches("origin=Debian,codename=${distro_codename}-security,label=Debian-Security"));
        assert!(matches("o=Debian,a=stable-security") && matches("site=deb.debian.*") && matches("o=Debian,c=main"));
        assert!(!matches("origin=Debian,codename=${distro_codename},label=Debian-Security"));
        for broken in ["", "bogus=1", "Debian", "o=Debian,,", "o=Debian,c=contrib"] {
            assert!(!matches(broken), "{:?}", broken);
        }
        let quoted = AptSource { origin: "Example, Inc.".into(), ..Default::default() };
        assert!(pattern_matches("origin=Example\\, Inc.", &quoted, "Debian", "trixie"));
        let dump = "Unattended-Upgrade::Allowed-Origins:: \"${distro_id}:${distro_codename}-security\";\nUnattended-Upgrade::Allowed-Origins:: \"Docker trixie\";\n";
        assert_eq!(uu_patterns(dump), ["o=${distro_id},a=${distro_codename}-security", "o=Docker,a=trixie"]);
    }

    #[test]
    fn test_dropin() {
        let on = render_dropin(true, "04:00", &[]);
        assert!(on.contains(
            "APT::Periodic::Enable \"1\";\nAPT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";"
        ));
        assert!(on.contains("Unattended-Upgrade::Automatic-Reboot \"true\";\nUnattended-Upgrade::Automatic-Reboot-Time \"04:00\";"));
        let off = render_dropin(false, "", &[]);
        assert!(off.contains("Automatic-Reboot \"false\";") && !off.contains("Reboot-Time") && !off.contains("Origins-Pattern"));
        assert!(!healthy(&off).auto_reboot() && healthy(&on).auto_reboot() && healthy(&on).reboot_time() == "04:00");
        // a file written by an older sq has no Enable line: nothing to rewrite where the job runs
        let old = off.replace("APT::Periodic::Enable \"1\";\n", "");
        assert!(same_dropin(Some(&old), &off) && same_dropin(Some(&off), &off));
        assert!(!same_dropin(Some(&old), &on) && !same_dropin(None, &off));
    }

    #[test]
    fn test_reboot_text_does_not_promise_libc_on_debian() {
        assert!(reboot_about(&debian()).contains("A library (libc, OpenSSL) does not ask"));
        let ubuntu = sys::parse_os_release("ID=ubuntu\nVERSION_ID=\"24.04\"\n");
        assert!(reboot_about(&ubuntu).contains("a new kernel, the C library, dbus. Other libraries (OpenSSL) mostly do not ask"));
    }
}

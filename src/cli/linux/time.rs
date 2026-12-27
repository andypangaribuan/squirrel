/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! `sq linux time` — clock synchronization (NTP) and timezone.
//!
//! TLS certificates, TOTP codes, log timestamps and cron all depend on a correct clock. Debian runs one of
//! systemd-timesyncd (the default on most images) or chrony (cloud images, e.g. Google Cloud, which syncs from the
//! metadata server). `update` sets the timezone, keeps the hardware clock in UTC, and turns sync on: it starts the
//! time daemon that is installed (chrony, timesyncd, ntpsec, …), or installs systemd-timesyncd when there is none.
//!
//! Most daemons exclude each other as packages (`time-daemon`): installing systemd-timesyncd next to a stopped ntpsec
//! would remove ntpsec. ntpd-rs does not take part in that, so both can be there, and starting one stops the other
//! (`Conflicts=` in its unit). sq never installs or starts one while another is there. A daemon also answers to other
//! names (`ntp.service` and `ntpd.service` are ntpsec's): those are not a second daemon.
//!
//! "Synchronized" alone does not say that the time is right: a daemon corrects a large error slowly, or not at all. The
//! running daemon knows how far the clock is off by its last measurement, so sq asks it. Nor does it say that a server still
//! answers: chrony, ntpsec and ntp keep saying yes for as long as they run, so the time of the last answer counts as well.
//! Nothing here asks a time server.

use super::history;
use super::sys::{self, Finding, PromptSpec, ValueKind};
use crate::{color, util};

const CMD: &str = "sq linux time";
const FIX: &str = "sq linux time update";
const YES_NO: &[&str] = &["yes", "no"];

/// (systemd unit, label) of the time sync daemons sq recognizes, preferred first. ntpd-rs comes before timesyncd: it is
/// only there when somebody installed it, next to the timesyncd of the image.
const SYNC_UNITS: &[(&str, &str)] =
    &[("chrony", "chrony"), ("ntpd-rs", "ntpd-rs"), (TIMESYNCD, TIMESYNCD), ("ntpsec", "ntpsec"), ("ntp", "ntp"), ("openntpd", "openntpd")];
const TIMESYNCD: &str = "systemd-timesyncd";

/// From here the difference is reported: logs of two servers no longer line up, one-time codes come close to their limit.
const OFFSET_WARN_US: u64 = 1_000_000;
/// From here it breaks things: a one-time code is valid for 30 seconds, plus one step before and after.
const OFFSET_FAIL_US: u64 = 60_000_000;

/// A daemon asks its servers at least every 18 minutes (`maxpoll 10`), OpenNTPD and ntpd-rs more often. An answer older than
/// this many seconds says that no server is there any more.
const ANSWER_AGE: i64 = 3 * 3_600;

/// What the running daemon says about the clock.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DaemonStatus {
    /// Where it gets the time from.
    pub server: Option<String>,
    /// How far the clock is off by its last measurement, in microseconds; the direction does not matter here.
    pub offset_us: Option<u64>,
    /// Whether it has the time from a server; `None` when it doesn't say (the kernel's flag decides then).
    pub synced: Option<bool>,
    /// systemd-timesyncd only: this is its first measurement since it started, so the offset is the error it found and
    /// corrected at that moment.
    pub first: bool,
    /// Unix time of the last answer of a server, where the daemon tells it.
    pub heard: Option<i64>,
    /// The daemon itself says that servers answer now (OpenNTPD's valid peers, ntpd-rs' missing polls).
    pub answers: bool,
    /// No server: it gives out this server's own time (`local` of chrony, `orphan` or a local clock of ntpsec and ntp).
    pub own_clock: bool,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TimeState {
    /// `timedatectl show` answered (systemd).
    pub timedatectl: bool,
    pub timezone: String,
    pub local_rtc: bool,
    /// The kernel's flag (`NTPSynchronized`): a daemon set the clock and keeps doing so.
    pub synced: bool,
    /// `TimeUSec`: the local time, e.g. `Sun 2026-12-13 06:00:48 UTC`.
    pub now: String,
    /// The same as Unix time.
    pub epoch: i64,
    /// Active sync daemons (labels from `SYNC_UNITS`).
    pub services: Vec<String>,
    /// What the first of them says; `None` when it could not be asked.
    pub daemon: Option<DaemonStatus>,
    /// Installed sync daemons, running or not (labels from `SYNC_UNITS`; the ones enabled at boot first).
    pub installed: Vec<String>,
    /// Active daemons that are not enabled: they run now, but not after a reboot.
    pub not_enabled: Vec<String>,
    /// `systemd-detect-virt --container` (docker, lxc, openvz, …): the host keeps the clock, sync daemons skip.
    pub container: Option<String>,
}

impl TimeState {
    /// The daemon's "no" counts at once. Its "yes" does not: chrony, ntpsec and ntp go on saying it after the last server is
    /// gone. The kernel's flag lapses about 9 hours after the last measurement; where it is not set at all (a daemon that
    /// may not change the clock), an answer that is not old will do.
    pub fn in_sync(&self) -> bool {
        match self.daemon.as_ref().and_then(|d| d.synced) {
            Some(true) => {
                self.synced || self.daemon.as_ref().is_some_and(|d| d.answers) || self.last_answer().is_some_and(|age| age < ANSWER_AGE)
            }
            Some(false) => false,
            None => self.synced,
        }
    }

    /// Seconds since a server answered.
    fn last_answer(&self) -> Option<i64> {
        self.daemon.as_ref().and_then(|d| d.heard).map(|t| (self.epoch - t).max(0))
    }

    fn offset_us(&self) -> Option<u64> {
        self.daemon.as_ref().and_then(|d| d.offset_us)
    }
}

/// `Key=Value` lines (`timedatectl show`) → value of `key`.
fn kv<'a>(out: &'a str, key: &str) -> Option<&'a str> {
    out.lines().find_map(|l| l.strip_prefix(key).and_then(|r| r.strip_prefix('='))).map(str::trim)
}

fn micros(number: &str, per_unit: f64) -> Option<u64> {
    number.trim().parse::<f64>().ok().filter(|v| v.is_finite()).map(|v| (v.abs() * per_unit).round() as u64)
}

/// `chronyc -c -n tracking`: `A9FEA9FE,169.254.169.254,3,1766629993.123456789,0.000012345,…,Normal`: the reference id, the
/// server, its stratum, the time of its last answer, what is left to correct (seconds), …, the leap status. `None` when
/// chronyd did not answer.
pub fn parse_chrony_tracking(out: &str) -> Option<DaemonStatus> {
    let fields: Vec<&str> = out.lines().next()?.trim().split(',').collect();
    let [id, server, _stratum, heard, offset, .., leap] = fields.as_slice() else { return None };
    let has_time = *leap != "Not synchronised";
    // `local` in chrony.conf: without a server, it is its own reference
    let own_clock = has_time && *id == "7F7F0101";
    let synced = has_time && !own_clock;
    Some(DaemonStatus {
        server: Some(*server).filter(|x| synced && !x.is_empty()).map(String::from),
        // without a source chrony prints 0 seconds: that is no measurement
        offset_us: synced.then_some(*offset).and_then(|v| micros(v, 1e6)),
        synced: Some(synced),
        heard: heard.split('.').next().and_then(|secs| secs.parse().ok()).filter(|t| synced && *t > 0),
        own_clock,
        ..Default::default()
    })
}

/// `timedatectl timesync-status`: `Server: 162.159.200.1 (time.cloudflare.com)`, `Offset: -1.234ms`, `Packet count: 12`;
/// `Server: n/a (n/a)` and no offset before the first answer. `None` without a `Server:` line (timesyncd was not asked).
pub fn parse_timesync_status(out: &str) -> Option<DaemonStatus> {
    let field = |name: &str| out.lines().find_map(|l| l.trim().strip_prefix(name)).map(str::trim);
    // a server set by its address has no other name: `192.0.2.10 (192.0.2.10)`
    let server = field("Server:")?;
    let server = server.split_once(" (").filter(|(addr, name)| name.trim_end_matches(')') == *addr).map_or(server, |(addr, _)| addr);
    Some(DaemonStatus {
        server: Some(server).filter(|x| !x.is_empty() && !x.starts_with("n/a")).map(String::from),
        offset_us: field("Offset:").and_then(|v| super::services::span_micros(v.trim_start_matches(['+', '-']))),
        synced: None,
        first: field("Packet count:").and_then(|v| v.parse::<u64>().ok()).is_some_and(|n| n <= 1),
        ..Default::default()
    })
}

/// `ntp-ctl status` of ntpd-rs, one line per source:
/// `ntpd-rs.pool.ntp.org:123/192.0.2.1:123 (1): -0.022944±0.000218(±0.004720)s`, and below it `missing polls: 0`: with 8 the
/// source is gone. It prints no value for the clock as a whole, so the middle one of its sources counts: one wrong server
/// does not make the clock wrong.
pub fn parse_ntp_ctl(out: &str) -> Option<DaemonStatus> {
    let stratum: u8 = out.lines().find_map(|l| l.trim().strip_prefix("Stratum:"))?.trim().parse().ok()?;
    let mut offsets: Vec<f64> = Vec::new();
    let mut servers: Vec<String> = Vec::new();
    for (i, line) in out.lines().enumerate() {
        let Some((source, values)) = line.split_once("): ") else { continue };
        let missing = out.lines().nth(i + 1).and_then(|next| next.split_once("missing polls: ")).map(|(_, n)| n.trim());
        if missing.is_some_and(|n| n.parse().unwrap_or(0) >= 8) {
            continue;
        }
        let Some((name, _)) = source.split_once('/') else { continue };
        let Some(offset) = values.split('±').next().and_then(|v| v.trim().parse::<f64>().ok()) else { continue };
        offsets.push(offset);
        let name = name.rsplit_once(':').map_or(name, |(host, _)| host).to_string();
        if !servers.contains(&name) {
            servers.push(name);
        }
    }
    offsets.sort_by(f64::total_cmp);
    let middle = match offsets.len() {
        0 => None,
        n if n % 2 == 1 => Some(offsets[n / 2].abs()),
        n => Some(offsets[n / 2 - 1].abs().min(offsets[n / 2].abs())),
    };
    let synced = (1..16).contains(&stratum) && middle.is_some();
    Some(DaemonStatus {
        server: Some(servers.join(", ")).filter(|x| synced && !x.is_empty()),
        offset_us: middle.map(|v| (v * 1e6).round() as u64),
        synced: Some(synced),
        answers: synced,
        ..Default::default()
    })
}

/// `ntpq -c 'rv 0 leap,refid,offset,reftime'` of ntpsec and the older ntp: `leap=00, refid=192.0.2.1, offset=+0.102873`
/// (milliseconds), `reftime=ed0a5f5b.1f1a9fbe …` (seconds since 1900, the last answer). `leap=11` means: no time yet.
pub fn parse_ntpq(out: &str) -> Option<DaemonStatus> {
    let field = |name: &str| out.split([',', '\n']).find_map(|w| w.trim().strip_prefix(name)).map(str::trim);
    let has_time = field("leap=")? != "11";
    let refid = field("refid=").unwrap_or("");
    let own_clock = has_time && ["127.127.1.", "127.0.0.1", "LOCAL(", "LOCL"].iter().any(|x| refid.starts_with(x));
    let synced = has_time && !own_clock;
    // the 32 bits start again in 2036
    let since_1900 = field("reftime=").and_then(|v| i64::from_str_radix(v.split('.').next()?.trim_start_matches("0x"), 16).ok());
    let heard = since_1900.map(|t| if t < 2_208_988_800 { t + (1 << 32) - 2_208_988_800 } else { t - 2_208_988_800 });
    Some(DaemonStatus {
        server: Some(refid).filter(|x| synced && !x.is_empty()).map(String::from),
        offset_us: field("offset=").filter(|_| synced).and_then(|v| micros(v, 1e3)),
        synced: Some(synced),
        heard: heard.filter(|_| synced && since_1900 != Some(0)),
        own_clock,
        ..Default::default()
    })
}

/// `ntpctl -s status` of openntpd: `4/4 peers valid, clock synced, stratum 3`, or while it still corrects the clock
/// `4/4 peers valid, clock unsynced, clock offset is -4242.170ms`. `clock synced` stays when no server answers any more, but
/// then none of them is valid (a clock of its own, a sensor, does without).
pub fn parse_ntpctl(out: &str) -> Option<DaemonStatus> {
    let line = out.lines().find(|l| l.contains("clock synced") || l.contains("clock unsynced"))?;
    let offset = line.split_once("clock offset is ").and_then(|(_, v)| micros(v.trim().strip_suffix("ms")?, 1e3));
    let alone = line.trim_start().starts_with("0/") && !line.contains("sensors");
    let synced = line.contains("clock synced") && !alone;
    Some(DaemonStatus { offset_us: offset, synced: Some(synced), answers: synced, ..Default::default() })
}

/// Ask the running daemon. Reading only; none of these commands contacts a time server.
fn load_daemon(unit: &str) -> Option<DaemonStatus> {
    // some answer only root, by default (openntpd) or because the admin closed the port (chrony's `cmdport 0`)
    let read = |cmd: &str| {
        let (is_err, out) = util::exec(&format!("timeout 10 {} 2>/dev/null", cmd), false, false);
        if is_err { sys::exec_root_noninteractive(&format!("timeout 10 {}", cmd)) } else { Some(out) }
    };
    match unit {
        "chrony" => parse_chrony_tracking(&read("chronyc -c -n tracking")?),
        TIMESYNCD => parse_timesync_status(&util::exec("timedatectl timesync-status 2>/dev/null", false, false).1),
        "ntpd-rs" => parse_ntp_ctl(&read("ntp-ctl status")?),
        "ntpsec" | "ntp" => parse_ntpq(&read("ntpq -n -c 'rv 0 leap,refid,offset,reftime'")?),
        "openntpd" => parse_ntpctl(&read("ntpctl -s status")?),
        _ => None,
    }
}

/// `systemctl list-unit-files --no-legend <units>` → the daemons of `SYNC_UNITS` that are installed: the ones enabled at
/// boot first (that is the admin's choice when two are there), then in the order of the table. A name that is only
/// another name of a daemon (`ntp.service  alias`) is not a daemon of its own; a masked one was switched off for good.
pub fn parse_installed_units(out: &str) -> Vec<String> {
    let listed: Vec<(&str, &str)> = out
        .lines()
        .filter_map(|l| {
            let mut c = l.split_whitespace();
            Some((c.next()?.strip_suffix(".service")?, c.next()?))
        })
        .collect();
    let state_of = |unit: &str| listed.iter().find(|(name, _)| *name == unit).map(|(_, state)| *state);
    let mut found: Vec<&(&str, &str)> =
        SYNC_UNITS.iter().filter(|(unit, _)| state_of(unit).is_some_and(|state| !matches!(state, "alias" | "masked"))).collect();
    found.sort_by_key(|(unit, _)| state_of(unit) != Some("enabled"));
    found.iter().map(|(_, label)| label.to_string()).collect()
}

pub fn load_state() -> TimeState {
    let mut s = TimeState { epoch: sys::epoch_now() as i64, ..Default::default() };
    let (is_err, out) = util::exec("timedatectl show 2>/dev/null", false, false);
    if !is_err && out.contains("Timezone=") {
        s.timedatectl = true;
        s.timezone = kv(&out, "Timezone").unwrap_or("").to_string();
        s.local_rtc = kv(&out, "LocalRTC") == Some("yes");
        s.synced = kv(&out, "NTPSynchronized") == Some("yes");
        s.now = kv(&out, "TimeUSec").unwrap_or("").to_string();
    }
    let units: Vec<String> = SYNC_UNITS.iter().map(|(unit, _)| format!("{}.service", unit)).collect();
    let listed = util::exec(&format!("systemctl list-unit-files --no-legend --no-pager {} 2>/dev/null", units.join(" ")), false, false).1;
    // an older systemd lists another name of a unit as a unit: its Id tells (`ntp` → `ntpsec.service`)
    let own_name = |unit: &String| {
        let id = util::exec(&format!("systemctl show -p Id --value {} 2>/dev/null", unit), false, false).1;
        id.trim().is_empty() || id.trim() == format!("{}.service", unit)
    };
    s.installed = parse_installed_units(&listed).into_iter().filter(own_name).collect();
    s.services = s.installed.iter().filter(|unit| sys::unit_active(unit)).cloned().collect();
    s.not_enabled = s.services.iter().filter(|unit| !sys::unit_enabled(unit)).cloned().collect();
    s.daemon = s.services.first().and_then(|unit| load_daemon(unit));
    s.container = sys::container_guest();
    s
}

// ---------------------------------------------------------------------------------------------------------------------
// Rendering & review (pure)
// ---------------------------------------------------------------------------------------------------------------------

/// The commands that turn sync on, or `None` when a daemon already runs. The daemon that is installed is started;
/// systemd-timesyncd is installed only when there is none (its package would remove another time daemon).
pub fn sync_plan(s: &TimeState) -> Option<Vec<String>> {
    if !s.services.is_empty() || s.container.is_some() {
        return None;
    }
    Some(match s.installed.first().map(String::as_str) {
        Some(TIMESYNCD) => vec![sys::sudo("timedatectl set-ntp true")],
        Some(unit) => vec![sys::sudo(&format!("systemctl enable --now {}", unit))],
        None => vec![sys::apt_install_cmd(&[TIMESYNCD]), sys::sudo("timedatectl set-ntp true")],
    })
}

/// An offset in words: exact enough to act on, without microseconds nobody needs.
pub fn offset_text(us: u64) -> String {
    let secs = us / 1_000_000;
    match us {
        0..1_000 => "under 1 ms".to_string(),
        1_000..1_000_000 => format!("{} ms", us / 1_000),
        1_000_000..60_000_000 => format!("{:.1} s", us as f64 / 1e6),
        60_000_000..3_600_000_000 => format!("{} min {} s", secs / 60, secs % 60),
        3_600_000_000..172_800_000_000 => format!("{} h {} min", secs / 3_600, secs % 3_600 / 60),
        _ => format!("{} days", secs / 86_400),
    }
}

/// The one daemon runs, but it has no time from a server: never had, or not any more.
fn not_synchronized(s: &TimeState, unit: &str) -> Finding {
    let daemon = s.daemon.as_ref();
    let message = match s.last_answer() {
        _ if daemon.is_some_and(|d| d.own_clock) => {
            format!("{} runs, but gives out this server's own time: no time server answers, and nothing keeps the clock right", unit)
        }
        Some(age) if age >= ANSWER_AGE => {
            format!("{} runs, but the last answer of a time server came {}: nothing keeps the clock right since", unit, sys::ago(age))
        }
        _ => format!("{} runs, but the clock is not synchronized (a minute after the start that is normal)", unit),
    };
    let mut details = vec![color::gray("check that outgoing UDP 123 (NTP) is allowed, and which servers are set")];
    if unit == "chrony" {
        details.push(color::gray(
            "servers set with `nts` (Ubuntu's default since 25.10) also need outgoing TCP 4460; what each one answers: chronyc sources",
        ));
    }
    sys::warn("not-synchronized", message).with_details(details)
}

/// The clock is off by more than it may be. `None` when it is close enough, or when nobody measured it.
fn offset_problem(s: &TimeState) -> Option<Finding> {
    let unit = s.services.first()?.as_str();
    let us = s.offset_us().filter(|us| *us >= OFFSET_WARN_US)?;
    let off = offset_text(us);
    if unit == TIMESYNCD {
        // from 0.4 s timesyncd sets the clock at once after a measurement: this is the error it found, not the one of now
        if s.daemon.as_ref().is_some_and(|d| d.first) {
            return None;
        }
        return Some(
            sys::warn(
                "clock-offset",
                format!(
                    "the clock runs away between two measurements: systemd-timesyncd found it {} off the last time and set it right",
                    off
                ),
            )
            .with_details(vec![
                color::gray("one-time codes, log times and cron are wrong until each correction, and each one is a jump"),
                color::gray(
                    "seen on a virtual machine that was paused or moved, or on an overloaded host; when it comes back, ask the provider",
                ),
                color::gray(&format!(
                    "chrony follows such a clock more closely: {} (it replaces systemd-timesyncd)",
                    sys::apt_install_cmd(&["chrony"])
                )),
            ]),
        );
    }
    let from = s.daemon.as_ref().and_then(|d| d.server.as_ref()).map(|x| format!(" from {}", x)).unwrap_or_default();
    let measured = format!("the clock is {} off ({}{})", off, unit, from);
    let mut finding = if us >= OFFSET_FAIL_US {
        sys::fail(
            "clock-offset",
            format!("{}: one-time codes are refused, TLS certificates can look expired or not valid yet, log times are wrong", measured),
        )
    } else {
        sys::warn("clock-offset", format!("{}: log times don't match other servers, one-time codes come close to their limit", measured))
    };
    let jump = "breaks: the clock jumps once; a cron job in that gap is skipped or runs twice, and databases may log a warning";
    let (how, fix) = match unit {
        "chrony" => {
            ("chrony corrects it by itself, about 5 seconds per minute; this does it at once".to_string(), Some("chronyc makestep".into()))
        }
        // it never sets the clock, unless it is told to with -s: a restart alone changes nothing
        "openntpd" => (
            format!(
                "openntpd corrects only about 2 seconds per hour. To set the clock when it starts: add -s to DAEMON_OPTS in \
                 /etc/default/openntpd, then: {}",
                sys::sudo("systemctl restart openntpd")
            ),
            None,
        ),
        _ => (format!("{} sets the clock when it starts", unit), Some(format!("systemctl restart {}", unit))),
    };
    finding.details = vec![color::gray(&how), color::gray(jump)];
    finding.fix = fix.map(|cmd| sys::sudo(&cmd));
    Some(finding)
}

/// Nobody could say how far the clock is off: "synchronized" alone does not prove that it is right.
fn offset_unknown(s: &TimeState) -> Option<Finding> {
    let unit = s.services.first()?.as_str();
    match (&s.daemon, unit) {
        (None, "openntpd") => Some(sys::unchecked("how far the clock is off was not checked: openntpd only tells root")),
        (None, _) => Some(sys::unchecked(format!("how far the clock is off was not checked: {} did not answer", unit))),
        // openntpd prints a number only while there is something left to correct
        (Some(d), "openntpd") if d.synced == Some(true) => None,
        (Some(d), _) if d.offset_us.is_none() && s.in_sync() => {
            Some(sys::unchecked(format!("{} has not measured the clock yet since it started: how far it is off is not known", unit)))
        }
        _ => None,
    }
}

pub fn review(s: &TimeState) -> Vec<Finding> {
    let mut f = Vec::new();
    let guest = s
        .container
        .as_ref()
        .filter(|_| s.services.is_empty())
        .map(|kind| sys::info(format!("{} container: the host keeps the clock (time sync services don't run in containers)", kind)));
    if !s.timedatectl {
        f.push(guest.unwrap_or_else(|| sys::unchecked("timedatectl not available (no systemd?): time checks skipped")));
        return f;
    }
    let offset = offset_problem(s);
    match s.services.as_slice() {
        [] if guest.is_some() => f.extend(guest),
        [] => {
            // a daemon that is there but stopped is one command away: say which, the update starts that one
            let stopped = s.installed.first().map(|unit| format!(" ({} is installed but stopped)", unit)).unwrap_or_default();
            f.push(
                sys::fail(
                    "no-time-sync",
                    format!("no time sync service runs{}: the clock drifts (TLS, TOTP codes, log times and cron depend on it)", stopped),
                )
                .with_fix(FIX),
            )
        }
        // a clock that is off is not "synchronized", whatever the flag says: the finding below says it all
        [_] if offset.is_some() => {}
        [one] if s.in_sync() => {
            let server = s.daemon.as_ref().and_then(|d| d.server.as_ref()).map(|x| format!(" from {}", x)).unwrap_or_default();
            let first = s.daemon.as_ref().is_some_and(|d| d.first);
            match s.offset_us() {
                Some(us) if us >= OFFSET_WARN_US && first => {
                    f.push(sys::ok(format!("clock synchronized by {}{}", one, server)));
                    f.push(sys::info(format!("the clock was {} off when {} started; it was set right at once", offset_text(us), one)));
                }
                Some(us) => f.push(sys::ok(format!("clock synchronized by {}{} ({} off)", one, server, offset_text(us)))),
                None => f.push(sys::ok(format!("clock synchronized by {}{}", one, server))),
            }
        }
        [one] => f.push(not_synchronized(s, one)),
        [keep, extra @ ..] => {
            let fix = sys::sudo(&format!("systemctl disable --now {}", extra.join(" ")));
            f.push(
                sys::warn(
                    "several-time-services",
                    format!("several time sync services run at once ({}): keep one ({})", s.services.join(", "), keep),
                )
                .with_fix(&fix),
            );
        }
    }
    if offset.is_none() {
        f.extend(offset_unknown(s));
    }
    f.extend(offset);
    for unit in &s.not_enabled {
        f.push(
            sys::warn(
                format!("time-service-not-enabled:{}", unit),
                format!("{} runs now but is not enabled: after a reboot nothing keeps the clock in sync", unit),
            )
            .with_fix(&sys::sudo(&format!("systemctl enable {}", unit))),
        );
    }
    if s.local_rtc {
        f.push(
            sys::warn("local-rtc", "the hardware clock keeps local time: daylight saving changes skew it (keep it in UTC)")
                .with_fix(&sys::sudo("timedatectl set-local-rtc 0")),
        );
    }
    f.push(sys::info(format!("timezone {}", if s.timezone.is_empty() { "unknown" } else { &s.timezone })));
    f
}

pub fn render_show(s: &TimeState) -> String {
    let mut lines = vec![format!("{} {}", color::bold_green("time"), color::gray("clock sync & timezone"))];
    if !s.timedatectl {
        lines.push(sys::row("timedatectl", color::gray("not available (no systemd?)")));
        return lines.join("\n");
    }
    lines.push(sys::row("local time", &s.now));
    lines.push(sys::row("timezone", &s.timezone));
    let service = match (&s.container, s.services.is_empty()) {
        (Some(kind), true) => color::gray(&format!("none ({} container: the host keeps the clock)", kind)),
        (None, true) => color::red("none running"),
        _ => s.services.join(", "),
    };
    lines.push(sys::row("sync service", service));
    if let Some(server) = s.daemon.as_ref().and_then(|d| d.server.as_ref()) {
        lines.push(sys::row("server", server));
    }
    lines.push(sys::row("synchronized", if s.in_sync() { color::green("yes") } else { color::yellow("no") }));
    if let Some(age) = s.last_answer() {
        let text = sys::ago(age);
        lines.push(sys::row("last answer", if age >= ANSWER_AGE { color::yellow(&text) } else { text }));
    }
    if let Some(us) = s.offset_us() {
        let text = offset_text(us);
        lines.push(sys::row(
            "offset",
            match us {
                _ if s.services.first().is_some_and(|x| x == TIMESYNCD) => {
                    format!("{} {}", text, color::gray("at the last measurement, corrected since"))
                }
                OFFSET_FAIL_US.. => color::red(&text),
                OFFSET_WARN_US.. => color::yellow(&text),
                _ => text,
            },
        ));
    }
    lines.push(sys::row("hardware clock", if s.local_rtc { color::yellow("local time") } else { "UTC".to_string() }));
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
        Some("update") => run_update(&args[1..]),
        // options without an action belong to the default one: `sq linux time --no-sudo`
        Some(a) if a.starts_with('-') => run_show(args),
        Some(other) => sys::unknown_action(CMD, other),
    }
}

/// Only openntpd keeps its status for root: with any other daemon nobody is asked for a password for nothing.
fn prepare(no_sudo: bool) {
    if no_sudo || sys::unit_active("openntpd") {
        sys::prepare_root_reads(no_sudo);
    }
}

fn run_show(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &[], &["--no-sudo"]);
    if opts.help {
        return print_help();
    }
    sys::require_linux(false);
    prepare(opts.has("--no-sudo"));
    util::print(render_show(&load_state()));
}

fn run_review(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &[], sys::REVIEW_FLAGS);
    if opts.help {
        return print_help();
    }
    sys::require_linux(false);
    prepare(opts.has("--no-sudo"));
    sys::finish_topic_review("time", collect_review(), &opts);
}

/// Programs that work with the local time and learn the zone only when they start: cron would run its jobs by the old one
/// until somebody restarts it (Debian's notices a new zone from Debian 12 and Ubuntu 24.04 on). rsyslog writes that time into
/// its files without naming the zone (up to Debian 11 and Ubuntu 22.04), and fail2ban reads them: with only one of the two in
/// the new zone it takes every line for hours old. In the order they are restarted.
const KEEP_THE_ZONE: &[&str] = &["cron", "cronie", "rsyslog", "fail2ban"];

/// `systemctl restart cron rsyslog`, for the ones that run.
fn restart_for_zone(runs: impl Fn(&str) -> bool) -> Option<String> {
    let units: Vec<&str> = KEEP_THE_ZONE.iter().copied().filter(|unit| runs(unit)).collect();
    (!units.is_empty()).then(|| format!("systemctl restart {}", units.join(" ")))
}

fn run_update(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &["--timezone", "--sync"], &[]);
    if opts.help {
        return print_help();
    }
    let real = sys::require_linux(opts.dry_run);
    let state = if real {
        let s = load_state();
        if !s.timedatectl {
            eprintln!("{} timedatectl is not available (systemd is required)", color::bold_red("error:"));
            std::process::exit(1);
        }
        s
    } else {
        TimeState { timedatectl: true, timezone: "Etc/UTC".into(), installed: vec![TIMESYNCD.to_string()], ..Default::default() }
    };
    println!(
        "{}  timezone {} · sync {} · synchronized {}",
        color::bold_green("time"),
        state.timezone,
        if state.services.is_empty() { "none".to_string() } else { state.services.join(", ") },
        if state.in_sync() { "yes" } else { "no" }
    );

    let sync_needed = sync_plan(&state).is_some();
    sys::begin_questions(&opts, if sync_needed { &["--timezone", "--sync"] } else { &["--timezone"] });
    let Some(timezone) = sys::resolve_value(
        &opts,
        &PromptSpec {
            flag: "--timezone",
            label: "timezone",
            about: "the local time used by logs, cron schedules, timers and `date`",
            hint: "UTC, Asia/Jakarta, Asia/Singapore, Europe/Berlin",
            default: if state.timezone.is_empty() { "UTC".into() } else { state.timezone.clone() },
            kind: ValueKind::Timezone,
            optional: false,
            now: state.timezone.clone(),
            why: "UTC keeps logs comparable across servers and has no daylight-saving jumps; a local zone makes cron \
                  times and logs read like your own clock",
            breaks: "changing it shifts when cron jobs and timers written in local time run",
            advice: "keep the current zone; UTC for a new server or several servers",
            ask: "which timezone?",
        },
    ) else {
        return sys::cancelled();
    };

    let mut cmds: Vec<String> = Vec::new();
    let mut restart = None;
    if timezone != state.timezone {
        cmds.push(sys::sudo(&format!("timedatectl set-timezone {}", util::shell_single_quote(&timezone))));
        restart = restart_for_zone(|unit| if real { sys::unit_active(&format!("{}.service", unit)) } else { unit == "cron" });
        cmds.extend(restart.as_deref().map(sys::sudo));
    }
    if let Some(plan) = sync_plan(&state) {
        let about = match state.installed.first() {
            Some(unit) => format!("keep the clock synced: start {} (installed, not running)", unit),
            None => "keep the clock synced: install systemd-timesyncd (Debian's default NTP client)".to_string(),
        };
        let Some(sync) = sys::resolve_value(
            &opts,
            &PromptSpec {
                flag: "--sync",
                label: "time sync",
                about: &about,
                hint: "yes, no",
                default: "yes".into(),
                kind: ValueKind::Choice(YES_NO),
                optional: false,
                now: "not running".into(),
                why: "a drifting clock breaks TLS certificate checks, 2FA codes, log order across servers and database \
                      replication",
                breaks: "nothing",
                advice: "yes",
                ask: "keep the clock synced?",
            },
        ) else {
            return sys::cancelled();
        };
        if sync == "yes" {
            cmds.extend(plan);
        }
    } else if let Some(kind) = &state.container {
        println!("{} {} container: the host keeps the clock, sync is left alone", color::gray("·"), kind);
    } else if opts.value("--sync").is_some() {
        println!("{} time sync already runs ({}): --sync ignored", color::gray("·"), state.services.join(", "));
    }
    if !state.not_enabled.is_empty() {
        // it runs now: make it come back after a reboot
        cmds.push(sys::sudo(&format!("systemctl enable {}", state.not_enabled.join(" "))));
    }
    if state.local_rtc {
        cmds.push(sys::sudo("timedatectl set-local-rtc 0"));
    }
    sys::print_answers();

    println!();
    if cmds.is_empty() {
        println!("{} already up to date", color::green("✓"));
        return;
    }
    println!("will run:");
    for c in &cmds {
        println!("  {}", color::yellow(c));
    }
    if !sys::confirm_apply(&opts, "run these commands now?") {
        return;
    }
    if !sys::sudo_validate() {
        std::process::exit(1);
    }
    if timezone != state.timezone && !state.timezone.is_empty() {
        history::after_undo(format!("timedatectl set-timezone {}", util::shell_word(&state.timezone)));
        if let Some(restart) = &restart {
            history::after_undo(restart);
        }
    }
    if state.local_rtc {
        history::after_undo("timedatectl set-local-rtc 1");
    }
    if cmds.iter().any(|c| c.contains("set-ntp") || c.contains("systemctl enable")) {
        history::stays("the time service stays on");
    }
    for c in &cmds {
        let ok = if c.contains("apt-get install") { sys::apt_install(&[TIMESYNCD]) } else { sys::run_shown(c) };
        if !ok {
            eprintln!("{} failed: {}", color::bold_red("error:"), c);
            std::process::exit(1);
        }
    }
    let after = load_state();
    println!(
        "{} timezone {} · sync {} · synchronized {}",
        color::green("✓"),
        after.timezone,
        if after.services.is_empty() { color::yellow("none running") } else { after.services.join(", ") },
        if after.in_sync() { "yes".to_string() } else { color::gray("not yet (can take a minute)") }
    );
    if timezone != state.timezone {
        let text = "programs that run already may go on in the old zone until they are restarted (a database, an app). Containers have a \
                    zone of their own";
        sys::bullet(0, &color::gray("·"), text).iter().for_each(|l| println!("{}", l));
    }
}

pub fn print_help() {
    let actions = color::bold_green("actions:");
    let update_opts = color::bold_green("update options:");
    let common = color::bold_green("common options:");
    let examples = color::bold_green("examples:");
    util::print(format!(
        r#"
info : clock synchronization (NTP) and timezone
usage: sq linux time [show|review|update] [options]

{actions}
  show      (default) local time, timezone, sync service and server, synchronized, offset, hardware clock
  review    no sync service, or a clock that is more than a minute off (fail); more than a second off, not
            synchronized (also when the last answer of a time server is hours old), several services at once,
            a service that runs but is not enabled at boot, hardware clock in local time; the timezone (info)
  update    set the timezone, and restart cron, rsyslog and fail2ban, which keep the old one otherwise;
            turn sync on when nothing runs (start the time daemon that is installed:
            chrony, ntpd-rs, systemd-timesyncd, ntpsec, ntp, openntpd; install systemd-timesyncd only when
            there is none); enable a running one at boot; keep the hardware clock in UTC

{update_opts}
  --timezone <tz>    e.g. UTC, Asia/Jakarta (a name under /usr/share/zoneinfo)   (default: current)
  --sync <yes|no>    turn time sync on when no sync service runs                (default: yes)

{common}
  -y, --yes          no prompts: use flag values or defaults and apply without confirmation
  --dry-run          preview and stop (also runs on macOS)
  --no-sudo          show / review: don't use sudo (only openntpd's status needs it)
  -h, --help         show this help message

offset: how far the clock is off is what the running daemon measured last; sq asks no time server itself.
        systemd-timesyncd corrects what it finds at once, so there it is the error before the correction.

note: a running time daemon is kept as it is, and sq never installs or starts a second one (most packages
      exclude each other: apt would remove the one that is there). In a container (docker, lxc, openvz)
      the host keeps the clock: sync services don't run there, so sq doesn't flag or change it.

{examples}
  sq linux time
  sq linux time review
  sq linux time update --timezone UTC
  sq linux time update --timezone Asia/Jakarta -y"#
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_798_165_800;
    /// `chronyc -c -n tracking`, two minutes after the last answer.
    const CHRONY: &str = "A9FEA9FE,169.254.169.254,3,1798165680.123456789,-0.000012345,-0.000011847,0.000020163,-12.345,\
        -0.001,0.012,0.000312,0.000100,64.5,Normal\n";
    /// Before the first answer of a server.
    const CHRONY_UNSYNCED: &str = "00000000,,0,0.000000000,0.000000000,0.000000000,0.000000000,0.000,0.000,0.000,1.000000000,\
        1.000000000,0.0,Not synchronised\n";
    const TIMESYNCD_STATUS: &str = "       Server: 192.0.2.10 (time.example.org)\nPoll interval: 34min 8s (min: 32s; max 34min 8s)\n         \
        Leap: normal\n      Version: 4\n      Stratum: 2\n    Reference: C0000201\n    Precision: 1us (-20)\nRoot distance: 61us \
        (max: 5s)\n       Offset: -1.234ms\n        Delay: 252us\n       Jitter: 18us\n Packet count: 312\n    Frequency: +5.271ppm\n";
    /// `ntp-ctl status` of ntpd-rs 1.1.2 (Ubuntu 24.04), 1.4 (Debian 13) and 1.7 (Ubuntu 26.04) print the sources alike.
    const NTP_CTL: &str = "Synchronization status:\nDispersion: 0.000500s, Delay: 0.010000s\nDesired poll interval: 64s\nStratum: 3\n\n\
        Sources:\nntpd-rs.pool.ntp.org:123/192.0.2.1:123 (1): -0.022944±0.000218(±0.004720)s\n    \
        poll interval: 64s, missing polls: 0\n    root dispersion: 0.000010s, root delay:0.000900s\n\
        ntpd-rs.pool.ntp.org:123/192.0.2.2:123 (2): +0.000012±0.000218(±0.004720)s\n    \
        poll interval: 64s, missing polls: 0\n    root dispersion: 0.000010s, root delay:0.000900s\n\
        time.example.org:4460/[2001:db8::1]:123 [NTS] (3): +75.500000±0.000218(±0.004720)s\n    \
        poll interval: 64s, missing polls: 0\n    root dispersion: 0.000010s, root delay:0.000900s\n    \
        NTS cookies: 8/8 available\n1 source still in startup\n\nServers:\n";

    fn status(server: Option<&str>, offset_us: Option<u64>, synced: Option<bool>) -> DaemonStatus {
        DaemonStatus { server: server.map(String::from), offset_us, synced, ..Default::default() }
    }

    #[test]
    fn test_parse_chrony_and_timesyncd() {
        let heard = |s: DaemonStatus, secs_ago: i64| Some(DaemonStatus { heard: Some(NOW - secs_ago), ..s });
        assert_eq!(parse_chrony_tracking(CHRONY), heard(status(Some("169.254.169.254"), Some(12), Some(true)), 120));
        // before the first answer the "0 seconds" is no measurement
        assert_eq!(parse_chrony_tracking(CHRONY_UNSYNCED), Some(status(None, None, Some(false))));
        let slow = CHRONY.replace("-0.000012345", "75.250000000");
        assert_eq!(parse_chrony_tracking(&slow).unwrap().offset_us, Some(75_250_000));
        // `local stratum 10` in chrony.conf, and no server: its own clock is no source of the time
        let own = parse_chrony_tracking(&CHRONY.replace("A9FEA9FE,169.254.169.254,3", "7F7F0101,,10")).unwrap();
        assert_eq!((own.synced, own.own_clock, own.offset_us, own.heard), (Some(false), true, None, None));
        assert_eq!(parse_chrony_tracking("506 Cannot talk to daemon\n"), None);

        assert_eq!(parse_timesync_status(TIMESYNCD_STATUS), Some(status(Some("192.0.2.10 (time.example.org)"), Some(1_234), None)));
        let large = TIMESYNCD_STATUS.replace("-1.234ms", "+1min 2.5s").replace("count: 312", "count: 1");
        let s = parse_timesync_status(&large).unwrap();
        assert_eq!((s.offset_us, s.first), (Some(62_500_000), true));
        assert_eq!(parse_timesync_status(&TIMESYNCD_STATUS.replace("-1.234ms", "+0")).unwrap().offset_us, Some(0));
        let by_address = parse_timesync_status(&TIMESYNCD_STATUS.replace("(time.example.org)", "(192.0.2.10)")).unwrap();
        assert_eq!(by_address.server.as_deref(), Some("192.0.2.10"));
        let waiting = "       Server: n/a (n/a)\nPoll interval: 0 (min: 32s; max 34min 8s)\n Packet count: 0\n";
        let s = parse_timesync_status(waiting).unwrap();
        assert_eq!((s.server, s.offset_us, s.first), (None, None, true));
        assert_eq!(parse_timesync_status("Failed to query server: The name is not activatable\n"), None);

        assert_eq!(kv("Timezone=Asia/Jakarta\nLocalRTC=no\n", "Timezone"), Some("Asia/Jakarta"));
        assert_eq!(kv("NTP=yes\nNTPSynchronized=no\n", "NTP"), Some("yes"));
    }

    #[test]
    fn test_parse_ntpd_rs_ntpsec_openntpd() {
        // one of three servers is 75 seconds wrong: the clock is not
        let answers = |s: DaemonStatus| Some(DaemonStatus { answers: true, ..s });
        assert_eq!(parse_ntp_ctl(NTP_CTL), answers(status(Some("ntpd-rs.pool.ntp.org, time.example.org"), Some(12), Some(true))));
        // no source has answered the last 8 times
        assert_eq!(parse_ntp_ctl(&NTP_CTL.replace("missing polls: 0", "missing polls: 8")), Some(status(None, None, Some(false))));
        let two: String = NTP_CTL.lines().filter(|l| !l.contains("(1): ")).map(|l| format!("{}\n", l)).collect();
        assert_eq!(parse_ntp_ctl(&two).unwrap().offset_us, Some(12), "with two, the better one counts");
        let started = "Synchronization status:\nDispersion: 0.000000s, Delay: 0.000000s\nStratum: 16\n\nSources:\n\nServers:\n";
        assert_eq!(parse_ntp_ctl(started), Some(status(None, None, Some(false))));
        assert_eq!(parse_ntp_ctl("Could not open socket at /var/run/ntpd-rs/observe: No such file or directory (os error 2)\n"), None);

        // ntpsec 1.2.2 and ntp 4.2.8 (Debian 11), in milliseconds
        assert_eq!(parse_ntpq("leap=00, refid=192.0.2.1, offset=0.024737\n"), Some(status(Some("192.0.2.1"), Some(25), Some(true))));
        assert_eq!(parse_ntpq("leap=00, refid=192.0.2.1, offset=-2500.102873\n").unwrap().offset_us, Some(2_500_103));
        assert_eq!(parse_ntpq("leap=11, refid=INIT, offset=+0.000000\n"), Some(status(None, None, Some(false))));
        assert_eq!(parse_ntpq("ntpq: read: Connection refused\n"), None);
        // the time of the last answer, as ntpsec and as ntp print it
        for line in ["reftime=ed0a5f5b.1f1a9fbe 2026-01-08T16:52:43.121Z", "\nreftime=ed0a5f5b.1f1a9fbe  Thu, Jan  8 2026 16:52:43.121"] {
            let s = parse_ntpq(&format!("leap=00, refid=192.0.2.1, offset=0.024737, {}\n", line)).unwrap();
            assert_eq!(s.heard, Some(sys::parse_iso_epoch("2026-01-08T16:52:43+00:00").unwrap()), "{}", line);
        }
        assert_eq!(parse_ntpq("leap=00, refid=192.0.2.1, reftime=00000001.00000000").unwrap().heard, Some(2_085_978_497), "2036");
        for own in ["127.127.1.0", "LOCAL(0)", "127.0.0.1"] {
            let s = parse_ntpq(&format!("leap=00, refid={}, offset=0.000000, reftime=ed0a5f5b.1f1a9fbe", own)).unwrap();
            assert_eq!((s.synced, s.own_clock), (Some(false), true), "{}", own);
        }

        assert_eq!(parse_ntpctl("4/4 peers valid, clock synced, stratum 3\n"), answers(status(None, None, Some(true))));
        let s = parse_ntpctl("4/4 peers valid, clock unsynced, clock offset is -4242.170ms\n").unwrap();
        assert_eq!((s.offset_us, s.synced), (Some(4_242_170), Some(false)));
        assert_eq!(parse_ntpctl("12/20 peers valid, clock unsynced\n"), Some(status(None, None, Some(false))));
        assert_eq!(parse_ntpctl("0/4 peers valid, clock synced, stratum 3\n").unwrap().synced, Some(false), "nobody answers any more");
        assert_eq!(parse_ntpctl("0/0 peers valid, 1/1 sensors valid, clock synced, stratum 1\n").unwrap().synced, Some(true));
        assert_eq!(parse_ntpctl("ntpctl: connect: /var/run/ntpd.sock: Permission denied\n"), None);
    }

    #[test]
    fn test_offset_text() {
        let text = |us: u64| offset_text(us);
        assert_eq!((text(17), text(1_234), text(999_999)), ("under 1 ms".into(), "1 ms".into(), "999 ms".into()));
        assert_eq!((text(2_340_000), text(59_940_000)), ("2.3 s".into(), "59.9 s".into()));
        assert_eq!((text(312_000_000), text(25_920_000_000)), ("5 min 12 s".into(), "7 h 12 min".into()));
        assert_eq!(text(864_000_000_000), "10 days");
    }

    fn state(services: &[&str], synced: bool) -> TimeState {
        TimeState {
            timedatectl: true,
            timezone: "Etc/UTC".into(),
            synced,
            epoch: NOW,
            services: services.iter().map(|x| x.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn test_review_time() {
        let mut s = state(&["chrony"], true);
        s.daemon = parse_chrony_tracking(CHRONY);
        let f = review(&s);
        assert_eq!(sys::worst_level(&f), sys::Level::Info);
        assert!(f.iter().any(|x| x.message == "clock synchronized by chrony from 169.254.169.254 (under 1 ms off)"), "{:?}", f);
        assert!(f.iter().any(|x| x.message == "timezone Etc/UTC"));

        let f = review(&state(&[], false));
        assert_eq!((f[0].level, f[0].fix.as_deref(), f[0].key.as_str()), (sys::Level::Fail, Some(FIX), "no-time-sync"));
        let f = review(&state(&["systemd-timesyncd"], false));
        assert_eq!((f[0].level, f[0].key.as_str()), (sys::Level::Warn, "not-synchronized"));
        let f = review(&state(&["chrony", "systemd-timesyncd"], true));
        assert!(f[0].fix.as_deref().unwrap_or("").ends_with("systemctl disable --now systemd-timesyncd"));
        assert_eq!(f[0].key, "several-time-services");

        let mut rtc = state(&["chrony"], true);
        rtc.local_rtc = true;
        assert!(review(&rtc).iter().any(|x| x.level == sys::Level::Warn && x.fix.as_deref().unwrap_or("").contains("set-local-rtc 0")));
        assert_eq!(review(&TimeState::default())[0].level, sys::Level::Info);

        let mut lxc = state(&[], false);
        lxc.container = Some("lxc".into());
        let f = review(&lxc);
        assert_eq!(sys::worst_level(&f), sys::Level::Info);
        assert!(f[0].message.starts_with("lxc container: the host keeps the clock"));
        // a container without systemd has no clock to keep either; a server without timedatectl was not checked
        let bare = TimeState { container: Some("docker".into()), ..Default::default() };
        assert!(!review(&bare)[0].unchecked && review(&bare)[0].message.starts_with("docker container"));
        assert!(review(&TimeState::default())[0].unchecked);
    }

    fn with_offset(unit: &str, us: u64) -> TimeState {
        let mut s = state(&[unit], true);
        s.daemon = Some(status(Some("192.0.2.1"), Some(us), Some(true)));
        s
    }

    #[test]
    fn test_review_offset() {
        // "synchronized" and still 5 minutes off: chrony corrects slowly
        let f = review(&with_offset("chrony", 312_000_000));
        assert_eq!((f[0].level, f[0].key.as_str()), (sys::Level::Fail, "clock-offset"));
        assert!(f[0].message.starts_with("the clock is 5 min 12 s off (chrony from 192.0.2.1): one-time codes are refused"), "{:?}", f);
        assert!(f[0].fix.as_deref().unwrap_or("").ends_with("chronyc makestep"));
        assert!(!f.iter().any(|x| x.level == sys::Level::Ok), "no ✓ next to it: {:?}", f);

        let f = review(&with_offset("ntpd-rs", 2_300_000));
        assert_eq!((f[0].level, f[0].key.as_str()), (sys::Level::Warn, "clock-offset"), "the same problem, less of it");
        assert!(f[0].fix.as_deref().unwrap_or("").ends_with("systemctl restart ntpd-rs"));
        let f = review(&with_offset("ntpsec", 900_000));
        assert!(f[0].level == sys::Level::Ok && f[0].message.ends_with("(900 ms off)"), "{:?}", f);

        // openntpd does not set the clock on a restart: no fix that would change nothing
        let mut open = state(&["openntpd"], false);
        open.daemon = parse_ntpctl("4/4 peers valid, clock unsynced, clock offset is 90000.000ms\n");
        let f = review(&open);
        assert!(f[0].level == sys::Level::Fail && f[0].fix.is_none() && f[0].details[0].contains("add -s"), "{:?}", f);
        assert!(!f.iter().any(|x| x.key == "not-synchronized"), "one finding for one problem");

        // timesyncd corrects at once: its number is the error it found. The first one after a start is expected
        let mut ts = state(&[TIMESYNCD], true);
        ts.daemon = parse_timesync_status(&TIMESYNCD_STATUS.replace("-1.234ms", "+7h 12min 3s"));
        let f = review(&ts);
        assert_eq!((f[0].level, f[0].key.as_str()), (sys::Level::Warn, "clock-offset"));
        assert!(f[0].message.contains("found it 7 h 12 min off the last time and set it right"), "{:?}", f);
        ts.daemon = parse_timesync_status(&TIMESYNCD_STATUS.replace("-1.234ms", "+7h 12min 3s").replace("count: 312", "count: 1"));
        let f = review(&ts);
        assert_eq!(sys::worst_level(&f), sys::Level::Info, "{:?}", f);
        assert!(f[1].message.contains("was 7 h 12 min off when systemd-timesyncd started"), "{:?}", f);
    }

    #[test]
    fn test_review_offset_unknown() {
        // no number: say so, "synchronized" alone does not prove that the clock is right
        let f = review(&state(&["chrony"], true));
        assert!(f[0].level == sys::Level::Ok && f[1].unchecked && f[1].message.contains("chrony did not answer"), "{:?}", f);
        let f = review(&state(&["openntpd"], true));
        assert!(f.iter().any(|x| x.unchecked && x.message.contains("only tells root")), "{:?}", f);
        let mut open = state(&["openntpd"], false);
        open.daemon = parse_ntpctl("4/4 peers valid, clock synced, stratum 3\n");
        let f = review(&open);
        assert!(f[0].level == sys::Level::Ok && !f.iter().any(|x| x.unchecked), "nothing left to correct: {:?}", f);

        // a daemon that may not change the clock never sets the kernel's flag: a recent answer counts
        let mut s = state(&["chrony"], false);
        s.daemon = parse_chrony_tracking(CHRONY);
        assert_eq!(review(&s)[0].level, sys::Level::Ok);
        assert!(render_show(&s).contains("last answer"));
        // and the flag stays for hours after the last server is gone
        let mut s = state(&["chrony"], true);
        s.daemon = parse_chrony_tracking(CHRONY_UNSYNCED);
        assert_eq!(review(&s)[0].key, "not-synchronized");
        assert!(!review(&s).iter().any(|x| x.unchecked), "one line is enough");
    }

    /// chrony, ntpsec and ntp say "synchronized" for as long as they run, also when no server has answered for weeks.
    #[test]
    fn test_review_servers_that_are_gone() {
        let gone = |unit: &str, daemon: DaemonStatus| {
            let mut s = state(&[unit], false);
            s.daemon = Some(daemon);
            let f = review(&s);
            assert_eq!((f[0].level, f[0].key.as_str()), (sys::Level::Warn, "not-synchronized"), "{:#?}", f);
            assert!(!f.iter().any(|x| x.level == sys::Level::Ok) && render_show(&s).contains("no"), "{:#?}", f);
            f[0].clone()
        };
        let old = CHRONY.replace("1798165680", &(NOW - 24 * 86_400).to_string());
        let f = gone("chrony", parse_chrony_tracking(&old).unwrap());
        assert!(f.message.contains("the last answer of a time server came 24 days ago"), "{}", f.message);
        assert!(f.details[0].contains("UDP 123") && f.details[1].contains("TCP 4460"), "{:?}", f.details);
        let own = parse_chrony_tracking(&CHRONY.replace("A9FEA9FE,169.254.169.254,3", "7F7F0101,,10")).unwrap();
        assert!(gone("chrony", own).message.contains("gives out this server's own time"));
        let f = gone("ntpsec", parse_ntpq("leap=00, refid=192.0.2.1, offset=0.024737, reftime=ed0a5f5b.1f1a9fbe").unwrap());
        assert!(f.message.contains("came") && f.details.len() == 1, "{:?}", f);
        gone("openntpd", parse_ntpctl("0/4 peers valid, clock synced, stratum 3\n").unwrap());
        // the kernel's flag is still set: the last answer came a few hours ago, one poll or two are missing
        let mut s = state(&["chrony"], true);
        s.daemon = parse_chrony_tracking(&CHRONY.replace("1798165680", &(NOW - 4 * 3_600).to_string()));
        assert_eq!(review(&s)[0].level, sys::Level::Ok);
    }

    #[test]
    fn test_sync_plan() {
        assert_eq!(sync_plan(&state(&["chrony"], true)), None);
        let mut s = state(&[], false);
        s.installed = vec!["chrony".into()];
        assert!(sync_plan(&s).unwrap()[0].ends_with("systemctl enable --now chrony"));
        s.installed = vec!["systemd-timesyncd".into()];
        assert!(sync_plan(&s).unwrap()[0].ends_with("timedatectl set-ntp true"));
        // ntpd-rs next to the image's timesyncd: starting that one would stop ntpd-rs
        s.installed = parse_installed_units("systemd-timesyncd.service disabled enabled\nntpd-rs.service disabled enabled\n");
        assert_eq!(sync_plan(&s).unwrap(), vec![sys::sudo("systemctl enable --now ntpd-rs")]);
        s.services = vec!["ntpd-rs".into()];
        assert_eq!(sync_plan(&s), None, "a running ntpd-rs is a sync service");
        s.services.clear();
        // a stopped ntpsec is started: installing systemd-timesyncd would make apt remove it
        s.installed = vec!["ntpsec".into()];
        assert_eq!(sync_plan(&s).unwrap(), vec![sys::sudo("systemctl enable --now ntpsec")]);
        assert!(review(&s)[0].message.starts_with("no time sync service runs (ntpsec is installed but stopped): the clock drifts"));
        assert!(review(&state(&[], false))[0].message.starts_with("no time sync service runs: the clock drifts"));
        s.installed.clear();
        let plan = sync_plan(&s).unwrap();
        assert!(plan[0].contains("apt-get install -y systemd-timesyncd") && plan[1].ends_with("timedatectl set-ntp true"));
        s.container = Some("docker".into());
        assert_eq!(sync_plan(&s), None, "containers don't run sync services");
    }

    #[test]
    fn test_installed_units_and_boot_state() {
        // Debian 12 with ntpsec: `ntp.service` is only another name of it, not a second daemon
        let listed = "ntp.service    alias   -\nntpsec.service enabled enabled\n";
        assert_eq!(parse_installed_units(listed), vec!["ntpsec"]);
        let listed = "systemd-timesyncd.service enabled enabled\nntpd-rs.service enabled enabled\n";
        assert_eq!(parse_installed_units(listed), vec!["ntpd-rs", "systemd-timesyncd"], "in the order of the table");
        let listed = "systemd-timesyncd.service enabled enabled\nntpd-rs.service disabled enabled\n";
        assert_eq!(parse_installed_units(listed), vec!["systemd-timesyncd", "ntpd-rs"], "the one enabled at boot is the admin's choice");
        assert_eq!(parse_installed_units("systemd-timesyncd.service masked enabled\n"), Vec::<String>::new());
        assert_eq!(parse_installed_units("ntp.service enabled enabled\n"), vec!["ntp"], "the real ntp of Debian 11");
        assert!(parse_installed_units("").is_empty());

        // running, but not coming back after a reboot
        let mut s = state(&["chrony"], true);
        s.not_enabled = vec!["chrony".into()];
        let f = review(&s);
        let boot = f.iter().find(|x| x.message.starts_with("chrony runs now but is not enabled")).unwrap();
        assert_eq!((boot.level, boot.key.as_str()), (sys::Level::Warn, "time-service-not-enabled:chrony"));
        assert!(boot.fix.as_deref().unwrap_or("").ends_with("systemctl enable chrony"));
    }

    #[test]
    fn test_who_keeps_the_old_zone() {
        assert_eq!(restart_for_zone(|_| true).as_deref(), Some("systemctl restart cron cronie rsyslog fail2ban"));
        assert_eq!(restart_for_zone(|u| u == "cron" || u == "fail2ban").as_deref(), Some("systemctl restart cron fail2ban"));
        assert_eq!(restart_for_zone(|_| false), None);
    }

    #[test]
    fn test_normalize_timezone() {
        let dir = std::env::temp_dir().join(format!("sq-zoneinfo-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("Asia")).unwrap();
        std::fs::write(dir.join("Asia/Jakarta"), "TZif").unwrap();
        std::fs::write(dir.join("UTC"), "TZif").unwrap();
        let z = dir.to_string_lossy().to_string();
        assert_eq!(sys::normalize_timezone(" Asia/Jakarta ", &z), Ok("Asia/Jakarta".into()));
        assert_eq!(sys::normalize_timezone("UTC", &z), Ok("UTC".into()));
        assert!(sys::normalize_timezone("Asia", &z).is_err(), "a directory is not a zone");
        assert!(sys::normalize_timezone("Mars/Base", &z).is_err());
        assert!(sys::normalize_timezone("../Asia/Jakarta", &z).is_err());
        assert!(sys::normalize_timezone("/etc/passwd", &z).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

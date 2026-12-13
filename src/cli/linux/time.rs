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
//! The daemons exclude each other as packages (`time-daemon`): installing systemd-timesyncd next to a stopped ntpsec
//! would remove ntpsec, so sq never installs one while another is there. A daemon also answers to other names
//! (`ntp.service` and `ntpd.service` are ntpsec's): those are not a second daemon.

use super::sys::{self, Finding, PromptSpec, ValueKind};
use crate::{color, util};

const CMD: &str = "sq linux time";
const FIX: &str = "sq linux time update";
const YES_NO: &[&str] = &["yes", "no"];

/// (systemd unit, label) of the time sync daemons sq recognizes, preferred first.
const SYNC_UNITS: &[(&str, &str)] =
    &[("chrony", "chrony"), ("systemd-timesyncd", "systemd-timesyncd"), ("ntpsec", "ntpsec"), ("ntp", "ntp"), ("openntpd", "openntpd")];
const TIMESYNCD: &str = "systemd-timesyncd";

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TimeState {
    /// `timedatectl show` answered (systemd).
    pub timedatectl: bool,
    pub timezone: String,
    pub local_rtc: bool,
    pub synced: bool,
    /// `TimeUSec`: the local time, e.g. `Sun 2026-12-13 06:00:48 UTC`.
    pub now: String,
    /// Active sync daemons (labels from `SYNC_UNITS`).
    pub services: Vec<String>,
    pub server: Option<String>,
    pub offset: Option<String>,
    /// Installed sync daemons, running or not (labels from `SYNC_UNITS`, preferred first).
    pub installed: Vec<String>,
    /// Active daemons that are not enabled: they run now, but not after a reboot.
    pub not_enabled: Vec<String>,
    /// `systemd-detect-virt --container` (docker, lxc, openvz, …): the host keeps the clock, sync daemons skip.
    pub container: Option<String>,
}

/// `Key=Value` lines (`timedatectl show`) → value of `key`.
fn kv<'a>(out: &'a str, key: &str) -> Option<&'a str> {
    out.lines().find_map(|l| l.strip_prefix(key).and_then(|r| r.strip_prefix('='))).map(str::trim)
}

/// `chronyc -n tracking` → (server, offset): `Reference ID : A9FEA9FE (169.254.169.254)`,
/// `System time : 0.000012 seconds fast of NTP time`.
pub fn parse_chrony_tracking(out: &str) -> (Option<String>, Option<String>) {
    let field =
        |name: &str| out.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.trim() == name).map(|(_, v)| v.trim().to_string()));
    let server = field("Reference ID").map(|v| v.split_once('(').map(|(_, r)| r.trim_end_matches(')').to_string()).unwrap_or(v));
    let offset = field("System time").map(|v| v.trim_end_matches(" of NTP time").to_string());
    (server.filter(|s| !s.is_empty() && s != "0.0.0.0" && s != "()"), offset)
}

/// `timedatectl timesync-status` → (server, offset): `Server: 162.159.200.1 (time.cloudflare.com)`, `Offset: -1.234ms`.
pub fn parse_timesync_status(out: &str) -> (Option<String>, Option<String>) {
    let field = |name: &str| out.lines().find_map(|l| l.trim().strip_prefix(name).map(|v| v.trim().to_string()));
    (field("Server:").filter(|s| !s.is_empty() && s != "n/a"), field("Offset:"))
}

/// `systemctl list-unit-files --no-legend <units>` → the daemons of `SYNC_UNITS` that are installed, preferred first.
/// A name that is only another name of a daemon (`ntp.service  alias`) is not a daemon of its own; a masked one was
/// switched off for good by the admin.
pub fn parse_installed_units(out: &str) -> Vec<String> {
    let listed: Vec<(&str, &str)> = out
        .lines()
        .filter_map(|l| {
            let mut c = l.split_whitespace();
            Some((c.next()?.strip_suffix(".service")?, c.next()?))
        })
        .collect();
    SYNC_UNITS
        .iter()
        .filter(|(unit, _)| listed.iter().any(|(name, state)| name == unit && !matches!(*state, "alias" | "masked")))
        .map(|(_, label)| label.to_string())
        .collect()
}

pub fn load_state() -> TimeState {
    let mut s = TimeState::default();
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
    if s.services.iter().any(|x| x == "chrony") {
        (s.server, s.offset) = parse_chrony_tracking(&util::exec("chronyc -n tracking 2>/dev/null", false, false).1);
    } else if s.services.iter().any(|x| x == "systemd-timesyncd") {
        (s.server, s.offset) = parse_timesync_status(&util::exec("timedatectl timesync-status 2>/dev/null", false, false).1);
    }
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

pub fn review(s: &TimeState) -> Vec<Finding> {
    let mut f = Vec::new();
    if !s.timedatectl {
        f.push(sys::info("timedatectl not available (no systemd?): time checks skipped"));
        return f;
    }
    match s.services.as_slice() {
        [] if s.container.is_some() => f.push(sys::info(format!(
            "{} container: the host keeps the clock (time sync services don't run in containers)",
            s.container.as_deref().unwrap_or("")
        ))),
        [] => {
            // a daemon that is there but stopped is one command away: say which, the update starts that one
            let stopped = s.installed.first().map(|unit| format!(" ({} is installed but stopped)", unit)).unwrap_or_default();
            f.push(
                sys::fail(format!(
                    "no time sync service runs{}: the clock drifts (TLS, TOTP codes, log times and cron depend on it)",
                    stopped
                ))
                .with_fix(FIX),
            )
        }
        [one] if s.synced => {
            let server = s.server.as_ref().map(|x| format!(" from {}", x)).unwrap_or_default();
            f.push(sys::ok(format!("clock synchronized by {}{}", one, server)));
        }
        [one] => f.push(sys::warn(format!(
            "{} runs but the clock is not synchronized: check that outgoing UDP 123 (NTP) is allowed, or wait a minute after boot",
            one
        ))),
        [keep, extra @ ..] => {
            let fix = sys::sudo(&format!("systemctl disable --now {}", extra.join(" ")));
            f.push(
                sys::warn(format!("several time sync services run at once ({}): keep one ({})", s.services.join(", "), keep))
                    .with_fix(&fix),
            );
        }
    }
    if !s.not_enabled.is_empty() {
        f.push(
            sys::warn(format!("{} runs now but is not enabled: after a reboot nothing keeps the clock in sync", s.not_enabled.join(", ")))
                .with_fix(&sys::sudo(&format!("systemctl enable {}", s.not_enabled.join(" ")))),
        );
    }
    if s.local_rtc {
        f.push(
            sys::warn("the hardware clock keeps local time: daylight saving changes skew it (keep it in UTC)")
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
    if let Some(server) = &s.server {
        lines.push(sys::row("server", server));
    }
    lines.push(sys::row("synchronized", if s.synced { color::green("yes") } else { color::yellow("no") }));
    if let Some(offset) = &s.offset {
        lines.push(sys::row("offset", offset));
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

fn run_show(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &[], &["--no-sudo"]);
    if opts.help {
        return print_help();
    }
    sys::require_linux(false);
    util::print(render_show(&load_state()));
}

fn run_review(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &[], &["--no-sudo"]);
    if opts.help {
        return print_help();
    }
    sys::require_linux(false);
    sys::print_review("time", &collect_review());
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
        if state.synced { "yes" } else { "no" }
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
    if timezone != state.timezone {
        cmds.push(sys::sudo(&format!("timedatectl set-timezone {}", util::shell_single_quote(&timezone))));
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
        if after.synced { "yes".to_string() } else { color::gray("not yet (can take a minute)") }
    );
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
  review    no sync service (fail), not synchronized, several services at once, a service that runs but
            is not enabled at boot, hardware clock in local time; the timezone (info)
  update    set the timezone; turn sync on when nothing runs (start the time daemon that is installed:
            chrony, systemd-timesyncd, ntpsec, ntp, openntpd; install systemd-timesyncd only when there
            is none); enable a running one at boot; keep the hardware clock in UTC

{update_opts}
  --timezone <tz>    e.g. UTC, Asia/Jakarta (a name under /usr/share/zoneinfo)   (default: current)
  --sync <yes|no>    turn time sync on when no sync service runs                (default: yes)

{common}
  -y, --yes          no prompts: use flag values or defaults and apply without confirmation
  --dry-run          preview and stop (also runs on macOS)
  -h, --help         show this help message

note: a running time daemon is kept as it is, and sq never installs a second one (the packages exclude
      each other: apt would remove the one that is there). In a container (docker, lxc, openvz) the host
      keeps the clock: sync services don't run there, so sq doesn't flag or change it.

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

    #[test]
    fn test_parse_chrony_and_timesyncd() {
        let chrony = "Reference ID    : A9FEA9FE (169.254.169.254)\nStratum         : 3\nSystem time     : 0.000012345 seconds fast of NTP time\nLeap status     : Normal\n";
        assert_eq!(parse_chrony_tracking(chrony), (Some("169.254.169.254".into()), Some("0.000012345 seconds fast".into())));
        assert_eq!(parse_chrony_tracking("Reference ID    : 00000000 ()\n").0, None, "not synced yet");
        let ts = "       Server: 162.159.200.1 (time.cloudflare.com)\nPoll interval: 34min 8s (min: 32s; max 34min 8s)\n         Leap: normal\n       Offset: -1.234ms\n";
        assert_eq!(parse_timesync_status(ts), (Some("162.159.200.1 (time.cloudflare.com)".into()), Some("-1.234ms".into())));
        assert_eq!(kv("Timezone=Asia/Jakarta\nLocalRTC=no\n", "Timezone"), Some("Asia/Jakarta"));
        assert_eq!(kv("NTP=yes\nNTPSynchronized=no\n", "NTP"), Some("yes"));
    }

    fn state(services: &[&str], synced: bool) -> TimeState {
        TimeState {
            timedatectl: true,
            timezone: "Etc/UTC".into(),
            synced,
            services: services.iter().map(|x| x.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn test_review_time() {
        let mut s = state(&["chrony"], true);
        s.server = Some("169.254.169.254".into());
        let f = review(&s);
        assert_eq!(sys::worst_level(&f), sys::Level::Info);
        assert!(f.iter().any(|x| x.message == "clock synchronized by chrony from 169.254.169.254"));
        assert!(f.iter().any(|x| x.message == "timezone Etc/UTC"));

        let f = review(&state(&[], false));
        assert_eq!((f[0].level, f[0].fix.as_deref()), (sys::Level::Fail, Some(FIX)));
        assert_eq!(review(&state(&["systemd-timesyncd"], false))[0].level, sys::Level::Warn);
        let f = review(&state(&["chrony", "systemd-timesyncd"], true));
        assert!(f[0].fix.as_deref().unwrap_or("").ends_with("systemctl disable --now systemd-timesyncd"));

        let mut rtc = state(&["chrony"], true);
        rtc.local_rtc = true;
        assert!(review(&rtc).iter().any(|x| x.level == sys::Level::Warn && x.fix.as_deref().unwrap_or("").contains("set-local-rtc 0")));
        assert_eq!(review(&TimeState::default())[0].level, sys::Level::Info);

        let mut lxc = state(&[], false);
        lxc.container = Some("lxc".into());
        let f = review(&lxc);
        assert_eq!(sys::worst_level(&f), sys::Level::Info);
        assert!(f[0].message.starts_with("lxc container: the host keeps the clock"));
    }

    #[test]
    fn test_sync_plan() {
        assert_eq!(sync_plan(&state(&["chrony"], true)), None);
        let mut s = state(&[], false);
        s.installed = vec!["chrony".into()];
        assert!(sync_plan(&s).unwrap()[0].ends_with("systemctl enable --now chrony"));
        s.installed = vec!["systemd-timesyncd".into()];
        assert!(sync_plan(&s).unwrap()[0].ends_with("timedatectl set-ntp true"));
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
        let listed = "systemd-timesyncd.service enabled enabled\nchrony.service disabled enabled\n";
        assert_eq!(parse_installed_units(listed), vec!["chrony", "systemd-timesyncd"], "preferred first");
        assert_eq!(parse_installed_units("systemd-timesyncd.service masked enabled\n"), Vec::<String>::new());
        assert_eq!(parse_installed_units("ntp.service enabled enabled\n"), vec!["ntp"], "the real ntp of Debian 11");
        assert!(parse_installed_units("").is_empty());

        // running, but not coming back after a reboot
        let mut s = state(&["chrony"], true);
        s.not_enabled = vec!["chrony".into()];
        let f = review(&s);
        let boot = f.iter().find(|x| x.message.starts_with("chrony runs now but is not enabled")).unwrap();
        assert_eq!(boot.level, sys::Level::Warn);
        assert!(boot.fix.as_deref().unwrap_or("").ends_with("systemctl enable chrony"));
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

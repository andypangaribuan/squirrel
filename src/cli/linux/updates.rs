/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! `sq linux updates` — pending (security) updates, reboot-needed detection, unattended-upgrades and apt cleanup.
//!
//! `update` configures unattended-upgrades through the apt drop-in `/etc/apt/apt.conf.d/52sq-auto-upgrades`
//! (read after Debian's `20auto-upgrades` and `50unattended-upgrades`, so its values win).

use super::sys::{self, Finding, PromptSpec, ValueKind};
use crate::{color, util};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::path::Path;

pub const DROPIN_PATH: &str = "/etc/apt/apt.conf.d/52sq-auto-upgrades";
const CMD: &str = "sq linux updates";
const FIX_UPDATE: &str = "sq linux updates update";
const FIX_UPGRADE: &str = "sq linux updates upgrade";
const YES_NO: &[&str] = &["yes", "no"];
const TIMERS: &[&str] = &["apt-daily.timer", "apt-daily-upgrade.timer"];
const LISTS_DIR: &str = "/var/lib/apt/lists";
pub const APT_CACHE_DIR: &str = "/var/cache/apt/archives";

pub const AUTOREMOVE_CMD: &str = "apt-get autoremove --purge -y";
pub const APT_CLEAN_CMD: &str = "apt-get clean";

/// (VERSION_ID, codename, end of regular security support, end of LTS). Trixie's dates are Debian's plan.
const DEBIAN_RELEASES: &[(&str, &str, &str, &str)] = &[
    ("10", "buster", "2022-09-10", "2024-06-30"),
    ("11", "bullseye", "2024-08-14", "2026-08-31"),
    ("12", "bookworm", "2026-06-10", "2028-06-30"),
    ("13", "trixie", "2028-08-09", "2030-06-30"),
];
const NEWEST_DEBIAN: &str = "13";

// ---------------------------------------------------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Pending {
    pub security: Vec<String>,
    pub other: Vec<String>,
    pub kept_back: Vec<String>,
}

impl Pending {
    pub fn total(&self) -> usize {
        self.security.len() + self.other.len()
    }
}

/// Parse `apt-get -s upgrade` output: `Inst pkg [old] (new Debian-Security:12/stable-security [amd64])`
/// lines, plus the "kept back" list.
pub fn parse_simulation(out: &str) -> Pending {
    let mut p = Pending::default();
    let mut in_kept = false;
    for line in out.lines() {
        if line.starts_with("The following packages have been kept back") {
            in_kept = true;
            continue;
        }
        if in_kept {
            if line.starts_with(' ') {
                p.kept_back.extend(line.split_whitespace().map(String::from));
                continue;
            }
            in_kept = false;
        }
        let Some(rest) = line.strip_prefix("Inst ") else {
            continue;
        };
        let name = rest.split_whitespace().next().unwrap_or("").to_string();
        let origin = rest.find('(').map(|i| &rest[i..]).unwrap_or("");
        if origin.to_ascii_lowercase().contains("security") { p.security.push(name) } else { p.other.push(name) }
    }
    p
}

/// `Remv pkg [ver]` lines of `apt-get -s autoremove`.
pub fn parse_autoremove(out: &str) -> Vec<String> {
    out.lines().filter_map(|l| l.strip_prefix("Remv ")).filter_map(|r| r.split_whitespace().next()).map(String::from).collect()
}

/// `Key "value";` lines of `apt-config dump` (last assignment wins).
pub fn parse_apt_config(out: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in out.lines() {
        let Some((key, rest)) = line.trim().split_once(' ') else {
            continue;
        };
        let value = rest.trim().trim_end_matches(';').trim_matches('"').to_string();
        map.insert(key.to_string(), value);
    }
    map
}

/// Compare version-like strings chunk by chunk (numbers numerically): `6.1.0-28-amd64` > `6.1.0-9-amd64`.
pub fn version_cmp(a: &str, b: &str) -> Ordering {
    fn chunks(s: &str) -> Vec<(bool, String)> {
        let mut out: Vec<(bool, String)> = Vec::new();
        for c in s.chars() {
            let digit = c.is_ascii_digit();
            match out.last_mut() {
                Some((d, buf)) if *d == digit => buf.push(c),
                _ => out.push((digit, c.to_string())),
            }
        }
        out
    }
    let (ca, cb) = (chunks(a), chunks(b));
    for (x, y) in ca.iter().zip(cb.iter()) {
        let ord = match (x.0, y.0) {
            (true, true) => {
                let (nx, ny) = (x.1.trim_start_matches('0'), y.1.trim_start_matches('0'));
                nx.len().cmp(&ny.len()).then_with(|| nx.cmp(ny))
            }
            _ => x.1.cmp(&y.1),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    ca.len().cmp(&cb.len())
}

/// Possible flavors of a kernel release, most likely first. `<version>-<abi>-<flavor>` (6.1.0-28-amd64,
/// 6.1.0-rpi7-rpi-v8, 6.13.0-rc1-amd64) drops the ABI; a `+` version (6.12.38+deb13, 6.12.12+bpo, 6.6.20+rpt) has
/// none, and the last part is always kept. A name like `6.12.22-686-pae` is ambiguous (ABI `686`, or flavor
/// `686-pae`): both readings are returned.
pub fn kernel_flavors(release: &str) -> Vec<String> {
    let mut parts = release.split('-');
    let version = parts.next().unwrap_or("");
    let parts: Vec<&str> = parts.collect();
    let letters_digits = |p: &str| {
        let head = p.trim_end_matches(|c: char| c.is_ascii_digit());
        head.len() < p.len() && !head.is_empty() && head.chars().all(|c| c.is_ascii_lowercase())
    };
    let whole = parts.join("-");
    if !version.contains('+') && parts.len() > 1 && (parts[0].starts_with(|c: char| c.is_ascii_digit()) || letters_digits(parts[0])) {
        vec![parts[1..].join("-"), whole]
    } else {
        vec![whole]
    }
}

/// Two kernel releases share a flavor under some reading of their names.
pub fn same_flavor(a: &str, b: &str) -> bool {
    let fb = kernel_flavors(b);
    kernel_flavors(a).iter().any(|f| fb.contains(f))
}

/// Newest `/boot/vmlinuz-*` of the same flavor as the running kernel: a `-cloud-amd64` kernel installed next to the
/// running `-amd64` one (or `-aws` next to `-generic`) is another kernel, not an update waiting for a reboot.
pub fn newest_kernel(names: &[String], running: &str) -> Option<String> {
    names
        .iter()
        .filter_map(|n| n.strip_prefix("vmlinuz-"))
        .filter(|k| running.is_empty() || same_flavor(k, running))
        .max_by(|a, b| version_cmp(a, b))
        .map(String::from)
}

// ---------------------------------------------------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UpdatesState {
    pub os: sys::OsRelease,
    pub pending: Pending,
    /// Age in days of the newest package list; `None` when apt never fetched lists.
    pub lists_age_days: Option<i64>,
    pub running_kernel: String,
    pub newest_kernel: Option<String>,
    /// Packages listed in /run/reboot-required.pkgs (or `["(unknown)"]` when only the flag file exists).
    pub reboot_required_by: Vec<String>,
    pub uu_installed: bool,
    pub apt_config: BTreeMap<String, String>,
    pub timers_enabled: bool,
    pub uu_last_run_days: Option<i64>,
    pub autoremove: Vec<String>,
    pub apt_cache: Option<u64>,
    pub dropin: Option<String>,
    pub today: i64,
}

impl UpdatesState {
    fn conf(&self, key: &str) -> &str {
        self.apt_config.get(key).map(String::as_str).unwrap_or("")
    }

    pub fn uu_enabled(&self) -> bool {
        let on = |v: &str| !v.is_empty() && v != "0" && v != "false";
        self.uu_installed && on(self.conf("APT::Periodic::Update-Package-Lists")) && on(self.conf("APT::Periodic::Unattended-Upgrade"))
    }

    pub fn auto_reboot(&self) -> bool {
        self.conf("Unattended-Upgrade::Automatic-Reboot") == "true"
    }

    pub fn reboot_time(&self) -> String {
        let t = self.conf("Unattended-Upgrade::Automatic-Reboot-Time");
        if t.is_empty() { "now".to_string() } else { t.to_string() }
    }

    pub fn reboot_needed(&self) -> bool {
        !self.reboot_required_by.is_empty() || self.kernel_outdated()
    }

    fn kernel_outdated(&self) -> bool {
        self.newest_kernel
            .as_ref()
            .is_some_and(|n| !self.running_kernel.is_empty() && version_cmp(n, &self.running_kernel) == Ordering::Greater)
    }
}

pub fn simulate_upgrade() -> Pending {
    parse_simulation(&util::exec("apt-get -s -o Debug::NoLocking=1 upgrade --with-new-pkgs 2>/dev/null", false, false).1)
}

pub fn autoremove_candidates() -> Vec<String> {
    parse_autoremove(&util::exec("apt-get -s -o Debug::NoLocking=1 autoremove 2>/dev/null", false, false).1)
}

pub fn apt_cache_bytes() -> Option<u64> {
    sys::du_bytes(APT_CACHE_DIR)
}

fn lists_age_days() -> Option<i64> {
    let entries = std::fs::read_dir(LISTS_DIR).ok()?;
    entries
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with("Release"))
        .filter_map(|e| sys::file_age_days(&e.path().to_string_lossy()))
        .min()
}

fn reboot_required_by() -> Vec<String> {
    for dir in ["/run", "/var/run"] {
        if Path::new(&format!("{}/reboot-required", dir)).exists() {
            let pkgs: Vec<String> = std::fs::read_to_string(format!("{}/reboot-required.pkgs", dir))
                .map(|c| c.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect())
                .unwrap_or_default();
            return if pkgs.is_empty() { vec!["(unknown)".to_string()] } else { pkgs };
        }
    }
    Vec::new()
}

pub fn load_state() -> UpdatesState {
    let running = util::exec("uname -r", false, false).1.trim().to_string();
    let boot: Vec<String> =
        std::fs::read_dir("/boot").map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect()).unwrap_or_default();
    UpdatesState {
        os: sys::read_os_release(),
        pending: simulate_upgrade(),
        lists_age_days: lists_age_days(),
        newest_kernel: newest_kernel(&boot, &running),
        running_kernel: running,
        reboot_required_by: reboot_required_by(),
        uu_installed: sys::pkg_installed("unattended-upgrades"),
        apt_config: parse_apt_config(&util::exec("apt-config dump 2>/dev/null", false, false).1),
        timers_enabled: TIMERS.iter().all(|t| sys::unit_enabled(t)),
        uu_last_run_days: sys::file_age_days("/var/lib/apt/periodic/unattended-upgrades-stamp"),
        autoremove: autoremove_candidates(),
        apt_cache: apt_cache_bytes(),
        dropin: std::fs::read_to_string(DROPIN_PATH).ok(),
        today: sys::today_days(),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Rendering & review (pure)
// ---------------------------------------------------------------------------------------------------------------------

/// Debian release support status for `os` on day `today`.
pub fn release_finding(os: &sys::OsRelease, today: i64) -> Finding {
    if os.id != "debian" {
        return sys::info(format!("release support check covers Debian only ({})", os.label()));
    }
    let Some((ver, name, security_end, lts_end)) = DEBIAN_RELEASES.iter().find(|r| r.0 == os.version_id) else {
        return sys::info(format!("{}: no support dates known for this release", os.label()));
    };
    let (sec, lts) = (sys::parse_date_days(security_end).unwrap_or(0), sys::parse_date_days(lts_end).unwrap_or(0));
    if today > lts {
        sys::fail(format!(
            "Debian {} ({}) reached end of life on {}: no more security updates, upgrade to Debian {}",
            ver, name, lts_end, NEWEST_DEBIAN
        ))
    } else if today > sec {
        let msg = format!(
            "Debian {} ({}) is in LTS: security fixes for most packages until {}; plan the upgrade to Debian {}",
            ver, name, lts_end, NEWEST_DEBIAN
        );
        if lts - today < 180 { sys::warn(msg) } else { sys::info(msg) }
    } else {
        sys::ok(format!("Debian {} ({}) gets security updates until {} (LTS until {})", ver, name, security_end, lts_end))
    }
}

fn names_preview(names: &[String]) -> String {
    let shown: Vec<&str> = names.iter().take(6).map(String::as_str).collect();
    if names.len() > shown.len() { format!("{}, … (+{})", shown.join(", "), names.len() - shown.len()) } else { shown.join(", ") }
}

fn days_ago(d: i64) -> String {
    match d {
        0 => "today".to_string(),
        1 => "1 day ago".to_string(),
        n => format!("{} days ago", n),
    }
}

pub fn review(s: &UpdatesState) -> Vec<Finding> {
    let mut f = Vec::new();
    let p = &s.pending;

    if !p.security.is_empty() {
        f.push(sys::fail(format!("{} security update(s) pending: {}", p.security.len(), names_preview(&p.security))).with_fix(FIX_UPGRADE));
    }
    if !p.other.is_empty() {
        f.push(sys::warn(format!("{} other update(s) pending: {}", p.other.len(), names_preview(&p.other))).with_fix(FIX_UPGRADE));
    }
    match s.lists_age_days {
        None => f.push(sys::warn("package lists were never downloaded: pending updates are unknown").with_fix(FIX_UPGRADE)),
        Some(age) if age > 7 => {
            f.push(sys::warn(format!("package lists are {} days old: pending updates may be missing", age)).with_fix(FIX_UPGRADE))
        }
        Some(age) if p.total() == 0 => f.push(sys::ok(format!("all packages up to date (package lists from {})", days_ago(age)))),
        Some(_) => {}
    }
    if !p.kept_back.is_empty() {
        f.push(sys::info(format!("{} package(s) kept back (need apt full-upgrade): {}", p.kept_back.len(), names_preview(&p.kept_back))));
    }

    if s.kernel_outdated() {
        f.push(
            sys::warn(format!(
                "reboot required: running kernel {}, installed {}",
                s.running_kernel,
                s.newest_kernel.clone().unwrap_or_default()
            ))
            .with_fix("sudo reboot"),
        );
    } else if !s.reboot_required_by.is_empty() {
        f.push(sys::warn(format!("reboot required by: {}", names_preview(&s.reboot_required_by))).with_fix("sudo reboot"));
    }

    if !s.uu_installed {
        f.push(sys::fail("unattended-upgrades is not installed: security updates are not applied automatically").with_fix(FIX_UPDATE));
    } else if !s.uu_enabled() {
        f.push(sys::fail("unattended-upgrades is installed but disabled (APT::Periodic::Unattended-Upgrade)").with_fix(FIX_UPDATE));
    } else {
        let last = s.uu_last_run_days.map(|d| format!(", last run {}", days_ago(d))).unwrap_or_default();
        f.push(sys::ok(format!("unattended-upgrades enabled{}", last)));
        if !s.timers_enabled {
            f.push(sys::warn("apt-daily timers are disabled: unattended-upgrades never runs").with_fix(FIX_UPDATE));
        }
        if s.auto_reboot() {
            f.push(sys::info(format!("automatic reboot after updates: on at {}", s.reboot_time())));
        } else {
            f.push(sys::info("automatic reboot after updates: off (reboot yourself when required)"));
        }
    }

    if !s.autoremove.is_empty() {
        f.push(sys::info(format!(
            "{} unused package(s) can be removed (sq linux updates clean): {}",
            s.autoremove.len(),
            names_preview(&s.autoremove)
        )));
    }
    if let Some(cache) = s.apt_cache
        && cache > 500 * 1024 * 1024
    {
        f.push(sys::info(format!("apt cache uses {} (sq linux updates clean)", sys::format_size(cache))));
    }
    f.push(release_finding(&s.os, s.today));
    f
}

pub fn render_show(s: &UpdatesState) -> String {
    let mut lines = vec![format!("{} {}", color::bold_green("updates"), color::gray(&s.os.label()))];
    let p = &s.pending;
    lines.push(sys::row(
        "pending",
        format!(
            "{} security · {} other{}",
            if p.security.is_empty() { "0".to_string() } else { color::red(&p.security.len().to_string()) },
            p.other.len(),
            if p.kept_back.is_empty() { String::new() } else { format!(" · {} kept back", p.kept_back.len()) }
        ),
    ));
    for (label, names) in [("security", &p.security), ("other", &p.other)] {
        if !names.is_empty() {
            lines.push(sys::row("", color::gray(&format!("{}: {}", label, names_preview(names)))));
        }
    }
    lines.push(sys::row("package lists", s.lists_age_days.map(days_ago).unwrap_or_else(|| color::yellow("never downloaded"))));
    let kernel = match &s.newest_kernel {
        Some(n) if s.kernel_outdated() => format!("{} {}", s.running_kernel, color::yellow(&format!("(installed {}: reboot needed)", n))),
        _ => s.running_kernel.clone(),
    };
    lines.push(sys::row("kernel", kernel));
    lines.push(sys::row("reboot needed", if s.reboot_needed() { color::yellow("yes") } else { "no".to_string() }));
    let uu = match (s.uu_installed, s.uu_enabled()) {
        (false, _) => color::yellow("not installed"),
        (true, false) => color::yellow("installed, disabled"),
        (true, true) => color::green("enabled"),
    };
    lines.push(sys::row("unattended-upgr.", uu));
    lines.push(sys::row("auto reboot", if s.auto_reboot() { format!("on at {}", s.reboot_time()) } else { "off".to_string() }));
    lines.push(sys::row(
        "timers",
        if s.timers_enabled { "apt-daily, apt-daily-upgrade enabled".to_string() } else { color::yellow("disabled") },
    ));
    lines.push(sys::row("unused packages", s.autoremove.len().to_string()));
    lines.push(sys::row("apt cache", s.apt_cache.map(sys::format_size).unwrap_or_else(|| color::gray("unknown"))));
    lines.join("\n")
}

pub fn render_dropin(auto_reboot: bool, reboot_time: &str) -> String {
    let mut out = String::from("// managed by sq: `sq linux updates update` rewrites this file, delete it to revert\n");
    out.push_str("APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n");
    out.push_str(&format!("Unattended-Upgrade::Automatic-Reboot \"{}\";\n", auto_reboot));
    if auto_reboot {
        out.push_str(&format!("Unattended-Upgrade::Automatic-Reboot-Time \"{}\";\n", reboot_time));
    }
    out
}

/// Review entry used by `sq linux review` (all topics).
pub fn collect_review() -> Vec<Finding> {
    if !sys::command_exists("apt-get") {
        return vec![sys::info("apt-get not found: not a Debian-based host (skipped)")];
    }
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
        Some("upgrade") => run_upgrade(&args[1..]),
        Some("clean") => run_clean(&args[1..]),
        Some(other) => sys::unknown_action(CMD, other),
    }
}

fn require_apt() {
    if !sys::command_exists("apt-get") {
        eprintln!("{} apt-get not found: this topic needs a Debian-based host", color::bold_red("error:"));
        std::process::exit(1);
    }
}

fn run_show(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &[], &["--no-sudo"]);
    if opts.help {
        return print_help();
    }
    sys::require_linux(false);
    require_apt();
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
    sys::print_review("updates", &collect_review());
}

fn run_update(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &["--auto-reboot", "--reboot-time"], &[]);
    if opts.help {
        return print_help();
    }
    let real = sys::require_linux(opts.dry_run);
    let state = if real {
        require_apt();
        load_state()
    } else {
        UpdatesState::default()
    };
    let status = if state.uu_enabled() { color::green("enabled") } else { color::yellow("not enabled") };
    println!("{}  unattended-upgrades {}", color::bold_green("updates"), status);
    // the reboot time is a follow-up: asked only after a yes
    sys::begin_questions(&opts, &["--auto-reboot"]);

    let Some(auto_reboot) = sys::resolve_value(
        &opts,
        &PromptSpec {
            flag: "--auto-reboot",
            label: "Automatic-Reboot",
            about: "unattended-upgrades reboots the server by itself when an installed update needs it (a new kernel, libc)",
            hint: "no, yes",
            default: if state.auto_reboot() { "yes".into() } else { "no".into() },
            kind: ValueKind::Choice(YES_NO),
            optional: false,
            now: if real { if state.auto_reboot() { "yes" } else { "no" }.into() } else { String::new() },
            why: "a kernel security update only protects after a reboot; without it, the fix waits until someone reboots",
            breaks: "a few minutes of downtime at the reboot time; your containers and services must start again on boot \
                     (restart policies, enabled systemd units)",
            advice: "yes if everything comes back by itself after a reboot; no if someone must watch it \
                     (then check sq linux updates review for \"reboot needed\")",
            ask: "reboot automatically when an update needs it?",
        },
    ) else {
        return sys::cancelled();
    };
    let auto_reboot = auto_reboot == "yes";
    let reboot_time = if auto_reboot {
        let current = state.reboot_time();
        let Some(t) = sys::resolve_value(
            &opts,
            &PromptSpec {
                flag: "--reboot-time",
                label: "Automatic-Reboot-Time",
                about: "when the automatic reboot happens (this server's local time, 24h)",
                hint: "02:00, 04:00",
                default: if current == "now" { "04:00".into() } else { current.clone() },
                kind: ValueKind::Clock,
                optional: false,
                now: if real && state.auto_reboot() { current } else { String::new() },
                why: "the reboot waits for this time, so it doesn't happen in the middle of the day",
                advice: "the hour with the least traffic, e.g. 04:00",
                ask: "reboot at what time?",
                ..Default::default()
            },
        ) else {
            return sys::cancelled();
        };
        t
    } else {
        String::new()
    };

    sys::print_answers();
    let content = render_dropin(auto_reboot, &reboot_time);
    let mut cmds: Vec<String> = Vec::new();
    if !state.uu_installed {
        cmds.push(sys::apt_install_cmd(&["unattended-upgrades"]));
    }
    if !state.timers_enabled {
        cmds.push(sys::sudo(&format!("systemctl enable --now {}", TIMERS.join(" "))));
    }
    if real
        && cmds.is_empty()
        && state.dropin.as_deref() == Some(content.as_str())
        && state.uu_enabled()
        && state.auto_reboot() == auto_reboot
    {
        println!();
        println!("{} already up to date ({})", color::green("✓"), DROPIN_PATH);
        return;
    }

    println!();
    for c in cmds.iter().filter(|c| c.contains("apt-get install")) {
        println!("will run: {}", color::yellow(c));
    }
    println!("will write {}:", color::cyan(DROPIN_PATH));
    println!("{}", color::gray(&sys::indent(content.trim_end())));
    for c in cmds.iter().filter(|c| !c.contains("apt-get install")) {
        println!("then: {}", color::yellow(c));
    }
    if !sys::confirm_apply(&opts, "write this file and apply it now?") {
        return;
    }
    if !sys::sudo_validate() {
        std::process::exit(1);
    }
    if !state.uu_installed && !sys::apt_install(&["unattended-upgrades"]) {
        eprintln!("{} failed to install unattended-upgrades", color::bold_red("error:"));
        std::process::exit(1);
    }
    if let Err(e) = sys::write_root_file(DROPIN_PATH, &content) {
        eprintln!("{} {}", color::bold_red("error:"), e);
        std::process::exit(1);
    }
    println!("{} wrote {}", color::green("✓"), DROPIN_PATH);
    for c in cmds.iter().filter(|c| !c.contains("apt-get install")) {
        if !sys::run_shown(c) {
            eprintln!("{} command failed: {}", color::bold_red("error:"), c);
            std::process::exit(1);
        }
    }

    let after = load_state();
    if !after.uu_enabled() {
        println!(
            "{} unattended-upgrades is still disabled: a later file in /etc/apt/apt.conf.d overrides {}",
            color::yellow("⚠"),
            DROPIN_PATH
        );
    } else if after.auto_reboot() != auto_reboot {
        println!("{} Automatic-Reboot is overridden by a later file in /etc/apt/apt.conf.d", color::yellow("⚠"));
    }
    println!();
    util::print(render_show(&after));
}

fn upgrade_cmd(yes: bool) -> String {
    if yes {
        sys::sudo(
            "env DEBIAN_FRONTEND=noninteractive apt-get -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade --with-new-pkgs -y",
        )
    } else {
        sys::sudo("apt-get upgrade --with-new-pkgs -y")
    }
}

fn run_upgrade(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &[], &[]);
    if opts.help {
        return print_help();
    }
    let real = sys::require_linux(opts.dry_run);
    if !real {
        println!("will run: {}", color::yellow(&sys::sudo("apt-get update")));
        println!("then:     {}", color::yellow(&upgrade_cmd(false)));
        println!("{}", color::gray("dry run: nothing changed"));
        return;
    }
    require_apt();
    if opts.dry_run {
        let p = simulate_upgrade();
        println!("{}  {} security · {} other (cached package lists)", color::bold_green("updates"), p.security.len(), p.other.len());
        println!("would run: {} then {}", color::yellow(&sys::sudo("apt-get update")), color::yellow(&upgrade_cmd(opts.yes)));
        println!("{}", color::gray("dry run: nothing changed"));
        return;
    }
    if !sys::sudo_validate() || !sys::run_shown(&sys::sudo("apt-get update")) {
        std::process::exit(1);
    }

    let p = simulate_upgrade();
    println!();
    if p.total() == 0 {
        println!("{} nothing to upgrade", color::green("✓"));
    } else {
        println!("{} package(s) to upgrade ({} security):", p.total(), p.security.len());
        for (label, names) in [("security", &p.security), ("other", &p.other)] {
            if !names.is_empty() {
                println!("  {} {}", color::gray(&format!("{}:", label)), names.join(" "));
            }
        }
        if !opts.yes && !sys::confirm("upgrade now?") {
            return sys::cancelled();
        }
        if !sys::run_shown(&upgrade_cmd(opts.yes)) {
            eprintln!("{} apt-get upgrade failed", color::bold_red("error:"));
            std::process::exit(1);
        }
    }

    let after = load_state();
    println!();
    if after.reboot_needed() {
        println!("{} reboot required to finish: {}", color::yellow("⚠"), color::yellow("sudo reboot"));
    }
    if !after.pending.kept_back.is_empty() {
        println!("{} kept back (need apt full-upgrade): {}", color::gray("·"), after.pending.kept_back.join(" "));
    }
    if !after.autoremove.is_empty() {
        println!("{} {} unused package(s): {}", color::gray("·"), after.autoremove.len(), color::yellow("sq linux updates clean"));
    }
}

fn run_clean(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &["--autoremove", "--cache"], &[]);
    if opts.help {
        return print_help();
    }
    let real = sys::require_linux(opts.dry_run);
    let (unused, cache) = if real {
        require_apt();
        (autoremove_candidates(), apt_cache_bytes().unwrap_or(0))
    } else {
        (vec!["(preview)".to_string()], 1)
    };
    println!("{}  {} unused package(s) · apt cache {}", color::bold_green("updates"), unused.len(), color::cyan(&sys::format_size(cache)));
    if unused.is_empty() && cache < 1024 * 1024 {
        println!("{} nothing to clean", color::green("✓"));
        return;
    }

    let mut cmds = Vec::new();
    let keys: Vec<&str> = [(!unused.is_empty(), "--autoremove"), (cache >= 1024 * 1024, "--cache")]
        .into_iter()
        .filter_map(|(ask, k)| ask.then_some(k))
        .collect();
    sys::begin_questions(&opts, &keys);
    if !unused.is_empty() {
        let about = format!(
            "remove {} package(s) installed as dependencies of something since removed, old kernels included: {}",
            unused.len(),
            names_preview(&unused)
        );
        let Some(v) = sys::resolve_value(
            &opts,
            &PromptSpec {
                flag: "--autoremove",
                label: "unused packages",
                about: &about,
                hint: "yes, no",
                default: "yes".into(),
                kind: ValueKind::Choice(YES_NO),
                optional: false,
                why: "nothing installed needs them; old kernels alone can take hundreds of MB in /boot and /lib/modules",
                breaks: "nothing that's still installed; the running kernel is kept",
                advice: "yes",
                ask: "remove them (apt-get autoremove --purge)?",
                ..Default::default()
            },
        ) else {
            return sys::cancelled();
        };
        if v == "yes" {
            cmds.push(sys::sudo(AUTOREMOVE_CMD));
        }
    }
    if cache >= 1024 * 1024 {
        let about = format!("delete downloaded .deb files ({})", sys::format_size(cache));
        let Some(v) = sys::resolve_value(
            &opts,
            &PromptSpec {
                flag: "--cache",
                label: "apt cache",
                about: &about,
                hint: "yes, no",
                default: "yes".into(),
                kind: ValueKind::Choice(YES_NO),
                optional: false,
                why: "apt keeps every package it downloaded; they're only needed to reinstall without downloading again",
                breaks: "nothing: apt downloads a package again when it needs it",
                advice: "yes",
                ask: "delete them (apt-get clean)?",
                ..Default::default()
            },
        ) else {
            return sys::cancelled();
        };
        if v == "yes" {
            cmds.push(sys::sudo(APT_CLEAN_CMD));
        }
    }
    sys::print_answers();
    if cmds.is_empty() {
        return sys::cancelled();
    }
    println!();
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
        if !sys::run_shown(c) {
            eprintln!("{} command failed: {}", color::bold_red("error:"), c);
            std::process::exit(1);
        }
    }
    println!();
    println!(
        "{} {} unused package(s) left · apt cache {}",
        color::green("✓"),
        autoremove_candidates().len(),
        sys::format_size(apt_cache_bytes().unwrap_or(0))
    );
}

pub fn print_help() {
    let actions = color::bold_green("actions:");
    let update_opts = color::bold_green("update options:");
    let clean_opts = color::bold_green("clean options:");
    let common = color::bold_green("common options:");
    let examples = color::bold_green("examples:");
    util::print(format!(
        r#"
info : pending & security updates, reboot needed, unattended-upgrades, apt cleanup
usage: sq linux updates [show|review|update|upgrade|clean] [options]

{actions}
  show      (default) pending updates (security / other), package list age, kernel & reboot status,
            unattended-upgrades, unused packages, apt cache size
  review    flag pending security updates, stale lists, needed reboots, disabled unattended-upgrades,
            and the Debian release support status
  update    enable unattended-upgrades (installs it if missing) via {DROPIN_PATH}
  upgrade   sudo apt-get update, list what will change, then apt-get upgrade --with-new-pkgs
  clean     sudo apt-get autoremove --purge (old kernels too) and apt-get clean; prompts for each

{update_opts}
  --auto-reboot <yes|no>   reboot automatically when an update needs it   (default: current or no)
  --reboot-time <HH:MM>    when to reboot, server local time               (default: current or 04:00)

{clean_opts}
  --autoremove <yes|no>    remove unused packages                          (default: yes)
  --cache <yes|no>         delete downloaded .deb files                    (default: yes)

{common}
  -y, --yes          no prompts: use flag values or defaults and apply without confirmation
                     (upgrade -y also keeps your modified config files without asking)
  --dry-run          preview and stop (also runs on macOS)
  --no-sudo          show/review: never ask for the sudo password
  -h, --help         show this help message

{examples}
  sq linux updates
  sq linux updates review
  sq linux updates update --auto-reboot yes --reboot-time 04:00
  sq linux updates upgrade
  sq linux updates clean -y"#
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The most likely flavor (first reading).
    fn kernel_flavor(release: &str) -> String {
        kernel_flavors(release).into_iter().next().unwrap_or_default()
    }

    const SIM: &str = "NOTE: This is only a simulation!
Reading package lists...
The following packages have been kept back:
  linux-image-amd64 linux-headers-amd64
The following packages will be upgraded:
  libssl3 openssl tzdata
Inst libssl3 [3.0.11-1~deb12u1] (3.0.13-1~deb12u2 Debian-Security:12/stable-security [amd64])
Inst openssl [3.0.11-1~deb12u1] (3.0.13-1~deb12u2 Debian-Security:12/stable-security [amd64])
Inst tzdata [2024a-0+deb12u1] (2025b-0+deb12u1 Debian:12.11/stable [all])
Conf libssl3 (3.0.13-1~deb12u2 Debian-Security:12/stable-security [amd64])
";

    fn debian(v: &str) -> sys::OsRelease {
        sys::parse_os_release(&format!("ID=debian\nVERSION_ID=\"{}\"\nPRETTY_NAME=\"Debian {}\"\n", v, v))
    }

    #[test]
    fn test_parse_simulation() {
        let p = parse_simulation(SIM);
        assert_eq!(p.security, vec!["libssl3", "openssl"]);
        assert_eq!(p.other, vec!["tzdata"]);
        assert_eq!(p.kept_back, vec!["linux-image-amd64", "linux-headers-amd64"]);
        assert_eq!(p.total(), 3);
    }

    #[test]
    fn test_parse_autoremove_and_apt_config() {
        assert_eq!(
            parse_autoremove("Remv linux-image-6.1.0-9-amd64 [6.1.27-1]\nRemv libfoo1 [1.0]\n"),
            vec!["linux-image-6.1.0-9-amd64", "libfoo1"]
        );
        let c = parse_apt_config(
            "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"0\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n",
        );
        assert_eq!(c.get("APT::Periodic::Unattended-Upgrade").map(String::as_str), Some("1"), "last assignment wins");
    }

    #[test]
    fn test_version_cmp_and_newest_kernel() {
        assert_eq!(version_cmp("6.1.0-28-amd64", "6.1.0-9-amd64"), Ordering::Greater);
        assert_eq!(version_cmp("6.12.1", "6.2.10"), Ordering::Greater);
        assert_eq!(version_cmp("6.1.0", "6.1.0"), Ordering::Equal);
        let boot: Vec<String> = ["config-6.1.0-9-amd64", "vmlinuz-6.1.0-9-amd64", "vmlinuz-6.1.0-28-amd64", "initrd.img-6.1.0-28-amd64"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(newest_kernel(&boot, "6.1.0-9-amd64").as_deref(), Some("6.1.0-28-amd64"));
        assert_eq!(newest_kernel(&[], "6.1.0-9-amd64"), None);

        assert_eq!(kernel_flavor("6.1.0-28-amd64"), "amd64");
        assert_eq!(kernel_flavor("6.1.0-28-cloud-amd64"), "cloud-amd64");
        assert_eq!(kernel_flavor("5.15.0-91-generic"), "generic");
        assert_eq!(kernel_flavor("6.12.38+deb13-amd64"), "amd64");
        assert_eq!(kernel_flavor("6.6.31+rpt-rpi-v8"), "rpi-v8");
        assert_eq!(kernel_flavor("6.1.0-rpi7-rpi-v8"), "rpi-v8");
        assert_eq!(kernel_flavor("6.1.0-28-686-pae"), "686-pae");
        assert_eq!(kernel_flavor("6.13.0-rc1-amd64"), "amd64");
        assert_eq!(kernel_flavor("6.8.0-1012-aws"), "aws");
        assert_eq!(kernel_flavor("6.12.12+bpo-686-pae"), "686-pae", "no ABI after a + version");
        assert_eq!(kernel_flavor("6.12.38+deb13-686"), "686");
        let boot: Vec<String> = ["vmlinuz-6.1.0-28-686-pae", "vmlinuz-6.12.12+bpo-686-pae"].iter().map(|s| s.to_string()).collect();
        assert_eq!(newest_kernel(&boot, "6.1.0-28-686-pae").as_deref(), Some("6.12.12+bpo-686-pae"));
        // ambiguous testing/sid names (no ABI, no +) still match their flavor
        assert!(same_flavor("6.12.22-686-pae", "6.12.38+deb13-686-pae"));
        assert!(same_flavor("6.12.12-arm64-16k", "6.12.38+deb13-arm64-16k"));
        assert!(!same_flavor("6.12.12-arm64-16k", "6.12.38+deb13-arm64"));
        assert!(!same_flavor("6.1.0-28-amd64", "6.1.0-28-cloud-amd64"));
        // a Raspberry Pi kernel update (new ABI, and the later naming change) is the same flavor
        let boot: Vec<String> =
            ["vmlinuz-6.1.0-rpi7-rpi-v8", "vmlinuz-6.1.0-rpi8-rpi-v8", "vmlinuz-6.6.20+rpt-rpi-v8", "vmlinuz-6.6.20+rpt-rpi-2712"]
                .iter()
                .map(|s| s.to_string())
                .collect();
        assert_eq!(newest_kernel(&boot, "6.1.0-rpi7-rpi-v8").as_deref(), Some("6.6.20+rpt-rpi-v8"));
        // another flavor installed next to the running one is not "a newer kernel waiting for a reboot"
        let boot: Vec<String> = ["vmlinuz-6.1.0-28-amd64", "vmlinuz-6.1.0-28-cloud-amd64"].iter().map(|s| s.to_string()).collect();
        assert_eq!(newest_kernel(&boot, "6.1.0-28-amd64").as_deref(), Some("6.1.0-28-amd64"));
        let s = UpdatesState {
            running_kernel: "6.1.0-28-amd64".into(),
            newest_kernel: newest_kernel(&boot, "6.1.0-28-amd64"),
            ..Default::default()
        };
        assert!(!s.reboot_needed());
        // an older kernel left in /boot doesn't need a reboot either
        let s = UpdatesState { running_kernel: "6.1.0-28-amd64".into(), newest_kernel: Some("6.1.0-9-amd64".into()), ..Default::default() };
        assert!(!s.reboot_needed());
    }

    #[test]
    fn test_release_finding() {
        let day = |d: &str| sys::parse_date_days(d).unwrap();
        assert_eq!(release_finding(&debian("13"), day("2026-12-12")).level, sys::Level::Ok);
        let lts = release_finding(&debian("12"), day("2026-12-12"));
        assert_eq!(lts.level, sys::Level::Info);
        assert!(lts.message.contains("in LTS") && lts.message.contains("2028-06-30"));
        assert_eq!(release_finding(&debian("12"), day("2028-03-01")).level, sys::Level::Warn, "LTS ends within 180 days");
        let eol = release_finding(&debian("11"), day("2026-12-12"));
        assert_eq!(eol.level, sys::Level::Fail);
        assert!(eol.message.contains("end of life on 2026-08-31"));
        assert_eq!(release_finding(&sys::parse_os_release("ID=ubuntu\n"), 0).level, sys::Level::Info);
    }

    fn healthy() -> UpdatesState {
        UpdatesState {
            os: debian("13"),
            lists_age_days: Some(0),
            running_kernel: "6.12.38+deb13-amd64".into(),
            newest_kernel: Some("6.12.38+deb13-amd64".into()),
            uu_installed: true,
            apt_config: parse_apt_config("APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n"),
            timers_enabled: true,
            today: sys::parse_date_days("2026-12-12").unwrap(),
            ..Default::default()
        }
    }

    #[test]
    fn test_review_healthy_host() {
        let f = review(&healthy());
        assert!(sys::worst_level(&f) <= sys::Level::Info, "{:?}", f);
        assert!(f.iter().any(|x| x.message.starts_with("all packages up to date")));
        assert!(f.iter().any(|x| x.message.contains("automatic reboot after updates: off")));
    }

    #[test]
    fn test_review_problems() {
        let mut s = healthy();
        s.pending = parse_simulation(SIM);
        s.newest_kernel = Some("6.12.41+deb13-amd64".into());
        s.uu_installed = false;
        s.lists_age_days = Some(30);
        let f = review(&s);
        assert!(f.iter().any(|x| x.level == sys::Level::Fail && x.message.starts_with("2 security update(s) pending: libssl3, openssl")));
        assert!(f.iter().any(|x| x.level == sys::Level::Warn && x.message.contains("reboot required: running kernel 6.12.38")));
        assert!(f.iter().any(|x| x.level == sys::Level::Fail && x.message.contains("not installed")));
        assert!(f.iter().any(|x| x.message.contains("30 days old")));
        let fixes = sys::render_findings(&f).join("\n");
        assert!(fixes.contains("sq linux updates upgrade") && fixes.contains("sudo reboot") && fixes.contains("sq linux updates update"));
    }

    #[test]
    fn test_render_dropin() {
        let on = render_dropin(true, "04:00");
        assert!(on.contains("APT::Periodic::Unattended-Upgrade \"1\";"));
        assert!(on.contains("Unattended-Upgrade::Automatic-Reboot \"true\";\nUnattended-Upgrade::Automatic-Reboot-Time \"04:00\";"));
        let off = render_dropin(false, "");
        assert!(off.contains("Automatic-Reboot \"false\";") && !off.contains("Reboot-Time"));
        let s = UpdatesState { apt_config: parse_apt_config(&off.replace("//", "#")), ..healthy() };
        assert!(!s.auto_reboot());
    }
}

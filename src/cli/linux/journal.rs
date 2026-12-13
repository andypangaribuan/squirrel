/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! `sq linux journal` — show, review, update and clean systemd-journald disk usage.
//!
//! `update` never edits `/etc/systemd/journald.conf` (a Debian package conffile); it writes a drop-in
//! (`/etc/systemd/journald.conf.d/90-sq.conf`) that is idempotent and reverted by deleting the file.

use super::sys::{self, ActionArgs, Finding, Level, PromptSpec, ValueKind};
use crate::{color, util};
use std::collections::BTreeMap;
use std::path::Path;

pub const DROPIN_PATH: &str = "/etc/systemd/journald.conf.d/90-sq.conf";

const DEFAULT_MAX_USE: &str = "200M";
const DEFAULT_MAX_AGE: &str = "-";
const DEFAULT_VACUUM_SIZE: &str = "100M";
const DEFAULT_VACUUM_TIME: &str = "7d";

/// journald's built-in `SystemMaxUse` default: 10% of the filesystem, capped at 4G
const DEFAULT_CAP_BYTES: u64 = 4 * 1024 * 1024 * 1024;

const PERSISTENT_DIR: &str = "/var/log/journal";
const SHOWN_KEYS: &[&str] = &["Storage", "SystemMaxUse", "SystemKeepFree", "MaxRetentionSec"];

const MAIN_CONF_DIRS: &[&str] = &["/etc/systemd", "/run/systemd", "/usr/local/lib/systemd", "/usr/lib/systemd"];

// ---------------------------------------------------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    pub value: String,
    pub source: String,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct JournalConfig {
    pub settings: BTreeMap<String, Setting>,
    pub files: Vec<String>,
}

impl JournalConfig {
    pub fn get(&self, key: &str) -> Option<&Setting> {
        self.settings.get(key)
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DiskUsage {
    pub bytes: u64,
    pub source: &'static str,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct JournalState {
    pub config: JournalConfig,
    pub usage: Option<DiskUsage>,
    pub fs_size: Option<u64>,
    pub persistent_dir_exists: bool,
}

impl JournalState {
    /// journald's default SystemMaxUse for this host (10% of the filesystem, max 4G)
    pub fn default_max_use(&self) -> Option<u64> {
        self.fs_size.map(|fs| (fs / 10).min(DEFAULT_CAP_BYTES))
    }

    /// (configured value, effective mode): `auto` resolves to persistent when /var/log/journal exists
    pub fn storage(&self) -> (String, String) {
        let configured = self.config.get("Storage").map(|s| s.value.clone()).unwrap_or_else(|| "auto".to_string());
        let effective = match configured.as_str() {
            "auto" => {
                if self.persistent_dir_exists {
                    "persistent".to_string()
                } else {
                    "volatile".to_string()
                }
            }
            other => other.to_string(),
        };
        (configured, effective)
    }
}

/// Parse `systemd-analyze cat-config systemd/journald.conf` output (each file introduced by a `# /path` line).
/// Later files override earlier ones; an empty assignment (`Key=`) resets the key to its default.
pub fn parse_cat_config(text: &str) -> JournalConfig {
    let mut cfg = JournalConfig::default();
    let mut current_file = String::new();
    let mut section = String::new();

    for line in text.lines() {
        let t = line.trim();
        if let Some(path) = t.strip_prefix("# ")
            && path.starts_with('/')
            && !path.contains(char::is_whitespace)
        {
            current_file = path.to_string();
            cfg.files.push(current_file.clone());
            section.clear();
            continue;
        }
        if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
            continue;
        }
        if t.starts_with('[') && t.ends_with(']') {
            section = t[1..t.len() - 1].trim().to_string();
            continue;
        }
        if section != "Journal" {
            continue;
        }
        if let Some((key, value)) = t.split_once('=') {
            let (key, value) = (key.trim(), value.trim());
            if value.is_empty() {
                cfg.settings.remove(key);
            } else {
                cfg.settings.insert(key.to_string(), Setting { value: value.to_string(), source: current_file.clone() });
            }
        }
    }
    cfg
}

/// Fallback when `systemd-analyze` is missing: rebuild cat-config output from the systemd search path
/// (first main file found; drop-ins merged by filename with /etc > /run > /usr/local/lib > /usr/lib, sorted by name).
fn build_cat_config_fallback() -> String {
    let mut out = String::new();
    let mut push_file = |path: &str| {
        if let Ok(content) = std::fs::read_to_string(path) {
            out.push_str(&format!("# {}\n{}\n\n", path, content));
        }
    };

    if let Some(main) = MAIN_CONF_DIRS.iter().map(|d| format!("{}/journald.conf", d)).find(|p| Path::new(p).is_file()) {
        push_file(&main);
    }

    let mut dropins: BTreeMap<String, String> = BTreeMap::new();
    for dir in MAIN_CONF_DIRS.iter().rev() {
        let Ok(entries) = std::fs::read_dir(format!("{}/journald.conf.d", dir)) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.ends_with(".conf") {
                // Iterating lowest priority first, so higher-priority dirs overwrite same-named drop-ins
                dropins.insert(name, entry.path().to_string_lossy().to_string());
            }
        }
    }
    for path in dropins.values() {
        push_file(path);
    }
    out
}

pub fn load_config() -> JournalConfig {
    if sys::command_exists("systemd-analyze") {
        let (is_err, out) = util::exec("systemd-analyze cat-config systemd/journald.conf", false, false);
        if !is_err {
            return parse_cat_config(&out);
        }
    }
    parse_cat_config(&build_cat_config_fallback())
}

/// Extract the size from `journalctl --disk-usage`:
/// "Archived and active journals take up 1.8G in the file system." / "Journals take up 8.0M on disk."
pub fn parse_disk_usage(out: &str) -> Option<u64> {
    let idx = out.find("take up ")?;
    let token = out[idx + "take up ".len()..].split_whitespace().next()?;
    sys::parse_size(token)
}

/// Prefer `journalctl --disk-usage` as root (or via passwordless sudo); otherwise sum `du` of the journal
/// directories, which works unprivileged because only directory traversal is needed.
pub fn read_disk_usage() -> Option<DiskUsage> {
    if let Some(out) = sys::exec_root_noninteractive("journalctl --disk-usage")
        && let Some(bytes) = parse_disk_usage(&out)
    {
        return Some(DiskUsage { bytes, source: "journalctl --disk-usage" });
    }

    let dirs: Vec<&str> = [PERSISTENT_DIR, "/run/log/journal"].into_iter().filter(|d| Path::new(d).is_dir()).collect();
    if dirs.is_empty() {
        return None;
    }
    let (_, out) = util::exec(&format!("du -sk {} 2>/dev/null", dirs.join(" ")), false, false);
    let kib: u64 = out.lines().filter_map(|l| l.split_whitespace().next()?.parse::<u64>().ok()).sum();
    if kib == 0 { None } else { Some(DiskUsage { bytes: kib * 1024, source: "du /var/log/journal" }) }
}

#[allow(clippy::unnecessary_cast)]
fn fs_size(path: &str) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        let c_path = CString::new(path).ok()?;
        // SAFETY: statvfs is zero-initializable plain data, and c_path is a valid NUL-terminated string
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(c_path.as_ptr(), &mut st) } != 0 {
            return None;
        }
        Some(st.f_blocks as u64 * st.f_frsize as u64)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

pub fn load_state() -> JournalState {
    let persistent_dir_exists = Path::new(PERSISTENT_DIR).is_dir();
    let fs_path = if persistent_dir_exists { PERSISTENT_DIR } else { "/var/log" };
    JournalState { config: load_config(), usage: read_disk_usage(), fs_size: fs_size(fs_path), persistent_dir_exists }
}

fn require_journalctl() {
    if !sys::command_exists("journalctl") {
        eprintln!("{} journalctl not found: this host does not appear to use systemd-journald.", color::bold_red("error:"));
        std::process::exit(1);
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Rendering & review (pure)
// ---------------------------------------------------------------------------------------------------------------------

fn default_max_use_note(state: &JournalState) -> String {
    match (state.default_max_use(), state.fs_size) {
        (Some(def), Some(fs)) => format!("default {} (10% of {} filesystem, max 4G)", sys::format_size(def), sys::format_size(fs)),
        _ => "default 10% of filesystem, max 4G".to_string(),
    }
}

pub fn render_show(state: &JournalState) -> String {
    let label_w = 17;
    let row = |label: &str, value: String| format!("  {:<label_w$}{}", label, value, label_w = label_w);
    let mut lines = vec![format!("{} {}", color::bold_green("journal"), color::gray("systemd-journald"))];

    lines.push(row(
        "disk usage",
        match &state.usage {
            Some(u) => format!("{}   {}", color::cyan(&sys::format_size(u.bytes)), color::gray(&format!("({})", u.source))),
            None => color::gray("unknown"),
        },
    ));

    let (configured, effective) = state.storage();
    let storage = if configured == "auto" {
        let why = if state.persistent_dir_exists { "/var/log/journal exists" } else { "/var/log/journal missing" };
        format!("auto → {} {}", effective, color::gray(&format!("({})", why)))
    } else {
        configured
    };
    lines.push(row("storage", storage));

    for key in SHOWN_KEYS.iter().filter(|k| **k != "Storage") {
        let value = match state.config.get(key) {
            Some(s) => format!("{}   {}", color::cyan(&s.value), color::gray(&format!("({})", s.source))),
            None if *key == "SystemMaxUse" => {
                format!("{} {}", color::yellow("not set"), color::gray(&format!("→ {}", default_max_use_note(state))))
            }
            None => color::gray("not set"),
        };
        lines.push(row(key, value));
    }

    if state.config.files.is_empty() {
        lines.push(row("config files", color::gray("none found")));
    } else {
        for (i, f) in state.config.files.iter().enumerate() {
            lines.push(row(if i == 0 { "config files" } else { "" }, color::gray(f)));
        }
    }

    lines.join("\n")
}

fn summary_line(state: &JournalState) -> String {
    let usage = state.usage.as_ref().map(|u| sys::format_size(u.bytes)).unwrap_or_else(|| "unknown".to_string());
    let limit = match state.config.get("SystemMaxUse") {
        Some(s) => format!("SystemMaxUse={}", s.value),
        None => format!("SystemMaxUse not set → {}", default_max_use_note(state)),
    };
    format!("{}  usage {} · {}", color::bold_green("journal"), color::cyan(&usage), limit)
}

pub fn review(state: &JournalState) -> Vec<Finding> {
    let mut findings = Vec::new();
    let usage = state.usage.as_ref().map(|u| u.bytes);
    let recommended = sys::parse_size(DEFAULT_MAX_USE).unwrap_or(u64::MAX);

    match state.config.get("SystemMaxUse") {
        Some(setting) => match sys::parse_size(&setting.value) {
            Some(limit) => {
                findings.push(Finding::new(Level::Ok, format!("SystemMaxUse={} ({})", setting.value, setting.source)));
                match usage {
                    Some(u) if u > limit => findings.push(
                        Finding::new(
                            Level::Warn,
                            format!(
                                "disk usage {} is above the {} limit (journald trims archived files on restart/rotation)",
                                sys::format_size(u),
                                setting.value
                            ),
                        )
                        .with_fix("sq linux journal clean"),
                    ),
                    Some(u) => findings
                        .push(Finding::new(Level::Ok, format!("disk usage {} is within the {} limit", sys::format_size(u), setting.value))),
                    None => {}
                }
            }
            None => findings.push(
                Finding::new(Level::Warn, format!("SystemMaxUse={} could not be parsed ({})", setting.value, setting.source))
                    .with_fix("sq linux journal update"),
            ),
        },
        None => {
            let grow = state.default_max_use().map(sys::format_size).unwrap_or_else(|| "10% of the filesystem (max 4G)".to_string());
            findings.push(
                Finding::new(Level::Fail, format!("SystemMaxUse not set → journal may grow up to {}", grow))
                    .with_fix("sq linux journal update"),
            );
            match usage {
                Some(u) if u > recommended => findings.push(
                    Finding::new(Level::Warn, format!("disk usage {} is above the recommended {}", sys::format_size(u), DEFAULT_MAX_USE))
                        .with_fix("sq linux journal clean"),
                ),
                Some(u) => findings.push(Finding::new(Level::Ok, format!("disk usage {}", sys::format_size(u)))),
                None => {}
            }
        }
    }

    if usage.is_none() {
        findings.push(Finding::new(Level::Info, "disk usage unknown (journalctl and du gave no result)"));
    }

    match state.config.get("MaxRetentionSec") {
        Some(s) => findings.push(Finding::new(Level::Ok, format!("MaxRetentionSec={} ({})", s.value, s.source))),
        None => findings.push(Finding::new(Level::Info, "MaxRetentionSec not set (optional: only the size limit applies)")),
    }

    if state.storage().1 == "volatile" {
        findings.push(Finding::new(
            Level::Info,
            "storage is volatile (RAM): logs are lost on reboot and RuntimeMaxUse applies instead of SystemMaxUse",
        ));
    }

    findings
}

pub fn render_dropin(max_use: &str, max_age: &str) -> String {
    let mut out =
        String::from("# managed by sq: `sq linux journal update` rewrites this file, delete it to revert to defaults\n[Journal]\n");
    out.push_str(&format!("SystemMaxUse={}\n", max_use));
    if max_age != "-" {
        out.push_str(&format!("MaxRetentionSec={}\n", max_age));
    }
    out
}

pub fn clean_commands(size: &str, time: &str) -> Vec<String> {
    let mut cmds = vec![sys::sudo("journalctl --rotate")];
    if size != "-" {
        cmds.push(sys::sudo(&format!("journalctl --vacuum-size={}", size)));
    }
    if time != "-" {
        cmds.push(sys::sudo(&format!("journalctl --vacuum-time={}", time)));
    }
    cmds
}

/// Review entry used by `sq linux review` (all topics).
pub fn collect_review() -> Vec<Finding> {
    if !sys::command_exists("journalctl") {
        return vec![sys::info("journalctl not found: this host does not use systemd-journald (skipped)")];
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
        Some("clean") => run_clean(&args[1..]),
        Some(other) => sys::unknown_action(CMD, other),
    }
}

const CMD: &str = "sq linux journal";

fn parse_or_exit(args: &[String], value_flags: &[&str]) -> ActionArgs {
    sys::parse_or_exit(CMD, args, value_flags, &["--no-sudo"])
}

fn run_show(args: &[String]) {
    let opts = parse_or_exit(args, &[]);
    if opts.help {
        print_help();
        return;
    }
    sys::require_linux(false);
    require_journalctl();
    sys::prepare_root_reads(opts.has("--no-sudo"));
    util::print(render_show(&load_state()));
}

fn run_review(args: &[String]) {
    let opts = parse_or_exit(args, &[]);
    if opts.help {
        print_help();
        return;
    }
    sys::require_linux(false);
    sys::prepare_root_reads(opts.has("--no-sudo"));
    sys::print_review("journal", &collect_review());
}

fn run_update(args: &[String]) {
    let opts = parse_or_exit(args, &["--max-use", "--max-age"]);
    if opts.help {
        print_help();
        return;
    }
    let real = sys::require_linux(opts.dry_run);
    let state = if real {
        require_journalctl();
        load_state()
    } else {
        JournalState::default()
    };

    println!("{}", summary_line(&state));

    let current = |key: &str, fallback: &str| state.config.get(key).map(|s| s.value.clone()).unwrap_or_else(|| fallback.to_string());
    let now = |key: &str, unset: &str| state.config.get(key).map(|s| s.value.clone()).unwrap_or_else(|| unset.to_string());
    sys::begin_questions(&opts, &["--max-use", "--max-age"]);
    let Some(max_use) = sys::resolve_value(
        &opts,
        &PromptSpec {
            flag: "--max-use",
            label: "SystemMaxUse",
            about: "the most disk space the journal may use; the oldest entries are deleted to stay below it",
            hint: "200M, 500M, 1G   (units: K M G T)",
            default: current("SystemMaxUse", DEFAULT_MAX_USE),
            kind: ValueKind::Size,
            optional: false,
            now: now("SystemMaxUse", "default (10% of the filesystem, at most 4G)"),
            why: "the default can take GBs on a small VPS disk, and a full disk stops databases and Docker",
            breaks: "less history: on a busy server 200M may only cover a few days",
            advice: "200M-500M on a small VPS; 1G or more when you need weeks of logs",
            ask: "journal size limit?",
        },
    ) else {
        println!("{}", color::gray("cancelled: nothing changed"));
        return;
    };
    let Some(max_age) = sys::resolve_value(
        &opts,
        &PromptSpec {
            flag: "--max-age",
            label: "MaxRetentionSec",
            about: "also delete entries older than this, whatever the size",
            hint: "7d, 2w, 1month   ('-' = no age limit)",
            default: current("MaxRetentionSec", DEFAULT_MAX_AGE),
            kind: ValueKind::Time,
            optional: true,
            now: now("MaxRetentionSec", "none"),
            why: "only for a policy that limits how long logs are kept (privacy)",
            breaks: "older logs are gone even when there is space for them",
            advice: "- (no age limit), unless a policy requires one",
            ask: "maximum age?",
        },
    ) else {
        println!("{}", color::gray("cancelled: nothing changed"));
        return;
    };

    sys::print_answers();
    let content = render_dropin(&max_use, &max_age);
    if real && std::fs::read_to_string(DROPIN_PATH).is_ok_and(|c| c == content) && is_applied(&state.config, &max_use, &max_age) {
        println!();
        println!("{} already up to date ({})", color::green("✓"), DROPIN_PATH);
        return;
    }

    println!();
    println!("will write {}:", color::cyan(DROPIN_PATH));
    println!("{}", color::gray(&sys::indent(content.trim_end())));
    println!("then: {}", color::yellow(&sys::sudo("systemctl restart systemd-journald")));

    if opts.dry_run {
        println!("{}", color::gray("dry run: nothing changed"));
        return;
    }
    if !opts.yes && !sys::confirm("write this file and restart journald now?") {
        println!("{}", color::gray("cancelled: nothing changed"));
        return;
    }
    if !sys::sudo_validate() {
        std::process::exit(1);
    }
    if let Err(e) = sys::write_root_file(DROPIN_PATH, &content) {
        eprintln!("{} {}", color::bold_red("error:"), e);
        std::process::exit(1);
    }
    println!("{} wrote {}", color::green("✓"), DROPIN_PATH);

    let (restart_err, _) = util::exec(&sys::sudo("systemctl restart systemd-journald"), false, true);
    if restart_err {
        eprintln!("{} failed to restart systemd-journald; the drop-in is written but not active yet.", color::bold_red("error:"));
        std::process::exit(1);
    }
    println!("{} restarted systemd-journald", color::green("✓"));

    let after = load_state();
    for warning in override_warnings(&after.config, &max_use, &max_age) {
        println!("{} {}", color::yellow("⚠"), warning);
    }
    println!();
    util::print(render_show(&after));

    if let (Some(u), Some(limit)) = (after.usage.as_ref(), sys::parse_size(&max_use))
        && u.bytes > limit
    {
        println!();
        println!(
            "{} usage is still above {}: run {} to shrink it now",
            color::yellow("⚠"),
            max_use,
            color::yellow("sq linux journal clean")
        );
    }
}

/// True when the effective config already comes from our drop-in with the requested values.
fn is_applied(cfg: &JournalConfig, max_use: &str, max_age: &str) -> bool {
    override_warnings(cfg, max_use, max_age).is_empty()
}

/// Effective values that differ from what the drop-in requests (e.g. a later-sorting drop-in overrides ours).
pub fn override_warnings(cfg: &JournalConfig, max_use: &str, max_age: &str) -> Vec<String> {
    let mut warnings = Vec::new();
    match cfg.get("SystemMaxUse") {
        Some(s) if s.value == max_use && s.source == DROPIN_PATH => {}
        Some(s) => warnings.push(format!("SystemMaxUse is {} from {} (overrides {})", s.value, s.source, DROPIN_PATH)),
        None => warnings.push(format!("SystemMaxUse is not active (expected {} from {})", max_use, DROPIN_PATH)),
    }
    match (cfg.get("MaxRetentionSec"), max_age) {
        (None, "-") => {}
        (Some(s), "-") => warnings.push(format!("MaxRetentionSec={} is still set by {}", s.value, s.source)),
        (Some(s), want) if s.value == want && s.source == DROPIN_PATH => {}
        (Some(s), _) => warnings.push(format!("MaxRetentionSec is {} from {} (overrides {})", s.value, s.source, DROPIN_PATH)),
        (None, want) => warnings.push(format!("MaxRetentionSec is not active (expected {} from {})", want, DROPIN_PATH)),
    }
    warnings
}

fn run_clean(args: &[String]) {
    let opts = parse_or_exit(args, &["--size", "--time"]);
    if opts.help {
        print_help();
        return;
    }
    let real = sys::require_linux(opts.dry_run);
    let before = if real {
        require_journalctl();
        read_disk_usage()
    } else {
        None
    };

    let usage_label = before.as_ref().map(|u| sys::format_size(u.bytes)).unwrap_or_else(|| "unknown".to_string());
    println!("{}  usage {}", color::bold_green("journal"), color::cyan(&usage_label));

    sys::begin_questions(&opts, &["--size", "--time"]);
    let size_about = format!("delete the oldest archived journal files until they take at most this much (now {})", usage_label);
    let Some(size) = sys::resolve_value(
        &opts,
        &PromptSpec {
            flag: "--size",
            label: "vacuum size",
            about: &size_about,
            hint: "100M, 200M, 1G   ('-' = no size limit)",
            default: DEFAULT_VACUUM_SIZE.to_string(),
            kind: ValueKind::Size,
            optional: true,
            why: "frees disk space right away",
            breaks: "those old entries are gone (the journal currently being written is kept)",
            advice: "100M; '-' to only clean by age",
            ask: "shrink archived journals to?",
            ..Default::default()
        },
    ) else {
        println!("{}", color::gray("cancelled: nothing changed"));
        return;
    };
    let Some(time) = sys::resolve_value(
        &opts,
        &PromptSpec {
            flag: "--time",
            label: "vacuum time",
            about: "also delete archived journal files older than this",
            hint: "7d, 2w, 1month   ('-' = no age limit)",
            default: DEFAULT_VACUUM_TIME.to_string(),
            kind: ValueKind::Time,
            optional: true,
            why: "old entries are rarely read",
            breaks: "logs older than that are gone",
            advice: "7d; '-' to only clean by size",
            ask: "delete archived entries older than?",
            ..Default::default()
        },
    ) else {
        println!("{}", color::gray("cancelled: nothing changed"));
        return;
    };

    sys::print_answers();
    let cmds = clean_commands(&size, &time);
    println!();
    println!("will run:");
    for c in &cmds {
        println!("  {}", color::yellow(c));
    }

    if opts.dry_run {
        println!("{}", color::gray("dry run: nothing changed"));
        return;
    }
    if !opts.yes && !sys::confirm("run these commands now?") {
        println!("{}", color::gray("cancelled: nothing changed"));
        return;
    }
    if !sys::sudo_validate() {
        std::process::exit(1);
    }

    for c in &cmds {
        println!("{}", color::gray(&format!("$ {}", c)));
        let (is_err, _) = util::exec(c, false, true);
        if is_err {
            eprintln!("{} command failed: {}", color::bold_red("error:"), c);
            std::process::exit(1);
        }
    }

    let after = read_disk_usage();
    println!();
    match (before, after) {
        (Some(b), Some(a)) => println!(
            "{} usage {} → {} (freed {})",
            color::green("✓"),
            sys::format_size(b.bytes),
            color::cyan(&sys::format_size(a.bytes)),
            sys::format_size(b.bytes.saturating_sub(a.bytes))
        ),
        (_, Some(a)) => println!("{} usage now {}", color::green("✓"), color::cyan(&sys::format_size(a.bytes))),
        _ => println!("{} done", color::green("✓")),
    }
}

pub fn print_help() {
    let actions = color::bold_green("actions:");
    let update_opts = color::bold_green("update options:");
    let clean_opts = color::bold_green("clean options:");
    let common = color::bold_green("common options:");
    let examples = color::bold_green("examples:");
    util::print(format!(
        r#"
info : show, review, update & clean systemd-journald disk usage
usage: sq linux journal [show|review|update|clean] [options]

{actions}
  show      (default) disk usage, storage mode & effective journald settings with their source files
  review    check SystemMaxUse & disk usage against recommended values and print the fix
  update    write SystemMaxUse (+ optional MaxRetentionSec) to {DROPIN_PATH}
            and restart systemd-journald; prompts for each value with a hint
  clean     sudo journalctl --rotate, --vacuum-size=<size>, --vacuum-time=<time>; prompts for each value

{update_opts}
  --max-use <size>   SystemMaxUse, e.g. 200M, 500M, 1G                   (default: current value or 200M)
  --max-age <time>   MaxRetentionSec, e.g. 7d, 2w, 1month; '-' = unset    (default: current value or '-')

{clean_opts}
  --size <size>      vacuum archived journals down to this size; '-' = skip (default: 100M)
  --time <time>      remove archived entries older than this; '-' = skip   (default: 7d)

{common}
  -y, --yes          no prompts: use flag values or defaults and apply without confirmation
  --dry-run          preview what would change and stop (also runs on macOS)
  --no-sudo          show/review: never ask for the sudo password (falls back to du for disk usage)
  -h, --help         show this help message

{examples}
  sq linux journal
  sq linux journal review
  sq linux journal update
  sq linux journal update --max-use 200M --max-age 7d -y
  sq linux journal clean --size 100M --time 7d"#
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAT_CONFIG: &str = "# /etc/systemd/journald.conf
#  This file is part of systemd.
#
# See journald.conf(5) for details.

[Journal]
#Storage=auto
#SystemMaxUse=
SystemKeepFree=1G
MaxRetentionSec=1month

# /etc/systemd/journald.conf.d/10-vendor.conf
[Journal]
SystemMaxUse=1G

# /etc/systemd/journald.conf.d/90-sq.conf
# managed by sq
[Journal]
SystemMaxUse=200M
MaxRetentionSec=
";

    fn state_with(cat: &str, usage: Option<u64>) -> JournalState {
        JournalState {
            config: parse_cat_config(cat),
            usage: usage.map(|bytes| DiskUsage { bytes, source: "journalctl --disk-usage" }),
            fs_size: Some(100 * 1024 * 1024 * 1024),
            persistent_dir_exists: true,
        }
    }

    #[test]
    fn test_parse_cat_config_overrides_resets_and_sources() {
        let cfg = parse_cat_config(CAT_CONFIG);
        assert_eq!(cfg.files, vec!["/etc/systemd/journald.conf", "/etc/systemd/journald.conf.d/10-vendor.conf", DROPIN_PATH]);
        let max_use = cfg.get("SystemMaxUse").unwrap();
        assert_eq!((max_use.value.as_str(), max_use.source.as_str()), ("200M", DROPIN_PATH));
        assert_eq!(cfg.get("SystemKeepFree").unwrap().source, "/etc/systemd/journald.conf");
        assert!(cfg.get("MaxRetentionSec").is_none(), "empty assignment resets to default");
        assert!(cfg.get("Storage").is_none(), "commented-out keys are ignored");
    }

    #[test]
    fn test_parse_cat_config_ignores_other_sections() {
        let cfg = parse_cat_config("# /etc/systemd/journald.conf\n[Other]\nSystemMaxUse=5G\n[Journal]\nStorage=volatile\n");
        assert!(cfg.get("SystemMaxUse").is_none());
        assert_eq!(cfg.get("Storage").unwrap().value, "volatile");
    }

    #[test]
    fn test_parse_disk_usage() {
        assert_eq!(parse_disk_usage("Archived and active journals take up 1.8G in the file system."), Some(1_932_735_283));
        assert_eq!(parse_disk_usage("Journals take up 8.0M on disk."), Some(8 * 1024 * 1024));
        assert_eq!(parse_disk_usage("No journal files were found."), None);
    }

    #[test]
    fn test_review_unset_limit_and_large_usage() {
        let state = state_with("# /etc/systemd/journald.conf\n[Journal]\n", Some(2 * 1024 * 1024 * 1024));
        let findings = review(&state);
        assert_eq!(findings[0].level, Level::Fail);
        assert!(findings[0].message.contains("may grow up to 4.0G"), "{}", findings[0].message);
        assert_eq!(findings[1].level, Level::Warn);
        assert!(findings[1].message.contains("2.0G") && findings[1].message.contains("recommended 200M"));
        assert_eq!(sys::worst_level(&findings), Level::Fail);
        let rendered = sys::render_findings(&findings).join("\n");
        assert!(rendered.contains("sq linux journal update && sq linux journal clean"), "{}", rendered);
    }

    #[test]
    fn test_review_limit_set_and_within() {
        let state = state_with(CAT_CONFIG, Some(50 * 1024 * 1024));
        let findings = review(&state);
        assert_eq!(sys::worst_level(&findings), Level::Info);
        assert!(findings.iter().any(|f| f.level == Level::Ok && f.message.contains("within the 200M limit")));
        assert!(findings.iter().all(|f| f.fix.is_none()));
    }

    #[test]
    fn test_review_limit_set_but_usage_above() {
        let state = state_with(CAT_CONFIG, Some(300 * 1024 * 1024));
        let findings = review(&state);
        let warn = findings.iter().find(|f| f.level == Level::Warn).unwrap();
        assert!(warn.message.contains("above the 200M limit"));
        assert_eq!(warn.fix.as_deref(), Some("sq linux journal clean"));
    }

    #[test]
    fn test_review_volatile_storage_and_unknown_usage() {
        let mut state = state_with("# /etc/systemd/journald.conf\n[Journal]\nSystemMaxUse=200M\n", None);
        state.persistent_dir_exists = false;
        let findings = review(&state);
        assert!(findings.iter().any(|f| f.message.contains("volatile")));
        assert!(findings.iter().any(|f| f.message.contains("disk usage unknown")));
    }

    #[test]
    fn test_default_max_use_is_ten_percent_capped_at_4g() {
        let mut state = JournalState { fs_size: Some(10 * 1024 * 1024 * 1024), ..Default::default() };
        assert_eq!(state.default_max_use(), Some(1024 * 1024 * 1024));
        state.fs_size = Some(500 * 1024 * 1024 * 1024);
        assert_eq!(state.default_max_use(), Some(DEFAULT_CAP_BYTES));
    }

    #[test]
    fn test_render_dropin() {
        let with_age = render_dropin("200M", "7d");
        assert!(with_age.starts_with("# managed by sq"));
        assert!(with_age.contains("[Journal]\nSystemMaxUse=200M\nMaxRetentionSec=7d\n"));
        let without_age = render_dropin("500M", "-");
        assert!(without_age.contains("SystemMaxUse=500M\n"));
        assert!(!without_age.contains("MaxRetentionSec"));
    }

    #[test]
    fn test_override_warnings() {
        let cfg = parse_cat_config(CAT_CONFIG);
        assert!(override_warnings(&cfg, "200M", "-").is_empty());
        assert!(override_warnings(&cfg, "300M", "-")[0].contains("SystemMaxUse is 200M"));
        assert!(override_warnings(&cfg, "200M", "7d")[0].contains("MaxRetentionSec is not active"));

        let overridden =
            parse_cat_config(&format!("{}\n# /etc/systemd/journald.conf.d/99-other.conf\n[Journal]\nSystemMaxUse=2G\n", CAT_CONFIG));
        let w = override_warnings(&overridden, "200M", "-");
        assert!(w[0].contains("99-other.conf") && w[0].contains("overrides"), "{:?}", w);
    }

    #[test]
    fn test_clean_commands_skip_dash() {
        let all = clean_commands("100M", "7d");
        assert_eq!(all.len(), 3);
        assert!(all[0].ends_with("journalctl --rotate"));
        assert!(all[1].ends_with("journalctl --vacuum-size=100M"));
        assert!(all[2].ends_with("journalctl --vacuum-time=7d"));
        assert_eq!(clean_commands("-", "-").len(), 1);
        assert!(clean_commands("-", "2w")[1].ends_with("--vacuum-time=2w"));
    }

    #[test]
    fn test_render_show_lists_sources_and_default_note() {
        let state = state_with("# /etc/systemd/journald.conf\n[Journal]\nMaxRetentionSec=7d\n", Some(1024 * 1024));
        let out = render_show(&state);
        assert!(out.contains("1.0M"));
        assert!(out.contains("auto → persistent"));
        assert!(out.contains("not set") && out.contains("default 4.0G (10% of 100.0G filesystem, max 4G)"));
        assert!(out.contains("7d") && out.contains("/etc/systemd/journald.conf"));
    }
}

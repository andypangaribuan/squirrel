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

const YES_NO: &[&str] = &["yes", "no"];
const MIB: u64 = 1024 * 1024;

const PERSISTENT_DIR: &str = "/var/log/journal";
const RUNTIME_DIR: &str = "/run/log/journal";
/// What to do about a value a later file sets: sq's drop-in can't have the last word there.
const OVERRIDE_HINT: &str = "change or remove the line there, then: sudo systemctl restart systemd-journald";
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
    /// Lines journald skips because it can't read the value: (key, value, file). What an earlier file set stays.
    pub ignored: Vec<(String, String, String)>,
    /// The settings as they would be without sq's drop-in.
    pub outside: BTreeMap<String, Setting>,
    /// What sq's drop-in asks for (the values journald accepts).
    pub own: BTreeMap<String, String>,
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
    /// What the journal in RAM (`/run/log/journal`) holds: all of it while storage is volatile.
    pub runtime_usage: Option<u64>,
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

/// A size the way journald reads it: a number (`1.5` is fine) and one of `B K M G T P E` in capitals, or plain bytes.
/// `500MB`, `200m` and `1G 500M` are not sizes to journald.
pub fn journald_size(value: &str) -> Option<u64> {
    let v = value.trim();
    let split = v.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(v.len());
    let (num, unit) = (&v[..split], v[split..].trim_start());
    let power = match unit {
        "" | "B" => 0,
        "K" => 1,
        "M" => 2,
        "G" => 3,
        "T" => 4,
        "P" => 5,
        "E" => 6,
        _ => return None,
    };
    let n: f64 = num.parse().ok().filter(|_| num.starts_with(|c: char| c.is_ascii_digit()))?;
    Some((n * 1024f64.powi(power)) as u64)
}

/// `MaxRetentionSec` values that switch the age limit off.
fn retention_off(value: &str) -> bool {
    value == "infinity" || sys::parse_timespan(value) == Some(0)
}

/// Whether journald takes `value` for `key`. A value it can't read is skipped with a warning in its own log, and
/// the value from an earlier file (or the built-in default) stays in force: that goes for an empty `Key=` too.
fn accepted(key: &str, value: &str) -> bool {
    match key {
        "SystemMaxUse" | "SystemKeepFree" | "SystemMaxFileSize" | "RuntimeMaxUse" | "RuntimeKeepFree" | "RuntimeMaxFileSize" => {
            journald_size(value).is_some()
        }
        "MaxRetentionSec" | "MaxFileSec" => value == "infinity" || sys::parse_timespan(value).is_some(),
        "Storage" => matches!(value, "volatile" | "persistent" | "auto" | "none"),
        _ => !value.is_empty(),
    }
}

/// `bytes` as a size both journald and `--max-use` take: `1G`, `1536M`, `100K`.
fn size_arg(bytes: u64) -> String {
    let gib = 1024 * MIB;
    if bytes >= gib && bytes.is_multiple_of(gib) {
        format!("{}G", bytes / gib)
    } else if bytes >= MIB && bytes.is_multiple_of(MIB) {
        format!("{}M", bytes / MIB)
    } else {
        format!("{}K", bytes.div_ceil(1024).max(1))
    }
}

/// Seconds as a timespan `--max-age` takes: `7d`, `36h`, `90s`.
fn time_arg(secs: u64) -> String {
    if secs.is_multiple_of(86_400) {
        format!("{}d", secs / 86_400)
    } else if secs.is_multiple_of(3_600) {
        format!("{}h", secs / 3_600)
    } else {
        format!("{}s", secs)
    }
}

/// Parse `systemd-analyze cat-config systemd/journald.conf` output (each file introduced by a `# /path` line).
/// Later files override earlier ones; a value journald can't read (`Key=` included) changes nothing.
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
            if !accepted(key, value) {
                cfg.ignored.push((key.to_string(), value.to_string(), current_file.clone()));
                continue;
            }
            let setting = Setting { value: value.to_string(), source: current_file.clone() };
            if current_file == DROPIN_PATH {
                cfg.own.insert(key.to_string(), value.to_string());
            } else {
                cfg.outside.insert(key.to_string(), setting.clone());
            }
            cfg.settings.insert(key.to_string(), setting);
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

    let dirs: Vec<&str> = [PERSISTENT_DIR, RUNTIME_DIR].into_iter().filter(|d| Path::new(d).is_dir()).collect();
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

/// The size of the journal kept in RAM.
fn read_runtime_usage() -> Option<u64> {
    if !Path::new(RUNTIME_DIR).is_dir() {
        return None;
    }
    // the directory of the machine is closed to other users (root and the systemd-journal group only)
    let cmd = format!("du -sk {}", RUNTIME_DIR);
    let out = sys::exec_root_noninteractive(&cmd).unwrap_or_else(|| util::exec(&format!("{} 2>/dev/null", cmd), false, false).1);
    let kib = out.split_whitespace().next()?.parse::<u64>().ok()?;
    // a few KiB is the empty directory seen from outside: not known
    (kib > 16).then_some(kib * 1024)
}

pub fn load_state() -> JournalState {
    let persistent_dir_exists = Path::new(PERSISTENT_DIR).is_dir();
    let fs_path = if persistent_dir_exists { PERSISTENT_DIR } else { "/var/log" };
    JournalState {
        config: load_config(),
        usage: read_disk_usage(),
        runtime_usage: read_runtime_usage(),
        fs_size: fs_size(fs_path),
        persistent_dir_exists,
    }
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
    let lost = match effective.as_str() {
        "volatile" => color::yellow("  in RAM: empty after every reboot"),
        "none" => color::yellow("  no logs are kept"),
        _ => String::new(),
    };
    lines.push(row("storage", format!("{}{}", storage, lost)));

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

    for (i, (key, value, source)) in state.config.ignored.iter().filter(|(k, _, _)| SHOWN_KEYS.contains(&k.as_str())).enumerate() {
        let line = format!("{}={}", key, value);
        lines.push(row(
            if i == 0 { "skipped" } else { "" },
            format!("{}   {}", color::yellow(&line), color::gray(&format!("({}: not a value journald accepts)", source))),
        ));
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

/// How far above its limit the journal may be without anything being wrong: journald only deletes old files when it
/// rotates, and the files being written (up to an eighth of the limit each) are never deleted.
fn slack(limit: u64) -> u64 {
    (limit / 4).max(16 * MIB)
}

/// The accepted value of `key` that is in force although `source` holds a line journald skips: one from the same
/// file or from a file read after it. `None`: nothing took the skipped line's place, what was set before it stays.
fn superseding<'a>(cfg: &'a JournalConfig, key: &str, source: &str) -> Option<&'a Setting> {
    let setting = cfg.get(key)?;
    let pos = |file: &str| cfg.files.iter().position(|f| f == file);
    (pos(&setting.source)? >= pos(source)?).then_some(setting)
}

/// What sq's drop-in asks for and a file read after it replaces: that file has the last word, and an update of the
/// drop-in changes nothing there.
fn overridden_findings(cfg: &JournalConfig) -> Vec<Finding> {
    let mut out = Vec::new();
    for (key, want) in &cfg.own {
        let Some(setting) = cfg.get(key) else { continue };
        if setting.source == DROPIN_PATH || &setting.value == want {
            continue;
        }
        out.push(
            Finding::new(
                Level::Warn,
                format!(
                    "{} is {} from {}, which is read after sq's drop-in and has the last word (sq's says {})",
                    key, setting.value, setting.source, want
                ),
            )
            .with_details(vec![color::gray(OVERRIDE_HINT)]),
        );
    }
    out
}

/// A line journald skips: what was meant, when that is clear. Once a later file sets the key (sq's drop-in after an
/// update), the line is only noise in journald's log.
fn ignored_finding(key: &str, value: &str, source: &str, in_force: Option<&Setting>) -> Finding {
    let meant = match key {
        "SystemMaxUse" => sys::parse_size(value).map(|b| format!(": write it as {}", size_arg(b))),
        _ => None,
    };
    let shown = if value.is_empty() { format!("{}= (empty)", key) } else { format!("{}={}", key, value) };
    if let Some(setting) = in_force {
        return Finding::new(
            Level::Info,
            format!(
                "{} in {} is not a value journald accepts, so it skips the line: {}={} from {} is in force",
                shown, source, key, setting.value, setting.source
            ),
        );
    }
    let f = Finding::new(
        Level::Warn,
        format!(
            "{} in {} is not a value journald accepts: it skips the line and keeps what was set before{}",
            shown,
            source,
            meant.unwrap_or_default()
        ),
    );
    if matches!(key, "SystemMaxUse" | "MaxRetentionSec") { f.with_fix("sq linux journal update") } else { f }
}

pub fn review(state: &JournalState) -> Vec<Finding> {
    let mut findings = Vec::new();
    let usage = state.usage.as_ref().map(|u| u.bytes);
    let recommended = sys::parse_size(DEFAULT_MAX_USE).unwrap_or(u64::MAX);
    findings.extend(
        state
            .config
            .ignored
            .iter()
            .filter(|(k, _, _)| SHOWN_KEYS.contains(&k.as_str()))
            .map(|(k, v, src)| ignored_finding(k, v, src, superseding(&state.config, k, src))),
    );

    let overridden = overridden_findings(&state.config);

    // not on disk: there is nothing for SystemMaxUse to limit
    let storage = state.storage().1;
    if storage != "persistent" {
        // what is in RAM, not `usage`: that counts files an earlier persistent journal left on the disk too
        let held = state.runtime_usage.map(|u| format!(" (it holds {} now)", sys::format_size(u))).unwrap_or_default();
        findings.push(if storage == "none" {
            Finding::new(Level::Info, "Storage=none: journald keeps no logs at all (logins and OOM kills leave no trace to read)")
        } else {
            Finding::new(
                Level::Info,
                format!(
                    "storage is volatile: the journal is kept in RAM{} and starts empty after every reboot; SystemMaxUse does not \
                     apply (RuntimeMaxUse does). To keep logs on disk: sq linux journal update",
                    held
                ),
            )
        });
        // a later file that switched the disk off again is the thing to change, not sq's drop-in
        findings.extend(overridden.into_iter().filter(|f| f.message.starts_with("Storage ")));
        return findings;
    }

    match state.config.get("SystemMaxUse") {
        Some(setting) => match journald_size(&setting.value) {
            Some(limit) => {
                findings.push(Finding::new(Level::Ok, format!("SystemMaxUse={} ({})", setting.value, setting.source)));
                match usage {
                    Some(u) if u > limit && u <= limit + slack(limit) => findings.push(Finding::new(
                        Level::Ok,
                        format!(
                            "disk usage {} is at the {} limit (journald deletes the oldest entries to stay there)",
                            sys::format_size(u),
                            setting.value
                        ),
                    )),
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

    match state.config.get("MaxRetentionSec").filter(|s| !retention_off(&s.value)) {
        Some(s) => findings.push(Finding::new(Level::Ok, format!("MaxRetentionSec={} ({})", s.value, s.source))),
        None => findings.push(Finding::new(Level::Info, "MaxRetentionSec not set (optional: only the size limit applies)")),
    }
    findings.extend(overridden);

    findings
}

/// What `update` writes. `persistent`: keep the journal on disk. `reset_age`: another file sets an age limit that
/// "no age limit" has to switch off (leaving the line out would leave that limit in force; `0` is off).
pub fn render_dropin(max_use: &str, max_age: &str, persistent: bool, reset_age: bool) -> String {
    let mut out =
        String::from("# managed by sq: `sq linux journal update` rewrites this file, delete it to revert to defaults\n[Journal]\n");
    if persistent {
        out.push_str("Storage=persistent\n");
    }
    out.push_str(&format!("SystemMaxUse={}\n", max_use));
    if max_age != "-" {
        out.push_str(&format!("MaxRetentionSec={}\n", max_age));
    } else if reset_age {
        out.push_str("MaxRetentionSec=0\n");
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
        // options without an action belong to the default one: `sq linux journal --no-sudo`
        Some(a) if a.starts_with('-') => run_show(args),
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
    let opts = parse_or_exit(args, &["--max-use", "--max-age", "--persistent"]);
    if opts.help {
        print_help();
        return;
    }
    let real = sys::require_linux(opts.dry_run);
    let state = if real {
        require_journalctl();
        load_state()
    } else {
        JournalState { persistent_dir_exists: true, ..Default::default() }
    };

    println!("{}", summary_line(&state));

    // the values in force, in a form the questions take back (`-y` uses them as they are): 104857600 → 100M
    let size_default = state
        .config
        .get("SystemMaxUse")
        .and_then(|s| sys::normalize_size_input(&s.value).ok().or_else(|| journald_size(&s.value).map(size_arg)))
        .unwrap_or_else(|| DEFAULT_MAX_USE.to_string());
    let age_default = state
        .config
        .get("MaxRetentionSec")
        .filter(|s| !retention_off(&s.value))
        .and_then(|s| sys::normalize_time_input(&s.value).ok().or_else(|| sys::parse_timespan(&s.value).map(time_arg)))
        .unwrap_or_else(|| DEFAULT_MAX_AGE.to_string());
    let now = |key: &str, unset: &str| state.config.get(key).map(|s| s.value.clone()).unwrap_or_else(|| unset.to_string());

    // in RAM (or nowhere): the size limit below only means something once the journal is on disk
    let (configured, effective) = state.storage();
    let on_disk = effective == "persistent";
    let ours = |key: &str, value: &str| state.config.get(key).is_some_and(|s| s.source == DROPIN_PATH && s.value == value);
    let mut persistent = ours("Storage", "persistent");
    sys::begin_questions(&opts, if on_disk { &["--max-use", "--max-age"] } else { &["--persistent", "--max-use", "--max-age"] });
    if on_disk {
        if opts.value("--persistent").is_some() {
            println!("{} the journal is on disk already: --persistent ignored", color::gray("·"));
        }
    } else {
        let Some(answer) = sys::resolve_value(
            &opts,
            &PromptSpec {
                flag: "--persistent",
                label: "Storage",
                about: "keep the journal on disk (/var/log/journal) instead of in RAM",
                hint: "yes, no",
                // `auto` without the directory is nobody's decision; `volatile` / `none` in a file is
                default: if configured == "auto" { "yes" } else { "no" }.to_string(),
                kind: ValueKind::Choice(YES_NO),
                optional: false,
                now: if effective == "none" {
                    "none (no logs are kept)".into()
                } else {
                    "volatile (in RAM: empty after every reboot)".into()
                },
                why: "logs that outlive a reboot: what happened before a crash, who logged in last week, which process the \
                      kernel killed",
                breaks: "the journal then takes disk space, up to the size limit asked next",
                advice: "yes, unless the disk must stay untouched",
                ask: "keep the journal on disk?",
            },
        ) else {
            println!("{}", color::gray("cancelled: nothing changed"));
            return;
        };
        persistent = answer == "yes";
        if !persistent {
            println!(
                "{} the journal stays off the disk: the size limit is written, but applies only once it is kept there",
                color::gray("·")
            );
        }
    }
    let Some(max_use) = sys::resolve_value(
        &opts,
        &PromptSpec {
            flag: "--max-use",
            label: "SystemMaxUse",
            about: "the most disk space the journal may use; the oldest entries are deleted to stay below it",
            hint: "200M, 500M, 1G   (units: K M G T)",
            default: size_default,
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
            default: age_default,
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
    // "no age limit" has to switch off a limit that another file sets
    let reset_age = state.config.outside.get("MaxRetentionSec").is_some_and(|s| !retention_off(&s.value));
    let content = render_dropin(&max_use, &max_age, persistent, reset_age);
    if real && std::fs::read_to_string(DROPIN_PATH).is_ok_and(|c| c == content) && is_applied(&state.config, &max_use, &max_age, persistent)
    {
        println!();
        println!("{} already up to date ({})", color::green("✓"), DROPIN_PATH);
        return;
    }

    println!();
    println!("will write {}:", color::cyan(DROPIN_PATH));
    println!("{}", color::gray(&sys::indent(content.trim_end())));
    println!("then: {}", color::yellow(&sys::sudo("systemctl restart systemd-journald")));
    let to_disk = persistent && !on_disk;
    if to_disk {
        println!("      {} {}", color::yellow(&sys::sudo("journalctl --flush")), color::gray("(moves what is in RAM to the disk)"));
    }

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
    if to_disk {
        // without this the entries of this boot stay in RAM until the next reboot
        if util::exec(&sys::sudo("journalctl --flush"), false, true).0 {
            println!("{} journalctl --flush failed: the entries of this boot stay in RAM until the next reboot", color::yellow("⚠"));
        } else {
            println!("{} the journal is on disk now ({})", color::green("✓"), PERSISTENT_DIR);
        }
    }

    let after = load_state();
    let warnings = override_warnings(&after.config, &max_use, &max_age, persistent);
    for warning in &warnings {
        println!("{} {}", color::yellow("⚠"), warning);
    }
    if warnings.iter().any(|w| w.contains("(overrides ") || w.contains("is still set by")) {
        println!("    {}", color::gray(&format!("a file read after sq's drop-in has the last word: {}", OVERRIDE_HINT)));
    }
    println!();
    util::print(render_show(&after));

    if let (Some(u), Some(limit)) = (after.usage.as_ref(), sys::parse_size(&max_use))
        && after.storage().1 == "persistent"
        && u.bytes > limit + slack(limit)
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
fn is_applied(cfg: &JournalConfig, max_use: &str, max_age: &str, persistent: bool) -> bool {
    override_warnings(cfg, max_use, max_age, persistent).is_empty()
}

/// Effective values that differ from what the drop-in requests (e.g. a later-sorting drop-in overrides ours).
pub fn override_warnings(cfg: &JournalConfig, max_use: &str, max_age: &str, persistent: bool) -> Vec<String> {
    let mut warnings = Vec::new();
    if persistent {
        match cfg.get("Storage") {
            Some(s) if s.value == "persistent" => {}
            Some(s) => warnings.push(format!("Storage is {} from {} (overrides {})", s.value, s.source, DROPIN_PATH)),
            None => warnings.push(format!("Storage=persistent is not active (expected from {})", DROPIN_PATH)),
        }
    }
    match cfg.get("SystemMaxUse") {
        Some(s) if s.value == max_use && s.source == DROPIN_PATH => {}
        Some(s) => warnings.push(format!("SystemMaxUse is {} from {} (overrides {})", s.value, s.source, DROPIN_PATH)),
        None => warnings.push(format!("SystemMaxUse is not active (expected {} from {})", max_use, DROPIN_PATH)),
    }
    // an age limit of 0 is no age limit
    match (cfg.get("MaxRetentionSec").filter(|s| !retention_off(&s.value)), max_age) {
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
  review    check SystemMaxUse & disk usage against recommended values and print the fix; lines journald
            skips because it can't read the value (500MB, 200m); a journal kept in RAM (volatile)
  update    write SystemMaxUse (+ optional MaxRetentionSec) to {DROPIN_PATH}
            and restart systemd-journald; prompts for each value with a hint. When the journal is kept
            in RAM, it first asks whether to keep it on disk (Storage=persistent)
  clean     sudo journalctl --rotate, --vacuum-size=<size>, --vacuum-time=<time>; prompts for each value

{update_opts}
  --max-use <size>      SystemMaxUse, e.g. 200M, 500M, 1G                   (default: current value or 200M)
  --max-age <time>      MaxRetentionSec, e.g. 7d, 2w, 1month; '-' = unset    (default: current value or '-')
  --persistent <yes|no> only asked while the journal is not on disk: keep it there (default: yes; no when
                        a config file says Storage=volatile / none)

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
MaxRetentionSec=0
";

    fn state_with(cat: &str, usage: Option<u64>) -> JournalState {
        JournalState {
            config: parse_cat_config(cat),
            usage: usage.map(|bytes| DiskUsage { bytes, source: "journalctl --disk-usage" }),
            fs_size: Some(100 * 1024 * MIB),
            persistent_dir_exists: true,
            ..Default::default()
        }
    }

    #[test]
    fn test_parse_cat_config_overrides_resets_and_sources() {
        let cfg = parse_cat_config(CAT_CONFIG);
        assert_eq!(cfg.files, vec!["/etc/systemd/journald.conf", "/etc/systemd/journald.conf.d/10-vendor.conf", DROPIN_PATH]);
        let max_use = cfg.get("SystemMaxUse").unwrap();
        assert_eq!((max_use.value.as_str(), max_use.source.as_str()), ("200M", DROPIN_PATH));
        assert_eq!(cfg.get("SystemKeepFree").unwrap().source, "/etc/systemd/journald.conf");
        assert_eq!(cfg.get("MaxRetentionSec").unwrap().value, "0", "0 switches the age limit of the main file off");
        assert!(cfg.get("Storage").is_none(), "commented-out keys are ignored");
        // what the config would be without sq's file
        assert_eq!(cfg.outside.get("SystemMaxUse").unwrap().value, "1G");
        assert_eq!(cfg.outside.get("MaxRetentionSec").unwrap().value, "1month");
        assert!(cfg.ignored.is_empty());
    }

    #[test]
    fn test_values_journald_skips() {
        // journald reads sizes its own way: these lines are skipped, and what an earlier file set stays
        assert_eq!(journald_size("200M"), Some(200 * MIB));
        assert_eq!(journald_size("1.5G"), Some(1536 * MIB));
        assert_eq!(journald_size("104857600"), Some(100 * MIB));
        assert_eq!(journald_size("512B"), Some(512));
        for bad in ["500MB", "200m", "204800k", "100M 50M", "", "1GiB", "G"] {
            assert_eq!(journald_size(bad), None, "{}", bad);
        }
        let cfg = parse_cat_config(
            "# /etc/systemd/journald.conf\n[Journal]\nSystemMaxUse=300M\nMaxRetentionSec=1week\nStorage=persistent\n\n\
             # /etc/systemd/journald.conf.d/95-x.conf\n[Journal]\nSystemMaxUse=500MB\nMaxRetentionSec=\nStorage=disk\n",
        );
        assert_eq!(cfg.get("SystemMaxUse").unwrap().value, "300M", "the unreadable 500MB changes nothing");
        assert_eq!(cfg.get("MaxRetentionSec").unwrap().value, "1week", "an empty value is no reset");
        assert_eq!(cfg.get("Storage").unwrap().value, "persistent");
        assert_eq!(cfg.ignored.len(), 3);
        let state = JournalState { config: cfg, fs_size: Some(100 * 1024 * MIB), persistent_dir_exists: true, ..Default::default() };
        let f = review(&state);
        let bad = f.iter().find(|x| x.message.starts_with("SystemMaxUse=500MB in /etc/systemd/journald.conf.d/95-x.conf")).unwrap();
        assert_eq!((bad.level, bad.fix.as_deref()), (Level::Warn, Some("sq linux journal update")));
        assert!(bad.message.ends_with("keeps what was set before: write it as 500M"), "{}", bad.message);
        assert!(f.iter().any(|x| x.message.starts_with("MaxRetentionSec= (empty) in ")));
        assert!(f.iter().any(|x| x.level == Level::Ok && x.message.starts_with("SystemMaxUse=300M (")));
        assert!(render_show(&state).contains("SystemMaxUse=500MB"));

        // a file read after the skipped line sets the key (sq's drop-in, after the update the warning asks for): the
        // line is noise then, and nothing sends the reader to an update that would not remove it
        let cfg = parse_cat_config(
            "# /etc/systemd/journald.conf\n[Journal]\nMaxRetentionSec=1week\n\n\
             # /etc/systemd/journald.conf.d/50-x.conf\n[Journal]\nSystemMaxUse=500MB\nMaxRetentionSec=\n\n\
             # /etc/systemd/journald.conf.d/90-sq.conf\n[Journal]\nSystemMaxUse=200M\n",
        );
        let state = JournalState { config: cfg, fs_size: Some(100 * 1024 * MIB), persistent_dir_exists: true, ..Default::default() };
        let f = review(&state);
        let noise = f.iter().find(|x| x.message.starts_with("SystemMaxUse=500MB in ")).unwrap();
        assert_eq!((noise.level, noise.fix.as_deref()), (Level::Info, None));
        assert!(
            noise.message.ends_with("so it skips the line: SystemMaxUse=200M from /etc/systemd/journald.conf.d/90-sq.conf is in force")
        );
        // the retention still comes from the file before the skipped line: that one stays a warning
        let kept = f.iter().find(|x| x.message.starts_with("MaxRetentionSec= (empty) in ")).unwrap();
        assert_eq!(kept.level, Level::Warn);

        // seconds and bytes come back in a form the questions take
        assert_eq!(
            (size_arg(100 * MIB), size_arg(1536 * MIB), size_arg(1024 * MIB), size_arg(1500)),
            ("100M".into(), "1536M".into(), "1G".into(), "2K".into())
        );
        assert_eq!((time_arg(604_800), time_arg(129_600), time_arg(90)), ("7d".into(), "36h".into(), "90s".into()));
        assert_eq!(sys::normalize_size_input(&size_arg(100 * MIB)), Ok("100M".into()));
        assert_eq!(sys::normalize_time_input(&time_arg(604_800)), Ok("7d".into()));
        assert!(retention_off("0") && retention_off("infinity") && !retention_off("7d"));
    }

    #[test]
    fn test_usage_around_the_limit() {
        // journald trims when it rotates: a little above the limit is how it looks when the limit works
        let at = review(&state_with(CAT_CONFIG, Some(208 * MIB)));
        assert_eq!(sys::worst_level(&at), Level::Info, "{:#?}", at);
        assert!(at.iter().any(|f| f.level == Level::Ok && f.message.starts_with("disk usage 208.0M is at the 200M limit")));
        let over = review(&state_with(CAT_CONFIG, Some(251 * MIB)));
        assert!(over.iter().any(|f| f.level == Level::Warn && f.message.contains("above the 200M limit")));
        assert_eq!((slack(200 * MIB), slack(16 * MIB)), (50 * MIB, 16 * MIB));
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
        let findings = review(&state_with("# /etc/systemd/journald.conf\n[Journal]\nSystemMaxUse=200M\n", None));
        assert!(findings.iter().any(|f| f.message.contains("disk usage unknown")));

        // in RAM: nothing on disk to limit, so no "SystemMaxUse not set" failure and no size checks
        // (what it holds is what is in RAM: the disk may still carry the files of an earlier, persistent journal)
        let mut state = state_with("# /etc/systemd/journald.conf\n[Journal]\n", Some(80 * MIB));
        state.persistent_dir_exists = false;
        state.runtime_usage = Some(8 * MIB);
        let findings = review(&state);
        assert_eq!(findings.len(), 1, "{:#?}", findings);
        assert_eq!(findings[0].level, Level::Info);
        assert!(findings[0].message.starts_with("storage is volatile: the journal is kept in RAM (it holds 8.0M now)"), "{:?}", findings);
        assert!(findings[0].message.ends_with("To keep logs on disk: sq linux journal update"));
        assert!(render_show(&state).contains("in RAM: empty after every reboot"));
        let none = state_with("# /etc/systemd/journald.conf\n[Journal]\nStorage=none\n", None);
        assert!(review(&none)[0].message.starts_with("Storage=none: journald keeps no logs at all"));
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
        let with_age = render_dropin("200M", "7d", false, true);
        assert!(with_age.starts_with("# managed by sq"));
        assert!(with_age.contains("[Journal]\nSystemMaxUse=200M\nMaxRetentionSec=7d\n"));
        let without_age = render_dropin("500M", "-", false, false);
        assert!(without_age.contains("SystemMaxUse=500M\n"));
        assert!(!without_age.contains("MaxRetentionSec") && !without_age.contains("Storage"));
        // "no age limit" while another file sets one: leaving the line out would leave that limit in force
        assert!(render_dropin("500M", "-", false, true).ends_with("SystemMaxUse=500M\nMaxRetentionSec=0\n"));
        assert!(render_dropin("200M", "-", true, false).contains("[Journal]\nStorage=persistent\nSystemMaxUse=200M\n"));
    }

    #[test]
    fn test_override_warnings() {
        let cfg = parse_cat_config(CAT_CONFIG);
        assert!(override_warnings(&cfg, "200M", "-", false).is_empty());
        assert!(override_warnings(&cfg, "300M", "-", false)[0].contains("SystemMaxUse is 200M"));
        assert!(override_warnings(&cfg, "200M", "7d", false)[0].contains("MaxRetentionSec is not active"));
        assert!(override_warnings(&cfg, "200M", "-", true)[0].contains("Storage=persistent is not active"));
        let volatile =
            parse_cat_config(&format!("{}\n# /etc/systemd/journald.conf.d/99-ram.conf\n[Journal]\nStorage=volatile\n", CAT_CONFIG));
        assert!(
            override_warnings(&volatile, "200M", "-", true)[0]
                .contains("Storage is volatile from /etc/systemd/journald.conf.d/99-ram.conf")
        );

        let overridden =
            parse_cat_config(&format!("{}\n# /etc/systemd/journald.conf.d/99-other.conf\n[Journal]\nSystemMaxUse=2G\n", CAT_CONFIG));
        let w = override_warnings(&overridden, "200M", "-", false);
        assert!(w[0].contains("99-other.conf") && w[0].contains("overrides"), "{:?}", w);

        // the review says it too: the limit asked of sq is not the one in force, and the update can't change that
        assert_eq!(overridden.own.get("SystemMaxUse").map(String::as_str), Some("200M"));
        let state = JournalState { config: overridden, persistent_dir_exists: true, ..Default::default() };
        let f = review(&state);
        let over = f.iter().find(|x| x.message.starts_with("SystemMaxUse is 2G from /etc/systemd/journald.conf.d/99-other.conf")).unwrap();
        assert!(over.message.ends_with("which is read after sq's drop-in and has the last word (sq's says 200M)"), "{}", over.message);
        assert_eq!((over.level, over.fix.as_deref(), over.details.len()), (Level::Warn, None, 1));
        assert!(over.details[0].contains("change or remove the line there, then: sudo systemctl restart systemd-journald"));
        assert!(overridden_findings(&parse_cat_config(CAT_CONFIG)).is_empty(), "sq's drop-in is the last file");
        // the same value from a later file is no conflict
        let same =
            parse_cat_config(&format!("{}\n# /etc/systemd/journald.conf.d/99-other.conf\n[Journal]\nSystemMaxUse=200M\n", CAT_CONFIG));
        assert!(overridden_findings(&same).is_empty());
        // a later file that takes the journal off the disk again: named next to the volatile note
        let ram = parse_cat_config(
            "# /etc/systemd/journald.conf\n[Journal]\n\n# /etc/systemd/journald.conf.d/90-sq.conf\n[Journal]\nStorage=persistent\n\
             SystemMaxUse=200M\n\n# /etc/systemd/journald.conf.d/99-ram.conf\n[Journal]\nStorage=volatile\n",
        );
        let f = review(&JournalState { config: ram, persistent_dir_exists: true, ..Default::default() });
        assert_eq!(f.len(), 2, "{:#?}", f);
        assert!(f[0].message.starts_with("storage is volatile"));
        assert!(f[1].message.starts_with("Storage is volatile from /etc/systemd/journald.conf.d/99-ram.conf"), "{}", f[1].message);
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

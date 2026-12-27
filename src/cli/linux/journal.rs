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
//!
//! How journald and `journalctl --vacuum-*` delete, because every text here depends on it: only whole files go, the
//! oldest first, and only *archived* ones. The file being written stays, until something rotates it: `journalctl
//! --rotate` archives it, and the newest lines can then be deleted as well. sq never does that. journald does it by itself
//! when the file is full, may not grow any more (a lower limit), or is `MaxFileSec` old (a month), and deletes right after
//! it. The age of a file is the time of its *first* line: an age limit also takes the newer lines in the same file.

use super::history;
use super::sys::{self, ActionArgs, Finding, PromptSpec, ValueKind};
use crate::{color, util};
use std::collections::BTreeMap;
use std::path::Path;

pub const DROPIN_PATH: &str = "/etc/systemd/journald.conf.d/90-sq.conf";

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;
const DAY: i64 = 86_400;

/// journald's built-in `SystemMaxUse` default: 10% of the filesystem, capped at 4G
const DEFAULT_CAP_BYTES: u64 = 4 * GIB;
/// The most sq suggests for the journal, and the share of the disk it suggests on smaller ones (1/20: 5%).
const SUGGESTED_MAX: u64 = GIB;
const SUGGESTED_SHARE: u64 = 20;

/// The age limit sq suggests where one is set at all: long enough for what is noticed late.
const SUGGESTED_AGE: &str = "90d";
/// An age limit below this is a weakness: break-ins and slow failures are often noticed weeks later.
const MIN_RETENTION_DAYS: i64 = 14;
/// A journal that is full and holds less than this is too small for what the server writes.
const MIN_HISTORY_DAYS: i64 = 7;
/// journald's built-in `MaxFileSec`: after this time it starts a new file, also when the old one is not full.
const DEFAULT_FILE_SECS: u64 = 2_629_800;
/// journald reserves space for a file in steps of this size. A file takes up to an eighth of the limit, and 128M.
const FILE_STEP: u64 = 8 * MIB;
const MAX_FILE: u64 = 128 * MIB;

const YES_NO: &[&str] = &["yes", "no"];

const PERSISTENT_DIR: &str = "/var/log/journal";
const RUNTIME_DIR: &str = "/run/log/journal";
/// What to do about a value a later file sets: sq's drop-in can't have the last word there.
const OVERRIDE_HINT: &str = "change or remove the line there, then: sudo systemctl restart systemd-journald";
const SHOWN_KEYS: &[&str] = &["Storage", "SystemMaxUse", "SystemKeepFree", "MaxRetentionSec", "MaxFileSec"];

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

/// One journal file: `system.journal` (being written) or `system@<id>-<number>-<time of the first line>.journal`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct JournalFile {
    /// Its directory: journald and journalctl apply a limit to each directory on its own.
    pub dir: String,
    /// `system`, or `user-1000`: that user's own log.
    pub log: String,
    /// What it takes on the disk (the space is reserved in steps, so the length says nothing).
    pub bytes: u64,
    /// Unix time of the first line of an archived file. `None`: the file is being written.
    pub first: Option<i64>,
    /// Unix time of the first line of a file that is being written, as near as sq can tell.
    pub began: Option<i64>,
    /// Unix time of the last write: the last line, for an archived file.
    pub last: i64,
}

impl JournalFile {
    pub fn archived(&self) -> bool {
        self.first.is_some()
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct JournalState {
    pub config: JournalConfig,
    pub usage: Option<DiskUsage>,
    /// What the journal in RAM (`/run/log/journal`) holds: all of it while storage is volatile.
    pub runtime_usage: Option<u64>,
    pub fs_size: Option<u64>,
    /// Free space on that filesystem for programs that are not root.
    pub fs_avail: Option<u64>,
    pub persistent_dir_exists: bool,
    /// The files of this machine's journal; empty when they can't be listed.
    pub files: Vec<JournalFile>,
    /// Unix time of the oldest line of the system log.
    pub oldest: Option<i64>,
    /// The log could not be read, so `oldest` says nothing.
    pub oldest_unreadable: bool,
    /// Unix time of this machine's first start (`/etc/machine-id` is written then).
    pub born: Option<i64>,
    pub now: i64,
    /// Major version of systemd.
    pub systemd: Option<u32>,
    /// Who writes most of the newest lines (`dockerd 62%`), looked up only when the journal is too small for its lines.
    pub loudest: Vec<String>,
}

impl JournalState {
    /// journald's default SystemMaxUse for this host (10% of the filesystem, max 4G)
    pub fn default_max_use(&self) -> Option<u64> {
        self.fs_size.map(|fs| (fs / 10).min(DEFAULT_CAP_BYTES))
    }

    /// The size limit from the config files.
    fn max_use(&self) -> Option<u64> {
        self.config.get("SystemMaxUse").and_then(|s| journald_size(&s.value))
    }

    /// The size limit in force: the one that is set, else journald's default.
    fn limit(&self) -> Option<u64> {
        self.max_use().or_else(|| self.default_max_use())
    }

    /// How big the journal can get right now: the size limit, or less on a full disk. journald leaves `SystemKeepFree`
    /// (15% of the filesystem, at most 4G) to others and gives up its own old files for that, down to 16M.
    fn room(&self) -> Option<u64> {
        let limit = self.limit()?;
        let (Some(size), Some(avail), Some(usage)) = (self.fs_size, self.fs_avail, self.usage.as_ref()) else {
            return Some(limit);
        };
        let keep_free = self
            .config
            .get("SystemKeepFree")
            .and_then(|s| journald_size(&s.value))
            .unwrap_or_else(|| (size / 20).saturating_mul(3).min(DEFAULT_CAP_BYTES));
        Some((usage.bytes + avail.saturating_sub(keep_free)).max(16 * MIB).min(limit))
    }

    /// Seconds from the oldest line of the system log to now.
    fn history(&self) -> Option<i64> {
        self.oldest.map(|o| (self.now - o).max(0))
    }

    /// The journal is about as big as it can get: new lines push out old ones. journald deletes whole files of up to an
    /// eighth of the limit, so it is rarely exactly at the limit.
    fn is_full(&self) -> bool {
        match (&self.usage, self.room()) {
            (Some(u), Some(room)) => u.bytes >= room / 4 * 3,
            _ => false,
        }
    }

    /// The log still has the machine's first day: a short log is a young server then, nothing was deleted.
    fn is_young(&self) -> bool {
        matches!((self.oldest, self.born), (Some(oldest), Some(born)) if oldest - born < DAY)
    }

    /// Bytes of log per day. `None` when there is too little to tell: the space is reserved in steps of 8M.
    fn per_day(&self) -> Option<u64> {
        let (usage, secs) = (self.usage.as_ref()?.bytes, self.history()?);
        (usage >= 32 * MIB && secs >= DAY).then(|| (usage as f64 * DAY as f64 / secs as f64) as u64)
    }

    /// The age limit in force, in seconds.
    fn retention(&self) -> Option<u64> {
        self.config.get("MaxRetentionSec").filter(|s| !retention_off(&s.value)).and_then(|s| sys::parse_timespan(&s.value))
    }

    /// The most seconds of log in one file: until `MaxFileSec`, or until the file is full (at this server's pace, and
    /// with room for an error in it).
    fn file_span(&self) -> i64 {
        let by_age = file_secs(self.config.get("MaxFileSec"));
        let size = (self.limit().unwrap_or(DEFAULT_CAP_BYTES) / 8).min(MAX_FILE);
        let by_size = self.per_day().map(|per_day| 2 * size * DAY as u64 / per_day.max(1));
        by_age.min(by_size.unwrap_or(u64::MAX)).min(i64::MAX as u64) as i64
    }

    /// The files on the disk: those `SystemMaxUse` and `MaxRetentionSec` are about once the journal is kept there.
    fn on_disk(&self) -> Vec<JournalFile> {
        self.files.iter().filter(|f| f.dir.starts_with(PERSISTENT_DIR)).cloned().collect()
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

/// A size the way journald reads it: numbers (`1.5` is fine), each with one of `E P T G M K B` in capitals or, for bytes,
/// without a unit; several add up when the bigger unit comes first (`1G 500M`). `500MB` and `200m` are not sizes to journald.
pub fn journald_size(value: &str) -> Option<u64> {
    const UNITS: [(&str, u32); 8] = [("E", 6), ("P", 5), ("T", 4), ("G", 3), ("M", 2), ("K", 1), ("B", 0), ("", 0)];
    let digits = |text: &str| text.len() - text.trim_start_matches(|c: char| c.is_ascii_digit()).len();
    let (mut rest, mut sum, mut next) = (value.trim(), 0u64, 0);
    loop {
        rest = rest.trim_start();
        let whole: u64 = rest[..digits(rest)].parse().ok()?;
        rest = &rest[digits(rest)..];
        let mut part = 0.0;
        if let Some(after) = rest.strip_prefix('.') {
            part = format!("0.{}", &after[..digits(after)]).parse().unwrap_or(0.0);
            rest = &after[digits(after)..];
        }
        rest = rest.trim_start();
        let unit = (next..UNITS.len()).find(|i| rest.starts_with(UNITS[*i].0))?;
        let factor = 1024u64.pow(UNITS[unit].1);
        sum = sum.checked_add(whole.checked_mul(factor)?)?.checked_add((part * factor as f64) as u64)?;
        rest = &rest[UNITS[unit].0.len()..];
        next = unit + 1;
        if rest.is_empty() {
            return Some(sum);
        }
    }
}

/// `MaxFileSec` in seconds: what is set, else the default. `0` and `infinity` switch it off.
fn file_secs(setting: Option<&Setting>) -> u64 {
    match setting {
        Some(s) if retention_off(&s.value) => u64::MAX,
        Some(s) => sys::parse_timespan(&s.value).unwrap_or(DEFAULT_FILE_SECS),
        None => DEFAULT_FILE_SECS,
    }
}

/// The `MaxFileSec` that has to go with an age limit; `None` when `now` (what is in force without it) is short enough.
/// A file goes as a whole, once its first line is too old, and with a month in a file a limit of 30 days empties the log of a
/// quiet server once a month. A seventh of the limit loses little, and keeps the files few: journald keeps 100 at most,
/// those of every user counted.
fn file_age(retention: u64, now: u64) -> Option<u64> {
    let (day, hour) = (DAY as u64, 3_600);
    let step = if retention / 7 >= day { day } else { hour };
    let secs = (retention / 7 / step * step).max(hour);
    (retention > 0 && secs < now).then_some(secs)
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
    if bytes >= GIB && bytes.is_multiple_of(GIB) {
        format!("{}G", bytes / GIB)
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
        if let Ok(content) = sys::read_text(path) {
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

/// `(size, free for programs that are not root)` of the filesystem `path` is on.
#[allow(clippy::unnecessary_cast)]
fn fs_space(path: &str) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        let c_path = CString::new(path).ok()?;
        // SAFETY: statvfs is zero-initializable plain data, and c_path is a valid NUL-terminated string
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(c_path.as_ptr(), &mut st) } != 0 {
            return None;
        }
        Some((st.f_blocks as u64 * st.f_frsize as u64, st.f_bavail as u64 * st.f_frsize as u64))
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
    let out = sys::exec_root_or_user(&cmd);
    let kib = out.split_whitespace().next()?.parse::<u64>().ok()?;
    // a few KiB is the empty directory seen from outside: not known
    (kib > 16).then_some(kib * 1024)
}

/// Read a journal file's name: `(log, time in it)`. The time is there once the file is archived: of the first line in
/// `system@<id>-<number>-<time>.journal`; in `system@<time>-<random>.journal~` it is the moment journald found that the
/// file was not closed properly (a crash). `None`: not a journal file.
fn parse_file_name(name: &str) -> Option<(String, Option<i64>)> {
    let micros = |hex: &str| (hex.len() == 16).then(|| u64::from_str_radix(hex, 16).ok()).flatten().map(|us| (us / 1_000_000) as i64);
    if let Some(stem) = name.strip_suffix(".journal") {
        let Some((log, rest)) = stem.split_once('@') else {
            return Some((stem.to_string(), None));
        };
        let mut parts = rest.split('-');
        let (id, _number, time) = (parts.next()?, parts.next()?, parts.next()?);
        return (id.len() == 32).then(|| micros(time)).flatten().map(|t| (log.to_string(), Some(t)));
    }
    let (log, rest) = name.strip_suffix(".journal~")?.split_once('@')?;
    micros(rest.split('-').next()?).map(|t| (log.to_string(), Some(t)))
}

/// Parse `stat -c '%b %Y %W %n'` (512-byte blocks, last write, created or 0, path) of the journal files. Only the
/// directory of this machine counts: journald never looks at the ones a cloned disk brought along. A file is as old as
/// the earliest of these times, as systemd sees it.
fn parse_files(out: &str, machine_id: &str) -> Vec<JournalFile> {
    let mut files: Vec<JournalFile> = out
        .lines()
        .filter_map(|line| {
            let mut words = line.splitn(4, ' ');
            let mut number = || words.next()?.parse::<i64>().ok();
            let (blocks, last, created) = (number()?, number()?, number()?);
            let (dir, name) = words.next()?.rsplit_once('/')?;
            if !machine_id.is_empty() && !dir.ends_with(machine_id) {
                return None;
            }
            let (log, named) = parse_file_name(name)?;
            let first = named.map(|t| if created > 0 { t.min(last).min(created) } else { t.min(last) });
            // journald creates a file for the line it has to write
            let began = Some(created).filter(|t| *t > 0 && named.is_none());
            Some(JournalFile { dir: dir.to_string(), log, bytes: blocks as u64 * 512, first, began, last })
        })
        .collect();
    files.sort_by(|a, b| (&a.dir, a.first.unwrap_or(i64::MAX), &a.log).cmp(&(&b.dir, b.first.unwrap_or(i64::MAX), &b.log)));
    // a filesystem that keeps no creation time: the file goes on where the last archived one ends
    let ends: BTreeMap<(String, String), i64> =
        files.iter().filter(|f| f.archived()).map(|f| ((f.dir.clone(), f.log.clone()), f.last)).collect();
    for file in files.iter_mut().filter(|f| !f.archived() && f.began.is_none()) {
        file.began = ends.get(&(file.dir.clone(), file.log.clone())).copied();
    }
    files
}

/// The files of this machine's journal, on the disk and in RAM. Names and sizes are public on Debian and Ubuntu.
fn read_files() -> Vec<JournalFile> {
    let machine_id = std::fs::read_to_string("/etc/machine-id").unwrap_or_default();
    let cmd = format!(
        "find {} {} -mindepth 2 -maxdepth 2 -type f -name '*.journal*' -exec stat -c '%b %Y %W %n' {{}} + 2>/dev/null; true",
        PERSISTENT_DIR, RUNTIME_DIR
    );
    let out = sys::exec_root_or_user(&cmd);
    parse_files(&out, machine_id.trim())
}

/// `(oldest line of the system log, could not be read)`. The name of the oldest archived file says when it starts;
/// while there is none, journalctl has to read the first line.
fn read_oldest(files: &[JournalFile], dir: &str) -> (Option<i64>, bool) {
    if let Some(first) = files.iter().filter(|f| f.log == "system" && f.dir.starts_with(dir)).filter_map(|f| f.first).min() {
        return (Some(first), false);
    }
    match sys::read_journal("--system -o short-unix | head -n 1") {
        Some((out, complete)) => {
            let first = out.split('.').next().and_then(|secs| secs.trim().parse().ok());
            // a user who may not read the log sees nothing at all: that is no empty log
            (first, first.is_none() && !complete)
        }
        None => (None, true),
    }
}

/// `systemd 249 (249.11-0ubuntu3.23)` → 249.
fn parse_systemd_version(out: &str) -> Option<u32> {
    let version = out.lines().next()?.strip_prefix("systemd ")?;
    version.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()
}

/// Who writes the most of these lines (`journalctl -o json --output-fields=SYSLOG_IDENTIFIER`): `dockerd 62%`, the
/// top three with a share worth naming.
fn parse_loudest(json_lines: &str) -> Vec<String> {
    let mut count: BTreeMap<String, usize> = BTreeMap::new();
    let mut total = 0;
    for line in json_lines.lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else { continue };
        total += 1;
        if let Some(who) = v.get("SYSLOG_IDENTIFIER").and_then(|i| i.as_str()) {
            *count.entry(who.to_string()).or_default() += 1;
        }
    }
    let mut list: Vec<(String, usize)> = count.into_iter().filter(|(_, n)| n * 10 >= total).collect();
    list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    list.into_iter().take(3).map(|(who, n)| format!("{} {}%", who, n * 100 / total.max(1))).collect()
}

pub fn load_state() -> JournalState {
    let persistent_dir_exists = Path::new(PERSISTENT_DIR).is_dir();
    let space = fs_space(if persistent_dir_exists { PERSISTENT_DIR } else { "/var/log" });
    let modified = |path: &str| std::fs::metadata(path).ok()?.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok();
    let mut state = JournalState {
        config: load_config(),
        usage: read_disk_usage(),
        runtime_usage: read_runtime_usage(),
        fs_size: space.map(|(size, _)| size),
        fs_avail: space.map(|(_, avail)| avail),
        persistent_dir_exists,
        files: read_files(),
        born: modified("/etc/machine-id").map(|d| d.as_secs() as i64),
        now: sys::epoch_now() as i64,
        systemd: parse_systemd_version(&util::exec("journalctl --version 2>/dev/null", false, false).1),
        ..Default::default()
    };
    let dir = if state.storage().1 == "persistent" { PERSISTENT_DIR } else { RUNTIME_DIR };
    (state.oldest, state.oldest_unreadable) = read_oldest(&state.files, dir);
    // the only file can hold lines from before it was made: those that were in RAM until the disk was there
    if let Some(oldest) = state.oldest
        && !state.files.iter().any(|f| f.archived() && f.log == "system" && f.dir.starts_with(dir))
    {
        for file in state.files.iter_mut().filter(|f| f.log == "system" && f.dir.starts_with(dir)) {
            file.began = Some(file.began.map_or(oldest, |began| began.min(oldest)));
        }
    }
    if too_small(&state) {
        let args = "--system -n 5000 -o json --output-fields=SYSLOG_IDENTIFIER";
        state.loudest = sys::read_journal(args).map(|(out, _)| parse_loudest(&out)).unwrap_or_default();
    }
    state
}

// ---------------------------------------------------------------------------------------------------------------------
// What a limit deletes, and which limit to suggest (pure)
// ---------------------------------------------------------------------------------------------------------------------

/// What a size or an age limit deletes.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Vacuum {
    files: usize,
    bytes: u64,
    /// The last line that goes, per log (`system`, `user-1000`).
    until: BTreeMap<String, i64>,
}

/// The files `journalctl --vacuum-size=<max> --vacuum-time=<age>` deletes, and journald itself for `SystemMaxUse` and
/// `MaxRetentionSec`: in each directory the oldest archived files, one by one, until the rest fits and is young enough.
/// `cutoff`: files that start before this time are too old. The files being written count for the size since systemd
/// 250; older versions look at the archived ones only (seen with 247, 249, 252, 255, 257 and 259).
fn vacuum(files: &[JournalFile], max: Option<u64>, cutoff: Option<i64>, systemd: Option<u32>) -> Vacuum {
    let counts_active = systemd.is_none_or(|v| v >= 250);
    let mut out = Vacuum::default();
    let dirs: std::collections::BTreeSet<&str> = files.iter().map(|f| f.dir.as_str()).collect();
    for dir in dirs {
        let mut archived: Vec<&JournalFile> = files.iter().filter(|f| f.dir == dir && f.archived()).collect();
        archived.sort_by_key(|f| f.first);
        let mut sum: u64 = files.iter().filter(|f| f.dir == dir && (counts_active || f.archived())).map(|f| f.bytes).sum();
        for file in archived {
            let too_old = cutoff.is_some_and(|c| file.first.is_some_and(|first| first < c));
            if !too_old && max.is_none_or(|m| sum <= m) {
                break;
            }
            sum = sum.saturating_sub(file.bytes);
            out.files += 1;
            out.bytes += file.bytes;
            let until = out.until.entry(file.log.clone()).or_insert(file.last);
            *until = file.last.max(*until);
        }
    }
    out
}

/// `system log` / `log of user 1000`.
fn log_name(log: &str) -> String {
    match log.strip_prefix("user-") {
        Some(uid) => format!("log of user {}", uid),
        None => format!("{} log", log),
    }
}

/// `3 of 9 archived files (120.0M): system log up to 2026-12-13 09:58, log of user 1000 up to …`
fn what_goes(v: &Vacuum, files: &[JournalFile]) -> String {
    let until: Vec<String> = v.until.iter().map(|(log, t)| format!("{} up to {}", log_name(log), sys::local_time(*t))).collect();
    let what = match (v.files, files.iter().filter(|f| f.archived()).count()) {
        (1, 1) => "the only archived file".to_string(),
        (n, all) if n == all => format!("all {} archived files", all),
        (n, all) => format!("{} of {} archived files", n, all),
    };
    format!("{} ({}): {}", what, sys::format_size(v.bytes), until.join(", "))
}

/// The size sq suggests where nothing speaks for another one: 5% of the disk, 100M to 1G.
fn suggested_size(fs_size: Option<u64>) -> u64 {
    let step = 100 * MIB;
    match fs_size {
        Some(size) if size / SUGGESTED_SHARE < SUGGESTED_MAX => (size / SUGGESTED_SHARE / step * step).max(step),
        _ => SUGGESTED_MAX,
    }
}

/// Bytes rounded up to a size people write: whole gigabytes, or steps of 100M below that.
fn round_up(bytes: u64) -> u64 {
    let step = if bytes > GIB { GIB } else { 100 * MIB };
    bytes.div_ceil(step) * step
}

/// The size limit to suggest on this server: the one that is set when it holds two weeks or is as big as sq's own
/// suggestion; else that suggestion, or more where two weeks take more, within what journald would take by default.
fn suggested_max_use(state: &JournalState) -> u64 {
    let base = suggested_size(state.fs_size);
    let two_weeks = state.per_day().map(|b| b * MIN_RETENTION_DAYS as u64);
    let has_two_weeks = state.history().is_some_and(|h| h >= MIN_RETENTION_DAYS * DAY);
    let current = state.max_use().unwrap_or(0);
    if current > 0 && !too_small(state) && (current >= base || has_two_weeks || two_weeks.is_some_and(|n| current >= n)) {
        return current;
    }
    let most = state.default_max_use().unwrap_or(SUGGESTED_MAX);
    two_weeks.map(round_up).unwrap_or(0).min(most).max(base).max(current)
}

/// The journal is full, and less than a week of log is in it.
fn too_small(state: &JournalState) -> bool {
    state.storage().1 == "persistent" && state.is_full() && !state.is_young() && state.history().is_some_and(|h| h < MIN_HISTORY_DAYS * DAY)
}

fn short_retention(state: &JournalState) -> bool {
    state.retention().is_some_and(|r| (r as i64) < MIN_RETENTION_DAYS * DAY)
}

/// The age limit itself is fine, but one file holds nearly as much time: when it is too old, next to nothing is left.
fn goes_at_once(state: &JournalState) -> bool {
    !short_retention(state) && state.retention().is_some_and(|r| (r as i64).saturating_sub(state.file_span()) < MIN_HISTORY_DAYS * DAY)
}

/// The size limit is too small for the files being written: `(what they take, a limit that keeps them)`. journald starts
/// new files then, as soon as the old ones have to grow, and deletes these: the lines up to that moment are gone.
fn loses_active(files: &[JournalFile], max: u64, systemd: Option<u32>) -> Option<(u64, u64)> {
    let active: Vec<u64> = files.iter().filter(|f| !f.archived()).map(|f| f.bytes).collect();
    let (count, sum) = (active.len() as u64, active.iter().sum::<u64>());
    // since systemd 250, the new files count too
    let new = if systemd.is_none_or(|v| v >= 250) { count * FILE_STEP.min(max / 8) } else { 0 };
    (count > 0 && sum + new > max).then(|| (sum, round_up(sum + count * FILE_STEP)))
}

/// When the oldest file that is being written began, if that is before `cutoff`: an age limit takes it too, with the newest
/// lines in it. journald closes it as soon as its first line is older than `MaxFileSec`, and deletes what it has closed.
fn began_before(files: &[JournalFile], cutoff: i64) -> Option<i64> {
    files.iter().filter_map(|f| f.began).filter(|began| *began < cutoff).min()
}

/// What new limits do to the files that are being written: each a warning, and how to keep the lines.
fn loses_newest(state: &JournalState, files: &[JournalFile], max_use: &str, max_age: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some((bytes, enough)) = sys::parse_size(max_use).and_then(|max| loses_active(files, max, state.systemd)) {
        out.push((
            format!("the files being written take {}, and {} has no room for them", sys::format_size(bytes), max_use),
            format!(
                "journald starts smaller ones after a few more lines and deletes these: the log then begins at that moment. To keep \
                 them: --max-use {}",
                size_arg(enough)
            ),
        ));
    }
    if let Some(age) = sys::parse_timespan(max_age).map(|age| age as i64).filter(|age| *age > 0)
        && let Some(began) = began_before(files, state.now - age)
    {
        let old = state.now - began;
        let enough = sys::parse_timespan(SUGGESTED_AGE).is_some_and(|age| old < age as i64);
        out.push((
            format!("the file being written began {} ago, and the age limit is {}", span(old), max_age),
            format!(
                "journald closes it at the next line and deletes it, with every line up to now: the log then begins at that moment. To \
                 keep them: --max-age {}",
                if enough { SUGGESTED_AGE } else { "-" }
            ),
        ));
    }
    out
}

/// Is the journal on the disk after `journalctl --flush`? That ends without an error also when nothing was moved.
fn moved_to_disk(state: &JournalState) -> Result<String, String> {
    let is_there = state.on_disk().iter().any(|f| f.log == "system" && !f.archived());
    match state.storage().1.as_str() {
        "persistent" if is_there => Ok(format!("the journal is on disk now ({})", PERSISTENT_DIR)),
        "persistent" => Err(format!(
            "the journal is still in RAM: journald could not write to {} (is the disk full, or read-only?). Its own log says more: {}",
            PERSISTENT_DIR,
            sys::sudo("journalctl -u systemd-journald -n 20 --no-pager")
        )),
        _ => Err("the journal stays in RAM: another file says so".to_string()),
    }
}

/// The command that gives this server a log that goes back far enough.
fn update_command(state: &JournalState) -> String {
    let mut cmd = format!("sq linux journal update --max-use {}", size_arg(suggested_max_use(state)));
    if short_retention(state) {
        cmd.push_str(&format!(" --max-age {}", SUGGESTED_AGE));
    } else if let Some(age) = state.retention().filter(|_| goes_at_once(state)) {
        cmd.push_str(&format!(" --max-age {}", time_arg(age)));
    }
    cmd
}

/// `3 days` / `41 hours` / `20 minutes`.
fn span(secs: i64) -> String {
    match secs {
        s if s >= 2 * DAY => format!("{} days", s / DAY),
        s if s >= 2 * 3_600 => format!("{} hours", s / 3_600),
        s if s >= 120 => format!("{} minutes", s / 60),
        _ => "a minute".to_string(),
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

/// `7 archived (120.0M), 2 being written (16.0M)`
fn files_label(files: &[JournalFile]) -> String {
    let part = |archived: bool, what: &str| {
        let list: Vec<&JournalFile> = files.iter().filter(|f| f.archived() == archived).collect();
        format!("{} {} ({})", list.len(), what, sys::format_size(list.iter().map(|f| f.bytes).sum()))
    };
    format!("{}, {}", part(true, "archived"), part(false, "being written"))
}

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

    if !state.files.is_empty() {
        lines.push(row("files", files_label(&state.files)));
    }
    if let (Some(oldest), Some(secs)) = (state.oldest, state.history()) {
        lines.push(row("goes back to", format!("{}   {}", sys::local_time(oldest), color::gray(&format!("({})", span(secs))))));
    }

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
            None if *key == "SystemMaxUse" => color::gray(&format!("not set → {}", default_max_use_note(state))),
            None if *key == "MaxFileSec" => continue,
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
    let back = match (state.oldest, state.history()) {
        (Some(oldest), Some(secs)) => format!(" · goes back {} (to {})", span(secs), sys::local_time(oldest)),
        _ => String::new(),
    };
    format!("{}  usage {} · {}{}", color::bold_green("journal"), color::cyan(&usage), limit, back)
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
            sys::warn(
                format!("overridden:{}", key),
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
        return sys::info(format!(
            "{} in {} is not a value journald accepts, so it skips the line: {}={} from {} is in force",
            shown, source, key, setting.value, setting.source
        ));
    }
    let file = source.rsplit('/').next().unwrap_or(source);
    let f = sys::warn(
        format!("ignored-line:{}:{}", key, file),
        format!(
            "{} in {} is not a value journald accepts: it skips the line and keeps what was set before{}",
            shown,
            source,
            meant.unwrap_or_default()
        ),
    );
    if matches!(key, "SystemMaxUse" | "MaxRetentionSec") { f.with_fix("sq linux journal update") } else { f }
}

/// A drop-in read after sq's own sets this: `sq linux journal update` can't change it.
fn has_last_word(setting: &Setting) -> bool {
    let name = |path: &str| path.split_once("/journald.conf.d/").map(|(_, name)| name.to_string());
    matches!((name(&setting.source), name(DROPIN_PATH)), (Some(theirs), Some(ours)) if theirs > ours)
}

/// The way out for a setting that costs log history: sq's update, or the line in a file that has the last word.
fn with_update(finding: Finding, state: &JournalState, setting: Option<&Setting>, mut details: Vec<String>) -> Finding {
    match setting.filter(|s| has_last_word(s)) {
        Some(s) => {
            details.push(color::gray(&format!("{} is read after sq's drop-in: {}", s.source, OVERRIDE_HINT)));
            finding.with_details(details)
        }
        None => finding.with_details(details).with_fix(&update_command(state)),
    }
}

/// The size limit and what the journal takes now.
fn size_findings(state: &JournalState) -> Vec<Finding> {
    let size = sys::format_size;
    let set = state.config.get("SystemMaxUse").zip(state.max_use());
    let mut out: Vec<Finding> =
        set.iter().map(|(setting, _)| sys::ok(format!("SystemMaxUse={} ({})", setting.value, setting.source))).collect();
    let Some(usage) = state.usage.as_ref().map(|u| u.bytes) else {
        out.push(sys::unchecked("disk usage unknown (journalctl and du gave no result)"));
        return out;
    };
    if let Some((setting, limit)) = set {
        out.push(if usage <= limit {
            sys::ok(format!("disk usage {} is within the {} limit", size(usage), setting.value))
        } else if usage <= limit + slack(limit) {
            sys::ok(format!(
                "disk usage {} is at the {} limit (journald deletes the oldest files to stay there)",
                size(usage),
                setting.value
            ))
        } else if !state.files.is_empty() && vacuum(&state.files, Some(limit), None, state.systemd).files == 0 {
            // a limit lowered a moment ago: nothing to delete now, and the new files will be smaller
            let keeps = match loses_active(&state.on_disk(), limit, state.systemd) {
                Some((_, enough)) => format!(
                    " and deletes these, with the lines up to then (to keep them: sq linux journal update --max-use {})",
                    size_arg(enough)
                ),
                None => String::new(),
            };
            sys::info(format!(
                "disk usage {} is above the {} limit, but only the files being written are left: journald soon starts smaller ones{}",
                size(usage),
                setting.value,
                keeps
            ))
        } else {
            sys::warn("over-limit", format!("disk usage {} is above the {} limit", size(usage), setting.value))
                .with_details(vec![color::gray("journald deletes the oldest files when it starts a new one or restarts")])
                .with_fix("sq linux journal clean")
        });
        return out;
    }

    // No limit is set: journald's default is fine as long as the disk has room for it.
    let (default, note) = (state.default_max_use(), default_max_use_note(state));
    let (total, avail) = (state.fs_size.unwrap_or(0), state.fs_avail.unwrap_or(u64::MAX));
    let tight = avail < 2 * GIB || avail < total / 5;
    let big = usage >= GIB || (total > 0 && usage >= total / 20);
    if tight && big {
        let grow = default.filter(|d| *d > usage).map(|d| format!(" and may grow to {}", size(d))).unwrap_or_default();
        return vec![
            sys::warn(
                "no-size-limit",
                format!(
                    "the journal takes {} of a disk with {} free{}: SystemMaxUse is not set, so journald's default applies",
                    size(usage),
                    size(avail),
                    grow
                ),
            )
            .with_fix(&update_command(state)),
        ];
    }
    vec![sys::info(format!("disk usage {}; SystemMaxUse is not set, {}", size(usage), note))]
}

/// How far back the log goes, and what shortens it.
fn history_findings(state: &JournalState) -> Vec<Finding> {
    let mut out = Vec::new();
    let late = "break-ins and slow failures are often noticed weeks later";
    let since = match (state.oldest, state.history()) {
        (Some(oldest), Some(secs)) => Some(format!("the log goes back {} now, to {}", span(secs), sys::local_time(oldest))),
        _ => None,
    };
    let retention = state.config.get("MaxRetentionSec").filter(|s| !retention_off(&s.value));
    if let Some(setting) = retention
        && short_retention(state)
    {
        let details = since.iter().map(|s| color::gray(&format!("{} (whole files go, by the time of their first line)", s))).collect();
        let finding = sys::warn(
            "short-retention",
            format!(
                "MaxRetentionSec={} ({}): older log lines are deleted even when there is space for them; {}",
                setting.value, setting.source, late
            ),
        );
        out.push(with_update(finding, state, Some(setting), details));
    } else if let Some(setting) = retention
        && goes_at_once(state)
    {
        let finding = sys::warn(
            "lost-at-once",
            format!(
                "MaxRetentionSec={} ({}): journald deletes whole files, and one holds up to {} here (MaxFileSec), so one day the \
                 log is all but empty, the newest lines included",
                setting.value,
                setting.source,
                span(state.file_span())
            ),
        );
        // the update can't save a file that is too old already
        let began = state.retention().and_then(|age| began_before(&state.files, state.now - age as i64));
        let details = began.map(|began| {
            color::gray(&format!(
                "the file being written began {} ago, so it goes too when journald closes it, and with this command that is at once. To \
                 keep its lines: --max-age {}",
                span(state.now - began),
                SUGGESTED_AGE
            ))
        });
        out.push(with_update(finding, state, state.config.get("MaxFileSec"), details.into_iter().collect()));
    } else if let Some(setting) = retention {
        out.push(sys::ok(format!("MaxRetentionSec={} ({})", setting.value, setting.source)));
    }

    // the size, not the age limit, is what cuts the log short
    let by_size = state.retention().is_none_or(|r| state.history().unwrap_or(0) < r as i64 / 4 * 3);
    if too_small(state) && by_size {
        out.push(short_history(state, late));
    } else if let Some(since) = since
        && !short_retention(state)
    {
        // a young server, or a limit raised a moment ago: nothing to do, but no reason for a check mark either
        let enough = state.history().is_some_and(|h| h >= MIN_HISTORY_DAYS * DAY);
        out.push(if enough { sys::ok(since) } else { sys::info(since) });
    }
    if state.oldest_unreadable {
        out.push(sys::unchecked("how far back the log goes could not be read (needs root, or the group adm)"));
    }
    out
}

/// The journal is full with only a few days in it: because its limit is small, or because the disk is nearly full.
fn short_history(state: &JournalState, late: &str) -> Finding {
    let size = sys::format_size;
    let held = span(state.history().unwrap_or(0));
    let (limit, room) = (state.limit().unwrap_or(0), state.room().unwrap_or(0));
    let mut details = Vec::new();
    if !state.loudest.is_empty() {
        details.push(color::gray(&format!("most of the newest lines come from: {}", state.loudest.join(", "))));
    }
    // journald gives up its own files for others on a full disk: no size limit helps there
    if room < limit / 4 * 3 {
        return sys::warn(
            "short-history",
            format!(
                "the log holds only {}: the disk is nearly full ({} free), so journald keeps no more than {}; {}",
                held,
                size(state.fs_avail.unwrap_or(0)),
                size(room),
                late
            ),
        )
        .with_details(details)
        .with_fix("sq linux disk clean");
    }
    let finding = sys::warn("short-history", format!("the log holds only {}: that is all {} has room for; {}", held, size(limit), late));
    if suggested_max_use(state) > limit {
        return with_update(finding, state, state.config.get("SystemMaxUse"), details);
    }
    details.push(color::gray("a bigger limit would only help a little: see why that program writes so much, or raise its log level"));
    finding.with_details(details)
}

pub fn review(state: &JournalState) -> Vec<Finding> {
    let mut findings: Vec<Finding> = state
        .config
        .ignored
        .iter()
        .filter(|(k, _, _)| SHOWN_KEYS.contains(&k.as_str()))
        .map(|(k, v, src)| ignored_finding(k, v, src, superseding(&state.config, k, src)))
        .collect();
    let overridden = overridden_findings(&state.config);

    // not on disk: there is nothing for SystemMaxUse to limit
    let storage = state.storage().1;
    if storage != "persistent" {
        // what is in RAM, not `usage`: that counts files an earlier persistent journal left on the disk too
        let held = state.runtime_usage.map(|u| format!(" (it holds {} now)", sys::format_size(u))).unwrap_or_default();
        findings.push(if storage == "none" {
            sys::info("Storage=none: journald keeps no logs at all (logins and OOM kills leave no trace to read)")
        } else {
            sys::info(format!(
                "storage is volatile: the journal is kept in RAM{} and starts empty after every reboot; SystemMaxUse does not \
                 apply (RuntimeMaxUse does). To keep logs on disk: sq linux journal update",
                held
            ))
        });
        // a later file that switched the disk off again is the thing to change, not sq's drop-in
        findings.extend(overridden.into_iter().filter(|f| f.message.starts_with("Storage ")));
        return findings;
    }

    findings.extend(size_findings(state));
    findings.extend(history_findings(state));
    findings.extend(overridden);
    findings
}

/// What `update` writes. `persistent`: keep the journal on disk. `reset_age`: another file sets an age limit that
/// "no age limit" has to switch off (leaving the line out would leave that limit in force; `0` is off). `file_secs`: how long
/// journald writes to one file without sq's drop-in.
pub fn render_dropin(max_use: &str, max_age: &str, persistent: bool, reset_age: bool, file_secs: u64) -> String {
    let mut out =
        String::from("# managed by sq: `sq linux journal update` rewrites this file, delete it to revert to defaults\n[Journal]\n");
    if persistent {
        out.push_str("Storage=persistent\n");
    }
    out.push_str(&format!("SystemMaxUse={}\n", max_use));
    if max_age != "-" {
        out.push_str(&format!("MaxRetentionSec={}\n", max_age));
        if let Some(secs) = sys::parse_timespan(max_age).and_then(|age| file_age(age, file_secs)) {
            out.push_str(&format!("MaxFileSec={}\n", time_arg(secs)));
        }
    } else if reset_age {
        out.push_str("MaxRetentionSec=0\n");
    }
    out
}

/// `journalctl --vacuum-*` for these limits (`-`: none). Never `--rotate`: that closes the file being written, and the
/// newest lines would go with it.
fn clean_commands(size: &str, time: &str) -> Vec<String> {
    let mut options = Vec::new();
    if size != "-" {
        options.push(format!("--vacuum-size={}", size));
    }
    if time != "-" {
        options.push(format!("--vacuum-time={}", time));
    }
    if options.is_empty() { Vec::new() } else { vec![sys::sudo(&format!("journalctl {}", options.join(" ")))] }
}

/// What a cleanup with these limits does: the command, and in plain words which lines go and what stays.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CleanPlan {
    /// Empty: there is nothing it could delete.
    pub cmds: Vec<String>,
    pub notes: Vec<String>,
}

pub fn plan_clean(state: &JournalState, size: &str, time: &str) -> CleanPlan {
    let cmds = clean_commands(size, time);
    if cmds.is_empty() {
        return CleanPlan::default();
    }
    if state.files.is_empty() {
        let note = "deletes whole archived files, the oldest first; the files being written (the newest lines) stay";
        return CleanPlan { cmds, notes: vec![note.to_string()] };
    }
    let (max, age) = (sys::parse_size(size), sys::parse_timespan(time));
    let v = vacuum(&state.files, max, age.map(|a| state.now - a as i64), state.systemd);
    let sum = |archived: bool| state.files.iter().filter(|f| f.archived() == archived).map(|f| f.bytes).sum::<u64>();
    let (archived, active) = (sum(true), sum(false));
    let too_big = max.is_some_and(|m| archived + active - v.bytes > m);
    let mut notes = Vec::new();
    if v.files > 0 {
        notes.push(format!("deletes {}", what_goes(&v, &state.files)));
        let kept = state.files.iter().filter(|f| f.archived()).count() - v.files;
        notes.push(format!(
            "stays: {}{} being written, {} in all",
            if kept > 0 { format!("{} archived and ", kept) } else { String::new() },
            state.files.iter().filter(|f| !f.archived()).count(),
            sys::format_size(archived + active - v.bytes)
        ));
    } else if !too_big {
        notes.push(match max {
            Some(_) => format!("the journal takes {}: that is within {} already", sys::format_size(archived + active), size),
            None => format!("no archived file starts more than {} ago", time),
        });
    }
    if too_big && archived == v.bytes {
        notes.push(format!(
            "the files being written take {}. They hold the newest lines, so they stay: they can't be made smaller without \
             losing those",
            sys::format_size(active)
        ));
        notes.push(
            "for the time to come: sq linux journal update --max-use <size>. journald then writes smaller files (an eighth of the \
             limit); it deletes these big ones too, once it has started new ones, unless the size has room for them"
                .to_string(),
        );
    } else if too_big {
        // systemd before 250 compares only the archived files with the size
        notes.push(format!("a bit more than {} stays: this version of journalctl does not count the files being written", size));
    }
    CleanPlan { cmds: if v.files > 0 { cmds } else { Vec::new() }, notes }
}

/// The size `clean` suggests: what the journal should take on this server anyway. Less costs log history, so that is
/// for the person at the keyboard to say.
pub fn clean_target(state: &JournalState) -> String {
    size_arg(state.max_use().unwrap_or_else(|| suggested_max_use(state)))
}

/// What to know before a size is chosen: how much is there and how far back it goes.
pub fn usage_label(state: &JournalState) -> String {
    let usage = state.usage.as_ref().map(|u| sys::format_size(u.bytes)).unwrap_or_else(|| "unknown".to_string());
    match (state.oldest, state.history()) {
        (Some(oldest), Some(secs)) => format!("{}, goes back {} (to {})", usage, span(secs), sys::local_time(oldest)),
        _ => usage,
    }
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
    let opts = sys::parse_or_exit(CMD, args, &[], sys::REVIEW_FLAGS);
    if opts.help {
        print_help();
        return;
    }
    sys::require_linux(false);
    sys::prepare_root_reads(opts.has("--no-sudo"));
    sys::finish_topic_review("journal", collect_review(), &opts);
}

/// What `update` proposes for the size and the age limit: what is set when that keeps enough, else what sq suggests.
/// `-y` (`keep`) always keeps what is set: a script that runs on every server must not raise limits by itself. The
/// values are in a form the questions take back: 104857600 → 100M.
fn update_defaults(state: &JournalState, keep: bool) -> (String, String) {
    let suggested = suggested_max_use(state);
    let size = state
        .config
        .get("SystemMaxUse")
        .filter(|_| keep || state.max_use().is_some_and(|c| c >= suggested))
        .and_then(|s| sys::normalize_size_input(&s.value).ok().or_else(|| journald_size(&s.value).map(size_arg)))
        .unwrap_or_else(|| size_arg(suggested));
    let age = match state.config.get("MaxRetentionSec").filter(|s| !retention_off(&s.value)) {
        Some(_) if !keep && short_retention(state) => SUGGESTED_AGE.to_string(),
        Some(s) => sys::normalize_time_input(&s.value)
            .ok()
            .or_else(|| sys::parse_timespan(&s.value).map(time_arg))
            .unwrap_or_else(|| "-".to_string()),
        None => "-".to_string(),
    };
    (size, age)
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

    let suggested = suggested_max_use(&state);
    let (size_default, age_default) = update_defaults(&state, opts.yes);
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
    let size_trade = size_trade_off(&state, suggested);
    let size_advice =
        format!("{} here, unless the disk is short of space; less only when the logs go to another server too", size_arg(suggested));
    let Some(max_use) = sys::resolve_value(
        &opts,
        &PromptSpec {
            flag: "--max-use",
            label: "SystemMaxUse",
            about: "the most disk space the journal may use; the oldest log files are deleted to stay below it",
            hint: "200M, 500M, 1G   (units: K M G T)",
            default: size_default,
            kind: ValueKind::Size,
            optional: false,
            now: now("SystemMaxUse", "default (10% of the filesystem, at most 4G)"),
            why: "a break-in or a slow failure is often noticed weeks later: the logs have to go back that far. A limit keeps \
                  a program that writes too much from filling the disk",
            breaks: &size_trade,
            advice: &size_advice,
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
            about: "also delete log files older than this, even when there is space for them",
            hint: "90d, 6month, 1year   ('-' = no age limit)",
            default: age_default,
            kind: ValueKind::Time,
            optional: true,
            now: now("MaxRetentionSec", "none"),
            why: "only for a policy that limits how long logs are kept (privacy): the size limit already protects the disk",
            breaks: "whole files go, by the time of their first line: with 90d, 78 to 90 days are left. With a few days nothing \
                     is left to look at when a break-in is noticed weeks later",
            advice: "- (no age limit), or at least 90d when a policy asks for one",
            ask: "maximum age?",
        },
    ) else {
        println!("{}", color::gray("cancelled: nothing changed"));
        return;
    };

    sys::print_answers();
    // "no age limit" has to switch off a limit that another file sets
    let reset_age = state.config.outside.get("MaxRetentionSec").is_some_and(|s| !retention_off(&s.value));
    // journald applies the new limits the moment it starts, to the files on the disk: those of an earlier time too, when the
    // journal was in RAM until now. What was in RAM becomes a file that begins with its oldest line
    let to_disk = persistent && !on_disk;
    let mut files = if on_disk || to_disk { state.on_disk() } else { Vec::new() };
    if to_disk && let Some(oldest) = state.oldest {
        files.push(JournalFile { log: "system".into(), began: Some(oldest), last: state.now, ..Default::default() });
    }
    let cutoff = sys::parse_timespan(&max_age).map(|a| state.now - a as i64);
    // `-y` keeps an age limit from before, and nobody has said that the newest lines may go for it today
    let nobody_said = on_disk && opts.yes && opts.value("--max-age").is_none() && !state.config.own.contains_key("MaxFileSec");
    let spared = nobody_said.then_some(&files).and_then(|files| began_before(files, cutoff?));
    let file_secs = if spared.is_some() { 0 } else { file_secs(state.config.outside.get("MaxFileSec")) };
    let content = render_dropin(&max_use, &max_age, persistent, reset_age, file_secs);
    let short = sys::parse_timespan(&max_age).is_some_and(|a| (a as i64) < MIN_RETENTION_DAYS * DAY);
    if real && std::fs::read_to_string(DROPIN_PATH).is_ok_and(|c| c == content) && is_applied(&state.config, &max_use, &max_age, persistent)
    {
        println!();
        println!("{} already up to date ({})", color::green("✓"), DROPIN_PATH);
        if short {
            print_short_age_note(&max_age, &state);
        }
        return;
    }

    println!();
    println!("will write {}:", color::cyan(DROPIN_PATH));
    println!("{}", color::gray(&sys::indent(content.trim_end())));
    let mut steps: Vec<(String, &str)> = Vec::new();
    if to_disk && !state.persistent_dir_exists {
        // journald would create the folder closed to the groups that may read the log (adm, systemd-journal)
        steps.push((sys::sudo(&format!("mkdir -p {}", PERSISTENT_DIR)), ""));
        steps.push((sys::sudo(&format!("systemd-tmpfiles --create --prefix {}", PERSISTENT_DIR)), " (who may read it)"));
    }
    let before = steps.len();
    steps.push((sys::sudo("systemctl restart systemd-journald"), ""));
    if to_disk {
        steps.push((sys::sudo("journalctl --flush"), " (moves what is in RAM to the disk)"));
    }
    for (i, (cmd, why)) in steps.iter().enumerate() {
        println!("{} {}{}", if i == 0 { "then:" } else { "     " }, color::yellow(cmd), color::gray(why));
    }
    let goes = vacuum(&files, sys::parse_size(&max_use), cutoff, state.systemd);
    if goes.files > 0 {
        println!("{} the restart deletes {}", color::yellow("⚠"), what_goes(&goes, &files));
    }
    let newest = loses_newest(&state, &files, &max_use, if spared.is_some() { "-" } else { &max_age });
    for (warning, keep) in &newest {
        println!("{} {}", color::yellow("⚠"), warning);
        for line in sys::bullet(4, &color::gray("·"), keep) {
            println!("{}", line);
        }
    }
    if let Some(began) = spared {
        println!(
            "{} the file being written began {} ago: journald deletes it as soon as it starts a new one, because of the age limit \
             that was set before ({}). sq does not make that happen today, so MaxFileSec is left out",
            color::gray("·"),
            span(state.now - began),
            max_age
        );
    }
    if short {
        print_short_age_note(&max_age, &state);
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
    history::after_undo("systemctl restart systemd-journald");
    if goes.files > 0 || !newest.is_empty() {
        history::stays("the log files the new limits deleted are gone");
    }
    if to_disk {
        history::stays(format!("{d} stays, and journald keeps the log there as long as it exists (sudo rm -r {d})", d = PERSISTENT_DIR));
    }
    if let Err(e) = sys::write_root_file(DROPIN_PATH, &content) {
        eprintln!("{} {}", color::bold_red("error:"), e);
        std::process::exit(1);
    }
    println!("{} wrote {}", color::green("✓"), DROPIN_PATH);

    for (cmd, _) in &steps[..before] {
        if !sys::run_shown(cmd) {
            println!("{} that failed: journald creates the folder itself, only root may read the log then", color::yellow("⚠"));
        }
    }
    if !sys::run_shown(&sys::sudo("systemctl restart systemd-journald")) {
        eprintln!("{} failed to restart systemd-journald; the drop-in is written but not active yet.", color::bold_red("error:"));
        std::process::exit(1);
    }
    println!("{} restarted systemd-journald", color::green("✓"));
    // without this the entries of this boot stay in RAM until the next reboot
    let flushed = to_disk && sys::run_shown(&sys::sudo("journalctl --flush"));
    let after = load_state();
    if to_disk {
        println!(
            "{}",
            match moved_to_disk(&after) {
                _ if !flushed =>
                    format!("{} journalctl --flush failed: the entries of this boot stay in RAM until the next reboot", color::yellow("⚠")),
                Ok(done) => format!("{} {}", color::green("✓"), done),
                Err(why) => format!("{} {}", color::yellow("⚠"), why),
            }
        );
    }
    let warnings = override_warnings(&after.config, &max_use, &max_age, persistent);
    for warning in &warnings {
        println!("{} {}", color::yellow("⚠"), warning);
    }
    if warnings.iter().any(|w| w.contains("(overrides ") || w.contains("is still set by")) {
        println!("    {}", color::gray(&format!("a file read after sq's drop-in has the last word: {}", OVERRIDE_HINT)));
    }
    println!();
    util::print(render_show(&after));

    if clean_helps(&after) {
        println!();
        println!(
            "{} usage is still above {}: journald deletes the oldest files as it writes new ones ({} does it now)",
            color::yellow("⚠"),
            max_use,
            color::yellow("sq linux journal clean")
        );
    }
}

/// The journal is well above its limit, and there are archived files `clean` can delete. When only the files being written
/// are left, there is nothing to do: the preview has said what journald does with them.
fn clean_helps(state: &JournalState) -> bool {
    let (Some(usage), Some(limit)) = (state.usage.as_ref(), state.max_use()) else { return false };
    let files = state.on_disk();
    state.storage().1 == "persistent"
        && usage.bytes > limit + slack(limit)
        && (files.is_empty() || vacuum(&files, Some(limit), None, state.systemd).files > 0)
}

/// What a size limit costs and buys here: its share of the disk, and how many days it holds at this server's pace.
fn size_trade_off(state: &JournalState, suggested: u64) -> String {
    let share = state.fs_size.filter(|fs| *fs > 0).map(|fs| {
        let pct = suggested as f64 * 100.0 / fs as f64;
        format!("{} is {:.1}% of this {} disk", size_arg(suggested), pct, sys::format_size(fs))
    });
    let holds = |b: u64, per_day: u64| format!("{} holds about {}", size_arg(b), span((b as f64 / per_day as f64 * DAY as f64) as i64));
    let pace = state.per_day().filter(|p| *p > 0).map(|per_day| {
        let sizes: Vec<String> =
            [state.max_use().filter(|c| *c != suggested), Some(suggested)].into_iter().flatten().map(|b| holds(b, per_day)).collect();
        format!("at this server's pace ({} a day) {}", sys::format_size(per_day), sizes.join(", "))
    });
    let facts: Vec<String> = [share, pace].into_iter().flatten().collect();
    format!(
        "a longer history takes more disk, a small limit holds only days on a busy server{}{}",
        if facts.is_empty() { "" } else { ": " },
        facts.join("; ")
    )
}

/// An age limit of a few days is allowed (a policy may ask for it), but nobody should set or keep it unaware.
fn print_short_age_note(max_age: &str, state: &JournalState) {
    println!(
        "{} MaxRetentionSec={} keeps only the last few days of logs: break-ins are often noticed weeks later",
        color::yellow("⚠"),
        max_age
    );
    println!("    {}", color::gray(&format!("a longer log: {}", update_command(state))));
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
    // `--time` is the older name of `--max-age`
    let opts = parse_or_exit(args, &["--size", "--time", "--max-age"]);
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
    println!("{}  usage {}", color::bold_green("journal"), usage_label(&state));

    // only when asked for: an age limit also deletes the newer lines in the same file, and logs are what is looked at
    // when something is noticed late
    let age_flag = match (opts.value("--max-age"), opts.value("--time")) {
        (Some(a), Some(b)) if a != b => {
            eprintln!("{} --time and --max-age are the same limit: give one of them", color::bold_red("error:"));
            std::process::exit(1);
        }
        (Some(_), _) => Some("--max-age"),
        (None, Some(_)) => Some("--time"),
        (None, None) => None,
    };
    let time = match age_flag {
        Some(flag) => {
            let spec = PromptSpec { flag, label: "age limit", kind: ValueKind::Time, optional: true, ..Default::default() };
            sys::resolve_value(&opts, &spec).unwrap_or_else(|| "-".to_string())
        }
        None => "-".to_string(),
    };
    let usage = state.usage.as_ref().map(|u| u.bytes);
    // with an age limit alone (`--max-age 30d -y`) there is no size to ask for
    let target = clean_target(&state);
    let default = if time == "-" { target.clone() } else { "-".to_string() };
    sys::begin_questions(&opts, &["--size"]);
    let advice = format!("{}: {}", target, if state.max_use().is_some() { "the limit that is set" } else { "enough for this disk" })
        + "; less only when the space is needed today";
    let Some(size) = sys::resolve_value(
        &opts,
        &PromptSpec {
            flag: "--size",
            label: "journal size",
            about: "delete the oldest archived journal files until the journal takes at most this much. Whole files go; the \
                    files being written (the newest lines) stay",
            hint: "200M, 500M, 1G   ('-' = no size limit)",
            default,
            kind: ValueKind::Size,
            optional: true,
            now: usage.map(sys::format_size).unwrap_or_default(),
            why: "frees disk space right away; for a lasting limit: sq linux journal update",
            breaks: "the oldest log lines are gone for good; which ones is shown before anything runs",
            advice: &advice,
            ask: "shrink the journal to?",
        },
    ) else {
        println!("{}", color::gray("cancelled: nothing changed"));
        return;
    };

    sys::print_answers();
    let plan = plan_clean(&state, &size, &time);
    println!();
    if plan.cmds.is_empty() {
        println!("{} nothing to delete", color::green("✓"));
        print_notes(&plan.notes);
        return;
    }
    println!("will run:");
    for c in &plan.cmds {
        println!("  {}", color::yellow(c));
    }
    print_notes(&plan.notes);

    if opts.dry_run {
        println!("{}", color::gray("dry run: nothing changed"));
        return;
    }
    if !opts.yes && !sys::confirm("delete these log files now?") {
        println!("{}", color::gray("cancelled: nothing changed"));
        return;
    }
    if !sys::sudo_validate() {
        std::process::exit(1);
    }

    history::stays("deleted log files are gone");
    for c in &plan.cmds {
        if !sys::run_shown(c) {
            eprintln!("{} command failed: {}", color::bold_red("error:"), c);
            std::process::exit(1);
        }
    }

    let after = load_state();
    println!();
    match (usage, after.usage.as_ref()) {
        (Some(b), Some(a)) => println!(
            "{} usage {} → {} (freed {})",
            color::green("✓"),
            sys::format_size(b),
            color::cyan(&usage_label(&after)),
            sys::format_size(b.saturating_sub(a.bytes))
        ),
        (_, Some(_)) => println!("{} usage now {}", color::green("✓"), color::cyan(&usage_label(&after))),
        _ => println!("{} done", color::green("✓")),
    }
}

/// The notes of a cleanup plan, indented under what they explain.
pub fn print_notes(notes: &[String]) {
    for note in notes {
        for line in sys::bullet(4, &color::gray("·"), note) {
            println!("{}", line);
        }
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
info : show, review, update & clean the system log (systemd-journald): how far back it goes and what it takes
usage: sq linux journal [show|review|update|clean] [options]

{actions}
  show      (default) disk usage, files, how far back the log goes, storage mode & effective journald
            settings with their source files
  review    does the log go back far enough? ⚠ for an age limit under 2 weeks and for a journal that is full
            with less than a week in it (break-ins are often noticed weeks later), or for one that takes the
            whole log at once; the size against its limit and the disk; lines journald skips because it can't
            read the value (500MB, 200m); a journal in RAM
  update    write SystemMaxUse (+ optional MaxRetentionSec) to {DROPIN_PATH}
            and restart systemd-journald; asks for each value, says what they mean on this server and which log
            files the new limits delete. When the journal is kept in RAM, it first asks whether to keep it on
            disk (Storage=persistent)
  clean     delete the oldest log files now: journalctl --vacuum-size=<size>. It shows which lines go before
            anything runs. The files being written stay, so the newest lines are never deleted; when only
            those are left, there is nothing to clean

{update_opts}
  --max-use <size>      SystemMaxUse, e.g. 200M, 500M, 1G   (suggested: 5% of the disk, 100M to 1G, or more when
                        two weeks of logs need it; -y keeps the value that is set)
  --max-age <time>      MaxRetentionSec, e.g. 90d, 6month; '-' = no age limit    (default: current value or '-';
                        90d is suggested for one under 2 weeks; -y keeps the value that is set). MaxFileSec, a
                        seventh of it, goes with it: only whole files are deleted
  --persistent <yes|no> only asked while the journal is not on disk: keep it there (default: yes; no when
                        a config file says Storage=volatile / none)

{clean_opts}
  --size <size>      delete the oldest files until the journal takes at most this much; '-' = skip
                     (default: the limit that is set, or the size sq suggests for this disk)
  --max-age <time>   also delete files that start before this, e.g. 90d. Whole files go: newer lines in the same
                     file too (default: no age limit, not asked; --time is the same option)

{common}
  -y, --yes          no prompts: use flag values or defaults and apply without confirmation
  --dry-run          preview what would change and stop (also runs on macOS)
  --no-sudo          show/review: never ask for the sudo password (falls back to du for disk usage)
  -h, --help         show this help message

{examples}
  sq linux journal
  sq linux journal review
  sq linux journal update
  sq linux journal update --max-use 1G --max-age 90d -y
  sq linux journal clean
  sq linux journal clean --size 500M --dry-run"#
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use sys::Level;

    const NOW: i64 = 1_798_121_100;
    const STOCK: &str = "# /etc/systemd/journald.conf\n[Journal]\n#SystemMaxUse=\n";
    const MACHINE: &str = "0123456789abcdef0123456789abcdef";
    /// A real journal directory (systemd 257): three archived files, and the one being written in the middle of the list.
    const FILES: &str = "\
20424 1798121032 1798121029 /var/log/journal/0123456789abcdef0123456789abcdef/system@ba149a1679fc4487a5efd5fdac5fdf04-000000000000a231-00066361ad4071a4.journal
20424 1798121029 1798121026 /var/log/journal/0123456789abcdef0123456789abcdef/system@ba149a1679fc4487a5efd5fdac5fdf04-0000000000009483-00066361ad11688f.journal
32768 1798121035 1798121034 /var/log/journal/0123456789abcdef0123456789abcdef/system.journal
20424 1798121034 1798121032 /var/log/journal/0123456789abcdef0123456789abcdef/system@ba149a1679fc4487a5efd5fdac5fdf04-000000000000afde-00066361ad60704f.journal
";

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
            fs_size: Some(100 * GIB),
            fs_avail: Some(60 * GIB),
            persistent_dir_exists: true,
            oldest: Some(NOW - 30 * DAY),
            now: NOW,
            ..Default::default()
        }
    }

    /// The finding with this key.
    fn keyed<'a>(f: &'a [Finding], key: &str) -> Option<&'a Finding> {
        f.iter().find(|x| x.key == key)
    }

    #[test]
    fn test_journal_files_and_their_age() {
        let files = parse_files(FILES, MACHINE);
        let first: Vec<Option<i64>> = files.iter().map(|f| f.first).collect();
        assert_eq!(first, [Some(1_798_121_026), Some(1_798_121_029), Some(1_798_121_032), None], "oldest first, the active one last");
        assert_eq!((files[0].bytes, files[0].last, files[0].log.as_str()), (20424 * 512, 1_798_121_029, "system"));
        // the one being written began when it was made, or where the last archived one ends
        assert_eq!(files.iter().map(|f| f.began).collect::<Vec<_>>(), [None, None, None, Some(1_798_121_034)]);
        let unknown = FILES.replace("32768 1798121035 1798121034 ", "32768 1798121099 0 ");
        assert_eq!(parse_files(&unknown, MACHINE)[3].began, Some(1_798_121_034));
        let alone = unknown.lines().nth(2).unwrap();
        assert_eq!(parse_files(alone, MACHINE)[0].began, None);

        // a file that was not closed (a crash) carries the time of the cleanup in its name, not of its first line
        let crashed = format!("32776 1798121035 1798121034 /var/log/journal/{MACHINE}/system@00066361adce6360-f3a86cdbb1016a37.journal~\n");
        let f = parse_files(&crashed, MACHINE);
        assert_eq!((f[0].first, f[0].last), (Some(1_798_121_034), 1_798_121_035));
        // no creation time (0): the last write is the best there is
        assert_eq!(parse_files(&crashed.replace(" 1798121034 ", " 0 "), MACHINE)[0].first, Some(1_798_121_035));

        // the journal of another machine (a cloned disk) and other files are not journald's here
        assert!(parse_files(&FILES.replace(MACHINE, "ffffffffffffffffffffffffffffffff"), MACHINE).is_empty());
        assert_eq!(parse_file_name("user-1000.journal"), Some(("user-1000".into(), None)));
        assert_eq!(
            parse_file_name("user-1000@ba149a1679fc4487a5efd5fdac5fdf04-0000000000009483-00066361ad11688f.journal"),
            Some(("user-1000".into(), Some(1_798_121_026)))
        );
        for other in ["system.journal.bak", "notes.txt", "system@x.journal", "system@zz-1.journal~"] {
            assert_eq!(parse_file_name(other), None, "{}", other);
        }
        assert_eq!(parse_systemd_version("systemd 249 (249.11-0ubuntu3.23)\n+PAM +AUDIT"), Some(249));
        assert_eq!(parse_systemd_version("journalctl: not found"), None);
    }

    /// The same limits, run with the real journalctl of each release on files like these, gave these results.
    #[test]
    fn test_vacuum_deletes_what_journalctl_deletes() {
        let files = parse_files(FILES, MACHINE);
        // 30M: the file being written counts since systemd 250, so the two oldest go
        let v = vacuum(&files, Some(30 * MIB), None, Some(257));
        assert_eq!((v.files, v.until.get("system")), (2, Some(&1_798_121_032)));
        // before that only archived files are counted (29.9M): nothing goes
        assert_eq!(vacuum(&files, Some(30 * MIB), None, Some(249)), Vacuum::default());
        // whatever the size: the file being written stays
        for version in [Some(247), Some(259), None] {
            let v = vacuum(&files, Some(MIB), None, version);
            assert_eq!((v.files, v.bytes), (3, 3 * 20424 * 512));
        }
        // an age limit goes by the first line: the second file has lines newer than the limit, and goes too
        let v = vacuum(&files, None, Some(1_798_121_030), Some(257));
        assert_eq!((v.files, v.until["system"]), (2, 1_798_121_032));
        // both limits, no limit
        assert_eq!(vacuum(&files, Some(GIB), Some(1_798_121_027), Some(257)).files, 1);
        assert_eq!(vacuum(&files, None, None, Some(257)).files, 0);
        // each directory on its own: what is left in RAM does not push files off the disk
        let both = format!("{}{}", FILES, FILES.replace("/var/log/", "/run/log/"));
        assert_eq!(vacuum(&parse_files(&both, MACHINE), Some(46 * MIB), None, Some(257)).files, 0);
    }

    #[test]
    fn test_clean_never_deletes_the_newest_lines() {
        // `--rotate` closes the file being written, and the vacuum then deletes it: a login from a minute ago is gone
        for (size, time) in [("100M", "7d"), ("1G", "-"), ("-", "2w")] {
            assert!(clean_commands(size, time).iter().all(|c| !c.contains("--rotate")), "{} {}", size, time);
        }
        assert!(clean_commands("100M", "-")[0].ends_with("journalctl --vacuum-size=100M"));
        assert!(clean_commands("100M", "7d")[0].ends_with("journalctl --vacuum-size=100M --vacuum-time=7d"));
        assert!(clean_commands("-", "2w")[0].ends_with("journalctl --vacuum-time=2w"));
        assert!(clean_commands("-", "-").is_empty());

        let mut state = state_with(CAT_CONFIG, Some(46 * MIB));
        state.files = parse_files(FILES, MACHINE);
        state.systemd = Some(257);
        let plan = plan_clean(&state, "30M", "-");
        assert_eq!(plan.cmds.len(), 1);
        let goes = format!("deletes 2 of 3 archived files (19.9M): system log up to {}", sys::local_time(1_798_121_032));
        assert_eq!(plan.notes, [goes, "stays: 1 archived and 1 being written, 26.0M in all".to_string()]);

        // more than the archived files can give: they go, and it says that the rest can't
        let plan = plan_clean(&state, "10M", "-");
        assert_eq!(plan.cmds.len(), 1);
        assert!(plan.notes[0].starts_with("deletes all 3 archived files (29.9M)"), "{:?}", plan.notes);
        assert!(plan.notes[2].starts_with("the files being written take 16.0M. They hold the newest lines, so they stay"));
        // only the file being written is left: nothing to run, and what to do instead
        state.files.retain(|f| !f.archived());
        let plan = plan_clean(&state, "10M", "-");
        assert!(plan.cmds.is_empty());
        assert!(plan.notes[0].contains("can't be made smaller without losing those"), "{:?}", plan.notes);
        assert!(plan.notes[1].contains("sq linux journal update --max-use <size>"), "{:?}", plan.notes);
        assert!(plan.notes[1].contains("deletes these big ones too"), "{:?}", plan.notes);
        // small enough already
        let plan = plan_clean(&state, "100M", "-");
        assert_eq!((plan.cmds.len(), plan.notes[0].as_str()), (0, "the journal takes 16.0M: that is within 100M already"));
        let plan = plan_clean(&state, "-", "90d");
        assert_eq!((plan.cmds.len(), plan.notes[0].as_str()), (0, "no archived file starts more than 90d ago"));
        assert_eq!(plan_clean(&state, "-", "-"), CleanPlan::default());

        // an older journalctl leaves more than asked for: said, not hidden
        state.files = parse_files(FILES, MACHINE);
        state.systemd = Some(249);
        let plan = plan_clean(&state, "20M", "-");
        assert!(plan.notes.last().unwrap().starts_with("a bit more than 20M stays"), "{:?}", plan.notes);
        // the files can't be listed (not possible to say which lines go): the rule is
        state.files.clear();
        assert_eq!(
            plan_clean(&state, "20M", "-").notes,
            ["deletes whole archived files, the oldest first; the files being written (the newest lines) stay"]
        );
    }

    #[test]
    fn test_a_limit_below_the_files_being_written() {
        let file = |log: &str, mib: u64| JournalFile { log: log.into(), bytes: mib * MIB, last: NOW, ..Default::default() };
        let files = vec![file("system", 100), file("user-1000", 16)];
        // 116M, and 2 x 6M for the new files
        assert_eq!(loses_active(&files, 50 * MIB, Some(257)), Some((116 * MIB, 200 * MIB)));
        assert_eq!(loses_active(&files, 120 * MIB, Some(257)), Some((116 * MIB, 200 * MIB)));
        assert_eq!(loses_active(&files, 200 * MIB, Some(257)), None);
        // before systemd 250 only the archived files count, these after they are closed
        assert_eq!(loses_active(&files, 120 * MIB, Some(249)), None);
        assert!(loses_active(&files, 100 * MIB, Some(249)).is_some());
        assert_eq!(loses_active(&parse_files(FILES, MACHINE), 30 * MIB, Some(257)), None, "16M and a new one fit");
        assert_eq!(loses_active(&[], MIB, None), None);

        // the review after such an update: nothing to clean, and how to keep the lines
        let mut state = state_with(CAT_CONFIG, Some(290 * MIB));
        state.files = vec![JournalFile { dir: format!("{}/{}", PERSISTENT_DIR, MACHINE), ..file("system", 290) }];
        let f = review(&state);
        let above = f.iter().find(|x| x.message.contains("above the 200M limit")).unwrap();
        assert_eq!(above.level, Level::Info);
        assert!(above.message.contains("deletes these, with the lines up to then (to keep them: sq linux journal update --max-use 300M)"));
        assert!(!clean_helps(&state));
        let old = JournalFile { dir: state.files[0].dir.clone(), first: Some(NOW - 9 * DAY), last: NOW - 5 * DAY, ..file("system", 40) };
        state.files.push(old);
        assert!(clean_helps(&state));
        state.usage = Some(DiskUsage { bytes: 200 * MIB, source: "" });
        assert!(!clean_helps(&state), "within the limit");
    }

    /// `MaxFileSec` closes a file that began long ago at once, and the age limit then takes it with the newest lines.
    #[test]
    fn test_an_age_limit_takes_the_file_being_written() {
        let file = |log: &str, days: i64| JournalFile {
            dir: format!("{}/{}", PERSISTENT_DIR, MACHINE),
            log: log.into(),
            bytes: 24 * MIB,
            began: Some(NOW - days * DAY),
            last: NOW,
            ..Default::default()
        };
        let state = state_with(STOCK, Some(48 * MIB));
        let told = |files: &[JournalFile], max: &str, age: &str| loses_newest(&state, files, max, age);
        let files = [file("system", 20), file("user-1000", 3)];
        let warned = told(&files, "1G", "14d");
        assert_eq!(warned.len(), 1);
        assert_eq!(warned[0].0, "the file being written began 20 days ago, and the age limit is 14d");
        assert!(warned[0].1.contains("deletes it, with every line up to now") && warned[0].1.ends_with("To keep them: --max-age 90d"));
        // young enough, no age limit, or a file that journald has kept for longer than sq's suggestion
        for age in ["30d", "90d", "-", "0"] {
            assert!(told(&files, "1G", age).is_empty(), "{}", age);
        }
        assert!(told(&files[1..], "1G", "14d").is_empty());
        assert!(told(&[file("system", 200)], "1G", "14d")[0].1.ends_with("To keep them: --max-age -"));
        // both limits
        assert_eq!(told(&files, "30M", "14d").len(), 2);

        // the review leads to such an update: it says what that does
        let mut quiet = state_with(&format!("{}\n# {}\n[Journal]\nSystemMaxUse=1G\nMaxRetentionSec=14d\n", STOCK, DROPIN_PATH), None);
        quiet.files = files.to_vec();
        let gone = |state: &JournalState| keyed(&review(state), "lost-at-once").unwrap().details.join("\n");
        assert!(gone(&quiet).contains("the file being written began 20 days ago, so it goes too"), "{}", gone(&quiet));
        quiet.files.remove(0);
        assert!(!gone(&quiet).contains("so it goes too"));
    }

    #[test]
    fn test_is_the_journal_on_disk() {
        let mut state = state_with("# /etc/systemd/journald.conf\n[Journal]\nStorage=persistent\n", None);
        assert!(
            moved_to_disk(&state).unwrap_err().starts_with("the journal is still in RAM: journald could not write to /var/log/journal")
        );
        state.files = parse_files(&FILES.replace("/var/log/", "/run/log/"), MACHINE);
        assert!(moved_to_disk(&state).is_err());
        state.files = parse_files(FILES, MACHINE);
        assert_eq!(moved_to_disk(&state).unwrap(), "the journal is on disk now (/var/log/journal)");
        // only old files are there: an earlier time on the disk
        state.files.retain(JournalFile::archived);
        assert!(moved_to_disk(&state).is_err());
        let volatile = state_with("# /etc/systemd/journald.conf\n[Journal]\nStorage=volatile\n", None);
        assert!(moved_to_disk(&volatile).unwrap_err().starts_with("the journal stays in RAM"));
    }

    #[test]
    fn test_files_that_go_with_an_age_limit() {
        let age = |days: u64| file_age(days * 86_400, DEFAULT_FILE_SECS).map(time_arg);
        assert_eq!([age(90), age(30), age(14), age(7), age(3)].map(Option::unwrap), ["12d", "4d", "2d", "1d", "10h"]);
        assert_eq!(age(365), None, "journald's month is short enough");
        assert_eq!(file_age(1_800, DEFAULT_FILE_SECS), Some(3_600));
        assert_eq!(file_age(90 * 86_400, 7 * 86_400), None, "another file sets a week already");
        assert_eq!(file_age(365 * 86_400, u64::MAX), Some(52 * 86_400), "and `0` there means never");
        let set = |value: &str| Setting { value: value.into(), source: String::new() };
        assert_eq!((file_secs(None), file_secs(Some(&set("1week"))), file_secs(Some(&set("0")))), (DEFAULT_FILE_SECS, 604_800, u64::MAX));
    }

    #[test]
    fn test_review_age_limit_of_a_few_days() {
        // what an older sq wrote: the limit deletes everything after three days, although 76M are free for it
        let sq = |age: &str| format!("{}\n# {}\n[Journal]\nSystemMaxUse=100M\nMaxRetentionSec={}\n", STOCK, DROPIN_PATH, age);
        for age in ["3d", "7d", "1w", "13d", "12h"] {
            let mut state = state_with(&sq(age), Some(24 * MIB));
            state.oldest = Some(NOW - 41 * 3_600);
            let f = review(&state);
            let short = keyed(&f, "short-retention").unwrap_or_else(|| panic!("{} is too short: {:#?}", age, f));
            assert_eq!(short.level, Level::Warn);
            assert_eq!(short.fix.as_deref(), Some("sq linux journal update --max-use 1G --max-age 90d"));
            assert!(!f.iter().any(|x| x.level == Level::Ok && x.message.contains("MaxRetentionSec")), "no check mark: {:#?}", f);
            assert!(short.details[0].contains("the log goes back 41 hours now"), "{:?}", short.details);
        }
        for age in ["14d", "2w", "1month", "90d", "1year"] {
            let files = file_age(sys::parse_timespan(age).unwrap(), DEFAULT_FILE_SECS).map(time_arg).unwrap_or("1month".into());
            let f = review(&state_with(&format!("{}MaxFileSec={}\n", sq(age), files), Some(24 * MIB)));
            assert_eq!(sys::worst_level(&f), Level::Ok, "{}: {:#?}", age, f);
            assert!(f.iter().any(|x| x.message.starts_with("MaxRetentionSec=")));
        }
        // the same limits with journald's month per file: the file of a quiet server is too old the moment it is closed
        for age in ["14d", "2w", "30d", "1month"] {
            let f = review(&state_with(&sq(age), Some(24 * MIB)));
            let gone = keyed(&f, "lost-at-once").unwrap_or_else(|| panic!("{}: {:#?}", age, f));
            assert!(gone.message.contains("one holds up to 30 days here"), "{}", gone.message);
            let keep = time_arg(sys::parse_timespan(age).unwrap());
            assert_eq!(gone.fix, Some(format!("sq linux journal update --max-use 100M --max-age {}", keep)));
        }
        assert!(keyed(&review(&state_with(&sq("90d"), Some(24 * MIB))), "lost-at-once").is_none());
        // a busy server fills a file (12.5M of the 100M) in a day or two: 30 days are nearly 30 days
        let mut busy = state_with(&sq("30d"), Some(95 * MIB));
        busy.oldest = Some(NOW - 10 * DAY);
        assert!(keyed(&review(&busy), "lost-at-once").is_none());
        // set in a file that is read after sq's: the update can't change it, so it is not offered
        let later = format!("{}\n# /etc/systemd/journald.conf.d/99-org.conf\n[Journal]\nMaxRetentionSec=3d\n", STOCK);
        let f = review(&state_with(&later, Some(24 * MIB)));
        let short = keyed(&f, "short-retention").unwrap();
        assert_eq!(short.fix, None);
        assert!(short.details.last().unwrap().contains("99-org.conf is read after sq's drop-in"), "{:?}", short.details);
        assert!(!has_last_word(&Setting { value: "3d".into(), source: "/etc/systemd/journald.conf".into() }));
        assert!(!has_last_word(&Setting { value: "3d".into(), source: "/etc/systemd/journald.conf.d/10-vendor.conf".into() }));
    }

    #[test]
    fn test_review_full_journal_with_a_few_days() {
        let limit = |max: &str| format!("{}\n# {}\n[Journal]\nSystemMaxUse={}\n", STOCK, DROPIN_PATH, max);
        let mut state = state_with(&limit("200M"), Some(190 * MIB));
        state.oldest = Some(NOW - 3 * DAY);
        state.loudest = vec!["dockerd 62%".into()];
        let f = review(&state);
        let short = keyed(&f, "short-history").unwrap();
        assert_eq!(short.level, Level::Warn);
        assert!(short.message.starts_with("the log holds only 3 days: that is all 200.0M has room for"), "{}", short.message);
        // 63M a day: two weeks take 887M, and 1G is what this disk can spare anyway
        assert_eq!(short.fix.as_deref(), Some("sq linux journal update --max-use 1G"));
        assert!(short.details[0].contains("most of the newest lines come from: dockerd 62%"));

        // the same three days in a journal that is not full, or on a server that is three days old: nothing was lost
        state.usage = Some(DiskUsage { bytes: 60 * MIB, source: "" });
        assert!(keyed(&review(&state), "short-history").is_none());
        state.usage = Some(DiskUsage { bytes: 190 * MIB, source: "" });
        state.born = Some(NOW - 3 * DAY - 600);
        let f = review(&state);
        assert_eq!(sys::worst_level(&f), Level::Info, "{:#?}", f);
        assert!(f.iter().any(|x| x.message.starts_with("the log goes back 3 days now, to ")));

        // the age limit is what cuts the log short, not the size: one finding, not two
        let mut aged = state_with(&format!("{}MaxRetentionSec=3d\n", limit("200M")), Some(190 * MIB));
        aged.oldest = Some(NOW - 3 * DAY);
        let f = review(&aged);
        assert!(keyed(&f, "short-retention").is_some() && keyed(&f, "short-history").is_none(), "{:#?}", f);

        // 4G in two days: no limit sq would suggest holds two weeks, so it points at the program that writes so much
        let mut busy = state_with(&limit("4G"), Some(4 * GIB - 50 * MIB));
        busy.oldest = Some(NOW - 2 * DAY);
        let f = review(&busy);
        let short = keyed(&f, "short-history").unwrap();
        assert_eq!(short.fix, None);
        assert!(short.details.last().unwrap().contains("see why that program writes so much"), "{:?}", short.details);

        // a nearly full disk: journald gives up its files for the others, and no size limit changes that
        let mut squeezed = state_with(STOCK, Some(60 * MIB));
        (squeezed.fs_size, squeezed.fs_avail) = (Some(25 * GIB), Some(2 * GIB));
        squeezed.oldest = Some(NOW - 2 * DAY);
        let f = review(&squeezed);
        let short = keyed(&f, "short-history").unwrap();
        assert!(short.message.contains("the disk is nearly full (2.0G free), so journald keeps no more than 60.0M"), "{}", short.message);
        assert_eq!(short.fix.as_deref(), Some("sq linux disk clean"));
    }

    #[test]
    fn test_loudest_programs() {
        let line = |who: &str| format!("{{\"__CURSOR\":\"s=1\",\"SYSLOG_IDENTIFIER\":\"{}\"}}\n", who);
        let out = format!("{}{}{}not json\n", line("dockerd").repeat(12), line("kernel").repeat(7), line("cron"));
        assert_eq!(parse_loudest(&out), ["dockerd 60%", "kernel 35%"]);
        assert!(parse_loudest("").is_empty());
    }

    #[test]
    fn test_suggested_size_and_update_defaults() {
        let size = |gib: u64| size_arg(suggested_size(Some(gib * GIB)));
        assert_eq!(
            [size(1), size(3), size(8), size(10), size(19), size(20), size(500)],
            ["100M", "100M", "400M", "500M", "900M", "1G", "1G"]
        );
        assert_eq!(size_arg(suggested_size(None)), "1G");

        let set = |lines: &str| format!("{}\n# {}\n[Journal]\n{}", STOCK, DROPIN_PATH, lines);
        // the limits of an older sq: `-y` keeps them (scripts), a question suggests the longer log
        let mut old = state_with(&set("SystemMaxUse=100M\nMaxRetentionSec=3d\n"), Some(24 * MIB));
        old.oldest = Some(NOW - 41 * 3_600);
        assert_eq!(update_defaults(&old, true), ("100M".to_string(), "3d".to_string()));
        assert_eq!(update_defaults(&old, false), ("1G".to_string(), "90d".to_string()));
        // a small limit that holds a month does its job: it stays
        let quiet = state_with(&set("SystemMaxUse=209715200\n"), Some(190 * MIB));
        assert_eq!(update_defaults(&quiet, false), ("200M".to_string(), "-".to_string()));
        // nothing is set
        assert_eq!(update_defaults(&state_with(STOCK, Some(16 * MIB)), true), ("1G".to_string(), "-".to_string()));
        // 250M a day: two weeks need more than 1G, and no more than journald would take by default
        let mut busy = state_with(STOCK, Some(750 * MIB));
        busy.oldest = Some(NOW - 3 * DAY);
        assert_eq!(size_arg(suggested_max_use(&busy)), "4G");
        busy.fs_size = Some(30 * GIB);
        assert_eq!(suggested_max_use(&busy), 3 * GIB);

        // the question says what a size means here
        let trade = size_trade_off(&quiet, GIB);
        assert!(trade.contains("1G is 1.0% of this 100.0G disk"), "{}", trade);
        assert!(trade.contains("at this server's pace (6.3M a day) 200M holds about 31 days, 1G holds about 161 days"), "{}", trade);
        assert!(size_trade_off(&JournalState::default(), GIB).ends_with("on a busy server"));
        assert_eq!((span(41 * 3_600), span(3 * DAY), span(1_800)), ("41 hours".into(), "3 days".into(), "30 minutes".into()));
        // a log that began a moment ago
        assert_eq!(span(20), "a minute");
        assert_eq!(clean_target(&quiet), "200M");
        assert_eq!(clean_target(&state_with(STOCK, Some(3 * GIB))), "2G", "3G in 30 days: two weeks of that");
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
        // several add up, the bigger unit first
        assert_eq!(
            (journald_size("1G 500M"), journald_size("1G500M 12"), journald_size("1 G")),
            (Some(1524 * MIB), Some(1524 * MIB + 12), Some(GIB))
        );
        for bad in ["500MB", "200m", "204800k", "100M 50M", "500M 1G", "", "1GiB", "G", "99999999999G", "-1M", "1G M"] {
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
        assert_eq!(bad.key, "ignored-line:SystemMaxUse:95-x.conf");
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
        assert_eq!(sys::worst_level(&at), Level::Ok, "{:#?}", at);
        assert!(at.iter().any(|f| f.level == Level::Ok && f.message.starts_with("disk usage 208.0M is at the 200M limit")));
        let over = review(&state_with(CAT_CONFIG, Some(251 * MIB)));
        assert!(over.iter().any(|f| f.level == Level::Warn && f.message.contains("above the 200M limit")));
        assert_eq!((slack(200 * MIB), slack(16 * MIB)), (50 * MIB, 16 * MIB));
        // far above it, but only files being written are left: `clean` has nothing to delete, so it is not the fix
        let mut lowered = state_with(CAT_CONFIG, Some(251 * MIB));
        lowered.files = parse_files(FILES, MACHINE);
        assert!(keyed(&review(&lowered), "over-limit").is_none(), "files of 46M: the vacuum finds nothing above 200M");
        lowered.files[0].bytes = 180 * MIB;
        assert_eq!(keyed(&review(&lowered), "over-limit").unwrap().fix.as_deref(), Some("sq linux journal clean"));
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
    fn test_review_default_limits_are_fine_while_the_disk_has_room() {
        // a fresh cloud image: nothing to do, whatever the size of its disk
        for (size, avail) in [(3 * GIB, 1800 * MIB), (10 * GIB, 8 * GIB), (100 * GIB, 60 * GIB)] {
            let mut fresh = state_with(STOCK, Some(16 * MIB));
            (fresh.fs_size, fresh.fs_avail) = (Some(size), Some(avail));
            (fresh.oldest, fresh.born) = (Some(NOW - 3_600), Some(NOW - 3_600));
            let f = review(&fresh);
            assert_eq!(sys::worst_level(&f), Level::Info, "{:#?}", f);
            assert!(f.iter().all(|x| x.fix.is_none()));
        }
        let f = review(&state_with(STOCK, Some(2 * GIB)));
        assert_eq!(f[0].level, Level::Info);
        assert!(f[0].message.starts_with("disk usage 2.0G; SystemMaxUse is not set, default 4.0G (10% of 100.0G"), "{}", f[0].message);

        // the same 2G on a disk that runs out of space: a limit is worth it
        let mut tight = state_with(STOCK, Some(2 * GIB));
        (tight.fs_size, tight.fs_avail) = (Some(25 * GIB), Some(4 * GIB));
        let f = review(&tight);
        let open: Vec<&Finding> = f.iter().filter(|x| x.is_open()).collect();
        assert_eq!((open.len(), open[0].key.as_str(), open[0].level), (1, "no-size-limit", Level::Warn), "{:#?}", f);
        assert!(open[0].message.starts_with("the journal takes 2.0G of a disk with 4.0G free and may grow to 2.5G"), "{}", open[0].message);
        assert_eq!(open[0].fix.as_deref(), Some("sq linux journal update --max-use 1G"));
    }

    #[test]
    fn test_review_limit_set_and_within() {
        let state = state_with(CAT_CONFIG, Some(50 * 1024 * 1024));
        let findings = review(&state);
        assert_eq!(sys::worst_level(&findings), Level::Ok);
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
        assert!(findings.iter().any(|f| f.unchecked && f.message.contains("disk usage unknown")));
        let mut closed = state_with(STOCK, Some(16 * MIB));
        (closed.oldest, closed.oldest_unreadable) = (None, true);
        assert!(review(&closed).iter().any(|f| f.unchecked && f.message.starts_with("how far back the log goes could not be read")));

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
        let render = |size, age, persistent, reset| render_dropin(size, age, persistent, reset, DEFAULT_FILE_SECS);
        let with_age = render("200M", "30d", false, true);
        assert!(with_age.starts_with("# managed by sq"));
        assert!(with_age.ends_with("[Journal]\nSystemMaxUse=200M\nMaxRetentionSec=30d\nMaxFileSec=4d\n"), "{}", with_age);
        assert!(render("200M", "1year", false, false).ends_with("MaxRetentionSec=1year\n"));
        let without_age = render("500M", "-", false, false);
        assert!(without_age.contains("SystemMaxUse=500M\n"));
        assert!(!without_age.contains("Sec=") && !without_age.contains("Storage"));
        // "no age limit" while another file sets one: leaving the line out would leave that limit in force
        assert!(render("500M", "-", false, true).ends_with("SystemMaxUse=500M\nMaxRetentionSec=0\n"));
        assert!(render("200M", "-", true, false).contains("[Journal]\nStorage=persistent\nSystemMaxUse=200M\n"));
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
        assert_eq!(over.key, "overridden:SystemMaxUse");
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
    fn test_render_show_lists_sources_and_default_note() {
        let mut state = state_with("# /etc/systemd/journald.conf\n[Journal]\nMaxRetentionSec=7d\n", Some(1024 * 1024));
        state.files = parse_files(FILES, MACHINE);
        let out = render_show(&state);
        assert!(out.contains("3 archived (29.9M), 1 being written (16.0M)"), "{}", out);
        assert!(out.contains("goes back to") && out.contains("(30 days)"));
        assert!(out.contains("1.0M"));
        assert!(out.contains("auto → persistent"));
        assert!(out.contains("not set") && out.contains("default 4.0G (10% of 100.0G filesystem, max 4G)"));
        assert!(out.contains("7d") && out.contains("/etc/systemd/journald.conf"));
    }
}

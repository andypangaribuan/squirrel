/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

use crate::cli::kube::secret_crypto;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TunnelStatus {
    Inactive,
    Connecting,
    Connected,
    Disconnected,
}

impl TunnelStatus {
    #[allow(dead_code)]
    pub fn as_str(&self) -> &'static str {
        match self {
            TunnelStatus::Inactive => "inactive",
            TunnelStatus::Connecting => "connecting",
            TunnelStatus::Connected => "connected",
            TunnelStatus::Disconnected => "disconnected",
        }
    }
}

fn deserialize_port<'de, D>(deserializer: D) -> Result<u16, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum PortOrStr {
        Num(u16),
        Str(String),
    }

    match PortOrStr::deserialize(deserializer)? {
        PortOrStr::Num(n) => Ok(n),
        PortOrStr::Str(s) => s.trim().parse::<u16>().map_err(serde::de::Error::custom),
    }
}

fn deserialize_port_optional<'de, D>(deserializer: D) -> Result<u16, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum PortOrStr {
        Num(u16),
        Str(String),
    }

    match Option::<PortOrStr>::deserialize(deserializer)? {
        Some(PortOrStr::Num(n)) => Ok(n),
        Some(PortOrStr::Str(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() { Ok(0) } else { trimmed.parse::<u16>().map_err(serde::de::Error::custom) }
        }
        None => Ok(0),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelItem {
    #[serde(default)]
    pub id: Option<String>,

    #[serde(rename = "type", alias = "tunnel_type", alias = "tunnel-type")]
    pub tunnel_type: String,

    pub name: String,

    #[serde(default)]
    pub description: String,

    // SSH tunnel specific
    #[serde(default)]
    pub host: Option<String>,

    #[serde(default = "default_local_bind", rename = "local-bind", alias = "local_bind")]
    pub local_bind: String,

    #[serde(deserialize_with = "deserialize_port", rename = "local-port", alias = "local_port")]
    pub local_port: u16,

    #[serde(default = "default_remote_bind", rename = "remote-bind", alias = "remote_bind")]
    pub remote_bind: String,

    #[serde(default, deserialize_with = "deserialize_port_optional", rename = "remote-port", alias = "remote_port")]
    pub remote_port: u16,

    // Docker / gcloud specific
    #[serde(default)]
    pub project: Option<String>,

    #[serde(default)]
    pub zone: Option<String>,

    #[serde(default)]
    pub instance: Option<String>,

    #[serde(default, alias = "username", alias = "ssh_user", alias = "ssh-user")]
    pub user: Option<String>,

    #[serde(default, rename = "ssh-key", alias = "ssh_key", alias = "identity-file", alias = "identity_file", alias = "identity")]
    pub ssh_key: Option<String>,

    #[serde(
        default,
        rename = "service-account-key",
        alias = "service_account_key",
        alias = "service-account",
        alias = "sa_key",
        alias = "sa-key"
    )]
    pub service_account_key: Option<String>,

    #[serde(default)]
    pub image: Option<String>,
}

fn default_local_bind() -> String {
    "127.0.0.1".to_string()
}

fn default_remote_bind() -> String {
    "127.0.0.1".to_string()
}

pub fn safe_name_for_id(id: &str) -> String {
    let cleaned: String = id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' })
        .collect::<String>()
        .trim_matches('-')
        .to_string();

    if cleaned == id && !cleaned.is_empty() {
        return cleaned;
    }

    let digest = Sha256::digest(id.as_bytes());
    let short_hex: String = digest.iter().take(4).map(|b| format!("{:02x}", b)).collect();
    if cleaned.is_empty() { format!("t-{}", short_hex) } else { format!("{}-{}", cleaned, short_hex) }
}

impl TunnelItem {
    pub fn item_id(&self) -> &str {
        if let Some(ref id) = self.id {
            let trimmed = id.trim();
            if !trimmed.is_empty() {
                return trimmed;
            }
        }
        &self.name
    }

    pub fn remote_port(&self) -> u16 {
        if self.remote_port > 0 { self.remote_port } else { self.local_port }
    }

    #[allow(dead_code)]
    pub fn is_ssh(&self) -> bool {
        let t = self.tunnel_type.to_lowercase();
        t == "ssh" || t == "ssh-tunnel" || t.contains("ssh")
    }

    pub fn is_cloud_sql_proxy(&self) -> bool {
        let t = self.tunnel_type.to_lowercase();
        t == "cloud-sql-proxy"
            || t == "cloudsql-proxy"
            || t == "docker-cloud-sql-proxy"
            || t == "docker-cloudsql-proxy"
            || t.contains("cloud-sql")
            || t.contains("cloudsql")
    }

    pub fn is_gcloud(&self) -> bool {
        let t = self.tunnel_type.to_lowercase();
        !self.is_cloud_sql_proxy() && (t.contains("gcloud") || t.contains("google-cloud") || t.contains("iap"))
    }

    pub fn is_docker(&self) -> bool {
        self.is_cloud_sql_proxy() || self.is_gcloud()
    }

    pub fn docker_image(&self) -> String {
        if let Some(ref img) = self.image {
            let trimmed = img.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
        if self.is_cloud_sql_proxy() {
            "gcr.io/cloud-sql-connectors/cloud-sql-proxy:2.26.0".to_string()
        } else {
            "google/cloud-sdk:alpine".to_string()
        }
    }

    pub fn safe_name(&self) -> String {
        safe_name_for_id(self.item_id())
    }

    pub fn matches_query(&self, query: &str) -> bool {
        let q = query.trim().to_lowercase();
        if q.is_empty() {
            return true;
        }
        self.item_id().to_lowercase().contains(&q)
            || self.name.to_lowercase().contains(&q)
            || self.description.to_lowercase().contains(&q)
            || self.tunnel_type.to_lowercase().contains(&q)
            || self.host.as_deref().unwrap_or("").to_lowercase().contains(&q)
            || self.instance.as_deref().unwrap_or("").to_lowercase().contains(&q)
            || self.user.as_deref().unwrap_or("").to_lowercase().contains(&q)
            || self.project.as_deref().unwrap_or("").to_lowercase().contains(&q)
            || self.local_bind.to_lowercase().contains(&q)
            || self.remote_bind.to_lowercase().contains(&q)
            || self.local_port.to_string().contains(&q)
            || self.remote_port().to_string().contains(&q)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveRecord {
    #[serde(default)]
    pub id: String,
    pub name: String,
    pub worker_pid: u32,
    #[serde(default)]
    pub tunnel_pid: Option<u32>,
    #[serde(default)]
    pub is_docker: bool,
    pub status: TunnelStatus,
    #[serde(default)]
    pub updated_at: u64,
    #[serde(default)]
    pub connected_at: Option<u64>,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub retry_count: u32,
}

pub fn format_duration(connected_at: Option<u64>, now: u64) -> String {
    let Some(ts) = connected_at else {
        return "-".to_string();
    };
    if now < ts {
        return "0 seconds".to_string();
    }
    let diff = now - ts;
    if diff < 60 {
        if diff == 1 { "1 second".to_string() } else { format!("{} seconds", diff) }
    } else if diff < 3600 {
        let mins = diff / 60;
        if mins == 1 { "1 minute".to_string() } else { format!("{} minutes", mins) }
    } else if diff < 86400 {
        let hours = diff / 3600;
        if hours == 1 { "1 hour".to_string() } else { format!("{} hours", hours) }
    } else {
        let days = diff / 86400;
        if days == 1 { "1 day".to_string() } else { format!("{} days", days) }
    }
}

pub fn get_home_dir() -> PathBuf {
    std::env::var("HOME").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("/tmp"))
}

pub fn expand_tilde<P: AsRef<Path>>(path: P) -> PathBuf {
    let p = path.as_ref();
    if let Ok(stripped) = p.strip_prefix("~") { get_home_dir().join(stripped) } else { p.to_path_buf() }
}

pub fn tunnel_dir() -> PathBuf {
    get_home_dir().join(".squirrel").join("tunnel")
}

pub fn ssh_config_path() -> PathBuf {
    tunnel_dir().join("ssh-keys.config")
}

pub fn items_path() -> PathBuf {
    tunnel_dir().join("items.json")
}

pub fn active_path() -> PathBuf {
    tunnel_dir().join("active.json")
}

pub fn logs_dir() -> PathBuf {
    tunnel_dir().join("logs")
}

pub const MAX_LOG_LINES: usize = 10_000;
pub const TRIM_LOG_LINES: usize = 5_000;

pub fn trim_log_file<P: AsRef<Path>>(path: P, max_lines: usize, keep_lines: usize) -> std::io::Result<bool> {
    let path = path.as_ref();
    if !path.exists() {
        return Ok(false);
    }

    use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
    let mut file = fs::OpenOptions::new().read(true).write(true).open(path)?;

    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let fd = file.as_raw_fd();
        loop {
            let ret = unsafe { libc::flock(fd, libc::LOCK_EX) };
            if ret == 0 {
                break;
            }
            if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                break;
            }
        }
    }

    let result = (|| -> std::io::Result<bool> {
        let mut reader = BufReader::new(&file);
        let mut lines: Vec<Vec<u8>> = Vec::new();
        let mut buf = Vec::new();
        while reader.read_until(b'\n', &mut buf)? > 0 {
            lines.push(std::mem::take(&mut buf));
        }

        if lines.len() <= max_lines {
            return Ok(false);
        }

        let start_idx = lines.len().saturating_sub(keep_lines);
        let trimmed = &lines[start_idx..];

        file.seek(SeekFrom::Start(0))?;
        let mut writer = std::io::BufWriter::new(&mut file);
        for line in trimmed {
            writer.write_all(line)?;
        }
        writer.flush()?;
        drop(writer);

        let new_len = file.stream_position()?;
        file.set_len(new_len)?;
        file.flush()?;

        Ok(true)
    })();

    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        unsafe {
            libc::flock(file.as_raw_fd(), libc::LOCK_UN);
        }
    }

    result
}

#[allow(dead_code)]
pub fn trim_all_log_files(max_lines: usize, keep_lines: usize) -> std::io::Result<usize> {
    let dir = logs_dir();
    if !dir.exists() {
        return Ok(0);
    }

    let mut count = 0;
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file()
                && path.extension().and_then(|s| s.to_str()) == Some("log")
                && let Ok(true) = trim_log_file(&path, max_lines, keep_lines)
            {
                count += 1;
            }
        }
    }
    Ok(count)
}

pub fn current_timestamp() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn validate_signal_pid(pid: u32) -> Option<i32> {
    if pid <= 1 {
        return None;
    }
    let raw = i32::try_from(pid).ok()?;
    if raw <= 1 { None } else { Some(raw) }
}

/// Text that appears in the command line of every tunnel worker process (`sq tunnel _watch <id>`).
const WORKER_CMD_MARKER: &str = "tunnel _watch";

/// `kill(pid, 0) == 0`: the PID exists and we may signal it.
/// EPERM (another user's process, or init) is never treated as alive.
fn signal_zero_ok(pid: u32) -> bool {
    let Some(raw) = validate_signal_pid(pid) else {
        return false;
    };
    unsafe { libc::kill(raw, 0) == 0 }
}

/// One `ps` call for several PIDs: `(pid, stat, command)` per process that still exists.
/// Returns `None` when `ps` cannot be run, so callers can fall back to `kill(pid, 0)`.
#[cfg(unix)]
fn ps_snapshot(pids: &[u32]) -> Option<Vec<(u32, String, String)>> {
    let list = pids.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",");
    let out = std::process::Command::new("ps")
        .args(["-ww", "-o", "pid=,stat=,command=", "-p", &list])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;

    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut rows = Vec::new();
    for line in stdout.lines() {
        let mut parts = line.split_whitespace();
        let (Some(pid_s), Some(stat)) = (parts.next(), parts.next()) else { continue };
        let Ok(pid) = pid_s.parse::<u32>() else { continue };
        rows.push((pid, stat.to_string(), parts.collect::<Vec<_>>().join(" ")));
    }

    // `ps -p` exits 1 when none of the PIDs exist: that is an empty snapshot, not a failure.
    if !out.status.success() && rows.is_empty() && out.status.code() != Some(1) {
        return None;
    }
    Some(rows)
}

/// Returns the subset of `pids` that are live (non-zombie) `sq tunnel _watch` worker processes.
///
/// PIDs in `active.json` can outlive their worker (reboot, crash, `kill -9`) and the OS may hand the
/// same PID to an unrelated process, so a PID only counts as a worker when its command line says so.
/// Uses a single `ps` call for all PIDs.
pub fn live_worker_pids<I: IntoIterator<Item = u32>>(pids: I) -> HashSet<u32> {
    let mut candidates: Vec<u32> = pids.into_iter().filter(|&p| signal_zero_ok(p)).collect();
    candidates.sort_unstable();
    candidates.dedup();
    if candidates.is_empty() {
        return HashSet::new();
    }

    #[cfg(unix)]
    {
        match ps_snapshot(&candidates) {
            Some(rows) => rows
                .into_iter()
                .filter(|(pid, stat, cmd)| candidates.contains(pid) && !stat.starts_with('Z') && cmd.contains(WORKER_CMD_MARKER))
                .map(|(pid, _, _)| pid)
                .collect(),
            // `ps` unavailable: best effort with kill(pid, 0) only
            None => candidates.into_iter().collect(),
        }
    }
    #[cfg(not(unix))]
    {
        candidates.into_iter().collect()
    }
}

/// True when `pid` is a live tunnel worker process (see [`live_worker_pids`]).
pub fn is_worker_alive(pid: u32) -> bool {
    live_worker_pids([pid]).contains(&pid)
}

/// Live worker PIDs among the given active records (one `ps` call).
pub fn live_workers_in(active: &BTreeMap<String, ActiveRecord>) -> HashSet<u32> {
    live_worker_pids(active.values().map(|r| r.worker_pid))
}

/// True when `pid` is still a live tunnel child process (`ssh ...` or `docker run ...`) rather than an
/// unrelated process that reused the PID.
pub fn is_tunnel_child_alive(pid: u32) -> bool {
    if !signal_zero_ok(pid) {
        return false;
    }
    #[cfg(unix)]
    {
        match ps_snapshot(&[pid]) {
            Some(rows) => rows.iter().any(|(p, stat, cmd)| {
                let program = cmd.split_whitespace().next().unwrap_or("");
                let base = program.rsplit('/').next().unwrap_or(program);
                *p == pid && !stat.starts_with('Z') && matches!(base, "ssh" | "docker")
            }),
            None => true,
        }
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// HOME value for which [`ensure_dirs_and_templates`] already succeeded in this process.
static DIRS_READY_FOR_HOME: Mutex<Option<String>> = Mutex::new(None);

/// Creates and validates `~/.squirrel/tunnel` (+ templates) once per process instead of on every
/// config read/write (the TUI and workers read config several times per second).
pub fn ensure_dirs_and_templates() -> Result<(), String> {
    let home = std::env::var("HOME").unwrap_or_default();
    let mut ready = DIRS_READY_FOR_HOME.lock().unwrap_or_else(|e| e.into_inner());
    if ready.as_deref() == Some(home.as_str()) {
        return Ok(());
    }
    ensure_dirs_and_templates_uncached()?;
    *ready = Some(home);
    Ok(())
}

fn ensure_dirs_and_templates_uncached() -> Result<(), String> {
    let home = std::env::var("HOME").map_err(|_| "HOME environment variable is not set".to_string())?;
    let home_path = PathBuf::from(home.trim());
    if home.trim().is_empty() || !home_path.is_absolute() {
        return Err("HOME environment variable must be an absolute path".to_string());
    }

    let sq_dir = home_path.join(".squirrel");
    let dir = sq_dir.join("tunnel");
    let ldir = dir.join("logs");

    for p in [&sq_dir, &dir, &ldir] {
        if let Ok(meta) = fs::symlink_metadata(p)
            && meta.file_type().is_symlink()
        {
            return Err(format!("Refusing to use symlinked tunnel directory '{}'", p.display()));
        }
    }

    fs::create_dir_all(&dir).map_err(|e| format!("Failed to create directory {}: {}", dir.display(), e))?;
    fs::create_dir_all(&ldir).map_err(|e| format!("Failed to create logs directory {}: {}", ldir.display(), e))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let my_uid = unsafe { libc::getuid() };
        for p in [&sq_dir, &dir, &ldir] {
            let meta = fs::symlink_metadata(p).map_err(|e| format!("Failed to inspect {}: {}", p.display(), e))?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!("Refusing to use non-directory or symlink '{}'", p.display()));
            }
            if meta.uid() != my_uid {
                return Err(format!("Refusing to use '{}' owned by uid {} (expected {})", p.display(), meta.uid(), my_uid));
            }
            let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o700));
        }
    }

    let ssh_cfg = ssh_config_path();
    if !ssh_cfg.exists() {
        let content = r#"# Squirrel SSH Tunnel Configuration
# Add your SSH host configs here. For example:
#
# Host remote-server
#     User super-user
#     Hostname remote-server.open.com
#     IdentityFile ~/.ssh/super.ssh.key
#     IdentitiesOnly yes
#     ProxyCommand /opt/homebrew/bin/cloudflared access ssh --hostname %h
"#;
        let _ = secret_crypto::atomic_write_file(&ssh_cfg, content.as_bytes(), Some(0o600));
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&ssh_cfg, fs::Permissions::from_mode(0o600));
        }
    }

    let items_file = items_path();
    if !items_file.exists() {
        let sample_items = r#"[
  {
    "id": "db_gate_main_01",
    "type": "ssh-tunnel",
    "name": "db gate main",
    "description": "database main on gateway server",
    "host": "remote-server",
    "local-bind": "127.0.0.1",
    "local-port": 5002,
    "remote-bind": "192.168.1.10",
    "remote-port": 5432
  }
]
"#;
        let _ = secret_crypto::atomic_write_file(&items_file, sample_items.as_bytes(), Some(0o600));
    }

    let active_file = active_path();
    if !active_file.exists() {
        let _ = secret_crypto::atomic_write_file(&active_file, b"{}\n", Some(0o600));
    }

    Ok(())
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ItemsFileFormat {
    List(Vec<TunnelItem>),
    Single(Box<TunnelItem>),
    Wrapped { items: Vec<TunnelItem> },
}

pub fn load_items() -> Result<Vec<TunnelItem>, String> {
    ensure_dirs_and_templates()?;
    let path = items_path();
    if !path.exists() {
        return Ok(Vec::new());
    }

    let content = fs::read_to_string(&path).map_err(|e| format!("Failed to read {}: {}", path.display(), e))?;

    let trimmed = content.trim();
    if trimmed.is_empty() || trimmed == "[]" || trimmed == "{}" {
        return Ok(Vec::new());
    }

    match serde_json::from_str::<ItemsFileFormat>(trimmed) {
        Ok(ItemsFileFormat::List(list)) => Ok(list),
        Ok(ItemsFileFormat::Single(item)) => Ok(vec![*item]),
        Ok(ItemsFileFormat::Wrapped { items }) => Ok(items),
        Err(e) => Err(format!("Failed to parse {}: {}", path.display(), e)),
    }
}

pub fn active_lock_path() -> PathBuf {
    tunnel_dir().join(".active.lock")
}

#[cfg(unix)]
struct FileLock {
    file: fs::File,
}

#[cfg(unix)]
impl FileLock {
    fn acquire_exclusive(path: &Path) -> Result<Self, String> {
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .map_err(|e| format!("Failed to open lock file {}: {}", path.display(), e))?;

        use std::os::unix::io::AsRawFd;
        let fd = file.as_raw_fd();
        loop {
            let ret = unsafe { libc::flock(fd, libc::LOCK_EX) };
            if ret == 0 {
                break;
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(format!("Failed to acquire exclusive lock on {}: {}", path.display(), err));
        }
        Ok(Self { file })
    }

    fn acquire_shared(path: &Path) -> Result<Self, String> {
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .map_err(|e| format!("Failed to open lock file {}: {}", path.display(), e))?;

        use std::os::unix::io::AsRawFd;
        let fd = file.as_raw_fd();
        loop {
            let ret = unsafe { libc::flock(fd, libc::LOCK_SH) };
            if ret == 0 {
                break;
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(format!("Failed to acquire shared lock on {}: {}", path.display(), err));
        }
        Ok(Self { file })
    }
}

#[cfg(unix)]
impl Drop for FileLock {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        let fd = self.file.as_raw_fd();
        unsafe {
            libc::flock(fd, libc::LOCK_UN);
        }
    }
}

#[cfg(not(unix))]
struct FileLock;
#[cfg(not(unix))]
impl FileLock {
    fn acquire_exclusive(_path: &Path) -> Result<Self, String> {
        Ok(Self)
    }
    fn acquire_shared(_path: &Path) -> Result<Self, String> {
        Ok(Self)
    }
}

fn load_active_unlocked() -> Result<BTreeMap<String, ActiveRecord>, String> {
    let path = active_path();
    if !path.exists() {
        return Ok(BTreeMap::new());
    }

    let content = fs::read_to_string(&path).map_err(|e| format!("Failed to read {}: {}", path.display(), e))?;

    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Ok(BTreeMap::new());
    }

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum ActiveFormat {
        Map(BTreeMap<String, ActiveRecord>),
        List(Vec<ActiveRecord>),
    }

    match serde_json::from_str::<ActiveFormat>(trimmed) {
        Ok(ActiveFormat::Map(m)) => Ok(m),
        Ok(ActiveFormat::List(l)) => Ok(l
            .into_iter()
            .map(|r| {
                let key = if !r.id.is_empty() { r.id.clone() } else { r.name.clone() };
                (key, r)
            })
            .collect()),
        Err(e) => Err(format!("Failed to parse {}: {}", path.display(), e)),
    }
}

fn save_active_unlocked(records: &BTreeMap<String, ActiveRecord>) -> Result<(), String> {
    let path = active_path();
    let mut json = serde_json::to_string_pretty(records).map_err(|e| format!("Failed to serialize active records: {}", e))?;
    json.push('\n');

    // Skip disk write if file content is already identical
    if let Ok(existing) = fs::read_to_string(&path)
        && existing == json
    {
        return Ok(());
    }

    secret_crypto::atomic_write_file(&path, json.as_bytes(), Some(0o600))
}

pub fn modify_active<F, R>(f: F) -> Result<R, String>
where
    F: FnOnce(&mut BTreeMap<String, ActiveRecord>) -> R,
{
    ensure_dirs_and_templates()?;
    let _lock = FileLock::acquire_exclusive(&active_lock_path())?;
    let mut records = load_active_unlocked()?;
    let res = f(&mut records);
    save_active_unlocked(&records)?;
    Ok(res)
}

pub fn load_active() -> Result<BTreeMap<String, ActiveRecord>, String> {
    ensure_dirs_and_templates()?;
    let _lock = FileLock::acquire_shared(&active_lock_path())?;
    load_active_unlocked()
}

#[allow(dead_code)]
pub fn save_active(records: &BTreeMap<String, ActiveRecord>) -> Result<(), String> {
    modify_active(|cur| {
        *cur = records.clone();
    })
}

/// Status of one tunnel item. `live` is the set of live worker PIDs (from [`live_workers_in`]), computed
/// once by the caller so rendering a list never spawns a process per row.
pub fn get_item_status(
    id_or_name: &str,
    active: &BTreeMap<String, ActiveRecord>,
    live: &HashSet<u32>,
) -> (TunnelStatus, Option<ActiveRecord>) {
    let rec = active
        .get(id_or_name)
        .or_else(|| active.values().find(|r| r.id == id_or_name))
        .or_else(|| active.values().find(|r| r.name == id_or_name));
    if let Some(record) = rec {
        if live.contains(&record.worker_pid) { (record.status, Some(record.clone())) } else { (TunnelStatus::Inactive, None) }
    } else {
        (TunnelStatus::Inactive, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_user_example_items_json() {
        let json = r#"{
  "type": "ssh-tunnel",
  "name": "db gate main",
  "description": "database main on gateway server",
  "host": "dc-gateway",
  "local-bind": "127.0.0.1",
  "local-port": 35310,
  "remote-bind": "192.168.1.10",
  "remote-port": 5432
}"#;
        let parsed: ItemsFileFormat = serde_json::from_str(json).expect("Failed to parse user example");
        let items = match parsed {
            ItemsFileFormat::Single(i) => vec![*i],
            ItemsFileFormat::List(l) => l,
            ItemsFileFormat::Wrapped { items } => items,
        };
        assert_eq!(items.len(), 1);
        let item = &items[0];
        assert_eq!(item.name, "db gate main");
        assert_eq!(item.item_id(), "db gate main");
        assert_eq!(item.tunnel_type, "ssh-tunnel");
        assert_eq!(item.host, Some("dc-gateway".to_string()));
        assert_eq!(item.local_bind, "127.0.0.1");
        assert_eq!(item.local_port, 35310);
        assert_eq!(item.remote_bind, "192.168.1.10");
        assert_eq!(item.remote_port, 5432);
        assert!(item.is_ssh());
        assert!(item.safe_name().starts_with("db-gate-main-"));
        assert_ne!(safe_name_for_id("db gate main"), safe_name_for_id("db-gate-main"));
        assert_ne!(safe_name_for_id("db/gate/main"), safe_name_for_id("db gate main"));
        assert_eq!(safe_name_for_id("db_v3_id_stg_01"), "db_v3_id_stg_01");
        assert!(!safe_name_for_id("../../etc/passwd").contains('/'));
        assert!(!safe_name_for_id("../../etc/passwd").contains(".."));
    }

    #[test]
    fn test_validate_signal_pid_rejects_dangerous_pids() {
        assert_eq!(validate_signal_pid(0), None);
        assert_eq!(validate_signal_pid(1), None);
        assert_eq!(validate_signal_pid(u32::MAX), None);
        assert_eq!(validate_signal_pid((i32::MAX as u32) + 1), None);
        assert_eq!(validate_signal_pid(424242), Some(424242));
    }

    #[test]
    fn test_parse_item_with_id() {
        let json = r#"{
  "id": "db_v3_id_stg_01",
  "type": "ssh-tunnel",
  "name": "v3-db id",
  "description": "v3 database staging for indonesia",
  "host": "dc-gateway",
  "local-bind": "127.0.0.1",
  "local-port": 35511,
  "remote-bind": "id3-stg",
  "remote-port": 6541
}"#;
        let parsed: ItemsFileFormat = serde_json::from_str(json).expect("Failed to parse item with id");
        let items = match parsed {
            ItemsFileFormat::Single(i) => vec![*i],
            _ => panic!("Expected single item"),
        };
        assert_eq!(items[0].id, Some("db_v3_id_stg_01".to_string()));
        assert_eq!(items[0].item_id(), "db_v3_id_stg_01");
        assert_eq!(items[0].safe_name(), "db_v3_id_stg_01");
    }

    #[test]
    fn test_parse_items_array_and_ports_as_strings() {
        let json = r#"[
  {
    "type": "ssh-tunnel",
    "name": "db gate 1",
    "host": "dc-gateway",
    "local_bind": "127.0.0.1",
    "local_port": "35310",
    "remote_bind": "192.168.1.10",
    "remote_port": "5432"
  },
  {
    "id": "gcp_tunnel_01",
    "type": "docker-gcloud-tunnel",
    "name": "gcp tunnel",
    "project": "my-proj",
    "zone": "asia-southeast2-a",
    "instance": "bastion",
    "service_account_key": "~/.ssh/sa.json",
    "local-port": 3306,
    "remote-port": 3306
  }
]"#;
        let parsed: ItemsFileFormat = serde_json::from_str(json).expect("Failed to parse array");
        let items = match parsed {
            ItemsFileFormat::List(l) => l,
            _ => panic!("Expected list"),
        };
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].local_port, 35310);
        assert_eq!(items[1].local_port, 3306);
        assert_eq!(items[1].item_id(), "gcp_tunnel_01");
        assert!(items[1].is_gcloud());
        assert_eq!(items[1].safe_name(), "gcp_tunnel_01");
    }

    #[test]
    fn test_active_json_roundtrip_with_id_key() {
        let mut map = BTreeMap::new();
        map.insert(
            "db_v3_id_stg_01".to_string(),
            ActiveRecord {
                id: "db_v3_id_stg_01".to_string(),
                name: "v3-db id".to_string(),
                worker_pid: 999999,
                tunnel_pid: Some(1000000),
                is_docker: false,
                status: TunnelStatus::Connected,
                updated_at: 1728891234,
                connected_at: Some(1728891200),
                last_error: None,
                retry_count: 0,
            },
        );

        let json = serde_json::to_string(&map).unwrap();
        let deserialized: BTreeMap<String, ActiveRecord> = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.len(), 1);
        let rec = deserialized.get("db_v3_id_stg_01").unwrap();
        assert_eq!(rec.id, "db_v3_id_stg_01");
        assert_eq!(rec.name, "v3-db id");
        assert_eq!(rec.status, TunnelStatus::Connected);
        assert_eq!(rec.status.as_str(), "connected");
        assert_eq!(rec.worker_pid, 999999);
        assert_eq!(rec.connected_at, Some(1728891200));
    }

    #[test]
    fn test_active_json_keys_are_sorted() {
        let mut map = BTreeMap::new();
        map.insert(
            "z_tunnel".to_string(),
            ActiveRecord {
                id: "z_tunnel".to_string(),
                name: "z tunnel".to_string(),
                worker_pid: 1001,
                tunnel_pid: None,
                is_docker: false,
                status: TunnelStatus::Connected,
                updated_at: 100,
                connected_at: Some(100),
                last_error: None,
                retry_count: 0,
            },
        );
        map.insert(
            "a_tunnel".to_string(),
            ActiveRecord {
                id: "a_tunnel".to_string(),
                name: "a tunnel".to_string(),
                worker_pid: 1002,
                tunnel_pid: None,
                is_docker: false,
                status: TunnelStatus::Connecting,
                updated_at: 100,
                connected_at: None,
                last_error: None,
                retry_count: 0,
            },
        );

        let json = serde_json::to_string_pretty(&map).unwrap();
        let pos_a = json.find("a_tunnel").unwrap();
        let pos_z = json.find("z_tunnel").unwrap();
        assert!(pos_a < pos_z, "Keys must be serialized in sorted alphabetical order");
    }

    #[test]
    fn test_format_duration() {
        assert_eq!(format_duration(None, 1000), "-");
        assert_eq!(format_duration(Some(1000), 1000), "0 seconds");
        assert_eq!(format_duration(Some(1000), 1001), "1 second");
        assert_eq!(format_duration(Some(1000), 1010), "10 seconds");
        assert_eq!(format_duration(Some(1000), 1059), "59 seconds");
        assert_eq!(format_duration(Some(1000), 1060), "1 minute");
        assert_eq!(format_duration(Some(1000), 1120), "2 minutes");
        assert_eq!(format_duration(Some(1000), 4599), "59 minutes");
        assert_eq!(format_duration(Some(1000), 4600), "1 hour");
        assert_eq!(format_duration(Some(1000), 15400), "4 hours");
        assert_eq!(format_duration(Some(1000), 87399), "23 hours");
        assert_eq!(format_duration(Some(1000), 87400), "1 day");
        assert_eq!(format_duration(Some(1000), 173800), "2 days");
        assert_eq!(format_duration(Some(1000), 865000), "10 days");
    }

    #[test]
    fn test_parse_cloud_sql_proxy_item() {
        let json = r#"{
  "id": "prod_cloudsql",
  "type": "cloud-sql-proxy",
  "name": "prod cloud sql",
  "instance": "my-project:asia-southeast2:my-db",
  "service-account-key": "~/.ssh/sa.json",
  "local-port": 5432
}"#;
        let parsed: ItemsFileFormat = serde_json::from_str(json).expect("Failed to parse cloud-sql-proxy item");
        let items = match parsed {
            ItemsFileFormat::Single(i) => vec![*i],
            _ => panic!("Expected single item"),
        };
        let item = &items[0];
        assert!(item.is_cloud_sql_proxy());
        assert!(item.is_docker());
        assert!(!item.is_gcloud());
        assert_eq!(item.remote_port(), 5432);
        assert_eq!(item.docker_image(), "gcr.io/cloud-sql-connectors/cloud-sql-proxy:2.26.0");
    }

    #[test]
    fn test_cloud_sql_proxy_custom_image() {
        let json = r#"{
  "id": "prod_cloudsql",
  "type": "cloud-sql-proxy",
  "name": "prod cloud sql",
  "instance": "my-project:asia-southeast2:my-db",
  "image": "gcr.io/cloud-sql-connectors/cloud-sql-proxy:2.25.0",
  "local-port": 5432,
  "remote-port": 5433
}"#;
        let parsed: ItemsFileFormat = serde_json::from_str(json).expect("Failed to parse cloud-sql-proxy item");
        let items = match parsed {
            ItemsFileFormat::Single(i) => vec![*i],
            _ => panic!("Expected single item"),
        };
        let item = &items[0];
        assert_eq!(item.remote_port(), 5433);
        assert_eq!(item.docker_image(), "gcr.io/cloud-sql-connectors/cloud-sql-proxy:2.25.0");
    }

    #[test]
    fn test_get_item_status_with_duplicate_name() {
        let mut active = BTreeMap::new();
        active.insert(
            "db_v2_id_prod_01_bastion".to_string(),
            ActiveRecord {
                id: "db_v2_id_prod_01_bastion".to_string(),
                name: "db2 prod main".to_string(),
                worker_pid: std::process::id(),
                tunnel_pid: None,
                is_docker: true,
                status: TunnelStatus::Connected,
                updated_at: 1000,
                connected_at: Some(1000),
                last_error: None,
                retry_count: 0,
            },
        );

        let live: HashSet<u32> = [std::process::id()].into_iter().collect();

        // Querying the inactive item that has the same name
        let (status_direct, _) = get_item_status("db_v2_id_prod_01", &active, &live);
        assert_eq!(status_direct, TunnelStatus::Inactive, "Item db_v2_id_prod_01 must be inactive");

        // Querying the active bastion item
        let (status_bastion, rec) = get_item_status("db_v2_id_prod_01_bastion", &active, &live);
        assert_eq!(status_bastion, TunnelStatus::Connected, "Bastion item must be connected");
        assert_eq!(rec.unwrap().id, "db_v2_id_prod_01_bastion");

        // A record whose worker PID is not live is reported as inactive
        let (status_dead, rec_dead) = get_item_status("db_v2_id_prod_01_bastion", &active, &HashSet::new());
        assert_eq!(status_dead, TunnelStatus::Inactive);
        assert!(rec_dead.is_none());
    }

    #[test]
    fn test_live_worker_pids_requires_worker_command_line() {
        // The test binary is alive but is not an `sq tunnel _watch` worker, so it must not count as one
        // (this is what protects against killing an unrelated process that reused a stale PID).
        let me = std::process::id();
        assert!(!live_worker_pids([me]).contains(&me));
        assert!(!is_worker_alive(me));
        assert!(!is_worker_alive(0));
        assert!(!is_worker_alive(1));
        assert!(!is_worker_alive(u32::MAX));
        assert!(!is_tunnel_child_alive(me));
    }

    #[cfg(unix)]
    #[test]
    fn test_live_worker_pids_accepts_worker_process() {
        // A process whose command line carries the worker marker is recognised as a live worker.
        // `; true` keeps sh from exec-ing sleep, so its argv (`sh -c ... sq tunnel _watch fake-id`) stays visible.
        let mut child =
            std::process::Command::new("sh").args(["-c", "sleep 5; true", "sq", "tunnel", "_watch", "fake-id"]).spawn().expect("spawn sh");
        let pid = child.id();
        std::thread::sleep(std::time::Duration::from_millis(100));
        let live = live_worker_pids([pid, std::process::id()]);
        let _ = child.kill();
        let _ = child.wait();
        assert!(live.contains(&pid), "process with worker command line must be live");
        assert!(!live.contains(&std::process::id()));
    }

    #[test]
    fn test_trim_log_file_when_exceeding_max_lines() {
        let temp_dir = std::env::temp_dir().join(format!("sq_test_logs_{}", std::process::id()));
        let _ = fs::create_dir_all(&temp_dir);
        let log_file = temp_dir.join("test_trim.log");

        // Write 15 lines
        let mut content = String::new();
        for i in 1..=15 {
            content.push_str(&format!("log line {}\n", i));
        }
        fs::write(&log_file, &content).unwrap();

        // Max 10 lines, trim to 5
        let trimmed = trim_log_file(&log_file, 10, 5).unwrap();
        assert!(trimmed, "File should have been trimmed");

        let after = fs::read_to_string(&log_file).unwrap();
        let lines: Vec<&str> = after.lines().collect();
        assert_eq!(lines.len(), 5, "Must have exactly 5 lines remaining");
        assert_eq!(lines[0], "log line 11", "Oldest lines must be removed, first line should be line 11");
        assert_eq!(lines[4], "log line 15", "Last line should be line 15");

        // Running trim again should do nothing since 5 <= 10
        let trimmed_again = trim_log_file(&log_file, 10, 5).unwrap();
        assert!(!trimmed_again, "File should not be trimmed again");

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_parse_gcloud_tunnel_with_user_and_ssh_key() {
        let json = r#"{
            "id": "gcp_bastion_tunnel",
            "type": "docker-gcloud-tunnel",
            "name": "bastion custom user",
            "project": "my-proj",
            "zone": "asia-southeast1-a",
            "instance": "bastion-vm",
            "user": "apangaribuan",
            "ssh-key": "~/.ssh/google_compute_engine",
            "service-account-key": "~/.ssh/sa.json",
            "local-port": 5002,
            "remote-bind": "10.0.0.5",
            "remote-port": 5432
        }"#;

        let item: TunnelItem = serde_json::from_str(json).expect("Failed to parse tunnel item");
        assert_eq!(item.user.as_deref(), Some("apangaribuan"));
        assert_eq!(item.ssh_key.as_deref(), Some("~/.ssh/google_compute_engine"));
        assert_eq!(item.service_account_key.as_deref(), Some("~/.ssh/sa.json"));
        assert!(item.matches_query("apangaribuan"));
        assert!(item.matches_query("bastion-vm"));
    }
}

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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TunnelStatus {
    #[default]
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

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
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

    /// Docker tunnels: `host` or `bridge`. Without it sq takes the host's network where Docker can share it.
    #[serde(default)]
    pub network: Option<String>,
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

    pub fn is_ssh(&self) -> bool {
        self.tunnel_type.to_lowercase().contains("ssh")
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

    /// `127.0.0.1:5432`, as it is written in `items.json`.
    pub fn local_address(&self) -> String {
        format!("{}:{}", self.local_bind, self.local_port)
    }

    /// Where the tunnel leads to; the Cloud SQL proxy finds the address itself.
    pub fn remote_address(&self) -> String {
        if self.is_cloud_sql_proxy() { format!(":{}", self.remote_port()) } else { format!("{}:{}", self.remote_bind, self.remote_port()) }
    }

    pub fn target(&self) -> &str {
        self.host.as_deref().or(self.instance.as_deref()).unwrap_or("-")
    }

    /// The local address for `ssh -L` and `docker -p`: a name Docker does not take is replaced, IPv6 gets its brackets.
    pub fn bind_address(&self) -> String {
        match self.local_bind.trim() {
            "" | "*" => "0.0.0.0".to_string(),
            b if b.eq_ignore_ascii_case("localhost") => "127.0.0.1".to_string(),
            b => bracketed(b),
        }
    }

    pub fn remote_host(&self) -> String {
        bracketed(&self.remote_bind)
    }

    pub fn container_name(&self) -> String {
        format!("sq-tunnel-{}", self.safe_name())
    }

    /// What in `items.json` keeps this tunnel from ever working, however often it is tried.
    pub fn problem(&self) -> Option<String> {
        if self.local_port == 0 {
            return Some("local-port is 0".to_string());
        }
        if !self.is_docker() {
            let host = self.host.as_deref().unwrap_or(&self.name);
            if host.is_empty() || host.starts_with('-') {
                return Some(format!("invalid SSH host '{}'", host));
            }
            return (self.host.is_none() && !self.is_ssh())
                .then(|| format!("unknown type '{}': use ssh-tunnel, docker-gcloud-tunnel or cloud-sql-proxy", self.tunnel_type));
        }
        let image = self.docker_image();
        if image.starts_with('-') {
            return Some(format!("invalid docker image '{}'", image));
        }
        let instance = self.instance.as_deref().unwrap_or_default().trim();
        let name = instance.split_once('@').map_or(instance, |(_, name)| name);
        if name.is_empty() {
            return Some("instance is missing".to_string());
        }
        if instance.starts_with('-') || name.starts_with('-') {
            return Some(format!("invalid instance '{}'", instance));
        }
        self.network
            .as_deref()
            .filter(|n| !n.eq_ignore_ascii_case("host") && !n.eq_ignore_ascii_case("bridge"))
            .map(|n| format!("network: '{}' is not host or bridge", n))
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

    /// Would a restart change anything? The description is only text, and so is the name where it is not the host for ssh.
    pub fn runs_like(&self, other: &TunnelItem) -> bool {
        let settings = |i: &TunnelItem| {
            let name = if i.is_docker() || i.host.is_some() { String::new() } else { i.name.clone() };
            TunnelItem { id: Some(i.item_id().to_string()), name, description: String::new(), ..i.clone() }
        };
        settings(self) == settings(other)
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

/// An IPv6 address needs brackets in front of a port.
pub fn bracketed(address: &str) -> String {
    let address = address.trim();
    if address.contains(':') && !address.starts_with('[') { format!("[{}]", address) } else { address.to_string() }
}

/// One running tunnel in `active.json`. Workers of older sq versions keep writing this file until their tunnel is
/// restarted: they drop the fields they don't know, so everything new here is optional, and a new status is not possible.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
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
    /// The settings the worker started with: `items.json` may have changed since.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item: Option<Box<TunnelItem>>,
    /// The sq version of the worker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sq: Option<String>,
    /// The systemd unit it runs in (`sq tunnel boot`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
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
pub fn signal_zero_ok(pid: u32) -> bool {
    let Some(raw) = validate_signal_pid(pid) else {
        return false;
    };
    unsafe { libc::kill(raw, 0) == 0 }
}

/// A line of `ps`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Process {
    pub pid: u32,
    /// The process group. A worker leads its own, and the `ssh` or `docker run` it starts stays in it.
    pub group: u32,
    zombie: bool,
    pub command: String,
}

impl Process {
    fn is_worker(&self) -> bool {
        self.watches().is_some()
    }

    /// The id of the tunnel this worker looks after, as `ps` shows it.
    fn watches(&self) -> Option<&str> {
        let (_, id) = self.command.split_once(WORKER_CMD_MARKER).filter(|_| !self.zombie)?;
        Some(id.trim())
    }

    /// After a crash or a reboot the PID in a record can belong to the worker of another tunnel: systemd starts them all at
    /// once, so they get the numbers of last time in another order.
    fn is_worker_of(&self, record: &ActiveRecord) -> bool {
        let Some(id) = self.watches() else { return false };
        [&record.id, &record.name].iter().any(|own| {
            // `ps` shows other letters in a way that differs from system to system
            let comparable = own.chars().all(|c| c == ' ' || c.is_ascii_graphic());
            !own.trim().is_empty() && (!comparable || own.split_whitespace().eq(id.split_whitespace()))
        })
    }

    /// `ssh …` or `docker run …`, by the name of the program.
    fn is_tunnel_child(&self) -> bool {
        let program = self.command.split_whitespace().next().unwrap_or("");
        !self.zombie && matches!(program.rsplit('/').next().unwrap_or(program), "ssh" | "docker")
    }
}

/// For tests of the other modules.
#[cfg(test)]
pub fn process(pid: u32, group: u32, command: &str) -> Process {
    Process { pid, group, zombie: false, command: command.to_string() }
}

fn parse_ps(text: &str) -> Vec<Process> {
    let line = |line: &str| {
        let mut parts = line.split_whitespace();
        let (pid, group, stat) = (parts.next()?.parse().ok()?, parts.next()?.parse().ok()?, parts.next()?);
        Some(Process { pid, group, zombie: stat.starts_with('Z'), command: parts.collect::<Vec<_>>().join(" ") })
    };
    text.lines().filter_map(line).collect()
}

/// One `ps` call for several PIDs, or for every process there is. Returns `None` when `ps` cannot be run, so callers can
/// fall back to `kill(pid, 0)`.
fn processes(pids: Option<&[u32]>) -> Option<Vec<Process>> {
    let mut ps = std::process::Command::new("ps");
    // one -o for each column: with a list, some systems take the rest of it for a header text
    ps.args(["-ww", "-o", "pid=", "-o", "pgid=", "-o", "stat=", "-o", "command="]);
    match pids {
        Some(pids) => ps.arg("-p").arg(pids.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",")),
        None => ps.arg("-A"),
    };
    let out = ps.stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null()).output().ok()?;
    let rows = parse_ps(&String::from_utf8_lossy(&out.stdout));

    // `ps -p` exits 1 when none of the PIDs exist: that is an empty answer, not a failure.
    if !out.status.success() && rows.is_empty() && out.status.code() != Some(1) {
        return None;
    }
    Some(rows)
}

/// True while the worker of this record runs. A PID in `active.json` can outlive its worker (reboot, crash, `kill -9`), and
/// the system may give it to another process, so it only counts when its command line is `sq tunnel _watch` with the id of
/// this tunnel.
pub fn is_worker_alive(record: &ActiveRecord) -> bool {
    let pid = record.worker_pid;
    // without `ps`: best effort with kill(pid, 0) only
    signal_zero_ok(pid) && processes(Some(&[pid])).is_none_or(|rows| rows.iter().any(|p| p.pid == pid && p.is_worker_of(record)))
}

/// What of the active records really runs, found with one `ps` call.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Running {
    /// PID and tunnel: see `worker_key`.
    workers: HashSet<(u32, String)>,
    /// The `ssh` or `docker run` of workers that are gone (killed, out of memory): they go on without anybody who
    /// starts them again, and they keep the local port.
    left_over: HashSet<u32>,
}

fn worker_key(record: &ActiveRecord) -> (u32, String) {
    (record.worker_pid, if record.id.is_empty() { record.name.clone() } else { record.id.clone() })
}

impl Running {
    pub fn has(&self, record: &ActiveRecord) -> bool {
        self.has_worker(record) || record.tunnel_pid.is_some_and(|pid| self.left_over.contains(&pid))
    }

    pub fn has_worker(&self, record: &ActiveRecord) -> bool {
        self.workers.contains(&worker_key(record))
    }

    fn find(active: &BTreeMap<String, ActiveRecord>, rows: &[Process]) -> Running {
        let process = |pid: u32| rows.iter().find(|p| p.pid == pid);
        let mut running = Running::default();
        for r in active.values() {
            let worker = process(r.worker_pid);
            if worker.is_some_and(|p| p.is_worker_of(r)) {
                running.workers.insert(worker_key(r));
            } else if !worker.is_some_and(Process::is_worker)
                && let Some(child) = r.tunnel_pid.and_then(process).filter(|p| p.group == r.worker_pid && p.is_tunnel_child())
            {
                running.left_over.insert(child.pid);
            }
        }
        running
    }

    /// For tests: these records run.
    #[cfg(test)]
    pub fn with(records: &[&ActiveRecord]) -> Running {
        Running { workers: records.iter().map(|r| worker_key(r)).collect(), ..Default::default() }
    }
}

pub fn running_in(active: &BTreeMap<String, ActiveRecord>) -> Running {
    let mut pids: Vec<u32> =
        active.values().flat_map(|r| [Some(r.worker_pid), r.tunnel_pid]).flatten().filter(|&p| signal_zero_ok(p)).collect();
    pids.sort_unstable();
    pids.dedup();
    if pids.is_empty() {
        return Running::default();
    }
    match processes(Some(&pids)) {
        Some(rows) => Running::find(active, &rows),
        None => {
            Running { workers: active.values().filter(|r| pids.contains(&r.worker_pid)).map(worker_key).collect(), ..Default::default() }
        }
    }
}

/// True when `pid` is still the `ssh ...` or `docker run ...` that a worker started which is gone, and not an unrelated
/// process that got the same PID: it has to be in the worker's process group (whose number is not given away while a member
/// of it lives). When that PID is a worker again, its programs are not left over, whichever tunnel they belong to.
pub fn is_left_over(pid: u32, worker_pid: u32) -> bool {
    let left_over = |rows: Vec<Process>| {
        rows.iter().any(|p| p.pid == pid && p.group == worker_pid && p.is_tunnel_child())
            && !rows.iter().any(|p| p.pid == worker_pid && p.is_worker())
    };
    signal_zero_ok(pid) && processes(Some(&[pid, worker_pid])).is_none_or(left_over)
}

/// Every `ssh` that was started by a worker of this user which is gone.
pub fn left_over_ssh() -> Vec<Process> {
    left_over_in(processes(None).unwrap_or_default(), &format!(" -F {} -N ", ssh_config_path().display()))
}

/// All workers, whoever started them, with the id of their tunnel: containers are shared by all users of a Docker.
pub fn workers_of_everyone() -> Vec<(u32, String)> {
    processes(None).unwrap_or_default().iter().filter_map(|p| Some((p.pid, p.watches()?.to_string()))).collect()
}

fn left_over_in(rows: Vec<Process>, mark: &str) -> Vec<Process> {
    let workers: HashSet<u32> = rows.iter().filter(|p| p.is_worker()).map(|p| p.pid).collect();
    rows.into_iter().filter(|p| p.is_tunnel_child() && p.command.contains(mark) && !workers.contains(&p.group)).collect()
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

/// By its id, or else by its name.
pub fn find_item<'a>(items: &'a [TunnelItem], id_or_name: &str) -> Option<&'a TunnelItem> {
    items.iter().find(|i| i.item_id() == id_or_name).or_else(|| items.iter().find(|i| i.name == id_or_name))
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
                ..Default::default()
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
                ..Default::default()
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
                ..Default::default()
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

    fn record(id: &str, worker_pid: u32, tunnel_pid: Option<u32>) -> ActiveRecord {
        ActiveRecord { id: id.into(), name: format!("name of {}", id), worker_pid, tunnel_pid, ..Default::default() }
    }

    #[test]
    fn test_only_settings_ask_for_a_restart() {
        let item: TunnelItem =
            serde_json::from_str(r#"{"id":"db","type":"ssh-tunnel","name":"db","host":"gate","local-port":5432}"#).unwrap();
        let with = |change: &dyn Fn(&mut TunnelItem)| {
            let mut other = item.clone();
            change(&mut other);
            item.runs_like(&other)
        };
        assert!(with(&|i| i.description = "the main database".into()) && with(&|i| i.name = "main db".into()));
        assert!(!with(&|i| i.local_port = 5433) && !with(&|i| i.host = Some("gate2".into())) && !with(&|i| i.id = Some("db2".into())));
        // without a host the name is what ssh connects to
        let bare = TunnelItem { host: None, ..item.clone() };
        assert!(!bare.runs_like(&TunnelItem { name: "gate2".into(), ..bare.clone() }));
        // an id that says the same as the name did
        assert!(TunnelItem { id: None, ..item.clone() }.runs_like(&item));
    }

    #[test]
    fn test_worker_needs_the_command_line_of_its_tunnel() {
        // this test program is alive but no worker: a stale PID that was given to it must never be signalled
        let me = std::process::id();
        for pid in [me, 0, 1, u32::MAX] {
            assert!(!is_worker_alive(&record("db", pid, None)));
        }
        assert!(!is_left_over(me, me));

        // `; true` keeps sh from exec-ing sleep, so its argv (`sh -c ... sq tunnel _watch db two`) stays visible
        let mut child =
            std::process::Command::new("sh").args(["-c", "sleep 5; true", "sq", "tunnel", "_watch", "db  two"]).spawn().expect("spawn sh");
        std::thread::sleep(std::time::Duration::from_millis(100));
        let alive = |id: &str| is_worker_alive(&record(id, child.id(), None));
        let found = [alive("db  two"), alive("db"), alive("db two x"), alive("d\u{e4}tenbank")];
        let everyone = workers_of_everyone();
        let id = child.id();
        let _ = child.kill();
        let _ = child.wait();
        // letters that are not ASCII look different in the `ps` of every system: there the PID has to do
        assert_eq!(found, [true, false, false, true]);
        assert!(everyone.contains(&(id, "db two".to_string())), "{:?}", everyone);
    }

    #[test]
    fn test_pid_that_belongs_to_another_tunnel_now() {
        // before the reboot: x had worker 1001 with ssh 1003, y had 1002 with 1004. Now it is the other way round
        let rows = parse_ps(
            " 1001  1001 Ss   /usr/local/bin/sq tunnel _watch y\n 1002  1002 Ss   /usr/local/bin/sq tunnel _watch x\n \
             1003  1001 S    ssh -F c -N -L 127.0.0.1:5002:db:5432 -- y\n 1004  1002 S    ssh -F c -N -L 127.0.0.1:5001:db:5432 -- x\n",
        );
        let (x, y) = (record("x", 1001, Some(1003)), record("y", 1002, Some(1004)));
        let active: BTreeMap<String, ActiveRecord> = [("x".to_string(), x.clone()), ("y".to_string(), y.clone())].into();
        let running = Running::find(&active, &rows);
        assert_eq!(running, Running::default(), "nothing of these records runs, and the ssh of the other tunnel is not left over");
        assert!(!running.has(&x) && !running.has(&y));
        // the new records
        let (x, y) = (record("x", 1002, Some(1004)), record("y", 1001, Some(1003)));
        let active: BTreeMap<String, ActiveRecord> = [("x".to_string(), x.clone()), ("y".to_string(), y.clone())].into();
        let running = Running::find(&active, &rows);
        assert!(running.has_worker(&x) && running.has_worker(&y) && running.left_over.is_empty());
        // the worker of y was killed, its ssh goes on
        let running = Running::find(&active, &rows[1..]);
        assert!(running.has_worker(&x) && !running.has_worker(&y) && running.has(&y));
        // started by hand with the name, and a zombie
        let named = parse_ps("7 7 S sq tunnel _watch name of x\n8 8 Z sq tunnel _watch x\n");
        assert!(named[0].is_worker_of(&record("x", 7, None)) && !named[1].is_worker());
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

/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! `sq linux memory` — RAM, swap, OOM kills and memory pressure; `update` adds a swapfile and sets vm.swappiness.
//!
//! Without swap, a server that runs out of memory has the kernel kill a process at once (often the database).
//! A small swapfile with a low `vm.swappiness` is a safety net: idle pages move out, and a spike slows things
//! down instead of killing them.
//!
//! OOM kills: `/proc/vmstat` counts them since boot; the kernel's report in the journal (`journalctl -k`) tells what
//! was killed and why. Inside a container that count is the whole host's (every other container on it included), so
//! the container's own cgroup is asked instead (`/sys/fs/cgroup/memory.events`). Each kill is put together from `<task> invoked oom-killer`, `memory: usage …, limit …` (a
//! cgroup limit), `Total swap = …` (server-wide), `oom-kill:constraint=…,oom_memcg=…,task_memcg=…` and
//! `Killed process <pid> (<name>) … anon-rss:…`. The cgroup tells where it ran: `docker-<id>.scope` is a container
//! (named via `docker inspect`), `<unit>.service` a systemd service, `user-<uid>.slice` a login session.

use super::docker;
use super::sys::{self, Finding, PromptSpec, ValueKind};
use super::sysctl;
use crate::{color, util};

const CMD: &str = "sq linux memory";
const FIX: &str = "sq linux memory update";
pub const SWAPFILE: &str = "/swapfile";
pub const SYSCTL_DROPIN: &str = "/etc/sysctl.d/90-sq-memory.conf";
const FSTAB: &str = "/etc/fstab";
const DEFAULT_SWAP: &str = "2G";
/// With swap as a safety net: move pages out only under real pressure (the kernel default is 60).
const DEFAULT_SWAPPINESS: u32 = 10;
const GIB: u64 = 1024 * 1024 * 1024;
/// Up to this much RAM, missing swap is a warning (above it, info).
const SMALL_RAM: u64 = 8 * GIB;
/// OOM kills from the last days are warnings; older ones (still since boot) are info.
const RECENT_DAYS: i64 = 7;
/// Kernel log lines that make up an OOM kill report (`journalctl --grep`, a PCRE2 regex).
/// A container's own cgroup: its `oom_kill` line counts the kills inside this container since it started.
const CGROUP_EVENTS: &str = "/sys/fs/cgroup/memory.events";
const OOM_GREP: &str = "invoked oom-killer|^oom-kill:|Killed process|^memory: usage|^Total swap = ";
/// OOM kill groups spelled out in a review (the rest: a count).
const OOM_SHOWN: usize = 3;
/// Free space left on / after creating the swapfile.
const KEEP_FREE: u64 = GIB;
/// A swapfile smaller than this is a typo, not a safety net.
const MIN_SWAP: u64 = 64 * 1024 * 1024;
const SWAPPINESS_KEY: &str = "vm.swappiness";
/// The state of a systemd unit that was there at the kill and is not known to systemd any more.
const UNIT_REMOVED: &str = "removed";

/// `/swapfile` as it is on disk.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Swapfile {
    #[default]
    Missing,
    /// A formatted swap area of this size (bytes): ready for `swapon`.
    Ready(u64),
    /// A file that is not a swap area: a creation that did not finish, or something else under that name.
    NotSwap(u64),
    /// It is there, but what it holds could not be checked (that needs root).
    Unchecked(u64),
}

impl Swapfile {
    /// The size of a file that `swapon` can be tried on.
    pub fn usable(self) -> Option<u64> {
        match self {
            Swapfile::Ready(n) | Swapfile::Unchecked(n) => Some(n),
            Swapfile::Missing | Swapfile::NotSwap(_) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Swap {
    pub path: String,
    pub kind: String,
    pub size: u64,
    pub used: u64,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct MemState {
    pub total: u64,
    pub available: u64,
    pub swaps: Vec<Swap>,
    pub swappiness: Option<u32>,
    /// `vm.swappiness` in sq's drop-in.
    pub swappiness_dropin: Option<u32>,
    /// OOM kills counted: `/proc/vmstat` oom_kill since boot; in a container its own cgroup's count since it started.
    pub oom_since_boot: Option<u64>,
    /// `journalctl` is not installed: the kernel's log is read with `dmesg` there.
    pub no_journalctl: bool,
    /// OOM kills in the kernel log of this boot, oldest first; `None` when the journal can't be read.
    pub oom_kills: Option<Vec<OomKill>>,
    /// What the cgroups in `oom_kills` belong to now.
    pub owners: Vec<(String, Owner)>,
    /// Unix time when the state was read.
    pub now: i64,
    /// `/proc/pressure/memory` some avg300: % of the last 5 minutes some task waited for memory.
    pub pressure: Option<f64>,
    /// Largest processes by resident memory (summed per name).
    pub top: Vec<(String, u64)>,
    /// (free bytes, filesystem type) of `/`.
    pub root_fs: Option<(u64, String)>,
    pub swapfile: Swapfile,
    /// `/etc/fstab` (a missing file reads as empty); `None` when it can't be read.
    pub fstab: Option<String>,
    /// Active swap files that a systemd swap unit of their own turns on at boot (no fstab line needed).
    pub swap_units: Vec<String>,
    /// What sysctl.d files give vm.swappiness at boot: (value, the file with the last word).
    pub swappiness_boot: Option<(String, String)>,
    /// `lxc`, `docker`, …: this system is a container, its memory and swap are set on the host.
    pub container: Option<String>,
}

impl MemState {
    pub fn swap_total(&self) -> u64 {
        self.swaps.iter().map(|s| s.size).sum()
    }

    pub fn swap_used(&self) -> u64 {
        self.swaps.iter().map(|s| s.used).sum()
    }

    /// What `oom_since_boot` covers.
    pub fn oom_span(&self) -> &'static str {
        if self.container.is_some() { "since this container started" } else { "since boot" }
    }
}

/// `/proc/meminfo` → (MemTotal, MemAvailable) in bytes.
pub fn parse_meminfo(text: &str) -> (u64, u64) {
    let kib = |key: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(key).and_then(|r| r.strip_prefix(':')))
            .and_then(|v| v.split_whitespace().next()?.parse::<u64>().ok())
            .unwrap_or(0)
            * 1024
    };
    (kib("MemTotal"), kib("MemAvailable"))
}

/// `/proc/swaps` (sizes in KiB).
pub fn parse_swaps(text: &str) -> Vec<Swap> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let c: Vec<&str> = l.split_whitespace().collect();
            (c.len() >= 4).then(|| Swap {
                path: c[0].replace("\\040", " "),
                kind: c[1].to_string(),
                size: c[2].parse::<u64>().unwrap_or(0) * 1024,
                used: c[3].parse::<u64>().unwrap_or(0) * 1024,
            })
        })
        .collect()
}

/// The `oom_kill <n>` line of `/proc/vmstat`; a cgroup's `memory.events` has the same line.
pub fn parse_vmstat_oom(text: &str) -> Option<u64> {
    text.lines().find_map(|l| l.strip_prefix("oom_kill ")).and_then(|v| v.trim().parse().ok())
}

/// `some avg10=0.00 avg60=0.00 avg300=1.25 total=…` → 1.25.
pub fn parse_psi(text: &str) -> Option<f64> {
    text.lines().find(|l| l.starts_with("some "))?.split_whitespace().find_map(|kv| kv.strip_prefix("avg300=")).and_then(|v| v.parse().ok())
}

/// One OOM kill, put together from the kernel's report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OomKill {
    /// Journal timestamp (`2026-12-13T08:18:45+0000`).
    pub time: String,
    pub pid: u32,
    pub process: String,
    /// Memory the process held when killed (anon + file + shmem RSS), bytes.
    pub rss: u64,
    /// A memory limit was hit (Docker `--memory`, systemd `MemoryMax=`); `false`: the whole server ran out.
    pub limit_hit: bool,
    /// cgroup of the killed process (`task_memcg`): the container / service it ran in.
    pub cgroup: String,
    /// cgroup whose limit was hit (`oom_memcg`).
    pub limit_cgroup: String,
    /// That limit, bytes.
    pub limit: Option<u64>,
    /// Swap the server had when it ran out (`Total swap = …`; server-wide OOM only).
    pub swap_then: Option<u64>,
}

/// `32768kB` → bytes.
fn kib_bytes(text: &str) -> Option<u64> {
    text.trim().strip_suffix("kB")?.trim().parse::<u64>().ok().map(|k| k * 1024)
}

/// Kernel log lines (`journalctl -k -o short-iso`, filtered with `OOM_GREP`) → the OOM kills in them.
pub fn parse_oom_kills(text: &str) -> Vec<OomKill> {
    let mut kills = Vec::new();
    let mut cur = OomKill::default();
    for line in text.lines() {
        let Some((ts, _, msg)) = sys::parse_journal_line(line) else {
            continue;
        };
        if msg.contains(" invoked oom-killer:") {
            cur = OomKill::default();
        } else if let Some(rest) = msg.strip_prefix("memory: usage ") {
            // `32768kB, limit 32768kB, failcnt 21`; "no limit" is printed as a huge number
            cur.limit = rest.split_once("limit ").and_then(|(_, l)| kib_bytes(l.split(',').next()?)).filter(|&b| b < 1 << 60);
        } else if let Some(rest) = msg.strip_prefix("Total swap = ") {
            cur.swap_then = kib_bytes(rest);
        } else if let Some(rest) = msg.strip_prefix("oom-kill:") {
            for kv in rest.split(',') {
                match kv.split_once('=') {
                    Some(("constraint", c)) => cur.limit_hit = c == "CONSTRAINT_MEMCG",
                    Some(("oom_memcg", path)) => cur.limit_cgroup = path.to_string(),
                    Some(("task_memcg", path)) => cur.cgroup = path.to_string(),
                    _ => {}
                }
            }
        } else if let Some(i) = msg.find("Killed process ") {
            // `Killed process 8722 (tail) total-vm:1079792kB, anon-rss:30336kB, file-rss:784kB, shmem-rss:0kB, UID:0 …`
            let rest = &msg[i + "Killed process ".len()..];
            let Some((pid, rest)) = rest.split_once(' ') else {
                continue;
            };
            let Some((name, fields)) = rest.strip_prefix('(').and_then(|r| r.split_once(") ")) else {
                continue;
            };
            cur.time = ts.to_string();
            cur.pid = pid.parse().unwrap_or(0);
            cur.process = name.to_string();
            cur.rss = fields
                .split([',', ' '])
                .filter_map(|f| f.split_once(':'))
                .filter(|(k, _)| matches!(*k, "anon-rss" | "file-rss" | "shmem-rss"))
                .filter_map(|(_, v)| kib_bytes(v))
                .sum();
            cur.limit_hit |= msg.starts_with("Memory cgroup out of memory");
            kills.push(std::mem::take(&mut cur));
        }
    }
    kills
}

/// What a cgroup belongs to, from its path alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CgroupKind {
    /// Docker container id (`…/docker-<id>.scope`, or `/docker/<id>` with the cgroupfs driver).
    Container(String),
    /// systemd service (`…/nginx.service`).
    Service(String),
    /// Login session or user service of this uid (`…/user-1000.slice/…`).
    Session(u32),
    /// Anything else: the last part of the path.
    Other(String),
}

/// `None` for the root cgroup (`/`).
pub fn cgroup_kind(path: &str) -> Option<CgroupKind> {
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    let last = *parts.last()?;
    if let Some(id) = last.strip_prefix("docker-").and_then(|r| r.strip_suffix(".scope")) {
        return Some(CgroupKind::Container(id.to_string()));
    }
    if let Some(w) = parts.windows(2).rev().find(|w| w[0] == "docker" && w[1].len() == 64 && w[1].chars().all(|c| c.is_ascii_hexdigit())) {
        return Some(CgroupKind::Container(w[1].to_string()));
    }
    if let Some(uid) = parts.iter().find_map(|p| p.strip_prefix("user-")?.strip_suffix(".slice")?.parse().ok()) {
        return Some(CgroupKind::Session(uid));
    }
    if last.ends_with(".service") {
        return Some(CgroupKind::Service(last.to_string()));
    }
    Some(CgroupKind::Other(last.to_string()))
}

/// What a cgroup belongs to now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Owner {
    /// A Docker container: its id, and `docker inspect` now (`None`: removed since, or docker not reachable).
    Container {
        id: String,
        now: Option<Box<docker::Container>>,
    },
    /// A systemd service, its state now (`active`, `failed`, …) and its `MemoryMax` now (`Some(0)`: none; `None`:
    /// unknown).
    Service {
        unit: String,
        state: String,
        limit: Option<u64>,
    },
    Session {
        user: String,
    },
    Other(String),
}

/// `ps -eo rss=,comm=` → top `n` names by summed resident memory.
pub fn parse_ps(text: &str, n: usize) -> Vec<(String, u64)> {
    let mut sums: Vec<(String, u64)> = Vec::new();
    for l in text.lines() {
        let Some((rss, comm)) = l.trim().split_once(char::is_whitespace) else {
            continue;
        };
        let Ok(kib) = rss.parse::<u64>() else {
            continue;
        };
        let comm = comm.trim().to_string();
        match sums.iter_mut().find(|(c, _)| *c == comm) {
            Some((_, v)) => *v += kib * 1024,
            None => sums.push((comm, kib * 1024)),
        }
    }
    sums.sort_by_key(|a| std::cmp::Reverse(a.1));
    sums.truncate(n);
    sums
}

/// `df -B1 --output=avail,fstype /` → (free bytes, filesystem type).
pub fn parse_df_root(text: &str) -> Option<(u64, String)> {
    let line = text.lines().nth(1)?;
    let mut c = line.split_whitespace();
    Some((c.next()?.parse().ok()?, c.next()?.to_string()))
}

/// `vm.swappiness = 10` from a sysctl file.
pub fn parse_swappiness_conf(text: &str) -> Option<u32> {
    text.lines().filter(|l| !l.trim_start().starts_with(['#', ';'])).find_map(|l| {
        let (k, v) = l.split_once('=')?;
        (k.trim() == "vm.swappiness").then(|| v.trim().parse().ok()).flatten()
    })
}

fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

/// `systemctl show -p MemoryMax --value`: `infinity` → `Some(0)` (no limit), bytes → `Some(n)`, anything else → `None`.
pub fn parse_memory_max(out: &str) -> Option<u64> {
    match out.trim() {
        "infinity" => Some(0),
        // older systemd prints "no limit" as the largest number
        v => v.parse::<u64>().ok().map(|n| if n >= 1 << 60 { 0 } else { n }),
    }
}

/// `systemctl show -p LoadState -p MemoryMax` and `systemctl is-active` → (state now, limit now). A unit systemd no
/// longer knows (a one-off `systemd-run`, a deleted unit file) is `removed`: it reads as "no limit", which would look
/// like a limit somebody took away.
pub fn parse_unit_now(show: &str, active: &str) -> (String, Option<u64>) {
    let get = |key: &str| show.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix('=')).map(str::trim).unwrap_or("");
    if get("LoadState") == "not-found" {
        return (UNIT_REMOVED.to_string(), None);
    }
    (active.trim().to_string(), parse_memory_max(get("MemoryMax")))
}

/// `/swapfile` on disk. The file is root's alone (mode 0600), so its swap signature needs root.
fn read_swapfile() -> Swapfile {
    let Ok(meta) = std::fs::metadata(SWAPFILE) else {
        return Swapfile::Missing;
    };
    let size = meta.len();
    let probe = format!(
        "command -v blkid >/dev/null 2>&1 || {{ echo unknown; exit 0; }}; blkid -p -o value -s TYPE {} 2>/dev/null; true",
        SWAPFILE
    );
    match sys::exec_root_noninteractive(&format!("sh -c {}", util::shell_single_quote(&probe))) {
        Some(out) if out.trim() == "swap" => Swapfile::Ready(size),
        Some(out) if out.trim() == "unknown" => Swapfile::Unchecked(size),
        Some(_) => Swapfile::NotSwap(size),
        None => Swapfile::Unchecked(size),
    }
}

/// `/etc/fstab` as text. Bytes that are not UTF-8 (an old comment) don't make it unreadable; a missing file is empty.
fn read_fstab() -> Option<String> {
    match std::fs::read(FSTAB) {
        Ok(bytes) => Some(String::from_utf8_lossy(&bytes).to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(String::new()),
        Err(_) => sys::exec_root_noninteractive(&format!("cat {}", FSTAB)),
    }
}

/// The active swap files that have a systemd swap unit of their own: a unit file, not the unit systemd makes up for
/// whatever is in `/proc/swaps` (that one has no file behind it).
fn swap_unit_files(swaps: &[Swap]) -> Vec<String> {
    swaps
        .iter()
        .filter(|x| x.kind == "file")
        .filter(|x| {
            let script = format!(
                "systemctl show \"$(systemd-escape -p --suffix=swap {})\" -p FragmentPath --value 2>/dev/null",
                util::shell_single_quote(&x.path)
            );
            let unit = util::exec(&script, false, false).1;
            // a unit written from fstab lives under /run/systemd/generator: fstab is read on its own
            !unit.trim().is_empty() && !unit.contains("/generator")
        })
        .map(|x| x.path.clone())
        .collect()
}

/// OOM kills in the kernel log of this boot (what `/proc/vmstat` counts). `--grep` exits 1 when nothing matches:
/// `test $? -le 1` keeps that a success.
fn read_oom_journal() -> Option<Vec<OomKill>> {
    let script = format!("journalctl -q --no-pager -k -o short-iso --grep='{}'; test $? -le 1", OOM_GREP);
    let cmd = format!("sh -c {}", util::shell_single_quote(&script));
    if let Some(out) = sys::exec_root_noninteractive(&cmd) {
        return Some(parse_oom_kills(&out));
    }
    let groups = util::exec("id -Gn 2>/dev/null", false, false).1;
    if !groups.split_whitespace().any(|g| g == "adm" || g == "systemd-journal") {
        return None;
    }
    let (is_err, out) = util::exec(&format!("{} 2>/dev/null", cmd), false, false);
    (!is_err).then(|| parse_oom_kills(&out))
}

fn resolve_owner(kind: CgroupKind, passwd: &[sys::PasswdEntry]) -> Owner {
    match kind {
        CgroupKind::Container(id) => Owner::Container { now: docker::inspect_container(&id).map(Box::new), id },
        CgroupKind::Service(unit) => {
            let quoted = util::shell_single_quote(&unit);
            let active = util::exec(&format!("systemctl is-active {} 2>/dev/null", quoted), false, false).1;
            let show = util::exec(&format!("systemctl show {} -p LoadState -p MemoryMax 2>/dev/null", quoted), false, false).1;
            let (state, limit) = parse_unit_now(&show, &active);
            Owner::Service { unit, state, limit }
        }
        CgroupKind::Session(uid) => {
            Owner::Session { user: passwd.iter().find(|p| p.uid == uid).map(|p| p.name.clone()).unwrap_or_else(|| format!("uid {}", uid)) }
        }
        CgroupKind::Other(name) => Owner::Other(name),
    }
}

/// The file with the last word on vm.swappiness at boot and its value, under the name the admin edits
/// (99-sysctl.conf is a link to /etc/sysctl.conf).
fn swappiness_at_boot() -> Option<(String, String)> {
    sysctl::boot_setting(SWAPPINESS_KEY, &sysctl::boot_files()).map(|(value, file)| {
        let real = std::fs::canonicalize(&file).map(|p| p.to_string_lossy().to_string()).unwrap_or(file);
        (value, real)
    })
}

pub fn load_state() -> MemState {
    let (total, available) = parse_meminfo(&read("/proc/meminfo"));
    let no_journalctl = !sys::command_exists("journalctl");
    let oom_kills = if no_journalctl { None } else { read_oom_journal() };
    let container = sys::container_guest();
    // /proc/vmstat counts for the whole kernel: inside a container that is the host, with every other container on it
    let oom_counter = if container.is_some() { CGROUP_EVENTS } else { "/proc/vmstat" };
    let mut owners: Vec<(String, Owner)> = Vec::new();
    let passwd = sys::read_passwd();
    for kill in oom_kills.iter().flatten() {
        for path in [&kill.cgroup, &kill.limit_cgroup] {
            if owners.iter().any(|(p, _)| p == path) {
                continue;
            }
            if let Some(kind) = cgroup_kind(path) {
                owners.push((path.clone(), resolve_owner(kind, &passwd)));
            }
        }
    }
    let swaps = parse_swaps(&read("/proc/swaps"));
    let swappiness_boot = swappiness_at_boot();
    MemState {
        total,
        available,
        swap_units: swap_unit_files(&swaps),
        swaps,
        swappiness_boot,
        container,
        no_journalctl,
        swappiness: read("/proc/sys/vm/swappiness").trim().parse().ok(),
        swappiness_dropin: parse_swappiness_conf(&read(SYSCTL_DROPIN)),
        oom_since_boot: parse_vmstat_oom(&read(oom_counter)),
        oom_kills,
        owners,
        now: sys::epoch_now() as i64,
        pressure: parse_psi(&read("/proc/pressure/memory")),
        top: parse_ps(&util::exec("ps -eo rss=,comm= 2>/dev/null", false, false).1, 5),
        root_fs: parse_df_root(&util::exec("df -B1 --output=avail,fstype / 2>/dev/null", false, false).1),
        swapfile: read_swapfile(),
        fstab: read_fstab(),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Rendering & review (pure)
// ---------------------------------------------------------------------------------------------------------------------

fn pct(part: u64, whole: u64) -> u64 {
    (part * 100).checked_div(whole).unwrap_or(0)
}

/// A size for a memory limit: `1g`, `768m` (Docker) or, with `upper`, `1G`, `768M` (systemd). Rounded up to 64M
/// (whole gigabytes from 4G).
fn limit_size(bytes: u64, upper: bool) -> String {
    let mib = 1024 * 1024;
    let step = if bytes >= 4 * GIB { GIB } else { 64 * mib };
    let b = bytes.div_ceil(step).max(1) * step;
    let s = if b.is_multiple_of(GIB) { format!("{}g", b / GIB) } else { format!("{}m", b / mib) };
    if upper { s.to_uppercase() } else { s }
}

/// What the cgroup at `path` belongs to: `container db (compose: …, service db)`, `nginx.service`, …
fn owner_label(s: &MemState, path: &str) -> Option<String> {
    let owner = s.owners.iter().find(|(p, _)| p == path).map(|(_, o)| o)?;
    Some(match owner {
        Owner::Container { now: Some(c), .. } => format!("container {}{}", c.name, c.compose_hint()),
        Owner::Container { id, now: None } => format!("container {} (removed since)", id.get(..12).unwrap_or(id)),
        Owner::Service { unit, state, .. } if state == UNIT_REMOVED => format!("{} (removed since)", unit),
        Owner::Service { unit, .. } => unit.clone(),
        Owner::Session { user } => format!("a login session of {}", user),
        Owner::Other(name) => name.clone(),
    })
}

/// How it is doing now: `running`, `exited: docker start db`, `failed: sudo systemctl restart x.service`.
fn owner_now(s: &MemState, path: &str) -> Option<String> {
    match s.owners.iter().find(|(p, _)| p == path).map(|(_, o)| o)? {
        Owner::Container { now: Some(c), .. } if c.status == "running" => Some("running".to_string()),
        Owner::Container { now: Some(c), .. } if !c.status.is_empty() => Some(format!("{}: docker start {}", c.status, c.name)),
        Owner::Service { unit, state, .. } if state == "failed" => Some(format!("failed: sudo systemctl restart {}", unit)),
        Owner::Service { state, .. } if !state.is_empty() && state != UNIT_REMOVED => Some(state.clone()),
        _ => None,
    }
}

/// How to make a known program use less memory.
fn app_hint(process: &str) -> Option<&'static str> {
    Some(match process {
        "java" => "lower the JVM heap (-Xmx, or -XX:MaxRAMPercentage)",
        "node" => "cap the V8 heap (node --max-old-space-size)",
        "postgres" => "lower shared_buffers / work_mem / max_connections",
        "mysqld" | "mariadbd" => "lower innodb_buffer_pool_size",
        "redis-server" => "set maxmemory",
        p if p.starts_with("php-fpm") => "lower pm.max_children",
        _ => return None,
    })
}

/// How to give the owner of `path` a memory limit of `size`, as detail lines.
fn limit_howto(s: &MemState, path: &str, bytes: u64) -> Vec<String> {
    let (lower, upper) = (limit_size(bytes, false), limit_size(bytes, true));
    match s.owners.iter().find(|(p, _)| p == path).map(|(_, o)| o) {
        Some(Owner::Container { now: Some(c), .. }) => {
            let update = format!("docker update --memory {} --memory-swap {} {}", lower, limit_size(bytes * 2, false), c.name);
            match &c.compose {
                Some((file, svc)) if !file.is_empty() => vec![
                    format!("mem_limit: {} for service {} in {}, then docker compose up -d", lower, svc, file),
                    format!("(right away, until the container is recreated: {})", update),
                ],
                _ => vec![update],
            }
        }
        Some(Owner::Service { unit, state, .. }) if state != UNIT_REMOVED => {
            vec![format!("sudo systemctl set-property {} MemoryMax={}", unit, upper)]
        }
        _ => Vec::new(),
    }
}

/// The memory limit the owner of the cgroup at `path` has now: `Some(0)` = none, `None` = not known.
fn limit_now(s: &MemState, path: &str) -> Option<u64> {
    match s.owners.iter().find(|(p, _)| p == path).map(|(_, o)| o)? {
        Owner::Container { now: Some(c), .. } => Some(c.memory_limit),
        Owner::Service { limit, .. } => *limit,
        _ => None,
    }
}

/// One finding for kills of the same process in the same place for the same reason (`kills`: oldest first).
fn oom_finding(s: &MemState, kills: &[&OomKill]) -> Finding {
    let last = kills[kills.len() - 1];
    let age = sys::parse_iso_epoch(&last.time).map(|t| s.now - t);
    let recent = age.is_none_or(|a| a < RECENT_DAYS * 86_400);
    let when = match age {
        Some(a) => format!("{} ({})", sys::short_time(&last.time), sys::ago(a)),
        None => sys::short_time(&last.time),
    };
    let times = if kills.len() > 1 { format!("{}× since boot, last {}", kills.len(), when) } else { when };
    let place = owner_label(s, &last.cgroup);
    let paint = |label: &str, text: String| {
        let text = if recent { text } else { color::gray(&text) };
        format!("{} {}", color::gray(&format!("{:<4}", label)), text)
    };

    let mut details = Vec::new();
    let mut fix_cmd = None;
    let message;
    // a limit above this leaves the rest of the server too little to live on
    let cap = s.total / 4 * 3;
    if last.limit_hit {
        let holder = owner_label(s, &last.limit_cgroup).or_else(|| place.clone()).unwrap_or_else(|| "its cgroup".to_string());
        let limit = last.limit.map(|l| format!(" ({})", sys::format_size(l))).unwrap_or_default();
        message = format!(
            "OOM kill {}: {} (pid {}, using {}) was killed because {} hit its memory limit{}",
            times,
            last.process,
            last.pid,
            sys::format_size(last.rss),
            holder,
            limit
        );
        if let Some(now) = owner_now(s, &last.cgroup) {
            details.push(paint("now", now));
        }
        let less = app_hint(&last.process).map(|h| format!(": {}", h)).unwrap_or_default();
        let use_less = format!("make {} use less memory{}", last.process, less);
        match (last.limit, limit_now(s, &last.limit_cgroup)) {
            // changed since the kill: advice about the old limit would be about something that is gone
            (Some(l), Some(now)) if now == 0 || now > l + l / 20 => {
                let what = if now == 0 {
                    "the limit was removed since".to_string()
                } else {
                    format!("the limit was raised since, to {}", sys::format_size(now))
                };
                details.push(paint("fix", format!("{}: nothing to do unless it is killed again", what)));
            }
            // doubling it would promise more memory than the server has
            (Some(l), _) if s.total > 0 && l >= cap => {
                details.push(paint(
                    "fix",
                    format!(
                        "the limit is most of this server's RAM ({}) already: {}, or move to a larger server",
                        sys::format_size(s.total),
                        use_less
                    ),
                ));
            }
            (Some(l), _) => {
                let capped = s.total > 0 && l * 2 > cap;
                let target = if capped { cap } else { l * 2 };
                let note = if capped { " (¾ of RAM)" } else { "" };
                let raise = format!("raise the limit, e.g. to {}{}", limit_size(target, true), note);
                match limit_howto(s, &last.limit_cgroup, target).split_first() {
                    Some((first, rest)) => {
                        details.push(paint("fix", format!("{}: {}", raise, first)));
                        details.extend(rest.iter().map(|l| paint("", l.clone())));
                    }
                    None => details.push(paint("fix", raise)),
                }
                details.push(paint("", format!("or {}", use_less)));
            }
            (None, _) => {
                details.push(paint("fix", "raise the limit".to_string()));
                details.push(paint("", format!("or {}", use_less)));
            }
        }
    } else {
        let at = place.as_ref().map(|p| format!(" in {}", p)).unwrap_or_default();
        message = format!(
            "OOM kill {}: the server ran out of memory and the kernel killed {} (pid {}, using {}){}",
            times,
            last.process,
            last.pid,
            sys::format_size(last.rss),
            at
        );
        if let Some(now) = owner_now(s, &last.cgroup) {
            details.push(paint("now", now));
        }
        let swap_now = s.swap_total();
        let why = match last.swap_then {
            Some(0) if swap_now > 0 => {
                format!("RAM was full and there was no swap then ({} of swap is on now)", sys::format_size(swap_now))
            }
            Some(0) => "RAM was full and there is no swap to fall back on".to_string(),
            Some(swap) => format!("RAM and swap ({}) were both full", sys::format_size(swap)),
            None => "RAM and swap were full".to_string(),
        };
        details.push(paint("why", why));
        if swap_now == 0 {
            details.push(paint("fix", format!("add swap, so a spike slows things down instead of killing: {}", FIX)));
            fix_cmd = Some(FIX);
        }
        let label = if fix_cmd.is_some() { "" } else { "fix" };
        let who = place.clone().unwrap_or_default();
        let who = who.split(" (").next().unwrap_or(&who).to_string();
        let elsewhere = format!("{} lists the largest processes: limit them, or add RAM", CMD);
        let limited = limit_now(s, &last.cgroup).filter(|&n| n > 0 && n <= cap);
        if let Some(n) = limited {
            // it can't have been what filled the server
            details.push(paint(
                label,
                format!("{} is limited to {} already, so the memory went elsewhere: {}", who, sys::format_size(n), elsewhere),
            ));
        } else if last.rss < s.total / 2 {
            // the kernel kills the biggest process: when even that one is small, many filled the memory together
            details.push(paint(
                label,
                format!(
                    "{} held {} of the {} RAM, so it did not fill it alone: {}",
                    last.process,
                    sys::format_size(last.rss),
                    sys::format_size(s.total),
                    elsewhere
                ),
            ));
        } else {
            // the biggest process by far: cap it below RAM so it can't take the whole server again
            match limit_howto(s, &last.cgroup, cap).split_first() {
                Some((first, rest)) => {
                    details.push(paint(
                        label,
                        format!("cap {} so it can't take the whole server, e.g. at {} (¾ of RAM): {}", who, limit_size(cap, true), first),
                    ));
                    details.extend(rest.iter().map(|l| paint("", l.clone())));
                }
                None => details.push(paint(label, format!("find what used the memory: {}", elsewhere))),
            }
        }
        if let Some(h) = app_hint(&last.process) {
            details.push(paint("", format!("or make {} use less memory: {}", last.process, h)));
        }
    }
    let f = if recent { sys::warn(message) } else { sys::info(message) };
    let f = f.with_details(details);
    match fix_cmd {
        Some(cmd) if recent => f.with_fix(cmd),
        _ => f,
    }
}

/// OOM findings: one per process / place / reason, newest first.
fn review_oom(s: &MemState) -> Vec<Finding> {
    let mut f = Vec::new();
    let (boot, span) = (s.oom_since_boot, s.oom_span());
    let kills = s.oom_kills.as_deref();
    if kills.is_none_or(|k| k.is_empty()) {
        // counted, but without the kernel's report: say where that report is
        let report = if s.container.is_some() {
            ": what and why is in the kernel log, which the host keeps (there: dmesg -T | grep -i -B1 -A1 'killed process')"
        } else if kills.is_some() {
            ", but the journal no longer has the kernel's report (sudo dmesg -T | grep -i -B1 -A1 'killed process')"
        } else if s.no_journalctl {
            ": what and why is in the kernel log (sudo dmesg -T | grep -i -B1 -A1 'killed process')"
        } else {
            ": what and why is in the kernel log, which needs root (sudo journalctl -k --grep 'Killed process')"
        };
        match boot {
            Some(n) if n > 0 => f.push(sys::warn(format!("{} process(es) killed for lack of memory (OOM) {}{}", n, span, report))),
            // no count: an empty journal is the only evidence, and a container's journal rarely gets the kernel's log
            None if kills.is_none() || s.container.is_some() => {}
            _ => f.push(sys::ok(format!("no OOM kills {}", span))),
        }
        return f;
    }
    let kills = kills.unwrap_or_default();

    let mut groups: Vec<Vec<&OomKill>> = Vec::new();
    for k in kills {
        let same = |g: &Vec<&OomKill>| g[0].process == k.process && g[0].cgroup == k.cgroup && g[0].limit_hit == k.limit_hit;
        match groups.iter_mut().find(|g| same(g)) {
            Some(g) => g.push(k),
            None => groups.push(vec![k]),
        }
    }
    groups.sort_by(|a, b| b[b.len() - 1].time.cmp(&a[a.len() - 1].time));
    f.extend(groups.iter().take(OOM_SHOWN).map(|g| oom_finding(s, g)));
    if groups.len() > OOM_SHOWN {
        let more: usize = groups[OOM_SHOWN..].iter().map(Vec::len).sum();
        f.push(sys::info(format!("{} more OOM kill(s) of other processes: {} show", more, CMD)));
    }
    // in a container the two can't be compared: the count is its own, the kernel's log (when it gets one) the host's
    if let Some(n) = boot
        && s.container.is_none()
        && n as usize > kills.len()
    {
        f.push(sys::info(format!("{} older OOM kill(s) since boot are no longer in the journal", n as usize - kills.len())));
    }
    f
}

pub fn review(s: &MemState) -> Vec<Finding> {
    let mut f = Vec::new();
    if s.total == 0 {
        f.push(sys::info("/proc/meminfo unreadable: memory checks skipped"));
        return f;
    }
    let avail = format!("{} of {} available ({}%)", sys::format_size(s.available), sys::format_size(s.total), pct(s.available, s.total));
    if pct(s.available, s.total) < 10 {
        f.push(sys::warn(format!("memory nearly full: {}", avail)));
    } else {
        f.push(sys::ok(format!("memory: {}", avail)));
    }

    let swap = s.swap_total();
    if swap == 0
        && let Some(kind) = &s.container
    {
        f.push(sys::info(format!("no swap: this system is a container ({}), its memory and swap are set on the host", kind)));
    } else if swap == 0 {
        let msg = "no swap: when memory runs out, the kernel kills a process at once (often the database); a small swapfile gives slack";
        if s.total <= SMALL_RAM {
            f.push(sys::warn(msg).with_fix(FIX))
        } else {
            f.push(sys::info(msg))
        }
        match s.swapfile {
            Swapfile::Ready(n) | Swapfile::Unchecked(n) => {
                f.push(sys::info(format!("{} ({}) exists but is switched off: {} turns it on", SWAPFILE, sys::format_size(n), FIX)));
            }
            Swapfile::NotSwap(n) => f.push(sys::info(format!(
                "{} ({}) exists but is not a swap file (a creation that did not finish?): remove it (sudo rm {}), then {}",
                SWAPFILE,
                sys::format_size(n),
                SWAPFILE,
                FIX
            ))),
            Swapfile::Missing => {}
        }
    } else if pct(s.swap_used(), swap) > 50 {
        f.push(sys::warn(format!(
            "swap {}% used ({} of {}): the server is short of memory",
            pct(s.swap_used(), swap),
            sys::format_size(s.swap_used()),
            sys::format_size(swap)
        )));
    } else {
        let names = s.swaps.iter().map(|x| x.path.as_str()).collect::<Vec<_>>().join(", ");
        f.push(sys::ok(format!("swap: {} {} ({}% used)", names, sys::format_size(swap), pct(s.swap_used(), swap))));
    }
    if swap > 0
        && let Some(v) = s.swappiness
    {
        let note = if s.container.is_some() {
            // the host's kernel setting, seen from inside: not this system's to change
            " (the host's setting)".to_string()
        } else if v > 30 {
            format!(": {} keeps swap for emergencies (sq linux memory update)", DEFAULT_SWAPPINESS)
        } else {
            String::new()
        };
        f.push(sys::info(format!("vm.swappiness = {}{}", v, note)));
    }
    // swap that is on now, but that nothing turns on again at boot
    if s.container.is_none()
        && let Some(fstab) = &s.fstab
    {
        for x in s.swaps.iter().filter(|x| x.kind == "file" && !fstab_has_swap(fstab, &x.path) && !s.swap_units.contains(&x.path)) {
            if x.path == SWAPFILE {
                f.push(
                    sys::warn(format!("{} is on now but not in {}: after a reboot the server runs without swap", SWAPFILE, FSTAB))
                        .with_fix(FIX),
                );
            } else {
                f.push(sys::info(format!(
                    "swap file {} is on but not in {}: unless something else turns it on at boot (a cloud agent, a service), it is gone \
                     after a reboot",
                    x.path, FSTAB
                )));
            }
        }
    }
    if let Some(over) = swappiness_override(s) {
        f.push(sys::warn(over));
    }

    f.extend(review_oom(s));

    if let Some(p) = s.pressure {
        if p >= 10.0 {
            f.push(sys::warn(format!("memory pressure: tasks waited for memory {:.1}% of the last 5 minutes", p)));
        } else if p >= 1.0 {
            f.push(sys::info(format!("some memory pressure: {:.1}% of the last 5 minutes", p)));
        }
    }
    f
}

/// A later sysctl file that sets vm.swappiness to something else than sq's drop-in: that file has the last word at boot.
fn swappiness_override(s: &MemState) -> Option<String> {
    let mine = s.swappiness_dropin?;
    let (value, file) = s.swappiness_boot.as_ref()?;
    if file == SYSCTL_DROPIN || value.parse::<u32>().ok() == Some(mine) {
        return None;
    }
    Some(format!(
        "{} = {} in {} is read after sq's file at boot and wins: remove that line to keep {} ({})",
        SWAPPINESS_KEY, value, file, mine, SYSCTL_DROPIN
    ))
}

pub fn render_show(s: &MemState) -> String {
    let mut lines = vec![format!("{} {}", color::bold_green("memory"), color::gray("RAM, swap & OOM kills"))];
    if let Some(kind) = &s.container {
        lines.push(sys::row("system", format!("a container ({}) {}", kind, color::gray("· memory and swap are set on its host"))));
    }
    lines.push(sys::row(
        "ram",
        format!(
            "{} total · {} available {}",
            sys::format_size(s.total),
            sys::format_size(s.available),
            color::gray(&format!("({}%)", pct(s.available, s.total)))
        ),
    ));
    if s.swaps.is_empty() {
        let note = match s.swapfile {
            Swapfile::Ready(n) | Swapfile::Unchecked(n) => format!(" · {} ({}) exists but is switched off", SWAPFILE, sys::format_size(n)),
            Swapfile::NotSwap(n) => format!(" · {} ({}) exists but is not a swap file", SWAPFILE, sys::format_size(n)),
            Swapfile::Missing => String::new(),
        };
        lines.push(sys::row("swap", format!("{}{}", color::yellow("none"), color::gray(&note))));
    }
    for (i, x) in s.swaps.iter().enumerate() {
        lines.push(sys::row(
            if i == 0 { "swap" } else { "" },
            format!(
                "{} {} {} · {} used",
                x.path,
                sys::format_size(x.size),
                color::gray(&format!("({})", x.kind)),
                sys::format_size(x.used)
            ),
        ));
    }
    if let Some(v) = s.swappiness {
        let src = if s.swappiness_dropin.is_some() { color::gray(&format!(" ({})", SYSCTL_DROPIN)) } else { String::new() };
        lines.push(sys::row("vm.swappiness", format!("{}{}", v, src)));
    }
    let boot = match (s.oom_since_boot, &s.oom_kills) {
        (Some(n), _) => format!("{} {}", n, s.oom_span()),
        (None, Some(k)) if !k.is_empty() => format!("{} in the kernel log", k.len()),
        _ => "?".into(),
    };
    let last = match &s.oom_kills {
        Some(k) => match k.last() {
            Some(l) => {
                let age = sys::parse_iso_epoch(&l.time).map(|t| format!(" ({})", sys::ago(s.now - t))).unwrap_or_default();
                format!(" · last {}{}", sys::short_time(&l.time), age)
            }
            None => String::new(),
        },
        // nothing was killed: no details to point to
        None if s.oom_since_boot == Some(0) => String::new(),
        None if s.container.is_some() => format!(" · {}", color::gray("details are in the kernel log, which the host keeps")),
        None if s.no_journalctl => format!(" · {}", color::gray("details are in the kernel log (sudo dmesg -T)")),
        None => format!(" · {}", color::gray("details need root (the kernel log)")),
    };
    lines.push(sys::row("oom kills", format!("{}{}", boot, last)));
    if let Some(p) = s.pressure {
        lines.push(sys::row("pressure", format!("{:.2}% {}", p, color::gray("(5 min avg of time tasks waited for memory)"))));
    }
    if !s.top.is_empty() {
        lines.push(String::new());
        let rows: Vec<Vec<String>> = s.top.iter().map(|(n, b)| vec![n.clone(), sys::format_size(*b)]).collect();
        lines.extend(sys::table(&["process", "memory (rss)"], &rows));
    }
    let kills = s.oom_kills.as_deref().unwrap_or_default();
    if !kills.is_empty() {
        lines.push(String::new());
        let rows: Vec<Vec<String>> = kills
            .iter()
            .rev()
            .take(10)
            .map(|k| {
                let why = match (k.limit_hit, k.limit) {
                    (true, Some(l)) => format!("limit {} hit", sys::format_size(l)),
                    (true, None) => "limit hit".to_string(),
                    (false, _) => color::yellow("server out of memory"),
                };
                let place = owner_label(s, &k.cgroup).unwrap_or_else(|| "host".to_string());
                let now = owner_now(s, &k.cgroup).map(|n| color::gray(&format!(" · {}", n))).unwrap_or_default();
                vec![
                    sys::short_time(&k.time),
                    k.process.clone(),
                    k.pid.to_string(),
                    sys::format_size(k.rss),
                    why,
                    format!("{}{}", place, now),
                ]
            })
            .collect();
        lines.extend(sys::table(&["oom kill", "process", "pid", "memory", "why", "where"], &rows));
    }
    lines.join("\n")
}

/// Review entry used by `sq linux review` (all topics).
pub fn collect_review() -> Vec<Finding> {
    review(&load_state())
}

// ---------------------------------------------------------------------------------------------------------------------
// Swapfile plan (pure)
// ---------------------------------------------------------------------------------------------------------------------

/// Commands that create and enable `/swapfile`. ext4 takes `fallocate`; other filesystems get `dd` (XFS and older
/// kernels reject fallocated swapfiles). btrfs / zfs need special handling: refused. A swap file that is there
/// already is switched on as it is; a file that is not a swap area is never overwritten.
pub fn swapfile_plan(bytes: u64, fstype: &str, existing: Swapfile) -> Result<Vec<String>, String> {
    match existing {
        Swapfile::NotSwap(n) => {
            return Err(format!(
                "{f} ({size}) exists but is not a swap file: a creation that did not finish, or another file under that name. \
                 Remove it (sudo rm {f}) and run this again",
                f = SWAPFILE,
                size = sys::format_size(n)
            ));
        }
        Swapfile::Ready(_) | Swapfile::Unchecked(_) => {
            return Ok(vec![sys::sudo(&format!("chmod 600 {}", SWAPFILE)), sys::sudo(&format!("swapon {}", SWAPFILE))]);
        }
        Swapfile::Missing => {}
    }
    if matches!(fstype, "btrfs" | "zfs") {
        return Err(format!("/ is {}: a swapfile there needs special setup, sq does not do it", fstype));
    }
    if bytes < MIN_SWAP {
        return Err(format!("a swapfile under {} is no safety net: use 1G or more (2G suits most servers)", sys::format_size(MIN_SWAP)));
    }
    let create = if fstype == "ext4" {
        format!("fallocate -l {} {}", bytes, SWAPFILE)
    } else {
        format!("dd if=/dev/zero of={} bs=1M count={} status=none", SWAPFILE, bytes / (1024 * 1024))
    };
    Ok(vec![
        sys::sudo(&create),
        sys::sudo(&format!("chmod 600 {}", SWAPFILE)),
        sys::sudo(&format!("mkswap {}", SWAPFILE)),
        sys::sudo(&format!("swapon {}", SWAPFILE)),
    ])
}

/// fstab has a line that turns the swap at `path` on at boot.
pub fn fstab_has_swap(fstab: &str, path: &str) -> bool {
    fstab.lines().any(|l| {
        let c: Vec<&str> = l.split_whitespace().collect();
        !l.trim_start().starts_with('#') && c.len() >= 3 && c[0] == path && c[2] == "swap"
    })
}

/// Shell script (run as root) that adds `/swapfile none swap sw 0 0` to fstab unless a line for it is there, after a
/// copy to `fstab.sq-bak`. It appends: nothing that is in the file passes through sq, so a file sq could not read, or
/// read only in part, can never be written back shorter.
pub fn fstab_append_script() -> String {
    format!(
        "f={fstab}; grep -Eqs '^[[:space:]]*{swap}[[:space:]]+[^[:space:]]+[[:space:]]+swap([[:space:]]|$)' \"$f\" && exit 0; \
         if [ -e \"$f\" ]; then cp -a \"$f\" \"$f.sq-bak\" || exit 1; [ -z \"$(tail -c1 \"$f\")\" ] || echo >> \"$f\" || exit 1; fi; \
         echo '{swap} none swap sw 0 0' >> \"$f\"",
        fstab = FSTAB,
        swap = SWAPFILE
    )
}

/// A size `--swap` takes back: `2G`, `512M`.
fn size_arg(bytes: u64) -> String {
    if bytes >= GIB && bytes.is_multiple_of(GIB) { format!("{}G", bytes / GIB) } else { format!("{}M", bytes.div_ceil(1024 * 1024).max(1)) }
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
        // options without an action belong to the default one: `sq linux memory --no-sudo`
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
    let opts = sys::parse_or_exit(CMD, args, &[], &["--no-sudo"]);
    if opts.help {
        return print_help();
    }
    sys::require_linux(false);
    sys::prepare_root_reads(opts.has("--no-sudo"));
    sys::print_review("memory", &collect_review());
}

fn run_update(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &["--swap", "--swappiness"], &[]);
    if opts.help {
        return print_help();
    }
    let real = sys::require_linux(opts.dry_run);
    let state = if real {
        sys::prepare_root_reads(false);
        load_state()
    } else {
        MemState {
            total: 2 * GIB,
            available: GIB,
            swappiness: Some(60),
            root_fs: Some((20 * GIB, "ext4".into())),
            fstab: Some(String::new()),
            ..Default::default()
        }
    };
    let fail = |msg: String| -> ! {
        eprintln!("{} {}", color::bold_red("error:"), msg);
        std::process::exit(1);
    };
    if let Some(kind) = &state.container {
        fail(format!("this system is a container ({}): swap and vm.swappiness belong to its host, set them there", kind));
    }
    println!(
        "{}  ram {} · swap {} · vm.swappiness {}",
        color::bold_green("memory"),
        sys::format_size(state.total),
        if state.swap_total() == 0 { "none".to_string() } else { sys::format_size(state.swap_total()) },
        state.swappiness.map(|v| v.to_string()).unwrap_or_else(|| "?".into())
    );

    // swapfile: only when no swap is on; vm.swappiness then follows a yes
    sys::begin_questions(&opts, if state.swap_total() > 0 { &["--swappiness"] } else { &["--swap"] });
    let mut swap_cmds: Vec<String> = Vec::new();
    let mut add_fstab = false;
    let mut swap_size = String::new();
    if state.swap_total() > 0 {
        if opts.value("--swap").is_some() {
            println!("{} swap is already on: --swap ignored", color::gray("·"));
        }
        // on now, but nothing turns it on again after a reboot
        add_fstab = state.swaps.iter().any(|x| x.path == SWAPFILE)
            && !state.swap_units.iter().any(|p| p == SWAPFILE)
            && state.fstab.as_deref().is_some_and(|t| !fstab_has_swap(t, SWAPFILE));
    } else {
        // a file that is not a swap area is never overwritten: say so before asking for a size
        if matches!(state.swapfile, Swapfile::NotSwap(_))
            && opts.value("--swap").map(String::as_str) != Some("-")
            && let Err(e) = swapfile_plan(0, "", state.swapfile)
        {
            fail(e);
        }
        let existing = state.swapfile.usable();
        let about = match existing {
            Some(n) => format!(
                "{} ({}) exists but is switched off: turn it on as it is, now and at boot ('-' = leave swap off)",
                SWAPFILE,
                sys::format_size(n)
            ),
            None => format!("create {} of this size, enable it now and at boot (/etc/fstab)", SWAPFILE),
        };
        let Some(size) = sys::resolve_value(
            &opts,
            &PromptSpec {
                flag: "--swap",
                label: "swapfile",
                about: &about,
                hint: "1G, 2G, 4G   ('-' = no swap)",
                default: existing.map(size_arg).unwrap_or_else(|| DEFAULT_SWAP.into()),
                kind: ValueKind::Size,
                optional: true,
                now: "no swap".into(),
                why: "without swap, a memory spike makes the kernel kill a process (OOM); a little swap absorbs short spikes",
                breaks: "it takes that much disk space; a server that swaps a lot gets slow (still better than a killed process)",
                advice: "about the RAM size, at most 4G (2G suits most servers); '-' to stay without swap",
                ask: "swapfile size?",
            },
        ) else {
            return sys::cancelled();
        };
        if size != "-" {
            let bytes = sys::parse_size(&size).unwrap_or(0);
            let mut fstype = String::new();
            if state.swapfile == Swapfile::Missing {
                let Some((free, fs)) = state.root_fs.clone() else {
                    fail("the free space of / can't be read (df): not creating a swapfile without knowing that it fits".to_string());
                };
                if bytes + KEEP_FREE > free {
                    fail(format!(
                        "/ has {} free: a {} swapfile would leave less than {}",
                        sys::format_size(free),
                        size,
                        sys::format_size(KEEP_FREE)
                    ));
                }
                fstype = fs;
            }
            match swapfile_plan(bytes, &fstype, state.swapfile) {
                Ok(c) => swap_cmds = c,
                Err(e) => fail(e),
            }
            // unreadable fstab: the script that appends looks for the line itself
            add_fstab = state.fstab.as_deref().is_none_or(|t| !fstab_has_swap(t, SWAPFILE));
            swap_size = match existing {
                Some(n) => {
                    if sys::parse_size(&size_arg(n)) != Some(bytes) {
                        println!(
                            "{} {} exists ({}): it is turned on as it is; for another size remove it first (sudo rm {})",
                            color::gray("·"),
                            SWAPFILE,
                            sys::format_size(n),
                            SWAPFILE
                        );
                    }
                    sys::format_size(n)
                }
                None => size,
            };
        }
    }

    // swappiness: only matters with swap
    let mut swappiness: Option<u32> = None;
    if state.swap_total() > 0 || !swap_cmds.is_empty() {
        let Some(v) = sys::resolve_value(
            &opts,
            &PromptSpec {
                flag: "--swappiness",
                label: "vm.swappiness",
                about: "how eagerly the kernel moves memory to swap: low = only under real memory pressure \
                        (the kernel's default is 60)",
                hint: "10 (swap as a safety net), 60 (kernel default)",
                default: state.swappiness_dropin.unwrap_or(DEFAULT_SWAPPINESS).to_string(),
                kind: ValueKind::Int(0, 100),
                optional: false,
                now: state.swappiness.map(|v| v.to_string()).unwrap_or_default(),
                why: "a low value keeps programs in RAM and uses swap only when memory runs out; 60 swaps idle memory out \
                      early, which slows programs when they wake up",
                breaks: "nothing; 0-1 leaves swap nearly unused, so an OOM kill can come first",
                advice: "10",
                ask: "vm.swappiness?",
            },
        ) else {
            return sys::cancelled();
        };
        let v: u32 = v.parse().unwrap_or(DEFAULT_SWAPPINESS);
        if state.swappiness_dropin != Some(v) || state.swappiness != Some(v) {
            swappiness = Some(v);
        }
    } else if opts.value("--swappiness").is_some() {
        println!("{} no swap: --swappiness ignored", color::gray("·"));
    }

    sys::print_answers();
    println!();
    if swap_cmds.is_empty() && swappiness.is_none() && !add_fstab {
        println!("{} already up to date", color::green("✓"));
        // right for now: a later file still has the last word at the next boot
        if let Some(over) = swappiness_override(&state) {
            sys::bullet(0, &color::yellow("⚠"), &over).iter().for_each(|l| println!("{}", l));
        }
        return;
    }
    println!("will run:");
    for c in &swap_cmds {
        println!("  {}", color::yellow(c));
    }
    if add_fstab {
        println!(
            "  {} {}",
            color::yellow(&format!("append to {}: {} none swap sw 0 0", FSTAB, SWAPFILE)),
            color::gray("(copy: fstab.sq-bak)")
        );
    }
    if let Some(v) = swappiness {
        println!("  {}", color::yellow(&format!("write {}: vm.swappiness = {}", SYSCTL_DROPIN, v)));
        println!("  {}", color::yellow(&sys::sudo(&format!("sysctl -w vm.swappiness={}", v))));
    }
    if !sys::confirm_apply(&opts, "run these commands now?") {
        return;
    }
    if !sys::sudo_validate() {
        std::process::exit(1);
    }
    let created = state.swapfile == Swapfile::Missing;
    for c in &swap_cmds {
        if !sys::run_shown(c) {
            eprintln!("{} failed: {}", color::bold_red("error:"), c);
            if created {
                // a half-made file only takes disk space, and would stop the next run
                if sys::run_shown(&sys::sudo(&format!("rm -f {}", SWAPFILE))) {
                    eprintln!("{} removed the unfinished {}: nothing changed", color::gray("·"), SWAPFILE);
                }
            } else {
                eprintln!(
                    "{} {} could not be turned on as it is: for a new one, remove it (sudo rm {}) and run this again",
                    color::gray("·"),
                    SWAPFILE,
                    SWAPFILE
                );
            }
            std::process::exit(1);
        }
    }
    if !swap_cmds.is_empty() {
        println!("{} swap on: {} {}", color::green("✓"), SWAPFILE, swap_size);
    }
    if add_fstab {
        let cmd = sys::sudo(&format!("sh -c {}", util::shell_single_quote(&fstab_append_script())));
        if util::exec(&cmd, false, true).0 {
            fail(format!(
                "could not add {} to {}: swap is on now, but off again after a reboot. Add this line there yourself: {} none swap sw 0 0",
                SWAPFILE, FSTAB, SWAPFILE
            ));
        }
        println!("{} {} enabled at boot ({})", color::green("✓"), SWAPFILE, FSTAB);
    }
    if let Some(v) = swappiness {
        let content = format!("# written by sq linux memory update\nvm.swappiness = {}\n", v);
        if let Err(e) = sys::write_root_file(SYSCTL_DROPIN, &content) {
            eprintln!("{} {}", color::bold_red("error:"), e);
            std::process::exit(1);
        }
        if !sys::run_shown(&sys::sudo(&format!("sysctl -w vm.swappiness={}", v))) {
            std::process::exit(1);
        }
        println!("{} vm.swappiness = {} ({})", color::green("✓"), v, SYSCTL_DROPIN);
        // a later file has the last word at boot: say so, or the value is back after the next reboot. Read again
        // now that sq's file is there: a file that sorts before it lost its say with this write.
        if let Some((value, file)) = &swappiness_at_boot()
            && file != SYSCTL_DROPIN
            && value.parse::<u32>().ok() != Some(v)
        {
            let note = format!(
                "{} also sets {} = {} and is read later at boot: remove that line there, or the value is {} again after a reboot",
                file, SWAPPINESS_KEY, value, value
            );
            sys::bullet(0, &color::yellow("⚠"), &note).iter().for_each(|l| println!("{}", l));
        }
    }
}

pub fn print_help() {
    let actions = color::bold_green("actions:");
    let update_opts = color::bold_green("update options:");
    let common = color::bold_green("common options:");
    let examples = color::bold_green("examples:");
    util::print(format!(
        r#"
info : RAM, swap, OOM kills and memory pressure; add a swapfile and set vm.swappiness
usage: sq linux memory [show|review|update] [options]

{actions}
  show      (default) RAM total / available, swap devices, vm.swappiness, memory pressure, largest
            processes, and the OOM kills since boot: when, process, memory, why, which container / service
  review    memory nearly full, no swap (warn up to 8G RAM), swap over half used, swap that is on but not
            in /etc/fstab (gone after a reboot), a later sysctl file that overrides vm.swappiness, pressure,
            and each OOM kill since boot: what was killed, where, why (the server ran out, or a container /
            service hit its memory limit) and how to fix it (a warning for the last {RECENT_DAYS} days, info before)
  update    when no swap is on: create {SWAPFILE} (fallocate on ext4, dd elsewhere), mkswap, swapon, and
            add it to /etc/fstab (a line appended, copy: fstab.sq-bak); set vm.swappiness in
            {SYSCTL_DROPIN}. A {SWAPFILE} that is a swap file already is switched on
            as it is; one that is not is left alone (sq says how to remove it). A step that fails removes
            the file it just made

{update_opts}
  --swap <size|->         swapfile size, '-' = no swapfile           (default: {DEFAULT_SWAP})
  --swappiness <0-100>    how eagerly the kernel swaps                (default: {DEFAULT_SWAPPINESS})

{common}
  -y, --yes          no prompts: use flag values or defaults and apply without confirmation
  --dry-run          preview and stop (also runs on macOS)
  --no-sudo          show/review: never ask for the sudo password (the OOM journal check is skipped)
  -h, --help         show this help message

note: btrfs / zfs root filesystems are refused (a swapfile there needs special setup), and so is a
      container (LXC, Docker): its swap is set on the host. OOM kills come from the kernel's report in the
      journal (journalctl -k), so the details need root.

{examples}
  sq linux memory
  sq linux memory review
  sq linux memory update --swap 2G --swappiness 10"#
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parsers() {
        let (total, avail) = parse_meminfo("MemTotal:        4014048 kB\nMemFree:  100 kB\nMemAvailable:    1003512 kB\n");
        assert_eq!((total, avail), (4014048 * 1024, 1003512 * 1024));
        let swaps = parse_swaps(
            "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n/swapfile                               file\t\t2097148\t\t1024\t\t-2\n",
        );
        assert_eq!(swaps, vec![Swap { path: "/swapfile".into(), kind: "file".into(), size: 2097148 * 1024, used: 1024 * 1024 }]);
        assert!(parse_swaps("Filename Type Size Used Priority\n").is_empty());
        assert_eq!(parse_vmstat_oom("pgfault 1\noom_kill 3\n"), Some(3));
        assert_eq!(
            parse_psi("some avg10=0.00 avg60=0.10 avg300=1.25 total=3161669\nfull avg10=0.00 avg60=0.00 avg300=0.50 total=1\n"),
            Some(1.25)
        );
        assert_eq!(
            parse_ps("  2048 postgres\n  1024 postgres\n   512 sshd\n  4096 java\n", 2),
            vec![("java".to_string(), 4096 * 1024), ("postgres".to_string(), 3072 * 1024)]
        );
        assert_eq!(parse_df_root("    Avail Type\n41875931136 ext4\n"), Some((41875931136, "ext4".into())));
        assert_eq!(parse_swappiness_conf("# x\nvm.swappiness = 10\n"), Some(10));
        assert_eq!(parse_swappiness_conf("#vm.swappiness = 10\n"), None);
    }

    /// Kernel 6.x reports, as `journalctl -k -o short-iso --grep OOM_GREP` prints them: a server-wide OOM (java in a
    /// compose container, no swap then), then a container (`docker run -m 32m`) and a service (`MemoryMax=32M`)
    /// hitting their limits — the last two captured in sq-e2e.
    const OOM_LOG: &str = "\
2026-12-01T03:12:00+0000 vps kernel: java invoked oom-killer: gfp_mask=0x140cca(GFP_HIGHUSER_MOVABLE|__GFP_COMP), order=0, oom_score_adj=0
2026-12-01T03:12:00+0000 vps kernel: Total swap = 0kB
2026-12-01T03:12:00+0000 vps kernel: oom-kill:constraint=CONSTRAINT_NONE,nodemask=(null),cpuset=/,mems_allowed=0,global_oom,task_memcg=/system.slice/docker-aaaa.scope,task=java,pid=4321,uid=0
2026-12-01T03:12:00+0000 vps kernel: Out of memory: Killed process 4321 (java) total-vm:12000000kB, anon-rss:10276044kB, file-rss:1024kB, shmem-rss:0kB, UID:0 pgtables:21000kB oom_score_adj:0
2026-12-13T08:18:43+0000 vps kernel: tail invoked oom-killer: gfp_mask=0xcc0(GFP_KERNEL), order=0, oom_score_adj=0
2026-12-13T08:18:43+0000 vps kernel: memory: usage 32768kB, limit 32768kB, failcnt 21
2026-12-13T08:18:43+0000 vps kernel: oom-kill:constraint=CONSTRAINT_MEMCG,nodemask=(null),cpuset=e2e-hog.service,mems_allowed=0,oom_memcg=/kiri/ef04/system.slice/e2e-hog.service,task_memcg=/kiri/ef04/system.slice/e2e-hog.service,task=tail,pid=8754,uid=0
2026-12-13T08:18:43+0000 vps kernel: Memory cgroup out of memory: Killed process 8754 (tail) total-vm:35224kB, anon-rss:32512kB, file-rss:1192kB, shmem-rss:0kB, UID:0 pgtables:104kB oom_score_adj:0
2026-12-13T08:18:45+0000 vps kernel: tail invoked oom-killer: gfp_mask=0xcc0(GFP_KERNEL), order=0, oom_score_adj=0
2026-12-13T08:18:45+0000 vps kernel: memory: usage 32768kB, limit 32768kB, failcnt 5581
2026-12-13T08:18:45+0000 vps kernel: oom-kill:constraint=CONSTRAINT_MEMCG,nodemask=(null),cpuset=docker-6c81.scope,mems_allowed=0,oom_memcg=/kiri/ef04/system.slice/docker-6c81.scope,task_memcg=/kiri/ef04/system.slice/docker-6c81.scope,task=tail,pid=8722,uid=0
2026-12-13T08:18:45+0000 vps kernel: Memory cgroup out of memory: Killed process 8722 (tail) total-vm:1079792kB, anon-rss:30336kB, file-rss:784kB, shmem-rss:0kB, UID:0 pgtables:2160kB oom_score_adj:0
";

    #[test]
    fn test_parse_oom_kills() {
        let kills = parse_oom_kills(OOM_LOG);
        assert_eq!(kills.len(), 3);
        assert_eq!(
            kills[0],
            OomKill {
                time: "2026-12-01T03:12:00+0000".into(),
                pid: 4321,
                process: "java".into(),
                rss: (10276044 + 1024) * 1024,
                limit_hit: false,
                cgroup: "/system.slice/docker-aaaa.scope".into(),
                limit_cgroup: String::new(),
                limit: None,
                swap_then: Some(0),
            }
        );
        assert_eq!((kills[1].pid, kills[1].limit_hit, kills[1].limit, kills[1].swap_then), (8754, true, Some(32 << 20), None));
        assert_eq!(kills[1].limit_cgroup, "/kiri/ef04/system.slice/e2e-hog.service");
        assert_eq!((kills[2].process.as_str(), kills[2].rss), ("tail", (30336 + 784) * 1024));
        // a report cut short (no "Killed process") is dropped; "no limit" is a huge number
        assert!(parse_oom_kills("2026-12-01T03:12:00+0000 vps kernel: x invoked oom-killer: order=0\n").is_empty());
        let k = parse_oom_kills(
            "2026-12-01T03:12:00+0000 vps kernel: memory: usage 0kB, limit 9007199254740988kB, failcnt 0\n\
             2026-12-01T03:12:00+0000 vps kernel: Memory cgroup out of memory: Killed process 7 (a b) total-vm:1kB, anon-rss:4kB, UID:0\n",
        );
        assert_eq!((k[0].process.as_str(), k[0].limit, k[0].limit_hit, k[0].rss), ("a b", None, true, 4096));
    }

    #[test]
    fn test_cgroup_kind_and_sizes() {
        let id = "6c81e8c2bb0e241e4960fb495fb0517bab4458618fb5909fd1a46bfabca72759";
        assert_eq!(cgroup_kind(&format!("/system.slice/docker-{}.scope", id)), Some(CgroupKind::Container(id.into())));
        assert_eq!(cgroup_kind(&format!("/docker/{}", id)), Some(CgroupKind::Container(id.into())));
        assert_eq!(cgroup_kind("/system.slice/nginx.service"), Some(CgroupKind::Service("nginx.service".into())));
        assert_eq!(cgroup_kind("/user.slice/user-1000.slice/session-3.scope"), Some(CgroupKind::Session(1000)));
        assert_eq!(cgroup_kind("/user.slice/user-1000.slice/user@1000.service/app.slice/x.service"), Some(CgroupKind::Session(1000)));
        assert_eq!(cgroup_kind("/init.scope"), Some(CgroupKind::Other("init.scope".into())));
        assert_eq!(cgroup_kind("/"), None);
        let mib = 1024 * 1024;
        assert_eq!(limit_size(64 * mib, false), "64m");
        assert_eq!(limit_size(100 * mib, true), "128M");
        assert_eq!(limit_size(GIB, false), "1g");
        assert_eq!(limit_size(GIB + GIB / 2, false), "1536m");
        assert_eq!(limit_size(11 * GIB + GIB / 2, false), "12g");
    }

    fn container(name: &str, status: &str, compose: Option<(&str, &str)>) -> docker::Container {
        docker::Container {
            name: name.into(),
            status: status.into(),
            compose: compose.map(|(f, s)| (f.to_string(), s.to_string())),
            ..Default::default()
        }
    }

    fn texts(f: &Finding) -> Vec<String> {
        let plain = |t: &str| {
            let mut out = String::new();
            let mut esc = false;
            for c in t.chars() {
                match (esc, c) {
                    (false, '\x1b') => esc = true,
                    (true, 'm') => esc = false,
                    (true, _) => {}
                    (false, c) => out.push(c),
                }
            }
            out
        };
        f.details.iter().map(|d| plain(d)).collect()
    }

    #[test]
    fn test_review_oom() {
        let swap = Swap { path: "/swapfile".into(), kind: "file".into(), size: 2 * GIB, used: 0 };
        let mut s = state(16, vec![swap]);
        s.oom_since_boot = Some(3);
        s.oom_kills = Some(parse_oom_kills(OOM_LOG));
        s.now = sys::parse_iso_epoch("2026-12-13T08:30:00+0000").unwrap();
        s.owners = vec![
            (
                "/system.slice/docker-aaaa.scope".into(),
                Owner::Container {
                    id: "aaaa".into(),
                    now: Some(Box::new(container("app", "running", Some(("/srv/app/compose.yml", "app"))))),
                },
            ),
            (
                "/kiri/ef04/system.slice/e2e-hog.service".into(),
                Owner::Service { unit: "e2e-hog.service".into(), state: "failed".into(), limit: Some(32 * MIB) },
            ),
            (
                "/kiri/ef04/system.slice/docker-6c81.scope".into(),
                Owner::Container {
                    id: "6c81".into(),
                    now: Some(Box::new(docker::Container { memory_limit: 32 * MIB, ..container("e2e-oom", "exited", None) })),
                },
            ),
        ];
        let f = review_oom(&s);
        assert_eq!(f.len(), 3, "{:#?}", f);

        // newest first: the container that hit its own limit
        assert_eq!(f[0].level, sys::Level::Warn);
        assert_eq!(
            f[0].message,
            "OOM kill 2026-12-13 08:18 (11 min ago): tail (pid 8722, using 30.4M) was killed because container e2e-oom hit its memory limit (32.0M)"
        );
        assert_eq!(
            texts(&f[0]),
            vec![
                "now  exited: docker start e2e-oom",
                "fix  raise the limit, e.g. to 64M: docker update --memory 64m --memory-swap 128m e2e-oom",
                "     or make tail use less memory",
            ]
        );
        assert!(texts(&f[1])[1].ends_with("raise the limit, e.g. to 64M: sudo systemctl set-property e2e-hog.service MemoryMax=64M"));
        assert_eq!(texts(&f[1])[0], "now  failed: sudo systemctl restart e2e-hog.service");

        // 12 days ago, the whole server: info, with the cause and the compose fix
        assert_eq!(f[2].level, sys::Level::Info);
        assert_eq!(
            f[2].message,
            "OOM kill 2026-12-01 03:12 (12 days ago): the server ran out of memory and the kernel killed java (pid 4321, using 9.8G) in container app (compose: /srv/app/compose.yml, service app)"
        );
        assert_eq!(
            texts(&f[2]),
            vec![
                "now  running",
                "why  RAM was full and there was no swap then (2.0G of swap is on now)",
                "fix  cap container app so it can't take the whole server, e.g. at 12G (¾ of RAM): mem_limit: 12g for service app in /srv/app/compose.yml, then docker compose up -d",
                "     (right away, until the container is recreated: docker update --memory 12g --memory-swap 24g app)",
                "     or make java use less memory: lower the JVM heap (-Xmx, or -XX:MaxRAMPercentage)",
            ]
        );
        assert_eq!(f[2].fix, None, "swap is on: nothing to run");

        // no swap now, recent: a warning with the swap fix
        let mut bare = s.clone();
        bare.swaps.clear();
        bare.now = sys::parse_iso_epoch("2026-12-02T03:12:00+0000").unwrap();
        bare.oom_kills = Some(parse_oom_kills(OOM_LOG).into_iter().take(1).collect());
        bare.oom_since_boot = Some(4);
        let f = review_oom(&bare);
        assert_eq!((f[0].level, f[0].fix.as_deref()), (sys::Level::Warn, Some(FIX)));
        assert_eq!(texts(&f[0])[1], "why  RAM was full and there is no swap to fall back on");
        assert!(texts(&f[0])[2].starts_with("fix  add swap, so a spike slows things down instead of killing"));
        assert!(texts(&f[0])[3].starts_with("     cap container app so it can't take the whole server"));
        assert_eq!(f[1].message, "3 older OOM kill(s) since boot are no longer in the journal");

        // counted but not in the journal, or the journal unreadable
        let mut gone = state(4, vec![]);
        gone.oom_since_boot = Some(1);
        gone.oom_kills = Some(vec![]);
        assert!(review_oom(&gone)[0].message.contains("the journal no longer has the kernel's report"));
        gone.oom_kills = None;
        assert!(review_oom(&gone)[0].message.contains("needs root (sudo journalctl -k"));
        // no journald on this system: the kernel's log is read with dmesg
        gone.no_journalctl = true;
        let m = &review_oom(&gone)[0].message;
        assert!(m.contains("is in the kernel log (sudo dmesg -T") && !m.contains("journalctl"), "{}", m);
        gone.oom_since_boot = Some(0);
        assert_eq!(review_oom(&gone)[0].message, "no OOM kills since boot");
        // neither a count nor a log: nothing is claimed
        gone.oom_since_boot = None;
        assert!(review_oom(&gone).is_empty());
    }

    /// Inside a container `/proc/vmstat` counts the whole host: the container's own cgroup is what counts for it.
    #[test]
    fn test_review_oom_in_a_container() {
        assert_eq!(parse_vmstat_oom("low 0\nhigh 0\nmax 12\noom 3\noom_kill 2\noom_group_kill 0\n"), Some(2), "memory.events");

        let mut s = state(4, vec![]);
        s.container = Some("lxc".into());
        s.oom_since_boot = Some(0);
        s.oom_kills = Some(vec![]);
        assert_eq!(review_oom(&s)[0].message, "no OOM kills since this container started");
        assert!(render_show(&s).contains("0 since this container started"));
        s.oom_kills = None;
        assert!(render_show(&s).lines().any(|l| l.ends_with("0 since this container started")), "no kills: no details to point to");
        s.oom_kills = Some(vec![]);

        // counted, and the kernel's report is in the host's log (journald in a container rarely gets it)
        s.oom_since_boot = Some(2);
        let f = review_oom(&s);
        assert_eq!((f.len(), f[0].level), (1, sys::Level::Warn));
        assert!(f[0].message.starts_with("2 process(es) killed for lack of memory (OOM) since this container started: "));
        assert!(f[0].message.contains("which the host keeps (there: dmesg -T"), "{}", f[0].message);
        s.oom_kills = None;
        assert!(review_oom(&s)[0].message.contains("which the host keeps"));
        assert!(render_show(&s).lines().any(|l| l.contains("2 since this container started") && l.contains("which the host keeps")));

        // no count of its own (cgroup v1, or the host's cgroup tree): nothing to go by, nothing is claimed
        s.oom_since_boot = None;
        assert!(review_oom(&s).is_empty());
        s.oom_kills = Some(vec![]);
        assert!(review_oom(&s).is_empty(), "an empty journal proves nothing here");

        // a privileged container reads the host's kernel log: its kills are listed, but never set against the own count
        s.oom_kills = Some(parse_oom_kills(OOM_LOG));
        s.oom_since_boot = Some(40);
        let f = review_oom(&s);
        assert!(f[0].message.starts_with("OOM kill "));
        assert!(f.iter().all(|x| !x.message.contains("older OOM kill")), "{:?}", f.iter().map(|x| &x.message).collect::<Vec<_>>());
        s.oom_since_boot = None;
        assert!(render_show(&s).lines().any(|l| l.contains("oom kills") && l.contains("in the kernel log")));
    }

    const MIB: u64 = 1024 * 1024;

    /// One kill of `tail` (30M) in the container `job`, for hitting a limit of `limit_kib`.
    fn limit_kill(limit_kib: u64) -> String {
        format!(
            "2026-12-13T08:18:45+0000 vps kernel: tail invoked oom-killer: gfp_mask=0xcc0(GFP_KERNEL), order=0, oom_score_adj=0\n\
             2026-12-13T08:18:45+0000 vps kernel: memory: usage {l}kB, limit {l}kB, failcnt 5\n\
             2026-12-13T08:18:45+0000 vps kernel: oom-kill:constraint=CONSTRAINT_MEMCG,nodemask=(null),cpuset=x,mems_allowed=0,\
             oom_memcg=/system.slice/docker-bbbb.scope,task_memcg=/system.slice/docker-bbbb.scope,task=tail,pid=8722,uid=0\n\
             2026-12-13T08:18:45+0000 vps kernel: Memory cgroup out of memory: Killed process 8722 (tail) total-vm:1079792kB, \
             anon-rss:30336kB, file-rss:784kB, shmem-rss:0kB, UID:0 pgtables:2160kB oom_score_adj:0\n",
            l = limit_kib
        )
    }

    #[test]
    fn test_oom_advice_knows_limits_and_ram() {
        let job = |limit: u64| {
            let now = docker::Container { memory_limit: limit, ..container("job", "running", None) };
            vec![("/system.slice/docker-bbbb.scope".to_string(), Owner::Container { id: "bbbb".into(), now: Some(Box::new(now)) })]
        };
        let mut s = state(4, vec![]);
        s.now = sys::parse_iso_epoch("2026-12-13T08:30:00+0000").unwrap();
        s.oom_since_boot = Some(1);

        // the limit was raised (or removed) after the kill: no advice about the old one
        s.oom_kills = Some(parse_oom_kills(&limit_kill(32768)));
        s.owners = job(256 * MIB);
        assert_eq!(texts(&review_oom(&s)[0])[1], "fix  the limit was raised since, to 256.0M: nothing to do unless it is killed again");
        s.owners = job(0);
        assert_eq!(texts(&review_oom(&s)[0])[1], "fix  the limit was removed since: nothing to do unless it is killed again");

        // doubling 2G on a 4G server would be the whole server: stop at ¾ of RAM
        s.oom_kills = Some(parse_oom_kills(&limit_kill(2 * 1024 * 1024)));
        s.owners = job(2 * GIB);
        assert_eq!(
            texts(&review_oom(&s)[0])[1],
            "fix  raise the limit, e.g. to 3G (¾ of RAM): docker update --memory 3g --memory-swap 6g job"
        );
        // a limit that is most of the RAM already: raising it is no fix
        s.oom_kills = Some(parse_oom_kills(&limit_kill(3 * 1024 * 1024 + 512 * 1024)));
        s.owners = job(3 * GIB + GIB / 2);
        let d = texts(&review_oom(&s)[0]);
        assert_eq!(
            d[1],
            "fix  the limit is most of this server's RAM (4.0G) already: make tail use less memory, or move to a larger server"
        );
        assert_eq!(d.len(), 2, "{:#?}", d);

        // a unit systemd no longer knows (a one-off systemd-run) reads as "no limit": that is not a limit taken away,
        // and there is no unit left to set a property on
        assert_eq!(parse_unit_now("LoadState=not-found\nMemoryMax=infinity\n", "inactive\n"), ("removed".to_string(), None));
        assert_eq!(parse_unit_now("LoadState=loaded\nMemoryMax=infinity\n", "active\n"), ("active".to_string(), Some(0)));
        assert_eq!(parse_unit_now("LoadState=loaded\nMemoryMax=33554432\n", "failed\n"), ("failed".to_string(), Some(32 * MIB)));
        assert_eq!(parse_unit_now("", ""), (String::new(), None));
        let (state_now, limit) = parse_unit_now("LoadState=not-found\nMemoryMax=infinity\n", "inactive\n");
        s.oom_kills = Some(parse_oom_kills(&limit_kill(32768).replace("docker-bbbb.scope", "e2e-hog.service")));
        s.owners =
            vec![("/system.slice/e2e-hog.service".to_string(), Owner::Service { unit: "e2e-hog.service".into(), state: state_now, limit })];
        let f = &review_oom(&s)[0];
        assert!(f.message.ends_with("because e2e-hog.service (removed since) hit its memory limit (32.0M)"), "{}", f.message);
        assert_eq!(texts(f), ["fix  raise the limit, e.g. to 64M", "     or make tail use less memory"]);

        // the whole server ran out, and what the kernel killed was small or limited already: the memory went elsewhere
        let host = OOM_LOG.lines().take(4).collect::<Vec<_>>().join("\n").replace("anon-rss:10276044kB", "anon-rss:409600kB");
        let swap = Swap { path: "/swapfile".into(), kind: "file".into(), size: 2 * GIB, used: 0 };
        let mut s = state(16, vec![swap]);
        s.now = sys::parse_iso_epoch("2026-12-01T04:00:00+0000").unwrap();
        s.oom_kills = Some(parse_oom_kills(&host));
        let app = |limit: u64| {
            let now = docker::Container { memory_limit: limit, ..container("app", "running", None) };
            vec![("/system.slice/docker-aaaa.scope".to_string(), Owner::Container { id: "aaaa".into(), now: Some(Box::new(now)) })]
        };
        s.owners = app(0);
        let d = texts(&review_oom(&s)[0]);
        assert_eq!(
            d[2],
            "fix  java held 401.0M of the 16.0G RAM, so it did not fill it alone: sq linux memory lists the largest processes: limit them, or add RAM"
        );
        assert!(!d.iter().any(|l| l.contains("cap container app")), "{:#?}", d);
        s.oom_kills = Some(parse_oom_kills(&OOM_LOG.lines().take(4).collect::<Vec<_>>().join("\n")));
        s.owners = app(8 * GIB);
        let d = texts(&review_oom(&s)[0]);
        assert!(
            d[2].starts_with("fix  container app is limited to 8.0G already, so the memory went elsewhere: sq linux memory lists"),
            "{:#?}",
            d
        );

        assert_eq!(parse_memory_max("infinity\n"), Some(0));
        assert_eq!(parse_memory_max("536870912\n"), Some(512 * MIB));
        assert_eq!(parse_memory_max("18446744073709551615"), Some(0), "older systemd: no limit as the largest number");
        assert_eq!(parse_memory_max(""), None);
    }

    fn state(total_gib: u64, swaps: Vec<Swap>) -> MemState {
        MemState { total: total_gib * GIB, available: total_gib * GIB / 2, swaps, swappiness: Some(60), ..Default::default() }
    }

    #[test]
    fn test_review_memory() {
        let f = review(&state(4, vec![]));
        assert!(f.iter().any(|x| x.level == sys::Level::Ok && x.message.starts_with("memory: 2.0G of 4.0G available (50%)")));
        let no_swap = f.iter().find(|x| x.message.starts_with("no swap")).unwrap();
        assert_eq!((no_swap.level, no_swap.fix.as_deref()), (sys::Level::Warn, Some(FIX)));
        assert_eq!(review(&state(32, vec![])).iter().find(|x| x.message.starts_with("no swap")).unwrap().level, sys::Level::Info);

        let swap = Swap { path: "/swapfile".into(), kind: "file".into(), size: 2 * GIB, used: GIB / 4 };
        let mut s = state(4, vec![swap.clone()]);
        s.pressure = Some(12.5);
        let f = review(&s);
        assert!(f.iter().any(|x| x.level == sys::Level::Ok && x.message == "swap: /swapfile 2.0G (12% used)"));
        assert!(f.iter().any(|x| x.level == sys::Level::Info && x.message.starts_with("vm.swappiness = 60: 10 keeps swap")));
        assert!(f.iter().any(|x| x.level == sys::Level::Warn && x.message.starts_with("memory pressure: tasks waited for memory 12.5%")));

        let mut full = state(4, vec![Swap { used: 2 * GIB - 1, ..swap }]);
        full.available = GIB / 20;
        full.oom_since_boot = Some(0);
        let f = review(&full);
        assert!(f.iter().any(|x| x.level == sys::Level::Warn && x.message.starts_with("memory nearly full")));
        assert!(f.iter().any(|x| x.level == sys::Level::Warn && x.message.starts_with("swap 99% used")));
        assert!(f.iter().any(|x| x.level == sys::Level::Ok && x.message == "no OOM kills since boot"));
        assert_eq!(review(&MemState::default())[0].level, sys::Level::Info);
    }

    #[test]
    fn test_swapfile_plan_and_fstab() {
        let plan = swapfile_plan(2 * GIB, "ext4", Swapfile::Missing).unwrap();
        assert!(plan[0].ends_with("fallocate -l 2147483648 /swapfile"));
        assert!(plan[1].ends_with("chmod 600 /swapfile") && plan[2].ends_with("mkswap /swapfile") && plan[3].ends_with("swapon /swapfile"));
        let xfs = swapfile_plan(GIB, "xfs", Swapfile::Missing).unwrap();
        assert!(xfs[0].ends_with("dd if=/dev/zero of=/swapfile bs=1M count=1024 status=none"));
        assert!(swapfile_plan(GIB, "btrfs", Swapfile::Missing).is_err());
        assert!(swapfile_plan(1024 * 1024, "ext4", Swapfile::Missing).unwrap_err().contains("no safety net"));

        // a swap file that is there is switched on as it is (even on btrfs: whoever made it set it up)
        for existing in [Swapfile::Ready(GIB), Swapfile::Unchecked(GIB)] {
            let plan = swapfile_plan(2 * GIB, "btrfs", existing).unwrap();
            assert_eq!(plan.len(), 2, "{:?}", plan);
            assert!(plan[0].ends_with("chmod 600 /swapfile") && plan[1].ends_with("swapon /swapfile"));
        }
        // a file that is not a swap area (a creation that stopped half-way) is never formatted over
        let err = swapfile_plan(2 * GIB, "ext4", Swapfile::NotSwap(300 * MIB)).unwrap_err();
        assert!(err.contains("/swapfile (300.0M) exists but is not a swap file") && err.contains("sudo rm /swapfile"), "{}", err);
        assert_eq!((Swapfile::Ready(GIB).usable(), Swapfile::NotSwap(GIB).usable(), Swapfile::Missing.usable()), (Some(GIB), None, None));

        assert!(!fstab_has_swap("UUID=x / ext4 defaults 0 1", SWAPFILE));
        assert!(!fstab_has_swap("", SWAPFILE));
        assert!(fstab_has_swap("UUID=x / ext4 defaults 0 1\n/swapfile none swap sw 0 0\n", SWAPFILE));
        assert!(fstab_has_swap("  /swapfile\tswap\tswap\tdefaults\t0 0", SWAPFILE));
        assert!(!fstab_has_swap("#/swapfile none swap sw 0 0\n", SWAPFILE), "a commented line doesn't count");
        assert!(!fstab_has_swap("/swapfile2 none swap sw 0 0\n", SWAPFILE));

        // the line is appended by root's own shell: what fstab holds never passes through sq
        let script = fstab_append_script();
        assert!(script.starts_with("f=/etc/fstab; grep -Eqs '^[[:space:]]*/swapfile[[:space:]]+"), "{}", script);
        assert!(script.contains("cp -a \"$f\" \"$f.sq-bak\" || exit 1"));
        assert!(script.ends_with("echo '/swapfile none swap sw 0 0' >> \"$f\""));
        assert!(!script.contains(" > \"$f\""), "never truncates");

        assert_eq!((size_arg(2 * GIB), size_arg(GIB + GIB / 2), size_arg(300 * MIB + 1)), ("2G".into(), "1536M".into(), "301M".into()));
        assert_eq!(sys::parse_size(&size_arg(2 * GIB)), Some(2 * GIB));
    }

    #[test]
    fn test_swap_at_boot_swappiness_override_and_containers() {
        let swap = Swap { path: "/swapfile".into(), kind: "file".into(), size: 2 * GIB, used: 0 };
        let mut s = state(4, vec![swap.clone()]);
        // on now, but fstab has no line for it: off after a reboot
        s.fstab = Some("UUID=x / ext4 defaults 0 1\n".into());
        let f = review(&s);
        let boot = f.iter().find(|x| x.message.starts_with("/swapfile is on now but not in /etc/fstab")).unwrap();
        assert_eq!((boot.level, boot.fix.as_deref()), (sys::Level::Warn, Some(FIX)));
        s.fstab = Some("/swapfile none swap sw 0 0\n".into());
        assert!(!review(&s).iter().any(|x| x.message.contains("not in /etc/fstab")));
        // a swap unit of its own, an unreadable fstab, a partition: nothing to say
        s.fstab = Some(String::new());
        s.swap_units = vec!["/swapfile".into()];
        assert!(!review(&s).iter().any(|x| x.message.contains("not in /etc/fstab")));
        s.swap_units.clear();
        s.fstab = None;
        assert!(!review(&s).iter().any(|x| x.message.contains("not in /etc/fstab")));
        let mut other = state(
            4,
            vec![
                Swap { path: "/mnt/swapfile".into(), ..swap.clone() },
                Swap { path: "/dev/sda2".into(), kind: "partition".into(), ..swap.clone() },
            ],
        );
        other.fstab = Some(String::new());
        let f = review(&other);
        let found: Vec<&Finding> = f.iter().filter(|x| x.message.contains("not in /etc/fstab")).collect();
        assert_eq!(found.len(), 1, "{:#?}", found);
        assert!(found[0].level == sys::Level::Info && found[0].message.starts_with("swap file /mnt/swapfile is on but not in /etc/fstab"));

        // a later sysctl file sets another value: that one is what the server gets at boot
        let mut s = state(4, vec![swap.clone()]);
        s.swappiness_dropin = Some(10);
        s.swappiness_boot = Some(("60".into(), "/etc/sysctl.conf".into()));
        let f = review(&s);
        let over = f.iter().find(|x| x.message.starts_with("vm.swappiness = 60 in /etc/sysctl.conf is read after sq's file")).unwrap();
        assert_eq!(over.level, sys::Level::Warn);
        s.swappiness_boot = Some(("10".into(), "/etc/sysctl.conf".into()));
        assert_eq!(swappiness_override(&s), None, "the same value");
        s.swappiness_boot = Some(("10".into(), SYSCTL_DROPIN.into()));
        assert_eq!(swappiness_override(&s), None);
        s.swappiness_dropin = None;
        s.swappiness_boot = Some(("60".into(), "/etc/sysctl.conf".into()));
        assert_eq!(swappiness_override(&s), None, "sq wrote nothing: nothing of its own is overridden");

        // a swapfile that is off, or that is not one
        let mut off = state(4, vec![]);
        off.swapfile = Swapfile::Ready(GIB);
        assert!(review(&off).iter().any(|x| x.message.starts_with("/swapfile (1.0G) exists but is switched off")));
        assert!(render_show(&off).contains("/swapfile (1.0G) exists but is switched off"));
        off.swapfile = Swapfile::NotSwap(GIB);
        assert!(review(&off).iter().any(|x| x.message.starts_with("/swapfile (1.0G) exists but is not a swap file")));

        // a container has no swap of its own to add
        let mut guest = state(4, vec![]);
        guest.container = Some("lxc".into());
        let f = review(&guest);
        let no_swap = f.iter().find(|x| x.message.starts_with("no swap")).unwrap();
        assert_eq!((no_swap.level, no_swap.fix.as_deref()), (sys::Level::Info, None));
        assert!(no_swap.message.contains("a container (lxc)"));
        assert!(render_show(&guest).contains("a container (lxc)"));
        // the host's swap and swappiness, seen from inside: nothing points at an update that is refused here
        guest.swaps = vec![Swap { path: "/swap.img".into(), kind: "file".into(), size: GIB, used: 0 }];
        guest.swappiness = Some(60);
        let f = review(&guest);
        assert!(f.iter().any(|x| x.message == "vm.swappiness = 60 (the host's setting)"), "{:#?}", f);
        assert!(!sys::render_findings(&f).join("\n").contains("sq linux memory update"), "{:#?}", f);
    }
}

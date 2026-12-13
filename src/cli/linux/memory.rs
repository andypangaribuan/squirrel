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
//! was killed and why. Each kill is put together from `<task> invoked oom-killer`, `memory: usage …, limit …` (a
//! cgroup limit), `Total swap = …` (server-wide), `oom-kill:constraint=…,oom_memcg=…,task_memcg=…` and
//! `Killed process <pid> (<name>) … anon-rss:…`. The cgroup tells where it ran: `docker-<id>.scope` is a container
//! (named via `docker inspect`), `<unit>.service` a systemd service, `user-<uid>.slice` a login session.

use super::docker;
use super::sys::{self, Finding, PromptSpec, ValueKind};
use crate::{color, util};
use std::path::Path;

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
const OOM_GREP: &str = "invoked oom-killer|^oom-kill:|Killed process|^memory: usage|^Total swap = ";
/// OOM kill groups spelled out in a review (the rest: a count).
const OOM_SHOWN: usize = 3;
/// Free space left on / after creating the swapfile.
const KEEP_FREE: u64 = GIB;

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
    /// `/proc/vmstat` oom_kill: kills since boot.
    pub oom_since_boot: Option<u64>,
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
    pub swapfile_exists: bool,
    pub fstab: String,
}

impl MemState {
    pub fn swap_total(&self) -> u64 {
        self.swaps.iter().map(|s| s.size).sum()
    }

    pub fn swap_used(&self) -> u64 {
        self.swaps.iter().map(|s| s.used).sum()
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
    /// A systemd service and its state now (`active`, `failed`, …).
    Service {
        unit: String,
        state: String,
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
            let state = util::exec(&format!("systemctl is-active {} 2>/dev/null", util::shell_single_quote(&unit)), false, false).1;
            Owner::Service { unit, state: state.trim().to_string() }
        }
        CgroupKind::Session(uid) => {
            Owner::Session { user: passwd.iter().find(|p| p.uid == uid).map(|p| p.name.clone()).unwrap_or_else(|| format!("uid {}", uid)) }
        }
        CgroupKind::Other(name) => Owner::Other(name),
    }
}

pub fn load_state() -> MemState {
    let (total, available) = parse_meminfo(&read("/proc/meminfo"));
    let oom_kills = if sys::command_exists("journalctl") { read_oom_journal() } else { None };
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
    MemState {
        total,
        available,
        swaps: parse_swaps(&read("/proc/swaps")),
        swappiness: read("/proc/sys/vm/swappiness").trim().parse().ok(),
        swappiness_dropin: parse_swappiness_conf(&read(SYSCTL_DROPIN)),
        oom_since_boot: parse_vmstat_oom(&read("/proc/vmstat")),
        oom_kills,
        owners,
        now: sys::epoch_now() as i64,
        pressure: parse_psi(&read("/proc/pressure/memory")),
        top: parse_ps(&util::exec("ps -eo rss=,comm= 2>/dev/null", false, false).1, 5),
        root_fs: parse_df_root(&util::exec("df -B1 --output=avail,fstype / 2>/dev/null", false, false).1),
        swapfile_exists: Path::new(SWAPFILE).exists(),
        fstab: read(FSTAB),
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
        Owner::Service { unit, state } if state == "failed" => Some(format!("failed: sudo systemctl restart {}", unit)),
        Owner::Service { state, .. } if !state.is_empty() => Some(state.clone()),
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
        Some(Owner::Service { unit, .. }) => vec![format!("sudo systemctl set-property {} MemoryMax={}", unit, upper)],
        _ => Vec::new(),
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
        let lines = last.limit.map(|l| limit_howto(s, &last.limit_cgroup, l * 2)).unwrap_or_default();
        let raise = last.limit.map(|l| format!("raise the limit, e.g. to {}", limit_size(l * 2, true))).unwrap_or("raise the limit".into());
        match lines.split_first() {
            Some((first, rest)) => {
                details.push(paint("fix", format!("{}: {}", raise, first)));
                details.extend(rest.iter().map(|l| paint("", l.clone())));
            }
            None => details.push(paint("fix", raise)),
        }
        let less = app_hint(&last.process).map(|h| format!(": {}", h)).unwrap_or_default();
        details.push(paint("", format!("or make {} use less memory{}", last.process, less)));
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
        // the OOM killer picks the biggest process: cap it below RAM so it can't take the whole server again
        let cap = s.total / 4 * 3;
        let lines = limit_howto(s, &last.cgroup, cap);
        let label = if fix_cmd.is_some() { "" } else { "fix" };
        match lines.split_first() {
            Some((first, rest)) => {
                let who = place.clone().unwrap_or_default();
                let who = who.split(" (").next().unwrap_or(&who).to_string();
                details.push(paint(
                    label,
                    format!("cap {} so it can't take the whole server, e.g. at {} (¾ of RAM): {}", who, limit_size(cap, true), first),
                ));
                details.extend(rest.iter().map(|l| paint("", l.clone())));
            }
            None => details
                .push(paint(label, format!("find what used the memory ({} lists the largest processes) and limit it, or add RAM", CMD))),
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
    let boot = s.oom_since_boot;
    let Some(kills) = &s.oom_kills else {
        if let Some(n) = boot.filter(|&n| n > 0) {
            f.push(sys::warn(format!(
                "{} process(es) killed for lack of memory (OOM) since boot: what and why is in the kernel log, which needs root (sudo journalctl -k --grep 'Killed process')",
                n
            )));
        } else if boot.is_some() {
            f.push(sys::ok("no OOM kills since boot"));
        }
        return f;
    };
    if kills.is_empty() {
        match boot.filter(|&n| n > 0) {
            Some(n) => f.push(sys::warn(format!(
                "{} process(es) killed for lack of memory (OOM) since boot, but the journal no longer has the kernel's report (sudo dmesg -T | grep -i -B1 -A1 'killed process')",
                n
            ))),
            None => f.push(sys::ok("no OOM kills since boot")),
        }
        return f;
    }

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
    if let Some(n) = boot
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
    if swap == 0 {
        let msg = "no swap: when memory runs out, the kernel kills a process at once (often the database); a small swapfile gives slack";
        if s.total <= SMALL_RAM { f.push(sys::warn(msg).with_fix(FIX)) } else { f.push(sys::info(msg)) }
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
        let note =
            if v > 30 { format!(": {} keeps swap for emergencies (sq linux memory update)", DEFAULT_SWAPPINESS) } else { String::new() };
        f.push(sys::info(format!("vm.swappiness = {}{}", v, note)));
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

pub fn render_show(s: &MemState) -> String {
    let mut lines = vec![format!("{} {}", color::bold_green("memory"), color::gray("RAM, swap & OOM kills"))];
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
        lines.push(sys::row("swap", color::yellow("none")));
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
    let boot = s.oom_since_boot.map(|n| format!("{} since boot", n)).unwrap_or_else(|| "?".into());
    let last = match &s.oom_kills {
        Some(k) => match k.last() {
            Some(l) => {
                let age = sys::parse_iso_epoch(&l.time).map(|t| format!(" ({})", sys::ago(s.now - t))).unwrap_or_default();
                format!(" · last {}{}", sys::short_time(&l.time), age)
            }
            None => String::new(),
        },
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
/// kernels reject fallocated swapfiles). btrfs / zfs need special handling: refused.
pub fn swapfile_plan(bytes: u64, fstype: &str, exists: bool) -> Result<Vec<String>, String> {
    if matches!(fstype, "btrfs" | "zfs") {
        return Err(format!("/ is {}: a swapfile there needs special setup, sq does not do it", fstype));
    }
    let mut cmds = Vec::new();
    if !exists {
        if fstype == "ext4" {
            cmds.push(sys::sudo(&format!("fallocate -l {} {}", bytes, SWAPFILE)));
        } else {
            cmds.push(sys::sudo(&format!("dd if=/dev/zero of={} bs=1M count={} status=none", SWAPFILE, bytes / (1024 * 1024))));
        }
        cmds.push(sys::sudo(&format!("chmod 600 {}", SWAPFILE)));
        cmds.push(sys::sudo(&format!("mkswap {}", SWAPFILE)));
    }
    cmds.push(sys::sudo(&format!("swapon {}", SWAPFILE)));
    Ok(cmds)
}

/// fstab with a `/swapfile none swap sw 0 0` line, or `None` when one is there already.
pub fn fstab_with_swapfile(fstab: &str) -> Option<String> {
    let present = fstab.lines().any(|l| {
        let c: Vec<&str> = l.split_whitespace().collect();
        !l.trim_start().starts_with('#') && c.len() >= 3 && c[0] == SWAPFILE && c[2] == "swap"
    });
    if present {
        return None;
    }
    let mut out = fstab.to_string();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&format!("{} none swap sw 0 0\n", SWAPFILE));
    Some(out)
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
        MemState { total: 2 * GIB, available: GIB, swappiness: Some(60), root_fs: Some((20 * GIB, "ext4".into())), ..Default::default() }
    };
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
    let mut new_fstab: Option<String> = None;
    let mut swap_size = String::new();
    if state.swap_total() > 0 {
        if opts.value("--swap").is_some() {
            println!("{} swap is already on: --swap ignored", color::gray("·"));
        }
    } else {
        let about = if state.swapfile_exists {
            format!("{} exists but is not in use: enable it ('-' = leave swap off)", SWAPFILE)
        } else {
            format!("create {} of this size, enable it now and at boot (/etc/fstab)", SWAPFILE)
        };
        let Some(size) = sys::resolve_value(
            &opts,
            &PromptSpec {
                flag: "--swap",
                label: "swapfile",
                about: &about,
                hint: "1G, 2G, 4G   ('-' = no swap)",
                default: DEFAULT_SWAP.into(),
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
            let (free, fstype) = state.root_fs.clone().unwrap_or((0, String::new()));
            if !state.swapfile_exists && bytes + KEEP_FREE > free {
                eprintln!(
                    "{} / has {} free: a {} swapfile would leave less than {}",
                    color::bold_red("error:"),
                    sys::format_size(free),
                    size,
                    sys::format_size(KEEP_FREE)
                );
                std::process::exit(1);
            }
            match swapfile_plan(bytes, &fstype, state.swapfile_exists) {
                Ok(c) => swap_cmds = c,
                Err(e) => {
                    eprintln!("{} {}", color::bold_red("error:"), e);
                    std::process::exit(1);
                }
            }
            new_fstab = fstab_with_swapfile(&state.fstab);
            swap_size = size;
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
    if swap_cmds.is_empty() && swappiness.is_none() {
        println!("{} already up to date", color::green("✓"));
        return;
    }
    println!("will run:");
    for c in &swap_cmds {
        println!("  {}", color::yellow(c));
    }
    if new_fstab.is_some() {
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
    for c in &swap_cmds {
        if !sys::run_shown(c) {
            eprintln!("{} failed: {}", color::bold_red("error:"), c);
            std::process::exit(1);
        }
    }
    if let Some(content) = &new_fstab {
        if !sys::run_shown(&sys::sudo(&format!("cp -a {} {}.sq-bak", FSTAB, FSTAB))) {
            std::process::exit(1);
        }
        if let Err(e) = sys::write_root_file(FSTAB, content) {
            eprintln!("{} {}", color::bold_red("error:"), e);
            std::process::exit(1);
        }
        println!("{} {} enabled at boot ({})", color::green("✓"), SWAPFILE, FSTAB);
    }
    if !swap_cmds.is_empty() {
        println!("{} swap on: {} {}", color::green("✓"), SWAPFILE, swap_size);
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
  review    memory nearly full, no swap (warn up to 8G RAM), swap over half used, pressure, and each OOM kill
            since boot: what was killed, where, why (the server ran out, or a container / service hit its
            memory limit) and how to fix it (a warning for the last {RECENT_DAYS} days, info before)
  update    when no swap is on: create {SWAPFILE} (fallocate on ext4, dd elsewhere), mkswap, swapon, and
            add it to /etc/fstab (copy: fstab.sq-bak); set vm.swappiness in {SYSCTL_DROPIN}

{update_opts}
  --swap <size|->         swapfile size, '-' = no swapfile           (default: {DEFAULT_SWAP})
  --swappiness <0-100>    how eagerly the kernel swaps                (default: {DEFAULT_SWAPPINESS})

{common}
  -y, --yes          no prompts: use flag values or defaults and apply without confirmation
  --dry-run          preview and stop (also runs on macOS)
  --no-sudo          show/review: never ask for the sudo password (the OOM journal check is skipped)
  -h, --help         show this help message

note: btrfs / zfs root filesystems are refused (a swapfile there needs special setup). OOM kills come
      from the kernel's report in the journal (journalctl -k), so the details need root.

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
            ("/kiri/ef04/system.slice/e2e-hog.service".into(), Owner::Service { unit: "e2e-hog.service".into(), state: "failed".into() }),
            (
                "/kiri/ef04/system.slice/docker-6c81.scope".into(),
                Owner::Container { id: "6c81".into(), now: Some(Box::new(container("e2e-oom", "exited", None))) },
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
        assert!(review_oom(&gone)[0].message.contains("needs root"));
        gone.oom_since_boot = Some(0);
        assert_eq!(review_oom(&gone)[0].message, "no OOM kills since boot");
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
        let plan = swapfile_plan(2 * GIB, "ext4", false).unwrap();
        assert!(plan[0].ends_with("fallocate -l 2147483648 /swapfile"));
        assert!(plan[1].ends_with("chmod 600 /swapfile") && plan[2].ends_with("mkswap /swapfile") && plan[3].ends_with("swapon /swapfile"));
        assert!(swapfile_plan(GIB, "xfs", false).unwrap()[0].ends_with("dd if=/dev/zero of=/swapfile bs=1M count=1024 status=none"));
        assert_eq!(swapfile_plan(GIB, "ext4", true).unwrap().len(), 1, "an existing swapfile is only enabled");
        assert!(swapfile_plan(GIB, "btrfs", false).is_err());

        assert_eq!(fstab_with_swapfile("UUID=x / ext4 defaults 0 1").unwrap(), "UUID=x / ext4 defaults 0 1\n/swapfile none swap sw 0 0\n");
        assert_eq!(fstab_with_swapfile("").unwrap(), "/swapfile none swap sw 0 0\n");
        assert_eq!(fstab_with_swapfile("UUID=x / ext4 defaults 0 1\n/swapfile none swap sw 0 0\n"), None);
        assert!(fstab_with_swapfile("#/swapfile none swap sw 0 0\n").is_some(), "a commented line doesn't count");
    }
}

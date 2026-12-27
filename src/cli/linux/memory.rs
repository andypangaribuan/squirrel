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
//! down instead of killing them. How much of it is used says little: pages nobody has touched for weeks stay there.
//! What hurts is programs that wait for their pages, so that is what the review looks at. Two setups want other
//! advice: a Kubernetes node (its kubelet does not start with swap on) and zram (swap in compressed RAM is cheap).
//!
//! A server that ran out of memory has often been restarted since, so the run before the last start counts too: its
//! OOM kills, and whether it ended with a shutdown or the log just stops.
//!
//! OOM kills: `/proc/vmstat` counts them since boot; the kernel's report in the journal (`journalctl -k`) tells what
//! was killed and why. Inside a container that count is the whole host's (every other container on it included), so
//! the container's own cgroup is asked instead (`/sys/fs/cgroup/memory.events`). Each kill is put together from
//! `<task> invoked oom-killer`, `memory: usage …, limit …` (a cgroup limit), `Total swap = …` (server-wide),
//! `oom-kill:constraint=…,oom_memcg=…,task_memcg=…` and `Killed process <pid> (<name>) … anon-rss:…`. The cgroup tells
//! where it ran: `docker-<id>.scope` is a container (named via `docker inspect`), `<unit>.service` a systemd service,
//! `user-<uid>.slice` a login session. An LXC container, a virtual machine and a container with systemd have services of
//! their own: what comes first in the path counts (`guest_in`).

use super::docker;
use super::history;
use super::sys::{self, Finding, PromptSpec, ValueKind};
use super::sysctl;
use crate::{color, util};
use std::collections::{BTreeMap, BTreeSet, HashMap};

const CMD: &str = "sq linux memory";
const FIX: &str = "sq linux memory update";
pub const SWAPFILE: &str = "/swapfile";
pub const SYSCTL_DROPIN: &str = "/etc/sysctl.d/90-sq-memory.conf";
const FSTAB: &str = "/etc/fstab";
const DEFAULT_SWAP: &str = "2G";
/// With swap as a safety net: move pages out only under real pressure (the kernel default is 60).
const DEFAULT_SWAPPINESS: u32 = 10;
/// With swap in compressed RAM (zram) at least the kernel's default: a page that moves there makes room at once.
const ZRAM_SWAPPINESS: u32 = 60;
const GIB: u64 = 1024 * 1024 * 1024;
/// Up to this much RAM, missing swap is a warning (above it, info).
const SMALL_RAM: u64 = 8 * GIB;
/// Memory is nearly full below 10 % available, but never with this much left: a tenth of a large server is a lot.
const ENOUGH_AVAILABLE: u64 = 4 * GIB;
/// OOM kills and a crash from the last days are warnings; older ones are info.
const RECENT_DAYS: i64 = 7;
const DAY: i64 = 86_400;
/// A crash is worth a line for this long.
const CRASH_DAYS: i64 = 30;
/// A container's own cgroup: its `oom_kill` line counts the kills inside this container since it started.
const CGROUP_EVENTS: &str = "/sys/fs/cgroup/memory.events";
/// The same for pressure: `/proc/pressure/memory` is the whole host's there.
const CGROUP_PRESSURE: &str = "/sys/fs/cgroup/memory.pressure";
/// Kernel log lines that make up an OOM kill report (`journalctl --grep`, a PCRE2 regex).
const OOM_GREP: &str = "invoked oom-killer|^oom-kill:|Killed process|^memory: usage|^Total swap = |^Tasks in .* memory.oom.group set";
/// Programs that read this much back from swap per second are waiting for memory, not waking up once.
const BUSY_SWAP: u64 = 1024 * 1024;
/// `some avg300` in % from which waiting for memory is felt, and from which there is some.
const PRESSURE_HIGH: f64 = 10.0;
const PRESSURE_SOME: f64 = 1.0;
/// Seconds before the end of a run in which an OOM kill or a kernel error has to do with it.
const NEAR_THE_END: i64 = 600;
/// Where systemd-pstore keeps what the kernel saved while it crashed.
const PSTORE_DIR: &str = "/var/lib/systemd/pstore";
/// OOM kill groups spelled out in a review, and how many of the last days are named at all (the rest: a count).
const OOM_SHOWN: usize = 3;
const OOM_NAMED: usize = 20;
/// Units systemd is asked about: their state and their limit now.
const UNITS_ASKED: usize = 100;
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

impl Swap {
    /// Swap in compressed RAM: no disk is involved, so using it early costs next to nothing.
    pub fn is_zram(&self) -> bool {
        self.path.starts_with("/dev/zram")
    }
}

/// This server is a Kubernetes node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kube {
    /// `kubelet` (kubeadm and most installers), `k3s`, `RKE2`, `MicroK8s`, `k0s`.
    pub name: &'static str,
    /// Its kubelet starts while swap is on (`failSwapOn: false`; the default is to refuse). `None`: not known.
    pub swap_ok: Option<bool>,
}

/// The run of the system before the last start, as far as its log is still there.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PrevRun {
    /// Unix time of its last log line; `None` when only wtmp knows about that run.
    pub ended: Option<i64>,
    /// It ended with a shutdown; `false`: the log just stops.
    pub clean: bool,
    /// The last critical report of the kernel shortly before the end (`BUG: …`, `Kernel panic - …`).
    pub last_words: Option<String>,
    /// OOM kills in it, oldest first.
    pub oom_kills: Vec<OomKill>,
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
    /// Unix time of the last start.
    pub booted: Option<i64>,
    /// The run before that; `None`: nothing is known about one (the first start of a cloud image, a short log).
    pub prev: Option<PrevRun>,
    /// The log could not be read, so `prev` says nothing.
    pub prev_unreadable: bool,
    /// The kernel saved a crash report at the last start.
    pub crash_report: bool,
    /// What the cgroups in `oom_kills` belong to now.
    pub owners: BTreeMap<String, Owner>,
    /// Every container of this server, when one of them is an owner: creating one again can take others along.
    pub containers: Vec<docker::Container>,
    /// Unix time when the state was read.
    pub now: i64,
    /// `some avg300` of the memory pressure: % of the last 5 minutes in which a program waited for memory. A container
    /// has its own; `None`: the kernel does not measure it (some need `psi=1` on their command line).
    pub pressure: Option<f64>,
    /// Bytes per second (read back from swap, written to it), measured only when a good part of the swap is in use.
    pub swap_rate: Option<(u64, u64)>,
    /// Swap files that other users can read (`mode & 077`).
    pub swap_readable: Vec<String>,
    pub kube: Option<Kube>,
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

    /// `since boot (35 min ago)`: right after a crash that is a short time, and a "no OOM kills" says little.
    fn oom_span_dated(&self) -> String {
        match self.booted {
            Some(t) if self.container.is_none() => format!("{} ({})", self.oom_span(), sys::ago(self.now - t)),
            _ => self.oom_span().to_string(),
        }
    }

    /// OOM kills of this run and the one before it, oldest first.
    fn all_kills(&self) -> Vec<&OomKill> {
        self.prev.iter().flat_map(|p| &p.oom_kills).chain(self.oom_kills.iter().flatten()).collect()
    }

    /// The kill (one of `all_kills`) is from the run before the last start.
    fn before_last_start(&self, kill: &OomKill) -> bool {
        self.prev.as_ref().is_some_and(|p| p.oom_kills.as_ptr_range().contains(&std::ptr::from_ref(kill)))
    }

    /// `2 hours ago`, `2 hours ago, before the last start`; `None` for a time that can't be read.
    fn kill_age(&self, kill: &OomKill) -> Option<String> {
        let ago = sys::ago(self.now - sys::parse_iso_epoch(&kill.time)?);
        Some(if self.before_last_start(kill) { format!("{}, before the last start", ago) } else { ago })
    }

    /// Swap is this system's own to add: a container's belongs to its host, and a kubelet may refuse to start with it.
    fn can_add_swap(&self) -> bool {
        self.container.is_none() && self.kube.is_none()
    }

    /// The kubelet of this node refuses to start while swap is on, as far as that is known.
    fn swap_unwanted(&self) -> bool {
        self.kube.is_some_and(|k| k.swap_ok != Some(true))
    }

    fn has_zram(&self) -> bool {
        self.swaps.iter().any(Swap::is_zram)
    }

    /// `java 2.1G, postgres 812.0M`: what takes the most memory now.
    fn largest(&self) -> Option<String> {
        let list: Vec<String> = self.top.iter().take(3).map(|(name, bytes)| format!("{} {}", name, sys::format_size(*bytes))).collect();
        (!list.is_empty()).then(|| list.join(", "))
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

/// Pages (read back from swap, written to it) since boot: `pswpin <n>`, `pswpout <n>` of `/proc/vmstat`.
fn parse_vmstat_swap(text: &str) -> Option<(u64, u64)> {
    let get = |key: &str| text.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix(' ')).and_then(|v| v.trim().parse::<u64>().ok());
    Some((get("pswpin")?, get("pswpout")?))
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
    /// The other processes that went with it: the whole cgroup is set to go at once (`memory.oom.group`: containers on
    /// Kubernetes, units with `OOMPolicy=kill`).
    pub along: Vec<String>,
    /// How often the kernel counted it: once for each `Killed process` line of the report.
    pub counted: usize,
}

/// These kills as the kernel counts them: every process that went.
fn counted(kills: &[OomKill]) -> usize {
    kills.iter().map(|k| k.counted).sum()
}

/// `32768kB` → bytes.
fn kib_bytes(text: &str) -> Option<u64> {
    text.trim().strip_suffix("kB")?.trim().parse::<u64>().ok().map(|k| k * 1024)
}

/// Kernel log lines (`journalctl -k -o short-iso`, filtered with `OOM_GREP`) → the OOM kills in them.
pub fn parse_oom_kills(text: &str) -> Vec<OomKill> {
    let mut kills: Vec<OomKill> = Vec::new();
    let mut cur = OomKill::default();
    // the lines that follow name the rest of the cgroup of the last kill
    let mut group = false;
    for line in text.lines() {
        let Some((ts, _, msg)) = sys::parse_journal_line(line) else {
            continue;
        };
        if msg.contains(" invoked oom-killer:") {
            cur = OomKill::default();
            group = false;
        } else if msg.starts_with("Tasks in ") && msg.contains(" memory.oom.group ") {
            group = true;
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
            let (pid, name) = (pid.parse().unwrap_or(0), util::printable(name, 40));
            if group && let Some(first) = kills.last_mut() {
                first.counted += 1;
                // the kernel goes through all of them, the first one included
                if first.pid != pid {
                    first.along.push(name);
                }
                continue;
            }
            cur.time = ts.to_string();
            cur.pid = pid;
            cur.process = name;
            cur.counted = 1;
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
    /// The same in the Docker that this uid runs without root, which the server's own Docker knows nothing about.
    Rootless(u32, String),
    /// systemd service (`…/nginx.service`).
    Service(String),
    /// Login session or user service of this uid (`…/user-1000.slice/…`).
    Session(u32),
    /// A Kubernetes pod, by its uid.
    Pod(String),
    /// Anything else: `LXC container web1`, `machine db`, or the last part of the path.
    Other(String),
}

/// The first 12 characters of a container's id, as `docker ps` shows them.
fn short_id(id: &str) -> &str {
    id.get(..12).unwrap_or(id)
}

fn path_parts(path: &str) -> Vec<&str> {
    path.split('/').filter(|p| !p.is_empty()).collect()
}

/// `docker-<id>.scope` → the id. `docker/<id>` of the cgroupfs driver is two parts: `parts[i]` is the second one.
fn docker_id<'a>(parts: &[&'a str], i: usize) -> Option<&'a str> {
    let is_id = |x: &str| x.len() == 64 && x.chars().all(|c| c.is_ascii_hexdigit());
    let part = parts[i];
    part.strip_prefix("docker-")
        .and_then(|r| r.strip_suffix(".scope"))
        .or_else(|| (i > 0 && parts[i - 1] == "docker" && is_id(part)).then_some(part))
}

fn slice_uid(parts: &[&str]) -> Option<u32> {
    parts.iter().find_map(|p| p.strip_prefix("user-")?.strip_suffix(".slice")?.parse().ok())
}

/// `kubepods-burstable-pod0a1b2c3d_12ab_….slice` (systemd driver), `pod0a1b2c3d-12ab-…` below `kubepods` (cgroupfs) → the
/// uid of the pod as Kubernetes writes it. A pod from a file (the API server's own) has 32 hex digits instead.
fn pod_uid(parts: &[&str], i: usize) -> Option<String> {
    if !parts[..=i].iter().any(|p| p.starts_with("kubepods")) {
        return None;
    }
    let uid = parts[i].trim_end_matches(".slice").rsplit_once("pod")?.1.replace('_', "-");
    (uid.len() >= 32 && uid.chars().all(|c| c.is_ascii_hexdigit() || c == '-')).then_some(uid)
}

/// The length of an id at the start of `text`: a UUID, or a run of 12 hex digits or more with a number in it. Nobody calls
/// a program that.
fn id_length(text: &str) -> Option<usize> {
    let run = |text: &str| text.bytes().take_while(u8::is_ascii_hexdigit).count();
    let mut uuid = text;
    let shape = [8, 4, 4, 4, 12].iter().enumerate().all(|(i, len)| {
        let fits = run(uuid) == *len;
        uuid = if fits { &uuid[*len..] } else { "" };
        let dash = i == 4 || uuid.starts_with(['-', '_']);
        uuid = uuid.get(1..).unwrap_or("");
        fits && dash
    });
    let run = run(text);
    match () {
        _ if shape => Some(36),
        _ if run >= 12 && text[..run].bytes().any(|b| b.is_ascii_digit()) => Some(run),
        _ => None,
    }
}

/// A name without the ids in it. What Podman, `systemd-run` and others start gets a new one each time:
/// `Podman container 6c81e8c2bb0e`, `run-r6c81….scope`, `run-u57.service`.
fn without_ids(name: &str) -> String {
    let numbered = |part: &str| {
        let id = part.get(1..).unwrap_or("");
        part.starts_with(['r', 'u', 'p', 'i']) && id.contains(|c: char| c.is_ascii_digit()) && id.chars().all(|c| c.is_ascii_hexdigit())
    };
    if let Some((id, kind)) = name.strip_prefix("run-").and_then(|r| r.rsplit_once('.'))
        && id.split('-').all(numbered)
    {
        return format!("run.{}", kind);
    }
    let mut out = String::new();
    let mut rest = name;
    while let Some(c) = rest.chars().next() {
        let run = rest.bytes().take_while(u8::is_ascii_hexdigit).count();
        if let Some(id) = id_length(rest) {
            if out.ends_with([' ', '-', '_']) {
                out.pop();
            }
            rest = &rest[id..];
        } else {
            let len = run.max(c.len_utf8());
            out.push_str(&rest[..len]);
            rest = &rest[len..];
        }
    }
    out
}

/// `shop/web-7d4b9c6f5-x2x7k` → `shop/web`, `shop/report-28934520-x2x7k` → `shop/report`: without what Kubernetes gives
/// every new pod of a Deployment, a DaemonSet or a CronJob. `web-0` of a StatefulSet stays.
fn workload(pod: &str) -> &str {
    let random = |t: &str| t.chars().all(|c| "bcdfghjklmnpqrstvwxz2456789".contains(c));
    let Some((head, _)) = pod.rsplit_once('-').filter(|(_, last)| last.len() == 5 && random(last)) else {
        return pod;
    };
    let of_set = |t: &str| (8..=10).contains(&t.len()) && (random(t) || t.bytes().all(|b| b.is_ascii_digit()));
    head.rsplit_once('-').filter(|(_, hash)| of_set(hash)).map_or(head, |(name, _)| name)
}

/// The first part of a cgroup path that is a container or a machine of its own, and what it is. A service further down
/// is one of that system, whatever this server's own service of the same name does.
fn guest_in(parts: &[&str]) -> Option<(usize, CgroupKind)> {
    parts.iter().enumerate().find_map(|(i, part)| {
        let before = i.checked_sub(1).map_or("", |b| parts[b]);
        // the pod, and below it each of its containers
        if let Some(uid) = pod_uid(parts, i) {
            return Some(((i + 1).min(parts.len() - 1), CgroupKind::Pod(uid)));
        }
        let kind = if let Some(id) = docker_id(parts, i) {
            match slice_uid(&parts[..i]) {
                Some(uid) => CgroupKind::Rootless(uid, id.to_string()),
                None => CgroupKind::Container(id.to_string()),
            }
        } else if let Some(id) = part.strip_prefix("libpod-").and_then(|r| r.strip_suffix(".scope")).filter(|id| !id.contains('-')) {
            CgroupKind::Other(format!("Podman container {}", short_id(id)))
        } else if let Some(name) = part.strip_prefix("lxc.payload.").or_else(|| (before == "lxc").then_some(*part)) {
            CgroupKind::Other(format!("LXC container {}", name))
        } else if before == "machine.slice" && !part.ends_with(".slice") && !part.starts_with("libpod-") {
            // `systemd-nspawn@db.service`, `machine-qemu\x2d1\x2ddb.scope`
            let name = part.strip_prefix("systemd-nspawn@").or_else(|| part.strip_prefix("machine-")).unwrap_or(part);
            let name = name.trim_end_matches(".service").trim_end_matches(".scope").replace("\\x2d", "-");
            CgroupKind::Other(format!("machine {}", name))
        } else {
            return None;
        };
        Some((i, kind))
    })
}

/// `None` for the root cgroup (`/`).
pub fn cgroup_kind(path: &str) -> Option<CgroupKind> {
    let parts = path_parts(path);
    let last = *parts.last()?;
    if let Some((_, guest)) = guest_in(&parts) {
        return Some(guest);
    }
    if let Some(uid) = slice_uid(&parts) {
        return Some(CgroupKind::Session(uid));
    }
    // a service can divide its own cgroup further: `/system.slice/app.service/worker`
    if let Some(unit) = parts.iter().rev().find(|p| p.ends_with(".service")) {
        return Some(CgroupKind::Service(unit.to_string()));
    }
    Some(CgroupKind::Other(last.to_string()))
}

/// The cgroup is not the whole container, machine or service, but a part that something in there made (its systemd,
/// another Docker). Only the whole has a limit that is set from outside.
fn is_part(path: &str) -> bool {
    let parts = path_parts(path);
    let last = parts.len().saturating_sub(1);
    match guest_in(&parts) {
        Some((at, _)) => at < last,
        None => slice_uid(&parts).is_none() && parts.iter().rposition(|p| p.ends_with(".service")).is_some_and(|at| at < last),
    }
}

/// What that part is, when it says something: `mariadb.service`, `a container`.
fn part_name(path: &str) -> Option<&str> {
    let parts = path_parts(path);
    let (at, _) = guest_in(&parts)?;
    let last = parts.len() - 1;
    match parts[last] {
        _ if at == last => None,
        unit if unit.ends_with(".service") => Some(unit),
        _ => docker_id(&parts, last).map(|_| "a container"),
    }
}

/// What a cgroup belongs to now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Owner {
    /// A Docker container: its id, and `docker inspect` now (`None`: removed since).
    Container {
        id: String,
        now: Option<Box<docker::Container>>,
    },
    /// A Docker container by its id, while Docker can't be asked about it.
    Unasked(String),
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
    /// A Kubernetes pod: `shop/web-7d4b9c6f5-x2x7k`, while its logs are on this node.
    Pod {
        uid: String,
        name: Option<String>,
    },
    Other(String),
}

/// The name of a container without what is new each time it is made: `docker compose run` adds an id, Swarm the task, and
/// Kubernetes the uid of the pod and a number.
fn lasting_name(c: &docker::Container) -> String {
    match &c.name {
        _ if !c.service.is_empty() => c.service.clone(),
        name if c.pod => name.split('_').take(4).collect::<Vec<_>>().join("_"),
        name if c.one_off => name.rsplit_once("-run-").or_else(|| name.rsplit_once("_run_")).map_or(name.as_str(), |(n, _)| n).to_string(),
        name => name.clone(),
    }
}

impl Owner {
    /// `container db (compose: …, service db)`, `nginx.service`, `a login session of deploy`.
    pub(super) fn label(&self) -> String {
        match self {
            Owner::Container { now: Some(c), .. } => format!("container {}{}", c.name, c.compose_hint()),
            Owner::Container { id, now: None } => format!("container {} (removed since)", short_id(id)),
            Owner::Unasked(id) => format!("container {} (Docker could not be asked)", short_id(id)),
            Owner::Service { unit, state, .. } if state == UNIT_REMOVED => format!("{} (removed since)", unit),
            Owner::Service { unit, .. } => unit.clone(),
            Owner::Session { user } => format!("a login session of {}", user),
            Owner::Pod { name: Some(name), .. } => format!("pod {}", name),
            Owner::Pod { uid, name: None } => format!("pod {}", uid),
            Owner::Other(name) => name.clone(),
        }
    }

    /// The owner's part of a finding's name: what a person would call it, without its state now, and without an id that is a
    /// new one each time. A job that is started every few minutes, and killed each time, would be news every few minutes.
    pub(super) fn key(&self) -> String {
        match self {
            Owner::Container { now: Some(c), .. } => lasting_name(c),
            Owner::Container { now: None, .. } => "removed-container".to_string(),
            Owner::Unasked(_) => "container".to_string(),
            Owner::Service { unit, .. } => without_ids(unit),
            Owner::Session { user } => user.clone(),
            Owner::Pod { name: Some(name), .. } => format!("pod {}", workload(name)),
            Owner::Pod { name: None, .. } => "pod".to_string(),
            Owner::Other(name) => without_ids(name),
        }
    }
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
    match sys::exec_root_noninteractive(&probe) {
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

/// OOM kills in the kernel log of a run of the system (`0`: this one, which `/proc/vmstat` counts; `-1`: the one before).
/// `--grep` exits 1 when nothing matches: `test $? -le 1` keeps that a success.
fn read_oom_journal(boot: i32) -> Option<Vec<OomKill>> {
    let script = format!("journalctl -q --no-pager -k -b {} -o short-iso --grep='{}'; test $? -le 1", boot, OOM_GREP);
    if let Some(out) = sys::exec_root_noninteractive(&script) {
        return Some(parse_oom_kills(&out));
    }
    if !sys::log_readable() {
        return None;
    }
    let (is_err, out) = util::exec(&format!("{{ {}; }} 2>/dev/null", script), false, false);
    (!is_err).then(|| parse_oom_kills(&out))
}

/// A log line (`<time> <host> <who>[pid]: <message>`) that is only written while the whole system shuts down. Of the
/// `systemd` processes only PID 1 counts: the one of a user session reaches a "Shutdown" target too, at every logout.
fn is_shutdown_line(line: &str) -> bool {
    let Some((head, msg)) = line.split_once(": ") else { return false };
    let who = head.rsplit(' ').next().unwrap_or("");
    let target = |verb: &str, names: &[&str]| msg.strip_prefix(verb).is_some_and(|t| names.iter().any(|n| t.contains(n)));
    match who.split('[').next().unwrap_or("") {
        "systemd-shutdown" => true,
        // not "Userspace is rebooting": that keeps the kernel running
        "systemd-logind" => {
            msg.starts_with("System is ") && ["rebooting", "powering", "halting"].iter().any(|w| msg.contains(w))
                || msg.starts_with("The system will ") && msg.contains(" now")
        }
        "systemd" if who == "systemd[1]" => {
            msg == "Shutting down."
                || target("Stopped target ", &["Multi-User System"])
                || target("Reached target ", &["Shutdown", "Reboot", "Power-Off", "Power Off", "Halt"])
        }
        _ => false,
    }
}

/// How a run ended, from the last lines of PID 1, logind and systemd-shutdown in it and its very last line. `None` when
/// it can't be told: the system log of that run is gone, or journald keeps only warnings (`MaxLevelStore=`), and then
/// a shutdown leaves no line.
fn ended_clean(lines: &str, last: &str) -> Option<bool> {
    let pid1 = |l: &str| l.split_once(" systemd[1]: ").map(|(_, msg)| msg.to_string());
    let usual = ["Start", "Finished ", "Reached ", "Stop", "Created ", "Listening ", "Mounted "];
    if !lines.lines().filter_map(pid1).any(|msg| usual.iter().any(|u| msg.starts_with(u))) {
        return None;
    }
    let mut down = false;
    for line in lines.lines() {
        if is_shutdown_line(line) {
            down = true;
        } else if pid1(line).is_some_and(|msg| msg.starts_with("Reached target ") && msg.contains("Multi-User System")) {
            // it came up again: rescue mode, not a shutdown
            down = false;
        }
    }
    // journald says goodbye last; in the middle of a log the same line is a restart of journald
    let stopped = last.contains(" systemd-journal") && last.trim_end().ends_with(": Journal stopped");
    Some(down || stopped)
}

/// `last -x --time-format iso reboot shutdown`, newest first: whether there was a shutdown before this start. `None`:
/// wtmp knows of one start only, or its newest one is not this one (a system that stopped writing wtmp, as Debian 13
/// does, may still have the old file).
fn parse_last_x(out: &str, booted: i64) -> Option<bool> {
    let mut events = out.lines().filter(|l| l.starts_with("reboot ") || l.starts_with("shutdown "));
    let newest = events.next().filter(|l| l.starts_with("reboot "))?;
    let at = newest.split_whitespace().find_map(sys::parse_iso_epoch)?;
    if (at - booted).abs() > 600 {
        return None;
    }
    Some(events.next()?.starts_with("shutdown "))
}

/// The run before the last start: `(what is known, the log could not be read)`.
fn read_prev_run(booted: Option<i64>) -> (Option<PrevRun>, bool) {
    // `--system`: a user's own log may go back further, and knows nothing about shutdowns. It fails when there was
    // no run before this one
    let read = |args: &str| sys::read_journal(&format!("-b -1 --system -o short-iso {}", args)).map(|(out, _)| out).unwrap_or_default();
    let last = read("-n 1");
    let ended = last.split(' ').next().and_then(sys::parse_iso_epoch).filter(|t| booted.is_none_or(|b| *t <= b + 60));
    if let Some(ended) = ended {
        let lines = read("-n 1000 _PID=1 + SYSLOG_IDENTIFIER=systemd-shutdown + SYSLOG_IDENTIFIER=systemd-logind");
        if let Some(clean) = ended_clean(&lines, &last) {
            let last_words = if clean { None } else { last_words(&read("-k -p crit -n 1"), ended) };
            return (Some(PrevRun { ended: Some(ended), clean, last_words, oom_kills: read_oom_journal(-1).unwrap_or_default() }), false);
        }
    }
    // the journal does not go back that far: wtmp notes every start and shutdown, where a system still has it
    let wtmp = util::exec("last -x --time-format iso -n 3 reboot shutdown 2>/dev/null", false, false).1;
    let prev = booted.and_then(|b| parse_last_x(&wtmp, b)).map(|clean| PrevRun { clean, ..Default::default() });
    let unreadable = prev.is_none() && sys::command_exists("journalctl") && !sys::log_readable();
    (prev, unreadable)
}

/// The kernel's last critical report, when it is from the last ten minutes of the run.
fn last_words(line: &str, ended: i64) -> Option<String> {
    let (ts, _, msg) = sys::parse_journal_line(line.lines().last()?)?;
    sys::parse_iso_epoch(ts).filter(|t| ended - t <= NEAR_THE_END).map(|_| msg.trim().to_string())
}

/// The kernel left a crash report that systemd-pstore saved at this start.
fn read_crash_report(booted: Option<i64>) -> bool {
    let newest = std::fs::read_dir(PSTORE_DIR).ok().and_then(|dir| dir.flatten().filter_map(|e| e.metadata().ok()?.modified().ok()).max());
    let secs = newest.and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs() as i64);
    matches!((secs, booted), (Some(t), Some(b)) if t >= b)
}

/// Units that make this server a Kubernetes node: (unit, name, its kubelet is made to start while swap is on).
const KUBE_UNITS: &[(&str, &str, bool)] = &[
    ("k3s", "k3s", true),
    ("k3s-agent", "k3s", true),
    ("k0scontroller", "k0s", true),
    ("k0sworker", "k0s", true),
    ("snap.microk8s.daemon-kubelite", "MicroK8s", true),
    ("rke2-server", "RKE2", false),
    ("rke2-agent", "RKE2", false),
    ("kubelet", "kubelet", false),
];

/// `systemctl is-active <KUBE_UNITS>`: one state per line, in that order. A kubelet that restarts over and over
/// (because swap is on, for example) is `activating`.
fn kube_unit(states: &str) -> Option<(&'static str, bool)> {
    KUBE_UNITS
        .iter()
        .zip(states.lines())
        .find(|(_, state)| matches!(state.trim(), "active" | "activating" | "reloading"))
        .map(|(u, _)| (u.1, u.2))
}

/// Whether a kubelet starts with swap on, from what its config files and its command line say about it. No is the
/// default; the last line (`read`) proves that the files could be read.
fn parse_fail_swap_on(text: &str) -> Option<bool> {
    let bare = |l: &str| l.replace(['"', ' '], "").to_lowercase();
    if text.lines().map(bare).any(|l| !l.starts_with('#') && (l.contains("failswapon:false") || l.contains("--fail-swap-on=false"))) {
        return Some(true);
    }
    (text.lines().last()?.trim() == "read").then_some(false)
}

fn read_kube() -> Option<Kube> {
    let units: Vec<&str> = KUBE_UNITS.iter().map(|u| u.0).collect();
    let states = util::exec(&format!("systemctl is-active {} 2>/dev/null", units.join(" ")), false, false).1;
    let (name, known) =
        kube_unit(&states).or_else(|| std::path::Path::new("/etc/kubernetes/kubelet.conf").exists().then_some(("kubelet", false)))?;
    if known {
        return Some(Kube { name, swap_ok: Some(true) });
    }
    let script = "grep -rhisE 'fail-?swap-?on' /var/lib/kubelet/config.yaml /var/lib/kubelet/kubeadm-flags.env /etc/default/kubelet \
                  /etc/systemd/system/kubelet.service.d /usr/lib/systemd/system/kubelet.service.d \
                  /var/lib/rancher/rke2/agent/etc/kubelet.conf.d; ps -C kubelet -o args= 2>/dev/null; echo read";
    let out = sys::exec_root_noninteractive(script);
    Some(Kube { name, swap_ok: out.as_deref().and_then(parse_fail_swap_on) })
}

/// Bytes per second read back from swap and written to it, measured over one second.
fn read_swap_rate() -> Option<(u64, u64)> {
    const PAGE: u64 = 4096;
    let before = parse_vmstat_swap(&read("/proc/vmstat"))?;
    std::thread::sleep(std::time::Duration::from_secs(1));
    let after = parse_vmstat_swap(&read("/proc/vmstat"))?;
    Some((after.0.saturating_sub(before.0) * PAGE, after.1.saturating_sub(before.1) * PAGE))
}

/// Active swap files that other users can open: what programs had in memory is in there.
fn read_swap_readable(swaps: &[Swap]) -> Vec<String> {
    #[cfg(unix)]
    let open_to_others = |path: &str| {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o077 != 0)
    };
    #[cfg(not(unix))]
    let open_to_others = |_: &str| false;
    swaps.iter().filter(|x| x.kind == "file" && open_to_others(&x.path)).map(|x| x.path.clone()).collect()
}

/// Finds out what cgroups belong to. Docker is asked once, about all its containers, and systemd about one unit of a kind:
/// a job that the kernel kills in every run leaves thousands of ids behind in a few weeks.
#[derive(Default)]
pub(super) struct Lookup {
    passwd: Vec<sys::PasswdEntry>,
    /// By id. `None` inside: Docker does not say.
    containers: Option<Option<HashMap<String, docker::Container>>>,
    /// The name of each pod with logs here, by its uid.
    pods: Option<HashMap<String, String>>,
    /// The unit that was asked about for each name without ids: its state and limit now.
    units: HashMap<String, (String, String, Option<u64>)>,
}

impl Lookup {
    pub(super) fn new(passwd: Vec<sys::PasswdEntry>) -> Self {
        Self { passwd, ..Default::default() }
    }

    pub(super) fn owner(&mut self, kind: CgroupKind) -> Owner {
        let user = |uid: u32| self.passwd.iter().find(|p| p.uid == uid).map(|p| p.name.clone()).unwrap_or_else(|| format!("uid {}", uid));
        match kind {
            CgroupKind::Container(id) => {
                let by_id = |list: Vec<docker::Container>| list.into_iter().map(|c| (c.id.clone(), c)).collect();
                match self.containers.get_or_insert_with(|| docker::list_containers().map(by_id)) {
                    Some(all) => Owner::Container { now: all.get(&id).cloned().map(Box::new), id },
                    // it is down, or refuses this user: that says nothing about the container
                    None => Owner::Unasked(id),
                }
            }
            CgroupKind::Rootless(uid, id) => Owner::Other(format!("container {} in the own Docker of {}", short_id(&id), user(uid))),
            CgroupKind::Service(unit) => {
                let kind = without_ids(&unit);
                if !self.units.contains_key(&kind) && self.units.len() < UNITS_ASKED {
                    let quoted = util::shell_single_quote(&unit);
                    let active = util::exec(&format!("systemctl is-active {} 2>/dev/null", quoted), false, false).1;
                    let show = util::exec(&format!("systemctl show {} -p LoadState -p MemoryMax 2>/dev/null", quoted), false, false).1;
                    let (state, limit) = parse_unit_now(&show, &active);
                    self.units.insert(kind.clone(), (unit.clone(), state, limit));
                }
                match self.units.get(&kind).filter(|(asked, ..)| *asked == unit) {
                    Some((_, state, limit)) => Owner::Service { unit, state: state.clone(), limit: *limit },
                    None => Owner::Service { unit, state: String::new(), limit: None },
                }
            }
            CgroupKind::Session(uid) => Owner::Session { user: user(uid) },
            CgroupKind::Pod(uid) => {
                let pods = self.pods.get_or_insert_with(|| parse_pods(&sys::read_script("ls -1 /var/log/pods 2>/dev/null", &[], 10).0));
                Owner::Pod { name: pods.get(&uid).cloned(), uid }
            }
            CgroupKind::Other(name) => Owner::Other(name),
        }
    }

    /// The containers of this server with what is known about their images; none when nobody asked for one.
    fn containers(self) -> Vec<docker::Container> {
        let mut all: Vec<docker::Container> = self.containers.flatten().into_iter().flat_map(HashMap::into_values).collect();
        all.sort_by(|a, b| a.name.cmp(&b.name));
        docker::load_images(&mut all);
        all
    }
}

/// The folders of `/var/log/pods` (`shop_web-7d4b9c6f5-x2x7k_0a1b2c3d-12ab-…`) → uid → `shop/web-7d4b9c6f5-x2x7k`.
fn parse_pods(listing: &str) -> HashMap<String, String> {
    let of = |line: &str| {
        let mut parts = line.trim().split('_');
        let (namespace, name, uid) = (parts.next()?, parts.next()?, parts.next()?);
        Some((uid.to_string(), util::printable(&format!("{}/{}", namespace, name), 200)))
    };
    listing.lines().filter_map(of).collect()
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
    let oom_kills = if no_journalctl { None } else { read_oom_journal(0) };
    let container = sys::container_guest();
    // the last start and what came before it are the host's, seen from inside a container
    let booted = if container.is_some() { None } else { sys::parse_btime(&read("/proc/stat")) };
    let (prev, prev_unreadable) = if container.is_some() { (None, false) } else { read_prev_run(booted) };
    // /proc/vmstat counts for the whole kernel: inside a container that is the host, with every other container on it
    let (oom_counter, pressure_file) =
        if container.is_some() { (CGROUP_EVENTS, CGROUP_PRESSURE) } else { ("/proc/vmstat", "/proc/pressure/memory") };
    let mut owners: BTreeMap<String, Owner> = BTreeMap::new();
    let mut lookup = Lookup::new(sys::read_passwd());
    // the newest first: that is the one a finding speaks about
    for kill in oom_kills.iter().flatten().rev().chain(prev.iter().flat_map(|p| p.oom_kills.iter().rev())) {
        for path in [&kill.cgroup, &kill.limit_cgroup] {
            if !owners.contains_key(path)
                && let Some(kind) = cgroup_kind(path)
            {
                owners.insert(path.clone(), lookup.owner(kind));
            }
        }
    }
    let swaps = parse_swaps(&read("/proc/swaps"));
    let swappiness_boot = swappiness_at_boot();
    let pressure = parse_psi(&read(pressure_file));
    // measuring takes a second: only when the answer can matter. In a container these numbers are the host's
    let (size, used): (u64, u64) = (swaps.iter().map(|x| x.size).sum(), swaps.iter().map(|x| x.used).sum());
    let worth_measuring = used > size / 4 || pressure.is_some_and(|p| p >= PRESSURE_SOME);
    let swap_rate = if used > 0 && worth_measuring && container.is_none() { read_swap_rate() } else { None };
    MemState {
        total,
        available,
        swap_units: swap_unit_files(&swaps),
        swap_readable: read_swap_readable(&swaps),
        swap_rate,
        swaps,
        swappiness_boot,
        kube: if container.is_some() { None } else { read_kube() },
        booted,
        prev,
        prev_unreadable,
        crash_report: container.is_none() && read_crash_report(booted),
        container,
        no_journalctl,
        swappiness: read("/proc/sys/vm/swappiness").trim().parse().ok(),
        swappiness_dropin: parse_swappiness_conf(&read(SYSCTL_DROPIN)),
        oom_since_boot: parse_vmstat_oom(&read(oom_counter)),
        oom_kills,
        owners,
        containers: lookup.containers(),
        now: sys::epoch_now() as i64,
        pressure,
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

/// What the cgroup at `path` belongs to.
fn owner_label(s: &MemState, path: &str) -> Option<String> {
    let label = s.owners.get(path)?.label();
    Some(part_name(path).map_or_else(|| label.clone(), |part| format!("{} in {}", part, label)))
}

/// How it is doing now: `running`, `exited: docker start db`, `failed: sudo systemctl restart x.service`.
fn owner_now(s: &MemState, path: &str) -> Option<String> {
    match s.owners.get(path)? {
        Owner::Container { now: Some(c), .. } if c.status == "running" => Some("running".to_string()),
        Owner::Container { now: Some(c), .. } if !c.status.is_empty() => Some(format!("{}: docker start {}", c.status, c.name)),
        Owner::Service { unit, state, .. } if state == "failed" => {
            Some(format!("failed: {}", sys::sudo(&format!("systemctl restart {}", util::shell_word(unit)))))
        }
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
    let update = |name: &str| format!("docker update --memory {} --memory-swap {} {}", lower, limit_size(bytes * 2, false), name);
    match s.owners.get(path) {
        _ if is_part(path) => Vec::new(),
        Some(Owner::Container { now: None, .. }) => {
            vec![format!("docker run --memory {0}, or mem_limit: {0} in a compose file, wherever it is started", lower)]
        }
        Some(Owner::Pod { .. }) => {
            vec![format!("resources.limits.memory: {}i for that container, where the pod is defined", upper)]
        }
        Some(Owner::Container { now: Some(c), .. }) => match &c.compose {
            // compose refuses a file that sets both
            Some((file, svc)) if !file.is_empty() => {
                let place = format!("for service {} in {}", svc, file);
                let mut lines = vec![format!("mem_limit: {} (or deploy.resources.limits.memory, if the file uses that) {}", lower, place)];
                let known = s.containers.iter().find(|x| x.id == c.id).unwrap_or(c);
                lines.extend(docker::create_again(known, &s.containers));
                lines.push(format!("(right away, until the container is created again: {})", update(&c.name)));
                lines
            }
            _ => vec![update(&c.name)],
        },
        Some(Owner::Unasked(id)) => vec![update(short_id(id))],
        Some(Owner::Service { unit, state, .. }) if state != UNIT_REMOVED => {
            vec![sys::sudo(&format!("systemctl set-property {} MemoryMax={}", util::shell_word(unit), upper))]
        }
        _ => Vec::new(),
    }
}

/// The memory limit the owner of the cgroup at `path` has now: `Some(0)` = none, `None` = not known.
fn limit_now(s: &MemState, path: &str) -> Option<u64> {
    if is_part(path) {
        return None;
    }
    match s.owners.get(path)? {
        Owner::Container { now: Some(c), .. } => Some(c.memory_limit),
        Owner::Service { limit, .. } => *limit,
        _ => None,
    }
}

fn owner_key(s: &MemState, path: &str) -> String {
    s.owners.get(path).map_or_else(|| "host".to_string(), Owner::key)
}

/// `php-fpm ×20, nginx, sh`: process names, each once, the first few of them.
fn names(list: &[String]) -> String {
    const SHOWN: usize = 5;
    let mut seen: Vec<(&str, usize)> = Vec::new();
    for name in list {
        match seen.iter_mut().find(|(n, _)| n == name) {
            Some((_, count)) => *count += 1,
            None => seen.push((name, 1)),
        }
    }
    let mut out: Vec<String> =
        seen.iter().take(SHOWN).map(|(n, count)| if *count > 1 { format!("{} ×{}", n, count) } else { n.to_string() }).collect();
    if seen.len() > SHOWN {
        out.push(format!("{} more", seen.len() - SHOWN));
    }
    out.join(", ")
}

/// Kills of the same process in the same place for the same reason are one problem, and one finding.
fn oom_key(s: &MemState, kill: &OomKill) -> String {
    format!("oom-{}:{}:{}", if kill.limit_hit { "limit" } else { "server" }, owner_key(s, &kill.cgroup), kill.process)
}

fn is_recent(s: &MemState, kill: &OomKill) -> bool {
    sys::parse_iso_epoch(&kill.time).is_none_or(|t| s.now - t < RECENT_DAYS * DAY)
}

/// One finding for kills of the same process in the same place for the same reason (`kills`: oldest first).
fn oom_finding(s: &MemState, kills: &[&OomKill]) -> Finding {
    let last = kills[kills.len() - 1];
    let recent = is_recent(s, last);
    let when = match s.kill_age(last) {
        Some(age) => format!("{} ({})", sys::short_time(&last.time), age),
        None => sys::short_time(&last.time),
    };
    // counted from the first kill on: with kills from before the last start that is not "since boot"
    let since = if kills.iter().any(|k| s.before_last_start(k)) { "" } else { " since boot" };
    let times = if kills.len() > 1 { format!("{}×{}, last {}", kills.len(), since, when) } else { when };
    let place = owner_label(s, &last.cgroup);
    let paint = |label: &str, text: String| {
        let text = if recent { text } else { color::gray(&text) };
        format!("{} {}", color::gray(&format!("{:<4}", label)), text)
    };

    let mut details = Vec::new();
    let mut fix_cmd = None;
    let message;
    // what gets a new id with each start shares a finding
    let places: BTreeSet<String> = kills.iter().filter_map(|k| Some(s.owners.get(&k.cgroup)?.label())).collect();
    if places.len() > 1 {
        let (kind, which) = match s.owners.get(&last.cgroup) {
            Some(Owner::Container { now: None, .. }) => ("containers", "that were removed since"),
            Some(Owner::Pod { .. }) => ("pods", "like it"),
            Some(Owner::Service { .. }) => ("units", "like it"),
            Some(Owner::Other(name)) if !name.contains("container") => ("units", "like it"),
            _ => ("containers", "like it"),
        };
        details.push(paint("in", format!("{} {} {}: this is the last one", places.len(), kind, which)));
    }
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
        if !last.along.is_empty() {
            details.push(paint("with", format!("{} (all there go at once: memory.oom.group)", names(&last.along))));
        }
        let less = app_hint(&last.process).map(|h| format!(": {}", h)).unwrap_or_default();
        let use_less = format!("make {} use less memory{}", last.process, less);
        let owner = s.owners.get(&last.limit_cgroup).map(Owner::label);
        let set_where = owner.filter(|_| is_part(&last.limit_cgroup)).map(|o| format!(" (set inside {})", o)).unwrap_or_default();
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
                    None => details.push(paint("fix", format!("{}{}", raise, set_where))),
                }
                details.push(paint("", format!("or {}", use_less)));
            }
            (None, _) => {
                details.push(paint("fix", format!("raise the limit{}", set_where)));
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
        if !last.along.is_empty() {
            details.push(paint("with", format!("{} (all there go at once: memory.oom.group)", names(&last.along))));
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
        if swap_now == 0 && s.can_add_swap() {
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
    let f = if recent { sys::warn(oom_key(s, last), message) } else { sys::info(message) };
    let f = f.with_details(details);
    match fix_cmd {
        Some(cmd) if recent => f.with_fix(cmd),
        _ => f,
    }
}

/// OOM findings: one per process / place / reason, newest first. After a crash the kills are in the log of the run
/// before the last start, so that one counts too.
fn review_oom(s: &MemState) -> Vec<Finding> {
    let mut f = Vec::new();
    let (boot, span) = (s.oom_since_boot, s.oom_span_dated());
    let kills = s.all_kills();
    let this_run = s.oom_kills.as_deref();
    if this_run.is_none_or(|k| k.is_empty()) {
        // counted, but without the kernel's report: say where that report is
        let report = if s.container.is_some() {
            ": what and why is in the kernel log, which the host keeps (there: dmesg -T | grep -i -B1 -A1 'killed process')"
        } else if this_run.is_some() {
            ", but the journal no longer has the kernel's report (sudo dmesg -T | grep -i -B1 -A1 'killed process')"
        } else if s.no_journalctl {
            ": what and why is in the kernel log (sudo dmesg -T | grep -i -B1 -A1 'killed process')"
        } else {
            ": what and why is in the kernel log, which needs root (sudo journalctl -k --grep 'Killed process')"
        };
        match boot {
            Some(n) if n > 0 => {
                f.push(sys::warn("oom-kills", format!("{} process(es) killed for lack of memory (OOM) {}{}", n, s.oom_span(), report)))
            }
            // no count: an empty journal is the only evidence, and a container's journal rarely gets the kernel's log
            None if this_run.is_none() || s.container.is_some() => {}
            // some before the last start: they are named below, a check mark would hide them
            _ if !kills.is_empty() => {}
            _ => {
                let before = if s.prev.as_ref().is_some_and(|p| p.ended.is_some()) { ", and none in the run before it" } else { "" };
                f.push(sys::ok(format!("no OOM kills {}{}", span, before)));
            }
        }
    }

    let mut by_key: BTreeMap<String, Vec<&OomKill>> = BTreeMap::new();
    for k in kills {
        by_key.entry(oom_key(s, k)).or_default().push(k);
    }
    let mut groups: Vec<Vec<&OomKill>> = by_key.into_values().collect();
    groups.sort_by(|a, b| b[b.len() - 1].time.cmp(&a[a.len() - 1].time));
    let (shown, rest) = groups.split_at(groups.len().min(OOM_SHOWN));
    f.extend(shown.iter().map(|g| oom_finding(s, g)));
    // each recent one has its own name, so it can be accepted on its own; the older ones are only counted
    let (recent, old): (Vec<_>, Vec<_>) = rest.iter().partition(|g| is_recent(s, g[g.len() - 1]));
    let (named, more) = recent.split_at(recent.len().min(OOM_NAMED - OOM_SHOWN));
    f.extend(named.iter().map(|g| Finding { details: Vec::new(), ..oom_finding(s, g) }));
    if !more.is_empty() {
        let count: usize = more.iter().map(|g| g.len()).sum();
        f.push(sys::warn(
            "oom-more",
            format!("{} more OOM kill(s) in the last {} days, of {} other programs", count, RECENT_DAYS, more.len()),
        ));
    }
    if !old.is_empty() {
        let more: usize = old.iter().map(|g| g.len()).sum();
        f.push(sys::info(format!("{} more OOM kill(s) of other processes: {} show", more, CMD)));
    }
    // in a container the two can't be compared: the count is its own, the kernel's log (when it gets one) the host's
    let listed = counted(this_run.unwrap_or_default());
    if let Some(n) = boot
        && s.container.is_none()
        && listed > 0
        && n as usize > listed
    {
        f.push(sys::info(format!("{} older OOM kill(s) since boot are no longer in the journal", n as usize - listed)));
    }
    f
}

/// How the run before the last start ended. A log that just stops is a crash, a power cut or a hard reset: the counters
/// of the kernel start at zero after it, so nothing else in a review shows it.
fn shutdown_finding(s: &MemState) -> Option<Finding> {
    if s.prev_unreadable {
        return Some(sys::unchecked(
            "what happened before the last start (a crash, memory that ran out) could not be read: needs root, or the group adm",
        ));
    }
    let (prev, booted) = (s.prev.as_ref()?, s.booted?);
    let age = s.now - booted;
    let start = format!("{} ({})", sys::local_time(booted), sys::ago(age));
    if prev.clean {
        return Some(sys::ok(format!("last start {}, after a clean shutdown", start)));
    }
    if age >= CRASH_DAYS * DAY {
        return None;
    }

    let mut details: Vec<String> = Vec::new();
    // the last line is what tells one crash from the next: the time of the start moves a little when the clock is set
    let (message, stamp) = match prev.ended {
        Some(ended) => {
            let at = sys::local_time(ended);
            details.push(format!("it was started again on {}; the last lines before that: sudo journalctl -b -1 -e", start));
            (format!("the server went down without a clean shutdown on {}: its log just stops there", at), at.replace(' ', "T"))
        }
        None => (
            format!("the server was started on {} without a clean shutdown before that", start),
            sys::local_time(booted).split(' ').next().unwrap_or_default().to_string(),
        ),
    };
    // a container that hit its own limit takes no server down
    let near_the_end = |k: &&OomKill| {
        let killed = sys::parse_iso_epoch(&k.time);
        !k.limit_hit && matches!((killed, prev.ended), (Some(t), Some(end)) if end - t <= NEAR_THE_END)
    };
    let starved = prev.oom_kills.iter().rev().find(near_the_end);
    if let Some(k) = starved {
        details.push(format!("memory had run out shortly before: the kernel killed {} at {}", k.process, sys::short_time(&k.time)));
    }
    if let Some(words) = &prev.last_words {
        details.push(format!("the kernel's last error: {}", util::printable(words, 160)));
    }
    if s.crash_report {
        details.push(format!("the kernel saved a crash report at that start: sudo ls {}", PSTORE_DIR));
    }
    if starved.is_none() && prev.last_words.is_none() && !s.crash_report {
        details.push(
            "the log names no cause: a kernel crash, a power cut, a hard reset (also from the provider's control panel), or a start \
             from a snapshot"
                .to_string(),
        );
    }
    let finding = if age < RECENT_DAYS * DAY { sys::warn(format!("unclean-shutdown:{}", stamp), message) } else { sys::info(message) };
    Some(finding.with_details(details.iter().map(|d| color::gray(d)).collect()))
}

/// Whether memory is short now: how much is available, and whether programs wait for it.
fn memory_findings(s: &MemState) -> Vec<Finding> {
    let mut f = Vec::new();
    let available = pct(s.available, s.total);
    let avail = format!("{} of {} available ({}%)", sys::format_size(s.available), sys::format_size(s.total), available);
    let mut largest: Vec<String> = s.largest().map(|l| color::gray(&format!("largest: {}", l))).into_iter().collect();
    if available < 10 && s.available < ENOUGH_AVAILABLE {
        f.push(sys::warn("memory-full", format!("memory nearly full: {}", avail)).with_details(std::mem::take(&mut largest)));
    } else {
        f.push(sys::ok(format!("memory: {}", avail)));
    }
    match s.pressure {
        Some(p) if p >= PRESSURE_HIGH => {
            let rate = s.swap_rate.filter(|r| r.0 + r.1 > 0).map(|r| color::gray(&swap_rate_label(r)));
            let details = rate.into_iter().chain(largest).collect();
            let message = format!("memory pressure: programs waited for memory {:.1}% of the last 5 minutes", p);
            f.push(sys::warn("memory-pressure", message).with_details(details));
        }
        Some(p) if p >= PRESSURE_SOME => {
            f.push(sys::info(format!("some memory pressure: programs waited for memory {:.1}% of the last 5 minutes", p)));
        }
        _ => {}
    }
    f
}

/// `swap in use now: 5.0M/s read back, 1.0M/s written`.
fn swap_rate_label((back, out): (u64, u64)) -> String {
    format!("swap in use now: {}/s read back, {}/s written", sys::format_size(back), sys::format_size(out))
}

/// Swap: is there some, does anything wait for it, is it private, and is it still on after a reboot.
fn swap_findings(s: &MemState) -> Vec<Finding> {
    if s.swap_total() == 0 {
        return no_swap_findings(s);
    }
    let mut f = vec![swap_use_finding(s)];
    if let Some(k) = s.kube {
        let node = format!("this server is a Kubernetes node ({})", k.name);
        match k.swap_ok {
            Some(true) => {}
            Some(false) => f.push(
                sys::warn(
                    "kubelet-swap",
                    format!("swap is on, but {} whose kubelet does not start with swap on: after its next restart the node is gone", node),
                )
                .with_details(vec![
                    color::gray(&format!(
                        "either turn swap off (sudo swapoff -a, it needs {} of free RAM) and remove its line from {}",
                        sys::format_size(s.swap_used()),
                        FSTAB
                    )),
                    color::gray("or allow it in the kubelet's configuration: failSwapOn: false"),
                ]),
            ),
            None => f.push(sys::unchecked(format!(
                "swap is on and {}: whether its kubelet starts with swap on (failSwapOn) could not be read (needs root)",
                node
            ))),
        }
    }
    if let Some(v) = s.swappiness {
        let note = if s.container.is_some() {
            // the host's kernel setting, seen from inside: not this system's to change
            " (the host's setting)".to_string()
        } else if s.has_zram() {
            let low = format!(": swap in compressed RAM (zram) is fast, {} or more makes use of it ({})", ZRAM_SWAPPINESS, FIX);
            if v < ZRAM_SWAPPINESS { low } else { String::new() }
        } else if v > 30 {
            format!(": {} keeps swap for emergencies ({})", DEFAULT_SWAPPINESS, FIX)
        } else {
            String::new()
        };
        f.push(sys::info(format!("vm.swappiness = {}{}", v, note)));
    }
    for path in &s.swap_readable {
        let message = format!("other users can open the swap file {}: what programs had in memory (passwords, keys) is in it", path);
        let fix = sys::sudo(&format!("chmod 600 {}", util::shell_word(path)));
        f.push(sys::warn(format!("swap-readable:{}", path), message).with_fix(&fix));
    }
    // swap that is on now, but that nothing turns on again at boot. A node whose kubelet wants no swap is better off so
    if s.container.is_none()
        && !s.swap_unwanted()
        && let Some(fstab) = &s.fstab
    {
        for x in s.swaps.iter().filter(|x| x.kind == "file" && !fstab_has_swap(fstab, &x.path) && !s.swap_units.contains(&x.path)) {
            if x.path == SWAPFILE {
                f.push(
                    sys::warn(
                        "swap-not-in-fstab",
                        format!("{} is on now but not in {}: after a reboot the server runs without swap", SWAPFILE, FSTAB),
                    )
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
    f
}

/// How much of the swap is in use says little: pages nobody has touched for weeks stay there, also on a healthy server.
/// Swap hurts when programs read their pages back all the time while memory is short.
fn swap_use_finding(s: &MemState) -> Finding {
    let (total, used) = (s.swap_total(), pct(s.swap_used(), s.swap_total()));
    let name = |x: &Swap| if x.is_zram() { format!("{} (compressed, in RAM)", x.path) } else { x.path.clone() };
    let names = s.swaps.iter().map(name).collect::<Vec<_>>().join(", ");
    let label = format!("swap: {} {}", names, sys::format_size(total));
    if s.container.is_some() {
        return sys::info(format!("{} ({}% used), the host's", label, used));
    }

    // reading back from zram costs no disk access: there only the pressure counts
    let on_disk = s.swaps.iter().any(|x| !x.is_zram() && x.used > 0);
    let busy = s.swap_rate.filter(|(back, _)| on_disk && *back >= BUSY_SWAP);
    let short = s.pressure.map_or(pct(s.available, s.total) < 25, |p| p >= PRESSURE_SOME);
    // a high pressure has a finding of its own, with this rate in it
    if let Some((back, _)) = busy
        && short
        && s.pressure.is_none_or(|p| p < PRESSURE_HIGH)
    {
        let details = s.largest().map(|l| color::gray(&format!("largest: {}", l))).into_iter().collect();
        let message = format!(
            "the server is short of memory: programs read {}/s back from swap ({} of {} in use)",
            sys::format_size(back),
            sys::format_size(s.swap_used()),
            sys::format_size(total)
        );
        return sys::warn("swapping", message).with_details(details);
    }
    let measured = s.pressure.is_some() || s.swap_rate.is_some();
    let quiet = measured && busy.is_none() && s.pressure.is_none_or(|p| p < PRESSURE_SOME);
    if used >= 90 && !s.has_zram() {
        let waits = if quiet { "old pages nothing waits for, but" } else { "so" };
        return sys::info(format!(
            "{} ({}% used): {} the next spike has only the {} of available RAM",
            label,
            used,
            waits,
            sys::format_size(s.available)
        ));
    }
    let what = if used > 50 && quiet { " by old pages, nothing waits for them" } else { "" };
    sys::ok(format!("{} ({}% used{})", label, used, what))
}

fn no_swap_findings(s: &MemState) -> Vec<Finding> {
    if let Some(kind) = &s.container {
        return vec![sys::info(format!("no swap: this system is a container ({}), its memory and swap are set on the host", kind))];
    }
    if let Some(k) = s.kube {
        let why = if k.swap_ok == Some(true) { "pods are held to their memory limits" } else { "its kubelet does not start with swap on" };
        return vec![sys::info(format!("no swap, as usual on a Kubernetes node ({}): {}", k.name, why))];
    }
    let msg = "no swap: when memory runs out, the kernel kills a process at once (often the database); a small swapfile gives slack";
    let mut f = vec![if s.total <= SMALL_RAM { sys::warn("no-swap", msg).with_fix(FIX) } else { sys::info(msg) }];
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
    f
}

pub fn review(s: &MemState) -> Vec<Finding> {
    if s.total == 0 {
        return vec![sys::unchecked("/proc/meminfo can't be read: memory, swap and OOM kills were not checked")];
    }
    let mut f = memory_findings(s);
    f.extend(swap_findings(s));
    if let Some(over) = swappiness_override(s) {
        f.push(sys::warn("swappiness-overridden", over));
    }
    f.extend(shutdown_finding(s));
    f.extend(review_oom(s));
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
        let kind = if x.is_zram() { "compressed, in RAM" } else { &x.kind };
        lines.push(sys::row(
            if i == 0 { "swap" } else { "" },
            format!("{} {} {} · {} used", x.path, sys::format_size(x.size), color::gray(&format!("({})", kind)), sys::format_size(x.used)),
        ));
    }
    if let Some(rate) = s.swap_rate {
        lines.push(sys::row("", color::gray(&swap_rate_label(rate))));
    }
    if let Some(v) = s.swappiness {
        let src = if s.swappiness_dropin.is_some() { color::gray(&format!(" ({})", SYSCTL_DROPIN)) } else { String::new() };
        lines.push(sys::row("vm.swappiness", format!("{}{}", v, src)));
    }
    if let Some(k) = s.kube {
        let swap = match k.swap_ok {
            Some(true) => "its kubelet also runs with swap on",
            Some(false) => "its kubelet does not start with swap on",
            None => "whether its kubelet starts with swap on needs root",
        };
        lines.push(sys::row("kubernetes", format!("{} {}", k.name, color::gray(&format!("· {}", swap)))));
    }
    if let Some(booted) = s.booted {
        let before = match &s.prev {
            Some(PrevRun { clean: true, .. }) => color::gray(" · after a clean shutdown"),
            Some(PrevRun { ended: Some(t), .. }) => {
                color::yellow(&format!(" · the server went down without a clean shutdown on {}", sys::local_time(*t)))
            }
            Some(_) => color::yellow(" · without a clean shutdown before it"),
            None if s.prev_unreadable => color::gray(" · what was before it needs root"),
            None => String::new(),
        };
        lines.push(sys::row("last start", format!("{} ({}){}", sys::local_time(booted), sys::ago(s.now - booted), before)));
    }
    let kills = s.all_kills();
    let boot = match (s.oom_since_boot, &s.oom_kills) {
        (Some(n), _) => format!("{} {}", n, s.oom_span()),
        (None, Some(k)) if !k.is_empty() => format!("{} in the kernel log", counted(k)),
        // a kernel without the counter (Ubuntu's `-kvm`): its log is what counts, but not the one of a container
        (None, Some(_)) if s.container.is_none() => "none in the kernel log since boot".into(),
        _ => "unknown".into(),
    };
    let before = match s.prev.as_ref().map_or(0, |p| counted(&p.oom_kills)) {
        0 => String::new(),
        n => format!(" · {} before the last start", n),
    };
    let last = match (&s.oom_kills, kills.last()) {
        (_, Some(l)) => {
            let age = s.kill_age(l).map(|a| format!(" ({})", a.split(',').next().unwrap_or(&a))).unwrap_or_default();
            format!(" · last {}{}", sys::short_time(&l.time), age)
        }
        // nothing was killed: no details to point to
        (Some(_), None) => String::new(),
        (None, None) if s.oom_since_boot == Some(0) => String::new(),
        (None, None) if s.container.is_some() => format!(" · {}", color::gray("details are in the kernel log, which the host keeps")),
        (None, None) if s.no_journalctl => format!(" · {}", color::gray("details are in the kernel log (sudo dmesg -T)")),
        (None, None) => format!(" · {}", color::gray("details need root (the kernel log)")),
    };
    lines.push(sys::row("oom kills", format!("{}{}{}", boot, before, last)));
    if let Some(p) = s.pressure {
        lines.push(sys::row(
            "pressure",
            format!("{:.2}% {}", p, color::gray("(share of the last 5 minutes in which programs waited for memory)")),
        ));
    }
    if !s.top.is_empty() {
        lines.push(String::new());
        let rows: Vec<Vec<String>> = s.top.iter().map(|(n, b)| vec![n.clone(), sys::format_size(*b)]).collect();
        lines.extend(sys::table(&["process", "memory (rss)"], &rows));
    }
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
                let along = if k.along.is_empty() { String::new() } else { color::gray(&format!(" +{}", k.along.len())) };
                vec![
                    sys::short_time(&k.time),
                    format!("{}{}", k.process, along),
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
        // what programs have in memory ends up in this file: it is root's alone from its first moment. A program that
        // opened it before the chmod could go on reading it. The umask counts only in the shell that makes the file
        sys::sudo(&format!("sh -c 'umask 077 && {}'", create)),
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

/// What `update` suggests for the swapfile: a file that is there as it is, and none on a Kubernetes node.
fn swap_default(s: &MemState) -> String {
    if s.kube.is_some() {
        return "-".into();
    }
    s.swapfile.usable().map(size_arg).unwrap_or_else(|| DEFAULT_SWAP.into())
}

/// What `update` suggests for vm.swappiness: low for swap on a disk, which is a safety net. Swap in compressed RAM is
/// there to be used: what is set now stays, but never below the kernel's own default.
fn swappiness_default(s: &MemState) -> u32 {
    if s.has_zram() {
        return s.swappiness_dropin.or(s.swappiness).unwrap_or(ZRAM_SWAPPINESS).max(ZRAM_SWAPPINESS);
    }
    s.swappiness_dropin.unwrap_or(DEFAULT_SWAPPINESS)
}

/// The largest vm.swappiness this kernel takes (`/proc/sys/kernel/osrelease`): 200 since 5.8, 100 before.
fn max_swappiness(osrelease: &str) -> u32 {
    let mut n = osrelease.split(|c: char| !c.is_ascii_digit()).filter_map(|p| p.parse::<u32>().ok());
    match (n.next(), n.next()) {
        (Some(major), Some(minor)) if (major, minor) < (5, 8) => 100,
        _ => 200,
    }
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
    let opts = sys::parse_or_exit(CMD, args, &[], sys::REVIEW_FLAGS);
    if opts.help {
        return print_help();
    }
    sys::require_linux(false);
    sys::prepare_root_reads(opts.has("--no-sudo"));
    sys::finish_topic_review("memory", collect_review(), &opts);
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

    // swapfile: only when no swap is on; vm.swappiness then follows a yes. A kubelet that refuses to start with swap on
    // would take the whole node down with it
    let refuses = state.kube.filter(|_| state.swap_unwanted());
    let questions: &[&str] = match (state.swap_total() > 0, refuses) {
        (true, _) => &["--swappiness"],
        (false, Some(_)) => &[],
        (false, None) => &["--swap"],
    };
    sys::begin_questions(&opts, questions);
    let mut swap_cmds: Vec<String> = Vec::new();
    let mut add_fstab = false;
    let mut swap_size = String::new();
    if state.swap_total() > 0 {
        if opts.value("--swap").is_some() {
            println!("{} swap is already on: --swap ignored", color::gray("·"));
        }
        // on now, but nothing turns it on again after a reboot
        add_fstab = refuses.is_none()
            && state.swaps.iter().any(|x| x.path == SWAPFILE)
            && !state.swap_units.iter().any(|p| p == SWAPFILE)
            && state.fstab.as_deref().is_some_and(|t| !fstab_has_swap(t, SWAPFILE));
        if let Some(k) = refuses {
            println!(
                "{} this server is a Kubernetes node ({}), which swap can keep from starting: {} review",
                color::gray("·"),
                k.name,
                CMD
            );
        }
    } else if let Some(k) = refuses {
        let node = format!("this server is a Kubernetes node ({})", k.name);
        let why = match k.swap_ok {
            None => "whether its kubelet starts with swap on could not be read",
            _ => "its kubelet does not start with swap on",
        };
        if opts.value("--swap").is_some_and(|v| v != "-") {
            fail(format!("{} and {}: allow swap there first (failSwapOn: false in the kubelet's configuration)", node, why));
        }
        println!("{} {}: {}, so sq adds none", color::gray("·"), node, why);
    } else {
        // a file that is not a swap area is never overwritten: say so before asking for a size
        if matches!(state.swapfile, Swapfile::NotSwap(_))
            && opts.value("--swap").map_or(swap_default(&state) != "-", |v| v != "-")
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
        let (why, advice) = match state.kube {
            Some(_) => (
                "this is a Kubernetes node: pods are held to their memory limits and get no swap unless the kubelet is told to give \
                 them some, so it only helps the services outside the cluster",
                "'-' (no swap), as usual on a Kubernetes node",
            ),
            None => (
                "without swap, a memory spike makes the kernel kill a process (OOM); a little swap absorbs short spikes",
                "about the RAM size, at most 4G (2G suits most servers); '-' to stay without swap",
            ),
        };
        let Some(size) = sys::resolve_value(
            &opts,
            &PromptSpec {
                flag: "--swap",
                label: "swapfile",
                about: &about,
                hint: "1G, 2G, 4G   ('-' = no swap)",
                default: swap_default(&state),
                kind: ValueKind::Size,
                optional: true,
                now: "no swap".into(),
                why,
                breaks: "it takes that much disk space; a server that swaps a lot gets slow (still better than a killed process)",
                advice,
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
        let (hint, why, advice) = if state.has_zram() {
            (
                "60 (kernel default), 100-180 (swap in compressed RAM)",
                "swap is compressed RAM here (zram): moving idle memory there is fast and makes room at once, so a low value only \
                 leaves it unused",
                "60 is fine; 100 or more suits zram (needs kernel 5.8 or newer)",
            )
        } else {
            (
                "10 (swap as a safety net), 60 (kernel default)",
                "a low value keeps programs in RAM and uses swap only when memory runs out; 60 swaps idle memory out early, which \
                 slows programs when they wake up",
                "10",
            )
        };
        let Some(v) = sys::resolve_value(
            &opts,
            &PromptSpec {
                flag: "--swappiness",
                label: "vm.swappiness",
                about: "how eagerly the kernel moves memory to swap: low = only under real memory pressure \
                        (the kernel's default is 60)",
                hint,
                default: swappiness_default(&state).to_string(),
                kind: ValueKind::Int(0, max_swappiness(&read("/proc/sys/kernel/osrelease"))),
                optional: false,
                now: state.swappiness.map(|v| v.to_string()).unwrap_or_default(),
                why,
                breaks: "nothing; 0-1 leaves swap nearly unused, so an OOM kill can come first",
                advice,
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
    // what `sq linux history undo` does besides putting /etc/fstab and the sysctl file back
    if !swap_cmds.is_empty() {
        let remove = if created { format!(" && rm -f {}", SWAPFILE) } else { String::new() };
        history::after_undo(format!("sh -c 'swapoff {}{}'", SWAPFILE, remove));
    }
    if let (Some(_), Some(before)) = (swappiness, state.swappiness) {
        history::after_undo(format!("sysctl -w {}={}", SWAPPINESS_KEY, before));
    }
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
        history::before_change(&[FSTAB]);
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
  show      (default) RAM total / available, swap devices, vm.swappiness, memory pressure, the last start and
            how the run before it ended, largest processes, and the OOM kills: when, process, memory, why,
            which container / service
  review    memory nearly full, programs that wait for memory (pressure, pages read back from swap), no swap
            (warn up to 8G RAM), a swap file other users can read, swap that is on but not in /etc/fstab
            (gone after a reboot), a later sysctl file that overrides vm.swappiness, a server that went down
            without a clean shutdown (a crash, a power cut, a hard reset), and each OOM kill since boot and in
            the run before that: what was killed, where, why (the server ran out, or a container / service hit
            its memory limit) and how to fix it (a warning for the last {RECENT_DAYS} days, info before). Swap that is
            nearly full of old pages is no problem by itself
  update    when no swap is on: create {SWAPFILE} (fallocate on ext4, dd elsewhere; readable by root only from
            the start), mkswap, swapon, and add it to /etc/fstab (a line appended, copy: fstab.sq-bak); set
            vm.swappiness in {SYSCTL_DROPIN}. A {SWAPFILE} that is a swap file already
            is switched on as it is; one that is not is left alone (sq says how to remove it). A step that
            fails removes the file it just made

{update_opts}
  --swap <size|->         swapfile size, '-' = no swapfile           (default: {DEFAULT_SWAP}; '-' on a Kubernetes node)
  --swappiness <0-200>    how eagerly the kernel swaps               (default: {DEFAULT_SWAPPINESS}; with zram what is set, at
                          least {ZRAM_SWAPPINESS}); more than 100 needs kernel 5.8

{common}
  -y, --yes          no prompts: use flag values or defaults and apply without confirmation
  --dry-run          preview and stop (also runs on macOS)
  --no-sudo          show/review: never ask for the sudo password (what needs the system log is skipped)
  -h, --help         show this help message

note: btrfs / zfs root filesystems are refused (a swapfile there needs special setup), and so is a
      container (LXC, Docker): its swap is set on the host. A Kubernetes node gets no swap unless its kubelet
      starts with swap on (failSwapOn: false; k3s, k0s and MicroK8s do). OOM kills come from the kernel's
      report in the journal (journalctl -k), so the details need root.

{examples}
  sq linux memory
  sq linux memory review
  sq linux memory update --swap 2G --swappiness 10"#
    ));
}

#[cfg(test)]
mod tests {
    use super::super::finding;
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
        assert_eq!(parse_vmstat_swap("pswpin 1200\npswpout 34\nswap_ra 5\n"), Some((1200, 34)));
        assert_eq!(parse_vmstat_swap("pgfault 1\n"), None);
        assert_eq!(sys::parse_btime("cpu  1 2 3\nbtime 1798121026\nprocesses 5\n"), Some(1798121026));
        // 0-200 since kernel 5.8
        let max: Vec<u32> = ["6.12.122+deb13-cloud-amd64", "5.10.0-33-amd64", "5.8.0-1-generic", "5.4.0-200-generic", "4.19.0", ""]
            .iter()
            .map(|r| max_swappiness(r))
            .collect();
        assert_eq!(max, [200, 200, 200, 100, 100, 200]);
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
                along: Vec::new(),
                counted: 1,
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
        assert_eq!(cgroup_kind("/system.slice/app.service/worker"), Some(CgroupKind::Service("app.service".into())));
        assert!(is_part("/system.slice/app.service/worker") && !is_part("/system.slice/app.service"));
        assert!(!is_part("/user.slice/user-1000.slice/user@1000.service/app.slice/x.service") && !is_part("/") && !is_part("/init.scope"));
        let mib = 1024 * 1024;
        assert_eq!(limit_size(64 * mib, false), "64m");
        assert_eq!(limit_size(100 * mib, true), "128M");
        assert_eq!(limit_size(GIB, false), "1g");
        assert_eq!(limit_size(GIB + GIB / 2, false), "1536m");
        assert_eq!(limit_size(11 * GIB + GIB / 2, false), "12g");
    }

    /// What runs inside a container or a machine belongs to that, whatever its own systemd or Docker calls it.
    #[test]
    fn test_cgroups_inside_a_guest() {
        let id = "6c81e8c2bb0e241e4960fb495fb0517bab4458618fb5909fd1a46bfabca72759";
        let other = |name: &str| Some(CgroupKind::Other(name.to_string()));
        let docker = Some(CgroupKind::Container(id.into()));
        let rootless = Some(CgroupKind::Rootless(1000, id.into()));
        let cases = [
            ("/lxc.payload.web1/system.slice/nginx.service".to_string(), other("LXC container web1"), Some("nginx.service")),
            ("/lxc.payload.web1".into(), other("LXC container web1"), None),
            ("/lxc/101/ns/system.slice/mariadb.service".into(), other("LXC container 101"), Some("mariadb.service")),
            ("/lxc/101/ns/user.slice/user-1000.slice/session-3.scope".into(), other("LXC container 101"), None),
            (format!("/lxc.payload.ct/system.slice/docker-{}.scope", id), other("LXC container ct"), Some("a container")),
            ("/machine.slice/systemd-nspawn@db.service/payload/system.slice/x.service".into(), other("machine db"), Some("x.service")),
            ("/machine.slice/machine-qemu\\x2d1\\x2dvm.scope/libvirt/emulator".into(), other("machine qemu-1-vm"), None),
            (format!("/machine.slice/libpod-{}.scope/container", id), other("Podman container 6c81e8c2bb0e"), None),
            (format!("/machine.slice/libpod-conmon-{}.scope", id), other(&format!("libpod-conmon-{}.scope", id)), None),
            (format!("/system.slice/docker-{}.scope/system.slice/nginx.service", id), docker.clone(), Some("nginx.service")),
            (format!("/docker/{}/docker/{}", id, id.replace('6', "7")), docker.clone(), Some("a container")),
            (format!("/docker/{}/init", id), docker, None),
            (format!("/user.slice/user-1000.slice/user@1000.service/user.slice/docker-{}.scope", id), rootless, None),
        ];
        for (path, kind, part) in cases {
            assert_eq!(cgroup_kind(&path), kind, "{}", path);
            assert_eq!(part_name(&path), part, "{}", path);
            let whole = path.ends_with(&format!("{}.scope", id)) && !path.contains("lxc") || path == "/lxc.payload.web1";
            assert_eq!(is_part(&path), !whole, "{}", path);
        }
        let rootless = Lookup::default().owner(CgroupKind::Rootless(4_000_000_001, id.into()));
        assert_eq!(rootless.label(), "container 6c81e8c2bb0e in the own Docker of uid 4000000001");
        assert_eq!(rootless.key(), "container in the own Docker of uid 4000000001");

        // the guest's database is not this server's: no command for the host's service of the same name
        let path = "/lxc/101/ns/system.slice/mariadb.service";
        let mut s = state(8, vec![]);
        s.now = sys::parse_iso_epoch("2026-12-13T08:30:00+0000").unwrap();
        s.oom_kills = Some(parse_oom_kills(&limit_kill(524_288).replace("/system.slice/docker-bbbb.scope", path)));
        s.owners = BTreeMap::from([(path.into(), Owner::Other("LXC container 101".into()))]);
        let f = &review_oom(&s)[0];
        assert!(f.message.ends_with("because mariadb.service in LXC container 101 hit its memory limit (512.0M)"), "{}", f.message);
        assert_eq!(texts(f), ["fix  raise the limit, e.g. to 1G (set inside LXC container 101)", "     or make tail use less memory"]);
        assert_eq!(f.key, "oom-limit:LXC-container-101:tail");

        // a limit that systemd in a Docker container has set: `docker update` would change another one
        let path = "/system.slice/docker-bbbb.scope/system.slice/app.service";
        s.oom_kills = Some(parse_oom_kills(&limit_kill(524_288).replace("/system.slice/docker-bbbb.scope", path)));
        let owner = Owner::Container { id: "bbbb".into(), now: Some(Box::new(container("box", "running", None))) };
        s.owners = BTreeMap::from([(path.into(), owner)]);
        let f = &review_oom(&s)[0];
        assert!(f.message.contains("because app.service in container box hit"), "{}", f.message);
        assert_eq!(texts(f)[1], "fix  raise the limit, e.g. to 1G (set inside container box)");
    }

    /// `memory.oom.group` (Kubernetes, `OOMPolicy=kill`): one event, one finding, however many processes go.
    #[test]
    fn test_a_group_that_goes_at_once() {
        let at = "2026-12-13T08:18:45+0000 vps kernel:";
        let more = [(8722, "tail"), (8723, "npm"), (8724, "php-fpm"), (8725, "php-fpm")].map(|(pid, name)| {
            format!("{at} Memory cgroup out of memory: Killed process {pid} ({name}) total-vm:1kB, anon-rss:4kB, UID:0\n")
        });
        let group =
            format!("{at} Tasks in /system.slice/docker-bbbb.scope are going to be killed due to memory.oom.group set\n{}", more.concat());
        let kills = parse_oom_kills(&format!("{}{}{}", limit_kill(32768), group, limit_kill(65536)));
        assert_eq!(kills.len(), 2);
        assert_eq!((kills[0].along.join(" "), kills[0].counted), ("npm php-fpm php-fpm".to_string(), 5));
        assert_eq!((kills[0].limit, kills[1].limit, kills[1].counted), (Some(32 * MIB), Some(64 * MIB), 1));
        assert!(kills.iter().all(|k| k.cgroup == "/system.slice/docker-bbbb.scope" && k.process == "tail"));

        let mut s = state(4, vec![]);
        s.now = sys::parse_iso_epoch("2026-12-13T08:30:00+0000").unwrap();
        s.oom_since_boot = Some(5);
        s.oom_kills = Some(kills[..1].to_vec());
        // Docker is down: that says nothing about the container, and its id is as good as its name
        s.owners = BTreeMap::from([("/system.slice/docker-bbbb.scope".into(), Owner::Unasked("bbbb0123456789".into()))]);
        let f = review_oom(&s);
        assert_eq!(f.len(), 1, "all five are in the log: {:#?}", f);
        assert!(
            f[0].message.contains("because container bbbb01234567 (Docker could not be asked) hit its memory limit"),
            "{}",
            f[0].message
        );
        assert_eq!(
            texts(&f[0]),
            [
                "with npm, php-fpm ×2 (all there go at once: memory.oom.group)",
                "fix  raise the limit, e.g. to 64M: docker update --memory 64m --memory-swap 128m bbbb01234567",
                "     or make tail use less memory",
            ]
        );
        assert!(finding::plain(&render_show(&s)).contains("tail +3"));
        assert_eq!(names(&["a", "b", "c", "d", "e", "f", "g"].map(String::from)), "a, b, c, d, e, 2 more");
    }

    fn container(name: &str, status: &str, compose: Option<(&str, &str)>) -> docker::Container {
        docker::Container {
            name: name.into(),
            status: status.into(),
            compose: compose.map(|(f, s)| (f.to_string(), s.to_string())),
            project_dir: compose.map(|(f, _)| f.trim_end_matches("/compose.yml").to_string()).unwrap_or_default(),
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
        s.owners = BTreeMap::from([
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
        ]);
        let f = review_oom(&s);
        assert_eq!(f.len(), 3, "{:#?}", f);

        // newest first: the container that hit its own limit
        assert_eq!(f[0].level, sys::Level::Warn);
        assert_eq!([f[0].key.as_str(), &f[1].key, &f[2].key], ["oom-limit:e2e-oom:tail", "oom-limit:e2e-hog.service:tail", ""]);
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
        let set = sys::sudo("systemctl set-property e2e-hog.service MemoryMax=64M");
        assert!(texts(&f[1])[1].ends_with(&format!("raise the limit, e.g. to 64M: {}", set)));
        assert_eq!(texts(&f[1])[0], format!("now  failed: {}", sys::sudo("systemctl restart e2e-hog.service")));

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
                "fix  cap container app so it can't take the whole server, e.g. at 12G (¾ of RAM): mem_limit: 12g (or deploy.resources.limits.memory, if the file uses that) for service app in /srv/app/compose.yml",
                "     then in /srv/app: docker compose up -d --no-deps app (volumes stay, files written inside the container are lost)",
                "     (right away, until the container is created again: docker update --memory 12g --memory-swap 24g app)",
                "     or make java use less memory: lower the JVM heap (-Xmx, or -XX:MaxRAMPercentage)",
            ]
        );
        assert_eq!(f[2].fix, None, "swap is on: nothing to run");
        // a newer image waits for it: creating it again brings that along
        let db = docker::Container {
            id: "aaaa".into(),
            image: "postgres:latest".into(),
            image_newer: Some(1),
            db_version: "17.2".into(),
            mounts: vec![docker::Mount { target: "/var/lib/postgresql/data".into(), rw: true, ..Default::default() }],
            ..container("app", "running", Some(("/srv/app/compose.yml", "app")))
        };
        s.owners.insert(
            "/system.slice/docker-aaaa.scope".into(),
            Owner::Container { id: "aaaa".into(), now: Some(Box::new(docker::Container { image_newer: None, ..db.clone() })) },
        );
        s.containers = vec![db];
        let lines = texts(&review_oom(&s)[2]).join("\n");
        assert!(
            lines.contains("into the compose file: postgres:17\n     then in /srv/app: docker compose up -d --no-deps app"),
            "{}",
            lines
        );
        s.containers.clear();

        // no swap now, recent: a warning with the swap fix
        let mut bare = s.clone();
        bare.swaps.clear();
        bare.now = sys::parse_iso_epoch("2026-12-02T03:12:00+0000").unwrap();
        bare.oom_kills = Some(parse_oom_kills(OOM_LOG).into_iter().take(1).collect());
        bare.oom_since_boot = Some(4);
        let f = review_oom(&bare);
        assert_eq!((f[0].level, f[0].fix.as_deref()), (sys::Level::Warn, Some(FIX)));
        assert_eq!(f[0].key, "oom-server:app:java");
        assert_eq!(texts(&f[0])[1], "why  RAM was full and there is no swap to fall back on");
        assert!(texts(&f[0])[2].starts_with("fix  add swap, so a spike slows things down instead of killing"));
        assert!(texts(&f[0])[3].starts_with("     cap container app so it can't take the whole server"));
        assert_eq!(f[1].message, "3 older OOM kill(s) since boot are no longer in the journal");
        // a Kubernetes node: its kubelet may not start with swap on, so no swap is advised
        bare.kube = Some(Kube { name: "kubelet", swap_ok: Some(false) });
        let f = review_oom(&bare);
        assert!(f[0].fix.is_none() && !texts(&f[0]).join("\n").contains("add swap"), "{:#?}", f[0]);

        // counted but not in the journal, or the journal unreadable
        let mut gone = state(4, vec![]);
        gone.oom_since_boot = Some(1);
        gone.oom_kills = Some(vec![]);
        assert!(review_oom(&gone)[0].message.contains("the journal no longer has the kernel's report"));
        assert_eq!(review_oom(&gone)[0].key, "oom-kills", "the number is not part of the name");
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
        let row = |s: &MemState| render_show(s).lines().find(|l| l.contains("oom kills")).map(super::super::finding::plain).unwrap();
        assert!(row(&gone).contains("unknown · details are in the kernel log"), "{}", row(&gone));
        // a kernel that does not count them, and a log without one
        gone.oom_kills = Some(vec![]);
        assert_eq!(review_oom(&gone)[0].message, "no OOM kills since boot");
        assert!(row(&gone).ends_with("none in the kernel log since boot"), "{}", row(&gone));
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
            BTreeMap::from([("/system.slice/docker-bbbb.scope".into(), Owner::Container { id: "bbbb".into(), now: Some(Box::new(now)) })])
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
        let hog = Owner::Service { unit: "e2e-hog.service".into(), state: state_now, limit };
        s.owners = BTreeMap::from([("/system.slice/e2e-hog.service".into(), hog)]);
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
            BTreeMap::from([("/system.slice/docker-aaaa.scope".into(), Owner::Container { id: "aaaa".into(), now: Some(Box::new(now)) })])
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

    /// Many groups: the first three with their details, the other recent ones as one line each (each can be accepted),
    /// the old ones as a number.
    #[test]
    fn test_many_oom_kills() {
        let line = |day: u32, unit: &str| {
            let at = format!("2026-12-{:02}T08:18:45+0000 vps kernel:", day);
            format!(
                "{at} x invoked oom-killer: order=0\n\
                 {at} memory: usage 32768kB, limit 32768kB, failcnt 5\n\
                 {at} oom-kill:constraint=CONSTRAINT_MEMCG,oom_memcg=/system.slice/{unit},task_memcg=/system.slice/{unit},task=x,pid=7,uid=0\n\
                 {at} Memory cgroup out of memory: Killed process 7 (x) total-vm:1kB, anon-rss:4kB, UID:0\n"
            )
        };
        let mut s = state(4, vec![]);
        s.now = sys::parse_iso_epoch("2026-12-20T09:00:00+0000").unwrap();
        s.oom_kills = Some(parse_oom_kills(
            &[(1, "a"), (2, "b"), (16, "c"), (17, "d"), (18, "e"), (19, "f"), (20, "f")]
                .map(|(d, u)| line(d, &format!("{}.service", u)))
                .concat(),
        ));
        s.owners = BTreeMap::from(["a", "b", "c", "d", "e", "f"].map(|u| {
            let unit = format!("{}.service", u);
            (format!("/system.slice/{}", unit), Owner::Service { unit, state: "active".into(), limit: Some(32 * MIB) })
        }));
        let f = review_oom(&s);
        let keys: Vec<&str> = f.iter().map(|x| x.key.as_str()).collect();
        assert_eq!(keys, ["oom-limit:f.service:x", "oom-limit:e.service:x", "oom-limit:d.service:x", "oom-limit:c.service:x", ""]);
        assert!(f[0].message.starts_with("OOM kill 2× since boot, last 2026-12-20 08:18 (41 min ago): "), "{}", f[0].message);
        assert!(!f[2].details.is_empty() && f[3].details.is_empty());
        assert_eq!(f[4].message, "2 more OOM kill(s) of other processes: sq linux memory show");

        // that many units in one week: a list nobody reads
        let units: Vec<String> = (0..30).map(|i| format!("job{}.service", i)).collect();
        s.oom_kills = Some(parse_oom_kills(&units.iter().map(|u| line(18, u)).collect::<String>()));
        s.owners = units
            .iter()
            .map(|u| (format!("/system.slice/{}", u), Owner::Service { unit: u.clone(), state: "active".into(), limit: None }))
            .collect();
        let f = review_oom(&s);
        assert_eq!((f.len(), f[OOM_NAMED].key.as_str()), (OOM_NAMED + 1, "oom-more"));
        assert_eq!(f[OOM_NAMED].message, "10 more OOM kill(s) in the last 7 days, of 10 other programs");
    }

    /// A job that is started again and again, and killed each time: one finding with one name, and quickly.
    #[test]
    fn test_kills_with_a_new_id_each_time() {
        let hash = |i: usize| format!("{0:032x}{0:032x}", (i as u128 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c835));
        let kill = |i: usize, cgroup: &str| OomKill {
            time: format!("2026-12-{:02}T{:02}:{:02}:00+0000", 14 + i / 1440, i / 60 % 24, i % 60),
            process: "node".into(),
            limit_hit: true,
            cgroup: cgroup.into(),
            limit_cgroup: cgroup.into(),
            limit: Some(256 * MIB),
            counted: 1,
            ..Default::default()
        };
        let mut s = state(4, vec![]);
        s.now = sys::parse_iso_epoch("2026-12-18T12:00:00+0000").unwrap();

        // `docker run --rm --memory 256m …` every minute
        let paths: Vec<String> = (0..6_000).map(|i| format!("/system.slice/docker-{}.scope", hash(i))).collect();
        s.oom_kills = Some(paths.iter().enumerate().map(|(i, p)| kill(i, p)).collect());
        s.owners = paths.iter().enumerate().map(|(i, p)| (p.clone(), Owner::Container { id: hash(i), now: None })).collect();
        let since = std::time::Instant::now();
        let f = review_oom(&s);
        assert!(since.elapsed().as_secs() < 5, "{:?}", since.elapsed());
        assert_eq!(f.iter().map(|x| x.key.as_str()).collect::<Vec<_>>(), ["oom-limit:removed-container:node"]);
        assert!(f[0].message.starts_with("OOM kill 6000× since boot, last 2026-12-18 03:59"), "{}", f[0].message);
        assert_eq!(texts(&f[0])[0], "in   6000 containers that were removed since: this is the last one");
        assert_eq!(
            texts(&f[0])[1],
            "fix  raise the limit, e.g. to 512M: docker run --memory 512m, or mem_limit: 512m in a compose file, wherever it is started"
        );

        // a pod that crashes in a loop: one pod, a new container each time
        let pod = "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod0a1b2c3d_12ab_34cd_56ef_0123456789ab.slice";
        let uid = "0a1b2c3d-12ab-34cd-56ef-0123456789ab";
        let paths: Vec<String> = (0..3).map(|i| format!("{}/cri-containerd-{}.scope", pod, hash(i))).collect();
        s.oom_kills = Some(paths.iter().enumerate().map(|(i, p)| kill(i, p)).collect());
        let of = |name: Option<&str>| Owner::Pod { uid: uid.into(), name: name.map(String::from) };
        s.owners = paths.iter().map(|p| (p.clone(), of(Some("shop/web-7d4b9c6f5-x2x7k")))).collect();
        let f = review_oom(&s);
        assert_eq!((f.len(), f[0].key.as_str()), (1, "oom-limit:pod-shop/web:node"));
        assert!(f[0].message.contains("because pod shop/web-7d4b9c6f5-x2x7k hit its memory limit (256.0M)"), "{}", f[0].message);
        assert_eq!(
            texts(&f[0])[0],
            "fix  raise the limit, e.g. to 512M: resources.limits.memory: 512Mi for that container, where the pod is defined"
        );
        s.owners = paths.iter().map(|p| (p.clone(), of(None))).collect();
        assert_eq!(review_oom(&s)[0].key, "oom-limit:pod:node");
        assert!(review_oom(&s)[0].message.contains(&format!("because pod {} hit", uid)));

        // where the pod is in the path: both drivers, a pod from a file, and the limit of the whole pod
        let is = |path: &str, uid: &str| assert_eq!(cgroup_kind(path), Some(CgroupKind::Pod(uid.into())), "{}", path);
        is(&paths[0], uid);
        is(pod, uid);
        is(&format!("/kubepods/besteffort/pod{}/{}", uid, hash(7)), uid);
        is(&format!("/kubepods.slice/kubepods-pod{}.slice/crio-{}.scope", uid.replace('-', "_"), hash(7)), uid);
        is(&format!("/kubepods/burstable/pod{}/{}", &hash(7)[..32], hash(7)), &hash(7)[..32]);
        assert!(!is_part(&paths[0]) && !is_part(pod) && is_part(&format!("{}/init.scope", paths[0])));
        assert_eq!(cgroup_kind("/kubepods.slice"), Some(CgroupKind::Other("kubepods.slice".into())));
        assert_eq!(
            parse_pods(&format!(
                "shop_web-0_{}
lost+found
",
                uid
            ))
            .get(uid)
            .map(String::as_str),
            Some("shop/web-0")
        );

        // names without what is new each time
        for (name, lasting) in [
            ("Podman container 6c81e8c2bb0e", "Podman container"),
            ("container 6c81e8c2bb0e in the own Docker of ann", "container in the own Docker of ann"),
            (&format!("cri-containerd-{}.scope", hash(5)), "cri-containerd.scope"),
            ("run-r6c81e8c2bb0e241e4960fb495fb0517b.scope", "run.scope"),
            ("run-u57.service", "run.service"),
            ("run-p4711-i815.service", "run.service"),
            ("run-parts.service", "run-parts.service"),
            ("run-rdb.service", "run-rdb.service"),
            ("app-0a1b2c3d-12ab-34cd-56ef-0123456789ab.service", "app.service"),
            ("backup@20261225.service", "backup@20261225.service"),
            ("nginx.service", "nginx.service"),
            ("LXC container web1", "LXC container web1"),
            ("cafébabe", "cafébabe"),
            ("deadbeefcafe", "deadbeefcafe"),
        ] {
            assert_eq!(without_ids(name), lasting, "{}", name);
        }
        for (pod, lasting) in [
            ("shop/web-7d4b9c6f5-x2x7k", "shop/web"),
            ("shop/report-28934520-x2x7k", "shop/report"),
            ("kube-system/fluentd-x2x7k", "kube-system/fluentd"),
            ("shop/web-0", "shop/web-0"),
            ("shop/my-nginx", "shop/my-nginx"),
            ("web", "web"),
        ] {
            assert_eq!(workload(pod), lasting, "{}", pod);
        }
        let named = |c: docker::Container| Owner::Container { id: "x".into(), now: Some(Box::new(c)) }.key();
        assert_eq!(named(container("web", "running", None)), "web");
        assert_eq!(named(docker::Container { service: "api".into(), ..container("api.1.q2w3e4", "running", None) }), "api");
        assert_eq!(named(docker::Container { one_off: true, ..container("shop-web-run-3f1c9b", "exited", None) }), "shop-web");
        assert_eq!(
            named(docker::Container { pod: true, ..container(&format!("k8s_app_web-0_shop_{}_3", uid), "running", None) }),
            "k8s_app_web-0_shop"
        );
    }

    /// The end of a run, as journalctl prints it (systemd 257 and 249, a session that logs out in between).
    const CLEAN_END: &str = "\
2026-12-22T03:14:55+0000 vps systemd[1]: Started sysstat-collect.service - system activity accounting tool.
2026-12-22T03:15:58+0000 vps systemd-logind[612]: The system will reboot now!
2026-12-22T03:15:58+0000 vps systemd-logind[612]: System is rebooting.
2026-12-22T03:15:58+0000 vps systemd[1]: Stopped target multi-user.target - Multi-User System.
2026-12-22T03:15:59+0000 vps systemd[1]: Reached target shutdown.target - System Shutdown.
2026-12-22T03:15:59+0000 vps systemd-shutdown[1]: Syncing filesystems and block devices.
";
    const CRASH_END: &str = "\
2026-12-22T03:00:01+0000 vps systemd[1]: Starting sysstat-collect.service - system activity accounting tool...
2026-12-22T03:00:01+0000 vps systemd[1]: Finished sysstat-collect.service - system activity accounting tool.
2026-12-22T03:10:00+0000 vps systemd[1]: Started session-42.scope - Session 42 of User admin.
2026-12-22T03:11:10+0000 vps systemd[1]: session-42.scope: Deactivated successfully.
";
    const LAST_LINE: &str = "2026-12-22T03:12:40+0000 vps CRON[4711]: pam_unix(cron:session): session closed for user root\n";

    #[test]
    fn test_how_a_run_ended() {
        assert_eq!(ended_clean(CLEAN_END, "2026-12-22T03:15:59+0000 vps systemd-journald[301]: Journal stopped\n"), Some(true));
        assert_eq!(ended_clean(CRASH_END, LAST_LINE), Some(false));
        // the last line alone tells it (PID 1 logs little); in the middle of a log it is a restart of journald
        assert_eq!(ended_clean(CRASH_END, "2026-12-22T03:15:59+0000 vps systemd-journal[689]: Journal stopped\n"), Some(true));
        // the manager of a user session reaches a shutdown target at every logout
        let logout = "2026-12-22T03:11:10+0000 vps systemd[1116]: Reached target shutdown.target - Shutdown.\n";
        assert_eq!(ended_clean(&format!("{}{}", CRASH_END, logout), LAST_LINE), Some(false));
        // rescue mode and back
        let rescue = "2026-12-22T03:11:20+0000 vps systemd[1]: Stopped target multi-user.target - Multi-User System.\n";
        let back = "2026-12-22T03:11:50+0000 vps systemd[1]: Reached target multi-user.target - Multi-User System.\n";
        assert_eq!(ended_clean(&format!("{}{}", CRASH_END, rescue), LAST_LINE), Some(true));
        assert_eq!(ended_clean(&format!("{}{}{}", CRASH_END, rescue, back), LAST_LINE), Some(false));
        // nothing of PID 1, or only its warnings (MaxLevelStore=warning): a shutdown would leave no line either
        assert_eq!(ended_clean("", LAST_LINE), None);
        let warnings = "2026-12-22T03:11:20+0000 vps systemd[1]: app.service: Failed with result 'exit-code'.\n";
        assert_eq!(ended_clean(warnings, LAST_LINE), None);

        for line in [
            "2026-12-22T03:15:58+0000 vps systemd[1]: Reached target Shutdown.",
            "2026-12-22T03:15:58+0000 vps systemd[1]: Shutting down.",
            "2026-12-22T03:15:58+0000 vps systemd[1]: Reached target poweroff.target - System Power Off.",
            "2026-12-22T03:15:58+0000 vps systemd-logind[612]: System is powering down.",
        ] {
            assert!(is_shutdown_line(line), "{}", line);
        }
        for line in [
            "2026-12-22T03:15:58+0000 vps systemd[1]: Reached target sshd-keygen.target.",
            "2026-12-22T03:15:58+0000 vps systemd-logind[612]: Session 42 logged out. Waiting for processes to exit.",
            "2026-12-22T03:15:58+0000 vps sshd[99]: Reached target Shutdown.",
            "nonsense",
        ] {
            assert!(!is_shutdown_line(line), "{}", line);
        }

        let end = sys::parse_iso_epoch("2026-12-22T03:12:40+0000").unwrap();
        let panic = "2026-12-22T03:12:30+0000 vps kernel: BUG: unable to handle page fault for address: ffffb3c1c0a00000\n";
        assert_eq!(last_words(panic, end).as_deref(), Some("BUG: unable to handle page fault for address: ffffb3c1c0a00000"));
        assert_eq!(last_words("2026-12-20T03:12:30+0000 vps kernel: EXT4-fs error (device sda1): x\n", end), None, "days before");
        assert_eq!(last_words("", end), None);
    }

    /// What util-linux 2.36 to 2.39 print (Debian 11 and 12, Ubuntu 22.04 and 24.04), the newest entry first.
    #[test]
    fn test_parse_last_x() {
        let this = "reboot   system boot  6.1.0-28-amd64   2026-12-22T03:16:20+00:00   still running\n";
        let before = "reboot   system boot  6.1.0-28-amd64   2026-12-20T09:58:40+00:00   still running\n";
        let down = "shutdown system down  6.1.0-28-amd64   2026-12-22T03:15:59+00:00 - 2026-12-22T03:16:20+00:00  (00:00)\n";
        let end = "\nwtmp begins 2026-12-18T10:00:12+00:00\n";
        let booted = sys::parse_iso_epoch("2026-12-22T03:16:12+00:00").unwrap();
        assert_eq!(parse_last_x(&format!("{}{}{}", this, before, end), booted), Some(false));
        assert_eq!(parse_last_x(&format!("{}{}{}{}", this, down, before, end), booted), Some(true));
        // the first start of a cloud image, an empty file, no `last`
        assert_eq!(parse_last_x(&format!("{}{}", this, end), booted), None);
        assert_eq!(parse_last_x(end, booted), None);
        assert_eq!(parse_last_x("", booted), None);
        // Debian 13 writes no wtmp any more: the file of the release before it says nothing about this start
        assert_eq!(parse_last_x(&format!("{}{}{}", this, before, end), booted + 40 * DAY), None);
    }

    /// A server that ran out of memory, went down and came back five hours ago.
    fn after_a_crash() -> MemState {
        let at = |t: &str| sys::parse_iso_epoch(t).unwrap();
        let mut s = state(4, vec![]);
        s.booted = Some(at("2026-12-22T03:16:12+0000"));
        s.now = at("2026-12-22T08:16:12+0000");
        s.oom_since_boot = Some(0);
        s.oom_kills = Some(vec![]);
        let log = OOM_LOG.lines().take(4).collect::<Vec<_>>().join("\n").replace("2026-12-01T03:12:00", "2026-12-22T03:11:58");
        s.prev = Some(PrevRun { ended: Some(at("2026-12-22T03:12:40+0000")), oom_kills: parse_oom_kills(&log), ..Default::default() });
        s
    }

    /// F19: the counters start at zero after a crash, so "no OOM kills since boot" was a check mark right after it.
    #[test]
    fn test_kills_before_the_last_start_count() {
        let mut s = after_a_crash();
        let f = review(&s);
        assert!(!f.iter().any(|x| x.message.contains("no OOM kills")), "{:#?}", f);
        let kill = f.iter().find(|x| x.key == "oom-server:host:java").unwrap();
        assert_eq!(kill.level, sys::Level::Warn);
        assert!(
            kill.message.starts_with(
                "OOM kill 2026-12-22 03:11 (5 hours ago, before the last start): the server ran out of memory and the kernel killed java"
            ),
            "{}",
            kill.message
        );
        // one more since: the same problem, one finding, and the number is not "since boot"
        let again = OOM_LOG.lines().take(4).collect::<Vec<_>>().join("\n").replace("2026-12-01T03:12:00", "2026-12-22T07:16:12");
        s.oom_kills = Some(parse_oom_kills(&again));
        s.oom_since_boot = Some(1);
        let f = review_oom(&s);
        assert_eq!(f.len(), 1, "{:#?}", f);
        assert!(f[0].message.starts_with("OOM kill 2×, last 2026-12-22 07:16 (60 min ago): "), "{}", f[0].message);
        assert!(render_show(&s).lines().any(|l| l.contains("1 since boot · 1 before the last start · last 2026-12-22 07:16 (60 min ago)")));

        // nothing in either run: the line says how far back "since boot" goes, and what it covers
        s.oom_kills = Some(vec![]);
        s.oom_since_boot = Some(0);
        s.prev.as_mut().unwrap().oom_kills.clear();
        assert_eq!(review_oom(&s)[0].message, "no OOM kills since boot (5 hours ago), and none in the run before it");
        s.prev = None;
        assert_eq!(review_oom(&s)[0].message, "no OOM kills since boot (5 hours ago)");
    }

    #[test]
    fn test_unclean_shutdown() {
        let mut s = after_a_crash();
        let down = sys::local_time(s.prev.as_ref().unwrap().ended.unwrap());
        let f = shutdown_finding(&s).unwrap();
        assert_eq!(f.message, format!("the server went down without a clean shutdown on {}: its log just stops there", down));
        assert_eq!((f.level, f.key.as_str()), (sys::Level::Warn, format!("unclean-shutdown:{}", down.replace(' ', "T")).as_str()));
        let d = texts(&f);
        assert!(d[0].contains("sudo journalctl -b -1 -e"), "{:#?}", d);
        assert_eq!(d[1], "memory had run out shortly before: the kernel killed java at 2026-12-22 03:11");
        assert_eq!(d.len(), 2, "{:#?}", d);
        assert!(render_show(&s).contains(&format!("the server went down without a clean shutdown on {}", down)));

        // a container that hit its own limit does not take the server down
        s.prev.as_mut().unwrap().oom_kills[0].limit_hit = true;
        assert!(texts(&shutdown_finding(&s).unwrap())[1].starts_with("the log names no cause: a kernel crash, a power cut, a hard reset"));
        // what the kernel said last, and the report it saved
        s.prev.as_mut().unwrap().last_words = Some(format!("BUG: {}", "x".repeat(400)));
        s.crash_report = true;
        let d = texts(&shutdown_finding(&s).unwrap());
        assert!(d[1].starts_with("the kernel's last error: BUG: xxx") && d[1].chars().count() < 200, "{:#?}", d);
        assert!(d[2].contains("sudo ls /var/lib/systemd/pstore") && d.len() == 3, "{:#?}", d);

        // a warning for a week, a note for a month, then it is history
        let level =
            |s: &MemState, days: i64| shutdown_finding(&MemState { now: s.booted.unwrap() + days * DAY, ..s.clone() }).map(|f| f.level);
        assert_eq!([level(&s, 6), level(&s, 8), level(&s, 31)], [Some(sys::Level::Warn), Some(sys::Level::Info), None]);

        // only wtmp knows about the run before
        s.prev = Some(PrevRun::default());
        let f = shutdown_finding(&s).unwrap();
        assert!(
            f.message.contains("without a clean shutdown before that") && f.key.len() == "unclean-shutdown:2026-12-22".len(),
            "{:?}",
            f
        );
        s.prev = Some(PrevRun { clean: true, ..Default::default() });
        let f = shutdown_finding(&s).unwrap();
        assert!(f.level == sys::Level::Ok && f.message.ends_with("(5 hours ago), after a clean shutdown"), "{:?}", f);

        // the first start of a cloud image: no run before it, nothing to say
        s.prev = None;
        assert_eq!(shutdown_finding(&s), None);
        // the log can't be read: not checked, and never ok
        s.prev_unreadable = true;
        assert!(shutdown_finding(&s).unwrap().unchecked);
    }

    /// What `systemctl is-active` and a kubelet's files look like on the different kinds of node.
    #[test]
    fn test_kubernetes_nodes() {
        let states = |active: &str| KUBE_UNITS.iter().map(|u| if u.0 == active { "active\n" } else { "inactive\n" }).collect::<String>();
        assert_eq!(kube_unit(&states("k3s-agent")), Some(("k3s", true)));
        assert_eq!(kube_unit(&states("kubelet")), Some(("kubelet", false)));
        assert_eq!(
            kube_unit(&states("kubelet").replace("\nactive", "\nactivating")),
            Some(("kubelet", false)),
            "it restarts over and over"
        );
        assert_eq!(kube_unit(&states("nginx")), None);
        assert_eq!(kube_unit(""), None, "no systemd");

        assert_eq!(parse_fail_swap_on("read\n"), Some(false), "kubeadm writes no line for it: the default is to refuse");
        assert_eq!(parse_fail_swap_on("failSwapOn: false\nread\n"), Some(true));
        assert_eq!(parse_fail_swap_on("  \"failSwapOn\": false,\nread\n"), Some(true));
        assert_eq!(parse_fail_swap_on("/usr/bin/kubelet --config=/var/lib/kubelet/config.yaml --fail-swap-on=false\nread\n"), Some(true));
        assert_eq!(parse_fail_swap_on("# failSwapOn: false\nfailSwapOn: true\nread\n"), Some(false));
        assert_eq!(parse_fail_swap_on(""), None, "not readable");

        // no swap is right there: no warning, no fix, and update suggests none
        let refuses = Some(Kube { name: "kubelet", swap_ok: Some(false) });
        let mut s = state(4, vec![]);
        s.kube = refuses;
        s.swapfile = Swapfile::Ready(GIB);
        let f = swap_findings(&s);
        assert_eq!((f.len(), f[0].level), (1, sys::Level::Info), "{:#?}", f);
        assert_eq!(f[0].message, "no swap, as usual on a Kubernetes node (kubelet): its kubelet does not start with swap on");
        assert_eq!((swap_default(&s).as_str(), s.swap_unwanted()), ("-", true));
        s.kube = Some(Kube { name: "k3s", swap_ok: Some(true) });
        assert_eq!((swap_default(&s).as_str(), s.swap_unwanted()), ("-", false));
        assert_eq!(swap_findings(&s)[0].message, "no swap, as usual on a Kubernetes node (k3s): pods are held to their memory limits");

        // swap is on and the kubelet refuses: the next restart takes the node down. Swap that is off after a reboot is
        // no problem there
        let mut s = state(4, vec![swapfile(0)]);
        s.fstab = Some(String::new());
        s.kube = refuses;
        let f = swap_findings(&s);
        assert!(f.iter().any(|x| x.key == "kubelet-swap" && x.level == sys::Level::Warn), "{:#?}", f);
        assert!(!f.iter().any(|x| x.key == "swap-not-in-fstab"), "{:#?}", f);
        s.kube = Some(Kube { name: "RKE2", swap_ok: None });
        assert!(swap_findings(&s).iter().any(|x| x.unchecked && x.message.contains("could not be read")));
        s.kube = Some(Kube { name: "k3s", swap_ok: Some(true) });
        let f = swap_findings(&s);
        assert!(f.iter().any(|x| x.key == "swap-not-in-fstab") && !f.iter().any(|x| x.key == "kubelet-swap"), "{:#?}", f);
    }

    fn swapfile(used: u64) -> Swap {
        Swap { path: "/swapfile".into(), kind: "file".into(), size: 2 * GIB, used }
    }

    /// Pages nobody has touched for weeks fill the swap of a healthy server: that was "short of memory".
    #[test]
    fn test_old_pages_in_swap_are_no_shortage() {
        let swap = |s: &MemState| swap_use_finding(s);
        let mut s = state(4, vec![swapfile(GIB + GIB / 2)]);
        s.pressure = Some(0.0);
        s.swap_rate = Some((0, 0));
        let f = swap(&s);
        assert_eq!((f.level, f.message.as_str()), (sys::Level::Ok, "swap: /swapfile 2.0G (75% used by old pages, nothing waits for them)"));
        // full of them: still no shortage, but there is no slack left
        s.swaps[0].used = 2 * GIB - 4096;
        let f = swap(&s);
        assert_eq!(f.level, sys::Level::Info);
        assert_eq!(
            f.message,
            "swap: /swapfile 2.0G (99% used): old pages nothing waits for, but the next spike has only the 2.0G of available RAM"
        );
        // a program that wakes up reads its pages back once: nothing waits, nothing is short
        s.swap_rate = Some((40 * MIB, 0));
        assert_eq!(swap(&s).level, sys::Level::Info);

        // the real thing: pages come back all the time and programs wait for them
        s.top = vec![("java".into(), 3 * GIB), ("postgres".into(), 300 * MIB)];
        s.pressure = Some(4.2);
        s.swap_rate = Some((5 * MIB, 2 * MIB));
        let f = swap(&s);
        assert_eq!((f.level, f.key.as_str()), (sys::Level::Warn, "swapping"));
        assert_eq!(f.message, "the server is short of memory: programs read 5.0M/s back from swap (2.0G of 2.0G in use)");
        assert_eq!(texts(&f), ["largest: java 3.0G, postgres 300.0M"]);
        // under high pressure that finding carries the rate: one problem, one finding
        s.pressure = Some(35.0);
        let f = review(&s);
        assert!(!f.iter().any(|x| x.key == "swapping"));
        let p = f.iter().find(|x| x.key == "memory-pressure").unwrap();
        assert_eq!(texts(p), ["swap in use now: 5.0M/s read back, 2.0M/s written", "largest: java 3.0G, postgres 300.0M"]);

        // a kernel that does not measure pressure: the rate counts when little memory is available
        s.pressure = None;
        assert_eq!(swap(&s).level, sys::Level::Info);
        s.available = GIB / 2;
        assert_eq!(swap(&s).key, "swapping");
        // nothing could be measured: no claim about who waits
        s.swap_rate = None;
        s.swaps[0].used = GIB + GIB / 2;
        assert_eq!(swap(&s).message, "swap: /swapfile 2.0G (75% used)");
    }

    #[test]
    fn test_zram() {
        let zram = Swap { path: "/dev/zram0".into(), kind: "partition".into(), size: 2 * GIB, used: 2 * GIB - 4096 };
        let mut s = state(4, vec![zram]);
        s.pressure = Some(1.5);
        s.swap_rate = Some((80 * MIB, 80 * MIB));
        let f = review(&s);
        // full and busy is what zram is for: only the pressure counts, and it is low
        assert!(f.iter().any(|x| x.message == "swap: /dev/zram0 (compressed, in RAM) 2.0G (99% used)"), "{:#?}", f);
        assert!(!f.iter().any(|x| x.level >= sys::Level::Warn), "{:#?}", f);
        // a low swappiness is right for a disk, not for RAM
        assert!(f.iter().any(|x| x.message == "vm.swappiness = 60"), "{:#?}", f);
        assert_eq!(swappiness_default(&s), 60);
        s.swappiness = Some(180);
        assert_eq!(swappiness_default(&s), 180, "what is set stays");
        s.swappiness = Some(10);
        s.swappiness_dropin = Some(10);
        assert_eq!(swappiness_default(&s), 60);
        assert!(review(&s).iter().any(|x| x.message.starts_with("vm.swappiness = 10: swap in compressed RAM (zram) is fast")));
        assert!(render_show(&s).contains("compressed, in RAM"));

        // swap on a disk: low, or what sq wrote before
        let mut disk = state(4, vec![swapfile(0)]);
        disk.swappiness = Some(60);
        assert_eq!(swappiness_default(&disk), 10);
        disk.swappiness_dropin = Some(30);
        assert_eq!((swappiness_default(&disk), swap_default(&disk).as_str()), (30, "2G"));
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
        let p = f.iter().find(|x| x.key == "memory-pressure").unwrap();
        assert_eq!(
            (p.level, p.message.as_str()),
            (sys::Level::Warn, "memory pressure: programs waited for memory 12.5% of the last 5 minutes")
        );

        let mut full = state(4, vec![Swap { used: 2 * GIB - 1, ..swap }]);
        full.available = GIB / 20;
        full.oom_since_boot = Some(0);
        full.top = vec![("java".into(), 3 * GIB)];
        let f = review(&full);
        let m = f.iter().find(|x| x.key == "memory-full").unwrap();
        assert!(m.level == sys::Level::Warn && m.message.starts_with("memory nearly full: 51.2M of 4.0G available (1%)"), "{:?}", m);
        assert_eq!(texts(m), ["largest: java 3.0G"]);
        assert!(f.iter().any(|x| x.level == sys::Level::Ok && x.message == "no OOM kills since boot"));
        // a tenth of a large server is still a lot of memory
        let mut large = state(128, vec![]);
        large.available = 10 * GIB;
        assert!(!review(&large).iter().any(|x| x.key == "memory-full"));
        // nothing could be read: not ok, not checked
        assert!(review(&MemState::default())[0].unchecked);
    }

    #[test]
    fn test_swapfile_plan_and_fstab() {
        // A7: readable by root only from its first moment, whichever way it is made (the umask counts in that shell only)
        let plan = swapfile_plan(2 * GIB, "ext4", Swapfile::Missing).unwrap();
        assert!(plan[0].ends_with("sh -c 'umask 077 && fallocate -l 2147483648 /swapfile'"), "{}", plan[0]);
        assert!(plan[1].ends_with("chmod 600 /swapfile") && plan[2].ends_with("mkswap /swapfile") && plan[3].ends_with("swapon /swapfile"));
        let xfs = swapfile_plan(GIB, "xfs", Swapfile::Missing).unwrap();
        assert!(xfs[0].ends_with("sh -c 'umask 077 && dd if=/dev/zero of=/swapfile bs=1M count=1024 status=none'"), "{}", xfs[0]);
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
        assert_eq!((boot.level, boot.key.as_str(), boot.fix.as_deref()), (sys::Level::Warn, "swap-not-in-fstab", Some(FIX)));
        // one that others can read (made by hand without the chmod)
        s.swap_readable = vec!["/swapfile".into()];
        let open = review(&s).into_iter().find(|x| x.key == "swap-readable:/swapfile").unwrap();
        assert!(open.level == sys::Level::Warn && open.fix.as_deref().unwrap().ends_with("chmod 600 /swapfile"), "{:?}", open);
        s.swap_readable = vec!["/srv/my swap".into()];
        let open = review(&s).into_iter().find(|x| x.key.starts_with("swap-readable:")).unwrap();
        assert!(
            open.key == "swap-readable:/srv/my-swap" && open.fix.as_deref().unwrap().ends_with("chmod 600 '/srv/my swap'"),
            "{:?}",
            open
        );
        s.swap_readable.clear();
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
        assert_eq!((over.level, over.key.as_str()), (sys::Level::Warn, "swappiness-overridden"));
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

/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! `sq linux disk` — filesystem & inode usage, the usual space users on a server, the health of the disks (the kernel
//! log, filesystems it stopped writing to, RAID, SMART), how fast they fill up, and a guided cleanup.

use super::root_shell::Answer;
use super::sys::{self, Finding, PromptSpec, ValueKind};
use super::unused::{self, Unused};
use super::{docker, history, journal, memory, updates};
use crate::{color, util};
use serde_json::Value;
use std::collections::BTreeMap;

const CMD: &str = "sq linux disk";
const FIX: &str = "sq linux disk clean";
const YES_NO: &[&str] = &["yes", "no"];
const COREDUMP_DIR: &str = "/var/lib/systemd/coredump";
const MIB: u64 = 1024 * 1024;
const DAY: i64 = 86_400;
const SKIP_TYPES: &[&str] =
    &["tmpfs", "devtmpfs", "efivarfs", "ramfs", "autofs", "proc", "sysfs", "cgroup", "cgroup2", "nsfs", "fuse.lxcfs"];
/// Images nobody can write to (a mounted ISO file, a snap): always "100% full", and never a problem.
const IMAGE_TYPES: &[&str] =
    &["squashfs", "iso9660", "erofs", "cramfs", "romfs", "fuse.snapfuse", "fuse.squashfuse", "fuse.squashfuse_ll", "fuse.fuseiso"];
/// `rw` for the mount and `ro` for the filesystem is the kernel's reaction to an error, but not here: `zfs set readonly=on`,
/// and drivers that can only read what another system wrote (NTFS under its old name, HFS+ with a journal).
const READ_ONLY_BY_DESIGN: &[&str] = &["zfs", "ntfs", "hfsplus"];
/// Rotated logs in /var/log, as a `find` expression (`(` `)` are escaped for the shell by `rotated_logs_find`):
/// compressed (`.gz .xz .zst .bz2`), numbered (`.1` … `.99`), dated (`-20261213`) and `.old` files. `-xdev` stays on
/// the filesystem of /var/log: a log archive or another disk mounted below it is never touched. `-mmin`: some programs give
/// the file they write to such a name (`access.log.2026.12.25`, `log.192.0.2.15`), and what they write next would be lost
/// with it; `.0` is always the current one of Java's loggers. Left out as well: the audit trail (auditd rotates and counts
/// its own files), the journal (binary, `sq linux journal clean`), and who logged in and who used sudo, which is what a
/// break-in found weeks later is looked up in.
const ROTATED_LOGS_FIND: &str = "find /var/log -xdev -type f -mmin +1440 ! -path '/var/log/audit/*' ! -path '/var/log/journal/*' \
     ! -path '/var/log/sudo-io/*' ! -path '/var/log/account/*' ! -name 'auth.log*' ! -name 'secure*' ! -name 'sudo*' \
     ! -name 'wtmp*' ! -name 'btmp*' ! -name 'lastlog*' ! -name 'faillog*' \
     ( -name '*.gz' -o -name '*.xz' -o -name '*.zst' -o -name '*.bz2' -o -name '*.[1-9]' -o -name '*.[0-9][0-9]' \
     -o -name '*-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]' -o -name '*.old' )";
/// `df` gets this long: one mount that hangs (a network share whose server is gone) must not hang sq.
const DF_TIMEOUT_SECS: u32 = 15;
/// Directories of Docker's data directory that hold its own mounts, one per container or image layer.
const DOCKER_INTERNAL: &[&str] = &["overlay2", "containers", "devicemapper", "zfs", "btrfs", "aufs", "fuse-overlayfs", "netns", "rootfs"];
/// What a full filesystem here can be freed of by `sq linux disk clean` (apt, logs, the journal, Docker, old kernels).
const CLEANABLE: &[&str] = &["/", "/var", "/usr", "/boot"];
/// Errors in the kernel log count for this many days.
const LOG_DAYS: i64 = 7;
/// Lines of the kernel log that `disk_event` may know (an extended regular expression).
const LOG_GREP: &str = "error, dev |Buffer I/O error|^nvme |^ata[0-9.]+: |^EXT4-fs|^XFS \\(|^BTRFS|^FAT-fs|^Aborting journal";
/// Deleted files that a program keeps open are worth a line from this size, or from 5% of their filesystem.
const DELETED_LARGE: u64 = 500 * MIB;
/// How full every filesystem was, one line a day: `record_usage` writes it, `forecast` reads it.
const USAGE_LOG: &str = "/var/lib/sq/disk-usage.log";
const USAGE_KEEP_DAYS: i64 = 90;
/// A filesystem that is full sooner than this, at the pace of the last weeks, is a warning.
const FULL_SOON_DAYS: u64 = 30;

fn rotated_logs_find() -> String {
    ROTATED_LOGS_FIND.replace('(', "\\(").replace(')', "\\)")
}

fn read(path: &str) -> String {
    std::fs::read(path).map(|b| String::from_utf8_lossy(&b).to_string()).unwrap_or_default()
}

/// Run a shell script as root when that needs no password; `None` when it can't run or fails.
fn root_script(script: &str) -> Option<String> {
    sys::exec_root_noninteractive(script)
}

// ---------------------------------------------------------------------------------------------------------------------
// Filesystems and their use
// ---------------------------------------------------------------------------------------------------------------------

/// A mount Docker made for a container or an image layer (never a disk of its own). A disk mounted on one of those
/// directories itself, or anywhere else below /var/lib/docker (`volumes`), is a real filesystem.
fn docker_internal(mount: &str) -> bool {
    mount.strip_prefix("/var/lib/docker/").is_some_and(|rest| DOCKER_INTERNAL.iter().any(|d| rest.starts_with(&format!("{}/", d))))
}

fn cleanable(mount: &str) -> bool {
    CLEANABLE.iter().any(|c| mount == *c || (*c != "/" && mount.starts_with(&format!("{}/", c))))
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filesystem {
    pub source: String,
    pub fstype: String,
    pub size: u64,
    pub used: u64,
    pub avail: u64,
    pub mount: String,
    pub inode_pct: Option<u32>,
    /// What a look at the mount point says when the disk behind it is gone or the filesystem was shut down.
    pub broken: Option<&'static str>,
}

impl Filesystem {
    pub fn used_pct(&self) -> u32 {
        let total = self.used + self.avail;
        if total == 0 { 0 } else { ((self.used as f64 / total as f64) * 100.0).ceil() as u32 }
    }
}

/// Parse `df -PTk` and `df -Pi` into real filesystems (pseudo filesystems, read-only images, container overlays and
/// bind mounts of the same device are dropped; the shortest mount path is kept).
pub fn parse_df(df_tk: &str, df_i: &str) -> Vec<Filesystem> {
    let mut inodes: BTreeMap<String, u32> = BTreeMap::new();
    for line in df_i.lines().skip(1) {
        let c: Vec<&str> = line.split_whitespace().collect();
        if c.len() >= 6
            && let Ok(pct) = c[4].trim_end_matches('%').parse::<u32>()
        {
            inodes.insert(c[5..].join(" "), pct);
        }
    }

    let mut by_source: BTreeMap<String, Filesystem> = BTreeMap::new();
    for line in df_tk.lines().skip(1) {
        let c: Vec<&str> = line.split_whitespace().collect();
        if c.len() < 7 {
            continue;
        }
        let (source, fstype, mount) = (c[0].to_string(), c[1].to_string(), c[6..].join(" "));
        if SKIP_TYPES.contains(&fstype.as_str())
            || IMAGE_TYPES.contains(&fstype.as_str())
            || (fstype == "overlay" && mount != "/")
            || mount.starts_with("/snap/")
            || docker_internal(&mount)
        {
            continue;
        }
        let kib = |s: &str| s.parse::<u64>().unwrap_or(0) * 1024;
        let fs = Filesystem {
            source: source.clone(),
            fstype,
            size: kib(c[2]),
            used: kib(c[3]),
            avail: kib(c[4]),
            inode_pct: inodes.get(&mount).copied(),
            mount,
            broken: None,
        };
        match by_source.get(&source) {
            Some(existing) if existing.mount.len() <= fs.mount.len() => {}
            _ => {
                by_source.insert(source, fs);
            }
        }
    }
    let mut list: Vec<Filesystem> = by_source.into_values().collect();
    list.sort_by(|a, b| a.mount.cmp(&b.mount));
    list
}

/// `df` over the local filesystems (`-l`: a network share is the other server's disk, and the one mount that can
/// hang for good). As root when that works: root reaches mount points below a directory the login user can't enter,
/// which `df` otherwise leaves out. `None`: no answer in time.
fn df(flags: &str) -> Option<String> {
    let cmd = format!("timeout {} df {}", DF_TIMEOUT_SECS, flags);
    let listed = |out: &String| out.lines().count() > 1;
    if let Some(out) = sys::exec_root_noninteractive(&cmd).filter(listed) {
        return Some(out);
    }
    // df exits 1 when one mount point can't be read: the others are still listed
    Some(util::exec(&format!("{} 2>/dev/null", cmd), false, false).1).filter(listed)
}

/// Whether a mount point is a filesystem worth listing, and what is wrong with it (`Err`). A bind-mounted file
/// (/etc/hosts inside a container) is not one; a mount point that can't be looked at (no permission) is kept: a disk is
/// far more likely there than a file.
fn look_at(mount: &str) -> Result<bool, &'static str> {
    match std::fs::metadata(mount) {
        Ok(m) => Ok(m.is_dir()),
        Err(e) => match e.raw_os_error() {
            // the disk is gone, or the kernel shut the filesystem down (XFS does after a failed write)
            Some(5) => Err("Input/output error"),
            Some(117) => Err("Structure needs cleaning"),
            _ => Ok(e.kind() != std::io::ErrorKind::NotFound),
        },
    }
}

/// The local filesystems; `None` when `df` gave no answer.
pub fn read_filesystems() -> Option<Vec<Filesystem>> {
    let tk = df("-PTkl")?;
    let i = df("-Pil").unwrap_or_default();
    let look = |mut fs: Filesystem| match look_at(&fs.mount) {
        Ok(listed) => listed.then_some(fs),
        Err(error) => {
            fs.broken = Some(error);
            Some(fs)
        }
    };
    Some(parse_df(&tk, &i).into_iter().filter_map(look).collect())
}

// ---------------------------------------------------------------------------------------------------------------------
// Mounts: which filesystem programs can't write to any more
// ---------------------------------------------------------------------------------------------------------------------

/// One line of `/proc/<pid>/mountinfo`: where a filesystem is mounted, and how.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Mount {
    /// Device number, `8:1`; `0:52` for one without a device of its own (overlay, btrfs, tmpfs).
    dev: String,
    point: String,
    fstype: String,
    source: String,
    /// The options of this mount: `ro` is here when someone mounted it read-only.
    own: Vec<String>,
    /// The options of the filesystem behind it: the kernel puts its own `ro` here when it stops writing.
    shared: Vec<String>,
    /// The kernel's name of the device (`sda1`, `dm-0`); empty without one.
    kname: String,
}

impl Mount {
    fn has_shared(&self, option: &str) -> bool {
        self.shared.iter().any(|o| o == option)
    }
}

/// A path as the mount tables and /etc/fstab write it: a space is `\040`.
fn unescape(path: &str) -> String {
    [("\\040", " "), ("\\011", "\t"), ("\\012", "\n"), ("\\134", "\\")].iter().fold(path.to_string(), |p, (code, c)| p.replace(code, c))
}

fn parse_mountinfo(text: &str) -> Vec<Mount> {
    let options = |o: &str| o.split(',').map(String::from).collect::<Vec<_>>();
    text.lines()
        .filter_map(|line| {
            // 29 1 259:1 / /data rw,relatime shared:1 - ext4 /dev/nvme0n1p1 rw,errors=remount-ro
            let (mount, filesystem) = line.split_once(" - ")?;
            let (m, f): (Vec<&str>, Vec<&str>) = (mount.split(' ').collect(), filesystem.split(' ').collect());
            Some(Mount {
                dev: m.get(2)?.to_string(),
                point: unescape(m.get(4)?),
                own: options(m.get(5)?),
                fstype: f.first()?.to_string(),
                source: unescape(f.get(1)?),
                shared: options(f.get(2).copied().unwrap_or("")),
                kname: String::new(),
            })
        })
        .collect()
}

/// The options /etc/fstab gives for a mount point; `None` without an entry, or for one that is only mounted by hand.
fn fstab_options(fstab: &str, point: &str) -> Option<Vec<String>> {
    let mut entries = fstab.lines().map(|l| l.split_whitespace().collect::<Vec<_>>());
    let same = |path: &str| unescape(path).trim_end_matches('/') == point.trim_end_matches('/');
    let options = entries.rfind(|c| c.len() >= 4 && !c[0].starts_with('#') && same(c[1]))?[3];
    let options: Vec<String> = options.split(',').map(String::from).collect();
    (!options.iter().any(|o| o == "noauto")).then_some(options)
}

/// Whether programs can write to a filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Access {
    Writable,
    /// Read-only because someone wants it so.
    ReadOnly,
    /// The kernel stopped writing after an error.
    Stopped,
    /// Mounted read-only, while /etc/fstab says otherwise.
    NotAsConfigured,
}

/// `stopped`: the kernel log says that it stopped writing, and nothing mounted the filesystem again since. ext4 needs
/// that: from Linux 6.12 on, a filesystem it has stopped is still listed as `rw`.
fn access(m: &Mount, fstab: &str, stopped: bool) -> Access {
    let own_ro = m.own.iter().any(|o| o == "ro");
    let kernel_ro = m.has_shared("ro") && !own_ro && !READ_ONLY_BY_DESIGN.contains(&m.fstype.as_str());
    if stopped || kernel_ro || m.has_shared("emergency_ro") || m.has_shared("shutdown") {
        return Access::Stopped;
    }
    if !own_ro {
        return if m.has_shared("ro") { Access::ReadOnly } else { Access::Writable };
    }
    match fstab_options(fstab, &m.point) {
        Some(options) if m.has_shared("ro") && !options.iter().any(|o| o == "ro") => Access::NotAsConfigured,
        _ => Access::ReadOnly,
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Block devices
// ---------------------------------------------------------------------------------------------------------------------

/// A device of `/sys/class/block`: a disk, a partition, or one made of others (LVM, RAID, LUKS).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Block {
    name: String,
    /// Where it hangs: `../../devices/pci0000:00/0000:00:1f.2/ata1/host0/target0:0:0/0:0:0:0/block/sda/sda1`.
    path: String,
    bytes: u64,
    /// The devices it is made of.
    made_of: Vec<String>,
    /// `vg0-data`, the name below /dev/mapper.
    mapper: String,
    model: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Blocks(Vec<Block>);

/// `nvme0n1p2` → `nvme0n1`, `sda1` → `sda`: for a disk that is gone, whose place in /sys nobody can look up any more.
fn strip_partition(name: &str) -> &str {
    let base = name.trim_end_matches(|c: char| c.is_ascii_digit());
    if base.len() == name.len() {
        return name;
    }
    if let Some(disk) = base.strip_suffix('p').filter(|d| d.ends_with(|c: char| c.is_ascii_digit())) {
        return disk;
    }
    let letters = |prefix: &str| base.strip_prefix(prefix).is_some_and(|r| !r.is_empty() && r.chars().all(|c| c.is_ascii_lowercase()));
    if ["sd", "vd", "xvd", "hd"].iter().any(|p| letters(p)) { base } else { name }
}

impl Blocks {
    fn find(&self, name: &str) -> Option<&Block> {
        self.0.iter().find(|b| b.name == name || (!b.mapper.is_empty() && b.mapper == name))
    }

    /// The device a partition is on; `None` for anything else.
    fn parent(&self, b: &Block) -> Option<&Block> {
        b.path.rsplit('/').nth(1).and_then(|dir| self.find(dir))
    }

    /// The disks a device is on: its own disk, or every disk of an array or a volume.
    fn disks(&self, name: &str) -> Vec<String> {
        self.disks_below(name, 0)
    }

    fn disks_below(&self, name: &str, depth: u8) -> Vec<String> {
        let Some(b) = self.find(name) else { return vec![strip_partition(name).to_string()] };
        let b = self.parent(b).unwrap_or(b);
        // depth: a volume on LUKS on RAID on partitions is four levels; anything deeper is a loop
        if b.made_of.is_empty() || depth > 8 {
            return vec![b.name.clone()];
        }
        let mut disks: Vec<String> = b.made_of.iter().flat_map(|part| self.disks_below(part, depth + 1)).collect();
        disks.sort();
        disks.dedup();
        disks
    }

    /// `name` is `other`, a partition of it, or a volume on top of it.
    fn uses(&self, name: &str, other: &str) -> bool {
        self.uses_below(name, other, 0)
    }

    fn uses_below(&self, name: &str, other: &str, depth: u8) -> bool {
        let Some(b) = self.find(name).filter(|_| depth <= 8) else { return false };
        b.name == other
            || self.parent(b).is_some_and(|p| self.uses_below(&p.name, other, depth + 1))
            || b.made_of.iter().any(|part| self.uses_below(part, other, depth + 1))
    }

    /// What a device named in the kernel log stands for: the disk of `sda1`, `ata1` (a SATA port) or `nvme0` (a
    /// controller); a volume or an array (`dm-0`, `md0p1`) stands for itself, because it can fail while its disks are
    /// fine. `None` for one whose errors say nothing about a disk: an empty DVD or floppy drive, a file mounted as a
    /// device.
    fn disk_of(&self, device: &str) -> Option<String> {
        const NO_DISK: &[&str] = &["fd", "sr", "loop", "ram", "zram"];
        let no_disk =
            |name: &str| NO_DISK.iter().any(|p| name.strip_prefix(p).is_some_and(|r| r.starts_with(|c: char| c.is_ascii_digit())));
        let digits = |t: &str| !t.is_empty() && t.chars().all(|c| c.is_ascii_digit());
        if no_disk(device) {
            return None;
        }
        if device.strip_prefix("ata").is_some_and(digits) {
            let below = format!("/{}/", device);
            let there: Vec<&Block> = self.0.iter().filter(|b| b.path.contains(&below) && self.parent(b).is_none()).collect();
            if !there.is_empty() && there.iter().all(|b| no_disk(&b.name)) {
                return None;
            }
            return Some(there.iter().find(|b| !no_disk(&b.name)).map_or_else(|| device.to_string(), |b| b.name.clone()));
        }
        if device.strip_prefix("nvme").is_some_and(digits) {
            let namespace = format!("{}n", device);
            return Some(self.0.iter().find(|b| b.name.starts_with(&namespace)).map_or_else(|| device.to_string(), |b| b.name.clone()));
        }
        // nvme0c0n1: one path to nvme0n1
        let device = match device.strip_prefix("nvme").and_then(|r| r.split_once('c')) {
            Some((head, path)) if digits(head) && path.contains('n') => {
                format!("nvme{}n{}", head, path.split_once('n').map_or("", |p| p.1))
            }
            _ => device.to_string(),
        };
        match self.find(&device) {
            // a card reader without a card has no size, and an error for every look at it
            Some(b) if b.bytes == 0 => None,
            Some(b) => Some(self.parent(b).unwrap_or(b).name.clone()),
            None => Some(strip_partition(&device).to_string()),
        }
    }

    /// `sda (Samsung SSD 870)`, `vg0-data (dm-0)`.
    fn label(&self, name: &str) -> String {
        match self.find(name) {
            Some(b) if !b.mapper.is_empty() => format!("{} ({})", b.mapper, b.name),
            Some(b) if !b.model.is_empty() => format!("{} ({})", b.name, b.model),
            _ => name.to_string(),
        }
    }
}

fn read_blocks() -> Blocks {
    let Ok(dir) = std::fs::read_dir("/sys/class/block") else { return Blocks::default() };
    let names = |path: std::path::PathBuf| -> Vec<String> {
        let mut list: Vec<String> =
            std::fs::read_dir(path).map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect()).unwrap_or_default();
        list.sort();
        list
    };
    let text = |path: std::path::PathBuf| std::fs::read_to_string(path).unwrap_or_default().trim().to_string();
    let mut blocks: Vec<Block> = dir
        .flatten()
        .map(|e| Block {
            name: e.file_name().to_string_lossy().to_string(),
            path: std::fs::read_link(e.path()).map(|p| p.to_string_lossy().to_string()).unwrap_or_default(),
            // sectors of 512 bytes, whatever the disk itself uses
            bytes: text(e.path().join("size")).parse::<u64>().unwrap_or(0) * 512,
            made_of: names(e.path().join("slaves")),
            mapper: text(e.path().join("dm/name")),
            model: text(e.path().join("device/model")).split_whitespace().collect::<Vec<_>>().join(" "),
        })
        .collect();
    blocks.sort_by(|a, b| a.name.cmp(&b.name));
    Blocks(blocks)
}

/// The kernel's name of the device behind a mount: from its number, or from its path when it has none of its own (btrfs)
/// or when the disk is gone.
fn kernel_name(m: &Mount) -> String {
    let last = |path: std::path::PathBuf| path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    if let Ok(link) = std::fs::read_link(format!("/sys/dev/block/{}", m.dev)) {
        return last(link);
    }
    if !m.source.starts_with("/dev/") {
        return String::new();
    }
    last(std::fs::canonicalize(&m.source).unwrap_or_else(|_| m.source.clone().into()))
}

// ---------------------------------------------------------------------------------------------------------------------
// The kernel log
// ---------------------------------------------------------------------------------------------------------------------

/// What a line of the kernel log says about a disk or a filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum What {
    /// A read or a write failed for good.
    Lost,
    /// The disk did not answer and was reset; the kernel repeats the request.
    Reset,
    /// The filesystem found damage in what it had written.
    Damage,
    /// The kernel stopped writing to the filesystem.
    Stopped,
    /// Mounted or unmounted: a stop before that is over.
    Mounted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Event {
    time: i64,
    /// As the kernel names it: `sda1`, `dm-0`, `ata1`, `nvme0`.
    device: String,
    what: What,
    text: String,
}

/// The lines about disks and filesystems, and how far back the log goes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct KernelLog {
    since: i64,
    events: Vec<Event>,
}

/// The device and the meaning of one message of the kernel; `None` for all the others. The texts are those of Linux 5.10
/// to 6.18: a few changed on the way.
fn disk_event(text: &str) -> Option<(String, What)> {
    use What::*;
    let until = |t: &str, end: char| t.split(end).next().unwrap_or(t).trim().to_string();
    // "I/O error, dev sda, sector 2048 op 0x0:(READ) …", before 5.16 with "blk_update_request: " in front; other kinds are
    // "critical medium", "critical target", "timeout", "device offline"
    if let Some((kind, rest)) = text.split_once(" error, dev ") {
        // a disk that doesn't know a command (TRIM, "write zeroes") loses nothing: the kernel does it another way
        let optional = ["(DISCARD)", "(SECURE_ERASE)", "(WRITE_ZEROES)"].iter().any(|op| rest.contains(op));
        if optional || kind.ends_with("operation not supported") || kind.ends_with("retry") {
            return None;
        }
        // one path to a disk failed, the request goes over the next one
        return Some((until(rest, ','), if kind.ends_with("recoverable transport") { Reset } else { Lost }));
    }
    if let Some(rest) = text.strip_prefix("Buffer I/O error on dev") {
        return Some((until(rest.strip_prefix("ice").unwrap_or(rest), ','), Lost));
    }
    if let Some((controller, msg)) = text.strip_prefix("nvme ").and_then(|t| t.split_once(": ")) {
        let timeout = msg.starts_with("I/O ") && msg.contains(" timeout") && !msg.contains("completion polled");
        let gone = ["Device not ready", "Disabling device after reset failure", "Removing after probe failure"];
        let what = match () {
            () if timeout || msg.starts_with("controller is down") => Reset,
            () if gone.iter().any(|g| msg.starts_with(g)) => Lost,
            () => return None,
        };
        return Some((controller.to_string(), what));
    }
    if let Some((port, msg)) = text.strip_prefix("ata").and_then(|t| t.split_once(": ")) {
        // "ata1.00" is the disk, "ata1" its port: that one also reports a disk that is plugged in
        let (port, disk) = port.split_once('.').map_or((port, false), |(p, _)| (p, true));
        let what = match () {
            () if disk && msg.starts_with("exception Emask") || msg.starts_with("COMRESET failed") => Reset,
            () if disk && (msg.starts_with("disabled") || msg.starts_with("disable device")) => Lost,
            () => return None,
        };
        return port.chars().all(|c| c.is_ascii_digit()).then(|| (format!("ata{}", port), what));
    }
    if let Some(rest) = text.strip_prefix("Aborting journal on device ") {
        // "sda1-8": the journal is file 8 of the filesystem
        let name = rest.trim_end().trim_end_matches('.');
        let file = |n: &str| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit());
        let device = name.rsplit_once('-').filter(|(d, n)| *d != "dm" && file(n)).map_or(name, |(d, _)| d);
        return Some((device.to_string(), Stopped));
    }
    if let Some(rest) = text.strip_prefix("EXT4-fs") {
        if let Some(rest) = rest.strip_prefix(" error (device ") {
            return Some((until(rest, ')'), Damage));
        }
        let (device, msg) = rest.strip_prefix(" (")?.split_once("): ")?;
        // not "re-mounted": `mount -o remount,rw` succeeds on a stopped filesystem (Linux 6.12), and it stays stopped
        let what = match () {
            () if msg.starts_with("Remounting filesystem read-only") => Stopped,
            () if msg.starts_with("mounted filesystem") || msg.starts_with("unmounting filesystem") => Mounted,
            () => return None,
        };
        return Some((device.to_string(), what));
    }
    if let Some((device, msg)) = text.strip_prefix("XFS (").and_then(|t| t.split_once("): ")) {
        let has = |words: &[&str]| words.iter().any(|w| msg.contains(w));
        let what = match () {
            () if has(&["hutting down filesystem", "been shut down"]) => Stopped,
            () if msg.starts_with("Mounting V") || msg.starts_with("Unmounting Filesystem") => Mounted,
            () if has(&["orruption", "I/O error", "I/O Error", "xfs_repair", "writeback error"]) => Damage,
            () => return None,
        };
        return Some((device.to_string(), what));
    }
    if let Some((level, rest)) = text.strip_prefix("BTRFS").and_then(|t| t.split_once(" (device ")) {
        // "BTRFS error (device sda1: state EA): …", "BTRFS: error (device sda1) in btrfs_commit_transaction:2505: errno=-5 …"
        let (device, msg) = rest.split_once(')')?;
        let msg = msg.trim_start_matches([':', ' ']);
        let level = level.trim_start_matches([':', ' ']);
        if msg.contains("forced readonly") {
            return Some((until(device, ':'), Stopped));
        }
        // the counters of all disks, printed again at every mount as "info", are not an error of today
        if level == "info" {
            return None;
        }
        // one filesystem on several disks: "bdev" names the one that failed
        if let Some((disk, _)) = msg.strip_prefix("bdev ").and_then(|m| m.split_once(" errs: ")) {
            return Some((disk.rsplit('/').next().unwrap_or(disk).to_string(), Lost));
        }
        const DAMAGE: &[&str] = &[
            "corrupt",
            "csum failed",
            "checksum",
            "transid",
            "bad tree",
            "errno=",
            "unable to read",
            "failed to read",
            "error while writing",
        ];
        return DAMAGE.iter().any(|w| msg.contains(w)).then(|| (until(device, ':'), Damage));
    }
    if let Some((device, msg)) = text.strip_prefix("FAT-fs (").and_then(|t| t.split_once("): ")) {
        // not "Volume was not properly unmounted": every crash leaves that on /boot/efi
        let what = match () {
            () if msg.contains("been set read-only") => Stopped,
            () if msg.starts_with("error, ") => Damage,
            () => return None,
        };
        return Some((device.to_string(), what));
    }
    None
}

/// The matching lines of `journalctl -o short-iso` (`2026-12-13T09:58:01+0000 web-1 kernel: message`), then its exit
/// status: `--grep` ends with 1 when nothing matches, which is an answer too. `None`: the journal could not be read.
fn parse_journal_events(out: &str) -> Option<Vec<Event>> {
    let status = out.lines().last()?.strip_prefix("status ")?;
    let event = |line: &str| {
        let (time, _, text) = sys::parse_journal_line(line)?;
        let (device, what) = disk_event(text)?;
        Some(Event { time: sys::parse_iso_epoch(time)?, device, what, text: text.trim().to_string() })
    };
    matches!(status, "0" | "1").then(|| out.lines().filter_map(event).collect())
}

/// `dmesg --time-format iso` (`2026-12-13T09:58:01,287130+00:00 message`): what it knows, and its oldest line.
fn parse_dmesg(out: &str) -> Option<KernelLog> {
    let lines = || out.lines().filter_map(|l| l.split_once(' ')).filter_map(|(ts, text)| Some((sys::parse_iso_epoch(ts)?, text)));
    let since = lines().next()?.0;
    let events = lines().filter_map(|(time, text)| {
        let (device, what) = disk_event(text)?;
        Some(Event { time, device, what, text: text.trim().to_string() })
    });
    Some(KernelLog { since, events: events.collect() })
}

/// One log out of two: the journal, and what the kernel's own buffer still has from before the journal's first line (the
/// journal is new, or its older files were deleted).
fn merge_logs(journal: Option<KernelLog>, buffer: Option<KernelLog>, from: i64) -> Option<KernelLog> {
    let mut log = match (journal, buffer) {
        (Some(j), Some(b)) if b.since < j.since => {
            let older = b.events.into_iter().filter(|e| e.time < j.since);
            KernelLog { since: b.since, events: older.chain(j.events).collect() }
        }
        (Some(j), _) => j,
        (None, b) => b?,
    };
    log.events.retain(|e| e.time >= from);
    log.since = log.since.max(from);
    Some(log)
}

/// The kernel log since `from` (Unix time), as root or as a user who may read it; `None` when nobody lets sq read it.
fn read_kernel_log(from: i64) -> Option<KernelLog> {
    let as_user = |script: &str| {
        let (is_err, out) = util::exec(&format!("sh -c {} 2>/dev/null", util::shell_single_quote(script)), false, false);
        (!is_err).then_some(out)
    };
    let journal = |script: &str| root_script(script).or_else(|| sys::log_readable().then(|| as_user(script)).flatten());
    let read = format!("timeout 30 journalctl -q --no-pager --system --since=@{}", from);
    // how far back the log goes is the time of its first line, whoever wrote it: the kernel can be silent for weeks
    let first = || journal(&format!("{} -o short-unix | head -n 1", read));
    // no `-n`: with `--grep` it means something else in every other version of systemd
    let matching =
        || journal(&format!("{{ {} -o short-iso _TRANSPORT=kernel --grep='{}'; echo \"status $?\"; }} | tail -n 5000", read, LOG_GREP));
    let journal = sys::command_exists("journalctl").then(first).flatten().and_then(|first| {
        let since = first.split('.').next()?.trim().parse().ok()?;
        Some(KernelLog { since, events: parse_journal_events(&matching()?)? })
    });
    let complete = journal.as_ref().is_some_and(|j| j.since <= from + DAY);
    const DMESG: &str = "dmesg --time-format iso";
    let buffer = if complete { None } else { sys::exec_root_noninteractive(DMESG).or_else(|| as_user(DMESG)) };
    merge_logs(journal, buffer.as_deref().and_then(parse_dmesg), from)
}

/// Damage ext4 has counted since the last check of the filesystem (`/sys/fs/ext4/<device>`): it survives a restart and
/// a log that is gone.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Ext4Errors {
    kname: String,
    count: u64,
    last: i64,
}

fn read_ext4_errors(mounts: &[Mount]) -> Vec<Ext4Errors> {
    let number = |kname: &str, file: &str| read(&format!("/sys/fs/ext4/{}/{}", kname, file)).trim().parse::<i64>().unwrap_or(0);
    let ext4 = mounts.iter().filter(|m| m.fstype.starts_with("ext") && !m.kname.is_empty());
    let errors = ext4.map(|m| Ext4Errors {
        kname: m.kname.clone(),
        count: number(&m.kname, "errors_count").max(0) as u64,
        last: number(&m.kname, "last_error_time"),
    });
    errors.filter(|e| e.count > 0).collect()
}

// ---------------------------------------------------------------------------------------------------------------------
// RAID, btrfs, ZFS
// ---------------------------------------------------------------------------------------------------------------------

/// A RAID array as `/proc/mdstat` shows it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Array {
    name: String,
    /// `active`, `broken` or `inactive`.
    state: String,
    /// `raid1`; empty for one that does not run.
    level: String,
    /// The disks it gave up on: `sdb2`.
    failed: Vec<String>,
    /// (disks it is made for, disks it has now), from `[2/1]`.
    disks: Option<(u32, u32)>,
    /// What it is doing: (`recovery`, `8.5% done, 17 min left`).
    busy: Option<(String, String)>,
    /// It has not started with that yet: another array on the same disks comes first.
    waits: bool,
    /// Only the frame around other arrays (Intel and DDF controllers), never active itself.
    frame: bool,
}

impl Array {
    fn degraded(&self) -> bool {
        self.disks.is_some_and(|(made_for, now)| now < made_for)
    }

    fn label(&self) -> String {
        if self.level.is_empty() { self.name.clone() } else { format!("{} ({})", self.name, self.level) }
    }

    /// What the next failure of a disk does, for the levels where the number of disks decides it.
    fn next_failure(&self) -> Option<&'static str> {
        let (made_for, now) = self.disks?;
        let spare = match self.level.as_str() {
            "raid1" => i64::from(now) - 1,
            "raid4" | "raid5" => 1 - (i64::from(made_for) - i64::from(now)),
            "raid6" => 2 - (i64::from(made_for) - i64::from(now)),
            _ => return None,
        };
        Some(match spare {
            i64::MIN..0 => "too few to read its data",
            0 => "one more failure loses its data",
            _ => "it survives one more failure",
        })
    }
}

fn parse_mdstat(text: &str) -> Vec<Array> {
    let mut arrays: Vec<Array> = Vec::new();
    for line in text.lines() {
        // md6 : active raid1 sdb2[2](F) sdc[1](S) sda2[0]
        if let Some((name, rest)) = line.split_once(" : ").filter(|(name, _)| name.starts_with("md") && !name.contains(' ')) {
            let mut words = rest.split_whitespace().filter(|w| !matches!(*w, "(read-only)" | "(auto-read-only)")).peekable();
            let state = words.next().unwrap_or("").to_string();
            // the members are `sda2[0]`; what stands before them is the level
            let level = words.next_if(|w| !w.contains('[')).unwrap_or("").to_string();
            let failed = words.filter(|w| w.contains("(F)")).filter_map(|w| Some(w.split_once('[')?.0.to_string())).collect();
            arrays.push(Array { name: name.to_string(), state, level, failed, ..Default::default() });
            continue;
        }
        let Some(array) = arrays.last_mut().filter(|_| line.starts_with(' ')) else { continue };
        if let Some(kind) = line.split_once("super external:").map(|(_, k)| k) {
            // `external:imsm` is the frame, `external:/md127/0` an array inside it
            array.frame = !kind.starts_with(['/', '-']);
        }
        let pair = |w: &str| {
            let (a, b) = w.strip_prefix('[')?.strip_suffix(']')?.split_once('/')?;
            Some((a.parse::<u32>().ok()?, b.parse::<u32>().ok()?))
        };
        if let Some(found) = line.split_whitespace().find_map(pair) {
            array.disks = Some(found);
        }
        for word in ["recovery", "resync", "reshape", "check"] {
            // [=>...................]  recovery =  8.5% (16775552/195310144) finish=17.0min speed=259783K/sec
            let Some(rest) = line.split_once(word).and_then(|(_, r)| r.trim_start().strip_prefix('=')) else { continue };
            let done = rest.split_whitespace().next().unwrap_or("").to_string();
            let left = rest.split_once("finish=").and_then(|(_, r)| r.split_once("min")?.0.parse::<f64>().ok());
            let label = match left {
                Some(min) if min >= 120.0 => format!("{} done, {:.0} hours left", done, min / 60.0),
                Some(min) => format!("{} done, {:.0} min left", done, min),
                None if done.ends_with('%') => format!("{} done", done),
                None if done == "PENDING" => "starts with the first write".to_string(),
                None => "waiting for its turn".to_string(),
            };
            array.busy = Some((word.to_string(), label));
            array.waits = done == "DELAYED";
        }
    }
    arrays
}

/// `/proc/mdstat` says `resync=DELAYED` whatever an array waits for. `action`: what its `sync_action` says, by its name.
fn name_what_waits(arrays: &mut [Array], action: impl Fn(&str) -> String) {
    for a in arrays.iter_mut().filter(|a| a.waits) {
        let what = match action(&a.name).trim() {
            "recover" => "recovery",
            "check" => "check",
            "repair" => "repair",
            "reshape" => "reshape",
            "resync" => "resync",
            // one that lacks a disk waits to get it back
            _ if a.degraded() => "recovery",
            _ => continue,
        };
        a.busy = a.busy.take().map(|(_, how)| (what.to_string(), how));
    }
}

fn read_arrays() -> Vec<Array> {
    let mut arrays = parse_mdstat(&read("/proc/mdstat"));
    name_what_waits(&mut arrays, |name| read(&format!("/sys/block/{}/md/sync_action", name)));
    arrays
}

/// What btrfs has counted on one of its disks since the counters were last reset.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct BtrfsErrors {
    mount: String,
    /// `/dev/sda1`
    device: String,
    /// (`write`, 5)
    counts: Vec<(&'static str, u64)>,
}

/// `btrfs device stats <mount>`: lines such as `[/dev/sda1].write_io_errs    0`. Only disks with errors.
fn parse_btrfs_stats(mount: &str, out: &str) -> Vec<BtrfsErrors> {
    const KINDS: &[(&str, &str)] = &[
        ("write_io_errs", "failed writes"),
        ("read_io_errs", "failed reads"),
        ("flush_io_errs", "failed flushes"),
        ("corruption_errs", "damaged blocks"),
        ("generation_errs", "outdated blocks"),
    ];
    let mut list: Vec<BtrfsErrors> = Vec::new();
    for line in out.lines() {
        let Some((device, rest)) = line.strip_prefix('[').and_then(|l| l.split_once("].")) else { continue };
        let mut words = rest.split_whitespace();
        let kind = words.next().and_then(|k| KINDS.iter().find(|(name, _)| *name == k));
        let (Some((_, kind)), Some(n)) = (kind, words.next().and_then(|n| n.parse::<u64>().ok()).filter(|n| *n > 0)) else { continue };
        match list.iter_mut().find(|e| e.device == device) {
            Some(e) => e.counts.push((kind, n)),
            None => list.push(BtrfsErrors { mount: mount.to_string(), device: device.to_string(), counts: vec![(kind, n)] }),
        }
    }
    list
}

/// The state of all btrfs filesystems: errors per disk, and the ones that run without a disk of theirs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Btrfs {
    errors: Vec<BtrfsErrors>,
    missing: Vec<String>,
    /// Mount points whose counters could be read.
    read: Vec<String>,
}

fn read_btrfs(filesystems: &[Filesystem]) -> Btrfs {
    let mut state = Btrfs::default();
    for fs in filesystems.iter().filter(|f| f.fstype == "btrfs") {
        let mount = util::shell_single_quote(&fs.mount);
        if let Some(out) = sys::exec_root_noninteractive(&format!("timeout 15 btrfs device stats {}", mount)) {
            state.errors.extend(parse_btrfs_stats(&fs.mount, &out));
            state.read.push(fs.mount.clone());
        }
        let show = sys::exec_root_noninteractive(&format!("timeout 15 btrfs filesystem show {}", mount)).unwrap_or_default();
        if show.contains("devices missing") {
            state.missing.push(fs.mount.clone());
        }
    }
    state
}

/// A ZFS pool that `zpool status -x` complains about.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Pool {
    name: String,
    /// `DEGRADED`, `FAULTED`, `SUSPENDED`; `ONLINE` for one that had errors and repaired them.
    state: String,
    /// What ZFS says about it.
    status: String,
}

fn parse_zpool(out: &str) -> Vec<Pool> {
    let mut pools: Vec<Pool> = Vec::new();
    let mut in_status = false;
    for line in out.lines() {
        let field = line.trim_start().split_once(": ").filter(|_| !line.starts_with('\t'));
        match (field, pools.last_mut()) {
            (Some(("pool", name)), _) => pools.push(Pool { name: name.trim().to_string(), ..Default::default() }),
            (Some(("state", state)), Some(pool)) => pool.state = state.trim().to_string(),
            (Some(("status", status)), Some(pool)) => pool.status = status.trim().to_string(),
            // the status goes on over several lines
            (None, Some(pool)) if in_status && line.starts_with('\t') => pool.status = format!("{} {}", pool.status, line.trim()),
            _ => {}
        }
        in_status = matches!(field, Some(("status", _))) || (in_status && line.starts_with('\t'));
    }
    pools
}

/// What ZFS says about its pools.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
enum Zfs {
    /// Nothing here uses it.
    #[default]
    Unused,
    /// It is in use, and `zpool` gave no answer: a pool whose disks don't answer holds it up.
    Silent,
    /// The pools it complains about.
    Pools(Vec<Pool>),
}

/// The output of `zpool status -x`; `None`: it failed or took too long.
fn zfs_state(answer: Option<&str>) -> Zfs {
    match answer {
        None => Zfs::Silent,
        // "no pools available": the module is there, but nothing uses it
        Some(out) if out.trim().is_empty() || out.contains("no pools available") => Zfs::Unused,
        Some(out) => Zfs::Pools(parse_zpool(out)),
    }
}

/// `zpool` loads the ZFS module when it is missing: only ask where it is loaded already.
fn read_zpool() -> Zfs {
    if !std::path::Path::new("/sys/module/zfs").exists() || !sys::command_exists("zpool") {
        return Zfs::Unused;
    }
    let cmd = "timeout -k 2 15 zpool status -x";
    let answer = match sys::read_as_root(cmd) {
        Some(Answer::Done(out)) => Some(out),
        // who has to wait for it waits as this user too
        Some(Answer::GaveUp) => None,
        Some(Answer::Failed) | None => {
            let (is_err, out) = util::exec(&format!("{} 2>/dev/null", cmd), false, false);
            (!is_err).then_some(out)
        }
    };
    zfs_state(answer.as_deref())
}

// ---------------------------------------------------------------------------------------------------------------------
// SMART: what a disk says about its own health
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Smart {
    /// `sda`, `nvme0`, `megaraid,0` (a disk behind a RAID controller).
    name: String,
    /// The arguments that show it: `/dev/sda`, `-d megaraid,0 /dev/bus/0`.
    args: String,
    /// Its own verdict; `None` when it gives none (a RAID controller or a USB adapter in between).
    passed: Option<bool>,
    /// NVMe: what is critical, one bit each.
    critical: u64,
    /// Sectors it replaced with spare ones.
    replaced: u64,
    /// Sectors it can't read and waits to replace.
    waiting: u64,
    /// Reads it gave up on.
    unreadable: u64,
    /// How much of the writes it is made for were used, in percent (NVMe).
    worn: Option<u64>,
}

impl Smart {
    const TOO_HOT: u64 = 0x02;
}

/// `smartctl --scan`: `/dev/sda -d scsi # /dev/sda, SCSI device` → its arguments and a name for it.
fn parse_smart_scan(out: &str) -> Vec<(String, String)> {
    let device = |line: &str| {
        let mut words = line.split('#').next()?.split_whitespace();
        let path = words.next().filter(|p| p.starts_with("/dev/"))?;
        let kind = words.next().filter(|w| *w == "-d").and_then(|_| words.next());
        Some(match kind {
            // a guess of the scan: without it smartctl finds out by itself whether a SATA disk sits behind
            None | Some("scsi") => (path.to_string(), path.trim_start_matches("/dev/").to_string()),
            Some(kind) if path.starts_with("/dev/bus/") => (format!("-d {} {}", kind, path), kind.to_string()),
            Some(kind) => (format!("-d {} {}", kind, path), path.trim_start_matches("/dev/").to_string()),
        })
    };
    out.lines().filter_map(device).collect()
}

/// Why a disk said nothing about its health this time. It may have said something bad the last time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Quiet {
    /// It does not turn, and is not started up for the question.
    Asleep,
    /// It could not be opened, or gave no answer in time.
    Silent,
}

/// `smartctl -n standby -H -A -j <device>`.
fn parse_smart(name: &str, args: &str, json: &str) -> Result<Smart, Quiet> {
    let v: Value = serde_json::from_str(json).map_err(|_| Quiet::Silent)?;
    let asleep = |m: &Value| m["string"].as_str().is_some_and(|s| s.contains("STANDBY") || s.contains("SLEEP"));
    if v["smartctl"]["messages"].as_array().is_some_and(|list| list.iter().any(asleep)) {
        return Err(Quiet::Asleep);
    }
    // the exit status is a set of flags: this one says that the device could not be opened
    if v["smartctl"]["exit_status"].as_u64().is_some_and(|flags| flags & 2 != 0) {
        return Err(Quiet::Silent);
    }
    let mut smart =
        Smart { name: name.to_string(), args: args.to_string(), passed: v["smart_status"]["passed"].as_bool(), ..Default::default() };
    for a in v["ata_smart_attributes"]["table"].as_array().unwrap_or(&Vec::new()) {
        // "8", or "8 (0 12)": the count is the first number; the raw value can hold more than one
        let text = a["raw"]["string"].as_str().unwrap_or("");
        let first = text.split(|c: char| !c.is_ascii_digit()).next().and_then(|n| n.parse::<u64>().ok());
        let count = first.or_else(|| a["raw"]["value"].as_u64()).unwrap_or(0);
        // some Crucial SSDs count one block here that they are just moving
        let moving = a["name"].as_str() == Some("Current_Pending_ECC_Cnt");
        match a["id"].as_u64() {
            Some(5) => smart.replaced = count,
            Some(187) => smart.unreadable = smart.unreadable.max(count),
            Some(197) if !moving => smart.waiting = count,
            Some(198) => smart.unreadable = smart.unreadable.max(count),
            _ => {}
        }
    }
    let nvme = &v["nvme_smart_health_information_log"];
    smart.critical = nvme["critical_warning"].as_u64().unwrap_or(0);
    smart.unreadable = smart.unreadable.max(nvme["media_errors"].as_u64().unwrap_or(0));
    smart.worn = nvme["percentage_used"].as_u64();
    smart.replaced = smart.replaced.max(v["scsi_grown_defect_list"].as_u64().unwrap_or(0));
    Ok(smart)
}

/// Disks that report their health: SATA, SAS, USB and NVMe. An SD card, a RAID array or a network disk does not.
fn has_smart(disk: &str) -> bool {
    ["sd", "nvme", "hd"].iter().any(|kind| disk.starts_with(kind))
}

/// What sq knows about the health the disks report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
enum SmartState {
    /// A virtual machine, or a system that doesn't say what it is: its disks have no health to report.
    #[default]
    Virtual,
    NoTool,
    NeedsRoot,
    Read(Vec<Smart>, Vec<(String, Quiet)>),
}

/// Whether this is real hardware; `None` when it can't be told.
fn real_hardware() -> Option<bool> {
    match util::exec("systemd-detect-virt --vm 2>/dev/null", false, false).1.trim() {
        "none" => Some(true),
        "" => read("/proc/cpuinfo").lines().any(|l| l.starts_with("flags") && l.contains(" hypervisor")).then_some(false),
        _ => Some(false),
    }
}

fn read_smart(real: bool) -> SmartState {
    if !real {
        return SmartState::Virtual;
    }
    if !sys::command_exists("smartctl") {
        return SmartState::NoTool;
    }
    let Some(scan) = sys::exec_root_noninteractive("timeout 15 smartctl --scan") else { return SmartState::NeedsRoot };
    // the exit status is a set of flags ("some attribute was low once"), not success or failure
    let ask = |args: &str| root_script(&format!("timeout -k 2 15 smartctl -n standby -H -A -j {}; true", args)).unwrap_or_default();
    let (mut disks, mut quiet) = (Vec::new(), Vec::new());
    for (args, name) in parse_smart_scan(&scan).into_iter().take(24) {
        match parse_smart(&name, &args, &ask(&args)) {
            Ok(disk) => disks.push(disk),
            Err(why) => quiet.push((name, why)),
        }
    }
    SmartState::Read(disks, quiet)
}

// ---------------------------------------------------------------------------------------------------------------------
// Deleted files that still use space
// ---------------------------------------------------------------------------------------------------------------------

/// Every open file without a name: `<blocks> <block size> <device> <inode> <links> /proc/<pid>/fd/<n>`. `find` compares
/// the text of the links only (the kernel adds " (deleted)"), so nothing is opened. `timeout`: a file on a network share
/// whose server is gone never answers.
const DELETED_FIND: &str = "find /proc/[0-9]*/fd -maxdepth 1 -lname '* (deleted)' -print0 2>/dev/null \
     | timeout 20 xargs -0 -r stat -L -c '%b %B %d %i %h %n' 2>/dev/null; true";

/// A file that was deleted while a program has it open: the space is only free when the program closes it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OpenFile {
    pid: u32,
    /// `/proc/1234/fd/5`
    link: String,
    /// `259:1`
    dev: String,
    bytes: u64,
}

/// A device number as `stat` prints it (`%d`), in the form of the mount tables: `66305` → `259:1`.
fn dev_label(dev: u64) -> String {
    let major = ((dev & 0xfff00) >> 8) | ((dev & 0xffff_f000_0000_0000) >> 32);
    let minor = (dev & 0xff) | ((dev & 0xfff_fff0_0000) >> 12);
    format!("{}:{}", major, minor)
}

/// The deleted files behind `DELETED_FIND`, each once: worker processes share what their parent opened.
fn parse_open_files(out: &str) -> Vec<OpenFile> {
    let mut files: BTreeMap<(u64, u64), OpenFile> = BTreeMap::new();
    for line in out.lines() {
        let c: Vec<&str> = line.split_whitespace().collect();
        let [blocks, unit, dev, inode, links, link] = c[..] else { continue };
        let number = |t: &str| t.parse::<u64>().ok();
        let (Some(blocks), Some(unit), Some(dev), Some(inode)) = (number(blocks), number(unit), number(dev), number(inode)) else {
            continue;
        };
        // the path goes into a script that root runs: nothing but numbers in it
        let digits = |t: &str| !t.is_empty() && t.chars().all(|c| c.is_ascii_digit());
        let fd = link.strip_prefix("/proc/").and_then(|r| r.split_once("/fd/")).filter(|(pid, n)| digits(pid) && digits(n));
        let Some(pid) = fd.and_then(|(pid, _)| pid.parse::<u32>().ok()) else { continue };
        // a file that has a link left is not deleted: its name just ends that way
        if links != "0" {
            continue;
        }
        let file = OpenFile { pid, link: link.to_string(), dev: dev_label(dev), bytes: blocks * unit };
        match files.get(&(dev, inode)) {
            Some(known) if known.pid <= pid => {}
            _ => {
                files.insert((dev, inode), file);
            }
        }
    }
    files.into_values().collect()
}

/// What is known about a process that holds deleted files.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Holder {
    pid: u32,
    name: String,
    cgroup: String,
    /// The largest of the files, as it was called.
    file: String,
    /// Its mounts: a container has its own.
    mounts: Vec<Mount>,
}

/// `holder_script`: `pid 1234 nginx`, `cgroup 0::/system.slice/nginx.service`, `file /var/log/x (deleted)`, `mount …`.
fn parse_holders(out: &str) -> Vec<Holder> {
    // anybody can start a process or name a file: no terminal codes from there
    let name_of = |t: &str| t.chars().map(|c| if c.is_control() { '?' } else { c }).collect::<String>();
    let mut list: Vec<Holder> = Vec::new();
    for line in out.lines() {
        let (key, value) = line.split_once(' ').unwrap_or((line, ""));
        if key == "pid" {
            let (pid, name) = value.split_once(' ').unwrap_or((value, ""));
            list.push(Holder { pid: pid.parse().unwrap_or(0), name: name_of(name.trim()), ..Default::default() });
            continue;
        }
        let Some(holder) = list.last_mut() else { continue };
        match key {
            // `0::/system.slice/x.service`, `1:name=systemd:/…`
            "cgroup" => holder.cgroup = value.splitn(3, ':').nth(2).unwrap_or("").to_string(),
            "file" => holder.file = name_of(value.strip_suffix(" (deleted)").unwrap_or(value)),
            "mount" => holder.mounts.extend(parse_mountinfo(value)),
            _ => {}
        }
    }
    list
}

/// Reads what `parse_holders` expects, for (process, its largest deleted file). A line break in a name would begin a
/// line of its own there (a made-up service, for example): `tr` leaves none.
fn holder_script(wanted: &[(u32, String)]) -> String {
    let one = |(pid, link): &(u32, String)| {
        format!(
            "echo \"pid {pid} $(cat /proc/{pid}/comm | tr '[:cntrl:]' ' ')\"; echo \"file $(readlink -n {link} | tr '[:cntrl:]' '?')\"; \
             grep -m1 -E '^(0:|1:name=systemd):' /proc/{pid}/cgroup | sed 's/^/cgroup /'; sed 's/^/mount /' /proc/{pid}/mountinfo; "
        )
    };
    format!("{}true", wanted.iter().map(one).collect::<String>())
}

/// The listed filesystem a deleted file is on. In a container the files are on an overlay, whose upper directory is on a
/// disk of the host; what is on a tmpfs (/dev/shm) uses memory, not a disk.
fn filesystem_of(file: &OpenFile, holder: &Holder, mounts: &[Mount]) -> Option<String> {
    if let Some(m) = mounts.iter().find(|m| m.dev == file.dev) {
        return Some(m.point.clone());
    }
    let deepest = |path: &str, of: &dyn Fn(&Mount) -> bool| {
        let inside = |m: &&Mount| {
            of(m) && path.strip_prefix(m.point.trim_end_matches('/')).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        };
        mounts.iter().filter(inside).max_by_key(|m| m.point.len()).map(|m| m.point.clone())
    };
    match holder.mounts.iter().find(|m| m.dev == file.dev) {
        // with many layers Docker writes these paths relative to its own directory
        Some(m) if m.fstype == "overlay" => {
            let upper = m.shared.iter().find_map(|o| o.strip_prefix("upperdir="))?;
            deepest(if upper.starts_with('/') { upper } else { "/var/lib/docker" }, &|_| true)
        }
        Some(_) => None,
        // the files of a btrfs subvolume carry a device number that no mount table lists
        None => deepest(&holder.file, &|m| m.fstype == "btrfs"),
    }
}

/// The deleted files one owner (a service, a container, a login session) holds open on one filesystem.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Deleted {
    owner: memory::Owner,
    /// The process that holds most of it.
    process: String,
    pid: u32,
    mount: String,
    /// The largest file.
    file: String,
    bytes: u64,
}

/// `None` without root: the files of other users' processes are not visible.
fn read_deleted(mounts: &[Mount]) -> Option<Vec<Deleted>> {
    let files = parse_open_files(&root_script(DELETED_FIND)?);
    // how much each process holds, and its largest file
    let mut per_pid: BTreeMap<u32, (u64, &OpenFile)> = BTreeMap::new();
    for file in &files {
        let entry = per_pid.entry(file.pid).or_insert((0, file));
        entry.0 += file.bytes;
        if file.bytes > entry.1.bytes {
            entry.1 = file;
        }
    }
    let mut wanted: Vec<(u32, u64, String)> =
        per_pid.into_iter().filter(|(_, (sum, _))| *sum >= 50 * MIB).map(|(pid, (sum, file))| (pid, sum, file.link.clone())).collect();
    wanted.sort_by_key(|(_, sum, _)| std::cmp::Reverse(*sum));
    wanted.truncate(20);
    if wanted.is_empty() {
        return Some(Vec::new());
    }
    let script = holder_script(&wanted.into_iter().map(|(pid, _, link)| (pid, link)).collect::<Vec<_>>());
    let mut lookup = memory::Lookup::new(sys::read_all_passwd());
    let mut list: Vec<Deleted> = Vec::new();
    for holder in parse_holders(&root_script(&script)?) {
        let kind = memory::cgroup_kind(&holder.cgroup).unwrap_or(memory::CgroupKind::Other(holder.name.clone()));
        let owner = lookup.owner(kind);
        for file in files.iter().filter(|f| f.pid == holder.pid) {
            let Some(mount) = filesystem_of(file, &holder, mounts) else { continue };
            match list.iter_mut().find(|d| d.owner == owner && d.mount == mount) {
                Some(known) => known.bytes += file.bytes,
                // the processes come with the largest first
                None => list.push(Deleted {
                    owner: owner.clone(),
                    process: holder.name.clone(),
                    pid: holder.pid,
                    mount,
                    file: holder.file.clone(),
                    bytes: file.bytes,
                }),
            }
        }
    }
    list.sort_by_key(|d| std::cmp::Reverse(d.bytes));
    Some(list)
}

// ---------------------------------------------------------------------------------------------------------------------
// Growth: when is it full?
// ---------------------------------------------------------------------------------------------------------------------

/// How full a filesystem was on one day.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sample {
    time: i64,
    mount: String,
    used: u64,
    size: u64,
}

/// `<time> <mount> <used> <size>` per line, bytes, a space in a path as `\040`. A line that makes no sense (a crash while
/// it was written, an edit by hand) is left out; the others still count.
fn parse_usage_log(text: &str) -> Vec<Sample> {
    let sample = |line: &str| {
        let c: Vec<&str> = line.split_whitespace().collect();
        let [time, mount, used, size] = c[..] else { return None };
        let s = Sample { time: time.parse().ok()?, mount: unescape(mount), used: used.parse().ok()?, size: size.parse().ok()? };
        (s.mount.starts_with('/') && s.time > 0 && s.size > 0 && s.used <= s.size).then_some(s)
    };
    let mut list: Vec<Sample> = text.lines().filter_map(sample).collect();
    list.sort_by_key(|s| s.time);
    list
}

fn render_usage_log(samples: &[Sample]) -> String {
    let escape = |p: &str| p.replace('\\', "\\134").replace(' ', "\\040").replace('\t', "\\011").replace('\n', "\\012");
    let line = |s: &Sample| format!("{} {} {} {}\n", s.time, escape(&s.mount), s.used, s.size);
    format!(
        "# written by sq once a day: time, filesystem, bytes used, size. sq linux disk review reads it to say when a disk will be full\n{}",
        samples.iter().map(line).collect::<String>()
    )
}

/// The log with today's numbers: one line per filesystem and day (the last one of a day counts), no older than
/// `USAGE_KEEP_DAYS`. Lines from the future (the clock was wrong when they were written) go too.
fn add_samples(mut log: Vec<Sample>, filesystems: &[Filesystem], now: i64) -> Vec<Sample> {
    log.retain(|s| s.time <= now && s.time > now - USAGE_KEEP_DAYS * DAY);
    for fs in filesystems.iter().filter(|f| f.size > 0) {
        log.retain(|s| s.mount != fs.mount || s.time / DAY != now / DAY);
        log.push(Sample { time: now, mount: fs.mount.clone(), used: fs.used, size: fs.size });
    }
    log
}

fn read_usage_log() -> Vec<Sample> {
    // 90 days of 50 filesystems are 300 KB: anything much larger is not what sq wrote
    let sane = std::fs::metadata(USAGE_LOG).is_ok_and(|m| m.is_file() && m.len() < 4 * MIB);
    if sane { parse_usage_log(&read(USAGE_LOG)) } else { Vec::new() }
}

/// Note how full every filesystem is now, for `forecast`. The timer of `sq linux watch` calls it, as root.
pub fn record_usage() -> Result<(), String> {
    let filesystems = read_filesystems().filter(|list| !list.is_empty()).ok_or("df gave no answer")?;
    let samples = add_samples(read_usage_log(), &filesystems, sys::epoch_now() as i64);
    // readable for everybody: a review without root says when a disk will be full, too
    sys::write_as_root(USAGE_LOG, &render_usage_log(&samples), sys::Perm::New("0644"))
}

/// How a filesystem fills up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Forecast {
    /// Bytes per day.
    pub pace: u64,
    /// Days the pace was measured over.
    pub over: u64,
    /// Days until nothing is free.
    pub full_in: u64,
}

/// The pace at which a filesystem fills up, from the days in the log; `None` unless it grows steadily. A single large file,
/// a cleanup, or a week of ups and downs says nothing about next week.
pub fn forecast(log: &[Sample], fs: &Filesystem, now: i64) -> Option<Forecast> {
    const MIN_DAYS: usize = 7;
    let days = |secs: i64| secs as f64 / DAY as f64;
    let all: Vec<&Sample> = log.iter().filter(|s| s.mount == fs.mount && s.time <= now).collect();
    let last = *all.last().filter(|s| now - s.time <= 3 * DAY)?;

    // where something large was deleted, a new count begins
    let (low, high) = (all.iter().map(|s| s.used).min()?, all.iter().map(|s| s.used).max()?);
    let large = ((high - low) / 4).max(last.size / 100).max(1);
    let cleanups: Vec<usize> = (1..all.len()).filter(|i| all[i - 1].used.saturating_sub(all[*i].used) >= large).collect();
    let start = cleanups.last().copied().unwrap_or(0);
    // a filesystem that is filled and emptied again and again (backups, a cache, images) only says something new when it
    // is fuller than ever
    if cleanups.len() >= 2 && all[..start].iter().any(|s| s.used >= last.used) {
        return None;
    }

    let recent: Vec<&Sample> = all[start..].iter().copied().filter(|s| last.time - s.time <= 30 * DAY).collect();
    let first = *recent.first()?;
    if recent.len() < MIN_DAYS || last.time - first.time < (MIN_DAYS as i64 - 1) * DAY {
        return None;
    }

    // a straight line through the points, and how well it fits them (r2 = 1: exactly)
    let points: Vec<(f64, f64)> = recent.iter().map(|s| (days(s.time - first.time), s.used as f64 - first.used as f64)).collect();
    let n = points.len() as f64;
    let (mx, my) = (points.iter().map(|p| p.0).sum::<f64>() / n, points.iter().map(|p| p.1).sum::<f64>() / n);
    let sxx: f64 = points.iter().map(|(x, _)| (x - mx).powi(2)).sum();
    let syy: f64 = points.iter().map(|(_, y)| (y - my).powi(2)).sum();
    let sxy: f64 = points.iter().map(|(x, y)| (x - mx) * (y - my)).sum();
    if sxx <= 0.0 || syy <= 0.0 {
        return None;
    }
    let (pace, r2) = (sxy / sxx, sxy * sxy / (sxx * syy));
    // the last third must still grow: what stopped last week does not fill the disk
    let late = recent[recent.len() * 2 / 3 - 1];
    let late_pace = (last.used as f64 - late.used as f64) / days(last.time - late.time).max(1.0);
    if pace < 1.0 || r2 < 0.9 || late_pace < pace / 2.0 {
        return None;
    }
    Some(Forecast { pace: pace as u64, over: days(last.time - first.time).round() as u64, full_in: (fs.avail as f64 / pace) as u64 })
}

/// `in about 12 days`, `in less than a day`.
fn full_label(full_in: u64) -> String {
    match full_in {
        0 => "in less than a day".to_string(),
        1 => "in about a day".to_string(),
        n if n <= 90 => format!("in about {} days", n),
        n if n <= 730 => format!("in about {} months", n / 30),
        _ => "in more than two years".to_string(),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------------------------------------------------

/// The sum of the sizes, one on each line; `None` without the `end` after them: the search was stopped.
fn sum_sizes(out: &str) -> Option<u64> {
    let sizes = out.trim_end().strip_suffix("end")?;
    Some(sizes.lines().filter_map(|l| l.trim().parse::<u64>().ok()).sum())
}

fn rotated_logs_bytes() -> Option<u64> {
    let limit = sys::FOLDER_SECS;
    let find = rotated_logs_find();
    let script = format!("timeout -k 2 {} {} -printf '%s\\n'; case $? in 124 | 137) ;; *) echo end ;; esac", limit, find);
    sum_sizes(&sys::read_script(&script, &[], limit + 10).0)
}

/// The filesystems and what uses their space.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DiskState {
    pub filesystems: Vec<Filesystem>,
    /// `df` did not answer in time (a mount that hangs).
    pub df_timed_out: bool,
    pub journal: Option<u64>,
    pub apt_cache: Option<u64>,
    pub unused: Unused,
    /// Why nobody can tell what is unused: then `unused` is empty, but that says nothing.
    pub unused_unknown: Option<String>,
    pub var_log: Option<u64>,
    pub rotated_logs: u64,
    /// The search in /var/log did not end in time: `rotated_logs` says nothing.
    pub logs_timed_out: bool,
    pub coredumps: Option<u64>,
    pub docker: Option<docker::DockerUsage>,
    pub docker_installed: bool,
}

impl DiskState {
    /// The filesystem that holds a directory.
    fn holding(&self, dir: &str) -> Option<&Filesystem> {
        let inside = |f: &&Filesystem| dir.strip_prefix(f.mount.trim_end_matches('/')).is_some_and(|r| r.is_empty() || r.starts_with('/'));
        self.filesystems.iter().filter(inside).max_by_key(|f| f.mount.len())
    }

    /// `bytes` in `dir` that could be freed matter: the filesystem is filling up, or they are a tenth of it.
    fn worth_freeing(&self, dir: &str, bytes: u64) -> bool {
        self.holding(dir).is_none_or(|f| f.used_pct() >= 80 || bytes >= f.size / 10)
    }
}

pub fn load_state() -> DiskState {
    let docker_installed = docker::installed();
    let filesystems = read_filesystems();
    let rotated_logs = rotated_logs_bytes();
    let unused = unused::load();
    DiskState {
        df_timed_out: filesystems.is_none(),
        filesystems: filesystems.unwrap_or_default(),
        journal: journal::read_disk_usage().map(|u| u.bytes),
        apt_cache: updates::apt_cache_bytes(),
        unused_unknown: unused.as_ref().err().cloned(),
        unused: unused.unwrap_or_default(),
        var_log: sys::du_bytes("/var/log"),
        rotated_logs: rotated_logs.unwrap_or(0),
        logs_timed_out: rotated_logs.is_none(),
        coredumps: sys::du_bytes(COREDUMP_DIR),
        docker: if docker_installed { docker::usage() } else { None },
        docker_installed,
    }
}

/// What the kernel, the RAID and the disks themselves say, and how fast the filesystems fill up.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Health {
    now: i64,
    /// Unix time of the last start.
    booted: i64,
    /// A container: the disks, their log and their health are its host's.
    container: Option<String>,
    root: bool,
    /// Real hardware, not a virtual machine: sq can tell.
    real: bool,
    /// The mounts of the listed filesystems.
    mounts: Vec<Mount>,
    fstab: String,
    blocks: Blocks,
    /// `None`: not readable.
    log: Option<KernelLog>,
    ext4: Vec<Ext4Errors>,
    arrays: Vec<Array>,
    btrfs: Btrfs,
    zfs: Zfs,
    smart: SmartState,
    /// `None`: not readable.
    deleted: Option<Vec<Deleted>>,
    samples: Vec<Sample>,
}

fn load_health(s: &DiskState) -> Health {
    let now = sys::epoch_now() as i64;
    // as the whole system sees them: in a service that systemd shields (`ProtectSystem=`), everything looks read-only
    let mut table = parse_mountinfo(&read("/proc/1/mountinfo"));
    if table.is_empty() {
        table = parse_mountinfo(&read("/proc/self/mountinfo"));
    }
    // with several mounts on the same directory the last one is the one in use
    let of = |f: &Filesystem| table.iter().rfind(|m| m.point == f.mount).map(|m| Mount { kname: kernel_name(m), ..m.clone() });
    let mounts: Vec<Mount> = s.filesystems.iter().filter_map(of).collect();
    let h = Health {
        now,
        booted: sys::parse_btime(&read("/proc/stat")).unwrap_or(0),
        container: sys::container_guest(),
        root: sys::root_reads_available(),
        fstab: read("/etc/fstab"),
        deleted: read_deleted(&mounts),
        samples: read_usage_log(),
        mounts,
        ..Default::default()
    };
    if h.container.is_some() {
        return h;
    }
    let ext4 = read_ext4_errors(&h.mounts);
    // damage found in this run of the system: the log is read back to it, to see whether the kernel stopped writing
    let damaged = ext4.iter().map(|e| e.last - 60).filter(|t| *t >= h.booted).min();
    let from = damaged.unwrap_or(now).min(now - LOG_DAYS * DAY);
    let real = real_hardware() == Some(true);
    Health {
        real,
        blocks: read_blocks(),
        log: read_kernel_log(from),
        ext4,
        arrays: read_arrays(),
        btrfs: read_btrfs(&s.filesystems),
        zfs: read_zpool(),
        smart: read_smart(real),
        ..h
    }
}

impl Health {
    fn mount(&self, point: &str) -> Option<&Mount> {
        self.mounts.iter().find(|m| m.point == point)
    }

    fn recent(&self, time: i64) -> bool {
        self.now - time < LOG_DAYS * DAY
    }

    /// The lines about the filesystem on this device, oldest first.
    fn events_of<'a>(&'a self, kname: &'a str) -> impl DoubleEndedIterator<Item = &'a Event> {
        self.log.iter().flat_map(|l| l.events.iter()).filter(move |e| !kname.is_empty() && e.device == kname)
    }

    /// When the kernel stopped writing to it, in this run of the system and since it was last mounted. btrfs says so in the
    /// mount table, and its log has no line for a mount that all versions share.
    fn stopped_since(&self, m: &Mount) -> Option<i64> {
        let since = |stop: Option<i64>, e: &Event| match e.what {
            What::Stopped => stop.or(Some(e.time)),
            What::Mounted => None,
            _ => stop,
        };
        self.events_of(&m.kname).filter(|e| m.fstype != "btrfs" && e.time >= self.booted - 60).fold(None, since)
    }

    fn access(&self, point: &str) -> Access {
        let Some(m) = self.mount(point) else { return Access::Writable };
        if self.container.is_some() {
            // `docker run --read-only`, `-v x:/data:ro`; why a volume can't be written to is on its host
            return if m.own.iter().chain(&m.shared).any(|o| o == "ro") { Access::ReadOnly } else { Access::Writable };
        }
        access(m, &self.fstab, self.stopped_since(m).is_some())
    }

    /// The device behind a mount does not exist any more. Only a mount with a device number of its own can tell.
    fn gone(&self, m: &Mount) -> bool {
        let numbered = !m.dev.is_empty() && !m.dev.starts_with("0:") && !m.kname.is_empty();
        numbered && self.container.is_none() && !self.blocks.0.is_empty() && self.blocks.find(&m.kname).is_none()
    }

    /// The mount points on a disk or a volume.
    fn holds(&self, name: &str) -> Vec<&str> {
        // a disk that is gone is no block device any more: there only the names tell
        let on_it =
            |m: &&Mount| !m.kname.is_empty() && (self.blocks.uses(&m.kname, name) || self.blocks.disks(&m.kname).iter().any(|d| d == name));
        self.mounts.iter().filter(on_it).map(|m| m.point.as_str()).collect()
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Review (pure)
// ---------------------------------------------------------------------------------------------------------------------

fn gray_lines(lines: Vec<String>) -> Vec<String> {
    lines.iter().map(|l| color::gray(l)).collect()
}

/// `du` for the largest directories of a filesystem.
fn what_fills(mount: &str) -> String {
    format!("what fills it: sudo du -xh --max-depth=2 {} | sort -h | tail -n 15", util::shell_single_quote(mount))
}

/// The kernel's own words about the filesystem on this device: the last damage it found, and when it stopped writing.
fn evidence(h: &Health, kname: &str) -> Vec<String> {
    let last = |what: What| h.events_of(kname).rfind(|e| e.what == what);
    let mut found: Vec<&Event> = [last(What::Damage), last(What::Stopped)].into_iter().flatten().collect();
    found.sort_by_key(|e| e.time);
    found.iter().map(|e| format!("{} {}", sys::local_time(e.time), util::printable(&e.text, 160))).collect()
}

/// How a damaged filesystem is checked and repaired.
fn repair_steps(m: &Mount) -> Vec<String> {
    let (point, device) = (util::shell_word(&m.point), util::shell_word(&m.source));
    if matches!(m.point.as_str(), "/" | "/usr" | "/var") {
        let at_start = "restart the server with your provider's console open: the filesystem is checked and repaired before it is used, \
                        and when that needs an answer, the question is on the console";
        return vec![at_start.to_string()];
    }
    let check = match m.fstype.as_str() {
        "btrfs" => {
            return vec![format!(
                "stop what uses it, then mount it again and check all of it: sudo umount {point} && sudo mount {point} && sudo btrfs scrub start -B {point}"
            )];
        }
        "xfs" => format!("sudo xfs_repair {}", device),
        "vfat" => format!("sudo fsck.vfat -a {}", device),
        _ => format!("sudo fsck -f {}", device),
    };
    vec![
        format!("stop what uses it, then check it: sudo umount {point} && {check}"),
        format!("after that it can be used again: sudo mount {point}"),
    ]
}

/// A filesystem programs can't write to (or read from) although they should: this comes instead of "x% used".
fn access_finding(fs: &Filesystem, h: &Health) -> Option<Finding> {
    let nothing = Mount::default();
    let m = h.mount(&fs.mount).unwrap_or(&nothing);
    let mut details = evidence(h, &m.kname);
    if h.gone(m) {
        details.push("detached while it was in use, or it died: what is still open there is lost".to_string());
        details
            .push(format!("when the disk is back: sudo umount -l {point}, then sudo mount {point}", point = util::shell_word(&fs.mount)));
        let message = format!("the disk behind {} ({}) is gone, while the filesystem is still mounted", fs.mount, m.kname);
        return Some(sys::fail(format!("disk-gone:{}", fs.mount), message).with_details(gray_lines(details)));
    }
    if let Some(error) = fs.broken {
        details.extend(repair_steps(m));
        let message = format!("{} can't be read ({}): the kernel shut this filesystem down after an error", fs.mount, error);
        return Some(sys::fail(format!("unreadable:{}", fs.mount), message).with_details(gray_lines(details)));
    }
    let message = match h.access(&fs.mount) {
        Access::Writable | Access::ReadOnly => return None,
        Access::Stopped => {
            details.push("reading still works: copy what matters to another disk first".to_string());
            details.extend(repair_steps(m));
            let since = h.stopped_since(m).map(|t| format!(" since {}", sys::local_time(t)));
            format!(
                "{} is read-only{}: the kernel stopped writing to it after an error, and programs can't save anything there",
                fs.mount,
                since.unwrap_or_default()
            )
        }
        Access::NotAsConfigured => {
            details.push(format!("why it could not be mounted for writing: sudo journalctl -b -k | grep {}", m.kname));
            details.push(format!("to write to it again: sudo mount -o remount,rw {}", util::shell_word(&fs.mount)));
            details.push("read-only on purpose? Then add ro to its options in /etc/fstab".to_string());
            format!("{} is mounted read-only although /etc/fstab does not ask for it: programs can't save anything there", fs.mount)
        }
    };
    Some(sys::fail(format!("read-only:{}", fs.mount), message).with_details(gray_lines(details)))
}

/// How full a filesystem is, in space and in files, and when it will be full.
fn usage_findings(fs: &Filesystem, h: &Health) -> Vec<Finding> {
    let mut f = Vec::new();
    let pct = fs.used_pct();
    let trouble = access_finding(fs, h);
    let broken = trouble.is_some();
    f.extend(trouble);
    let msg = format!(
        "{} {}% used ({} of {}, {} free)",
        fs.mount,
        pct,
        sys::format_size(fs.used),
        sys::format_size(fs.size),
        sys::format_size(fs.avail)
    );
    if !broken && h.access(&fs.mount) == Access::ReadOnly {
        // nothing can fill it up
        return vec![sys::ok(format!("{}, mounted read-only", msg))];
    }
    let soon = forecast(&h.samples, fs, h.now).filter(|g| g.full_in < FULL_SOON_DAYS && fs.avail > 0);
    let pace = |g: &Forecast| format!("it grew by {} a day over the last {} days", sys::format_size(g.pace), g.over);
    // the cleanup frees apt, logs, the journal and Docker: on a data disk it has nothing to delete
    let filling = |finding: Finding| {
        let mut details = vec![what_fills(&fs.mount)];
        if pct >= 80 {
            details.extend(soon.iter().map(|g| format!("{}: full {}", pace(g), full_label(g.full_in))));
        }
        let finding = finding.with_details(gray_lines(details));
        if cleanable(&fs.mount) { finding.with_fix(FIX) } else { finding }
    };
    let key = format!("disk-full:{}", fs.mount);
    match pct {
        90.. => f.push(filling(sys::fail(key, msg))),
        80.. => f.push(filling(sys::warn(key, msg))),
        _ if broken => {}
        _ => f.push(sys::ok(msg)),
    }
    if let Some(g) = soon.filter(|_| pct < 80 && !broken) {
        let message =
            format!("{} is full {} at this pace: {}, {} free", fs.mount, full_label(g.full_in), pace(&g), sys::format_size(fs.avail));
        f.push(filling(sys::warn(format!("disk-growth:{}", fs.mount), message)));
    }

    // a filesystem out of inodes is as full as one out of space ("No space left on device"), whatever df -h shows
    let counting = |finding: Finding| {
        finding.with_details(vec![color::gray(&format!(
            "where the files are: sudo du --inodes -x --max-depth=2 {} | sort -n | tail -n 15",
            util::shell_single_quote(&fs.mount)
        ))])
    };
    let key = format!("inodes-full:{}", fs.mount);
    match fs.inode_pct {
        Some(p) if p >= 90 => f.push(counting(sys::fail(
            key,
            format!("{} inodes {}% used: too many small files (new files fail with \"No space left on device\")", fs.mount, p),
        ))),
        Some(p) if p >= 80 => f.push(counting(sys::warn(key, format!("{} inodes {}% used: many small files", fs.mount, p)))),
        _ => {}
    }
    f
}

/// Filesystems with damage that the kernel still writes to.
fn damage_findings(h: &Health) -> Vec<Finding> {
    let mut f = Vec::new();
    for m in h.mounts.iter().filter(|m| !m.kname.is_empty() && h.access(&m.point) != Access::Stopped && !h.gone(m)) {
        let key = format!("fs-errors:{}", m.kname);
        let mut details = evidence(h, &m.kname);
        if let Some(e) = h.ext4.iter().find(|e| e.kname == m.kname) {
            let at = if e.last > 0 { format!(", the last one on {}", sys::local_time(e.last)) } else { String::new() };
            let message =
                format!("{}: the kernel found damage in this filesystem ({} error(s) since it was last checked{})", m.point, e.count, at);
            // the kernel stops writing at the first error then: the log would say so, but it does not go back that far
            let log_missing = h.log.as_ref().is_none_or(|l| l.since > e.last);
            let may_be_stopped = e.last >= h.booted && m.has_shared("errors=remount-ro") && log_missing;
            if may_be_stopped {
                details.push("it is set to errors=remount-ro: most likely nothing can be written there since then".to_string());
            }
            details.extend(repair_steps(m));
            let finding = if h.recent(e.last) || may_be_stopped { sys::fail(key, message) } else { sys::warn(key, message) };
            f.push(finding.with_details(gray_lines(details)));
            continue;
        }
        // ext4 counts its errors: none means that a check repaired what the log still shows
        let damage = h.events_of(&m.kname).rfind(|e| e.what == What::Damage && h.recent(e.time));
        if let Some(e) = damage.filter(|_| !m.fstype.starts_with("ext")) {
            details.extend(repair_steps(m));
            let message = format!("{}: the kernel found damage in this filesystem, the last time on {}", m.point, sys::local_time(e.time));
            f.push(sys::fail(key, message).with_details(gray_lines(details)));
        }
    }
    f
}

/// Reads and writes that failed, and disks that had to be reset, one finding per disk.
fn disk_error_findings(h: &Health) -> Vec<Finding> {
    let Some(log) = &h.log else { return Vec::new() };
    let mut per_disk: BTreeMap<String, Vec<&Event>> = BTreeMap::new();
    for e in log.events.iter().filter(|e| matches!(e.what, What::Lost | What::Reset) && h.recent(e.time)) {
        if let Some(disk) = h.blocks.disk_of(&e.device) {
            per_disk.entry(disk).or_default().push(e);
        }
    }
    // a volume or an array on top of the failing disk reports the same errors again
    let named: Vec<String> = per_disk.keys().cloned().collect();
    per_disk.retain(|disk, _| !named.iter().any(|below| below != disk && h.blocks.uses(disk, below)));

    let mut f = Vec::new();
    for (disk, events) in &per_disk {
        let of = |what: What| events.iter().copied().filter(move |e| e.what == what);
        // "Buffer I/O error" repeats, for the filesystem, what the line about the disk said before it
        let mut lost: Vec<&Event> = of(What::Lost).filter(|e| !e.text.starts_with("Buffer ")).collect();
        if lost.is_empty() {
            lost = of(What::Lost).collect();
        }
        let resets: Vec<&Event> = of(What::Reset).collect();
        let Some(last) = lost.last().or(resets.last()).copied() else { continue };
        let at = sys::local_time(last.time);
        let (attached, holds) = (h.blocks.find(disk).is_some(), h.holds(disk));
        if !attached {
            // still mounted: the filesystem has a finding of its own
            if holds.is_empty() {
                f.push(sys::info(format!(
                    "{} had errors until {} and is not attached any more: taken away on purpose, or it died",
                    disk, at
                )));
            }
            continue;
        }
        let mut details = vec![format!("{} {}", at, util::printable(&last.text, 160))];
        if !holds.is_empty() {
            details.push(format!("it holds {}", holds.join(", ")));
        }
        let block = h.blocks.find(disk).filter(|b| !b.made_of.is_empty());
        let look = match block {
            Some(_) => format!(
                "the disks below it ({}) reported none, so it goes wrong in between: a thin pool that is full (sudo lvs -a), an array \
                 that stopped (cat /proc/mdstat)",
                h.blocks.disks(disk).join(", ")
            ),
            None if !h.real => "its storage belongs to the provider: ask them when it goes on".to_string(),
            None if has_smart(disk) => format!("a dying disk, its cable or its controller: sudo smartctl -a /dev/{}", disk),
            None if disk.starts_with("mmcblk") => "an SD card or eMMC that wears out: replace it".to_string(),
            None => format!("what is behind it: lsblk -s /dev/{}", disk),
        };
        let what = if block.is_some() { "volume" } else { "disk" };
        // dm-0 can be another volume after the next restart
        let key = format!("disk-errors:{}", block.filter(|b| !b.mapper.is_empty()).map_or(disk, |b| &b.mapper));
        if !lost.is_empty() {
            details.push("make a backup of what is on it now".to_string());
            details.push(look);
            let message =
                format!("{} {} had {} failed read(s) or write(s), the last one on {}", what, h.blocks.label(disk), lost.len(), at);
            f.push(sys::fail(key, message).with_details(gray_lines(details)));
            continue;
        }
        // one incident is many lines
        let mut minutes: Vec<i64> = resets.iter().map(|e| e.time / 60).collect();
        minutes.sort_unstable();
        minutes.dedup();
        details.push("nothing was lost, the kernel asked again; more of these come before a disk that fails".to_string());
        details.push(look);
        let message =
            format!("{} {} did not answer and was reset {} time(s), the last time on {}", what, h.blocks.label(disk), minutes.len(), at);
        let finding = if minutes.len() >= 3 { sys::fail(key, message) } else { sys::warn(key, message) };
        f.push(finding.with_details(gray_lines(details)));
    }
    f
}

fn raid_findings(h: &Health) -> Vec<Finding> {
    let mut f = Vec::new();
    for a in h.arrays.iter().filter(|a| !a.frame) {
        let (label, device) = (a.label(), format!("/dev/{}", a.name));
        let (made_for, now) = a.disks.unwrap_or((0, 0));
        let mut details: Vec<String> = Vec::new();
        if !a.failed.is_empty() {
            details.push(format!("failed: {}", a.failed.join(", ")));
        }
        let holds = h.holds(&a.name);
        if !holds.is_empty() {
            details.push(format!("it holds {}", holds.join(", ")));
        }
        details.push(format!("its disks: sudo mdadm --detail {}", device));
        if a.state != "active" {
            let message = format!("RAID {} does not run: its data is not available", label);
            f.push(sys::fail(format!("raid-inactive:{}", a.name), message).with_details(gray_lines(details)));
        } else if a.degraded() {
            let next = a.next_failure().map(|n| format!(", {}", n)).unwrap_or_default();
            let key = format!("raid-degraded:{}", a.name);
            f.push(match &a.busy {
                Some((what, _)) if what == "recovery" && a.waits => {
                    details.push("another array on the same disks is rebuilt first".to_string());
                    let message = format!("RAID {} runs with {} of {} disks and waits for its rebuild{}", label, now, made_for, next);
                    sys::warn(key, message).with_details(gray_lines(details))
                }
                Some((what, how)) if what == "recovery" => {
                    let message = format!("RAID {} is being rebuilt with {} of {} disks: {}{}", label, now, made_for, how, next);
                    sys::warn(key, message).with_details(gray_lines(details))
                }
                _ => {
                    details.push(format!(
                        "with a new disk, partitioned like the others: sudo mdadm --manage {} --add /dev/<partition>",
                        device
                    ));
                    let message = format!("RAID {} runs with {} of {} disks{}", label, now, made_for, next);
                    sys::fail(key, message).with_details(gray_lines(details))
                }
            });
        } else if !a.failed.is_empty() {
            details.push(format!("when it is replaced or not needed: sudo mdadm --manage {} --remove failed", device));
            let message = format!("RAID {} is complete, but a disk in it failed and a spare one took its place", label);
            f.push(sys::warn(format!("raid-failed-disk:{}", a.name), message).with_details(gray_lines(details)));
        } else {
            let busy = a.busy.as_ref().map(|(what, how)| format!(" ({}: {})", what, how)).unwrap_or_default();
            f.push(sys::ok(match a.disks {
                Some(_) => format!("RAID {}: {} of {} disks{}", label, now, made_for, busy),
                None => format!("RAID {} runs; at this level one failed disk loses its data", label),
            }));
        }
    }
    f
}

fn btrfs_and_zfs_findings(h: &Health) -> Vec<Finding> {
    let mut f = Vec::new();
    for mount in &h.btrfs.missing {
        let details = vec![format!("which one: sudo btrfs filesystem show {}", util::shell_word(mount))];
        let message = format!("{} (btrfs) runs without one of its disks", mount);
        f.push(sys::fail(format!("btrfs-missing-disk:{}", mount), message).with_details(gray_lines(details)));
    }
    for e in &h.btrfs.errors {
        let mount = util::shell_word(&e.mount);
        let counts = e.counts.iter().map(|(kind, n)| format!("{} {}", n, kind)).collect::<Vec<_>>().join(", ");
        let device = e.device.trim_start_matches("/dev/");
        let details = vec![
            format!("check all of it: sudo btrfs scrub start -B {}", mount),
            format!("the counters never start again by themselves: sudo btrfs device stats -z {}", mount),
        ];
        let message = format!("btrfs counted errors on {} ({}): {}", device, e.mount, counts);
        f.push(sys::warn(format!("btrfs-errors:{}", device), message).with_details(gray_lines(details)));
    }
    for mount in h.btrfs.read.iter().filter(|m| !h.btrfs.missing.contains(m) && !h.btrfs.errors.iter().any(|e| e.mount == **m)) {
        f.push(sys::ok(format!("btrfs counted no errors on the disks of {}", mount)));
    }
    match &h.zfs {
        Zfs::Pools(pools) if pools.is_empty() => f.push(sys::ok("ZFS: all pools are healthy")),
        Zfs::Pools(pools) => {
            for p in pools {
                let key = format!("zfs-pool:{}", p.name);
                let mut details: Vec<String> = Vec::new();
                if !p.status.is_empty() {
                    details.push(util::printable(&p.status, 160));
                }
                details.push(format!("what to do: sudo zpool status -v {}", p.name));
                let finding = if p.state == "ONLINE" {
                    sys::warn(key, format!("ZFS pool {} had errors", p.name))
                } else {
                    sys::fail(key, format!("ZFS pool {} is {}", p.name, p.state))
                };
                f.push(finding.with_details(gray_lines(details)));
            }
        }
        // (one that gave no answer is named with everything that could not be read)
        Zfs::Silent | Zfs::Unused => {}
    }
    f
}

fn smart_findings(h: &Health) -> Vec<Finding> {
    let (disks, quiet) = match &h.smart {
        SmartState::Read(disks, quiet) => (disks, quiet),
        SmartState::NoTool if h.blocks.0.iter().any(|b| b.bytes > 0 && has_smart(&b.name)) => {
            return vec![sys::info("the health the disks report (SMART) is not read: sudo apt install smartmontools")];
        }
        SmartState::Virtual | SmartState::NoTool | SmartState::NeedsRoot => return Vec::new(),
    };
    let mut f = Vec::new();
    let (mut healthy, mut silent) = (Vec::new(), Vec::new());
    for d in disks {
        let look = format!("all it says: sudo smartctl -a {}", d.args);
        let before = f.len();
        let sectors: Vec<String> =
            [(d.waiting, "can't be read now"), (d.unreadable, "read error(s) it could not repair"), (d.replaced, "replaced")]
                .iter()
                .filter(|(n, _)| *n > 0)
                .map(|(n, what)| format!("{} {}", n, what))
                .collect();
        let sectors = sectors.join(", ");
        if d.critical == Smart::TOO_HOT {
            let message = format!("disk {} is too hot, or was when it was last asked (SMART)", d.name);
            f.push(sys::warn(format!("smart-hot:{}", d.name), message).with_details(gray_lines(vec![look.clone()])));
        } else if d.passed == Some(false) || d.critical != 0 {
            let mut details = vec!["make a backup of what is on it now, and have it replaced".to_string()];
            if !sectors.is_empty() {
                details.push(format!("bad sectors: {}", sectors));
            }
            details.push(look);
            let message = format!("disk {} says that it is failing (SMART)", d.name);
            f.push(sys::fail(format!("smart-failed:{}", d.name), message).with_details(gray_lines(details)));
            // it has to go: how worn it is does not matter any more
            continue;
        }
        if d.waiting > 0 || d.unreadable > 0 || d.replaced >= 10 {
            let details =
                vec!["the count matters less than whether it grows: a disk that gets more of them is failing".to_string(), look.clone()];
            let message = format!("disk {} has bad sectors (SMART): {}", d.name, sectors);
            f.push(sys::warn(format!("smart-sectors:{}", d.name), message).with_details(gray_lines(details)));
        }
        if let Some(worn) = d.worn.filter(|w| *w >= 90) {
            let message = format!("disk {} has used {}% of the writes it is made for (SMART)", d.name, worn);
            f.push(sys::warn(format!("smart-worn:{}", d.name), message).with_details(gray_lines(vec![look])));
        }
        match d.passed {
            _ if f.len() > before => {}
            Some(_) if d.replaced > 0 => healthy.push(format!("{} ({} sector(s) replaced)", d.name, d.replaced)),
            Some(_) => healthy.push(d.name.clone()),
            None => silent.push(d.name.clone()),
        }
    }
    if !healthy.is_empty() {
        f.push(sys::ok(format!("SMART: {} report(s) good health", healthy.join(", "))));
    }
    if !silent.is_empty() {
        f.push(sys::info(format!("SMART: nothing from {} (behind a RAID controller or a USB adapter)", silent.join(", "))));
    }
    // an empty card reader is no disk
    let empty = |name: &str| h.blocks.find(name).is_some_and(|b| b.bytes == 0);
    let who = |why: Quiet| {
        let names = quiet.iter().filter(|(name, q)| *q == why && !empty(name)).map(|(name, _)| name.as_str());
        Some(names.collect::<Vec<_>>().join(", ")).filter(|names| !names.is_empty())
    };
    if let Some(names) = who(Quiet::Asleep) {
        f.push(sys::unchecked(format!("SMART: not asked: {} (asleep; sudo smartctl -a /dev/<disk> starts it up)", names)));
    }
    if let Some(names) = who(Quiet::Silent) {
        let look = "a disk that hangs, its cable or its controller: sudo smartctl -a /dev/<disk> says more";
        f.push(sys::unchecked(format!("SMART: no answer from {} ({})", names, look)));
    }
    f
}

/// How the space of deleted files comes back.
fn restart_hint(d: &Deleted) -> String {
    match &d.owner {
        memory::Owner::Container { now: Some(c), .. } => {
            format!("a restart frees the space: docker restart {}", util::shell_word(&c.name))
        }
        memory::Owner::Service { unit, .. } if unit == "docker.service" => {
            "a restart frees the space (the containers restart too, unless live-restore is on): sudo systemctl restart docker".to_string()
        }
        memory::Owner::Service { unit, .. } => format!("a restart frees the space: sudo systemctl restart {}", util::shell_word(unit)),
        _ => format!("the space is free when {} ends or is started again (PID {}: ps -fp {})", d.process, d.pid, d.pid),
    }
}

fn deleted_findings(s: &DiskState, h: &Health) -> Vec<Finding> {
    let mut f = Vec::new();
    for d in h.deleted.iter().flatten() {
        let Some(fs) = s.filesystems.iter().find(|f| f.mount == d.mount) else { continue };
        let share = d.bytes >= fs.size / 20;
        if !share && d.bytes < DELETED_LARGE {
            continue;
        }
        let details = vec![format!("the largest: {} ({}, PID {})", util::printable(&d.file, 160), d.process, d.pid), restart_hint(d)];
        let message = format!(
            "{} keeps {} of deleted files open on {}: df counts them, du can't find them",
            d.owner.label(),
            sys::format_size(d.bytes),
            d.mount
        );
        let finding = if share || fs.used_pct() >= 80 {
            sys::warn(format!("deleted-open:{}:{}", d.owner.key(), d.mount), message)
        } else {
            sys::info(message)
        };
        f.push(finding.with_details(gray_lines(details)));
    }
    f
}

/// The disks themselves: errors, damage, RAID, SMART, and space that only a restart gives back.
fn health_findings(s: &DiskState, h: &Health) -> Vec<Finding> {
    let mut f = Vec::new();
    let mut unread: Vec<&str> = Vec::new();
    if let Some(kind) = &h.container {
        f.push(sys::info(format!("disk errors, RAID and SMART are checked on the host of this container, not in it ({})", kind)));
    } else {
        let damage = damage_findings(h);
        let errors = disk_error_findings(h);
        match &h.log {
            // (a filesystem the kernel gave up on is in the log too, and has a finding of its own)
            Some(log) if errors.is_empty() && damage.is_empty() && s.filesystems.iter().all(|fs| access_finding(fs, h).is_none()) => {
                let since = sys::local_time(log.since.max(h.now - LOG_DAYS * DAY));
                f.push(sys::ok(format!("no disk errors in the kernel log since {}", since)));
            }
            Some(_) => {}
            None => unread.push("disk errors in the kernel log"),
        }
        f.extend(errors);
        f.extend(damage);
        f.extend(raid_findings(h));
        f.extend(btrfs_and_zfs_findings(h));
        f.extend(smart_findings(h));
        if h.smart == SmartState::NeedsRoot {
            unread.push("the health the disks report (SMART)");
        }
        if s.filesystems.iter().any(|f| f.fstype == "btrfs" && !h.btrfs.read.contains(&f.mount)) {
            unread.push("the error counters of btrfs");
        }
        if h.zfs == Zfs::Silent {
            unread.push("the state of the ZFS pools");
        }
    }
    match &h.deleted {
        Some(_) => f.extend(deleted_findings(s, h)),
        None => unread.push("deleted files that still use space"),
    }
    if !unread.is_empty() {
        let why = if h.root { "" } else { " without root" };
        f.push(sys::unchecked(format!("could not be read{}: {}", why, unread.join(", "))));
    }
    f
}

/// What could be deleted, or uses much space.
fn space_findings(s: &DiskState) -> Vec<Finding> {
    let mut f = Vec::new();
    // a cache of 600M is no weakness on a disk with 500G free
    let freeable = |key: &str, dir: &str, bytes: u64, message: String, fix: &str| {
        if s.worth_freeing(dir, bytes) { sys::warn(key, message).with_fix(fix) } else { sys::info(format!("{} ({})", message, fix)) }
    };
    if let Some(c) = s.apt_cache
        && c > 500 * MIB
    {
        f.push(freeable("apt-cache", updates::APT_CACHE_DIR, c, format!("apt cache uses {}", sys::format_size(c)), FIX));
    }
    if !s.unused.remove.is_empty() {
        f.push(sys::info(format!("{} unused package(s), old kernels included ({})", s.unused.remove.len(), FIX)));
    }
    if s.logs_timed_out {
        f.push(sys::unchecked(format!(
            "the files in /var/log could not be looked through within {}s: a mount below it that hangs? (look for it: findmnt -t \
             nfs,nfs4,cifs,fuse.sshfs)",
            sys::FOLDER_SECS
        )));
    } else if s.rotated_logs > 500 * MIB {
        f.push(sys::info(format!("rotated logs use {} ({} --rotated-logs yes)", sys::format_size(s.rotated_logs), FIX)));
    }
    if let Some(c) = s.coredumps
        && c > 100 * MIB
    {
        let finding = freeable("core-dumps", COREDUMP_DIR, c, format!("core dumps use {}", sys::format_size(c)), FIX);
        f.push(finding.with_details(gray_lines(vec!["which programs crashed: sudo coredumpctl list".to_string()])));
    }
    if let Some(j) = s.journal
        && j > 1024 * MIB
    {
        f.push(sys::info(format!("journal uses {} (see sq linux journal review)", sys::format_size(j))));
    }
    if let Some(d) = &s.docker {
        if d.prunable() > 1024 * MIB {
            let message = format!("Docker: {} reclaimable ({})", sys::format_size(d.prunable()), d.prunable_parts());
            f.push(freeable("docker-waste", "/var/lib/docker", d.prunable(), message, &format!("{} --docker yes", FIX)));
        }
        // Volumes hold data (databases, uploads): report only, never part of the cleanup.
        if d.volumes > 100 * MIB {
            f.push(sys::info(format!(
                "Docker: {} in volumes no container uses (sq never deletes volumes: check `docker volume ls -f dangling=true`, then `docker volume rm <name>`)",
                sys::format_size(d.volumes)
            )));
        }
    }
    f
}

fn review(s: &DiskState, h: &Health) -> Vec<Finding> {
    let mut f: Vec<Finding> = s.filesystems.iter().flat_map(|fs| usage_findings(fs, h)).collect();
    if s.df_timed_out {
        let message = format!(
            "df gave no answer within {}s: a mount that hangs? (look for it: findmnt -t nfs,nfs4,cifs,fuse.sshfs)",
            DF_TIMEOUT_SECS
        );
        f.push(sys::warn("mount-hangs", message));
    } else if s.filesystems.is_empty() {
        f.push(sys::info("df returned no filesystems"));
    }
    f.extend(health_findings(s, h));
    f.extend(space_findings(s));
    f
}

/// Review entry used by `sq linux review` (all topics).
pub fn collect_review() -> Vec<Finding> {
    let state = load_state();
    review(&state, &load_health(&state))
}

// ---------------------------------------------------------------------------------------------------------------------
// Show (pure)
// ---------------------------------------------------------------------------------------------------------------------

fn pct_label(pct: u32) -> String {
    let s = format!("{}%", pct);
    if pct >= 90 {
        color::red(&s)
    } else if pct >= 80 {
        color::yellow(&s)
    } else {
        s
    }
}

fn render_show(s: &DiskState, h: &Health) -> String {
    let mut lines = vec![format!("{} {}", color::bold_green("disk"), color::gray("filesystems, their health & space users"))];
    let rows: Vec<Vec<String>> = s
        .filesystems
        .iter()
        .map(|f| {
            let access = match h.access(&f.mount) {
                _ if f.broken.is_some() => color::red(" can't be read"),
                Access::Writable => String::new(),
                Access::ReadOnly => color::gray(" read-only"),
                Access::Stopped | Access::NotAsConfigured => color::red(" READ-ONLY"),
            };
            vec![
                f.mount.clone(),
                format!("{}{}", color::gray(&f.fstype), access),
                sys::format_size(f.size),
                sys::format_size(f.used),
                sys::format_size(f.avail),
                pct_label(f.used_pct()),
                f.inode_pct.map(pct_label).unwrap_or_else(|| color::gray("-")),
            ]
        })
        .collect();
    lines.extend(sys::table(&["mount", "type", "size", "used", "avail", "use%", "inodes"], &rows));

    let mut notes: Vec<String> = health_findings(s, h).iter().map(|f| format!("  {} {}", f.level.mark(), f.message)).collect();
    for fs in s.filesystems.iter().filter(|f| h.access(&f.mount) == Access::Writable) {
        if let Some(g) = forecast(&h.samples, fs, h.now) {
            let full = format!("full {} at this pace", full_label(g.full_in));
            let full = if g.full_in < FULL_SOON_DAYS { color::yellow(&full) } else { full };
            notes.push(format!(
                "  {} {} grew by {} a day over the last {} days: {}",
                sys::Level::Info.mark(),
                fs.mount,
                sys::format_size(g.pace),
                g.over,
                full
            ));
        }
    }
    if !notes.is_empty() {
        lines.push(String::new());
        lines.extend(notes);
    }
    lines.push(String::new());

    let size = |v: Option<u64>| v.map(sys::format_size).unwrap_or_else(|| color::gray("unknown"));
    let mut users: Vec<Vec<String>> = vec![
        vec!["journal".into(), size(s.journal), color::gray("sq linux journal clean")],
        vec!["apt cache".into(), size(s.apt_cache), color::gray(FIX)],
        vec![
            "unused packages".into(),
            if s.unused_unknown.is_some() { color::gray("unknown") } else { s.unused.remove.len().to_string() },
            color::gray(FIX),
        ],
        vec!["/var/log".into(), size(s.var_log), String::new()],
        vec![
            "rotated logs".into(),
            size((!s.logs_timed_out).then_some(s.rotated_logs)),
            color::gray(&format!("{} --rotated-logs yes", FIX)),
        ],
        vec!["core dumps".into(), size(s.coredumps), color::gray(FIX)],
    ];
    match (&s.docker, s.docker_installed) {
        (Some(d), _) => {
            let mut notes = vec![format!("{} reclaimable", sys::format_size(d.prunable()))];
            if d.volumes > 0 {
                notes.push(format!("{} in unused volumes", sys::format_size(d.volumes)));
            }
            users.push(vec![
                "docker".into(),
                format!("{} {}", sys::format_size(d.total), color::gray(&format!("({})", notes.join(" · ")))),
                color::gray(&format!("{} --docker yes", FIX)),
            ])
        }
        (None, true) => users.push(vec!["docker".into(), color::gray("unknown (needs root or the docker group)"), String::new()]),
        (None, false) => {}
    }
    lines.extend(sys::table(&["space user", "size", "cleanup"], &users));
    lines.join("\n")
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
        Some("clean") => run_clean(&args[1..]),
        // options without an action belong to the default one: `sq linux disk --no-sudo`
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
    let state = load_state();
    util::print(render_show(&state, &load_health(&state)));
}

fn run_review(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &[], sys::REVIEW_FLAGS);
    if opts.help {
        return print_help();
    }
    sys::require_linux(false);
    sys::prepare_root_reads(opts.has("--no-sudo"));
    sys::finish_topic_review("disk", collect_review(), &opts);
}

/// One cleanup step: asked with a yes/no prompt (or a size for the journal), then run as `cmds`.
struct Step {
    flag: &'static str,
    label: &'static str,
    about: String,
    default: &'static str,
    cmds: Vec<String>,
    why: &'static str,
    breaks: &'static str,
    advice: &'static str,
    ask: &'static str,
}

/// The containers `docker system prune` deletes, one row each, before anyone says yes to it. `None`: Docker did not say.
fn stopped_lines(containers: Option<&[docker::Container]>, now: i64) -> Vec<String> {
    let Some(containers) = containers else {
        return vec![format!(
            "{} the stopped containers it deletes could not be listed: look first with docker ps -a --filter status=exited",
            color::yellow("⚠")
        )];
    };
    let mut stopped: Vec<&docker::Container> = containers.iter().filter(|c| !c.running).collect();
    if stopped.is_empty() {
        return Vec::new();
    }
    stopped.sort_by(|a, b| a.name.cmp(&b.name));
    let ended = |c: &docker::Container| match c.finished {
        Some(t) => format!("{} {}", sys::local_time(t), color::gray(&format!("({})", sys::ago(now - t)))),
        None => "never started".to_string(),
    };
    let rows: Vec<Vec<String>> =
        stopped.iter().map(|c| vec![c.name.clone(), c.image.clone(), ended(c), color::gray(c.compose_hint().trim())]).collect();
    let mut lines = vec![format!(
        "{} {} stopped container(s) go with the docker step, and every file written inside them (volumes stay):",
        color::yellow("⚠"),
        stopped.len()
    )];
    lines.extend(sys::table(&["container", "image", "ended", ""], &rows));
    lines.push(format!(
        "  {}",
        color::gray("to keep the files of one: docker cp <container>:/path . ; to keep one itself: docker start <container>")
    ));
    lines
}

/// The networks it deletes that nothing brings back.
fn network_lines(names: &[String]) -> Vec<String> {
    if names.is_empty() {
        return Vec::new();
    }
    let text = format!(
        "{} network(s) made by hand go too, as no running container uses them: {}. A compose file that names one as external fails until \
         it is there again (docker network create)",
        names.len(),
        names.join(", ")
    );
    sys::bullet(0, &color::yellow("⚠"), &text)
}

/// Why the prune must not run after all: it would delete a container that nobody saw in the question. `named`: the ids
/// of the ones that were in it. `None`: go ahead.
fn unnamed_stopped(named: &[String], containers: Option<&[docker::Container]>) -> Option<String> {
    let Some(containers) = containers else {
        return Some("Docker does not say which containers are stopped now".to_string());
    };
    let new: Vec<&str> = containers.iter().filter(|c| !c.running && !named.contains(&c.id)).map(|c| c.name.as_str()).collect();
    (!new.is_empty()).then(|| format!("Stopped since the question, so it was not in the list: {}", new.join(", ")))
}

fn plan_steps(s: &DiskState) -> Vec<Step> {
    let mut steps = Vec::new();
    if s.apt_cache.unwrap_or(0) >= MIB {
        steps.push(Step {
            flag: "--apt-cache",
            label: "apt cache",
            about: format!("delete downloaded .deb files ({})", sys::format_size(s.apt_cache.unwrap_or(0))),
            default: "yes",
            cmds: vec![sys::sudo(updates::APT_CLEAN_CMD)],
            why: "apt keeps every package it downloaded; they're only needed to reinstall without downloading again",
            breaks: "nothing: apt downloads a package again when it needs it",
            advice: "yes",
            ask: "delete them (apt-get clean)?",
        });
    }
    if s.unused.remove.is_empty() && !s.unused.keep.is_empty() {
        steps.push(Step {
            flag: "--autoremove",
            label: "unused packages",
            about: "mark the packages listed above as wanted (apt-mark manual): nothing is removed".to_string(),
            default: "yes",
            cmds: s.unused.commands(),
            why: "apt counts them as unused, because they came in with a package that is gone: the next apt autoremove, by anybody, \
                  would remove them",
            breaks: "nothing",
            advice: "yes",
            ask: "mark them as wanted?",
        });
    } else if !s.unused.commands().is_empty() {
        steps.push(Step {
            flag: "--autoremove",
            label: "unused packages",
            about: format!("remove the {} unused package(s) listed above, old kernels included", s.unused.remove.len()),
            default: "yes",
            cmds: s.unused.commands(),
            why: "nothing installed needs them; old kernels alone can take hundreds of MB in /boot and /lib/modules",
            breaks: "a program you started to use by hand although it only came in with another one; its settings and data \
                     stay (no --purge), and the running kernel is kept",
            advice: "yes, after a look at the list; for one you want to keep: sudo apt-mark manual <package>",
            ask: "remove them (apt-get autoremove)?",
        });
    }
    if s.rotated_logs >= MIB {
        steps.push(Step {
            flag: "--rotated-logs",
            label: "rotated logs",
            about: format!(
                "delete old rotated logs in /var/log: *.gz, *.xz, *.1, *-20261213, *.old … ({}). Left alone: what changed in the last \
                 24 hours, who logged in and who used sudo (auth.log, wtmp, btmp, lastlog), the audit trail (/var/log/audit) and \
                 other disks mounted below /var/log",
                sys::format_size(s.rotated_logs)
            ),
            default: "no",
            cmds: vec![sys::sudo(&format!("{} -delete", rotated_logs_find()))],
            why: "old logs only matter when you look into something that happened back then",
            breaks: "you can no longer read those older logs (logrotate deletes them anyway after its rotate count)",
            advice: "no, unless the disk is nearly full",
            ask: "delete them?",
        });
    }
    if s.coredumps.unwrap_or(0) >= MIB {
        steps.push(Step {
            flag: "--coredumps",
            label: "core dumps",
            about: format!("delete crash dumps in {} ({})", COREDUMP_DIR, sys::format_size(s.coredumps.unwrap_or(0))),
            default: "yes",
            cmds: vec![sys::sudo(&format!("find {} -type f -delete", COREDUMP_DIR))],
            why: "a core dump is only useful to debug the crash that wrote it",
            breaks: "you can't debug those crashes from their dumps anymore",
            advice: "yes, unless you are debugging a crash right now",
            ask: "delete them?",
        });
    }
    if let Some(d) = &s.docker
        && d.prunable() >= MIB
    {
        let other = d.other.as_ref().map(|other| format!(". Not touched: {}", other)).unwrap_or_default();
        steps.push(Step {
            flag: "--docker",
            label: "docker",
            about: format!(
                "delete all stopped containers, unused networks, all build cache and every image no container uses ({}: {}). \
                 Images are pulled or built again when needed; volumes are kept{}",
                sys::format_size(d.prunable()),
                d.prunable_parts(),
                other
            ),
            default: "no",
            cmds: vec![d.prune.clone()],
            why: "unused images and build cache often take several GB",
            breaks: "what a stopped container wrote inside itself, not into a volume, is lost, and its logs too; the next deploy \
                     pulls or builds those images again (slower, needs the network)",
            advice: "yes when the disk is short, you need none of the stopped containers and the images can be pulled again; no for \
                     images you can't rebuild",
            ask: "prune Docker (docker system prune -a)?",
        });
    }
    steps
}

fn root_avail(fs: &[Filesystem]) -> BTreeMap<String, u64> {
    fs.iter().map(|f| (f.mount.clone(), f.avail)).collect()
}

fn run_clean(args: &[String]) {
    let opts =
        sys::parse_or_exit(CMD, args, &["--apt-cache", "--autoremove", "--journal", "--rotated-logs", "--coredumps", "--docker"], &[]);
    if opts.help {
        return print_help();
    }
    let real = sys::require_linux(opts.dry_run);
    let state = if real {
        sys::prepare_root_reads(false);
        load_state()
    } else {
        DiskState {
            apt_cache: Some(300 * MIB),
            unused: Unused { remove: vec!["(preview)".into()], ..Default::default() },
            journal: Some(500 * MIB),
            rotated_logs: 50 * MIB,
            ..Default::default()
        }
    };
    for fs in &state.filesystems {
        println!("{}  {} {}% used · {} free", color::bold_green("disk"), fs.mount, fs.used_pct(), sys::format_size(fs.avail));
    }
    if let Some(why) = &state.unused_unknown {
        println!("{} which packages are unused can't be told, so none is removed: {}", color::yellow("⚠"), why);
    }
    if !state.unused.lines().is_empty() {
        println!("unused packages:");
        util::print(state.unused.lines().join("\n"));
    }

    let mut cmds: Vec<String> = Vec::new();
    let mut journal_notes: Vec<String> = Vec::new();
    let mut named: Vec<String> = Vec::new();
    let steps = plan_steps(&state);
    let offered = !steps.is_empty();
    let journal_asked = state.journal.is_some_and(|j| j > MIB);
    let keys: Vec<&str> = steps.iter().map(|s| s.flag).chain(journal_asked.then_some("--journal")).collect();
    sys::begin_questions(&opts, &keys);
    for step in steps {
        // named before the answer, also when a script gives it: what is inside a stopped container is gone for good
        let may_run = opts.value(step.flag).map_or(!opts.yes, |v| !v.eq_ignore_ascii_case("no"));
        if step.flag == "--docker" && may_run {
            let containers = docker::list_containers();
            named = containers.iter().flatten().filter(|c| !c.running).map(|c| c.id.clone()).collect();
            let mut lines = stopped_lines(containers.as_deref(), sys::epoch_now() as i64);
            lines.extend(network_lines(&docker::handmade_networks()));
            if !lines.is_empty() {
                lines.extend(docker::elsewhere_lines());
                println!();
                util::print(lines.join("\n"));
            }
        }
        let Some(v) = sys::resolve_value(
            &opts,
            &PromptSpec {
                flag: step.flag,
                label: step.label,
                about: &step.about,
                hint: "yes, no",
                default: step.default.into(),
                kind: ValueKind::Choice(YES_NO),
                optional: false,
                why: step.why,
                breaks: step.breaks,
                advice: step.advice,
                ask: step.ask,
                ..Default::default()
            },
        ) else {
            return sys::cancelled();
        };
        if v == "yes" {
            cmds.extend(step.cmds);
        }
    }
    if let Some(j) = state.journal
        && j > MIB
    {
        let log = if real { journal::load_state() } else { journal::JournalState::default() };
        let target = journal::clean_target(&log);
        let too_big = sys::parse_size(&target).is_some_and(|t| t < j);
        let default = if too_big { target.as_str() } else { "-" };
        let advice = if too_big {
            format!("{}: its limit, or enough for this disk; less only when the space is needed today", target)
        } else {
            "- (leave it): it is no bigger than it should be; a size only when the space is needed today".to_string()
        };
        let Some(size) = sys::resolve_value(
            &opts,
            &PromptSpec {
                flag: "--journal",
                label: "journal",
                about: "delete the oldest files of the system log until it takes at most this much. Whole files go; the ones \
                        being written (the newest lines) stay",
                hint: "200M, 500M, 1G   ('-' = leave it)",
                default: default.into(),
                kind: ValueKind::Size,
                optional: true,
                now: journal::usage_label(&log),
                why: "frees space right away; for a lasting limit: sq linux journal update",
                breaks: "the oldest log lines are gone: a break-in is often noticed weeks later, and then they are missing",
                advice: &advice,
                ask: "shrink the journal to?",
            },
        ) else {
            return sys::cancelled();
        };
        let plan = journal::plan_clean(&log, &size, "-");
        if size != "-" && plan.cmds.is_empty() {
            println!("{} journal: nothing to delete", color::gray("·"));
            journal::print_notes(&plan.notes);
        }
        journal_notes = if plan.cmds.is_empty() { Vec::new() } else { plan.notes };
        cmds.extend(plan.cmds);
    }

    sys::print_answers();
    // a step asked for by flag that has (next to) nothing to free is not planned: say so, a flag is not ignored in silence
    for flag in ["--apt-cache", "--autoremove", "--rotated-logs", "--coredumps", "--docker"] {
        if opts.value(flag).is_some_and(|v| v == "yes") && !keys.contains(&flag) {
            let why = match flag {
                "--autoremove" if state.unused_unknown.is_some() => "which packages are unused can't be told",
                "--autoremove" => "no unused packages",
                "--rotated-logs" if state.logs_timed_out => "the files there could not be looked through in time",
                "--docker" if state.docker.is_none() && state.docker_installed => "Docker did not say what it uses",
                _ => "less than 1M to free there",
            };
            println!("{} {}: {}, skipped", color::gray("·"), flag, why);
        }
    }
    if cmds.is_empty() {
        println!();
        // (a log that is no bigger than it should be is nothing to clean)
        return if offered { sys::nothing_chosen() } else { println!("{} nothing to clean", color::green("✓")) };
    }
    println!();
    println!("will run:");
    for c in &cmds {
        println!("  {}", color::yellow(c));
        if c.contains("--vacuum-size=") {
            journal::print_notes(&journal_notes);
        }
    }
    if !sys::confirm_apply(&opts, "run these commands now?") {
        return;
    }
    // a user's own Docker needs no root
    if cmds.iter().any(|c| c.contains("sudo ")) && !sys::sudo_validate() {
        std::process::exit(1);
    }
    let before = root_avail(&state.filesystems);
    let mut skipped = false;
    // apt's own steps: nobody else at work, and still the packages that were shown
    let of_apt: Vec<String> = [vec![sys::sudo(updates::APT_CLEAN_CMD)], state.unused.commands()].concat();
    if cmds.iter().any(|c| of_apt.contains(c)) {
        let removes = cmds.iter().any(|c| state.unused.commands().contains(c));
        let problem = match updates::wait_until_free() {
            Err(who) => Some(format!("{} is still working on them", who)),
            Ok(()) if removes => state.unused.check_again().err(),
            Ok(()) => None,
        };
        if let Some(why) = problem {
            eprintln!("{} packages: nothing deleted there. {}", color::bold_red("✗"), why);
            eprintln!("  look at it again: {}", color::yellow("sq linux updates clean"));
            cmds.retain(|c| !of_apt.contains(c));
            skipped = true;
        }
    }
    history::stays("what was deleted is gone");
    for c in &cmds {
        if state.docker.as_ref().is_some_and(|d| d.prune == *c)
            && let Some(why) = unnamed_stopped(&named, docker::list_containers().as_deref())
        {
            eprintln!("{} docker: nothing deleted there. {}", color::bold_red("✗"), why);
            eprintln!("  look at it again: {}", color::yellow(&format!("{} --docker yes", FIX)));
            skipped = true;
            continue;
        }
        if !sys::run_shown(c) {
            eprintln!("{} command failed: {}", color::bold_red("error:"), c);
            std::process::exit(1);
        }
    }
    println!();
    for fs in read_filesystems().unwrap_or_default() {
        let freed = fs.avail.saturating_sub(before.get(&fs.mount).copied().unwrap_or(fs.avail));
        println!(
            "{} {} {}% used · {} free (freed {})",
            color::green("✓"),
            fs.mount,
            fs.used_pct(),
            sys::format_size(fs.avail),
            sys::format_size(freed)
        );
    }
    if skipped {
        std::process::exit(1);
    }
}

pub fn print_help() {
    let actions = color::bold_green("actions:");
    let checks = color::bold_green("what review looks at:");
    let clean_opts = color::bold_green("clean options:");
    let common = color::bold_green("common options:");
    let examples = color::bold_green("examples:");
    util::print(format!(
        r#"
info : filesystem & inode usage, the health of the disks, the usual space users, and a guided cleanup
usage: sq linux disk [show|review|clean] [options]

{actions}
  show      (default) every local filesystem (size, used, free, inodes), the health of the disks, and the space
            users: journal, apt cache, unused packages, /var/log, rotated logs, core dumps, docker
  review    warn at 80% / fail at 90% per filesystem and inodes (with the command that shows what fills it),
            the checks below, big caches, dumps and Docker waste (a warning only when they matter on this disk)
  clean     asks about each step that has something to free, then shows the space freed

{checks}
  read-only          a filesystem the kernel stopped writing to after an error, or mounted read-only although
                     /etc/fstab does not ask for it; ISO files, snaps and mounts with ro in fstab are fine
  disk errors        failed reads and writes, and disks that had to be reset, in the kernel log of the last
                     {LOG_DAYS} days; damage that ext4, XFS, btrfs or FAT found in a filesystem
  RAID               arrays that miss a disk, are being rebuilt or do not run (/proc/mdstat), the error
                     counters of btrfs, the state of ZFS pools
  SMART              what the disks say about their own health: only on real hardware, with smartmontools
  deleted files      files that were deleted but are still open: df counts them, du can't find them
  growth             a warning when a filesystem is full in less than {FULL_SOON_DAYS} days at the pace of the last weeks. It
                     needs a week of daily notes ({USAGE_LOG}, written by sq linux watch)

{clean_opts}
  --apt-cache <yes|no>      apt-get clean                                   (default: yes)
  --autoremove <yes|no>     packages apt no longer needs, old kernels too   (default: yes)
  --journal <size|->        journalctl --vacuum-size=<size>: the oldest files of the system log go until it takes
                            at most this much, the newest lines stay        (default: its limit, or the size
                            sq linux journal suggests for this disk; '-' = skip)
  --rotated-logs <yes|no>   delete rotated logs in /var/log: *.gz *.xz *.zst *.bz2, *.1 … *.99, *-YYYYMMDD, *.old
                            (not what changed in the last 24 hours; not auth.log, wtmp, btmp, lastlog and sudo
                            logs: who logged in; not /var/log/audit, not other disks)       (default: no)
  --coredumps <yes|no>      delete /var/lib/systemd/coredump files          (default: yes)
  --docker <yes|no>         docker system prune -a -f: every image no container uses, the build cache, unused networks,
                            and all stopped containers with the files inside them; it names them first, and deletes
                            nothing when another one stopped by then (keeps volumes)     (default: no)

{common}
  -y, --yes          no prompts: use flag values or defaults and run without confirmation
  --dry-run          preview and stop (also runs on macOS)
  --no-sudo          show/review: never ask for the sudo password (sizes may be incomplete, and the kernel log,
                     deleted files and SMART are not read)
  -h, --help         show this help message

note: network shares (NFS, CIFS) are not listed: their space is the other server's, and one whose server
      is gone would make df hang (df is given {DF_TIMEOUT_SECS}s at most).

{examples}
  sq linux disk
  sq linux disk review
  sq linux disk clean
  sq linux disk clean --docker yes --rotated-logs yes -y"#
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use sys::Level;

    const NOW: i64 = 1_798_121_100;
    const GIB: u64 = 1024 * MIB;

    fn keyed<'a>(f: &'a [Finding], key: &str) -> Option<&'a Finding> {
        f.iter().find(|x| x.key == key)
    }

    /// The findings that need attention, by name.
    fn open_keys(f: &[Finding]) -> Vec<&str> {
        f.iter().filter(|x| x.is_open()).map(|x| x.key.as_str()).collect()
    }

    fn details(f: &Finding) -> String {
        super::super::finding::plain(&f.details.join("\n"))
    }

    /// A healthy server that could be read completely.
    fn healthy() -> Health {
        Health {
            now: NOW,
            booted: NOW - 20 * DAY,
            root: true,
            log: Some(KernelLog { since: NOW - LOG_DAYS * DAY, events: Vec::new() }),
            deleted: Some(Vec::new()),
            ..Default::default()
        }
    }

    fn filesystem(mount: &str, fstype: &str, size: u64, used: u64) -> Filesystem {
        Filesystem {
            source: format!("/dev/{}", mount.len()),
            fstype: fstype.into(),
            size,
            used,
            avail: size - used,
            mount: mount.into(),
            ..Default::default()
        }
    }

    const DF_TK: &str = "Filesystem     Type     1024-blocks     Used Available Capacity Mounted on
udev           devtmpfs     1000000        0   1000000       0% /dev
tmpfs          tmpfs         200000      800    199200       1% /run
/dev/vda1      ext4        25000000 22800000   1000000      96% /
/dev/vda15     vfat          126678    10900    115778       9% /boot/efi
/dev/vda1      ext4        25000000 22800000   1000000      96% /var/lib/docker/volumes/x
overlay        overlay     25000000 22800000   1000000      96% /var/lib/docker/overlay2/abc/merged
";
    const DF_I: &str = "Filesystem      Inodes  IUsed   IFree IUse% Mounted on
/dev/vda1      1600000 1500000  100000   94% /
/dev/vda15           0       0       0     - /boot/efi
";

    #[test]
    fn test_parse_df_filters_and_inodes() {
        let fs = parse_df(DF_TK, DF_I);
        assert_eq!(fs.iter().map(|f| f.mount.as_str()).collect::<Vec<_>>(), vec!["/", "/boot/efi"]);
        assert_eq!(fs[0].used_pct(), 96);
        assert_eq!(fs[0].inode_pct, Some(94));
        assert_eq!(fs[1].inode_pct, None);
        assert_eq!(fs[0].avail, 1_000_000 * 1024);
    }

    #[test]
    fn test_parse_df_container_overlay_root() {
        let tk = "Filesystem Type 1024-blocks Used Available Capacity Mounted on\noverlay overlay 100 50 50 50% /\n/dev/vda1 ext4 100 50 50 50% /etc/hosts\n";
        let fs = parse_df(tk, "");
        assert_eq!(fs.iter().map(|f| f.mount.as_str()).collect::<Vec<_>>(), vec!["/", "/etc/hosts"]);
    }

    #[test]
    fn test_real_disks_below_docker_and_full_data_disks() {
        // a disk of its own for Docker's volumes is a filesystem like any other; a container's mounts are not
        let tk = "Filesystem     Type     1024-blocks     Used Available Capacity Mounted on
/dev/vda1      ext4        25000000 10000000  15000000      40% /
/dev/vdb1      ext4        50000000 47000000   3000000      94% /var/lib/docker/volumes
/dev/vdc1      xfs         50000000 46000000   4000000      92% /srv/data
/dev/mapper/docker-8:1-123-abc xfs 10000000 100 9999900 1% /var/lib/docker/devicemapper/mnt/abc
/dev/vdd1      ext4        50000000  1000000  49000000       2% /var/lib/docker/overlay2
";
        let fs = parse_df(tk, "");
        let mounts: Vec<&str> = fs.iter().map(|f| f.mount.as_str()).collect();
        assert_eq!(mounts, vec!["/", "/srv/data", "/var/lib/docker/overlay2", "/var/lib/docker/volumes"]);
        assert!(docker_internal("/var/lib/docker/overlay2/abc/merged") && docker_internal("/var/lib/docker/containers/x/mounts/shm"));
        assert!(!docker_internal("/var/lib/docker") && !docker_internal("/var/lib/docker/volumes/pg/_data"));

        // the cleanup has nothing to delete on a data disk: no "sq linux disk clean" there, but how to see what fills it
        let f = review(&DiskState { filesystems: fs, ..Default::default() }, &healthy());
        let data = f.iter().find(|x| x.message.starts_with("/srv/data 92% used")).unwrap();
        assert_eq!((data.level, data.key.as_str(), data.fix.as_deref()), (Level::Fail, "disk-full:/srv/data", None));
        assert!(data.details[0].contains("sudo du -xh --max-depth=2 '/srv/data' | sort -h | tail -n 15"), "{:?}", data.details);
        let vols = f.iter().find(|x| x.message.starts_with("/var/lib/docker/volumes 94% used")).unwrap();
        assert_eq!(vols.fix.as_deref(), Some(FIX));
        assert!(cleanable("/") && cleanable("/var/log") && cleanable("/boot/efi") && !cleanable("/home") && !cleanable("/variety"));

        // a mount that hangs: said, not shown as "no filesystems"
        let f = review(&DiskState { df_timed_out: true, ..Default::default() }, &healthy());
        assert!(f.iter().any(|x| x.level == Level::Warn && x.message.starts_with("df gave no answer within 15s")));
        assert_eq!((look_at("/"), look_at("/this/does/not/exist"), look_at("/etc/passwd")), (Ok(true), Ok(false), Ok(false)));
    }

    #[test]
    fn test_review_thresholds_and_space_users() {
        let mut s = DiskState { filesystems: parse_df(DF_TK, DF_I), ..Default::default() };
        s.apt_cache = Some(800 * 1024 * 1024);
        s.coredumps = Some(200 * 1024 * 1024);
        s.docker =
            Some(docker::DockerUsage { total: 9 << 30, images: 2 << 30, build_cache: 1 << 30, volumes: 5 << 30, ..Default::default() });
        let f = review(&s, &healthy());
        assert!(f.iter().any(|x| x.level == Level::Fail && x.message.starts_with("/ 96% used")));
        assert!(f.iter().any(|x| x.level == Level::Fail && x.message.starts_with("/ inodes 94%")));
        assert!(f.iter().any(|x| x.level == Level::Ok && x.message.starts_with("/boot/efi 9% used")));
        assert!(f.iter().any(|x| x.message.starts_with("apt cache uses 800.0M")));
        assert!(f.iter().any(|x| x.message.starts_with("core dumps use 200.0M")));
        assert!(f.iter().any(|x| x.level == Level::Warn && x.message == "Docker: 3.0G reclaimable (unused images 2.0G, build cache 1.0G)"));
        assert!(f.iter().any(|x| x.level == Level::Info && x.message.starts_with("Docker: 5.0G in volumes no container uses")));
        let fixes: Vec<&str> = f.iter().filter_map(|x| x.fix.as_deref()).collect();
        assert!(fixes.contains(&"sq linux disk clean") && fixes.contains(&"sq linux disk clean --docker yes"), "{:?}", fixes);
    }

    #[test]
    fn test_plan_steps_only_when_something_to_free() {
        let s = DiskState { apt_cache: Some(0), coredumps: Some(5 * 1024 * 1024), rotated_logs: 10, ..Default::default() };
        let steps = plan_steps(&s);
        assert_eq!(steps.iter().map(|s| s.flag).collect::<Vec<_>>(), vec!["--coredumps"]);
        assert!(steps[0].cmds[0].ends_with("find /var/lib/systemd/coredump -type f -delete"));

        // nothing to remove, but something the next autoremove would take: say that, not "remove 0 packages"
        let unused = Unused { keep: vec![("docker.io".into(), "it runs the containers".into())], ..Default::default() };
        let steps = plan_steps(&DiskState { unused, ..Default::default() });
        assert_eq!((steps.len(), steps[0].flag, steps[0].cmds.len()), (1, "--autoremove", 1));
        assert!(steps[0].cmds[0].ends_with("apt-mark manual docker.io") && steps[0].about.contains("nothing is removed"));

        let s = DiskState { rotated_logs: 50 * 1024 * 1024, ..Default::default() };
        let steps = plan_steps(&s);
        assert_eq!(steps[0].default, "no");
        let find = &steps[0].cmds[0];
        assert!(
            find.contains("find /var/log -xdev -type f -mmin +1440 ! -path '/var/log/audit/*' ! -path '/var/log/journal/*'")
                && find.contains(" ! -name 'faillog*' \\( -name '*.gz'"),
            "{}",
            find
        );
        assert!(find.contains("-name '*.zst'") && find.contains("-name '*.[0-9][0-9]'") && find.ends_with("-name '*.old' \\) -delete"));

        // unused volumes alone never produce a docker step: sq doesn't delete volumes
        let s = DiskState { docker: Some(docker::DockerUsage { volumes: 5 << 30, ..Default::default() }), ..Default::default() };
        assert!(plan_steps(&s).is_empty());
        // unused tagged images need `prune -a`: a plain `docker system prune -f` leaves them (freed 0B)
        let prune = docker::Engine::Rootless.prune();
        let s = DiskState { docker: Some(docker::DockerUsage { images: 3 << 30, prune, ..Default::default() }), ..Default::default() };
        let steps = plan_steps(&s);
        assert_eq!(steps[0].flag, "--docker");
        assert_eq!(steps[0].default, "no");
        assert_eq!(steps[0].cmds, vec!["docker system prune -a -f"]);
        assert!(steps[0].about.contains("unused images 3.0G") && steps[0].about.contains("volumes are kept"));
    }

    #[test]
    fn test_images_are_not_full() {
        // a mounted ISO file, a snap and a container image are "100% used" for good
        let tk = "Filesystem     Type     1024-blocks     Used Available Capacity Mounted on
/dev/vda1      ext4        25000000 10000000  15000000      40% /
/dev/loop3     squashfs       65024    65024         0     100% /snap/core20/2318
/dev/loop4     squashfs      120000   120000         0     100% /opt/image
/dev/loop0     iso9660       650240   650240         0     100% /mnt/cd
/dev/loop1     erofs          90000    90000         0     100% /mnt/erofs
/dev/loop2     udf          4500000  4500000         0     100% /mnt/windows
";
        let fs = parse_df(tk, "");
        assert_eq!(fs.iter().map(|f| f.mount.as_str()).collect::<Vec<_>>(), vec!["/", "/mnt/windows"]);
        // UDF can also be a disk one writes to: what tells is how it is mounted
        let mounts = parse_mountinfo(
            "30 1 252:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw\n88 30 7:2 / /mnt/windows ro,relatime shared:9 - udf /dev/loop2 ro,utf8\n",
        );
        let f = review(&DiskState { filesystems: fs, ..Default::default() }, &Health { mounts, ..healthy() });
        assert!(open_keys(&f).is_empty(), "{:?}", f);
        assert!(f.iter().any(|x| x.level == Level::Ok
            && x.message.starts_with("/mnt/windows 100% used")
            && x.message.ends_with(", mounted read-only")));
    }

    const MOUNTINFO: &str = "\
24 30 0:22 / /sys rw,nosuid,nodev,noexec,relatime shared:7 - sysfs sysfs rw
30 1 252:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw,discard,errors=remount-ro
61 30 252:15 / /boot/efi ro,relatime shared:30 - vfat /dev/vda15 ro,fmask=0077,dmask=0077,errors=remount-ro
62 30 252:17 / /data rw,relatime shared:31 - ext4 /dev/vdb1 ro
63 30 252:33 / /srv/my\\040files ro,relatime shared:32 - xfs /dev/vdc1 ro,attr2,inode64
64 30 252:49 / /backup ro,relatime shared:33 - ext4 /dev/vdd1 ro
65 30 0:45 / /tank rw,relatime shared:34 - zfs tank ro,xattr,noacl
";
    const FSTAB: &str = "# /etc/fstab
UUID=1111 /         ext4 rw,discard,errors=remount-ro,x-systemd.growfs 0 1
UUID=2222 /boot/efi vfat defaults,ro 0 0
UUID=3333 /data/    ext4 defaults 0 2
UUID=4444 /srv/my\\040files xfs defaults,nofail 0 2
#UUID=5555 /backup  ext4 defaults 0 2
";

    #[test]
    fn test_read_only_filesystems() {
        let mounts = parse_mountinfo(MOUNTINFO);
        let of = |point: &str| mounts.iter().find(|m| m.point == point).unwrap();
        assert_eq!((of("/").dev.as_str(), of("/").source.as_str(), of("/").fstype.as_str()), ("252:1", "/dev/vda1", "ext4"));
        let now = |point: &str| access(of(point), FSTAB, false);
        // the option `errors=remount-ro` is not `ro`
        assert_eq!(now("/"), Access::Writable);
        // the kernel's own switch: the mount says rw, the filesystem behind it ro
        assert_eq!(now("/data"), Access::Stopped);
        // on purpose: fstab says so, or fstab does not know it
        assert_eq!((now("/boot/efi"), now("/backup")), (Access::ReadOnly, Access::ReadOnly));
        assert_eq!(now("/srv/my files"), Access::NotAsConfigured);
        // `zfs set readonly=on`, and drivers that can only read
        assert_eq!(now("/tank"), Access::ReadOnly);
        for driver in ["ntfs", "hfsplus"] {
            let foreign = Mount { fstype: driver.into(), ..of("/data").clone() };
            assert_eq!(access(&foreign, FSTAB, false), Access::ReadOnly, "{}", driver);
        }
        // Linux 6.12 still says rw, the log knows better; newer ones have a word for it
        assert_eq!(access(of("/"), FSTAB, true), Access::Stopped);
        let mut newer = of("/").clone();
        newer.shared.push("emergency_ro".into());
        assert_eq!(access(&newer, FSTAB, false), Access::Stopped);
        // an entry that is only mounted by hand says nothing about how
        assert_eq!(fstab_options("/dev/vdb1 /data ext4 noauto,user 0 0\n", "/data"), None);
        assert_eq!(fstab_options("/dev/vdb1 /data ext4\n", "/data"), None);
    }

    /// `/data` after an ext4 error on a disk that fails (Linux 6.12, where the mount table still says rw).
    const EXT4_STOPPED: &str = "\
2026-12-20T03:00:00+0000 web-1 kernel: EXT4-fs (vdb1): mounted filesystem 8a1f0c52-6d1e-4c1e-9d0a-2f1f3a7be001 r/w with ordered data mode. Quota mode: none.
2026-12-24T01:12:07+0000 web-1 kernel: I/O error, dev vdb, sector 86788096 op 0x1:(WRITE) flags 0x100000 phys_seg 1 prio class 2
2026-12-24T01:12:07+0000 web-1 kernel: Buffer I/O error on dev vdb1, logical block 10848256, lost async page write
2026-12-24T01:12:08+0000 web-1 kernel: EXT4-fs error (device vdb1): ext4_journal_check_start:84: comm postgres: Detected aborted journal
2026-12-24T01:12:08+0000 web-1 kernel: EXT4-fs (vdb1): Remounting filesystem read-only
status 0
";

    fn vm_disks() -> Blocks {
        let block = |name: &str, path: &str| Block { name: name.into(), path: path.into(), bytes: 50 * GIB, ..Default::default() };
        Blocks(vec![
            block("vda", "../../devices/pci0000:00/0000:00:04.0/virtio1/block/vda"),
            block("vda1", "../../devices/pci0000:00/0000:00:04.0/virtio1/block/vda/vda1"),
            block("vdb", "../../devices/pci0000:00/0000:00:05.0/virtio2/block/vdb"),
            block("vdb1", "../../devices/pci0000:00/0000:00:05.0/virtio2/block/vdb/vdb1"),
        ])
    }

    fn mount(line: &str, kname: &str) -> Mount {
        Mount { kname: kname.into(), ..parse_mountinfo(line).remove(0) }
    }

    fn two_disks() -> (DiskState, Health) {
        let s = DiskState {
            filesystems: vec![filesystem("/", "ext4", 25 * GIB, 10 * GIB), filesystem("/data", "ext4", 50 * GIB, 20 * GIB)],
            ..Default::default()
        };
        let mounts = vec![
            mount("30 1 252:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw,errors=remount-ro", "vda1"),
            mount("62 30 252:17 / /data rw,relatime shared:31 - ext4 /dev/vdb1 rw,errors=remount-ro", "vdb1"),
        ];
        (s, Health { mounts, blocks: vm_disks(), fstab: FSTAB.into(), ..healthy() })
    }

    #[test]
    fn test_a_filesystem_the_kernel_stopped_writing_to() {
        let (s, mut h) = two_disks();
        let f = review(&s, &h);
        assert!(open_keys(&f).is_empty(), "{:?}", f);
        assert!(f.iter().any(|x| x.level == Level::Ok && x.message.starts_with("/data 40% used")));
        assert!(f.iter().any(|x| x.level == Level::Ok && x.message.starts_with("no disk errors in the kernel log since ")));

        h.log = Some(KernelLog { since: NOW - 30 * DAY, events: parse_journal_events(EXT4_STOPPED).unwrap() });
        h.ext4 = vec![Ext4Errors { kname: "vdb1".into(), count: 3, last: sys::parse_iso_epoch("2026-12-24T01:12:08Z").unwrap() }];
        let f = review(&s, &h);
        // one finding for the disk, one for what it did; the damage ext4 counted is the same story
        assert_eq!(open_keys(&f), vec!["read-only:/data", "disk-errors:vdb"]);
        let ro = keyed(&f, "read-only:/data").unwrap();
        assert_eq!(ro.level, Level::Fail);
        assert!(
            // the 23rd in America
            ro.message.starts_with("/data is read-only since 2026-12-2") && ro.message.contains("programs can't save anything there")
        );
        let (message, text) = (ro.message.clone(), details(ro));
        assert!(text.contains("EXT4-fs (vdb1): Remounting filesystem read-only") && text.contains("Detected aborted journal"), "{}", text);
        assert!(text.contains("sudo umount /data && sudo fsck -f /dev/vdb1") && text.contains("copy what matters"), "{}", text);
        // and no "✓ /data 40% used" next to it, nor that the log is clean when the disk itself had no error
        let only_fs = Health { log: Some(KernelLog { since: NOW - 30 * DAY, events: Vec::new() }), ..h.clone() };
        assert!(!review(&s, &only_fs).iter().any(|x| x.message.starts_with("no disk errors")), "{:?}", review(&s, &only_fs));
        assert!(!f.iter().any(|x| x.level == Level::Ok && x.message.starts_with("/data")), "{:?}", f);
        let disk = keyed(&f, "disk-errors:vdb").unwrap();
        assert!(disk.message.starts_with("disk vdb had 1 failed read(s) or write(s), the last one on "), "{}", disk.message);
        assert!(details(disk).contains("it holds /data") && details(disk).contains("the provider"), "{}", details(disk));

        // `mount -o remount,rw` logs that it worked, and nothing can be written all the same; it stopped at the first line
        let later = "2026-12-24T03:00:00+0000 web-1 kernel: EXT4-fs (vdb1): Remounting filesystem read-only
2026-12-24T04:00:00+0000 web-1 kernel: EXT4-fs (vdb1): re-mounted 8a1f0c52-6d1e-4c1e-9d0a-2f1f3a7be001 r/w. Quota mode: none.\nstatus 0";
        h.log.as_mut().unwrap().events = parse_journal_events(&EXT4_STOPPED.replace("status 0", later)).unwrap();
        assert_eq!(h.stopped_since(&h.mounts[1]), sys::parse_iso_epoch("2026-12-24T01:12:08Z"));
        assert!(
            keyed(&review(&s, &h), "read-only:/data")
                .unwrap()
                .message
                .starts_with(&message[.."/data is read-only since 2026-12-24 00:00".len()])
        );

        // checked and mounted again since: over
        let log = EXT4_STOPPED.replace("status 0", "2026-12-24T05:00:00+0000 web-1 kernel: EXT4-fs (vdb1): mounted filesystem 8a1f0c52-6d1e-4c1e-9d0a-2f1f3a7be001 r/w with ordered data mode. Quota mode: none.\nstatus 0");
        h.log = Some(KernelLog { since: NOW - 30 * DAY, events: parse_journal_events(&log).unwrap() });
        h.ext4.clear();
        assert_eq!(open_keys(&review(&s, &h)), vec!["disk-errors:vdb"]);
        // what happened before the last start says nothing about now
        h.booted = NOW;
        assert_eq!(h.stopped_since(&h.mounts[1]), None);

        // the root filesystem can't be unmounted to check it
        let (s, mut h) = two_disks();
        h.mounts[0].shared = vec!["ro".into()];
        let text = details(keyed(&review(&s, &h), "read-only:/").unwrap());
        assert!(text.contains("restart the server with your provider's console open") && !text.contains("umount"), "{}", text);

        // the finding of a full filesystem stays, a container's read-only mounts are its owner's choice
        h.container = Some("docker".into());
        assert!(!review(&s, &h).iter().any(Finding::is_open));
    }

    #[test]
    fn test_unreadable_and_vanished_disks() {
        let (mut s, h) = two_disks();
        s.filesystems[1].broken = Some("Input/output error");
        let f = review(&s, &h);
        assert_eq!(open_keys(&f), vec!["unreadable:/data"]);
        assert!(!f.iter().any(|x| x.level == Level::Ok && x.message.starts_with("/data")));

        // the disk is gone, the mount is still there
        let (s, mut h) = two_disks();
        h.blocks.0.truncate(2);
        h.log.as_mut().unwrap().events = parse_journal_events(EXT4_STOPPED).unwrap();
        let f = review(&s, &h);
        assert_eq!(open_keys(&f), vec!["disk-gone:/data"], "{:?}", f);
        // filesystems without a device number of their own (btrfs, overlay) can't tell
        h.mounts[1].dev = "0:45".into();
        assert!(!h.gone(&h.mounts[1]));

        // mounted read-only although fstab wants to write
        let (s, mut h) = two_disks();
        h.mounts[1].own = vec!["ro".into()];
        h.mounts[1].shared = vec!["ro".into()];
        let f = review(&s, &h);
        assert_eq!(open_keys(&f), vec!["read-only:/data"]);
        let ro = keyed(&f, "read-only:/data").unwrap();
        assert!(ro.message.contains("although /etc/fstab does not ask for it") && details(ro).contains("sudo mount -o remount,rw /data"));
    }

    #[test]
    fn test_kernel_messages() {
        use What::*;
        let known: &[(&str, &str, What)] = &[
            // the block layer, new and old
            ("I/O error, dev nvme0n1, sector 86788096 op 0x1:(WRITE) flags 0x100000 phys_seg 1 prio class 2", "nvme0n1", Lost),
            ("blk_update_request: I/O error, dev sda, sector 0 op 0x0:(READ) flags 0x0 phys_seg 1 prio class 0", "sda", Lost),
            ("print_req_error: I/O error, dev sdb, sector 1953525160", "sdb", Lost),
            ("critical medium error, dev sda, sector 2064 op 0x0:(READ) flags 0x80700 phys_seg 1 prio class 2", "sda", Lost),
            ("recoverable transport error, dev sdc, sector 2064 op 0x0:(READ) flags 0x4200 phys_seg 1 prio class 2", "sdc", Reset),
            ("Buffer I/O error on dev sda1, logical block 1, async page read", "sda1", Lost),
            ("Buffer I/O error on device dm-0, logical block 5", "dm-0", Lost),
            // NVMe
            ("nvme nvme0: I/O tag 2 (a002) opcode 0x2 (I/O Cmd) QID 2 timeout, aborting req_op:READ(0) size:131072", "nvme0", Reset),
            ("nvme nvme0: I/O 22 QID 1 timeout, reset controller", "nvme0", Reset),
            ("nvme nvme0: controller is down; will reset: CSTS=0xffffffff, PCI_STATUS=0x10", "nvme0", Reset),
            ("nvme nvme0: Device not ready; aborting reset, CSTS=0x1", "nvme0", Lost),
            ("nvme nvme0: Disabling device after reset failure: -19", "nvme0", Lost),
            // SATA
            ("ata1.00: exception Emask 0x0 SAct 0x40000000 SErr 0x0 action 0x0", "ata1", Reset),
            ("ata1: COMRESET failed (errno=-16)", "ata1", Reset),
            ("ata1.00: disabled", "ata1", Lost),
            // filesystems
            ("EXT4-fs error (device sda1): ext4_find_entry:1455: inode #2: comm ls: reading directory lblock 0", "sda1", Damage),
            ("EXT4-fs error (device dm-1) in ext4_reserve_inode_write:5764: Journal has aborted", "dm-1", Damage),
            ("Aborting journal on device sda1-8.", "sda1", Stopped),
            ("Aborting journal on device dm-0-8.", "dm-0", Stopped),
            ("Aborting journal on device dm-1.", "dm-1", Stopped),
            ("EXT4-fs (sda1): Remounting filesystem read-only", "sda1", Stopped),
            ("EXT4-fs (sda1): mounted filesystem with ordered data mode. Opts: errors=remount-ro. Quota mode: none.", "sda1", Mounted),
            ("EXT4-fs (sda1): unmounting filesystem 8a1f0c52-6d1e-4c1e-9d0a-2f1f3a7be001.", "sda1", Mounted),
            ("XFS (dm-0): log I/O error -5", "dm-0", Damage),
            ("XFS (dm-0): Metadata corruption detected at xfs_agf_read_verify+0xa8/0xe0 [xfs], xfs_agf block 0x1", "dm-0", Damage),
            ("XFS (dm-0): Log I/O Error Detected. Shutting down filesystem", "dm-0", Stopped),
            ("XFS (dm-0): Filesystem has been shut down due to log error (0x2).", "dm-0", Stopped),
            ("XFS (dm-0): Mounting V5 Filesystem 8a1f0c52-6d1e-4c1e-9d0a-2f1f3a7be001", "dm-0", Mounted),
            // btrfs names the filesystem first: the disk that failed stands behind "bdev"
            ("BTRFS error (device nvme1n1p2): bdev /dev/nvme0n1p2 errs: wr 2, rd 0, flush 0, corrupt 0, gen 0", "nvme0n1p2", Lost),
            ("BTRFS warning (device sda1): csum failed root 5 ino 257 off 0 csum 0x98f94189 expected csum 0xabc mirror 1", "sda1", Damage),
            ("BTRFS: error (device sda1: state A) in btrfs_commit_transaction:2505: errno=-5 IO failure", "sda1", Damage),
            ("BTRFS info (device sda1: state EA): forced readonly", "sda1", Stopped),
            ("FAT-fs (vda15): error, fat_get_cluster: invalid cluster chain (i_pos 0)", "vda15", Damage),
            ("FAT-fs (vda15): Filesystem has been set read-only", "vda15", Stopped),
        ];
        for (text, device, what) in known {
            assert_eq!(disk_event(text), Some((device.to_string(), *what)), "{}", text);
        }
        for harmless in [
            // a disk without TRIM, a floppy drive nobody has (its device is left out later)
            "operation not supported error, dev loop0, sector 2048 op 0x9:(WRITE_ZEROES) flags 0x800 phys_seg 0 prio class 0",
            "critical target error, dev sda, sector 2048 op 0x3:(DISCARD) flags 0x800 phys_seg 1 prio class 0",
            "nvme nvme0: I/O 12 QID 2 timeout, completion polled",
            "nvme nvme0: Shutdown timeout set to 10 seconds",
            "nvme nvme0: 2/0/0 default/read/poll queues",
            "ata3: SATA link down (SStatus 0 SControl 300)",
            "ata1.00: configured for UDMA/133",
            // plugging a disk in: the port, not the disk
            "ata5: exception Emask 0x10 SAct 0x0 SErr 0x4050002 action 0xe frozen",
            "EXT4-fs (sda1): error count since last fsck: 4",
            "EXT4-fs (sda1): re-mounted. Opts: errors=remount-ro. Quota mode: none.",
            "EXT4-fs (sda1): re-mounted 8a1f0c52-6d1e-4c1e-9d0a-2f1f3a7be001 r/w. Quota mode: none.",
            "XFS (sda1): Ending clean mount",
            // the counters of all disks at every mount
            "BTRFS info (device sda1): bdev /dev/sda1 errs: wr 0, rd 0, flush 0, corrupt 2, gen 0",
            "BTRFS info (device sda1): using crc32c (crc32c-intel) checksum algorithm",
            "FAT-fs (vda15): Volume was not properly unmounted. Some data may be corrupt. Please run fsck.",
            "[UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.7 DST=198.51.100.2",
        ] {
            assert_eq!(disk_event(harmless), None, "{}", harmless);
        }
    }

    #[test]
    fn test_two_logs_make_one() {
        // grep finds nothing (status 1) is an answer, a journalctl that could not run is not
        assert_eq!(parse_journal_events("status 1\n"), Some(Vec::new()));
        assert_eq!((parse_journal_events("status 124\n"), parse_journal_events("")), (None, None));
        let journal = parse_journal_events(EXT4_STOPPED).unwrap();
        assert_eq!(
            journal.iter().map(|e| e.what).collect::<Vec<_>>(),
            vec![What::Mounted, What::Lost, What::Lost, What::Damage, What::Stopped]
        );

        let first = sys::parse_iso_epoch("2026-12-24T01:12:08Z").unwrap();
        let journal = KernelLog { since: first, events: journal.into_iter().filter(|e| e.time >= first).collect() };
        let dmesg = "2026-12-20T03:00:00,000000+00:00 Linux version 6.12.0
2026-12-22T10:00:00,287130+00:00 I/O error, dev vda, sector 2048 op 0x0:(READ) flags 0x0 phys_seg 1 prio class 2
2026-12-24T01:12:08,100000+00:00 EXT4-fs (vdb1): Remounting filesystem read-only
";
        let buffer = parse_dmesg(dmesg).unwrap();
        assert_eq!((buffer.since, buffer.events.len()), (sys::parse_iso_epoch("2026-12-20T03:00:00Z").unwrap(), 2));
        // the journal starts late: the kernel's own buffer adds what came before, and nothing twice
        let log = merge_logs(Some(journal.clone()), Some(buffer.clone()), 0).unwrap();
        assert_eq!((log.since, log.events.len()), (buffer.since, 3));
        // never further back than asked
        let log = merge_logs(Some(journal.clone()), Some(buffer.clone()), first).unwrap();
        assert_eq!((log.since, log.events.len()), (first, 2));
        assert_eq!(merge_logs(None, Some(buffer.clone()), 0), Some(buffer));
        assert_eq!(merge_logs(Some(journal.clone()), None, 0), Some(journal));
        assert_eq!(merge_logs(None, None, 0), None);
    }

    /// Two SATA disks in a RAID 1 with LVM on top, an NVMe disk, a DVD drive and an empty card reader.
    fn hardware() -> Blocks {
        let block = |name: &str, path: &str, made_of: &[&str], mapper: &str| Block {
            name: name.into(),
            path: format!("../../devices/{}", path),
            bytes: if name == "sdc" { 0 } else { 500 * GIB },
            made_of: made_of.iter().map(|p| p.to_string()).collect(),
            mapper: mapper.into(),
            model: if name == "sda" { "ACME DISK 500".into() } else { String::new() },
        };
        let ata = |n: u32| format!("pci0000:00/0000:00:1f.2/ata{n}/host{n}/target{n}:0:0/{n}:0:0:0/block");
        Blocks(vec![
            block("dm-0", "virtual/block/dm-0", &["md0"], "vg0-data"),
            block("loop0", "virtual/block/loop0", &[], ""),
            block("md0", "virtual/block/md0", &["sda2", "sdb2"], ""),
            block("nvme0n1", "pci0000:00/0000:00:1d.0/0000:03:00.0/nvme/nvme0/nvme0n1", &[], ""),
            block("nvme0n1p1", "pci0000:00/0000:00:1d.0/0000:03:00.0/nvme/nvme0/nvme0n1/nvme0n1p1", &[], ""),
            block("sda", &format!("{}/sda", ata(1)), &[], ""),
            block("sda2", &format!("{}/sda/sda2", ata(1)), &[], ""),
            block("sdb", &format!("{}/sdb", ata(2)), &[], ""),
            block("sdb2", &format!("{}/sdb/sdb2", ata(2)), &[], ""),
            block("sdc", "pci0000:00/0000:00:14.0/usb1/1-4/1-4:1.0/host6/target6:0:0/6:0:0:0/block/sdc", &[], ""),
            block("sr0", &format!("{}/sr0", ata(3)), &[], ""),
        ])
    }

    #[test]
    fn test_which_disk() {
        let b = hardware();
        let disk = |device: &str| b.disk_of(device);
        let some = |name: &str| Some(name.to_string());
        assert_eq!((disk("sda2"), disk("sda"), disk("nvme0n1p1")), (some("sda"), some("sda"), some("nvme0n1")));
        // a controller, one path of several to the same disk, a SATA port
        assert_eq!((disk("nvme0"), disk("nvme0c0n1"), disk("ata2")), (some("nvme0n1"), some("nvme0n1"), some("sdb")));
        // an array on two disks stands for itself
        assert_eq!((disk("md0"), disk("dm-0"), disk("vg0-data")), (some("md0"), some("dm-0"), some("dm-0")));
        // a DVD drive (also by its port), a floppy drive, a file mounted as a device, a card reader without a card
        assert_eq!((disk("sr0"), disk("ata3"), disk("fd0"), disk("loop0"), disk("sdc")), (None, None, None, None, None));
        // gone since
        assert_eq!(
            (disk("sdf1"), disk("nvme7n1p3"), disk("ata9"), disk("nvme7")),
            (some("sdf"), some("nvme7n1"), some("ata9"), some("nvme7"))
        );
        assert_eq!(b.disks("dm-0"), vec!["sda", "sdb"]);
        assert!(b.uses("dm-0", "md0") && b.uses("sda2", "sda") && !b.uses("nvme0n1p1", "md0"));
        for (name, whole) in
            [("sda", "sda"), ("xvdf1", "xvdf"), ("mmcblk0p2", "mmcblk0"), ("mmcblk0", "mmcblk0"), ("md0p1", "md0"), ("dm-3", "dm-3")]
        {
            assert_eq!(strip_partition(name), whole);
        }
    }

    fn events(lines: &[(i64, &str)]) -> Option<KernelLog> {
        let event = |(ago, text): &(i64, &str)| {
            let (device, what) = disk_event(text).unwrap();
            Event { time: NOW - ago, device, what, text: text.to_string() }
        };
        Some(KernelLog { since: NOW - LOG_DAYS * DAY, events: lines.iter().map(event).collect() })
    }

    #[test]
    fn test_disk_errors() {
        let mounts = vec![
            mount("30 1 259:1 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p1 rw", "nvme0n1p1"),
            mount("31 1 253:0 / /data rw,relatime shared:2 - xfs /dev/mapper/vg0-data rw", "dm-0"),
        ];
        let base = Health { mounts, blocks: hardware(), real: true, ..healthy() };
        let check = |log: Option<KernelLog>| disk_error_findings(&Health { log, ..base.clone() });

        // one bad sector on a disk of the array: the volume on top reports it again, it is one finding
        let f = check(events(&[
            (3_600, "ata1.00: exception Emask 0x0 SAct 0x40000000 SErr 0x0 action 0x0"),
            (3_600, "critical medium error, dev sda, sector 2064 op 0x0:(READ) flags 0x80700 phys_seg 1 prio class 2"),
            (3_599, "Buffer I/O error on dev dm-0, logical block 5, async page read"),
        ]));
        assert_eq!(f.iter().map(|x| (x.level, x.key.as_str())).collect::<Vec<_>>(), vec![(Level::Fail, "disk-errors:sda")]);
        assert!(f[0].message.starts_with("disk sda (ACME DISK 500) had 1 failed read(s) or write(s)"), "{}", f[0].message);
        let text = details(&f[0]);
        assert!(text.contains("it holds /data") && text.contains("backup") && text.contains("sudo smartctl -a /dev/sda"), "{}", text);

        // only the volume had errors (a thin pool that is full): its healthy disks are not blamed
        let f = check(events(&[(60, "Buffer I/O error on dev dm-0, logical block 5, lost async page write")]));
        assert_eq!(f.iter().map(|x| (x.level, x.key.as_str())).collect::<Vec<_>>(), vec![(Level::Fail, "disk-errors:vg0-data")]);
        assert!(f[0].message.starts_with("volume vg0-data (dm-0) had 1 failed read(s) or write(s)"), "{}", f[0].message);
        let text = details(&f[0]);
        assert!(text.contains("the disks below it (sda, sdb) reported none") && text.contains("sudo lvs -a"), "{}", text);
        assert!(text.contains("it holds /data") && !text.contains("smartctl"), "{}", text);
        // the same with a volume on one disk only
        let mut one = base.clone();
        one.blocks.0.iter_mut().find(|b| b.name == "dm-0").unwrap().made_of = vec!["sda2".into()];
        one.log = events(&[(60, "Buffer I/O error on dev dm-0, logical block 5, lost async page write")]);
        assert_eq!(open_keys(&disk_error_findings(&one)), vec!["disk-errors:vg0-data"]);
        // an array that stopped, and the volume on it: one finding
        let f = check(events(&[
            (60, "Buffer I/O error on dev md0, logical block 9, async page read"),
            (60, "Buffer I/O error on dev dm-0, logical block 5, async page read"),
        ]));
        assert_eq!(open_keys(&f), vec!["disk-errors:md0"], "{:?}", f);

        // an SD card has no SMART to ask
        let card = Block {
            name: "mmcblk0".into(),
            path: "../../devices/platform/soc/fe340000.mmc/mmc_host/mmc0/mmc0:aaaa/block/mmcblk0".into(),
            bytes: 32 * GIB,
            ..Default::default()
        };
        let pi = Health {
            real: true,
            blocks: Blocks(vec![card]),
            smart: SmartState::NoTool,
            log: events(&[(60, "I/O error, dev mmcblk0, sector 8 op 0x1:(WRITE) flags 0x0 phys_seg 1 prio class 2")]),
            ..healthy()
        };
        let text = details(&disk_error_findings(&pi)[0]);
        assert!(text.contains("an SD card or eMMC that wears out") && !text.contains("smartctl"), "{}", text);
        assert!(smart_findings(&pi).is_empty(), "smartmontools would have nothing to read there");

        // a controller that hung once: many lines, one incident, nothing lost
        let f = check(events(&[
            (7_201, "nvme nvme0: I/O tag 2 (a002) opcode 0x2 (I/O Cmd) QID 2 timeout, aborting req_op:READ(0) size:131072"),
            (7_201, "nvme nvme0: I/O tag 3 (a003) opcode 0x2 (I/O Cmd) QID 2 timeout, aborting req_op:READ(0) size:131072"),
            (7_201, "nvme nvme0: I/O tag 2 (a002) opcode 0x2 (I/O Cmd) QID 2 timeout, reset controller"),
        ]));
        assert_eq!(f.iter().map(|x| (x.level, x.key.as_str())).collect::<Vec<_>>(), vec![(Level::Warn, "disk-errors:nvme0n1")]);
        assert!(f[0].message.contains("was reset 1 time(s)") && details(&f[0]).contains("nothing was lost"), "{:?}", f);
        // again and again: it is failing
        let again: Vec<(i64, &str)> = (1..=3).map(|i| (i * DAY, "nvme nvme0: I/O 22 QID 1 timeout, reset controller")).collect();
        assert_eq!(check(events(&again))[0].level, Level::Fail);

        // a disk that is not there any more, and one that never was one; errors of last month
        let f = check(events(&[
            (DAY, "I/O error, dev sdf, sector 0 op 0x0:(READ) flags 0x0 phys_seg 1 prio class 0"),
            (DAY, "I/O error, dev fd0, sector 0 op 0x0:(READ) flags 0x0 phys_seg 1 prio class 0"),
            (DAY, "I/O error, dev sr0, sector 0 op 0x0:(READ) flags 0x0 phys_seg 1 prio class 0"),
            (30 * DAY, "I/O error, dev sda, sector 0 op 0x0:(READ) flags 0x0 phys_seg 1 prio class 0"),
        ]));
        assert_eq!(f.len(), 1, "{:?}", f);
        assert!(
            f[0].level == Level::Info
                && f[0].message.starts_with("sdf had errors until ")
                && f[0].message.contains("not attached any more")
        );

        // on a virtual machine nobody can look at the disk itself
        let vm = Health {
            real: false,
            log: events(&[(60, "I/O error, dev nvme0n1, sector 8 op 0x1:(WRITE) flags 0x0 phys_seg 1 prio class 2")]),
            ..base.clone()
        };
        let text = details(&disk_error_findings(&vm)[0]);
        assert!(text.contains("the provider") && !text.contains("smartctl"), "{}", text);
    }

    #[test]
    fn test_damage_in_filesystems() {
        let (s, mut h) = two_disks();
        // ext4 counts its errors in the filesystem itself: they are still there when the log is gone
        h.ext4 = vec![Ext4Errors { kname: "vdb1".into(), count: 12, last: NOW - 40 * DAY }];
        let f = review(&s, &h);
        let old = keyed(&f, "fs-errors:vdb1").unwrap();
        assert_eq!((old.level, open_keys(&f).len()), (Level::Warn, 1));
        assert!(old.message.contains("(12 error(s) since it was last checked, the last one on "), "{}", old.message);
        assert!(details(old).contains("sudo umount /data && sudo fsck -f /dev/vdb1"));
        // the disk still works and "x% used" stays
        assert!(f.iter().any(|x| x.level == Level::Ok && x.message.starts_with("/data 40% used")));
        h.ext4[0].last = NOW - DAY;
        assert_eq!(keyed(&review(&s, &h), "fs-errors:vdb1").unwrap().level, Level::Fail);
        // in this run of the system, set to stop at the first error, and the log does not go back to it
        h.ext4[0].last = NOW - 10 * DAY;
        let f = review(&s, &h);
        let maybe = keyed(&f, "fs-errors:vdb1").unwrap();
        assert!(maybe.level == Level::Fail && details(maybe).contains("most likely nothing can be written there"), "{:?}", maybe);
        // the log does go back, and shows no stop: it goes on
        h.log = Some(KernelLog { since: NOW - 15 * DAY, events: Vec::new() });
        let f = review(&s, &h);
        assert!(!details(keyed(&f, "fs-errors:vdb1").unwrap()).contains("most likely"));

        // XFS and btrfs: only the log knows. ext4 lines without a count are repaired since
        let (s, mut h) = two_disks();
        h.log = events(&[
            (DAY, "EXT4-fs error (device vda1): ext4_find_entry:1455: inode #2: comm ls: reading directory lblock 0"),
            (DAY, "XFS (vdb1): Metadata corruption detected at xfs_agf_read_verify+0xa8/0xe0 [xfs], xfs_agf block 0x1"),
        ]);
        h.mounts[1].fstype = "xfs".into();
        let f = review(&s, &h);
        assert_eq!(open_keys(&f), vec!["fs-errors:vdb1"], "{:?}", f);
        assert!(details(keyed(&f, "fs-errors:vdb1").unwrap()).contains("sudo xfs_repair /dev/vdb1"));
    }

    /// Lines of the Linux kernel as the Prometheus node exporter tests them, and Debian's usual two-disk array.
    const MDSTAT: &str = "\
Personalities : [linear] [multipath] [raid0] [raid1] [raid6] [raid5] [raid4] [raid10]

md0 : active raid1 sda1[0] sdb1[1]
      976630464 blocks super 1.2 [2/2] [UU]
      bitmap: 1/8 pages [4KB], 65536KB chunk

md6 : active raid1 sdb2[2](F) sdc[1](S) sda2[0]
      195310144 blocks [2/1] [U_]
      [=>...................]  recovery =  8.5% (16775552/195310144) finish=17.0min speed=259783K/sec

md7 : active raid6 sdb1[0] sde1[3] sdd1[2] sdc1[1](F)
      7813735424 blocks super 1.2 level 6, 512k chunk, algorithm 2 [4/3] [U_UU]
      bitmap: 0/30 pages [0KB], 65536KB chunk

md8 : active raid1 sdb1[1] sda1[0] sdc[2](S) sde[3](S)
      195310144 blocks [2/2] [UU]
      [=>...................]  resync =  8.5% (16775552/195310144) finish=170.0min speed=259783K/sec

md9 : active raid1 sdc2[2] sdd2[3] sdb2[1] sda2[0] sde[4](F) sdf[5](F) sdg[6](S)
      523968 blocks super 1.2 [4/4] [UUUU]
      resync=DELAYED

md4 : inactive raid1 sda3[0](F) sdb3[1](S)
      4883648 blocks [2/2] [UU]

md11 : active (auto-read-only) raid1 sdb2[0] sdc2[1]
      4190208 blocks super 1.2 [2/2] [UU]
      resync=PENDING

md12 : active raid0 sdc2[0] sdd2[1]
      3886394368 blocks super 1.2 512k chunks

md126 : active raid0 sdb[1] sda[0]
      1855870976 blocks super external:/md127/0 128k chunks

md219 : inactive sdb[2](S) sdc[1](S) sda[0](S)
        7932 blocks super external:imsm

unused devices: <none>
";

    #[test]
    fn test_raid() {
        let arrays = parse_mdstat(MDSTAT);
        assert_eq!(
            arrays.iter().map(|a| a.name.as_str()).collect::<Vec<_>>(),
            vec!["md0", "md6", "md7", "md8", "md9", "md4", "md11", "md12", "md126", "md219"]
        );
        assert_eq!(
            (arrays[1].level.as_str(), arrays[1].disks, arrays[1].failed.clone()),
            ("raid1", Some((2, 1)), vec!["sdb2".to_string()])
        );
        assert_eq!(arrays[1].busy, Some(("recovery".to_string(), "8.5% done, 17 min left".to_string())));
        assert_eq!(arrays[3].busy.as_ref().unwrap().1, "8.5% done, 3 hours left");
        assert!(arrays[9].frame && !arrays[8].frame);
        assert_eq!(arrays.iter().filter(|a| a.waits).map(|a| a.name.as_str()).collect::<Vec<_>>(), vec!["md9"]);

        let mounts = vec![mount("31 1 253:0 / /data rw,relatime shared:2 - xfs /dev/mapper/vg0-data rw", "dm-0")];
        let h = Health { arrays, mounts, blocks: hardware(), ..healthy() };
        let f = raid_findings(&h);
        let level = |key: &str| keyed(&f, key).map(|x| x.level);
        assert_eq!(open_keys(&f), vec!["raid-degraded:md6", "raid-degraded:md7", "raid-failed-disk:md9", "raid-inactive:md4"]);
        assert_eq!((level("raid-degraded:md6"), level("raid-degraded:md7")), (Some(Level::Warn), Some(Level::Fail)));
        assert_eq!((level("raid-failed-disk:md9"), level("raid-inactive:md4")), (Some(Level::Warn), Some(Level::Fail)));
        let rebuilt = keyed(&f, "raid-degraded:md6").unwrap();
        assert_eq!(
            rebuilt.message,
            "RAID md6 (raid1) is being rebuilt with 1 of 2 disks: 8.5% done, 17 min left, one more failure loses its data"
        );
        assert_eq!(
            keyed(&f, "raid-degraded:md7").unwrap().message,
            "RAID md7 (raid6) runs with 3 of 4 disks, it survives one more failure"
        );
        assert!(details(keyed(&f, "raid-degraded:md7").unwrap()).contains("failed: sdc1"));
        let ok: Vec<&str> = f.iter().filter(|x| x.level == Level::Ok).map(|x| x.message.as_str()).collect();
        assert_eq!(ok[0], "RAID md0 (raid1): 2 of 2 disks");
        assert!(ok.contains(&"RAID md11 (raid1): 2 of 2 disks (resync: starts with the first write)"), "{:?}", ok);
        assert!(ok.contains(&"RAID md12 (raid0) runs; at this level one failed disk loses its data"), "{:?}", ok);
        // raid5 without two of its disks has nothing left to read
        let gone = Array { level: "raid5".into(), disks: Some((3, 1)), ..Default::default() };
        assert_eq!(gone.next_failure(), Some("too few to read its data"));
        // no RAID: the usual file, and none
        assert!(parse_mdstat("Personalities : \nunused devices: <none>\n").is_empty() && parse_mdstat("").is_empty());
    }

    #[test]
    fn test_raid_that_waits_for_its_rebuild() {
        // a new disk in both arrays: the kernel rebuilds them one after the other, and calls everything that waits a resync
        let mdstat = "md0 : active raid1 sdb1[2] sda1[0]
      975296 blocks super 1.2 [2/1] [U_]
      [=>...................]  recovery =  8.5% (83000/975296) finish=17.0min speed=259783K/sec

md1 : active raid1 sdb2[2] sda2[0]
      487104 blocks super 1.2 [2/1] [U_]
      \tresync=DELAYED
";
        let review = |disks: &str, wait: &str, action: &str| {
            let mut arrays = parse_mdstat(&mdstat.replace("487104 blocks super 1.2 [2/1]", disks).replace("DELAYED", wait));
            name_what_waits(&mut arrays, |name| if name == "md1" { format!("{}\n", action) } else { panic!("{} does not wait", name) });
            raid_findings(&Health { arrays, ..healthy() }).pop().unwrap()
        };
        let one_of_two = "487104 blocks super 1.2 [2/1]";
        for action in ["recover", ""] {
            let f = review(one_of_two, "DELAYED", action);
            assert_eq!((f.level, f.key.as_str()), (Level::Warn, "raid-degraded:md1"), "{:?}", action);
            assert_eq!(f.message, "RAID md1 (raid1) runs with 1 of 2 disks and waits for its rebuild, one more failure loses its data");
            assert!(details(&f).contains("another array on the same disks is rebuilt first") && !details(&f).contains("--add"));
        }
        // it waits for something else, or for nobody: the disk is still missing
        assert_eq!(review(one_of_two, "DELAYED", "check").level, Level::Fail);
        assert_eq!(review(one_of_two, "PENDING", "recover").level, Level::Fail);
        let f = review("487104 blocks super 1.2 [2/2]", "DELAYED", "check");
        assert_eq!((f.level, f.message.as_str()), (Level::Ok, "RAID md1 (raid1): 2 of 2 disks (check: waiting for its turn)"));
    }

    #[test]
    fn test_btrfs_and_zfs() {
        let stats = "[/dev/sda1].write_io_errs    5\n[/dev/sda1].read_io_errs     0\n[/dev/sda1].flush_io_errs    0\n\
                     [/dev/sda1].corruption_errs  2\n[/dev/sda1].generation_errs  0\n[/dev/sdb1].write_io_errs    0\n";
        let errors = parse_btrfs_stats("/data", stats);
        assert_eq!(
            errors,
            vec![BtrfsErrors {
                mount: "/data".into(),
                device: "/dev/sda1".into(),
                counts: vec![("failed writes", 5), ("damaged blocks", 2)]
            }]
        );
        let btrfs = Btrfs { errors, missing: vec!["/tank".into()], read: vec!["/data".into(), "/tank".into(), "/srv".into()] };
        let f = btrfs_and_zfs_findings(&Health { btrfs, ..healthy() });
        assert_eq!(open_keys(&f), vec!["btrfs-missing-disk:/tank", "btrfs-errors:sda1"]);
        assert_eq!(
            keyed(&f, "btrfs-errors:sda1").unwrap().message,
            "btrfs counted errors on sda1 (/data): 5 failed writes, 2 damaged blocks"
        );
        assert_eq!(f.iter().filter(|x| x.level == Level::Ok).count(), 1);

        assert_eq!(parse_zpool("all pools are healthy\n"), Vec::new());
        let status = "  pool: tank\n state: DEGRADED\nstatus: One or more devices could not be used because the label is missing or\n\tinvalid.  \
                      Sufficient replicas exist for the pool to continue\n\tfunctioning in a degraded state.\naction: Replace the device using 'zpool replace'.\n\
                      config:\n\n\tNAME        STATE     READ WRITE CKSUM\n\ttank        DEGRADED     0     0     0\n\nerrors: No known data errors\n\n  \
                      pool: old\n state: ONLINE\nstatus: One or more devices has experienced an unrecoverable error.\n";
        let pools = parse_zpool(status);
        assert_eq!(
            pools.iter().map(|p| (p.name.as_str(), p.state.as_str())).collect::<Vec<_>>(),
            vec![("tank", "DEGRADED"), ("old", "ONLINE")]
        );
        assert!(pools[0].status.ends_with("functioning in a degraded state."), "{}", pools[0].status);
        assert_eq!(zfs_state(Some(status)), Zfs::Pools(pools.clone()));
        let f = btrfs_and_zfs_findings(&Health { zfs: Zfs::Pools(pools), ..healthy() });
        assert_eq!(
            f.iter().map(|x| (x.level, x.key.as_str())).collect::<Vec<_>>(),
            vec![(Level::Fail, "zfs-pool:tank"), (Level::Warn, "zfs-pool:old")]
        );
        assert_eq!(btrfs_and_zfs_findings(&Health { zfs: zfs_state(Some("all pools are healthy\n")), ..healthy() })[0].level, Level::Ok);
        assert!(btrfs_and_zfs_findings(&healthy()).is_empty());

        // no pool here, and one that holds up the answer: the watch must not take the second for the first
        assert_eq!((zfs_state(Some("")), zfs_state(Some("no pools available\n"))), (Zfs::Unused, Zfs::Unused));
        let unread = |s: &DiskState, h: Health| health_findings(s, &h).into_iter().find(|x| x.unchecked).map(|x| x.message);
        assert_eq!(unread(&DiskState::default(), healthy()), None);
        let silent = unread(&DiskState::default(), Health { zfs: zfs_state(None), ..healthy() });
        assert_eq!(silent.as_deref(), Some("could not be read: the state of the ZFS pools"));
        // one of two btrfs filesystems gave no answer
        let filesystems = vec![filesystem("/srv", "btrfs", GIB, MIB), filesystem("/data", "btrfs", GIB, MIB)];
        let s = DiskState { filesystems, ..Default::default() };
        let read = |mounts: &[&str]| Btrfs { read: mounts.iter().map(|m| m.to_string()).collect(), ..Default::default() };
        assert_eq!(unread(&s, Health { btrfs: read(&["/srv", "/data"]), ..healthy() }), None);
        let missing = unread(&s, Health { btrfs: read(&["/srv"]), ..healthy() });
        assert_eq!(missing.as_deref(), Some("could not be read: the error counters of btrfs"));
    }

    #[test]
    fn test_smart() {
        let scan = "/dev/sda -d scsi # /dev/sda, SCSI device\n/dev/nvme0 -d nvme # /dev/nvme0, NVMe device\n\
                    /dev/bus/0 -d megaraid,8 # /dev/bus/0 [megaraid_disk_08], SCSI device\n";
        let disks = parse_smart_scan(scan);
        let list: Vec<(&str, &str)> = disks.iter().map(|(args, name)| (args.as_str(), name.as_str())).collect();
        assert_eq!(list, vec![("/dev/sda", "sda"), ("-d nvme /dev/nvme0", "nvme0"), ("-d megaraid,8 /dev/bus/0", "megaraid,8")]);
        assert!(parse_smart_scan("").is_empty());

        let ata = |passed: bool, replaced: u64, waiting: u64| {
            format!(
                r#"{{"json_format_version":[1,0],"smartctl":{{"version":[7,3],"exit_status":0}},"device":{{"name":"/dev/sda","type":"sat","protocol":"ATA"}},
                "smart_status":{{"passed":{passed}}},"ata_smart_attributes":{{"revision":10,"table":[
                {{"id":5,"name":"Reallocated_Sector_Ct","value":100,"raw":{{"value":{replaced},"string":"{replaced}"}}}},
                {{"id":9,"name":"Power_On_Hours","value":60,"raw":{{"value":35000,"string":"35000 (12 34 0)"}}}},
                {{"id":197,"name":"Current_Pending_Sector","value":100,"raw":{{"value":{waiting},"string":"{waiting}"}}}},
                {{"id":198,"name":"Offline_Uncorrectable","value":100,"raw":{{"value":0,"string":"0"}}}}]}}}}"#
            )
        };
        let nvme = |critical: u64, worn: u64| {
            format!(
                r#"{{"smart_status":{{"passed":{},"nvme":{{"value":{critical}}}}},"nvme_smart_health_information_log":{{"critical_warning":{critical},
                "temperature":35,"available_spare":100,"available_spare_threshold":10,"percentage_used":{worn},"media_errors":0}}}}"#,
                critical == 0
            )
        };
        let check = |disks: &[(&str, String)]| {
            let (mut read, mut quiet) = (Vec::new(), Vec::new());
            for (name, json) in disks {
                match parse_smart(name, &format!("/dev/{}", name), json) {
                    Ok(disk) => read.push(disk),
                    Err(why) => quiet.push((name.to_string(), why)),
                }
            }
            smart_findings(&Health { smart: SmartState::Read(read, quiet), real: true, blocks: hardware(), ..healthy() })
        };
        let seen = |f: &[Finding]| f.iter().map(|x| (x.level, x.key.clone())).collect::<Vec<_>>();
        let f = check(&[("sda", ata(true, 0, 0)), ("sdb", ata(true, 3, 0)), ("nvme0", nvme(0, 12))]);
        assert_eq!(seen(&f), vec![(Level::Ok, String::new())]);
        assert_eq!(f[0].message, "SMART: sda, sdb (3 sector(s) replaced), nvme0 report(s) good health");
        let f = check(&[
            ("sda", ata(false, 12, 0)),
            ("sdb", ata(true, 2, 8)),
            ("sdc", ata(true, 40, 0)),
            ("nvme0", nvme(0, 97)),
            ("nvme1", nvme(4, 1)),
            ("nvme2", nvme(2, 1)),
        ]);
        assert_eq!(
            seen(&f),
            vec![
                (Level::Fail, "smart-failed:sda".to_string()),
                (Level::Warn, "smart-sectors:sdb".to_string()),
                (Level::Warn, "smart-sectors:sdc".to_string()),
                (Level::Warn, "smart-worn:nvme0".to_string()),
                (Level::Fail, "smart-failed:nvme1".to_string()),
                (Level::Warn, "smart-hot:nvme2".to_string()),
            ]
        );
        assert_eq!(f[1].message, "disk sdb has bad sectors (SMART): 8 can't be read now, 2 replaced");
        assert!(details(&f[0]).contains("bad sectors: 12 replaced"), "one disk to replace is one finding: {:?}", f[0]);
        // one Crucial SSD line that counts a block being moved
        let moving = ata(true, 0, 1).replace("Current_Pending_Sector", "Current_Pending_ECC_Cnt");
        assert_eq!(check(&[("sda", moving)])[0].level, Level::Ok);
        // one behind a RAID controller never says anything
        let f = check(&[("sda", r#"{"smartctl":{"exit_status":4}}"#.to_string())]);
        assert!(f.len() == 1 && f[0].level == Level::Info && f[0].message.starts_with("SMART: nothing from sda"), "{:?}", f);
        assert!(!f[0].unchecked);

        // a disk that sleeps is left alone, one that hangs says nothing: what they said before is not over because of that
        let asleep =
            r#"{"smartctl":{"messages":[{"string":"Device is in STANDBY mode, exit(2)","severity":"information"}],"exit_status":2}}"#;
        let closed = r#"{"smartctl":{"messages":[{"string":"Smartctl open device: /dev/sdc failed: Input/output error","severity":"error"}],"exit_status":2}}"#;
        assert_eq!(parse_smart("sda", "/dev/sda", asleep), Err(Quiet::Asleep));
        assert_eq!(parse_smart("sda", "/dev/sda", closed), Err(Quiet::Silent));
        assert_eq!((parse_smart("sda", "", ""), parse_smart("sda", "", "not json")), (Err(Quiet::Silent), Err(Quiet::Silent)));
        // (sdc is a card reader without a card)
        let f = check(&[
            ("sda", ata(true, 0, 0)),
            ("sdb", asleep.into()),
            ("sdc", closed.into()),
            ("sdd", closed.into()),
            ("sde", String::new()),
        ]);
        assert_eq!(f.iter().map(|x| x.unchecked).collect::<Vec<_>>(), vec![false, true, true], "{:?}", f);
        assert_eq!(f[0].message, "SMART: sda report(s) good health");
        assert!(f[1].message.contains("not asked: sdb (asleep") && f[2].message.contains("no answer from sdd, sde ("), "{:?}", f);

        // a virtual machine: not a word; real hardware without the tool: one line; without root: not checked
        assert!(smart_findings(&healthy()).is_empty());
        let f = smart_findings(&Health { smart: SmartState::NoTool, blocks: hardware(), ..healthy() });
        assert!(f.len() == 1 && f[0].level == Level::Info && f[0].message.contains("sudo apt install smartmontools"));
        let f = health_findings(&DiskState::default(), &Health { smart: SmartState::NeedsRoot, ..healthy() });
        assert!(f.iter().any(|x| x.unchecked && x.message.contains("SMART")));
    }

    #[test]
    fn test_deleted_files_that_are_still_open() {
        assert_eq!((dev_label(66_305), dev_label(65_025), dev_label(52)), ("259:1".to_string(), "254:1".to_string(), "0:52".to_string()));
        assert_eq!(dev_label(0x2c | (253 << 8) | (0x100 << 12)), "253:300");
        // nginx and its worker share a file; the other one still has a name that ends in " (deleted)"
        let out = "6553600 512 64769 1234 0 /proc/900/fd/5
6553600 512 64769 1234 0 /proc/812/fd/5
8 512 64769 77 1 /proc/900/fd/9
204800 512 53 99 0 /proc/2200/fd/12
409600 512 30 5 0 /proc/2200/fd/13
";
        let files = parse_open_files(out);
        assert_eq!(files.len(), 3);
        let shared = files.iter().find(|f| f.dev == "253:1").unwrap();
        assert_eq!((shared.pid, shared.bytes), (812, 6_553_600 * 512));

        let holders = parse_holders(
            "pid 812 nginx\nfile /var/log/nginx/access.log.1 (deleted)\ncgroup 0::/system.slice/nginx.service\n\
             mount 30 1 253:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw\n\
             pid 2200 java\nfile /tmp/upload.bin (deleted)\ncgroup 0::/system.slice/docker-0123.scope\n\
             mount 500 400 0:53 / / rw,relatime master:9 - overlay overlay rw,lowerdir=/a:/b,upperdir=/var/lib/docker/overlay2/x/diff,workdir=/w\n\
             mount 501 500 0:30 / /dev/shm rw,nosuid - tmpfs shm rw,size=65536k\n",
        );
        assert_eq!(
            holders.iter().map(|h| (h.pid, h.name.as_str(), h.mounts.len())).collect::<Vec<_>>(),
            vec![(812, "nginx", 1), (2200, "java", 2)]
        );
        assert_eq!((holders[0].file.as_str(), holders[0].cgroup.as_str()), ("/var/log/nginx/access.log.1", "/system.slice/nginx.service"));
        // names are anybody's: no line of their own, no terminal codes, no commands
        assert!(parse_open_files("8 512 64769 7 0 /proc/900/fd/5;reboot\n8 512 64769 8 0 /proc/$(x)/fd/5\n").is_empty());
        let odd = parse_holders("pid 7 a\u{1b}[31mb \nfile /tmp/x\u{9b}2J (deleted)\n");
        assert_eq!((odd[0].name.as_str(), odd[0].file.as_str()), ("a?[31mb", "/tmp/x?2J"));
        assert!(holder_script(&[(7, "/proc/7/fd/5".into())]).contains("readlink -n /proc/7/fd/5 | tr '[:cntrl:]' '?'"));

        let mounts = vec![
            mount("30 1 253:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw", "vda1"),
            mount("31 30 253:17 / /var/lib/docker rw,relatime shared:2 - ext4 /dev/vdb1 rw", "vdb1"),
        ];
        let place = |dev: &str, holder: &Holder| filesystem_of(files.iter().find(|f| f.dev == dev).unwrap(), holder, &mounts);
        assert_eq!(place("253:1", &holders[0]).as_deref(), Some("/"));
        // written inside a container: on the disk that holds Docker's data; in its /dev/shm: in memory
        assert_eq!(place("0:53", &holders[1]).as_deref(), Some("/var/lib/docker"));
        assert_eq!(place("0:30", &holders[1]), None);
        // a btrfs subvolume has a device number no table lists: its path decides, and only on btrfs
        let btrfs = vec![mounts[0].clone(), mount("32 30 0:45 /@data /data rw shared:3 - btrfs /dev/sdb1 rw,subvol=/@data", "sdb1")];
        let file = OpenFile { pid: 1, link: String::new(), dev: "0:99".into(), bytes: 1 };
        let holder = |file: &str| Holder { file: file.into(), ..Default::default() };
        assert_eq!(filesystem_of(&file, &holder("/data/db/wal.1"), &btrfs).as_deref(), Some("/data"));
        assert_eq!(filesystem_of(&file, &holder("/database/x"), &btrfs), None);
        assert_eq!(filesystem_of(&file, &holder("/memfd:cache"), &btrfs), None);
    }

    #[test]
    fn test_review_deleted_files() {
        let (mut s, mut h) = two_disks();
        let service = memory::Owner::Service { unit: "nginx.service".into(), state: "active".into(), limit: None };
        let held = |bytes: u64| Deleted {
            owner: service.clone(),
            process: "nginx".into(),
            pid: 812,
            mount: "/data".into(),
            file: "/data/log/access.log.1".into(),
            bytes,
        };
        // 3G of 50G: more than 5%
        h.deleted = Some(vec![held(3 * GIB)]);
        let f = review(&s, &h);
        assert_eq!(open_keys(&f), vec!["deleted-open:nginx.service:/data"]);
        assert_eq!(
            f.iter().find(|x| x.is_open()).unwrap().message,
            "nginx.service keeps 3.0G of deleted files open on /data: df counts them, du can't find them"
        );
        let text = details(keyed(&f, "deleted-open:nginx.service:/data").unwrap());
        assert!(
            text.contains("/data/log/access.log.1 (nginx, PID 812)") && text.contains("sudo systemctl restart nginx.service"),
            "{}",
            text
        );
        // 600M: worth a line, a warning only when space is short
        h.deleted = Some(vec![held(600 * MIB)]);
        assert!(
            open_keys(&review(&s, &h)).is_empty() && review(&s, &h).iter().any(|x| x.message.starts_with("nginx.service keeps 600.0M"))
        );
        s.filesystems[1].used = 42 * GIB;
        s.filesystems[1].avail = 8 * GIB;
        assert_eq!(open_keys(&review(&s, &h)), vec!["disk-full:/data", "deleted-open:nginx.service:/data"]);
        // the usual small ones, and a filesystem that is not listed
        h.deleted = Some(vec![held(100 * MIB), Deleted { mount: "/gone".into(), ..held(3 * GIB) }]);
        assert!(!review(&s, &h).iter().any(|x| x.message.contains("deleted files")));
        // without root nobody knows
        h.deleted = None;
        h.root = false;
        assert!(
            review(&s, &h).iter().any(|x| x.unchecked && x.message == "could not be read without root: deleted files that still use space")
        );

        let container = docker::Container { name: "shop-web-1".into(), ..Default::default() };
        let of = |owner: memory::Owner| restart_hint(&Deleted { owner, ..held(1) });
        assert!(of(memory::Owner::Container { id: "0123".into(), now: Some(Box::new(container)) }).ends_with("docker restart shop-web-1"));
        assert!(of(memory::Owner::Session { user: "deploy".into() }).contains("PID 812: ps -fp 812"));
    }

    fn grow(days: std::ops::Range<i64>, used: impl Fn(i64) -> u64) -> Vec<Sample> {
        days.map(|d| Sample { time: NOW - d * DAY, mount: "/data".into(), used: used(d), size: 100 * GIB }).rev().collect()
    }

    #[test]
    fn test_growth() {
        let fs = |used: u64| filesystem("/data", "ext4", 100 * GIB, used);
        // 2G a day, 24G free
        let steady = grow(0..20, |ago| (76 - 2 * ago as u64) * GIB);
        let g = forecast(&steady, &fs(76 * GIB), NOW).unwrap();
        assert_eq!((g.pace / MIB, g.over, g.full_in), (2048, 19, 12));
        // a few points say nothing, nor does a log nobody writes any more, nor another filesystem
        assert_eq!(forecast(&grow(0..3, |ago| (76 - 2 * ago as u64) * GIB), &fs(76 * GIB), NOW), None);
        assert_eq!(forecast(&steady[..2], &fs(76 * GIB), NOW), None);
        assert_eq!(forecast(&steady, &fs(76 * GIB), NOW + 10 * DAY), None);
        assert_eq!(forecast(&steady, &filesystem("/", "ext4", 100 * GIB, 76 * GIB), NOW), None);
        // up and down around the same value, and no change at all
        let noise = grow(0..20, |ago| 50 * GIB + (ago as u64 * 7 % 5) * GIB);
        assert_eq!(forecast(&noise, &fs(50 * GIB), NOW), None);
        assert_eq!(forecast(&grow(0..20, |_| 50 * GIB), &fs(50 * GIB), NOW), None);
        // one large file ten days ago
        assert_eq!(forecast(&grow(0..20, |ago| if ago < 10 { 70 * GIB } else { 40 * GIB }), &fs(70 * GIB), NOW), None);
        // it grew for two weeks and stopped a week ago
        assert_eq!(forecast(&grow(0..20, |ago| (70 - 2 * (ago as u64).saturating_sub(7)) * GIB), &fs(70 * GIB), NOW), None);
        // backups that are thinned out every ten days never fill it ...
        let saw = |ago: i64| (30 + 4 * (9 - ago as u64 % 10)) * GIB;
        assert_eq!(forecast(&grow(0..60, saw), &fs(66 * GIB), NOW), None);
        // ... until they get above everything there was
        let above = |ago: i64| if ago < 10 { saw(ago) + 10 * GIB } else { saw(ago) };
        assert!(forecast(&grow(0..60, above), &fs(76 * GIB), NOW).is_some());
        // one cleanup, then it goes on as before: the days since then count
        let cleaned = grow(0..30, |ago| if ago < 12 { (60 - 2 * ago as u64) * GIB } else { 80 * GIB });
        assert_eq!(forecast(&cleaned, &fs(60 * GIB), NOW).map(|g| (g.over, g.full_in)), Some((11, 20)));
        assert_eq!(
            (full_label(0), full_label(12), full_label(130)),
            ("in less than a day".to_string(), "in about 12 days".to_string(), "in about 4 months".to_string())
        );
    }

    #[test]
    fn test_review_growth() {
        let (mut s, mut h) = two_disks();
        s.filesystems[1] = filesystem("/data", "ext4", 100 * GIB, 76 * GIB);
        h.samples = grow(0..20, |ago| (76 - 2 * ago as u64) * GIB);
        let f = review(&s, &h);
        assert_eq!(open_keys(&f), vec!["disk-growth:/data"]);
        let g = keyed(&f, "disk-growth:/data").unwrap();
        assert_eq!(g.message, "/data is full in about 12 days at this pace: it grew by 2.0G a day over the last 19 days, 24.0G free");
        assert!(g.level == Level::Warn && details(g).contains("sudo du -xh --max-depth=2 '/data'"));
        assert!(
            super::super::finding::plain(&render_show(&s, &h))
                .contains("/data grew by 2.0G a day over the last 19 days: full in about 12 days")
        );
        // full already: one finding, which also says how long it takes
        s.filesystems[1] = filesystem("/data", "ext4", 100 * GIB, 92 * GIB);
        h.samples = grow(0..20, |ago| (92 - 2 * ago as u64) * GIB);
        let f = review(&s, &h);
        assert_eq!(open_keys(&f), vec!["disk-full:/data"]);
        assert!(details(keyed(&f, "disk-full:/data").unwrap()).contains("full in about 4 days"));
        // slow enough: nothing in the review
        s.filesystems[1] = filesystem("/data", "ext4", 100 * GIB, 40 * GIB);
        h.samples = grow(0..20, |ago| 40 * GIB - ago as u64 * GIB / 2);
        assert!(open_keys(&review(&s, &h)).is_empty());
        assert!(super::super::finding::plain(&render_show(&s, &h)).contains("full in about 4 months at this pace"));
    }

    #[test]
    fn test_usage_log() {
        let disks = [filesystem("/", "ext4", 25 * GIB, 10 * GIB), filesystem("/srv/my files", "xfs", 50 * GIB, 20 * GIB)];
        let log = add_samples(Vec::new(), &disks, NOW - DAY);
        let text = render_usage_log(&log);
        assert!(
            text.starts_with("# written by sq") && text.contains(&format!("{} /srv/my\\040files {} {}\n", NOW - DAY, 20 * GIB, 50 * GIB)),
            "{}",
            text
        );
        assert_eq!(parse_usage_log(&text), log);
        // the same day again: the later value counts, and each filesystem has one line a day
        let log = add_samples(add_samples(log, &disks, NOW), &disks[..1], NOW + 60);
        assert_eq!(
            log.iter().map(|s| (s.time, s.mount.as_str())).collect::<Vec<_>>(),
            vec![(NOW - DAY, "/"), (NOW - DAY, "/srv/my files"), (NOW, "/srv/my files"), (NOW + 60, "/"),]
        );
        // 90 days are kept; a line from the future goes
        let old = vec![
            Sample { time: NOW - 91 * DAY, mount: "/".into(), used: 1, size: 2 },
            Sample { time: NOW - 89 * DAY, mount: "/".into(), used: 1, size: 2 },
            Sample { time: NOW + 400 * DAY, mount: "/".into(), used: 1, size: 2 },
        ];
        assert_eq!(add_samples(old, &[], NOW).iter().map(|s| (NOW - s.time) / DAY).collect::<Vec<_>>(), vec![89]);
        // a damaged file: what can be read still counts
        let damaged = format!(
            "{} / 1000 2000\n{} / 10\n\0\0\0\0garbage\n-5 / 1 2\n{} / 9000 2000\n{} data 1 2\n{} / 1200 2000",
            NOW - 2 * DAY,
            NOW,
            NOW,
            NOW,
            NOW - DAY
        );
        assert_eq!(parse_usage_log(&damaged).iter().map(|s| s.used).collect::<Vec<_>>(), vec![1000, 1200]);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn test_clean_deletes_only_rotated_logs() {
        let dir = std::env::temp_dir().join(format!("sq-rotated-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("app")).unwrap();
        let old = ["syslog.1", "syslog.2.gz", "app/x.log-20261213", "app/x.log.old", "app/access.2026.12.10", "app/a b.12.zst"];
        // names that programs give to the file they write right now, or keep for good
        let kept = ["syslog", "auth.log.1", "app/java.log.0", "app/sudo.log.2.gz", "app/notes.txt", "app/v1.2.3-rc"];
        let fresh = ["access.log.2026.12.25", "log.192.0.2.15", "app/new.log.1"];
        for name in old.iter().chain(&kept).chain(&fresh) {
            std::fs::write(dir.join(name), "12345").unwrap();
        }
        let age = std::time::SystemTime::now() - std::time::Duration::from_secs(25 * 3_600);
        for name in old.iter().chain(&kept) {
            std::fs::File::options().write(true).open(dir.join(name)).unwrap().set_modified(age).unwrap();
        }
        let find = rotated_logs_find().replace("/var/log", dir.to_str().unwrap());
        let script = format!("{} -printf '%s\\n'; echo end", find);
        assert_eq!(sum_sizes(&util::capture(&script).unwrap().stdout), Some(5 * old.len() as u64));
        assert_eq!(util::capture(&format!("{} -delete", find)).unwrap().code, 0);
        for name in old {
            assert!(!dir.join(name).exists(), "{}", name);
        }
        for name in kept.iter().chain(&fresh) {
            assert!(dir.join(name).exists(), "{}", name);
        }
        std::fs::remove_dir_all(&dir).unwrap();

        // a search that was stopped is no small folder
        assert_eq!((sum_sizes("5\n7\nend\n"), sum_sizes("end\n"), sum_sizes("5\n7\n"), sum_sizes("")), (Some(12), Some(0), None, None));
        let s = DiskState { logs_timed_out: true, ..Default::default() };
        assert!(
            review(&s, &healthy()).iter().any(|x| x.unchecked && x.message.contains("/var/log could not be looked through within 20s"))
        );
        let shown = super::super::finding::plain(&render_show(&s, &healthy()));
        assert!(shown.lines().any(|l| l.contains("rotated logs") && l.contains("unknown")), "{}", shown);
        assert!(plan_steps(&s).is_empty());
    }

    #[test]
    fn test_clean_keeps_login_history() {
        let find = rotated_logs_find();
        for kept in ["auth.log*", "secure*", "sudo*", "wtmp*", "btmp*", "lastlog*", "faillog*"] {
            assert!(find.contains(&format!("! -name '{}'", kept)), "{}", kept);
        }
        let steps = plan_steps(&DiskState { rotated_logs: 50 * MIB, ..Default::default() });
        assert!(
            steps[0].about.contains("in the last 24 hours, who logged in and who used sudo (auth.log, wtmp, btmp, lastlog)"),
            "{}",
            steps[0].about
        );
    }

    #[test]
    fn test_clean_names_stopped_containers() {
        let container = |name: &str, image: &str, running: bool, finished: Option<i64>| docker::Container {
            id: format!("id-of-{}", name),
            name: name.into(),
            image: image.into(),
            running,
            finished,
            ..Default::default()
        };
        let list = [
            container("web", "nginx:1.27", true, None),
            container("old-db", "postgres:12", false, Some(NOW - 83 * DAY)),
            container("import", "shop/import:3", false, None),
        ];
        let text = super::super::finding::plain(&stopped_lines(Some(&list), NOW).join("\n"));
        assert!(
            text.contains("2 stopped container(s) go with the docker step, and every file written inside them (volumes stay)"),
            "{}",
            text
        );
        assert!(text.contains("old-db") && text.contains("postgres:12") && text.contains("(83 days ago)"), "{}", text);
        assert!(text.contains("import") && text.contains("never started") && !text.contains("nginx"), "{}", text);
        assert!(stopped_lines(Some(&list[..1]), NOW).is_empty() && stopped_lines(Some(&[]), NOW).is_empty());
        assert!(network_lines(&[]).is_empty());
        let text = super::super::finding::plain(&network_lines(&["proxy".into(), "lan".into()]).join(" "));
        assert!(text.starts_with("⚠ 2 network(s) made by hand go too, as no running container uses them: proxy, lan. "), "{}", text);
        // Docker does not answer: the prompt must not look as if there were none
        assert!(stopped_lines(None, NOW)[0].contains("could not be listed"));
        let usage = docker::DockerUsage { images: 3 << 30, prune: "sudo docker system prune -a -f".into(), ..Default::default() };
        let plan = |docker: docker::DockerUsage| plan_steps(&DiskState { docker: Some(docker), ..Default::default() }).remove(0);
        let step = plan(usage.clone());
        assert!(step.breaks.contains("what a stopped container wrote inside itself, not into a volume, is lost"), "{}", step.breaks);
        // the command is for the Docker whose containers were shown, and the other one is named
        assert_eq!(step.cmds, vec!["sudo docker system prune -a -f"]);
        assert!(!step.about.contains("Not touched"));
        let step = plan(docker::DockerUsage { other: Some("the system's own Docker (for that, run sq as root)".into()), ..usage });
        assert!(
            step.about.ends_with("volumes are kept. Not touched: the system's own Docker (for that, run sq as root)"),
            "{}",
            step.about
        );

        // what stopped after the question was not in it: nothing is deleted then
        let named: Vec<String> = ["id-of-old-db", "id-of-import"].iter().map(|id| id.to_string()).collect();
        assert_eq!(unnamed_stopped(&named, Some(&list)), None);
        let mut later = list.to_vec();
        later[0].running = false;
        assert!(unnamed_stopped(&named, Some(&later)).unwrap().ends_with("not in the list: web"));
        // the same name, but made again since then
        later = list.to_vec();
        later[1].id = "another-id".into();
        assert!(unnamed_stopped(&named, Some(&later)).unwrap().ends_with("not in the list: old-db"));
        assert!(unnamed_stopped(&[], Some(&list)).is_some() && unnamed_stopped(&named, None).is_some());
        assert_eq!(unnamed_stopped(&[], Some(&list[..1])), None);
    }

    #[test]
    fn test_caches_matter_when_space_is_short() {
        let mut s = DiskState {
            filesystems: vec![filesystem("/", "ext4", 500 * GIB, 100 * GIB)],
            apt_cache: Some(800 * MIB),
            coredumps: Some(GIB),
            ..Default::default()
        };
        s.docker = Some(docker::DockerUsage { total: 9 * GIB, images: 5 * GIB, ..Default::default() });
        // 5G on a disk with 400G free: worth a line, not a warning
        let f = review(&s, &healthy());
        assert!(open_keys(&f).is_empty(), "{:?}", f);
        assert!(f.iter().any(|x| x.level == Level::Info
            && x.message.starts_with("Docker: 5.0G reclaimable")
            && x.message.ends_with("(sq linux disk clean --docker yes)")));
        s.filesystems = vec![filesystem("/", "ext4", 20 * GIB, 17 * GIB)];
        assert_eq!(open_keys(&review(&s, &healthy())), vec!["disk-full:/", "apt-cache", "core-dumps", "docker-waste"]);
        // Docker's data on a disk of its own: that one counts
        s.filesystems = vec![filesystem("/", "ext4", 500 * GIB, 100 * GIB), filesystem("/var/lib/docker", "ext4", 20 * GIB, 8 * GIB)];
        assert_eq!(open_keys(&review(&s, &healthy())), vec!["docker-waste"]);
    }

    #[test]
    fn test_what_could_not_be_read() {
        let (s, _) = two_disks();
        let f = review(&s, &Health { now: NOW, ..Default::default() });
        let line = f.iter().find(|x| x.unchecked).unwrap();
        assert_eq!(line.message, "could not be read without root: disk errors in the kernel log, deleted files that still use space");
        assert!(!f.iter().any(|x| x.message.contains("no disk errors")));
        // a container: its host watches the disks
        let f = review(&s, &Health { container: Some("lxc".into()), ..healthy() });
        assert!(f.iter().any(|x| x.level == Level::Info && x.message.contains("on the host of this container, not in it (lxc)")));
        assert!(!f.iter().any(|x| x.unchecked || x.message.contains("kernel log")), "{:?}", f);
    }
}

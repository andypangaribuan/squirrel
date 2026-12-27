/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! The package system's own state: who is working on it right now, whether an installation was cut off, and why an
//! upgrade ended with an error.
//!
//! An installation that is still running looks exactly like one that was cut off (dpkg's journal has entries, packages
//! are half-installed), so the lock is looked at first: `dpkg --configure -a` is wrong advice while apt is at work.

use super::{Upgrade, listed, sys, third_party};
use crate::{color, util};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

/// (file, a process that holds it is installing). The lists lock alone is an `apt-get update`.
const LOCKS: &[(&str, bool)] = &[
    ("/var/lib/dpkg/lock-frontend", true),
    ("/var/lib/dpkg/lock", true),
    ("/var/cache/apt/archives/lock", true),
    ("/var/lib/apt/lists/lock", false),
];

/// Names (as /proc shows them, at most 15 characters) of what may hold these locks.
const TOOLS: &[&str] =
    &["apt", "apt-get", "aptitude", "dpkg", "unattended-upgr", "apt.systemd.dai", "packagekitd", "synaptic", "nala", "do-release-upgr"];

/// How long `upgrade` waits for another package tool.
pub const PATIENCE: Duration = Duration::from_secs(120);

/// The process that holds one of apt's or dpkg's locks.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Holder {
    pub pid: u32,
    pub name: String,
    /// It installs or removes packages; otherwise it only refreshes the lists.
    pub installing: bool,
}

impl Holder {
    /// `unattended-upgrades (process 812)`
    pub fn who(&self) -> String {
        let name = match self.name.as_str() {
            "unattended-upgr" => "unattended-upgrades",
            "apt.systemd.dai" => "apt's daily job",
            "do-release-upgr" => "do-release-upgrade",
            "" => "a process",
            name => name,
        };
        format!("{} (process {})", name, self.pid)
    }
}

/// The processes that hold a lock on the file with this inode, in `/proc/locks` text: (pid, the device matches too).
/// `44: POSIX  ADVISORY  WRITE 812 08:01:393231 0 EOF`; a line with `->` only waits for the lock above it.
pub fn lock_holders(locks: &str, device: (u64, u64), inode: u64) -> Vec<(u32, bool)> {
    let mut out = Vec::new();
    for line in locks.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        let [_, kind, _, _, pid, file, ..] = words[..] else {
            continue;
        };
        if kind == "->" {
            continue;
        }
        let mut parts = file.split(':');
        let (Some(major), Some(minor), Some(node)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        let same_device = (u64::from_str_radix(major, 16).ok(), u64::from_str_radix(minor, 16).ok()) == (Some(device.0), Some(device.1));
        if node.parse::<u64>() == Ok(inode)
            && let Ok(pid) = pid.parse::<u32>()
            && pid > 0
        {
            out.push((pid, same_device));
        }
    }
    out
}

/// Device numbers as /proc/locks writes them, from `st_dev` (Linux' layout).
fn device_numbers(dev: u64) -> (u64, u64) {
    (((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff), (dev & 0xff) | ((dev >> 12) & !0xff))
}

/// Who holds the package system right now. Every user may read /proc/locks.
pub fn holder() -> Option<Holder> {
    use std::os::unix::fs::MetadataExt;
    let locks = std::fs::read_to_string("/proc/locks").ok()?;
    let mut lists: Option<Holder> = None;
    for (file, installing) in LOCKS {
        let Ok(meta) = std::fs::metadata(file) else {
            continue;
        };
        for (pid, same_device) in lock_holders(&locks, device_numbers(meta.dev()), meta.ino()) {
            let name = std::fs::read_to_string(format!("/proc/{}/comm", pid)).map(|c| c.trim().to_string()).unwrap_or_default();
            // Btrfs shows another device number in /proc/locks than stat does: there the name has to fit
            if !same_device && !TOOLS.contains(&name.as_str()) {
                continue;
            }
            let found = Holder { pid, name, installing: *installing };
            if *installing {
                return Some(found);
            }
            lists.get_or_insert(found);
        }
    }
    lists
}

/// Wait until no other package tool is at work. `Err`: who still is, after `PATIENCE`.
pub fn wait_until_free() -> Result<(), Holder> {
    let start = Instant::now();
    let mut told = 0;
    while let Some(h) = holder() {
        if start.elapsed() >= PATIENCE {
            return Err(h);
        }
        if told != h.pid {
            println!("{} {} is working on the packages: waiting for it, up to 2 minutes", color::gray("·"), h.who());
            told = h.pid;
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------------
// dpkg's state
// ---------------------------------------------------------------------------------------------------------------------

/// What `dpkg --audit` reports, read from `dpkg-query -W -f='${db:Status-Abbrev}|${Package}\n'` (which needs no root):
/// packages left unpacked, half-installed, half-configured or waiting for triggers, and those that must be
/// reinstalled. The abbreviation is wanted state, current state, error flag: `ii `, `iU `, `iF `, `iHR`.
pub fn parse_dpkg_problems(out: &str) -> Vec<String> {
    let mut list: Vec<String> = Vec::new();
    for line in out.lines() {
        let mut fields = line.split('|');
        let (Some(status), Some(name)) = (fields.next(), fields.next()) else {
            continue;
        };
        let mut chars = status.chars();
        let (_, current, error) = (chars.next(), chars.next().unwrap_or(' '), chars.next().unwrap_or(' '));
        if (matches!(current, 'U' | 'H' | 'F' | 'W' | 't') || error == 'R') && !list.iter().any(|n| n == name.trim()) {
            list.push(name.trim().to_string());
        }
    }
    list
}

/// dpkg's journal has entries: it was cut off, or it is running.
pub fn dpkg_interrupted() -> bool {
    std::fs::read_dir("/var/lib/dpkg/updates")
        .map(|d| d.flatten().any(|e| e.file_name().to_string_lossy().chars().all(|c| c.is_ascii_digit())))
        .unwrap_or(false)
}

// ---------------------------------------------------------------------------------------------------------------------
// Why an upgrade failed
// ---------------------------------------------------------------------------------------------------------------------

/// What an upgrade that ended with an error left behind.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Failure {
    /// How many packages were to be upgraded, how many are done, and those that still have the old version.
    pub total: usize,
    pub done: usize,
    pub left: Vec<Upgrade>,
    /// Packages whose installation did not finish.
    pub unfinished: Vec<String>,
    pub interrupted: bool,
    /// Another package tool installs something. One that only refreshes the lists stood in nobody's way.
    pub holder: Option<Holder>,
    /// Nearly full filesystems: (mount point, free bytes).
    pub full: Vec<(String, u64)>,
}

/// Less than this on a filesystem apt writes to, and an upgrade is likely to fail.
const TIGHT: u64 = 100 * 1024 * 1024;

/// The upgrades that are not in place, from `status|name|version` lines of dpkg-query.
pub fn not_done(upgrades: &[Upgrade], dpkg: &str) -> Vec<Upgrade> {
    let mut versions: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for line in dpkg.lines() {
        let mut f = line.splitn(3, '|');
        if let (Some(_), Some(name), Some(version)) = (f.next(), f.next(), f.next()) {
            versions.entry(name).or_default().push(version.trim());
        }
    }
    let done = |u: &Upgrade| versions.get(u.name.split(':').next().unwrap_or("")).is_some_and(|v| v.contains(&u.new.as_str()));
    upgrades.iter().filter(|u| !done(u)).cloned().collect()
}

/// The new version alone is not enough: dpkg may not have finished with it.
fn count_done(upgrades: &[Upgrade], left: &[Upgrade], unfinished: &[String]) -> usize {
    let half = |u: &Upgrade| unfinished.iter().any(|n| Some(n.as_str()) == u.name.split(':').next());
    upgrades.iter().filter(|u| !left.contains(u) && !half(u)).count()
}

/// Mount points with too little room, from `df -Pk` output (each once).
pub fn tight_mounts(df: &str) -> Vec<(String, u64)> {
    let mut out: Vec<(String, u64)> = Vec::new();
    for (mount, _, free) in super::rel::parse_df_pk(df) {
        if free < TIGHT && !out.iter().any(|(m, _)| *m == mount) {
            out.push((mount, free));
        }
    }
    out
}

/// What the server looks like after `apt-get upgrade` failed.
pub fn after_failure(upgrades: &[Upgrade]) -> Failure {
    let run = |cmd: &str| util::exec(&format!("{} 2>/dev/null", cmd), false, false).1;
    let dpkg = run("dpkg-query -W -f='${db:Status-Abbrev}|${Package}|${Version}\\n'");
    let mounts: Vec<&str> = ["/", "/var", "/usr", "/boot"].into_iter().filter(|p| Path::new(p).exists()).collect();
    let left = not_done(upgrades, &dpkg);
    let unfinished = parse_dpkg_problems(&dpkg);
    Failure {
        total: upgrades.len(),
        done: count_done(upgrades, &left, &unfinished),
        left,
        unfinished,
        interrupted: dpkg_interrupted(),
        holder: holder().filter(|h| h.installing),
        full: tight_mounts(&run(&format!("df -Pk {}", mounts.join(" ")))),
    }
}

impl Failure {
    /// Nothing was changed: apt downloads every package before it installs the first one.
    pub fn untouched(&self) -> bool {
        self.done == 0 && self.unfinished.is_empty() && !self.interrupted
    }

    /// Everything is installed except packages of third-party sources: with `--fix-missing`, apt leaves out what it cannot
    /// download, and still ends with an error. A new package counts for the one that needs it, which is left out too.
    pub fn only_vendors_left(&self) -> bool {
        let mut outdated = self.left.iter().filter(|u| !u.old.is_empty()).peekable();
        self.done > 0
            && self.unfinished.is_empty()
            && !self.interrupted
            && self.holder.is_none()
            && outdated.peek().is_some()
            && outdated.all(|u| third_party(&u.origin).is_some())
    }

    /// Every package is in place, and apt still ended with an error: a job that runs after the last package, or a Ctrl-C
    /// that came too late to stop anything.
    fn only_the_end(&self) -> bool {
        self.done > 0 && self.left.is_empty() && self.unfinished.is_empty() && !self.interrupted
    }

    pub fn headline(&self) -> &'static str {
        if self.only_the_end() { "every package got its new version, but apt-get ended with an error" } else { "apt-get upgrade failed" }
    }

    /// What happened and what to do now, as lines below the error. `missing_files`: what to say when apt could not
    /// download a package, the most common reason when nothing was changed.
    pub fn explain(&self, missing_files: Vec<String>) -> Vec<String> {
        let gray = |t: String| color::gray(&t);
        let fix = |cmd: &str| format!("{} {}", color::gray("fix:"), color::yellow(cmd));
        let mut out = Vec::new();
        if let Some(h) = &self.holder {
            out.push(gray(format!("{} is working on the packages at the same time. When it has finished, run the upgrade again", h.who())));
            return out;
        }
        if self.only_the_end() {
            out.push(gray("the reason is in the output above: something that runs after the last package".to_string()));
        } else if self.done > 0 {
            out.push(gray(format!("{} of {} package(s) got their new version", self.done, self.total)));
        }
        for (mount, free) in &self.full {
            out.push(gray(format!("{} is nearly full, only {} free: make room first (sq linux disk)", mount, sys::format_size(*free))));
        }
        if !self.unfinished.is_empty() {
            out.push(gray(format!(
                "the installation of {} did not finish. The reason is in the output above (also at the end of \
                 /var/log/apt/term.log): often a service that does not start with its configuration",
                listed(&self.unfinished, 4)
            )));
            out.push(gray("solve that first, then let dpkg finish the job:".to_string()));
            out.push(fix("sudo dpkg --configure -a"));
        } else if self.interrupted {
            out.push(gray("dpkg was cut off in the middle of its work. Let it finish, then run the upgrade again:".to_string()));
            out.push(fix("sudo dpkg --configure -a"));
        } else if self.untouched() && self.full.is_empty() {
            out.push(gray("nothing was changed: apt downloads every package before it installs the first one".to_string()));
            out.extend(missing_files);
        } else if !self.left.is_empty() {
            out.push(gray("run it again for the rest".to_string()));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::super::plain;
    use super::*;

    #[test]
    fn test_lock_holders() {
        // Debian 12, unattended-upgrades at work; the second line waits for the first
        let locks = "1: FLOCK  ADVISORY  WRITE 70 00:81:9 0 EOF
44: POSIX  ADVISORY  WRITE 146 00:81:2504240 0 EOF
44: -> POSIX  ADVISORY  WRITE 201 00:81:2504240 0 EOF
45: POSIX  ADVISORY  READ 9 08:01:2504240 0 EOF
46: OFDLCK ADVISORY  WRITE -1 00:81:2504240 0 EOF
";
        assert_eq!(device_numbers(129), (0, 0x81));
        assert_eq!(device_numbers(0x801), (8, 1));
        assert_eq!(lock_holders(locks, (0, 0x81), 2504240), [(146, true), (9, false)], "a waiting process holds nothing");
        assert!(lock_holders(locks, (0, 0x81), 77).is_empty() && lock_holders("", (0, 0x81), 1).is_empty());
        assert_eq!(Holder { pid: 146, name: "unattended-upgr".into(), installing: true }.who(), "unattended-upgrades (process 146)");
        assert_eq!(Holder { pid: 7, ..Default::default() }.who(), "a process (process 7)");
    }

    #[test]
    fn test_dpkg_problems() {
        let status = "ii |adduser\nrc |oldconfig\nun |never\nhi |held-and-fine\niU |hello|2.10\niF |nginx-common\niHR|broken\nit |man-db\npi |to-purge\n";
        assert_eq!(parse_dpkg_problems(status), ["hello", "nginx-common", "broken", "man-db"]);
        assert!(parse_dpkg_problems("").is_empty());
    }

    fn up(name: &str, new: &str) -> Upgrade {
        Upgrade { name: name.into(), old: "1.0".into(), new: new.into(), ..Default::default() }
    }

    fn from(name: &str, origin: &str) -> Upgrade {
        Upgrade { origin: origin.into(), ..up(name, "1.1") }
    }

    /// Some packages that did not get their new version.
    fn some_left(n: usize) -> Vec<Upgrade> {
        vec![from("libc6", "Debian-Security:13/stable-security"); n]
    }

    #[test]
    fn test_a_vendor_that_is_down_is_left_out() {
        // F9: its last known update could not be downloaded, and that stopped the security updates as well
        let vendor = || vec![from("vendor-tool", "."), from("docker-ce", "Docker:trixie")];
        assert!(Failure { done: 4, left: vendor(), ..Default::default() }.only_vendors_left());
        // the package it would bring in is not there either
        let mut with_new = vendor();
        with_new.push(Upgrade { old: String::new(), ..from("libfoo1", "Debian:13.8/stable") });
        assert!(Failure { done: 4, left: with_new, ..Default::default() }.only_vendors_left());
        // the distribution's own are missing, something is half done, or nothing came at all: that is a failure
        let mut own = vendor();
        own.extend(some_left(1));
        assert!(!Failure { done: 4, left: own, ..Default::default() }.only_vendors_left());
        assert!(!Failure { done: 4, left: vendor(), unfinished: vec!["docker-ce".into()], ..Default::default() }.only_vendors_left());
        assert!(!Failure { done: 0, left: vendor(), ..Default::default() }.only_vendors_left());
        assert!(!Failure { done: 4, ..Default::default() }.only_vendors_left(), "nothing is missing: the error was another one");
    }

    #[test]
    fn test_what_got_installed() {
        let dpkg = "ii |slowpkg|1.0\niF |nginx|1.1\nii |libc6|2.41-12+deb13u2\nii |libc6|2.41-12+deb13u1\n";
        let upgrades = [up("slowpkg", "1.1"), up("nginx", "1.1"), up("libc6:i386", "2.41-12+deb13u2")];
        let left = not_done(&upgrades, dpkg);
        assert_eq!(left, [up("slowpkg", "1.1")]);
        assert_eq!(count_done(&upgrades, &left, &parse_dpkg_problems(dpkg)), 1, "nginx has its new version, but is not configured");
        let df = "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/vda1 100 90 5000 90% /\n/dev/vda1 100 90 5000 90% /\n/dev/vdb1 100 90 900000 9% /var\n";
        assert_eq!(tight_mounts(df), [("/".to_string(), 5000 * 1024)]);
    }

    #[test]
    fn test_failure_is_explained_by_what_happened() {
        let hint = || vec!["a mirror can be in the middle of an update: run it again later".to_string()];
        let text = |f: Failure| plain(&f.explain(hint()).join("\n"));
        // A10: the postinst of a package failed. Nothing about a 404, and not "nothing was installed"
        let t = text(Failure { total: 3, done: 2, unfinished: vec!["slowpkg".into()], ..Default::default() });
        assert!(t.contains("2 of 3 package(s) got their new version") && t.contains("the installation of slowpkg did not finish"), "{}", t);
        assert!(t.contains("fix: sudo dpkg --configure -a") && !t.contains("mirror") && !t.contains("nothing was changed"), "{}", t);
        // A10: another tool holds the lock. `dpkg --configure -a` would fail, and nothing is broken
        let busy = Holder { pid: 146, name: "unattended-upgr".into(), installing: true };
        let t = text(Failure { interrupted: true, unfinished: vec!["x".into()], holder: Some(busy), ..Default::default() });
        assert!(t.starts_with("unattended-upgrades (process 146) is working on the packages at the same time"), "{}", t);
        assert!(!t.contains("dpkg --configure"), "{}", t);
        // Ctrl-C in the middle
        let t = text(Failure { done: 1, left: some_left(2), interrupted: true, ..Default::default() });
        assert!(t.contains("dpkg was cut off") && t.contains("sudo dpkg --configure -a"), "{}", t);
        // a download failed: only then the 404 hint
        let t = text(Failure { left: some_left(3), ..Default::default() });
        assert!(t.contains("nothing was changed") && t.contains("a mirror can be in the middle"), "{}", t);
        let t = text(Failure { left: some_left(3), full: vec![("/var".into(), 12 * 1024 * 1024)], ..Default::default() });
        assert!(t.contains("/var is nearly full, only 12.0M free") && !t.contains("mirror"), "{}", t);
        let t = text(Failure { done: 1, left: some_left(2), ..Default::default() });
        assert!(t.ends_with("run it again for the rest"), "{}", t);
        // a job of the admin's own that apt calls at the end, or a Ctrl-C that came too late: nothing is left to run again
        let end = Failure { done: 3, ..Default::default() };
        assert!(end.headline().starts_with("every package got its new version"), "{}", end.headline());
        let t = text(end);
        assert!(t.contains("the reason is in the output above") && !t.contains("again") && !t.contains("nothing was changed"), "{}", t);
        assert_eq!(Failure { done: 3, unfinished: vec!["x".into()], ..Default::default() }.headline(), "apt-get upgrade failed");
    }
}

/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Updates that exist but do not come with `upgrade`: packages on hold, packages apt keeps back, updates Ubuntu hands
//! out in phases, fixes that need Ubuntu Pro, and what a release upgrade left behind. Most of it is harmless. A security
//! fix among them is not: apt mentions it in one line at best, and it stays missing for years.

use super::sources::{AptSource, VersionTable, built_for_older};
use super::unused::{Unused, always_wanted};
use super::{Pending, Upgrade, kernel_flavors, listed, names_preview, rel, same_flavor, sys, version_cmp};
use crate::{color, util};
use serde_json::Value;
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::path::Path;

/// A security fix `apt-get upgrade` keeps back, because it would take another package away.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct KeptFix {
    pub name: String,
    pub installed: String,
    pub fixed: String,
    /// Packages on hold that would have to move with it.
    pub held_by: Vec<String>,
    /// Packages that go when it is installed by hand.
    pub removes: Vec<String>,
    /// It cannot be installed by hand either: apt's error.
    pub error: Option<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Withheld {
    /// `apt-mark showhold`
    pub held: Vec<String>,
    /// The updates held packages would get.
    pub held_updates: Vec<Upgrade>,
    /// For a security fix among them: the other held packages it only moves with (`curl` and `libcurl4`).
    pub held_with: BTreeMap<String, Vec<String>>,
    /// Kept back by apt for its own reasons: neither on hold nor waiting for its phase.
    pub kept: Vec<String>,
    /// The security fixes among them.
    pub kept_fixes: Vec<KeptFix>,
    /// `kept_fixes` is all of them for certain: every kept update is the distribution's, and its security archive is known.
    /// A vendor's repository does not say which update is a security fix.
    pub kept_sure: bool,
    /// Ubuntu gives an update to a part of the servers first; this one is not among them yet.
    pub phased: Vec<String>,
    /// Packages still at the version of an older release, although this one has a newer version; and that release.
    pub unfinished: Vec<String>,
    pub older: String,
    /// Packages with a security fix that only comes with Ubuntu Pro.
    pub pro: Vec<String>,
    pub kernel: Option<LoneKernel>,
    /// (package, installed version) without any source: nothing updates them.
    pub sourceless: Vec<(String, String)>,
}

/// A kernel that gets no updates. Each one is a package of its own (`linux-image-6.12.41+deb13-amd64`), and only a package
/// like `linux-image-amd64`, which depends on the newest, brings the next. Whoever purges a kernel that does not start
/// takes that one along, and from then on apt has nothing newer to offer: "up to date" for ever.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LoneKernel {
    pub package: String,
    /// The package that brings the next ones; `None` when apt knows of none for this kernel.
    pub follower: Option<String>,
}

impl LoneKernel {
    pub fn doubt(&self) -> String {
        match &self.follower {
            Some(f) => format!("the kernel gets no updates ({} is not installed)", f),
            None => "the kernel gets no updates".to_string(),
        }
    }

    pub fn finding(&self) -> sys::Finding {
        let gray = |t: String| color::gray(&t);
        let key = "kernel-without-updates";
        match &self.follower {
            Some(f) => {
                sys::warn(key, format!("the kernel gets no updates here: {}, the package that brings each new one, is not installed", f))
                    .with_details(vec![gray(format!(
                        "{} is a package of its own, and apt never has a newer version of it. This happens when a kernel is purged: \
                         that package goes along",
                        self.package
                    ))])
                    .with_fix(&format!("sudo apt install {}", f))
            }
            None => sys::warn(
                key,
                format!("the kernel gets no updates here: {} is installed without a package that brings each new one", self.package),
            )
            .with_details(vec![gray(
                "such a package depends on the newest kernel, like linux-image-amd64: apt list 'linux-image-*'".into(),
            )]),
        }
    }
}

/// The release in the name of a kernel's package: `linux-image-6.12.41+deb13-amd64`, `linux-image-unsigned-6.8.0-45-generic`.
fn kernel_release(package: &str) -> Option<&str> {
    let rest = package.strip_prefix("linux-image-")?;
    let rest = rest.strip_prefix("unsigned-").unwrap_or(rest);
    (rest.starts_with(|c: char| c.is_ascii_digit()) && !rest.ends_with("-dbg") && !rest.ends_with("-dbgsym")).then_some(rest)
}

/// The names in a `Depends` field: `a (>= 1), b | c:any`.
fn depends_on(field: &str) -> impl Iterator<Item = &str> {
    field.split([',', '|']).filter_map(|d| d.split_whitespace().next()).map(|d| d.split(':').next().unwrap_or(d))
}

/// The package of the running kernel, when no installed package brings its successors. `dpkg`: lines like
/// `ii |linux-image-amd64|, linux-image-6.12.41+deb13-amd64 (= 6.12.41-1)`.
fn unfollowed_kernel(running: &str, dpkg: &str) -> Option<String> {
    let mut own = None;
    for line in dpkg.lines() {
        let mut f = line.splitn(3, '|');
        let (Some(status), Some(name), Some(depends)) = (f.next(), f.next(), f.next()) else {
            continue;
        };
        if matches!(status.chars().nth(1), None | Some('n' | 'c')) {
            continue;
        }
        if kernel_release(name) == Some(running) {
            own = Some(name.to_string());
        }
        // the modules of a kernel depend on it too, and are as fixed to its release
        if depends_on(depends).filter_map(kernel_release).any(|release| !name.contains(release)) {
            return None;
        }
    }
    own
}

/// Which package of an `apt-cache show` answer leads to a kernel of this kind that is not older than the running one.
fn follower_in(shown: &str, running: &str) -> Option<String> {
    shown.split("\n\n").find_map(|block| {
        let get = |key: &str| block.lines().find_map(|l| l.strip_prefix(key));
        let release = depends_on(get("Depends: ")?).find_map(kernel_release)?;
        let fits = same_flavor(release, running) && version_cmp(release, running) != Ordering::Less;
        fits.then(|| get("Package: ").map(|p| p.trim().to_string())).flatten()
    })
}

pub fn load_lone_kernel(running: &str, os: &sys::OsRelease) -> Option<LoneKernel> {
    let run = |cmd: String| util::exec(&format!("{} 2>/dev/null", cmd), false, false).1;
    let format = "${db:Status-Abbrev}|${Package}|${Pre-Depends}, ${Depends}\\n";
    let dpkg = run(format!("dpkg-query -W -f='{}' | grep -F linux-image-", format));
    let package = unfollowed_kernel(running, &dpkg)?;
    // Ubuntu's virtual machines have the generic kernel without the extra modules
    let extra = dpkg.contains(&format!("|linux-modules-extra-{}|", running));
    let mut names: Vec<String> = Vec::new();
    for flavor in kernel_flavors(running) {
        let plain = if flavor == "generic" && !extra { "virtual".to_string() } else { flavor };
        names.push(format!("linux-image-{}", plain));
        names.push(format!("linux-image-{}-hwe-{}", plain, os.version_id));
    }
    let names: Vec<String> = names.iter().map(|n| util::shell_word(n)).collect();
    let follower = follower_in(&run(format!("apt-cache show --no-all-versions {}", names.join(" "))), running);
    Some(LoneKernel { package, follower })
}

/// Packages of which no source has any version: installed from a file, left over from an older release, or their source
/// was removed or switched off. Not those a clean-up takes away, and not old kernels: the archive drops them first.
pub fn sourceless(tables: &[VersionTable], unused: &Unused) -> Vec<(String, String)> {
    let kernel =
        |name: &str| name.starts_with("linux-") && name.split('-').any(|p| p.starts_with(|c: char| c.is_ascii_digit()) && p.contains('.'));
    let leaves = |name: &str| unused.remove.iter().chain(unused.later.iter().map(|(p, _)| p)).any(|p| p == name);
    let alone: Vec<&VersionTable> = tables.iter().filter(|t| !t.rows.is_empty() && !t.offered()).collect();
    if alone.len() * 2 >= tables.len() {
        return Vec::new(); // apt knows of (nearly) no source at all: that says nothing about the packages
    }
    alone.iter().filter(|t| !kernel(&t.name) && !leaves(&t.name)).map(|t| (t.name.clone(), t.installed.clone())).collect()
}

impl Withheld {
    /// Held packages that miss a security fix.
    pub fn held_fixes(&self) -> Vec<&Upgrade> {
        self.held_updates.iter().filter(|u| u.security).collect()
    }
}

/// Sort what apt printed as "kept back": (really kept back, waiting for its phase). Held packages are on that list too
/// and are left out. apt before 2.8 also puts updates there whose phase has not reached this server: their version
/// table says so (`(phased 20%)`).
pub fn sort_kept(pending: &Pending, held: &[String], tables: &[VersionTable]) -> (Vec<String>, Vec<String>) {
    let mut phased = pending.phased.clone();
    let mut kept = Vec::new();
    for name in pending.kept_back.iter().filter(|n| !held.contains(n) && !pending.phased.contains(n)) {
        let waits = tables.iter().find(|t| t.name == *name).and_then(VersionTable::upgrade).is_some_and(|r| r.phased);
        if waits { phased.push(name.clone()) } else { kept.push(name.clone()) }
    }
    (kept, phased)
}

/// Every one of these packages waits for a version of the distribution itself.
pub fn all_official(names: &[String], tables: &[VersionTable], sources: &[AptSource]) -> bool {
    let update = |n: &String| tables.iter().find(|t| t.name == *n).and_then(VersionTable::upgrade);
    names.iter().all(|n| update(n).is_some_and(|r| r.from(sources).any(AptSource::official)))
}

/// Packages that still have the version of the release before this one, while this release has a newer version of them:
/// a release upgrade that stopped halfway. Nobody publishes security updates for them. Returns that release too.
pub fn unfinished(tables: &[VersionTable], sources: &[AptSource], os: &sys::OsRelease) -> (Vec<String>, String) {
    let mut names = Vec::new();
    let mut older = String::new();
    for t in tables {
        let Some(from) = built_for_older(&t.installed, os) else {
            continue;
        };
        let newer_here = |s: &AptSource| s.official() && !s.backports() && s.of_release(&os.version_codename);
        if t.upgrade().is_some_and(|r| r.from(sources).any(newer_here)) {
            names.push(t.name.clone());
            older = from;
        }
    }
    (names, older)
}

/// What `apt-get install --only-upgrade <package>` would do.
#[derive(Debug, Default)]
struct Trial {
    installs: Vec<String>,
    removes: Vec<String>,
    /// It cannot be done.
    error: Option<String>,
}

/// Where apt is set up to clean up at every install, the unused packages would show up too, and they stand in nobody's
/// way. `ignore_holds`: as if nothing was on hold, which only apt's classic solver can do.
fn try_alone(name: &str, ignore_holds: bool) -> Trial {
    let cmd = format!(
        "apt-get -s -o Debug::NoLocking=1 -o APT::Get::AutomaticRemove=false {}install --only-upgrade {}",
        if ignore_holds { "-o APT::Solver=internal --ignore-hold " } else { "" },
        util::shell_single_quote(name)
    );
    let (is_err, out) = super::apt_read(&cmd);
    Trial {
        installs: super::parse_simulation(&out).upgrades.into_iter().map(|u| u.name).collect(),
        removes: super::unused::parse_removals(&out),
        error: is_err.then(|| super::first_apt_error(&out)),
    }
}

/// The packages on hold that move with this one.
fn held_among(trial: &Trial, name: &str, held: &[String]) -> Vec<String> {
    held.iter().filter(|h| *h != name && trial.installs.contains(h)).cloned().collect()
}

/// The security fixes among the packages apt keeps back, and what installing them by hand would do.
pub fn load_kept_fixes(kept: &[String], held: &[String], tables: &[VersionTable], sources: &[AptSource], codename: &str) -> Vec<KeptFix> {
    let mut out = Vec::new();
    for t in tables.iter().filter(|t| kept.contains(&t.name)) {
        let Some(fix) = t.security_fix(sources, codename) else {
            continue;
        };
        let mut trial = try_alone(&t.name, false);
        let mut held_by = Vec::new();
        if trial.error.is_some() && !held.is_empty() {
            let free = try_alone(&t.name, true);
            held_by = held_among(&free, &t.name, held);
            if free.error.is_none() && !held_by.is_empty() {
                trial = free;
            }
        }
        out.push(KeptFix {
            name: t.name.clone(),
            installed: t.installed.clone(),
            fixed: fix.version.clone(),
            held_by,
            removes: trial.removes,
            error: trial.error,
        });
    }
    out
}

/// Which held packages belong together, for the security fixes among their updates. One question to apt for each, so
/// not for dozens.
pub fn load_held_with(updates: &[Upgrade], held: &[String]) -> BTreeMap<String, Vec<String>> {
    if held.len() < 2 {
        return BTreeMap::new();
    }
    let fixes = updates.iter().filter(|u| u.security).take(8);
    fixes.map(|u| (u.name.clone(), held_among(&try_alone(&u.name, true), &u.name, held))).filter(|(_, with)| !with.is_empty()).collect()
}

/// The command that lets packages go and brings one of them up to date. All of them are named: apt 3 does not move a
/// package that another one needs in a new version unless it is told to.
fn unhold_command(held: &[String], name: &str) -> String {
    let mut all = held.to_vec();
    if !all.iter().any(|h| h == name) {
        all.push(name.to_string());
    }
    all.sort();
    format!("sudo apt-mark unhold {} && sudo apt-get install --only-upgrade {}", held.join(" "), all.join(" "))
}

/// Packages whose security fix needs Ubuntu Pro, from `pro security-status --format json`: `pending_attach` (no
/// subscription), `pending_enable` (the service is off).
pub fn parse_pro(out: &str) -> Vec<String> {
    let Some(v) = out.lines().find(|l| l.starts_with('{')).and_then(|l| serde_json::from_str::<Value>(l).ok()) else {
        return Vec::new();
    };
    let mut names: Vec<String> = v["packages"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| matches!(p["status"].as_str(), Some("pending_attach" | "pending_enable")))
        .filter_map(|p| p["package"].as_str().map(String::from))
        .collect();
    names.sort();
    names.dedup();
    names
}

/// `pro` answers without a subscription, but only from lists Ubuntu's daily job has fetched: without them it reports
/// zero, which means nothing. It takes a second, so only `show` and `review` ask.
pub fn load_pro(os: &sys::OsRelease) -> Vec<String> {
    const LISTS: &str = "/var/lib/ubuntu-advantage/apt-esm/var/lib/apt/lists";
    let fetched =
        || std::fs::read_dir(Path::new(LISTS)).is_ok_and(|d| d.flatten().any(|e| e.file_name().to_string_lossy().contains("_Packages")));
    if os.id != "ubuntu" || !fetched() || !sys::command_exists("pro") {
        return Vec::new();
    }
    parse_pro(&util::exec("timeout 20 pro security-status --format json 2>/dev/null", false, false).1)
}

/// `docker-ce 5:27.5.0 → 5:27.5.1`
pub fn changes(list: &[&Upgrade]) -> String {
    let items: Vec<String> = list.iter().map(|u| format!("{} {} → {}", u.name, u.old, u.new)).collect();
    listed(&items, 4)
}

/// What stays missing although it exists, the dangerous part first.
pub fn findings(w: &Withheld, os: &sys::OsRelease) -> Vec<sys::Finding> {
    let gray = |t: &str| color::gray(t);
    let distro = rel::distro(os).map(rel::Distro::name).unwrap_or("release");
    let mut out = Vec::new();

    // --- half of a release upgrade
    if !w.unfinished.is_empty() {
        let message = format!(
            "the upgrade to {} {} was not finished: {} package(s) are still those of {} {} and get no security updates: {}",
            distro,
            os.version_id,
            w.unfinished.len(),
            distro,
            w.older,
            names_preview(&w.unfinished)
        );
        // a few leftovers are a loose end; dozens (libc without systemd, ssh without openssl) are a broken system
        let key = "release-upgrade-unfinished";
        let f = if w.unfinished.len() >= 5 { sys::fail(key, message) } else { sys::warn(key, message) };
        out.push(
            f.with_details(vec![gray("it lists what it removes and installs, and asks: read that before you say yes")])
                .with_fix("sudo apt full-upgrade"),
        );
    }

    // --- on hold
    for u in w.held_fixes() {
        let f = sys::warn(
            format!("held-security-fix:{}", u.name),
            format!("{} is on hold and misses a security fix: {} → {}", u.name, u.old, u.new),
        );
        let with = w.held_with.get(&u.name).cloned().unwrap_or_default();
        let details = if with.is_empty() {
            Vec::new()
        } else {
            vec![gray(&format!("it only moves together with {}, on hold as well", listed(&with, 4)))]
        };
        // the same command for each of them: it is shown once
        let mut held: Vec<String> = with.into_iter().chain([u.name.clone()]).collect();
        held.sort();
        out.push(f.with_details(details).with_fix(&unhold_command(&held, &u.name)));
    }

    // --- without a way to an update
    out.extend(w.kernel.as_ref().map(LoneKernel::finding));
    let (important, others): (Vec<_>, Vec<_>) = w.sourceless.iter().partition(|(name, _)| always_wanted(name).is_some());
    for (i, (name, version)) in important.iter().enumerate() {
        let f = sys::warn(format!("no-source:{}", name), format!("{} {} gets no updates: no apt source offers it", name, version));
        let why = "its source was removed or switched off (a release upgrade does that to third-party sources: look for `Enabled: no` or \
                   lines with # in /etc/apt/sources.list.d), or it was installed from a file. Name a source for it again";
        out.push(if i == 0 { f.with_details(vec![gray(why)]) } else { f });
    }

    // --- kept back
    for k in w.kept_fixes.iter().filter(|k| !w.unfinished.contains(&k.name)) {
        let command = format!("sudo apt-get install --only-upgrade {}", k.name);
        let f = sys::warn(
            format!("security-kept-back:{}", k.name),
            format!("apt keeps the security fix of {} back: it stays at {} instead of {}", k.name, k.installed, k.fixed),
        );
        out.push(if let Some(e) = &k.error {
            f.with_details(vec![gray(&format!("installing it by hand fails too: {}", e)), gray(&format!("see: {}", command))])
        } else if !k.held_by.is_empty() {
            let mut details = vec![gray(&format!("{} is on hold, and it only moves together with that", listed(&k.held_by, 4)))];
            let command = unhold_command(&k.held_by, &k.name);
            if k.removes.is_empty() {
                f.with_details(details).with_fix(&command)
            } else {
                details.push(gray(&format!("to install the fix, which also removes {}: {}", listed(&k.removes, 4), command)));
                f.with_details(details)
            }
        } else if k.removes.is_empty() {
            f.with_details(vec![gray("`upgrade` never replaces or removes another package for it; this command does, and shows it first")])
                .with_fix(&command)
        } else {
            // not a fix line: pasting it takes a package away
            f.with_details(vec![
                gray(&format!("{} stands in the way: it needs the old version. Update or replace it first", listed(&k.removes, 4))),
                gray(&format!("to install the fix anyway, which removes {}: {}", listed(&k.removes, 4), command)),
            ])
        });
    }

    // --- harmless, but good to know
    if !others.is_empty() {
        let names: Vec<String> = others.iter().map(|(name, _)| name.clone()).collect();
        out.push(
            sys::info(format!("{} installed package(s) get no updates, no apt source offers them: {}", names.len(), names_preview(&names)))
                .with_details(vec![gray(
                    "installed from a file, left over from an older release, or their source is gone. Remove what you do not need: \
                     apt list '?obsolete' shows them",
                )]),
        );
    }
    let held: Vec<String> = w.held.iter().filter(|h| !w.held_fixes().iter().any(|m| m.name == **h)).cloned().collect();
    if !held.is_empty() {
        let waiting: Vec<&Upgrade> = w.held_updates.iter().filter(|u| !u.security).collect();
        let extra = if waiting.is_empty() { String::new() } else { format!("; waiting: {}", changes(&waiting)) };
        out.push(sys::info(format!(
            "{} package(s) on hold, never upgraded until you run apt-mark unhold: {}{}",
            held.len(),
            names_preview(&held),
            extra
        )));
    }
    let is_fix = |n: &String| w.kept_fixes.iter().any(|k| k.name == *n);
    let kept: Vec<String> = w.kept.iter().filter(|n| !is_fix(n) && !w.unfinished.contains(n)).cloned().collect();
    if !kept.is_empty() {
        let why = if w.held.is_empty() {
            "upgrading them would remove or replace another package, which `upgrade` never does: sudo apt full-upgrade shows it and asks"
        } else {
            "a package on hold is in the way, or one that `upgrade` would have to remove: sudo apt full-upgrade shows which, and asks"
        };
        let no_fix = if w.kept_sure { ", no security fix among them" } else { "" };
        out.push(
            sys::info(format!("{} package(s) kept back{}: {}", kept.len(), no_fix, names_preview(&kept))).with_details(vec![gray(why)]),
        );
    }
    if !w.phased.is_empty() {
        out.push(sys::info(format!(
            "{} update(s) come later by themselves, Ubuntu hands them out to a part of the servers first: {}",
            w.phased.len(),
            names_preview(&w.phased)
        )));
    }
    if !w.pro.is_empty() {
        out.push(
            sys::info(format!("{} package(s) have a security fix that only comes with Ubuntu Pro: {}", w.pro.len(), names_preview(&w.pro)))
                .with_details(vec![gray(
                    "Ubuntu patches them for Pro subscribers only (most are from universe). It is free for up to 5 machines: \
                     https://ubuntu.com/pro, then sudo pro attach <token>",
                )]),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::sources::{parse_policy_sources, parse_version_tables};
    use super::super::sys::Level;
    use super::*;

    fn os(id: &str, version: &str, codename: &str) -> sys::OsRelease {
        sys::parse_os_release(&format!("ID={}\nVERSION_ID=\"{}\"\nVERSION_CODENAME={}\n", id, version, codename))
    }

    fn strings(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn up(name: &str, old: &str, new: &str, security: bool) -> Upgrade {
        Upgrade { name: name.into(), old: old.into(), new: new.into(), security, ..Default::default() }
    }

    const TRIXIE: &str = " 500 http://deb.debian.org/debian trixie/main amd64 Packages
     release v=13.7,o=Debian,a=stable,n=trixie,l=Debian,c=main,b=amd64
     origin deb.debian.org
";

    #[test]
    fn test_a_security_fix_that_is_kept_back() {
        // F12: a vendor package needs exactly the old sudo. It was a grey line next to "all packages up to date"
        let fix = KeptFix {
            name: "sudo".into(),
            installed: "1.9.16p2-3+deb13u5".into(),
            fixed: "1.9.16p2-3+deb13u9".into(),
            removes: strings(&["vendor-agent"]),
            ..Default::default()
        };
        let w = Withheld { kept: strings(&["sudo", "libfoo"]), kept_fixes: vec![fix.clone()], kept_sure: true, ..Default::default() };
        let unsure = findings(&Withheld { kept_sure: false, ..w.clone() }, &os("debian", "13", "trixie"));
        assert!(unsure[1].message.starts_with("1 package(s) kept back: libfoo"), "a vendor's may be one: {:?}", unsure[1]);
        let f = findings(&w, &os("debian", "13", "trixie"));
        assert_eq!((f[0].level, f[0].key.as_str()), (Level::Warn, "security-kept-back:sudo"));
        assert!(f[0].message.contains("it stays at 1.9.16p2-3+deb13u5 instead of 1.9.16p2-3+deb13u9"), "{}", f[0].message);
        assert!(f[0].details[0].contains("vendor-agent stands in the way") && f[0].details[1].contains("which removes vendor-agent"));
        assert!(f[0].fix.is_none(), "a command that removes a package is not offered to paste");
        assert!(f[1].level == Level::Info && f[1].message.contains("no security fix among them: libfoo"), "{:?}", f[1]);
        // nothing is removed: one command
        let w = Withheld { kept_fixes: vec![KeptFix { removes: Vec::new(), ..fix.clone() }], ..Default::default() };
        assert_eq!(findings(&w, &os("debian", "13", "trixie"))[0].fix.as_deref(), Some("sudo apt-get install --only-upgrade sudo"));
        let w = Withheld { kept_fixes: vec![KeptFix { error: Some("Unable to correct problems".into()), ..fix }], ..Default::default() };
        let f = findings(&w, &os("debian", "13", "trixie"));
        assert!(f[0].fix.is_none() && f[0].details[0].contains("fails too: Unable to correct problems"), "{:?}", f);
    }

    #[test]
    fn test_packages_that_are_held_together() {
        // `unhold curl && install curl` fails while libcurl4 is still on hold: each needs the other in its new version
        let both = "sudo apt-mark unhold curl libcurl4 && sudo apt-get install --only-upgrade curl libcurl4";
        let w = Withheld {
            held: strings(&["curl", "libcurl4"]),
            held_updates: vec![up("curl", "7.81.0-1", "7.81.0-1ubuntu1.32", true), up("libcurl4", "7.81.0-1", "7.81.0-1ubuntu1.32", true)],
            held_with: BTreeMap::from([("curl".to_string(), strings(&["libcurl4"])), ("libcurl4".to_string(), strings(&["curl"]))]),
            ..Default::default()
        };
        let jammy = os("ubuntu", "22.04", "jammy");
        let f = findings(&w, &jammy);
        assert!(f.len() == 2 && f.iter().all(|x| x.fix.as_deref() == Some(both)), "{:?}", f);
        assert!(f[0].details[0].contains("it only moves together with libcurl4, on hold as well"), "{:?}", f);
        // only the library is on hold: apt keeps curl back, and gives no reason
        let trial = Trial { installs: strings(&["curl", "libcurl4"]), ..Default::default() };
        let held_by = held_among(&trial, "curl", &strings(&["libcurl4", "nginx"]));
        assert_eq!(held_by, ["libcurl4"]);
        let kept = KeptFix { name: "curl".into(), held_by, ..Default::default() };
        let f = findings(&Withheld { kept_fixes: vec![kept.clone()], ..Default::default() }, &jammy);
        assert_eq!(f[0].fix.as_deref(), Some("sudo apt-mark unhold libcurl4 && sudo apt-get install --only-upgrade curl libcurl4"));
        assert!(f[0].details[0].contains("libcurl4 is on hold"), "{:?}", f);
        let kept = KeptFix { removes: strings(&["vendor-agent"]), ..kept };
        let f = findings(&Withheld { kept_fixes: vec![kept], ..Default::default() }, &jammy);
        assert!(f[0].fix.is_none() && f[0].details[1].contains("which also removes vendor-agent: sudo apt-mark"), "{:?}", f);
    }

    #[test]
    fn test_held_packages() {
        let w = Withheld {
            held: strings(&["docker-ce", "mariadb-server"]),
            held_updates: vec![
                up("docker-ce", "5:27.5.0-1", "5:27.5.1-1", false),
                up("mariadb-server", "1:11.8.2-1", "1:11.8.3-0+deb13u1", true),
            ],
            ..Default::default()
        };
        let f = findings(&w, &os("debian", "13", "trixie"));
        assert_eq!((f[0].level, f[0].key.as_str()), (Level::Warn, "held-security-fix:mariadb-server"));
        assert_eq!(f[0].message, "mariadb-server is on hold and misses a security fix: 1:11.8.2-1 → 1:11.8.3-0+deb13u1");
        assert_eq!(f[0].fix.as_deref(), Some("sudo apt-mark unhold mariadb-server && sudo apt-get install --only-upgrade mariadb-server"));
        assert!(
            f[1].message.starts_with("1 package(s) on hold, never upgraded") && f[1].message.contains("docker-ce 5:27.5.0-1 → 5:27.5.1-1")
        );
    }

    #[test]
    fn test_a_kernel_nobody_updates() {
        let running = "6.12.38+deb13-amd64";
        let image =
            "ii |linux-image-6.12.38+deb13-amd64|, kmod, linux-base (>= 4.12~), initramfs-tools (>= 0.120+deb8u2) | linux-initramfs-tool\n";
        let own = Some("linux-image-6.12.38+deb13-amd64".to_string());
        assert_eq!(unfollowed_kernel(running, image), own);
        // `apt purge` of a bad kernel took it along; what stays of it says so
        let meta = "|linux-image-amd64|, linux-image-6.12.41+deb13-amd64 (= 6.12.41-1)\n";
        assert_eq!(unfollowed_kernel(running, &format!("{}rc {}", image, meta)), own);
        for state in ["ii ", "hi ", "iU "] {
            assert_eq!(unfollowed_kernel(running, &format!("{}{}{}", image, state, meta)), None, "{}", state);
        }
        // Ubuntu: the extra modules depend on their kernel as well, but bring no new one
        let ubuntu = "ii |linux-image-6.8.0-45-generic|, kmod, linux-base (>= 4.5ubuntu1~16.04.1), linux-modules-6.8.0-45-generic\n\
                      ii |linux-modules-extra-6.8.0-45-generic|, linux-image-6.8.0-45-generic | linux-image-unsigned-6.8.0-45-generic, wireless-regdb\n";
        assert_eq!(unfollowed_kernel("6.8.0-45-generic", ubuntu).as_deref(), Some("linux-image-6.8.0-45-generic"));
        let hwe = "ii |linux-image-virtual-hwe-24.04|, linux-image-6.11.0-19-generic\n";
        assert_eq!(unfollowed_kernel("6.8.0-45-generic", &format!("{}{}", ubuntu, hwe)), None);
        // a kernel of another kind (Proxmox, Armbian, the host's in a container): nothing is known about it
        assert_eq!(unfollowed_kernel("6.8.12-4-pve", "ii |proxmox-kernel-6.8.12-4-pve-signed|, linux-base\n"), None);
        assert_eq!(unfollowed_kernel("6.6.31-current-rockchip64", "ii |linux-image-current-rockchip64|, linux-base\n"), None);
        assert_eq!(unfollowed_kernel("", image), None);

        // which package brings the next ones: it must not lead to an older kernel than the one that runs
        let shown = "Package: linux-image-virtual\nVersion: 6.8.0-79.79\nDepends: linux-image-6.8.0-79-generic\n\n\
                     Package: linux-image-virtual-hwe-24.04\nVersion: 6.14.0-28.28~24.04.1\nDepends: linux-image-6.14.0-28-generic\n";
        assert_eq!(follower_in(shown, "6.8.0-45-generic").as_deref(), Some("linux-image-virtual"));
        assert_eq!(follower_in(shown, "6.11.0-19-generic").as_deref(), Some("linux-image-virtual-hwe-24.04"));
        assert_eq!(follower_in(shown, "6.17.0-1-generic"), None);
        let cloud = "Package: linux-image-cloud-amd64\nDepends: linux-image-6.12.41+deb13-cloud-amd64 (= 6.12.41-1)\n";
        assert_eq!((follower_in(cloud, running), follower_in("", running)), (None, None), "another flavor");
        let alone = LoneKernel { package: "linux-image-6.10.3-x64v3-xanmod1".into(), follower: None };
        let f = alone.finding();
        assert!(f.fix.is_none() && f.message.contains("linux-image-6.10.3-x64v3-xanmod1 is installed without"), "{:?}", f);
    }

    #[test]
    fn test_packages_without_a_source() {
        let table = |name: &str, source: &str| {
            format!(
                "{}:\n  Installed: 1.0\n  Candidate: 1.0\n  Version table:\n *** 1.0 500\n{}        100 /var/lib/dpkg/status\n",
                name, source
            )
        };
        let debian = "        500 http://deb.debian.org/debian trixie/main amd64 Packages\n";
        let some = ["docker-ce", "vendor-agent", "libicu72", "libssl1.1", "linux-image-6.1.0-28-amd64", "linux-headers-6.1.0-28-common"];
        let all: String =
            some.iter().map(|n| table(n, "")).chain(["a", "b", "c", "d", "e", "f", "g"].iter().map(|n| table(n, debian))).collect();
        let tables = parse_version_tables(&all);
        let unused = Unused { remove: strings(&["libicu72"]), later: vec![("libssl1.1".into(), "php-fpm".into())], ..Default::default() };
        let list = sourceless(&tables, &unused);
        assert_eq!(list, [("docker-ce".to_string(), "1.0".to_string()), ("vendor-agent".to_string(), "1.0".to_string())]);
        assert!(
            sourceless(&parse_version_tables(&some.map(|n| table(n, "")).concat()), &unused).is_empty(),
            "apt knows of no source at all"
        );

        let d13 = os("debian", "13", "trixie");
        let f =
            findings(&Withheld { sourceless: [list, vec![("containerd.io".into(), "1.7".into())]].concat(), ..Default::default() }, &d13);
        assert_eq!(
            f.iter().map(|x| (x.level, x.key.as_str())).collect::<Vec<_>>(),
            [(Level::Warn, "no-source:docker-ce"), (Level::Warn, "no-source:containerd.io"), (Level::Info, "")]
        );
        assert_eq!(f[0].message, "docker-ce 1.0 gets no updates: no apt source offers it");
        assert!(f[1].details.is_empty(), "the reason is told once");
        assert_eq!(f[2].message, "1 installed package(s) get no updates, no apt source offers them: vendor-agent");
    }

    #[test]
    fn test_phased_updates_are_not_kept_back() {
        // Ubuntu 22.04 lists them as kept back, 24.04 under a header of their own
        let tables = parse_version_tables(
            "snapd:\n  Installed: 2.66\n  Candidate: 2.67\n  Version table:\n     2.67 500 (phased 20%)\n        500 http://archive.ubuntu.com/ubuntu jammy-updates/main amd64 Packages\n *** 2.66 100\n        100 /var/lib/dpkg/status\nlibfoo:\n  Installed: 1\n  Candidate: 2\n  Version table:\n     2 500\n        500 http://archive.ubuntu.com/ubuntu jammy-updates/main amd64 Packages\n *** 1 100\n        100 /var/lib/dpkg/status\n",
        );
        let pending =
            Pending { kept_back: strings(&["snapd", "libfoo", "nginx"]), phased: strings(&["ubuntu-drivers"]), ..Default::default() };
        assert_eq!(sort_kept(&pending, &strings(&["nginx"]), &tables), (strings(&["libfoo"]), strings(&["ubuntu-drivers", "snapd"])));
        // whose update is it: Ubuntu says which ones are security fixes, others do not
        let index = |origin: &str| {
            parse_policy_sources(&format!(
                " 500 http://archive.ubuntu.com/ubuntu jammy-updates/main amd64 Packages\n     release v=22.04,o={},a=jammy-updates,n=jammy,l=x,c=main,b=amd64\n     origin archive.ubuntu.com\n",
                origin
            ))
        };
        assert!(
            all_official(&strings(&["libfoo"]), &tables, &index("Ubuntu"))
                && !all_official(&strings(&["libfoo"]), &tables, &index("Docker"))
        );
        assert!(!all_official(&strings(&["libfoo", "unknown"]), &tables, &index("Ubuntu")) && all_official(&[], &tables, &[]));
        let f = findings(&Withheld { phased: strings(&["snapd"]), ..Default::default() }, &os("ubuntu", "22.04", "jammy"));
        assert!(f.len() == 1 && f[0].level == Level::Info && f[0].message.contains("come later by themselves"), "{:?}", f);
    }

    #[test]
    fn test_unfinished_release_upgrade() {
        // A4, afterwards: os-release says 13, openssh-server is Debian 12's and nobody patches it
        let sources = parse_policy_sources(TRIXIE);
        let old = |name: &str, installed: &str, candidate: &str| {
            format!(
                "{}:\n  Installed: {}\n  Candidate: {}\n  Version table:\n     {} 500\n        500 http://deb.debian.org/debian trixie/main amd64 Packages\n *** {} 100\n        100 /var/lib/dpkg/status\n",
                name, installed, candidate, candidate, installed
            )
        };
        let text = [
            old("openssh-server", "1:9.2p1-2+deb12u7", "1:10.0p1-7+deb13u2"),
            old("curl", "8.14.1-2+deb13u2", "8.14.1-2+deb13u3"),
            // from Debian 12 as well, but Debian 13 has no such package: a leftover, not half an upgrade
            "python3.11:\n  Installed: 3.11.2-6+deb12u6\n  Candidate: 3.11.2-6+deb12u6\n  Version table:\n *** 3.11.2-6+deb12u6 100\n        100 /var/lib/dpkg/status\n".to_string(),
        ];
        let d13 = os("debian", "13", "trixie");
        let tables = parse_version_tables(&text.concat());
        assert_eq!(unfinished(&tables, &sources, &d13), (strings(&["openssh-server"]), "12".to_string()));
        let w = Withheld {
            unfinished: strings(&["openssh-server"]),
            older: "12".into(),
            kept: strings(&["openssh-server"]),
            ..Default::default()
        };
        let f = findings(&w, &d13);
        assert_eq!((f.len(), f[0].level, f[0].key.as_str()), (1, Level::Warn, "release-upgrade-unfinished"), "{:?}", f);
        assert!(f[0].message.starts_with("the upgrade to Debian 13 was not finished: 1 package(s) are still those of Debian 12"));
        let many = Withheld { unfinished: strings(&["a", "b", "c", "d", "e"]), older: "12".into(), ..Default::default() };
        assert_eq!(findings(&many, &d13)[0].level, Level::Fail);
    }

    #[test]
    fn test_fixes_that_need_ubuntu_pro() {
        // the log lines before it are what `pro` writes in a container
        let out = "[\"2026-12-24T14:10:46.067\", \"WARNING\", \"ubuntupro.livepatch\"]\n{\"_schema_version\": \"0.1\", \"packages\": [{\"origin\": \"esm.ubuntu.com\", \"package\": \"redis-server\", \"service_name\": \"esm-apps\", \"status\": \"pending_attach\", \"version\": \"5:7.0.15-1ubuntu0.24.04.6+esm1\"}, {\"origin\": \"security.ubuntu.com\", \"package\": \"openssl\", \"service_name\": \"standard-security\", \"status\": \"upgrade_available\", \"version\": \"3.0.13-0ubuntu3.6\"}, {\"origin\": \"esm.ubuntu.com\", \"package\": \"imagemagick\", \"service_name\": \"esm-apps\", \"status\": \"pending_enable\", \"version\": \"8:6.9\"}], \"summary\": {\"num_esm_apps_updates\": 2}}\n";
        assert_eq!(parse_pro(out), ["imagemagick", "redis-server"], "a normal security update is not one of them");
        assert!(parse_pro("").is_empty() && parse_pro("{\"packages\": null}").is_empty() && parse_pro("{broken").is_empty());
        let f = findings(&Withheld { pro: parse_pro(out), ..Default::default() }, &os("ubuntu", "24.04", "noble"));
        assert!(f[0].level == Level::Info && f[0].message.starts_with("2 package(s) have a security fix that only comes with Ubuntu Pro"));
        assert!(findings(&Withheld::default(), &os("ubuntu", "24.04", "noble")).is_empty());
    }
}

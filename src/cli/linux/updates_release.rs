/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Release support dates, and the briefing for a release upgrade (`sq linux updates release`): what the move from one
//! release to the next changes on this server, what to know first, whether the server is ready, and the steps.
//!
//! sq never runs a release upgrade. The briefing is there so the admin can decide between staying on the release
//! (and just updating) and moving to the next one.
//!
//! Dates come from a built-in table, refreshed from `/usr/share/distro-info/*.csv` (package `distro-info-data`) when
//! that is installed. The notes per upgrade are taken from Debian's release notes.

use super::sys::{self, Finding, Level};
use super::updates::{self, UpdatesState};
use super::{docker, memory, sysctl, unused};
use crate::{color, util};
use std::collections::BTreeMap;
use std::path::Path;

// ---------------------------------------------------------------------------------------------------------------------
// Releases & support dates
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Distro {
    Debian,
    Ubuntu,
}

impl Distro {
    pub fn id(self) -> &'static str {
        match self {
            Distro::Debian => "debian",
            Distro::Ubuntu => "ubuntu",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Distro::Debian => "Debian",
            Distro::Ubuntu => "Ubuntu",
        }
    }

    /// Who sells security updates after the free ones end.
    fn paid_name(self) -> &'static str {
        match self {
            Distro::Debian => "Freexian ELTS",
            Distro::Ubuntu => "Ubuntu Pro (ESM)",
        }
    }
}

/// Only Debian and Ubuntu themselves: a derivative (Raspbian, Mint, Kali) has its own dates and archives.
pub fn distro(os: &sys::OsRelease) -> Option<Distro> {
    match os.id.as_str() {
        "debian" => Some(Distro::Debian),
        "ubuntu" => Some(Distro::Ubuntu),
        _ => None,
    }
}

/// The distributor id as `lsb_release -i` prints it (`Debian`, `Ubuntu`): unattended-upgrades puts it in place of
/// `${distro_id}`.
pub fn distro_id(os: &sys::OsRelease) -> String {
    let mut chars = os.id.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Release {
    /// `12`, `24.04`.
    pub version: String,
    /// `bookworm`, `noble`.
    pub codename: String,
    /// Ubuntu: a long-term-support release (upgrades go from one LTS to the next).
    pub lts_release: bool,
    /// Days since the epoch; `None` for a release still in development.
    pub released: Option<i64>,
    /// End of the regular security support (Debian's security team, Ubuntu's standard support).
    pub eol: Option<i64>,
    /// Debian: end of LTS, the two more years of security updates by the LTS team.
    pub eol_lts: Option<i64>,
    /// End of the paid extended support (Freexian ELTS, Ubuntu Pro ESM).
    pub eol_paid: Option<i64>,
}

/// version, codename, released, end of security support, end of LTS, end of paid support.
/// Source: https://www.debian.org/releases/ and distro-info-data 2026.10.12 (checked 2026-12).
const DEBIAN_RELEASES: &[(&str, &str, &str, &str, &str, &str)] = &[
    ("9", "stretch", "2017-06-17", "2020-07-18", "2022-06-30", "2027-06-30"),
    ("10", "buster", "2019-07-06", "2022-09-10", "2024-06-30", "2029-06-30"),
    ("11", "bullseye", "2021-08-14", "2024-08-14", "2026-08-31", "2031-06-30"),
    ("12", "bookworm", "2023-06-10", "2026-07-11", "2028-06-30", "2033-06-30"),
    ("13", "trixie", "2025-08-09", "2028-08-09", "2030-06-30", "2035-06-30"),
    ("14", "forky", "", "", "", ""),
    ("15", "duke", "", "", "", ""),
];

/// Ubuntu LTS releases: version, codename, released, end of standard support, end of ESM (Ubuntu Pro).
/// Interim releases come from distro-info-data, which Ubuntu installs by default.
const UBUNTU_RELEASES: &[(&str, &str, &str, &str, &str)] = &[
    ("20.04", "focal", "2020-04-23", "2025-05-29", "2030-04-23"),
    ("22.04", "jammy", "2022-04-21", "2027-06-01", "2032-04-21"),
    ("24.04", "noble", "2024-04-25", "2029-05-31", "2034-04-25"),
    ("26.04", "resolute", "2026-04-23", "2031-05-29", "2036-04-23"),
];

pub fn builtin_releases(id: &str) -> Vec<Release> {
    let day = sys::parse_date_days;
    match id {
        "debian" => DEBIAN_RELEASES
            .iter()
            .map(|(v, c, r, e, l, p)| Release {
                version: v.to_string(),
                codename: c.to_string(),
                lts_release: false,
                released: day(r),
                eol: day(e),
                eol_lts: day(l),
                eol_paid: day(p),
            })
            .collect(),
        "ubuntu" => UBUNTU_RELEASES
            .iter()
            .map(|(v, c, r, e, p)| Release {
                version: v.to_string(),
                codename: c.to_string(),
                lts_release: true,
                released: day(r),
                eol: day(e),
                eol_lts: None,
                eol_paid: day(p),
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// Rows of a distro-info CSV (`debian.csv`: `version,codename,series,created,release,eol,eol-lts,eol-elts`;
/// `ubuntu.csv`: `…,release,eol,eol-server,eol-esm,eol-legacy`). Columns are found by name; a row may be shorter than
/// the header (a release in development has no dates yet). Rows without a version (sid, experimental) are left out.
pub fn parse_distro_csv(content: &str) -> Vec<Release> {
    let mut lines = content.lines().filter(|l| !l.trim().is_empty());
    let Some(header) = lines.next() else {
        return Vec::new();
    };
    let cols: Vec<&str> = header.split(',').map(str::trim).collect();
    let mut out = Vec::new();
    for line in lines {
        let fields: Vec<&str> = line.split(',').map(str::trim).collect();
        let get = |name: &str| cols.iter().position(|c| *c == name).and_then(|i| fields.get(i)).copied().unwrap_or("");
        let day = |name: &str| sys::parse_date_days(get(name));
        let raw = get("version");
        let version = raw.strip_suffix(" LTS").unwrap_or(raw);
        let codename = get("series");
        if version.is_empty() || codename.is_empty() || !version.starts_with(|c: char| c.is_ascii_digit()) {
            continue;
        }
        out.push(Release {
            version: version.to_string(),
            codename: codename.to_string(),
            lts_release: raw.ends_with(" LTS"),
            released: day("release"),
            // Ubuntu's `eol` is the desktop date; servers are supported until `eol-server`
            eol: day("eol-server").or_else(|| day("eol")),
            eol_lts: day("eol-lts"),
            eol_paid: day("eol-elts").or_else(|| day("eol-esm")),
        });
    }
    out
}

/// The built-in table with what the host's distro-info data adds. Either can be the older one (sq, or a
/// `distro-info-data` package that was never updated): for a date both know, the later one wins, as support dates
/// only ever get extended.
pub fn merge_releases(mut base: Vec<Release>, extra: Vec<Release>) -> Vec<Release> {
    let later = |a: Option<i64>, b: Option<i64>| match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (x, y) => x.or(y),
    };
    for e in extra {
        match base.iter_mut().find(|b| b.codename == e.codename) {
            Some(b) => {
                b.released = b.released.or(e.released);
                b.eol = later(b.eol, e.eol);
                b.eol_lts = later(b.eol_lts, e.eol_lts);
                b.eol_paid = later(b.eol_paid, e.eol_paid);
                b.lts_release |= e.lts_release;
            }
            None => base.push(e),
        }
    }
    base.sort_by(|a, b| {
        a.released.unwrap_or(i64::MAX).cmp(&b.released.unwrap_or(i64::MAX)).then_with(|| updates::version_cmp(&a.version, &b.version))
    });
    base
}

pub fn load_releases(os: &sys::OsRelease) -> Vec<Release> {
    let Some(d) = distro(os) else {
        return Vec::new();
    };
    let csv = std::fs::read_to_string(format!("/usr/share/distro-info/{}.csv", d.id())).map(|c| parse_distro_csv(&c)).unwrap_or_default();
    merge_releases(builtin_releases(d.id()), csv)
}

pub fn find_release<'a>(os: &sys::OsRelease, releases: &'a [Release]) -> Option<&'a Release> {
    releases
        .iter()
        .find(|r| !os.version_codename.is_empty() && r.codename == os.version_codename)
        .or_else(|| releases.iter().find(|r| !os.version_id.is_empty() && r.version == os.version_id))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Support {
    /// Regular security support, until this day.
    Full(i64),
    /// Debian LTS, until this day.
    Lts(i64),
    /// Paid extended support this server is subscribed to, until this day.
    Paid(i64),
    /// No security updates since this day.
    Ended(i64),
    /// A release still in development (testing / unstable).
    Unreleased,
    /// Released, but sq has no dates for it.
    Unknown,
}

/// `paid`: the server has a source for paid extended support (see `has_paid_source`).
pub fn support(r: &Release, os: &sys::OsRelease, today: i64, paid: bool) -> Support {
    match r.released {
        Some(day) if today >= day => {}
        // a development release has no VERSION_ID; with one, the release is out and sq's table is just older
        _ if os.version_id.is_empty() => return Support::Unreleased,
        _ => return Support::Unknown,
    }
    let last_free = r.eol_lts.or(r.eol);
    match (r.eol, r.eol_lts, r.eol_paid) {
        (Some(e), _, _) if today <= e => Support::Full(e),
        (_, Some(l), _) if today <= l => Support::Lts(l),
        (_, _, Some(p)) if paid && today <= p => Support::Paid(p),
        _ => last_free.map(Support::Ended).unwrap_or(Support::Unknown),
    }
}

/// The server gets paid extended security updates: an Ubuntu Pro (ESM) or a Freexian ELTS source is configured.
pub fn has_paid_source(sources: &[updates::AptSource]) -> bool {
    sources.iter().any(updates::AptSource::paid)
}

pub fn current_support(os: &sys::OsRelease, releases: &[Release], today: i64, paid: bool) -> Option<Support> {
    find_release(os, releases).map(|r| support(r, os, today, paid))
}

/// The releases after `current` that are out, oldest first: the upgrade path, one step each. An Ubuntu LTS goes to
/// the next LTS.
pub fn newer_releases<'a>(current: &Release, releases: &'a [Release], today: i64) -> Vec<&'a Release> {
    let Some(mine) = current.released else {
        return Vec::new();
    };
    releases
        .iter()
        .filter(|r| r.released.is_some_and(|d| d > mine && d <= today))
        .filter(|r| !current.lts_release || r.lts_release)
        .collect()
}

fn release_name(d: Distro, r: &Release) -> String {
    format!("{} {} ({})", d.name(), r.version, r.codename)
}

/// `Debian 12.15 (bookworm)`: with the point release when `/etc/debian_version` has one.
fn name_with_point(d: Distro, r: &Release, point: &str) -> String {
    let version = if point.starts_with(&format!("{}.", r.version)) { point } else { r.version.as_str() };
    format!("{} {} ({})", d.name(), version, r.codename)
}

/// `Debian 11 → 12 → 13`.
fn path_text(d: Distro, current: &Release, newer: &[&Release]) -> String {
    let mut versions = vec![current.version.as_str()];
    versions.extend(newer.iter().map(|r| r.version.as_str()));
    format!("{} {}", d.name(), versions.join(" → "))
}

fn in_days(n: i64) -> String {
    match n {
        0 => "today".to_string(),
        1 => "in 1 day".to_string(),
        n => format!("in {} days", n),
    }
}

/// A version older than every release in the table (Debian 8): long out of support.
fn older_than_all(os: &sys::OsRelease, releases: &[Release]) -> bool {
    !os.version_id.is_empty()
        && releases.iter().any(|r| r.released.is_some())
        && releases
            .iter()
            .filter(|r| r.released.is_some())
            .all(|r| updates::version_cmp(&os.version_id, &r.version) == std::cmp::Ordering::Less)
}

const SOON_DAYS: i64 = 180;

/// The release's support status as one review finding.
pub fn release_finding(os: &sys::OsRelease, releases: &[Release], today: i64, paid: bool) -> Finding {
    let pointer = || color::gray(&format!("what the upgrade changes on this server, and how to do it: {}", updates::FIX_RELEASE));
    let Some(d) = distro(os) else {
        return sys::info(format!("{}: sq knows the support dates of Debian and Ubuntu only", os.label()));
    };
    let Some(r) = find_release(os, releases) else {
        if older_than_all(os, releases) {
            return sys::fail(
                "release-end-of-life",
                format!("{} {} is long past its end of life: it gets no security updates", d.name(), os.version_id),
            )
            .with_details(vec![color::gray("upgrade one release at a time, or move to a new server")]);
        }
        return sys::info(format!("{}: not in sq's release table, support dates unknown", os.label()));
    };
    let name = release_name(d, r);
    let newer = newer_releases(r, releases, today);
    let newest = newer.last().map(|n| format!("{} {}", d.name(), n.version));
    let date = sys::format_date;
    match support(r, os, today, paid) {
        Support::Unreleased => sys::warn(
            "release-development",
            format!(
                "{} {} is a development release (testing / unstable): security fixes arrive late and without a promise",
                d.name(),
                r.codename
            ),
        ),
        Support::Unknown => sys::info(format!("{}: sq has no support dates for it (update sq)", name)),
        Support::Full(eol) => {
            let then = r.eol_lts.map(|l| format!(", then LTS until {}", date(l))).unwrap_or_default();
            if eol - today > SOON_DAYS {
                let out = newest.map(|n| format!(" · {} is out ({})", n, updates::FIX_RELEASE)).unwrap_or_default();
                sys::ok(format!("{} is supported: security updates until {}{}{}", name, date(eol), then, out))
            } else if r.eol_lts.is_some() {
                sys::info(format!("{}: regular security support ends on {} ({}){}", name, date(eol), in_days(eol - today), then))
            } else {
                let plan = newest.map(|n| format!(": plan the upgrade to {}", n)).unwrap_or_default();
                sys::warn(
                    "release-support-ends",
                    format!("{}: security support ends on {} ({}){}", name, date(eol), in_days(eol - today), plan),
                )
                .with_details(vec![pointer()])
            }
        }
        Support::Lts(until) => {
            if until - today > SOON_DAYS {
                let out = newest.map(|n| format!(". {} is out: {} explains the upgrade", n, updates::FIX_RELEASE)).unwrap_or_default();
                sys::info(format!("{} is in LTS: security updates until {}, from Debian's LTS team{}", name, date(until), out))
            } else {
                let plan = newest.map(|n| format!(": plan the upgrade to {}", n)).unwrap_or_default();
                sys::warn(
                    "release-support-ends",
                    format!("{}: LTS security updates end on {} ({}){}", name, date(until), in_days(until - today), plan),
                )
                .with_details(vec![pointer()])
            }
        }
        Support::Paid(until) => {
            let msg =
                format!("{}: free security updates have ended; this server is covered by {} until {}", name, d.paid_name(), date(until));
            if until - today > SOON_DAYS {
                sys::info(msg)
            } else {
                sys::warn("release-support-ends", format!("{} ({})", msg, in_days(until - today))).with_details(vec![pointer()])
            }
        }
        Support::Ended(since) => {
            let mut details = Vec::new();
            if !newer.is_empty() {
                let step = if newer.len() > 1 { " (one release at a time: skipping one is not supported)" } else { "" };
                details.push(color::gray(&format!("upgrade: {}{}", path_text(d, r, &newer), step)));
                details.push(pointer());
            }
            if let Some(p) = r.eol_paid.filter(|p| *p >= today) {
                details.push(color::gray(&format!("or buy time: {} sells security updates for it until {}", d.paid_name(), date(p))));
            }
            sys::fail(
                "release-end-of-life",
                format!("{} reached its end of life on {}: it gets no security updates anymore", name, date(since)),
            )
            .with_details(details)
        }
    }
}

/// The `release` row of `sq linux updates`: `Debian 12.15 (bookworm) · LTS until 2028-06-30 · Debian 13 is out`.
pub fn release_row(os: &sys::OsRelease, point: &str, releases: &[Release], today: i64, paid: bool) -> String {
    let (Some(d), Some(r)) = (distro(os), find_release(os, releases)) else {
        return format!("{} · {}", os.label(), color::gray("support dates unknown"));
    };
    let date = sys::format_date;
    let status = match support(r, os, today, paid) {
        Support::Full(eol) => format!("security updates until {}", date(eol)),
        Support::Lts(until) => format!("LTS until {}", date(until)),
        Support::Paid(until) => format!("{} until {}", d.paid_name(), date(until)),
        Support::Ended(since) => color::red(&format!("end of life since {}", date(since))),
        Support::Unreleased => color::yellow("development release"),
        Support::Unknown => color::gray("support dates unknown"),
    };
    let out = newer_releases(r, releases, today).last().map(|n| format!(" · {} {} is out", d.name(), n.version)).unwrap_or_default();
    format!("{} · {}{}", name_with_point(d, r, point), status, out)
}

// ---------------------------------------------------------------------------------------------------------------------
// Facts about this host
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct HostFacts {
    /// Installed packages: name → version.
    pub pkgs: BTreeMap<String, String>,
    /// dpkg's architecture: `amd64`, `arm64`.
    pub arch: String,
    /// The kind of container this is (`docker`, `lxc`, …); only meaningful with `container`.
    pub virt: String,
    pub container: bool,
    pub efi: bool,
    pub mem_total: u64,
    /// The settings in /etc/sysctl.conf (lines that are not comments).
    pub sysctl_conf: Vec<String>,
    /// `/boot` when it is a filesystem of its own: (size, free) in bytes.
    pub boot: Option<(u64, u64)>,
    /// Free bytes where apt downloads and unpacks packages: (mount point, free), for `/`, `/var` and `/usr`.
    pub free: Vec<(String, u64)>,
    /// /etc/crypttab has entries: encrypted disks are opened at boot.
    pub crypttab: bool,
    /// `/tmp` has a line of its own in /etc/fstab.
    pub tmp_in_fstab: bool,
    pub ssh_session: bool,
    pub timezone: String,
    /// Network interfaces backed by a device (no loopback, bridges or veth pairs).
    pub ifaces: Vec<String>,
    /// apt source files that name this release's codename: (path, number of lines).
    pub source_files: Vec<(String, usize)>,
    /// One of them points to archive.debian.org, where Debian moves the files of old releases.
    pub archive_source: bool,
    /// Installed packages that do not come from the distribution.
    pub foreign_pkgs: Vec<String>,
    /// `~/.pam_environment` files, and authorized_keys files with a DSA key.
    pub pam_env: Vec<String>,
    pub dsa_keys: Vec<String>,
    /// openssh-server is older than `1:9.2p1-2+deb12u7` (Debian 13 release notes 5.1.1).
    pub ssh_needs_update: bool,
    /// `/bin` is a link into `/usr`.
    pub merged_usr: bool,
    pub resolved_active: bool,
    /// What a Docker restart does to the running containers; `None` without Docker.
    pub docker: Option<docker::RestartFacts>,
    /// Container engines and databases that count as installed automatically: once the package that brought them in is
    /// replaced, apt calls them unused and removes them.
    pub auto_data: Vec<String>,
}

impl HostFacts {
    /// Installed packages whose name matches one of the globs.
    pub fn installed(&self, globs: &[&str]) -> Vec<String> {
        self.pkgs.keys().filter(|p| globs.iter().any(|g| sys::wildcard_match(g, p))).cloned().collect()
    }

    pub fn has(&self, globs: &[&str]) -> bool {
        self.pkgs.keys().any(|p| globs.iter().any(|g| sys::wildcard_match(g, p)))
    }
}

/// `ii |adduser|3.134` lines of `dpkg-query -W -f='${db:Status-Abbrev}|${Package}|${Version}\n'`: installed packages.
/// The first letter is what is wanted (`h`: on hold), the second what is there: a database on hold is installed too.
pub fn parse_dpkg_list(out: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in out.lines() {
        let mut f = line.splitn(3, '|');
        if let (Some(status), Some(name), Some(version)) = (f.next(), f.next(), f.next())
            && status.chars().nth(1) == Some('i')
        {
            map.insert(name.to_string(), version.trim().to_string());
        }
    }
    map
}

/// `df -Pk` rows as (mount point, size, free) in bytes, in the order of the output.
pub fn parse_df_pk(out: &str) -> Vec<(String, u64, u64)> {
    out.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() >= 6).then(|| Some((f[5..].join(" "), f[1].parse::<u64>().ok()? * 1024, f[3].parse::<u64>().ok()? * 1024)))?
        })
        .collect()
}

/// Package names in `apt list` output (`docker-ce/bookworm,now 5:27.5.1-1 amd64 [installed]`).
pub fn parse_apt_list(out: &str) -> Vec<String> {
    out.lines().filter_map(|l| l.split_once('/')).map(|(n, _)| n.trim().to_string()).filter(|n| !n.is_empty() && !n.contains(' ')).collect()
}

/// How many lines of an apt source file name `codename` as a suite (`bookworm`, `bookworm-security`); comments don't
/// count.
pub fn count_codename_lines(content: &str, codename: &str) -> usize {
    let names = |l: &str| {
        l.split(|c: char| c.is_whitespace() || c == '/')
            .any(|w| w == codename || w.strip_prefix(codename).is_some_and(|rest| rest.starts_with('-')))
    };
    content.lines().map(str::trim).filter(|l| !l.starts_with('#') && names(l)).count()
}

/// A timezone name that Debian 13 moved to the tzdata-legacy package (`US/Eastern`).
pub fn legacy_timezone(tz: &str) -> bool {
    tz.starts_with("US/")
}

fn read_timezone() -> String {
    if let Ok(link) = std::fs::read_link("/etc/localtime")
        && let Some((_, zone)) = link.to_string_lossy().split_once("zoneinfo/")
    {
        return zone.to_string();
    }
    std::fs::read_to_string("/etc/timezone").map(|c| c.trim().to_string()).unwrap_or_default()
}

/// `~/.pam_environment` files and authorized_keys files that hold a DSA key, read as root when possible.
fn find_login_files() -> (Vec<String>, Vec<String>) {
    let homes: Vec<String> =
        sys::read_passwd().into_iter().filter(|p| p.has_login_shell() && p.home.starts_with('/')).map(|p| p.home).collect();
    if homes.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let quoted = |suffix: &str| {
        homes.iter().map(|h| util::shell_single_quote(&format!("{}/{}", h.trim_end_matches('/'), suffix))).collect::<Vec<_>>().join(" ")
    };
    // these files belong to the accounts: a pipe or a device in the place of one would never end
    let script = format!(
        "for f in {}; do [ -e \"$f\" ] && echo \"pam|$f\"; done; for f in {} {}; do [ -f \"$f\" ] && \
         timeout 2 head -c 4194304 \"$f\" | grep -q 'ssh-dss ' && echo \"dsa|$f\"; done; true",
        quoted(".pam_environment"),
        quoted(".ssh/authorized_keys"),
        quoted(".ssh/authorized_keys2")
    );
    let out = sys::read_script(&script, &[], 60).0;
    let pick = |tag: &str| out.lines().filter_map(|l| l.strip_prefix(tag)).map(String::from).collect::<Vec<_>>();
    (pick("pam|"), pick("dsa|"))
}

pub fn load_host_facts(os: &sys::OsRelease) -> HostFacts {
    let run = |cmd: &str| util::exec(&format!("{} 2>/dev/null", cmd), false, false);
    let pkgs = parse_dpkg_list(&run("dpkg-query -W -f='${db:Status-Abbrev}|${Package}|${Version}\\n'").1);
    let read = |p: &str| sys::read_text(p).unwrap_or_default();

    let df = parse_df_pk(&run("df -Pk / /var /usr /boot").1);
    let boot = df.get(3).filter(|(mount, ..)| mount == "/boot").map(|(_, size, free)| (*size, *free));
    let mut free: Vec<(String, u64)> = Vec::new();
    for (mount, _, avail) in df.iter().take(3) {
        if !free.iter().any(|(m, _)| m == mount) {
            free.push((mount.clone(), *avail));
        }
    }

    let mut source_files = Vec::new();
    let mut archive_source = false;
    if !os.version_codename.is_empty() {
        let mut files = vec!["/etc/apt/sources.list".to_string()];
        if let Ok(dir) = std::fs::read_dir("/etc/apt/sources.list.d") {
            let mut extra: Vec<String> = dir
                .flatten()
                .map(|e| e.path().to_string_lossy().to_string())
                .filter(|p| p.ends_with(".list") || p.ends_with(".sources"))
                .collect();
            extra.sort();
            files.extend(extra);
        }
        for f in files {
            let content = sys::read_file_maybe_root(&f).unwrap_or_default();
            let n = count_codename_lines(&content, &os.version_codename);
            if n > 0 {
                source_files.push((f, n));
                archive_source |= content.lines().any(|l| !l.trim_start().starts_with('#') && l.contains("//archive.debian.org/"));
            }
        }
    }

    let origin = distro(os).map(Distro::name).unwrap_or("Debian");
    let foreign_pkgs = parse_apt_list(&run(&format!("apt list '?narrow(?installed, ?not(?origin({})))'", origin)).1);
    let ssh_needs_update = os.version_id == "12"
        && pkgs
            .get("openssh-server")
            .is_some_and(|v| !run(&format!("dpkg --compare-versions {} lt 1:9.2p1-2+deb12u7", util::shell_single_quote(v))).0);
    let mut ifaces: Vec<String> = std::fs::read_dir("/sys/class/net")
        .map(|d| d.flatten().filter(|e| e.path().join("device").exists()).map(|e| e.file_name().to_string_lossy().to_string()).collect())
        .unwrap_or_default();
    ifaces.sort();
    let (pam_env, dsa_keys) = find_login_files();
    let fstab = read("/etc/fstab");
    // not `systemd-detect-virt` alone: a container without systemd has no such command
    let container = sys::container_guest();
    HostFacts {
        arch: run("dpkg --print-architecture").1.trim().to_string(),
        container: container.is_some(),
        virt: container.unwrap_or_default(),
        efi: Path::new("/sys/firmware/efi").exists(),
        mem_total: memory::parse_meminfo(&read("/proc/meminfo")).0,
        sysctl_conf: sysctl::settings_in(&read("/etc/sysctl.conf")),
        boot,
        free,
        crypttab: read("/etc/crypttab").lines().map(str::trim).any(|l| !l.is_empty() && !l.starts_with('#')),
        tmp_in_fstab: fstab.lines().map(str::trim).any(|l| !l.starts_with('#') && l.split_whitespace().nth(1) == Some("/tmp")),
        ssh_session: sys::ssh_session_endpoint().is_some() || std::env::var("SSH_TTY").is_ok(),
        timezone: read_timezone(),
        ifaces,
        source_files,
        archive_source,
        foreign_pkgs,
        pam_env,
        dsa_keys,
        ssh_needs_update,
        merged_usr: std::fs::symlink_metadata("/bin").map(|m| m.file_type().is_symlink()).unwrap_or(false),
        resolved_active: sys::unit_active("systemd-resolved.service"),
        docker: pkgs.keys().any(|p| DOCKER_PKGS.contains(&p.as_str())).then(updates::docker_facts).flatten(),
        auto_data: unused::auto_data_packages(),
        pkgs,
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// What a release upgrade changes
// ---------------------------------------------------------------------------------------------------------------------

const DOCKER_PKGS: &[&str] = &["docker-ce", "docker.io", "moby-engine"];
const POSTGRES: &[&str] = &["postgresql-[0-9]*"];
const MARIADB: &[&str] = &["mariadb-server", "mariadb-server-[0-9]*"];
const PHP: &[&str] = &["php[0-9]*"];
const PYTHON_ENVS: &[&str] = &["python3-venv", "python3-pip", "python3-virtualenv", "pipx"];
const DKMS: &[&str] = &["*-dkms"];

/// Something to know before the upgrade: `Warn` when it needs an action or can leave something down.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    pub level: Level,
    pub text: String,
}

fn note(level: Level, text: impl Into<String>) -> Note {
    Note { level, text: text.into() }
}

/// One step of the path: what the release notes say about going from `from` to `to`.
pub struct Transition {
    pub from: &'static str,
    pub to: &'static str,
    /// (what, globs of the packages that mean "installed here", version before, version after). An empty glob list
    /// means every server has it.
    versions: &'static [(&'static str, &'static [&'static str], &'static str, &'static str)],
    notes: fn(&HostFacts) -> Vec<Note>,
    /// Commands to run after `apt full-upgrade` and before the reboot: (why, command).
    before_reboot: fn(&HostFacts) -> Vec<(String, String)>,
    /// Architectures the new release no longer has.
    dropped_arch: &'static [&'static str],
    /// `/boot` must be this big and have this much free: (size, free) in MB.
    boot_mb: Option<(u64, u64)>,
    /// The step after the sources change that brings packages the new release needs and the old one never installs.
    guide: &'static str,
}

const KERNEL: &[&str] = &["linux-image-*"];

pub const TRANSITIONS: &[Transition] = &[
    Transition {
        from: "11",
        to: "12",
        versions: &[
            ("kernel", KERNEL, "5.10", "6.1"),
            ("glibc", &[], "2.31", "2.36"),
            ("systemd", &["systemd"], "247", "252"),
            ("OpenSSH", &["openssh-server"], "8.4p1", "9.2p1"),
            ("OpenSSL", &["libssl1.1", "openssl"], "1.1.1", "3.0"),
            ("Python", &["python3"], "3.9", "3.11"),
            ("PostgreSQL", POSTGRES, "13", "15"),
            ("MariaDB", MARIADB, "10.5", "10.11"),
            ("PHP", PHP, "7.4", "8.2"),
            ("nginx", &["nginx", "nginx-*"], "1.18", "1.22"),
            ("Postfix", &["postfix"], "3.5", "3.7"),
            ("Exim", &["exim4", "exim4-daemon-*"], "4.94", "4.96"),
            ("Samba", &["samba"], "4.13", "4.17"),
            ("BIND", &["bind9"], "9.16", "9.18"),
            ("OpenJDK", &["openjdk-*"], "11", "17"),
            ("GCC", &["gcc"], "10.2", "12.2"),
        ],
        notes: notes_11_12,
        before_reboot: before_reboot_11_12,
        dropped_arch: &[],
        boot_mb: None,
        guide: "https://www.debian.org/releases/bookworm/releasenotes",
    },
    Transition {
        from: "12",
        to: "13",
        versions: &[
            ("kernel", KERNEL, "6.1", "6.12"),
            ("glibc", &[], "2.36", "2.41"),
            ("systemd", &["systemd"], "252", "257"),
            ("OpenSSH", &["openssh-server"], "9.2p1", "10.0p1"),
            ("OpenSSL", &["libssl3", "openssl"], "3.0", "3.5"),
            ("Python", &["python3"], "3.11", "3.13"),
            ("PostgreSQL", POSTGRES, "15", "17"),
            ("MariaDB", MARIADB, "10.11", "11.8"),
            ("PHP", PHP, "8.2", "8.4"),
            ("nginx", &["nginx", "nginx-*"], "1.22", "1.26"),
            ("Postfix", &["postfix"], "3.7", "3.10"),
            ("Exim", &["exim4", "exim4-daemon-*"], "4.96", "4.98"),
            ("Samba", &["samba"], "4.17", "4.22"),
            ("BIND", &["bind9"], "9.18", "9.20"),
            ("OpenJDK", &["openjdk-*"], "17", "21"),
            ("GCC", &["gcc"], "12.2", "14.2"),
            ("Docker", &["docker.io"], "20.10", "26.1"),
        ],
        notes: notes_12_13,
        before_reboot: before_reboot_12_13,
        dropped_arch: &["i386", "mipsel", "mips64el"],
        boot_mb: Some((768, 300)),
        guide: "https://www.debian.org/releases/trixie/release-notes/upgrading.en.html",
    },
];

pub fn transition(from: &str, to: &str) -> Option<&'static Transition> {
    TRANSITIONS.iter().find(|t| t.from == from && t.to == to)
}

fn joined(items: &[String]) -> String {
    let shown: Vec<&str> = items.iter().take(4).map(String::as_str).collect();
    if items.len() > shown.len() { format!("{}, … (+{})", shown.join(", "), items.len() - shown.len()) } else { shown.join(", ") }
}

/// Notes that hold for every release upgrade.
fn common_notes(h: &HostFacts, kernel: &str, python: (&str, &str), out: &mut Vec<Note>) {
    if !h.container && h.has(DKMS) {
        out.push(note(
            Level::Warn,
            format!(
                "kernel modules built on this server (DKMS: {}) must build again for kernel {}. If one fails, what it drives (a \
                 disk or network driver, ZFS, a GPU) is missing after the reboot: look for DKMS errors in the upgrade's output \
                 before you reboot",
                joined(&h.installed(DKMS)),
                kernel
            ),
        ));
    }
    let pg = h.installed(POSTGRES);
    if !pg.is_empty() {
        out.push(note(
            Level::Warn,
            format!(
                "PostgreSQL: the upgrade does not move your data. It stays on the version installed now ({}), which keeps running \
                 but gets no more updates. Afterwards move it to the new version with pg_upgradecluster (or dump and restore), \
                 then remove the old one. Take a dump before you start",
                joined(&pg)
            ),
        ));
    }
    if h.has(PHP) {
        out.push(note(
            Level::Info,
            format!(
                "PHP: the packages of the old version ({}) stay installed but get no more updates. Check which version your web \
                 server uses afterwards (the socket path in its configuration, like /run/php/php8.2-fpm.sock), then remove the \
                 old one",
                joined(&h.installed(PHP))
            ),
        ));
    }
    if h.has(PYTHON_ENVS) {
        out.push(note(
            Level::Info,
            format!(
                "Python {} → {}: virtual environments (venv) and packages installed with pip for {} stop working. Recreate the \
                 environments after the upgrade",
                python.0, python.1, python.0
            ),
        ));
    }
    if h.has(DOCKER_PKGS) {
        // Docker's own packages restart the daemon; Debian's docker.io leaves the running one alone
        let when = if h.has(&["docker-ce", "moby-engine"]) { "while Docker is upgraded and again at the reboot" } else { "at the reboot" };
        let mut text = match &h.docker {
            Some(d) if d.not_back() > 0 => format!(
                "Docker: the {} running container(s) stop {}; {} (one that was started with --rm is deleted when it stops)",
                d.running,
                when,
                d.outcome(4)
            ),
            Some(d) if d.running > 0 => format!(
                "Docker: the {} running container(s) stop {}; all have a restart policy and come back by themselves",
                d.running, when
            ),
            _ => format!(
                "Docker: containers stop {}; only those with the restart policy always or unless-stopped come back by themselves",
                when
            ),
        };
        if let Some(d) = h.docker.as_ref().filter(|d| !d.revived.is_empty()) {
            text.push_str(&format!(". {} (to keep one down: docker update --restart no <name>)", d.revival(4)));
        }
        out.push(note(if h.docker.as_ref().is_some_and(|d| d.at_risk() > 0) { Level::Warn } else { Level::Info }, text));
    }
}

fn notes_11_12(h: &HostFacts) -> Vec<Note> {
    let mut out = Vec::new();
    if h.resolved_active {
        out.push(note(
            Level::Warn,
            "systemd-resolved becomes a package of its own, and the upgrade does not install it: after the reboot the server \
             cannot resolve names anymore. Install it right after apt full-upgrade, before the reboot (see the steps below)",
        ));
    }
    let firmware = h.installed(&[
        "firmware-*nonfree",
        "firmware-linux",
        "firmware-iwlwifi",
        "firmware-realtek",
        "firmware-bnx2*",
        "intel-microcode",
        "amd64-microcode",
    ]);
    if !firmware.is_empty() {
        out.push(note(
            Level::Warn,
            format!(
                "firmware moved to a new archive component, non-free-firmware: add it to your apt source lines next to non-free, \
                 or these packages are never updated again: {}",
                joined(&firmware)
            ),
        ));
    }
    if h.has(&["slapd"]) {
        out.push(note(
            Level::Warn,
            "OpenLDAP 2.5 has no bdb and hdb database backends anymore: move your directories to the mdb backend BEFORE the upgrade",
        ));
    }
    if h.has(MARIADB) {
        out.push(note(
            Level::Warn,
            "MariaDB 10.5 → 10.11: take a dump first (mariadb-dump --all-databases) and stop the server cleanly right before the \
             upgrade (sudo service mariadb stop). The data files are converted at the first start and cannot go back",
        ));
    }
    common_notes(h, "6.1", ("3.9", "3.11"), &mut out);
    if h.has(&["python3-pip"]) {
        out.push(note(
            Level::Info,
            "pip refuses to install outside a virtual environment in Debian 12 (error: externally-managed-environment): use \
             apt's python3-… packages, a venv, or pipx",
        ));
    }
    if h.has(&["openssh-server"]) {
        out.push(note(
            Level::Info,
            "OpenSSH 9.2 refuses RSA signatures made with SHA-1 (ssh-rsa) by default: very old SSH clients and libraries can no \
             longer log in. Ed25519 keys and current clients are not affected",
        ));
    }
    if h.has(&["ntp"]) {
        out.push(note(
            Level::Info,
            "ntp is replaced by ntpsec, with its configuration in /etc/ntpsec/ntp.conf: check it afterwards if you changed /etc/ntp.conf",
        ));
    }
    if h.has(&["rsyslog"]) {
        out.push(note(
            Level::Info,
            "rsyslog writes fewer log files and more precise timestamps: tools that read files in /var/log (logcheck, your own \
             scripts) may need adjusting",
        ));
    }
    if !h.merged_usr {
        out.push(note(
            Level::Info,
            "Debian 12 requires the merged /usr layout: the upgrade turns /bin, /sbin and /lib into links into /usr",
        ));
    }
    out.push(note(
        Level::Info,
        "software you compiled yourself or installed outside apt was built against the old libraries (OpenSSL 1.1): rebuild or \
         reinstall it after the upgrade",
    ));
    out.sort_by_key(|n| std::cmp::Reverse(n.level));
    out
}

fn before_reboot_11_12(h: &HostFacts) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if h.resolved_active {
        out.push(("keep name resolution working".to_string(), "sudo apt install systemd-resolved".to_string()));
    }
    out
}

fn notes_12_13(h: &HostFacts) -> Vec<Note> {
    let mut out = Vec::new();
    if !h.sysctl_conf.is_empty() {
        out.push(note(
            Level::Warn,
            format!(
                "/etc/sysctl.conf is no longer read at boot in Debian 13: its {} setting(s) ({}) silently stop applying. Before \
                 the upgrade, move them to where they are read: sudo mv -i /etc/sysctl.conf /etc/sysctl.d/99-local.conf",
                h.sysctl_conf.len(),
                joined(&h.sysctl_conf)
            ),
        ));
    }
    if h.crypttab {
        out.push(note(
            Level::Warn,
            "encrypted disks (/etc/crypttab): install the systemd-cryptsetup package after apt full-upgrade and before the reboot \
             (see the steps below), or they are not opened at boot. Plain dm-crypt devices (not LUKS) also need their old defaults \
             written into /etc/crypttab: cipher=aes-cbc-essiv:sha256,size=256,hash=ripemd160",
        ));
    }
    if h.arch == "arm64" && h.efi && !h.container {
        out.push(note(
            Level::Warn,
            "arm64 with UEFI: a VM built from a cloud.debian.org image may not boot after the upgrade. Update its bootloader \
             after apt full-upgrade and before the reboot (see the steps below)",
        ));
    }
    if !h.dsa_keys.is_empty() {
        out.push(note(
            Level::Warn,
            format!(
                "DSA keys no longer work with OpenSSH 10 (found in {}): whoever logs in with one needs a new key first (ssh-keygen \
                 -t ed25519), or is locked out after the upgrade",
                joined(&h.dsa_keys)
            ),
        ));
    }
    if h.has(MARIADB) {
        out.push(note(
            Level::Warn,
            "MariaDB 10.11 → 11.8 only upgrades reliably after a clean shutdown: right before the upgrade run sudo service \
             mariadb stop and look for \"Shutdown complete\" in its log. Take a dump first (mariadb-dump --all-databases)",
        ));
    }
    if h.has(&["rabbitmq-server"]) {
        out.push(note(
            Level::Warn,
            "RabbitMQ cannot be upgraded directly: Debian recommends wiping its database (/var/lib/rabbitmq/mnesia) after the \
             upgrade, and mirrored (HA) queues no longer exist. Export what you need and move HA queues to quorum queues first",
        ));
    }
    if h.has(&["dovecot-core"]) {
        out.push(note(
            Level::Warn,
            "Dovecot's new version cannot read the old configuration: mail stays down until you convert it. Port the \
             configuration on a test system before you upgrade this one",
        ));
    }
    if h.has(&["bacula-director*"]) {
        out.push(note(Level::Warn, "Bacula: updating the catalog's database schema needs a lot of time and disk space"));
    }
    if !h.tmp_in_fstab {
        let half = if h.mem_total > 0 { format!(" ({} here)", sys::format_size(h.mem_total / 2)) } else { String::new() };
        out.push(note(
            if h.mem_total > 0 && h.mem_total < 4 * 1024 * 1024 * 1024 { Level::Warn } else { Level::Info },
            format!(
                "/tmp moves into memory (tmpfs) from the first reboot: files there use RAM, are gone after a reboot, and together \
                 can take at most half of the memory{}. Programs that write big temporary files can fill it. To keep /tmp on \
                 disk: sudo systemctl mask tmp.mount (then reboot)",
                half
            ),
        ));
    }
    common_notes(h, "6.12", ("3.11", "3.13"), &mut out);
    if !h.pam_env.is_empty() {
        out.push(note(
            Level::Info,
            format!(
                "sshd no longer reads ~/.pam_environment (found: {}): set those variables in ~/.bashrc or ~/.bash_profile instead",
                joined(&h.pam_env)
            ),
        ));
    }
    if legacy_timezone(&h.timezone) {
        out.push(note(
            Level::Info,
            format!(
                "the timezone {} is an old name that moved to the tzdata-legacy package. The system setting is converted for you; \
                 databases and applications that stored the name need that package, or the new name",
                h.timezone
            ),
        ));
    }
    if h.has(&["slapd"]) {
        out.push(note(Level::Info, "OpenLDAP now uses OpenSSL instead of GnuTLS for TLS: check the TLS options of slapd afterwards"));
    }
    if h.has(&["samba"]) {
        out.push(note(
            Level::Info,
            "Samba: the Active Directory domain controller moved to the samba-ad-dc package, and some VFS modules to packages of \
             their own",
        ));
    }
    if h.has(&["strongswan*"]) {
        out.push(note(
            Level::Info,
            "strongSwan: your ipsec.conf setup keeps working as long as the charon-daemon package stays installed; Debian advises \
             moving to the new swanctl configuration",
        ));
    }
    if h.has(&["libvirt-daemon*"]) {
        out.push(note(Level::Info, "libvirt is split into more packages: check afterwards that the drivers you use are still installed"));
    }
    out.push(note(
        Level::Info,
        "the commands last, lastb and lastlog are gone. If you use them: install wtmpdb (last) and lastlog2 (lastlog) afterwards; \
         lslogins --failed replaces lastb",
    ));
    out.sort_by_key(|n| std::cmp::Reverse(n.level));
    out
}

fn before_reboot_12_13(h: &HostFacts) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if h.crypttab {
        out.push(("so encrypted disks open at boot".to_string(), "sudo apt install systemd-cryptsetup".to_string()));
    }
    if h.arch == "arm64" && h.efi && !h.container {
        out.push((
            "arm64 VM from a cloud.debian.org image: update the UEFI bootloader".to_string(),
            "sudo touch /etc/grub.d/enable_cloud && sudo apt install grub-cloud-arm64".to_string(),
        ));
    }
    if !h.container {
        for iface in h.ifaces.iter().take(3) {
            out.push((
                format!("the name it prints (ID_NET_NAME) must still be {}, or fix the network configuration first", iface),
                format!("udevadm test-builtin net_setup_link /sys/class/net/{}", iface),
            ));
        }
    }
    out
}

/// The version changes that matter on this server: rows whose package is installed.
pub fn version_rows(t: &Transition, h: &HostFacts) -> Vec<(&'static str, &'static str, &'static str)> {
    t.versions
        .iter()
        .filter(|(what, globs, ..)| if *what == "kernel" { !h.container } else { globs.is_empty() || h.has(globs) })
        .map(|(what, _, from, to)| (*what, *from, *to))
        .collect()
}

// ---------------------------------------------------------------------------------------------------------------------
// Is this server ready?
// ---------------------------------------------------------------------------------------------------------------------

const GIB: u64 = 1024 * 1024 * 1024;
const MIB: u64 = 1024 * 1024;
/// Below this much free space a release upgrade is likely to run out: it downloads most of the system again and
/// unpacks it next to the old one.
const MIN_FREE: u64 = 3 * GIB;

/// Who else than the distribution has a source here: `Docker (download.docker.com)`.
fn third_parties(s: &UpdatesState) -> Vec<String> {
    updates::display_all(s.sources.iter().filter(|x| !x.official()))
}

/// The checks Debian's upgrade guide asks for (chapter 4), answered for this server.
pub fn readiness(s: &UpdatesState, h: &HostFacts, d: Distro, current: &Release, next: &Release, steps: usize) -> Vec<Finding> {
    let mut f = Vec::new();
    let gray = |t: &str| color::gray(t);
    let t = transition(&current.version, &next.version);

    if t.is_some_and(|t| t.dropped_arch.contains(&h.arch.as_str())) {
        f.push(sys::fail(
            "architecture-dropped",
            format!(
                "{} {} no longer supports this architecture ({}) as a regular one: do not upgrade this system",
                d.name(),
                next.version,
                h.arch
            ),
        ));
    }
    if steps > 1 {
        f.push(sys::warn(
            "releases-behind",
            format!(
                "this server is {} releases behind: upgrade one release at a time, with a reboot and a check after each (skipping a \
                 release is not supported)",
                steps
            ),
        ));
    }

    // --- a clean, fully updated system
    if let Some(tool) = &s.holder {
        f.push(sys::unchecked(format!("{} is installing or removing packages right now: look again when it has finished", tool.who())));
    } else if s.broken() {
        f.push(
            sys::fail("package-system-broken", "the package system is in a broken state (a cut-off or half-configured installation)")
                .with_fix(updates::FIX_DPKG),
        );
    }
    let gaps = s.gaps();
    if let Some(o) = &s.other {
        if o.newer && !o.mixed {
            // `upgrade` refuses to run like this, so the way to the last updates leads back
            let back = s.rename_sources(&current.codename).map(|c| format!("{} && sudo apt-get update && sq linux updates upgrade", c));
            let how = back.unwrap_or_else(|| format!("name {} in the source files, then: sq linux updates upgrade", current.codename));
            f.push(
                sys::warn(
                    "sources-switched",
                    format!(
                        "the apt sources name {} already: whether the last updates of {} {} are installed can't be told any more, and \
                         they belong before the upgrade",
                        o.codename,
                        d.name(),
                        current.version
                    ),
                )
                .with_details(vec![gray(&format!("not sure? Go back, install them and reboot, then begin again: {}", how))]),
            );
        } else {
            let mut finding = updates::other_release_finding(s, o);
            // the way it names is this briefing
            finding.details.retain(|l| !l.contains(updates::FIX_RELEASE));
            f.push(finding);
        }
    } else if let Some(e) = s.pending.error.as_ref().filter(|_| s.holder.is_none()) {
        f.push(sys::fail("apt-broken", format!("apt cannot work out updates right now: {}", e)));
    } else if s.pending.total() > 0 {
        f.push(
            sys::warn(
                "updates-pending",
                format!(
                    "{} update(s) of {} {} are not installed yet: an upgrade must start from a fully updated system",
                    s.pending.total(),
                    d.name(),
                    current.version
                ),
            )
            .with_fix("sq linux updates upgrade"),
        );
    } else if !gaps.is_empty() {
        // "nothing pending" says nothing then
        let see = if s.lists_age_days.is_some() { vec![gray("what is missing, and why: sq linux updates review")] } else { Vec::new() };
        f.push(
            sys::warn("updates-unknown", format!("{} {} may not be fully updated: {}", d.name(), current.version, gaps.join("; ")))
                .with_details(see)
                .with_fix("sq linux updates upgrade"),
        );
    } else if s.pending.error.is_none() && s.withheld.kernel.is_none() {
        let lists = match s.lists_age_days {
            Some(n) if n > 0 => format!(" (package lists are {} day(s) old: refresh them to be sure)", n),
            _ => String::new(),
        };
        let point = if s.point.starts_with(&current.version) { format!(", at {}", s.point) } else { String::new() };
        f.push(sys::ok(format!("{} {} is fully updated{}{}", d.name(), current.version, point, lists)));
    }
    if h.ssh_needs_update && h.ssh_session {
        let finding = sys::warn(
            "ssh-needs-update",
            format!(
                "openssh-server {} has a bug that can lock you out when an upgrade over SSH is interrupted: update it first \
                 (1:9.2p1-2+deb12u7 or later)",
                h.pkgs.get("openssh-server").cloned().unwrap_or_default()
            ),
        );
        f.push(if s.other.is_none() { finding.with_fix("sq linux updates upgrade") } else { finding });
    }
    f.extend(s.withheld.kernel.as_ref().map(|k| k.finding()));
    if s.reboot_needed() {
        let finding = sys::warn(
            "reboot-needed",
            "a reboot is pending: reboot first, so the upgrade starts from a system that runs what is installed",
        );
        let unfinished = s.broken() || s.holder.is_some();
        f.push(if unfinished { finding.with_details(vec![gray(updates::NOT_NOW)]) } else { finding.with_fix("sudo reboot") });
    }

    // --- packages and sources the upgrade can trip over
    let held = &s.withheld.held;
    if !held.is_empty() {
        f.push(
            sys::warn(
                "packages-on-hold",
                format!("{} package(s) on hold: a release upgrade cannot replace them: {}", held.len(), joined(held)),
            )
            .with_fix(&format!("sudo apt-mark unhold {}", held.join(" "))),
        );
    }
    if !h.auto_data.is_empty() {
        let brought = if h.auto_data.len() == 1 { "the package that brought it in" } else { "the packages that brought them in" };
        f.push(
            sys::warn("counts-as-automatic", format!("apt removes {} as unused once the upgrade drops {}", joined(&h.auto_data), brought))
                .with_fix(&keep_command(&h.auto_data)),
        );
    }
    let third = third_parties(s);
    if !third.is_empty() {
        f.push(sys::warn("third-party-sources", format!("third-party sources: {}", joined(&third))).with_details(vec![gray(&format!(
            "each one must offer packages for {} (change its source line too), or be disabled for the upgrade",
            next.codename
        ))]));
    }
    if d == Distro::Debian && s.sources.iter().any(updates::AptSource::backports) {
        f.push(sys::warn("backports-source", format!("{}-backports is enabled: remove that source before the upgrade", current.codename)));
    }
    // apt only knows where a version comes from while a source still offers it: a package with an update pending is
    // listed too, and without package lists (or with those of another release) nearly everything is
    let foreign: Vec<String> =
        h.foreign_pkgs.iter().filter(|p| !s.pending.upgrades.iter().any(|u| &u.name == *p) && !held.contains(p)).cloned().collect();
    let known = s.lists_age_days.is_some() && s.other.is_none();
    if !foreign.is_empty() && known && foreign.len() * 2 < h.pkgs.len().max(1) {
        f.push(
            sys::info(format!("{} installed package(s) do not come from {}: {}", foreign.len(), d.name(), joined(&foreign)))
                .with_details(vec![gray("the upgrade does not update them and they can block it: remove what you no longer need")]),
        );
    }

    // --- space
    for (mount, free) in &h.free {
        if *free < MIN_FREE {
            f.push(
                sys::warn(
                    format!("low-space:{}", mount),
                    format!(
                        "only {} free on {}: a release upgrade downloads most of the system again and unpacks it",
                        sys::format_size(*free),
                        mount
                    ),
                )
                .with_details(vec![
                    gray("free some space first (sq linux disk · sq linux updates clean)"),
                    gray("the exact need, once the sources point to the new release: apt -o APT::Get::Trivial-Only=true full-upgrade"),
                ]),
            );
        } else {
            f.push(sys::ok(format!("{} free on {}", sys::format_size(*free), mount)));
        }
    }
    if let (Some((size, free)), Some((min_size, min_free))) = (h.boot, t.and_then(|t| t.boot_mb)) {
        if size < min_size * MIB * 95 / 100 || free < min_free * MIB {
            f.push(
                sys::warn(
                    "boot-too-small",
                    format!(
                        "/boot is {} with {} free: {} {} needs it at least {} MB big with about {} MB free",
                        sys::format_size(size),
                        sys::format_size(free),
                        d.name(),
                        next.version,
                        min_size,
                        min_free
                    ),
                )
                .with_details(vec![gray(
                    "old kernels take the space: sq linux updates clean removes them; a too small partition must be enlarged",
                )]),
            );
        } else {
            f.push(sys::ok(format!("/boot: {} with {} free", sys::format_size(size), sys::format_size(free))));
        }
    }

    // --- how you are connected
    if h.ssh_session {
        f.push(sys::info(
            "you are connected over SSH, and the upgrade restarts sshd and the network on the way: run it inside tmux or screen, \
             and have your provider's console ready as a second way in",
        ));
    }
    if h.container {
        f.push(sys::info(format!("this is a container ({}): it uses its host's kernel, which this upgrade does not change", h.virt)));
    }
    f
}

// ---------------------------------------------------------------------------------------------------------------------
// The briefing
// ---------------------------------------------------------------------------------------------------------------------

/// What to do: stay and update, or plan the upgrade.
pub fn advice(d: Distro, current: &Release, sup: Support, next: Option<&Release>, today: i64) -> (Level, String) {
    let date = sys::format_date;
    let Some(next) = next else {
        return match sup {
            Support::Ended(since) => (
                Level::Fail,
                format!(
                    "this release has had no security updates since {} and sq knows no newer one to upgrade to: move to a new server",
                    date(since)
                ),
            ),
            Support::Unreleased => {
                (Level::Warn, "a development release has no upgrade to plan; for a server, install the stable release".to_string())
            }
            _ => (
                Level::Ok,
                "nothing to decide: this is the newest release. Keep updating (unattended-upgrades can do the security part by itself)"
                    .to_string(),
            ),
        };
    };
    let next_name = format!("{} {}", d.name(), next.version);
    let age_days = next.released.map(|r| today - r).unwrap_or(0);
    let age = if age_days >= 60 { format!("{} months", age_days / 30) } else { format!("{} days", age_days) };
    let last = match sup {
        Support::Full(eol) => current.eol_lts.unwrap_or(eol),
        Support::Lts(until) | Support::Paid(until) => until,
        Support::Ended(since) => {
            return (
                Level::Fail,
                format!(
                    "upgrade now: this release has had no security updates since {}. Every week adds publicly known holes that \
                     will never be fixed here",
                    date(since)
                ),
            );
        }
        Support::Unreleased | Support::Unknown => {
            return (Level::Info, format!("{} is out; sq has no support dates for the release this server runs", next_name));
        }
    };
    let left = last - today;
    if left <= SOON_DAYS {
        (
            Level::Warn,
            format!(
                "upgrade soon: security updates for this release end on {} ({}). Pick a maintenance window now",
                date(last),
                in_days(left)
            ),
        )
    } else if age_days < 60 {
        (
            Level::Ok,
            format!(
                "wait: updating keeps this server secure until {}, and {} is only {} old. A new release has early problems that \
                 its first point release fixes",
                date(last),
                next_name,
                age
            ),
        )
    } else if left <= 365 {
        (
            Level::Info,
            format!(
                "plan it: updating keeps this server secure until {} ({} days). {} has been out for {}: pick a maintenance window \
                 in the coming months",
                date(last),
                left,
                next_name,
                age
            ),
        )
    } else {
        (
            Level::Ok,
            format!(
                "no hurry: updating keeps this server secure until {} ({} days). {} has been out for {}, so its early problems are \
                 fixed: upgrade when you have a quiet maintenance window, and well before that date",
                date(last),
                left,
                next_name,
                age
            ),
        )
    }
}

struct Step {
    text: String,
    cmds: Vec<String>,
}

fn step(text: impl Into<String>, cmds: &[&str]) -> Step {
    Step { text: text.into(), cmds: cmds.iter().map(|c| c.to_string()).collect() }
}

/// Marks packages as wanted, so that neither the upgrade nor the clean-up after it takes them away.
fn keep_command(packages: &[String]) -> String {
    format!("sudo apt-mark manual {}", packages.join(" "))
}

/// The `sed` that moves the source files to the next release. `archive`: they point to archive.debian.org, which has
/// the old release only: the new one is on the regular servers.
fn switch_command(files: &[&str], from: &str, to: &str, archive: bool) -> String {
    let mut edits = Vec::new();
    if from == "buster" {
        // Debian 11 renamed the suite of its security archive
        edits.push(format!("s#buster/updates#{}-security#g", to));
    }
    edits.push(format!("s/{}/{}/g", from, to));
    if archive {
        edits.push("s#//archive\\.debian\\.org/#//deb.debian.org/#g".to_string());
    }
    let edits = match &edits[..] {
        [one] => format!("'{}'", one),
        many => many.iter().map(|e| format!("-e '{}'", e)).collect::<Vec<_>>().join(" "),
    };
    format!("sudo sed -i {} {}", edits, files.join(" "))
}

/// The upgrade steps of Debian's guide (chapter 4), with this server's files and names filled in.
fn debian_steps(s: &UpdatesState, h: &HostFacts, current: &Release, next: &Release, t: Option<&Transition>) -> Vec<Step> {
    let switched = s.other.as_ref().filter(|o| o.newer && !o.mixed);
    let to_archive = updates::archive_command(s);
    let mut steps = vec![step(
        "take a snapshot of the server, or a backup you know how to restore (at least /etc, /var/lib/dpkg, your data and \
         database dumps). There is no supported way back to the old release: restoring is the only undo",
        &[],
    )];
    steps.push(match (&switched, &to_archive) {
        (Some(o), _) => step(
            format!(
                "start from the last updates of Debian {}: the sources name {} already, so sq cannot install them now. How to go back \
                 for them stands above, under \"is this server ready?\"",
                current.version, o.codename
            ),
            &[],
        ),
        (None, Some(cmd)) => step(
            format!(
                "install every update of Debian {} and reboot. Its last security updates are on archive.debian.org now",
                current.version
            ),
            &[cmd.as_str(), "sq linux updates upgrade", "sudo reboot"],
        ),
        (None, None) => {
            step(format!("install every update of Debian {} and reboot", current.version), &["sq linux updates upgrade", "sudo reboot"])
        }
    });
    if !h.auto_data.is_empty() {
        let why = if h.auto_data.len() == 1 {
            "for its own sake. It came in with another package, and when the upgrade drops that one, the clean-up removes both"
        } else {
            "for their own sake. They came in with other packages, and when the upgrade drops those, the clean-up removes them too"
        };
        steps.push(step(format!("tell apt that you want {} {}", joined(&h.auto_data), why), &[&keep_command(&h.auto_data)]));
    }
    steps.push(step(
        "work inside tmux (or screen), so a lost connection does not stop the upgrade halfway, and keep your provider's console open \
         as a second way in",
        &["tmux new -s upgrade"],
    ));

    let files: Vec<&str> = h.source_files.iter().map(|(f, _)| f.as_str()).collect();
    let third = third_parties(s);
    let third_note = if third.is_empty() {
        String::new()
    } else {
        format!(". This also switches third-party sources ({}): check first that they offer {}", joined(&third), next.codename)
    };
    let counted: Vec<String> = h.source_files.iter().map(|(f, n)| format!("{} ({} line(s))", f, n)).collect();
    let archive = h.archive_source || to_archive.is_some();
    if let Some(o) = switched {
        let skips = o.codename != next.codename;
        let mut cmds = Vec::new();
        let mut text = if skips {
            cmds.extend(s.rename_sources(&next.codename));
            format!(
                "the sources name {}, but the next release is {}: name that one, skipping a release is not supported",
                o.codename, next.codename
            )
        } else {
            format!("the sources name {} already", next.codename)
        };
        if !files.is_empty() {
            text.push_str(&format!(". What still names {}: {}{}", current.codename, counted.join(", "), third_note));
            cmds.push(switch_command(&files, &current.codename, &next.codename, archive));
        }
        steps.push(Step { text, cmds });
    } else if files.is_empty() {
        steps.push(step(
            format!(
                "point apt at {}: no source file names {} here (the sources may use a suite name like stable): check them with \
                 apt-cache policy and edit them by hand",
                next.codename, current.codename
            ),
            &[],
        ));
    } else {
        let mut text = format!(
            "point apt at {}: replace {} with {} in {}{}",
            next.codename,
            current.codename,
            next.codename,
            counted.join(", "),
            third_note
        );
        if archive {
            text.push_str(". archive.debian.org only has old releases, so the command also goes back to deb.debian.org");
        }
        steps.push(Step { text, cmds: vec![switch_command(&files, &current.codename, &next.codename, archive)] });
    }
    steps.push(step(
        "upgrade in two steps. When it asks about a configuration file you changed, keeping your version (the default) keeps \
         your settings; the new one is saved next to it to compare later. The settings sq wrote are in files of their own \
         (drop-ins, ufw's rules), which the upgrade leaves alone",
        &["sudo apt update", "sudo apt upgrade --without-new-pkgs", "sudo apt full-upgrade"],
    ));
    let before = t.map(|t| (t.before_reboot)(h)).unwrap_or_default();
    if before.is_empty() {
        steps.push(step("reboot into the new release", &["sudo reboot"]));
    } else {
        let mut cmds: Vec<String> = Vec::new();
        for (why, cmd) in &before {
            cmds.push(format!("{}   # {}", cmd, why));
        }
        cmds.push("sudo reboot".to_string());
        steps.push(Step { text: "before the reboot, on this server:".to_string(), cmds });
    }
    let mut after = vec!["sq linux updates clean", "apt list '?obsolete'"];
    if next.version == "13" {
        after.push("sudo apt modernize-sources");
    }
    after.push("sq linux review");
    steps.push(step(
        "clean up and check: remove what the new release no longer needs, look at the packages it no longer has, and let sq \
         review the server again",
        &after,
    ));
    steps
}

fn section(title: &str, hint: &str) -> String {
    if hint.is_empty() { color::bold_green(title) } else { format!("{}  {}", color::bold_green(title), color::gray(hint)) }
}

/// `sq linux updates release`.
pub fn render_release(s: &UpdatesState, h: &HostFacts) -> String {
    let mut lines = vec![format!("{} {}", color::bold_green("release"), color::gray(&s.os.label()))];
    let date = sys::format_date;
    let (Some(d), Some(current)) = (distro(&s.os), find_release(&s.os, &s.releases)) else {
        let finding = release_finding(&s.os, &s.releases, s.today, false);
        lines.extend(sys::render_findings(&[finding]));
        return lines.join("\n");
    };
    let paid = has_paid_source(&s.sources);
    let sup = support(current, &s.os, s.today, paid);
    let newer = newer_releases(current, &s.releases, s.today);
    let next = newer.first().copied();
    let newest = newer.last().copied();

    // --- where this server stands
    let released = current.released.map(|r| format!(", released {}", date(r))).unwrap_or_default();
    lines.push(sys::row("this server", format!("{}{}", name_with_point(d, current, &s.point), released)));
    let left = |until: i64| color::gray(&format!("({} days left)", until - s.today));
    let status = match sup {
        Support::Full(eol) => {
            let then = current.eol_lts.map(|l| format!(", then LTS until {}", date(l))).unwrap_or_default();
            format!("until {}{} {}", date(eol), then, left(current.eol_lts.unwrap_or(eol)))
        }
        Support::Lts(until) => {
            format!("until {} {} · in LTS since {}", date(until), left(until), current.eol.map(date).unwrap_or_default())
        }
        Support::Paid(until) => format!("until {} {} · through {}", date(until), left(until), d.paid_name()),
        Support::Ended(since) => color::red(&format!("none since {}", date(since))),
        Support::Unreleased => color::yellow("no promise: this is a development release"),
        Support::Unknown => color::gray("unknown to sq"),
    };
    lines.push(sys::row("security updates", status));
    if matches!(sup, Support::Lts(_)) {
        for l in sys::wrap(
            "LTS: the fixes come from Debian's LTS team instead of its security team, through the same archive, so nothing changes \
             on the server. A few packages are left out: check-support-status (package debian-security-support) lists them",
            80,
        ) {
            lines.push(sys::row("", color::gray(&l)));
        }
    }
    match newest {
        Some(n) => {
            let until = match (n.eol, n.eol_lts) {
                (Some(e), Some(l)) => format!(" · security updates until {}, LTS until {}", date(e), date(l)),
                (Some(e), None) => format!(" · security updates until {}", date(e)),
                _ => String::new(),
            };
            let released = n.released.map(|r| format!(", released {}", date(r))).unwrap_or_default();
            lines.push(sys::row("newest release", format!("{}{}{}", release_name(d, n), released, until)));
            if newer.len() > 1 {
                lines.push(sys::row(
                    "upgrade path",
                    format!("{} {}", path_text(d, current, &newer), color::gray("(one release at a time)")),
                ));
            }
        }
        None => lines.push(sys::row("newest release", "this one")),
    }

    // --- the decision
    lines.push(String::new());
    lines.push(section("update or upgrade?", ""));
    let plain = |t: &str| t.to_string();
    let update = match sup {
        Support::Ended(since) => format!(
            "no longer enough: {} {} gets no new fixes since {}. sq linux updates upgrade still installs what was published \
             before that day",
            d.name(),
            current.version,
            date(since)
        ),
        _ => format!(
            "sq linux updates upgrade installs the fixes of {} {}: the same versions of everything, patched. Minutes, low risk{}",
            d.name(),
            current.version,
            if next.is_some() { ", and needed whatever you decide about the upgrade" } else { "" }
        ),
    };
    lines.extend(sys::labelled("update", &update, 100, &plain).into_iter().map(|l| format!("  {}", l)));
    if let Some(n) = next {
        let count =
            if h.pkgs.is_empty() { "the installed packages".to_string() } else { format!("the {} installed packages", h.pkgs.len()) };
        lines.extend(
            sys::labelled(
                "upgrade",
                &format!(
                    "moving to {} {} replaces nearly all of {} with new versions in one go. Services restart on the way and it \
                     ends with a reboot, so it needs a maintenance window; the only way back is a snapshot or backup taken before. \
                     sq does not run it: it tells you what happens, you decide",
                    d.name(),
                    n.version,
                    count
                ),
                100,
                &plain,
            )
            .into_iter()
            .map(|l| format!("  {}", l)),
        );
    }
    let (level, text) = advice(d, current, sup, next, s.today);
    let paint: &dyn Fn(&str) -> String = match level {
        Level::Fail => &|t: &str| color::red(t),
        Level::Warn => &|t: &str| color::yellow(t),
        _ => &|t: &str| color::green(t),
    };
    lines.extend(sys::labelled("advice", &text, 100, paint).into_iter().map(|l| format!("  {}", l)));

    let Some(next) = next else {
        if let Some(o) = &s.other {
            lines.push(String::new());
            lines.extend(sys::render_findings(&[updates::other_release_finding(s, o)]));
        }
        return lines.join("\n");
    };
    if d == Distro::Ubuntu {
        lines.push(String::new());
        lines.push(section("is this server ready?", ""));
        lines.extend(sys::render_findings(&readiness(s, h, d, current, next, newer.len())));
        lines.push(String::new());
        lines.push(section("how to upgrade", "when you decide to; sq does not run it for you"));
        for l in sys::bullet(
            2,
            &color::gray("·"),
            "Ubuntu upgrades with its own tool, which switches the sources, disables third-party ones and shows the release notes \
             before it starts. Take a snapshot first, install every update and reboot, then run it inside tmux or screen",
        ) {
            lines.push(l);
        }
        lines.push(format!("      {}", color::yellow("sq linux updates upgrade && sudo reboot")));
        if !h.auto_data.is_empty() {
            lines.push(format!("      {}", color::yellow(&keep_command(&h.auto_data))));
        }
        lines.push(format!("      {}", color::yellow("sudo do-release-upgrade")));
        return lines.join("\n");
    }

    // --- what changes
    let t = transition(&current.version, &next.version);
    let target = format!("{} {}", d.name(), next.version);
    lines.push(String::new());
    match t {
        Some(t) => {
            lines.push(section(&format!("what changes with {}", target), "of what is installed on this server"));
            for (what, from, to) in version_rows(t, h) {
                lines.push(format!("  {:<14}{} → {}", what, from, to));
            }
            lines.push(String::new());
            lines.push(section("know before you upgrade", ""));
            for n in (t.notes)(h) {
                let mark = if n.level >= Level::Warn { color::yellow("⚠") } else { color::gray("·") };
                lines.extend(sys::bullet(2, &mark, &n.text));
            }
        }
        None => {
            lines.push(section(&format!("what changes with {}", target), ""));
            lines.extend(sys::bullet(
                2,
                &color::gray("·"),
                &format!("sq has no notes for this upgrade yet (update sq). Read the release notes of {} before you start", target),
            ));
        }
    }

    // --- readiness
    lines.push(String::new());
    lines.push(section("is this server ready?", ""));
    lines.extend(sys::render_findings(&readiness(s, h, d, current, next, newer.len())));

    // --- how
    lines.push(String::new());
    lines.push(section("how to upgrade", "when you decide to; sq does not run these for you"));
    for (i, st) in debian_steps(s, h, current, next, t).iter().enumerate() {
        lines.extend(sys::bullet(2, &format!("{}.", i + 1), &st.text));
        for c in &st.cmds {
            let (cmd, why) = c
                .split_once("   # ")
                .map(|(c, w)| (c, format!("   {}", color::gray(&format!("# {}", w)))))
                .unwrap_or((c.as_str(), String::new()));
            lines.push(format!("       {}{}", color::yellow(cmd), why));
        }
    }
    let guide = t.map(|t| t.guide.to_string()).unwrap_or_else(|| format!("https://www.debian.org/releases/{}/", next.codename));
    lines.push(String::new());
    lines.push(format!("  {} {}", color::gray("Debian's full guide:"), guide));
    if newer.len() > 1 {
        lines.push(format!(
            "  {}",
            color::gray(&format!("after it, run {} again for the next step ({})", updates::FIX_RELEASE, path_text(d, next, &newer[1..])))
        ));
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::super::finding::plain;
    use super::updates::{AptSource, OtherRelease, Target};
    use super::*;

    fn day(s: &str) -> i64 {
        sys::parse_date_days(s).unwrap()
    }

    fn os(id: &str, version: &str, codename: &str) -> sys::OsRelease {
        let version_line = if version.is_empty() { String::new() } else { format!("VERSION_ID=\"{}\"\n", version) };
        sys::parse_os_release(&format!("ID={}\n{}VERSION_CODENAME={}\nPRETTY_NAME=\"{} {}\"\n", id, version_line, codename, id, version))
    }

    const DEBIAN_CSV: &str = "version,codename,series,created,release,eol,eol-lts,eol-elts
11,Bullseye,bullseye,2019-07-06,2021-08-14,2024-08-14,2026-08-31,2031-06-30
12,Bookworm,bookworm,2021-08-14,2023-06-10,2026-07-11,2028-06-30
13,Trixie,trixie,2023-06-10,2025-08-09,2028-08-09,2030-06-30
14,Forky,forky,2025-08-09
,Sid,sid,1993-08-16
,Experimental,experimental,1993-08-16
";

    const UBUNTU_CSV: &str = "version,codename,series,created,release,eol,eol-server,eol-esm,eol-legacy
24.04 LTS,Noble Numbat,noble,2023-10-12,2024-04-25,2029-05-31,2029-05-31,2034-04-25
25.10,Questing Quokka,questing,2025-04-17,2025-10-09,2026-07-09
26.04 LTS,Resolute Raccoon,resolute,2025-10-09,2026-04-23,2031-05-29,2031-05-29,2036-04-23
";

    #[test]
    fn test_parse_distro_csv() {
        let d = parse_distro_csv(DEBIAN_CSV);
        assert_eq!(d.iter().map(|r| r.codename.as_str()).collect::<Vec<_>>(), vec!["bullseye", "bookworm", "trixie", "forky"], "no sid");
        assert_eq!(d[1].version, "12");
        assert_eq!(
            (d[1].released, d[1].eol, d[1].eol_lts, d[1].eol_paid),
            (Some(day("2023-06-10")), Some(day("2026-07-11")), Some(day("2028-06-30")), None)
        );
        assert_eq!(d[0].eol_paid, Some(day("2031-06-30")));
        assert_eq!((d[3].released, d[3].eol), (None, None), "a short row: still in development");

        let u = parse_distro_csv(UBUNTU_CSV);
        assert_eq!(u[0].version, "24.04");
        assert!(u[0].lts_release && !u[1].lts_release);
        assert_eq!((u[0].eol, u[0].eol_paid), (Some(day("2029-05-31")), Some(day("2034-04-25"))));
        assert_eq!(u[1].eol, Some(day("2026-07-09")), "an interim release has no eol-server column");
        assert!(parse_distro_csv("").is_empty());
    }

    #[test]
    fn test_merge_releases_takes_the_later_date() {
        // sq's table is newer than a distro-info-data package that was never updated
        let old_csv = parse_distro_csv(
            "version,codename,series,created,release,eol,eol-lts,eol-elts\n12,Bookworm,bookworm,2021-08-14,2023-06-10,2026-06-10,2028-06-30\n13,Trixie,trixie,2023-06-10\n",
        );
        let merged = merge_releases(builtin_releases("debian"), old_csv);
        let bookworm = merged.iter().find(|r| r.codename == "bookworm").unwrap();
        assert_eq!(bookworm.eol, Some(day("2026-07-11")));
        assert_eq!(
            merged.iter().find(|r| r.codename == "trixie").unwrap().released,
            Some(day("2025-08-09")),
            "the csv's missing date does not erase sq's"
        );
        // the host's data is newer than sq: a release sq calls unreleased, and one it never heard of
        let new_csv = parse_distro_csv(
            "version,codename,series,created,release,eol,eol-lts,eol-elts\n14,Forky,forky,2025-08-09,2027-07-10,2030-07-10,2032-06-30\n16,Next,next,2029-08-01\n",
        );
        let merged = merge_releases(builtin_releases("debian"), new_csv);
        assert_eq!(merged.iter().find(|r| r.codename == "forky").unwrap().released, Some(day("2027-07-10")));
        let order: Vec<&str> = merged.iter().map(|r| r.codename.as_str()).collect();
        assert_eq!(order, vec!["stretch", "buster", "bullseye", "bookworm", "trixie", "forky", "duke", "next"]);
        // Ubuntu: interim releases come from the csv, between the built-in LTS ones
        let merged = merge_releases(builtin_releases("ubuntu"), parse_distro_csv(UBUNTU_CSV));
        let order: Vec<&str> = merged.iter().map(|r| r.version.as_str()).collect();
        assert_eq!(order, vec!["20.04", "22.04", "24.04", "25.10", "26.04"]);
    }

    #[test]
    fn test_support_stages() {
        let rel = builtin_releases("debian");
        let today = day("2026-12-13");
        let sup = |v: &str, c: &str, today: i64, paid: bool| current_support(&os("debian", v, c), &rel, today, paid);
        assert_eq!(sup("13", "trixie", today, false), Some(Support::Full(day("2028-08-09"))));
        assert_eq!(sup("12", "bookworm", today, false), Some(Support::Lts(day("2028-06-30"))));
        assert_eq!(sup("12", "bookworm", day("2026-07-11"), false), Some(Support::Full(day("2026-07-11"))), "the last day still counts");
        assert_eq!(sup("11", "bullseye", today, false), Some(Support::Ended(day("2026-08-31"))));
        assert_eq!(sup("11", "bullseye", today, true), Some(Support::Paid(day("2031-06-30"))), "with a Freexian ELTS source");
        assert_eq!(sup("10", "buster", today, true), Some(Support::Paid(day("2029-06-30"))));
        assert_eq!(sup("10", "buster", today, false), Some(Support::Ended(day("2024-06-30"))), "nobody pays for it here");
        assert_eq!(sup("9", "stretch", day("2027-07-01"), true), Some(Support::Ended(day("2022-06-30"))), "the paid support ended too");
        assert_eq!(sup("", "forky", today, false), Some(Support::Unreleased));
        assert_eq!(sup("14", "forky", today, false), Some(Support::Unknown), "released, sq's table is older");
        assert_eq!(sup("8", "jessie", today, false), None);
        // found by version when the codename is missing
        assert_eq!(sup("12", "", today, false), Some(Support::Lts(day("2028-06-30"))));

        let trixie = find_release(&os("debian", "13", "trixie"), &rel).unwrap();
        assert!(newer_releases(trixie, &rel, today).is_empty(), "forky is not out");
        let bullseye = find_release(&os("debian", "11", "bullseye"), &rel).unwrap();
        let path: Vec<&str> = newer_releases(bullseye, &rel, today).iter().map(|r| r.version.as_str()).collect();
        assert_eq!(path, vec!["12", "13"]);
        // Ubuntu: an LTS goes to the next LTS, an interim release to whatever is next
        let ubuntu = merge_releases(builtin_releases("ubuntu"), parse_distro_csv(UBUNTU_CSV));
        let noble = ubuntu.iter().find(|r| r.codename == "noble").unwrap();
        assert_eq!(newer_releases(noble, &ubuntu, today).iter().map(|r| r.version.as_str()).collect::<Vec<_>>(), vec!["26.04"]);
        let questing = ubuntu.iter().find(|r| r.codename == "questing").unwrap();
        assert_eq!(newer_releases(questing, &ubuntu, today).iter().map(|r| r.version.as_str()).collect::<Vec<_>>(), vec!["26.04"]);

        assert!(has_paid_source(&[AptSource { site: "esm.ubuntu.com".into(), ..Default::default() }]));
        assert!(has_paid_source(&[AptSource { site: "deb.freexian.com".into(), ..Default::default() }]));
        assert!(!has_paid_source(&[AptSource { site: "deb.debian.org".into(), ..Default::default() }]));
        assert_eq!(distro_id(&os("debian", "12", "bookworm")), "Debian");
        assert_eq!(distro_id(&os("ubuntu", "24.04", "noble")), "Ubuntu");
    }

    #[test]
    fn test_release_finding() {
        let rel = builtin_releases("debian");
        let today = day("2026-12-13");
        let find = |v: &str, c: &str, today: i64| release_finding(&os("debian", v, c), &rel, today, false);

        let f = find("13", "trixie", today);
        assert_eq!(f.level, Level::Ok);
        assert_eq!(f.message, "Debian 13 (trixie) is supported: security updates until 2028-08-09, then LTS until 2030-06-30");

        // in LTS with a newer release: a note, not an alarm
        let f = find("12", "bookworm", today);
        assert_eq!(f.level, Level::Info);
        assert_eq!(
            f.message,
            "Debian 12 (bookworm) is in LTS: security updates until 2028-06-30, from Debian's LTS team. Debian 13 is out: sq linux updates release explains the upgrade"
        );
        // full support, newer release out
        let f = find("12", "bookworm", day("2025-09-01"));
        assert_eq!(f.level, Level::Ok);
        assert!(f.message.ends_with("then LTS until 2028-06-30 · Debian 13 is out (sq linux updates release)"), "{}", f.message);
        // the regular support is about to hand over to LTS
        let f = find("12", "bookworm", day("2026-06-01"));
        assert_eq!(f.level, Level::Info);
        assert_eq!(f.message, "Debian 12 (bookworm): regular security support ends on 2026-07-11 (in 40 days), then LTS until 2028-06-30");
        // LTS about to end
        let f = find("12", "bookworm", day("2028-05-01"));
        assert_eq!(f.level, Level::Warn);
        assert_eq!(f.message, "Debian 12 (bookworm): LTS security updates end on 2028-06-30 (in 60 days): plan the upgrade to Debian 13");
        assert!(f.details[0].contains("sq linux updates release"));

        // end of life: the path, one release at a time, and the paid way out
        let f = find("11", "bullseye", today);
        assert_eq!(f.level, Level::Fail);
        assert_eq!(f.message, "Debian 11 (bullseye) reached its end of life on 2026-08-31: it gets no security updates anymore");
        let details = plain(&f.details.join("\n"));
        assert!(details.contains("upgrade: Debian 11 → 12 → 13 (one release at a time: skipping one is not supported)"), "{}", details);
        assert!(details.contains("or buy time: Freexian ELTS sells security updates for it until 2031-06-30"), "{}", details);
        let f = release_finding(&os("debian", "11", "bullseye"), &rel, today, true);
        assert_eq!(f.level, Level::Info);
        assert!(f.message.contains("covered by Freexian ELTS until 2031-06-30"), "{}", f.message);

        assert_eq!(find("8", "jessie", today).level, Level::Fail);
        assert!(find("8", "jessie", today).message.contains("Debian 8 is long past its end of life"));
        let f = find("", "forky", today);
        assert!(f.level == Level::Warn && f.message.contains("development release"), "{}", f.message);
        assert_eq!(find("14", "forky", today).level, Level::Info);
        // not Debian or Ubuntu: no dates, no alarm
        let f = release_finding(&os("raspbian", "12", "bookworm"), &rel, today, false);
        assert!(f.level == Level::Info && f.message.contains("Debian and Ubuntu only"), "{}", f.message);

        // Ubuntu: after the standard support, only Ubuntu Pro
        let ubuntu = builtin_releases("ubuntu");
        let f = release_finding(&os("ubuntu", "20.04", "focal"), &ubuntu, today, false);
        assert_eq!(f.level, Level::Fail);
        assert!(f.message.starts_with("Ubuntu 20.04 (focal) reached its end of life on 2025-05-29"), "{}", f.message);
        let details = plain(&f.details.join("\n"));
        assert!(details.contains("upgrade: Ubuntu 20.04 → 22.04 → 24.04 → 26.04"), "{}", details);
        assert!(details.contains("Ubuntu Pro (ESM) sells security updates for it until 2030-04-23"), "{}", details);
        let f = release_finding(&os("ubuntu", "20.04", "focal"), &ubuntu, today, true);
        assert!(f.level == Level::Info && f.message.contains("covered by Ubuntu Pro (ESM) until 2030-04-23"), "{}", f.message);
        let f = release_finding(&os("ubuntu", "24.04", "noble"), &ubuntu, today, false);
        assert!(f.level == Level::Ok && f.message.contains("security updates until 2029-05-31 · Ubuntu 26.04 is out"), "{}", f.message);
    }

    #[test]
    fn test_release_row() {
        let rel = builtin_releases("debian");
        let today = day("2026-12-13");
        let row = |v: &str, c: &str, point: &str| plain(&release_row(&os("debian", v, c), point, &rel, today, false));
        assert_eq!(row("12", "bookworm", "12.15"), "Debian 12.15 (bookworm) · LTS until 2028-06-30 · Debian 13 is out");
        assert_eq!(row("13", "trixie", "13.8"), "Debian 13.8 (trixie) · security updates until 2028-08-09");
        assert_eq!(row("11", "bullseye", "11.11"), "Debian 11.11 (bullseye) · end of life since 2026-08-31 · Debian 13 is out");
        assert_eq!(row("", "forky", "forky/sid"), "Debian 14 (forky) · development release");
        // Ubuntu's /etc/debian_version names Debian's release, not its own point release
        let ubuntu = builtin_releases("ubuntu");
        let r = plain(&release_row(&os("ubuntu", "24.04", "noble"), "trixie/sid", &ubuntu, today, false));
        assert_eq!(r, "Ubuntu 24.04 (noble) · security updates until 2029-05-31 · Ubuntu 26.04 is out");
        assert!(plain(&release_row(&os("arch", "", ""), "", &[], today, false)).ends_with("support dates unknown"));
    }

    #[test]
    fn test_host_fact_parsers() {
        let pkgs = parse_dpkg_list("ii |adduser|3.134\nrc |oldpkg|1.0\nii |libc6|2.36-9+deb12u14\nhi |docker-ce|5:27.5.1-1\nun |gone|\n");
        assert_eq!(pkgs.keys().map(String::as_str).collect::<Vec<_>>(), vec!["adduser", "docker-ce", "libc6"], "on hold is installed too");
        assert_eq!(pkgs["libc6"], "2.36-9+deb12u14");

        let df = "Filesystem     1024-blocks    Used Available Capacity Mounted on\n/dev/vda1         41152736 9876540  29463164      26% /\n/dev/vda1         41152736 9876540  29463164      26% /\n/dev/vda1         41152736 9876540  29463164      26% /\n/dev/vda15          486456   91000    370000      20% /boot\n";
        let rows = parse_df_pk(df);
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[3], ("/boot".to_string(), 486456 * 1024, 370000 * 1024));
        assert!(parse_df_pk("").is_empty());

        assert_eq!(
            parse_apt_list(
                "Listing...\ndocker-ce/bookworm,now 5:27.5.1-1~debian.12~bookworm amd64 [installed]\nsq/now 2.1.30 amd64 [installed,local]\n\nWARNING: apt does not have a stable CLI interface.\n"
            ),
            vec!["docker-ce", "sq"]
        );

        let list = "# deb cdrom:[Debian 12]/ bookworm main\ndeb http://deb.debian.org/debian bookworm main\ndeb http://deb.debian.org/debian-security bookworm-security main\ndeb http://deb.debian.org/debian bookworm-updates main\ndeb https://example.com/bookwormish stable main\n";
        assert_eq!(count_codename_lines(list, "bookworm"), 3);
        assert_eq!(
            count_codename_lines(
                "Types: deb\nURIs: http://deb.debian.org/debian\nSuites: bookworm bookworm-updates\nComponents: main\n",
                "bookworm"
            ),
            1
        );
        assert_eq!(count_codename_lines(list, "trixie"), 0);
        assert!(legacy_timezone("US/Eastern") && !legacy_timezone("Europe/Berlin") && !legacy_timezone("Etc/UTC"));
    }

    fn host(pkgs: &[&str]) -> HostFacts {
        HostFacts {
            pkgs: pkgs.iter().map(|p| (p.to_string(), "1.0".to_string())).collect(),
            arch: "amd64".into(),
            virt: "kvm".into(),
            mem_total: 8 * GIB,
            free: vec![("/".to_string(), 20 * GIB)],
            tmp_in_fstab: true,
            merged_usr: true,
            source_files: vec![("/etc/apt/sources.list".to_string(), 3)],
            ..Default::default()
        }
    }

    #[test]
    fn test_version_rows_only_what_is_installed() {
        let t = transition("12", "13").unwrap();
        let rows = version_rows(
            t,
            &host(&["linux-image-6.1.0-37-amd64", "systemd", "openssh-server", "libssl3", "python3", "postgresql-15", "nginx-core"]),
        );
        let what: Vec<&str> = rows.iter().map(|r| r.0).collect();
        assert_eq!(what, vec!["kernel", "glibc", "systemd", "OpenSSH", "OpenSSL", "Python", "PostgreSQL", "nginx"]);
        assert_eq!(version_rows(t, &host(&["docker.io"])).last(), Some(&("Docker", "20.10", "26.1")));
        assert_eq!(rows[0], ("kernel", "6.1", "6.12"));
        assert_eq!(rows[6], ("PostgreSQL", "15", "17"));
        // a container has no kernel of its own
        let mut h = host(&["systemd"]);
        h.container = true;
        assert_eq!(version_rows(t, &h).iter().map(|r| r.0).collect::<Vec<_>>(), vec!["glibc", "systemd"]);
        assert!(transition("13", "14").is_none() && transition("11", "13").is_none());
        assert_eq!(version_rows(transition("11", "12").unwrap(), &host(&["mariadb-server-10.5"]))[2], ("MariaDB", "10.5", "10.11"));
    }

    #[test]
    fn test_notes_12_13_follow_the_host() {
        // a plain server: only what applies to everyone
        let notes = notes_12_13(&host(&["openssh-server", "systemd"]));
        assert_eq!(notes.len(), 1, "{:?}", notes);
        assert!(notes[0].text.starts_with("the commands last, lastb and lastlog are gone"));

        let mut h = host(&[
            "mariadb-server",
            "postgresql-15",
            "php8.2-fpm",
            "python3-venv",
            "docker-ce",
            "zfs-dkms",
            "dovecot-core",
            "rabbitmq-server",
        ]);
        h.sysctl_conf = vec!["net.ipv4.ip_forward".into(), "vm.swappiness".into()];
        h.crypttab = true;
        h.tmp_in_fstab = false;
        h.mem_total = 2 * GIB;
        h.dsa_keys = vec!["/home/old/.ssh/authorized_keys".into()];
        h.pam_env = vec!["/home/old/.pam_environment".into()];
        h.timezone = "US/Eastern".into();
        h.docker = Some(docker::RestartFacts { running: 3, stay_stopped: vec!["web2".into()], ..Default::default() });
        let notes = notes_12_13(&h);
        let text = notes.iter().map(|n| format!("{:?} {}", n.level, n.text)).collect::<Vec<_>>().join("\n");
        for expected in [
            "Warn /etc/sysctl.conf is no longer read at boot in Debian 13: its 2 setting(s) (net.ipv4.ip_forward, vm.swappiness)",
            "sudo mv -i /etc/sysctl.conf /etc/sysctl.d/99-local.conf",
            "Warn encrypted disks (/etc/crypttab): install the systemd-cryptsetup package",
            "Warn DSA keys no longer work with OpenSSH 10 (found in /home/old/.ssh/authorized_keys)",
            "Warn MariaDB 10.11 → 11.8 only upgrades reliably after a clean shutdown",
            "Warn RabbitMQ cannot be upgraded directly",
            "Warn Dovecot's new version cannot read the old configuration",
            "Warn /tmp moves into memory (tmpfs) from the first reboot",
            "at most half of the memory (1.0G here)",
            "Warn kernel modules built on this server (DKMS: zfs-dkms) must build again for kernel 6.12",
            "Warn PostgreSQL: the upgrade does not move your data. It stays on the version installed now (postgresql-15)",
            "Info PHP: the packages of the old version (php8.2-fpm) stay installed",
            "Info Python 3.11 → 3.13: virtual environments",
            "Warn Docker: the 3 running container(s) stop while Docker is upgraded and again at the reboot; 1 of them will STAY stopped, \
             for lack of a restart policy: web2",
            "Info sshd no longer reads ~/.pam_environment (found: /home/old/.pam_environment)",
            "Info the timezone US/Eastern is an old name",
        ] {
            assert!(text.contains(expected), "missing: {}\n{}", expected, text);
        }
        // warnings come first
        let first_info = notes.iter().position(|n| n.level == Level::Info).unwrap();
        assert!(notes[..first_info].iter().all(|n| n.level == Level::Warn) && notes[first_info..].iter().all(|n| n.level == Level::Info));
        // with plenty of memory the /tmp change is a note
        h.mem_total = 16 * GIB;
        assert!(notes_12_13(&h).iter().any(|n| n.level == Level::Info && n.text.starts_with("/tmp moves into memory")));

        // arm64 with UEFI: the bootloader step, also in the steps before the reboot
        let mut arm = host(&[]);
        arm.arch = "arm64".into();
        arm.efi = true;
        arm.ifaces = vec!["enp0s1".into()];
        assert!(notes_12_13(&arm).iter().any(|n| n.level == Level::Warn && n.text.starts_with("arm64 with UEFI")));
        let before = before_reboot_12_13(&arm);
        assert_eq!(before[0].1, "sudo touch /etc/grub.d/enable_cloud && sudo apt install grub-cloud-arm64");
        assert_eq!(before[1].1, "udevadm test-builtin net_setup_link /sys/class/net/enp0s1");
        arm.container = true;
        assert!(before_reboot_12_13(&arm).is_empty(), "a container has no bootloader and no interface names of its own");
    }

    #[test]
    fn test_docker_notes_say_when_containers_stop() {
        let note = |pkg: &str, facts: Option<docker::RestartFacts>| {
            let mut h = host(&[pkg]);
            h.docker = facts;
            notes_12_13(&h).into_iter().find(|n| n.text.starts_with("Docker:")).unwrap()
        };
        let facts = |stay: &[&str]| {
            Some(docker::RestartFacts { running: 2, stay_stopped: stay.iter().map(|s| s.to_string()).collect(), ..Default::default() })
        };
        // Debian's docker.io does not restart the daemon when it is upgraded, Docker's own package does
        let n = note("docker.io", facts(&[]));
        assert_eq!(n.level, Level::Info);
        assert_eq!(n.text, "Docker: the 2 running container(s) stop at the reboot; all have a restart policy and come back by themselves");
        let n = note("docker-ce", facts(&["job"]));
        assert_eq!(n.level, Level::Warn);
        assert!(
            n.text.starts_with("Docker: the 2 running container(s) stop while Docker is upgraded and again at the reboot; 1 of them"),
            "{}",
            n.text
        );
        assert!(n.text.ends_with("(one that was started with --rm is deleted when it stops)"), "{}", n.text);
        let n = note("docker.io", None);
        assert_eq!(n.level, Level::Info);
        assert!(n.text.starts_with("Docker: containers stop at the reboot; only those with the restart policy"), "{}", n.text);
        let n = note("docker.io", Some(docker::RestartFacts { running: 2, revived: vec!["db-old".into()], ..Default::default() }));
        assert_eq!(n.level, Level::Warn);
        assert!(n.text.contains("come back by themselves. Docker also starts 1 that is stopped now, by its restart policy: db-old"));
    }

    #[test]
    fn test_a_database_on_hold_is_briefed_too() {
        // A11: `hi` instead of `ii` hid the package, and its warnings with it
        let mut h = host(&[]);
        h.pkgs = parse_dpkg_list(
            "hi |postgresql-15|15.13-0+deb12u1\nhi |mariadb-server|1:10.11.11-0+deb12u1\nrc |rabbitmq-server|3.10.8-1.1+deb12u1\n",
        );
        let notes = notes_12_13(&h);
        let warned = |t: &str| notes.iter().any(|n| n.level == Level::Warn && n.text.starts_with(t));
        assert!(warned("PostgreSQL: the upgrade does not move your data") && warned("MariaDB 10.11 → 11.8"), "{:?}", notes);
        assert!(!notes.iter().any(|n| n.text.contains("RabbitMQ")), "removed: only its configuration is left");
        let rows = version_rows(transition("12", "13").unwrap(), &h);
        assert!(rows.contains(&("PostgreSQL", "15", "17")) && rows.contains(&("MariaDB", "10.11", "11.8")), "{:?}", rows);
    }

    #[test]
    fn test_notes_11_12() {
        let mut h = host(&["openssh-server", "ntp", "rsyslog", "slapd", "python3-pip", "intel-microcode", "firmware-linux-free"]);
        h.resolved_active = true;
        h.merged_usr = false;
        let notes = notes_11_12(&h);
        let text = notes.iter().map(|n| format!("{:?} {}", n.level, n.text)).collect::<Vec<_>>().join("\n");
        for expected in [
            "Warn systemd-resolved becomes a package of its own",
            "Warn firmware moved to a new archive component, non-free-firmware",
            "never updated again: intel-microcode",
            "Warn OpenLDAP 2.5 has no bdb and hdb database backends",
            "Info pip refuses to install outside a virtual environment",
            "Info OpenSSH 9.2 refuses RSA signatures made with SHA-1",
            "Info ntp is replaced by ntpsec",
            "Info rsyslog writes fewer log files",
            "Info Debian 12 requires the merged /usr layout",
        ] {
            assert!(text.contains(expected), "missing: {}\n{}", expected, text);
        }
        assert!(!text.contains("firmware-linux-free"), "free firmware stays in main");
        assert_eq!(
            before_reboot_11_12(&h),
            vec![("keep name resolution working".to_string(), "sudo apt install systemd-resolved".to_string())]
        );
    }

    fn state(version: &str, codename: &str, point: &str) -> UpdatesState {
        UpdatesState {
            os: os("debian", version, codename),
            point: point.into(),
            releases: builtin_releases("debian"),
            lists_age_days: Some(0),
            sources: vec![
                debian_source("deb.debian.org", "Debian", "oldstable", codename),
                debian_source("deb.debian.org", "Debian-Security", "oldstable-security", &format!("{}-security", codename)),
            ],
            today: day("2026-12-13"),
            ..Default::default()
        }
    }

    fn debian_source(site: &str, label: &str, archive: &str, codename: &str) -> AptSource {
        AptSource {
            site: site.into(),
            origin: "Debian".into(),
            label: label.into(),
            archive: archive.into(),
            codename: codename.into(),
            ..Default::default()
        }
    }

    /// A line of a source file: what it names.
    fn target(uri: &str, suite: &str) -> Target {
        Target { uri: uri.into(), suite: suite.into(), file: String::new(), entry: "/etc/apt/sources.list".into() }
    }

    #[test]
    fn test_readiness() {
        let s = state("12", "bookworm", "12.15");
        let rel = &s.releases;
        let (cur, next) = (rel.iter().find(|r| r.version == "12").unwrap(), rel.iter().find(|r| r.version == "13").unwrap());
        // a clean, updated server with space: nothing to do
        let f = readiness(&s, &host(&[]), Distro::Debian, cur, next, 1);
        assert!(sys::worst_level(&f) == Level::Ok, "{:?}", f);
        assert_eq!(f[0].message, "Debian 12 is fully updated, at 12.15");
        assert_eq!(f[1].message, "20.0G free on /");

        let mut s2 = s.clone();
        s2.pending.upgrades = vec![updates::Upgrade { name: "libc6".into(), ..Default::default() }];
        s2.reboot_required_by = vec!["libc6".into()];
        s2.withheld.held = vec!["docker-ce".into()];
        s2.sources.push(AptSource { site: "download.docker.com".into(), origin: "Docker".into(), ..Default::default() });
        s2.sources.push(AptSource {
            origin: "Debian Backports".into(),
            archive: "oldstable-backports".into(),
            codename: "bookworm-backports".into(),
            ..Default::default()
        });
        let mut h = host(&["openssh-server"]);
        h.pkgs.insert("openssh-server".into(), "1:9.2p1-2+deb12u3".into());
        h.ssh_needs_update = true;
        h.ssh_session = true;
        h.free = vec![("/".to_string(), GIB)];
        h.boot = Some((480 * MIB, 120 * MIB));
        // docker-ce is on hold and libc6 has an update pending: apt cannot tell where their installed version came from
        h.foreign_pkgs = vec!["docker-ce".into(), "libc6".into(), "sq".into()];
        h.pkgs.extend(["a", "b", "c", "d"].iter().map(|p| (p.to_string(), "1".to_string())));
        h.container = true;
        h.virt = "lxc".into();
        let f = readiness(&s2, &h, Distro::Debian, cur, next, 1);
        let text = plain(&sys::render_findings(&f).join("\n"));
        for expected in [
            "⚠ 1 update(s) of Debian 12 are not installed yet",
            "⚠ openssh-server 1:9.2p1-2+deb12u3 has a bug that can lock you out",
            "⚠ a reboot is pending",
            "⚠ 1 package(s) on hold: a release upgrade cannot replace them: docker-ce",
            "⚠ third-party sources: Docker (download.docker.com)",
            "each one must offer packages for trixie",
            "⚠ bookworm-backports is enabled",
            "· 1 installed package(s) do not come from Debian: sq",
            "⚠ only 1.0G free on /",
            "⚠ /boot is 480.0M with 120.0M free: Debian 13 needs it at least 768 MB big with about 300 MB free",
            "· you are connected over SSH",
            "· this is a container (lxc)",
            "fix: sq linux updates upgrade\n       sudo apt-mark unhold docker-ce\n       sudo reboot",
        ] {
            assert!(text.contains(expected), "missing: {}\n{}", expected, text);
        }
        // an architecture the next release dropped, and a server several releases behind
        let mut old = host(&[]);
        old.arch = "i386".into();
        let f = readiness(&s, &old, Distro::Debian, cur, next, 2);
        assert_eq!(f[0].level, Level::Fail);
        assert!(f[0].message.contains("Debian 13 no longer supports this architecture (i386)"), "{}", f[0].message);
        assert!(f[1].message.starts_with("this server is 2 releases behind"));
        // a broken package system
        let mut broken = s.clone();
        broken.dpkg_interrupted = true;
        broken.pending.error = Some("Unmet dependencies.".into());
        let f = readiness(&broken, &host(&[]), Distro::Debian, cur, next, 1);
        assert!(f.iter().filter(|x| x.level == Level::Fail).count() == 2, "{:?}", f);
        // no reboot into a kernel that is only half there
        broken.reboot_required_by = vec!["linux-image-6.1.0-49-amd64".into()];
        let f = readiness(&broken, &host(&[]), Distro::Debian, cur, next, 1);
        let reboot = f.iter().find(|x| x.key == "reboot-needed").unwrap();
        assert!(reboot.fix.is_none() && reboot.details[0].contains("may not start"), "{:?}", reboot);
        // the upgrade would leave it on the old release's kernel
        let mut alone = s.clone();
        alone.withheld.kernel =
            Some(updates::LoneKernel { package: "linux-image-6.1.0-49-amd64".into(), follower: Some("linux-image-amd64".into()) });
        let f = readiness(&alone, &host(&[]), Distro::Debian, cur, next, 1);
        assert_eq!(
            (f[0].key.as_str(), f[0].fix.as_deref()),
            ("kernel-without-updates", Some("sudo apt install linux-image-amd64")),
            "{:?}",
            f
        );
        // "nothing pending" is no news while the security archive is out of reach
        let mut blind = s.clone();
        blind.sources.pop();
        let f = readiness(&blind, &host(&[]), Distro::Debian, cur, next, 1);
        assert!(f[0].level == Level::Warn && f[0].key == "updates-unknown", "{:?}", f);
        assert!(f[0].message.contains("no security archive is among the apt sources"), "{:?}", f);
        assert!(!f.iter().any(|x| x.message.contains("is fully updated")), "{:?}", f);
    }

    #[test]
    fn test_what_came_in_with_another_package_is_kept() {
        // D1: Debian 12's docker-compose brings docker.io in, Debian 13's does not: `updates clean` after the upgrade took
        // Docker away, and purged its images and volumes
        let keep = "sudo apt-mark manual docker.io postgresql-15";
        let mut h = host(&["docker.io", "postgresql-15", "systemd"]);
        h.auto_data = vec!["docker.io".into(), "postgresql-15".into()];
        let s = state("12", "bookworm", "12.15");
        let out = plain(&render_release(&s, &h));
        assert!(
            out.contains("⚠ apt removes docker.io, postgresql-15 as unused once the upgrade drops the packages that brought them in"),
            "{}",
            out
        );
        let steps = &out[out.find("how to upgrade").unwrap()..];
        assert!(steps.find(keep).unwrap() < steps.find("sudo apt full-upgrade").unwrap(), "{}", steps);
        assert!(!plain(&render_release(&s, &host(&["docker.io"]))).contains("apt-mark manual"), "installed by the admin");

        let mut u = state("24.04", "noble", "trixie/sid");
        u.os = os("ubuntu", "24.04", "noble");
        u.releases = builtin_releases("ubuntu");
        let out = plain(&render_release(&u, &h));
        let steps = &out[out.find("how to upgrade").unwrap()..];
        assert!(steps.find(keep).unwrap() < steps.find("sudo do-release-upgrade").unwrap(), "{}", steps);
    }

    #[test]
    fn test_steps_for_debian_11_go_to_the_archive() {
        // security.debian.org and deb.debian.org no longer have the files of bullseye-security, archive.debian.org does
        let mut s = state("11", "bullseye", "11.11");
        s.targets = vec![
            target("http://deb.debian.org/debian", "bullseye"),
            target("http://deb.debian.org/debian-security", "bullseye-security"),
            target("http://deb.debian.org/debian", "bullseye-updates"),
        ];
        let mut h = host(&["systemd"]);
        let out = plain(&render_release(&s, &h));
        let steps = &out[out.find("how to upgrade").unwrap()..];
        let archive = "sudo sed -i -E 's#//(security|deb)\\.debian\\.org/debian-security#//archive.debian.org/debian-security#' \
                       /etc/apt/sources.list && sudo apt-get update";
        assert!(steps.contains("install every update of Debian 11 and reboot. Its last security updates are on"), "{}", steps);
        assert!(steps.find(archive).unwrap() < steps.find("sq linux updates upgrade").unwrap(), "{}", steps);
        // archive.debian.org has no bookworm: the sources have to come back
        let switch = "sudo sed -i -e 's/bullseye/bookworm/g' -e 's#//archive\\.debian\\.org/#//deb.debian.org/#g' /etc/apt/sources.list";
        assert!(steps.find(switch).unwrap() < steps.find("sudo apt full-upgrade").unwrap(), "{}", steps);
        // it points there already
        for x in s.sources.iter_mut().filter(|x| x.security()) {
            x.site = "archive.debian.org".into();
        }
        s.targets[1].uri = "http://archive.debian.org/debian-security".into();
        h.archive_source = true;
        let out = plain(&render_release(&s, &h));
        assert!(!out.contains("//archive.debian.org/debian-security#'") && out.contains(switch), "{}", out);
    }

    #[test]
    fn test_steps_when_the_sources_name_the_next_release() {
        // A4: `updates upgrade` refuses to run then, so the briefing must not send people there
        let mut s = state("12", "bookworm", "12.15");
        s.sources = vec![
            debian_source("deb.debian.org", "Debian", "stable", "trixie"),
            debian_source("deb.debian.org", "Debian-Security", "stable-security", "trixie-security"),
        ];
        s.targets =
            vec![target("http://deb.debian.org/debian", "trixie"), target("http://deb.debian.org/debian-security", "trixie-security")];
        s.other = Some(OtherRelease { version: "13".into(), codename: "trixie".into(), newer: true, mixed: false });
        s.pending.upgrades = vec![updates::Upgrade { name: "libc6".into(), ..Default::default() }];
        let mut h = host(&["systemd"]);
        h.source_files.clear();
        let out = plain(&render_release(&s, &h));
        assert!(out.contains("⚠ the apt sources name trixie already"), "{}", out);
        assert!(
            out.contains(
                "sudo sed -i 's/\\btrixie\\b/bookworm/g' /etc/apt/sources.list && sudo apt-get update && sq linux updates upgrade"
            ),
            "the way back: {}",
            out
        );
        assert!(!out.contains("update(s) of Debian 12 are not installed yet"), "they are not updates of Debian 12: {}", out);
        let steps = &out[out.find("how to upgrade").unwrap()..];
        assert!(steps.contains("the sources name trixie already") && !steps.contains("sq linux updates upgrade"), "{}", steps);
        assert!(!steps.contains("sed -i"), "nothing is left to switch: {}", steps);
        // trixie was only added to the own release: the sources are not switched, and the way out is another one
        let mut both = s.clone();
        both.other.as_mut().unwrap().mixed = true;
        let mut mixed_host = host(&["systemd", "libc6", "bash", "curl"]);
        mixed_host.foreign_pkgs = vec!["libc6".into()];
        let out = plain(&render_release(&both, &mixed_host));
        assert!(out.contains("✗ Debian 13 (trixie) is among the apt sources of this Debian 12 (bookworm)"), "{}", out);
        assert!(!out.contains("on purpose, completely"), "this is the briefing it points to: {}", out);
        assert!(!out.contains("do not come from Debian"), "the updates of bookworm are not known, so neither is this: {}", out);
        assert!(!out.contains("name trixie already") && out.contains("sudo sed -i 's/bookworm/trixie/g' /etc/apt/sources.list"), "{}", out);

        // from Debian 11 straight to 13: not supported, the sources have to name 12
        let mut s11 = s.clone();
        s11.os = os("debian", "11", "bullseye");
        s11.point = "11.11".into();
        let out = plain(&render_release(&s11, &h));
        assert!(out.contains("the sources name trixie, but the next release is bookworm"), "{}", out);
        assert!(out.contains("       sudo sed -i 's/\\btrixie\\b/bookworm/g' /etc/apt/sources.list\n"), "{}", out);

        // Debian 13 with the sources of the release after it, which is not out: there is no upgrade, only the way back
        let mut s13 = state("13", "trixie", "13.8");
        s13.targets = vec![target("http://deb.debian.org/debian", "forky")];
        s13.sources = vec![debian_source("deb.debian.org", "Debian", "testing", "forky")];
        s13.other = Some(OtherRelease { version: "14".into(), codename: "forky".into(), newer: true, mixed: false });
        let out = plain(&render_release(&s13, &h));
        assert!(out.contains("✗ the apt sources name Debian 14 (forky), but this server runs Debian 13 (trixie)"), "{}", out);
        assert!(out.contains("fix: sudo sed -i 's/\\bforky\\b/trixie/g' /etc/apt/sources.list && sudo apt-get update"), "{}", out);
    }

    #[test]
    fn test_switch_command() {
        let files = ["/etc/apt/sources.list", "/etc/apt/sources.list.d/docker.list"];
        assert_eq!(
            switch_command(&files, "bookworm", "trixie", false),
            "sudo sed -i 's/bookworm/trixie/g' /etc/apt/sources.list /etc/apt/sources.list.d/docker.list"
        );
        // Debian 10 called its security suite buster/updates
        assert_eq!(
            switch_command(&files[..1], "buster", "bullseye", true),
            "sudo sed -i -e 's#buster/updates#bullseye-security#g' -e 's/buster/bullseye/g' \
             -e 's#//archive\\.debian\\.org/#//deb.debian.org/#g' /etc/apt/sources.list"
        );
    }

    #[test]
    fn test_advice() {
        let rel = builtin_releases("debian");
        let get = |v: &str| rel.iter().find(|r| r.version == v).unwrap();
        let today = day("2026-12-13");
        let osr = os("debian", "12", "bookworm");
        // Debian 12 in LTS until mid-2028, Debian 13 out for 16 months
        let (level, text) = advice(Distro::Debian, get("12"), support(get("12"), &osr, today, false), Some(get("13")), today);
        assert_eq!(level, Level::Ok);
        assert!(
            text.starts_with(
                "no hurry: updating keeps this server secure until 2028-06-30 (565 days). Debian 13 has been out for 16 months"
            ),
            "{}",
            text
        );
        // right after a release: wait for the first point release
        let soon = day("2025-08-20");
        let (level, text) = advice(Distro::Debian, get("12"), support(get("12"), &osr, soon, false), Some(get("13")), soon);
        assert!(
            level == Level::Ok
                && text.starts_with("wait: updating keeps this server secure until 2028-06-30, and Debian 13 is only 11 days old"),
            "{}",
            text
        );
        // within a year, within half a year, past the end
        let later = day("2027-09-01");
        let (level, text) = advice(Distro::Debian, get("12"), support(get("12"), &osr, later, false), Some(get("13")), later);
        assert!(
            level == Level::Info && text.starts_with("plan it: updating keeps this server secure until 2028-06-30 (303 days)"),
            "{}",
            text
        );
        let late = day("2028-03-01");
        let (level, text) = advice(Distro::Debian, get("12"), support(get("12"), &osr, late, false), Some(get("13")), late);
        assert!(
            level == Level::Warn && text.starts_with("upgrade soon: security updates for this release end on 2028-06-30 (in 121 days)"),
            "{}",
            text
        );
        let os11 = os("debian", "11", "bullseye");
        let (level, text) = advice(Distro::Debian, get("11"), support(get("11"), &os11, today, false), Some(get("12")), today);
        assert!(
            level == Level::Fail && text.starts_with("upgrade now: this release has had no security updates since 2026-08-31"),
            "{}",
            text
        );
        // the newest release
        let os13 = os("debian", "13", "trixie");
        let (level, text) = advice(Distro::Debian, get("13"), support(get("13"), &os13, today, false), None, today);
        assert!(level == Level::Ok && text.starts_with("nothing to decide: this is the newest release"), "{}", text);
    }

    #[test]
    fn test_render_release_debian_12() {
        let s = state("12", "bookworm", "12.15");
        let mut h = host(&["linux-image-6.1.0-37-amd64", "systemd", "openssh-server", "libssl3", "python3", "postgresql-15"]);
        h.ssh_session = true;
        h.ifaces = vec!["ens3".into()];
        let out = plain(&render_release(&s, &h));
        for expected in [
            "this server       Debian 12.15 (bookworm), released 2023-06-10",
            "security updates  until 2028-06-30 (565 days left) · in LTS since 2026-07-11",
            "LTS: the fixes come from Debian's LTS team",
            "newest release    Debian 13 (trixie), released 2025-08-09 · security updates until 2028-08-09, LTS until 2030-06-30",
            "update or upgrade?",
            "update  sq linux updates upgrade installs the fixes of Debian 12",
            "upgrade moving to Debian 13 replaces nearly all of the 6 installed packages",
            "advice  no hurry: updating keeps this server secure until 2028-06-30",
            "what changes with Debian 13  of what is installed on this server",
            "  kernel        6.1 → 6.12",
            "  PostgreSQL    15 → 17",
            "know before you upgrade",
            "⚠ PostgreSQL: the upgrade does not move your data",
            "is this server ready?",
            "✓ Debian 12 is fully updated, at 12.15",
            "· you are connected over SSH",
            "how to upgrade  when you decide to; sq does not run these for you",
            "  1. take a snapshot of the server",
            "       sq linux updates upgrade",
            "  4. point apt at trixie: replace bookworm with trixie in /etc/apt/sources.list (3 line(s))",
            "       sudo sed -i 's/bookworm/trixie/g' /etc/apt/sources.list",
            "       sudo apt upgrade --without-new-pkgs",
            "       sudo apt full-upgrade",
            "  6. before the reboot, on this server:",
            "       udevadm test-builtin net_setup_link /sys/class/net/ens3   # the name it prints (ID_NET_NAME) must still be ens3",
            "       sudo apt modernize-sources",
            "       sq linux review",
            "Debian's full guide: https://www.debian.org/releases/trixie/release-notes/upgrading.en.html",
        ] {
            assert!(out.contains(expected), "missing: {}\n{}", expected, out);
        }
        assert!(!out.contains("upgrade path"), "one step needs no path line");
        assert!(!out.contains("MariaDB"), "not installed here");
    }

    #[test]
    fn test_render_release_other_states() {
        // the newest release: dates and nothing to decide
        let s = state("13", "trixie", "13.8");
        let out = plain(&render_release(&s, &host(&[])));
        assert!(out.contains("security updates  until 2028-08-09, then LTS until 2030-06-30 (1295 days left)"), "{}", out);
        assert!(out.contains("newest release    this one") && out.contains("advice  nothing to decide"), "{}", out);
        assert!(out.contains("patched. Minutes, low risk\n"), "no upgrade to decide about: {}", out);
        assert!(!out.contains("how to upgrade") && !out.contains("is this server ready?"), "{}", out);

        // two releases behind: the first step is briefed, the path and the follow-up are named
        let s = state("11", "bullseye", "11.11");
        let out = plain(&render_release(&s, &host(&["systemd"])));
        for expected in [
            "security updates  none since 2026-08-31",
            "upgrade path      Debian 11 → 12 → 13 (one release at a time)",
            "update  no longer enough: Debian 11 gets no new fixes since 2026-08-31",
            "advice  upgrade now: this release has had no security updates since 2026-08-31",
            "what changes with Debian 12",
            "  systemd       247 → 252",
            "⚠ this server is 2 releases behind",
            "  4. point apt at bookworm: replace bullseye with bookworm",
            "Debian's full guide: https://www.debian.org/releases/bookworm/releasenotes",
            "after it, run sq linux updates release again for the next step (Debian 12 → 13)",
        ] {
            assert!(out.contains(expected), "missing: {}\n{}", expected, out);
        }
        assert!(!out.contains("modernize-sources"), "apt 2.6 has no modernize-sources");

        // Ubuntu: its own tool does the work
        let mut s = state("24.04", "noble", "trixie/sid");
        s.os = os("ubuntu", "24.04", "noble");
        s.releases = builtin_releases("ubuntu");
        let out = plain(&render_release(&s, &host(&[])));
        assert!(out.contains("this server       Ubuntu 24.04 (noble), released 2024-04-25"), "{}", out);
        assert!(out.contains("sudo do-release-upgrade") && !out.contains("sed -i"), "{}", out);
        assert!(out.find("is this server ready?").unwrap() < out.find("how to upgrade").unwrap(), "{}", out);
        assert!(out.contains("update  sq linux updates upgrade installs the fixes of Ubuntu 24.04"), "{}", out);

        // not Debian or Ubuntu
        let mut s = state("12", "bookworm", "12.15");
        s.os = os("raspbian", "12", "bookworm");
        assert!(plain(&render_release(&s, &host(&[]))).contains("sq knows the support dates of Debian and Ubuntu only"));
    }
}

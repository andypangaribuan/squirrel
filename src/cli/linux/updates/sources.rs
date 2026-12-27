/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Where the packages come from: apt's sources and how it ranks them, a refresh that notices what failed, how old the
//! package lists really are, security fixes that exist but are not offered, and sources that name another release.
//!
//! apt itself is quiet about all of these: `apt-get update` ends with exit code 0 when no server could be reached, and
//! a fix in an archive with a lower priority is simply not mentioned.

use super::{rel, sys};
use crate::color;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

// ---------------------------------------------------------------------------------------------------------------------
// Sources
// ---------------------------------------------------------------------------------------------------------------------

/// One apt source, as `apt-cache policy` lists it. The components of one suite count once.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AptSource {
    /// Host name (`deb.debian.org`, `download.docker.com`); empty for `file:` and `mirror+file:` sources.
    pub site: String,
    /// Release file fields: `o=`, `l=`, `a=`, `n=`.
    pub origin: String,
    pub label: String,
    pub archive: String,
    pub codename: String,
    /// `http://deb.debian.org/debian-security`, `mirror+file:/etc/apt/mirrors/debian-security.list`.
    pub uri: String,
    /// The suite as the source line names it: `trixie-security`, `stable`, `./`.
    pub suite: String,
    pub components: Vec<String>,
    /// How apt ranks its versions: 500 unless a pin or `APT::Default-Release` says otherwise.
    pub priority: i32,
}

impl AptSource {
    /// The distribution's own archive (Debian, Ubuntu and their security / backports archives).
    pub fn official(&self) -> bool {
        ["Debian", "Ubuntu", "Raspbian", "Raspberry Pi Foundation"].iter().any(|d| self.origin.starts_with(d))
    }

    /// An archive of security fixes: `trixie-security` (label `Debian-Security`), `noble-security`, Ubuntu Pro's
    /// `noble-apps-security`, Freexian's `bullseye-lts`.
    pub fn security(&self) -> bool {
        self.label.ends_with("-Security")
            || self.label.contains("Extended-LTS")
            || [&self.archive, &self.codename].iter().any(|f| f.ends_with("-security"))
    }

    pub fn backports(&self) -> bool {
        [&self.archive, &self.codename].iter().any(|f| f.contains("backports"))
    }

    /// `trixie-updates`, `noble-updates`: what changed since the release came out.
    pub fn updates(&self) -> bool {
        [&self.archive, &self.codename].iter().any(|f| f.ends_with("-updates"))
    }

    /// Extended support somebody pays for: Ubuntu Pro (ESM), Freexian ELTS.
    pub fn paid(&self) -> bool {
        self.site == "esm.ubuntu.com"
            || self.site.ends_with("freexian.com")
            || self.origin.starts_with("UbuntuESM")
            || self.origin.starts_with("Freexian")
    }

    /// Its name for a sentence: `trixie-security`.
    pub fn suite_name(&self) -> String {
        [&self.suite, &self.archive, &self.codename].into_iter().find(|n| !n.is_empty()).cloned().unwrap_or_default()
    }

    /// Part of the release with this codename: `trixie`, `trixie-updates`, `trixie-security`.
    pub fn of_release(&self, codename: &str) -> bool {
        !codename.is_empty() && [&self.codename, &self.archive].iter().any(|f| suite_of(f, codename))
    }

    /// The main archive of this release, not one of the small ones beside it (`-updates`, `-security`, `-backports`).
    fn main_of(&self, codename: &str) -> bool {
        self.official() && !self.security() && self.codename == codename && !self.archive.contains('-')
    }

    /// `Docker (download.docker.com)`.
    pub fn display(&self) -> String {
        match (unnamed(&self.origin), self.site.is_empty()) {
            (true, true) if self.uri.is_empty() => "unnamed source".to_string(),
            (true, true) => host_of(&self.uri),
            (true, false) => self.site.clone(),
            (false, true) => self.origin.clone(),
            (false, false) => format!("{} ({})", self.origin, self.site),
        }
    }
}

/// The names of these sources, each once: a vendor can have several.
pub fn display_all<'a>(sources: impl IntoIterator<Item = &'a AptSource>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for name in sources.into_iter().map(AptSource::display) {
        if !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

/// Nobody gave the repository a name: the tool that made it wrote `.` or `. nodistro` into the origin.
pub fn unnamed(origin: &str) -> bool {
    origin.is_empty() || origin == "." || origin.starts_with(". ")
}

/// `trixie-security`, `trixie-updates` and `buster/updates` belong to `trixie` / `buster`.
fn suite_of(suite: &str, codename: &str) -> bool {
    suite.strip_prefix(codename).is_some_and(|rest| rest.is_empty() || rest.starts_with(['-', '/']))
}

/// The host of a source address, or the address itself when it has none (`file:/repo`).
pub fn host_of(uri: &str) -> String {
    if is_disc(uri) {
        return "an installation disc (cdrom)".to_string();
    }
    let rest = uri.split_once("://").map(|(_, r)| r).unwrap_or(uri);
    if !uri.contains("://") {
        return uri.to_string();
    }
    let host = rest.split('/').next().unwrap_or(rest);
    host.rsplit_once('@').map(|(_, h)| h).unwrap_or(host).to_string()
}

/// `cdrom://[Debian GNU/Linux 12.5.0 _Bookworm_ - Official amd64 DVD …]`: what a server was installed from.
fn is_disc(uri: &str) -> bool {
    uri.starts_with("cdrom:")
}

/// How apt calls what is installed, in the place where the address of a source stands.
const INSTALLED: &str = "/var/lib/dpkg/status";

/// ` 500 http://deb.debian.org/debian trixie/main amd64 Packages`, or `100 /var/lib/dpkg/status`.
fn parse_index_line(line: &str) -> Option<AptSource> {
    let mut words = line.split_whitespace();
    let priority = words.next()?.parse::<i32>().ok()?;
    let uri = words.next()?.trim_end_matches('/').to_string();
    let place = words.next().unwrap_or("");
    let (suite, component) = place.rsplit_once('/').unwrap_or((place, ""));
    let components = if component.is_empty() { Vec::new() } else { vec![component.to_string()] };
    // a flat repository (`deb file:/repo ./`) has no suite and no component
    let suite = if place.starts_with("./") { "./" } else { suite };
    Some(AptSource { uri, suite: suite.to_string(), components, priority, ..Default::default() })
}

/// The sources in `apt-cache policy` output: an index line, then `release v=…,o=…,a=…,n=…,l=…` and `origin <host>`.
pub fn parse_policy_sources(out: &str) -> Vec<AptSource> {
    fn add(source: Option<AptSource>, list: &mut Vec<AptSource>) {
        let Some(s) = source.filter(|s| s.archive != "now" && s.uri != INSTALLED) else {
            return;
        };
        let same = |x: &AptSource| {
            (&x.uri, &x.suite, &x.origin, &x.label, &x.archive, &x.codename)
                == (&s.uri, &s.suite, &s.origin, &s.label, &s.archive, &s.codename)
        };
        match list.iter_mut().find(|x| same(x)) {
            Some(known) => {
                known.priority = known.priority.max(s.priority);
                for c in s.components {
                    if !known.components.contains(&c) {
                        known.components.push(c);
                    }
                }
            }
            None => list.push(s),
        }
    }

    let mut list: Vec<AptSource> = Vec::new();
    let mut current: Option<AptSource> = None;
    for line in out.lines() {
        let t = line.trim();
        if t.starts_with("Pinned packages") {
            break;
        }
        if let Some(fields) = t.strip_prefix("release ") {
            let s = current.get_or_insert_with(AptSource::default);
            for kv in fields.split(',') {
                match kv.split_once('=') {
                    Some(("o", v)) => s.origin = v.to_string(),
                    Some(("l", v)) => s.label = v.to_string(),
                    Some(("a", v)) => s.archive = v.to_string(),
                    Some(("n", v)) => s.codename = v.to_string(),
                    _ => {}
                }
            }
        } else if let Some(site) = t.strip_prefix("origin ") {
            if let Some(s) = current.as_mut() {
                s.site = site.trim().to_string();
            }
        } else if let Some(s) = parse_index_line(t) {
            add(current.take(), &mut list);
            current = Some(s);
        }
    }
    add(current, &mut list);
    list
}

/// Packages with a pin of their own: `     nginx -> 1.22.1-9 with priority 1001` below `Pinned packages:`.
pub fn parse_pinned_packages(out: &str) -> Vec<String> {
    out.lines()
        .skip_while(|l| !l.trim().starts_with("Pinned packages"))
        .skip(1)
        .filter_map(|l| l.split_once(" -> "))
        .map(|(name, _)| name.trim().to_string())
        .collect()
}

/// `Debian-Security:13/stable-security`, `Ubuntu:24.04/noble-security`: apt's own name for where a version comes from
/// (`Label:Version/Archive`, several separated by commas) contains a security archive.
pub fn origin_is_security(origin: &str) -> bool {
    origin.split(',').map(str::trim).any(|o| {
        let label = o.split(':').next().unwrap_or("");
        label.ends_with("-Security") || label.contains("Extended-LTS") || o.ends_with("-security")
    })
}

// ---------------------------------------------------------------------------------------------------------------------
// The versions apt knows of each package
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct VersionRow {
    pub version: String,
    /// Ubuntu hands this version out to a part of the servers first (`(phased 20%)`).
    pub phased: bool,
    /// (address, suite) of the sources that offer it.
    pub sources: Vec<(String, String)>,
}

/// One package of `apt-cache policy <packages>`: its versions, newest first.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct VersionTable {
    pub name: String,
    pub installed: String,
    pub candidate: String,
    pub rows: Vec<VersionRow>,
}

impl VersionTable {
    /// Some source has a version of it, whichever. dpkg's own list of what is installed is none.
    pub fn offered(&self) -> bool {
        self.rows.iter().flat_map(|r| &r.sources).any(|(uri, _)| uri != INSTALLED)
    }

    fn index(&self, version: &str) -> Option<usize> {
        self.rows.iter().position(|r| r.version == version)
    }

    /// The versions newer than the installed one, newest first.
    fn newer(&self) -> &[VersionRow] {
        &self.rows[..self.index(&self.installed).unwrap_or(0)]
    }

    /// The newest version above the installed one that a security archive of this release offers.
    pub fn security_fix(&self, sources: &[AptSource], codename: &str) -> Option<&VersionRow> {
        self.newer().iter().find(|r| r.from(sources).any(|s| s.security() && s.of_release(codename)))
    }

    /// Going to `new` brings a security fix: `new` itself, or a version it replaces, comes from a security archive of this
    /// release. apt only names the source of the version it installs, and that is often a later regular update.
    pub fn gains_fix(&self, new: &str, sources: &[AptSource], codename: &str) -> bool {
        let passed = self.newer().iter().skip_while(|r| r.version != new);
        passed.flat_map(|r| r.from(sources)).any(|s| s.security() && s.of_release(codename))
    }

    /// The version apt would install, when it is newer than the installed one.
    pub fn upgrade(&self) -> Option<&VersionRow> {
        self.newer().iter().find(|r| r.version == self.candidate)
    }

    /// Somebody else than the distribution offers a version of this package too.
    fn has_vendor(&self, sources: &[AptSource]) -> bool {
        self.rows.iter().any(|r| r.from(sources).any(|s| !s.official() && !s.security()))
    }
}

impl VersionRow {
    pub fn from<'a>(&'a self, sources: &'a [AptSource]) -> impl Iterator<Item = &'a AptSource> {
        self.sources.iter().filter_map(move |(uri, suite)| sources.iter().find(|s| s.uri == *uri && s.suite == *suite))
    }
}

/// `apt-cache policy <packages>`: a `name:` line, `Installed:` / `Candidate:`, then the version table. A version line is
/// indented by five columns (` *** ` marks the installed one), its sources by more.
pub fn parse_version_tables(out: &str) -> Vec<VersionTable> {
    let mut list: Vec<VersionTable> = Vec::new();
    for line in out.lines() {
        if !line.starts_with(' ') {
            if let Some(name) = line.trim_end().strip_suffix(':') {
                list.push(VersionTable { name: name.to_string(), ..Default::default() });
            }
            continue;
        }
        let Some(table) = list.last_mut() else {
            continue;
        };
        let text = line.trim_start_matches([' ', '*']);
        let indent = line.len() - text.len();
        if let Some(v) = text.strip_prefix("Installed: ") {
            table.installed = v.trim().to_string();
        } else if let Some(v) = text.strip_prefix("Candidate: ") {
            table.candidate = v.trim().to_string();
        } else if indent == 5 {
            let mut words = text.split_whitespace();
            if let Some(version) = words.next() {
                let phased = text.contains("(phased ");
                table.rows.push(VersionRow { version: version.to_string(), phased, sources: Vec::new() });
            }
        } else if indent > 5
            && let Some(source) = parse_index_line(text)
            && let Some(row) = table.rows.last_mut()
            && !row.sources.iter().any(|(u, s)| *u == source.uri && *s == source.suite)
        {
            row.sources.push((source.uri, source.suite));
        }
    }
    list
}

/// A security fix in the lists of this server that apt does not offer.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct HiddenFix {
    pub name: String,
    pub installed: String,
    pub fixed: String,
}

/// Security fixes apt ranks below an older version (`APT::Default-Release`, a pin): `apt-get upgrade` and
/// unattended-upgrades never install them, and never mention them. Only packages of the distribution count: a version
/// from somewhere else (a vendor's nginx, preferred on purpose) carries its own fixes under its own numbers.
pub fn hidden_fixes(tables: &[VersionTable], sources: &[AptSource], codename: &str) -> Vec<HiddenFix> {
    let mut list = Vec::new();
    for t in tables {
        let Some(fix) = t.security_fix(sources, codename) else {
            continue;
        };
        let offered = t.index(&t.candidate).is_some_and(|c| t.index(&fix.version).is_some_and(|f| c <= f));
        if !offered && !t.has_vendor(sources) {
            list.push(HiddenFix { name: t.name.clone(), installed: t.installed.clone(), fixed: fix.version.clone() });
        }
    }
    list
}

// ---------------------------------------------------------------------------------------------------------------------
// What changes apt's ranking
// ---------------------------------------------------------------------------------------------------------------------

/// The settings that make apt prefer one source over another.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Pins {
    /// `APT::Default-Release`; empty when it is not set.
    pub default_release: String,
    /// The file that sets it (empty: not found), and whether it is the usual one-line form a `sed` can replace.
    pub default_file: String,
    pub default_one_line: bool,
    /// Packages with a pin of their own.
    pub packages: Vec<String>,
    /// Preferences files: (path, the names on their `Package:` lines).
    pub files: Vec<(String, Vec<String>)>,
}

/// The names on the `Package:` lines of a preferences file (`nginx`, `nginx*`, `*`).
pub fn pinned_names(content: &str) -> Vec<String> {
    content.lines().filter_map(|l| l.trim().strip_prefix("Package:")).flat_map(str::split_whitespace).map(String::from).collect()
}

/// Does this apt.conf text set `Default-Release`: `None`, or whether it is a single `APT::Default-Release "…";` line.
fn sets_default_release(content: &str) -> Option<bool> {
    let names_it = |l: &&str| !l.starts_with(['/', '#']) && l.to_ascii_lowercase().contains("default-release");
    let line = content.lines().map(str::trim).find(names_it)?;
    Some(line.starts_with("APT::Default-Release ") && line.ends_with(';'))
}

/// `etc`: apt's folder, /etc/apt.
pub fn load_pins(etc: &str, policy: &str, default_release: &str) -> Pins {
    let mut pins = Pins { default_release: default_release.to_string(), packages: parse_pinned_packages(policy), ..Default::default() };
    if !default_release.is_empty() {
        // the last file wins in apt
        for file in super::apt_files(etc, super::APT_CONF) {
            if let Some(one_line) = sys::read_file_maybe_root(&file).and_then(|c| sets_default_release(&c)) {
                (pins.default_file, pins.default_one_line) = (file, one_line);
            }
        }
    }
    for file in super::apt_files(etc, super::APT_PREFERENCES) {
        let names = sys::read_file_maybe_root(&file).map(|c| pinned_names(&c)).unwrap_or_default();
        if !names.is_empty() {
            pins.files.push((file, names));
        }
    }
    pins
}

impl Pins {
    /// The preferences file that names this package.
    fn file_for(&self, package: &str) -> Option<&str> {
        self.files.iter().find(|(_, names)| names.iter().any(|n| n != "*" && sys::wildcard_match(n, package))).map(|(f, _)| f.as_str())
    }

    /// Why the security archive ranks lower, for a sentence: `APT::Default-Release "trixie" (/etc/apt/apt.conf.d/…)`.
    fn cause(&self) -> String {
        if !self.default_release.is_empty() {
            let file = if self.default_file.is_empty() { String::new() } else { format!(" in {}", self.default_file) };
            return format!("APT::Default-Release \"{}\"{}", self.default_release, file);
        }
        match self.files.iter().map(|(f, _)| f.as_str()).collect::<Vec<_>>() {
            files if files.is_empty() => "a priority set in apt's configuration".to_string(),
            files => format!("the priorities in {}", files.join(", ")),
        }
    }

    /// The setting Debian recommends since its security archive has a name of its own: the release with its security
    /// and update archives.
    fn default_release_for(codename: &str) -> String {
        format!("APT::Default-Release \"/^{}(|-security|-updates)$/\";", codename)
    }

    /// The command that repairs `APT::Default-Release`, when one line is enough.
    fn repair(&self, codename: &str) -> Option<String> {
        let safe = !codename.is_empty() && codename.chars().all(|c| c.is_ascii_alphanumeric());
        (safe && self.default_one_line && !self.default_file.is_empty()).then(|| {
            format!("sudo sed -i 's#^[[:space:]]*APT::Default-Release .*#{}#' {}", Self::default_release_for(codename), self.default_file)
        })
    }

    fn advice(&self, codename: &str) -> String {
        if !self.default_release.is_empty() {
            format!("write it so that it names the security archive too: {}", Self::default_release_for(codename))
        } else {
            "give the security archive at least the priority of the release itself, or remove the pin".to_string()
        }
    }
}

/// apt ranks the security archive of this release below the release itself: `(priority there, priority of the release)`.
pub fn security_ranked_below(sources: &[AptSource], codename: &str) -> Option<(i32, i32)> {
    let own = |s: &&AptSource| s.official() && !s.backports() && s.of_release(codename);
    let security = sources.iter().filter(own).filter(|s| s.security()).map(|s| s.priority).min()?;
    let main = sources.iter().filter(own).filter(|s| !s.security()).map(|s| s.priority).max()?;
    (security < main).then_some((security, main))
}

/// Security fixes that exist but are not offered, with the setting that hides them.
pub fn hidden_findings(hidden: &[HiddenFix], ranked_below: Option<(i32, i32)>, pins: &Pins, codename: &str) -> Vec<sys::Finding> {
    let gray = |t: &str| color::gray(t);
    let mut out = Vec::new();
    let (own, general): (Vec<&HiddenFix>, Vec<&HiddenFix>) = hidden.iter().partition(|h| pins.packages.contains(&h.name));
    if !general.is_empty() {
        let list: Vec<String> = general.iter().map(|h| format!("{} {} → {}", h.name, h.installed, h.fixed)).collect();
        let mut f = sys::fail(
            "security-fix-hidden",
            format!("{} security fix(es) exist but apt does not offer them: {}", general.len(), super::listed(&list, 4)),
        )
        .with_details(vec![
            gray(&format!("because of {}, apt ranks the security archive below the release: no upgrade installs its fixes", pins.cause())),
            gray(&pins.advice(codename)),
        ]);
        if let Some(fix) = pins.repair(codename) {
            f = f.with_fix(&fix);
        }
        out.push(f);
    } else if let Some((security, main)) = ranked_below {
        let mut f = sys::warn(
            "security-archive-pinned-down",
            format!(
                "apt prefers the release ({}) to its security archive ({}): the next security fix will not be installed",
                main, security
            ),
        )
        .with_details(vec![gray(&format!("set by {}", pins.cause())), gray(&pins.advice(codename))]);
        if let Some(fix) = pins.repair(codename) {
            f = f.with_fix(&fix);
        }
        out.push(f);
    }
    for h in own {
        let file = pins.file_for(&h.name).map(|f| format!(" (in {})", f)).unwrap_or_default();
        out.push(
            sys::warn(
                format!("security-fix-hidden:{}", h.name),
                format!("a pin keeps {} at {}: its security fix {} is not installed", h.name, h.installed, h.fixed),
            )
            .with_details(vec![gray(&format!(
                "remove the pin{} when the reason for it is gone, then: {}",
                file,
                super::FIX_UPGRADE
            ))]),
        );
    }
    out
}

// ---------------------------------------------------------------------------------------------------------------------
// Sources that name another release
// ---------------------------------------------------------------------------------------------------------------------

/// The release the apt sources lead to, when it is not the one this server runs.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct OtherRelease {
    /// `13`, `trixie`. Debian's `sid` has no version, and neither has a release that is too new for sq to know.
    pub version: String,
    pub codename: String,
    /// It is newer than the installed one: an upgrade would move the server there, halfway.
    pub newer: bool,
    /// The installed release is among the sources too: the other one was added to it, and apt prefers it.
    pub mixed: bool,
}

/// Do the sources belong to another release than the installed one? The `base-files` package decides: it carries the
/// release's name, and its candidate is what `apt-get upgrade` would really install. A second release that is only
/// there for single packages (testing with a low pin) does not change that candidate, so it does not count. `targets`:
/// what the source files name, also when it was not downloaded yet.
pub fn other_release(
    os: &sys::OsRelease,
    releases: &[rel::Release],
    sources: &[AptSource],
    targets: &[Target],
    base_files: Option<&VersionTable>,
) -> Option<OtherRelease> {
    // testing and unstable have no version: they are supposed to move
    if os.version_id.is_empty() {
        return None;
    }
    let current = rel::find_release(os, releases)?;
    let position = |r: &rel::Release| releases.iter().position(|x| x.codename == r.codename);
    let release_of = |s: &AptSource| releases.iter().find(|r| s.of_release(&r.codename));
    let found = |r: &rel::Release| OtherRelease {
        version: r.version.clone(),
        codename: r.codename.clone(),
        newer: position(r) > position(current),
        mixed: sources.iter().any(|s| s.main_of(&current.codename)),
    };
    // an archive of the distribution that belongs to none of its releases: unstable, or a release that came after sq
    let unnumbered = |codename: &str| OtherRelease {
        version: String::new(),
        codename: codename.to_string(),
        newer: true,
        mixed: sources.iter().any(|s| s.main_of(&current.codename)),
    };
    let beside = |s: &AptSource| s.security() || s.backports() || s.updates() || s.paid();
    let unknown = |s: &&AptSource| s.official() && !beside(s) && !s.codename.is_empty() && release_of(s).is_none();
    if let Some(row) = base_files.and_then(VersionTable::upgrade) {
        let offers: Vec<&AptSource> = row.from(sources).filter(|s| s.official()).collect();
        let from: Vec<&rel::Release> = offers.iter().copied().filter_map(release_of).collect();
        if !from.is_empty() {
            return from.iter().all(|r| r.codename != current.codename).then(|| found(from[0]));
        }
        if let Some(s) = offers.into_iter().find(unknown) {
            return Some(unnumbered(&s.codename));
        }
    }
    let main: Vec<&AptSource> = sources.iter().filter(|s| s.official() && !s.security() && !s.backports()).collect();
    let named: Vec<&str> = targets
        .iter()
        .filter(|t| from_distribution(&t.uri, &t.suite, sources, os) && !security_suite(&t.uri, &t.suite) && !t.suite.contains("backports"))
        .map(|t| t.suite.as_str())
        .collect();
    if main.iter().any(|s| s.of_release(&current.codename)) || named.iter().any(|n| suite_of(n, &current.codename)) {
        return None;
    }
    let by_name = |n: &&str| releases.iter().find(|r| suite_of(n, &r.codename));
    main.iter()
        .copied()
        .find_map(release_of)
        .or_else(|| named.iter().find_map(by_name))
        .map(found)
        .or_else(|| main.into_iter().find(unknown).map(|s| unnumbered(&s.codename)))
        .or_else(|| named.iter().any(|n| UNSTABLE.contains(n)).then(|| unnumbered(UNSTABLE[0])))
}

/// Debian's development version, by its codename and by its archive name.
const UNSTABLE: &[&str] = &["sid", "unstable"];

/// The command that makes the distribution's sources name the release `to` where they name `from`. `None` when they do
/// not name it by its codename (`stable` moves by itself).
pub fn rename_command(targets: &[Target], sources: &[AptSource], os: &sys::OsRelease, from: &str, to: &str) -> Option<String> {
    let mut files: Vec<&str> = Vec::new();
    let mut names: Vec<&str> = Vec::new();
    let both = if UNSTABLE.contains(&from) { UNSTABLE } else { &[from] };
    for t in targets.iter().filter(|t| from_distribution(&t.uri, &t.suite, sources, os)) {
        let Some(name) = both.iter().find(|n| suite_of(&t.suite, n)) else { continue };
        if !files.contains(&t.entry.as_str()) {
            files.push(&t.entry);
        }
        if !names.contains(name) {
            names.push(name);
        }
    }
    let word = |w: &str| !w.is_empty() && w.chars().all(|c| c.is_ascii_alphanumeric());
    let edits: Vec<String> = names.iter().map(|n| format!("s/\\b{}\\b/{}/g", n, to)).collect();
    (!files.is_empty() && word(from) && word(to)).then(|| format!("sudo sed -i '{}' {}", edits.join("; "), files.join(" ")))
}

/// The command that keeps a second release among the sources for single packages, but below the installed one. The file
/// has a name of its own: `tee` would overwrite one the admin wrote.
pub fn pin_down_command(codename: &str) -> Option<String> {
    let word = !codename.is_empty() && codename.chars().all(|c| c.is_ascii_alphanumeric());
    word.then(|| {
        format!("printf 'Package: *\\nPin: release n={c}*\\nPin-Priority: 100\\n' | sudo tee /etc/apt/preferences.d/sq-{c}", c = codename)
    })
}

/// The older release a version was built for: `1:9.2p1-2+deb12u7` on Debian 13 → `12`, `8.9p1-3ubuntu0.22.04.3` on
/// Ubuntu 24.04 → `22.04`.
pub fn built_for_older(version: &str, os: &sys::OsRelease) -> Option<String> {
    let current = &os.version_id;
    if os.id == "debian" {
        let now: u32 = current.parse().ok()?;
        let mut rest = version;
        while let Some(i) = rest.find("deb") {
            rest = &rest[i + 3..];
            let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
            if let Ok(n) = digits.parse::<u32>()
                && (8..now).contains(&n)
            {
                return Some(n.to_string());
            }
        }
        return None;
    }
    // Ubuntu writes the release into its updates: ubuntu0.22.04.3, ~22.04.1
    let mut rest = version;
    while let Some(i) = rest.find("ubuntu0.").map(|i| i + 8).or_else(|| rest.find('~').map(|i| i + 1)) {
        rest = &rest[i..];
        let release: String = rest.chars().take(5).collect();
        let (year, month) = release.split_once('.')?;
        if release.len() == 5
            && year.len() == 2
            && year.parse::<u32>().is_ok()
            && matches!(month, "04" | "10")
            && super::version_cmp(&release, current) == std::cmp::Ordering::Less
        {
            return Some(release);
        }
    }
    None
}

// ---------------------------------------------------------------------------------------------------------------------
// Configured sources, and the age of the lists
// ---------------------------------------------------------------------------------------------------------------------

/// A package index the source files name, downloaded or not.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Target {
    pub uri: String,
    pub suite: String,
    /// Name of its file below /var/lib/apt/lists.
    pub file: String,
    /// `/etc/apt/sources.list`
    pub entry: String,
}

/// `--no-release-info`: without it apt leaves out every source it has no list of, and those are the ones to find.
pub const TARGETS_CMD: &str =
    "apt-get indextargets --no-release-info --format '$(SITE)|$(RELEASE)|$(FILENAME)|$(SOURCESENTRY)' 'Created-By: Packages'";

pub fn parse_targets(out: &str) -> Vec<Target> {
    out.lines()
        .filter_map(|l| {
            let mut f = l.split('|');
            let (uri, suite, file, entry) = (f.next()?, f.next()?, f.next()?, f.next()?);
            Some(Target {
                uri: uri.trim_end_matches('/').to_string(),
                suite: suite.to_string(),
                file: file.rsplit('/').next().unwrap_or(file).to_string(),
                entry: entry.rsplit_once(':').map(|(path, _)| path).unwrap_or(entry).to_string(),
            })
        })
        .collect()
}

/// What the names of all list files of a source start with: `deb.debian.org_debian_dists_trixie_`. `None` when apt
/// names the file in a way sq does not know.
fn list_prefix(t: &Target) -> Option<String> {
    if t.suite.starts_with('.') || t.suite.ends_with('/') {
        return t.file.strip_suffix("Packages").map(String::from);
    }
    let part = format!("_dists_{}_", t.suite.replace('_', "%5f").replace('/', "_"));
    t.file.find(&part).map(|i| t.file[..i + part.len()].to_string())
}

/// Configured sources without a single list file: the download never worked, or was never tried. apt goes on without
/// them and says nothing.
pub fn never_downloaded(targets: &[Target], list_files: &[String]) -> Vec<Target> {
    let mut out: Vec<Target> = Vec::new();
    for t in targets.iter().filter(|t| !is_disc(&t.uri)) {
        let missing = list_prefix(t).is_some_and(|p| !list_files.iter().any(|f| f.starts_with(&p)));
        if missing && !out.iter().any(|o| o.uri == t.uri && o.suite == t.suite) {
            out.push(t.clone());
        }
    }
    out
}

/// The archive of the distribution itself, for a source apt has no record of (it never worked, or was just added):
/// its host, or a mirror's usual path (`http://mirror.example.com/debian`). Docker's `/linux/debian` is not one.
pub fn from_distribution(uri: &str, suite: &str, sources: &[AptSource], os: &sys::OsRelease) -> bool {
    if let Some(s) = sources.iter().find(|s| s.uri == uri && s.suite == suite) {
        return s.official();
    }
    let host = host_of(uri);
    if ["debian.org", "ubuntu.com"].iter().any(|d| host == *d || host.ends_with(&format!(".{}", d))) {
        return true;
    }
    let path = uri.split_once("://").and_then(|(_, r)| r.split_once('/')).map(|(_, p)| p).unwrap_or("");
    let named = matches!(
        path.trim_end_matches('/').trim_end_matches("/packages"),
        "debian" | "debian-security" | "ubuntu" | "ubuntu-ports" | "ubuntu-security"
    ) || uri.starts_with("mirror+file:/etc/apt/mirrors/debian");
    named && (suite_of(suite, &os.version_codename) || suite.starts_with("stable") || suite.starts_with("oldstable"))
}

/// `trixie-security`, `buster/updates`, or an address of a security archive.
pub fn security_suite(uri: &str, suite: &str) -> bool {
    suite.ends_with("-security") || suite.ends_with("/updates") || uri.ends_with("debian-security")
}

/// The first lines of an `InRelease` / `Release` file, as a source plus the time it was published.
pub fn parse_list_header(content: &str) -> (AptSource, Option<i64>) {
    let mut s = AptSource::default();
    let mut date = None;
    for line in content.lines().take(40) {
        match line.split_once(": ") {
            Some(("Origin", v)) => s.origin = v.trim().to_string(),
            Some(("Label", v)) => s.label = v.trim().to_string(),
            Some(("Suite", v)) => s.archive = v.trim().to_string(),
            Some(("Codename", v)) => s.codename = v.trim().to_string(),
            Some(("Date", v)) => date = parse_release_date(v),
            _ => {}
        }
    }
    (s, date)
}

/// `Thu, 24 Dec 2026 08:15:53 UTC` (the hour can be padded with a space) as Unix time. Archives always write UTC.
pub fn parse_release_date(text: &str) -> Option<i64> {
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let mut words = text.split_whitespace().skip(1);
    let day: u32 = words.next()?.parse().ok()?;
    let month = words.next()?;
    let month = MONTHS.iter().position(|m| *m == month)? as u32 + 1;
    let year: i64 = words.next()?.parse().ok()?;
    let mut clock = words.next()?.split(':').map(|n| n.parse::<i64>().ok());
    let (h, m, s) = (clock.next()??, clock.next()??, clock.next()??);
    Some(sys::days_from_civil(year, month, day) * 86_400 + h * 3_600 + m * 60 + s)
}

/// How old the lists of this release are, in days, by the date the archive wrote into them: `(newest of all, security
/// archive)`. Debian and Ubuntu publish `-security` and `-updates` anew every day, also when nothing changed, so an old
/// date means that the downloads fail. Nothing else proves it: apt renews its own stamp after a refresh in which no
/// server answered, and the date of the release's main list only changes with a point release.
pub fn published_days(lists: &[(AptSource, Option<i64>)], codename: &str, now: i64) -> (Option<i64>, Option<i64>) {
    let age = |keep: &dyn Fn(&AptSource) -> bool| {
        lists
            .iter()
            .filter(|(s, _)| s.official() && s.of_release(codename) && keep(s))
            .filter_map(|(_, date)| *date)
            .map(|d| ((now - d) / 86_400).max(0))
            .min()
    };
    (age(&|s| s.security() || s.updates()), age(&|s| s.security()))
}

// ---------------------------------------------------------------------------------------------------------------------
// Refreshing the lists
// ---------------------------------------------------------------------------------------------------------------------

/// `Error-Mode=any`: without it apt only warns about a source it could not refresh, and ends with exit code 0. The
/// option form, not `--error-on=any`: an apt that does not know it ignores it instead of refusing to run.
pub const REFRESH_CMD: &str = "apt-get -o APT::Update::Error-Mode=any update";

/// A source `apt-get update` could not refresh.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FailedSource {
    pub uri: String,
    pub suite: String,
    /// The reason in plain words.
    pub why: String,
}

impl FailedSource {
    /// `trixie-security from deb.debian.org`
    pub fn display(&self) -> String {
        let host = host_of(&self.uri);
        if self.suite.is_empty() || self.suite.starts_with('.') { host } else { format!("{} from {}", self.suite, host) }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Refresh {
    pub failed: Vec<FailedSource>,
    /// apt could not do its work (another process holds the lock, a source file it can't read): its error.
    pub blocked: Option<String>,
    /// A script that apt starts before or after the refresh ended with an error (`APT::Update::Post-Invoke`): which one.
    /// It makes apt fail although the lists are there.
    pub script: Option<String>,
    /// At least one source was refreshed.
    pub any_ok: bool,
}

impl Refresh {
    pub fn complete(&self) -> bool {
        self.failed.is_empty() && self.blocked.is_none()
    }
}

/// `http://deb.debian.org/debian/dists/trixie/main/binary-amd64/Packages` → (`http://deb.debian.org/debian`, `trixie`).
fn split_list_url(url: &str) -> (String, String) {
    let Some((uri, rest)) = url.split_once("/dists/") else {
        let dir = url.rsplit_once('/').map(|(d, _)| d).unwrap_or(url);
        return (dir.trim_end_matches("/.").trim_end_matches('/').to_string(), "./".to_string());
    };
    let parts: Vec<&str> = rest.split('/').collect();
    let below = |p: &str| p.starts_with("binary-") || matches!(p, "i18n" | "source" | "dep11" | "cnf");
    // the component stands before such a folder; an (In)Release file lies directly in the suite
    let end = parts.iter().position(|p| below(p)).map(|i| i.saturating_sub(1)).unwrap_or(parts.len().saturating_sub(1));
    (uri.trim_end_matches('/').to_string(), parts[..end].join("/"))
}

/// apt's reason in plain words: what it means for the server.
pub fn plain_reason(reason: &str) -> String {
    let r = reason.trim().to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| r.contains(w));
    let text = if has(&["could not resolve", "temporary failure resolving", "name or service not known"]) {
        "its name cannot be resolved (DNS, or no network)"
    } else if has(&["no_pubkey", "missing key"]) {
        "the key that signs it is not installed here, so apt does not trust it"
    } else if has(&["expkeysig", "keyexpired", "key is expired", "expired key", "certificate is expired", "is not live"]) {
        "the key or certificate it uses has expired"
    } else if has(&["does not have a release file", "no longer has a release file"]) || r.starts_with("404") {
        "it has nothing for this release (404 Not Found): moved, renamed or ended"
    } else if has(&["is not valid yet"]) {
        "its lists are dated in the future: the clock of this server is behind"
    } else if has(&["is expired (invalid since"]) {
        "its lists are too old: the mirror is no longer updated, or the clock of this server is ahead"
    } else if has(&["is not signed"]) {
        "it is not signed with a key this server trusts"
    } else if r.starts_with("401") || r.starts_with("403") || r.starts_with("407") {
        "it refuses access (wrong or missing login)"
    } else if has(&["hash sum mismatch", "unexpected size", "mirror sync"]) {
        "its files do not match: a mirror in the middle of an update, try again later"
    } else if has(&["certificate", "handshake", "tls", "ssl"]) {
        "its TLS certificate is not accepted"
    } else if has(&["could not connect", "unable to connect", "cannot initiate", "connection", "unreachable", "no route", "timed out"]) {
        "it cannot be reached"
    } else if has(&["signature", "badsig"]) {
        "its signature cannot be verified"
    } else if let Some((_, change)) = reason.split_once("value from ").filter(|_| has(&["changed its"])) {
        return format!("the name in the source now means another release ({})", change.replace(" to ", " → ").replace('\'', ""));
    } else {
        let short: String = reason.trim().chars().take(140).collect();
        return if short.is_empty() { "apt gives no reason".to_string() } else { short };
    };
    text.to_string()
}

/// The source an `E:` line of `apt-get update` is about; `None` when it is about something else.
fn failed_source(error: &str) -> Option<FailedSource> {
    // `<uri> <suite> Release`: read from the end, the name of a disc has spaces in it
    let named = |inner: &str, reason: &str| {
        let place = inner.rsplit_once(' ').map(|(place, _)| place).unwrap_or(inner);
        let (uri, suite) = place.rsplit_once(' ').unwrap_or((place, ""));
        let why = if is_disc(uri) {
            "it is not in the drive. Take its line (deb cdrom:…) out of the apt sources".to_string()
        } else {
            plain_reason(reason)
        };
        FailedSource { uri: uri.trim_end_matches('/').to_string(), suite: suite.to_string(), why }
    };
    if let Some(rest) = error.strip_prefix("Failed to fetch ") {
        let (url, reason) = rest.split_once("  ").or_else(|| rest.split_once(' ')).unwrap_or((rest, ""));
        let (uri, suite) = split_list_url(url);
        return Some(FailedSource { uri, suite, why: plain_reason(reason) });
    }
    if let Some(rest) = error.strip_prefix("Release file for ") {
        let (url, reason) = rest.split_once(' ')?;
        let (uri, suite) = split_list_url(url);
        return Some(FailedSource { uri, suite, why: plain_reason(reason) });
    }
    // The repository '<uri> <suite> Release' does not have a Release file. / Repository '…' changed its 'Codename' …
    let rest = error.strip_prefix("The repository '").or_else(|| error.strip_prefix("Repository '"))?;
    let (inner, reason) = rest.split_once("' ")?;
    Some(named(inner, reason))
}

/// What `apt-get update` printed. The lists it could not refresh are named on its `E:` lines; `Err:` lines above them
/// also come from downloads that worked at the second attempt, so they prove nothing.
pub fn parse_refresh(is_err: bool, out: &str) -> Refresh {
    let mut r = Refresh::default();
    let mut other: Vec<&str> = Vec::new();
    // number of the download → (it worked, address, suite); a later `Err:` with the same number takes it back
    let mut answers: BTreeMap<&str, (bool, String, String)> = BTreeMap::new();
    for line in out.lines().map(str::trim_end) {
        if let Some(e) = line.strip_prefix("E: ") {
            match failed_source(e) {
                Some(f) if !r.failed.iter().any(|x| x.uri == f.uri && x.suite == f.suite) => r.failed.push(f),
                Some(_) => {}
                None if e.starts_with("Some index files failed") => {}
                None => other.push(e),
            }
            continue;
        }
        let Some((kind, rest)) = line.split_once(':').filter(|(k, _)| matches!(*k, "Hit" | "Get" | "Err")) else {
            continue;
        };
        let words: Vec<&str> = rest.split_whitespace().collect();
        if let [number, uri, suite, "InRelease" | "Release", ..] = words[..] {
            answers.insert(number, (kind != "Err", uri.trim_end_matches('/').to_string(), suite.to_string()));
        }
    }
    r.any_ok = answers.values().any(|(ok, uri, suite)| *ok && !r.failed.iter().any(|f| f.uri == *uri && f.suite == *suite));
    const SCRIPT: &str = "Problem executing scripts ";
    let (scripts, other): (Vec<&str>, Vec<&str>) =
        other.into_iter().partition(|e| e.starts_with(SCRIPT) || e.starts_with("Sub-process returned an error code"));
    r.script = scripts.first().map(|e| e.strip_prefix(SCRIPT).unwrap_or("APT::Update::Pre-Invoke or Post-Invoke").to_string());
    let only_a_script = r.any_ok && r.script.is_some() && other.is_empty();
    if is_err && r.failed.is_empty() && !only_a_script {
        r.blocked = Some(other.first().map(|e| e.to_string()).unwrap_or_else(|| super::first_apt_error(out)));
    }
    r
}

/// Run a command, show its output line by line and keep it: `(is_err, output)`.
fn run_watched(cmd: &str) -> (bool, String) {
    let mut command = Command::new("sh");
    command.args(["-c", &format!("{} 2>&1", cmd)]).stdout(Stdio::piped());
    command.env("PATH", sys::child_path(&std::env::var("PATH").unwrap_or_default()));
    let Ok(mut child) = command.spawn() else {
        return (true, String::new());
    };
    let mut out = String::new();
    if let Some(stdout) = child.stdout.take() {
        let (mut reader, mut line) = (BufReader::new(stdout), Vec::new());
        while reader.read_until(b'\n', &mut line).is_ok_and(|n| n > 0) {
            let text = String::from_utf8_lossy(&line).to_string();
            print!("{}", text);
            let _ = std::io::stdout().flush();
            out.push_str(&text);
            line.clear();
        }
    }
    (!child.wait().is_ok_and(|s| s.success()), out)
}

/// Refresh the package lists, showing what apt prints. Its text is read, so it is the untranslated one.
pub fn refresh() -> Refresh {
    println!("{}", color::gray(&format!("$ {}", sys::sudo(REFRESH_CMD))));
    let (is_err, out) = run_watched(&sys::sudo(&format!("env LC_ALL=C LANGUAGE=C {}", REFRESH_CMD)));
    parse_refresh(is_err, &out)
}

#[cfg(test)]
mod tests {
    use super::super::sys::Level;
    use super::*;

    fn os(id: &str, version: &str, codename: &str) -> sys::OsRelease {
        sys::parse_os_release(&format!("ID={}\nVERSION_ID=\"{}\"\nVERSION_CODENAME={}\n", id, version, codename))
    }

    const POLICY: &str = "Package files:
 100 /var/lib/dpkg/status
     release a=now
 500 http://deb.debian.org/debian-security trixie-security/main amd64 Packages
     release v=13,o=Debian,a=stable-security,n=trixie-security,l=Debian-Security,c=main,b=amd64
     origin deb.debian.org
 500 http://deb.debian.org/debian trixie-updates/main amd64 Packages
     release v=13-updates,o=Debian,a=stable-updates,n=trixie-updates,l=Debian,c=main,b=amd64
     origin deb.debian.org
 990 http://deb.debian.org/debian trixie/contrib amd64 Packages
     release v=13.7,o=Debian,a=stable,n=trixie,l=Debian,c=contrib,b=amd64
     origin deb.debian.org
 990 http://deb.debian.org/debian trixie/main amd64 Packages
     release v=13.7,o=Debian,a=stable,n=trixie,l=Debian,c=main,b=amd64
     origin deb.debian.org
Pinned packages:
     nginx -> 1.26.3-3 with priority 1001
";

    /// `apt-cache policy sudo` on Debian 13 with `APT::Default-Release "trixie"`.
    const SUDO_HIDDEN: &str = "sudo:
  Installed: 1.9.16p2-3+deb13u5
  Candidate: 1.9.16p2-3+deb13u5
  Version table:
     1.9.16p2-3+deb13u9 500
        500 http://deb.debian.org/debian-security trixie-security/main amd64 Packages
 *** 1.9.16p2-3+deb13u5 990
        990 http://deb.debian.org/debian trixie/main amd64 Packages
        100 /var/lib/dpkg/status
tzdata:
  Installed: 2026f-0+deb13u1
  Candidate: 2026f-0+deb13u1
  Version table:
 *** 2026f-0+deb13u1 990
        990 http://deb.debian.org/debian trixie/main amd64 Packages
        100 /var/lib/dpkg/status
";

    #[test]
    fn test_policy_with_priorities() {
        let sources = parse_policy_sources(POLICY);
        assert_eq!(sources.len(), 3, "the components of a suite count once: {:?}", sources);
        let security = &sources[0];
        assert!(security.security() && security.official() && security.of_release("trixie") && !security.of_release("bookworm"));
        assert_eq!((security.uri.as_str(), security.suite.as_str()), ("http://deb.debian.org/debian-security", "trixie-security"));
        assert_eq!((sources[2].priority, sources[2].components.join(" ")), (990, "contrib main".to_string()));
        assert_eq!(parse_pinned_packages(POLICY), ["nginx"]);
        // a cloud image reads its mirrors from a file: no `origin <host>` line
        let mirror = " 500 mirror+file:/etc/apt/mirrors/debian-security.list trixie-security/main amd64 Packages\n     \
                      release v=13,o=Debian,a=stable-security,n=trixie-security,l=Debian-Security,c=main,b=amd64\n \
                      500 file:/repo ./ Packages\n     release c=\n";
        let sources = parse_policy_sources(mirror);
        assert!(sources[0].security() && sources[0].site.is_empty(), "{:?}", sources);
        assert_eq!((sources[1].suite.as_str(), sources[1].display().as_str()), ("./", "file:/repo"));
        let nodesource = AptSource { site: "deb.nodesource.com".into(), origin: ". nodistro".into(), ..Default::default() };
        assert_eq!(nodesource.display(), "deb.nodesource.com");
        let two = [nodesource.clone(), sources[1].clone(), nodesource];
        assert_eq!(display_all(&two), ["deb.nodesource.com", "file:/repo"]);
        assert_eq!(host_of("https://user:pw@repo.example.com/debian"), "repo.example.com", "a password in the address is not shown");
        for paid in [("esm.ubuntu.com", "UbuntuESMApps"), ("deb.freexian.com", "Freexian"), ("mirror.example.com", "UbuntuESM")] {
            assert!(AptSource { site: paid.0.into(), origin: paid.1.into(), ..Default::default() }.paid(), "{:?}", paid);
        }
        assert!(!security.paid() && security.suite_name() == "trixie-security");
    }

    #[test]
    fn test_origin_names_a_security_archive() {
        assert!(origin_is_security("Debian-Security:13/stable-security"));
        assert!(origin_is_security("Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security"));
        assert!(origin_is_security("UbuntuESMApps:24.04/noble-apps-security"));
        assert!(origin_is_security("Freexian-Extended-LTS:11/bullseye-lts"));
        assert!(!origin_is_security("Ubuntu:24.04/noble-updates") && !origin_is_security("Docker:trixie") && !origin_is_security(""));
    }

    #[test]
    fn test_version_tables() {
        let tables = parse_version_tables(SUDO_HIDDEN);
        assert_eq!(tables.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(), ["sudo", "tzdata"]);
        let sudo = &tables[0];
        assert_eq!(sudo.rows.len(), 2);
        assert_eq!(sudo.rows[1].sources.len(), 2, "the archive and the installed state");
        assert!(sudo.upgrade().is_none(), "apt offers nothing newer");
        // a phased update, and a foreign architecture
        let t = parse_version_tables(
            "libc6:i386:\n  Installed: 2.39-0ubuntu8.5\n  Candidate: 2.39-0ubuntu8.6\n  Version table:\n     2.39-0ubuntu8.6 500 (phased 20%)\n        500 http://archive.ubuntu.com/ubuntu noble-updates/main i386 Packages\n *** 2.39-0ubuntu8.5 100\n        100 /var/lib/dpkg/status\n",
        );
        assert_eq!(t[0].name, "libc6:i386");
        assert!(t[0].upgrade().is_some_and(|r| r.phased));
        // not installed at all
        let t = parse_version_tables(
            "x:\n  Installed: (none)\n  Candidate: 1.0\n  Version table:\n     1.0 500\n        500 http://a/b c/main amd64 Packages\n",
        );
        assert!(t[0].upgrade().is_none() && t[0].security_fix(&[], "trixie").is_none());
    }

    #[test]
    fn test_hidden_security_fix() {
        // F10: APT::Default-Release "trixie" ranks the release at 990 and its security archive at 500
        let sources = parse_policy_sources(POLICY);
        let tables = parse_version_tables(SUDO_HIDDEN);
        let hidden = hidden_fixes(&tables, &sources, "trixie");
        assert_eq!(hidden.len(), 1);
        assert_eq!((hidden[0].name.as_str(), hidden[0].fixed.as_str()), ("sudo", "1.9.16p2-3+deb13u9"));
        assert_eq!(security_ranked_below(&sources, "trixie"), Some((500, 990)));

        let pins = Pins {
            default_release: "trixie".into(),
            default_file: "/etc/apt/apt.conf.d/00default-release".into(),
            default_one_line: true,
            ..Default::default()
        };
        let f = hidden_findings(&hidden, Some((500, 990)), &pins, "trixie");
        assert_eq!((f.len(), f[0].level, f[0].key.as_str()), (1, Level::Fail, "security-fix-hidden"));
        assert!(f[0].message.contains("sudo 1.9.16p2-3+deb13u5 → 1.9.16p2-3+deb13u9"), "{}", f[0].message);
        assert!(f[0].details[0].contains("APT::Default-Release \"trixie\" in /etc/apt/apt.conf.d/00default-release"), "{:?}", f[0].details);
        assert_eq!(
            f[0].fix.as_deref(),
            Some(
                "sudo sed -i 's#^[[:space:]]*APT::Default-Release .*#APT::Default-Release \"/^trixie(|-security|-updates)$/\";#' /etc/apt/apt.conf.d/00default-release"
            )
        );
        // nothing hidden yet: the next fix will be
        let f = hidden_findings(&[], Some((500, 990)), &pins, "trixie");
        assert_eq!((f[0].level, f[0].key.as_str()), (Level::Warn, "security-archive-pinned-down"));
        assert!(hidden_findings(&[], None, &pins, "trixie").is_empty());

        // a pin on the package itself: the admin's decision about one package
        let pins = Pins { packages: vec!["sudo".into()], files: vec![("/etc/apt/preferences.d/sudo".into(), vec!["sudo".into()])], ..pins };
        let f = hidden_findings(&hidden, None, &pins, "trixie");
        assert_eq!((f[0].level, f[0].key.as_str()), (Level::Warn, "security-fix-hidden:sudo"));
        assert!(f[0].details[0].contains("/etc/apt/preferences.d/sudo"), "{:?}", f[0].details);

        // offered normally: nothing is hidden
        let offered = SUDO_HIDDEN.replace("Candidate: 1.9.16p2-3+deb13u5", "Candidate: 1.9.16p2-3+deb13u9");
        assert!(hidden_fixes(&parse_version_tables(&offered), &sources, "trixie").is_empty());
        // the fixes of another release (testing, pinned low for single packages) are not this server's
        assert!(hidden_fixes(&tables, &sources, "bookworm").is_empty());
        // the vendor's package, preferred by a pin, is not a missing fix
        let vendor = parse_policy_sources(&POLICY.replace("Pinned packages:", " 1000 https://nginx.org/packages/debian trixie/nginx amd64 Packages\n     release v=13.0,o=nginx,a=stable,n=trixie,l=nginx,c=nginx,b=amd64\n     origin nginx.org\nPinned packages:"));
        let nginx = "nginx:\n  Installed: 1.24.0-1~trixie\n  Candidate: 1.24.0-1~trixie\n  Version table:\n     1.26.3-3+deb13u1 500\n        500 http://deb.debian.org/debian-security trixie-security/main amd64 Packages\n *** 1.24.0-1~trixie 1000\n       1000 https://nginx.org/packages/debian trixie/nginx amd64 Packages\n        100 /var/lib/dpkg/status\n";
        assert!(hidden_fixes(&parse_version_tables(nginx), &vendor, "trixie").is_empty());
    }

    #[test]
    fn test_what_sets_the_ranking() {
        assert_eq!(sets_default_release("// a comment\nAPT::Default-Release \"trixie\";\n"), Some(true));
        assert_eq!(sets_default_release("APT {\n  Default-Release \"stable\";\n};\n"), Some(false), "no one-line sed for a block");
        assert_eq!(sets_default_release("// APT::Default-Release \"trixie\";\n"), None);
        assert_eq!(sets_default_release("apt::default-release \"trixie\";\n"), Some(false), "apt reads it, the sed would not find it");
        // the file to repair is the last one apt reads: not a backup beside it, and /etc/apt/apt.conf comes after the folder
        let etc = std::env::temp_dir().join(format!("sq-apt-pins-{}", std::process::id()));
        for dir in ["apt.conf.d", "preferences.d"] {
            std::fs::create_dir_all(etc.join(dir)).unwrap();
        }
        let write = |name: &str, text: &str| std::fs::write(etc.join(name), text).unwrap();
        write("apt.conf.d/00release", "APT::Default-Release \"trixie\";\n");
        write("apt.conf.d/00release.bak", "APT::Default-Release \"stable\";\n");
        write("preferences.d/nginx", "Package: nginx\nPin: origin nginx.org\nPin-Priority: 900\n");
        write("preferences.d/nginx.dpkg-old", "Package: *\n");
        let at = etc.display().to_string();
        let pins = load_pins(&at, "", "trixie");
        write("apt.conf", "APT { Default-Release \"trixie\"; };\n");
        let main = load_pins(&at, "", "trixie");
        std::fs::remove_dir_all(&etc).unwrap();
        assert_eq!((pins.default_file, pins.default_one_line), (format!("{}/apt.conf.d/00release", at), true));
        assert_eq!(pins.files, [(format!("{}/preferences.d/nginx", at), vec!["nginx".to_string()])]);
        assert_eq!((main.default_file, main.default_one_line), (format!("{}/apt.conf", at), false));
        assert_eq!(
            pinned_names("Explanation: x\nPackage: nginx nginx-*\nPin: origin nginx.org\n\nPackage: *\n"),
            ["nginx", "nginx-*", "*"]
        );
        let pins = Pins { files: vec![("/etc/apt/preferences.d/x".into(), vec!["*".into()])], ..Default::default() };
        assert_eq!(pins.cause(), "the priorities in /etc/apt/preferences.d/x");
        assert!(pins.repair("trixie").is_none() && pins.file_for("sudo").is_none());
    }

    const BASE_FILES_13: &str = "base-files:
  Installed: 12.4+deb12u13
  Candidate: 13.8+deb13u7
  Version table:
     13.8+deb13u7 500
        500 http://deb.debian.org/debian trixie/main amd64 Packages
 *** 12.4+deb12u13 100
        100 /var/lib/dpkg/status
";

    #[test]
    fn test_sources_of_another_release() {
        let releases = rel::builtin_releases("debian");
        let policy = POLICY.replace("990", "500");
        let trixie = parse_policy_sources(&policy);
        let bookworm = parse_policy_sources(&policy.replace("trixie", "bookworm").replace("v=13", "v=12"));
        let base = &parse_version_tables(BASE_FILES_13)[0];
        // A4: Debian 12 whose sources already say trixie
        let o = other_release(&os("debian", "12", "bookworm"), &releases, &trixie, &[], Some(base)).unwrap();
        assert_eq!((o.version.as_str(), o.codename.as_str(), o.newer, o.mixed), ("13", "trixie", true, false));
        // the same without a newer base-files (it is on hold, say): no source of the own release is left
        assert!(other_release(&os("debian", "12", "bookworm"), &releases, &trixie, &[], None).is_some());
        // sources still at the old release after an upgrade
        let o = other_release(&os("debian", "13", "trixie"), &releases, &bookworm, &[], None).unwrap();
        assert_eq!((o.version.as_str(), o.newer), ("12", false));
        // the normal case, with a point release waiting
        let point = &parse_version_tables(&BASE_FILES_13.replace("12.4+deb12u13", "13.8+deb13u6"))[0];
        assert!(other_release(&os("debian", "13", "trixie"), &releases, &trixie, &[], Some(point)).is_none());

        // stable with testing for single packages (a low pin): base-files stays at stable
        let mut mixed = trixie.clone();
        mixed.push(AptSource {
            origin: "Debian".into(),
            label: "Debian".into(),
            archive: "testing".into(),
            codename: "forky".into(),
            uri: "http://deb.debian.org/debian".into(),
            suite: "forky".into(),
            priority: 100,
            ..Default::default()
        });
        let pinned = "base-files:\n  Installed: 13.8+deb13u7\n  Candidate: 13.8+deb13u7\n  Version table:\n     14.1 100\n        100 http://deb.debian.org/debian forky/main amd64 Packages\n *** 13.8+deb13u7 500\n        500 http://deb.debian.org/debian trixie/main amd64 Packages\n        100 /var/lib/dpkg/status\n";
        let table = &parse_version_tables(pinned)[0];
        assert!(other_release(&os("debian", "13", "trixie"), &releases, &mixed, &[], Some(table)).is_none());
        // without the pin apt would install testing's base-files: that is half a release upgrade
        let free = &parse_version_tables(&pinned.replace("Candidate: 13.8+deb13u7", "Candidate: 14.1"))[0];
        let o = other_release(&os("debian", "13", "trixie"), &releases, &mixed, &[], Some(free)).unwrap();
        assert!(o.codename == "forky" && o.mixed, "{:?}", o);
        // -updates of the own release is no main archive: these sources are switched, not mixed
        mixed.retain(|s| s.codename != "trixie" || s.archive.contains('-'));
        assert!(!other_release(&os("debian", "13", "trixie"), &releases, &mixed, &[], Some(free)).unwrap().mixed);
        // unstable has no version either, and it is no release at all: with a pin it is fine, without one it takes over
        let sid =
            |policy: &str| parse_policy_sources(&policy.replace("trixie", "sid").replace("a=stable", "a=unstable").replace("v=13.6,", ""));
        let both = [trixie.clone(), sid(&policy).into_iter().filter(|s| !s.security() && !s.updates()).collect()].concat();
        let free = &parse_version_tables(&pinned.replace("forky", "sid").replace("Candidate: 13.8+deb13u7", "Candidate: 14.1"))[0];
        let o = other_release(&os("debian", "13", "trixie"), &releases, &both, &[], Some(free)).unwrap();
        assert_eq!((o.version.as_str(), o.codename.as_str(), o.newer, o.mixed), ("", "sid", true, true));
        let table = &parse_version_tables(&pinned.replace("forky", "sid"))[0];
        assert!(other_release(&os("debian", "13", "trixie"), &releases, &both, &[], Some(table)).is_none());
        let only: Vec<AptSource> = both.into_iter().filter(|s| s.codename == "sid").collect();
        assert!(!other_release(&os("debian", "13", "trixie"), &releases, &only, &[], None).unwrap().mixed);
        // testing itself has no version: it is supposed to move
        let testing = sys::parse_os_release("ID=debian\nVERSION_CODENAME=forky\n");
        assert!(other_release(&testing, &releases, &mixed, &[], Some(free)).is_none());
        // Ubuntu, where every pocket has the codename of the release
        let ubuntu = parse_policy_sources(
            " 500 http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages\n     release v=24.04,o=Ubuntu,a=noble-updates,n=noble,l=Ubuntu,c=main,b=amd64\n     origin archive.ubuntu.com\n",
        );
        let table = rel::builtin_releases("ubuntu");
        assert!(other_release(&os("ubuntu", "24.04", "noble"), &table, &ubuntu, &[], None).is_none());
        assert_eq!(other_release(&os("ubuntu", "22.04", "jammy"), &table, &ubuntu, &[], None).unwrap().version, "24.04");
        assert!(other_release(&os("ubuntu", "22.04", "jammy"), &table, &[], &[], None).is_none(), "no lists: nothing is known");
    }

    #[test]
    fn test_sources_switched_but_not_downloaded_yet() {
        // after `sed s/bookworm/trixie/` and before `apt update`: only the source files tell
        let line = |uri: &str, suite: &str, file: &str| format!("{}|{}|/var/lib/apt/lists/x_Packages|{}:1\n", uri, suite, file);
        let targets = parse_targets(
            &[
                line("http://deb.debian.org/debian", "trixie", "/etc/apt/sources.list"),
                line("http://deb.debian.org/debian-security", "trixie-security", "/etc/apt/sources.list"),
                line("http://deb.debian.org/debian", "trixie-updates", "/etc/apt/sources.list.d/updates.list"),
                line("https://download.docker.com/linux/debian", "bookworm", "/etc/apt/sources.list.d/docker.list"),
            ]
            .concat(),
        );
        let (d12, d13) = (os("debian", "12", "bookworm"), os("debian", "13", "trixie"));
        let releases = rel::builtin_releases("debian");
        let o = other_release(&d12, &releases, &[], &targets, None).unwrap();
        assert_eq!((o.codename.as_str(), o.newer), ("trixie", true), "Docker's bookworm is not the release");
        assert!(other_release(&d13, &releases, &[], &targets, None).is_none());
        // unstable by its other name, before its lists are here
        let unstable = parse_targets(&line("http://deb.debian.org/debian", "unstable", "/etc/apt/sources.list"));
        assert_eq!(other_release(&d13, &releases, &[], &unstable, None).unwrap().codename, "sid");
        assert_eq!(
            rename_command(&unstable, &[], &d13, "sid", "trixie").as_deref(),
            Some("sudo sed -i 's/\\bunstable\\b/trixie/g' /etc/apt/sources.list")
        );
        // a line of the own release is still there: a mix, which base-files decides once the lists are here
        let mixed = parse_targets(&line("http://deb.debian.org/debian", "bookworm", "/etc/apt/sources.list"));
        assert!(other_release(&d12, &releases, &[], &[targets.clone(), mixed].concat(), None).is_none());

        assert_eq!(
            rename_command(&targets, &[], &d12, "trixie", "bookworm").as_deref(),
            Some("sudo sed -i 's/\\btrixie\\b/bookworm/g' /etc/apt/sources.list /etc/apt/sources.list.d/updates.list")
        );
        let alias = parse_targets(&line("http://deb.debian.org/debian", "stable", "/etc/apt/sources.list"));
        assert!(rename_command(&alias, &[], &d12, "trixie", "bookworm").is_none(), "nothing to replace in `stable`");
    }

    #[test]
    fn test_security_fix_behind_a_later_update() {
        // F12: noble-updates has a later version than noble-security, and apt only names the later one
        let sources = parse_policy_sources(
            " 500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages\n     release v=24.04,o=Ubuntu,a=noble-security,n=noble,l=Ubuntu,c=main,b=amd64\n     origin security.ubuntu.com\n 500 http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages\n     release v=24.04,o=Ubuntu,a=noble-updates,n=noble,l=Ubuntu,c=main,b=amd64\n     origin archive.ubuntu.com\n",
        );
        let policy = "libsystemd0:\n  Installed: 255.4-1ubuntu8\n  Candidate: 255.4-1ubuntu8.12\n  Version table:\n     255.4-1ubuntu8.12 500\n        500 http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages\n     255.4-1ubuntu8.8 500\n        500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages\n *** 255.4-1ubuntu8 500\n        500 http://archive.ubuntu.com/ubuntu noble/main amd64 Packages\n        100 /var/lib/dpkg/status\n";
        let table = &parse_version_tables(policy)[0];
        assert!(table.gains_fix("255.4-1ubuntu8.12", &sources, "noble"));
        assert!(!table.gains_fix("255.4-1ubuntu8.12", &sources, "jammy") && !table.gains_fix("9.9", &sources, "noble"));
        // the fix is in already: the later update is a normal one
        let patched = policy.replace("Installed: 255.4-1ubuntu8\n", "Installed: 255.4-1ubuntu8.8\n");
        assert!(!parse_version_tables(&patched)[0].gains_fix("255.4-1ubuntu8.12", &sources, "noble"));
    }

    #[test]
    fn test_built_for_an_older_release() {
        let d13 = os("debian", "13", "trixie");
        assert_eq!(built_for_older("1:9.2p1-2+deb12u7", &d13).as_deref(), Some("12"));
        assert_eq!(built_for_older("3.0.17-1~deb12u3", &d13).as_deref(), Some("12"));
        for v in ["257.9-1~deb13u1", "1:10.0p1-7+deb13u2", "5:27.5.1-1~debian.12~bookworm", "2.12", "1.0-1+deb1u1"] {
            assert_eq!(built_for_older(v, &d13), None, "{}", v);
        }
        let noble = os("ubuntu", "24.04", "noble");
        assert_eq!(built_for_older("8.9p1-3ubuntu0.22.04.3", &noble).as_deref(), Some("22.04"));
        assert_eq!(built_for_older("29.1.3-0ubuntu3~22.04.2", &noble).as_deref(), Some("22.04"));
        for v in ["1:9.6p1-3ubuntu13.5", "2.42.12+dfsg-0ubuntu0.24.04.2", "1.0~rc1-2", "2.39-0ubuntu8.6"] {
            assert_eq!(built_for_older(v, &noble), None, "{}", v);
        }
    }

    #[test]
    fn test_sources_never_downloaded() {
        let targets = parse_targets(
            "http://repo.invalid/debian|stable|/var/lib/apt/lists/repo.invalid_debian_dists_stable_main_binary-amd64_Packages|/etc/apt/sources.list.d/dead.list:1
http://repo.invalid/debian|stable|/var/lib/apt/lists/repo.invalid_debian_dists_stable_main_binary-all_Packages|/etc/apt/sources.list.d/dead.list:1
http://deb.debian.org/debian|trixie|/var/lib/apt/lists/deb.debian.org_debian_dists_trixie_main_binary-amd64_Packages|/etc/apt/sources.list.d/debian.sources:1
http://deb.debian.org/debian-security|trixie-security|/var/lib/apt/lists/deb.debian.org_debian-security_dists_trixie-security_main_binary-amd64_Packages|/etc/apt/sources.list.d/debian.sources:2
file:/repo|./|/var/lib/apt/lists/_repo_._Packages|/etc/apt/sources.list.d/local.list:1
",
        );
        assert_eq!(targets.len(), 5);
        let files: Vec<String> = [
            "deb.debian.org_debian_dists_trixie_InRelease",
            "deb.debian.org_debian_dists_trixie_main_binary-amd64_Packages.lz4",
            "_repo_._Release",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let missing = never_downloaded(&targets, &files);
        let names: Vec<&str> = missing.iter().map(|t| t.suite.as_str()).collect();
        assert_eq!(names, ["stable", "trixie-security"], "{:?}", missing);
        assert_eq!(missing[0].entry, "/etc/apt/sources.list.d/dead.list");
    }

    #[test]
    fn test_whose_source_it_is() {
        let d = os("debian", "13", "trixie");
        let known = parse_policy_sources(POLICY);
        let ours = |uri: &str, suite: &str| from_distribution(uri, suite, &known, &d);
        assert!(ours("http://deb.debian.org/debian-security", "trixie-security"));
        assert!(ours("http://security.debian.org", "trixie-security") && ours("http://mirror.example.com/debian", "trixie"));
        assert!(ours("http://mirror.example.com/debian/packages", "trixie-updates"));
        assert!(ours("mirror+file:/etc/apt/mirrors/debian-security.list", "trixie-security"));
        assert!(!ours("https://download.docker.com/linux/debian", "trixie"), "Docker's path ends like a mirror's");
        assert!(!ours("https://packages.example.com/debian/13/prod", "trixie") && !ours("https://repo.example.com/apt", "stable"));
        assert!(security_suite("http://security.debian.org/debian-security", "bullseye-security"));
        assert!(!security_suite("http://deb.debian.org/debian", "trixie-updates"));
    }

    #[test]
    fn test_list_dates() {
        assert_eq!(parse_release_date("Thu, 24 Dec 2026 08:15:53 UTC"), sys::parse_iso_epoch("2026-12-24T08:15:53Z"));
        assert_eq!(parse_release_date("Thu, 24 Dec 2026  3:13:03 UTC"), sys::parse_iso_epoch("2026-12-24T03:13:03Z"));
        assert_eq!(parse_release_date("2026-12-24"), None);
        let list = |suite: &str, code: &str, label: &str, date: &str| {
            parse_list_header(&format!(
                "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nOrigin: Debian\nLabel: {}\nSuite: {}\nCodename: {}\nDate: {}\nSHA256:\n",
                label, suite, code, date
            ))
        };
        let now = sys::parse_iso_epoch("2026-12-24T12:00:00Z").unwrap();
        // F9: 20 days without a successful download; the release's own list is old in any case
        let lists = vec![
            list("stable", "trixie", "Debian", "Sat, 14 Nov 2026 09:00:00 UTC"),
            list("stable-updates", "trixie-updates", "Debian", "Thu, 24 Dec 2026 02:14:00 UTC"),
            list("stable-security", "trixie-security", "Debian-Security", "Fri, 04 Dec 2026 02:14:00 UTC"),
        ];
        assert_eq!(published_days(&lists, "trixie", now), (Some(0), Some(20)));
        assert_eq!(published_days(&lists[..1], "trixie", now), (None, None), "a point release every two months proves nothing");
        assert_eq!(published_days(&lists, "bookworm", now), (None, None));
    }

    /// Debian 12, one third-party source without a DNS entry; Debian itself answered.
    const PARTLY: &str = "Hit:1 http://deb.debian.org/debian bookworm InRelease
Get:2 http://deb.debian.org/debian-security bookworm-security InRelease [48.0 kB]
Err:3 https://download.docker.com/linux/debian bookworm InRelease
  Could not resolve 'download.docker.com'
Reading package lists...
E: Failed to fetch https://download.docker.com/linux/debian/dists/bookworm/InRelease  Could not resolve 'download.docker.com'
E: Some index files failed to download. They have been ignored, or old ones used instead.
";

    #[test]
    fn test_refresh_that_partly_failed() {
        let r = parse_refresh(true, PARTLY);
        assert!(r.any_ok && !r.complete() && r.blocked.is_none());
        assert_eq!(r.failed.len(), 1, "{:?}", r.failed);
        assert_eq!(r.failed[0].display(), "bookworm from download.docker.com");
        assert_eq!(r.failed[0].why, "its name cannot be resolved (DNS, or no network)");
        assert!(parse_refresh(false, "Hit:1 http://deb.debian.org/debian bookworm InRelease\n").complete());

        // the disc a server was installed from is still among the sources: apt fails every time because of it
        let disc = "Hit:1 http://deb.debian.org/debian bookworm InRelease
Ign:2 cdrom://[Debian GNU/Linux 12.5.0 _Bookworm_ - Official amd64 NETINST with firmware 20240210-11:27] bookworm InRelease
Err:3 cdrom://[Debian GNU/Linux 12.5.0 _Bookworm_ - Official amd64 NETINST with firmware 20240210-11:27] bookworm Release
  Please use apt-cdrom to make this CD-ROM recognized by APT. apt-get update cannot be used to add new CD-ROMs
E: The repository 'cdrom://[Debian GNU/Linux 12.5.0 _Bookworm_ - Official amd64 NETINST with firmware 20240210-11:27] bookworm Release' does not have a Release file.
";
        let r = parse_refresh(true, disc);
        assert!(r.any_ok && r.failed.len() == 1, "{:?}", r);
        assert_eq!(r.failed[0].display(), "bookworm from an installation disc (cdrom)");
        assert!(r.failed[0].why.contains("Take its line (deb cdrom:…) out of the apt sources"), "{:?}", r.failed);
        assert!(!from_distribution(&r.failed[0].uri, "bookworm", &[], &os("debian", "12", "bookworm")), "no reason for exit code 1");
    }

    #[test]
    fn test_refresh_that_failed() {
        // no network at all: apt alone would end with exit code 0 here
        let none = parse_refresh(
            true,
            "Err:1 http://deb.debian.org/debian bookworm InRelease\n  Could not connect to 127.0.0.1:9 (127.0.0.1). - connect (111: Connection refused)\nErr:2 http://deb.debian.org/debian-security bookworm-security InRelease\n  Could not connect\nE: Failed to fetch http://deb.debian.org/debian/dists/bookworm/InRelease  Could not connect to 127.0.0.1:9 (127.0.0.1). - connect (111: Connection refused)\nE: Failed to fetch http://deb.debian.org/debian-security/dists/bookworm-security/InRelease  Unable to connect to 127.0.0.1:9:\nE: Some index files failed to download. They have been ignored, or old ones used instead.\n",
        );
        assert!(!none.any_ok && none.failed.len() == 2, "{:?}", none);
        assert_eq!(none.failed[0].why, "it cannot be reached");
        // a signature that no longer verifies: apt had an answer (Get:), then took it back (Err: with the same number)
        let key = parse_refresh(
            true,
            "Get:1 http://deb.debian.org/debian trixie InRelease [140 kB]\nErr:1 http://deb.debian.org/debian trixie InRelease\n  Sub-process /usr/bin/sqv returned an error code (1), error message is: Missing key 41587F7DB8C774BCCF131416762F67A0B2C39DE4, which is needed to verify signature.\nW: OpenPGP signature verification failed: http://deb.debian.org/debian trixie InRelease: …\nE: The repository 'http://deb.debian.org/debian trixie InRelease' is not signed.\n",
        );
        assert!(!key.any_ok, "{:?}", key);
        assert_eq!(
            (key.failed[0].suite.as_str(), key.failed[0].why.as_str()),
            ("trixie", "it is not signed with a key this server trusts")
        );
        // apt did not get to the sources
        let locked = parse_refresh(
            true,
            "Reading package lists...\nE: Could not get lock /var/lib/apt/lists/lock. It is held by process 3319 (python3)\nE: Unable to lock directory /var/lib/apt/lists/\n",
        );
        assert_eq!(locked.blocked.as_deref(), Some("Could not get lock /var/lib/apt/lists/lock. It is held by process 3319 (python3)"));
        let broken = parse_refresh(
            true,
            "E: Malformed entry 1 in list file /etc/apt/sources.list.d/vendor.list (Suite)\nE: The list of sources could not be read.\n",
        );
        assert_eq!(broken.blocked.as_deref(), Some("Malformed entry 1 in list file /etc/apt/sources.list.d/vendor.list (Suite)"));
    }

    #[test]
    fn test_refresh_with_a_failing_script() {
        // Debian 13, `APT::Update::Post-Invoke-Success {"exit 3";};`: every list is refreshed, and apt ends with exit code 100
        let answered = "Hit:1 http://deb.debian.org/debian trixie InRelease\nHit:2 http://deb.debian.org/debian-security trixie-security InRelease\nReading package lists...\n";
        let error = "E: Problem executing scripts APT::Update::Post-Invoke-Success 'exit 3'\nE: Sub-process returned an error code\n";
        let r = parse_refresh(true, &format!("{}{}", answered, error));
        assert!(r.any_ok && r.complete(), "the lists are there: {:?}", r);
        assert_eq!(r.script.as_deref(), Some("APT::Update::Post-Invoke-Success 'exit 3'"));
        // a source that is down as well: both are said
        let r = parse_refresh(true, &format!("{}{}", PARTLY, error));
        assert!(r.failed.len() == 1 && r.blocked.is_none() && r.script.is_some(), "{:?}", r);
        // no source answered, or apt failed at something else too: the script is not the reason to go on
        assert!(parse_refresh(true, error).blocked.is_some_and(|e| e.starts_with("Problem executing scripts")));
        let r = parse_refresh(true, &format!("{}{}E: The package lists or status file could not be parsed or opened.\n", answered, error));
        assert_eq!(r.blocked.as_deref(), Some("The package lists or status file could not be parsed or opened."));
        assert!(parse_refresh(false, answered).script.is_none());
    }

    #[test]
    fn test_reasons_in_plain_words() {
        let why = |line: &str| parse_refresh(true, line).failed.first().cloned().unwrap();
        let f = why("E: The repository 'http://deb.debian.org/vendor-gone nosuch Release' does not have a Release file.\n");
        assert!(f.why.starts_with("it has nothing for this release (404 Not Found)"), "{}", f.why);
        let f = why(
            "E: Release file for http://deb.debian.org/debian/dists/x/InRelease is expired (invalid since 84d 3h 46min 30s). Updates for this repository will not be applied.\n",
        );
        assert!(f.uri == "http://deb.debian.org/debian" && f.suite == "x" && f.why.starts_with("its lists are too old"), "{:?}", f);
        let f =
            why("E: Repository 'http://deb.debian.org/debian stable InRelease' changed its 'Codename' value from 'trixie' to 'forky'\n");
        assert_eq!(f.why, "the name in the source now means another release (trixie → forky)");
        let f = why(
            "E: Failed to fetch http://deb.debian.org/debian/dists/trixie/main/binary-amd64/Packages  404  Not Found [IP: 151.101.2.132 80]\n",
        );
        assert_eq!((f.suite.as_str(), f.why.starts_with("it has nothing")), ("trixie", true));
        let f = why(
            "E: Failed to fetch mirror+file:/etc/apt/mirrors/s.list/dists/bookworm-security/InRelease  Could not resolve 'no-such-host.invalid'\n",
        );
        assert_eq!((f.uri.as_str(), f.suite.as_str()), ("mirror+file:/etc/apt/mirrors/s.list", "bookworm-security"));
        let f = why("E: Failed to fetch file:/repo/./InRelease  File not found\n");
        assert_eq!((f.uri.as_str(), f.suite.as_str(), f.why.as_str()), ("file:/repo", "./", "File not found"));
    }
}

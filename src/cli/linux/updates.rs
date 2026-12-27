/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! `sq linux updates` — pending (security) updates with their version changes and what each one does to the server,
//! reboot-needed detection, unattended-upgrades, the release's support status with a release-upgrade briefing
//! (`release`), and apt cleanup.
//!
//! apt is quiet about most of what goes wrong with updates: a source that can't be reached, a security fix it keeps
//! back or ranks below an older version, sources that already name the next release. So "up to date" is only said when
//! nothing speaks against it (`UpdatesState::doubts`). The parts:
//! - `sources`: where packages come from, how old the lists are, a refresh that notices what failed;
//! - `withheld`: updates that exist but do not come with `upgrade`;
//! - `auto`: is unattended-upgrades really going to install security updates?
//! - `restarts`: Docker, needrestart, services that still run replaced code;
//! - `lock`: who is working on the packages, and why an upgrade failed;
//! - `health`: is the server as well after the upgrade as before?
//!
//! `update` configures unattended-upgrades through the apt drop-in `/etc/apt/apt.conf.d/52sq-auto-upgrades`
//! (read after Debian's `20auto-upgrades` and `50unattended-upgrades`, so its values win).
//!
//! Two different things are called "upgrade":
//! - `upgrade` installs the fixes of the release the server already runs (`apt-get upgrade`): same software versions;
//! - a *release upgrade* (Debian 12 → 13) replaces every package with a new version. sq never runs one: `release`
//!   explains what it changes on this server, checks whether the server is ready, and lists the steps.

mod auto;
mod health;
mod lock;
mod restarts;
mod sources;
mod withheld;

#[cfg(test)]
use super::finding::plain;
use super::sys::{self, Finding, Level, PromptSpec, ValueKind};
use super::unused::{self, Unused};
use super::{docker, history, updates_release as rel};
use crate::{color, util};
use auto::{Auto, Verdict};
use lock::Holder;
use restarts::Needrestart;
pub use restarts::docker_facts;
pub use sources::{AptSource, OtherRelease, Target, display_all};
use sources::{FailedSource, HiddenFix, Pins, VersionTable};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;
#[cfg(test)]
pub use withheld::LoneKernel;
use withheld::Withheld;

pub const DROPIN_PATH: &str = "/etc/apt/apt.conf.d/52sq-auto-upgrades";
const CMD: &str = "sq linux updates";
const FIX_UPDATE: &str = "sq linux updates update";
const FIX_UPGRADE: &str = "sq linux updates upgrade";
pub const FIX_RELEASE: &str = "sq linux updates release";
/// Lets dpkg finish what was cut off. Safe to repeat, and it changes nothing when there is nothing to finish.
pub const FIX_DPKG: &str = "sudo dpkg --configure -a";
const YES_NO: &[&str] = &["yes", "no"];
const LISTS_DIR: &str = "/var/lib/apt/lists";
/// apt's daily job writes this one after every refresh, also when no server answered …
const UPDATE_STAMP: &str = "/var/lib/apt/periodic/update-stamp";
/// … and update-notifier (Ubuntu) this one, when at least one source was refreshed.
const UPDATE_SUCCESS_STAMP: &str = "/var/lib/apt/periodic/update-success-stamp";
/// Package lists older than this (days) say nothing about today's updates.
const LISTS_OLD: i64 = 7;
pub const APT_CACHE_DIR: &str = "/var/cache/apt/archives";
const APT_DIR: &str = "/etc/apt";
/// What apt reads there before it answers anything: a file, a folder, and the endings that count in it (`""`: none).
type AptFiles = (&'static str, &'static str, &'static [&'static str]);
const APT_CONF: AptFiles = ("apt.conf", "apt.conf.d", &["", "conf"]);
const APT_SOURCES: AptFiles = ("sources.list", "sources.list.d", &["list", "sources"]);
const APT_PREFERENCES: AptFiles = ("preferences", "preferences.d", &["", "pref"]);

pub const APT_CLEAN_CMD: &str = "apt-get clean";

/// How many packages of one group the upgrade preview lists before it cuts (`--all` lists every one).
const PREVIEW_LIMIT: usize = 40;

// ---------------------------------------------------------------------------------------------------------------------
// Pending updates
// ---------------------------------------------------------------------------------------------------------------------

/// One package `apt-get upgrade` would install.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Upgrade {
    pub name: String,
    /// The installed version; empty for a package that comes in new (a new kernel, a new dependency).
    pub old: String,
    pub new: String,
    /// It brings a security fix: the new version, or one it replaces, comes from a security archive.
    pub security: bool,
    /// Where the new version comes from, as apt prints it: `Debian-Security:12/oldstable-security`, `Docker:bookworm`.
    pub origin: String,
    /// unattended-upgrades is set up to install from there.
    pub auto: bool,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Pending {
    pub upgrades: Vec<Upgrade>,
    pub kept_back: Vec<String>,
    /// Ubuntu hands updates out to a part of the servers first: these come later.
    pub phased: Vec<String>,
    /// apt could not work out the upgrade (broken dependencies, a source list it can't read): its error message.
    pub error: Option<String>,
}

impl Pending {
    pub fn total(&self) -> usize {
        self.upgrades.len()
    }

    /// Installed packages that get a security fix.
    pub fn security(&self) -> Vec<&Upgrade> {
        self.upgrades.iter().filter(|u| u.security && !u.old.is_empty()).collect()
    }

    /// The other installed packages that get a new version.
    pub fn other(&self) -> Vec<&Upgrade> {
        self.upgrades.iter().filter(|u| !u.security && !u.old.is_empty()).collect()
    }

    /// Packages that come in new: what the others need, and the next kernel. They fix nothing that is installed, wherever
    /// they come from: the package that brings them in tells.
    pub fn fresh(&self) -> Vec<&Upgrade> {
        self.upgrades.iter().filter(|u| u.old.is_empty()).collect()
    }
}

fn names(list: &[&Upgrade]) -> Vec<String> {
    list.iter().map(|u| u.name.clone()).collect()
}

/// `pkg [old] (new Origin:suite [arch]) …` (an `Inst` line without its prefix). Without `[old]` the package is new.
fn parse_inst(rest: &str) -> Option<Upgrade> {
    let name = rest.split_whitespace().next()?.to_string();
    let open = rest.find('(')?;
    let close = open + rest[open..].find(')')?;
    let old = match (rest.find('['), rest.find(']')) {
        (Some(a), Some(b)) if a < b && b < open => rest[a + 1..b].to_string(),
        _ => String::new(),
    };
    let inner = rest[open + 1..close].trim();
    let (new, origin) = inner.split_once(' ').unwrap_or((inner, ""));
    let origin = origin.rfind(" [").map(|i| &origin[..i]).unwrap_or(origin).trim().to_string();
    Some(Upgrade { name, old, new: new.to_string(), security: sources::origin_is_security(&origin), origin, auto: false })
}

/// Parse `apt-get -s upgrade` output: `Inst pkg [old] (new Debian-Security:12/stable-security [amd64])` lines, plus the
/// lists of what stays behind, each an indented block below its header.
pub fn parse_simulation(out: &str) -> Pending {
    const KEPT: &str = "The following packages have been kept back";
    const PHASED: &[&str] = &["The following upgrades have been deferred due to phasing", "Not upgrading yet due to phasing"];
    let mut p = Pending::default();
    let mut block: Option<bool> = None; // which list the indented lines belong to: phased or kept back
    for line in out.lines() {
        if line.starts_with(' ') {
            let words = line.split_whitespace().map(String::from);
            match block {
                Some(true) => p.phased.extend(words),
                Some(false) => p.kept_back.extend(words),
                None => {}
            }
            continue;
        }
        block = if PHASED.iter().any(|h| line.starts_with(h)) { Some(true) } else { line.starts_with(KEPT).then_some(false) };
        if let Some(u) = line.strip_prefix("Inst ").and_then(parse_inst) {
            p.upgrades.push(u);
        }
    }
    p
}

/// Mark the updates that bring a security fix although apt does not say so. It names only the source of the version it
/// installs: a fix from the security archive disappears behind a later regular update of the same package.
fn mark_security(list: &mut [Upgrade], tables: &[VersionTable], sources: &[AptSource], codename: &str) {
    for u in list.iter_mut().filter(|u| !u.security) {
        u.security = tables.iter().find(|t| t.name == u.name).is_some_and(|t| t.gains_fix(&u.new, sources, codename));
    }
}

/// Mark the updates unattended-upgrades is set up to install: their version comes from a source its patterns name.
fn mark_automatic(list: &mut [Upgrade], tables: &[VersionTable], sources: &[AptSource], auto: &Auto, os: &sys::OsRelease) {
    for u in list.iter_mut() {
        let row = tables.iter().find(|t| t.name == u.name).and_then(|t| t.rows.iter().find(|r| r.version == u.new));
        u.auto = row.is_some_and(|r| r.from(sources).any(|s| auto.installs_from(s, os)));
    }
}

/// apt's first error line (`E: Unmet dependencies. …`), without the prefix; the last line when there is none.
pub fn first_apt_error(out: &str) -> String {
    let line = out
        .lines()
        .find_map(|l| l.trim().strip_prefix("E: "))
        .or_else(|| out.lines().rev().map(str::trim).find(|l| !l.is_empty()))
        .unwrap_or("no output");
    let short: String = line.chars().take(200).collect();
    if short.len() < line.len() { format!("{}…", short) } else { short }
}

/// `Key "value";` lines of `apt-config dump` (last assignment wins), the keys in lower case: apt does not care how they
/// are written, and prints the spelling of the first file that has them.
pub fn parse_apt_config(out: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in out.lines() {
        let Some((key, rest)) = line.trim().split_once(' ') else {
            continue;
        };
        let value = rest.trim().trim_end_matches(';').trim_matches('"').to_string();
        map.insert(key.to_ascii_lowercase(), value);
    }
    map
}

/// The value of an option, empty when it is not set.
pub fn apt_option<'a>(config: &'a BTreeMap<String, String>, key: &str) -> &'a str {
    config.get(&key.to_ascii_lowercase()).map(String::as_str).unwrap_or("")
}

/// The entries of an apt list option (`Key:: "value";` lines of `apt-config dump`).
pub fn apt_config_list(out: &str, key: &str) -> Vec<String> {
    let prefix = format!("{}:: ", key);
    out.lines()
        .filter_map(|l| l.trim().split_at_checked(prefix.len()).filter(|(k, _)| k.eq_ignore_ascii_case(&prefix)).map(|(_, v)| v))
        .map(|v| v.trim().trim_end_matches(';').trim_matches('"').to_string())
        .filter(|v| !v.is_empty())
        .collect()
}

/// apt's own reading of a boolean option (`StringToBool`): `1 yes true with on enable` and any non-zero number.
pub fn apt_bool(v: &str) -> bool {
    let v = v.trim().to_ascii_lowercase();
    matches!(v.as_str(), "yes" | "true" | "with" | "on" | "enable") || v.parse::<i64>().is_ok_and(|n| n != 0)
}

/// Compare version-like strings chunk by chunk (numbers numerically): `6.1.0-28-amd64` > `6.1.0-9-amd64`.
pub fn version_cmp(a: &str, b: &str) -> Ordering {
    fn chunks(s: &str) -> Vec<(bool, String)> {
        let mut out: Vec<(bool, String)> = Vec::new();
        for c in s.chars() {
            let digit = c.is_ascii_digit();
            match out.last_mut() {
                Some((d, buf)) if *d == digit => buf.push(c),
                _ => out.push((digit, c.to_string())),
            }
        }
        out
    }
    let (ca, cb) = (chunks(a), chunks(b));
    for (x, y) in ca.iter().zip(cb.iter()) {
        let ord = match (x.0, y.0) {
            (true, true) => {
                let (nx, ny) = (x.1.trim_start_matches('0'), y.1.trim_start_matches('0'));
                nx.len().cmp(&ny.len()).then_with(|| nx.cmp(ny))
            }
            _ => x.1.cmp(&y.1),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    ca.len().cmp(&cb.len())
}

/// Possible flavors of a kernel release, most likely first. `<version>-<abi>-<flavor>` (6.1.0-28-amd64,
/// 6.1.0-rpi7-rpi-v8, 6.13.0-rc1-amd64) drops the ABI; a `+` version (6.12.38+deb13, 6.12.12+bpo, 6.6.20+rpt) has
/// none, and the last part is always kept. A name like `6.12.22-686-pae` is ambiguous (ABI `686`, or flavor
/// `686-pae`): both readings are returned.
pub fn kernel_flavors(release: &str) -> Vec<String> {
    let mut parts = release.split('-');
    let version = parts.next().unwrap_or("");
    let parts: Vec<&str> = parts.collect();
    let letters_digits = |p: &str| {
        let head = p.trim_end_matches(|c: char| c.is_ascii_digit());
        head.len() < p.len() && !head.is_empty() && head.chars().all(|c| c.is_ascii_lowercase())
    };
    let whole = parts.join("-");
    if !version.contains('+') && parts.len() > 1 && (parts[0].starts_with(|c: char| c.is_ascii_digit()) || letters_digits(parts[0])) {
        vec![parts[1..].join("-"), whole]
    } else {
        vec![whole]
    }
}

/// Two kernel releases share a flavor under some reading of their names.
pub fn same_flavor(a: &str, b: &str) -> bool {
    let fb = kernel_flavors(b);
    kernel_flavors(a).iter().any(|f| fb.contains(f))
}

/// Newest `/boot/vmlinuz-*` of the same flavor as the running kernel: a `-cloud-amd64` kernel installed next to the
/// running `-amd64` one (or `-aws` next to `-generic`) is another kernel, not an update waiting for a reboot. Where the
/// running one has an initrd, one without it is not ready to start (`/boot` was full, or its script failed).
pub fn newest_kernel(names: &[String], running: &str) -> Option<String> {
    let has_initrd = |k: &str| names.iter().any(|n| n.strip_prefix("initrd.img-") == Some(k));
    let needs_initrd = has_initrd(running);
    names
        .iter()
        .filter_map(|n| n.strip_prefix("vmlinuz-"))
        .filter(|k| running.is_empty() || same_flavor(k, running))
        .filter(|k| !needs_initrd || has_initrd(k))
        .max_by(|a, b| version_cmp(a, b))
        .map(String::from)
}

// ---------------------------------------------------------------------------------------------------------------------
// What an upgrade does
// ---------------------------------------------------------------------------------------------------------------------

/// Something an upgrade does besides replacing files: a restart, a needed reboot, a version jump. Shown before the
/// "upgrade now?" question, so the admin decides knowing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Impact {
    /// `Warn`: needs a follow-up (a reboot) or can leave something down or changed. `Info`: brief and self-healing.
    pub level: Level,
    pub text: String,
    /// The upgrade is only complete after a reboot.
    pub reboot: bool,
}

/// Facts about this host the notes need.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ImpactCtx {
    pub running_kernel: String,
    /// os-release `VERSION_ID` (`12`).
    pub os_version: String,
    /// `/etc/debian_version` (`12.11`); empty when unknown.
    pub point: String,
    /// `debian`, `ubuntu`: their Docker packages behave differently.
    pub distro: String,
    /// `None`: the daemon runs, but can't be asked. Only loaded when the upgrade touches Docker.
    pub docker: Option<docker::RestartFacts>,
    /// docker.service cannot run without containerd: when that restarts, Docker does too.
    pub docker_requires_containerd: bool,
    pub needrestart: Needrestart,
    /// Packages of the upgrade that will ask for a reboot, besides the kernel and the C library.
    pub reboot_askers: Vec<String>,
    /// New microcode for the processor would be loaded here: no virtual machine, no container.
    pub owns_processor: bool,
}

/// The leading number of a version's upstream part: `5:27.5.1-1~debian.12` → 27, `2.36-9+deb12u15` → 2. `None` when
/// it doesn't start with a number, and for date-like versions (`20230311`, `2024a`): a new date is no new major.
pub fn upstream_major(version: &str) -> Option<u64> {
    let v = version.split_once(':').map(|(_, v)| v).unwrap_or(version);
    let digits: String = v.chars().take_while(char::is_ascii_digit).collect();
    digits.parse::<u64>().ok().filter(|n| *n < 1000)
}

/// `(old major, new major)` when an upgrade moves to a new major version.
pub fn major_change(u: &Upgrade) -> Option<(u64, u64)> {
    let (a, b) = (upstream_major(&u.old)?, upstream_major(&u.new)?);
    (b > a).then_some((a, b))
}

/// `linux-image-6.1.0-37-amd64` → `6.1.0-37-amd64`; `None` for the meta package (`linux-image-amd64`) and debug images.
pub fn kernel_release_of(pkg: &str) -> Option<&str> {
    let rel = pkg.strip_prefix("linux-image-")?;
    let rel = rel.strip_prefix("unsigned-").unwrap_or(rel);
    (rel.starts_with(|c: char| c.is_ascii_digit()) && !rel.ends_with("-dbg") && !rel.ends_with("-dbgsym")).then_some(rel)
}

/// Debian's point release behind a `base-files` version: `12.4+deb12u11` → `12.11`.
pub fn point_release_of(base_files: &str, os_version: &str) -> Option<String> {
    let n = base_files.rsplit_once(&format!("+deb{}u", os_version))?.1;
    (!n.is_empty() && n.chars().all(|c| c.is_ascii_digit())).then(|| format!("{}.{}", os_version, n))
}

/// Who published an upgrade, from apt's origin text (`Docker:bookworm` → `Docker`); `None` for the distribution's own.
fn third_party(origin: &str) -> Option<String> {
    let first = origin.split(',').next().unwrap_or("").trim();
    let who = first.split(':').next().unwrap_or("").trim();
    if ["Debian", "Ubuntu", "Raspbian", "Raspberry", "Freexian"].iter().any(|d| who.starts_with(d)) {
        return None;
    }
    Some(if sources::unnamed(who) { "an unnamed source".to_string() } else { who.to_string() })
}

fn matching<'a>(p: &'a Pending, globs: &[&str]) -> Vec<&'a Upgrade> {
    p.upgrades.iter().filter(|u| !u.old.is_empty() && globs.iter().any(|g| sys::wildcard_match(g, &u.name))).collect()
}

fn listed(items: &[String], max: usize) -> String {
    let shown: Vec<&str> = items.iter().take(max).map(String::as_str).collect();
    if items.len() > shown.len() { format!("{}, … (+{})", shown.join(", "), items.len() - shown.len()) } else { shown.join(", ") }
}

const DATABASES: &[&str] =
    &["postgresql-[0-9]*", "mariadb-server*", "mysql-server*", "redis-server", "valkey-server", "mongodb-org-server", "mongod"];
const WEB_SERVERS: &[&str] =
    &["nginx", "nginx-core", "nginx-full", "nginx-light", "nginx-extras", "apache2", "haproxy", "caddy", "varnish"];
const TLS_LIBS: &[&str] = &["libssl[0-9]*", "libgnutls30*"];

/// Shared libraries among the upgrades (by Debian's naming: `libssl3`, `zlib1g`), without the C library, which has a
/// note of its own. Replacing one restarts nothing: every process that loaded it keeps the old copy.
pub fn updated_libraries(p: &Pending) -> Vec<String> {
    p.upgrades
        .iter()
        .filter(|u| {
            !u.old.is_empty()
                && (u.name.starts_with("lib") || u.name.starts_with("zlib"))
                && !u.name.starts_with("libc6")
                && u.name != "libc-bin"
        })
        .map(|u| u.name.clone())
        .collect()
}

/// What installing these upgrades does to the running server, most important first.
pub fn impacts(p: &Pending, ctx: &ImpactCtx) -> Vec<Impact> {
    let mut out: Vec<Impact> = Vec::new();
    let mut push = |level: Level, reboot: bool, text: String| out.push(Impact { level, text, reboot });

    // --- kernel: a new one is installed next to the running one and only runs after a reboot
    let kernels: Vec<(&Upgrade, &str)> = p.upgrades.iter().filter_map(|u| kernel_release_of(&u.name).map(|r| (u, r))).collect();
    let new_kernels: Vec<String> = kernels
        .iter()
        .filter(|(u, r)| u.old.is_empty() && (ctx.running_kernel.is_empty() || same_flavor(r, &ctx.running_kernel)))
        .map(|(_, r)| r.to_string())
        .collect();
    if !new_kernels.is_empty() {
        let running = if ctx.running_kernel.is_empty() { String::new() } else { format!(" (running now: {})", ctx.running_kernel) };
        push(
            Level::Warn,
            true,
            format!(
                "new kernel {}{}: it is installed next to the running one and starts at the next reboot. Until you reboot, the \
                 server keeps running the old kernel, without its fixes",
                new_kernels.join(", "),
                running
            ),
        );
    }
    if let Some((u, _)) = kernels.iter().find(|(u, r)| !u.old.is_empty() && *r == ctx.running_kernel) {
        push(
            Level::Warn,
            true,
            format!(
                "the running kernel ({}) is replaced in place ({} → {}): it takes effect after a reboot, and kernel modules \
                 that are not loaded yet may fail to load until then. Reboot soon after",
                ctx.running_kernel, u.old, u.new
            ),
        );
    }

    // --- libc: everything links it
    let libs = updated_libraries(p);
    let libc = !matching(p, &["libc6"]).is_empty();
    if libc {
        let restart = if ctx.needrestart == Needrestart::Restarts {
            "most services are restarted right after it (see needrestart below), but not systemd, dbus, Docker and your session. \
             A reboot afterwards makes everything use the fix"
        } else {
            "running services keep the old code in memory until they restart. A reboot afterwards is the simple way to make \
             everything use the fix"
        };
        push(Level::Warn, true, format!("libc6, the C library every program uses, is updated: {}", restart));
    }

    // --- what else only a reboot brings into use
    if !ctx.reboot_askers.is_empty() {
        let (are, they, ask) = if ctx.reboot_askers.len() == 1 { ("is", "the package", "asks") } else { ("are", "the packages", "ask") };
        push(
            Level::Warn,
            true,
            format!(
                "{} {} updated: what runs now keeps using the old version, so {} {} for a reboot",
                listed(&ctx.reboot_askers, 4),
                are,
                they,
                ask
            ),
        );
    }
    let microcode = matching(p, restarts::MICROCODE);
    if ctx.owns_processor && !microcode.is_empty() {
        push(
            Level::Warn,
            true,
            format!(
                "new microcode for the processor ({}): it is loaded at the next boot, and its fixes are missing until then",
                listed(&names(&microcode), 2)
            ),
        );
    }

    // --- Docker
    if let Some((level, text)) = restarts::docker_note(p, ctx) {
        push(level, false, text);
    }

    // --- a new major version of anything
    let majors: Vec<String> = p
        .upgrades
        .iter()
        .filter(|u| kernel_release_of(&u.name).is_none())
        .filter_map(|u| major_change(u).map(|(a, b)| format!("{} {} → {}", u.name, a, b)))
        .collect();
    if !majors.is_empty() {
        push(
            Level::Warn,
            false,
            format!(
                "new major version: {}. A major version can change behavior, configuration or data formats: read its release \
                 notes before you say yes. To leave a package out of this and later upgrades: sudo apt-mark hold <package>",
                listed(&majors, 6)
            ),
        );
    }

    // --- services that restart
    let dbs = matching(p, DATABASES);
    if !dbs.is_empty() {
        push(
            Level::Info,
            false,
            format!(
                "database server is updated ({}): it restarts, connections drop for a few seconds and applications must reconnect",
                listed(&names(&dbs), 4)
            ),
        );
    }
    let web = matching(p, WEB_SERVERS);
    if !web.is_empty() {
        push(Level::Info, false, format!("web server is updated ({}): it restarts, requests fail for a moment", listed(&names(&web), 4)));
    }
    if !matching(p, &["openssh-server"]).is_empty() {
        push(
            Level::Info,
            false,
            "OpenSSH server is updated: sshd restarts. Your open session stays connected; new logins use the new version".to_string(),
        );
    }
    if !libs.is_empty() {
        let tls = if matching(p, TLS_LIBS).is_empty() { "" } else { ", the TLS library among them" };
        let then = match ctx.needrestart {
            Needrestart::Off => {
                ": nothing restarts by itself, so running services keep the old code in memory until they restart. After the \
                 upgrade sq lists the services that still run it"
            }
            Needrestart::Asks | Needrestart::Restarts => "",
        };
        push(
            Level::Info,
            false,
            format!(
                "{} updated ({}){}{}",
                if libs.len() == 1 { "a library is".to_string() } else { format!("{} libraries are", libs.len()) },
                listed(&libs, 4),
                tls,
                then
            ),
        );
    }
    if libc || !libs.is_empty() {
        match ctx.needrestart {
            Needrestart::Restarts => push(
                Level::Info,
                false,
                "needrestart restarts the services that use a replaced library when apt has finished, without asking: databases and \
                 web servers too, but not Docker, dbus or the network. That is its setting here (the default of Ubuntu since \
                 24.04). To only get a list: $nrconf{restart} = 'l'; in a file in /etc/needrestart/conf.d"
                    .to_string(),
            ),
            Needrestart::Asks => push(
                Level::Info,
                false,
                "needrestart asks at the end which services to restart, so that they use the new libraries: each one you choose is \
                 away for a moment"
                    .to_string(),
            ),
            Needrestart::Off => {}
        }
    }
    if !matching(p, &["systemd"]).is_empty() {
        push(Level::Info, false, "systemd is updated: it re-executes itself in place, services keep running".to_string());
    }

    // --- a point release
    if let Some(base) = p.upgrades.iter().find(|u| u.name == "base-files")
        && let Some(new_point) = point_release_of(&base.new, &ctx.os_version)
        && new_point != ctx.point
    {
        let from = if ctx.point.is_empty() { String::new() } else { format!("{} → ", ctx.point) };
        push(
            Level::Info,
            false,
            format!(
                "this is a point release: {}{}. Still the same release, with the fixes collected since the last one; it is not \
                 a release upgrade",
                from, new_point
            ),
        );
    }

    // --- where it comes from, what comes in new
    let mut vendors: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for u in &p.upgrades {
        if let Some(who) = third_party(&u.origin) {
            vendors.entry(who).or_default().push(u.name.clone());
        }
    }
    if !vendors.is_empty() {
        let parts: Vec<String> = vendors.iter().map(|(who, pkgs)| format!("{} ({})", listed(pkgs, 4), who)).collect();
        push(Level::Info, false, format!("from third-party sources, not tested by your distribution: {}", parts.join("; ")));
    }
    let fresh: Vec<String> =
        p.upgrades.iter().filter(|u| u.old.is_empty() && kernel_release_of(&u.name).is_none()).map(|u| u.name.clone()).collect();
    if !fresh.is_empty() {
        push(Level::Info, false, format!("{} package(s) come in new, as dependencies: {}", fresh.len(), listed(&fresh, 6)));
    }
    out
}

/// `name  old → new` rows of one group, at most `limit` of them.
fn upgrade_rows(list: &[&Upgrade], width: usize, limit: usize) -> Vec<String> {
    let mut rows: Vec<String> = list
        .iter()
        .take(limit)
        .map(|u| {
            let change = if u.old.is_empty() {
                format!("{} {}", color::cyan("new"), u.new)
            } else if major_change(u).is_some() {
                format!("{} → {}", u.old, color::yellow(&u.new))
            } else {
                format!("{} → {}", u.old, u.new)
            };
            format!("    {:<width$}  {}", u.name, change, width = width)
        })
        .collect();
    if list.len() > limit {
        rows.push(color::gray(&format!("    … and {} more (list them all: {} upgrade --dry-run --all)", list.len() - limit, CMD)));
    }
    rows
}

/// The upgrade preview: every package with its version change (security first), then what the upgrade does.
pub fn render_preview(p: &Pending, ctx: &ImpactCtx, limit: usize) -> Vec<String> {
    let (security, other, fresh) = (p.security(), p.other(), p.fresh());
    let mut lines = vec![format!(
        "{} package(s) to upgrade: {} security · {} other{}",
        color::bold_green(&p.total().to_string()),
        if security.is_empty() { "0".to_string() } else { color::red(&security.len().to_string()) },
        other.len(),
        if fresh.is_empty() { String::new() } else { format!(" · {} new", fresh.len()) }
    )];
    let width = p.upgrades.iter().map(|u| u.name.chars().count()).max().unwrap_or(0).min(36);
    for (label, list) in [("security", &security), ("other", &other), ("new, for the ones above", &fresh)] {
        if !list.is_empty() {
            lines.push(format!("  {}", if label == "security" { color::red(label) } else { color::gray(label) }));
            lines.extend(upgrade_rows(list, width, limit));
        }
    }

    let notes = impacts(p, ctx);
    lines.push(String::new());
    lines.push(color::bold_green("what this upgrade does"));
    if notes.is_empty() {
        lines.push(format!("  {} replaces the files of these packages; nothing restarts that sq knows of", color::gray("·")));
    }
    for n in &notes {
        let mark = if n.level >= Level::Warn { color::yellow("⚠") } else { color::gray("·") };
        lines.extend(sys::bullet(2, &mark, &n.text));
    }
    lines.push(if notes.iter().any(|n| n.reboot) {
        format!("  {} {}", color::gray("after it:"), color::yellow("reboot the server (sudo reboot) to finish"))
    } else if !updated_libraries(p).is_empty() {
        format!("  {} no reboot is needed for it; sq lists the services that still run old code", color::gray("after it:"))
    } else {
        format!("  {} no reboot needed", color::gray("after it:"))
    });
    lines
}

// ---------------------------------------------------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UpdatesState {
    pub os: sys::OsRelease,
    /// `/etc/debian_version` (`12.11`): the point release.
    pub point: String,
    pub releases: Vec<rel::Release>,
    pub pending: Pending,
    /// Updates that exist but do not come with `upgrade`.
    pub withheld: Withheld,
    /// Packages left half-installed or not configured (what `dpkg --audit` reports).
    pub audit: Vec<String>,
    /// `/var/lib/dpkg/updates` has entries: a dpkg run was cut off, or is still running.
    pub dpkg_interrupted: bool,
    /// Another tool installs or removes packages right now: what looks half-done is simply not done yet.
    pub holder: Option<Holder>,
    /// Where apt gets packages from, as it knows from the lists it has.
    pub sources: Vec<AptSource>,
    /// What the source files name, downloaded or not.
    pub targets: Vec<Target>,
    /// Those of them that were never downloaded.
    pub missing: Vec<Target>,
    /// How old the newest package lists are, in days; `None` when there are none.
    pub lists_age_days: Option<i64>,
    /// The same for the security archive of this release.
    pub security_lists_age_days: Option<i64>,
    /// The lists are old although apt tried to refresh them in the last days.
    pub refresh_fails: bool,
    /// Files only root may read: apt left them out of its answers here, or gave none (its lists).
    pub unread: Vec<String>,
    /// Security fixes apt has in its lists but does not offer.
    pub hidden: Vec<HiddenFix>,
    /// apt ranks the security archive below the release: (its priority, that of the release).
    pub ranked_below: Option<(i32, i32)>,
    /// What changes apt's ranking; only read when it hides something.
    pub pins: Pins,
    /// The sources lead to another release than the installed one.
    pub other: Option<OtherRelease>,
    pub running_kernel: String,
    pub newest_kernel: Option<String>,
    /// Packages listed in /run/reboot-required.pkgs (or `["(unknown)"]` when only the flag file exists).
    pub reboot_required_by: Vec<String>,
    /// Services still running code an update replaced; `None` without root.
    pub stale: Option<restarts::Stale>,
    /// containerd is one of them, and Docker restarts whenever it does.
    pub docker_with_containerd: bool,
    /// What a restart does to the containers; only asked for when something has to restart.
    pub docker: Option<docker::RestartFacts>,
    pub auto: Auto,
    pub unused: Unused,
    /// apt could not work out what is unused: then `unused` is empty, but that says nothing.
    pub unused_unknown: bool,
    pub apt_cache: Option<u64>,
    pub dropin: Option<String>,
    pub today: i64,
}

impl UpdatesState {
    pub fn reboot_needed(&self) -> bool {
        !self.reboot_required_by.is_empty() || self.kernel_outdated()
    }

    fn kernel_outdated(&self) -> bool {
        self.newest_kernel
            .as_ref()
            .is_some_and(|n| !self.running_kernel.is_empty() && version_cmp(n, &self.running_kernel) == Ordering::Greater)
    }

    /// An installation was cut off, and nobody is working on it.
    pub fn broken(&self) -> bool {
        self.holder.is_none() && (self.dpkg_interrupted || !self.audit.is_empty())
    }

    fn support(&self) -> Option<rel::Support> {
        rel::current_support(&self.os, &self.releases, self.today, rel::has_paid_source(&self.sources))
    }

    fn supported(&self) -> bool {
        matches!(self.support(), Some(rel::Support::Full(_) | rel::Support::Lts(_) | rel::Support::Paid(_)))
    }

    /// No source brings this release's security fixes. Not said when apt can't tell its sources.
    fn lacks_security_source(&self) -> bool {
        let known = self.sources.iter().any(|s| s.security() && s.of_release(&self.os.version_codename));
        let named = self.targets.iter().any(|t| self.security_target(t));
        self.supported() && self.pending.error.is_none() && self.other.is_none() && self.unread.is_empty() && !known && !named
    }

    /// apt can tell which updates are security fixes: it has a recent list of this release's security archive.
    fn knows_security(&self) -> bool {
        let known = self.sources.iter().any(|s| s.security() && s.of_release(&self.os.version_codename));
        known && self.security_lists_age_days.is_none_or(|d| d <= LISTS_OLD)
    }

    /// The other way a security fix comes: Ubuntu puts each of them into `noble-updates` as well, without saying that it is
    /// one. Debian has no such way, there a fix only comes again with a point release.
    fn second_way(&self) -> Option<&AptSource> {
        let updates = |s: &&AptSource| s.updates() && s.official() && !s.paid() && s.of_release(&self.os.version_codename);
        self.sources.iter().find(updates).filter(|_| rel::distro(&self.os) == Some(rel::Distro::Ubuntu))
    }

    fn security_target(&self, t: &Target) -> bool {
        sources::security_suite(&t.uri, &t.suite) && self.own_target(t)
    }

    /// How old the package lists are, and what is in them, can't be told.
    fn lists_locked(&self) -> bool {
        self.unread.iter().any(|f| f == LISTS_DIR)
    }

    fn own_target(&self, t: &Target) -> bool {
        sources::from_distribution(&t.uri, &t.suite, &self.sources, &self.os)
    }

    /// Why "nothing is pending" does not mean "up to date" here. Empty: it does.
    pub fn doubts(&self) -> Vec<String> {
        let mut out = self.gaps();
        out.extend(self.withheld.kernel.as_ref().map(|k| k.doubt()));
        if self.other.is_none() && matches!(self.support(), Some(rel::Support::Ended(_))) {
            out.push("this release gets no more security updates".to_string());
        }
        out
    }

    /// Updates of this release that can be missing although nothing is pending.
    pub fn gaps(&self) -> Vec<String> {
        if let Some(o) = &self.other {
            return vec![format!("the apt sources name another release ({})", o.codename)];
        }
        let mut out = Vec::new();
        if !self.unread.is_empty() {
            out.push(format!("only root may read {}", listed(&self.unread, 2)));
        }
        match self.lists_age_days {
            None if self.lists_locked() => {}
            None => out.push("the package lists were never downloaded".to_string()),
            Some(days) if days > LISTS_OLD => out.push(format!("the package lists are {} days old", days)),
            Some(_) if self.security_lists_age_days.is_some_and(|d| d > LISTS_OLD) => {
                out.push(format!("the list of the security archive is {} days old", self.security_lists_age_days.unwrap_or(0)))
            }
            Some(_) => {}
        }
        if self.lists_age_days.is_some() {
            let missing: Vec<String> = self.missing.iter().filter(|t| self.own_target(t)).map(|t| t.suite.clone()).collect();
            if !missing.is_empty() {
                out.push(format!("the list of {} was never downloaded", listed(&missing, 3)));
            }
        }
        if self.lacks_security_source() && self.second_way().is_none() {
            out.push("no security archive is among the apt sources".to_string());
        }
        let w = &self.withheld;
        if !self.hidden.is_empty() {
            out.push(format!("{} security fix(es) are hidden by apt's priorities", self.hidden.len()));
        }
        if !w.unfinished.is_empty() {
            out.push(format!("{} package(s) are still those of the release before", w.unfinished.len()));
        } else if !w.kept_fixes.is_empty() {
            out.push(format!("apt keeps {} security fix(es) back", w.kept_fixes.len()));
        }
        if !w.held_fixes().is_empty() {
            out.push(format!("{} package(s) on hold miss a security fix", w.held_fixes().len()));
        }
        out
    }

    /// The command that makes the sources name the release `to` instead of the one they lead to now.
    pub fn rename_sources(&self, to: &str) -> Option<String> {
        let from = &self.other.as_ref()?.codename;
        sources::rename_command(&self.targets, &self.sources, &self.os, from, to)
    }

    /// Why unattended-upgrades brings no security fix although it works.
    fn blocked(&self) -> Option<String> {
        if let Some(o) = &self.other {
            return Some(format!("the apt sources name another release ({}), so it finds nothing for this one", o.codename));
        }
        if matches!(self.support(), Some(rel::Support::Ended(_))) {
            return Some("this release gets no more security updates".to_string());
        }
        if self.broken() || (self.holder.is_none() && self.pending.error.is_some()) {
            return Some("apt can't install anything until the problem above is solved".to_string());
        }
        if self.lacks_security_source() && !self.second_way().is_some_and(|s| self.auto.installs_from(s, &self.os)) {
            return Some("no security archive is among the apt sources".to_string());
        }
        if !self.hidden.is_empty() || self.ranked_below.is_some() {
            return Some("apt's priorities hide the security archive from it".to_string());
        }
        match self.lists_age_days {
            None if !self.lists_locked() => return Some("the package lists were never downloaded".to_string()),
            Some(days) if days > LISTS_OLD => return Some(format!("the package lists are {} days old", days)),
            _ => {}
        }
        if let Some(days) = self.security_lists_age_days.filter(|d| *d > LISTS_OLD) {
            return Some(format!("the list of the security archive is {} days old", days));
        }
        if self.missing.iter().any(|t| self.security_target(t)) {
            return Some("the security archive was never downloaded".to_string());
        }
        (!self.unread.is_empty())
            .then(|| format!("whether it covers every security archive can't be told: only root may read {}", listed(&self.unread, 2)))
    }

    /// `noninteractive`: the upgrade runs with `-y`, so nobody answers questions.
    fn impact_ctx(&self, noninteractive: bool) -> ImpactCtx {
        let docker = restarts::touches_docker(&self.pending);
        ImpactCtx {
            running_kernel: self.running_kernel.clone(),
            os_version: self.os.version_id.clone(),
            point: self.point.clone(),
            distro: self.os.id.clone(),
            docker: docker.then(docker_facts).flatten(),
            docker_requires_containerd: docker && restarts::docker_requires_containerd(),
            needrestart: restarts::load_needrestart(noninteractive),
            reboot_askers: restarts::reboot_askers(&self.pending),
            owns_processor: restarts::owns_processor(),
        }
    }
}

/// The files of one kind apt reads: those in the folder by name, then the single file. That is its order for the
/// configuration, where the last word counts. It skips other endings and odd names (`20auto-upgrades.dpkg-old`,
/// `99local~`): what they say counts for nothing.
fn apt_files(etc: &str, (file, dir, endings): AptFiles) -> Vec<String> {
    let dir = format!("{}/{}", etc, dir);
    let counts = |n: &String| {
        !(n.starts_with('.') || n.ends_with('.'))
            && n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':' | '.'))
            && endings.contains(&n.rsplit_once('.').map_or("", |(_, ending)| ending))
    };
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().to_string()).filter(counts).collect())
        .unwrap_or_default();
    names.sort();
    names.iter().map(|n| format!("{}/{}", dir, n)).chain([format!("{}/{}", etc, file)]).collect()
}

/// The files of apt's configuration the calling user may not read. For apt that is no error: it goes on without them, and
/// what they say (a source, a pin, a setting) is missing from its answer. `lists`: the folder of the package lists, named
/// as a whole when one in it can't be read. Then apt gives no answer at all.
fn root_only_files(etc: &str, lists: &str) -> Vec<String> {
    let denied = |e: &std::io::Error| e.kind() == std::io::ErrorKind::PermissionDenied;
    let mut out = Vec::new();
    for kind in [APT_CONF, APT_SOURCES, APT_PREFERENCES] {
        let dir = format!("{}/{}", etc, kind.1);
        if std::fs::read_dir(&dir).is_err_and(|e| denied(&e)) {
            out.push(dir);
        }
        out.extend(apt_files(etc, kind).into_iter().filter(|p| std::fs::File::open(p).is_err_and(|e| denied(&e))));
    }
    let locked = match std::fs::read_dir(lists) {
        Ok(entries) => {
            let is_list = |p: &std::path::PathBuf| p.to_str().is_some_and(|p| p.ends_with("Release") || p.contains("_Packages"));
            entries.flatten().map(|e| e.path()).filter(is_list).any(|p| std::fs::File::open(p).is_err_and(|e| denied(&e)))
        }
        Err(e) => denied(&e),
    };
    if locked {
        out.push(lists.to_string());
    }
    out
}

/// Ask apt as root, if that needs no password: `(is_err, its answer, or its messages when it fails)`.
fn apt_as_root(cmd: &str) -> Option<(bool, String)> {
    let ask = |script: &str| sys::exec_root_noninteractive(script);
    // `None` is both "it failed" and "root can't be asked": the second question tells
    ask(cmd).map(|out| (false, out)).or_else(|| ask(&format!("{{ {}; }} 2>&1; true", cmd)).map(|messages| (true, messages)))
}

/// Ask apt something: `(is_err, its answer, or its messages when it fails)`. The command can be a pipe. apt reads its
/// files as the calling user; where there is one only root may read, root asks.
pub fn apt_read(cmd: &str) -> (bool, String) {
    let user = !sys::is_root();
    let root_only = user && !root_only_files(APT_DIR, LISTS_DIR).is_empty();
    if root_only && let Some(answer) = apt_as_root(cmd) {
        return answer;
    }
    // no messages in an answer: they would end up in the middle of one of its lines
    let (is_err, out) = util::exec(&format!("{{ {}; }} 2>/dev/null", cmd), false, false);
    if !is_err {
        return (false, out);
    }
    let messages = util::exec(&format!("{{ {}; }} 2>&1", cmd), false, false).1;
    let denied = user && !root_only && messages.contains("Permission denied");
    if denied && let Some(answer) = apt_as_root(cmd) {
        return answer;
    }
    (true, messages)
}

/// The same for the answer alone; empty when it fails.
fn apt_query(cmd: &str) -> String {
    match apt_read(cmd) {
        (false, out) => out,
        (true, _) => String::new(),
    }
}

/// Run an apt simulation. `Show-Versions` in a server's own configuration would put versions between the names.
fn simulate(args: &str) -> Pending {
    let (is_err, out) = apt_read(&format!("apt-get -s -o Debug::NoLocking=1 -o APT::Get::Show-Versions=false {}", args));
    Pending { error: is_err.then(|| first_apt_error(&out)), ..parse_simulation(&out) }
}

/// What `upgrade` installs, as apt sees it now.
const UPGRADE_ARGS: &str = "upgrade --with-new-pkgs";

/// apt would still install exactly what was shown.
fn same_upgrades(shown: &Pending, now: &Pending) -> bool {
    let list = |p: &Pending| p.upgrades.iter().map(|u| (u.name.clone(), u.old.clone(), u.new.clone())).collect::<BTreeSet<_>>();
    now.error.is_none() && list(shown) == list(now)
}

/// Wait until no other package tool is at work, two minutes at most. `Err`: which one still is.
pub fn wait_until_free() -> Result<(), String> {
    lock::wait_until_free().map_err(|h| h.who())
}

/// The package is on the system, on hold or not.
fn installed(package: &str) -> bool {
    let cmd = format!("dpkg-query -W -f='${{db:Status-Abbrev}}' {} 2>/dev/null", util::shell_single_quote(package));
    util::exec(&cmd, false, false).1.chars().nth(1) == Some('i')
}

/// Every installed package with the versions apt knows of it. `sed`, not `awk`: a minimal system may not have that.
const TABLES_CMD: &str = "dpkg-query -W -f='${db:Status-Status} ${binary:Package}\\n' | sed -n 's/^installed //p' | xargs apt-cache policy";

pub fn apt_cache_bytes() -> Option<u64> {
    sys::du_bytes(APT_CACHE_DIR)
}

/// The first lines of a file: thousands of checksums follow them in a release file.
fn head_of(path: &str) -> String {
    let mut head = Vec::new();
    if let Ok(file) = std::fs::File::open(path) {
        let _ = file.take(4_096).read_to_end(&mut head);
    }
    String::from_utf8_lossy(&head).to_string()
}

/// How old the package lists are. The files' own times only tell when something changed on this server's disk, and a
/// third-party source that still answers is enough for that. For a release that is still maintained the date its
/// archive wrote into the lists decides: it is renewed every day.
fn lists_age(fetched: Option<i64>, published: Option<i64>) -> Option<i64> {
    let fetched = fetched?;
    Some(match published {
        Some(days) if days > fetched + 2 => days,
        Some(days) => fetched.min(days),
        None => fetched,
    })
}

struct Lists {
    files: Vec<String>,
    /// Origin, suite, … and publication date of every release file.
    headers: Vec<(AptSource, Option<i64>)>,
    /// Days since something was downloaded, by the files' times; `None` without any list.
    fetched: Option<i64>,
}

fn load_lists() -> Lists {
    let files: Vec<String> = std::fs::read_dir(LISTS_DIR)
        .map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect())
        .unwrap_or_default();
    let releases: Vec<String> = files.iter().filter(|n| n.ends_with("Release")).map(|n| format!("{}/{}", LISTS_DIR, n)).collect();
    let newest = releases.iter().filter_map(|p| sys::file_age_days(p)).min();
    Lists {
        headers: releases.iter().map(|p| sources::parse_list_header(&head_of(p))).collect(),
        fetched: newest.map(|n| [LISTS_DIR, UPDATE_SUCCESS_STAMP].iter().filter_map(|p| sys::file_age_days(p)).fold(n, i64::min)),
        files,
    }
}

fn reboot_required_by() -> Vec<String> {
    for dir in ["/run", "/var/run"] {
        if Path::new(&format!("{}/reboot-required", dir)).exists() {
            let mut pkgs: Vec<String> = std::fs::read_to_string(format!("{}/reboot-required.pkgs", dir))
                .map(|c| c.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect())
                .unwrap_or_default();
            pkgs.sort();
            pkgs.dedup();
            return if pkgs.is_empty() { vec!["(unknown)".to_string()] } else { pkgs };
        }
    }
    Vec::new()
}

/// `apt-config dump`, and why it is not the whole configuration. `unread`: the files apt had to leave out.
fn read_apt_config(unread: &[String]) -> (String, Option<String>) {
    match apt_read("apt-config dump") {
        (false, out) => (out, unread.iter().find(|f| f.contains("/apt.conf")).map(|f| format!("only root may read {}", f))),
        (true, out) => (String::new(), Some(first_apt_error(&out))),
    }
}

fn lines_of(cmd: &str) -> Vec<String> {
    util::exec(&format!("{} 2>/dev/null", cmd), false, false).1.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect()
}

/// The updates packages on hold would get. A hold does not change what apt would choose, so the version tables tell.
fn held_updates(held: &[String], tables: &[VersionTable], sources: &[AptSource], codename: &str) -> Vec<Upgrade> {
    tables
        .iter()
        .filter(|t| held.contains(&t.name))
        .filter_map(|t| {
            let new = t.upgrade()?.version.clone();
            let security = t.gains_fix(&new, sources, codename);
            Some(Upgrade { name: t.name.clone(), old: t.installed.clone(), new, security, ..Default::default() })
        })
        .collect()
}

pub fn load_state() -> UpdatesState {
    let os = sys::read_os_release();
    let codename = os.version_codename.clone();
    let releases = rel::load_releases(&os);
    let today = sys::today_days();
    let running = util::exec("uname -r", false, false).1.trim().to_string();
    let boot: Vec<String> =
        std::fs::read_dir("/boot").map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect()).unwrap_or_default();

    // who is at work first: an installation that ends while sq reads looks finished then, not cut off
    let at_work = || lock::holder().filter(|h| h.installing);
    let holder = at_work();
    let dpkg = "dpkg-query -W -f='${db:Status-Abbrev}|${Package}\\n' 2>/dev/null";
    let audit = lock::parse_dpkg_problems(&util::exec(dpkg, false, false).1);
    let dpkg_interrupted = lock::dpkg_interrupted();
    let holder = holder.or_else(|| if audit.is_empty() && !dpkg_interrupted { None } else { at_work() });

    // where packages come from
    let policy = apt_query("apt-cache policy");
    let sources = sources::parse_policy_sources(&policy);
    let targets = sources::parse_targets(&apt_query(sources::TARGETS_CMD));
    let tables = sources::parse_version_tables(&apt_query(TABLES_CMD));
    let lists = load_lists();
    let base_files = tables.iter().find(|t| t.name == "base-files");
    let other = sources::other_release(&os, &releases, &sources, &targets, base_files);
    let mut unread = if sys::is_root() { Vec::new() } else { root_only_files(APT_DIR, LISTS_DIR) };
    if !unread.is_empty() && sys::root_reads_available() {
        // root answers for apt then; the age of the lists is still read as the user
        unread.retain(|f| f == LISTS_DIR);
    }
    let (dump, config_error) = read_apt_config(&unread);
    let auto = auto::load(&dump, config_error);
    let unused = unused::load();
    let stale = restarts::load_stale();
    let containerd = stale.as_ref().is_some_and(|s| s.services.iter().any(|u| u == "containerd"));

    let mut s = UpdatesState {
        point: std::fs::read_to_string("/etc/debian_version").map(|c| c.trim().to_string()).unwrap_or_default(),
        audit,
        dpkg_interrupted,
        holder,
        missing: if lists.fetched.is_some() { sources::never_downloaded(&targets, &lists.files) } else { Vec::new() },
        newest_kernel: newest_kernel(&boot, &running),
        running_kernel: running,
        reboot_required_by: reboot_required_by(),
        stale,
        docker_with_containerd: containerd && restarts::docker_requires_containerd(),
        unused_unknown: unused.is_err(),
        unused: unused.unwrap_or_default(),
        apt_cache: apt_cache_bytes(),
        dropin: std::fs::read_to_string(DROPIN_PATH).ok(),
        os,
        releases,
        sources,
        targets,
        other,
        unread,
        auto,
        today,
        ..Default::default()
    };

    // a release past its end keeps the dates of its last day
    let maintained = matches!(s.support(), Some(rel::Support::Full(_) | rel::Support::Lts(_)));
    let (published, security) =
        if maintained { sources::published_days(&lists.headers, &codename, sys::epoch_now() as i64) } else { (None, None) };
    s.lists_age_days = lists_age(lists.fetched, published);
    s.security_lists_age_days = security;
    s.refresh_fails = s.lists_age_days.is_some_and(|d| d > LISTS_OLD) && sys::file_age_days(UPDATE_STAMP).is_some_and(|d| d <= 2);

    if s.reboot_needed() || s.stale.as_ref().is_some_and(|s| !s.services.is_empty()) {
        s.docker = docker_facts();
    }
    let held = lines_of("apt-mark showhold");
    if s.other.is_some() {
        // every comparison would be one with the other release
        s.withheld.held = held;
        return s;
    }
    s.pending = simulate(UPGRADE_ARGS);
    if s.lists_locked() {
        s.pending.error.take_if(|e| e.contains("Permission denied"));
    }
    mark_security(&mut s.pending.upgrades, &tables, &s.sources, &codename);
    mark_automatic(&mut s.pending.upgrades, &tables, &s.sources, &s.auto, &s.os);
    s.hidden = sources::hidden_fixes(&tables, &s.sources, &codename);
    s.ranked_below = sources::security_ranked_below(&s.sources, &codename);
    if !s.hidden.is_empty() || s.ranked_below.is_some() {
        s.pins = sources::load_pins(APT_DIR, &policy, apt_option(&parse_apt_config(&dump), "APT::Default-Release"));
    }
    let (kept, phased) = withheld::sort_kept(&s.pending, &held, &tables);
    let (unfinished, older) = withheld::unfinished(&tables, &s.sources, &s.os);
    let alone: Vec<String> = kept.iter().filter(|k| !unfinished.contains(k)).cloned().collect();
    let held_updates = held_updates(&held, &tables, &s.sources, &codename);
    s.withheld = Withheld {
        held_with: withheld::load_held_with(&held_updates, &held),
        held_updates,
        kept_fixes: withheld::load_kept_fixes(&alone, &held, &tables, &s.sources, &codename),
        kept_sure: s.knows_security() && withheld::all_official(&kept, &tables, &s.sources),
        held,
        kept,
        phased,
        unfinished,
        older,
        pro: Vec::new(),
        kernel: if s.auto.container.is_empty() { withheld::load_lone_kernel(&s.running_kernel, &s.os) } else { None },
        // a list that is missing is named by itself, and then says nothing about its packages
        sourceless: if s.lists_age_days.is_some() && s.missing.is_empty() && s.unread.is_empty() && s.pending.error.is_none() {
            withheld::sourceless(&tables, &s.unused)
        } else {
            Vec::new()
        },
    };
    s
}

/// For `show` and `review`: also what Ubuntu Pro would bring, which takes a second to ask.
fn load_full_state() -> UpdatesState {
    let mut s = load_state();
    s.withheld.pro = withheld::load_pro(&s.os);
    s
}

// ---------------------------------------------------------------------------------------------------------------------
// Rendering & review (pure)
// ---------------------------------------------------------------------------------------------------------------------

fn names_preview(names: &[String]) -> String {
    listed(names, 6)
}

fn days_ago(d: i64) -> String {
    match d {
        0 => "today".to_string(),
        1 => "1 day ago".to_string(),
        n => format!("{} days ago", n),
    }
}

/// `Debian 13 (trixie)`, `Debian sid`
fn release_label(os: &sys::OsRelease, version: &str, codename: &str) -> String {
    let distro = rel::distro(os).map(rel::Distro::name).unwrap_or("release");
    if version.is_empty() { format!("{} {}", distro, codename) } else { format!("{} {} ({})", distro, version, codename) }
}

/// The sources lead to another release than the one that runs: `apt-get upgrade` would take what installs without
/// removing anything and leave the rest behind, and nobody publishes security fixes for that rest.
pub fn other_release_finding(s: &UpdatesState, o: &OtherRelease) -> Finding {
    let here = release_label(&s.os, &s.os.version_id, &s.os.version_codename);
    let there = release_label(&s.os, &o.version, &o.codename);
    let rename = s.rename_sources(&s.os.version_codename).map(|c| format!("{} && sudo apt-get update", c));
    let key = "sources-other-release";
    if !o.newer {
        let f = sys::fail(key, format!("the apt sources still name {}, but this server runs {}: it gets no updates", there, here));
        return match rename {
            Some(cmd) => f.with_fix(&cmd),
            None => {
                f.with_details(vec![color::gray(&format!("name {} in the source files, then: sudo apt-get update", s.os.version_codename))])
            }
        };
    }
    let stay = rename.clone().unwrap_or_else(|| {
        let now = if o.version.is_empty() { String::new() } else { format!(" (`stable` means {} now)", there) };
        format!("write {} instead of the suite name in the source files{}, then: sudo apt-get update", s.os.version_codename, now)
    });
    let distro = rel::distro(&s.os).map(rel::Distro::name).unwrap_or("");
    let is_out = s.releases.iter().any(|r| r.codename == o.codename && r.released.is_some_and(|d| d <= s.today));
    let move_on = if is_out {
        format!("to move to {} {} on purpose, completely: {}", distro, o.version, FIX_RELEASE)
    } else if o.codename == "sid" {
        "Debian sid (unstable) is where new packages arrive first: it is never released, and there is no way back from it".to_string()
    } else if o.version.is_empty() {
        format!("{} is not a release that sq knows, so there are no steps for an upgrade to it", there)
    } else {
        format!("{} {} is not released yet: there is no upgrade to it", distro, o.version)
    };
    let half = color::gray(
        "an ordinary upgrade would replace a part of the system and leave the rest on the old release without security updates, \
         often SSH and systemd. sq refuses it; don't run apt upgrade either",
    );
    if o.mixed {
        // its own release is there as well: renaming would only name that twice
        let message = format!("{} is among the apt sources of this {}, and apt prefers its packages", there, here);
        let single = format!(
            "to only take single packages from it (sudo apt install -t {} <package>), the command below gives it a low priority. If \
             you don't need it, remove its source instead",
            o.codename
        );
        let f = sys::fail(key, message).with_details(vec![half, color::gray(&move_on), color::gray(&single)]);
        return match sources::pin_down_command(&o.codename) {
            Some(pin) => f.with_fix(&pin),
            None => f,
        };
    }
    let f = sys::fail(key, format!("the apt sources name {}, but this server runs {}", there, here)).with_details(vec![
        half,
        color::gray(&move_on),
        color::gray(&format!("to stay on {} {}: {}", distro, s.os.version_id, stay)),
    ]);
    // the way back is the only one while the other release is still in development
    match rename.filter(|_| !is_out) {
        Some(back) => f.with_fix(&back),
        None if is_out => f.with_fix(FIX_RELEASE),
        None => f,
    }
}

/// Security updates that wait. Red, unless unattended-upgrades is about to install all of them.
fn security_finding(s: &UpdatesState, list: &[&Upgrade], blocked: Option<&str>) -> Finding {
    let packages = names(list);
    let message = format!("{} security update(s) pending: {}", packages.len(), names_preview(&packages));
    let works = s.auto.judge(&s.sources, &s.os).short().0 && blocked.is_none();
    let left_out = s.auto.leaves_out(&packages);
    if works && left_out.is_empty() && !s.auto.saw_lists {
        return sys::warn("security-updates", format!("{}. unattended-upgrades installs them at its next run", message))
            .with_fix(FIX_UPGRADE);
    }
    let mut details: Vec<String> =
        left_out.iter().map(|(name, why)| color::gray(&format!("unattended-upgrades does not install {}: {}", name, why))).collect();
    if works && left_out.is_empty() {
        details.push(color::gray(
            "unattended-upgrades has run since they came out and did not install them: its log says why \
             (/var/log/unattended-upgrades/unattended-upgrades.log)",
        ));
    }
    sys::fail("security-updates", message).with_details(details).with_fix(FIX_UPGRADE)
}

/// Updates that wait without a security fix among them, as far as anybody says.
fn other_updates(s: &UpdatesState, blocked: Option<&str>) -> Vec<Finding> {
    let mut out = Vec::new();
    let works = s.auto.judge(&s.sources, &s.os).short().0 && blocked.is_none();
    let other = s.pending.other();
    // a vendor's repository does not say which update is a security fix, and unattended-upgrades leaves it alone
    let (vendor, own): (Vec<&Upgrade>, Vec<&Upgrade>) =
        other.into_iter().partition(|u| third_party(&u.origin).is_some() && !(works && u.auto));
    if !vendor.is_empty() {
        let changes: Vec<String> = vendor.iter().map(|u| format!("{} {} → {}", u.name, u.old, u.new)).collect();
        out.push(
            sys::warn(
                "third-party-updates",
                format!("{} update(s) from third-party sources wait for you: {}", vendor.len(), listed(&changes, 4)),
            )
            .with_details(vec![color::gray(
                "security fixes can be among them: these sources do not mark them, and nothing installs them by itself",
            )])
            .with_fix(FIX_UPGRADE),
        );
    }
    if own.is_empty() {
        return out;
    }
    let by_itself = works && own.iter().all(|u| u.auto);
    let base = own.iter().find(|u| u.name == "base-files");
    let point = base.and_then(|u| point_release_of(&u.new, &s.os.version_id)).filter(|p| *p != s.point);
    let who = if by_itself { "unattended-upgrades installs them".to_string() } else { format!("Install them with {}", FIX_UPGRADE) };
    let list = names_preview(&names(&own));
    out.push(match point {
        Some(p) => {
            let running = if s.point.is_empty() { String::new() } else { format!(" (this server: {})", s.point) };
            let message = format!(
                "the point release {} is out{}, with the fixes collected since the last one: {} package(s), {}",
                p,
                running,
                own.len(),
                list
            );
            if by_itself { sys::info(format!("{}. {}", message, who)) } else { sys::warn("point-release", message).with_fix(FIX_UPGRADE) }
        }
        None => {
            let no_fix = if s.knows_security() { ", no security fix" } else { "" };
            sys::info(format!("{} other update(s) pending{}: {}. {}", own.len(), no_fix, list, who))
        }
    });
    out
}

/// How far "nothing is pending" can be believed: the lists themselves.
fn list_findings(s: &UpdatesState) -> Vec<Finding> {
    let gray = |t: &str| color::gray(t);
    let mut out = Vec::new();
    match s.lists_age_days {
        None if s.lists_locked() => {}
        // a new server fetches them within a day; an application container gets its updates with a new image
        None if s.auto.app_container() || s.auto.setup_days.is_some_and(|d| d <= 2) => {
            out.push(
                sys::unchecked("the package lists are not downloaded yet: pending updates are unknown").with_fix("sudo apt-get update"),
            );
        }
        None => out
            .push(sys::warn("lists-missing", "the package lists were never downloaded: pending updates are unknown").with_fix(FIX_UPGRADE)),
        Some(age) if age > LISTS_OLD => {
            let mut f = sys::warn("lists-old", format!("the package lists are {} days old: updates published since then are missing", age));
            if s.refresh_fails {
                f = f.with_details(vec![gray(
                    "apt tries to refresh them every day and fails: sudo apt-get update names the source and the reason",
                )]);
            }
            out.push(f.with_fix(FIX_UPGRADE));
        }
        // not while the package system is broken or being changed: what is installed now is not final then
        Some(age) if s.pending.total() == 0 && s.pending.error.is_none() && s.doubts().is_empty() && !s.broken() && s.holder.is_none() => {
            let w = &s.withheld;
            let all = [&w.kept, &w.phased, &w.pro].iter().all(|l| l.is_empty())
                && w.held_updates.is_empty()
                && w.sourceless.is_empty()
                && s.missing.is_empty();
            let except = if all { "" } else { ", except for what is named below" };
            out.push(sys::ok(format!("all packages up to date{} (package lists from {})", except, days_ago(age))));
        }
        Some(_) => {}
    }
    out
}

/// The sources: is the security archive among them, does it answer?
fn source_findings(s: &UpdatesState) -> Vec<Finding> {
    let gray = |t: &str| color::gray(t);
    let mut out = Vec::new();
    if let Some(site) = archived_security(s) {
        let f = sys::warn(
            "security-archive-eol",
            format!(
                "{}'s security archive is past its end of life: Debian moved its files to archive.debian.org, and installing a \
                 security update from {} fails with \"404 Not Found\"",
                s.os.label(),
                site
            ),
        )
        .with_details(archive_details(s, &site));
        out.push(match archive_command(s) {
            Some(cmd) => f.with_fix(&cmd),
            None => f,
        });
    }
    if s.lacks_security_source() {
        let key = "no-security-source";
        let f = if let Some(updates) = s.second_way() {
            let installs = s.auto.installs_from(updates, &s.os);
            let left = if installs { "" } else { ", and unattended-upgrades does not install them from there" };
            sys::warn(
                key,
                format!(
                    "{}-security is not among the apt sources: its fixes only come with {}, where nothing marks them as security \
                     fixes{}",
                    s.os.version_codename,
                    updates.suite_name(),
                    left
                ),
            )
        } else {
            let later = if rel::distro(&s.os) == Some(rel::Distro::Debian) { ", or only months later with a point release" } else { "" };
            sys::fail(key, format!("no security archive in the apt sources: security updates do not reach this server{}", later))
        };
        out.push(f.with_details(vec![gray(&format!(
            "add this line to a new file /etc/apt/sources.list.d/security.list, then sudo apt-get update: {}",
            security_source_line(s)
        ))]));
    } else if s.lists_age_days.is_some_and(|a| a <= LISTS_OLD)
        && let Some(age) = s.security_lists_age_days.filter(|a| *a > LISTS_OLD)
    {
        out.push(
            sys::warn(
                "security-list-old",
                format!("the list of the security archive is {} days old, although others are fresh: apt does not reach that archive", age),
            )
            .with_details(vec![gray("read what it says about the security source")])
            .with_fix("sudo apt-get update"),
        );
    }
    let mut hosts: Vec<(String, Vec<&Target>)> = Vec::new();
    for t in &s.missing {
        let host = sources::host_of(&t.uri);
        match hosts.iter_mut().find(|(h, _)| *h == host) {
            Some((_, list)) => list.push(t),
            None => hosts.push((host, vec![t])),
        }
    }
    for (host, list) in hosts {
        let mut suites: Vec<String> = list.iter().map(|t| t.suite.clone()).filter(|x| !x.starts_with('.')).collect();
        suites.dedup();
        let what = if suites.is_empty() { host.clone() } else { format!("{} from {}", suites.join(", "), host) };
        let key = format!("source-never-downloaded:{}", host);
        let message = format!("the package list of {} was never downloaded: apt knows nothing of its packages and updates", what);
        let f = if s.supported() && list.iter().any(|t| s.security_target(t)) { sys::fail(key, message) } else { sys::warn(key, message) };
        out.push(
            f.with_details(vec![gray(&format!(
                "the command below says why. If you no longer need this source, remove it from {}",
                list[0].entry
            ))])
            .with_fix("sudo apt-get update"),
        );
    }
    out
}

/// The source line of this release's security archive.
fn security_source_line(s: &UpdatesState) -> String {
    if rel::distro(&s.os) == Some(rel::Distro::Ubuntu) {
        // the mirror in use has it too, and the one for other architectures than amd64 is another one
        let main = s.sources.iter().find(|x| x.official() && !x.paid() && x.uri.starts_with("http")).map(|x| x.uri.as_str());
        let uri = main.unwrap_or("http://security.ubuntu.com/ubuntu");
        return format!("deb {} {}-security main restricted universe multiverse", uri, s.os.version_codename);
    }
    format!("deb http://security.debian.org/debian-security {}-security main", s.os.version_codename)
}

/// What still runs the old code: the kernel, services.
fn restart_findings(s: &UpdatesState) -> Vec<Finding> {
    const REBOOT: &str = "sudo reboot";
    let unfinished = s.broken() || s.holder.is_some();
    if s.reboot_needed() {
        let why = if s.kernel_outdated() {
            format!(": running kernel {}, installed {}", s.running_kernel, s.newest_kernel.clone().unwrap_or_default())
        } else {
            format!(" by: {}", names_preview(&s.reboot_required_by))
        };
        let mut details: Vec<String> = s.docker.as_ref().and_then(|d| d.after_reboot(4)).map(|t| color::gray(&t)).into_iter().collect();
        let f = sys::warn("reboot-needed", format!("reboot required{}", why));
        if unfinished {
            details.push(color::gray(NOT_NOW));
            return vec![f.with_details(details)];
        }
        return vec![f.with_details(details).with_fix(REBOOT)];
    }
    let mut list = match &s.stale {
        Some(stale) => restarts::stale_findings(stale, s.docker.as_ref(), s.docker_with_containerd),
        None => vec![sys::unchecked("services that still run replaced code: not checked, it needs root")],
    };
    for f in list.iter_mut().filter(|_| unfinished) {
        if f.fix.take_if(|fix| fix == REBOOT).is_some() {
            f.details.push(color::gray(NOT_NOW));
        }
    }
    list
}

/// Why no reboot is offered while an installation is not finished.
pub const NOT_NOW: &str = "no reboot before the installation is finished: a kernel that is only half there may not start";

/// An installation that did not finish, while nobody is working on it.
fn broken_findings(s: &UpdatesState) -> Vec<Finding> {
    let mut f = Vec::new();
    if s.holder.is_some() {
        return f;
    }
    if s.dpkg_interrupted {
        f.push(
            sys::fail(
                "dpkg-interrupted",
                "dpkg was cut off in the middle of an installation: apt refuses to install anything until it is finished",
            )
            .with_fix(FIX_DPKG),
        );
    }
    if !s.audit.is_empty() {
        f.push(
            sys::fail(
                "half-installed",
                format!("{} package(s) are half-installed or not configured: {}", s.audit.len(), names_preview(&s.audit)),
            )
            .with_fix(FIX_DPKG),
        );
    }
    f
}

/// What is missing here because only root may read it.
fn unread_note(s: &UpdatesState) -> Option<String> {
    let them = if s.unread.len() == 1 { "it" } else { "them" };
    (!s.unread.is_empty())
        .then(|| format!("only root may read {}: the updates or settings in {} are missing here", listed(&s.unread, 3), them))
}

/// Updates that stay behind, with the reason.
fn left_behind(s: &UpdatesState) -> Vec<Finding> {
    if s.other.is_some() {
        return Vec::new();
    }
    let mut out = withheld::findings(&s.withheld, &s.os);
    out.extend(sources::hidden_findings(&s.hidden, s.ranked_below, &s.pins, &s.os.version_codename));
    out
}

pub fn review(s: &UpdatesState) -> Vec<Finding> {
    let mut f = Vec::new();
    let blocked = s.blocked();

    // --- the package system itself
    if let Some(h) = &s.holder {
        f.push(sys::unchecked(format!(
            "{} is installing or removing packages right now: look again when it has finished, some of this will have changed",
            h.who()
        )));
    }
    f.extend(broken_findings(s));
    f.extend(unread_note(s).map(sys::unchecked));

    // --- what is there to install
    if let Some(o) = &s.other {
        f.push(other_release_finding(s, o));
    } else {
        if let Some(e) = &s.pending.error {
            let mut finding = sys::fail("apt-broken", format!("apt cannot work out the updates: {}", e)).with_details(vec![
                color::gray("until this is fixed, nothing is upgraded: not by hand, and not by unattended-upgrades"),
                color::gray("see the whole message with: sudo apt-get update && apt-get -s upgrade"),
            ]);
            if e.to_ascii_lowercase().contains("unmet dependencies") {
                finding = finding.with_fix("sudo apt-get -f install");
            }
            // in the middle of an installation the dependencies do not add up, and that is normal
            if s.holder.is_none() {
                f.push(finding);
            }
        } else {
            let security = s.pending.security();
            if !security.is_empty() {
                f.push(security_finding(s, &security, blocked.as_deref()));
            }
            f.extend(other_updates(s, blocked.as_deref()));
        }
        f.extend(list_findings(s));
        f.extend(left_behind(s));
        f.extend(source_findings(s));
    }

    f.extend(restart_findings(s));
    f.extend(auto::findings(&s.auto, &s.sources, &s.os, blocked.as_deref()));

    if !s.unused.remove.is_empty() {
        f.push(sys::info(format!(
            "{} unused package(s) can be removed (sq linux updates clean): {}",
            s.unused.remove.len(),
            names_preview(&s.unused.remove)
        )));
    }
    for (package, why) in &s.unused.keep {
        f.push(
            sys::warn(
                format!("counts-as-unused:{}", package),
                format!("{} counts as unused for apt, so any apt autoremove would remove it: {}", package, why),
            )
            .with_details(vec![color::gray("it came in with another package that is gone; mark it as wanted")])
            .with_fix(&format!("sudo {}", s.unused.keep_command())),
        );
    }
    if let Some(cache) = s.apt_cache
        && cache > 500 * 1024 * 1024
    {
        f.push(sys::info(format!("apt cache uses {} (sq linux updates clean)", sys::format_size(cache))));
    }
    f.push(rel::release_finding(&s.os, &s.releases, s.today, rel::has_paid_source(&s.sources)));
    f
}

pub fn render_show(s: &UpdatesState) -> String {
    let mut lines = vec![format!("{} {}", color::bold_green("updates"), color::gray(&s.os.label()))];
    lines.push(sys::row("release", rel::release_row(&s.os, &s.point, &s.releases, s.today, rel::has_paid_source(&s.sources))));
    if let Some(h) = &s.holder {
        lines.push(sys::row("package tool", color::yellow(&format!("{} is at work right now", h.who()))));
    } else if s.broken() {
        lines.push(sys::row("package system", color::red("an installation was cut off (see: sq linux updates review)")));
    }
    let p = &s.pending;
    let (security, other, fresh) = (p.security(), p.other(), p.fresh());
    if let Some(o) = &s.other {
        let there = release_label(&s.os, &o.version, &o.codename);
        lines.push(sys::row("pending", color::red(&format!("not compared: the apt sources name {}", there))));
    } else if let Some(e) = &p.error {
        let short = e.split_once(". ").map(|(first, _)| first).unwrap_or(e).trim_end_matches('.');
        lines.push(sys::row("pending", color::red(&format!("unknown: apt fails ({})", short))));
    } else {
        let w = &s.withheld;
        let mut counts = format!(
            "{} security · {} other",
            if security.is_empty() { "0".to_string() } else { color::red(&security.len().to_string()) },
            other.len()
        );
        for (n, what) in [
            (fresh.len(), "new with them"),
            (w.kept.len(), "kept back"),
            (w.phased.len(), "come later (phased)"),
            (w.pro.len(), "only with Ubuntu Pro"),
        ] {
            if n > 0 {
                counts.push_str(&format!(" · {} {}", n, what));
            }
        }
        lines.push(sys::row("pending", counts));
        for (label, list) in [("security", &security), ("other", &other)] {
            if !list.is_empty() {
                lines.push(sys::row("", color::gray(&format!("{}: {}", label, names_preview(&names(list))))));
            }
        }
        if p.total() > 0 {
            lines.push(sys::row("", color::gray(&format!("versions & what it does: {} --dry-run", FIX_UPGRADE))));
        }
        for doubt in s.doubts() {
            lines.push(sys::row("", color::yellow(&format!("but {}", doubt))));
        }
    }
    let held = &s.withheld.held;
    if !held.is_empty() {
        lines.push(sys::row("on hold", format!("{} {}", held.len(), color::gray(&format!("({})", names_preview(held))))));
    }
    lines.push(sys::row(
        "package lists",
        match s.lists_age_days {
            None if s.lists_locked() => color::gray("unknown (needs root)"),
            None => color::yellow("never downloaded"),
            Some(age) if age > LISTS_OLD => color::yellow(&days_ago(age)),
            Some(age) => days_ago(age),
        },
    ));
    let kernel = match &s.newest_kernel {
        Some(n) if s.kernel_outdated() => format!("{} {}", s.running_kernel, color::yellow(&format!("(installed {}: reboot needed)", n))),
        _ => s.running_kernel.clone(),
    };
    lines.push(sys::row("kernel", kernel));
    lines.push(sys::row("reboot needed", if s.reboot_needed() { color::yellow("yes") } else { "no".to_string() }));
    lines.push(sys::row(
        "old code running",
        match &s.stale {
            None => color::gray("unknown (needs root)"),
            Some(stale) => stale.short().map_or("no".to_string(), |t| color::yellow(&t)),
        },
    ));
    let (works, text) = s.auto.judge(&s.sources, &s.os).short();
    lines.push(sys::row("unattended-upgr.", if works { color::green(&text) } else { color::yellow(&text) }));
    let reboot = match s.auto.auto_reboot() {
        _ if s.auto.config_error.is_some() => color::gray("unknown"),
        true => format!("on at {}", s.auto.reboot_time()),
        false => "off".to_string(),
    };
    lines.push(sys::row("auto reboot", reboot));
    lines.push(sys::row(
        "timers",
        match s.auto.timers_off() {
            None => color::gray("no systemd here"),
            Some(off) if off.is_empty() => "apt-daily, apt-daily-upgrade enabled".to_string(),
            Some(off) => color::yellow(&off.join(", ")),
        },
    ));
    let manual = s.auto.manual_only(&s.sources, &s.os);
    if !manual.is_empty() {
        lines.push(sys::row("manual only", color::gray(&listed(&display_all(manual), 4))));
    }
    lines.push(sys::row("unused packages", if s.unused_unknown { color::gray("unknown") } else { s.unused.remove.len().to_string() }));
    lines.push(sys::row("apt cache", s.apt_cache.map(sys::format_size).unwrap_or_else(|| color::gray("unknown"))));
    lines.join("\n")
}

/// Review entry used by `sq linux review` (all topics).
pub fn collect_review() -> Vec<Finding> {
    if !sys::command_exists("apt-get") {
        return vec![sys::info("apt-get not found: not a Debian-based host (skipped)")];
    }
    review(&load_full_state())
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
        Some("release") => run_release(&args[1..]),
        Some("update") => run_update(&args[1..]),
        Some("upgrade") => run_upgrade(&args[1..]),
        Some("clean") => run_clean(&args[1..]),
        // options without an action belong to the default one: `sq linux updates --no-sudo`
        Some(a) if a.starts_with('-') => run_show(args),
        Some(other) => sys::unknown_action(CMD, other),
    }
}

/// Print an error and end with exit code 1.
fn stop(message: &str, lines: &[String]) -> ! {
    eprintln!("{} {}", color::bold_red("error:"), message);
    for l in lines {
        eprintln!("  {}", l);
    }
    std::process::exit(1);
}

fn require_apt() {
    if !sys::command_exists("apt-get") {
        stop("apt-get not found: this topic needs a Debian-based host", &[]);
    }
}

fn run_show(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &[], &["--no-sudo"]);
    if opts.help {
        return print_help();
    }
    sys::require_linux(false);
    require_apt();
    sys::prepare_root_reads(opts.has("--no-sudo"));
    util::print(render_show(&load_full_state()));
}

fn run_review(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &[], sys::REVIEW_FLAGS);
    if opts.help {
        return print_help();
    }
    sys::require_linux(false);
    sys::prepare_root_reads(opts.has("--no-sudo"));
    sys::finish_topic_review("updates", collect_review(), &opts);
}

/// `release`: the support status of this release, and a briefing for the upgrade to the next one. Read-only.
fn run_release(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &[], &["--no-sudo"]);
    if opts.help {
        return print_help();
    }
    sys::require_linux(false);
    require_apt();
    sys::prepare_root_reads(opts.has("--no-sudo"));
    let state = load_state();
    let host = rel::load_host_facts(&state.os);
    util::print(rel::render_release(&state, &host));
}

fn run_update(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &["--auto-reboot", "--reboot-time"], &[]);
    if opts.help {
        return print_help();
    }
    let real = sys::require_linux(opts.dry_run);
    let mut state = UpdatesState::default();
    if real {
        require_apt();
        state = load_state();
        // the settings there are now belong into the questions: ask for the password before them
        if !opts.dry_run && !state.unread.is_empty() {
            if !sys::sudo_validate() {
                std::process::exit(1);
            }
            state = load_state();
        }
    }
    let auto = &state.auto;
    let (works, status) = auto.judge(&state.sources, &state.os).short();
    let status = if works { color::green(&status) } else { color::yellow(&status) };
    println!("{}  unattended-upgrades: {}", color::bold_green("updates"), status);
    // the reboot time is a follow-up: asked only after a yes
    sys::begin_questions(&opts, &["--auto-reboot"]);

    let Some(auto_reboot) = sys::resolve_value(
        &opts,
        &PromptSpec {
            flag: "--auto-reboot",
            label: "Automatic-Reboot",
            about: auto::reboot_about(&state.os),
            hint: "no, yes",
            default: if auto.auto_reboot() { "yes".into() } else { "no".into() },
            kind: ValueKind::Choice(YES_NO),
            optional: false,
            now: if real && auto.config_error.is_none() { if auto.auto_reboot() { "yes" } else { "no" }.into() } else { String::new() },
            why: "a kernel security update only protects after a reboot; without it, the fix waits until someone reboots",
            breaks: "a few minutes of downtime at the reboot time; your containers and services must start again on boot \
                     (restart policies, enabled systemd units)",
            advice: "yes if everything comes back by itself after a reboot; no if someone must watch it \
                     (then check sq linux updates review for \"reboot required\")",
            ask: "reboot automatically when an update asks for it?",
        },
    ) else {
        return sys::cancelled();
    };
    let auto_reboot = auto_reboot == "yes";
    let reboot_time = if auto_reboot {
        let current = auto.reboot_time();
        let Some(t) = sys::resolve_value(
            &opts,
            &PromptSpec {
                flag: "--reboot-time",
                label: "Automatic-Reboot-Time",
                about: "when the automatic reboot happens (this server's local time, 24h)",
                hint: "02:00, 04:00",
                // a time written by hand in another format falls back to the suggestion
                default: sys::normalize_clock(&current).unwrap_or_else(|_| "04:00".into()),
                kind: ValueKind::Clock,
                optional: false,
                now: if real && auto.auto_reboot() { current } else { String::new() },
                why: "the reboot waits for this time, so it doesn't happen in the middle of the day",
                advice: "the hour with the least traffic, e.g. 04:00",
                ask: "reboot at what time?",
                ..Default::default()
            },
        ) else {
            return sys::cancelled();
        };
        t
    } else {
        String::new()
    };

    sys::print_answers();
    // before the package is there, its patterns are not either: nothing can be missing from them
    let patterns =
        if auto.installed { auto::needed_patterns(auto, state.dropin.as_deref(), &state.sources, &state.os) } else { Vec::new() };
    let content = auto::render_dropin(auto_reboot, &reboot_time, &patterns);
    let cmds = auto::timer_commands(auto.timers.as_deref());
    if real
        && cmds.is_empty()
        && auto::same_dropin(state.dropin.as_deref(), &content)
        && still_wrong(&state, auto_reboot, &auto::overridden_in).is_none()
    {
        println!();
        println!("{} already up to date ({})", color::green("✓"), DROPIN_PATH);
        return;
    }

    println!();
    if !auto.installed {
        println!("will run: {}", color::yellow(&sys::apt_install_cmd(&["unattended-upgrades"])));
    }
    println!("will write {}:", color::cyan(DROPIN_PATH));
    println!("{}", color::gray(&sys::indent(content.trim_end())));
    if !patterns.is_empty() {
        println!(
            "{}",
            color::gray("  the Origins-Pattern line adds the security archive of this release, which the other files leave out")
        );
    }
    for c in &cmds {
        println!("then: {}", color::yellow(c));
    }
    if !sys::confirm_apply(&opts, "write this file and apply it now?") {
        return;
    }
    if !sys::sudo_validate() {
        std::process::exit(1);
    }
    if !auto.installed {
        if let Err(h) = lock::wait_until_free() {
            stop(&format!("{} is still working on the packages: nothing was changed. Run this again later", h.who()), &[]);
        }
        if !sys::apt_install(&["unattended-upgrades"]) {
            stop("failed to install unattended-upgrades", &[]);
        }
    }
    if let Err(e) = sys::write_root_file(DROPIN_PATH, &content) {
        stop(&e, &[]);
    }
    println!("{} wrote {}", color::green("✓"), DROPIN_PATH);
    for c in &cmds {
        if !sys::run_shown(c) {
            stop(&format!("command failed: {}", c), &[]);
        }
    }

    let after = load_state();
    let problem = still_wrong(&after, auto_reboot, &auto::overridden_in);
    if let Some(p) = &problem {
        println!("{} {}", color::yellow("⚠"), p);
    }
    println!();
    util::print(render_show(&after));
    if problem.is_some() {
        std::process::exit(1);
    }
}

/// What `update` could not put right: something else overrides or stops it. `later`: the file that has the last word
/// about a setting, when it is read after sq's.
fn still_wrong(s: &UpdatesState, auto_reboot: bool, later: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    const REBOOT: &str = "Unattended-Upgrade::Automatic-Reboot";
    let overridden = |key: &str, what: String| match later(key) {
        Some(file) => format!("{}: {} sets it too, and is read after {}. Take it out there, then run this again", what, file, DROPIN_PATH),
        None => format!("{}: a file in /etc/apt/apt.conf.d that is read later overrides {}", what, DROPIN_PATH),
    };
    match s.auto.judge(&s.sources, &s.os) {
        Verdict::Unknown(e) => Some(format!("could not check that the setting is active: {}", e)),
        Verdict::Off(setting) => Some(overridden(setting, format!("{} still switches it off", setting))),
        Verdict::Seldom(days) => {
            let setting = s.auto.slowed_by().map(|(k, _)| k).unwrap_or_default();
            Some(overridden(setting, format!("{} still lets it run only every {} days", setting, days)))
        }
        Verdict::Missing => Some("unattended-upgrades is still not installed".to_string()),
        Verdict::NoSecurity(suites) => Some(format!("it still leaves out {}: run {} once more to add it", suites.join(", "), FIX_UPDATE)),
        Verdict::TimersOff(off) => Some(format!("still not started: {}", off.join(", "))),
        _ if s.auto.auto_reboot() != auto_reboot => Some(overridden(REBOOT, format!("{} has another value", REBOOT))),
        _ => None,
    }
}

/// A Debian release past its end of life whose apt sources still use the regular security archive: Debian moves the
/// files of such a release to archive.debian.org, while the package list there still names them, so downloading one
/// fails with "404 Not Found". Returns the site in use.
fn archived_security(s: &UpdatesState) -> Option<String> {
    if rel::distro(&s.os) != Some(rel::Distro::Debian) || !matches!(s.support(), Some(rel::Support::Ended(_))) {
        return None;
    }
    let src = s
        .sources
        .iter()
        .find(|x| x.security() && x.origin.starts_with("Debian") && ["security.debian.org", "deb.debian.org"].contains(&x.site.as_str()))?;
    Some(format!("{}/debian-security", src.site))
}

/// The command that points the source files to the archive's copy. `None`: nothing to change, or sq does not know the
/// file, or the address in it is written another way.
pub fn archive_command(s: &UpdatesState) -> Option<String> {
    archived_security(s)?;
    let hosts = ["security.debian.org", "deb.debian.org"];
    let named: Vec<&Target> = s
        .targets
        .iter()
        .filter(|t| sources::security_suite(&t.uri, &t.suite) && hosts.contains(&sources::host_of(&t.uri).as_str()))
        .collect();
    if named.is_empty() || named.iter().any(|t| !t.uri.ends_with(".debian.org/debian-security")) {
        return None;
    }
    let mut files: Vec<&str> = named.iter().map(|t| t.entry.as_str()).collect();
    files.sort();
    files.dedup();
    Some(format!(
        "sudo sed -i -E 's#//(security|deb)\\.debian\\.org/debian-security#//archive.debian.org/debian-security#' {} && sudo apt-get update",
        files.join(" ")
    ))
}

fn archive_details(s: &UpdatesState, site: &str) -> Vec<String> {
    let mut lines = Vec::new();
    if archive_command(s).is_none() {
        lines.push(color::gray(&format!(
            "to install its last fixes, change http://{} to http://archive.debian.org/debian-security in /etc/apt/sources.list (or the \
             file in sources.list.d that has it), then: sudo apt-get update",
            site
        )));
    }
    lines
        .push(color::gray(&format!("the archive gets no new fixes: the lasting fix is the upgrade to the next release ({})", FIX_RELEASE)));
    lines
}

/// What to say when apt could not download a package ("Failed to fetch … 404 Not Found").
fn missing_files(s: &UpdatesState) -> Vec<String> {
    let gray = |t: &str| color::gray(t);
    let Some(site) = archived_security(s) else {
        return vec![gray(
            "if it says \"Failed to fetch … 404 Not Found\", the mirror is in the middle of an update or the lists are old: run it \
             again later",
        )];
    };
    let mut lines = vec![gray(&format!(
        "\"404 Not Found\" is expected here: {} is past its end of life, and Debian moved its security updates from {} to \
         archive.debian.org",
        s.os.label(),
        site
    ))];
    lines.extend(archive_details(s, &site));
    lines.extend(archive_command(s).map(|c| format!("{} {}", color::gray("fix:"), color::yellow(&c))));
    lines
}

/// The lock option makes apt wait for another package tool instead of failing at once. `--fix-missing`: apt installs
/// nothing at all when one package can't be downloaded, and a vendor's server that is down must not hold back the updates
/// of the distribution.
fn upgrade_cmd(p: &Pending, yes: bool) -> String {
    let mut options = format!("-o DPkg::Lock::Timeout={}", lock::PATIENCE.as_secs());
    if p.upgrades.iter().any(|u| third_party(&u.origin).is_some()) {
        options.push_str(" --fix-missing");
    }
    if yes {
        sys::sudo(&format!(
            "env DEBIAN_FRONTEND=noninteractive apt-get {} -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade --with-new-pkgs -y",
            options
        ))
    } else {
        sys::sudo(&format!("apt-get {} upgrade --with-new-pkgs -y", options))
    }
}

/// apt refuses to work while dpkg's journal has entries; it is no error while somebody else is installing.
fn refuse_interrupted(interrupted: bool) {
    if interrupted {
        let fix = format!("{} {}", color::gray("fix:"), color::yellow(FIX_DPKG));
        stop("an earlier installation was cut off, and apt installs nothing until it is finished. Do that, then run this again", &[fix]);
    }
}

/// The preview, and what stays behind (without the commands for it: they come at the end).
fn print_preview(state: &UpdatesState, all: bool, noninteractive: bool) {
    for f in broken_findings(state) {
        println!("{} {}. apt tries to finish that first", f.level.mark(), f.message);
    }
    for line in render_preview(&state.pending, &state.impact_ctx(noninteractive), if all { usize::MAX } else { PREVIEW_LIMIT }) {
        println!("{}", line);
    }
    for f in left_behind(state) {
        println!("{} {}", f.level.mark(), f.message);
    }
    if let Some(note) = unread_note(state) {
        println!("{} {}", color::yellow("⚠"), note);
    }
}

/// `⚠ trixie-security from deb.debian.org was not refreshed: it cannot be reached`
fn print_refresh_problems(refresh: &sources::Refresh, own: &[&FailedSource], third: &[&FailedSource]) {
    if let Some(script) = &refresh.script {
        eprintln!("{} a script that apt runs with every refresh ended with an error: {}", color::yellow("⚠"), script);
    }
    for f in own {
        eprintln!("{} {} was not refreshed: {}. Its newer updates are missing here", color::yellow("⚠"), f.display(), f.why);
    }
    for f in third {
        eprintln!("{} {} was not refreshed: {}. The updates of the other sources are not affected", color::yellow("⚠"), f.display(), f.why);
    }
}

/// Stop when the sources lead to another release: half a release upgrade is worse than none.
fn refuse_other_release(state: &UpdatesState) {
    if let Some(o) = &state.other {
        let f = other_release_finding(state, o);
        let mut lines = f.details.clone();
        // the details name both ways out, unless there is only one
        if (!o.newer || o.mixed)
            && let Some(fix) = &f.fix
        {
            lines.push(format!("{} {}", color::gray("fix:"), color::yellow(fix)));
        }
        stop(&format!("nothing was upgraded: {}", f.message), &lines);
    }
}

/// `upgrade --dry-run`: the preview from the lists that are here, without asking for root.
fn preview_upgrade(opts: &sys::ActionArgs) {
    let state = load_state();
    let age = state.lists_age_days.map(|d| format!(" ({})", days_ago(d))).unwrap_or_default();
    println!("{}  {}", color::bold_green("updates"), color::gray(&format!("preview from the package lists already downloaded{}", age)));
    if let Some(h) = &state.holder {
        println!("{} {} is working on the packages right now: this can change", color::yellow("⚠"), h.who());
    }
    refuse_interrupted(state.dpkg_interrupted && state.holder.is_none());
    refuse_other_release(&state);
    if let Some(e) = &state.pending.error {
        println!("{} apt cannot work out the upgrade: {}", color::bold_red("✗"), e);
    } else if state.pending.total() == 0 {
        print_nothing_pending(&state, true);
    } else {
        print_preview(&state, opts.has("--all"), opts.yes);
    }
    println!();
    println!(
        "would run: {} then {}",
        color::yellow(&sys::sudo(sources::REFRESH_CMD)),
        color::yellow(&upgrade_cmd(&state.pending, opts.yes))
    );
    println!("{}", color::gray("dry run: nothing changed"));
    if state.pending.error.is_some() || (state.pending.total() == 0 && state.broken()) {
        std::process::exit(1);
    }
}

/// No update to install. Green only when that means that the server is up to date.
fn print_nothing_pending(state: &UpdatesState, refreshed: bool) {
    let doubts = state.doubts();
    if doubts.is_empty() && refreshed {
        println!("{} nothing to upgrade", if state.broken() { color::gray("·") } else { color::green("✓") });
    } else {
        let from = if refreshed { "the package lists that are here" } else { "the sources that answered" };
        println!("{} nothing to upgrade from {}", color::yellow("⚠"), from);
        for d in &doubts {
            println!("  {} {}", color::yellow("but"), d);
        }
    }
    let rest: Vec<Finding> = broken_findings(state).into_iter().chain(left_behind(state)).collect();
    if !rest.is_empty() {
        println!("{}", sys::render_findings(&rest).join("\n"));
    }
}

fn run_upgrade(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &[], &["--all"]);
    if opts.help {
        return print_help();
    }
    let real = sys::require_linux(opts.dry_run);
    if !real {
        println!("will run: {}", color::yellow(&sys::sudo(sources::REFRESH_CMD)));
        println!("then:     list every package with its version change and what the upgrade does, and ask");
        println!("then:     {}", color::yellow(&upgrade_cmd(&Pending::default(), false)));
        println!("{}", color::gray("dry run: nothing changed"));
        return;
    }
    require_apt();
    if opts.dry_run {
        return preview_upgrade(&opts);
    }
    if !sys::sudo_validate() {
        std::process::exit(1);
    }

    // --- nobody else at work, and nothing left half done
    if let Err(h) = lock::wait_until_free() {
        stop(&format!("{} is still working on the packages: nothing was upgraded. Run this again later", h.who()), &[]);
    }
    refuse_interrupted(lock::dpkg_interrupted() && lock::holder().is_none());

    // --- the lists: one source that is down must not hold back the updates of the others
    let refresh = sources::refresh();
    println!();
    if let Some(e) = &refresh.blocked {
        let what = if refresh.any_ok { "apt-get update ended with an error" } else { "the package lists were not refreshed" };
        stop(&format!("{}, and nothing was upgraded: {}", what, e), &[]);
    }
    if !refresh.failed.is_empty() && !refresh.any_ok {
        let why: Vec<String> = refresh.failed.iter().map(|f| format!("{}: {}", f.display(), f.why)).collect();
        stop("no package source could be refreshed: nothing was upgraded", &why);
    }
    let mut state = load_state();
    let (own, third): (Vec<&FailedSource>, Vec<&FailedSource>) =
        refresh.failed.iter().partition(|f| sources::from_distribution(&f.uri, &f.suite, &state.sources, &state.os));
    print_refresh_problems(&refresh, &own, &third);

    // --- what there is to install
    loop {
        refuse_other_release(&state);
        if let Some(e) = &state.pending.error {
            let hint = color::gray("see the whole message with: apt-get -s upgrade");
            stop(&format!("apt cannot work out the upgrade: {}", e), &[hint]);
        }
        if state.pending.total() == 0 {
            print_nothing_pending(&state, refresh.complete());
            print_open(restart_findings(&state));
            print_unused(&state);
            break;
        }
        print_preview(&state, opts.has("--all"), opts.yes);
        println!();
        if !opts.yes && !sys::confirm("upgrade now?") {
            return sys::cancelled();
        }
        // the question can stay open for hours: sudo forgets the password, and apt's daily job refreshes the lists. apt
        // installs what it offers now, so that has to be what was shown
        if !sys::sudo_validate() {
            std::process::exit(1);
        }
        if let Err(who) = wait_until_free() {
            stop(&format!("{} is still working on the packages: nothing was upgraded. Run this again later", who), &[]);
        }
        if !same_upgrades(&state.pending, &simulate(UPGRADE_ARGS)) {
            println!();
            println!("{} apt offers something else by now than in the list above. This is the new one:", color::yellow("⚠"));
            state = load_state();
            continue;
        }
        install(&state, opts.yes, &refresh.failed);
        // apt's output has scrolled the first warning away
        print_refresh_problems(&refresh, &own, &third);
        break;
    }
    // a script has to be able to tell: the server may miss a security fix that is out, or a package is not finished
    if !own.is_empty() || (state.pending.total() == 0 && state.broken()) {
        std::process::exit(1);
    }
}

/// The findings that need somebody, with their commands, and what could not be checked.
fn print_open(mut findings: Vec<Finding>) {
    findings.retain(|f| f.is_open() || f.unchecked);
    for line in sys::render_findings(&findings) {
        println!("{}", line);
    }
}

fn print_unused(s: &UpdatesState) {
    if !s.unused.remove.is_empty() {
        println!("{} {} unused package(s): {}", color::gray("·"), s.unused.remove.len(), color::yellow("sq linux updates clean"));
    }
}

/// Install what the preview listed, and look at the server before and after. `failed`: the sources that did not answer
/// right before.
fn install(state: &UpdatesState, noninteractive: bool, failed: &[FailedSource]) {
    let before = health::snapshot();
    let compare = || {
        let (worse, now) = health::check(&before);
        health::render(&before, &now, &worse)
    };
    history::stays("the packages keep their new versions (the old ones are named in /var/log/apt/history.log)");
    let complete = sys::run_shown(&upgrade_cmd(&state.pending, noninteractive));
    if before.sees_something() && !sys::root_reads_available() {
        println!();
        println!("{}", color::gray("sudo has forgotten the password meanwhile, and asks once more: to compare the server with before"));
        sys::sudo_validate();
    }
    if !complete {
        let failure = lock::after_failure(&state.pending.upgrades);
        // a vendor that does not deliver is named below, the rest is installed
        if !failure.only_vendors_left() {
            let mut hints: Vec<String> =
                failed.iter().map(|f| color::gray(&format!("{} failed before the upgrade too: {}", f.display(), f.why))).collect();
            hints.extend(missing_files(state));
            let mut lines = failure.explain(hints);
            if !failure.untouched() {
                lines.extend(compare());
            }
            println!();
            stop(failure.headline(), &lines);
        }
    }
    println!();
    if before.sees_something() {
        println!("{}", color::gray("looking at services, containers and ports again …"));
    }
    let health = compare();
    let after = load_state();
    // apt can end without an error and leave some behind (a phased update, a source that changed in between)
    let waits = |u: &&Upgrade| after.pending.upgrades.iter().any(|a| a.name == u.name && a.new == u.new);
    let left: Vec<&Upgrade> = state.pending.upgrades.iter().filter(waits).collect();
    if left.is_empty() {
        println!("{} upgraded {} package(s)", color::green("✓"), state.pending.total());
    } else if !complete {
        println!("{} upgraded {} package(s)", color::green("✓"), state.pending.total() - left.len());
        println!(
            "{} {} package(s) from third-party sources were left out, apt says why above: {}",
            color::yellow("⚠"),
            left.len(),
            names_preview(&names(&left))
        );
    } else {
        println!(
            "{} {} of {} package(s) are still pending after the upgrade: {} {}",
            color::yellow("⚠"),
            left.len(),
            state.pending.total(),
            names_preview(&names(&left)),
            color::gray("(run it again, or see: apt-get -s upgrade)")
        );
    }
    for line in health {
        println!("{}", line);
    }
    print_open(restart_findings(&after).into_iter().chain(left_behind(&after)).collect());
    print_unused(&after);
}

fn run_clean(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &["--autoremove", "--cache"], &[]);
    if opts.help {
        return print_help();
    }
    let real = sys::require_linux(opts.dry_run);
    let (mut unused, mut cache) = (Unused { remove: vec!["(preview)".to_string()], ..Default::default() }, 1);
    let mut unknown = false;
    if real {
        require_apt();
        // what other accounts run, and so must stay, only root can see
        sys::prepare_root_reads(false);
        cache = apt_cache_bytes().unwrap_or(0);
        unused = unused::load().unwrap_or_else(|e| {
            println!("{} which packages are unused can't be told, so none is removed: {}", color::yellow("⚠"), e);
            unknown = true;
            Unused::default()
        });
    }
    let count = unused.remove.len();
    let counted = if unknown { "unused packages unknown".to_string() } else { format!("{} unused package(s)", count) };
    println!("{}  {} · apt cache {}", color::bold_green("updates"), counted, color::cyan(&sys::format_size(cache)));
    if !unused.lines().is_empty() {
        util::print(unused.lines().join("\n"));
    }
    if unused.commands().is_empty() && cache < 1024 * 1024 {
        println!("{} nothing to clean", if unknown { color::gray("·") } else { color::green("✓") });
        return;
    }

    let (mut cmds, mut removes) = (Vec::new(), false);
    let keys: Vec<&str> = [(!unused.commands().is_empty(), "--autoremove"), (cache >= 1024 * 1024, "--cache")]
        .into_iter()
        .filter_map(|(ask, k)| ask.then_some(k))
        .collect();
    sys::begin_questions(&opts, &keys);
    if !unused.commands().is_empty() {
        let about = if count == 0 {
            "mark the package(s) listed above as wanted; there is nothing to remove".to_string()
        } else {
            format!("remove the {} package(s) listed above: they came in for something that is gone, old kernels included", count)
        };
        let Some(v) = sys::resolve_value(
            &opts,
            &PromptSpec {
                flag: "--autoremove",
                label: "unused packages",
                about: &about,
                hint: "yes, no",
                default: "yes".into(),
                kind: ValueKind::Choice(YES_NO),
                optional: false,
                why: "nothing installed needs them; old kernels alone can take hundreds of MB in /boot and /lib/modules",
                breaks: "a program you started to use by hand although it only came in with another one; its settings and \
                         data stay (nothing is purged), and the running kernel is kept",
                advice: "yes, after a look at the list; for one you want to keep: sudo apt-mark manual <package>",
                ask: "remove them (apt-get autoremove)?",
                ..Default::default()
            },
        ) else {
            return sys::cancelled();
        };
        removes = v == "yes";
        if removes {
            cmds.extend(unused.commands());
        }
    }
    if cache >= 1024 * 1024 {
        let about = format!("delete downloaded .deb files ({})", sys::format_size(cache));
        let Some(v) = sys::resolve_value(
            &opts,
            &PromptSpec {
                flag: "--cache",
                label: "apt cache",
                about: &about,
                hint: "yes, no",
                default: "yes".into(),
                kind: ValueKind::Choice(YES_NO),
                optional: false,
                why: "apt keeps every package it downloaded; they're only needed to reinstall without downloading again",
                breaks: "nothing: apt downloads a package again when it needs it",
                advice: "yes",
                ask: "delete them (apt-get clean)?",
                ..Default::default()
            },
        ) else {
            return sys::cancelled();
        };
        if v == "yes" {
            cmds.push(sys::sudo(APT_CLEAN_CMD));
        }
    }
    sys::print_answers();
    if cmds.is_empty() {
        return sys::nothing_chosen();
    }
    println!();
    println!("will run:");
    for c in &cmds {
        println!("  {}", color::yellow(c));
    }
    if !sys::confirm_apply(&opts, "run these commands now?") {
        return;
    }
    if !sys::sudo_validate() {
        std::process::exit(1);
    }
    if let Err(who) = wait_until_free() {
        stop(&format!("{} is still working on the packages: nothing was removed. Run this again later", who), &[]);
    }
    if removes && let Err(why) = unused.check_again() {
        stop(&format!("{}: nothing was removed. Run this again to see the new list", why), &[]);
    }
    if removes {
        history::stays("removed packages stay removed (their names: /var/log/apt/history.log)");
    }
    for c in &cmds {
        if !sys::run_shown(c) {
            stop(&format!("command failed: {}", c), &[]);
        }
    }
    println!();
    let left = unused::load().map(|u| format!("{} unused package(s) left · ", u.remove.len())).unwrap_or_default();
    println!("{} {}apt cache {}", color::green("✓"), left, sys::format_size(apt_cache_bytes().unwrap_or(0)));
}

pub fn print_help() {
    let actions = color::bold_green("actions:");
    let update_opts = color::bold_green("update options:");
    let upgrade_opts = color::bold_green("upgrade options:");
    let clean_opts = color::bold_green("clean options:");
    let common = color::bold_green("common options:");
    let examples = color::bold_green("examples:");
    let words = color::bold_green("update or upgrade?");
    util::print(format!(
        r#"
info : pending & security updates, reboot needed, unattended-upgrades, release support, apt cleanup
usage: sq linux updates [show|review|release|update|upgrade|clean] [options]

{actions}
  show      (default) release & support, pending updates (security / other) and why that may not be all,
            package list age, kernel & reboot status, unattended-upgrades, unused packages, apt cache size
  review    is this server getting its security updates? Flags pending ones and those that never come
            (hidden by a pin, on hold, kept back), sources that fail or name another release, old lists,
            unattended-upgrades that runs without installing them, needed reboots, services still running
            replaced code, and the release's support status
  release   this release's support dates, and a briefing for the upgrade to the next release: what changes
            on this server, what to know first, whether the server is ready, the steps (read-only)
  update    let security updates install themselves: enables unattended-upgrades (installs it if missing) and
            its timers, and adds the security archive if its patterns miss it, via {DROPIN_PATH}
  upgrade   sudo apt-get update, show every package with its version change and what the upgrade does
            (restarts, reboot, new major versions), ask, then apt-get upgrade --with-new-pkgs. Afterwards it
            compares services, containers and open ports with before and names what is worse
  clean     remove the packages apt no longer needs (old kernels too) and apt-get clean; prompts for each.
            Every name is shown, settings and data stay, and container engines, databases, and programs and
            libraries in use right now are never removed

{words}
  upgrade   installs the fixes of the release you already run: the same software versions, patched
  release   explains the move to the next release (Debian 12 → 13), where every package gets a new
            version. sq never runs a release upgrade: it tells you what happens, you decide and run it.
            When the apt sources already name another release, `upgrade` refuses: it would do half of one

{update_opts}
  --auto-reboot <yes|no>   reboot automatically when an update asks for it (default: current or no)
  --reboot-time <HH:MM>    when to reboot, server local time               (default: current or 04:00)
  When a file that apt reads later still wins, sq names it and ends with exit code 1.

{upgrade_opts}
  --all                    list every package (default: the first {PREVIEW_LIMIT} of each group)
  A source that cannot be refreshed is named, and the updates of the others are installed. The exit code is 1
  when a source of the distribution failed, when nothing could be refreshed, when apt failed, or when an
  earlier installation is not finished. While another package tool is at work (unattended-upgrades), it waits
  up to 2 minutes.

{clean_opts}
  --autoremove <yes|no>    remove unused packages                          (default: yes)
  --cache <yes|no>         delete downloaded .deb files                    (default: yes)

{common}
  -y, --yes          no prompts: use flag values or defaults and apply without confirmation
                     (upgrade -y also keeps your modified config files without asking)
  --dry-run          preview and stop (also runs on macOS); upgrade --dry-run shows the version changes
  --no-sudo          show/review/release: never ask for the sudo password
  -h, --help         show this help message

{examples}
  sq linux updates
  sq linux updates review
  sq linux updates release
  sq linux updates update --auto-reboot yes --reboot-time 04:00
  sq linux updates upgrade --dry-run
  sq linux updates upgrade
  sq linux updates clean -y"#
    ));
}

#[cfg(test)]
mod tests {
    use super::auto::tests::{DEBIAN_DUMP, healthy as healthy_auto};
    use super::sources::{parse_policy_sources, parse_targets, parse_version_tables};
    use super::withheld::KeptFix;
    use super::*;

    /// The most likely flavor (first reading).
    fn kernel_flavor(release: &str) -> String {
        kernel_flavors(release).into_iter().next().unwrap_or_default()
    }

    const SIM: &str = "NOTE: This is only a simulation!
Reading package lists...
The following packages have been kept back:
  linux-image-amd64 linux-headers-amd64
The following packages will be upgraded:
  libssl3 openssl tzdata
Inst libssl3 [3.0.11-1~deb12u1] (3.0.13-1~deb12u2 Debian-Security:12/stable-security [amd64])
Inst openssl [3.0.11-1~deb12u1] (3.0.13-1~deb12u2 Debian-Security:12/stable-security [amd64])
Inst tzdata [2024a-0+deb12u1] (2025b-0+deb12u1 Debian:12.11/stable [all])
Conf libssl3 (3.0.13-1~deb12u2 Debian-Security:12/stable-security [amd64])
";

    fn debian(v: &str) -> sys::OsRelease {
        let code = match v {
            "11" => "bullseye",
            "12" => "bookworm",
            _ => "trixie",
        };
        sys::parse_os_release(&format!("ID=debian\nVERSION_ID=\"{}\"\nVERSION_CODENAME={}\nPRETTY_NAME=\"Debian {}\"\n", v, code, v))
    }

    fn up(name: &str, old: &str, new: &str, origin: &str) -> Upgrade {
        Upgrade {
            name: name.into(),
            old: old.into(),
            new: new.into(),
            security: origin.to_lowercase().contains("security"),
            origin: origin.into(),
            auto: false,
        }
    }

    fn strings(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn find<'a>(f: &'a [Finding], key: &str) -> &'a Finding {
        f.iter().find(|x| x.key == key).unwrap_or_else(|| panic!("no {} in {:?}", key, f))
    }

    fn has(f: &[Finding], key: &str) -> bool {
        f.iter().any(|x| x.key == key)
    }

    fn says_up_to_date(f: &[Finding]) -> bool {
        f.iter().any(|x| x.message.starts_with("all packages up to date"))
    }

    #[test]
    fn test_parse_simulation() {
        let p = parse_simulation(SIM);
        assert_eq!(names(&p.security()), vec!["libssl3", "openssl"]);
        assert_eq!(names(&p.other()), vec!["tzdata"]);
        assert_eq!(p.kept_back, vec!["linux-image-amd64", "linux-headers-amd64"]);
        assert_eq!(p.total(), 3);
        let ssl = &p.upgrades[0];
        assert_eq!((ssl.old.as_str(), ssl.new.as_str()), ("3.0.11-1~deb12u1", "3.0.13-1~deb12u2"));
        assert_eq!(ssl.origin, "Debian-Security:12/stable-security");
        assert!(p.error.is_none());
        // Ubuntu's phased updates have a header of their own, and apt 3 words it differently
        for header in ["The following upgrades have been deferred due to phasing:", "Not upgrading yet due to phasing:"] {
            let p = parse_simulation(&format!(
                "{}\n  snapd ubuntu-drivers-common\nThe following packages have been kept back:\n  libfoo\n",
                header
            ));
            assert_eq!((p.phased, p.kept_back), (strings(&["snapd", "ubuntu-drivers-common"]), strings(&["libfoo"])));
        }
    }

    #[test]
    fn test_parse_inst_variants() {
        // a new package (no installed version), and the trailing notes apt adds for multi-arch pairs
        let p = parse_simulation(
            "Inst linux-image-6.1.0-37-amd64 (6.1.140-1 Debian-Security:12/oldstable-security [amd64])\n\
             Inst libpam-modules-bin [1.5.2-6+deb12u2] (1.5.2-6+deb12u3 Debian-Security:12/oldstable-security [arm64]) [libpam-modules:arm64 on libpam-modules-bin:arm64] [libpam-modules:arm64 ]\n\
             Inst docker-ce [5:27.5.1-1~debian.12~bookworm] (5:28.0.0-1~debian.12~bookworm Docker:bookworm [amd64])\n\
             Inst foo [1.0] (1.1 Debian:12.11/stable, Debian-Security:12/stable-security [amd64])\n",
        );
        assert_eq!(p.upgrades[0].old, "");
        assert_eq!(p.upgrades[0].new, "6.1.140-1");
        assert!(p.upgrades[0].security);
        assert_eq!((p.upgrades[1].old.as_str(), p.upgrades[1].new.as_str()), ("1.5.2-6+deb12u2", "1.5.2-6+deb12u3"));
        assert_eq!(p.upgrades[2].origin, "Docker:bookworm");
        assert!(!p.upgrades[2].security);
        assert!(p.upgrades[3].security, "any security origin counts");
    }

    const NOBLE: &str = " 500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages
     release v=24.04,o=Ubuntu,a=noble-security,n=noble,l=Ubuntu,c=main,b=amd64
     origin security.ubuntu.com
 500 http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages
     release v=24.04,o=Ubuntu,a=noble-updates,n=noble,l=Ubuntu,c=main,b=amd64
     origin archive.ubuntu.com
";

    /// The fix of noble-security, and a later regular update: apt names only the second one.
    fn masked(name: &str, installed: &str, fixed: &str, later: &str) -> String {
        format!(
            "{}:\n  Installed: {}\n  Candidate: {}\n  Version table:\n     {} 500\n        500 http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages\n     {} 500\n        500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages\n *** {} 100\n        100 /var/lib/dpkg/status\n",
            name, installed, later, later, fixed, installed
        )
    }

    #[test]
    fn test_security_fix_behind_a_regular_update_counts() {
        // F12: 9 of 20 security updates of a fresh Ubuntu 24.04 were shown as "other"
        let sources = parse_policy_sources(NOBLE);
        let tables = parse_version_tables(
            &[
                masked("libsystemd0", "255.4-1ubuntu8", "255.4-1ubuntu8.8", "255.4-1ubuntu8.12"),
                masked("linux-image-virtual", "6.8.0-50.51", "6.8.0-60.63", "6.8.0-90.91"),
            ]
            .concat(),
        );
        let mut p = parse_simulation(
            "Inst libsystemd0 [255.4-1ubuntu8] (255.4-1ubuntu8.12 Ubuntu:24.04/noble-updates [amd64])\n\
             Inst linux-image-virtual [6.8.0-50.51] (6.8.0-90.91 Ubuntu:24.04/noble-updates [amd64])\n\
             Inst linux-image-6.8.0-90-generic (6.8.0-90.91 Ubuntu:24.04/noble-updates [amd64])\n\
             Inst tzdata [2025a] (2025b Ubuntu:24.04/noble-updates [all])\n",
        );
        assert!(p.security().is_empty(), "what apt says");
        mark_security(&mut p.upgrades, &tables, &sources, "noble");
        assert_eq!(names(&p.security()), ["libsystemd0", "linux-image-virtual"]);
        assert_eq!((names(&p.other()), names(&p.fresh())), (strings(&["tzdata"]), strings(&["linux-image-6.8.0-90-generic"])));
        // a package on hold: apt says nothing about its update, the version table does
        let held = held_updates(&strings(&["libsystemd0", "gone"]), &tables, &sources, "noble");
        assert_eq!(held.len(), 1);
        assert!(held[0].security && held[0].new == "255.4-1ubuntu8.12", "{:?}", held);
    }

    #[test]
    fn test_first_apt_error() {
        let out = "Reading package lists...\nW: something minor\nE: Unmet dependencies. Try 'apt --fix-broken install' with no packages (or specify a solution).\nE: second\n";
        assert_eq!(first_apt_error(out), "Unmet dependencies. Try 'apt --fix-broken install' with no packages (or specify a solution).");
        assert_eq!(first_apt_error("only this\n\n"), "only this");
        assert_eq!(first_apt_error(""), "no output");
    }

    #[test]
    fn test_parse_apt_config() {
        let dump = "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"0\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n\
                    Unattended-Upgrade::Origins-Pattern \"\";\n\
                    Unattended-Upgrade::Origins-Pattern:: \"origin=Debian,codename=${distro_codename},label=Debian\";\n\
                    Unattended-Upgrade::Origins-Pattern:: \"origin=Debian,codename=${distro_codename}-security,label=Debian-Security\";\n";
        let c = parse_apt_config(dump);
        assert_eq!(apt_option(&c, "APT::Periodic::Unattended-Upgrade"), "1", "last assignment wins");
        assert_eq!(apt_config_list(dump, "Unattended-Upgrade::Origins-Pattern").len(), 2);
        // a file that writes `apt::periodic::enable` counts all the same, and apt prints it like that
        let low = "APT::periodic \"\";\nAPT::periodic::enable \"0\";\nunattended-upgrade::origins-pattern:: \"origin=X\";\n";
        assert_eq!((apt_option(&parse_apt_config(low), "APT::Periodic::Enable"), apt_option(&c, "APT::Periodic::Enable")), ("0", ""));
        assert_eq!(apt_config_list(low, "Unattended-Upgrade::Origins-Pattern"), ["origin=X"]);
        for v in ["true", "True", "1", "yes", "on", "enable", "with", "7"] {
            assert!(apt_bool(v), "{}", v);
        }
        for v in ["", "false", "0", "no", "off", "disable", "maybe"] {
            assert!(!apt_bool(v), "{}", v);
        }
    }

    #[test]
    fn test_version_cmp_and_newest_kernel() {
        assert_eq!(version_cmp("6.1.0-28-amd64", "6.1.0-9-amd64"), Ordering::Greater);
        assert_eq!(version_cmp("6.12.1", "6.2.10"), Ordering::Greater);
        assert_eq!(version_cmp("6.1.0", "6.1.0"), Ordering::Equal);
        let boot = strings(&["config-6.1.0-9-amd64", "vmlinuz-6.1.0-9-amd64", "vmlinuz-6.1.0-28-amd64", "initrd.img-6.1.0-28-amd64"]);
        assert_eq!(newest_kernel(&boot, "6.1.0-9-amd64").as_deref(), Some("6.1.0-28-amd64"));
        assert_eq!(newest_kernel(&[], "6.1.0-9-amd64"), None);
        // /boot was full: the kernel is there, its initrd is not. A reboot could end there
        let boot =
            strings(&["vmlinuz-6.1.0-9-amd64", "initrd.img-6.1.0-9-amd64", "vmlinuz-6.1.0-28-amd64", "initrd.img-6.1.0-28-amd64.new"]);
        assert_eq!(newest_kernel(&boot, "6.1.0-9-amd64").as_deref(), Some("6.1.0-9-amd64"));
        assert_eq!(newest_kernel(&boot[..3], "6.1.0-28-amd64").as_deref(), Some("6.1.0-28-amd64"), "this one runs without an initrd");

        assert_eq!(kernel_flavor("6.1.0-28-amd64"), "amd64");
        assert_eq!(kernel_flavor("6.1.0-28-cloud-amd64"), "cloud-amd64");
        assert_eq!(kernel_flavor("5.15.0-91-generic"), "generic");
        assert_eq!(kernel_flavor("6.12.38+deb13-amd64"), "amd64");
        assert_eq!(kernel_flavor("6.6.31+rpt-rpi-v8"), "rpi-v8");
        assert_eq!(kernel_flavor("6.1.0-rpi7-rpi-v8"), "rpi-v8");
        assert_eq!(kernel_flavor("6.1.0-28-686-pae"), "686-pae");
        assert_eq!(kernel_flavor("6.13.0-rc1-amd64"), "amd64");
        assert_eq!(kernel_flavor("6.8.0-1012-aws"), "aws");
        assert_eq!(kernel_flavor("6.12.12+bpo-686-pae"), "686-pae", "no ABI after a + version");
        assert_eq!(kernel_flavor("6.12.38+deb13-686"), "686");
        let boot = strings(&["vmlinuz-6.1.0-28-686-pae", "vmlinuz-6.12.12+bpo-686-pae"]);
        assert_eq!(newest_kernel(&boot, "6.1.0-28-686-pae").as_deref(), Some("6.12.12+bpo-686-pae"));
        // ambiguous testing/sid names (no ABI, no +) still match their flavor
        assert!(same_flavor("6.12.22-686-pae", "6.12.38+deb13-686-pae"));
        assert!(same_flavor("6.12.12-arm64-16k", "6.12.38+deb13-arm64-16k"));
        assert!(!same_flavor("6.12.12-arm64-16k", "6.12.38+deb13-arm64"));
        assert!(!same_flavor("6.1.0-28-amd64", "6.1.0-28-cloud-amd64"));
        // a Raspberry Pi kernel update (new ABI, and the later naming change) is the same flavor
        let boot = strings(&[
            "vmlinuz-6.1.0-rpi7-rpi-v8",
            "vmlinuz-6.1.0-rpi8-rpi-v8",
            "vmlinuz-6.6.20+rpt-rpi-v8",
            "vmlinuz-6.6.20+rpt-rpi-2712",
        ]);
        assert_eq!(newest_kernel(&boot, "6.1.0-rpi7-rpi-v8").as_deref(), Some("6.6.20+rpt-rpi-v8"));
        // another flavor installed next to the running one is not "a newer kernel waiting for a reboot"
        let boot = strings(&["vmlinuz-6.1.0-28-amd64", "vmlinuz-6.1.0-28-cloud-amd64"]);
        assert_eq!(newest_kernel(&boot, "6.1.0-28-amd64").as_deref(), Some("6.1.0-28-amd64"));
        let s = UpdatesState {
            running_kernel: "6.1.0-28-amd64".into(),
            newest_kernel: newest_kernel(&boot, "6.1.0-28-amd64"),
            ..Default::default()
        };
        assert!(!s.reboot_needed());
        // an older kernel left in /boot doesn't need a reboot either
        let s = UpdatesState { running_kernel: "6.1.0-28-amd64".into(), newest_kernel: Some("6.1.0-9-amd64".into()), ..Default::default() };
        assert!(!s.reboot_needed());
    }

    #[test]
    fn test_upstream_major_and_point_release() {
        assert_eq!(upstream_major("5:27.5.1-1~debian.12~bookworm"), Some(27));
        assert_eq!(upstream_major("2.36-9+deb12u15"), Some(2));
        assert_eq!(upstream_major("1:1.2.13.dfsg-1"), Some(1));
        assert_eq!(upstream_major("20230311"), None, "a date is not a major version");
        assert_eq!(upstream_major("2024a-0+deb12u1"), None);
        assert_eq!(upstream_major("git20240101"), None);
        assert_eq!(major_change(&up("docker-ce", "5:27.5.1-1", "5:28.0.0-1", "Docker:bookworm")), Some((27, 28)));
        assert_eq!(major_change(&up("libc6", "2.36-9+deb12u14", "2.36-9+deb12u15", "")), None);
        assert_eq!(major_change(&up("new", "", "3.0", "")), None);
        assert_eq!(major_change(&up("tzdata", "2024a-0+deb12u1", "2025b-0+deb12u1", "")), None);

        assert_eq!(kernel_release_of("linux-image-6.1.0-37-amd64"), Some("6.1.0-37-amd64"));
        assert_eq!(kernel_release_of("linux-image-unsigned-6.8.0-60-generic"), Some("6.8.0-60-generic"));
        assert_eq!(kernel_release_of("linux-image-amd64"), None, "the meta package");
        assert_eq!(kernel_release_of("linux-image-6.1.0-37-amd64-dbg"), None);
        assert_eq!(kernel_release_of("linux-headers-6.1.0-37-amd64"), None);

        assert_eq!(point_release_of("12.4+deb12u15", "12").as_deref(), Some("12.15"));
        assert_eq!(point_release_of("11.1+deb11u9", "11").as_deref(), Some("11.9"));
        assert_eq!(point_release_of("12.4", "12"), None);
        assert_eq!(point_release_of("13ubuntu10.2", "24.04"), None);
    }

    fn ctx() -> ImpactCtx {
        ImpactCtx {
            running_kernel: "6.1.0-28-amd64".into(),
            os_version: "12".into(),
            point: "12.10".into(),
            distro: "debian".into(),
            ..Default::default()
        }
    }

    fn text_of(notes: &[Impact]) -> String {
        notes.iter().map(|n| n.text.as_str()).collect::<Vec<_>>().join("\n")
    }

    #[test]
    fn test_impacts_kernel_libc_point_release() {
        let p = Pending {
            upgrades: vec![
                up("linux-image-amd64", "6.1.119-1", "6.1.140-1", "Debian-Security:12/oldstable-security"),
                up("linux-image-6.1.0-37-amd64", "", "6.1.140-1", "Debian-Security:12/oldstable-security"),
                up("linux-image-6.1.0-37-cloud-amd64", "", "6.1.140-1", "Debian-Security:12/oldstable-security"),
                up("libc6", "2.36-9+deb12u10", "2.36-9+deb12u11", "Debian:12.11/oldstable"),
                up("base-files", "12.4+deb12u10", "12.4+deb12u11", "Debian:12.11/oldstable"),
                up("openssh-server", "1:9.2p1-2+deb12u5", "1:9.2p1-2+deb12u7", "Debian:12.11/oldstable"),
                up("libssl3", "3.0.15-1~deb12u1", "3.0.17-1~deb12u2", "Debian:12.11/oldstable"),
            ],
            ..Default::default()
        };
        let notes = impacts(&p, &ctx());
        let text = text_of(&notes);
        assert!(notes[0].text.starts_with("new kernel 6.1.0-37-amd64 (running now: 6.1.0-28-amd64)"), "{}", notes[0].text);
        assert!(!notes[0].text.contains("cloud"), "another flavor is not this server's next kernel");
        assert!(notes[0].reboot && notes[0].level == Level::Warn);
        assert!(text.contains("libc6, the C library every program uses"), "{}", text);
        assert!(text.contains("this is a point release: 12.10 → 12.11"), "{}", text);
        assert!(text.contains("OpenSSH server is updated"), "{}", text);
        assert!(text.contains("a library is updated (libssl3), the TLS library among them: nothing restarts by itself"), "{}", text);
        assert!(!text.contains("new major version"), "{}", text);
        assert!(!text.contains("come in new"), "kernels are not counted as new dependencies: {}", text);
        let out = plain(&render_preview(&p, &ctx(), 40).join("\n"));
        assert!(out.contains("7 package(s) to upgrade: 1 security · 4 other · 2 new"), "{}", out);
        assert!(out.contains("libc6") && out.contains("2.36-9+deb12u10 → 2.36-9+deb12u11"), "{}", out);
        assert!(out.contains("linux-image-6.1.0-37-amd64") && out.contains("new 6.1.140-1"), "{}", out);
        assert!(out.contains("after it: reboot the server (sudo reboot) to finish"), "{}", out);
    }

    #[test]
    fn test_needrestart_is_announced() {
        // 3.5: Ubuntu 24.04 restarts every service that uses a replaced library, and sq said "nothing restarts by itself"
        let libs = Pending {
            upgrades: vec![up("libssl3t64", "3.0.13-0ubuntu3", "3.0.13-0ubuntu3.6", "Ubuntu:24.04/noble-security")],
            ..Default::default()
        };
        let with = |mode: Needrestart| text_of(&impacts(&libs, &ImpactCtx { needrestart: mode, ..ctx() }));
        let by_itself = with(Needrestart::Restarts);
        assert!(by_itself.contains("needrestart restarts the services that use a replaced library"), "{}", by_itself);
        assert!(by_itself.contains("$nrconf{restart} = 'l'") && !by_itself.contains("nothing restarts by itself"), "{}", by_itself);
        let asks = with(Needrestart::Asks);
        assert!(asks.contains("needrestart asks at the end which services to restart") && !asks.contains("nothing restarts"), "{}", asks);
        assert!(with(Needrestart::Off).contains("nothing restarts by itself"));
        // the C library: the same, and what no restart covers
        let libc = Pending { upgrades: vec![up("libc6", "2.39-0ubuntu8.5", "2.39-0ubuntu8.6", "")], ..Default::default() };
        let text = text_of(&impacts(&libc, &ImpactCtx { needrestart: Needrestart::Restarts, ..ctx() }));
        assert!(text.contains("but not systemd, dbus, Docker and your session"), "{}", text);
        // a program without a library: needrestart has nothing to do
        let tool = Pending { upgrades: vec![up("tzdata", "2025a", "2025b", "")], ..Default::default() };
        let text = text_of(&impacts(&tool, &ImpactCtx { needrestart: Needrestart::Restarts, ..ctx() }));
        assert!(!text.contains("needrestart"), "{}", text);
    }

    #[test]
    fn test_impacts_running_kernel_replaced_in_place() {
        let p = Pending {
            upgrades: vec![up("linux-image-6.1.0-28-amd64", "6.1.119-1", "6.1.119-2", "Debian:12/stable")],
            ..Default::default()
        };
        let notes = impacts(&p, &ctx());
        assert_eq!(notes.len(), 1, "{:?}", notes);
        assert!(notes[0].text.contains("the running kernel (6.1.0-28-amd64) is replaced in place (6.1.119-1 → 6.1.119-2)"));
        assert!(notes[0].reboot);
    }

    #[test]
    fn test_what_only_a_reboot_brings_into_use() {
        // the preview said "no reboot is needed for it", and after the upgrade the review said "reboot required by: dbus"
        let p = Pending {
            upgrades: vec![
                up("dbus", "1.16.2-2", "1.16.6-0+deb13u1", "Debian-Security:13/stable-security"),
                up("libdbus-1-3", "1.16.2-2", "1.16.6-0+deb13u1", "Debian-Security:13/stable-security"),
                up("intel-microcode", "3.20250512.1", "3.20251111.1", "Debian:13.8/stable"),
            ],
            ..Default::default()
        };
        let quiet = plain(&render_preview(&p, &ctx(), 40).join("\n"));
        assert!(quiet.contains("after it: no reboot is needed for it") && !quiet.contains("microcode for the processor"), "{}", quiet);
        let asks = ImpactCtx { reboot_askers: vec!["dbus".into()], ..ctx() };
        let out = plain(&render_preview(&p, &asks, 40).join("\n"));
        assert!(out.contains("⚠ dbus is updated: what runs now keeps using the old version, so the package asks for a reboot"), "{}", out);
        assert!(out.contains("after it: reboot the server (sudo reboot) to finish"), "{}", out);
        let two = ImpactCtx { reboot_askers: vec!["dbus".into(), "libssl3".into()], ..ctx() };
        assert!(text_of(&impacts(&p, &two)).contains("dbus, libssl3 are updated"), "{:?}", impacts(&p, &two));
        // a virtual machine's processor gets its microcode from the host
        let notes = impacts(&p, &ImpactCtx { owns_processor: true, ..ctx() });
        assert!(notes[0].reboot && notes[0].text.starts_with("new microcode for the processor (intel-microcode)"), "{:?}", notes);
    }

    #[test]
    fn test_impacts_docker_and_major_versions() {
        let p = Pending {
            upgrades: vec![
                up("docker-ce", "5:27.5.1-1~debian.12~bookworm", "5:28.0.0-1~debian.12~bookworm", "Docker:bookworm"),
                up("docker-ce-cli", "5:27.5.1-1~debian.12~bookworm", "5:28.0.0-1~debian.12~bookworm", "Docker:bookworm"),
                up("postgresql-15", "15.10-0+deb12u1", "15.12-0+deb12u2", "Debian-Security:12/stable-security"),
                up("nginx", "1.22.1-9+deb12u1", "1.22.1-9+deb12u2", "Debian-Security:12/stable-security"),
                up("libnew1", "", "1.0-1", "Debian:12/stable"),
            ],
            ..Default::default()
        };
        // unknown Docker state: the general warning
        let notes = impacts(&p, &ctx());
        let docker_note = notes.iter().find(|n| n.text.starts_with("Docker is updated")).unwrap();
        assert_eq!(docker_note.level, Level::Warn);
        assert!(docker_note.text.contains("docker-ce") && !docker_note.text.contains("docker-ce-cli"), "the cli restarts nothing");
        let text = text_of(&notes);
        assert!(text.contains("new major version: docker-ce 27 → 28, docker-ce-cli 27 → 28"), "{}", text);
        assert!(text.contains("sudo apt-mark hold <package>"), "{}", text);
        assert!(text.contains("database server is updated (postgresql-15)"), "{}", text);
        assert!(text.contains("web server is updated (nginx)"), "{}", text);
        assert!(text.contains("from third-party sources, not tested by your distribution: docker-ce, docker-ce-cli (Docker)"), "{}", text);
        assert!(text.contains("1 package(s) come in new, as dependencies: libnew1"), "{}", text);
        assert!(!notes.iter().any(|n| n.reboot));
        assert!(plain(&render_preview(&p, &ctx(), 40).join("\n")).contains("after it: no reboot needed"));
        // libraries: nothing restarts, sq reports afterwards
        let libs = Pending {
            upgrades: vec![
                up("zlib1g", "1:1.2.13.dfsg-1", "1:1.2.13.dfsg-1+deb12u1", ""),
                up("libpam0g", "1.5.2-6+deb12u2", "1.5.2-6+deb12u3", ""),
            ],
            ..Default::default()
        };
        let out = plain(&render_preview(&libs, &ctx(), 40).join("\n"));
        assert!(out.contains("2 libraries are updated (zlib1g, libpam0g): nothing restarts by itself"), "{}", out);
        assert!(out.contains("after it: no reboot is needed for it; sq lists the services that still run old code"), "{}", out);
        // Freexian is a paid part of Debian, not an unknown vendor
        assert_eq!(third_party("Freexian-Extended-LTS:11/bullseye-lts"), None);
        assert_eq!(third_party("Docker:bookworm").as_deref(), Some("Docker"));
        assert_eq!(third_party("").as_deref(), Some("an unnamed source"));
        assert_eq!(third_party(". nodistro:nodistro").as_deref(), Some("an unnamed source"));
    }

    #[test]
    fn test_render_preview_limit_and_plain_upgrade() {
        let p = Pending {
            upgrades: (0..45).map(|i| up(&format!("pkg{}", i), "1.0", "1.1", "Debian:12/stable")).collect(),
            ..Default::default()
        };
        let out = plain(&render_preview(&p, &ctx(), 40).join("\n"));
        assert!(out.contains("… and 5 more (list them all: sq linux updates upgrade --dry-run --all)"), "{}", out);
        assert!(out.contains("replaces the files of these packages; nothing restarts that sq knows of"), "{}", out);
        assert!(!plain(&render_preview(&p, &ctx(), usize::MAX).join("\n")).contains("more (list them all"));
    }

    const POLICY: &str = "Package files:
 100 /var/lib/dpkg/status
     release a=now
 500 https://download.docker.com/linux/debian trixie/stable amd64 Packages
     release o=Docker,a=trixie,l=Docker CE,c=stable,b=amd64
     origin download.docker.com
 500 http://deb.debian.org/debian-security trixie-security/main amd64 Packages
     release v=13,o=Debian,a=stable-security,n=trixie-security,l=Debian-Security,c=main,b=amd64
     origin deb.debian.org
 500 http://deb.debian.org/debian trixie-updates/main amd64 Packages
     release v=13-updates,o=Debian,a=stable-updates,n=trixie-updates,l=Debian,c=main,b=amd64
     origin deb.debian.org
 500 http://deb.debian.org/debian trixie/main amd64 Packages
     release v=13.8,o=Debian,a=stable,n=trixie,l=Debian,c=main,b=amd64
     origin deb.debian.org
Pinned packages:
";

    /// A Debian 13 as it should be: up to date, and unattended-upgrades does its job.
    fn healthy() -> UpdatesState {
        UpdatesState {
            os: debian("13"),
            point: "13.8".into(),
            releases: rel::builtin_releases("debian"),
            lists_age_days: Some(0),
            security_lists_age_days: Some(0),
            sources: parse_policy_sources(POLICY).into_iter().filter(AptSource::official).collect(),
            running_kernel: "6.12.38+deb13-amd64".into(),
            newest_kernel: Some("6.12.38+deb13-amd64".into()),
            stale: Some(Default::default()),
            auto: healthy_auto(DEBIAN_DUMP),
            today: sys::parse_date_days("2026-12-12").unwrap(),
            ..Default::default()
        }
    }

    /// A Debian 12 with the same sources, a release behind.
    fn bookworm() -> UpdatesState {
        UpdatesState {
            os: debian("12"),
            point: "12.15".into(),
            sources: parse_policy_sources(&POLICY.replace("trixie", "bookworm")).into_iter().filter(AptSource::official).collect(),
            ..healthy()
        }
    }

    #[test]
    fn test_review_healthy_host() {
        let s = healthy();
        assert!(s.doubts().is_empty() && s.blocked().is_none(), "{:?} {:?}", s.doubts(), s.blocked());
        let f = review(&s);
        assert!(sys::worst_level(&f) <= Level::Info, "{:?}", f);
        assert!(f.iter().any(|x| x.message == "all packages up to date (package lists from today)"));
        assert!(f.iter().any(|x| x.message == "security updates install themselves: unattended-upgrades is on, last run today"));
        assert!(f.iter().any(|x| x.message.contains("automatic reboot after updates: off")));
        assert!(!f.iter().any(|x| x.unchecked), "{:?}", f);
    }

    #[test]
    fn test_files_only_root_may_read() {
        use std::os::unix::fs::PermissionsExt;
        let etc = std::env::temp_dir().join(format!("sq-apt-files-{}", std::process::id()));
        for dir in ["sources.list.d", "apt.conf.d", "lists", "lists/partial", "locked"] {
            std::fs::create_dir_all(etc.join(dir)).unwrap();
        }
        for (name, mode) in [
            ("sources.list", 0o644),
            ("sources.list.d/private.list", 0o000),
            ("sources.list.d/private.list.save", 0o000), // apt does not read these three
            ("sources.list.d/.private.list", 0o000),
            ("apt.conf.d/20auto.dpkg-old", 0o000),
            ("apt.conf.d/99local~", 0o000),
            ("apt.conf.d/20auto-upgrades", 0o644),
            ("apt.conf.d/99proxy", 0o000),
            ("lists/deb.debian.org_debian_dists_trixie_InRelease", 0o644),
            ("lists/lock", 0o000), // as it always is
            ("locked/deb.debian.org_debian_dists_trixie_InRelease", 0o000),
        ] {
            std::fs::write(etc.join(name), "").unwrap();
            std::fs::set_permissions(etc.join(name), std::fs::Permissions::from_mode(mode)).unwrap();
        }
        let at = etc.display().to_string();
        let found = root_only_files(&at, &format!("{}/lists", at));
        let locked = root_only_files("/nonexistent", &format!("{}/locked", at));
        let conf = apt_files(&at, APT_CONF);
        std::fs::remove_dir_all(&etc).unwrap();
        let names: Vec<&str> = conf.iter().map(|p| &p[at.len() + 1..]).collect();
        assert_eq!(names, ["apt.conf.d/20auto-upgrades", "apt.conf.d/99proxy", "apt.conf"], "apt.conf has the last word");
        // root reads everything
        if !sys::is_root() {
            assert_eq!(found, [format!("{}/apt.conf.d/99proxy", at), format!("{}/sources.list.d/private.list", at)]);
            assert_eq!(locked, [format!("{}/locked", at)]);
        }
        assert!(root_only_files("/nonexistent", "/nonexistent/lists").is_empty());

        // apt answered without a source: nothing is pending, and that says nothing
        let s = UpdatesState { unread: strings(&["/etc/apt/sources.list.d/private.list"]), ..healthy() };
        let f = review(&s);
        assert!(!says_up_to_date(&f) && f.iter().any(|x| x.unchecked && x.message.contains("private.list")), "{:?}", f);
        assert!(sys::worst_level(&f) <= Level::Info, "not known is no problem yet: {:?}", f);
        let show = plain(&render_show(&s));
        assert!(show.contains("but only root may read /etc/apt/sources.list.d/private.list"), "{}", show);
        assert!(!f.iter().any(|x| x.message.starts_with("security updates install themselves")), "an archive can be in it: {:?}", f);
        // … also when it is the one with the security archive
        let s = UpdatesState { sources: Vec::new(), ..s };
        assert!(!s.lacks_security_source() && UpdatesState { unread: Vec::new(), ..s }.lacks_security_source());

        // a setting that switches unattended-upgrades off can be in there
        let hidden = Auto { config_error: Some("only root may read /etc/apt/apt.conf.d/99proxy".into()), ..healthy_auto(DEBIAN_DUMP) };
        let s = UpdatesState { unread: strings(&["/etc/apt/apt.conf.d/99proxy"]), auto: hidden, ..healthy() };
        assert!(!review(&s).iter().any(|x| x.message.starts_with("security updates install themselves")));
        assert!(plain(&render_show(&s)).contains("auto reboot       unknown"), "{}", plain(&render_show(&s)));

        // the package lists themselves: apt says nothing at all, and "never downloaded" would be wrong
        let s = UpdatesState { unread: strings(&[LISTS_DIR]), lists_age_days: None, sources: Vec::new(), ..healthy() };
        let f = review(&s);
        assert!(!says_up_to_date(&f) && !has(&f, "lists-missing") && sys::worst_level(&f) <= Level::Info, "{:?}", f);
        assert_eq!(s.gaps(), ["only root may read /var/lib/apt/lists"]);
        assert!(plain(&render_show(&s)).contains("package lists     unknown (needs root)"));
    }

    #[test]
    fn test_review_problems() {
        let mut s = healthy();
        s.pending = parse_simulation(SIM);
        s.newest_kernel = Some("6.12.41+deb13-amd64".into());
        s.auto.installed = false;
        s.lists_age_days = Some(30);
        let f = review(&s);
        let pending = find(&f, "security-updates");
        assert!(pending.level == Level::Fail && pending.message.starts_with("2 security update(s) pending: libssl3, openssl"));
        assert!(find(&f, "reboot-needed").message.contains("reboot required: running kernel 6.12.38"));
        assert_eq!(find(&f, "no-unattended-upgrades").level, Level::Warn);
        assert!(find(&f, "lists-old").message.contains("30 days old"));
        let fixes = sys::render_findings(&f).join("\n");
        assert!(fixes.contains("sq linux updates upgrade") && fixes.contains("sudo reboot") && fixes.contains("sq linux updates update"));
        // every key once: `sq linux accept` has to mean one thing
        let mut keys: Vec<&str> = f.iter().filter(|x| x.is_open()).map(|x| x.key.as_str()).collect();
        let all = keys.len();
        keys.sort();
        keys.dedup();
        assert_eq!(keys.len(), all, "{:?}", keys);
    }

    #[test]
    fn test_pending_security_updates_that_install_themselves() {
        let level = |s: &UpdatesState| find(&review(s), "security-updates").clone();
        let mut s = healthy();
        s.pending = parse_simulation(SIM);
        // they came out since the last run: a warning that goes away by itself
        let f = level(&s);
        assert!(f.level == Level::Warn && f.message.ends_with("unattended-upgrades installs them at its next run"), "{}", f.message);
        // it has seen them and left them: something is in the way
        s.auto.saw_lists = true;
        let f = level(&s);
        assert!(f.level == Level::Fail && f.details[0].contains("did not install them: its log says why"), "{:?}", f);
        s.auto.saw_lists = false;
        // one of them is on the blacklist
        s.auto.blacklist = strings(&["openssl"]);
        let f = level(&s);
        assert!(f.level == Level::Fail && f.details[0].contains("does not install openssl: on its blacklist"), "{:?}", f);
        s.auto.blacklist.clear();
        // it works, but apt does not
        s.audit = strings(&["nginx-common"]);
        assert_eq!(level(&s).level, Level::Fail);
        s.audit.clear();
        s.auto.installed = false;
        assert_eq!(level(&s).level, Level::Fail);
    }

    #[test]
    fn test_other_updates() {
        // regular updates are no security problem, and Debian brings them with the next point release
        let mut s = healthy();
        s.pending.upgrades = vec![up("tzdata", "2025a", "2025b", "Debian:13-updates/stable-updates")];
        let f = review(&s);
        assert!(!f.iter().any(Finding::is_open) && !says_up_to_date(&f), "{:?}", f);
        let note = f.iter().find(|x| x.message.starts_with("1 other update(s) pending, no security fix: tzdata")).unwrap();
        assert!(note.message.ends_with("Install them with sq linux updates upgrade"), "{}", note.message);
        s.pending.upgrades[0].auto = true;
        assert!(review(&s).iter().any(|x| x.message.ends_with("tzdata. unattended-upgrades installs them")));

        // a regular update brings packages in that the security archive has as well: they fix nothing here
        let (fresh, regular) = ("Ubuntu:26.04/resolute-updates, Ubuntu:26.04/resolute-security", "Ubuntu:26.04/resolute-updates");
        s.pending.upgrades = vec![
            up("binutils", "", "2.46-3ubuntu2.2", fresh),
            up("linux-image-7.0.0-56-generic", "", "7.0.0-56.56", regular),
            up("linux-image-virtual", "7.0.0-48.48", "7.0.0-56.56", regular),
        ];
        let f = review(&s);
        assert!(!has(&f, "security-updates") && !f.iter().any(Finding::is_open), "{:?}", f);
        assert!(f.iter().any(|x| x.message.starts_with("1 other update(s) pending, no security fix: linux-image-virtual.")), "{:?}", f);
        assert!(plain(&render_show(&s)).contains("0 security · 1 other · 2 new with them"), "{}", plain(&render_show(&s)));

        // a vendor's update can be a security fix, nobody says so, and nothing installs it
        s.pending.upgrades = vec![up("docker-ce", "5:28.0.0-1", "5:28.0.4-1", "Docker:trixie")];
        let f = review(&s);
        let vendor = find(&f, "third-party-updates");
        assert!(vendor.level == Level::Warn && vendor.message.contains("docker-ce 5:28.0.0-1 → 5:28.0.4-1"), "{:?}", vendor);
        assert_eq!(vendor.fix.as_deref(), Some(FIX_UPGRADE));

        // a point release carries the fixes that never went through the security archive
        s.pending.upgrades = vec![up("base-files", "13.8+deb13u8", "13.8+deb13u9", "Debian:13.9/stable")];
        let point = find(&review(&s), "point-release").clone();
        assert!(point.message.starts_with("the point release 13.9 is out (this server: 13.8)"), "{}", point.message);
        s.pending.upgrades[0].auto = true;
        assert!(!has(&review(&s), "point-release"), "it installs itself");
    }

    #[test]
    fn test_review_apt_errors_are_not_up_to_date() {
        let mut s = healthy();
        s.pending.error = Some("Unmet dependencies. Try 'apt --fix-broken install' with no packages (or specify a solution).".into());
        s.dpkg_interrupted = true;
        s.audit = vec!["nginx-common".into()];
        s.auto = Auto {
            config_error: Some(
                "Opening configuration file /etc/apt/apt.conf.d/99proxy - ifstream::ifstream (13: Permission denied)".into(),
            ),
            ..Default::default()
        };
        let f = review(&s);
        assert!(!says_up_to_date(&f), "{:?}", f);
        let apt = find(&f, "apt-broken");
        assert_eq!((apt.level, apt.fix.as_deref()), (Level::Fail, Some("sudo apt-get -f install")));
        assert!(apt.message.starts_with("apt cannot work out the updates: Unmet dependencies"));
        assert!(find(&f, "dpkg-interrupted").message.starts_with("dpkg was cut off"));
        assert!(find(&f, "half-installed").message.contains("half-installed or not configured: nginx-common"));
        // unattended-upgrades is not called off when apt-config itself failed
        assert!(f.iter().any(|x| x.unchecked && x.message.contains("the unattended-upgrades state is unknown")));
        assert!(!has(&f, "unattended-upgrades-off") && !has(&f, "no-unattended-upgrades"));
        s.unused_unknown = true;
        let show = plain(&render_show(&s));
        assert!(show.contains("unknown: apt fails (Unmet dependencies") && show.contains("unused packages   unknown"), "{}", show);
    }

    #[test]
    fn test_an_upgrade_in_progress_is_not_a_broken_system() {
        // A10: unattended-upgrades was installing, and sq said "dpkg was cut off", fix: dpkg --configure -a
        let mut s = healthy();
        s.dpkg_interrupted = true;
        s.audit = strings(&["libc6", "libc-bin"]);
        s.pending.error = Some("Unmet dependencies.".into());
        assert!(s.broken());
        s.holder = Some(Holder { pid: 812, name: "unattended-upgr".into(), installing: true });
        assert!(!s.broken());
        let f = review(&s);
        assert!(!f.iter().any(Finding::is_open), "{:?}", f);
        assert!(
            f[0].unchecked && f[0].message.starts_with("unattended-upgrades (process 812) is installing or removing packages right now")
        );
        assert!(!says_up_to_date(&f));
        assert!(plain(&render_show(&s)).contains("unattended-upgrades (process 812) is at work right now"));
    }

    #[test]
    fn test_nothing_pending_is_not_always_up_to_date() {
        // F9, F10, F12: every reason keeps the green line away, and `upgrade` names it
        let check = |change: &dyn Fn(&mut UpdatesState), says: &str| {
            let mut s = healthy();
            change(&mut s);
            assert!(!says_up_to_date(&review(&s)), "{}", says);
            assert!(s.doubts().iter().any(|d| d.contains(says)), "{:?} without {:?}", s.doubts(), says);
        };
        check(&|s| s.lists_age_days = None, "never downloaded");
        check(&|s| s.lists_age_days = Some(20), "the package lists are 20 days old");
        check(&|s| s.security_lists_age_days = Some(20), "the list of the security archive is 20 days old");
        check(&|s| s.sources.retain(|x| !x.security()), "no security archive is among the apt sources");
        check(&|s| s.hidden = vec![HiddenFix { name: "sudo".into(), ..Default::default() }], "1 security fix(es) are hidden");
        check(
            &|s| s.withheld.kept_fixes = vec![KeptFix { name: "sudo".into(), ..Default::default() }],
            "apt keeps 1 security fix(es) back",
        );
        check(&|s| s.withheld.unfinished = strings(&["openssh-server"]), "still those of the release before");
        check(
            &|s| s.withheld.held_updates = vec![up("mariadb-server", "1", "2", "Debian-Security:13/stable-security")],
            "1 package(s) on hold miss a security fix",
        );
        check(&|s| s.os = debian("11"), "this release gets no more security updates");
        check(&|s| s.other = Some(other("14", "forky", true)), "the apt sources name another release (forky)");
        // the same doubts stand below the numbers of `show`
        let mut s = healthy();
        s.lists_age_days = Some(20);
        assert!(plain(&render_show(&s)).contains("but the package lists are 20 days old"));

        // the versions are the newest, but one of them does not run
        let mut s = healthy();
        s.audit = strings(&["nginx-common"]);
        assert!(!says_up_to_date(&review(&s)));
        // what is left behind without a security fix does not keep the green line away, but it is no "all"
        let line = |change: &dyn Fn(&mut UpdatesState)| {
            let mut s = healthy();
            change(&mut s);
            review(&s).into_iter().find(|x| x.level == Level::Ok).unwrap().message
        };
        let except = "all packages up to date, except for what is named below (package lists from today)";
        assert_eq!(line(&|s| s.withheld.kept = strings(&["libfoo"])), except);
        assert_eq!(line(&|s| s.withheld.pro = strings(&["7zip"])), except);
        assert_eq!(line(&|s| s.withheld.held = strings(&["nginx"])), "all packages up to date (package lists from today)");
    }

    #[test]
    fn test_age_of_the_lists() {
        assert_eq!(lists_age(None, Some(3)), None, "no lists at all");
        assert_eq!(lists_age(Some(0), None), Some(0));
        // F9: a third-party source answered today, Debian's own servers have not for 20 days
        assert_eq!(lists_age(Some(0), Some(20)), Some(20));
        assert_eq!(lists_age(Some(0), Some(1)), Some(0));
        assert_eq!(lists_age(Some(40), Some(0)), Some(0), "files keep the date of the server they came from");
    }

    #[test]
    fn test_missing_and_old_lists() {
        let mut s = healthy();
        s.lists_age_days = None;
        s.security_lists_age_days = None;
        assert_eq!(find(&review(&s), "lists-missing").level, Level::Warn);
        // a server installed today, or a container image: not known, and no alarm
        s.auto.setup_days = Some(0);
        let f = review(&s);
        assert!(!has(&f, "lists-missing") && !says_up_to_date(&f));
        assert!(f.iter().any(|x| x.unchecked && x.message.contains("not downloaded yet")), "{:?}", f);

        let mut s = healthy();
        s.lists_age_days = Some(9);
        s.refresh_fails = true;
        let old = find(&review(&s), "lists-old").clone();
        assert!(old.details[0].contains("apt tries to refresh them every day and fails"), "{:?}", old);
        assert_eq!(s.blocked().as_deref(), Some("the package lists are 9 days old"));
    }

    #[test]
    fn test_sources_that_do_not_answer() {
        // no security archive at all
        let mut s = healthy();
        s.sources.retain(|x| !x.security());
        let f = review(&s);
        let none = find(&f, "no-security-source");
        assert_eq!(none.level, Level::Fail);
        let line = "deb http://security.debian.org/debian-security trixie-security main";
        assert!(plain(&none.details[0]).ends_with(line), "{:?}", none);
        assert!(f.iter().any(|x| x.message.contains("but no security archive is among the apt sources")), "no green unattended-upgrades");
        s.pending.upgrades = vec![up("tzdata", "2025a", "2025b", "Debian:13-updates/stable-updates")];
        assert!(review(&s).iter().any(|x| x.message.starts_with("1 other update(s) pending: tzdata")), "nobody can say what it fixes");
        s.pending = Pending::default();

        // Ubuntu has every security fix in noble-updates as well: they do come, but unattended-upgrades leaves them there
        let ubuntu = |dump: &str| UpdatesState {
            os: sys::parse_os_release("ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n"),
            releases: rel::builtin_releases("ubuntu"),
            sources: parse_policy_sources(NOBLE).into_iter().filter(|x| !x.security()).collect(),
            security_lists_age_days: None,
            auto: healthy_auto(dump),
            ..healthy()
        };
        let mut u = ubuntu(DEBIAN_DUMP);
        let f = review(&u);
        let way = find(&f, "no-security-source");
        assert!(way.level == Level::Warn && way.message.contains("its fixes only come with noble-updates"), "{:?}", way);
        assert!(way.message.ends_with("unattended-upgrades does not install them from there"), "{:?}", way);
        assert!(says_up_to_date(&f) && !f.iter().any(|x| x.message.starts_with("security updates install themselves")), "{:?}", f);
        let line = "deb http://archive.ubuntu.com/ubuntu noble-security main restricted universe multiverse";
        assert!(plain(&way.details[0]).ends_with(line), "{:?}", way);
        // the archive of Ubuntu Pro has no such suite
        let esm = "https://esm.ubuntu.com/apps/ubuntu";
        u.sources
            .insert(0, AptSource { origin: "UbuntuESMApps".into(), uri: esm.into(), site: "esm.ubuntu.com".into(), ..Default::default() });
        assert_eq!(security_source_line(&u), line);
        let from_updates = "Unattended-Upgrade::Allowed-Origins:: \"${distro_id}:${distro_codename}-updates\";\n";
        let f = review(&ubuntu(&format!("{}{}", DEBIAN_DUMP, from_updates)));
        assert!(find(&f, "no-security-source").message.ends_with("marks them as security fixes"), "{:?}", f);
        assert!(f.iter().any(|x| x.message.starts_with("security updates install themselves")), "{:?}", f);
        let mut none = ubuntu(DEBIAN_DUMP);
        none.sources.clear();
        assert_eq!(find(&review(&none), "no-security-source").level, Level::Fail);

        // the source is configured, but its list never came
        let line = |uri: &str, suite: &str| format!("{}|{}|/var/lib/apt/lists/x_Packages|/etc/apt/sources.list.d/x.list:1\n", uri, suite);
        s.targets = parse_targets(&line("http://deb.debian.org/debian-security", "trixie-security"));
        s.missing = s.targets.clone();
        let f = review(&s);
        assert!(!has(&f, "no-security-source"));
        let never = find(&f, "source-never-downloaded:deb.debian.org");
        assert_eq!((never.level, never.fix.as_deref()), (Level::Fail, Some("sudo apt-get update")));
        assert!(never.message.starts_with("the package list of trixie-security from deb.debian.org was never downloaded"), "{:?}", never);
        assert!(s.doubts().contains(&"the list of trixie-security was never downloaded".to_string()), "{:?}", s.doubts());
        // a vendor's: said, but the server is up to date as far as Debian goes
        let mut s = healthy();
        s.missing = parse_targets(&line("https://repo.example.com/apt", "stable"));
        let f = review(&s);
        assert_eq!(find(&f, "source-never-downloaded:repo.example.com").level, Level::Warn);
        assert!(says_up_to_date(&f), "{:?}", f);

        // the security list alone is stale
        let mut s = healthy();
        s.security_lists_age_days = Some(21);
        let old = find(&review(&s), "security-list-old").clone();
        assert!(
            old.level == Level::Warn && old.message.contains("security archive is 21 days old, although others are fresh"),
            "{:?}",
            old
        );
    }

    #[test]
    fn test_sources_that_name_another_release() {
        // A4: `upgrade` replaced 129 packages of a Debian 12 with those of 13 and left 39 behind, openssh-server among them
        let line = |suite: &str| format!("http://deb.debian.org/debian|{}|/var/lib/apt/lists/x_Packages|/etc/apt/sources.list:1\n", suite);
        let mut s = bookworm();
        s.targets = parse_targets(&line("trixie"));
        s.other = Some(other("13", "trixie", true));
        let f = review(&s);
        let o = find(&f, "sources-other-release");
        assert_eq!((o.level, o.fix.as_deref()), (Level::Fail, Some(FIX_RELEASE)));
        assert_eq!(o.message, "the apt sources name Debian 13 (trixie), but this server runs Debian 12 (bookworm)");
        let details = plain(&o.details.join("\n"));
        assert!(details.contains("sq refuses it; don't run apt upgrade either"), "{}", details);
        assert!(
            details.contains("to stay on Debian 12: sudo sed -i 's/\\btrixie\\b/bookworm/g' /etc/apt/sources.list && sudo apt-get update")
        );
        assert!(!says_up_to_date(&f) && !f.iter().any(|x| x.fix.as_deref() == Some(FIX_UPGRADE)), "no upgrade is offered: {:?}", f);
        assert!(plain(&render_show(&s)).contains("not compared: the apt sources name Debian 13 (trixie)"));
        // `stable` moved on by itself: there is no name to replace
        s.targets = parse_targets(&line("stable"));
        let details = plain(&other_release_finding(&s, &s.other.clone().unwrap()).details.join("\n"));
        assert!(details.contains("write bookworm instead of the suite name in the source files"), "{}", details);
        // testing on a stable server: there is no upgrade to a release that is not out, only the way back
        let mut s = healthy();
        s.targets = parse_targets(&line("forky"));
        s.other = Some(other("14", "forky", true));
        let o = find(&review(&s), "sources-other-release").clone();
        assert_eq!(o.fix.as_deref(), Some("sudo sed -i 's/\\bforky\\b/trixie/g' /etc/apt/sources.list && sudo apt-get update"));
        assert!(o.details[1].contains("Debian 14 is not released yet"), "{:?}", o.details);

        // the other way round: upgraded, and the sources were forgotten
        let mut s = healthy();
        s.targets = parse_targets(&line("bookworm"));
        s.other = Some(other("12", "bookworm", false));
        let o = find(&review(&s), "sources-other-release").clone();
        assert!(o.message.contains("still name Debian 12 (bookworm), but this server runs Debian 13 (trixie): it gets no updates"));
        assert_eq!(o.fix.as_deref(), Some("sudo sed -i 's/\\bbookworm\\b/trixie/g' /etc/apt/sources.list && sudo apt-get update"));

        // testing added to stable for one package, without a pin: apt would take everything from it
        let mut s = healthy();
        s.targets = parse_targets(&line("testing"));
        s.other = Some(OtherRelease { mixed: true, ..other("14", "forky", true) });
        let o = find(&review(&s), "sources-other-release").clone();
        assert_eq!(o.message, "Debian 14 (forky) is among the apt sources of this Debian 13 (trixie), and apt prefers its packages");
        assert_eq!(
            o.fix.as_deref(),
            Some("printf 'Package: *\\nPin: release n=forky*\\nPin-Priority: 100\\n' | sudo tee /etc/apt/preferences.d/sq-forky")
        );
        assert!(plain(&o.details.join("\n")).contains("sudo apt install -t forky <package>"), "{:?}", o.details);
        // the same with unstable, which has no version and is never released
        s.other = Some(OtherRelease { mixed: true, ..other("", "sid", true) });
        let f = review(&s);
        let o = find(&f, "sources-other-release").clone();
        assert_eq!(o.message, "Debian sid is among the apt sources of this Debian 13 (trixie), and apt prefers its packages");
        assert!(o.details[1].contains("it is never released, and there is no way back from it"), "{:?}", o.details);
        assert!(o.fix.unwrap().contains("Pin: release n=sid*"));
        assert!(!says_up_to_date(&f) && !f.iter().any(|x| x.fix.as_deref() == Some(FIX_UPGRADE)));
    }

    fn other(version: &str, codename: &str, newer: bool) -> OtherRelease {
        OtherRelease { version: version.into(), codename: codename.into(), newer, mixed: false }
    }

    #[test]
    fn test_what_stays_behind() {
        let mut s = healthy();
        s.withheld = Withheld {
            held: strings(&["docker-ce", "mariadb-server"]),
            held_updates: vec![
                up("docker-ce", "5:27.5.0-1", "5:27.5.1-1", "Docker:trixie"),
                up("mariadb-server", "1:11.8.2-1", "1:11.8.3-0+deb13u1", "Debian-Security:13/stable-security"),
            ],
            kept: strings(&["libfoo"]),
            kept_sure: true,
            ..Default::default()
        };
        let f = review(&s);
        assert_eq!(find(&f, "held-security-fix:mariadb-server").level, Level::Warn);
        assert!(f.iter().any(|x| x.message.starts_with("1 package(s) on hold, never upgraded")
            && x.message.contains("waiting: docker-ce 5:27.5.0-1 → 5:27.5.1-1")));
        assert!(!says_up_to_date(&f), "not while a held package misses a fix");
        assert!(f.iter().any(|x| x.message.starts_with("1 package(s) kept back, no security fix among them: libfoo")));
        let show = plain(&render_show(&s));
        assert!(show.contains("on hold           2 (docker-ce, mariadb-server)") && show.contains("1 kept back"), "{}", show);

        // F10: the fix is in the lists, below an older version
        let mut s = healthy();
        s.hidden = vec![HiddenFix { name: "sudo".into(), installed: "1.9.16p2-3".into(), fixed: "1.9.16p2-3+deb13u1".into() }];
        s.ranked_below = Some((500, 990));
        let f = review(&s);
        assert_eq!(find(&f, "security-fix-hidden").level, Level::Fail);
        assert!(f.iter().any(|x| x.message.contains("but apt's priorities hide the security archive from it")), "{:?}", f);
    }

    #[test]
    fn test_archived_security_archive() {
        // Debian 11 after its LTS: security.debian.org no longer has its files (the jq 404 of 2026-12)
        let src = |site: &str| AptSource {
            site: site.into(),
            origin: "Debian".into(),
            label: "Debian-Security".into(),
            codename: "bullseye-security".into(),
            ..Default::default()
        };
        let mut s = healthy();
        s.os = debian("11");
        s.sources = vec![src("security.debian.org")];
        let f = review(&s);
        let w = find(&f, "security-archive-eol");
        assert_eq!(w.level, Level::Warn);
        assert!(w.message.contains("from security.debian.org/debian-security fails with \"404 Not Found\""), "{}", w.message);
        assert!(w.details[0].contains("http://archive.debian.org/debian-security") && w.details[1].contains(FIX_RELEASE));
        assert!(w.fix.is_none(), "sq does not know the file");
        assert!(
            f.iter().any(|x| x.level == Level::Info && x.message.contains("but this release gets no more security updates")),
            "{:?}",
            f
        );
        let hints = plain(&missing_files(&s).join("\n"));
        assert!(hints.contains("is expected here") && hints.contains("moved its security updates from security.debian.org"), "{}", hints);
        // the source files are known: one command
        let line = |uri: &str| parse_targets(&format!("{}|bullseye-security|/var/lib/apt/lists/x_Packages|/etc/apt/sources.list:3\n", uri));
        s.targets = line("http://security.debian.org/debian-security");
        let w = find(&review(&s), "security-archive-eol").clone();
        assert_eq!(
            w.fix.as_deref(),
            Some(
                "sudo sed -i -E 's#//(security|deb)\\.debian\\.org/debian-security#//archive.debian.org/debian-security#' /etc/apt/sources.list && sudo apt-get update"
            )
        );
        assert!(w.details.len() == 1 && plain(&missing_files(&s).join("\n")).contains("fix: sudo sed -i -E"), "{:?}", w);
        s.targets = line("http://security.debian.org");
        assert!(archive_command(&s).is_none(), "an address without the path: the command would miss it");
        // already on the archive, a paid source, or a supported release: nothing to say
        s.sources = vec![src("archive.debian.org")];
        assert!(archived_security(&s).is_none());
        s.sources = vec![src("security.debian.org"), AptSource { site: "deb.freexian.com".into(), ..Default::default() }];
        assert!(archived_security(&s).is_none(), "ELTS keeps it supported");
        let s = healthy();
        assert!(archived_security(&s).is_none());
        assert!(plain(&missing_files(&s).join("\n")).contains("run it again later"));
    }

    fn old_code(services: &[&str]) -> Option<restarts::Stale> {
        Some(restarts::Stale { services: strings(services), ..Default::default() })
    }

    #[test]
    fn test_restarts_after_an_update() {
        let mut s = healthy();
        s.stale = old_code(&["nginx"]);
        assert_eq!(find(&review(&s), "old-code-running").fix.as_deref(), Some("sudo systemctl restart nginx"));
        // a needed reboot already covers it, and it stops the containers too
        s.reboot_required_by = vec!["libc6".into()];
        s.docker = Some(docker::RestartFacts { running: 3, stay_stopped: vec!["web2".into()], ..Default::default() });
        let f = review(&s);
        assert!(!has(&f, "old-code-running"));
        let reboot = find(&f, "reboot-needed");
        assert!(reboot.message == "reboot required by: libc6" && reboot.details[0].contains("web2"), "{:?}", reboot);
        // without root nobody knows
        let mut s = healthy();
        s.stale = None;
        assert!(review(&s).iter().any(|x| x.unchecked && x.message.contains("it needs root")));
        assert!(plain(&render_show(&s)).contains("unknown (needs root)"));
    }

    #[test]
    fn test_no_reboot_while_an_installation_is_not_finished() {
        let old = UpdatesState { stale: old_code(&["systemd", "nginx"]), ..healthy() };
        let new_kernel = UpdatesState { newest_kernel: Some("6.12.41+deb13-amd64".into()), ..healthy() };
        for (s, key) in [(old, "old-code-running"), (new_kernel, "reboot-needed")] {
            assert_eq!(find(&review(&s), key).fix.as_deref(), Some("sudo reboot"));
            let half = UpdatesState { audit: strings(&["linux-image-6.12.41+deb13-amd64"]), ..s.clone() };
            let busy = UpdatesState { holder: Some(Holder { pid: 7, installing: true, ..Default::default() }), ..s };
            for s in [half, busy] {
                let f = review(&s);
                let f = find(&f, key);
                assert!(f.fix.is_none() && f.details.iter().any(|d| d.contains("may not start")), "{:?}", f);
            }
        }
        // restarting one service is fine
        let s = UpdatesState { stale: old_code(&["nginx"]), dpkg_interrupted: true, ..healthy() };
        assert_eq!(find(&review(&s), "old-code-running").fix.as_deref(), Some("sudo systemctl restart nginx"));
    }

    #[test]
    fn test_what_was_agreed_to_is_what_is_installed() {
        let up = |name: &str, new: &str| Upgrade { name: name.into(), old: "1".into(), new: new.into(), ..Default::default() };
        let shown = Pending { upgrades: vec![up("openssl", "2"), Upgrade { security: true, ..up("curl", "3") }], ..Default::default() };
        // the order, and what only the preview adds, mean nothing
        assert!(same_upgrades(&shown, &Pending { upgrades: vec![up("curl", "3"), up("openssl", "2")], ..Default::default() }));
        let with_docker = Pending { upgrades: [shown.upgrades.clone(), vec![up("docker-ce", "9")]].concat(), ..Default::default() };
        assert!(!same_upgrades(&shown, &with_docker), "the lists were refreshed while the question was open");
        assert!(!same_upgrades(&shown, &Pending { upgrades: vec![up("curl", "4"), up("openssl", "2")], ..Default::default() }));
        assert!(!same_upgrades(&shown, &Pending::default()), "unattended-upgrades was faster");
        assert!(!same_upgrades(&shown, &Pending { error: Some("Unmet dependencies.".into()), ..shown.clone() }));
    }

    #[test]
    fn test_nothing_pending_is_not_up_to_date() {
        // the metapackage went along with a purged kernel: apt has nothing to offer, for ever
        let mut s = healthy();
        s.withheld.kernel =
            Some(withheld::LoneKernel { package: "linux-image-6.12.38+deb13-amd64".into(), follower: Some("linux-image-amd64".into()) });
        let f = review(&s);
        assert_eq!(find(&f, "kernel-without-updates").fix.as_deref(), Some("sudo apt install linux-image-amd64"));
        assert!(!f.iter().any(|x| x.message.starts_with("all packages up to date")), "{:?}", f);
        assert_eq!(s.doubts(), ["the kernel gets no updates (linux-image-amd64 is not installed)"]);
        // a release upgrade switched Docker's source off
        let mut s = healthy();
        s.withheld.sourceless = vec![("docker-ce".into(), "5:27.5.1-1".into()), ("vendor-agent".into(), "2.0".into())];
        let f = review(&s);
        assert!(find(&f, "no-source:docker-ce").details[0].contains("Enabled: no"), "{:?}", f);
        assert!(
            f.iter().any(|x| x.message == "all packages up to date, except for what is named below (package lists from today)"),
            "{:?}",
            f
        );
    }

    #[test]
    fn test_what_update_could_not_repair() {
        let nowhere = |_: &str| None;
        let there = |key: &str| key.ends_with("::Automatic-Reboot").then(|| "/etc/apt/apt.conf.d/99local".to_string());
        assert_eq!(still_wrong(&healthy(), false, &nowhere), None);
        let text = still_wrong(&healthy(), true, &nowhere).unwrap();
        assert!(text.contains("a file in /etc/apt/apt.conf.d that is read later overrides"), "{}", text);
        let text = still_wrong(&healthy(), true, &there).unwrap();
        assert!(
            text.contains("another value: /etc/apt/apt.conf.d/99local sets it too, and is read after /etc/apt/apt.conf.d/52sq"),
            "{}",
            text
        );
        let mut s = healthy();
        s.auto = healthy_auto(&DEBIAN_DUMP.replace("Unattended-Upgrade \"1\"", "Unattended-Upgrade \"0\""));
        assert!(still_wrong(&s, false, &nowhere).unwrap().contains("APT::Periodic::Unattended-Upgrade still switches it off"));
        s.auto = healthy_auto(&DEBIAN_DUMP.replace("Unattended-Upgrade \"1\"", "Unattended-Upgrade \"30\""));
        let text = still_wrong(&s, false, &nowhere).unwrap();
        assert!(text.starts_with("APT::Periodic::Unattended-Upgrade still lets it run only every 30 days: a file in"), "{}", text);
        s.auto.installed = false;
        assert!(still_wrong(&s, false, &nowhere).unwrap().contains("still not installed"));
    }

    #[test]
    fn test_upgrade_command_waits_for_the_lock() {
        // plain `sudo apt-get upgrade` fails at once while unattended-upgrades is at work
        let mut p = Pending::default();
        p.upgrades.push(up("libc6", "2.41-12", "2.41-12+deb13u1", "Debian-Security:13/stable-security"));
        let cmd = upgrade_cmd(&p, false);
        assert!(cmd.ends_with("apt-get -o DPkg::Lock::Timeout=120 upgrade --with-new-pkgs -y"), "{}", cmd);
        let yes = upgrade_cmd(&p, true);
        assert!(yes.contains("env DEBIAN_FRONTEND=noninteractive") && yes.contains("--force-confold") && yes.contains("Lock::Timeout=120"));
        assert!(!cmd.contains("--fix-missing") && !yes.contains("--fix-missing"), "a mirror in the middle of an update: all or nothing");
        // F9: a vendor that does not deliver its package stopped the security fix of libc6 as well
        p.upgrades.push(up("docker-ce", "5:28.0.0-1", "5:28.0.4-1", "Docker:trixie"));
        assert!(
            upgrade_cmd(&p, false).ends_with(" --fix-missing upgrade --with-new-pkgs -y")
                && upgrade_cmd(&p, true).contains("--fix-missing")
        );
    }

    #[test]
    fn test_render_show() {
        let out = plain(&render_show(&healthy()));
        assert!(out.contains("release           Debian 13.8 (trixie) · security updates until 2028-08-09"), "{}", out);
        assert!(out.contains("unattended-upgr.  on, last run today") && out.contains("apt-daily, apt-daily-upgrade enabled"), "{}", out);
        let mut s = bookworm();
        s.pending = parse_simulation(SIM);
        let out = plain(&render_show(&s));
        assert!(out.contains("release           Debian 12.15 (bookworm) · LTS until 2028-06-30 · Debian 13 is out"), "{}", out);
        assert!(out.contains("versions & what it does: sq linux updates upgrade --dry-run"), "{}", out);
        // Docker's repository is not in unattended-upgrades' patterns
        let mut s = healthy();
        s.sources = parse_policy_sources(POLICY);
        assert!(plain(&render_show(&s)).contains("manual only       Docker (download.docker.com)"));
        assert!(review(&s).iter().any(|x| x.level == Level::Info && x.message.starts_with("not updated automatically")));
    }
}

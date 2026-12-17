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
//! `update` configures unattended-upgrades through the apt drop-in `/etc/apt/apt.conf.d/52sq-auto-upgrades`
//! (read after Debian's `20auto-upgrades` and `50unattended-upgrades`, so its values win).
//!
//! Two different things are called "upgrade":
//! - `upgrade` installs the fixes of the release the server already runs (`apt-get upgrade`): same software versions;
//! - a *release upgrade* (Debian 12 → 13) replaces every package with a new version. sq never runs one: `release`
//!   explains what it changes on this server, checks whether the server is ready, and lists the steps.

use super::sys::{self, Finding, Level, PromptSpec, ValueKind};
use super::{docker, updates_release as rel};
use crate::{color, util};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::path::Path;

pub const DROPIN_PATH: &str = "/etc/apt/apt.conf.d/52sq-auto-upgrades";
const CMD: &str = "sq linux updates";
const FIX_UPDATE: &str = "sq linux updates update";
const FIX_UPGRADE: &str = "sq linux updates upgrade";
pub const FIX_RELEASE: &str = "sq linux updates release";
const YES_NO: &[&str] = &["yes", "no"];
const TIMERS: &[&str] = &["apt-daily.timer", "apt-daily-upgrade.timer"];
const LISTS_DIR: &str = "/var/lib/apt/lists";
/// Written by apt's daily job / update-notifier after an `apt-get update` that succeeded.
const UPDATE_STAMPS: &[&str] = &["/var/lib/apt/periodic/update-success-stamp", "/var/lib/apt/periodic/update-stamp"];
/// Touched when unattended-upgrades finishes a run: by the tool itself, and by apt's daily job after it succeeded.
const UU_STAMPS: &[&str] = &["/var/lib/apt/periodic/unattended-upgrades-stamp", "/var/lib/apt/periodic/upgrade-stamp"];
/// The youngest of these tells how long unattended-upgrades can have been running here at all.
const UU_SETUP_FILES: &[&str] = &[DROPIN_PATH, "/var/lib/dpkg/info/unattended-upgrades.list", "/etc/machine-id"];
pub const APT_CACHE_DIR: &str = "/var/cache/apt/archives";

pub const AUTOREMOVE_CMD: &str = "apt-get autoremove --purge -y";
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
    pub security: bool,
    /// Where the new version comes from, as apt prints it: `Debian-Security:12/oldstable-security`, `Docker:bookworm`.
    pub origin: String,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Pending {
    pub upgrades: Vec<Upgrade>,
    pub kept_back: Vec<String>,
    /// apt could not work out the upgrade (broken dependencies, a source list it can't read): its error message.
    pub error: Option<String>,
}

impl Pending {
    pub fn total(&self) -> usize {
        self.upgrades.len()
    }

    pub fn security(&self) -> Vec<&Upgrade> {
        self.upgrades.iter().filter(|u| u.security).collect()
    }

    pub fn other(&self) -> Vec<&Upgrade> {
        self.upgrades.iter().filter(|u| !u.security).collect()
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
    Some(Upgrade { name, old, new: new.to_string(), security: origin.to_ascii_lowercase().contains("security"), origin })
}

/// Parse `apt-get -s upgrade` output: `Inst pkg [old] (new Debian-Security:12/stable-security [amd64])`
/// lines, plus the "kept back" list.
pub fn parse_simulation(out: &str) -> Pending {
    let mut p = Pending::default();
    let mut in_kept = false;
    for line in out.lines() {
        if line.starts_with("The following packages have been kept back") {
            in_kept = true;
            continue;
        }
        if in_kept {
            if line.starts_with(' ') {
                p.kept_back.extend(line.split_whitespace().map(String::from));
                continue;
            }
            in_kept = false;
        }
        if let Some(u) = line.strip_prefix("Inst ").and_then(parse_inst) {
            p.upgrades.push(u);
        }
    }
    p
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

/// `Remv pkg [ver]` lines of `apt-get -s autoremove`.
pub fn parse_autoremove(out: &str) -> Vec<String> {
    out.lines().filter_map(|l| l.strip_prefix("Remv ")).filter_map(|r| r.split_whitespace().next()).map(String::from).collect()
}

/// `Key "value";` lines of `apt-config dump` (last assignment wins).
pub fn parse_apt_config(out: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in out.lines() {
        let Some((key, rest)) = line.trim().split_once(' ') else {
            continue;
        };
        let value = rest.trim().trim_end_matches(';').trim_matches('"').to_string();
        map.insert(key.to_string(), value);
    }
    map
}

/// The entries of an apt list option (`Key:: "value";` lines of `apt-config dump`).
pub fn apt_config_list(out: &str, key: &str) -> Vec<String> {
    let prefix = format!("{}:: ", key);
    out.lines()
        .filter_map(|l| l.trim().strip_prefix(&prefix))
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
/// running `-amd64` one (or `-aws` next to `-generic`) is another kernel, not an update waiting for a reboot.
pub fn newest_kernel(names: &[String], running: &str) -> Option<String> {
    names
        .iter()
        .filter_map(|n| n.strip_prefix("vmlinuz-"))
        .filter(|k| running.is_empty() || same_flavor(k, running))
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
    /// `None`: Docker isn't installed, or its daemon can't be asked.
    pub docker: Option<docker::RestartFacts>,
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
    if who.starts_with("Debian") || who.starts_with("Ubuntu") || who.starts_with("Raspbian") || who.starts_with("Raspberry") {
        return None;
    }
    Some(if who.is_empty() || who == "." { "an unnamed source".to_string() } else { who.to_string() })
}

fn matching<'a>(p: &'a Pending, globs: &[&str]) -> Vec<&'a Upgrade> {
    p.upgrades.iter().filter(|u| !u.old.is_empty() && globs.iter().any(|g| sys::wildcard_match(g, &u.name))).collect()
}

fn listed(items: &[String], max: usize) -> String {
    let shown: Vec<&str> = items.iter().take(max).map(String::as_str).collect();
    if items.len() > shown.len() { format!("{}, … (+{})", shown.join(", "), items.len() - shown.len()) } else { shown.join(", ") }
}

/// Packages whose upgrade restarts the Docker daemon.
const DOCKER_ENGINE: &[&str] = &["docker-ce", "docker.io", "moby-engine", "containerd.io", "containerd"];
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
    if !matching(p, &["libc6"]).is_empty() {
        push(
            Level::Warn,
            true,
            "libc6, the C library every program uses, is updated: running services keep the old code in memory until they \
             restart. A reboot afterwards is the simple way to make everything use the fix"
                .to_string(),
        );
    }

    // --- Docker: the daemon restarts
    let engine = matching(p, DOCKER_ENGINE);
    if !engine.is_empty() {
        let pkgs = listed(&names(&engine), 4);
        let (level, text) = match &ctx.docker {
            Some(d) if d.running == 0 => {
                (Level::Info, format!("Docker is updated ({}): its daemon restarts; no container is running now", pkgs))
            }
            Some(d) if d.live_restore => (
                Level::Info,
                format!(
                    "Docker is updated ({}): its daemon restarts. live-restore is on, so the {} running container(s) keep running \
                     through a patch update (a new major Docker version still restarts them)",
                    pkgs, d.running
                ),
            ),
            Some(d) if d.at_risk() == 0 => (
                Level::Info,
                format!(
                    "Docker is updated ({}): its daemon restarts, so the {} running container(s) stop for a moment. All of them \
                     have a restart policy (always / unless-stopped) and come back by themselves",
                    pkgs, d.running
                ),
            ),
            Some(d) => (
                Level::Warn,
                format!(
                    "Docker is updated ({}): its daemon restarts, so the {} running container(s) stop. {}. Start them again \
                     afterwards (docker start <name>), or give them `restart: unless-stopped` first",
                    pkgs,
                    d.running,
                    d.outcome(6)
                ),
            ),
            None => (
                Level::Warn,
                format!(
                    "Docker is updated ({}): its daemon restarts, so running containers stop. Only containers with the restart \
                     policy always or unless-stopped come back by themselves",
                    pkgs
                ),
            ),
        };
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
    let libs = updated_libraries(p);
    if !libs.is_empty() {
        let tls = if matching(p, TLS_LIBS).is_empty() { "" } else { ", the TLS library among them" };
        push(
            Level::Info,
            false,
            format!(
                "{} updated ({}){}: nothing restarts by itself, so running services keep the old code in memory until they \
                 restart. After the upgrade sq lists the services that still run it",
                if libs.len() == 1 { "a library is".to_string() } else { format!("{} libraries are", libs.len()) },
                listed(&libs, 4),
                tls
            ),
        );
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
    let (security, other) = (p.security(), p.other());
    let fresh = p.upgrades.iter().filter(|u| u.old.is_empty()).count();
    let mut lines = vec![format!(
        "{} package(s) to upgrade: {} security · {} other{}",
        color::bold_green(&p.total().to_string()),
        if security.is_empty() { "0".to_string() } else { color::red(&security.len().to_string()) },
        other.len(),
        if fresh == 0 { String::new() } else { format!(" ({} of them new)", fresh) }
    )];
    let width = p.upgrades.iter().map(|u| u.name.chars().count()).max().unwrap_or(0).min(36);
    for (label, list) in [("security", &security), ("other", &other)] {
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
        format!("  {} no reboot is forced; sq tells you which services to restart (or to reboot)", color::gray("after it:"))
    } else {
        format!("  {} no reboot needed", color::gray("after it:"))
    });
    lines
}

// ---------------------------------------------------------------------------------------------------------------------
// apt sources & what unattended-upgrades covers
// ---------------------------------------------------------------------------------------------------------------------

/// One apt source, as `apt-cache policy` lists it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AptSource {
    /// Host name (`deb.debian.org`, `download.docker.com`).
    pub site: String,
    /// Release file fields: `o=`, `l=`, `a=`, `n=`.
    pub origin: String,
    pub label: String,
    pub archive: String,
    pub codename: String,
}

impl AptSource {
    /// The distribution's own archive (Debian, Ubuntu and their security / backports archives).
    pub fn official(&self) -> bool {
        ["Debian", "Ubuntu", "Raspbian", "Raspberry Pi Foundation"].iter().any(|d| self.origin.starts_with(d))
    }

    pub fn security(&self) -> bool {
        [&self.label, &self.archive, &self.codename].iter().any(|f| f.to_ascii_lowercase().contains("security"))
    }

    pub fn backports(&self) -> bool {
        [&self.archive, &self.codename].iter().any(|f| f.contains("backports"))
    }

    /// `Docker (download.docker.com)`.
    pub fn display(&self) -> String {
        match (self.origin.is_empty() || self.origin == ".", self.site.is_empty()) {
            (true, true) => "unnamed source".to_string(),
            (true, false) => self.site.clone(),
            (false, true) => self.origin.clone(),
            (false, false) => format!("{} ({})", self.origin, self.site),
        }
    }
}

/// The sources in `apt-cache policy` output: a `release v=…,o=…,a=…,n=…,l=…` line followed by `origin <host>`.
pub fn parse_policy_sources(out: &str) -> Vec<AptSource> {
    let mut list: Vec<AptSource> = Vec::new();
    let mut current: Option<AptSource> = None;
    let flush = |src: Option<AptSource>, list: &mut Vec<AptSource>| {
        if let Some(s) = src
            && s.archive != "now"
            && !list.contains(&s)
        {
            list.push(s);
        }
    };
    for line in out.lines() {
        let t = line.trim();
        if let Some(fields) = t.strip_prefix("release ") {
            flush(current.take(), &mut list);
            let mut s = AptSource::default();
            for kv in fields.split(',') {
                match kv.split_once('=') {
                    Some(("o", v)) => s.origin = v.to_string(),
                    Some(("l", v)) => s.label = v.to_string(),
                    Some(("a", v)) => s.archive = v.to_string(),
                    Some(("n", v)) => s.codename = v.to_string(),
                    _ => {}
                }
            }
            current = Some(s);
        } else if let Some(site) = t.strip_prefix("origin ")
            && let Some(s) = current.as_mut()
        {
            s.site = site.trim().to_string();
        }
    }
    flush(current, &mut list);
    list
}

/// What unattended-upgrades installs from: its `Origins-Pattern` entries, plus `Allowed-Origins` (`origin:archive`
/// pairs) written as patterns.
pub fn uu_patterns(apt_config_dump: &str) -> Vec<String> {
    let mut list = apt_config_list(apt_config_dump, "Unattended-Upgrade::Origins-Pattern");
    for pair in apt_config_list(apt_config_dump, "Unattended-Upgrade::Allowed-Origins") {
        if let Some((o, a)) = pair.split_once(':') {
            list.push(format!("o={},a={}", o, a));
        }
    }
    list
}

/// One unattended-upgrades pattern (`origin=Debian,codename=${distro_codename},label=Debian-Security`) against a
/// source: every `key=glob` must match, as in unattended-upgrades' own `match_whitelist_string`.
pub fn pattern_matches(pattern: &str, src: &AptSource, distro_id: &str, codename: &str) -> bool {
    let p = pattern.replace("${distro_id}", distro_id).replace("${distro_codename}", codename);
    let mut any = false;
    for token in p.split(',') {
        let Some((k, v)) = token.split_once('=') else {
            continue;
        };
        let field = match k.trim() {
            "o" | "origin" => &src.origin,
            "l" | "label" => &src.label,
            "a" | "archive" | "suite" => &src.archive,
            "n" | "codename" => &src.codename,
            "site" => &src.site,
            "c" | "component" => continue,
            _ => return false,
        };
        if !sys::wildcard_match(v.trim(), field) {
            return false;
        }
        any = true;
    }
    any
}

/// Third-party sources unattended-upgrades does not install from: their packages only move with a manual upgrade.
pub fn manual_only_sources<'a>(sources: &'a [AptSource], patterns: &[String], os: &sys::OsRelease) -> Vec<&'a AptSource> {
    let distro_id = rel::distro_id(os);
    sources
        .iter()
        .filter(|s| !s.official())
        .filter(|s| !patterns.iter().any(|p| pattern_matches(p, s, &distro_id, &os.version_codename)))
        .collect()
}

// ---------------------------------------------------------------------------------------------------------------------
// Services that still run replaced code
// ---------------------------------------------------------------------------------------------------------------------

/// Prints PID 1's cgroup (`root|…`), then `pid|cgroup|comm` of every process that still maps a program or library
/// file an update deleted. dpkg replaces a file by unlinking the old one; a running process keeps the old copy
/// until it restarts.
const STALE_SCRIPT: &str = r#"echo "root|$(tail -n 1 /proc/1/cgroup 2>/dev/null)"; for d in /proc/[0-9]*; do grep -qE '^[0-9a-f]+-[0-9a-f]+ ..x. .* /(usr/)?(lib|lib64|libexec|bin|sbin)/.* \(deleted\)$' "$d/maps" 2>/dev/null || continue; echo "${d#/proc/}|$(tail -n 1 "$d/cgroup" 2>/dev/null)|$(cat "$d/comm" 2>/dev/null)"; done"#;

/// The system service a cgroup path belongs to: `<prefix>/system.slice/[….slice/]name.service[/…]`. `None` for login
/// sessions and user services (they end with the session) and for anything inside a container (`….scope`,
/// `machine.slice`, `kubepods`): its files are not this system's.
fn service_unit(path: &str, prefix: &str) -> Option<String> {
    let mut parts = path.strip_prefix(prefix)?.split('/').filter(|c| !c.is_empty());
    if parts.next()? != "system.slice" {
        return None;
    }
    for part in parts {
        if let Some(unit) = part.strip_suffix(".service") {
            return Some(unit.to_string());
        }
        if !part.ends_with(".slice") {
            return None;
        }
    }
    None
}

/// The system services in `STALE_SCRIPT` output (`412|0::/system.slice/nginx.service|nginx`), by unit name without
/// `.service`. PID 1 counts as `systemd`. A container's shim is left out: it only restarts with its container.
pub fn parse_stale(out: &str) -> Vec<String> {
    let cgroup_path = |line: &str| line.splitn(3, ':').nth(2).unwrap_or("").to_string();
    // where this system's own cgroup tree starts: empty on a host, the container's cgroup inside a container
    let prefix = out
        .lines()
        .find_map(|l| l.strip_prefix("root|"))
        .map(|l| {
            let path = cgroup_path(l);
            path.strip_suffix("/init.scope").unwrap_or(&path).trim_end_matches('/').to_string()
        })
        .unwrap_or_default();
    let mut list: Vec<String> = Vec::new();
    for line in out.lines().filter(|l| !l.starts_with("root|")) {
        let mut f = line.splitn(3, '|');
        let (Some(pid), Some(cgroup)) = (f.next(), f.next()) else {
            continue;
        };
        let comm = f.next().unwrap_or("");
        let unit = if pid.trim() == "1" {
            Some("systemd".to_string())
        } else if comm.starts_with("containerd-shim") {
            None
        } else {
            service_unit(&cgroup_path(cgroup), &prefix)
        };
        if let Some(u) = unit
            && !list.contains(&u)
        {
            list.push(u);
        }
    }
    list.sort();
    list
}

/// `None` without root: other users' process maps can't be read.
pub fn stale_services() -> Option<Vec<String>> {
    sys::exec_root_noninteractive(&format!("sh -c {}", util::shell_single_quote(STALE_SCRIPT))).map(|o| parse_stale(&o))
}

/// Restarting these by hand is not a good idea (or not possible): reboot instead.
fn needs_reboot_to_restart(unit: &str) -> bool {
    unit == "systemd" || unit == "dbus" || unit.starts_with("systemd-") || unit.starts_with("getty@") || unit == "polkit"
}

fn stale_finding(stale: &[String]) -> Finding {
    let msg = format!("{} service(s) still run code an update replaced on disk, without its fix: {}", stale.len(), names_preview(stale));
    if stale.len() > 4 || stale.iter().any(|u| needs_reboot_to_restart(u)) {
        sys::warn(msg).with_fix("sudo reboot")
    } else {
        sys::warn(msg).with_fix(&format!("sudo systemctl restart {}", stale.join(" ")))
    }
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
    /// `apt-mark showhold`.
    pub held: Vec<String>,
    /// The updates held packages would get (from a simulation that ignores holds).
    pub held_updates: Vec<Upgrade>,
    /// Packages left half-installed or not configured (what `dpkg --audit` reports).
    pub audit: Vec<String>,
    /// `/var/lib/dpkg/updates` has entries: a dpkg run was cut off.
    pub dpkg_interrupted: bool,
    pub sources: Vec<AptSource>,
    /// Days since apt last fetched package lists, as far as the files tell; `None` when it never did.
    pub lists_age_days: Option<i64>,
    /// Age of the newest list of a security archive.
    pub security_lists_age_days: Option<i64>,
    pub running_kernel: String,
    pub newest_kernel: Option<String>,
    /// Packages listed in /run/reboot-required.pkgs (or `["(unknown)"]` when only the flag file exists).
    pub reboot_required_by: Vec<String>,
    /// Services still running code an update replaced; `None` without root.
    pub stale: Option<Vec<String>>,
    pub uu_installed: bool,
    pub apt_config: BTreeMap<String, String>,
    /// `apt-config dump` failed: nothing is known about unattended-upgrades.
    pub apt_config_error: Option<String>,
    pub uu_patterns: Vec<String>,
    pub timers_enabled: bool,
    pub uu_last_run_days: Option<i64>,
    /// How long unattended-upgrades can have been set up here: tells "enabled today, no run yet" from "never ran".
    pub uu_setup_age_days: Option<i64>,
    pub autoremove: Vec<String>,
    pub apt_cache: Option<u64>,
    pub dropin: Option<String>,
    pub today: i64,
}

impl UpdatesState {
    fn conf(&self, key: &str) -> &str {
        self.apt_config.get(key).map(String::as_str).unwrap_or("")
    }

    pub fn uu_enabled(&self) -> bool {
        // intervals in days (`1`, `7`) or `always`; `0` and unset switch the job off
        let on = |v: &str| !v.is_empty() && v != "0" && v != "false";
        self.uu_installed && on(self.conf("APT::Periodic::Update-Package-Lists")) && on(self.conf("APT::Periodic::Unattended-Upgrade"))
    }

    pub fn auto_reboot(&self) -> bool {
        apt_bool(self.conf("Unattended-Upgrade::Automatic-Reboot"))
    }

    pub fn reboot_time(&self) -> String {
        let t = self.conf("Unattended-Upgrade::Automatic-Reboot-Time");
        if t.is_empty() { "now".to_string() } else { t.to_string() }
    }

    pub fn reboot_needed(&self) -> bool {
        !self.reboot_required_by.is_empty() || self.kernel_outdated()
    }

    fn kernel_outdated(&self) -> bool {
        self.newest_kernel
            .as_ref()
            .is_some_and(|n| !self.running_kernel.is_empty() && version_cmp(n, &self.running_kernel) == Ordering::Greater)
    }

    /// Kept-back packages that are not simply on hold.
    fn kept_back(&self) -> Vec<String> {
        self.pending.kept_back.iter().filter(|k| !self.held.contains(k)).cloned().collect()
    }

    pub fn impact_ctx(&self, docker: Option<docker::RestartFacts>) -> ImpactCtx {
        ImpactCtx { running_kernel: self.running_kernel.clone(), os_version: self.os.version_id.clone(), point: self.point.clone(), docker }
    }
}

/// Run an apt simulation. apt reads its lists and sources as the calling user: when that fails for lack of
/// permission (a root-only file under /etc/apt), it is tried again as root.
fn simulate(args: &str) -> Pending {
    let cmd = format!("apt-get -s -o Debug::NoLocking=1 {}", args);
    let (is_err, out) = util::exec(&format!("{} 2>&1", cmd), false, false);
    if !is_err {
        return parse_simulation(&out);
    }
    if !sys::is_root()
        && let Some(out) = sys::exec_root_noninteractive(&cmd)
    {
        return parse_simulation(&out);
    }
    Pending { error: Some(first_apt_error(&out)), ..parse_simulation(&out) }
}

pub fn simulate_upgrade() -> Pending {
    simulate("upgrade --with-new-pkgs")
}

pub fn autoremove_candidates() -> Vec<String> {
    parse_autoremove(&util::exec("apt-get -s -o Debug::NoLocking=1 autoremove 2>/dev/null", false, false).1)
}

pub fn apt_cache_bytes() -> Option<u64> {
    sys::du_bytes(APT_CACHE_DIR)
}

/// `(days since the lists were last refreshed, age of the newest security list)`. apt stamps a list file with the
/// server's modification time, so a list alone only says how old the archive's last change is; the lists directory
/// and apt's own stamps say when an update last ran.
fn lists_ages() -> (Option<i64>, Option<i64>) {
    let files: Vec<String> = std::fs::read_dir(LISTS_DIR)
        .map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().to_string()).filter(|n| n.ends_with("Release")).collect())
        .unwrap_or_default();
    let age = |name: &String| sys::file_age_days(&format!("{}/{}", LISTS_DIR, name));
    let newest_release = files.iter().filter_map(age).min();
    let security = files.iter().filter(|n| n.to_ascii_lowercase().contains("security")).filter_map(age).min();
    let ran = newest_release.map(|r| {
        let stamps = UPDATE_STAMPS.iter().filter_map(|s| sys::file_age_days(s));
        stamps.chain(sys::file_age_days(LISTS_DIR)).fold(r, i64::min)
    });
    (ran, security)
}

fn reboot_required_by() -> Vec<String> {
    for dir in ["/run", "/var/run"] {
        if Path::new(&format!("{}/reboot-required", dir)).exists() {
            let pkgs: Vec<String> = std::fs::read_to_string(format!("{}/reboot-required.pkgs", dir))
                .map(|c| c.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect())
                .unwrap_or_default();
            return if pkgs.is_empty() { vec!["(unknown)".to_string()] } else { pkgs };
        }
    }
    Vec::new()
}

/// What `dpkg --audit` reports, read from `dpkg-query -W -f='${db:Status-Abbrev}|${Package}\n'` (which needs no root):
/// packages left unpacked, half-installed, half-configured or waiting for triggers, and those that must be
/// reinstalled. The abbreviation is wanted state, current state, error flag: `ii `, `iU `, `iF `, `iHR`.
pub fn parse_dpkg_problems(out: &str) -> Vec<String> {
    let mut list: Vec<String> = Vec::new();
    for line in out.lines() {
        let Some((status, name)) = line.split_once('|') else {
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

fn dpkg_interrupted() -> bool {
    std::fs::read_dir("/var/lib/dpkg/updates")
        .map(|d| d.flatten().any(|e| e.file_name().to_string_lossy().chars().all(|c| c.is_ascii_digit())))
        .unwrap_or(false)
}

/// `apt-config dump`, as root when the user may not read every file under /etc/apt.
fn read_apt_config() -> (String, Option<String>) {
    let (is_err, out) = util::exec("apt-config dump 2>&1", false, false);
    if !is_err {
        return (out, None);
    }
    match sys::exec_root_noninteractive("apt-config dump") {
        Some(out) => (out, None),
        None => (String::new(), Some(first_apt_error(&out))),
    }
}

fn lines_of(cmd: &str) -> Vec<String> {
    util::exec(&format!("{} 2>/dev/null", cmd), false, false).1.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect()
}

pub fn load_state() -> UpdatesState {
    let os = sys::read_os_release();
    let running = util::exec("uname -r", false, false).1.trim().to_string();
    let boot: Vec<String> =
        std::fs::read_dir("/boot").map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect()).unwrap_or_default();
    let (apt_dump, apt_config_error) = read_apt_config();
    let held = lines_of("apt-mark showhold");
    let held_updates = if held.is_empty() {
        Vec::new()
    } else {
        simulate("upgrade --with-new-pkgs --ignore-hold").upgrades.into_iter().filter(|u| held.contains(&u.name)).collect()
    };
    let (lists_age_days, security_lists_age_days) = lists_ages();
    UpdatesState {
        point: std::fs::read_to_string("/etc/debian_version").map(|c| c.trim().to_string()).unwrap_or_default(),
        releases: rel::load_releases(&os),
        pending: simulate_upgrade(),
        held,
        held_updates,
        audit: parse_dpkg_problems(&util::exec("dpkg-query -W -f='${db:Status-Abbrev}|${Package}\\n' 2>/dev/null", false, false).1),
        dpkg_interrupted: dpkg_interrupted(),
        sources: parse_policy_sources(&util::exec("apt-cache policy 2>/dev/null", false, false).1),
        lists_age_days,
        security_lists_age_days,
        newest_kernel: newest_kernel(&boot, &running),
        running_kernel: running,
        reboot_required_by: reboot_required_by(),
        stale: stale_services(),
        uu_installed: sys::pkg_installed("unattended-upgrades"),
        apt_config: parse_apt_config(&apt_dump),
        apt_config_error,
        uu_patterns: uu_patterns(&apt_dump),
        timers_enabled: TIMERS.iter().all(|t| sys::unit_enabled(t)),
        uu_last_run_days: UU_STAMPS.iter().filter_map(|p| sys::file_age_days(p)).min(),
        uu_setup_age_days: UU_SETUP_FILES.iter().filter_map(|p| sys::file_age_days(p)).min(),
        autoremove: autoremove_candidates(),
        apt_cache: apt_cache_bytes(),
        dropin: std::fs::read_to_string(DROPIN_PATH).ok(),
        today: sys::today_days(),
        os,
    }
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

/// `docker-ce 5:27.5.0 → 5:27.5.1` for the updates held packages miss.
fn held_changes(list: &[&Upgrade]) -> String {
    let items: Vec<String> = list.iter().map(|u| format!("{} {} → {}", u.name, u.old, u.new)).collect();
    listed(&items, 4)
}

pub fn review(s: &UpdatesState) -> Vec<Finding> {
    let mut f = Vec::new();
    let p = &s.pending;
    let gray = |t: &str| color::gray(t);

    // --- the package system itself
    if s.dpkg_interrupted {
        f.push(
            sys::fail("dpkg was cut off in the middle of an installation: apt refuses to install anything until it is finished")
                .with_fix("sudo dpkg --configure -a"),
        );
    }
    if !s.audit.is_empty() {
        f.push(
            sys::fail(format!("{} package(s) are half-installed or not configured: {}", s.audit.len(), names_preview(&s.audit)))
                .with_fix("sudo dpkg --configure -a"),
        );
    }

    // --- held packages that miss security fixes: first, so the fix line unholds before it upgrades
    let missed: Vec<&Upgrade> = s.held_updates.iter().filter(|u| u.security).collect();
    if !missed.is_empty() {
        f.push(
            sys::warn(format!("{} package(s) on hold miss security updates: {}", missed.len(), held_changes(&missed)))
                .with_fix(&format!("sudo apt-mark unhold {}", names(&missed).join(" "))),
        );
    }

    // --- pending updates
    if let Some(e) = &p.error {
        let mut finding = sys::fail(format!("apt cannot work out the updates: {}", e)).with_details(vec![
            gray("until this is fixed, nothing is upgraded: not by hand, and not by unattended-upgrades"),
            gray("see the whole message with: sudo apt-get update && apt-get -s upgrade"),
        ]);
        if e.to_ascii_lowercase().contains("unmet dependencies") {
            finding = finding.with_fix("sudo apt-get -f install");
        }
        f.push(finding);
    } else {
        let (security, other) = (p.security(), p.other());
        if !security.is_empty() {
            f.push(
                sys::fail(format!("{} security update(s) pending: {}", security.len(), names_preview(&names(&security))))
                    .with_fix(FIX_UPGRADE),
            );
        }
        if !other.is_empty() {
            f.push(sys::warn(format!("{} other update(s) pending: {}", other.len(), names_preview(&names(&other)))).with_fix(FIX_UPGRADE));
        }
        match s.lists_age_days {
            None => f.push(sys::warn("package lists were never downloaded: pending updates are unknown").with_fix(FIX_UPGRADE)),
            Some(age) if age > 7 => {
                f.push(sys::warn(format!("package lists are {} days old: pending updates may be missing", age)).with_fix(FIX_UPGRADE))
            }
            Some(_) if p.total() == 0 && !missed.is_empty() => {
                f.push(sys::info("no other update is pending: the held packages are what is missing").with_fix(FIX_UPGRADE))
            }
            Some(age) if p.total() == 0 => f.push(sys::ok(format!("all packages up to date (package lists from {})", days_ago(age)))),
            Some(_) => {}
        }
    }

    // --- where security updates come from
    let paid = rel::has_paid_source(&s.sources);
    let supported = matches!(
        rel::current_support(&s.os, &s.releases, s.today, paid),
        Some(rel::Support::Full(_) | rel::Support::Lts(_) | rel::Support::Paid(_))
    );
    if let Some(details) = archived_security(s) {
        f.push(
            sys::warn(format!(
                "{}'s security archive is past its end of life: Debian moves its files to archive.debian.org, \
                 and installing a security update from {} fails with \"404 Not Found\"",
                s.os.label(),
                details.0
            ))
            .with_details(details.1),
        );
    }
    if supported && !s.sources.is_empty() && !s.sources.iter().any(AptSource::security) {
        f.push(sys::fail("no security archive in the apt sources: security updates never reach this server").with_details(vec![gray(
            &format!(
                "add the {}-security suite to /etc/apt/sources.list (or sources.list.d), then: sudo apt-get update",
                s.os.version_codename
            ),
        )]));
    } else if supported
        && s.lists_age_days.is_some_and(|a| a <= 7)
        && let Some(age) = s.security_lists_age_days
        && age > 7
    {
        f.push(
            sys::warn(format!(
                "the security archive's package list is {} days old, although other lists are fresh: apt-get update is not reaching it",
                age
            ))
            .with_details(vec![gray("run: sudo apt-get update — and read what it reports for the security source")]),
        );
    }

    // --- packages that don't follow
    let other_held: Vec<String> = s.held.iter().filter(|h| !missed.iter().any(|m| &m.name == *h)).cloned().collect();
    if !other_held.is_empty() {
        let waiting = s.held_updates.iter().filter(|u| !u.security).collect::<Vec<_>>();
        let extra = if waiting.is_empty() { String::new() } else { format!("; waiting: {}", held_changes(&waiting)) };
        f.push(sys::info(format!(
            "{} package(s) on hold, never upgraded until you run apt-mark unhold: {}{}",
            other_held.len(),
            names_preview(&other_held),
            extra
        )));
    }
    let kept = s.kept_back();
    if !kept.is_empty() {
        f.push(sys::info(format!("{} package(s) kept back: {}", kept.len(), names_preview(&kept))).with_details(vec![gray(
            "upgrading them would remove or replace another package, which `upgrade` never does: sudo apt full-upgrade shows it \
                 and asks (on Ubuntu, a phased update simply arrives later)",
        )]));
    }

    // --- reboot / restarts
    if s.kernel_outdated() {
        f.push(
            sys::warn(format!(
                "reboot required: running kernel {}, installed {}",
                s.running_kernel,
                s.newest_kernel.clone().unwrap_or_default()
            ))
            .with_fix("sudo reboot"),
        );
    } else if !s.reboot_required_by.is_empty() {
        f.push(sys::warn(format!("reboot required by: {}", names_preview(&s.reboot_required_by))).with_fix("sudo reboot"));
    }
    if let Some(stale) = &s.stale
        && !stale.is_empty()
        && !s.reboot_needed()
    {
        f.push(stale_finding(stale));
    }

    // --- unattended-upgrades
    if let Some(e) = &s.apt_config_error {
        f.push(sys::warn(format!("apt's configuration can't be read ({}): the unattended-upgrades state is unknown", e)));
    } else if !s.uu_installed {
        f.push(sys::fail("unattended-upgrades is not installed: security updates are not applied automatically").with_fix(FIX_UPDATE));
    } else if !s.uu_enabled() {
        f.push(sys::fail("unattended-upgrades is installed but disabled (APT::Periodic::Unattended-Upgrade)").with_fix(FIX_UPDATE));
    } else {
        match s.uu_last_run_days {
            Some(d) if d > 7 => f.push(
                sys::warn(format!("unattended-upgrades is enabled but its last complete run was {}: it should run every day", days_ago(d)))
                    .with_details(vec![gray(
                        "see: systemctl status apt-daily-upgrade.service · /var/log/unattended-upgrades/unattended-upgrades.log",
                    )]),
            ),
            Some(d) => f.push(sys::ok(format!("unattended-upgrades enabled, last run {}", days_ago(d)))),
            None if s.uu_setup_age_days.is_some_and(|a| a <= 2) => {
                f.push(sys::ok("unattended-upgrades enabled (first run within a day)"));
            }
            None => f.push(
                sys::warn("unattended-upgrades is enabled but has never completed a run")
                    .with_details(vec![gray("see: systemctl status apt-daily-upgrade.service · run it once: sudo unattended-upgrade -v")]),
            ),
        }
        if !s.timers_enabled {
            f.push(sys::warn("apt-daily timers are disabled: unattended-upgrades never runs").with_fix(FIX_UPDATE));
        }
        if s.auto_reboot() {
            f.push(sys::info(format!("automatic reboot after updates: on at {}", s.reboot_time())));
        } else {
            f.push(sys::info("automatic reboot after updates: off (reboot yourself when required)"));
        }
        let manual = manual_only_sources(&s.sources, &s.uu_patterns, &s.os);
        if !manual.is_empty() {
            let who: Vec<String> = manual.iter().map(|m| m.display()).collect();
            f.push(sys::info(format!(
                "not updated automatically (unattended-upgrades only installs from the distribution's archives): {}. Update them \
                 with {}",
                listed(&who, 4),
                FIX_UPGRADE
            )));
        }
    }

    if !s.autoremove.is_empty() {
        f.push(sys::info(format!(
            "{} unused package(s) can be removed (sq linux updates clean): {}",
            s.autoremove.len(),
            names_preview(&s.autoremove)
        )));
    }
    if let Some(cache) = s.apt_cache
        && cache > 500 * 1024 * 1024
    {
        f.push(sys::info(format!("apt cache uses {} (sq linux updates clean)", sys::format_size(cache))));
    }
    f.push(rel::release_finding(&s.os, &s.releases, s.today, paid));
    f
}

pub fn render_show(s: &UpdatesState) -> String {
    let mut lines = vec![format!("{} {}", color::bold_green("updates"), color::gray(&s.os.label()))];
    lines.push(sys::row("release", rel::release_row(&s.os, &s.point, &s.releases, s.today, rel::has_paid_source(&s.sources))));
    let p = &s.pending;
    let (security, other) = (p.security(), p.other());
    if let Some(e) = &p.error {
        let short = e.split_once(". ").map(|(first, _)| first).unwrap_or(e).trim_end_matches('.');
        lines.push(sys::row("pending", color::red(&format!("unknown: apt fails ({})", short))));
    } else {
        let kept = s.kept_back();
        lines.push(sys::row(
            "pending",
            format!(
                "{} security · {} other{}",
                if security.is_empty() { "0".to_string() } else { color::red(&security.len().to_string()) },
                other.len(),
                if kept.is_empty() { String::new() } else { format!(" · {} kept back", kept.len()) }
            ),
        ));
        for (label, list) in [("security", &security), ("other", &other)] {
            if !list.is_empty() {
                lines.push(sys::row("", color::gray(&format!("{}: {}", label, names_preview(&names(list))))));
            }
        }
        if p.total() > 0 {
            lines.push(sys::row("", color::gray(&format!("versions & what it does: {} --dry-run", FIX_UPGRADE))));
        }
    }
    if !s.held.is_empty() {
        lines.push(sys::row("on hold", format!("{} {}", s.held.len(), color::gray(&format!("({})", names_preview(&s.held))))));
    }
    lines.push(sys::row("package lists", s.lists_age_days.map(days_ago).unwrap_or_else(|| color::yellow("never downloaded"))));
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
            Some(stale) if stale.is_empty() => "no".to_string(),
            Some(stale) => color::yellow(&format!("{} service(s): {}", stale.len(), names_preview(stale))),
        },
    ));
    let uu = match (s.apt_config_error.is_some(), s.uu_installed, s.uu_enabled()) {
        (true, ..) => color::yellow("unknown (apt-config failed)"),
        (_, false, _) => color::yellow("not installed"),
        (_, true, false) => color::yellow("installed, disabled"),
        (_, true, true) => color::green("enabled"),
    };
    lines.push(sys::row("unattended-upgr.", uu));
    lines.push(sys::row("auto reboot", if s.auto_reboot() { format!("on at {}", s.reboot_time()) } else { "off".to_string() }));
    lines.push(sys::row(
        "timers",
        if s.timers_enabled { "apt-daily, apt-daily-upgrade enabled".to_string() } else { color::yellow("disabled") },
    ));
    let manual = manual_only_sources(&s.sources, &s.uu_patterns, &s.os);
    if !manual.is_empty() {
        let who: Vec<String> = manual.iter().map(|m| m.display()).collect();
        lines.push(sys::row("manual only", color::gray(&listed(&who, 4))));
    }
    lines.push(sys::row("unused packages", s.autoremove.len().to_string()));
    lines.push(sys::row("apt cache", s.apt_cache.map(sys::format_size).unwrap_or_else(|| color::gray("unknown"))));
    lines.join("\n")
}

pub fn render_dropin(auto_reboot: bool, reboot_time: &str) -> String {
    let mut out = String::from("// managed by sq: `sq linux updates update` rewrites this file, delete it to revert\n");
    out.push_str("APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n");
    out.push_str(&format!("Unattended-Upgrade::Automatic-Reboot \"{}\";\n", auto_reboot));
    if auto_reboot {
        out.push_str(&format!("Unattended-Upgrade::Automatic-Reboot-Time \"{}\";\n", reboot_time));
    }
    out
}

/// Review entry used by `sq linux review` (all topics).
pub fn collect_review() -> Vec<Finding> {
    if !sys::command_exists("apt-get") {
        return vec![sys::info("apt-get not found: not a Debian-based host (skipped)")];
    }
    review(&load_state())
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

fn require_apt() {
    if !sys::command_exists("apt-get") {
        eprintln!("{} apt-get not found: this topic needs a Debian-based host", color::bold_red("error:"));
        std::process::exit(1);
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
    util::print(render_show(&load_state()));
}

fn run_review(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &[], &["--no-sudo"]);
    if opts.help {
        return print_help();
    }
    sys::require_linux(false);
    sys::prepare_root_reads(opts.has("--no-sudo"));
    sys::print_review("updates", &collect_review());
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
    let state = if real {
        require_apt();
        load_state()
    } else {
        UpdatesState::default()
    };
    let status = if state.uu_enabled() { color::green("enabled") } else { color::yellow("not enabled") };
    println!("{}  unattended-upgrades {}", color::bold_green("updates"), status);
    // the reboot time is a follow-up: asked only after a yes
    sys::begin_questions(&opts, &["--auto-reboot"]);

    let Some(auto_reboot) = sys::resolve_value(
        &opts,
        &PromptSpec {
            flag: "--auto-reboot",
            label: "Automatic-Reboot",
            about: "unattended-upgrades reboots the server by itself when an installed update needs it (a new kernel, libc)",
            hint: "no, yes",
            default: if state.auto_reboot() { "yes".into() } else { "no".into() },
            kind: ValueKind::Choice(YES_NO),
            optional: false,
            now: if real { if state.auto_reboot() { "yes" } else { "no" }.into() } else { String::new() },
            why: "a kernel security update only protects after a reboot; without it, the fix waits until someone reboots",
            breaks: "a few minutes of downtime at the reboot time; your containers and services must start again on boot \
                     (restart policies, enabled systemd units)",
            advice: "yes if everything comes back by itself after a reboot; no if someone must watch it \
                     (then check sq linux updates review for \"reboot needed\")",
            ask: "reboot automatically when an update needs it?",
        },
    ) else {
        return sys::cancelled();
    };
    let auto_reboot = auto_reboot == "yes";
    let reboot_time = if auto_reboot {
        let current = state.reboot_time();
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
                now: if real && state.auto_reboot() { current } else { String::new() },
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
    let content = render_dropin(auto_reboot, &reboot_time);
    let mut cmds: Vec<String> = Vec::new();
    if !state.uu_installed {
        cmds.push(sys::apt_install_cmd(&["unattended-upgrades"]));
    }
    if !state.timers_enabled {
        cmds.push(sys::sudo(&format!("systemctl enable --now {}", TIMERS.join(" "))));
    }
    if real
        && cmds.is_empty()
        && state.dropin.as_deref() == Some(content.as_str())
        && state.uu_enabled()
        && state.auto_reboot() == auto_reboot
    {
        println!();
        println!("{} already up to date ({})", color::green("✓"), DROPIN_PATH);
        return;
    }

    println!();
    for c in cmds.iter().filter(|c| c.contains("apt-get install")) {
        println!("will run: {}", color::yellow(c));
    }
    println!("will write {}:", color::cyan(DROPIN_PATH));
    println!("{}", color::gray(&sys::indent(content.trim_end())));
    for c in cmds.iter().filter(|c| !c.contains("apt-get install")) {
        println!("then: {}", color::yellow(c));
    }
    if !sys::confirm_apply(&opts, "write this file and apply it now?") {
        return;
    }
    if !sys::sudo_validate() {
        std::process::exit(1);
    }
    if !state.uu_installed && !sys::apt_install(&["unattended-upgrades"]) {
        eprintln!("{} failed to install unattended-upgrades", color::bold_red("error:"));
        std::process::exit(1);
    }
    if let Err(e) = sys::write_root_file(DROPIN_PATH, &content) {
        eprintln!("{} {}", color::bold_red("error:"), e);
        std::process::exit(1);
    }
    println!("{} wrote {}", color::green("✓"), DROPIN_PATH);
    for c in cmds.iter().filter(|c| !c.contains("apt-get install")) {
        if !sys::run_shown(c) {
            eprintln!("{} command failed: {}", color::bold_red("error:"), c);
            std::process::exit(1);
        }
    }

    let after = load_state();
    if after.apt_config_error.is_some() {
        println!("{} apt-config dump failed: could not check that the setting is active", color::yellow("⚠"));
    } else if !after.uu_enabled() {
        println!(
            "{} unattended-upgrades is still disabled: a later file in /etc/apt/apt.conf.d overrides {}",
            color::yellow("⚠"),
            DROPIN_PATH
        );
    } else if after.auto_reboot() != auto_reboot {
        println!("{} Automatic-Reboot is overridden by a later file in /etc/apt/apt.conf.d", color::yellow("⚠"));
    }
    println!();
    util::print(render_show(&after));
}

/// A Debian release past its end of life whose apt sources still use the regular security archive: Debian moves the
/// files of such a release to archive.debian.org, while the package list there still names them, so downloading one
/// fails with "404 Not Found". Returns the site in use and what to do.
fn archived_security(s: &UpdatesState) -> Option<(String, Vec<String>)> {
    let paid = rel::has_paid_source(&s.sources);
    if rel::distro(&s.os) != Some(rel::Distro::Debian)
        || !matches!(rel::current_support(&s.os, &s.releases, s.today, paid), Some(rel::Support::Ended(_)))
    {
        return None;
    }
    let src = s
        .sources
        .iter()
        .find(|x| x.security() && x.origin.starts_with("Debian") && ["security.debian.org", "deb.debian.org"].contains(&x.site.as_str()))?;
    let site = format!("{}/debian-security", src.site);
    Some((
        site.clone(),
        vec![
            color::gray(&format!(
                "to install its last fixes, change http://{} to http://archive.debian.org/debian-security in /etc/apt/sources.list \
                 (or the file in sources.list.d that has it), then: sudo apt-get update",
                site
            )),
            color::gray(&format!("the archive gets no new fixes: the lasting fix is the upgrade to the next release ({})", FIX_RELEASE)),
        ],
    ))
}

/// What to say when `apt-get upgrade` failed. Its most common cause is a package file the server no longer has
/// ("Failed to fetch … 404 Not Found"): apt downloads every package before it installs one, so that changed nothing.
fn upgrade_failure_hints(s: &UpdatesState) -> Vec<String> {
    let mut lines = vec![color::gray(
        "if apt stopped at \"Failed to fetch … 404 Not Found\": nothing was installed, apt downloads every package first",
    )];
    match archived_security(s) {
        Some((site, details)) => {
            lines.push(color::gray(&format!(
                "{} is past its end of life: Debian moved its security updates from {} to archive.debian.org",
                s.os.label(),
                site
            )));
            lines.extend(details);
        }
        None => lines.push(color::gray("a mirror can be in the middle of an update: run it again later")),
    }
    lines
}

fn upgrade_cmd(yes: bool) -> String {
    if yes {
        sys::sudo(
            "env DEBIAN_FRONTEND=noninteractive apt-get -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade --with-new-pkgs -y",
        )
    } else {
        sys::sudo("apt-get upgrade --with-new-pkgs -y")
    }
}

/// Lines about what `upgrade` leaves alone: held and kept-back packages.
fn left_alone(s: &UpdatesState) -> Vec<String> {
    let mut lines = Vec::new();
    if !s.held.is_empty() {
        let waiting: Vec<&Upgrade> = s.held_updates.iter().collect();
        let detail = if waiting.is_empty() { names_preview(&s.held) } else { held_changes(&waiting) };
        lines.push(format!("{} on hold, not upgraded: {} {}", color::gray("·"), detail, color::gray("(sudo apt-mark unhold <package>)")));
    }
    let kept = s.kept_back();
    if !kept.is_empty() {
        lines.push(format!(
            "{} kept back: {} {}",
            color::gray("·"),
            kept.join(" "),
            color::gray("(needs another package removed or replaced: sudo apt full-upgrade shows it and asks)")
        ));
    }
    lines
}

fn print_preview(state: &UpdatesState, all: bool) {
    let ctx = state.impact_ctx(docker::load_restart_facts());
    for line in render_preview(&state.pending, &ctx, if all { usize::MAX } else { PREVIEW_LIMIT }) {
        println!("{}", line);
    }
    for line in left_alone(state) {
        println!("{}", line);
    }
}

fn run_upgrade(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &[], &["--all"]);
    if opts.help {
        return print_help();
    }
    let real = sys::require_linux(opts.dry_run);
    if !real {
        println!("will run: {}", color::yellow(&sys::sudo("apt-get update")));
        println!("then:     list every package with its version change and what the upgrade does, and ask");
        println!("then:     {}", color::yellow(&upgrade_cmd(false)));
        println!("{}", color::gray("dry run: nothing changed"));
        return;
    }
    require_apt();
    if opts.dry_run {
        let state = load_state();
        println!("{}  {}", color::bold_green("updates"), color::gray("preview from the package lists already downloaded"));
        if let Some(e) = &state.pending.error {
            println!("{} apt cannot work out the upgrade: {}", color::bold_red("✗"), e);
        } else if state.pending.total() == 0 {
            println!("{} nothing to upgrade", color::green("✓"));
            for line in left_alone(&state) {
                println!("{}", line);
            }
        } else {
            print_preview(&state, opts.has("--all"));
        }
        println!();
        println!("would run: {} then {}", color::yellow(&sys::sudo("apt-get update")), color::yellow(&upgrade_cmd(opts.yes)));
        println!("{}", color::gray("dry run: nothing changed"));
        return;
    }
    if !sys::sudo_validate() {
        std::process::exit(1);
    }
    if !sys::run_shown(&sys::sudo("apt-get update")) {
        // one dead source (an expired key, a repository that is gone) fails the whole update; the lists of the other
        // sources were still refreshed
        eprintln!("{} apt-get update reported an error (above): some package lists may be old", color::yellow("⚠"));
        if opts.yes {
            eprintln!("  fix the source it names and run again (nothing was upgraded)");
            std::process::exit(1);
        }
        if !sys::confirm("continue with the lists that did download?") {
            return sys::cancelled();
        }
    }

    let state = load_state();
    println!();
    if let Some(e) = &state.pending.error {
        eprintln!("{} apt cannot work out the upgrade: {}", color::bold_red("error:"), e);
        std::process::exit(1);
    }
    if state.pending.total() == 0 {
        println!("{} nothing to upgrade", color::green("✓"));
    } else {
        print_preview(&state, opts.has("--all"));
        println!();
        if !opts.yes && !sys::confirm("upgrade now?") {
            return sys::cancelled();
        }
        if !sys::run_shown(&upgrade_cmd(opts.yes)) {
            eprintln!("{} apt-get upgrade failed", color::bold_red("error:"));
            for line in upgrade_failure_hints(&state) {
                eprintln!("  {}", line);
            }
            std::process::exit(1);
        }
    }

    let after = load_state();
    println!();
    if state.pending.total() > 0 && after.pending.total() == 0 {
        println!("{} upgraded {} package(s)", color::green("✓"), state.pending.total());
    } else if state.pending.total() > 0 {
        // apt ended without an error but left some behind (a phased update, a source that changed in between)
        println!(
            "{} {} package(s) are still pending after the upgrade: {} {}",
            color::yellow("⚠"),
            after.pending.total(),
            names_preview(&names(&after.pending.upgrades.iter().collect::<Vec<_>>())),
            color::gray("(run it again, or see: apt-get -s upgrade)")
        );
    }
    if after.reboot_needed() {
        println!("{} reboot required to finish: {}", color::yellow("⚠"), color::yellow("sudo reboot"));
    } else if let Some(stale) = &after.stale
        && !stale.is_empty()
    {
        let finding = stale_finding(stale);
        println!("{} {}", color::yellow("⚠"), finding.message);
        println!("  {} {}", color::gray("fix:"), color::yellow(finding.fix.as_deref().unwrap_or("sudo reboot")));
    }
    if state.pending.total() == 0 {
        for line in left_alone(&after) {
            println!("{}", line);
        }
    }
    if !after.autoremove.is_empty() {
        println!("{} {} unused package(s): {}", color::gray("·"), after.autoremove.len(), color::yellow("sq linux updates clean"));
    }
}

fn run_clean(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &["--autoremove", "--cache"], &[]);
    if opts.help {
        return print_help();
    }
    let real = sys::require_linux(opts.dry_run);
    let (unused, cache) = if real {
        require_apt();
        (autoremove_candidates(), apt_cache_bytes().unwrap_or(0))
    } else {
        (vec!["(preview)".to_string()], 1)
    };
    println!("{}  {} unused package(s) · apt cache {}", color::bold_green("updates"), unused.len(), color::cyan(&sys::format_size(cache)));
    if unused.is_empty() && cache < 1024 * 1024 {
        println!("{} nothing to clean", color::green("✓"));
        return;
    }

    let mut cmds = Vec::new();
    let keys: Vec<&str> = [(!unused.is_empty(), "--autoremove"), (cache >= 1024 * 1024, "--cache")]
        .into_iter()
        .filter_map(|(ask, k)| ask.then_some(k))
        .collect();
    sys::begin_questions(&opts, &keys);
    if !unused.is_empty() {
        let about = format!(
            "remove {} package(s) installed as dependencies of something since removed, old kernels included: {}",
            unused.len(),
            names_preview(&unused)
        );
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
                breaks: "nothing that's still installed; the running kernel is kept",
                advice: "yes",
                ask: "remove them (apt-get autoremove --purge)?",
                ..Default::default()
            },
        ) else {
            return sys::cancelled();
        };
        if v == "yes" {
            cmds.push(sys::sudo(AUTOREMOVE_CMD));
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
        return sys::cancelled();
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
    for c in &cmds {
        if !sys::run_shown(c) {
            eprintln!("{} command failed: {}", color::bold_red("error:"), c);
            std::process::exit(1);
        }
    }
    println!();
    println!(
        "{} {} unused package(s) left · apt cache {}",
        color::green("✓"),
        autoremove_candidates().len(),
        sys::format_size(apt_cache_bytes().unwrap_or(0))
    );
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
  show      (default) release & support, pending updates (security / other), package list age, kernel &
            reboot status, unattended-upgrades, unused packages, apt cache size
  review    flag pending security updates, apt problems, stale lists, needed reboots, services still running
            replaced code, disabled unattended-upgrades, and the release's support status
  release   this release's support dates, and a briefing for the upgrade to the next release: what changes
            on this server, what to know first, whether the server is ready, the steps (read-only)
  update    enable unattended-upgrades (installs it if missing) via {DROPIN_PATH}
  upgrade   sudo apt-get update, show every package with its version change and what the upgrade does
            (restarts, reboot, new major versions), ask, then apt-get upgrade --with-new-pkgs
  clean     sudo apt-get autoremove --purge (old kernels too) and apt-get clean; prompts for each

{words}
  upgrade   installs the fixes of the release you already run: the same software versions, patched
  release   explains the move to the next release (Debian 12 → 13), where every package gets a new
            version. sq never runs a release upgrade: it tells you what happens, you decide and run it

{update_opts}
  --auto-reboot <yes|no>   reboot automatically when an update needs it   (default: current or no)
  --reboot-time <HH:MM>    when to reboot, server local time               (default: current or 04:00)

{upgrade_opts}
  --all                    list every package (default: the first {PREVIEW_LIMIT} of each group)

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
    use super::*;

    /// The most likely flavor (first reading).
    fn kernel_flavor(release: &str) -> String {
        kernel_flavors(release).into_iter().next().unwrap_or_default()
    }

    /// Text without ANSI colors.
    fn plain(t: &str) -> String {
        let mut out = String::new();
        let mut chars = t.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\x1b' && chars.peek() == Some(&'[') {
                for s in chars.by_ref() {
                    if ('@'..='~').contains(&s) && s != '[' {
                        break;
                    }
                }
            } else {
                out.push(c);
            }
        }
        out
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
        }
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

    #[test]
    fn test_first_apt_error() {
        let out = "Reading package lists...\nW: something minor\nE: Unmet dependencies. Try 'apt --fix-broken install' with no packages (or specify a solution).\nE: second\n";
        assert_eq!(first_apt_error(out), "Unmet dependencies. Try 'apt --fix-broken install' with no packages (or specify a solution).");
        assert_eq!(first_apt_error("only this\n\n"), "only this");
        assert_eq!(first_apt_error(""), "no output");
    }

    #[test]
    fn test_parse_autoremove_and_apt_config() {
        assert_eq!(
            parse_autoremove("Remv linux-image-6.1.0-9-amd64 [6.1.27-1]\nRemv libfoo1 [1.0]\n"),
            vec!["linux-image-6.1.0-9-amd64", "libfoo1"]
        );
        let dump = "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"0\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n\
                    Unattended-Upgrade::Origins-Pattern \"\";\n\
                    Unattended-Upgrade::Origins-Pattern:: \"origin=Debian,codename=${distro_codename},label=Debian\";\n\
                    Unattended-Upgrade::Origins-Pattern:: \"origin=Debian,codename=${distro_codename}-security,label=Debian-Security\";\n\
                    Unattended-Upgrade::Allowed-Origins:: \"${distro_id}:${distro_codename}-security\";\n";
        let c = parse_apt_config(dump);
        assert_eq!(c.get("APT::Periodic::Unattended-Upgrade").map(String::as_str), Some("1"), "last assignment wins");
        assert_eq!(apt_config_list(dump, "Unattended-Upgrade::Origins-Pattern").len(), 2);
        let patterns = uu_patterns(dump);
        assert_eq!(patterns.len(), 3);
        assert_eq!(patterns[2], "o=${distro_id},a=${distro_codename}-security");
    }

    #[test]
    fn test_apt_bool() {
        for v in ["true", "True", "1", "yes", "on", "enable", "with", "7"] {
            assert!(apt_bool(v), "{}", v);
        }
        for v in ["", "false", "0", "no", "off", "disable", "maybe"] {
            assert!(!apt_bool(v), "{}", v);
        }
        // Automatic-Reboot "1" is on for unattended-upgrades, so it is on for sq
        let s = UpdatesState { apt_config: parse_apt_config("Unattended-Upgrade::Automatic-Reboot \"1\";\n"), ..Default::default() };
        assert!(s.auto_reboot());
    }

    #[test]
    fn test_version_cmp_and_newest_kernel() {
        assert_eq!(version_cmp("6.1.0-28-amd64", "6.1.0-9-amd64"), Ordering::Greater);
        assert_eq!(version_cmp("6.12.1", "6.2.10"), Ordering::Greater);
        assert_eq!(version_cmp("6.1.0", "6.1.0"), Ordering::Equal);
        let boot: Vec<String> = ["config-6.1.0-9-amd64", "vmlinuz-6.1.0-9-amd64", "vmlinuz-6.1.0-28-amd64", "initrd.img-6.1.0-28-amd64"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(newest_kernel(&boot, "6.1.0-9-amd64").as_deref(), Some("6.1.0-28-amd64"));
        assert_eq!(newest_kernel(&[], "6.1.0-9-amd64"), None);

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
        let boot: Vec<String> = ["vmlinuz-6.1.0-28-686-pae", "vmlinuz-6.12.12+bpo-686-pae"].iter().map(|s| s.to_string()).collect();
        assert_eq!(newest_kernel(&boot, "6.1.0-28-686-pae").as_deref(), Some("6.12.12+bpo-686-pae"));
        // ambiguous testing/sid names (no ABI, no +) still match their flavor
        assert!(same_flavor("6.12.22-686-pae", "6.12.38+deb13-686-pae"));
        assert!(same_flavor("6.12.12-arm64-16k", "6.12.38+deb13-arm64-16k"));
        assert!(!same_flavor("6.12.12-arm64-16k", "6.12.38+deb13-arm64"));
        assert!(!same_flavor("6.1.0-28-amd64", "6.1.0-28-cloud-amd64"));
        // a Raspberry Pi kernel update (new ABI, and the later naming change) is the same flavor
        let boot: Vec<String> =
            ["vmlinuz-6.1.0-rpi7-rpi-v8", "vmlinuz-6.1.0-rpi8-rpi-v8", "vmlinuz-6.6.20+rpt-rpi-v8", "vmlinuz-6.6.20+rpt-rpi-2712"]
                .iter()
                .map(|s| s.to_string())
                .collect();
        assert_eq!(newest_kernel(&boot, "6.1.0-rpi7-rpi-v8").as_deref(), Some("6.6.20+rpt-rpi-v8"));
        // another flavor installed next to the running one is not "a newer kernel waiting for a reboot"
        let boot: Vec<String> = ["vmlinuz-6.1.0-28-amd64", "vmlinuz-6.1.0-28-cloud-amd64"].iter().map(|s| s.to_string()).collect();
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
        ImpactCtx { running_kernel: "6.1.0-28-amd64".into(), os_version: "12".into(), point: "12.10".into(), docker: None }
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
        let text = notes.iter().map(|n| n.text.as_str()).collect::<Vec<_>>().join("\n");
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
        assert!(out.contains("7 package(s) to upgrade: 3 security · 4 other (2 of them new)"), "{}", out);
        assert!(out.contains("libc6") && out.contains("2.36-9+deb12u10 → 2.36-9+deb12u11"), "{}", out);
        assert!(out.contains("linux-image-6.1.0-37-amd64") && out.contains("new 6.1.140-1"), "{}", out);
        assert!(out.contains("after it: reboot the server (sudo reboot) to finish"), "{}", out);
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
        let text = notes.iter().map(|n| n.text.as_str()).collect::<Vec<_>>().join("\n");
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
        assert!(out.contains("after it: no reboot is forced; sq tells you which services to restart (or to reboot)"), "{}", out);

        // containers without a restart policy stay down
        let facts = docker::RestartFacts { running: 3, stay_stopped: vec!["web2".into()], ..Default::default() };
        let notes = impacts(&p, &ImpactCtx { docker: Some(facts.clone()), ..ctx() });
        let n = notes.iter().find(|n| n.text.starts_with("Docker is updated")).unwrap();
        assert!(
            n.text.contains("3 running container(s) stop. 1 of them will STAY stopped, for lack of a restart policy: web2"),
            "{}",
            n.text
        );
        assert_eq!(n.level, Level::Warn);
        // all have a policy, or live-restore: a note, not a warning
        let notes = impacts(&p, &ImpactCtx { docker: Some(docker::RestartFacts { stay_stopped: vec![], ..facts.clone() }), ..ctx() });
        let n = notes.iter().find(|n| n.text.starts_with("Docker is updated")).unwrap();
        assert!(n.level == Level::Info && n.text.contains("come back by themselves"), "{}", n.text);
        let notes = impacts(&p, &ImpactCtx { docker: Some(docker::RestartFacts { live_restore: true, ..facts }), ..ctx() });
        let n = notes.iter().find(|n| n.text.starts_with("Docker is updated")).unwrap();
        assert!(n.level == Level::Info && n.text.contains("live-restore is on"), "{}", n.text);
        // on-failure: Docker starts it again only after an error exit, so it is not sure to come back
        let unsure = docker::RestartFacts { running: 2, on_failure: vec!["job".into()], ..Default::default() };
        let notes = impacts(&p, &ImpactCtx { docker: Some(unsure), ..ctx() });
        let n = notes.iter().find(|n| n.text.starts_with("Docker is updated")).unwrap();
        assert_eq!(n.level, Level::Warn);
        assert!(n.text.contains("job (restart policy on-failure) only comes back if it stopped with an error"), "{}", n.text);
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
 500 https://download.docker.com/linux/debian bookworm/stable amd64 Packages
     release o=Docker,a=bookworm,l=Docker CE,c=stable,b=amd64
     origin download.docker.com
 500 http://deb.debian.org/debian-security bookworm-security/main arm64 Packages
     release v=12,o=Debian,a=oldstable-security,n=bookworm-security,l=Debian-Security,c=main,b=arm64
     origin deb.debian.org
 500 http://deb.debian.org/debian bookworm-updates/main arm64 Packages
     release v=12-updates,o=Debian,a=oldstable-updates,n=bookworm-updates,l=Debian,c=main,b=arm64
     origin deb.debian.org
 500 http://deb.debian.org/debian bookworm/contrib arm64 Packages
     release v=12.15,o=Debian,a=oldstable,n=bookworm,l=Debian,c=contrib,b=arm64
     origin deb.debian.org
 500 http://deb.debian.org/debian bookworm/main arm64 Packages
     release v=12.15,o=Debian,a=oldstable,n=bookworm,l=Debian,c=main,b=arm64
     origin deb.debian.org
Pinned packages:
";

    #[test]
    fn test_policy_sources_and_uu_coverage() {
        let sources = parse_policy_sources(POLICY);
        assert_eq!(sources.len(), 4, "status is skipped, components of one suite count once: {:?}", sources);
        assert_eq!(sources[0].display(), "Docker (download.docker.com)");
        assert!(!sources[0].official() && sources[1].official());
        assert!(sources[1].security() && !sources[2].security());
        assert_eq!(sources[3].codename, "bookworm");

        // Debian's default patterns: the release and its security archive, nothing else
        let patterns: Vec<String> = [
            "origin=Debian,codename=${distro_codename},label=Debian",
            "origin=Debian,codename=${distro_codename},label=Debian-Security",
            "origin=Debian,codename=${distro_codename}-security,label=Debian-Security",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let covered = |s: &AptSource| patterns.iter().any(|p| pattern_matches(p, s, "Debian", "bookworm"));
        assert!(!covered(&sources[0]), "Docker's repository is not covered");
        assert!(covered(&sources[1]), "security");
        assert!(!covered(&sources[2]), "bookworm-updates is not in Debian's default patterns");
        assert!(covered(&sources[3]));
        let os = debian("12");
        let manual = manual_only_sources(&sources, &patterns, &os);
        assert_eq!(manual.len(), 1);
        assert_eq!(manual[0].origin, "Docker");
        // an admin who added Docker to the patterns
        let mut with_docker = patterns.clone();
        with_docker.push("origin=Docker".to_string());
        assert!(manual_only_sources(&sources, &with_docker, &os).is_empty());
        with_docker.pop();
        with_docker.push("site=download.docker.*".to_string());
        assert!(manual_only_sources(&sources, &with_docker, &os).is_empty());
        // Ubuntu's Allowed-Origins form
        let ubuntu = AptSource { origin: "Ubuntu".into(), archive: "noble-security".into(), ..Default::default() };
        assert!(pattern_matches("o=${distro_id},a=${distro_codename}-security", &ubuntu, "Ubuntu", "noble"));
        assert!(!pattern_matches("o=${distro_id},a=${distro_codename}-updates", &ubuntu, "Ubuntu", "noble"));
        assert!(!pattern_matches("", &ubuntu, "Ubuntu", "noble"));
        assert!(!pattern_matches("bogus=1", &ubuntu, "Ubuntu", "noble"));
    }

    #[test]
    fn test_parse_stale_and_audit() {
        let out = "root|0::/init.scope\n\
                   1|0::/init.scope|systemd\n\
                   412|0::/system.slice/nginx.service|nginx\n\
                   413|0::/system.slice/nginx.service|nginx\n\
                   700|0::/user.slice/user-1000.slice/session-3.scope|sshd\n\
                   701|0::/user.slice/user-1000.slice/user@1000.service/app.slice/dbus.service|dbus-daemon\n\
                   802|1:name=systemd:/system.slice/system-postgresql.slice/postgresql@15-main.service|postgres\n\
                   900|0::/system.slice/redis-server.service|we|ird:name\n\
                   950|0::/system.slice/docker-abc.scope|nginx\n\
                   951|0::/system.slice/docker-abc.scope/system.slice/ssh.service|sshd\n\
                   952|0::/machine.slice/systemd-nspawn@x.service/payload/system.slice/cron.service|cron\n\
                   953|0::/kubepods/burstable/pod1/abc|app\n\
                   960|0::/system.slice/containerd.service|containerd-shim\n\
                   961|0::/system.slice/docker.service/extra|dockerd\n";
        assert_eq!(parse_stale(out), vec!["docker", "nginx", "postgresql@15-main", "redis-server", "systemd"]);
        // inside a container that runs systemd, its own services sit under the container's cgroup
        let inside = "root|1:name=systemd:/docker/abc/init.scope\n\
                      30|1:name=systemd:/docker/abc/system.slice/cron.service|cron\n\
                      31|1:name=systemd:/docker/abcdef/system.slice/ssh.service|sshd\n\
                      32|1:name=systemd:/system.slice/nginx.service|nginx\n";
        assert_eq!(parse_stale(inside), vec!["cron"]);
        assert!(parse_stale("").is_empty());
        let few = stale_finding(&["nginx".to_string(), "cron".to_string()]);
        assert_eq!(few.fix.as_deref(), Some("sudo systemctl restart nginx cron"));
        assert_eq!(stale_finding(&["nginx".to_string(), "systemd".to_string()]).fix.as_deref(), Some("sudo reboot"));
        assert_eq!(stale_finding(&["a".into(), "b".into(), "c".into(), "d".into(), "e".into()]).fix.as_deref(), Some("sudo reboot"));

        let status =
            "ii |adduser\nrc |oldconfig\nun |never\nhi |held-and-fine\niU |hello\niF |nginx-common\niHR|broken\nit |man-db\npi |to-purge\n";
        assert_eq!(parse_dpkg_problems(status), vec!["hello", "nginx-common", "broken", "man-db"]);
        assert!(parse_dpkg_problems("").is_empty());
    }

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
            stale: Some(Vec::new()),
            uu_installed: true,
            apt_config: parse_apt_config("APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n"),
            timers_enabled: true,
            uu_last_run_days: Some(0),
            today: sys::parse_date_days("2026-12-12").unwrap(),
            ..Default::default()
        }
    }

    #[test]
    fn test_review_healthy_host() {
        let f = review(&healthy());
        assert!(sys::worst_level(&f) <= sys::Level::Info, "{:?}", f);
        assert!(f.iter().any(|x| x.message.starts_with("all packages up to date")));
        assert!(f.iter().any(|x| x.message == "unattended-upgrades enabled, last run today"));
        assert!(f.iter().any(|x| x.message.contains("automatic reboot after updates: off")));
    }

    #[test]
    fn test_review_problems() {
        let mut s = healthy();
        s.pending = parse_simulation(SIM);
        s.newest_kernel = Some("6.12.41+deb13-amd64".into());
        s.uu_installed = false;
        s.lists_age_days = Some(30);
        let f = review(&s);
        assert!(f.iter().any(|x| x.level == sys::Level::Fail && x.message.starts_with("2 security update(s) pending: libssl3, openssl")));
        assert!(f.iter().any(|x| x.level == sys::Level::Warn && x.message.contains("reboot required: running kernel 6.12.38")));
        assert!(f.iter().any(|x| x.level == sys::Level::Fail && x.message.contains("not installed")));
        assert!(f.iter().any(|x| x.message.contains("30 days old")));
        let fixes = sys::render_findings(&f).join("\n");
        assert!(fixes.contains("sq linux updates upgrade") && fixes.contains("sudo reboot") && fixes.contains("sq linux updates update"));
    }

    #[test]
    fn test_review_apt_errors_are_not_up_to_date() {
        let mut s = healthy();
        s.pending.error = Some("Unmet dependencies. Try 'apt --fix-broken install' with no packages (or specify a solution).".into());
        s.dpkg_interrupted = true;
        s.audit = vec!["nginx-common".into()];
        s.apt_config_error =
            Some("Opening configuration file /etc/apt/apt.conf.d/99proxy - ifstream::ifstream (13: Permission denied)".into());
        let f = review(&s);
        assert!(!f.iter().any(|x| x.message.starts_with("all packages up to date")), "{:?}", f);
        let apt = f.iter().find(|x| x.message.starts_with("apt cannot work out the updates: Unmet dependencies")).unwrap();
        assert_eq!((apt.level, apt.fix.as_deref()), (sys::Level::Fail, Some("sudo apt-get -f install")));
        assert!(f.iter().any(|x| x.level == sys::Level::Fail && x.message.starts_with("dpkg was cut off")));
        assert!(f.iter().any(|x| x.level == sys::Level::Fail && x.message.contains("half-installed or not configured: nginx-common")));
        // unattended-upgrades is not called disabled when apt-config itself failed
        assert!(f.iter().any(|x| x.level == sys::Level::Warn && x.message.contains("the unattended-upgrades state is unknown")));
        assert!(!f.iter().any(|x| x.message.contains("installed but disabled")));
        assert!(plain(&render_show(&s)).contains("unknown: apt fails (Unmet dependencies"));
    }

    #[test]
    fn test_review_holds_kept_back_and_security_source() {
        let mut s = healthy();
        s.pending.kept_back = vec!["docker-ce".into(), "libfoo".into()];
        s.held = vec!["docker-ce".into(), "mariadb-server".into()];
        s.held_updates = vec![
            up("docker-ce", "5:27.5.0-1", "5:27.5.1-1", "Docker:trixie"),
            up("mariadb-server", "1:11.8.2-1", "1:11.8.3-0+deb13u1", "Debian-Security:13/stable-security"),
        ];
        let f = review(&s);
        let missed = f.iter().find(|x| x.message.starts_with("1 package(s) on hold miss security updates")).unwrap();
        assert!(missed.level == sys::Level::Warn && missed.message.contains("mariadb-server 1:11.8.2-1 → 1:11.8.3-0+deb13u1"));
        assert_eq!(missed.fix.as_deref(), Some("sudo apt-mark unhold mariadb-server"));
        assert!(f.iter().any(|x| x.message.starts_with("1 package(s) on hold, never upgraded")
            && x.message.contains("waiting: docker-ce 5:27.5.0-1 → 5:27.5.1-1")));
        // the fix line unholds first, then upgrades (nothing else is pending here)
        let fixes = sys::render_findings(&f).join("\n");
        assert!(plain(&fixes).contains("fix: sudo apt-mark unhold mariadb-server && sq linux updates upgrade"), "{}", fixes);
        assert!(!f.iter().any(|x| x.message.starts_with("all packages up to date")), "not while a held package misses a fix");
        let kept = f.iter().find(|x| x.message.starts_with("1 package(s) kept back: libfoo")).unwrap();
        assert!(kept.details[0].contains("sudo apt full-upgrade"), "a held package is not listed as kept back");

        // no security archive at all
        let mut s = healthy();
        s.sources.retain(|x| !x.security());
        let f = review(&s);
        assert!(
            f.iter().any(|x| x.level == sys::Level::Fail && x.message.starts_with("no security archive in the apt sources")),
            "{:?}",
            f
        );
        // the security list alone is stale
        let mut s = healthy();
        s.security_lists_age_days = Some(21);
        let f = review(&s);
        assert!(f.iter().any(|x| x.level == sys::Level::Warn && x.message.contains("security archive's package list is 21 days old")));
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
        let w = f.iter().find(|x| x.message.contains("security archive is past its end of life")).unwrap();
        assert_eq!(w.level, sys::Level::Warn);
        assert!(w.message.contains("from security.debian.org/debian-security fails with \"404 Not Found\""), "{}", w.message);
        assert!(w.details[0].contains("http://archive.debian.org/debian-security") && w.details[1].contains(FIX_RELEASE));
        let hints = plain(&upgrade_failure_hints(&s).join("\n"));
        assert!(
            hints.contains("nothing was installed") && hints.contains("moved its security updates from security.debian.org"),
            "{}",
            hints
        );
        // already on the archive, a paid source, or a supported release: nothing to say
        s.sources = vec![src("archive.debian.org")];
        assert!(archived_security(&s).is_none());
        s.sources = vec![src("security.debian.org"), AptSource { site: "deb.freexian.com".into(), ..Default::default() }];
        assert!(archived_security(&s).is_none(), "ELTS keeps it supported");
        let s = healthy();
        assert!(archived_security(&s).is_none());
        assert!(plain(&upgrade_failure_hints(&s).join("\n")).contains("run it again later"));
    }

    #[test]
    fn test_review_unattended_upgrades_health_and_manual_sources() {
        let mut s = healthy();
        s.uu_last_run_days = Some(41);
        let f = review(&s);
        assert!(f.iter().any(|x| x.level == sys::Level::Warn && x.message.contains("last complete run was 41 days ago")), "{:?}", f);
        s.uu_last_run_days = None;
        assert!(review(&s).iter().any(|x| x.level == sys::Level::Warn && x.message.contains("has never completed a run")));
        s.uu_setup_age_days = Some(0);
        assert!(review(&s).iter().any(|x| x.level == sys::Level::Ok && x.message.contains("first run within a day")));

        // Docker's repository is not in the patterns: said once, as a note
        let mut s = healthy();
        s.sources = parse_policy_sources(POLICY);
        s.uu_patterns = vec!["origin=Debian,codename=${distro_codename},label=Debian".into()];
        let f = review(&s);
        let note = f.iter().find(|x| x.message.starts_with("not updated automatically")).unwrap();
        assert!(note.level == sys::Level::Info && note.message.contains("Docker (download.docker.com)"), "{}", note.message);
        assert!(plain(&render_show(&s)).contains("manual only       Docker (download.docker.com)"));

        // services still running replaced code
        let mut s = healthy();
        s.stale = Some(vec!["nginx".into()]);
        let f = review(&s);
        let stale = f.iter().find(|x| x.message.contains("still run code an update replaced")).unwrap();
        assert_eq!(stale.fix.as_deref(), Some("sudo systemctl restart nginx"));
        // a pending reboot already covers it
        s.reboot_required_by = vec!["libc6".into()];
        assert!(!review(&s).iter().any(|x| x.message.contains("still run code")));
    }

    #[test]
    fn test_render_dropin() {
        let on = render_dropin(true, "04:00");
        assert!(on.contains("APT::Periodic::Unattended-Upgrade \"1\";"));
        assert!(on.contains("Unattended-Upgrade::Automatic-Reboot \"true\";\nUnattended-Upgrade::Automatic-Reboot-Time \"04:00\";"));
        let off = render_dropin(false, "");
        assert!(off.contains("Automatic-Reboot \"false\";") && !off.contains("Reboot-Time"));
        let s = UpdatesState { apt_config: parse_apt_config(&off.replace("//", "#")), ..healthy() };
        assert!(!s.auto_reboot());
    }

    #[test]
    fn test_render_show_release_row() {
        let out = plain(&render_show(&healthy()));
        assert!(out.contains("release           Debian 13.8 (trixie) · security updates until 2028-08-09"), "{}", out);
        let mut s = healthy();
        s.os = debian("12");
        s.point = "12.15".into();
        s.pending = parse_simulation(SIM);
        let out = plain(&render_show(&s));
        assert!(out.contains("release           Debian 12.15 (bookworm) · LTS until 2028-06-30 · Debian 13 is out"), "{}", out);
        assert!(out.contains("versions & what it does: sq linux updates upgrade --dry-run"), "{}", out);
    }
}

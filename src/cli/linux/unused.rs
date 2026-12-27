/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Packages apt calls unused, for `updates clean` and `disk clean`. "Unused" only means that no other package asked for
//! them any longer: a Docker that came in with `docker-compose` is unused by that rule, with every container running, and
//! so is the library a service from outside apt needs (a Python venv, a program in /opt). What stores data or is in use
//! here is marked as wanted instead of removed, the rest is removed without a purge (purging `docker.io` deletes every
//! image and volume, purging a database deletes its data), and every name is shown before anybody agrees.

use super::sys::{self, wildcard_match};
use super::updates;
use crate::{color, util};
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::MetadataExt;

/// Container engines and databases: they hold data, whether they run right now or not.
const HOLDS_DATA: &[(&str, &str)] = &[
    ("docker.io", "it runs the containers and holds their volumes"),
    ("docker-ce", "it runs the containers and holds their volumes"),
    ("moby-engine", "it runs the containers and holds their volumes"),
    ("containerd*", "it runs the containers"),
    ("podman", "it runs the containers and holds their volumes"),
    ("lxc", "it runs the containers"),
    ("lxd", "it runs the containers"),
    ("incus", "it runs the containers"),
    ("libvirt-daemon-system", "it runs the virtual machines"),
    ("postgresql-[0-9]*", "a database"),
    ("mysql-server*", "a database"),
    ("mysql-community-server*", "a database"),
    ("mariadb-server*", "a database"),
    ("percona-*server*", "a database"),
    ("mongodb-*server*", "a database"),
    ("redis", "a database"),
    ("redis-server", "a database"),
    ("valkey*", "a database"),
    ("clickhouse-server", "a database"),
    ("influxdb*", "a database"),
    ("elasticsearch*", "a search index with its data"),
    ("opensearch*", "a search index with its data"),
    ("couchdb", "a database"),
    ("cassandra", "a database"),
    ("etcd-server", "a database"),
    ("rabbitmq-server", "a message queue with its data"),
    ("slapd", "a directory with its data"),
];

/// Without these you are locked out, or security updates end without a word.
const NEEDED: &[(&str, &str)] = &[
    ("openssh-server", "you log in through it"),
    ("sudo", "it gives you root"),
    ("unattended-upgrades", "it installs the security updates"),
];

fn holds_data(package: &str) -> Option<&'static str> {
    HOLDS_DATA.iter().find(|(pattern, _)| wildcard_match(pattern, package)).map(|(_, why)| *why)
}

/// It stays, whether it runs right now or not.
pub fn always_wanted(package: &str) -> Option<&'static str> {
    holds_data(package).or_else(|| NEEDED.iter().find(|(name, _)| *name == package).map(|(_, why)| *why))
}

/// `Remv pkg [ver]` lines of an apt simulation (`Purg` where apt is set up to purge).
pub fn parse_removals(out: &str) -> Vec<String> {
    out.lines()
        .filter_map(|l| l.strip_prefix("Remv ").or_else(|| l.strip_prefix("Purg ")))
        .filter_map(|r| r.split_whitespace().next())
        .map(String::from)
        .collect()
}

/// The systemd units a package ships that can run or wait: services, sockets, timers. A template (`wg-quick@.service`)
/// stands for all its instances.
pub fn units_in(file_list: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for path in file_list.lines().filter(|l| l.contains("/systemd/system/")) {
        let name = path.rsplit('/').next().unwrap_or_default().replace("@.", "@*.");
        let unit = [".service", ".socket", ".timer"].iter().any(|k| name.ends_with(k));
        if unit && !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

/// A process that uses a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct User {
    pid: u32,
    /// An update has replaced code it runs. What it needs after a restart can be something else: a PHP that still runs in
    /// the version of the release before uses libraries nobody needs any longer.
    outdated: bool,
}

/// What runs right now, by the files it uses. A service of the admin's own (`/etc/systemd/system/app.service` with
/// `/usr/bin/node`) belongs to no package, but its program does, and so do the libraries it has loaded.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Running {
    /// Programs by `device:inode`, not by path: a container runs programs of its own under the same paths.
    programs: BTreeMap<String, User>,
    /// Programs and libraries that the processes of this system have loaded, by path (`below_usr`). Those of containers
    /// are not in it: their paths mean files of their image.
    loaded: BTreeMap<String, User>,
    /// The same for files that an update has replaced since, by their name without the exact version (`soname`).
    replaced: BTreeMap<String, User>,
}

/// Lists what runs: `65025:2|/`, `65025:2|/proc/812/root`, `65025:393231|/proc/812/exe`, then `/proc/812/maps` for a
/// process whose code an update has replaced, and `/proc/812/maps: /usr/lib/libpq.so.5.17` for what it has loaded. The
/// last line says that nothing is missing: without it a program that runs would count as one that does not.
const RUNNING_SCRIPT: &str = r#"export LC_ALL=C
stat -L -c '%d:%i|%n' / /proc/[0-9]*/root /proc/[0-9]*/exe 2>/dev/null
grep -alE '^[^ ]+ ..x. .* /(usr|lib[0-9x]*|bin|sbin|opt)/.* \(deleted\)$' /proc/[0-9]*/maps 2>/dev/null
grep -aHo ' /.*$' /proc/[0-9]*/maps 2>/dev/null | uniq
echo complete"#;

impl Running {
    /// `None` when the list ends too early.
    fn parse(out: &str) -> Option<Self> {
        let list = out.trim_end().strip_suffix("complete")?;
        let pid = |path: &str, file: &str| path.strip_prefix("/proc/")?.strip_suffix(file)?.parse::<u32>().ok();
        let (mut root, mut here, mut outdated) = (None, BTreeSet::new(), BTreeSet::new());
        for line in list.lines() {
            match line.split_once('|') {
                Some((id, "/")) => root = Some(id),
                Some((id, path)) if root == Some(id) => here.extend(pid(path, "/root")),
                _ => outdated.extend(pid(line, "/maps")),
            }
        }
        let mut r = Running::default();
        // whoever needs it after a restart too counts more than one that still runs an older version
        let note = |files: &mut BTreeMap<String, User>, file: &str, pid: u32| {
            let user = User { pid, outdated: outdated.contains(&pid) };
            let known = files.entry(file.to_string()).or_insert(user);
            if known.outdated && !user.outdated {
                *known = user;
            }
        };
        for line in list.lines() {
            if let Some((process, path)) = line.split_once(": ").and_then(|(p, path)| Some((pid(p, "/maps")?, path))) {
                match path.strip_suffix(" (deleted)") {
                    _ if !here.contains(&process) => {}
                    Some(path) => note(&mut r.replaced, soname(below_usr(path)), process),
                    None => note(&mut r.loaded, below_usr(path), process),
                }
            } else if let Some((file, process)) = line.split_once('|').and_then(|(id, path)| Some((id, pid(path, "/exe")?))) {
                note(&mut r.programs, file, process);
            }
        }
        Some(r)
    }

    /// Without root only the user's own processes can be seen. `None`: it could not be read.
    fn load() -> Option<Self> {
        Self::parse(&sys::exec_root_or_user(RUNNING_SCRIPT))
    }

    /// The first of a package's files that is in use, and by whom; one that is needed after a restart too comes first.
    fn used<'a>(&self, file_list: &'a str) -> Option<(&'a str, User)> {
        let can_run = |p: &&str| !["/usr/share/", "/usr/include/", "/usr/src/", "/lib/modules/"].iter().any(|dir| p.contains(dir));
        let program = |p: &str| {
            let m = std::fs::metadata(p).ok().filter(|m| m.is_file())?;
            self.programs.get(&format!("{}:{}", m.dev(), m.ino()))
        };
        let mut first = None;
        for p in file_list.lines().filter(can_run) {
            let users = [self.loaded.get(below_usr(p)), self.replaced.get(soname(below_usr(p))), program(p)];
            match users.into_iter().flatten().min_by_key(|u| u.outdated) {
                Some(u) if !u.outdated => return Some((p, *u)),
                Some(u) => first = first.or(Some((p, *u))),
                None => {}
            }
        }
        first
    }
}

/// `/usr/bin/node` and `/bin/node` are the same file where `/bin` is a link into `/usr`.
fn below_usr(path: &str) -> &str {
    path.strip_prefix("/usr").filter(|p| p.starts_with('/')).unwrap_or(path)
}

/// The name a library keeps when an update replaces its file: `/lib/libpq.so.5` for `/lib/libpq.so.5.17`.
fn soname(path: &str) -> &str {
    let name = path.rfind('/').map_or(0, |at| at + 1);
    let version = path[name..].find(".so.").map(|at| name + at + 4);
    let end = version.and_then(|v| Some(v + path[v..].find('.')?));
    &path[..end.unwrap_or(path.len())]
}

const NO_PURGE: &str = "-o APT::Get::Purge=false";

/// What apt calls unused, sorted into what sq removes and what stays.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Unused {
    pub remove: Vec<String>,
    /// (package, why it stays)
    pub keep: Vec<(String, String)>,
    /// Kept this time only, not marked as wanted: (package, the program that uses it and has not been restarted since an
    /// update). After its restart it is known whether it still needs the package.
    pub later: Vec<(String, String)>,
}

impl Unused {
    /// The commands of a clean-up, for the shell. The packages that stay are marked first, so neither this run nor a
    /// later `apt autoremove` by anybody takes them away.
    pub fn commands(&self) -> Vec<String> {
        let mut cmds = Vec::new();
        if !self.keep.is_empty() {
            cmds.push(sys::sudo(&self.keep_command()));
        }
        if !self.remove.is_empty() {
            // an admin's own `APT::Get::Purge "true"` would turn this into a purge
            cmds.push(sys::sudo(&format!("env DEBIAN_FRONTEND=noninteractive apt-get {}{} autoremove -y", NO_PURGE, self.spare())));
        }
        cmds
    }

    /// The option that makes apt leave the packages of `later`, and what they need, for this one run.
    fn spare(&self) -> String {
        if self.later.is_empty() {
            return String::new();
        }
        let name = |p: &str| p.split(':').next().unwrap_or(p).replace('.', "\\.").replace('+', "\\+");
        let names: Vec<String> = self.later.iter().map(|(p, _)| name(p)).collect();
        format!(" -o {}", util::shell_single_quote(&format!("APT::NeverAutoRemove::=^({})$", names.join("|"))))
    }

    /// The same packages, whoever uses them.
    fn same_packages(&self, other: &Unused) -> bool {
        let names = |list: &[(String, String)]| list.iter().map(|(p, _)| p.clone()).collect::<Vec<_>>();
        self.remove == other.remove && names(&self.keep) == names(&other.keep) && names(&self.later) == names(&other.later)
    }

    /// To ask right before the commands run: the agreement was about the names that were shown, not about whatever has
    /// become unused since. `Err`: why nothing may be removed now.
    pub fn check_again(&self) -> Result<(), String> {
        let now = load().map_err(|e| format!("which packages are unused can't be told any more ({})", e))?;
        if self.same_packages(&now) { Ok(()) } else { Err("what is unused has changed in the meantime".to_string()) }
    }

    /// `apt-mark manual docker.io redis-server`
    pub fn keep_command(&self) -> String {
        let names: Vec<&str> = self.keep.iter().map(|(p, _)| p.as_str()).collect();
        format!("apt-mark manual {}", names.join(" "))
    }

    /// Every package by name, for the lines above the question: nobody can agree to what is not shown.
    pub fn lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        if !self.remove.is_empty() {
            out.extend(sys::bullet(2, &color::gray("·"), &format!("removes: {}", self.remove.join(", "))));
        }
        for (package, why) in &self.keep {
            out.extend(sys::bullet(2, &color::green("✓"), &format!("keeps {}: {}", package, why)));
        }
        if !self.later.is_empty() {
            let names: Vec<&str> = self.later.iter().map(|(p, _)| p.as_str()).collect();
            let mut users: Vec<&str> = Vec::new();
            for (_, user) in &self.later {
                if !users.contains(&user.as_str()) {
                    users.push(user);
                }
            }
            let text = format!(
                "keeps for now: {}. In use by what has not been restarted since an update ({}); after the restart the next clean-up \
                 decides again",
                names.join(", "),
                users.join(", ")
            );
            out.extend(sys::bullet(2, &color::gray("·"), &text));
        }
        out
    }
}

/// apt's simulation lists what a plain `autoremove` would take; packages that stay are left out together with
/// everything they need. `Err`: the reason why nobody can tell (apt has broken dependencies or a source file it can't
/// read, or what runs here could not be read).
pub fn load() -> Result<Unused, String> {
    if !sys::command_exists("apt-get") {
        return Ok(Unused::default());
    }
    let simulate = |what: &str| match updates::apt_read(&format!("apt-get -s -o Debug::NoLocking=1 {} {}", NO_PURGE, what)) {
        (true, out) => Err(updates::first_apt_error(&out)),
        (false, out) => Ok(parse_removals(&out)),
    };
    let all = simulate("autoremove")?;
    if all.is_empty() {
        return Ok(Unused::default());
    }
    let Some(running) = Running::load() else {
        return Err("which programs run here could not be read in time".to_string());
    };
    let mut unused = Unused::default();
    for package in &all {
        match wanted(package, &running) {
            Some(Wanted::Always(why)) => unused.keep.push((package.clone(), why)),
            Some(Wanted::Now(user)) => unused.later.push((package.clone(), user)),
            None => {}
        }
    }
    let stays: Vec<&str> = unused.keep.iter().chain(&unused.later).map(|(p, _)| p.as_str()).collect();
    if stays.is_empty() {
        return Ok(Unused { remove: all, ..unused });
    }
    // as if they were marked: apt drops them, and what they depend on, from the list
    let keep: Vec<&str> = unused.keep.iter().map(|(p, _)| p.as_str()).collect();
    let what = if keep.is_empty() { "autoremove".to_string() } else { format!("install --no-upgrade --auto-remove {}", keep.join(" ")) };
    let remove = simulate(&format!("{} {}", unused.spare(), what))?.into_iter().filter(|p| !stays.contains(&p.as_str())).collect();
    Ok(Unused { remove, ..unused })
}

/// What dpkg keeps about an installed package: the names of its files (`list`), a script of its own (`postinst`). dpkg
/// adds the architecture to the name where a package can be installed for several: `libvirt0:arm64.list`.
pub fn info_file(package: &str, kind: &str) -> Option<String> {
    info_file_in("/var/lib/dpkg/info", package, kind)
}

/// apt names a library of this server's own architecture without it (`libxml2`), also where the one for another is
/// installed as well (`libxml2:i386`, on a game server). Then the files of both count: which of them runs decides
/// whether it is in use, and one too many only means that a package stays.
fn info_file_in(folder: &str, package: &str, kind: &str) -> Option<String> {
    sys::read_text(format!("{}/{}.{}", folder, package, kind)).ok().or_else(|| {
        let names = std::fs::read_dir(folder).ok()?.flatten().map(|e| e.file_name().to_string_lossy().to_string());
        let (start, end) = (format!("{}:", package), format!(".{}", kind));
        let mut found: Vec<String> = names.filter(|n| n.starts_with(&start) && n.ends_with(&end)).collect();
        found.sort();
        let texts: Vec<String> = found.iter().filter_map(|name| sys::read_text(format!("{}/{}", folder, name)).ok()).collect();
        (!texts.is_empty()).then(|| texts.join("\n"))
    })
}

/// Why a package stays although apt calls it unused.
#[derive(Debug, PartialEq, Eq)]
enum Wanted {
    /// The reason. It is marked, so that no autoremove takes it.
    Always(String),
    /// The program that uses it, but has not been restarted since an update.
    Now(String),
}

fn wanted(package: &str, running: &Running) -> Option<Wanted> {
    if let Some(why) = always_wanted(package) {
        return Some(Wanted::Always(why.to_string()));
    }
    let files = info_file(package, "list")?;
    if let Some(active) = units_in(&files).into_iter().find(|u| sys::unit_active(u)) {
        return Some(Wanted::Always(format!("{} is running", active)));
    }
    let (file, user) = running.used(&files)?;
    let name = std::fs::read_to_string(format!("/proc/{}/comm", user.pid)).unwrap_or_default();
    Some(used_by(file, user, &util::printable(name.trim(), 30)))
}

fn used_by(file: &str, user: User, name: &str) -> Wanted {
    let process = if name.is_empty() { format!("process {}", user.pid) } else { format!("{} (process {})", name, user.pid) };
    if user.outdated {
        return Wanted::Now(process);
    }
    let program = file.contains("bin/");
    Wanted::Always(if program {
        format!("{} is running", file)
    } else {
        format!("{} uses {}", process, file.rsplit('/').next().unwrap_or(file))
    })
}

// ---------------------------------------------------------------------------------------------------------------------
// Before a release upgrade
// ---------------------------------------------------------------------------------------------------------------------

/// Does an entry of an apt list of package names (a regular expression that must match the start of the name) mean this
/// package? Understands `.` and `.*` (`^postgresql.*-15`, which postgresql-common writes). Entries with more than that
/// in them are left alone: nothing is claimed about those.
pub fn entry_matches(entry: &str, package: &str) -> bool {
    let e = entry.trim().trim_start_matches('^');
    let (e, whole) = e.strip_suffix('$').map(|e| (e, true)).unwrap_or((e, false));
    // the parts between the `.*`; None stands for a single `.`
    let mut parts: Vec<Vec<Option<char>>> = vec![Vec::new()];
    let mut chars = e.chars().peekable();
    while let Some(c) = chars.next() {
        let last = parts.last_mut().expect("there is always one");
        match c {
            '\\' => last.extend(chars.next().map(Some)),
            '.' if chars.peek() == Some(&'*') => {
                chars.next();
                parts.push(Vec::new());
            }
            '.' => last.push(None),
            '*' | '+' | '?' | '[' | '(' | '{' | '|' => return false,
            c => last.push(Some(c)),
        }
    }
    if parts.iter().all(Vec::is_empty) {
        return false;
    }
    let name: Vec<char> = package.chars().collect();
    let fits = |part: &[Option<char>], at: usize| {
        name.get(at..at + part.len()).is_some_and(|n| n.iter().zip(part).all(|(c, p)| p.is_none_or(|p| p == *c)))
    };
    if !fits(&parts[0], 0) {
        return false;
    }
    let mut at = parts[0].len();
    if let [_, middle @ .., tail] = &parts[..] {
        for part in middle {
            let Some(found) = (at..=name.len()).find(|i| fits(part, *i)) else {
                return false;
            };
            at = found + part.len();
        }
        return match whole {
            true => name.len().checked_sub(tail.len()).is_some_and(|i| i >= at && fits(tail, i)),
            false => (at..=name.len()).any(|i| fits(tail, i)),
        };
    }
    !whole || at == name.len()
}

/// The container engines and databases that apt counts as installed for another package, although nobody but the
/// admin wants them now. A release upgrade replaces many packages, and what they brought in is unused then.
/// `auto`: `apt-mark showauto`. `dpkg`: `ii |docker-compose|python3:any, docker.io (>= 20)`. One that another package
/// of the kind depends on is left out (`containerd` below `docker.io`, `mariadb-server-10.5` below `mariadb-server`):
/// it follows that one, and marking an old version would hold it back. `never`: apt's own list of what it never removes.
pub fn only_automatic(auto: &str, dpkg: &str, never: &[String]) -> Vec<String> {
    let mut needed: BTreeSet<&str> = BTreeSet::new();
    let mut installed: BTreeSet<&str> = BTreeSet::new();
    for line in dpkg.lines() {
        let mut f = line.splitn(3, '|');
        let (Some(status), Some(name), Some(depends)) = (f.next(), f.next(), f.next()) else {
            continue;
        };
        if status.chars().nth(1) != Some('i') {
            continue;
        }
        installed.insert(name);
        if holds_data(name).is_some() {
            needed.extend(depends.split([',', '|']).filter_map(|d| d.split_whitespace().next()).map(|d| d.split(':').next().unwrap_or(d)));
        }
    }
    let mut list: Vec<String> = auto
        .lines()
        .map(|l| l.trim().split(':').next().unwrap_or(""))
        .filter(|p| installed.contains(p) && !needed.contains(p) && holds_data(p).is_some())
        .filter(|p| !never.iter().any(|n| entry_matches(n, p)))
        .map(String::from)
        .collect();
    list.dedup();
    list
}

pub fn auto_data_packages() -> Vec<String> {
    let run = |cmd: &str| util::exec(&format!("{} 2>/dev/null", cmd), false, false).1;
    let never = updates::apt_config_list(&updates::apt_read("apt-config dump APT::NeverAutoRemove").1, "APT::NeverAutoRemove");
    let dpkg = run("dpkg-query -W -f='${db:Status-Abbrev}|${Package}|${Pre-Depends}, ${Depends}\\n'");
    only_automatic(&run("apt-mark showauto"), &dpkg, &never)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_a_library_for_two_architectures() {
        let dir = std::env::temp_dir().join(format!("sq-dpkg-info-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (name, text) in [
            ("libxml2:i386.list", "/usr/lib/i386-linux-gnu/libxml2.so.2\n"),
            ("libxml2:amd64.list", "/usr/lib/x86_64-linux-gnu/libxml2.so.2\n"),
            ("libxml2:amd64.postinst", "ldconfig\n"),
            ("libxml2-utils.list", "/usr/bin/xmllint\n"),
        ] {
            std::fs::write(dir.join(name), text).unwrap();
        }
        let folder = dir.to_string_lossy().to_string();
        let read = |package: &str, kind: &str| info_file_in(&folder, package, kind);
        // apt says `libxml2` for the one of this server's own architecture: whichever comes first, none may be missed
        let both = read("libxml2", "list").unwrap();
        assert!(both.contains("/x86_64-linux-gnu/") && both.contains("/i386-linux-gnu/"), "{}", both);
        assert_eq!(read("libxml2:i386", "list").as_deref(), Some("/usr/lib/i386-linux-gnu/libxml2.so.2\n"));
        assert_eq!(read("libxml2", "postinst").as_deref(), Some("ldconfig\n"));
        assert_eq!(read("libxml2-utils", "list").as_deref(), Some("/usr/bin/xmllint\n"));
        assert_eq!((read("libxml", "list"), read("libxml2-utils", "postinst")), (None, None));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_parse_removals() {
        assert_eq!(
            parse_removals("Reading state information...\nRemv linux-image-6.1.0-9-amd64 [6.1.27-1]\nRemv libfoo1 [1.0]\n"),
            vec!["linux-image-6.1.0-9-amd64", "libfoo1"]
        );
        assert!(parse_removals("0 upgraded, 0 newly installed, 0 to remove and 4 not upgraded.\n").is_empty());
        assert_eq!(parse_removals("Purg docker.io [26.1.5+dfsg1-9]\n"), ["docker.io"], "APT::Get::Purge is set");
    }

    #[test]
    fn test_engines_and_databases_are_never_unused() {
        for p in
            ["docker.io", "docker-ce", "containerd.io", "postgresql-16", "mariadb-server-10.11", "redis-server", "percona-server-server"]
        {
            assert!(holds_data(p).is_some(), "{}", p);
        }
        for p in ["docker-compose", "postgresql-client-16", "libpq5", "mysql-common", "linux-image-6.1.0-9-amd64", "redis-tools"] {
            assert!(always_wanted(p).is_none(), "{}", p);
        }
        // it can come in with another package too, and with it the updates would go
        assert!(always_wanted("unattended-upgrades").is_some() && holds_data("unattended-upgrades").is_none());
    }

    #[test]
    fn test_units_in_a_package() {
        let list = "/.\n/lib/systemd/system/certbot.service\n/lib/systemd/system/certbot.timer\n/lib/systemd/system/wg-quick@.service\n\
                    /usr/lib/systemd/system/certbot.timer\n/usr/lib/systemd/user/x.service\n/usr/share/doc/a.service\n";
        // the VPN you are connected through can be an instance of a template
        assert_eq!(units_in(list), ["certbot.service", "certbot.timer", "wg-quick@*.service"]);
    }

    #[test]
    fn test_a_running_program_is_not_unused() {
        // nodejs came in with npm, npm is gone, and a service the admin wrote runs /usr/bin/node
        let r = Running::parse(
            "65025:2|/\n65025:2|/proc/7/root\n65025:2|/proc/8/root\n65025:393231|/proc/7/exe\n65025:393231|/proc/8/exe\n/proc/8/maps\n\
             /proc/8/maps: /usr/bin/python3.11 (deleted)\ncomplete\n",
        )
        .unwrap();
        assert_eq!(r.programs, BTreeMap::from([("65025:393231".to_string(), User { pid: 7, outdated: false })]));
        let old = User { pid: 8, outdated: true };
        assert_eq!(
            r.used("/.\n/usr\n/bin/python3.11\n/usr/share/doc/python3.11\n"),
            Some(("/bin/python3.11", old)),
            "replaced by an update"
        );
        assert_eq!(r.used("/usr/bin/other\n/usr/share/usr/bin/python3.11\n"), None);
        // this test runs, so its program does
        let me = std::env::current_exe().unwrap();
        let meta = std::fs::metadata(&me).unwrap();
        let r = Running::parse(&format!("{}:{}|/proc/9/exe\ncomplete", meta.dev(), meta.ino())).unwrap();
        let path = me.to_string_lossy();
        assert_eq!(r.used(&format!("/nowhere\n{}\n", path)), Some((path.as_ref(), User { pid: 9, outdated: false })));
        assert_eq!(Running::default().used(&path), None);
        assert_eq!([below_usr("/usr/bin/x"), below_usr("/bin/x"), below_usr("/usrlocal/x")], ["/bin/x", "/bin/x", "/usrlocal/x"]);
        assert_eq!(Running::parse("65025:2|/\n65025:393231|/proc/7/exe\n"), None, "cut off: what else runs is not known");
    }

    #[test]
    fn test_a_library_in_use_is_not_unused() {
        // 7: a venv outside apt; 8: PHP that still runs the version of the release before; 9: a container; 10: both
        let r = Running::parse(
            "65025:2|/\n65025:2|/proc/7/root\n65025:2|/proc/8/root\n83:912|/proc/9/root\n65025:2|/proc/10/root\n/proc/8/maps\n\
             /proc/7/maps: /opt/app/venv/bin/python3\n/proc/7/maps: /usr/lib/x86_64-linux-gnu/libpq.so.5.17\n\
             /proc/8/maps: /usr/sbin/php-fpm8.2 (deleted)\n/proc/8/maps: /usr/lib/x86_64-linux-gnu/libicuuc.so.72.1\n\
             /proc/8/maps: /usr/lib/x86_64-linux-gnu/libssl.so.3.0.1 (deleted)\n/proc/8/maps: /usr/lib/x86_64-linux-gnu/libboth.so.1.0\n\
             /proc/9/maps: /usr/lib/x86_64-linux-gnu/libldap.so.2\n/proc/10/maps: /usr/lib/x86_64-linux-gnu/libboth.so.1.0\ncomplete\n",
        )
        .unwrap();
        let by = |file: &str| {
            r.used(&format!("/.\n/usr/lib/x86_64-linux-gnu\n/usr/lib/x86_64-linux-gnu/{}\n", file)).map(|(_, u)| (u.pid, u.outdated))
        };
        assert_eq!(by("libpq.so.5.17"), Some((7, false)));
        assert_eq!(by("libicuuc.so.72.1"), Some((8, true)));
        assert_eq!(by("libssl.so.3.0.2"), Some((8, true)), "an update replaced it: the package is the same one");
        assert_eq!(by("libssl.so.1.1"), None);
        assert_eq!(by("libpq.so.5.18"), None, "nobody replaced that file, so this is another package's");
        assert_eq!(by("libldap.so.2"), None, "a file of the container's image");
        assert_eq!(by("libboth.so.1.0"), Some((10, false)), "needed after a restart too");
        assert_eq!(r.used("/lib/x86_64-linux-gnu/libpq.so.5.17").map(|(f, _)| f), Some("/lib/x86_64-linux-gnu/libpq.so.5.17"));
        assert_eq!(
            [soname("/lib/libpq.so.5.17"), soname("/lib/libx.so.3"), soname("/lib/a.so")],
            ["/lib/libpq.so.5", "/lib/libx.so.3", "/lib/a.so"]
        );
        assert_eq!([soname("/lib/x.so.d/a.conf"), soname("node")], ["/lib/x.so.d/a.conf", "node"]);

        let fresh = User { pid: 7, outdated: false };
        assert_eq!(used_by("/usr/lib/libpq.so.5.17", fresh, "python3"), Wanted::Always("python3 (process 7) uses libpq.so.5.17".into()));
        assert_eq!(used_by("/usr/bin/node", fresh, "node"), Wanted::Always("/usr/bin/node is running".into()));
        assert_eq!(used_by("/usr/bin/node", User { outdated: true, ..fresh }, ""), Wanted::Now("process 7".into()));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn test_the_script_lists_what_this_test_has_loaded() {
        let out = util::capture(RUNNING_SCRIPT).unwrap();
        let running = Running::parse(&out.stdout).unwrap();
        let me = std::process::id();
        assert!(running.programs.values().any(|u| u.pid == me), "the program");
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        let library = maps.lines().filter_map(|l| l.split_once(" /")).map(|(_, p)| p).find(|p| p.contains("libc.so")).unwrap();
        assert!(running.loaded.contains_key(below_usr(&format!("/{}", library))), "{}", library);
    }

    #[test]
    fn test_kept_for_this_run_only() {
        let later = |list: &[(&str, &str)]| list.iter().map(|(p, u)| (p.to_string(), u.to_string())).collect::<Vec<_>>();
        let fpm = "php-fpm8.2 (process 8)";
        let u = Unused {
            remove: vec!["libfoo1".into()],
            later: later(&[("libicu72", fpm), ("libstdc++6:i386", fpm), ("libgcc-s1.0", "cron (process 4)")]),
            ..Default::default()
        };
        let cmds = u.commands();
        assert_eq!(cmds.len(), 1, "nothing is marked: {:?}", cmds);
        assert!(
            cmds[0].ends_with(
                r"apt-get -o APT::Get::Purge=false -o 'APT::NeverAutoRemove::=^(libicu72|libstdc\+\+6|libgcc-s1\.0)$' autoremove -y"
            ),
            "{:?}",
            cmds
        );
        let shown = finding_text(&u.lines());
        assert!(shown.contains("keeps for now: libicu72, libstdc++6:i386, libgcc-s1.0."), "{}", shown);
        assert!(shown.contains("since an update (php-fpm8.2 (process 8), cron (process 4))"), "{}", shown);
        assert!(Unused { remove: Vec::new(), ..u.clone() }.commands().is_empty(), "nothing to do");
        // another process of the same service since the question: still the same packages
        assert!(
            u.same_packages(&Unused { later: later(&[("libicu72", "x"), ("libstdc++6:i386", "y"), ("libgcc-s1.0", "z")]), ..u.clone() })
        );
        assert!(!u.same_packages(&Unused { later: later(&[("libicu72", fpm)]), ..u.clone() }));
        assert!(!u.same_packages(&Unused { remove: vec!["libfoo1".into(), "libicu72".into()], ..u.clone() }));
    }

    fn finding_text(lines: &[String]) -> String {
        super::super::finding::plain(&lines.join(" ")).split_whitespace().collect::<Vec<_>>().join(" ")
    }

    #[test]
    fn test_data_packages_that_came_in_with_another() {
        // D1: docker-compose of Debian 12 brings docker.io, and Debian 13's no longer does
        let auto = "containerd\ndocker.io\nlibc6\nmariadb-server-10.5\npostgresql-15\nredis-server\nruby\n";
        let dpkg = "ii |containerd|libc6 (>= 2.34), runc (>= 1.1.4)\n\
                    ii |docker-compose|, python3-docker (>= 5), python3:any\n\
                    ii |docker.io|, containerd (>= 1.4.3~ds1-1~), adduser, iptables | nftables\n\
                    hi |mariadb-server|debconf (>= 0.5), mariadb-server-10.5 (>= 1:10.5.29-0+deb11u1)\n\
                    ii |mariadb-server-10.5|galera-4\nii |postgresql-15|libc6\nrc |redis-server|libc6\n";
        assert_eq!(only_automatic(auto, dpkg, &[]), ["docker.io", "postgresql-15"], "containerd and the old MariaDB follow another one");
        assert_eq!(only_automatic(auto, dpkg, &["^postgresql-".to_string(), "^linux-image.*".to_string()]), ["docker.io"]);
        assert!(only_automatic("", dpkg, &[]).is_empty());
    }

    #[test]
    fn test_entries_of_apt_lists() {
        assert!(entry_matches("nginx", "nginx-common") && entry_matches("nginx.*", "nginx") && entry_matches("libc6$", "libc6"));
        assert!(entry_matches("^postgresql-", "postgresql-15") && entry_matches("^nginx.*$", "nginx-common"));
        assert!(entry_matches("libstdc\\+\\+6$", "libstdc++6") && !entry_matches("libc6$", "libc6-dev"));
        assert!(!entry_matches("nginx", "apache2") && !entry_matches(".*", "x") && !entry_matches("(a|b)", "a"), "only what is certain");
        assert!(!entry_matches("libstdc++6", "libstdc++6") && !entry_matches("", "x"), "not a valid entry: apt ignores it too");
        // what postgresql-common tells apt never to remove while there is a cluster of version 15
        let cluster = "^postgresql.*-15";
        assert!(entry_matches(cluster, "postgresql-15") && entry_matches(cluster, "postgresql-client-15"));
        assert!(!entry_matches(cluster, "postgresql-17") && !entry_matches(cluster, "libpostgresql-15"));
        assert!(entry_matches("^linux-.*-6\\.1\\.0-9.*$", "linux-image-6.1.0-9-amd64") && !entry_matches("a.*b.*c$", "a-b-c-d"));
        assert!(entry_matches("a.*b.*c$", "a-c-b-c-c") && entry_matches("lib.6$", "libc6") && !entry_matches("libc6.$", "libc6"));
    }

    #[test]
    fn test_commands_never_purge_and_mark_first() {
        let u = Unused {
            remove: vec!["libfoo1".into(), "linux-image-6.1.0-9-amd64".into()],
            keep: vec![("docker.io".into(), "it runs the containers and holds their volumes".into())],
            later: Vec::new(),
        };
        let cmds = u.commands();
        assert_eq!(cmds.len(), 2);
        assert!(cmds[0].ends_with("apt-mark manual docker.io"), "{:?}", cmds);
        assert!(cmds[1].ends_with("apt-get -o APT::Get::Purge=false autoremove -y"), "{:?}", cmds);
        let shown = u.lines().join("\n");
        assert!(shown.contains("removes: libfoo1, linux-image-6.1.0-9-amd64") && shown.contains("keeps docker.io:"), "{}", shown);
        assert!(Unused::default().commands().is_empty() && Unused::default().lines().is_empty());
        let only_keep = Unused { remove: Vec::new(), ..u };
        assert_eq!(only_keep.commands().len(), 1, "nothing to remove: only the mark");
    }
}

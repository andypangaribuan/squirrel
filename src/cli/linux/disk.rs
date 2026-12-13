/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! `sq linux disk` — filesystem & inode usage, the usual space users on a server, and a guided cleanup.

use super::sys::{self, Finding, PromptSpec, ValueKind};
use super::{docker, journal, updates};
use crate::{color, util};
use std::collections::BTreeMap;

const CMD: &str = "sq linux disk";
const FIX: &str = "sq linux disk clean";
const YES_NO: &[&str] = &["yes", "no"];
const COREDUMP_DIR: &str = "/var/lib/systemd/coredump";
const SKIP_TYPES: &[&str] =
    &["tmpfs", "devtmpfs", "squashfs", "efivarfs", "ramfs", "autofs", "proc", "sysfs", "cgroup", "cgroup2", "nsfs", "fuse.lxcfs"];
/// Rotated logs in /var/log, as a `find` expression (`(` `)` are escaped for the shell by `rotated_logs_find`):
/// compressed (`.gz .xz .zst .bz2`), numbered (`.1` … `.99`), dated (`-20261213`) and `.old` files. `-xdev` stays on
/// the filesystem of /var/log: a log archive or another disk mounted below it is never touched. The audit trail
/// (auditd rotates and counts its own files) and the journal (binary, `sq linux journal clean`) are left out.
const ROTATED_LOGS_FIND: &str = "find /var/log -xdev -type f ! -path '/var/log/audit/*' ! -path '/var/log/journal/*' \
     ( -name '*.gz' -o -name '*.xz' -o -name '*.zst' -o -name '*.bz2' -o -name '*.[0-9]' -o -name '*.[0-9][0-9]' \
     -o -name '*-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]' -o -name '*.old' )";
/// `df` gets this long: one mount that hangs (a network share whose server is gone) must not hang sq.
const DF_TIMEOUT_SECS: u32 = 15;
/// Directories of Docker's data directory that hold its own mounts, one per container or image layer.
const DOCKER_INTERNAL: &[&str] = &["overlay2", "containers", "devicemapper", "zfs", "btrfs", "aufs", "fuse-overlayfs", "netns", "rootfs"];
/// What a full filesystem here can be freed of by `sq linux disk clean` (apt, logs, the journal, Docker, old kernels).
const CLEANABLE: &[&str] = &["/", "/var", "/usr", "/boot"];

fn rotated_logs_find() -> String {
    ROTATED_LOGS_FIND.replace('(', "\\(").replace(')', "\\)")
}

/// A mount Docker made for a container or an image layer (never a disk of its own). A disk mounted on one of those
/// directories itself, or anywhere else below /var/lib/docker (`volumes`), is a real filesystem.
fn docker_internal(mount: &str) -> bool {
    mount.strip_prefix("/var/lib/docker/").is_some_and(|rest| DOCKER_INTERNAL.iter().any(|d| rest.starts_with(&format!("{}/", d))))
}

fn cleanable(mount: &str) -> bool {
    CLEANABLE.iter().any(|c| mount == *c || (*c != "/" && mount.starts_with(&format!("{}/", c))))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filesystem {
    pub source: String,
    pub fstype: String,
    pub size: u64,
    pub used: u64,
    pub avail: u64,
    pub mount: String,
    pub inode_pct: Option<u32>,
}

impl Filesystem {
    pub fn used_pct(&self) -> u32 {
        let total = self.used + self.avail;
        if total == 0 { 0 } else { ((self.used as f64 / total as f64) * 100.0).ceil() as u32 }
    }
}

/// Parse `df -PTk` and `df -Pi` into real filesystems (pseudo filesystems, container overlays and bind mounts of
/// the same device are dropped; the shortest mount path is kept).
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

/// A mount point that is a directory. A bind-mounted file (/etc/hosts inside a container) is not a filesystem worth
/// listing; one that can't be looked at (no permission) is kept: a disk is far more likely there than a file.
fn dir_mount(mount: &str) -> bool {
    match std::fs::metadata(mount) {
        Ok(m) => m.is_dir(),
        Err(e) => e.kind() == std::io::ErrorKind::PermissionDenied,
    }
}

/// The local filesystems; `None` when `df` gave no answer.
pub fn read_filesystems() -> Option<Vec<Filesystem>> {
    let tk = df("-PTkl")?;
    let i = df("-Pil").unwrap_or_default();
    Some(parse_df(&tk, &i).into_iter().filter(|f| dir_mount(&f.mount)).collect())
}

fn sum_sizes(out: &str) -> u64 {
    out.lines().filter_map(|l| l.trim().parse::<u64>().ok()).sum()
}

fn rotated_logs_bytes() -> u64 {
    let cmd = format!("{} -printf '%s\\n'", rotated_logs_find());
    let out = sys::exec_root_noninteractive(&cmd).unwrap_or_else(|| util::exec(&format!("{} 2>/dev/null", cmd), false, false).1);
    sum_sizes(&out)
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DiskState {
    pub filesystems: Vec<Filesystem>,
    /// `df` did not answer in time (a mount that hangs).
    pub df_timed_out: bool,
    pub journal: Option<u64>,
    pub apt_cache: Option<u64>,
    pub unused_packages: Vec<String>,
    pub var_log: Option<u64>,
    pub rotated_logs: u64,
    pub coredumps: Option<u64>,
    pub docker: Option<docker::DockerUsage>,
    pub docker_installed: bool,
}

pub fn load_state() -> DiskState {
    let docker_installed = docker::installed();
    let filesystems = read_filesystems();
    DiskState {
        df_timed_out: filesystems.is_none(),
        filesystems: filesystems.unwrap_or_default(),
        journal: journal::read_disk_usage().map(|u| u.bytes),
        apt_cache: updates::apt_cache_bytes(),
        unused_packages: if sys::command_exists("apt-get") { updates::autoremove_candidates() } else { Vec::new() },
        var_log: sys::du_bytes("/var/log"),
        rotated_logs: rotated_logs_bytes(),
        coredumps: sys::du_bytes(COREDUMP_DIR),
        docker: if docker_installed { docker::usage() } else { None },
        docker_installed,
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Rendering & review (pure)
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

pub fn render_show(s: &DiskState) -> String {
    let mut lines = vec![format!("{} {}", color::bold_green("disk"), color::gray("filesystems & space users"))];
    let rows: Vec<Vec<String>> = s
        .filesystems
        .iter()
        .map(|f| {
            vec![
                f.mount.clone(),
                color::gray(&f.fstype),
                sys::format_size(f.size),
                sys::format_size(f.used),
                sys::format_size(f.avail),
                pct_label(f.used_pct()),
                f.inode_pct.map(pct_label).unwrap_or_else(|| color::gray("-")),
            ]
        })
        .collect();
    lines.extend(sys::table(&["mount", "type", "size", "used", "avail", "use%", "inodes"], &rows));
    lines.push(String::new());

    let size = |v: Option<u64>| v.map(sys::format_size).unwrap_or_else(|| color::gray("unknown"));
    let mut users: Vec<Vec<String>> = vec![
        vec!["journal".into(), size(s.journal), color::gray("sq linux journal clean")],
        vec!["apt cache".into(), size(s.apt_cache), color::gray(FIX)],
        vec!["unused packages".into(), s.unused_packages.len().to_string(), color::gray(FIX)],
        vec!["/var/log".into(), size(s.var_log), String::new()],
        vec!["rotated logs".into(), sys::format_size(s.rotated_logs), color::gray(&format!("{} --rotated-logs yes", FIX))],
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

pub fn review(s: &DiskState) -> Vec<Finding> {
    let mut f = Vec::new();
    for fs in &s.filesystems {
        let pct = fs.used_pct();
        let msg = format!(
            "{} {}% used ({} of {}, {} free)",
            fs.mount,
            pct,
            sys::format_size(fs.used),
            sys::format_size(fs.size),
            sys::format_size(fs.avail)
        );
        // the cleanup frees apt, logs, the journal and Docker: on a data disk it has nothing to delete
        let filling = |finding: Finding| {
            let finding = finding.with_details(vec![color::gray(&format!(
                "what fills it: sudo du -xh --max-depth=2 {} | sort -h | tail -n 15",
                util::shell_single_quote(&fs.mount)
            ))]);
            if cleanable(&fs.mount) { finding.with_fix(FIX) } else { finding }
        };
        if pct >= 90 {
            f.push(filling(sys::fail(msg)));
        } else if pct >= 80 {
            f.push(filling(sys::warn(msg)));
        } else {
            f.push(sys::ok(msg));
        }
        // a filesystem out of inodes is as full as one out of space ("No space left on device"), whatever df -h shows
        let counting = |finding: Finding| {
            finding.with_details(vec![color::gray(&format!(
                "where the files are: sudo du --inodes -x --max-depth=2 {} | sort -n | tail -n 15",
                util::shell_single_quote(&fs.mount)
            ))])
        };
        match fs.inode_pct {
            Some(p) if p >= 90 => f.push(counting(sys::fail(format!(
                "{} inodes {}% used: too many small files (new files fail with \"No space left on device\")",
                fs.mount, p
            )))),
            Some(p) if p >= 80 => f.push(counting(sys::warn(format!("{} inodes {}% used: many small files", fs.mount, p)))),
            _ => {}
        }
    }

    const MIB: u64 = 1024 * 1024;
    if let Some(c) = s.apt_cache
        && c > 500 * MIB
    {
        f.push(sys::warn(format!("apt cache uses {}", sys::format_size(c))).with_fix(FIX));
    }
    if !s.unused_packages.is_empty() {
        f.push(sys::info(format!("{} unused package(s), old kernels included ({})", s.unused_packages.len(), FIX)));
    }
    if s.rotated_logs > 500 * MIB {
        f.push(sys::info(format!("rotated logs use {} ({} --rotated-logs yes)", sys::format_size(s.rotated_logs), FIX)));
    }
    if let Some(c) = s.coredumps
        && c > 100 * MIB
    {
        f.push(sys::warn(format!("core dumps use {}", sys::format_size(c))).with_fix(FIX));
    }
    if let Some(j) = s.journal
        && j > 1024 * MIB
    {
        f.push(sys::info(format!("journal uses {} (see sq linux journal review)", sys::format_size(j))));
    }
    if let Some(d) = &s.docker {
        if d.prunable() > 1024 * MIB {
            f.push(
                sys::warn(format!("Docker: {} reclaimable ({})", sys::format_size(d.prunable()), d.prunable_parts()))
                    .with_fix(&format!("{} --docker yes", FIX)),
            );
        }
        // Volumes hold data (databases, uploads): report only, never part of the cleanup.
        if d.volumes > 100 * MIB {
            f.push(sys::info(format!(
                "Docker: {} in volumes no container uses (sq never deletes volumes: check `docker volume ls -f dangling=true`, then `docker volume rm <name>`)",
                sys::format_size(d.volumes)
            )));
        }
    }
    if s.df_timed_out {
        f.push(sys::warn(format!(
            "df gave no answer within {}s: a mount that hangs? (look for it: findmnt -t nfs,nfs4,cifs,fuse.sshfs)",
            DF_TIMEOUT_SECS
        )));
    } else if s.filesystems.is_empty() {
        f.push(sys::info("df returned no filesystems"));
    }
    f
}

/// Review entry used by `sq linux review` (all topics).
pub fn collect_review() -> Vec<Finding> {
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
    util::print(render_show(&load_state()));
}

fn run_review(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &[], &["--no-sudo"]);
    if opts.help {
        return print_help();
    }
    sys::require_linux(false);
    sys::prepare_root_reads(opts.has("--no-sudo"));
    sys::print_review("disk", &collect_review());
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

fn plan_steps(s: &DiskState) -> Vec<Step> {
    const MIB: u64 = 1024 * 1024;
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
    if !s.unused_packages.is_empty() {
        steps.push(Step {
            flag: "--autoremove",
            label: "unused packages",
            about: format!("remove {} unused package(s), old kernels included", s.unused_packages.len()),
            default: "yes",
            cmds: vec![sys::sudo(updates::AUTOREMOVE_CMD)],
            why: "nothing installed needs them; old kernels alone can take hundreds of MB in /boot and /lib/modules",
            breaks: "nothing that's still installed; the running kernel is kept",
            advice: "yes",
            ask: "remove them (apt-get autoremove --purge)?",
        });
    }
    if s.rotated_logs >= MIB {
        steps.push(Step {
            flag: "--rotated-logs",
            label: "rotated logs",
            about: format!(
                "delete old rotated logs in /var/log: *.gz, *.xz, *.1, *-20261213, *.old … ({}); the audit trail (/var/log/audit) \
                 and other disks mounted below /var/log are left alone",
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
        steps.push(Step {
            flag: "--docker",
            label: "docker",
            about: format!(
                "remove stopped containers, unused networks, all build cache and every image no container uses ({}: {}). \
                 Images are pulled or built again when needed; volumes are kept",
                sys::format_size(d.prunable()),
                d.prunable_parts()
            ),
            default: "no",
            cmds: vec![sys::sudo(docker::PRUNE_CMD)],
            why: "unused images and build cache often take several GB",
            breaks: "stopped containers are deleted with their logs; the next deploy pulls or builds those images again \
                     (slower, needs the network)",
            advice: "yes when the disk is short and the images can be pulled again; no for images you can't rebuild",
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
            apt_cache: Some(300 * 1024 * 1024),
            unused_packages: vec!["(preview)".into()],
            journal: Some(500 * 1024 * 1024),
            rotated_logs: 50 * 1024 * 1024,
            ..Default::default()
        }
    };
    for fs in &state.filesystems {
        println!("{}  {} {}% used · {} free", color::bold_green("disk"), fs.mount, fs.used_pct(), sys::format_size(fs.avail));
    }

    let mut cmds: Vec<String> = Vec::new();
    let steps = plan_steps(&state);
    let journal_asked = state.journal.is_some_and(|j| j > 1024 * 1024);
    let keys: Vec<&str> = steps.iter().map(|s| s.flag).chain(journal_asked.then_some("--journal")).collect();
    sys::begin_questions(&opts, &keys);
    for step in steps {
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
        && j > 1024 * 1024
    {
        let about = format!("shrink archived journals to at most this size (now {})", sys::format_size(j));
        let default = if j > 100 * 1024 * 1024 { "100M" } else { "-" };
        let Some(size) = sys::resolve_value(
            &opts,
            &PromptSpec {
                flag: "--journal",
                label: "journal",
                about: &about,
                hint: "100M, 200M, 1G   ('-' = leave it)",
                default: default.into(),
                kind: ValueKind::Size,
                optional: true,
                why: "old journal entries are rarely read; the oldest go first",
                breaks: "entries beyond that size are deleted (set a lasting limit with sq linux journal update)",
                advice: "100M on a small disk; '-' to keep everything",
                ask: "shrink the journal to?",
                ..Default::default()
            },
        ) else {
            return sys::cancelled();
        };
        // Vacuum can't free anything below the target, and `--rotate` starts new journal files that take space.
        if size != "-" && sys::parse_size(&size).is_some_and(|target| target >= j) {
            println!("{}", color::gray(&format!("journal: {} is already within {}, skipped", sys::format_size(j), size)));
        } else if size != "-" {
            cmds.extend(journal::clean_commands(&size, "-"));
        }
    }

    sys::print_answers();
    // a step asked for by flag that has (next to) nothing to free is not planned: say so, a flag is not ignored in silence
    for flag in ["--apt-cache", "--autoremove", "--rotated-logs", "--coredumps", "--docker"] {
        if opts.value(flag).is_some_and(|v| v == "yes") && !keys.contains(&flag) {
            let why = if flag == "--autoremove" { "no unused packages" } else { "less than 1M to free there" };
            println!("{} {}: {}, skipped", color::gray("·"), flag, why);
        }
    }
    if cmds.is_empty() {
        println!();
        println!("{} nothing to clean", color::green("✓"));
        return;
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
    let before = root_avail(&state.filesystems);
    for c in &cmds {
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
}

pub fn print_help() {
    let actions = color::bold_green("actions:");
    let clean_opts = color::bold_green("clean options:");
    let common = color::bold_green("common options:");
    let examples = color::bold_green("examples:");
    util::print(format!(
        r#"
info : filesystem & inode usage, the usual space users, and a guided cleanup
usage: sq linux disk [show|review|clean] [options]

{actions}
  show      (default) every local filesystem (size, used, free, inodes) and the space users: journal,
            apt cache, unused packages, /var/log, rotated logs, core dumps, docker
  review    warn at 80% / fail at 90% per filesystem and inodes (with the command that shows what fills
            it), flag big caches, dumps and Docker waste
  clean     asks about each step that has something to free, then shows the space freed

{clean_opts}
  --apt-cache <yes|no>      apt-get clean                                   (default: yes)
  --autoremove <yes|no>     apt-get autoremove --purge, old kernels too     (default: yes)
  --journal <size|->        journalctl --rotate + --vacuum-size=<size>      (default: 100M, '-' = skip)
  --rotated-logs <yes|no>   delete rotated logs in /var/log: *.gz *.xz *.zst *.bz2, *.1 … *.99,
                            *-YYYYMMDD, *.old (not /var/log/audit, not other disks)   (default: no)
  --coredumps <yes|no>      delete /var/lib/systemd/coredump files          (default: yes)
  --docker <yes|no>         docker system prune -a -f: also every image no container uses (keeps volumes) (default: no)

{common}
  -y, --yes          no prompts: use flag values or defaults and run without confirmation
  --dry-run          preview and stop (also runs on macOS)
  --no-sudo          show/review: never ask for the sudo password (sizes may be incomplete)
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
        let f = review(&DiskState { filesystems: fs, ..Default::default() });
        let data = f.iter().find(|x| x.message.starts_with("/srv/data 92% used")).unwrap();
        assert_eq!((data.level, data.fix.as_deref()), (sys::Level::Fail, None));
        assert!(data.details[0].contains("sudo du -xh --max-depth=2 '/srv/data' | sort -h | tail -n 15"), "{:?}", data.details);
        let vols = f.iter().find(|x| x.message.starts_with("/var/lib/docker/volumes 94% used")).unwrap();
        assert_eq!(vols.fix.as_deref(), Some(FIX));
        assert!(cleanable("/") && cleanable("/var/log") && cleanable("/boot/efi") && !cleanable("/home") && !cleanable("/variety"));

        // a mount that hangs: said, not shown as "no filesystems"
        let f = review(&DiskState { df_timed_out: true, ..Default::default() });
        assert!(f.iter().any(|x| x.level == sys::Level::Warn && x.message.starts_with("df gave no answer within 15s")));
        assert!(dir_mount("/") && !dir_mount("/this/does/not/exist"));
    }

    #[test]
    fn test_review_thresholds_and_space_users() {
        let mut s = DiskState { filesystems: parse_df(DF_TK, DF_I), ..Default::default() };
        s.apt_cache = Some(800 * 1024 * 1024);
        s.coredumps = Some(200 * 1024 * 1024);
        s.docker =
            Some(docker::DockerUsage { total: 9 << 30, images: 2 << 30, build_cache: 1 << 30, volumes: 5 << 30, ..Default::default() });
        let f = review(&s);
        assert!(f.iter().any(|x| x.level == sys::Level::Fail && x.message.starts_with("/ 96% used")));
        assert!(f.iter().any(|x| x.level == sys::Level::Fail && x.message.starts_with("/ inodes 94%")));
        assert!(f.iter().any(|x| x.level == sys::Level::Ok && x.message.starts_with("/boot/efi 9% used")));
        assert!(f.iter().any(|x| x.message.starts_with("apt cache uses 800.0M")));
        assert!(f.iter().any(|x| x.message.starts_with("core dumps use 200.0M")));
        assert!(
            f.iter().any(|x| x.level == sys::Level::Warn && x.message == "Docker: 3.0G reclaimable (unused images 2.0G, build cache 1.0G)")
        );
        assert!(f.iter().any(|x| x.level == sys::Level::Info && x.message.starts_with("Docker: 5.0G in volumes no container uses")));
        let fixes = sys::render_findings(&f).join("\n");
        assert!(fixes.contains("sq linux disk clean && sq linux disk clean --docker yes"), "{}", fixes);
    }

    #[test]
    fn test_plan_steps_only_when_something_to_free() {
        let s = DiskState { apt_cache: Some(0), coredumps: Some(5 * 1024 * 1024), rotated_logs: 10, ..Default::default() };
        let steps = plan_steps(&s);
        assert_eq!(steps.iter().map(|s| s.flag).collect::<Vec<_>>(), vec!["--coredumps"]);
        assert!(steps[0].cmds[0].ends_with("find /var/lib/systemd/coredump -type f -delete"));

        let s = DiskState { rotated_logs: 50 * 1024 * 1024, ..Default::default() };
        let steps = plan_steps(&s);
        assert_eq!(steps[0].default, "no");
        let find = &steps[0].cmds[0];
        assert!(
            find.contains("find /var/log -xdev -type f ! -path '/var/log/audit/*' ! -path '/var/log/journal/*' \\( -name '*.gz'"),
            "{}",
            find
        );
        assert!(find.contains("-name '*.zst'") && find.contains("-name '*.[0-9][0-9]'") && find.ends_with("-name '*.old' \\) -delete"));

        // unused volumes alone never produce a docker step: sq doesn't delete volumes
        let s = DiskState { docker: Some(docker::DockerUsage { volumes: 5 << 30, ..Default::default() }), ..Default::default() };
        assert!(plan_steps(&s).is_empty());
        // unused tagged images need `prune -a`: a plain `docker system prune -f` leaves them (freed 0B)
        let s = DiskState { docker: Some(docker::DockerUsage { images: 3 << 30, ..Default::default() }), ..Default::default() };
        let steps = plan_steps(&s);
        assert_eq!(steps[0].flag, "--docker");
        assert_eq!(steps[0].default, "no");
        assert!(steps[0].cmds[0].ends_with("docker system prune -a -f"), "{}", steps[0].cmds[0]);
        assert!(steps[0].about.contains("unused images 3.0G") && steps[0].about.contains("volumes are kept"));
    }
}

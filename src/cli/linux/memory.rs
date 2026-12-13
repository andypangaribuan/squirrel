/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! `sq linux memory` — RAM, swap, OOM kills and memory pressure; `update` adds a swapfile and sets vm.swappiness.
//!
//! Without swap, a server that runs out of memory has the kernel kill a process at once (often the database).
//! A small swapfile with a low `vm.swappiness` is a safety net: idle pages move out, and a spike slows things
//! down instead of killing them. OOM kills come from `/proc/vmstat` (since boot) and the kernel journal
//! (`Killed process N (name)`, including Docker containers hitting their memory limit).

use super::sys::{self, Finding, PromptSpec, ValueKind};
use crate::{color, util};
use std::path::Path;

const CMD: &str = "sq linux memory";
const FIX: &str = "sq linux memory update";
pub const SWAPFILE: &str = "/swapfile";
pub const SYSCTL_DROPIN: &str = "/etc/sysctl.d/90-sq-memory.conf";
const FSTAB: &str = "/etc/fstab";
const DEFAULT_SWAP: &str = "2G";
/// With swap as a safety net: move pages out only under real pressure (the kernel default is 60).
const DEFAULT_SWAPPINESS: u32 = 10;
const GIB: u64 = 1024 * 1024 * 1024;
/// Up to this much RAM, missing swap is a warning (above it, info).
const SMALL_RAM: u64 = 8 * GIB;
const OOM_DAYS: u32 = 7;
/// Free space left on / after creating the swapfile.
const KEEP_FREE: u64 = GIB;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Swap {
    pub path: String,
    pub kind: String,
    pub size: u64,
    pub used: u64,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct MemState {
    pub total: u64,
    pub available: u64,
    pub swaps: Vec<Swap>,
    pub swappiness: Option<u32>,
    /// `vm.swappiness` in sq's drop-in.
    pub swappiness_dropin: Option<u32>,
    /// `/proc/vmstat` oom_kill: kills since boot.
    pub oom_since_boot: Option<u64>,
    /// (time, process) of OOM kills in the last `OOM_DAYS` days; `None` when the journal can't be read.
    pub oom_recent: Option<Vec<(String, String)>>,
    /// `/proc/pressure/memory` some avg300: % of the last 5 minutes some task waited for memory.
    pub pressure: Option<f64>,
    /// Largest processes by resident memory (summed per name).
    pub top: Vec<(String, u64)>,
    /// (free bytes, filesystem type) of `/`.
    pub root_fs: Option<(u64, String)>,
    pub swapfile_exists: bool,
    pub fstab: String,
}

impl MemState {
    pub fn swap_total(&self) -> u64 {
        self.swaps.iter().map(|s| s.size).sum()
    }

    pub fn swap_used(&self) -> u64 {
        self.swaps.iter().map(|s| s.used).sum()
    }
}

/// `/proc/meminfo` → (MemTotal, MemAvailable) in bytes.
pub fn parse_meminfo(text: &str) -> (u64, u64) {
    let kib = |key: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(key).and_then(|r| r.strip_prefix(':')))
            .and_then(|v| v.split_whitespace().next()?.parse::<u64>().ok())
            .unwrap_or(0)
            * 1024
    };
    (kib("MemTotal"), kib("MemAvailable"))
}

/// `/proc/swaps` (sizes in KiB).
pub fn parse_swaps(text: &str) -> Vec<Swap> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let c: Vec<&str> = l.split_whitespace().collect();
            (c.len() >= 4).then(|| Swap {
                path: c[0].replace("\\040", " "),
                kind: c[1].to_string(),
                size: c[2].parse::<u64>().unwrap_or(0) * 1024,
                used: c[3].parse::<u64>().unwrap_or(0) * 1024,
            })
        })
        .collect()
}

pub fn parse_vmstat_oom(text: &str) -> Option<u64> {
    text.lines().find_map(|l| l.strip_prefix("oom_kill ")).and_then(|v| v.trim().parse().ok())
}

/// `some avg10=0.00 avg60=0.00 avg300=1.25 total=…` → 1.25.
pub fn parse_psi(text: &str) -> Option<f64> {
    text.lines().find(|l| l.starts_with("some "))?.split_whitespace().find_map(|kv| kv.strip_prefix("avg300=")).and_then(|v| v.parse().ok())
}

/// Kernel journal lines → (time, process) of `Killed process 1234 (postgres)`.
pub fn parse_oom_kills(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|l| {
            let (ts, _, msg) = sys::parse_journal_line(l)?;
            let rest = &msg[msg.find("Killed process ")? + "Killed process ".len()..];
            let name = rest.split_once('(')?.1.split_once(')')?.0;
            Some((ts.to_string(), name.to_string()))
        })
        .collect()
}

/// `ps -eo rss=,comm=` → top `n` names by summed resident memory.
pub fn parse_ps(text: &str, n: usize) -> Vec<(String, u64)> {
    let mut sums: Vec<(String, u64)> = Vec::new();
    for l in text.lines() {
        let Some((rss, comm)) = l.trim().split_once(char::is_whitespace) else {
            continue;
        };
        let Ok(kib) = rss.parse::<u64>() else {
            continue;
        };
        let comm = comm.trim().to_string();
        match sums.iter_mut().find(|(c, _)| *c == comm) {
            Some((_, v)) => *v += kib * 1024,
            None => sums.push((comm, kib * 1024)),
        }
    }
    sums.sort_by_key(|a| std::cmp::Reverse(a.1));
    sums.truncate(n);
    sums
}

/// `df -B1 --output=avail,fstype /` → (free bytes, filesystem type).
pub fn parse_df_root(text: &str) -> Option<(u64, String)> {
    let line = text.lines().nth(1)?;
    let mut c = line.split_whitespace();
    Some((c.next()?.parse().ok()?, c.next()?.to_string()))
}

/// `vm.swappiness = 10` from a sysctl file.
pub fn parse_swappiness_conf(text: &str) -> Option<u32> {
    text.lines().filter(|l| !l.trim_start().starts_with(['#', ';'])).find_map(|l| {
        let (k, v) = l.split_once('=')?;
        (k.trim() == "vm.swappiness").then(|| v.trim().parse().ok()).flatten()
    })
}

fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

/// OOM kills in the kernel journal. `--grep` exits 1 when nothing matches: `test $? -le 1` keeps that a success.
fn read_oom_journal() -> Option<Vec<(String, String)>> {
    let script =
        format!("journalctl -q --no-pager _TRANSPORT=kernel --since=-{}d -o short-iso --grep='Killed process'; test $? -le 1", OOM_DAYS);
    let cmd = format!("sh -c {}", util::shell_single_quote(&script));
    if let Some(out) = sys::exec_root_noninteractive(&cmd) {
        return Some(parse_oom_kills(&out));
    }
    let groups = util::exec("id -Gn 2>/dev/null", false, false).1;
    if !groups.split_whitespace().any(|g| g == "adm" || g == "systemd-journal") {
        return None;
    }
    let (is_err, out) = util::exec(&format!("{} 2>/dev/null", cmd), false, false);
    (!is_err).then(|| parse_oom_kills(&out))
}

pub fn load_state() -> MemState {
    let (total, available) = parse_meminfo(&read("/proc/meminfo"));
    MemState {
        total,
        available,
        swaps: parse_swaps(&read("/proc/swaps")),
        swappiness: read("/proc/sys/vm/swappiness").trim().parse().ok(),
        swappiness_dropin: parse_swappiness_conf(&read(SYSCTL_DROPIN)),
        oom_since_boot: parse_vmstat_oom(&read("/proc/vmstat")),
        oom_recent: if sys::command_exists("journalctl") { read_oom_journal() } else { None },
        pressure: parse_psi(&read("/proc/pressure/memory")),
        top: parse_ps(&util::exec("ps -eo rss=,comm= 2>/dev/null", false, false).1, 5),
        root_fs: parse_df_root(&util::exec("df -B1 --output=avail,fstype / 2>/dev/null", false, false).1),
        swapfile_exists: Path::new(SWAPFILE).exists(),
        fstab: read(FSTAB),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Rendering & review (pure)
// ---------------------------------------------------------------------------------------------------------------------

fn pct(part: u64, whole: u64) -> u64 {
    (part * 100).checked_div(whole).unwrap_or(0)
}

/// `postgres ×2, java` from (time, process) kills.
fn oom_summary(kills: &[(String, String)]) -> String {
    let mut counts: Vec<(&str, usize)> = Vec::new();
    for (_, p) in kills {
        match counts.iter_mut().find(|(n, _)| n == p) {
            Some((_, c)) => *c += 1,
            None => counts.push((p, 1)),
        }
    }
    counts.sort_by_key(|a| std::cmp::Reverse(a.1));
    counts.iter().map(|(n, c)| if *c > 1 { format!("{} ×{}", n, c) } else { n.to_string() }).collect::<Vec<_>>().join(", ")
}

pub fn review(s: &MemState) -> Vec<Finding> {
    let mut f = Vec::new();
    if s.total == 0 {
        f.push(sys::info("/proc/meminfo unreadable: memory checks skipped"));
        return f;
    }
    let avail = format!("{} of {} available ({}%)", sys::format_size(s.available), sys::format_size(s.total), pct(s.available, s.total));
    if pct(s.available, s.total) < 10 {
        f.push(sys::warn(format!("memory nearly full: {}", avail)));
    } else {
        f.push(sys::ok(format!("memory: {}", avail)));
    }

    let swap = s.swap_total();
    if swap == 0 {
        let msg = "no swap: when memory runs out, the kernel kills a process at once (often the database); a small swapfile gives slack";
        if s.total <= SMALL_RAM { f.push(sys::warn(msg).with_fix(FIX)) } else { f.push(sys::info(msg)) }
    } else if pct(s.swap_used(), swap) > 50 {
        f.push(sys::warn(format!(
            "swap {}% used ({} of {}): the server is short of memory",
            pct(s.swap_used(), swap),
            sys::format_size(s.swap_used()),
            sys::format_size(swap)
        )));
    } else {
        let names = s.swaps.iter().map(|x| x.path.as_str()).collect::<Vec<_>>().join(", ");
        f.push(sys::ok(format!("swap: {} {} ({}% used)", names, sys::format_size(swap), pct(s.swap_used(), swap))));
    }
    if swap > 0
        && let Some(v) = s.swappiness
    {
        let note =
            if v > 30 { format!(": {} keeps swap for emergencies (sq linux memory update)", DEFAULT_SWAPPINESS) } else { String::new() };
        f.push(sys::info(format!("vm.swappiness = {}{}", v, note)));
    }

    match (&s.oom_recent, s.oom_since_boot) {
        (Some(kills), _) if !kills.is_empty() => {
            let last = kills.iter().map(|(t, _)| t.as_str()).max().unwrap_or("");
            f.push(sys::warn(format!(
                "{} process(es) killed for lack of memory ({}d): {} (last {}): add swap or memory, or limit the container",
                kills.len(),
                OOM_DAYS,
                oom_summary(kills),
                sys::short_time(last)
            )));
        }
        (_, Some(n)) if n > 0 => {
            f.push(sys::warn(format!("{} process(es) killed for lack of memory since boot (OOM)", n)));
        }
        (Some(_), _) => f.push(sys::ok(format!("no OOM kills ({}d)", OOM_DAYS))),
        (None, Some(_)) => f.push(sys::ok("no OOM kills since boot")),
        (None, None) => {}
    }

    if let Some(p) = s.pressure {
        if p >= 10.0 {
            f.push(sys::warn(format!("memory pressure: tasks waited for memory {:.1}% of the last 5 minutes", p)));
        } else if p >= 1.0 {
            f.push(sys::info(format!("some memory pressure: {:.1}% of the last 5 minutes", p)));
        }
    }
    f
}

pub fn render_show(s: &MemState) -> String {
    let mut lines = vec![format!("{} {}", color::bold_green("memory"), color::gray("RAM, swap & OOM kills"))];
    lines.push(sys::row(
        "ram",
        format!(
            "{} total · {} available {}",
            sys::format_size(s.total),
            sys::format_size(s.available),
            color::gray(&format!("({}%)", pct(s.available, s.total)))
        ),
    ));
    if s.swaps.is_empty() {
        lines.push(sys::row("swap", color::yellow("none")));
    }
    for (i, x) in s.swaps.iter().enumerate() {
        lines.push(sys::row(
            if i == 0 { "swap" } else { "" },
            format!(
                "{} {} {} · {} used",
                x.path,
                sys::format_size(x.size),
                color::gray(&format!("({})", x.kind)),
                sys::format_size(x.used)
            ),
        ));
    }
    if let Some(v) = s.swappiness {
        let src = if s.swappiness_dropin.is_some() { color::gray(&format!(" ({})", SYSCTL_DROPIN)) } else { String::new() };
        lines.push(sys::row("vm.swappiness", format!("{}{}", v, src)));
    }
    let boot = s.oom_since_boot.map(|n| format!("{} since boot", n)).unwrap_or_else(|| "?".into());
    let recent = match &s.oom_recent {
        Some(k) if k.is_empty() => format!("none in {}d", OOM_DAYS),
        Some(k) => format!("{}d: {}", OOM_DAYS, oom_summary(k)),
        None => color::gray("journal needs root"),
    };
    lines.push(sys::row("oom kills", format!("{} · {}", boot, recent)));
    if let Some(p) = s.pressure {
        lines.push(sys::row("pressure", format!("{:.2}% {}", p, color::gray("(5 min avg of time tasks waited for memory)"))));
    }
    if !s.top.is_empty() {
        lines.push(String::new());
        let rows: Vec<Vec<String>> = s.top.iter().map(|(n, b)| vec![n.clone(), sys::format_size(*b)]).collect();
        lines.extend(sys::table(&["process", "memory (rss)"], &rows));
    }
    lines.join("\n")
}

/// Review entry used by `sq linux review` (all topics).
pub fn collect_review() -> Vec<Finding> {
    review(&load_state())
}

// ---------------------------------------------------------------------------------------------------------------------
// Swapfile plan (pure)
// ---------------------------------------------------------------------------------------------------------------------

/// Commands that create and enable `/swapfile`. ext4 takes `fallocate`; other filesystems get `dd` (XFS and older
/// kernels reject fallocated swapfiles). btrfs / zfs need special handling: refused.
pub fn swapfile_plan(bytes: u64, fstype: &str, exists: bool) -> Result<Vec<String>, String> {
    if matches!(fstype, "btrfs" | "zfs") {
        return Err(format!("/ is {}: a swapfile there needs special setup, sq does not do it", fstype));
    }
    let mut cmds = Vec::new();
    if !exists {
        if fstype == "ext4" {
            cmds.push(sys::sudo(&format!("fallocate -l {} {}", bytes, SWAPFILE)));
        } else {
            cmds.push(sys::sudo(&format!("dd if=/dev/zero of={} bs=1M count={} status=none", SWAPFILE, bytes / (1024 * 1024))));
        }
        cmds.push(sys::sudo(&format!("chmod 600 {}", SWAPFILE)));
        cmds.push(sys::sudo(&format!("mkswap {}", SWAPFILE)));
    }
    cmds.push(sys::sudo(&format!("swapon {}", SWAPFILE)));
    Ok(cmds)
}

/// fstab with a `/swapfile none swap sw 0 0` line, or `None` when one is there already.
pub fn fstab_with_swapfile(fstab: &str) -> Option<String> {
    let present = fstab.lines().any(|l| {
        let c: Vec<&str> = l.split_whitespace().collect();
        !l.trim_start().starts_with('#') && c.len() >= 3 && c[0] == SWAPFILE && c[2] == "swap"
    });
    if present {
        return None;
    }
    let mut out = fstab.to_string();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&format!("{} none swap sw 0 0\n", SWAPFILE));
    Some(out)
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
        Some("update") => run_update(&args[1..]),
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
    sys::print_review("memory", &collect_review());
}

fn run_update(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &["--swap", "--swappiness"], &[]);
    if opts.help {
        return print_help();
    }
    let real = sys::require_linux(opts.dry_run);
    let state = if real {
        sys::prepare_root_reads(false);
        load_state()
    } else {
        MemState { total: 2 * GIB, available: GIB, swappiness: Some(60), root_fs: Some((20 * GIB, "ext4".into())), ..Default::default() }
    };
    println!(
        "{}  ram {} · swap {} · vm.swappiness {}",
        color::bold_green("memory"),
        sys::format_size(state.total),
        if state.swap_total() == 0 { "none".to_string() } else { sys::format_size(state.swap_total()) },
        state.swappiness.map(|v| v.to_string()).unwrap_or_else(|| "?".into())
    );

    // swapfile: only when no swap is on
    let mut swap_cmds: Vec<String> = Vec::new();
    let mut new_fstab: Option<String> = None;
    let mut swap_size = String::new();
    if state.swap_total() > 0 {
        if opts.value("--swap").is_some() {
            println!("{} swap is already on: --swap ignored", color::gray("·"));
        }
    } else {
        let about = if state.swapfile_exists {
            format!("{} exists but is not in use: enable it ('-' = leave swap off)", SWAPFILE)
        } else {
            format!("create {} of this size, enable it now and at boot (/etc/fstab)", SWAPFILE)
        };
        let Some(size) = sys::resolve_value(
            &opts,
            &PromptSpec {
                flag: "--swap",
                label: "swapfile",
                about: &about,
                hint: "1G, 2G, 4G (about RAM size, at most 4G, is plenty as a safety net)",
                default: DEFAULT_SWAP.into(),
                kind: ValueKind::Size,
                optional: true,
            },
        ) else {
            return sys::cancelled();
        };
        if size != "-" {
            let bytes = sys::parse_size(&size).unwrap_or(0);
            let (free, fstype) = state.root_fs.clone().unwrap_or((0, String::new()));
            if !state.swapfile_exists && bytes + KEEP_FREE > free {
                eprintln!(
                    "{} / has {} free: a {} swapfile would leave less than {}",
                    color::bold_red("error:"),
                    sys::format_size(free),
                    size,
                    sys::format_size(KEEP_FREE)
                );
                std::process::exit(1);
            }
            match swapfile_plan(bytes, &fstype, state.swapfile_exists) {
                Ok(c) => swap_cmds = c,
                Err(e) => {
                    eprintln!("{} {}", color::bold_red("error:"), e);
                    std::process::exit(1);
                }
            }
            new_fstab = fstab_with_swapfile(&state.fstab);
            swap_size = size;
        }
    }

    // swappiness: only matters with swap
    let mut swappiness: Option<u32> = None;
    if state.swap_total() > 0 || !swap_cmds.is_empty() {
        let Some(v) = sys::resolve_value(
            &opts,
            &PromptSpec {
                flag: "--swappiness",
                label: "vm.swappiness",
                about: "how eagerly the kernel swaps: low = only under real memory pressure (kernel default 60)",
                hint: "10 (safety net), 60 (kernel default)",
                default: state.swappiness_dropin.unwrap_or(DEFAULT_SWAPPINESS).to_string(),
                kind: ValueKind::Int(0, 100),
                optional: false,
            },
        ) else {
            return sys::cancelled();
        };
        let v: u32 = v.parse().unwrap_or(DEFAULT_SWAPPINESS);
        if state.swappiness_dropin != Some(v) || state.swappiness != Some(v) {
            swappiness = Some(v);
        }
    } else if opts.value("--swappiness").is_some() {
        println!("{} no swap: --swappiness ignored", color::gray("·"));
    }

    println!();
    if swap_cmds.is_empty() && swappiness.is_none() {
        println!("{} already up to date", color::green("✓"));
        return;
    }
    println!("will run:");
    for c in &swap_cmds {
        println!("  {}", color::yellow(c));
    }
    if new_fstab.is_some() {
        println!(
            "  {} {}",
            color::yellow(&format!("append to {}: {} none swap sw 0 0", FSTAB, SWAPFILE)),
            color::gray("(copy: fstab.sq-bak)")
        );
    }
    if let Some(v) = swappiness {
        println!("  {}", color::yellow(&format!("write {}: vm.swappiness = {}", SYSCTL_DROPIN, v)));
        println!("  {}", color::yellow(&sys::sudo(&format!("sysctl -w vm.swappiness={}", v))));
    }
    if !sys::confirm_apply(&opts, "run?") {
        return;
    }
    if !sys::sudo_validate() {
        std::process::exit(1);
    }
    for c in &swap_cmds {
        if !sys::run_shown(c) {
            eprintln!("{} failed: {}", color::bold_red("error:"), c);
            std::process::exit(1);
        }
    }
    if let Some(content) = &new_fstab {
        if !sys::run_shown(&sys::sudo(&format!("cp -a {} {}.sq-bak", FSTAB, FSTAB))) {
            std::process::exit(1);
        }
        if let Err(e) = sys::write_root_file(FSTAB, content) {
            eprintln!("{} {}", color::bold_red("error:"), e);
            std::process::exit(1);
        }
        println!("{} {} enabled at boot ({})", color::green("✓"), SWAPFILE, FSTAB);
    }
    if !swap_cmds.is_empty() {
        println!("{} swap on: {} {}", color::green("✓"), SWAPFILE, swap_size);
    }
    if let Some(v) = swappiness {
        let content = format!("# written by sq linux memory update\nvm.swappiness = {}\n", v);
        if let Err(e) = sys::write_root_file(SYSCTL_DROPIN, &content) {
            eprintln!("{} {}", color::bold_red("error:"), e);
            std::process::exit(1);
        }
        if !sys::run_shown(&sys::sudo(&format!("sysctl -w vm.swappiness={}", v))) {
            std::process::exit(1);
        }
        println!("{} vm.swappiness = {} ({})", color::green("✓"), v, SYSCTL_DROPIN);
    }
}

pub fn print_help() {
    let actions = color::bold_green("actions:");
    let update_opts = color::bold_green("update options:");
    let common = color::bold_green("common options:");
    let examples = color::bold_green("examples:");
    util::print(format!(
        r#"
info : RAM, swap, OOM kills and memory pressure; add a swapfile and set vm.swappiness
usage: sq linux memory [show|review|update] [options]

{actions}
  show      (default) RAM total / available, swap devices, vm.swappiness, OOM kills (since boot and the
            last {OOM_DAYS} days), memory pressure, largest processes
  review    memory nearly full, no swap (warn up to 8G RAM), swap over half used, OOM kills, pressure
  update    when no swap is on: create {SWAPFILE} (fallocate on ext4, dd elsewhere), mkswap, swapon, and
            add it to /etc/fstab (copy: fstab.sq-bak); set vm.swappiness in {SYSCTL_DROPIN}

{update_opts}
  --swap <size|->         swapfile size, '-' = no swapfile           (default: {DEFAULT_SWAP})
  --swappiness <0-100>    how eagerly the kernel swaps                (default: {DEFAULT_SWAPPINESS})

{common}
  -y, --yes          no prompts: use flag values or defaults and apply without confirmation
  --dry-run          preview and stop (also runs on macOS)
  --no-sudo          show/review: never ask for the sudo password (the OOM journal check is skipped)
  -h, --help         show this help message

note: btrfs / zfs root filesystems are refused (a swapfile there needs special setup). OOM kills include
      containers that hit their Docker memory limit.

{examples}
  sq linux memory
  sq linux memory review
  sq linux memory update --swap 2G --swappiness 10"#
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parsers() {
        let (total, avail) = parse_meminfo("MemTotal:        4014048 kB\nMemFree:  100 kB\nMemAvailable:    1003512 kB\n");
        assert_eq!((total, avail), (4014048 * 1024, 1003512 * 1024));
        let swaps = parse_swaps(
            "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n/swapfile                               file\t\t2097148\t\t1024\t\t-2\n",
        );
        assert_eq!(swaps, vec![Swap { path: "/swapfile".into(), kind: "file".into(), size: 2097148 * 1024, used: 1024 * 1024 }]);
        assert!(parse_swaps("Filename Type Size Used Priority\n").is_empty());
        assert_eq!(parse_vmstat_oom("pgfault 1\noom_kill 3\n"), Some(3));
        assert_eq!(
            parse_psi("some avg10=0.00 avg60=0.10 avg300=1.25 total=3161669\nfull avg10=0.00 avg60=0.00 avg300=0.50 total=1\n"),
            Some(1.25)
        );
        let kills = parse_oom_kills(
            "2026-12-12T03:00:00+0000 vps kernel: Out of memory: Killed process 1234 (postgres) total-vm:812345kB, anon-rss:500000kB\n\
             2026-12-12T04:00:00+0000 vps kernel: Memory cgroup out of memory: Killed process 99 (java) total-vm:1kB\n\
             2026-12-12T04:00:01+0000 vps kernel: oom_reaper: reaped process 99 (java), now anon-rss:0kB\n",
        );
        assert_eq!(kills, vec![("2026-12-12T03:00:00+0000".into(), "postgres".into()), ("2026-12-12T04:00:00+0000".into(), "java".into())]);
        assert_eq!(
            parse_ps("  2048 postgres\n  1024 postgres\n   512 sshd\n  4096 java\n", 2),
            vec![("java".to_string(), 4096 * 1024), ("postgres".to_string(), 3072 * 1024)]
        );
        assert_eq!(parse_df_root("    Avail Type\n41875931136 ext4\n"), Some((41875931136, "ext4".into())));
        assert_eq!(parse_swappiness_conf("# x\nvm.swappiness = 10\n"), Some(10));
        assert_eq!(parse_swappiness_conf("#vm.swappiness = 10\n"), None);
    }

    fn state(total_gib: u64, swaps: Vec<Swap>) -> MemState {
        MemState { total: total_gib * GIB, available: total_gib * GIB / 2, swaps, swappiness: Some(60), ..Default::default() }
    }

    #[test]
    fn test_review_memory() {
        let f = review(&state(4, vec![]));
        assert!(f.iter().any(|x| x.level == sys::Level::Ok && x.message.starts_with("memory: 2.0G of 4.0G available (50%)")));
        let no_swap = f.iter().find(|x| x.message.starts_with("no swap")).unwrap();
        assert_eq!((no_swap.level, no_swap.fix.as_deref()), (sys::Level::Warn, Some(FIX)));
        assert_eq!(review(&state(32, vec![])).iter().find(|x| x.message.starts_with("no swap")).unwrap().level, sys::Level::Info);

        let swap = Swap { path: "/swapfile".into(), kind: "file".into(), size: 2 * GIB, used: GIB / 4 };
        let mut s = state(4, vec![swap.clone()]);
        s.oom_recent =
            Some(vec![("2026-12-12T03:00:00+0000".into(), "postgres".into()), ("2026-12-12T05:00:00+0000".into(), "postgres".into())]);
        s.pressure = Some(12.5);
        let f = review(&s);
        assert!(f.iter().any(|x| x.level == sys::Level::Ok && x.message == "swap: /swapfile 2.0G (12% used)"));
        assert!(f.iter().any(|x| x.level == sys::Level::Info && x.message.starts_with("vm.swappiness = 60: 10 keeps swap")));
        let oom = f.iter().find(|x| x.message.contains("killed for lack of memory")).unwrap();
        assert!(oom.level == sys::Level::Warn && oom.message.contains("postgres ×2 (last 2026-12-12 05:00)"), "{}", oom.message);
        assert!(f.iter().any(|x| x.level == sys::Level::Warn && x.message.starts_with("memory pressure: tasks waited for memory 12.5%")));

        let mut full = state(4, vec![Swap { used: 2 * GIB - 1, ..swap }]);
        full.available = GIB / 20;
        full.oom_since_boot = Some(0);
        let f = review(&full);
        assert!(f.iter().any(|x| x.level == sys::Level::Warn && x.message.starts_with("memory nearly full")));
        assert!(f.iter().any(|x| x.level == sys::Level::Warn && x.message.starts_with("swap 99% used")));
        assert!(f.iter().any(|x| x.level == sys::Level::Ok && x.message == "no OOM kills since boot"));
        assert_eq!(review(&MemState::default())[0].level, sys::Level::Info);
    }

    #[test]
    fn test_swapfile_plan_and_fstab() {
        let plan = swapfile_plan(2 * GIB, "ext4", false).unwrap();
        assert!(plan[0].ends_with("fallocate -l 2147483648 /swapfile"));
        assert!(plan[1].ends_with("chmod 600 /swapfile") && plan[2].ends_with("mkswap /swapfile") && plan[3].ends_with("swapon /swapfile"));
        assert!(swapfile_plan(GIB, "xfs", false).unwrap()[0].ends_with("dd if=/dev/zero of=/swapfile bs=1M count=1024 status=none"));
        assert_eq!(swapfile_plan(GIB, "ext4", true).unwrap().len(), 1, "an existing swapfile is only enabled");
        assert!(swapfile_plan(GIB, "btrfs", false).is_err());

        assert_eq!(fstab_with_swapfile("UUID=x / ext4 defaults 0 1").unwrap(), "UUID=x / ext4 defaults 0 1\n/swapfile none swap sw 0 0\n");
        assert_eq!(fstab_with_swapfile("").unwrap(), "/swapfile none swap sw 0 0\n");
        assert_eq!(fstab_with_swapfile("UUID=x / ext4 defaults 0 1\n/swapfile none swap sw 0 0\n"), None);
        assert!(fstab_with_swapfile("#/swapfile none swap sw 0 0\n").is_some(), "a commented line doesn't count");
    }
}

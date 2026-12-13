/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! `sq linux sysctl` — show, review & update kernel / network hardening settings.
//!
//! The recommended set is safe for servers that run Docker or a VPN: it never touches `ip_forward` or
//! `rp_filter`. `update` writes `/etc/sysctl.d/90-sq-hardening.conf` and applies it with `sysctl -p`.

use super::sys::{self, Finding, PromptSpec, ValueKind, wildcard_match};
use crate::{color, util};
use std::collections::BTreeMap;

pub const DROPIN_PATH: &str = "/etc/sysctl.d/90-sq-hardening.conf";
const CMD: &str = "sq linux sysctl";
const FIX: &str = "sq linux sysctl update";

/// Keys of the recommended set (same order as `RECOMMENDED`; also the allowed values for `--exclude`).
const KEYS: &[&str] = &[
    "net.ipv4.tcp_syncookies",
    "net.ipv4.conf.all.accept_redirects",
    "net.ipv4.conf.default.accept_redirects",
    "net.ipv6.conf.all.accept_redirects",
    "net.ipv6.conf.default.accept_redirects",
    "net.ipv4.conf.all.send_redirects",
    "net.ipv4.conf.default.send_redirects",
    "net.ipv4.conf.all.accept_source_route",
    "net.ipv4.conf.default.accept_source_route",
    "net.ipv6.conf.all.accept_source_route",
    "net.ipv6.conf.default.accept_source_route",
    "net.ipv4.icmp_echo_ignore_broadcasts",
    "net.ipv4.icmp_ignore_bogus_error_responses",
    "kernel.kptr_restrict",
    "kernel.dmesg_restrict",
    "kernel.yama.ptrace_scope",
    "fs.protected_hardlinks",
    "fs.protected_symlinks",
    "fs.suid_dumpable",
];

/// (key, recommended value, why)
const RECOMMENDED: &[(&str, &str, &str)] = &[
    ("net.ipv4.tcp_syncookies", "1", "SYN flood protection"),
    ("net.ipv4.conf.all.accept_redirects", "0", "ignore ICMP redirects (route hijacking)"),
    ("net.ipv4.conf.default.accept_redirects", "0", "ignore ICMP redirects (route hijacking)"),
    ("net.ipv6.conf.all.accept_redirects", "0", "ignore ICMP redirects (route hijacking)"),
    ("net.ipv6.conf.default.accept_redirects", "0", "ignore ICMP redirects (route hijacking)"),
    ("net.ipv4.conf.all.send_redirects", "0", "don't send ICMP redirects"),
    ("net.ipv4.conf.default.send_redirects", "0", "don't send ICMP redirects"),
    ("net.ipv4.conf.all.accept_source_route", "0", "drop source-routed packets"),
    ("net.ipv4.conf.default.accept_source_route", "0", "drop source-routed packets"),
    ("net.ipv6.conf.all.accept_source_route", "0", "drop source-routed packets"),
    ("net.ipv6.conf.default.accept_source_route", "0", "drop source-routed packets"),
    ("net.ipv4.icmp_echo_ignore_broadcasts", "1", "ignore broadcast pings"),
    ("net.ipv4.icmp_ignore_bogus_error_responses", "1", "ignore bogus ICMP errors"),
    ("kernel.kptr_restrict", "1", "hide kernel addresses from non-root"),
    ("kernel.dmesg_restrict", "1", "only root reads the kernel log"),
    ("kernel.yama.ptrace_scope", "1", "a process may only ptrace its children"),
    ("fs.protected_hardlinks", "1", "block hardlink tricks in shared dirs"),
    ("fs.protected_symlinks", "1", "block symlink tricks in shared dirs"),
    ("fs.suid_dumpable", "0", "no core dumps from setuid programs"),
];

/// What a recommended setting does, the risk it removes, what it can break, and when to leave it out.
#[derive(Debug, PartialEq, Eq)]
pub struct Explain {
    pub does: &'static str,
    pub why: &'static str,
    pub breaks: &'static str,
    /// When to leave the key out (`None`: safe to apply on any server).
    pub skip_if: Option<&'static str>,
}

static SYNCOOKIES: Explain = Explain {
    does: "when the queue of half-open TCP connections is full, new connections get a SYN cookie instead of being dropped",
    why: "a SYN flood (a stream of fake connection attempts) fills that queue; without cookies, real clients can't connect",
    breaks: "nothing: cookies are only used while the queue is full (already the default on most distributions)",
    skip_if: None,
};
static ACCEPT_REDIRECTS: Explain = Explain {
    does: "ignore ICMP redirects, messages that tell this server to reach an address through another router \
           (all = interfaces that exist now, default = ones created later, e.g. by Docker or a VPN)",
    why: "anyone on the same network can forge a redirect and route this server's traffic through their machine \
          (man in the middle)",
    breaks: "nothing on a server with one gateway, like a VPS: redirects only help on a LAN with several routers",
    skip_if: None,
};
static SEND_REDIRECTS: Explain = Explain {
    does: "this server stops sending ICMP redirects (telling other machines on its network to use another router)",
    why: "only a router should send them; a compromised server could use them to reroute its neighbours' traffic",
    breaks: "nothing for Docker containers or a VPN on this server",
    skip_if: Some("this machine is the router (gateway) of other machines on its LAN"),
};
static SOURCE_ROUTE: Explain = Explain {
    does: "drop packets that carry their own route (the sender picks the routers they pass through)",
    why: "source routing lets an attacker steer traffic around firewalls or pose as a trusted address",
    breaks: "nothing: normal traffic never uses source routing (most kernels drop it already)",
    skip_if: None,
};
static ECHO_BROADCASTS: Explain = Explain {
    does: "don't answer pings sent to a broadcast address (a whole subnet at once)",
    why: "otherwise the server can be used in a smurf attack: spoofed broadcast pings make every host flood the victim",
    breaks: "nothing: ordinary pings to this server still get an answer",
    skip_if: None,
};
static BOGUS_ERRORS: Explain = Explain {
    does: "don't log ICMP error messages that break the standard",
    why: "a stream of bogus errors would fill the kernel log, and the disk with it",
    breaks: "nothing",
    skip_if: None,
};
static KPTR_RESTRICT: Explain = Explain {
    does: "non-root users see kernel memory addresses in /proc (kallsyms, modules, …) as zeros; root still sees them",
    why: "those addresses are the map a kernel exploit needs: they cancel the kernel's address randomisation (KASLR). \
          Without this, any user can read them, e.g. a hacked web app",
    breaks: "nothing on a server: perf and similar tools still see the addresses when run as root",
    skip_if: None,
};
static DMESG_RESTRICT: Explain = Explain {
    does: "only root can read the kernel log (dmesg)",
    why: "the kernel log shows kernel addresses, hardware and driver details, and firewall log lines: \
          useful to an attacker with a normal user shell",
    breaks: "`dmesg` needs sudo (`journalctl -k` already needs root or the adm / systemd-journal group)",
    skip_if: None,
};
static PTRACE_SCOPE: Explain = Explain {
    does: "a process may only ptrace (attach to, read and change the memory of) its own child processes; \
           with 0, it may attach to any process of the same user",
    why: "with 0, one compromised program (a hacked web app, a malicious package) can read every other process of that \
          user: SSH agent keys, passwords, decrypted secrets, and inject code into them",
    breaks: "attaching to a process that is already running (gdb -p, strace -p, py-spy --pid) needs sudo; \
             starting a program under them (gdb ./app, strace ./app) still works",
    skip_if: Some("you attach gdb / strace to running processes as a normal user, without sudo"),
};
static PROTECTED_HARDLINKS: Explain = Explain {
    does: "a user can only hard-link files they own or can read and write",
    why: "in shared directories like /tmp, a hard link to someone else's file can trick a root program into \
          overwriting or exposing it (a classic privilege escalation)",
    breaks: "nothing (systemd sets it by default)",
    skip_if: None,
};
static PROTECTED_SYMLINKS: Explain = Explain {
    does: "in shared sticky directories like /tmp, a symlink is followed only if it belongs to the follower or the \
           directory owner",
    why: "an attacker plants a symlink at a predictable /tmp path, so a root process writing there overwrites a system \
          file instead (e.g. /etc/shadow)",
    breaks: "nothing (systemd sets it by default)",
    skip_if: None,
};
static SUID_DUMPABLE: Explain = Explain {
    does: "setuid programs (sudo, passwd, …) that crash write no core dump",
    why: "their memory holds root's data (password hashes, keys), which a core dump would write to disk",
    breaks: "a crash of a setuid program leaves no core dump to debug",
    skip_if: None,
};

/// The explanation for a recommended key (keys of one kind, e.g. all / default, share it).
pub fn explain(key: &str) -> &'static Explain {
    match key.rsplit('.').next().unwrap_or(key) {
        "tcp_syncookies" => &SYNCOOKIES,
        "accept_redirects" => &ACCEPT_REDIRECTS,
        "send_redirects" => &SEND_REDIRECTS,
        "accept_source_route" => &SOURCE_ROUTE,
        "icmp_echo_ignore_broadcasts" => &ECHO_BROADCASTS,
        "icmp_ignore_bogus_error_responses" => &BOGUS_ERRORS,
        "kptr_restrict" => &KPTR_RESTRICT,
        "dmesg_restrict" => &DMESG_RESTRICT,
        "ptrace_scope" => &PTRACE_SCOPE,
        "protected_hardlinks" => &PROTECTED_HARDLINKS,
        "protected_symlinks" => &PROTECTED_SYMLINKS,
        _ => &SUID_DUMPABLE,
    }
}

/// `safe to apply`, or `apply, unless …: then leave it out`.
fn advice(e: &Explain) -> String {
    match e.skip_if {
        None => "safe to apply".to_string(),
        Some(cond) => format!("apply, unless {}: then leave it out", cond),
    }
}

/// `label  text` lines, the text wrapped at `width` with a hanging indent.
fn labelled(label: &str, text: &str, width: usize, paint: &dyn Fn(&str) -> String) -> Vec<String> {
    let pad = 8;
    let mut out: Vec<String> = Vec::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        if !line.is_empty() && line.chars().count() + 1 + word.chars().count() > width.saturating_sub(pad) {
            out.push(std::mem::take(&mut line));
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    out.push(line);
    out.iter()
        .enumerate()
        .map(
            |(i, l)| {
                if i == 0 { format!("{} {}", color::gray(&format!("{:<7}", label)), paint(l)) } else { format!("{:pad$}{}", "", paint(l)) }
            },
        )
        .collect()
}

/// A key that differs: (key, current, recommended, short why).
type Diff = (&'static str, String, &'static str, &'static str);

/// Differing keys of one kind (e.g. the `all` / `default` variants) together, in order: one question each.
fn group_differences(differing: &[Diff]) -> Vec<Vec<&Diff>> {
    let mut groups: Vec<Vec<&Diff>> = Vec::new();
    for d in differing {
        match groups.last_mut() {
            Some(g) if std::ptr::eq(explain(g[0].0), explain(d.0)) => g.push(d),
            _ => groups.push(vec![d]),
        }
    }
    groups
}

/// One kind: its keys `current → recommended` (the first one after `[i/n]`), then does / why / breaks / advice.
fn render_group(group: &[&Diff], number: Option<(usize, usize)>) -> Vec<String> {
    let e = explain(group[0].0);
    let prefix = number.map(|(i, n)| format!("[{}/{}] ", i, n)).unwrap_or_default();
    let width = group.iter().map(|(k, ..)| k.len()).max().unwrap_or(0);
    let mut lines = Vec::new();
    for (j, (k, cur, want, _)) in group.iter().enumerate() {
        let lead = if j == 0 { color::cyan(&prefix) } else { " ".repeat(prefix.len()) };
        lines.push(format!("  {}{:<width$}  {} → {}", lead, k, color::yellow(cur), color::cyan(want), width = width));
    }
    let plain = |t: &str| t.to_string();
    for (label, text) in [("does", e.does), ("why", e.why), ("breaks", e.breaks)] {
        lines.extend(labelled(label, text, 96, &plain).into_iter().map(|l| format!("    {}", l)));
    }
    let paint = |t: &str| if e.skip_if.is_none() { color::green(t) } else { color::yellow(t) };
    lines.extend(labelled("advice", &advice(e), 96, &paint).into_iter().map(|l| format!("    {}", l)));
    lines
}

/// The listing without questions (`--exclude` / `-y`): every kind with its explanation.
pub fn render_differences(differing: &[Diff]) -> Vec<String> {
    let mut lines = Vec::new();
    for g in group_differences(differing) {
        lines.push(String::new());
        lines.extend(render_group(&g, None));
    }
    lines
}

/// `change kernel.kptr_restrict from 0 to 1?`, `change both keys from 1 to 0?`.
fn question(group: &[&Diff]) -> String {
    let (key, cur, want, _) = group[0];
    if group.len() == 1 {
        return format!("change {} from {} to {}?", key, cur, want);
    }
    let which = if group.len() == 2 { "both keys".to_string() } else { format!("these {} keys", group.len()) };
    if group.iter().all(|d| d.1 == *cur) {
        format!("change {} from {} to {}?", which, cur, want)
    } else {
        format!("change {} to {}?", which, want)
    }
}

/// Searched in priority order: a file in an earlier dir replaces a same-named file in a later one.
const SYSCTL_DIRS: &[&str] = &["/etc/sysctl.d", "/run/sysctl.d", "/usr/local/lib/sysctl.d", "/usr/lib/sysctl.d", "/lib/sysctl.d"];

fn proc_path(key: &str) -> String {
    format!("/proc/sys/{}", key.replace('.', "/"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    pub value: String,
    pub source: String,
}

/// Last value per key (of the recommended set) across sysctl config files, applied in boot order.
pub fn parse_sysctl_files(files: &[(String, String)]) -> BTreeMap<String, Setting> {
    let mut out = BTreeMap::new();
    for (path, content) in files {
        for line in content.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
                continue;
            }
            let Some((k, v)) = t.split_once('=') else {
                continue;
            };
            let key = k.trim().trim_start_matches('-').replace('/', ".");
            let value = v.trim().to_string();
            for rec in KEYS.iter().filter(|r| if key.contains('*') { wildcard_match(&key, r) } else { key == **r }) {
                out.insert(rec.to_string(), Setting { value: value.clone(), source: path.clone() });
            }
        }
    }
    out
}

/// sysctl.d files in boot order (by file name, `/etc` wins over `/usr/lib`), then `/etc/sysctl.conf`.
fn config_files() -> Vec<(String, String)> {
    let mut by_name: BTreeMap<String, String> = BTreeMap::new();
    for dir in SYSCTL_DIRS.iter().rev() {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.ends_with(".conf") {
                by_name.insert(name, e.path().to_string_lossy().to_string());
            }
        }
    }
    let mut seen = Vec::new();
    let mut files = Vec::new();
    for path in by_name.values().cloned().chain(std::iter::once("/etc/sysctl.conf".to_string())) {
        let canonical = std::fs::canonicalize(&path).map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|_| path.clone());
        if seen.contains(&canonical) {
            continue;
        }
        seen.push(canonical);
        if let Ok(c) = std::fs::read_to_string(&path) {
            files.push((path, c));
        }
    }
    files
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SysctlState {
    /// Current kernel value per recommended key; `None` when this kernel doesn't have it.
    pub current: BTreeMap<String, Option<String>>,
    pub sources: BTreeMap<String, Setting>,
    pub dropin: Option<String>,
    pub ip_forward: Option<String>,
}

impl SysctlState {
    pub fn differing(&self) -> Vec<(&'static str, String, &'static str, &'static str)> {
        RECOMMENDED
            .iter()
            .filter_map(|(k, want, why)| match self.current.get(*k) {
                Some(Some(cur)) if cur != want => Some((*k, cur.clone(), *want, *why)),
                _ => None,
            })
            .collect()
    }

    fn supported(&self) -> Vec<&'static str> {
        KEYS.iter().copied().filter(|k| matches!(self.current.get(*k), Some(Some(_)))).collect()
    }
}

fn read_value(key: &str) -> Option<String> {
    std::fs::read_to_string(proc_path(key)).ok().map(|v| v.split_whitespace().collect::<Vec<_>>().join(" "))
}

pub fn load_state() -> SysctlState {
    SysctlState {
        current: KEYS.iter().map(|k| (k.to_string(), read_value(k))).collect(),
        sources: parse_sysctl_files(&config_files()),
        dropin: std::fs::read_to_string(DROPIN_PATH).ok(),
        ip_forward: read_value("net.ipv4.ip_forward"),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Rendering & review (pure)
// ---------------------------------------------------------------------------------------------------------------------

pub fn render_show(s: &SysctlState) -> String {
    let mut lines = vec![format!("{} {}", color::bold_green("sysctl"), color::gray("kernel & network hardening"))];
    let rows: Vec<Vec<String>> = RECOMMENDED
        .iter()
        .map(|(k, want, _)| {
            let cur = s.current.get(*k).cloned().flatten();
            let cur_label = match &cur {
                Some(v) if v == want => color::green(v),
                Some(v) => color::yellow(v),
                None => color::gray("n/a"),
            };
            let source = s.sources.get(*k).map(|st| st.source.clone()).unwrap_or_else(|| "kernel default".to_string());
            vec![k.to_string(), cur_label, want.to_string(), color::gray(&source)]
        })
        .collect();
    lines.extend(sys::table(&["key", "current", "recommended", "set by"], &rows));
    if let Some(fwd) = &s.ip_forward {
        lines.push(String::new());
        lines.push(sys::row("ip_forward", format!("{} {}", fwd, color::gray("(left alone: Docker / VPN routing needs it)"))));
    }
    lines.join("\n")
}

pub fn review(s: &SysctlState) -> Vec<Finding> {
    let mut f = Vec::new();
    let differing = s.differing();
    let supported = s.supported();
    // keys deliberately left out of sq's drop-in (`--exclude`) are reported, but not as a problem
    let ours = s.dropin.as_ref().map(|c| parse_sysctl_files(&[(DROPIN_PATH.to_string(), c.clone())]));
    let mut explained: Vec<&Explain> = Vec::new();
    for (k, cur, want, why) in &differing {
        let source = s.sources.get(*k).map(|st| format!(", set by {}", st.source)).unwrap_or_default();
        if ours.as_ref().is_some_and(|o| !o.contains_key(*k)) {
            f.push(sys::info(format!("{} = {} (left out of {}; recommended {}: {})", k, cur, DROPIN_PATH, want, why)));
            continue;
        }
        // the risk and side effects once per kind (e.g. for all / default)
        let e = explain(k);
        let mut details = Vec::new();
        if !explained.iter().any(|x| std::ptr::eq(*x, e)) {
            explained.push(e);
            details.push(color::gray(&format!("why: {}", e.why)));
            details.push(color::gray(&format!("breaks: {}", e.breaks)));
            if let Some(cond) = e.skip_if {
                details.push(color::gray(&format!("leave it out (sq linux sysctl update) if {}", cond)));
            }
        }
        f.push(sys::warn(format!("{} = {} → {}: {}{}", k, cur, want, why, source)).with_details(details).with_fix(FIX));
    }
    if differing.is_empty() {
        f.push(sys::ok(format!("all {} hardening settings match", supported.len())));
    } else {
        f.push(sys::info(format!("{} of {} settings match", supported.len() - differing.len(), supported.len())));
    }

    // Matching now, but a file later in boot order would set something else at the next boot
    if let Some(content) = &s.dropin {
        let ours = parse_sysctl_files(&[(DROPIN_PATH.to_string(), content.clone())]);
        for (k, want) in &ours {
            if let Some(st) = s.sources.get(k)
                && st.source != DROPIN_PATH
                && st.value != want.value
            {
                f.push(sys::warn(format!("{} = {} from {} overrides {} at boot", k, st.value, st.source, DROPIN_PATH)));
            }
        }
    }
    if let Some(fwd) = &s.ip_forward {
        f.push(sys::info(format!("net.ipv4.ip_forward = {} (left alone: Docker / VPN routing needs it)", fwd)));
    }
    f
}

pub fn render_dropin(keys: &[&str]) -> String {
    let mut out = String::from("# managed by sq: `sq linux sysctl update` rewrites this file, delete it to revert (after a reboot)\n");
    let mut last_why = "";
    for (k, want, why) in RECOMMENDED.iter().filter(|(k, _, _)| keys.contains(k)) {
        if *why != last_why {
            out.push_str(&format!("# {}\n", why));
            last_why = why;
        }
        out.push_str(&format!("{} = {}\n", k, want));
    }
    out
}

/// Keys left out of sq's existing drop-in (the default for `--exclude`).
fn excluded_in_dropin(s: &SysctlState) -> String {
    let Some(content) = &s.dropin else {
        return "-".to_string();
    };
    let ours = parse_sysctl_files(&[(DROPIN_PATH.to_string(), content.clone())]);
    let missing: Vec<&str> = s.supported().into_iter().filter(|k| !ours.contains_key(*k)).collect();
    if missing.is_empty() { "-".to_string() } else { missing.join(",") }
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
    util::print(render_show(&load_state()));
}

fn run_review(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &[], &["--no-sudo"]);
    if opts.help {
        return print_help();
    }
    sys::require_linux(false);
    sys::print_review("sysctl", &collect_review());
}

fn run_update(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &["--exclude"], &[]);
    if opts.help {
        return print_help();
    }
    let real = sys::require_linux(opts.dry_run);
    let state = if real {
        load_state()
    } else {
        // macOS preview: pretend every key exists with its recommended value
        SysctlState { current: RECOMMENDED.iter().map(|(k, v, _)| (k.to_string(), Some(v.to_string()))).collect(), ..Default::default() }
    };

    let differing = state.differing();
    let groups = group_differences(&differing);
    let supported = state.supported().len();
    // keys left out of sq's drop-in last time: asked with "no" as the default, kept out when they aren't asked
    let before = excluded_in_dropin(&state);
    let left_before: Vec<&str> = KEYS.iter().copied().filter(|k| before.split(',').any(|x| x == *k)).collect();

    let excluded: Vec<&str> = if groups.is_empty() && opts.value("--exclude").is_none() {
        // nothing to decide: keys left out last time stay out
        println!("{}  all {} settings match the recommended values", color::bold_green("sysctl"), supported);
        left_before.clone()
    } else if opts.value("--exclude").is_some() || opts.yes {
        println!("{}  {} of {} settings differ from recommended", color::bold_green("sysctl"), differing.len(), supported);
        for line in render_differences(&differing) {
            println!("{}", line);
        }
        let Some(exclude) = sys::resolve_value(
            &opts,
            &PromptSpec {
                flag: "--exclude",
                label: "leave out",
                about: "keys to skip, comma-separated (they keep their current value)",
                hint: "kernel.yama.ptrace_scope   ('-' = leave out nothing, apply all)",
                default: before.clone(),
                kind: ValueKind::Subset(KEYS),
                optional: true,
            },
        ) else {
            return sys::cancelled();
        };
        KEYS.iter().copied().filter(|k| exclude.split(',').any(|x| x == *k)).collect()
    } else {
        if !sys::stdin_is_terminal() {
            eprintln!(
                "{} stdin is not a terminal: pass --exclude <keys|-> or -y to use the default ({})",
                color::bold_red("error:"),
                before
            );
            std::process::exit(1);
        }
        let n = groups.len();
        println!(
            "{}  {} of {} settings differ from recommended: {} {}, Enter = the answer in capitals",
            color::bold_green("sysctl"),
            differing.len(),
            supported,
            n,
            if n == 1 { "question" } else { "questions" }
        );
        let asked: Vec<&str> = differing.iter().map(|d| d.0).collect();
        let mut out: Vec<&str> = left_before.iter().copied().filter(|k| !asked.contains(k)).collect();
        let mut answers: Vec<(&[&Diff], bool)> = Vec::new();
        for (i, group) in groups.iter().enumerate() {
            println!();
            for line in render_group(group, Some((i + 1, n))) {
                println!("{}", line);
            }
            let was_left_out = group.iter().all(|d| left_before.contains(&d.0));
            if was_left_out {
                println!("    {}", color::gray(&format!("you left this out last time ({})", DROPIN_PATH)));
            }
            let Some(yes) = sys::ask_yes_no(&format!("  {}", question(group)), !was_left_out) else {
                return sys::cancelled();
            };
            if !yes {
                out.extend(group.iter().map(|d| d.0));
            }
            answers.push((group, yes));
        }
        println!();
        println!("{}", color::bold_green("your answers:"));
        let width = differing.iter().map(|d| d.0.len()).max().unwrap_or(0);
        for (group, yes) in &answers {
            for (k, cur, want, _) in group.iter() {
                if *yes {
                    println!("  {} {:<width$}  {} → {}", color::green("✓"), k, cur, want, width = width);
                } else {
                    println!("  {} {:<width$}  {}", color::gray("·"), k, color::gray(&format!("stays {} (left out)", cur)), width = width);
                }
            }
        }
        out
    };
    let keys: Vec<&str> = state.supported().into_iter().filter(|k| !excluded.contains(k)).collect();
    let content = render_dropin(&keys);
    let pending: Vec<_> = differing.iter().filter(|(k, ..)| keys.contains(k)).collect();

    if real && state.dropin.as_deref() == Some(content.as_str()) && pending.is_empty() {
        println!();
        println!("{} already up to date ({})", color::green("✓"), DROPIN_PATH);
        return;
    }

    println!();
    println!("will write {}:", color::cyan(DROPIN_PATH));
    println!("{}", color::gray(&sys::indent(content.trim_end())));
    println!("then: {}", color::yellow(&sys::sudo(&format!("sysctl -p {}", DROPIN_PATH))));
    if !excluded.is_empty() {
        println!("{}", color::gray("left-out keys keep their current value (a value sq applied earlier stays until reboot)"));
    }
    if !sys::confirm_apply(&opts, "write this file and apply it now?") {
        return;
    }
    if !sys::sudo_validate() {
        std::process::exit(1);
    }
    if let Err(e) = sys::write_root_file(DROPIN_PATH, &content) {
        eprintln!("{} {}", color::bold_red("error:"), e);
        std::process::exit(1);
    }
    println!("{} wrote {}", color::green("✓"), DROPIN_PATH);
    let (bad, out) = sys::exec_capture(&sys::sudo(&format!("sysctl -p {}", DROPIN_PATH)));
    if bad {
        eprintln!("{} sysctl -p reported errors:\n{}", color::bold_red("error:"), sys::indent(out.trim()));
        std::process::exit(1);
    }
    println!("{} applied with sysctl -p", color::green("✓"));

    let after = load_state();
    for f in review(&after).iter().filter(|f| f.message.contains("overrides")) {
        println!("{} {}", color::yellow("⚠"), f.message);
    }
    let still: Vec<_> = after.differing().into_iter().filter(|(k, ..)| keys.contains(k)).collect();
    for (k, cur, want, _) in &still {
        println!("{} {} is {} (expected {})", color::yellow("⚠"), k, cur, want);
    }
    if still.is_empty() {
        println!("{} all {} applied settings are active", color::green("✓"), keys.len());
    }
}

pub fn print_help() {
    let actions = color::bold_green("actions:");
    let update_opts = color::bold_green("update options:");
    let common = color::bold_green("common options:");
    let examples = color::bold_green("examples:");
    util::print(format!(
        r#"
info : show, review & update kernel / network hardening settings (sysctl)
usage: sq linux sysctl [show|review|update] [options]

{actions}
  show      (default) each recommended setting: current value, recommended value, the file that sets it
  review    list settings that differ from the recommended set and files that override sq's at boot
  update    explain each difference (what it does, why, what it can break) and ask one yes/no question
            per setting, then write {DROPIN_PATH} and apply it with sysctl -p

{update_opts}
  --exclude <keys>   skip the questions: comma-separated keys to leave out, e.g. kernel.yama.ptrace_scope;
                     '-' = none (-y: keep the keys left out last time)

{common}
  -y, --yes          no prompts: use flag values or defaults and apply without confirmation
  --dry-run          preview the file and stop (also runs on macOS)
  -h, --help         show this help message

recommended set: tcp_syncookies, no ICMP redirects (accept/send), no source routing, ignore broadcast
                 pings and bogus ICMP errors, kptr_restrict, dmesg_restrict, yama.ptrace_scope=1,
                 protected hardlinks/symlinks, suid_dumpable=0. ip_forward and rp_filter are left alone
                 (Docker, Kubernetes and VPNs need them).

{examples}
  sq linux sysctl
  sq linux sysctl review
  sq linux sysctl update
  sq linux sysctl update --exclude kernel.yama.ptrace_scope -y"#
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(values: &[(&str, &str)]) -> SysctlState {
        let mut current: BTreeMap<String, Option<String>> =
            RECOMMENDED.iter().map(|(k, v, _)| (k.to_string(), Some(v.to_string()))).collect();
        for (k, v) in values {
            current.insert(k.to_string(), if *v == "n/a" { None } else { Some(v.to_string()) });
        }
        SysctlState { current, ..Default::default() }
    }

    #[test]
    fn test_keys_match_recommended() {
        assert_eq!(KEYS.len(), RECOMMENDED.len());
        for (k, (rk, _, _)) in KEYS.iter().zip(RECOMMENDED) {
            assert_eq!(k, rk);
        }
        assert_eq!(proc_path("net.ipv4.conf.all.accept_redirects"), "/proc/sys/net/ipv4/conf/all/accept_redirects");
    }

    #[test]
    fn test_parse_sysctl_files_order_globs_and_slashes() {
        let files = vec![
            (
                "/usr/lib/sysctl.d/50-default.conf".to_string(),
                "net.ipv4.conf.*.accept_redirects = 1\n-fs.protected_hardlinks=1\n".to_string(),
            ),
            (DROPIN_PATH.to_string(), "net.ipv4.conf.all.accept_redirects = 0\n".to_string()),
            ("/etc/sysctl.d/99-local.conf".to_string(), "# c\nnet/ipv4/tcp_syncookies = 0\n".to_string()),
        ];
        let m = parse_sysctl_files(&files);
        assert_eq!(m["net.ipv4.conf.all.accept_redirects"].source, DROPIN_PATH, "later file wins");
        assert_eq!(m["net.ipv4.conf.default.accept_redirects"].value, "1", "glob applies to matching keys");
        assert_eq!(m["fs.protected_hardlinks"].value, "1", "leading '-' is ignored");
        assert_eq!(m["net.ipv4.tcp_syncookies"].value, "0", "slash form is normalized");
    }

    #[test]
    fn test_review_differences_and_unsupported() {
        let s = state(&[("net.ipv4.conf.all.accept_redirects", "1"), ("kernel.yama.ptrace_scope", "n/a")]);
        let f = review(&s);
        assert_eq!(f[0].level, sys::Level::Warn);
        assert!(f[0].message.starts_with("net.ipv4.conf.all.accept_redirects = 1 → 0: ignore ICMP redirects"));
        assert_eq!(f[1].message, format!("{} of {} settings match", KEYS.len() - 2, KEYS.len() - 1));
        assert_eq!(review(&state(&[]))[0].message, format!("all {} hardening settings match", KEYS.len()));
    }

    #[test]
    fn test_explanations() {
        // every key has its own explanation, not the fallback
        for k in KEYS.iter().filter(|k| **k != "fs.suid_dumpable") {
            assert!(!std::ptr::eq(explain(k), &SUID_DUMPABLE), "{} has no explanation", k);
        }
        assert!(std::ptr::eq(explain("net.ipv4.conf.all.accept_redirects"), explain("net.ipv6.conf.default.accept_redirects")));
        assert_eq!(advice(explain("kernel.kptr_restrict")), "safe to apply");
        assert!(advice(explain("kernel.yama.ptrace_scope")).starts_with("apply, unless you attach gdb / strace"));

        let s = state(&[
            ("net.ipv4.conf.all.accept_redirects", "1"),
            ("net.ipv4.conf.default.accept_redirects", "1"),
            ("kernel.kptr_restrict", "0"),
            ("kernel.yama.ptrace_scope", "0"),
        ]);
        // without colors
        let plain = |t: String| {
            let mut out = String::new();
            let mut esc = false;
            for c in t.chars() {
                match c {
                    '\x1b' => esc = true,
                    'm' if esc => esc = false,
                    _ if esc => {}
                    _ => out.push(c),
                }
            }
            out
        };
        let out = plain(render_differences(&s.differing()).join("\n"));
        assert_eq!(out.matches("does").count(), 3, "the two redirect keys share one explanation: {}", out);
        assert!(out.contains("net.ipv4.conf.default.accept_redirects  1 → 0"), "{}", out);
        assert!(out.contains("kernel.kptr_restrict  0 → 1"), "{}", out);
        assert!(out.contains("gdb -p") && out.contains("safe to apply") && out.contains("then leave it out"), "{}", out);
        assert!(out.lines().all(|l| l.chars().count() <= 100), "wrapped: {}", out);

        // review: the risk once per kind
        let f = review(&s);
        assert_eq!(f[0].details.len(), 2);
        assert!(f[0].details[0].contains("why: anyone on the same network can forge a redirect"));
        assert!(f[1].details.is_empty(), "already explained for the all key");
        let ptrace = f.iter().find(|x| x.message.starts_with("kernel.yama.ptrace_scope")).unwrap();
        assert!(ptrace.details.iter().any(|d| d.contains("leave it out (sq linux sysctl update) if you attach")), "{:?}", ptrace);
    }

    #[test]
    fn test_questions() {
        let s = state(&[
            ("net.ipv4.conf.all.send_redirects", "1"),
            ("net.ipv4.conf.default.send_redirects", "1"),
            ("net.ipv4.conf.all.accept_source_route", "1"),
            ("net.ipv4.conf.default.accept_source_route", "0"),
            ("net.ipv6.conf.all.accept_source_route", "2"),
            ("kernel.kptr_restrict", "0"),
        ]);
        let differing = s.differing();
        let groups = group_differences(&differing);
        assert_eq!(groups.iter().map(|g| g.len()).collect::<Vec<_>>(), vec![2, 2, 1], "one question per kind of setting");
        assert_eq!(question(&groups[0]), "change both keys from 1 to 0?");
        assert_eq!(question(&groups[1]), "change both keys to 0?", "different current values");
        assert_eq!(question(&groups[2]), "change kernel.kptr_restrict from 0 to 1?");
        let numbered = render_group(&groups[0], Some((1, 3))).join("\n");
        assert!(numbered.contains("[1/3] ") && numbered.contains("net.ipv4.conf.default.send_redirects"), "{}", numbered);
        assert!(group_differences(&[]).is_empty());
    }

    #[test]
    fn test_review_excluded_keys_are_info() {
        let mut s = state(&[("kernel.yama.ptrace_scope", "0")]);
        let keep: Vec<&str> = KEYS.iter().copied().filter(|k| *k != "kernel.yama.ptrace_scope").collect();
        s.dropin = Some(render_dropin(&keep));
        let f = review(&s);
        assert_eq!(f[0].level, sys::Level::Info);
        assert!(f[0].message.contains("left out of"));
        assert_eq!(sys::worst_level(&f), sys::Level::Info);
    }

    #[test]
    fn test_review_boot_override() {
        let mut s = state(&[]);
        s.dropin = Some(render_dropin(KEYS));
        s.sources.insert("fs.suid_dumpable".into(), Setting { value: "2".into(), source: "/usr/lib/sysctl.d/50-coredump.conf".into() });
        let f = review(&s);
        assert!(f.iter().any(|x| x.level == sys::Level::Warn && x.message.contains("50-coredump.conf overrides")), "{:?}", f);
    }

    #[test]
    fn test_render_dropin_and_excluded_default() {
        let out = render_dropin(&["kernel.kptr_restrict", "fs.suid_dumpable"]);
        assert!(out.starts_with("# managed by sq"));
        assert!(out.contains("kernel.kptr_restrict = 1\n") && out.contains("fs.suid_dumpable = 0\n"));
        assert!(!out.contains("tcp_syncookies"));

        let mut s = state(&[]);
        assert_eq!(excluded_in_dropin(&s), "-");
        let keep: Vec<&str> = KEYS.iter().copied().filter(|k| *k != "kernel.yama.ptrace_scope").collect();
        s.dropin = Some(render_dropin(&keep));
        assert_eq!(excluded_in_dropin(&s), "kernel.yama.ptrace_scope");
    }
}

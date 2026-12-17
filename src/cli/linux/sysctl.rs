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
//! `rp_filter`. `update` writes `/etc/sysctl.d/90-sq-hardening.conf` and applies it with `sysctl -p`, or with
//! systemd-sysctl where procps is older than 4.0 and would take the file's pattern lines literally.
//!
//! Three rules keep the picture honest:
//! - a value stricter than the recommended one (`kptr_restrict = 2`) matches, and sq never loosens it;
//! - `conf.all` / `conf.default` do not reach every interface that already exists, so the interfaces are read too and
//!   the drop-in sets them with a pattern line (`net.ipv6.conf.*.accept_redirects`);
//! - "set by" follows what really runs at boot: systemd-sysctl (a key named outright beats a pattern, whatever the
//!   order; `/etc/sysctl.conf` counts only through its `99-sysctl.conf` link), then ufw's own sysctl file.
//!
//! The topic also reports whether AppArmor, the kernel's confinement layer, is on (see `apparmor.rs`): read only.

use super::apparmor::{self, AppArmor};
use super::sys::{self, Finding, PromptSpec, ValueKind, wildcard_match};
use crate::{color, util};
use std::collections::BTreeMap;
use std::path::Path;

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

/// Per-interface settings where `all` does not decide for an interface that already exists:
/// (the `all` key, the `default` key, the pattern for every interface). Source routing is not among them: there the
/// kernel takes `all` AND the interface (IPv4) or the lower of the two (IPv6), so `all = 0` is enough.
const IFACE_KINDS: &[(&str, &str, &str)] = &[
    ("net.ipv4.conf.all.accept_redirects", "net.ipv4.conf.default.accept_redirects", "net.ipv4.conf.*.accept_redirects"),
    ("net.ipv6.conf.all.accept_redirects", "net.ipv6.conf.default.accept_redirects", "net.ipv6.conf.*.accept_redirects"),
    ("net.ipv4.conf.all.send_redirects", "net.ipv4.conf.default.send_redirects", "net.ipv4.conf.*.send_redirects"),
];

/// Interfaces that container and VM tooling creates on the host itself: nothing on them is a router for this server.
const INTERNAL_IFACES: &[&str] =
    &["lo", "docker", "br-", "veth", "virbr", "cni", "flannel", "cali", "kube", "lxcbr", "lxdbr", "podman", "dummy", "ifb"];

/// A current value at least as strict as the recommended one counts as matching: `kptr_restrict = 2` hides kernel
/// addresses from root too, `ptrace_scope = 2 / 3` allows less than 1, `tcp_syncookies = 2` always sends cookies, and
/// a negative IPv6 `accept_source_route` accepts no routing header at all.
pub fn satisfies(key: &str, current: &str, want: &str) -> bool {
    if current == want {
        return true;
    }
    let n = current.parse::<i64>().ok();
    match key {
        "kernel.kptr_restrict" | "net.ipv4.tcp_syncookies" => n == Some(2),
        "kernel.yama.ptrace_scope" => matches!(n, Some(2 | 3)),
        k if k.starts_with("net.ipv6.conf.") && k.ends_with(".accept_source_route") => n.is_some_and(|v| v < 0),
        _ => false,
    }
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
        lines.extend(sys::labelled(label, text, 96, &plain).into_iter().map(|l| format!("    {}", l)));
    }
    let paint = |t: &str| if e.skip_if.is_none() { color::green(t) } else { color::yellow(t) };
    lines.extend(sys::labelled("advice", &advice(e), 96, &paint).into_iter().map(|l| format!("    {}", l)));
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

/// The value each key of the recommended set gets from sysctl config files read in boot order, the way
/// systemd-sysctl applies them: the last assignment of a key wins, but a key named outright always beats a pattern
/// (`net.ipv4.conf.*.rp_filter`), whatever the order; `-key` without a value takes that key out of every pattern.
pub fn parse_sysctl_files(files: &[(String, String)]) -> BTreeMap<String, Setting> {
    let mut out: BTreeMap<String, Setting> = BTreeMap::new();
    let mut named: Vec<String> = Vec::new();
    for (path, content) in files {
        for line in content.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
                continue;
            }
            let (k, value) = match t.split_once('=') {
                Some((k, v)) => (k, Some(v.trim().to_string())),
                // `-key`: the key is taken out of every pattern; any other line without `=` is a syntax error
                None if t.starts_with('-') => (t, None),
                None => continue,
            };
            let key = k.trim().trim_start_matches('-').trim().replace('/', ".");
            match value {
                Some(value) if key.contains('*') => {
                    for rec in KEYS.iter().filter(|r| wildcard_match(&key, r) && !named.iter().any(|n| n == **r)) {
                        out.insert(rec.to_string(), Setting { value: value.clone(), source: path.clone() });
                    }
                }
                Some(value) if KEYS.contains(&key.as_str()) => {
                    if !named.contains(&key) {
                        named.push(key.clone());
                    }
                    out.insert(key, Setting { value, source: path.clone() });
                }
                // excluded: whatever set it so far does not count, and no pattern sets it
                None if KEYS.contains(&key.as_str()) => {
                    out.remove(&key);
                    if !named.contains(&key) {
                        named.push(key);
                    }
                }
                _ => {}
            }
        }
    }
    out
}

/// The settings (keys) of a sysctl file: every line that is not a comment.
pub fn settings_in(content: &str) -> Vec<String> {
    content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with(';') && l.contains('='))
        .map(|l| l.split('=').next().unwrap_or("").trim().trim_start_matches('-').replace('/', "."))
        .collect()
}

/// ufw applies its own sysctl file every time it starts (`IPT_SYSCTL` in /etc/default/ufw), after systemd-sysctl: its
/// values are the last word at boot. `None` when ufw is not enabled or the file is switched off.
fn ufw_sysctl_file() -> Option<(String, String)> {
    let enabled = std::fs::read_to_string("/etc/ufw/ufw.conf").ok()?.lines().any(|l| l.trim().eq_ignore_ascii_case("ENABLED=yes"));
    if !enabled {
        return None;
    }
    let defaults = std::fs::read_to_string("/etc/default/ufw").unwrap_or_default();
    let path = defaults
        .lines()
        .filter_map(|l| l.trim().strip_prefix("IPT_SYSCTL="))
        .next_back()
        .map(|v| v.trim().trim_matches('"').trim_matches('\'').to_string())
        .unwrap_or_else(|| "/etc/ufw/sysctl.conf".to_string());
    if path.is_empty() {
        return None;
    }
    std::fs::read_to_string(&path).ok().map(|c| (path, c))
}

/// Settings in `/etc/sysctl.conf` that nothing applies at boot: systemd-sysctl only reads the file through a link in
/// a sysctl.d directory (`99-sysctl.conf`), which Debian 13 no longer has.
fn orphan_sysctl_conf(read_at_boot: &[(String, String)]) -> Vec<String> {
    const MAIN: &str = "/etc/sysctl.conf";
    // other init systems run `sysctl --system`, which does read the file
    if !std::path::Path::new("/run/systemd/system").is_dir() {
        return Vec::new();
    }
    let canonical = |p: &str| std::fs::canonicalize(p).map(|c| c.to_string_lossy().to_string()).unwrap_or_else(|_| p.to_string());
    let target = canonical(MAIN);
    if read_at_boot.iter().any(|(path, _)| canonical(path) == target) {
        return Vec::new();
    }
    std::fs::read_to_string(MAIN).map(|c| settings_in(&c)).unwrap_or_default()
}

/// The last assignment of `key` in sysctl files read in boot order: (value, the file it is in). For a key that no
/// pattern covers (`vm.swappiness`).
pub fn boot_setting(key: &str, files: &[(String, String)]) -> Option<(String, String)> {
    let mut found = None;
    for (path, content) in files {
        for line in content.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
                continue;
            }
            if let Some((k, v)) = t.split_once('=')
                && k.trim().trim_start_matches('-').trim().replace('/', ".") == key
            {
                found = Some((v.trim().to_string(), path.clone()));
            }
        }
    }
    found
}

/// The sysctl.d files systemd-sysctl reads at boot, in its order: (path, content).
pub fn boot_files() -> Vec<(String, String)> {
    config_files()
}

/// sysctl.d files in boot order (by file name, `/etc` wins over `/usr/lib`).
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
    for path in by_name.values().cloned() {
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

/// An interface that is still open for what a setting closes, although `all` / `default` look hardened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IfaceGap {
    /// `net.ipv6.conf.eth0.accept_redirects`.
    pub key: String,
    pub iface: String,
    /// The `all` key of the kind it belongs to.
    pub kind: &'static str,
}

/// The interfaces to check: everything but loopback and the bridges / veth pairs of container tooling.
pub fn external_ifaces(names: &[String]) -> Vec<String> {
    names.iter().filter(|n| *n != "all" && *n != "default" && !INTERNAL_IFACES.iter().any(|p| n.starts_with(p))).cloned().collect()
}

/// Where a per-interface setting is still open, by the kernel's own rules (ip-sysctl):
/// - IPv4 `accept_redirects`: an interface that does not forward accepts them when `all` OR its own value is on;
///   one that forwards needs both;
/// - IPv4 `send_redirects`: sent when `all` OR the interface says so, and only by an interface that forwards;
/// - IPv6 `accept_redirects`: only the interface's own value counts (`all` does nothing); an interface that forwards
///   or has IPv6 switched off ignores them.
///
/// Source routing needs no check: there `all` decides for every interface.
pub fn iface_gaps(ifaces: &[String], read: &dyn Fn(&str) -> Option<String>) -> Vec<IfaceGap> {
    let on = |key: String| read(&key).is_some_and(|v| v.trim() != "0");
    let v4 = |name: &str, leaf: &str| format!("net.ipv4.conf.{}.{}", name, leaf);
    let v6 = |name: &str, leaf: &str| format!("net.ipv6.conf.{}.{}", name, leaf);
    let mut gaps = Vec::new();
    for i in ifaces {
        let mut gap = |key: String, kind: &'static str| gaps.push(IfaceGap { key, iface: i.clone(), kind });
        if on(v4(i, "accept_redirects")) && (!on(v4(i, "forwarding")) || on(v4("all", "accept_redirects"))) {
            gap(v4(i, "accept_redirects"), "net.ipv4.conf.all.accept_redirects");
        }
        if on(v4(i, "send_redirects")) && on(v4(i, "forwarding")) {
            gap(v4(i, "send_redirects"), "net.ipv4.conf.all.send_redirects");
        }
        if on(v6(i, "accept_redirects")) && !on(v6(i, "forwarding")) && !on(v6(i, "disable_ipv6")) {
            gap(v6(i, "accept_redirects"), "net.ipv6.conf.all.accept_redirects");
        }
    }
    gaps
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SysctlState {
    /// Current kernel value per recommended key; `None` when this kernel doesn't have it.
    pub current: BTreeMap<String, Option<String>>,
    pub sources: BTreeMap<String, Setting>,
    pub dropin: Option<String>,
    pub ip_forward: Option<String>,
    /// Interfaces that are still open although `all` / `default` are hardened.
    pub ifaces: Vec<IfaceGap>,
    /// The drop-in may carry pattern lines (`net.ipv4.conf.*.…`): systemd-sysctl reads them at boot (systemd ≥ 247), and
    /// sq can apply them now (see `pattern_support`).
    pub globs: bool,
    /// Apply the drop-in with this systemd-sysctl instead of `sysctl -p` (procps < 4.0 reads `*` as a literal name).
    pub loader: Option<String>,
    /// Settings in /etc/sysctl.conf that nothing applies at boot.
    pub orphan_conf: Vec<String>,
    /// Ubuntu's crash reporter is running (it owns `kernel.core_pattern`): it sets `fs.suid_dumpable = 2` every time
    /// it starts, after sysctl.d was applied.
    pub apport: bool,
    /// The kernel's confinement layer (`None`: not read).
    pub apparmor: Option<AppArmor>,
}

impl SysctlState {
    pub fn differing(&self) -> Vec<(&'static str, String, &'static str, &'static str)> {
        RECOMMENDED
            .iter()
            .filter_map(|(k, want, why)| match self.current.get(*k) {
                Some(Some(cur)) if !satisfies(k, cur, want) => Some((*k, cur.clone(), *want, *why)),
                _ => None,
            })
            .collect()
    }

    fn supported(&self) -> Vec<&'static str> {
        KEYS.iter().copied().filter(|k| matches!(self.current.get(*k), Some(Some(_)))).collect()
    }

    /// Current values that are stricter than recommended: the drop-in keeps them instead of loosening them.
    pub fn stricter(&self) -> BTreeMap<String, String> {
        RECOMMENDED
            .iter()
            .filter_map(|(k, want, _)| match self.current.get(*k) {
                Some(Some(cur)) if cur != want && satisfies(k, cur, want) => Some((k.to_string(), cur.clone())),
                _ => None,
            })
            .collect()
    }

    /// Interface gaps of the kinds whose `all` and `default` keys are among `keys` (the ones sq manages).
    pub fn gaps_in(&self, keys: &[&str]) -> Vec<&IfaceGap> {
        self.ifaces
            .iter()
            .filter(|g| IFACE_KINDS.iter().any(|(all, default, _)| *all == g.kind && keys.contains(all) && keys.contains(default)))
            .collect()
    }
}

/// `sysctl from procps-ng 4.0.2` → (4, 0, 2); `systemd 252 (252.39-1~deb12u2)` → (252, 0, 0).
pub fn first_version(text: &str) -> Option<(u32, u32, u32)> {
    let start = text.find(|c: char| c.is_ascii_digit())?;
    let mut parts =
        text[start..].split(|c: char| !c.is_ascii_digit() && c != '.').next()?.split('.').map(|p| p.parse::<u32>().unwrap_or(0));
    Some((parts.next()?, parts.next().unwrap_or(0), parts.next().unwrap_or(0)))
}

/// Whether the drop-in may use pattern lines, and the loader that applies it now (`None`: `sysctl -p`).
/// systemd-sysctl applies the file at boot and reads patterns from systemd 247 on. procps' `sysctl -p` reads them only
/// from 4.0 on: 3.3.17 (Debian 11, Ubuntu 22.04) fails with "cannot stat /proc/sys/net/ipv4/conf/*/…", so there the
/// file is applied with systemd-sysctl itself, exactly as at boot.
pub fn pattern_support(
    procps: Option<(u32, u32, u32)>,
    systemd: Option<(u32, u32, u32)>,
    systemd_sysctl: Option<&str>,
) -> (bool, Option<String>) {
    if !systemd.is_some_and(|v| v >= (247, 0, 0)) {
        return (false, None);
    }
    if procps.is_some_and(|v| v >= (4, 0, 0)) {
        return (true, None);
    }
    match systemd_sysctl {
        Some(path) => (true, Some(path.to_string())),
        None => (false, None),
    }
}

fn load_pattern_support() -> (bool, Option<String>) {
    let version = |cmd: &str| first_version(util::exec(&format!("{} 2>/dev/null", cmd), false, false).1.lines().next().unwrap_or(""));
    let loader = ["/usr/lib/systemd/systemd-sysctl", "/lib/systemd/systemd-sysctl"].into_iter().find(|p| Path::new(p).exists());
    pattern_support(version("sysctl --version"), version("systemctl --version"), loader)
}

/// The command that applies the drop-in now (without sudo).
pub fn apply_cmd(loader: Option<&str>) -> String {
    match loader {
        Some(path) => format!("{} {}", path, DROPIN_PATH),
        None => format!("sysctl -p {}", DROPIN_PATH),
    }
}

/// What a failed apply printed that matters: `sysctl -p` also echoes every setting it applied, so only its own
/// `sysctl: …` lines are kept (all of it when there are none).
pub fn apply_errors(out: &str) -> String {
    let errors: Vec<&str> = out.lines().filter(|l| l.trim_start().starts_with("sysctl:")).collect();
    if errors.is_empty() { out.trim().to_string() } else { errors.join("\n") }
}

fn read_value(key: &str) -> Option<String> {
    std::fs::read_to_string(proc_path(key)).ok().map(|v| v.split_whitespace().collect::<Vec<_>>().join(" "))
}

pub fn load_state() -> SysctlState {
    let files = config_files();
    let mut sources = parse_sysctl_files(&files);
    if let Some(ufw) = ufw_sysctl_file() {
        sources.extend(parse_sysctl_files(&[ufw]));
    }
    let names: Vec<String> = std::fs::read_dir("/proc/sys/net/ipv4/conf")
        .map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect())
        .unwrap_or_default();
    let mut ifaces = external_ifaces(&names);
    ifaces.sort();
    let (globs, loader) = load_pattern_support();
    SysctlState {
        current: KEYS.iter().map(|k| (k.to_string(), read_value(k))).collect(),
        sources,
        dropin: std::fs::read_to_string(DROPIN_PATH).ok(),
        ip_forward: read_value("net.ipv4.ip_forward"),
        ifaces: iface_gaps(&ifaces, &read_value),
        globs,
        loader,
        orphan_conf: orphan_sysctl_conf(&files),
        apport: read_value("kernel.core_pattern").is_some_and(|p| p.starts_with('|') && p.contains("apport")),
        apparmor: Some(apparmor::load()),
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
                Some(v) if satisfies(k, v, want) => color::green(v),
                Some(v) => color::yellow(v),
                None => color::gray("n/a"),
            };
            let source = s.sources.get(*k).map(|st| st.source.clone()).unwrap_or_else(|| "kernel default".to_string());
            vec![k.to_string(), cur_label, want.to_string(), color::gray(&source)]
        })
        .collect();
    lines.extend(sys::table(&["key", "current", "recommended", "set by"], &rows));
    if !s.ifaces.is_empty() {
        lines.push(String::new());
        for g in &s.ifaces {
            lines.push(sys::row(
                &g.iface,
                format!("{} = {} {}", g.key, color::yellow("1"), color::gray("(all / default do not reach this interface)")),
            ));
        }
    }
    if let Some(fwd) = &s.ip_forward {
        lines.push(String::new());
        lines.push(sys::row("ip_forward", format!("{} {}", fwd, color::gray("(left alone: Docker / VPN routing needs it)"))));
    }
    if let Some(a) = &s.apparmor {
        lines.push(sys::row("AppArmor", apparmor::label(a)));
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
        if *k == "fs.suid_dumpable" && s.apport {
            // apport writes 2 each time it starts: sq's file cannot hold 0 against it
            f.push(
                sys::info(format!("{} = {} → {}: {} (set by apport, Ubuntu's crash reporter, every time it starts)", k, cur, want, why))
                    .with_details(vec![color::gray("to keep 0, switch apport off: sudo systemctl disable --now apport")]),
            );
            continue;
        }
        f.push(sys::warn(format!("{} = {} → {}: {}{}", k, cur, want, why, source)).with_details(details).with_fix(FIX));
    }
    // interfaces that exist already: `all` / `default` look fine, the interface itself is still open
    let managed: Vec<&str> = match &ours {
        Some(o) => KEYS.iter().copied().filter(|k| o.contains_key(*k)).collect(),
        None => KEYS.to_vec(),
    };
    let quiet: Vec<&str> = differing.iter().map(|d| d.0).collect();
    let gaps: Vec<&IfaceGap> = s.gaps_in(&managed).into_iter().filter(|g| !quiet.contains(&g.kind)).collect();
    for g in &gaps {
        let what = if g.key.ends_with("send_redirects") { "still sends ICMP redirects" } else { "still accepts ICMP redirects" };
        let finding = sys::warn(format!(
            "{} = 1: {} {}, the all / default settings do not reach an interface that already exists",
            g.key, g.iface, what
        ));
        f.push(if s.globs {
            finding.with_fix(FIX)
        } else {
            // systemd < 247, or procps < 4.0 without systemd-sysctl: no pattern lines, and a file of sq's own would need the
            // interface name
            finding.with_details(vec![color::gray(&format!(
                "this system's sysctl is too old for sq to set it for every interface: add \"{} = 0\" to a file in /etc/sysctl.d/",
                g.key
            ))])
        });
    }
    if differing.is_empty() && gaps.is_empty() {
        f.push(sys::ok(format!("all {} hardening settings match", supported.len())));
    } else {
        f.push(sys::info(format!("{} of {} settings match", supported.len() - differing.len(), supported.len())));
    }

    // Matching now, but a file later in boot order would set something else at the next boot
    if let Some(content) = &s.dropin {
        let ours = parse_sysctl_files(&[(DROPIN_PATH.to_string(), content.clone())]);
        for (k, want) in &ours {
            // a later file that sets something stricter is no problem
            if let Some(st) = s.sources.get(k)
                && st.source != DROPIN_PATH
                && st.value != want.value
                && !RECOMMENDED.iter().any(|(rk, rv, _)| rk == k && satisfies(k, &st.value, rv))
            {
                f.push(sys::warn(format!("{} = {} from {} overrides {} at boot", k, st.value, st.source, DROPIN_PATH)));
            }
        }
    }
    if !s.orphan_conf.is_empty() {
        let shown: Vec<&str> = s.orphan_conf.iter().take(4).map(String::as_str).collect();
        let more =
            if s.orphan_conf.len() > shown.len() { format!(", … (+{})", s.orphan_conf.len() - shown.len()) } else { String::new() };
        f.push(
            sys::warn(format!(
                "/etc/sysctl.conf has {} setting(s) that nothing applies at boot on this system: {}{}",
                s.orphan_conf.len(),
                shown.join(", "),
                more
            ))
            .with_details(vec![
                color::gray(
                    "systemd only reads /etc/sysctl.d/*.conf, and the 99-sysctl.conf link to this file is gone (Debian 13 dropped it)",
                ),
                color::gray("move the settings where they are read: sudo mv /etc/sysctl.conf /etc/sysctl.d/99-local.conf"),
            ]),
        );
    }
    if let Some(fwd) = &s.ip_forward {
        f.push(sys::info(format!("net.ipv4.ip_forward = {} (left alone: Docker / VPN routing needs it)", fwd)));
    }
    if let Some(a) = &s.apparmor {
        f.extend(apparmor::review(a));
    }
    f
}

/// The drop-in for `keys`. `stricter` holds current values that are stricter than recommended: they are written as
/// they are, so applying the file never loosens a setting. With `globs`, each per-interface kind whose `all` and
/// `default` keys are both in gets a pattern line for the interfaces that exist already (`-`: an interface that
/// refuses the write is skipped).
pub fn render_dropin(keys: &[&str], stricter: &BTreeMap<String, String>, globs: bool) -> String {
    let mut out = String::from("# managed by sq: `sq linux sysctl update` rewrites this file, delete it to revert (after a reboot)\n");
    let mut last_why = "";
    for (k, want, why) in RECOMMENDED.iter().filter(|(k, _, _)| keys.contains(k)) {
        if *why != last_why {
            out.push_str(&format!("# {}\n", why));
            last_why = why;
        }
        match stricter.get(*k) {
            Some(cur) => out.push_str(&format!("{} = {}\n", k, cur)),
            None => out.push_str(&format!("{} = {}\n", k, want)),
        }
    }
    let patterns: Vec<&str> = IFACE_KINDS
        .iter()
        .filter(|(all, default, _)| keys.contains(all) && keys.contains(default))
        .map(|(_, _, pattern)| *pattern)
        .collect();
    if globs && !patterns.is_empty() {
        out.push_str("# the same for every interface that exists already: all / default do not reach those\n");
        for pattern in patterns {
            out.push_str(&format!("-{} = 0\n", pattern));
        }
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
        // options without an action belong to the default one: `sq linux sysctl --no-sudo`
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
        SysctlState {
            current: RECOMMENDED.iter().map(|(k, v, _)| (k.to_string(), Some(v.to_string()))).collect(),
            globs: true,
            ..Default::default()
        }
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
                ..Default::default()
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
    let stricter = state.stricter();
    let content = render_dropin(&keys, &stricter, state.globs);
    let pending: Vec<_> = differing.iter().filter(|(k, ..)| keys.contains(k)).collect();
    let gaps = state.gaps_in(&keys);

    if real && state.dropin.as_deref() == Some(content.as_str()) && pending.is_empty() && (gaps.is_empty() || !state.globs) {
        println!();
        println!("{} already up to date ({})", color::green("✓"), DROPIN_PATH);
        for g in &gaps {
            println!("{} {} stays 1: this system's sysctl is too old for interface patterns; set it by hand", color::yellow("⚠"), g.key);
        }
        return;
    }

    println!();
    println!("will write {}:", color::cyan(DROPIN_PATH));
    println!("{}", color::gray(&sys::indent(content.trim_end())));
    let apply = apply_cmd(state.loader.as_deref());
    println!("then: {}", color::yellow(&sys::sudo(&apply)));
    if state.loader.is_some() {
        println!(
            "{}",
            color::gray("(systemd-sysctl, the loader that applies the file at boot: this sysctl is too old for its pattern lines)")
        );
    }
    for (k, cur) in keys.iter().filter_map(|k| stricter.get(*k).map(|cur| (k, cur))) {
        println!("{}", color::gray(&format!("{} stays {}: stricter than the recommended value, sq never loosens a setting", k, cur)));
    }
    if state.globs {
        for g in &gaps {
            println!(
                "{}",
                color::gray(&format!("also closes {} (1 → 0): all / default do not reach an interface that already exists", g.key))
            );
        }
    }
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
    let loader_name = if state.loader.is_some() { "systemd-sysctl" } else { "sysctl -p" };
    let (bad, out) = sys::exec_capture(&sys::sudo(&apply));
    if bad {
        eprintln!("{} {} reported errors:\n{}", color::bold_red("error:"), loader_name, sys::indent(&apply_errors(&out)));
        if sys::container_guest().is_some() {
            eprintln!(
                "{}",
                color::gray("this is a container: kernel.* and fs.* settings belong to its host. Leave them out with --exclude <keys>")
            );
        }
        std::process::exit(1);
    }
    // systemd-sysctl skips some failed writes without an error: the values read back below decide
    println!("{}", color::gray(&format!("ran {}, checking the values", loader_name)));

    let after = load_state();
    for f in review(&after).iter().filter(|f| f.message.contains("overrides")) {
        println!("{} {}", color::yellow("⚠"), f.message);
    }
    let still: Vec<_> = after.differing().into_iter().filter(|(k, ..)| keys.contains(k)).collect();
    for (k, cur, want, _) in &still {
        println!("{} {} is {} (expected {})", color::yellow("⚠"), k, cur, want);
    }
    let open = after.gaps_in(&keys);
    for g in &open {
        println!(
            "{} {} is still 1 on an interface that already exists: set it by hand (sudo sysctl -w {}=0)",
            color::yellow("⚠"),
            g.key,
            g.key
        );
    }
    if still.is_empty() && open.is_empty() {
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
  show      (default) each recommended setting: current value, recommended value, the file that sets it;
            whether AppArmor is on
  review    list settings that differ from the recommended set, interfaces all / default did not reach,
            and files that override sq's at boot (a value stricter than recommended counts as matching);
            AppArmor switched off, missing from the kernel, or on without any profile loaded
  update    explain each difference (what it does, why, what it can break) and ask one yes/no question
            per setting, then write {DROPIN_PATH} and apply it with sysctl -p (with systemd-sysctl
            where sysctl is older than procps 4.0)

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

AppArmor: the layer that limits what each confined program and every Docker container may touch. sq only
          reports it (on with N profiles, off on the kernel command line, not in this kernel, no profile
          loaded): switching it on is a kernel setting plus a reboot, and the review gives the steps.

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
    fn test_apparmor_row_and_finding() {
        // not read (the other tests): no row, no finding
        let mut s = state(&[]);
        assert!(!render_show(&s).contains("AppArmor") && !review(&s).iter().any(|f| f.message.contains("AppArmor")));
        s.apparmor = Some(AppArmor {
            in_kernel: true,
            enabled: true,
            profiles: Some((34, 0)),
            parser: true,
            service_enabled: true,
            ..Default::default()
        });
        assert!(render_show(&s).contains("AppArmor") && render_show(&s).contains("34 profiles enforced"));
        let f = review(&s);
        assert!(f.iter().any(|f| f.level == sys::Level::Ok && f.message == "AppArmor is on: 34 profiles enforced"), "{:?}", f);
        assert_eq!(sys::worst_level(&f), sys::Level::Ok, "every setting matches and AppArmor is on");
        // off: the topic needs attention, and its own fix line is not what switches AppArmor on
        s.apparmor = Some(AppArmor { in_kernel: true, cmdline_off: Some("apparmor=0".into()), ..Default::default() });
        let f = review(&s);
        let off = f.iter().find(|f| f.message.starts_with("AppArmor is switched off on the kernel command line")).expect("warned");
        assert_eq!((off.level, off.fix.as_deref()), (sys::Level::Warn, None));
        assert!(render_show(&s).contains("off (kernel command line: apparmor=0)"));
    }

    #[test]
    fn test_boot_setting() {
        let files = vec![
            ("/etc/sysctl.d/10-base.conf".to_string(), "vm.swappiness = 60\n# vm.swappiness = 1\n".to_string()),
            ("/etc/sysctl.d/90-sq-memory.conf".to_string(), "vm.swappiness = 10\n".to_string()),
            ("/etc/sysctl.d/99-sysctl.conf".to_string(), "kernel.sysrq=0\n-vm/swappiness=30\n".to_string()),
        ];
        assert_eq!(boot_setting("vm.swappiness", &files), Some(("30".to_string(), "/etc/sysctl.d/99-sysctl.conf".to_string())));
        assert_eq!(boot_setting("vm.swappiness", &files[..2]), Some(("10".to_string(), "/etc/sysctl.d/90-sq-memory.conf".to_string())));
        assert_eq!(boot_setting("vm.overcommit_memory", &files), None);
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
    fn test_parse_sysctl_files_named_keys_beat_patterns() {
        let file = |name: &str, content: &str| (name.to_string(), content.to_string());
        // systemd-sysctl: a key named outright wins over a pattern in a later file
        let m = parse_sysctl_files(&[
            file("/etc/sysctl.d/10-a.conf", "net.ipv4.conf.all.send_redirects = 0\n"),
            file("/etc/sysctl.d/90-b.conf", "net.ipv4.conf.*.send_redirects = 1\n"),
        ]);
        assert_eq!(m["net.ipv4.conf.all.send_redirects"].value, "0");
        assert_eq!(m["net.ipv4.conf.all.send_redirects"].source, "/etc/sysctl.d/10-a.conf");
        assert_eq!(m["net.ipv4.conf.default.send_redirects"].value, "1", "the pattern still sets the keys nobody named");
        // `-key` takes a key out of the patterns, also of an earlier one; a bare word is a syntax error
        let m = parse_sysctl_files(&[
            file("/etc/sysctl.d/10-a.conf", "net.ipv4.conf.*.send_redirects = 1\n"),
            file("/etc/sysctl.d/20-b.conf", "-net.ipv4.conf.all.send_redirects\nnet.ipv4.conf.default.send_redirects\n"),
            file("/etc/sysctl.d/30-c.conf", "net.ipv4.conf.*.send_redirects = 0\n"),
        ]);
        assert!(!m.contains_key("net.ipv4.conf.all.send_redirects"), "{:?}", m);
        assert_eq!(m["net.ipv4.conf.default.send_redirects"].value, "0", "the last pattern wins for the others");
        // the last of two named assignments wins, `-` in front of an assignment only means "ignore errors"
        let m = parse_sysctl_files(&[file("a", "kernel.kptr_restrict = 2\n-kernel.kptr_restrict = 1\n")]);
        assert_eq!(m["kernel.kptr_restrict"].value, "1");
        assert_eq!(
            settings_in("# c\n\nnet.ipv4.ip_forward=1\n; c\n-vm.swappiness = 10\n#kernel.sysrq=1\nnot a setting\nnet/ipv4/tcp_sack = 1\n"),
            vec!["net.ipv4.ip_forward", "vm.swappiness", "net.ipv4.tcp_sack"]
        );
    }

    #[test]
    fn test_stricter_values_match_and_are_kept() {
        assert!(satisfies("kernel.kptr_restrict", "2", "1") && satisfies("kernel.kptr_restrict", "1", "1"));
        assert!(!satisfies("kernel.kptr_restrict", "0", "1"));
        assert!(satisfies("kernel.yama.ptrace_scope", "3", "1") && !satisfies("kernel.yama.ptrace_scope", "0", "1"));
        assert!(satisfies("net.ipv4.tcp_syncookies", "2", "1"));
        assert!(satisfies("net.ipv6.conf.all.accept_source_route", "-1", "0"));
        assert!(
            !satisfies("net.ipv4.conf.all.accept_source_route", "-1", "0") && !satisfies("net.ipv6.conf.all.accept_source_route", "1", "0")
        );
        assert!(!satisfies("fs.suid_dumpable", "2", "0") && !satisfies("kernel.dmesg_restrict", "2", "1"));

        let mut s =
            state(&[("kernel.kptr_restrict", "2"), ("kernel.yama.ptrace_scope", "3"), ("net.ipv6.conf.all.accept_source_route", "-1")]);
        assert!(s.differing().is_empty(), "{:?}", s.differing());
        assert_eq!(review(&s)[0].message, format!("all {} hardening settings match", KEYS.len()));
        let stricter = s.stricter();
        assert_eq!(stricter.len(), 3);
        // ptrace_scope 3 cannot be written back to 1: the file keeps what is there
        let out = render_dropin(KEYS, &stricter, true);
        assert!(out.contains("kernel.kptr_restrict = 2\n") && out.contains("kernel.yama.ptrace_scope = 3\n"), "{}", out);
        assert!(
            out.contains("net.ipv6.conf.all.accept_source_route = -1\n") && out.contains("net.ipv6.conf.default.accept_source_route = 0\n")
        );
        assert!(!out.contains("*.accept_source_route"), "no pattern may loosen a stricter value: {}", out);
        // a later file with a stricter value does not "override" sq's
        s.dropin = Some(render_dropin(KEYS, &BTreeMap::new(), true));
        s.sources.insert("kernel.kptr_restrict".into(), Setting { value: "2".into(), source: "/etc/sysctl.d/99-cis.conf".into() });
        assert!(!review(&s).iter().any(|f| f.message.contains("overrides")), "{:?}", review(&s));
        s.sources.insert("kernel.kptr_restrict".into(), Setting { value: "0".into(), source: "/etc/sysctl.d/99-cis.conf".into() });
        assert!(
            review(&s)
                .iter()
                .any(|f| f.message == format!("kernel.kptr_restrict = 0 from /etc/sysctl.d/99-cis.conf overrides {} at boot", DROPIN_PATH))
        );
    }

    #[test]
    fn test_interfaces_all_and_default_do_not_reach() {
        let names: Vec<String> =
            ["all", "default", "lo", "eth0", "docker0", "br-1a2b", "veth9f", "wg0", "br0"].iter().map(|s| s.to_string()).collect();
        assert_eq!(external_ifaces(&names), vec!["eth0", "wg0", "br0"]);

        let values = |pairs: &'static [(&'static str, &'static str)]| {
            move |key: &str| pairs.iter().find(|(k, _)| *k == key).map(|(_, v)| v.to_string())
        };
        let eth0 = vec!["eth0".to_string()];
        // a plain server: nothing forwards, all = 0, the interface still says 1 (IPv4: all OR interface; IPv6: interface only)
        let host = values(&[
            ("net.ipv4.conf.all.accept_redirects", "0"),
            ("net.ipv4.conf.eth0.accept_redirects", "1"),
            ("net.ipv4.conf.eth0.forwarding", "0"),
            ("net.ipv4.conf.eth0.send_redirects", "1"),
            ("net.ipv6.conf.eth0.accept_redirects", "1"),
            ("net.ipv6.conf.eth0.forwarding", "0"),
            ("net.ipv6.conf.eth0.disable_ipv6", "0"),
        ]);
        let gaps = iface_gaps(&eth0, &host);
        assert_eq!(
            gaps.iter().map(|g| g.key.as_str()).collect::<Vec<_>>(),
            vec!["net.ipv4.conf.eth0.accept_redirects", "net.ipv6.conf.eth0.accept_redirects"],
            "an interface that does not forward sends no redirects"
        );
        assert_eq!(gaps[1].kind, "net.ipv6.conf.all.accept_redirects");
        // a Docker host: the interface forwards, so IPv4 needs all AND interface (closed by all = 0), but it may send
        let docker = values(&[
            ("net.ipv4.conf.all.accept_redirects", "0"),
            ("net.ipv4.conf.eth0.accept_redirects", "1"),
            ("net.ipv4.conf.eth0.forwarding", "1"),
            ("net.ipv4.conf.eth0.send_redirects", "1"),
            ("net.ipv6.conf.eth0.accept_redirects", "1"),
            ("net.ipv6.conf.eth0.forwarding", "0"),
            ("net.ipv6.conf.eth0.disable_ipv6", "1"),
        ]);
        let gaps = iface_gaps(&eth0, &docker);
        assert_eq!(gaps.iter().map(|g| g.key.as_str()).collect::<Vec<_>>(), vec!["net.ipv4.conf.eth0.send_redirects"]);
        // all hardened on the interface itself, or no IPv6 at all
        let closed = values(&[("net.ipv4.conf.eth0.accept_redirects", "0"), ("net.ipv4.conf.eth0.send_redirects", "0")]);
        assert!(iface_gaps(&eth0, &closed).is_empty());

        // review: a warning with the update as fix; quiet while the all key itself is still reported
        let gap = |key: &str, kind: &'static str| IfaceGap { key: key.to_string(), iface: "eth0".to_string(), kind };
        let mut s = state(&[]);
        s.globs = true;
        s.ifaces = vec![
            gap("net.ipv6.conf.eth0.accept_redirects", "net.ipv6.conf.all.accept_redirects"),
            gap("net.ipv4.conf.eth0.send_redirects", "net.ipv4.conf.all.send_redirects"),
        ];
        let f = review(&s);
        assert_eq!(f[0].level, sys::Level::Warn);
        assert!(f[0].message.starts_with("net.ipv6.conf.eth0.accept_redirects = 1: eth0 still accepts ICMP redirects"), "{}", f[0].message);
        assert!(f[1].message.contains("eth0 still sends ICMP redirects") && f[1].fix.as_deref() == Some(FIX));
        assert_eq!(
            f[2].message,
            format!("{} of {} settings match", KEYS.len(), KEYS.len()),
            "not \"all match\" while an interface is open"
        );
        assert!(render_show(&s).contains("net.ipv4.conf.eth0.send_redirects = "), "{}", render_show(&s));
        // without pattern support sq cannot fix it: say what to do instead
        s.globs = false;
        let f = review(&s);
        assert!(
            f[0].fix.is_none() && f[0].details[0].contains("add \"net.ipv6.conf.eth0.accept_redirects = 0\" to a file in /etc/sysctl.d/")
        );
        s.globs = true;
        // left out of the drop-in (a router keeps sending redirects): not reported
        let keep: Vec<&str> = KEYS.iter().copied().filter(|k| !k.ends_with("send_redirects")).collect();
        s.dropin = Some(render_dropin(&keep, &BTreeMap::new(), true));
        assert_eq!(s.gaps_in(&keep).len(), 1);
        assert!(!review(&s).iter().any(|x| x.message.contains("send_redirects")), "{:?}", review(&s));
        // while all itself differs, its own finding covers the interfaces
        let mut s = state(&[("net.ipv6.conf.all.accept_redirects", "1")]);
        s.ifaces = vec![gap("net.ipv6.conf.eth0.accept_redirects", "net.ipv6.conf.all.accept_redirects")];
        assert!(!review(&s).iter().any(|x| x.message.contains("eth0")), "{:?}", review(&s));
    }

    #[test]
    fn test_dropin_patterns_versions_and_boot_findings() {
        let out = render_dropin(KEYS, &BTreeMap::new(), true);
        for pattern in
            ["-net.ipv4.conf.*.accept_redirects = 0", "-net.ipv6.conf.*.accept_redirects = 0", "-net.ipv4.conf.*.send_redirects = 0"]
        {
            assert!(out.lines().any(|l| l == pattern), "{} missing in {}", pattern, out);
        }
        assert_eq!(out.matches('*').count(), 3, "{}", out);
        // the file sq writes reads back as its own keys, patterns included, and never as left out
        let read = parse_sysctl_files(&[(DROPIN_PATH.to_string(), out.clone())]);
        assert_eq!(read.len(), KEYS.len());
        assert!(read.values().zip(RECOMMENDED).all(|(st, _)| st.source == DROPIN_PATH));
        // no pattern support, or one half of a kind left out: no pattern for it
        assert!(!render_dropin(KEYS, &BTreeMap::new(), false).contains('*'));
        let keep: Vec<&str> = KEYS.iter().copied().filter(|k| *k != "net.ipv4.conf.default.send_redirects").collect();
        let out = render_dropin(&keep, &BTreeMap::new(), true);
        assert!(!out.contains("*.send_redirects") && out.contains("*.accept_redirects"), "{}", out);

        assert_eq!(first_version("sysctl from procps-ng 4.0.2"), Some((4, 0, 2)));
        assert_eq!(first_version("systemd 252 (252.39-1~deb12u2)"), Some((252, 0, 0)));
        assert_eq!(first_version("sysctl from procps-ng 3.3.17"), Some((3, 3, 17)));
        assert!(first_version("sysctl from procps-ng 3.3.16").is_some_and(|v| v < (3, 3, 17)));

        // pattern lines: systemd-sysctl reads them at boot from 247 on; sysctl -p only from procps 4.0 on
        let loader = Some("/lib/systemd/systemd-sysctl");
        assert_eq!(pattern_support(Some((4, 0, 2)), Some((252, 0, 0)), loader), (true, None), "Debian 12: sysctl -p");
        assert_eq!(
            pattern_support(Some((3, 3, 17)), Some((247, 0, 0)), loader),
            (true, Some("/lib/systemd/systemd-sysctl".to_string())),
            "Debian 11: procps 3.3.17 takes * literally, so systemd-sysctl applies the file"
        );
        assert_eq!(pattern_support(Some((3, 3, 17)), Some((247, 0, 0)), None), (false, None));
        assert_eq!(pattern_support(Some((4, 0, 2)), Some((245, 0, 0)), loader), (false, None), "the boot loader decides");
        assert_eq!(pattern_support(None, None, None), (false, None));
        assert_eq!(apply_cmd(None), format!("sysctl -p {}", DROPIN_PATH));
        assert_eq!(apply_cmd(loader), format!("/lib/systemd/systemd-sysctl {}", DROPIN_PATH));
        // the Debian 11 output: every applied setting echoed, then the real errors
        let out = "net.ipv4.tcp_syncookies = 1\nkernel.kptr_restrict = 1\n\
                   sysctl: cannot stat /proc/sys/net/ipv4/conf/*/accept_redirects: No such file or directory\n";
        assert_eq!(apply_errors(out), "sysctl: cannot stat /proc/sys/net/ipv4/conf/*/accept_redirects: No such file or directory");
        assert_eq!(
            apply_errors("Couldn't write '1' to 'kernel/kptr_restrict': Permission denied\n"),
            "Couldn't write '1' to 'kernel/kptr_restrict': Permission denied"
        );
        assert_eq!(first_version("BusyBox multi-call binary"), None);

        // /etc/sysctl.conf that nothing reads at boot
        let mut s = state(&[]);
        s.orphan_conf = ["vm.swappiness", "net.ipv4.ip_forward", "fs.file-max", "kernel.sysrq", "vm.overcommit_memory"]
            .iter()
            .map(|k| k.to_string())
            .collect();
        let f = review(&s);
        let orphan = f.iter().find(|x| x.message.starts_with("/etc/sysctl.conf has 5 setting(s) that nothing applies at boot")).unwrap();
        assert_eq!(orphan.level, sys::Level::Warn);
        assert!(orphan.message.ends_with("vm.swappiness, net.ipv4.ip_forward, fs.file-max, kernel.sysrq, … (+1)"), "{}", orphan.message);
        assert!(orphan.details[1].contains("sudo mv /etc/sysctl.conf /etc/sysctl.d/99-local.conf"));

        // apport owns suid_dumpable: reported, not as something sq's file could fix
        let mut s = state(&[("fs.suid_dumpable", "2")]);
        assert_eq!(review(&s)[0].level, sys::Level::Warn);
        s.apport = true;
        let f = review(&s);
        assert_eq!(f[0].level, sys::Level::Info);
        assert!(f[0].message.contains("set by apport") && f[0].fix.is_none() && f[0].details[0].contains("systemctl disable --now apport"));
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
        s.dropin = Some(render_dropin(&keep, &BTreeMap::new(), true));
        let f = review(&s);
        assert_eq!(f[0].level, sys::Level::Info);
        assert!(f[0].message.contains("left out of"));
        assert_eq!(sys::worst_level(&f), sys::Level::Info);
    }

    #[test]
    fn test_review_boot_override() {
        let mut s = state(&[]);
        s.dropin = Some(render_dropin(KEYS, &BTreeMap::new(), true));
        s.sources.insert("fs.suid_dumpable".into(), Setting { value: "2".into(), source: "/usr/lib/sysctl.d/50-coredump.conf".into() });
        let f = review(&s);
        assert!(f.iter().any(|x| x.level == sys::Level::Warn && x.message.contains("50-coredump.conf overrides")), "{:?}", f);
    }

    #[test]
    fn test_render_dropin_and_excluded_default() {
        let out = render_dropin(&["kernel.kptr_restrict", "fs.suid_dumpable"], &BTreeMap::new(), true);
        assert!(out.starts_with("# managed by sq"));
        assert!(out.contains("kernel.kptr_restrict = 1\n") && out.contains("fs.suid_dumpable = 0\n"));
        assert!(!out.contains("tcp_syncookies") && !out.contains('*'), "no per-interface kind, no pattern line");

        let mut s = state(&[]);
        assert_eq!(excluded_in_dropin(&s), "-");
        let keep: Vec<&str> = KEYS.iter().copied().filter(|k| *k != "kernel.yama.ptrace_scope").collect();
        s.dropin = Some(render_dropin(&keep, &BTreeMap::new(), true));
        assert_eq!(excluded_in_dropin(&s), "kernel.yama.ptrace_scope");
    }
}

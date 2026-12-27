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
//! The recommended set is safe for servers that run Docker or a VPN: it never touches `rp_filter` or `ip_forward`.
//! `update` writes `/etc/sysctl.d/90-sq-hardening.conf` and applies it with `sysctl -p`, or with systemd-sysctl where
//! procps is older than 4.0 and would take the file's pattern lines literally.
//!
//! These rules keep the picture honest:
//! - a value stricter than the recommended one (`kptr_restrict = 2`) matches, and sq never loosens it;
//! - `conf.all` / `conf.default` do not reach every interface that already exists, so the interfaces are read too and
//!   the drop-in sets them with a pattern line (`net.ipv6.conf.*.accept_redirects`);
//! - "set by" follows what really runs at boot: systemd-sysctl (a key named outright beats a pattern, whatever the
//!   order; `/etc/sysctl.conf` counts only through its `99-sysctl.conf` link), then ufw's own sysctl file;
//! - a value is only fine when it is right now AND after the next start: both are compared, for every key;
//! - a distribution's default that is merely not the strictest choice is one gray line, not a warning per key.
//!
//! `net.ipv4.ip_forward` is a case of its own: containers and VPNs have no network without it, Docker switches it on
//! only when it starts, and one file in /etc/sysctl.d with a 0 takes it away again. sq reports that when something on
//! this server needs forwarding, offers a file that keeps it on, and never switches it off.
//!
//! The topic also reports whether AppArmor, the kernel's confinement layer, is on (see `apparmor.rs`): read only.

use super::apparmor::{self, AppArmor};
use super::history;
use super::sys::{self, Finding, PromptSpec, ValueKind};
use crate::{color, util};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::Path;

pub const DROPIN_PATH: &str = "/etc/sysctl.d/90-sq-hardening.conf";
/// Keeps `net.ipv4.ip_forward` on. A file of its own: it is not hardening, and deleting one leaves the other alone.
pub const FORWARD_PATH: &str = "/etc/sysctl.d/99-sq-forward.conf";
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
    "dev.tty.ldisc_autoload",
    "kernel.panic",
];

/// Version of the recommended set, written into sq's file: a server whose file is older is asked for the settings that
/// came later, not again for the ones its admin left out. A file without the line is from version 1.
const SET_VERSION: u32 = 2;
/// Settings that joined the set after version 1.
const ADDED: &[(&str, u32)] = &[("dev.tty.ldisc_autoload", 2), ("kernel.panic", 2)];
const SET_LINE: &str = "# sq set ";
/// Settings the kernel itself starts with a looser value: one that is right although no file sets it was set by hand
/// (`sysctl -w`, or a file that has been deleted since), and is gone after the next start.
const LOOSE_BY_DEFAULT: &[&str] = &[
    "net.ipv4.conf.all.accept_redirects",
    "net.ipv4.conf.default.accept_redirects",
    "net.ipv6.conf.all.accept_redirects",
    "net.ipv6.conf.default.accept_redirects",
    "net.ipv4.conf.all.send_redirects",
    "net.ipv4.conf.default.send_redirects",
    "kernel.kptr_restrict",
    TRACE_KEY,
    LDISC_KEY,
    PANIC_KEY,
];
const LDISC_KEY: &str = "dev.tty.ldisc_autoload";
const TRACE_KEY: &str = "kernel.yama.ptrace_scope";
const PANIC_KEY: &str = "kernel.panic";
/// Ubuntu's crash reporter sets this one to 2 every time it starts.
const APPORT_KEY: &str = "fs.suid_dumpable";
const CMDLINE: &str = "the kernel command line";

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
    ("dev.tty.ldisc_autoload", "0", "only root loads drivers for old serial lines"),
    ("kernel.panic", "10", "restart after a kernel crash instead of hanging"),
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

static LDISC_AUTOLOAD: Explain = Explain {
    does: "a normal user can no longer make the kernel load a line discipline, a driver for serial lines (old modems, \
           radio links), just by asking for it on a terminal; root still can",
    why: "almost no server uses these old drivers, and several kernel holes that turn a normal user into root were in \
          them (e.g. CVE-2017-2636): any user, and any hacked web app, could load the faulty one first",
    breaks: "nothing on the server itself: programs that need one (pppd, slattach, ldattach) run as root there. A \
             container has fewer rights than root: a pppd in it can't load its driver (ppp_async) any more after the \
             next start, unless a file in /etc/modules-load.d loads it",
    skip_if: Some("a container here runs pppd (a VPN client or server that needs /dev/ppp)"),
};
static KERNEL_PANIC: Explain = Explain {
    does: "10 seconds after a kernel crash (a panic) the server restarts by itself; with 0 it hangs until somebody \
           resets it",
    why: "a server that hangs stays offline until you notice and open the provider's console; after a restart its \
          services come back by themselves",
    breaks: "the crash message stays on the console for 10 seconds only, and a server that crashes at every start \
             restarts again and again. A smaller kernel error (an oops) still doesn't restart it, unless \
             kernel.panic_on_oops is 1",
    skip_if: Some("you want a crashed server to stay as it is, to read the crash on its console"),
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
        "ldisc_autoload" => &LDISC_AUTOLOAD,
        "panic" => &KERNEL_PANIC,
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
/// a negative IPv6 `accept_source_route` accepts no routing header at all. `kernel.panic`: every value but 0 restarts
/// the server (after that many seconds, a negative one at once).
pub fn satisfies(key: &str, current: &str, want: &str) -> bool {
    if current == want {
        return true;
    }
    let n = current.parse::<i64>().ok();
    match key {
        "kernel.kptr_restrict" | "net.ipv4.tcp_syncookies" => n == Some(2),
        "kernel.yama.ptrace_scope" => matches!(n, Some(2 | 3)),
        "kernel.panic" => n.is_some_and(|v| v != 0),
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
const SYSCTL_CONF: &str = "/etc/sysctl.conf";

/// `net.ipv4.conf.eth0/100.rp_filter` ↔ `net/ipv4/conf/eth0.100/rp_filter`.
fn swap_separators(name: &str) -> String {
    name.chars()
        .map(|c| match c {
            '.' => '/',
            '/' => '.',
            c => c,
        })
        .collect()
}

/// The path of a setting below /proc/sys, read the way systemd and procps do: the first separator decides which of the
/// two spellings it is. A dot in an interface name (`eth0.100`, a VLAN) is written as a slash in the dotted one, because
/// it is no separator there.
fn key_path(name: &str) -> String {
    let dotted = name.find(['.', '/']).is_some_and(|i| name[i..].starts_with('.'));
    let path = if dotted { swap_separators(name) } else { name.to_string() };
    path.split('/').filter(|c| !c.is_empty() && *c != ".").collect::<Vec<_>>().join("/")
}

fn proc_path(key: &str) -> String {
    format!("/proc/sys/{}", key_path(key))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    pub value: String,
    pub source: String,
}

/// One line of a sysctl file: (path below /proc/sys, value). `-key` without a value (`None`) takes the key out of every
/// pattern; a `-` in front of an assignment only means "ignore errors". Anything else without `=` is a syntax error.
fn parse_line(line: &str) -> Option<(String, Option<String>)> {
    let t = line.trim();
    if t.is_empty() || t.starts_with(['#', ';']) {
        return None;
    }
    let (name, value) = match t.split_once('=') {
        Some((name, value)) => (name.strip_prefix('-').unwrap_or(name), Some(value.trim().to_string())),
        None => (t.strip_prefix('-')?, None),
    };
    let path = key_path(name.trim());
    (!path.is_empty()).then_some((path, value))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Assignment {
    /// Path below /proc/sys, or a pattern (`net/ipv4/conf/*/rp_filter`).
    path: String,
    value: Option<String>,
    source: String,
}

/// What a loader makes of the files, in the order it writes the values. A pattern skips every key that a line names
/// outright, whatever the order.
struct BootConfig(Vec<Assignment>);

impl BootConfig {
    /// `sysctl --system` (procps): every line in turn.
    fn in_order(files: &[(String, String)]) -> Self {
        let lines = files.iter().flat_map(|(source, content)| content.lines().filter_map(parse_line).map(move |line| (line, source)));
        BootConfig(lines.map(|((path, value), source)| Assignment { path, value, source: source.clone() }).collect())
    }

    /// systemd-sysctl, at every start: it reads all files first. A key that is set again to something else moves to the
    /// end, the same value again changes nothing.
    fn read(files: &[(String, String)]) -> Self {
        let mut all: Vec<Assignment> = Vec::new();
        for a in Self::in_order(files).0 {
            match all.iter().position(|b| b.path == a.path) {
                // the later file is the one to name: it sets the value whatever the earlier one says
                Some(i) if all[i].value == a.value => all[i].source = a.source,
                Some(i) => {
                    all.remove(i);
                    all.push(a);
                }
                None => all.push(a),
            }
        }
        BootConfig(all)
    }

    /// The last value written to a kernel setting, given all the paths it has. Only the first word counts: these are
    /// numbers, and the kernel ignores what follows (`1  # for Docker`).
    fn last_write(&self, paths: &[&str]) -> Option<Setting> {
        let named = |path: &str| self.0.iter().any(|a| a.path == path);
        let sets = |a: &Assignment, path: &str| {
            if a.path.contains(['*', '?', '[']) { !named(path) && sys::glob_path_match(&a.path, path) } else { a.path == path }
        };
        self.0.iter().rev().find(|a| a.value.is_some() && paths.iter().any(|p| sets(a, p))).map(|a| Setting {
            value: a.value.as_deref().unwrap_or("").split_whitespace().next().unwrap_or("").to_string(),
            source: a.source.clone(),
        })
    }

    fn setting(&self, key: &str) -> Option<Setting> {
        self.last_write(&[&key_path(key)])
    }
}

/// The value each key of the recommended set gets from sysctl config files read in boot order, the way
/// systemd-sysctl applies them.
pub fn parse_sysctl_files(files: &[(String, String)]) -> BTreeMap<String, Setting> {
    let boot = BootConfig::read(files);
    KEYS.iter().filter_map(|k| boot.setting(k).map(|st| (k.to_string(), st))).collect()
}

/// The settings (keys) of a sysctl file: every line that is not a comment.
pub fn settings_in(content: &str) -> Vec<String> {
    content.lines().filter_map(parse_line).filter(|(_, value)| value.is_some()).map(|(path, _)| swap_separators(&path)).collect()
}

/// `files` with sq's file in its place, sorted by file name as at boot: what the next start would set with it.
fn with_file(files: &[(String, String)], path: &str, content: &str) -> Vec<(String, String)> {
    let name = |p: &str| p.rsplit('/').next().unwrap_or(p).to_string();
    let mut all: Vec<(String, String)> = files.iter().filter(|(p, _)| name(p) != name(path)).cloned().collect();
    let at = all.iter().position(|(p, _)| name(p) > name(path)).unwrap_or(all.len());
    all.insert(at, (path.to_string(), content.to_string()));
    all
}

fn ufw_enabled() -> bool {
    sys::read_text("/etc/ufw/ufw.conf").is_ok_and(|c| {
        c.lines().any(|l| l.trim().strip_prefix("ENABLED=").is_some_and(|v| v.trim_matches('"').eq_ignore_ascii_case("yes")))
    })
}

/// `KEY=value` from /etc/default/ufw.
fn ufw_default(key: &str) -> Option<String> {
    let content = sys::read_text("/etc/default/ufw").ok()?;
    let value = content.lines().filter_map(|l| l.trim().strip_prefix(key)?.strip_prefix('=')).next_back()?;
    Some(value.trim().trim_matches('"').trim_matches('\'').to_string())
}

/// ufw applies its own sysctl file every time it starts (`IPT_SYSCTL` in /etc/default/ufw), after systemd-sysctl: its
/// values are the last word at boot. `None` when ufw is not enabled or the file is switched off.
fn ufw_sysctl_file() -> Option<(String, String)> {
    if !ufw_enabled() {
        return None;
    }
    let path = ufw_default("IPT_SYSCTL").unwrap_or_else(|| "/etc/ufw/sysctl.conf".to_string());
    if path.is_empty() {
        return None;
    }
    sys::read_text(&path).ok().map(|c| (path, c))
}

/// Whether systemd started this system. Without it, an init script runs `sysctl --system`, which reads
/// /etc/sysctl.conf too.
fn systemd_runs() -> bool {
    Path::new("/run/systemd/system").is_dir()
}

/// /etc/sysctl.conf is among these files, under its own name or through a link (`99-sysctl.conf`).
fn reads_sysctl_conf(files: &[(String, String)]) -> bool {
    let canonical = |p: &str| std::fs::canonicalize(p).map(|c| c.to_string_lossy().to_string()).unwrap_or_else(|_| p.to_string());
    let target = canonical(SYSCTL_CONF);
    files.iter().any(|(path, _)| canonical(path) == target)
}

/// Settings in `/etc/sysctl.conf` that nothing applies at boot: systemd-sysctl only reads the file through a link in
/// a sysctl.d directory (`99-sysctl.conf`), which Debian 13 no longer has.
fn orphan_sysctl_conf(read_at_boot: &[(String, String)]) -> Vec<String> {
    if !systemd_runs() || reads_sysctl_conf(read_at_boot) {
        return Vec::new();
    }
    sys::read_text(SYSCTL_CONF).map(|c| settings_in(&c)).unwrap_or_default()
}

/// What sysctl files read in boot order set `key` to: (value, the file it is in).
pub fn boot_setting(key: &str, files: &[(String, String)]) -> Option<(String, String)> {
    BootConfig::read(files).setting(key).map(|st| (st.value, st.source))
}

/// The sysctl.d files systemd-sysctl reads at boot, in its order: (path, content).
pub fn boot_files() -> Vec<(String, String)> {
    config_files().0
}

/// sysctl.d files in boot order (by file name, `/etc` wins over `/usr/lib`), and the ones only root can read when sq
/// could not.
fn config_files() -> (Vec<(String, String)>, Vec<String>) {
    let mut by_name: BTreeMap<String, String> = BTreeMap::new();
    for dir in SYSCTL_DIRS.iter().rev() {
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            // systemd skips hidden files
            if name.ends_with(".conf") && !name.starts_with('.') {
                by_name.insert(name, e.path().to_string_lossy().to_string());
            }
        }
    }
    let (mut files, mut unread) = (Vec::new(), Vec::new());
    for path in by_name.into_values() {
        match std::fs::read(&path) {
            Ok(bytes) => files.push((path, String::from_utf8_lossy(&bytes).to_string())),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => match sys::read_file_maybe_root(&path) {
                Some(content) => files.push((path, content)),
                None => unread.push(path),
            },
            // a link to a file that is gone is skipped at boot too
            Err(_) => {}
        }
    }
    if !systemd_runs()
        && !reads_sysctl_conf(&files)
        && let Ok(content) = sys::read_text(SYSCTL_CONF)
    {
        files.push((SYSCTL_CONF.to_string(), content));
    }
    (files, unread)
}

/// An interface that is still open for what a setting closes, although `all` / `default` look hardened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IfaceGap {
    /// `net.ipv6.conf.eth0.accept_redirects`, for a VLAN `net.ipv6.conf.eth0/100.accept_redirects`.
    pub key: String,
    pub iface: String,
    /// The `all` key of the kind it belongs to.
    pub kind: &'static str,
}

/// The interfaces to check: everything but loopback and the bridges / veth pairs of container tooling.
pub fn external_ifaces(names: &[String]) -> Vec<String> {
    names.iter().filter(|n| *n != "all" && *n != "default" && !INTERNAL_IFACES.iter().any(|p| n.starts_with(p))).cloned().collect()
}

/// `net.ipv4.conf.eth0/100.forwarding`: the setting of one interface, spelled so that `eth0.100` stays one name.
fn iface_key(family: &str, iface: &str, leaf: &str) -> String {
    format!("net.{}.conf.{}.{}", family, iface.replace('.', "/"), leaf)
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
    let v4 = |name: &str, leaf: &str| iface_key("ipv4", name, leaf);
    let v6 = |name: &str, leaf: &str| iface_key("ipv6", name, leaf);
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

// ---------------------------------------------------------------------------------------------------------------------
// Forwarding: net.ipv4.ip_forward
// ---------------------------------------------------------------------------------------------------------------------

const FORWARD_KEY: &str = "net.ipv4.ip_forward";
/// Both names of the one kernel variable: whichever is written last counts.
const FORWARD_PATHS: &[&str] = &["net/ipv4/ip_forward", "net/ipv4/conf/all/forwarding"];

/// A network interface as /sys and /proc show it; no root needed.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Link {
    pub name: String,
    /// `DEVTYPE` of its uevent file: `bridge`, `wireguard`, `vlan`, `bond`; most interfaces have none.
    pub kind: String,
    /// It has an IPv4 address (seen by its route).
    pub ipv4: bool,
    /// What is plugged into a bridge: (interface, it leads out of this server: a network card, a VLAN or bond on one).
    pub members: Vec<(String, bool)>,
}

/// Something on this server that passes packets on from one network to another: without forwarding it is cut off.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Router {
    /// `Docker containers (docker0, br-1a2b3c4d5e6f)`, `WireGuard (wg0)`.
    pub name: String,
    /// The program that switches forwarding on each time it starts: then nothing has to be saved in a file.
    pub switched_on_by: Option<&'static str>,
}

/// Who plugs guests into a bridge of this name, and what switches forwarding on for them.
fn bridge_owner(name: &str) -> (&'static str, Option<&'static str>) {
    let network = name.strip_prefix("br-").is_some_and(|id| id.len() == 12 && id.chars().all(|c| c.is_ascii_hexdigit()));
    let starts = |prefixes: &[&str]| prefixes.iter().any(|p| name.starts_with(p));
    if network || starts(&["docker"]) {
        ("Docker containers", Some("Docker"))
    } else if starts(&["podman", "cni-podman"]) {
        ("Podman containers", Some("Podman"))
    } else if starts(&["cni", "kube"]) {
        ("Kubernetes pods", Some("Kubernetes"))
    } else if starts(&["virbr"]) {
        ("virtual machines", Some("libvirt"))
    } else if starts(&["lxcbr", "lxdbr", "incusbr"]) {
        ("LXC containers", Some("LXC"))
    } else {
        ("containers or virtual machines", None)
    }
}

/// `docker0, br-1a2b3c4d5e6f, br-…, … (+2)`.
fn name_list(names: &[String]) -> String {
    let shown = names.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
    if names.len() > 3 { format!("{}, … (+{})", shown, names.len() - 3) } else { shown }
}

/// `a`, `a and b`, `a, b and c`.
fn and_list(names: &[&str]) -> String {
    match names.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} and {}", rest.join(", "), last),
        _ => names.concat(),
    }
}

/// Running containers, pods and virtual machines behind a bridge of this server. A bridge with a network card in it
/// connects its members directly, one without an address is no gateway, and an `isolated` one has no way out on
/// purpose: none of them needs forwarding.
fn guest_routers(links: &[Link], isolated: &[String]) -> Vec<Router> {
    let mut found: Vec<(&'static str, Option<&'static str>, Vec<String>)> = Vec::new();
    let mut add = |(what, by): (&'static str, Option<&'static str>), name: &str| match found.iter_mut().find(|(w, ..)| *w == what) {
        Some((.., names)) => names.push(name.to_string()),
        None => found.push((what, by, vec![name.to_string()])),
    };
    for l in links {
        let gateway = l.kind == "bridge" && l.ipv4 && !l.members.is_empty() && !l.members.iter().any(|(_, uplink)| *uplink);
        if gateway && !isolated.contains(&l.name) {
            add(bridge_owner(&l.name), &l.name);
        }
    }
    // Calico and Cilium route every pod by itself, without a bridge
    if let Some(l) = links.iter().find(|l| l.name.starts_with("cali") || l.name == "cilium_host") {
        add(bridge_owner("kube"), &l.name);
    }
    found.into_iter().map(|(what, by, names)| Router { name: format!("{} ({})", what, name_list(&names)), switched_on_by: by }).collect()
}

/// `tailscale debug prefs`: this server offers itself as an exit node or as a way into its own networks.
fn tailscale_router(prefs: &str) -> Option<Router> {
    let prefs: Value = serde_json::from_str(prefs).ok()?;
    let routes: Vec<&str> = prefs["AdvertiseRoutes"].as_array()?.iter().filter_map(Value::as_str).collect();
    if routes.is_empty() || prefs["WantRunning"].as_bool() == Some(false) {
        return None;
    }
    let name = if routes.iter().any(|r| r.ends_with("/0")) { "Tailscale (exit node)" } else { "Tailscale (subnet router)" };
    Some(Router { name: name.to_string(), switched_on_by: None })
}

/// The hooks (`PostUp`) of a wg-quick file. `None`: nothing in them passes packets on to other networks, so this may
/// be a plain tunnel between two machines, which needs no forwarding.
fn wireguard_router(link: &str, hooks: &str) -> Option<Router> {
    let hooks = hooks.to_ascii_lowercase();
    let own = hooks.contains("ip_forward") || hooks.contains("all.forwarding");
    let routes = own || ["forward", "masquerade", "snat", "ufw route"].iter().any(|w| hooks.contains(w));
    routes.then(|| Router { name: format!("WireGuard ({})", link), switched_on_by: own.then_some("wg-quick") })
}

/// Bridges of the Docker networks made with `--internal`, from `docker network inspect`.
fn internal_docker_bridges(json: &str) -> Vec<String> {
    let networks: Vec<Value> = serde_json::from_str(json).unwrap_or_default();
    networks
        .iter()
        .filter(|n| n["Internal"].as_bool() == Some(true))
        .filter_map(|n| match n["Options"]["com.docker.network.bridge.name"].as_str() {
            Some(name) => Some(name.to_string()),
            None => Some(format!("br-{}", n["Id"].as_str()?.get(..12)?)),
        })
        .collect()
}

/// Bridges of libvirt networks without a `<forward>` element, from `grep -H` lines `<file>:<element>`.
fn isolated_libvirt_bridges(out: &str) -> Vec<String> {
    let elements: Vec<(&str, &str)> = out.lines().filter_map(|l| l.split_once(':')).map(|(file, e)| (file, e.trim())).collect();
    elements
        .iter()
        .filter(|(file, e)| e.starts_with("<bridge") && !elements.iter().any(|(f, other)| f == file && other.starts_with("<forward")))
        .filter_map(|(_, e)| e.split_once("name='")?.1.split('\'').next().map(String::from))
        .collect()
}

/// Who has the last word on forwarding: (the file that switches it off, the file that keeps it on at the next start).
/// The files are applied in more than one way. systemd-sysctl reads the sysctl.d directories at every start, and again
/// whenever a package brings a file for /usr/lib/sysctl.d. ufw applies its own file each time it starts or reloads.
/// `sysctl --system`, which many guides tell people to run, reads /etc/sysctl.conf last, linked or not.
fn forward_files(
    files: &[(String, String)],
    sysctl_conf: Option<&str>,
    ufw: Option<&(String, String)>,
) -> (Option<String>, Option<String>) {
    let at_boot = BootConfig::read(files).last_write(FORWARD_PATHS);
    let by_ufw = ufw.and_then(|u| BootConfig::in_order(std::slice::from_ref(u)).last_write(FORWARD_PATHS));
    let mut all = files.to_vec();
    all.extend(sysctl_conf.map(|c| (SYSCTL_CONF.to_string(), c.to_string())));
    let by_hand = BootConfig::in_order(&all).last_write(FORWARD_PATHS);
    let off = [&at_boot, &by_ufw, &by_hand].into_iter().flatten().find(|st| st.value == "0").map(|st| st.source.clone());
    let on = by_ufw.or(at_boot).filter(|st| st.value != "0").map(|st| st.source);
    (off, on)
}

/// `net.ipv4.ip_forward`: what needs it, what it is now, and what the sysctl files make of it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Forward {
    /// The running value; `None` when it could not be read.
    pub now: Option<String>,
    pub routers: Vec<Router>,
    /// WireGuard interfaces that may need it: nothing shows whether their peers go further than this server.
    pub unsure: Vec<String>,
    /// The file that switches it off when the sysctl files are applied.
    pub off_by: Option<String>,
    /// The file that keeps it on at the next start.
    pub on_by: Option<String>,
    /// The file that would still switch it off with sq's own file in place.
    pub blocked_by: Option<String>,
    /// What switches it on at every start, for whatever needs it: a program, or a file that is no sysctl file.
    pub switched_on_by: Option<String>,
    /// ufw is on and drops forwarded packets that no rule allows.
    pub ufw_drops: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ForwardProblem {
    /// Off right now, although something needs it.
    Off,
    /// On now, and a file switches it off.
    FileSaysOff,
    /// On now, and nothing switches it on at the next start.
    NotSaved,
}

impl Forward {
    fn on(&self) -> bool {
        self.now.as_deref().is_some_and(|v| v != "0")
    }

    /// What needs forwarding: `Docker containers (docker0) and WireGuard (wg0)`.
    fn who(&self) -> String {
        and_list(&self.routers.iter().map(|r| r.name.as_str()).collect::<Vec<_>>())
    }

    /// The same without the interfaces: `Docker containers and WireGuard`.
    fn who_short(&self) -> String {
        and_list(&self.routers.iter().map(|r| r.name.split(" (").next().unwrap_or(&r.name)).collect::<Vec<_>>())
    }

    fn problem(&self) -> Option<ForwardProblem> {
        if self.routers.is_empty() || self.now.is_none() {
            None
        } else if !self.on() {
            Some(ForwardProblem::Off)
        } else if self.off_by.is_some() {
            Some(ForwardProblem::FileSaysOff)
        } else if self.on_by.is_none() && self.switched_on_by.is_none() {
            Some(ForwardProblem::NotSaved)
        } else {
            None
        }
    }

    /// The files keep it on already, however they are applied.
    fn saved(&self) -> bool {
        self.off_by.is_none() && self.on_by.is_some()
    }

    /// There is a problem that a file of sq's own solves.
    fn offer(&self) -> bool {
        self.problem().is_some() && !self.saved() && self.blocked_by.is_none()
    }
}

/// `None` without a value to talk about.
fn review_forward(w: &Forward) -> Option<Finding> {
    let now = w.now.as_deref()?;
    let who = w.who_short();
    let docker = w.routers.iter().any(|r| r.switched_on_by == Some("Docker"));
    let switch_on = sys::sudo(&format!("sysctl -w {}=1", FORWARD_KEY));
    let mut details: Vec<String> = vec![format!("needed by {}", w.who())];
    let finding = match w.problem() {
        None => return Some(sys::info(format!("{} = {} ({})", FORWARD_KEY, now, forward_note(w)))),
        Some(ForwardProblem::Off) => {
            details.extend(w.off_by.as_ref().map(|file| format!("switched off by {}", file)));
            if docker {
                details.push("docker ps still says Up: the containers run, but nothing gets in or out".to_string());
            }
            if !w.saved() {
                details.push(format!("to repair it at once: {}", switch_on));
            }
            sys::fail("ip-forward-off", format!("{} is 0: {} cannot reach other networks", FORWARD_KEY, who))
        }
        Some(ForwardProblem::FileSaysOff) => {
            details
                .push("that can happen at any time: a package that brings a sysctl file does it, and so does sysctl --system".to_string());
            if docker {
                details.push("Docker switches it on again only when it starts; until then docker ps goes on saying Up".to_string());
            }
            let file = w.off_by.as_deref().unwrap_or_default();
            sys::warn(
                "ip-forward-boot",
                format!(
                    "{} is 1 now, but {} says 0: once the sysctl files are applied again, {} cannot reach other networks",
                    FORWARD_KEY, file, who
                ),
            )
        }
        Some(ForwardProblem::NotSaved) => sys::warn(
            "ip-forward-not-saved",
            format!("{} is 1 now, but no file keeps it on: after the next start {} cannot reach other networks", FORWARD_KEY, who),
        ),
    };
    let finding = if w.offer() {
        finding.with_fix(FIX)
    } else if let Some(file) = &w.blocked_by {
        details.push(format!("sq's own file could not win against {}: write {} = 1 there, or delete the line", file, FORWARD_KEY));
        finding
    } else {
        // the files are right: something switched it off after they were applied
        finding.with_fix(&switch_on)
    };
    Some(finding.with_details(details.iter().map(|d| color::gray(d)).collect()))
}

/// The state of forwarding when nothing is known to be wrong with it.
fn forward_note(w: &Forward) -> String {
    if !w.routers.is_empty() {
        return match (&w.on_by, &w.switched_on_by) {
            (Some(file), _) => format!("needed by {}; kept on by {}", w.who(), file),
            (None, Some(other)) => format!("needed by {}; {} switches it on at every start", w.who(), other),
            (None, None) => format!("needed by {}", w.who()),
        };
    }
    if !w.on() {
        return if w.unsure.is_empty() {
            "nothing found here that needs it".to_string()
        } else {
            format!("fine unless peers of {} have to reach other networks through this server", name_list(&w.unsure))
        };
    }
    let next = match (&w.off_by, &w.on_by, &w.switched_on_by) {
        (Some(file), ..) => format!("but {} says 0", file),
        (None, None, None) => "but no file keeps it on after the next start".to_string(),
        _ => return "left alone: Docker, Kubernetes and VPNs need it".to_string(),
    };
    if w.unsure.is_empty() {
        format!("{}; nothing found here that needs it", next)
    } else {
        format!("{}: a problem if peers of {} reach other networks through this server", next, name_list(&w.unsure))
    }
}

/// The question of `update`: (does, why, breaks).
fn forward_texts(w: &Forward) -> (String, String, String) {
    let does = format!("this server passes packets on from one network to another. Needed by {}", w.who());
    let why = match (w.problem(), &w.off_by) {
        (Some(ForwardProblem::FileSaysOff), Some(file)) => format!(
            "{} says 0. As soon as the sysctl files are applied again (a package brings one, somebody runs sysctl --system), {} cannot \
             reach other networks anymore",
            file,
            w.who_short()
        ),
        (Some(ForwardProblem::NotSaved), _) => "it is on now, but nothing switches it on after the next start".to_string(),
        _ => format!("it is off right now: {} cannot reach other networks", w.who_short()),
    };
    let breaks = if w.ufw_drops {
        "nothing: ufw still drops forwarded packets that no rule allows"
    } else if w.switched_on_by.as_deref() == Some("Docker") {
        // Docker sets the firewall's FORWARD policy to DROP only when it had to switch forwarding on itself
        "nothing now. After the next start forwarding is on before Docker starts, and Docker then no longer tells the firewall to drop \
         all other forwarded packets: as long as ufw is off, machines on the same network could send packets through this server"
    } else {
        "nothing now. As long as no firewall drops forwarded packets, machines on the same network could send packets through this \
         server"
    };
    (does, why, breaks.to_string())
}

/// `1 (/etc/sysctl.d/60-cloud.conf says 0)`: the current state for the question.
fn forward_state(w: &Forward) -> String {
    let now = w.now.as_deref().unwrap_or("?");
    match &w.off_by {
        Some(file) => format!("{} ({} says 0)", now, file),
        None if w.on_by.is_none() => format!("{} (no file sets it)", now),
        None => now.to_string(),
    }
}

pub fn render_forward_file() -> String {
    format!(
        "# managed by sq: `sq linux sysctl update` writes this file, delete it to revert (after a reboot)\n\
         # keeps forwarding on for containers, virtual machines or a VPN, also when an earlier file says 0\n\
         {} = 1\n",
        FORWARD_KEY
    )
}

fn load_links() -> Vec<Link> {
    const NET: &str = "/sys/class/net";
    let names = |dir: String| -> Vec<String> {
        let mut names: Vec<String> =
            std::fs::read_dir(dir).map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect()).unwrap_or_default();
        names.sort();
        names
    };
    let kind = |name: &str| {
        let uevent = std::fs::read_to_string(format!("{}/{}/uevent", NET, name)).unwrap_or_default();
        uevent.lines().find_map(|l| l.strip_prefix("DEVTYPE=")).unwrap_or("").to_string()
    };
    let leads_out = |name: &str| {
        let device = std::fs::canonicalize(format!("{}/{}", NET, name)).unwrap_or_default();
        !device.starts_with("/sys/devices/virtual") || matches!(kind(name).as_str(), "vlan" | "bond" | "team" | "vxlan")
    };
    let routes = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
    names(NET.to_string())
        .into_iter()
        .map(|name| Link {
            kind: kind(&name),
            ipv4: routes.lines().skip(1).any(|l| l.split_whitespace().next() == Some(&name)),
            members: names(format!("{}/{}/brif", NET, name)).into_iter().map(|m| (m.clone(), leads_out(&m))).collect(),
            name,
        })
        .collect()
}

/// The VPNs that pass packets on, and the WireGuard interfaces for which nothing tells.
fn load_vpn_routers(links: &[Link]) -> (Vec<Router>, Vec<String>) {
    let (mut routers, mut unsure) = (Vec::new(), Vec::new());
    if links.iter().any(|l| l.name.starts_with("tailscale")) && sys::command_exists("tailscale") {
        routers.extend(tailscale_router(&util::exec("timeout 5 tailscale debug prefs 2>/dev/null", false, false).1));
    }
    for l in links.iter().filter(|l| l.kind == "wireguard") {
        // the hooks and nothing else: the file also holds the private key
        let file = util::shell_single_quote(&format!("/etc/wireguard/{}.conf", l.name));
        let hooks = sys::exec_root_noninteractive(&format!("grep -iE '^[[:space:]]*(PreUp|PostUp)[[:space:]]*=' {}", file));
        match wireguard_router(&l.name, &hooks.unwrap_or_default()) {
            Some(r) => routers.push(r),
            None => unsure.push(l.name.clone()),
        }
    }
    let tunnels: Vec<String> =
        links.iter().filter(|l| l.name.starts_with("tun") || l.name.starts_with("tap")).map(|l| l.name.clone()).collect();
    if !tunnels.is_empty() && Path::new("/etc/openvpn").is_dir() {
        // a server that tells its clients to send their traffic, or the traffic for a network behind it, through it
        let cmd = "sh -c 'grep -lsE \"^[[:space:]]*push[[:space:]]+.(redirect-gateway|route )\" /etc/openvpn/*.conf /etc/openvpn/server/*.conf \
                   | grep .'";
        if sys::exec_root_noninteractive(cmd).is_some() {
            routers.push(Router { name: format!("OpenVPN ({})", name_list(&tunnels)), switched_on_by: None });
        }
    }
    (routers, unsure)
}

/// Bridges whose containers or machines are cut off from other networks on purpose.
fn load_isolated_bridges(links: &[Link]) -> Vec<String> {
    let has = |who: &str| links.iter().any(|l| l.kind == "bridge" && bridge_owner(&l.name).0 == who);
    let mut isolated = Vec::new();
    if has("Docker containers") && sys::command_exists("docker") {
        let cmd = "timeout 10 sh -c 'docker network ls -q --filter driver=bridge | xargs docker network inspect'";
        let (is_err, out) = util::exec(&format!("{} 2>/dev/null", cmd), false, false);
        let out = if is_err { sys::exec_root_noninteractive(cmd).unwrap_or_default() } else { out };
        isolated.extend(internal_docker_bridges(&out));
    }
    if has("virtual machines") {
        let cmd = "sh -c 'grep -HE \"<(bridge|forward)\" /etc/libvirt/qemu/networks/*.xml'";
        isolated.extend(isolated_libvirt_bridges(&sys::exec_root_noninteractive(cmd).unwrap_or_default()));
    }
    isolated
}

/// Something other than a sysctl file that switches forwarding on: the network configuration, a unit or a script.
fn forwarding_elsewhere() -> Option<String> {
    let cmd = "grep -lsE '^[^#;]*(ip_forward|IPForward|IPv4Forwarding|IPMasquerade)' /etc/network/interfaces /etc/network/interfaces.d/* \
               /etc/network/if-*.d/* /etc/systemd/networkd.conf /etc/systemd/networkd.conf.d/* /etc/systemd/network/* \
               /etc/systemd/system/*.service /etc/rc.local 2>/dev/null";
    util::exec(cmd, false, false).1.lines().next().map(String::from)
}

fn load_forward(files: &[(String, String)], ufw: Option<&(String, String)>) -> Forward {
    let sysctl_conf = sys::read_text(SYSCTL_CONF).ok();
    let (off_by, on_by) = forward_files(files, sysctl_conf.as_deref(), ufw);
    let with_ours = with_file(files, FORWARD_PATH, &render_forward_file());
    let blocked_by = forward_files(&with_ours, sysctl_conf.as_deref(), ufw).0;
    let ufw_drops = ufw_enabled() && !ufw_default("DEFAULT_FORWARD_POLICY").is_some_and(|p| p.eq_ignore_ascii_case("ACCEPT"));
    let links = load_links();
    let (vpns, unsure) = load_vpn_routers(&links);
    let mut w = Forward { now: read_value(FORWARD_KEY), routers: vpns, unsure, off_by, on_by, blocked_by, ufw_drops, ..Default::default() };
    let on_own = |routers: &[Router]| routers.iter().find_map(|r| r.switched_on_by.map(String::from));
    let mut guests = guest_routers(&links, &[]);
    w.switched_on_by = on_own(&guests).or(on_own(&w.routers));
    if w.switched_on_by.is_none() && w.on() {
        w.switched_on_by = if sys::unit_active("docker.service") { Some("Docker".to_string()) } else { forwarding_elsewhere() };
    }
    // only a problem is worth the question whether the guests want a way out at all
    if !guests.is_empty() && (!w.on() || w.off_by.is_some()) {
        guests = guest_routers(&links, &load_isolated_bridges(&links));
    }
    w.routers.splice(0..0, guests);
    w
}

// ---------------------------------------------------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SysctlState {
    /// Current kernel value per recommended key; `None` when this kernel doesn't have it.
    pub current: BTreeMap<String, Option<String>>,
    /// The value and file each key gets at the next start; a key that no file sets is missing.
    pub sources: BTreeMap<String, Setting>,
    /// The values this kernel starts with by itself, where they are not the usual ones (see `kernel_values`).
    pub built_in: BTreeMap<&'static str, String>,
    pub dropin: Option<String>,
    /// Keys that would still get a looser value with sq's file in place, and the later file that sets it.
    pub blocked: BTreeMap<String, String>,
    pub forward: Forward,
    /// Interfaces that are still open although `all` / `default` are hardened.
    pub ifaces: Vec<IfaceGap>,
    /// The drop-in may carry pattern lines (`net.ipv4.conf.*.…`): systemd-sysctl reads them at boot (systemd ≥ 247), and
    /// sq can apply them now (see `pattern_support`).
    pub globs: bool,
    /// Apply the drop-in with this systemd-sysctl instead of `sysctl -p` (procps < 4.0 reads `*` as a literal name).
    pub loader: Option<String>,
    /// Settings in /etc/sysctl.conf that nothing applies at boot.
    pub orphan_conf: Vec<String>,
    /// sysctl files that only root can read, and sq could not.
    pub unread: Vec<String>,
    /// Ubuntu's crash reporter is running (it owns `kernel.core_pattern`): it sets `fs.suid_dumpable = 2` every time
    /// it starts, after sysctl.d was applied.
    pub apport: bool,
    /// `kernel.panic_on_oops` is on: every kernel error counts as a crash.
    pub panic_on_oops: bool,
    /// pppd's line discipline is loaded: something here uses it.
    pub ppp: bool,
    /// The kind of container this is: everything but `net.*` belongs to its host there.
    pub guest: Option<String>,
    /// The kernel's confinement layer (`None`: not read).
    pub apparmor: Option<AppArmor>,
}

/// The version of the recommended set a drop-in was written from.
fn set_version(dropin: &str) -> u32 {
    let line = dropin.lines().find_map(|l| l.strip_prefix(SET_LINE));
    line.and_then(|v| v.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()).unwrap_or(1)
}

/// The version of the recommended set that brought this key.
fn added_in(key: &str) -> u32 {
    ADDED.iter().find(|(k, _)| *k == key).map(|(_, v)| *v).unwrap_or(1)
}

impl SysctlState {
    /// The keys sq looks at here: this kernel has them, and they are this system's to set.
    fn supported(&self) -> Vec<&'static str> {
        let own = |k: &str| self.guest.is_none() || k.starts_with("net.");
        KEYS.iter().copied().filter(|k| own(k) && matches!(self.current.get(*k), Some(Some(_)))).collect()
    }

    pub fn differing(&self) -> Vec<Diff> {
        let supported = self.supported();
        RECOMMENDED
            .iter()
            .filter(|(k, ..)| supported.contains(k))
            .filter_map(|(k, want, why)| match self.current.get(*k) {
                Some(Some(cur)) if !satisfies(k, cur, want) => Some((*k, cur.clone(), *want, *why)),
                _ => None,
            })
            .collect()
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

    /// The settings in sq's own file; `None` without one.
    fn ours(&self) -> Option<BTreeMap<String, Setting>> {
        self.dropin.as_ref().map(|c| parse_sysctl_files(&[(DROPIN_PATH.to_string(), c.clone())]))
    }

    /// Keys the admin left out of sq's file: missing from it, although the set it was written from had them. A key that
    /// joined the set later is not left out, just not set yet.
    fn left_out(&self) -> Vec<&'static str> {
        let (Some(content), Some(ours)) = (&self.dropin, self.ours()) else {
            return Vec::new();
        };
        let version = set_version(content);
        self.supported().into_iter().filter(|k| !ours.contains_key(*k) && added_in(k) <= version).collect()
    }

    /// The keys to leave out unless the admin says something else: the ones left out before, and with a pppd at work the
    /// one that can stop it (in a container, after the next start).
    fn out_by_default(&self) -> Vec<&'static str> {
        let mut out = self.left_out();
        let open = self.differing().iter().any(|d| d.0 == LDISC_KEY);
        if self.ppp && open && !out.contains(&LDISC_KEY) && self.ours().is_none_or(|o| !o.contains_key(LDISC_KEY)) {
            out.push(LDISC_KEY);
        }
        out
    }

    /// apport is active, and `fs.suid_dumpable` is among the settings sq manages here: whatever it is now, it is 2 again
    /// after the next start.
    fn apport_resets(&self) -> bool {
        self.apport && self.supported().contains(&APPORT_KEY) && !self.left_out().contains(&APPORT_KEY)
    }

    /// Settings that are right now and that no file sets, although the kernel starts with a looser value. A container's
    /// come from its host.
    fn unsaved(&self) -> Vec<&'static str> {
        if self.guest.is_some() || !self.unread.is_empty() {
            return Vec::new();
        }
        let (supported, left_out, differing) = (self.supported(), self.left_out(), self.differing());
        let right_now = |k: &str| supported.contains(&k) && !differing.iter().any(|d| d.0 == k);
        let built_in = |k: &str| self.built_in.get(k).is_some_and(|v| self.current.get(k).is_some_and(|now| now.as_ref() == Some(v)));
        let from_a_file = |k: &str| self.sources.contains_key(k);
        LOOSE_BY_DEFAULT.iter().copied().filter(|k| right_now(k) && !left_out.contains(k) && !from_a_file(k) && !built_in(k)).collect()
    }

    /// A value that opens a real hole. No stock Debian or Ubuntu has one of these, so somebody set it.
    fn is_hole(&self, key: &str, current: &str) -> bool {
        let on = |k: &str| self.current.get(k).is_some_and(|v| v.as_deref().is_some_and(|v| v != "0"));
        match key {
            "net.ipv4.tcp_syncookies" | "net.ipv4.icmp_echo_ignore_broadcasts" => current == "0",
            "fs.protected_hardlinks" | "fs.protected_symlinks" => current == "0",
            // the kernel asks for both: `all` and the interface, which starts with the value of `default`
            "net.ipv4.conf.all.accept_source_route" => on("net.ipv4.conf.default.accept_source_route"),
            // 1: every crash writes a dump, readable by the user who started the program; 2 leaves it to root
            "fs.suid_dumpable" => current == "1",
            // every kernel error stops the server, and nothing starts it again
            "kernel.panic" => self.panic_on_oops,
            _ => false,
        }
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

/// Settings on the kernel command line: `panic=10`, `sysctl.kernel.kptr_restrict=1`. They are in force from the start,
/// until a file says something else.
fn cmdline_settings(cmdline: &str) -> BTreeMap<String, Setting> {
    let mut out = BTreeMap::new();
    for (name, value) in cmdline.split_whitespace().filter_map(|word| word.split_once('=')) {
        let path =
            if name == "panic" { "kernel/panic".to_string() } else { name.strip_prefix("sysctl.").map(key_path).unwrap_or_default() };
        if let Some(key) = KEYS.iter().find(|k| key_path(k) == path) {
            out.insert(key.to_string(), Setting { value: value.to_string(), source: CMDLINE.to_string() });
        }
    }
    out
}

/// The value and file each recommended key gets at the next start: the sysctl.d files, then ufw's own.
fn next_start(files: &[(String, String)], ufw: Option<&(String, String)>) -> BTreeMap<String, Setting> {
    let mut next = parse_sysctl_files(files);
    if let Some(ufw) = ufw {
        next.extend(parse_sysctl_files(std::slice::from_ref(ufw)));
    }
    next
}

/// Keys that a file read after sq's would still set to something looser: (key, that file).
fn blocked_keys(files: &[(String, String)], ufw: Option<&(String, String)>) -> BTreeMap<String, String> {
    let with_ours = with_file(files, DROPIN_PATH, &render_dropin(KEYS, &BTreeMap::new(), true));
    let next = next_start(&with_ours, ufw);
    RECOMMENDED
        .iter()
        .filter_map(|(k, want, _)| next.get(*k).filter(|st| !satisfies(k, &st.value, want)).map(|st| (k.to_string(), st.source.clone())))
        .collect()
}

/// What the running kernel sets itself, from its configuration (`/boot/config-7.0.0-48-generic`) and `/proc/version`:
/// Ubuntu 26.04 builds it without the old line disciplines, and only Debian's lets the programs of an account trace each
/// other. Without the configuration nobody knows about the line disciplines: nothing is claimed then.
fn kernel_values(config: &str, version: &str) -> BTreeMap<&'static str, String> {
    let mut own = BTreeMap::new();
    if !config.lines().any(|l| l == "CONFIG_LDISC_AUTOLOAD=y") {
        own.insert(LDISC_KEY, "0".to_string());
    }
    if let Some(seconds) = config.lines().find_map(|l| l.strip_prefix("CONFIG_PANIC_TIMEOUT=")) {
        own.insert(PANIC_KEY, seconds.trim().to_string());
    }
    if !version.contains("debian-kernel@") {
        own.insert(TRACE_KEY, "1".to_string());
    }
    own
}

pub fn load_state() -> SysctlState {
    let (files, unread) = config_files();
    let ufw = ufw_sysctl_file();
    let names: Vec<String> = std::fs::read_dir("/proc/sys/net/ipv4/conf")
        .map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect())
        .unwrap_or_default();
    let mut ifaces = external_ifaces(&names);
    ifaces.sort();
    let (globs, loader) = load_pattern_support();
    let guest = sys::container_guest();
    // a container sees the command line of its host
    let mut sources =
        if guest.is_some() { BTreeMap::new() } else { cmdline_settings(&sys::read_text("/proc/cmdline").unwrap_or_default()) };
    sources.extend(next_start(&files, ufw.as_ref()));
    SysctlState {
        current: KEYS.iter().map(|k| (k.to_string(), read_value(k))).collect(),
        sources,
        built_in: kernel_values(
            &read_value("kernel.osrelease").and_then(|r| sys::read_text(format!("/boot/config-{}", r)).ok()).unwrap_or_default(),
            &sys::read_text("/proc/version").unwrap_or_default(),
        ),
        dropin: sys::read_file_maybe_root(DROPIN_PATH),
        blocked: blocked_keys(&files, ufw.as_ref()),
        forward: load_forward(&files, ufw.as_ref()),
        ifaces: iface_gaps(&ifaces, &read_value),
        globs,
        loader,
        orphan_conf: orphan_sysctl_conf(&files),
        unread,
        apport: read_value("kernel.core_pattern").is_some_and(|p| p.starts_with('|') && p.contains("apport")),
        panic_on_oops: read_value("kernel.panic_on_oops").is_some_and(|v| v != "0"),
        ppp: ["ppp_async", "ppp_synctty"].iter().any(|module| Path::new("/sys/module").join(module).exists()),
        guest,
        apparmor: Some(apparmor::load()),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Rendering & review (pure)
// ---------------------------------------------------------------------------------------------------------------------

pub fn render_show(s: &SysctlState) -> String {
    let mut lines = vec![format!("{} {}", color::bold_green("sysctl"), color::gray("kernel & network hardening"))];
    let supported = s.supported();
    let rows: Vec<Vec<String>> = RECOMMENDED
        .iter()
        .filter(|(k, ..)| s.guest.is_none() || k.starts_with("net."))
        .map(|(k, want, _)| {
            let cur = s.current.get(*k).cloned().flatten();
            let cur_label = match &cur {
                Some(v) if satisfies(k, v, want) => color::green(v),
                Some(v) => color::yellow(v),
                None => color::gray("n/a"),
            };
            let source = match (s.sources.get(*k), &cur) {
                (Some(st), Some(v)) if st.value != *v => {
                    format!("{} {}", color::gray(&st.source), color::yellow(&format!("({} at the next start)", st.value)))
                }
                (Some(st), _) => color::gray(&st.source),
                (None, _) => color::gray("no file"),
            };
            vec![k.to_string(), cur_label, want.to_string(), source]
        })
        .collect();
    lines.extend(sys::table(&["key", "current", "recommended", "set by"], &rows));
    if let Some(kind) = &s.guest {
        lines.push(color::gray(&format!("  kernel.*, fs.* and dev.* belong to the host of this container ({})", kind)));
    } else if supported.is_empty() {
        lines.push(color::gray("  /proc/sys could not be read"));
    }
    if !s.ifaces.is_empty() {
        lines.push(String::new());
        for g in &s.ifaces {
            lines.push(sys::row(
                &g.iface,
                format!("{} = {} {}", g.key, color::yellow("1"), color::gray("(all / default do not reach this interface)")),
            ));
        }
    }
    if let Some(now) = &s.forward.now {
        let note = forward_note(&s.forward);
        let value = match s.forward.problem() {
            None => format!("{} {}", now, color::gray(&format!("({})", note))),
            Some(ForwardProblem::Off) => format!("{} {}", color::red(now), color::gray(&format!("(needed by {})", s.forward.who()))),
            Some(_) => {
                let next = s.forward.off_by.as_ref().map(|f| format!("{} says 0", f)).unwrap_or_else(|| "no file keeps it on".to_string());
                format!("{} {}", color::yellow(now), color::gray(&format!("(needed by {}, but {})", s.forward.who(), next)))
            }
        };
        lines.push(String::new());
        lines.push(sys::row("ip_forward", value));
    }
    if let Some(a) = &s.apparmor {
        lines.push(sys::row("AppArmor", apparmor::label(a)));
    }
    lines.join("\n")
}

/// What to do about a file that is applied after sq's own: sq does not change files it did not write.
fn blocked_hint(file: &str) -> String {
    color::gray(&format!("{} is applied after {}: change or remove the line there", file, DROPIN_PATH))
}

/// The risk and the side effects of a setting, once per kind of key (`all` / `default` share them).
fn explanation(key: &'static str, explained: &mut Vec<&'static Explain>) -> Vec<String> {
    let e = explain(key);
    if explained.iter().any(|x| std::ptr::eq(*x, e)) {
        return Vec::new();
    }
    explained.push(e);
    let mut details = vec![format!("why: {}", e.why), format!("breaks: {}", e.breaks)];
    details.extend(e.skip_if.map(|cond| format!("leave it out (sq linux sysctl update) if {}", cond)));
    details.iter().map(|d| color::gray(d)).collect()
}

/// `accept_redirects (4×), send_redirects (2×), kernel.kptr_restrict`: the network settings without all / default and the
/// family.
fn short_names(keys: &[&'static str]) -> String {
    let mut names: Vec<(&str, usize)> = Vec::new();
    for key in keys {
        let name = if key.starts_with("net.") { key.rsplit('.').next().unwrap_or(key) } else { key };
        match names.iter_mut().find(|(n, _)| *n == name) {
            Some((_, times)) => *times += 1,
            None => names.push((name, 1)),
        }
    }
    // the same setting for IPv4 and IPv6, `all` and `default`: the names have to add up to the count in the line above
    let label = |(name, times): &(&str, usize)| if *times > 1 { format!("{} ({}×)", name, times) } else { name.to_string() };
    names.iter().map(label).collect::<Vec<_>>().join(", ")
}

/// Values that differ now. A warning needs a reason: a hole nobody has by default, or a setting this server's admin
/// asked for (it is in sq's file) that is not active. What is merely not set, as on every fresh system, is one line.
fn review_settings(s: &SysctlState) -> Vec<Finding> {
    let mut f = Vec::new();
    let supported = s.supported();
    if supported.is_empty() {
        f.push(sys::unchecked("the kernel settings could not be read (/proc/sys)"));
        return f;
    }
    let differing = s.differing();
    let ours = s.ours();
    let left_out = s.left_out();
    let mut explained: Vec<&'static Explain> = Vec::new();
    let (mut unset, mut skipped, mut by_hand): (Vec<&Diff>, Vec<&Diff>, Vec<&Diff>) = (Vec::new(), Vec::new(), Vec::new());
    let apport_off = || vec![color::gray(&format!("to keep 0, switch apport off: {}", sys::sudo("systemctl disable --now apport")))];
    let mut noted = 0;
    for d in &differing {
        let (k, cur, want, why) = d;
        if left_out.contains(k) {
            skipped.push(d);
            continue;
        }
        if *k == APPORT_KEY && s.apport {
            // apport writes 2 each time it starts: sq's file cannot hold 0 against it
            noted += 1;
            f.push(
                sys::info(format!("{} = {} → {}: {} (set by apport, Ubuntu's crash reporter, every time it starts)", k, cur, want, why))
                    .with_details(apport_off()),
            );
            continue;
        }
        let own = ours.as_ref().and_then(|o| o.get(*k)).map(|st| st.value.as_str());
        let edited = own.filter(|v| !satisfies(k, v, want));
        if edited.is_some() && !s.is_hole(k, cur) {
            by_hand.push(d);
            continue;
        }
        let asked_for = own.is_some();
        if !asked_for && !s.is_hole(k, cur) {
            unset.push(d);
            continue;
        }
        let mut details = Vec::new();
        let source = match (s.blocked.get(*k), asked_for, s.sources.get(*k)) {
            (Some(file), true, _) => format!(", {} overrides {}", file, DROPIN_PATH),
            (None, true, _) => match edited {
                Some(v) => format!(", {} sets {} (edited by hand?)", DROPIN_PATH, v),
                None => format!(", {} sets {}: something changed it after the start", DROPIN_PATH, own.unwrap_or(want)),
            },
            (_, false, Some(st)) => format!(", set by {}", st.source),
            (_, false, None) => String::new(),
        };
        details.extend(explanation(k, &mut explained));
        if *k == "kernel.panic" && s.panic_on_oops {
            details.insert(0, color::gray("kernel.panic_on_oops is 1: every kernel error stops this server, and it stays off"));
        }
        let mut finding = sys::warn(k, format!("{} = {} → {}: {}{}", k, cur, want, why, source));
        match s.blocked.get(*k) {
            Some(file) => details.push(blocked_hint(file)),
            None => finding = finding.with_fix(FIX),
        }
        f.push(finding.with_details(details));
    }

    // interfaces that exist already: `all` / `default` look fine, the interface itself is still open
    let managed: Vec<&str> = KEYS.iter().copied().filter(|k| !left_out.contains(k)).collect();
    let gaps: Vec<&IfaceGap> = s.gaps_in(&managed).into_iter().filter(|g| !differing.iter().any(|d| d.0 == g.kind)).collect();
    for g in &gaps {
        let what = if g.key.ends_with("send_redirects") { "still sends ICMP redirects" } else { "still accepts ICMP redirects" };
        let message = format!("{} = 1: {} {}, all / default do not reach an interface that already exists", g.key, g.iface, what);
        // without sq's file nobody asked for it yet
        let finding = if ours.is_some() { sys::warn(&g.key, message) } else { sys::info(message) };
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

    if !unset.is_empty() {
        let (settings, are) = if unset.len() == 1 { ("setting", "is") } else { ("settings", "are") };
        let newer = if ours.is_some() { "newer " } else { "" };
        f.push(
            sys::info(format!("{} {}hardening {} {} not set: {}", unset.len(), newer, settings, are, FIX))
                .with_details(vec![color::gray(&short_names(&unset.iter().map(|d| d.0).collect::<Vec<_>>()))]),
        );
    }
    if !skipped.is_empty() {
        let list: Vec<String> = skipped.iter().map(|(k, cur, want, _)| format!("{} = {} (recommended {})", k, cur, want)).collect();
        f.push(sys::info(format!("left out of {}: {}", DROPIN_PATH, list.join(", "))));
    }
    if !by_hand.is_empty() {
        let list: Vec<String> = by_hand.iter().map(|(k, cur, want, _)| format!("{} = {} (recommended {})", k, cur, want)).collect();
        f.push(
            sys::info(format!("set by hand in {}: {}", DROPIN_PATH, list.join(", ")))
                .with_details(vec![color::gray(&format!("{} asks about it, and writes the file again", FIX))]),
        );
    }
    // right now, but not after the next start
    let apport_later = s.apport_resets() && !differing.iter().any(|d| d.0 == APPORT_KEY);
    if apport_later {
        let text =
            format!("{} is 0 now, and 2 again after the next start: apport, Ubuntu's crash reporter, sets it when it starts", APPORT_KEY);
        f.push(sys::info(text).with_details(apport_off()));
    }
    let unsaved = s.unsaved();
    if !unsaved.is_empty() {
        let (settings, are, them) = if unsaved.len() == 1 { ("setting", "is", "it") } else { ("settings", "are", "them") };
        let text = format!(
            "{} hardening {} {} right now, but no file sets {}: the next start brings the kernel's own value back: {}",
            unsaved.len(),
            settings,
            are,
            them,
            FIX
        );
        f.push(sys::info(text).with_details(vec![color::gray(&short_names(&unsaved))]));
    }
    if gaps.is_empty() && differing.len() == skipped.len() + by_hand.len() + noted {
        // right now and after the next start: a key that is reported here or by `review_boot` is none of them
        let mut reported: BTreeSet<&str> = differing.iter().map(|d| d.0).chain(unsaved.iter().copied()).collect();
        reported.extend(boot_changes(s).iter().map(|(k, _)| *k));
        reported.extend(apport_later.then_some(APPORT_KEY));
        let matching = supported.iter().filter(|k| !reported.contains(**k)).count();
        let which = if matching == supported.len() { "all" } else { "the other" };
        if matching > 0 {
            f.insert(0, sys::ok(format!("{} {} hardening settings match", which, matching)));
        }
    }
    if let Some(kind) = &s.guest {
        f.push(sys::info(format!("kernel.*, fs.* and dev.* settings belong to the host of this container ({}): not checked here", kind)));
    }
    f
}

fn review_boot(s: &SysctlState) -> Vec<Finding> {
    boot_changes(s).into_iter().map(|(_, finding)| finding).collect()
}

/// Values that are right now and not after the next start: a file read at boot sets something looser.
fn boot_changes(s: &SysctlState) -> Vec<(&'static str, Finding)> {
    let (supported, left_out) = (s.supported(), s.left_out());
    let mut f = Vec::new();
    for (k, want, why) in RECOMMENDED.iter().filter(|(k, ..)| supported.contains(k) && !left_out.contains(k)) {
        let (Some(Some(cur)), Some(next)) = (s.current.get(*k), s.sources.get(*k)) else {
            continue;
        };
        if !satisfies(k, cur, want) || satisfies(k, &next.value, want) {
            continue;
        }
        let finding = sys::warn(
            format!("boot:{}", k),
            format!("{} is {} now, but {} sets it to {} at the next start: {}", k, cur, next.source, next.value, why),
        );
        let finding = match s.blocked.get(*k) {
            Some(file) => finding.with_details(vec![blocked_hint(file)]),
            None => finding.with_fix(FIX),
        };
        f.push((*k, finding));
    }
    f
}

pub fn review(s: &SysctlState) -> Vec<Finding> {
    let (urgent, forward): (Vec<Finding>, Vec<Finding>) = review_forward(&s.forward).into_iter().partition(Finding::is_open);
    let mut f = urgent;
    f.extend(review_settings(s));
    f.extend(review_boot(s));
    if !s.unread.is_empty() {
        f.push(sys::unchecked(format!("what the next start sets is not fully known: {} can only be read by root", s.unread.join(", "))));
    }
    if !s.orphan_conf.is_empty() {
        let shown: Vec<&str> = s.orphan_conf.iter().take(4).map(String::as_str).collect();
        let more =
            if s.orphan_conf.len() > shown.len() { format!(", … (+{})", s.orphan_conf.len() - shown.len()) } else { String::new() };
        f.push(
            sys::warn(
                "sysctl-conf-not-read",
                format!(
                    "/etc/sysctl.conf has {} setting(s) that nothing applies at boot on this system: {}{}",
                    s.orphan_conf.len(),
                    shown.join(", "),
                    more
                ),
            )
            .with_details(vec![
                color::gray(
                    "systemd only reads /etc/sysctl.d/*.conf, and the 99-sysctl.conf link to this file is gone (Debian 13 dropped it)",
                ),
                // -n: a 99-local.conf that is there already stays as it is
                color::gray(&format!(
                    "move the settings where they are read: {}",
                    sys::sudo("mv -n /etc/sysctl.conf /etc/sysctl.d/99-local.conf")
                )),
            ]),
        );
    }
    f.extend(forward);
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
    out.push_str(&format!("{}{}: a later sq asks only for settings that are newer than this\n", SET_LINE, SET_VERSION));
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

/// The default for `--exclude`.
fn excluded_by_default(s: &SysctlState) -> String {
    let out = s.out_by_default();
    if out.is_empty() { "-".to_string() } else { out.join(",") }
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
    sys::prepare_root_reads(opts.has("--no-sudo"));
    util::print(render_show(&load_state()));
}

fn run_review(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &[], sys::REVIEW_FLAGS);
    if opts.help {
        return print_help();
    }
    sys::require_linux(false);
    sys::prepare_root_reads(opts.has("--no-sudo"));
    sys::finish_topic_review("sysctl", collect_review(), &opts);
}

/// The settings `update` asks about. With an older file of sq's: only what is new since then, or what changed. The ones
/// left out before come back when nothing else is open (so a decision can be changed), with "no" as the default.
fn to_ask(differing: &[Diff], left_before: &[&str]) -> Vec<Diff> {
    let open: Vec<Diff> = differing.iter().filter(|d| !left_before.contains(&d.0)).cloned().collect();
    if open.is_empty() { differing.to_vec() } else { open }
}

/// Why `dev.tty.ldisc_autoload` is left out by default.
const PPP_NOTE: &str = "something here uses pppd now (its driver ppp_async is loaded): check that it is not a container";

/// One yes/no question per kind of setting: the keys to leave out, `None` when cancelled. `before` counts the questions
/// asked already.
fn ask_settings(s: &SysctlState, asked: &[Diff], before: usize, total: usize) -> Option<Vec<&'static str>> {
    let left_before = s.left_out();
    let asked_keys: Vec<&str> = asked.iter().map(|d| d.0).collect();
    let mut out: Vec<&'static str> = left_before.iter().copied().filter(|k| !asked_keys.contains(k)).collect();
    for (i, group) in group_differences(asked).iter().enumerate() {
        println!();
        for line in render_group(group, Some((before + i + 1, total))) {
            println!("{}", line);
        }
        let was_left_out = group.iter().all(|d| left_before.contains(&d.0));
        let leave = group.iter().all(|d| s.out_by_default().contains(&d.0));
        if was_left_out {
            println!("    {}", color::gray(&format!("you left this out last time ({})", DROPIN_PATH)));
        } else if leave {
            println!("    {}", color::yellow(PPP_NOTE));
        }
        let yes = sys::ask_yes_no(&format!("  {}", question(group)), !leave)?;
        for (k, cur, want, _) in group.iter() {
            sys::record_answer(k, cur, if yes { want } else { cur });
        }
        if !yes {
            out.extend(group.iter().map(|d| d.0));
        }
    }
    Some(out)
}

/// `--forward`: whether sq writes the file that keeps forwarding on. Asked only when something on this server needs it
/// and the files don't keep it on; `None` when cancelled.
fn choose_forward(w: &Forward, opts: &sys::ActionArgs, ask: bool, number: &str) -> Option<bool> {
    let answer = opts.value("--forward").map(|v| sys::validate_value(ValueKind::Choice(sys::YES_NO), false, v));
    if let Some(Err(e)) = &answer {
        eprintln!("{} --forward: {}", color::bold_red("error:"), e);
        std::process::exit(1);
    }
    if let Some(Ok(v)) = answer {
        if v == "yes" && w.saved() {
            println!("{}", color::gray(&format!("{} is kept on already by {}", FORWARD_KEY, w.on_by.as_deref().unwrap_or("a file"))));
        } else if v == "yes" && w.blocked_by.is_some() {
            let file = w.blocked_by.as_deref().unwrap_or_default();
            println!("{} {} says {} = 0 and is applied after any file of sq's: change it there", color::yellow("⚠"), file, FORWARD_KEY);
        }
        return Some(v == "yes" && !w.saved() && w.blocked_by.is_none());
    }
    if !w.offer() {
        return Some(false);
    }
    let (does, why, breaks) = forward_texts(w);
    let spec = PromptSpec {
        flag: "--forward",
        label: FORWARD_KEY,
        about: &does,
        default: "yes".to_string(),
        kind: ValueKind::Choice(sys::YES_NO),
        now: forward_state(w),
        why: &why,
        breaks: &breaks,
        advice: "yes",
        ..Default::default()
    };
    println!();
    for line in sys::render_question(&spec, number) {
        println!("  {}", line);
    }
    if !ask {
        return Some(true);
    }
    let yes = sys::ask_yes_no(&format!("  keep forwarding on, with {}?", FORWARD_PATH), true)?;
    sys::record_answer(FORWARD_KEY, "", if yes { "kept on" } else { "no" });
    Some(yes)
}

fn run_update(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &["--exclude", "--forward"], &[]);
    if opts.help {
        return print_help();
    }
    let real = sys::require_linux(opts.dry_run);
    let state = if real {
        sys::prepare_root_reads(false);
        load_state()
    } else {
        // macOS preview: pretend every key exists with its recommended value
        SysctlState {
            current: RECOMMENDED.iter().map(|(k, v, _)| (k.to_string(), Some(v.to_string()))).collect(),
            globs: true,
            ..Default::default()
        }
    };

    // apport writes its own value every time it starts: a question about that one would come back after each restart
    let (held, differing): (Vec<Diff>, Vec<Diff>) = state.differing().into_iter().partition(|d| d.0 == APPORT_KEY && state.apport_resets());
    let supported = state.supported().len();
    // keys left out of sq's drop-in last time: asked with "no" as the default, kept out when they aren't asked
    let before = excluded_by_default(&state);
    let left_before = state.left_out();
    let asked = to_ask(&differing, &left_before);
    let quiet = opts.yes || opts.value("--exclude").is_some();

    let forward_open = state.forward.offer() && opts.value("--forward").is_none();
    // nobody to ask, e.g. a dry run from a script: the default answer, the confirmation below stops everything else
    let ask_forward = forward_open && !quiet && sys::stdin_is_terminal();
    let total = if quiet { 0 } else { group_differences(&asked).len() + usize::from(ask_forward) };

    let head = color::bold_green("sysctl");
    let nothing_differs = differing.is_empty() && opts.value("--exclude").is_none();
    if nothing_differs {
        let which = if held.is_empty() { "all" } else { "the other" };
        println!("{}  {} {} settings match the recommended values", head, which, supported - held.len());
    } else if quiet {
        println!("{}  {} of {} settings differ from recommended", head, differing.len(), supported);
    } else if !sys::stdin_is_terminal() {
        eprintln!("{} stdin is not a terminal: pass --exclude <keys|-> or -y to use the default ({})", color::bold_red("error:"), before);
        std::process::exit(1);
    } else {
        println!("{}  {} of {} settings differ from recommended", head, differing.len(), supported);
        if asked.len() < differing.len() {
            let kept: Vec<&str> = differing.iter().filter(|d| !asked.contains(d)).map(|d| d.0).collect();
            println!("{}", color::gray(&format!("left out before, not asked again now: {}", short_names(&kept))));
        }
    }
    if state.apport_resets() {
        let off = sys::sudo("systemctl disable --now apport");
        let text = format!("{} is 2 again each time apport starts, whatever a file says (to keep 0: {})", APPORT_KEY, off);
        println!("{}", color::gray(&text));
    }
    if total > 0 {
        println!("{} {}, Enter = the answer in capitals", total, if total == 1 { "question" } else { "questions" });
    }

    // the network of running containers first, then the hardening
    let number = if ask_forward { format!("[1/{}] ", total) } else { String::new() };
    let Some(keep_forward) = choose_forward(&state.forward, &opts, ask_forward, &number) else {
        return sys::cancelled();
    };
    let excluded: Vec<&str> = if nothing_differs {
        // nothing to decide: keys left out last time stay out
        left_before
    } else if quiet {
        for line in render_differences(&differing) {
            println!("{}", line);
        }
        if opts.value("--exclude").is_none() && before.contains(LDISC_KEY) && !left_before.contains(&LDISC_KEY) {
            println!("    {} left out: {}", color::yellow("⚠"), PPP_NOTE);
        }
        let Some(exclude) = sys::resolve_value(
            &opts,
            &PromptSpec {
                flag: "--exclude",
                label: "leave out",
                about: "keys to skip, comma-separated (they keep their current value)",
                hint: "kernel.yama.ptrace_scope   ('-' = leave out nothing, apply all)",
                default: before,
                kind: ValueKind::Subset(KEYS),
                optional: true,
                ..Default::default()
            },
        ) else {
            return sys::cancelled();
        };
        KEYS.iter().copied().filter(|k| exclude.split(',').any(|x| x == *k)).collect()
    } else {
        match ask_settings(&state, &asked, usize::from(ask_forward), total) {
            Some(out) => out,
            None => return sys::cancelled(),
        }
    };
    sys::print_answers();

    let keys: Vec<&str> = state.supported().into_iter().filter(|k| !excluded.contains(k)).collect();
    let stricter = state.stricter();
    let content = render_dropin(&keys, &stricter, state.globs);
    let pending: Vec<_> = differing.iter().filter(|(k, ..)| keys.contains(k)).collect();
    let gaps = state.gaps_in(&keys);

    let up_to_date = real && state.dropin.as_deref() == Some(content.as_str()) && pending.is_empty() && (gaps.is_empty() || !state.globs);
    if up_to_date {
        println!();
        println!("{} already up to date ({})", color::green("✓"), DROPIN_PATH);
        for g in &gaps {
            println!("{} {} stays 1: this system's sysctl is too old for interface patterns; set it by hand", color::yellow("⚠"), g.key);
        }
    }
    // (file, its content, the command that applies it)
    let mut files: Vec<(&str, String, String)> = Vec::new();
    if keep_forward {
        files.push((FORWARD_PATH, render_forward_file(), format!("sysctl -p {}", FORWARD_PATH)));
    }
    if !up_to_date {
        files.push((DROPIN_PATH, content, apply_cmd(state.loader.as_deref())));
    }
    if files.is_empty() {
        return;
    }

    println!();
    for (path, content, _) in &files {
        println!("will write {}:", color::cyan(path));
        println!("{}", color::gray(&sys::indent(content.trim_end())));
    }
    for (i, (.., apply)) in files.iter().enumerate() {
        println!("{} {}", if i == 0 { "then:" } else { "     " }, color::yellow(&sys::sudo(apply)));
    }
    if !up_to_date {
        if state.loader.is_some() {
            println!(
                "{}",
                color::gray("(systemd-sysctl, the loader that applies the file at boot: this sysctl is too old for its pattern lines)")
            );
        }
        for (k, cur) in keys.iter().filter_map(|k| stricter.get(*k).map(|cur| (k, cur))) {
            let why = if *k == "kernel.panic" { "it restarts the server too" } else { "stricter than the recommended value" };
            println!("{}", color::gray(&format!("{} stays {}: {}, sq keeps it", k, cur, why)));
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
    }
    let ask = if files.len() == 1 { "write this file and apply it now?" } else { "write these files and apply them now?" };
    if !sys::confirm_apply(&opts, ask) {
        return;
    }
    if !sys::sudo_validate() {
        std::process::exit(1);
    }
    if !up_to_date {
        // the values of now, for `sq linux history undo`: taking the file away does not change a running kernel
        for (key, value, ..) in held.iter().chain(pending.iter().copied()).filter(|d| keys.contains(&d.0)) {
            history::after_undo(format!("sysctl -w {}", util::shell_word(&format!("{}={}", key, value))));
        }
        for g in gaps.iter().filter(|_| state.globs) {
            history::after_undo(format!("sysctl -w {}", util::shell_word(&format!("{}=1", g.key))));
        }
    }
    if keep_forward {
        history::stays(format!("{} keeps the value it has now until the next start", FORWARD_KEY));
    }
    for (path, content, apply) in &files {
        if let Err(e) = sys::write_root_file(path, content) {
            eprintln!("{} {}", color::bold_red("error:"), e);
            std::process::exit(1);
        }
        println!("{} wrote {}", color::green("✓"), path);
        let loader_name = if apply.starts_with("sysctl") { "sysctl -p" } else { "systemd-sysctl" };
        history::step(apply);
        let (bad, out) = sys::exec_capture(&sys::sudo(apply));
        history::step_done(!bad);
        if bad {
            eprintln!("{} {} reported errors:\n{}", color::bold_red("error:"), loader_name, sys::indent(&apply_errors(&out)));
            if let Some(kind) = &state.guest {
                eprintln!(
                    "{}",
                    color::gray(&format!("this is a container ({}): its host decides which settings may be changed in here", kind))
                );
            }
            std::process::exit(1);
        }
        // systemd-sysctl skips some failed writes without an error: the values read back below decide
        println!("{}", color::gray(&format!("ran {}, checking the values", loader_name)));
    }

    let after = load_state();
    if keep_forward {
        if after.forward.on() && after.forward.saved() {
            println!("{} {} is on and stays on", color::green("✓"), FORWARD_KEY);
        } else {
            println!("{} {} is {}: see sq linux sysctl review", color::yellow("⚠"), FORWARD_KEY, forward_state(&after.forward));
        }
    }
    if up_to_date {
        return;
    }
    for f in review_boot(&after) {
        println!("{} {}", color::yellow("⚠"), f.message);
    }
    let still: Vec<_> = after.differing().into_iter().filter(|(k, ..)| keys.contains(k)).collect();
    for (k, cur, want, _) in &still {
        println!("{} {} is {} (expected {})", color::yellow("⚠"), k, cur, want);
    }
    let open = after.gaps_in(&keys);
    for g in &open {
        println!(
            "{} {} is still 1 on an interface that already exists: set it by hand ({})",
            color::yellow("⚠"),
            g.key,
            sys::sudo(&format!("sysctl -w {}=0", g.key))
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
  show      (default) each recommended setting: current value, recommended value, the file that sets it
            at the next start; ip_forward and what needs it; whether AppArmor is on
  review    what needs attention: a value that opens a hole, a setting from sq's file that is not active, a
            value that is right now but not after the next start, ip_forward off (or switched off by a file)
            while containers or a VPN need it, AppArmor off or without a profile. Settings that are merely
            not set, as on every fresh server, are one line
  update    explain each difference (what it does, why, what it can break) and ask one yes/no question
            per setting, then write {DROPIN_PATH} and apply it with sysctl -p (with systemd-sysctl
            where sysctl is older than procps 4.0). With a file from an older sq, only new settings are asked

{update_opts}
  --exclude <keys>   skip the questions: comma-separated keys to leave out, e.g. kernel.yama.ptrace_scope;
                     '-' = none (-y: keep the keys left out last time)
  --forward yes|no   keep net.ipv4.ip_forward on with {FORWARD_PATH}. Asked only
                     when something here needs it and the sysctl files don't keep it on (default then: yes)

{common}
  -y, --yes          no prompts: use flag values or defaults and apply without confirmation
  --dry-run          preview the files and stop (also runs on macOS)
  --no-sudo          show / review: don't use sudo; what only root can read is reported as not checked
  -h, --help         show this help message

recommended set: tcp_syncookies, no ICMP redirects (accept/send), no source routing, ignore broadcast
                 pings and bogus ICMP errors, kptr_restrict, dmesg_restrict, yama.ptrace_scope=1,
                 protected hardlinks/symlinks, suid_dumpable=0, tty.ldisc_autoload=0, kernel.panic=10
                 (restart 10 seconds after a kernel crash instead of hanging). rp_filter is left alone
                 (Docker, Kubernetes and VPNs need it).

ip_forward: containers, virtual machines and VPNs have no network without it. Docker switches it on when it
          starts, but a file in /etc/sysctl.d that says 0 takes it away as soon as the files are applied
          again, while docker ps still says Up. sq reports that and never switches forwarding off.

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

    /// The recommended values, which a file of the admin sets, and these ones that no file sets.
    fn state(values: &[(&str, &str)]) -> SysctlState {
        let mut current: BTreeMap<String, Option<String>> =
            RECOMMENDED.iter().map(|(k, v, _)| (k.to_string(), Some(v.to_string()))).collect();
        for (k, v) in values {
            current.insert(k.to_string(), if *v == "n/a" { None } else { Some(v.to_string()) });
        }
        let org = |v: &str| Setting { value: v.to_string(), source: "/etc/sysctl.d/50-org.conf".to_string() };
        let set = RECOMMENDED.iter().filter(|(k, ..)| !values.iter().any(|(own, _)| own == k));
        SysctlState { current, sources: set.map(|(k, v, _)| (k.to_string(), org(v))).collect(), globs: true, ..Default::default() }
    }

    /// Fresh Debian 13: what the kernel and /usr/lib/sysctl.d/50-default.conf leave.
    fn stock() -> SysctlState {
        state(&[
            ("net.ipv4.conf.all.accept_redirects", "1"),
            ("net.ipv4.conf.default.accept_redirects", "1"),
            ("net.ipv6.conf.all.accept_redirects", "1"),
            ("net.ipv6.conf.default.accept_redirects", "1"),
            ("net.ipv4.conf.all.send_redirects", "1"),
            ("net.ipv4.conf.default.send_redirects", "1"),
            ("kernel.kptr_restrict", "0"),
            ("kernel.yama.ptrace_scope", "0"),
            ("dev.tty.ldisc_autoload", "1"),
            ("kernel.panic", "0"),
        ])
    }

    fn file(path: &str, content: &str) -> (String, String) {
        (path.to_string(), content.to_string())
    }

    fn find<'a>(f: &'a [Finding], key: &str) -> &'a Finding {
        f.iter().find(|x| x.key == key).unwrap_or_else(|| panic!("no finding {}: {:#?}", key, f))
    }

    fn text(f: &Finding) -> String {
        format!("{}\n{}", f.message, f.details.join("\n"))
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
            file("/etc/sysctl.d/10-base.conf", "vm.swappiness = 60\n# vm.swappiness = 1\n"),
            file("/etc/sysctl.d/90-sq-memory.conf", "vm.swappiness = 10\n"),
            file("/etc/sysctl.d/99-sysctl.conf", "kernel.sysrq=0\n-vm/swappiness=30\n"),
        ];
        assert_eq!(boot_setting("vm.swappiness", &files), Some(("30".to_string(), "/etc/sysctl.d/99-sysctl.conf".to_string())));
        assert_eq!(boot_setting("vm.swappiness", &files[..2]), Some(("10".to_string(), "/etc/sysctl.d/90-sq-memory.conf".to_string())));
        assert_eq!(boot_setting("vm.overcommit_memory", &files), None);
        // the kernel reads the number and ignores what follows
        let commented = [file("a", "vm.swappiness = 10   # less swapping\n")];
        assert_eq!(boot_setting("vm.swappiness", &commented).map(|(v, _)| v), Some("10".to_string()));
    }

    #[test]
    fn test_keys_match_recommended() {
        assert_eq!(KEYS.len(), RECOMMENDED.len());
        for (k, (rk, _, _)) in KEYS.iter().zip(RECOMMENDED) {
            assert_eq!(k, rk);
        }
        assert!(ADDED.iter().all(|(k, v)| KEYS.contains(k) && *v <= SET_VERSION), "a new key needs its version");
        assert_eq!(proc_path("net.ipv4.conf.all.accept_redirects"), "/proc/sys/net/ipv4/conf/all/accept_redirects");
    }

    #[test]
    fn test_names_with_dots_and_slashes() {
        // the first separator decides: these are the two spellings of one setting of the VLAN interface eth0.100
        for name in ["net.ipv4.conf.eth0/100.rp_filter", "net/ipv4/conf/eth0.100/rp_filter", "/net/ipv4//conf/eth0.100/rp_filter"] {
            assert_eq!(key_path(name), "net/ipv4/conf/eth0.100/rp_filter", "{}", name);
        }
        assert_eq!(proc_path("net.ipv4.conf.eth0/100.forwarding"), "/proc/sys/net/ipv4/conf/eth0.100/forwarding");
        assert_eq!(settings_in("net/ipv4/conf/eth0.100/rp_filter = 1\n"), vec!["net.ipv4.conf.eth0/100.rp_filter"]);
        assert_eq!(key_path("vm"), "vm");

        // an interface with a dot is checked like any other, and named so that sysctl accepts the name
        let read = |key: &str| {
            let on = ["/proc/sys/net/ipv4/conf/eth0.100/send_redirects", "/proc/sys/net/ipv4/conf/eth0.100/forwarding"];
            on.contains(&proc_path(key).as_str()).then(|| "1".to_string())
        };
        let gaps = iface_gaps(&external_ifaces(&["eth0.100".to_string(), "veth1.2".to_string()]), &read);
        assert_eq!(gaps.len(), 1, "{:?}", gaps);
        assert_eq!((gaps[0].key.as_str(), gaps[0].iface.as_str()), ("net.ipv4.conf.eth0/100.send_redirects", "eth0.100"));
    }

    #[test]
    fn test_parse_sysctl_files_order_globs_and_slashes() {
        let files = vec![
            file("/usr/lib/sysctl.d/50-default.conf", "net.ipv4.conf.*.accept_redirects = 1\n-fs.protected_hardlinks=1\n"),
            file(DROPIN_PATH, "net.ipv4.conf.all.accept_redirects = 0\n"),
            file("/etc/sysctl.d/99-local.conf", "# c\nnet/ipv4/tcp_syncookies = 0\n"),
        ];
        let m = parse_sysctl_files(&files);
        assert_eq!(m["net.ipv4.conf.all.accept_redirects"].source, DROPIN_PATH, "later file wins");
        assert_eq!(m["net.ipv4.conf.default.accept_redirects"].value, "1", "glob applies to matching keys");
        assert_eq!(m["fs.protected_hardlinks"].value, "1", "leading '-' is ignored");
        assert_eq!(m["net.ipv4.tcp_syncookies"].value, "0", "slash form is normalized");
    }

    #[test]
    fn test_parse_sysctl_files_named_keys_beat_patterns() {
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
        // any restart after a crash is fine, only 0 hangs
        assert!(satisfies("kernel.panic", "60", "10") && satisfies("kernel.panic", "-1", "10") && !satisfies("kernel.panic", "0", "10"));

        let mut s =
            state(&[("kernel.kptr_restrict", "2"), ("kernel.yama.ptrace_scope", "3"), ("net.ipv6.conf.all.accept_source_route", "-1")]);
        let cis = "kernel.kptr_restrict = 2\nkernel.yama.ptrace_scope = 3\nnet.ipv6.conf.all.accept_source_route = -1\n";
        s.sources.extend(next_start(&[file("/etc/sysctl.d/99-cis.conf", cis)], None));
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
        // a later file with a stricter value is no problem
        s.dropin = Some(render_dropin(KEYS, &BTreeMap::new(), true));
        s.sources.insert("kernel.kptr_restrict".into(), Setting { value: "2".into(), source: "/etc/sysctl.d/99-cis.conf".into() });
        assert_eq!(sys::worst_level(&review(&s)), sys::Level::Ok, "{:?}", review(&s));
        s.sources.insert("kernel.kptr_restrict".into(), Setting { value: "0".into(), source: "/etc/sysctl.d/99-cis.conf".into() });
        assert_eq!(
            find(&review(&s), "boot:kernel.kptr_restrict").message,
            "kernel.kptr_restrict is 2 now, but /etc/sysctl.d/99-cis.conf sets it to 0 at the next start: hide kernel addresses from non-root"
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

        // review: a warning once sq's file asked for it, before that one more thing that is merely not set
        let gap = |key: &str, kind: &'static str| IfaceGap { key: key.to_string(), iface: "eth0".to_string(), kind };
        let mut s = state(&[]);
        s.ifaces = vec![
            gap("net.ipv6.conf.eth0.accept_redirects", "net.ipv6.conf.all.accept_redirects"),
            gap("net.ipv4.conf.eth0.send_redirects", "net.ipv4.conf.all.send_redirects"),
        ];
        let f = review(&s);
        assert_eq!(sys::worst_level(&f), sys::Level::Info, "{:?}", f);
        assert!(!f.iter().any(|x| x.message.contains("settings match")), "not \"all match\" while an interface is open");
        s.dropin = Some(render_dropin(KEYS, &BTreeMap::new(), true));
        let f = review(&s);
        let v6 = find(&f, "net.ipv6.conf.eth0.accept_redirects");
        assert_eq!((v6.level, v6.fix.as_deref()), (sys::Level::Warn, Some(FIX)));
        assert!(v6.message.starts_with("net.ipv6.conf.eth0.accept_redirects = 1: eth0 still accepts ICMP redirects"), "{}", v6.message);
        assert!(find(&f, "net.ipv4.conf.eth0.send_redirects").message.contains("eth0 still sends ICMP redirects"));
        assert!(render_show(&s).contains("net.ipv4.conf.eth0.send_redirects = "), "{}", render_show(&s));
        // without pattern support sq cannot fix it: say what to do instead
        s.globs = false;
        let f = review(&s);
        let v6 = find(&f, "net.ipv6.conf.eth0.accept_redirects");
        assert!(
            v6.fix.is_none() && v6.details[0].contains("add \"net.ipv6.conf.eth0.accept_redirects = 0\" to a file in /etc/sysctl.d/"),
            "{:?}",
            v6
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
        let orphan = find(&f, "sysctl-conf-not-read");
        assert_eq!(orphan.level, sys::Level::Warn);
        assert!(orphan.message.starts_with("/etc/sysctl.conf has 5 setting(s) that nothing applies at boot"), "{}", orphan.message);
        assert!(orphan.message.ends_with("vm.swappiness, net.ipv4.ip_forward, fs.file-max, kernel.sysrq, … (+1)"), "{}", orphan.message);
        assert!(orphan.details[1].contains(&sys::sudo("mv -n /etc/sysctl.conf /etc/sysctl.d/99-local.conf")));

        // apport owns suid_dumpable: reported, not as something sq's file could fix
        let mut s = state(&[("fs.suid_dumpable", "2")]);
        s.apport = true;
        s.dropin = Some(render_dropin(KEYS, &BTreeMap::new(), true));
        let f = review(&s);
        assert_eq!(sys::worst_level(&f), sys::Level::Info);
        assert_eq!(f[0].message, format!("the other {} hardening settings match", KEYS.len() - 1));
        assert!(f[1].message.contains("set by apport") && f[1].fix.is_none() && f[1].details[0].contains("systemctl disable --now apport"));
    }

    #[test]
    fn test_defaults_are_one_line_and_holes_are_warnings() {
        // a fresh server: nothing that needs attention, one line that says how to set the rest
        let f = review(&stock());
        assert_eq!(sys::worst_level(&f), sys::Level::Info, "{:#?}", f);
        assert_eq!(f.len(), 1, "one line for all of them: {:#?}", f);
        assert_eq!(f[0].message, "10 hardening settings are not set: sq linux sysctl update");
        // the names add up to the number: four of the ten are the same setting for all / default and IPv4 / IPv6
        let names = "accept_redirects (4×), send_redirects (2×), kernel.kptr_restrict, kernel.yama.ptrace_scope, dev.tty.ldisc_autoload, kernel.panic";
        assert!(f[0].details[0].contains(names), "{:?}", f[0].details);
        assert_eq!(review(&state(&[("kernel.kptr_restrict", "0")]))[0].message, "1 hardening setting is not set: sq linux sysctl update");

        // values no distribution ships: somebody opened a hole
        for (k, v) in [
            ("net.ipv4.tcp_syncookies", "0"),
            ("net.ipv4.icmp_echo_ignore_broadcasts", "0"),
            ("fs.protected_hardlinks", "0"),
            ("fs.protected_symlinks", "0"),
            ("fs.suid_dumpable", "1"),
        ] {
            let mut s = state(&[(k, v)]);
            s.sources.insert(k.into(), Setting { value: v.into(), source: "/etc/sysctl.d/70-tuning.conf".into() });
            let f = review(&s);
            let hole = find(&f, k);
            assert_eq!((hole.level, hole.fix.as_deref()), (sys::Level::Warn, Some(FIX)), "{}", k);
            assert!(hole.message.contains("set by /etc/sysctl.d/70-tuning.conf"), "{}", hole.message);
            assert!(hole.details.iter().any(|d| d.contains("why:")) && hole.details.iter().any(|d| d.contains("breaks:")));
        }
        // 2: root's alone to read; one half of source routing is not enough for the kernel
        assert_eq!(sys::worst_level(&review(&state(&[("fs.suid_dumpable", "2")]))), sys::Level::Info);
        assert_eq!(sys::worst_level(&review(&state(&[("net.ipv4.conf.all.accept_source_route", "1")]))), sys::Level::Info);
        let both = state(&[("net.ipv4.conf.all.accept_source_route", "1"), ("net.ipv4.conf.default.accept_source_route", "1")]);
        assert_eq!(find(&review(&both), "net.ipv4.conf.all.accept_source_route").level, sys::Level::Warn);
        assert!(review(&SysctlState::default())[0].unchecked, "no value could be read: not \"all 0 match\"");
    }

    #[test]
    fn test_kernel_panic_and_panic_on_oops() {
        // hanging after a crash is every distribution's default; with panic_on_oops each kernel error is one
        let mut s = state(&[("kernel.panic", "0")]);
        assert_eq!(sys::worst_level(&review(&s)), sys::Level::Info);
        s.panic_on_oops = true;
        let f = review(&s);
        let panic = find(&f, "kernel.panic");
        assert_eq!(panic.level, sys::Level::Warn);
        assert!(panic.details[0].contains("kernel.panic_on_oops is 1: every kernel error stops this server"), "{:?}", panic);
        let out = render_dropin(KEYS, &BTreeMap::new(), true);
        assert!(out.contains("kernel.panic = 10\n") && !out.contains("panic_on_oops"), "sq leaves panic_on_oops alone: {}", out);
        // a server that restarts after another time keeps it
        let s = state(&[("kernel.panic", "60"), ("dev.tty.ldisc_autoload", "n/a")]);
        assert!(render_dropin(&s.supported(), &s.stricter(), true).contains("kernel.panic = 60\n"));
        assert!(!s.supported().contains(&"dev.tty.ldisc_autoload"), "a kernel without the setting is not asked for it");
    }

    #[test]
    fn test_settings_of_the_file_that_are_not_active() {
        let mut s = state(&[("kernel.kptr_restrict", "0")]);
        s.dropin = Some(render_dropin(KEYS, &BTreeMap::new(), true));
        s.sources.insert("kernel.kptr_restrict".into(), Setting { value: "1".into(), source: DROPIN_PATH.into() });
        let f = review(&s);
        let k = find(&f, "kernel.kptr_restrict");
        assert_eq!((k.level, k.fix.as_deref()), (sys::Level::Warn, Some(FIX)));
        assert!(k.message.contains("something changed it after the start"), "{}", k.message);
        // a later file has the last word: sq's own file cannot fix that, so its command is not offered
        s.sources.insert("kernel.kptr_restrict".into(), Setting { value: "0".into(), source: "/etc/sysctl.d/99-z.conf".into() });
        s.blocked.insert("kernel.kptr_restrict".into(), "/etc/sysctl.d/99-z.conf".into());
        let f = review(&s);
        let k = find(&f, "kernel.kptr_restrict");
        assert!(k.message.contains("/etc/sysctl.d/99-z.conf overrides") && k.fix.is_none(), "{:?}", k);
        assert!(k.details.last().unwrap().contains("change or remove the line there"), "{:?}", k.details);
    }

    #[test]
    fn test_values_that_no_file_keeps() {
        // set with `sysctl -w`, or sq's file deleted: right now, and gone after the next start
        let mut s = state(&[]);
        s.sources.clear();
        let f = review(&s);
        assert_eq!(sys::worst_level(&f), sys::Level::Info);
        assert_eq!(f[0].message, "the other 11 hardening settings match", "{:#?}", f);
        assert_eq!(
            f[1].message,
            "10 hardening settings are right now, but no file sets them: the next start brings the kernel's own value back: sq linux sysctl update"
        );
        assert!(f[1].details[0].contains("accept_redirects (4×), send_redirects (2×), kernel.kptr_restrict"), "{:?}", f[1].details);
        // one from the kernel command line, one left out of sq's file; a container's values come from its host
        s.sources =
            cmdline_settings("BOOT_IMAGE=/vmlinuz root=UUID=1 ro panic=10 sysctl.kernel/kptr_restrict=1 sysctl.vm.swappiness=5 quiet");
        assert_eq!(s.sources.keys().collect::<Vec<_>>(), ["kernel.kptr_restrict", "kernel.panic"]);
        assert_eq!(s.unsaved().len(), 8);
        assert!(render_show(&s).contains(CMDLINE));
        let keep: Vec<&str> = KEYS.iter().copied().filter(|k| *k != "kernel.yama.ptrace_scope").collect();
        s.dropin = Some(render_dropin(&keep, &BTreeMap::new(), true));
        assert_eq!(s.unsaved().len(), 7);
        s.guest = Some("lxc".to_string());
        assert!(s.unsaved().is_empty());
        // the kernel starts with some of them itself: Ubuntu 26.04 without a file of anybody
        let ubuntu = kernel_values("# CONFIG_LDISC_AUTOLOAD is not set\nCONFIG_PANIC_TIMEOUT=0\n", "Linux version 7.0.0 (buildd@lcy02)");
        let mut s = state(&[]);
        s.sources.clear();
        s.built_in = ubuntu;
        assert!(!s.unsaved().contains(&LDISC_KEY) && !s.unsaved().contains(&TRACE_KEY) && s.unsaved().contains(&PANIC_KEY));
        // Debian's starts looser: right now means that somebody set it by hand
        let debian = "CONFIG_LDISC_AUTOLOAD=y\nCONFIG_PANIC_TIMEOUT=10\n";
        s.built_in = kernel_values(debian, "Linux version 6.12.6-amd64 (debian-kernel@lists.debian.org)");
        assert!(s.unsaved().contains(&LDISC_KEY) && s.unsaved().contains(&TRACE_KEY) && !s.unsaved().contains(&PANIC_KEY));
        // a file that only root can read may set them
        let mut s = state(&[]);
        s.sources.clear();
        s.unread = vec!["/etc/sysctl.d/70-private.conf".to_string()];
        assert!(s.unsaved().is_empty());
    }

    /// Ubuntu right after `sq linux sysctl update`: 0 now, and 2 again as soon as apport starts.
    #[test]
    fn test_apport_takes_its_value_back() {
        let mut s = state(&[]);
        s.apport = true;
        s.dropin = Some(render_dropin(KEYS, &BTreeMap::new(), true));
        let f = review(&s);
        assert_eq!(f[0].message, format!("the other {} hardening settings match", KEYS.len() - 1));
        assert!(f[1].message.starts_with("fs.suid_dumpable is 0 now, and 2 again after the next start"), "{}", f[1].message);
        assert!(f[1].level == sys::Level::Info && f[1].details[0].contains("systemctl disable --now apport"));
        // left out: the admin knows
        let keep: Vec<&str> = KEYS.iter().copied().filter(|k| *k != APPORT_KEY).collect();
        s.dropin = Some(render_dropin(&keep, &BTreeMap::new(), true));
        assert!(!s.apport_resets() && review(&s)[0].message.starts_with("all "));
    }

    #[test]
    fn test_a_file_of_sq_edited_by_hand() {
        let edited = render_dropin(KEYS, &BTreeMap::new(), true).replace("ptrace_scope = 1", "ptrace_scope = 0");
        let mut s = state(&[("kernel.yama.ptrace_scope", "0")]);
        s.sources = next_start(&[file(DROPIN_PATH, &edited)], None);
        s.dropin = Some(edited);
        let f = review(&s);
        assert_eq!(sys::worst_level(&f), sys::Level::Info, "{:#?}", f);
        assert_eq!(f[0].message, format!("the other {} hardening settings match", KEYS.len() - 1));
        assert_eq!(f[1].message, format!("set by hand in {}: kernel.yama.ptrace_scope = 0 (recommended 1)", DROPIN_PATH));
        // a hole stays one, and the file is named with what it really says
        let edited = render_dropin(KEYS, &BTreeMap::new(), true).replace("tcp_syncookies = 1", "tcp_syncookies = 0");
        let mut s = state(&[("net.ipv4.tcp_syncookies", "0")]);
        s.dropin = Some(edited);
        let f = review(&s);
        let hole = find(&f, "net.ipv4.tcp_syncookies");
        assert!(
            hole.level == sys::Level::Warn && hole.message.ends_with("90-sq-hardening.conf sets 0 (edited by hand?)"),
            "{}",
            hole.message
        );
    }

    /// A VPN in a container: its pppd may not load its driver any more, so nobody closes that by pressing Enter.
    #[test]
    fn test_pppd_at_work_keeps_its_driver() {
        let mut s = state(&[(LDISC_KEY, "1"), ("kernel.panic", "0")]);
        assert_eq!(excluded_by_default(&s), "-");
        s.ppp = true;
        assert_eq!(excluded_by_default(&s), LDISC_KEY);
        assert!(s.left_out().is_empty(), "the admin has not decided anything yet");
        // asked for in sq's file already, or closed already: nothing to protect
        s.dropin = Some(render_dropin(KEYS, &BTreeMap::new(), true));
        assert_eq!(excluded_by_default(&s), "-");
        s.dropin = None;
        s.current.insert(LDISC_KEY.into(), Some("0".into()));
        assert_eq!(excluded_by_default(&s), "-");
    }

    #[test]
    fn test_right_now_but_not_after_the_next_start() {
        // without any file of sq's: a setting changed by hand that a file takes back
        let files = vec![file("/etc/sysctl.d/70-old.conf", "net.ipv4.conf.all.send_redirects = 1\nkernel.dmesg_restrict=0\n")];
        let mut s = state(&[]);
        s.sources = next_start(&files, None);
        s.blocked = blocked_keys(&files, None);
        let f = review(&s);
        let boot = find(&f, "boot:net.ipv4.conf.all.send_redirects");
        assert_eq!((boot.level, boot.fix.as_deref()), (sys::Level::Warn, Some(FIX)), "sq's file comes later and wins");
        assert!(
            boot.message
                .starts_with("net.ipv4.conf.all.send_redirects is 0 now, but /etc/sysctl.d/70-old.conf sets it to 1 at the next start"),
            "{}",
            boot.message
        );
        assert_eq!(f.iter().filter(|x| x.key.starts_with("boot:")).count(), 2);
        // neither do the ones that no file sets
        assert_eq!(f[0].message, format!("the other {} hardening settings match", KEYS.len() - 2 - s.unsaved().len()));
        assert!(render_show(&s).contains("(1 at the next start)"), "{}", render_show(&s));

        // ufw's own file is applied last: sq names it instead of a command that would not help
        let ufw = file("/etc/ufw/sysctl.conf", "net/ipv4/conf/all/send_redirects=1\n");
        s.sources = next_start(&[], Some(&ufw));
        s.blocked = blocked_keys(&[], Some(&ufw));
        let f = review(&s);
        let boot = find(&f, "boot:net.ipv4.conf.all.send_redirects");
        assert!(boot.fix.is_none() && boot.details[0].contains("/etc/ufw/sysctl.conf is applied after"), "{:?}", boot);
        // left out of sq's file on purpose: the admin knows
        let keep: Vec<&str> = KEYS.iter().copied().filter(|k| !k.ends_with("send_redirects")).collect();
        s.dropin = Some(render_dropin(&keep, &BTreeMap::new(), true));
        assert!(!review(&s).iter().any(|x| x.key.starts_with("boot:")), "{:?}", review(&s));

        // a file only root can read may say anything
        let mut s = state(&[]);
        s.unread = vec!["/etc/sysctl.d/70-private.conf".to_string()];
        let f = review(&s);
        assert!(f.iter().any(|x| x.unchecked && x.message.contains("70-private.conf can only be read by root")), "{:?}", f);
    }

    #[test]
    fn test_with_file_and_blocked_keys() {
        let files = vec![file("/etc/sysctl.d/10-a.conf", "a"), file("/etc/sysctl.d/99-sysctl.conf", "b")];
        let names = |f: &[(String, String)]| f.iter().map(|(p, _)| p.clone()).collect::<Vec<_>>();
        assert_eq!(names(&with_file(&files, FORWARD_PATH, "x")), ["/etc/sysctl.d/10-a.conf", FORWARD_PATH, "/etc/sysctl.d/99-sysctl.conf"]);
        assert_eq!(with_file(&with_file(&files, DROPIN_PATH, "old"), DROPIN_PATH, "new")[1].1, "new", "the file sq replaces");

        let later = vec![file("/etc/sysctl.d/99-local.conf", "kernel.kptr_restrict = 0\nkernel.dmesg_restrict = 1\n")];
        let blocked = blocked_keys(&later, None);
        assert_eq!(blocked.keys().collect::<Vec<_>>(), ["kernel.kptr_restrict"], "only what would be looser");
    }

    /// `docker network create` bridges with containers, as on a server with Docker.
    fn docker_links() -> Vec<Link> {
        let bridge = |name: &str, members: &[&str]| Link {
            name: name.to_string(),
            kind: "bridge".to_string(),
            ipv4: true,
            members: members.iter().map(|m| (m.to_string(), false)).collect(),
        };
        vec![
            bridge("br-1a2b3c4d5e6f", &["veth11", "veth12"]),
            bridge("docker0", &["veth1"]),
            Link { name: "eth0".to_string(), ipv4: true, ..Default::default() },
        ]
    }

    #[test]
    fn test_what_needs_forwarding() {
        let names = |r: &[Router]| r.iter().map(|r| r.name.clone()).collect::<Vec<_>>();
        let docker = guest_routers(&docker_links(), &[]);
        assert_eq!(names(&docker), ["Docker containers (br-1a2b3c4d5e6f, docker0)"]);
        assert_eq!(docker[0].switched_on_by, Some("Docker"));
        // no container runs, the bridge has no address, or its network has no way out on purpose
        let mut links = docker_links();
        links[1].members.clear();
        links[0].ipv4 = false;
        assert!(guest_routers(&links, &[]).is_empty());
        assert_eq!(names(&guest_routers(&docker_links(), &["br-1a2b3c4d5e6f".to_string()])), ["Docker containers (docker0)"]);
        // virtual machines on a bridge with the network card in it are on the network themselves
        let mut bridged = docker_links()[1].clone();
        bridged.name = "br0".to_string();
        assert_eq!(names(&guest_routers(&[bridged.clone()], &[])), ["containers or virtual machines (br0)"]);
        bridged.members.push(("eth0".to_string(), true));
        assert!(guest_routers(&[bridged], &[]).is_empty());
        // pods without a bridge
        let cali = Link { name: "cali0a1b2c3d4e5".to_string(), ..Default::default() };
        assert_eq!(names(&guest_routers(&[cali], &[])), ["Kubernetes pods (cali0a1b2c3d4e5)"]);
        assert_eq!(bridge_owner("virbr0"), ("virtual machines", Some("libvirt")));
        assert_eq!(bridge_owner("br-lan").1, None, "not one of Docker's names");

        // tailscale debug prefs
        assert_eq!(tailscale_router(r#"{"WantRunning": true, "AdvertiseRoutes": null}"#), None);
        assert_eq!(tailscale_router(r#"{"WantRunning": false, "AdvertiseRoutes": ["192.0.2.0/24"]}"#), None, "tailscale down");
        let router = |routes: &str| tailscale_router(&format!(r#"{{"WantRunning": true, "AdvertiseRoutes": [{}]}}"#, routes)).unwrap().name;
        assert_eq!(router(r#""192.0.2.0/24""#), "Tailscale (subnet router)");
        assert_eq!(router(r#""0.0.0.0/0", "::/0""#), "Tailscale (exit node)");
        assert_eq!(tailscale_router("failed to connect to local tailscaled"), None);

        // wg-quick hooks: a server for others, one that switches it on itself, a plain tunnel
        let hooks = "PostUp = iptables -A FORWARD -i %i -j ACCEPT; iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE\n";
        assert_eq!(wireguard_router("wg0", hooks), Some(Router { name: "WireGuard (wg0)".into(), switched_on_by: None }));
        let own = wireguard_router("wg0", "PostUp = sysctl -w net.ipv4.ip_forward=1\n").unwrap();
        assert_eq!(own.switched_on_by, Some("wg-quick"));
        assert_eq!(wireguard_router("wg0", ""), None);

        // docker network inspect: --internal networks, with and without a bridge name of their own
        let json = r#"[
            {"Name": "bridge", "Id": "aaaaaaaaaaaa1111", "Internal": false, "Options": {"com.docker.network.bridge.name": "docker0"}},
            {"Name": "db", "Id": "1a2b3c4d5e6f7a8b", "Internal": true, "Options": {}},
            {"Name": "jobs", "Id": "bbbbbbbbbbbb2222", "Internal": true, "Options": {"com.docker.network.bridge.name": "br-jobs"}}]"#;
        assert_eq!(internal_docker_bridges(json), ["br-1a2b3c4d5e6f", "br-jobs"]);
        assert!(internal_docker_bridges("").is_empty());
        let networks = "/etc/libvirt/qemu/networks/default.xml:  <forward mode='nat'/>\n\
                        /etc/libvirt/qemu/networks/default.xml:  <bridge name='virbr0' stp='on' delay='0'/>\n\
                        /etc/libvirt/qemu/networks/lab.xml:  <bridge name='virbr1' stp='on' delay='0'/>\n";
        assert_eq!(isolated_libvirt_bridges(networks), ["virbr1"]);
    }

    #[test]
    fn test_forward_files() {
        // a cloud image ships this one; Docker, sq and people add theirs
        let image = file("/etc/sysctl.d/60-cloud.conf", "# Disables IP forwarding\nnet.ipv4.ip_forward=0\n");
        let ours = file(FORWARD_PATH, &render_forward_file());
        let off = |r: &(Option<String>, Option<String>)| r.0.clone().unwrap_or_default();
        let r = forward_files(std::slice::from_ref(&image), None, None);
        assert_eq!((off(&r).as_str(), &r.1), ("/etc/sysctl.d/60-cloud.conf", &None));
        let r = forward_files(&[image.clone(), ours.clone()], None, None);
        assert_eq!(r, (None, Some(FORWARD_PATH.to_string())));
        assert_eq!(forward_files(&[], None, None), (None, None), "no file says anything: Docker's own setting stays");
        // the other name of the same kernel variable, and a pattern that reaches it
        let r = forward_files(&[ours.clone(), file("/etc/sysctl.d/99-z.conf", "net.ipv4.conf.all.forwarding = 0\n")], None, None);
        assert_eq!(off(&r), "/etc/sysctl.d/99-z.conf");
        let r = forward_files(&[ours.clone(), file("/etc/sysctl.d/99-z.conf", "net.ipv4.conf.*.forwarding = 0\n")], None, None);
        assert_eq!(off(&r), "/etc/sysctl.d/99-z.conf");
        let r = forward_files(&[file("a", "net.ipv4.conf.*.forwarding = 0\n-net.ipv4.conf.all.forwarding\n"), ours.clone()], None, None);
        assert_eq!(r.0, None, "taken out of the pattern");
        // sysctl --system reads /etc/sysctl.conf after everything else
        let r = forward_files(&[image.clone(), ours.clone()], Some("net.ipv4.ip_forward=0\n"), None);
        assert_eq!((off(&r).as_str(), r.1.as_deref()), ("/etc/sysctl.conf", Some(FORWARD_PATH)));
        // ufw's file is the last word at boot, but only systemd-sysctl runs again when a package brings a file
        let ufw = file("/etc/ufw/sysctl.conf", "net/ipv4/ip_forward=1\n");
        let r = forward_files(std::slice::from_ref(&image), None, Some(&ufw));
        assert_eq!((off(&r).as_str(), r.1.as_deref()), ("/etc/sysctl.d/60-cloud.conf", Some("/etc/ufw/sysctl.conf")));
        // a pattern does not write a key that is named somewhere, whatever the order
        assert!(
            BootConfig::read(&[file("a", "net.ipv4.conf.all.rp_filter = 1\nnet.ipv4.conf.*.rp_filter = 2\n")])
                .setting("net.ipv4.conf.all.rp_filter")
                .is_some_and(|st| st.value == "1")
        );
        // as systemd-sysctl 249 to 259 do it: the same value again keeps its place, another one moves to the end
        let writes = |content: &str| {
            let boot = BootConfig::read(&[file("a", content)]);
            boot.0.iter().map(|a| format!("{}={}", a.path, a.value.as_deref().unwrap_or("-"))).collect::<Vec<_>>()
        };
        let lines = "net.ipv4.ip_forward=0\nnet.ipv4.conf.all.forwarding=0\nnet.ipv4.ip_forward=1\nnet.ipv4.conf.all.forwarding=0\n";
        assert_eq!(writes(lines), ["net/ipv4/conf/all/forwarding=0", "net/ipv4/ip_forward=1"]);
        // sysctl --system writes line by line: there the last line counts, and it says 0
        assert_eq!(forward_files(&[file("a", lines)], None, None), (Some("a".to_string()), Some("a".to_string())));
    }

    #[test]
    fn test_forwarding_findings() {
        let docker = |now: &str| Forward {
            now: Some(now.to_string()),
            routers: guest_routers(&docker_links(), &[]),
            switched_on_by: Some("Docker".to_string()),
            ..Default::default()
        };
        let one = |w: &Forward| review_forward(w).unwrap();

        // Docker switched it on, no file says anything: how every Docker server looks
        let f = one(&docker("1"));
        assert_eq!((f.level, f.unchecked), (sys::Level::Info, false));
        assert!(
            f.message.contains("needed by Docker containers") && f.message.contains("Docker switches it on at every start"),
            "{}",
            f.message
        );

        // a file says 0: containers lose their network the next time the files are applied
        let mut w = docker("1");
        w.off_by = Some("/etc/sysctl.d/60-cloud.conf".to_string());
        let f = one(&w);
        assert_eq!((f.level, f.key.as_str(), f.fix.as_deref()), (sys::Level::Warn, "ip-forward-boot", Some(FIX)));
        assert!(f.message.contains("is 1 now, but /etc/sysctl.d/60-cloud.conf says 0"), "{}", f.message);
        assert!(text(&f).contains("docker ps goes on saying Up") && text(&f).contains("docker0"), "{:?}", f);
        assert!(w.offer());
        // it happened
        let mut off = w.clone();
        off.now = Some("0".to_string());
        let f = one(&off);
        assert_eq!((f.level, f.key.as_str(), f.fix.as_deref()), (sys::Level::Fail, "ip-forward-off", Some(FIX)));
        assert!(text(&f).contains(&sys::sudo("sysctl -w net.ipv4.ip_forward=1")), "{:?}", f);
        let (_, why, _) = forward_texts(&off);
        assert!(why.contains("off right now"), "{}", why);
        // sq's file is there, but somebody switched it off by hand: no new file helps
        off.off_by = None;
        off.on_by = Some(FORWARD_PATH.to_string());
        assert_eq!(one(&off).fix, Some(sys::sudo("sysctl -w net.ipv4.ip_forward=1")));
        assert!(!off.offer());
        // a file that is applied after sq's: named, and nothing offered that would not help
        w.blocked_by = Some("/etc/sysctl.conf".to_string());
        let f = one(&w);
        assert!(f.fix.is_none() && text(&f).contains("could not win against /etc/sysctl.conf"), "{:?}", f);
        assert!(!w.offer());

        // a VPN that nothing switches it on for
        let mut vpn = Forward {
            now: Some("1".to_string()),
            routers: vec![Router { name: "WireGuard (wg0)".into(), switched_on_by: None }],
            ..Default::default()
        };
        assert_eq!(one(&vpn).key, "ip-forward-not-saved");
        vpn.switched_on_by = Some("/etc/network/interfaces".to_string());
        assert!(one(&vpn).message.contains("/etc/network/interfaces switches it on at every start"), "{}", one(&vpn).message);
        vpn.on_by = Some("/etc/sysctl.d/99-vpn.conf".to_string());
        assert_eq!(one(&vpn).level, sys::Level::Info);
        assert_eq!(and_list(&["a", "b", "c"]), "a, b and c");

        // nothing that needs it, or no proof: never more than a gray line, and never "switch it off"
        let mut idle = Forward { now: Some("1".to_string()), off_by: Some("/etc/x.conf".to_string()), ..Default::default() };
        assert_eq!(one(&idle).level, sys::Level::Info);
        assert!(one(&idle).message.contains("nothing found here that needs it"), "{}", one(&idle).message);
        idle.unsure = vec!["wg0".to_string()];
        assert_eq!(one(&idle).level, sys::Level::Info);
        assert!(one(&idle).message.contains("a problem if peers of wg0 reach other networks"), "{}", one(&idle).message);
        assert_eq!(one(&Forward { now: Some("0".to_string()), ..Default::default() }).level, sys::Level::Info);
        assert!(review_forward(&Forward::default()).is_none());
        assert!(render_forward_file().ends_with("\nnet.ipv4.ip_forward = 1\n"));

        // open: first in the review and marked in show
        let mut s = state(&[]);
        s.forward = off;
        assert_eq!(review(&s)[0].key, "ip-forward-off");
        s.forward = docker("1");
        s.forward.off_by = Some("/etc/sysctl.d/60-cloud.conf".to_string());
        assert!(render_show(&s).contains("but /etc/sysctl.d/60-cloud.conf says 0"), "{}", render_show(&s));
    }

    #[test]
    fn test_forward_question_says_what_changes_for_the_firewall() {
        let mut w = Forward {
            now: Some("1".to_string()),
            routers: guest_routers(&docker_links(), &[]),
            switched_on_by: Some("Docker".to_string()),
            off_by: Some("/etc/sysctl.d/60-cloud.conf".to_string()),
            ..Default::default()
        };
        // Docker sets the forward policy to DROP only when it switches forwarding on itself
        let (does, why, breaks) = forward_texts(&w);
        assert!(
            does.contains("Docker containers (br-1a2b3c4d5e6f, docker0)") && why.contains("60-cloud.conf says 0"),
            "{} / {}",
            does,
            why
        );
        assert!(breaks.contains("Docker then no longer tells the firewall to drop"), "{}", breaks);
        w.ufw_drops = true;
        assert!(forward_texts(&w).2.starts_with("nothing: ufw still drops"), "{}", forward_texts(&w).2);
        assert_eq!(forward_state(&w), "1 (/etc/sysctl.d/60-cloud.conf says 0)");
    }

    #[test]
    fn test_older_file_is_asked_only_for_what_is_new() {
        // as sq 2.1.35 wrote it: 19 settings, no version line, one left out
        let old: String = render_dropin(KEYS, &BTreeMap::new(), true)
            .lines()
            .filter(|l| !l.starts_with(SET_LINE) && !l.contains("ldisc") && !l.contains("kernel.panic") && !l.contains("ptrace"))
            .map(|l| format!("{}\n", l))
            .collect();
        assert_eq!((set_version(&old), set_version(&render_dropin(KEYS, &BTreeMap::new(), true))), (1, SET_VERSION));
        let mut s = state(&[("kernel.yama.ptrace_scope", "0"), ("dev.tty.ldisc_autoload", "1"), ("kernel.panic", "0")]);
        s.dropin = Some(old.clone());
        assert_eq!(s.left_out(), ["kernel.yama.ptrace_scope"], "the new keys were not left out, they did not exist yet");
        assert_eq!(excluded_by_default(&s), "kernel.yama.ptrace_scope", "-y keeps that and adds the new ones");
        let asked: Vec<&str> = to_ask(&s.differing(), &s.left_out()).iter().map(|d| d.0).collect();
        assert_eq!(asked, ["dev.tty.ldisc_autoload", "kernel.panic"]);
        let f = review(&s);
        assert_eq!(sys::worst_level(&f), sys::Level::Info, "{:#?}", f);
        assert!(f.iter().any(|x| x.message == "2 newer hardening settings are not set: sq linux sysctl update"), "{:#?}", f);
        assert!(f.iter().any(|x| x.message.contains("left out of") && x.message.contains("ptrace_scope = 0 (recommended 1)")));

        // the new ones answered with no: the next file says they were asked, so they are not asked for again and again
        let keep: Vec<&str> = KEYS.iter().copied().filter(|k| !["kernel.panic", "kernel.yama.ptrace_scope"].contains(k)).collect();
        let mut s = state(&[("kernel.yama.ptrace_scope", "0"), ("kernel.panic", "0")]);
        s.dropin = Some(render_dropin(&keep, &BTreeMap::new(), true));
        assert_eq!(s.left_out(), ["kernel.yama.ptrace_scope", "kernel.panic"]);
        assert_eq!(to_ask(&s.differing(), &s.left_out()).len(), 2, "only left-out ones differ: asked, with no as the default");
        assert_eq!(review(&s)[0].message, format!("the other {} hardening settings match", KEYS.len() - 2));
    }

    #[test]
    fn test_container_guest_only_owns_its_network() {
        let mut s = stock();
        s.guest = Some("lxc".to_string());
        assert!(s.supported().iter().all(|k| k.starts_with("net.")) && s.differing().iter().all(|d| d.0.starts_with("net.")));
        let f = review(&s);
        assert!(f.iter().any(|x| x.message.contains("belong to the host of this container (lxc)")), "{:?}", f);
        assert_eq!(f[0].message, "6 hardening settings are not set: sq linux sysctl update");
        assert!(!render_dropin(&s.supported(), &s.stricter(), true).contains("kernel."));
        assert!(!render_show(&s).contains("kernel.kptr_restrict") && render_show(&s).contains("belong to the host"));
    }

    #[test]
    fn test_review_unsupported_keys() {
        let s = state(&[("net.ipv4.conf.all.accept_redirects", "1"), ("kernel.yama.ptrace_scope", "n/a")]);
        assert_eq!(s.supported().len(), KEYS.len() - 1);
        assert_eq!(review(&s)[0].message, "1 hardening setting is not set: sq linux sysctl update");
        assert_eq!(review(&state(&[]))[0].message, format!("all {} hardening settings match", KEYS.len()));
        assert_eq!(review(&state(&[("kernel.panic", "n/a")]))[0].message, format!("all {} hardening settings match", KEYS.len() - 1));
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
        let mut s = s;
        s.dropin = Some(render_dropin(KEYS, &BTreeMap::new(), true));
        let f = review(&s);
        let all = find(&f, "net.ipv4.conf.all.accept_redirects");
        assert_eq!(all.details.len(), 2);
        assert!(all.details[0].contains("why: anyone on the same network can forge a redirect"));
        assert!(find(&f, "net.ipv4.conf.default.accept_redirects").details.is_empty(), "already explained for the all key");
        let ptrace = find(&f, "kernel.yama.ptrace_scope");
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
    fn test_render_dropin_and_excluded_default() {
        let out = render_dropin(&["kernel.kptr_restrict", "fs.suid_dumpable"], &BTreeMap::new(), true);
        assert!(out.starts_with("# managed by sq"));
        assert!(out.contains("kernel.kptr_restrict = 1\n") && out.contains("fs.suid_dumpable = 0\n"));
        assert!(!out.contains("tcp_syncookies") && !out.contains('*'), "no per-interface kind, no pattern line");

        let mut s = state(&[]);
        assert_eq!(excluded_by_default(&s), "-");
        let keep: Vec<&str> = KEYS.iter().copied().filter(|k| *k != "kernel.yama.ptrace_scope").collect();
        s.dropin = Some(render_dropin(&keep, &BTreeMap::new(), true));
        assert_eq!(excluded_by_default(&s), "kernel.yama.ptrace_scope");
    }
}

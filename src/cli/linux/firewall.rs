/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! `sq linux firewall` — show, review & update the host firewall (ufw).
//!
//! Review detects ufw, firewalld or a plain nftables input filter and compares publicly listening ports with
//! what the firewall allows. `update` manages ufw only: default deny incoming, the SSH port is always allowed,
//! plus the ports you list. Changes are guarded by the auto-revert timer (see `sys::guarded_apply`).

use super::docker;
use super::ssh;
use super::sys::{self, Finding, PromptSpec, ValueKind};
use crate::{color, util};
use std::collections::BTreeMap;
use std::path::Path;

const CMD: &str = "sq linux firewall";
const FIX: &str = "sq linux firewall update";
const UFW_CONF: &str = "/etc/ufw/ufw.conf";
const UFW_DEFAULTS: &str = "/etc/default/ufw";
pub const UFW_FILES: &[&str] = &["/etc/ufw/user.rules", "/etc/ufw/user6.rules", UFW_DEFAULTS, UFW_CONF];
const SSH_RULE: &[&str] = &["allow", "limit"];

// ---------------------------------------------------------------------------------------------------------------------
// Listening sockets (`ss`)
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listener {
    pub proto: String,
    pub addr: String,
    pub port: u16,
    pub process: String,
}

impl Listener {
    /// Reachable from other hosts: not loopback / link-local.
    pub fn is_public(&self) -> bool {
        let a = self.addr.split('%').next().unwrap_or("").trim_matches(|c| c == '[' || c == ']');
        !(a.starts_with("127.") || a == "::1" || a.starts_with("::ffff:127.") || a.starts_with("fe80:"))
    }
}

/// Parse `ss -tulnH [-p]` lines: `tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))`.
pub fn parse_ss(out: &str) -> Vec<Listener> {
    let mut list = Vec::new();
    for line in out.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 5 {
            continue;
        }
        let proto = cols[0].to_string();
        if proto != "tcp" && proto != "udp" {
            continue;
        }
        let Some((addr, port)) = cols[4].rsplit_once(':') else {
            continue;
        };
        let Ok(port) = port.parse::<u16>() else {
            continue;
        };
        let process = line.find("((\"").and_then(|i| line[i + 3..].split('"').next()).unwrap_or("").to_string();
        list.push(Listener { proto, addr: addr.to_string(), port, process });
    }
    list
}

pub fn listening_sockets() -> Vec<Listener> {
    if let Some(out) = sys::exec_root_noninteractive("ss -tulnpH") {
        return parse_ss(&out);
    }
    parse_ss(&util::exec("ss -tulnH 2>/dev/null", false, false).1)
}

/// The process Docker runs for each port it publishes on the host (`-p 8080:80`).
const DOCKER_PROXY: &str = "docker-proxy";
/// With the userland proxy off, and for Swarm services, dockerd holds the published ports itself.
const DOCKERD: &str = "dockerd";

/// Public ports Docker publishes (`5244/tcp`): ufw doesn't filter them.
fn docker_ports(s: &FwState, public: &BTreeMap<(u16, String), (Vec<String>, String)>) -> Vec<String> {
    public
        .iter()
        .filter(|((port, _), (_, process))| s.docker_listener(*port, process))
        .map(|((port, proto), _)| format!("{}/{}", port, proto))
        .collect()
}

/// What a listener is when it is something that should rarely face the internet: by its process, then by its port.
fn risky_service(port: u16, process: &str) -> Option<&'static str> {
    let by_process = match process {
        "mysqld" | "mariadbd" | "postgres" | "mongod" => Some("a database"),
        "redis-server" | "valkey-server" | "memcached" => Some("a cache"),
        "etcd" => Some("etcd"),
        "rpcbind" => Some("the RPC port mapper"),
        "smbd" | "nmbd" => Some("Windows file sharing"),
        _ => None,
    };
    by_process.or(match port {
        3306 | 33060 | 5432 | 1433 | 1521 | 27017..=27019 => Some("a database"),
        6379 | 11211 => Some("a cache"),
        9200 | 9300 => Some("a search index"),
        2375 => Some("the Docker API without TLS"),
        2379 | 2380 => Some("etcd"),
        111 => Some("the RPC port mapper"),
        2049 => Some("NFS"),
        139 | 445 => Some("Windows file sharing"),
        23 => Some("telnet"),
        3389 | 5900..=5903 => Some("a remote desktop"),
        _ => None,
    })
}

/// A port a running container publishes to everyone.
struct Published {
    container: String,
    /// Marked `# sq-firewall-exception` (or the label): public on purpose.
    on_purpose: bool,
    /// The reason after the marker (`client API`), empty when none was written.
    note: String,
}

/// (port, proto) → the container that publishes it to everyone, and whether that is on purpose.
fn docker_published(s: &FwState) -> BTreeMap<(u16, String), Published> {
    let mut out = BTreeMap::new();
    for c in s.containers.iter().flatten().filter(|c| c.running) {
        for e in c.exposure() {
            out.insert(
                (e.binding.host_port, e.binding.proto.clone()),
                Published { container: c.name.clone(), on_purpose: e.exception, note: e.note },
            );
        }
    }
    out
}

/// Public listeners grouped by `port/proto` → (addresses, process).
fn public_ports(listeners: &[Listener]) -> BTreeMap<(u16, String), (Vec<String>, String)> {
    let mut map: BTreeMap<(u16, String), (Vec<String>, String)> = BTreeMap::new();
    for l in listeners.iter().filter(|l| l.is_public()) {
        let entry = map.entry((l.port, l.proto.clone())).or_insert_with(|| (Vec::new(), String::new()));
        if !entry.0.contains(&l.addr) {
            entry.0.push(l.addr.clone());
        }
        if entry.1.is_empty() {
            entry.1 = l.process.clone();
        }
    }
    map
}

// ---------------------------------------------------------------------------------------------------------------------
// ufw
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UfwRule {
    pub to: String,
    pub action: String,
    pub from: String,
    pub comment: String,
    pub v6: bool,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UfwStatus {
    pub active: bool,
    pub incoming: String,
    pub outgoing: String,
    pub rules: Vec<UfwRule>,
}

/// Split a `ufw status` rule line into (To, Action, rest). ufw pads To to 26 characters, so a longer To
/// (`Anywhere (v6) on tailscale0`) is followed by a single space: find the action word instead of splitting on spaces.
fn split_rule_line(line: &str) -> Option<(String, String, String)> {
    const ACTIONS: [&str; 4] = ["ALLOW", "DENY", "REJECT", "LIMIT"];
    let words: Vec<(usize, &str)> = line
        .split(' ')
        .scan(0, |pos, w| {
            let start = *pos;
            *pos += w.len() + 1;
            Some((start, w))
        })
        .filter(|(_, w)| !w.is_empty())
        .collect();
    let idx = words.iter().skip(1).position(|(_, w)| ACTIONS.contains(w))? + 1;
    let to = line[..words[idx].0].trim().to_string();
    let mut action = words[idx].1.to_string();
    let mut next = idx + 1;
    if let Some((_, dir)) = words.get(next)
        && matches!(*dir, "IN" | "OUT" | "FWD")
    {
        action = format!("{} {}", action, dir);
        next += 1;
    }
    let rest = words.get(next).map(|(pos, _)| line[*pos..].to_string()).unwrap_or_default();
    Some((to, action, rest))
}

/// Parse `ufw status verbose`.
pub fn parse_ufw_status(out: &str) -> UfwStatus {
    let mut st = UfwStatus::default();
    let mut in_rules = false;
    for line in out.lines() {
        let t = line.trim();
        if let Some(v) = t.strip_prefix("Status:") {
            st.active = v.trim() == "active";
        } else if let Some(v) = t.strip_prefix("Default:") {
            for part in v.split(',') {
                let part = part.trim();
                let policy = part.split_whitespace().next().unwrap_or("").to_string();
                if part.contains("(incoming)") {
                    st.incoming = policy;
                } else if part.contains("(outgoing)") {
                    st.outgoing = policy;
                }
            }
        } else if t.starts_with("--") {
            in_rules = true;
        } else if in_rules && !t.is_empty() {
            let Some((to_col, action, rest)) = split_rule_line(t) else {
                continue;
            };
            let (from, comment) = match rest.split_once('#') {
                Some((f, c)) => (f.trim().to_string(), c.trim().to_string()),
                None => (rest.trim().to_string(), String::new()),
            };
            let from = from.split_whitespace().collect::<Vec<_>>().join(" ");
            // `22/tcp (v6)`, and with an interface `22/tcp (v6) on wg0`
            let v6 = to_col.contains("(v6)");
            let to = to_col.replace(" (v6)", "").replace("(v6)", "").trim().to_string();
            st.rules.push(UfwRule { to, action, from, comment, v6 });
        }
    }
    st
}

/// Parse `ufw show added` (rules are listed even while ufw is inactive, unlike `ufw status`):
/// `ufw allow 22/tcp`, `ufw limit 2222/tcp comment 'sq: ssh'`, `ufw allow from 10.0.0.0/8 to any port 5432`.
pub fn parse_ufw_added(out: &str) -> Vec<UfwRule> {
    let mut rules = Vec::new();
    for line in out.lines().map(str::trim).filter(|l| l.starts_with("ufw ")) {
        let (main, comment) = match line.split_once(" comment ") {
            Some((m, c)) => (m, c.trim().trim_matches('\'').to_string()),
            None => (line, String::new()),
        };
        // `ufw allow 'Nginx Full'`: an app profile with a space in its name is one word
        let mut words: Vec<String> = Vec::new();
        let mut quoted = false;
        for part in main.split_whitespace() {
            let piece = part.trim_matches('\'');
            match (quoted, words.last_mut()) {
                (true, Some(last)) => {
                    last.push(' ');
                    last.push_str(piece);
                }
                _ => words.push(piece.to_string()),
            }
            if part.starts_with('\'') != part.ends_with('\'') || part == "'" {
                quoted = !quoted;
            }
        }
        let tokens: Vec<&str> = words.iter().map(String::as_str).collect();
        if tokens.len() < 3 {
            continue;
        }
        let mut idx = 2;
        let dir = if matches!(tokens[2], "in" | "out") {
            idx = 3;
            tokens[2]
        } else {
            "in"
        };
        let Some(first) = tokens.get(idx) else {
            continue;
        };
        let (to, from) = if matches!(*first, "from" | "to" | "proto" | "on") {
            extended_rule(&tokens[idx..])
        } else {
            (first.to_string(), "Anywhere".to_string())
        };
        rules.push(UfwRule { to, action: format!("{} {}", tokens[1].to_uppercase(), dir.to_uppercase()), from, comment, v6: false });
    }
    rules
}

/// `on wg0 to any port 22 proto tcp`, `from 10.0.0.0/8 to any port 5432` → (To, From) in `ufw status` form
/// (`22/tcp on wg0`, `5432` + `10.0.0.0/8`). Only these plain shapes are mapped: anything else (a destination address,
/// a source port, a protocol without a port, …) keeps its raw text, which never counts as open to everyone.
fn extended_rule(rest: &[&str]) -> (String, String) {
    let raw = || (rest.join(" "), rest.join(" "));
    let (mut iface, mut src, mut port, mut proto, mut app, mut to_any) = (None, None, None, None, None, false);
    for pair in rest.chunks(2) {
        let [kw, val] = pair else {
            return raw();
        };
        match *kw {
            "on" if iface.is_none() && src.is_none() && !to_any => iface = Some(*val),
            "from" if src.is_none() && !to_any => src = Some(*val),
            "to" if !to_any && *val == "any" => to_any = true,
            "port" if to_any && port.is_none() => port = Some(*val),
            "app" if to_any && app.is_none() => app = Some(*val),
            "proto" if proto.is_none() => proto = Some(*val),
            _ => return raw(),
        }
    }
    let spec = match (port, app, proto) {
        (Some(p), None, Some(pr)) => format!("{}/{}", p, pr),
        (Some(p), None, None) => p.to_string(),
        (None, Some(a), None) => a.to_string(),
        (None, None, None) => "Anywhere".to_string(),
        _ => return raw(),
    };
    let to = match iface {
        Some(i) => format!("{} on {}", spec, i),
        None => spec,
    };
    let from = match src {
        Some("any") | None => "Anywhere".to_string(),
        Some(s) => s.to_string(),
    };
    (to, from)
}

fn app_ports(name: &str) -> Option<&'static str> {
    match name {
        "OpenSSH" => Some("22/tcp"),
        "WWW" | "Nginx HTTP" | "Apache" => Some("80/tcp"),
        "WWW Secure" | "Nginx HTTPS" | "Apache Secure" => Some("443/tcp"),
        "WWW Full" | "Nginx Full" | "Apache Full" => Some("80,443/tcp"),
        _ => None,
    }
}

/// Does a ufw `To` field (e.g. `22/tcp`, `80,443/tcp`, `6000:6007/udp`, `22`, `OpenSSH`, `Anywhere`) cover port/proto?
/// App-profile rules read `22/tcp (OpenSSH)` / `80,443/tcp (Nginx Full)` in `ufw status verbose`: the ports count.
pub fn to_covers(to: &str, port: u16, proto: &str) -> bool {
    let to = to.split(" on ").next().unwrap_or(to).trim();
    let to = match to.split_once(" (") {
        Some((ports, _)) if to.ends_with(')') => ports.trim(),
        _ => to,
    };
    if to == "Anywhere" {
        return true;
    }
    let spec = app_ports(to).unwrap_or(to);
    let (ports, rule_proto) = match spec.split_once('/') {
        Some((p, pr)) => (p, Some(pr)),
        None => (spec, None),
    };
    if rule_proto.is_some_and(|p| p != proto) {
        return false;
    }
    ports.split(',').any(|item| match item.split_once(':') {
        Some((a, b)) => matches!((a.parse::<u16>(), b.parse::<u16>()), (Ok(a), Ok(b)) if (a..=b).contains(&port)),
        None => item.parse::<u16>().ok() == Some(port),
    })
}

fn is_open_rule(r: &UfwRule) -> bool {
    (r.action.starts_with("ALLOW") || r.action.starts_with("LIMIT"))
        && !r.action.contains("OUT")
        && !r.action.contains("FWD")
        && r.from.starts_with("Anywhere")
}

/// The interface of a rule restricted to one (`22/tcp on wg0`, `Anywhere on eth1`).
fn rule_iface(r: &UfwRule) -> Option<&str> {
    r.to.split_once(" on ").map(|(_, iface)| iface.trim())
}

impl UfwStatus {
    /// Open to everyone on every interface (ALLOW/LIMIT IN from Anywhere, not `on <iface>`).
    pub fn allows(&self, port: u16, proto: &str) -> bool {
        self.rules.iter().any(|r| is_open_rule(r) && rule_iface(r).is_none() && to_covers(&r.to, port, proto))
    }

    /// Interfaces on which the port is open to everyone through an `on <iface>` rule (e.g. a VPN like wg0).
    pub fn allows_on(&self, port: u16, proto: &str) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for r in self.rules.iter().filter(|r| is_open_rule(r) && to_covers(&r.to, port, proto)) {
            if let Some(iface) = rule_iface(r)
                && !out.iter().any(|i| i == iface)
            {
                out.push(iface.to_string());
            }
        }
        out
    }

    /// Interfaces with a port rule for `port/proto` restricted to them, from any source (`22/tcp on wg0`, also
    /// `from 10.8.0.0/24`). A generic `Anywhere on wg0` doesn't count: it trusts a whole interface, it doesn't place SSH.
    pub fn port_iface_rules(&self, port: u16, proto: &str) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for r in &self.rules {
            let incoming =
                (r.action.starts_with("ALLOW") || r.action.starts_with("LIMIT")) && !r.action.contains("OUT") && !r.action.contains("FWD");
            let Some(iface) = rule_iface(r) else { continue };
            let spec = r.to.split(" on ").next().unwrap_or("").trim();
            if incoming && spec != "Anywhere" && to_covers(spec, port, proto) && !out.iter().any(|i| i == iface) {
                out.push(iface.to_string());
            }
        }
        out
    }

    /// Where port rules open `port/proto` to only part of the world: `from 203.0.113.5`, `on interface wg0`,
    /// `from 10.8.0.0/24 on interface wg0`. A generic `Anywhere on wg0` doesn't count (it trusts a whole interface,
    /// it doesn't place the port), nor does a rule open to everyone (`allows`).
    pub fn restricted_to(&self, port: u16, proto: &str) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for r in &self.rules {
            let incoming =
                (r.action.starts_with("ALLOW") || r.action.starts_with("LIMIT")) && !r.action.contains("OUT") && !r.action.contains("FWD");
            let spec = r.to.split(" on ").next().unwrap_or("").trim();
            if !incoming || spec == "Anywhere" || !to_covers(spec, port, proto) {
                continue;
            }
            let mut parts = Vec::new();
            if !r.from.starts_with("Anywhere") {
                parts.push(format!("from {}", r.from));
            }
            if let Some(iface) = rule_iface(r) {
                parts.push(format!("on interface {}", iface));
            }
            let place = parts.join(" ");
            if !place.is_empty() && !out.contains(&place) {
                out.push(place);
            }
        }
        out
    }

    /// Why a port is open (`opening`) or closed: the comment of the first rule for everyone that decides it, without
    /// sq's own prefix (`sq: client API` → `client API`). `None` for no comment, or sq's bare `sq` / `sq: blocked`.
    pub fn reason(&self, port: u16, proto: &str, opening: bool) -> Option<String> {
        let comment = self
            .rules
            .iter()
            .filter(|r| !r.v6 && rule_iface(r).is_none() && r.from.starts_with("Anywhere"))
            .filter(|r| !r.action.contains("OUT") && !r.action.contains("FWD"))
            .filter(|r| if opening { is_open_rule(r) } else { r.action.starts_with("DENY") || r.action.starts_with("REJECT") })
            .find(|r| to_covers(&r.to, port, proto))
            .map(|r| r.comment.trim().to_string())?;
        let reason = comment.strip_prefix("sq:").map(str::trim).unwrap_or(&comment);
        (!reason.is_empty() && comment != "sq" && reason != "blocked").then(|| reason.to_string())
    }

    /// Every interface the port is open on through an `on <iface>` rule (whole interface or port rule, any source).
    pub fn ifaces_for(&self, port: u16, proto: &str) -> Vec<String> {
        let mut out = self.allows_on(port, proto);
        for i in self.port_iface_rules(port, proto) {
            if !out.contains(&i) {
                out.push(i);
            }
        }
        out
    }

    /// A simple spec (`80/tcp`, `53`) is already open through another rule (e.g. `80,443/tcp` or an app profile).
    /// Rules whose spec is in `removed` don't count: the same plan deletes them.
    fn covers_spec(&self, spec: &str, removed: &[String]) -> bool {
        let (port, proto) = match spec.split_once('/') {
            Some((p, pr)) => (p, Some(pr)),
            None => (spec, None),
        };
        let Ok(port) = port.parse::<u16>() else {
            return false;
        };
        let open = |proto: &str| {
            self.rules.iter().any(|r| {
                is_open_rule(r)
                    && rule_iface(r).is_none()
                    && !sys::normalize_port_spec(&r.to).is_ok_and(|s| removed.contains(&s))
                    && to_covers(&r.to, port, proto)
            })
        };
        match proto {
            Some(p) => open(p),
            None => open("tcp") && open("udp"),
        }
    }

    /// Simple `port/proto` rules open to everyone: the set `update` manages. (spec, action) without v6 duplicates.
    pub fn managed_rules(&self) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = Vec::new();
        for r in self.rules.iter().filter(|r| is_open_rule(r) && rule_iface(r).is_none()) {
            if let Ok(spec) = sys::normalize_port_spec(&r.to) {
                let action = if r.action.starts_with("LIMIT") { "limit" } else { "allow" }.to_string();
                if !out.iter().any(|(s, _)| *s == spec) {
                    out.push((spec, action));
                }
            }
        }
        out
    }
}

/// An nftables ruleset filters incoming traffic: a `hook input` chain that drops by policy, or one that holds a rule
/// dropping or rejecting whatever reaches it (`counter drop`, `reject with icmpx admin-prohibited`). iptables-nft rules
/// show up here too. A chain that only drops some addresses (fail2ban, CrowdSec) is not a firewall.
pub fn nft_input_filter(ruleset: &str) -> bool {
    let mut input = false;
    for line in ruleset.lines().map(str::trim) {
        if line.starts_with("chain ") || line == "}" {
            input = false;
        } else if line.contains("hook input") {
            if line.contains("policy drop") {
                return true;
            }
            input = true;
        } else if input {
            // a rule without a condition: `drop`, `counter packets 3 bytes 180 drop`, `reject with …`
            let mut words = line.split_whitespace().peekable();
            if words.peek() == Some(&"counter") {
                words.next();
                if words.peek() == Some(&"packets") {
                    words.nth(3);
                }
            }
            if matches!(words.next(), Some("drop" | "reject")) {
                return true;
            }
        }
    }
    false
}

/// `iptables -S INPUT`: the chain drops by policy, or holds a rule that drops or rejects whatever reaches it.
pub fn iptables_input_filter(rules: &str) -> bool {
    rules.lines().map(str::trim).any(|l| l == "-P INPUT DROP" || l.starts_with("-A INPUT -j DROP") || l.starts_with("-A INPUT -j REJECT"))
}

/// Another packet filter drops incoming traffic by default (asked when ufw is not active; needs root): an nftables
/// ruleset, or rules loaded with the legacy iptables tools. `None`: can't tell without root.
fn other_input_filter() -> Option<bool> {
    let shell = |script: &str| sys::exec_root_noninteractive(&format!("sh -c {}", util::shell_single_quote(script)));
    // `iptables` → `iptables -S INPUT; ip6tables -S INPUT`
    let input_rules = |tool: &str| format!("{} -S INPUT 2>/dev/null; ip6{} -S INPUT 2>/dev/null; true", tool, &tool[2..]);
    // `iptables v1.8.9 (nf_tables)`: its rules are nftables rules. `(legacy)`, or no suffix on old versions: kernel tables
    let version = util::exec("iptables -V 2>/dev/null", false, false).1;
    let nft = if sys::command_exists("nft") {
        sys::exec_root_noninteractive("nft list ruleset").map(|o| nft_input_filter(&o))
    } else if version.contains("nf_tables") {
        // no nft tool to list the ruleset: the iptables front end shows the rules it loaded there
        shell(&input_rules("iptables")).map(|o| iptables_input_filter(&o))
    } else {
        Some(false)
    };
    if nft == Some(true) {
        return nft;
    }
    // legacy tables only exist once their kernel module is loaded: asking the legacy tool first would load it
    let tables = shell("cat /proc/net/ip_tables_names /proc/net/ip6_tables_names 2>/dev/null; true")?;
    let legacy = if sys::command_exists("iptables-legacy") {
        Some("iptables-legacy")
    } else if !version.trim().is_empty() && !version.contains("nf_tables") {
        Some("iptables")
    } else {
        None
    };
    if tables.lines().any(|l| l.trim() == "filter")
        && let Some(tool) = legacy
        && shell(&input_rules(tool)).is_some_and(|o| iptables_input_filter(&o))
    {
        return Some(true);
    }
    nft
}

/// ufw has `IPV6=no` while this server has a public IPv6 address: ufw then drops all IPv6 traffic, in and out.
fn ufw_ipv6_off() -> bool {
    let off = std::fs::read_to_string(UFW_DEFAULTS).is_ok_and(|c| {
        c.lines()
            .filter_map(|l| l.trim().strip_prefix("IPV6="))
            .next_back()
            .is_some_and(|v| !v.trim().trim_matches('"').eq_ignore_ascii_case("yes"))
    });
    // global unicast (2000::/3) with scope 00 in /proc/net/if_inet6
    off && std::fs::read_to_string("/proc/net/if_inet6")
        .is_ok_and(|c| c.lines().any(|l| l.starts_with(['2', '3']) && l.split_whitespace().nth(3) == Some("00")))
}

/// ufw installed and enabled at boot (`/etc/ufw/ufw.conf` is world-readable, no root needed).
pub fn ufw_enabled() -> bool {
    sys::command_exists("ufw") && std::fs::read_to_string(UFW_CONF).is_ok_and(|c| c.lines().any(|l| l.trim() == "ENABLED=yes"))
}

// ---------------------------------------------------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Ufw,
    Firewalld,
    Nftables,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FwState {
    pub ufw_installed: bool,
    /// `ufw status verbose` (needs root); `None` when unavailable.
    pub ufw: Option<UfwStatus>,
    pub ufw_enabled_conf: bool,
    pub firewalld_active: bool,
    /// Another packet filter drops incoming traffic by default: an nftables `hook input` chain or legacy iptables rules
    /// (checked when ufw is not active; needs root).
    pub nft_input_drop: Option<bool>,
    /// `ufw.service` is enabled, so the firewall comes back after a reboot (`None`: not installed, or no systemd).
    pub ufw_boot: Option<bool>,
    /// ufw has `IPV6=no` while the server has a public IPv6 address.
    pub ufw_ipv6_off: bool,
    pub listeners: Vec<Listener>,
    pub ssh_ports: Vec<u16>,
    pub docker: bool,
    /// Docker containers with their compose `ports:` entries (`None`: Docker not installed, or `docker` unusable).
    pub containers: Option<Vec<docker::Container>>,
    /// DOCKER-USER rules besides the default (`None`: unknown).
    pub docker_user_rules: Option<usize>,
    /// What daemon.json makes of a port published without an address.
    pub docker_bind: docker::BindDefaults,
    /// Ports dockerd listens on for itself (API, metrics, Swarm control): any other port it holds is a published one.
    pub dockerd_ports: Vec<u16>,
    /// Docker writes no firewall rules (`"iptables": false`): its published ports are filtered like any listener.
    pub docker_iptables_off: bool,
}

impl Default for FwState {
    fn default() -> Self {
        Self {
            ufw_installed: false,
            ufw: None,
            ufw_enabled_conf: false,
            firewalld_active: false,
            nft_input_drop: Some(false),
            ufw_boot: None,
            ufw_ipv6_off: false,
            listeners: Vec::new(),
            ssh_ports: vec![22],
            docker: false,
            containers: None,
            docker_user_rules: None,
            docker_bind: docker::BindDefaults::default(),
            dockerd_ports: vec![2375, 2376, 2377, 7946],
            docker_iptables_off: false,
        }
    }
}

impl FwState {
    pub fn ufw_active(&self) -> bool {
        self.ufw.as_ref().map(|u| u.active).unwrap_or(self.ufw_enabled_conf)
    }

    /// The listener is a port Docker publishes for a container: its traffic never passes ufw's rules. Unless Docker
    /// was told to write no firewall rules: then docker-proxy is a listener like any other.
    pub fn docker_listener(&self, port: u16, process: &str) -> bool {
        !self.docker_iptables_off && (process == DOCKER_PROXY || (process == DOCKERD && !self.dockerd_ports.contains(&port)))
    }

    pub fn backend(&self) -> Backend {
        if self.ufw_installed && self.ufw_active() {
            Backend::Ufw
        } else if self.firewalld_active {
            Backend::Firewalld
        } else if self.nft_input_drop == Some(true) {
            Backend::Nftables
        } else {
            Backend::None
        }
    }
}

pub fn load_state() -> FwState {
    let ufw_installed = sys::command_exists("ufw");
    let mut ufw = if ufw_installed { sys::exec_root_noninteractive("ufw status verbose").map(|o| parse_ufw_status(&o)) } else { None };
    if let Some(u) = ufw.as_mut()
        && !u.active
        && let Some(added) = sys::exec_root_noninteractive("ufw show added")
    {
        u.rules = parse_ufw_added(&added);
    }
    let ufw_active = ufw.as_ref().map(|u| u.active).unwrap_or(false);
    let nft_input_drop = if ufw_active { Some(false) } else { other_input_filter() };
    let docker = sys::command_exists("dockerd") || Path::new("/var/lib/docker").is_dir();
    FwState {
        ufw_installed,
        ufw,
        ufw_enabled_conf: ufw_enabled(),
        firewalld_active: sys::unit_active("firewalld"),
        nft_input_drop,
        ufw_boot: (ufw_installed && Path::new("/run/systemd/system").is_dir()).then(|| sys::unit_enabled("ufw")),
        ufw_ipv6_off: ufw_installed && ufw_ipv6_off(),
        listeners: listening_sockets(),
        ssh_ports: ssh::current_ports(),
        docker,
        containers: if docker { docker::inspect_containers() } else { None },
        docker_user_rules: if docker { docker::docker_user_rules() } else { None },
        docker_bind: if docker { docker::load_bind_defaults() } else { docker::BindDefaults::default() },
        dockerd_ports: if docker { docker::load_daemon_ports() } else { Vec::new() },
        docker_iptables_off: docker && docker::load_iptables_off(),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Rendering & review (pure)
// ---------------------------------------------------------------------------------------------------------------------

fn port_label(port: u16, proto: &str, process: &str) -> String {
    if process.is_empty() { format!("{}/{}", port, proto) } else { format!("{}/{} ({})", port, proto, process) }
}

fn backend_label(s: &FwState) -> String {
    match s.backend() {
        Backend::Ufw => match &s.ufw {
            Some(u) => format!("ufw {} · default: {} incoming, {} outgoing", color::green("active"), u.incoming, u.outgoing),
            None => format!("ufw {} {}", color::green("enabled"), color::gray("(rules need root)")),
        },
        Backend::Firewalld => format!("firewalld {}", color::green("active")),
        Backend::Nftables => format!("nftables / iptables {} {}", color::green("input filter"), color::gray("(drops by default)")),
        Backend::None if s.ufw_installed => format!("ufw {}", color::yellow("inactive")),
        Backend::None => color::yellow("none (ufw not installed)"),
    }
}

pub fn render_show(s: &FwState) -> String {
    let mut lines = vec![format!("{} {}", color::bold_green("firewall"), color::gray("host firewall"))];
    lines.push(sys::row("backend", backend_label(s)));
    if let Some(u) = &s.ufw
        && !u.rules.is_empty()
    {
        lines.push(String::new());
        let rows: Vec<Vec<String>> = u
            .rules
            .iter()
            .map(|r| {
                let to = match (r.v6, r.to.split_once(" on ")) {
                    (true, Some((spec, iface))) => format!("{} (v6) on {}", spec, iface),
                    (true, None) => format!("{} (v6)", r.to),
                    (false, _) => r.to.clone(),
                };
                vec![to, r.action.clone(), r.from.clone(), color::gray(&r.comment)]
            })
            .collect();
        lines.extend(sys::table(&["ufw rule", "action", "from", "comment"], &rows));
    }

    let ufw = s.ufw.as_ref().filter(|u| u.active);
    let published = docker_published(s);
    lines.push(String::new());
    let rows: Vec<Vec<String>> = public_ports(&s.listeners)
        .into_iter()
        .map(|((port, proto), (addrs, process))| {
            let docker_port = s.docker_listener(port, &process);
            let container = published.get(&(port, proto.clone())).filter(|_| docker_port);
            // the reason given with the rule (--comment) or after the compose marker, when there is one
            let why = |reason: Option<String>| reason.map(|r| format!(" ({})", r)).unwrap_or_default();
            let status = match (s.backend(), ufw) {
                _ if container.is_some_and(|c| c.on_purpose) => {
                    let note = container.map(|c| c.note.as_str()).unwrap_or("");
                    let marker = if note.is_empty() { docker::EXCEPTION.to_string() } else { format!("{}: {}", docker::EXCEPTION, note) };
                    color::gray(&format!("open on purpose (# {})", marker))
                }
                // Docker forwards these to the container in its own iptables rules: ufw never sees the traffic
                (Backend::Ufw, Some(_)) if docker_port => color::yellow("open (Docker, not filtered by ufw)"),
                (Backend::Ufw, Some(u)) if u.allows(port, &proto) => {
                    format!("{}{}", color::green("allowed"), why(u.reason(port, &proto, true)))
                }
                (Backend::Ufw, Some(u)) if !u.ifaces_for(port, &proto).is_empty() => {
                    color::yellow(&format!("allowed on {} only", u.ifaces_for(port, &proto).join(", ")))
                }
                (Backend::Ufw, Some(u)) => color::gray(&format!("blocked{}", why(u.reason(port, &proto, false)))),
                (Backend::None, _) => color::yellow("exposed"),
                _ => color::gray("see firewall"),
            };
            let process = match container {
                Some(c) => format!("{} ({})", process, c.container),
                None => process,
            };
            vec![format!("{}/{}", port, proto), process, addrs.join(", "), status]
        })
        .collect();
    if rows.is_empty() {
        lines.push(sys::row("listening", color::gray("no public listeners")));
    } else {
        lines.extend(sys::table(&["listening", "process", "address", "firewall"], &rows));
    }
    lines.push(String::new());
    lines.push(sys::row("ssh port", s.ssh_ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ")));
    let (open, on_purpose): (Vec<String>, Vec<String>) = match &s.containers {
        Some(_) => {
            let (mut open, mut on_purpose) = (Vec::new(), Vec::new());
            for ((port, proto), p) in &published {
                if p.on_purpose {
                    on_purpose.push(docker::with_note(&format!("{}/{}", port, proto), &p.note));
                } else {
                    open.push(format!("{}/{}", port, proto));
                }
            }
            (open, on_purpose)
        }
        None => (docker_ports(s, &public_ports(&s.listeners)), Vec::new()),
    };
    let purpose =
        if on_purpose.is_empty() { String::new() } else { color::gray(&format!(" · open on purpose: {}", on_purpose.join(", "))) };
    let docker = if !s.docker {
        color::gray("not installed")
    } else if open.is_empty() && on_purpose.is_empty() {
        format!("installed {}", color::gray("(no ports published to everyone; ufw wouldn't filter them)"))
    } else if open.is_empty() {
        format!("installed{}", purpose)
    } else {
        format!(
            "{}{}",
            color::yellow(&format!("installed · {} published to everyone, past ufw (details: sq linux firewall review)", open.join(", "))),
            purpose
        )
    };
    lines.push(sys::row("docker", docker));
    lines.join("\n")
}

fn summary_line(s: &FwState) -> String {
    let public: Vec<String> =
        public_ports(&s.listeners).into_iter().map(|((p, proto), (_, process))| port_label(p, &proto, &process)).collect();
    format!(
        "{}  {} · listening publicly: {}",
        color::bold_green("firewall"),
        backend_label(s),
        if public.is_empty() { "none".to_string() } else { public.join(", ") }
    )
}

pub fn review(s: &FwState) -> Vec<Finding> {
    let mut f = Vec::new();
    let public = public_ports(&s.listeners);
    let list = |items: Vec<String>| items.join(", ");

    match s.backend() {
        Backend::Ufw => match &s.ufw {
            Some(u) => {
                if matches!(u.incoming.as_str(), "deny" | "reject") {
                    f.push(sys::ok(format!("ufw active · default {} incoming", u.incoming)));
                } else {
                    f.push(sys::fail(format!("ufw default incoming policy is {}: everything is reachable", u.incoming)).with_fix(FIX));
                }
                for p in &s.ssh_ports {
                    if u.allows(*p, "tcp") {
                        continue;
                    }
                    let only = u.restricted_to(*p, "tcp");
                    let trusted = u.allows_on(*p, "tcp");
                    if !only.is_empty() {
                        // a rule for the SSH port itself (a VPN like wg0, an admin IP): deliberate, so only reported
                        f.push(sys::info(format!(
                            "SSH port {}/tcp is allowed only {}: logins from anywhere else are blocked",
                            p,
                            only.join(", ")
                        )));
                    } else if !trusted.is_empty() {
                        // `ufw allow in on X`: a VPN (tailscale0) on purpose, or a bridge (lxdbr0, docker0) by accident
                        f.push(
                            sys::warn(format!(
                                "SSH port {}/tcp has no rule of its own: only interface {} (trusted as a whole) lets logins in, every other interface blocks them",
                                p,
                                trusted.join(", ")
                            ))
                            .with_fix(FIX),
                        );
                    } else {
                        f.push(sys::fail(format!("SSH port {}/tcp is not allowed: new logins are blocked", p)).with_fix(FIX));
                    }
                }
                if s.ufw_boot == Some(false) {
                    f.push(
                        sys::warn("ufw is active now, but ufw.service is not enabled: after a reboot the firewall stays off").with_fix(FIX),
                    );
                }
                if s.ufw_ipv6_off {
                    f.push(
                        sys::info(format!(
                            "ufw has IPV6=no ({}): it drops all IPv6 traffic, in and out, although this server has an IPv6 address",
                            UFW_DEFAULTS
                        ))
                        .with_details(vec![color::gray("to filter IPv6 like IPv4 instead: set IPV6=yes there, then sudo ufw reload")]),
                    );
                }
                // Docker's ports aren't ufw's to allow or block: reported with Docker below
                let (open, rest): (Vec<_>, Vec<_>) = public
                    .iter()
                    .filter(|((p, _), (_, process))| !s.docker_listener(*p, process))
                    .partition(|((p, proto), _)| u.allows(*p, proto));
                let (on_iface, blocked): (Vec<_>, Vec<_>) =
                    rest.into_iter().partition(|((p, proto), _)| !u.ifaces_for(*p, proto).is_empty());
                if !open.is_empty() {
                    f.push(sys::info(format!(
                        "open to everyone: {}",
                        list(open.iter().map(|((p, pr), (_, pc))| port_label(*p, pr, pc)).collect())
                    )));
                }
                let risky = risky_ports(open.iter().map(|((p, pr), (_, pc))| (*p, pr.as_str(), pc.as_str())));
                if !risky.is_empty() {
                    f.push(
                        sys::warn(format!("open to everyone, though rarely meant to be: {}", list(risky)))
                            .with_details(vec![
                                color::gray("anyone on the internet can try passwords and exploits against it"),
                                color::gray(
                                    "close it and reach it through an SSH tunnel or a VPN, or allow single addresses: sudo ufw allow from <address> to any port <port> proto tcp",
                                ),
                            ])
                            .with_fix(FIX),
                    );
                }
                if !on_iface.is_empty() {
                    f.push(sys::info(format!(
                        "open only on specific interfaces: {}",
                        list(
                            on_iface
                                .iter()
                                .map(|((p, pr), (_, pc))| format!("{} on {}", port_label(*p, pr, pc), u.ifaces_for(*p, pr).join(", ")))
                                .collect()
                        )
                    )));
                }
                if !blocked.is_empty() {
                    f.push(sys::ok(format!(
                        "blocked by ufw: {}",
                        list(blocked.iter().map(|((p, pr), (_, pc))| port_label(*p, pr, pc)).collect())
                    )));
                }
                let idle: Vec<String> = u
                    .managed_rules()
                    .into_iter()
                    .filter(|(spec, _)| {
                        let (port, proto) = spec.split_once('/').unwrap_or((spec, "tcp"));
                        port.parse::<u16>().is_ok_and(|p| !public.keys().any(|(lp, lproto)| *lp == p && lproto == proto))
                    })
                    .map(|(spec, _)| spec)
                    .collect();
                if !idle.is_empty() {
                    f.push(sys::info(format!("allowed but nothing listens: {}", list(idle))));
                }
            }
            None => f.push(sys::info("ufw is enabled; its rules need root (run without --no-sudo)")),
        },
        Backend::Firewalld => {
            f.push(sys::ok("firewalld active"));
            f.push(sys::info("sq manages ufw only: check the rules with firewall-cmd --list-all"));
        }
        Backend::Nftables => {
            f.push(sys::ok("a packet filter of its own is active (nftables / iptables: incoming is dropped by default)"));
            f.push(sys::info("sq manages ufw only: check the rules with nft list ruleset (or iptables -S)"));
        }
        Backend::None => {
            f.push(sys::fail("no host firewall is active (your provider's cloud firewall may still filter traffic)").with_fix(FIX));
            if !public.is_empty() {
                let risky = risky_ports(public.iter().map(|((p, pr), (_, pc))| (*p, pr.as_str(), pc.as_str())));
                let details =
                    if risky.is_empty() { Vec::new() } else { vec![color::gray(&format!("rarely meant to be public: {}", list(risky)))] };
                f.push(
                    sys::warn(format!(
                        "reachable from the internet: {}",
                        list(public.iter().map(|((p, pr), (_, pc))| port_label(*p, pr, pc)).collect())
                    ))
                    .with_details(details),
                );
            }
            if s.nft_input_drop.is_none() {
                f.push(sys::info("nftables rules need root to check (run without --no-sudo)"));
            }
        }
    }

    if s.docker {
        review_docker(s, &public, &mut f);
    }
    f
}

/// `5432/tcp (postgres) is a database` for the listeners that should rarely face the internet.
fn risky_ports<'a>(ports: impl Iterator<Item = (u16, &'a str, &'a str)>) -> Vec<String> {
    ports
        .filter_map(|(port, proto, process)| {
            risky_service(port, process).map(|kind| format!("{} is {}", port_label(port, proto, process), kind))
        })
        .collect()
}

/// Ports Docker publishes to everyone: per container (with the compose line to change, or how to mark it public on
/// purpose) when `docker inspect` works, else from the `docker-proxy` listeners.
fn review_docker(s: &FwState, public: &BTreeMap<(u16, String), (Vec<String>, String)>, f: &mut Vec<Finding>) {
    if s.docker_iptables_off {
        f.push(sys::info(
            "Docker writes no firewall rules here (\"iptables\": false): the ports it publishes are filtered like any other port",
        ));
        return;
    }
    let why = if s.backend() == Backend::Ufw {
        vec![
            "Docker sends traffic for a published port (-p) straight to the container with its own iptables rules".to_string(),
            "(nat PREROUTING → FORWARD); ufw only filters what is addressed to this host (INPUT), so its rules never apply".to_string(),
            "only a cloud firewall in front of the server can still block these ports".to_string(),
        ]
    } else {
        vec!["Docker sends traffic for published ports (-p) to the container with its own iptables rules".to_string()]
    };
    let gray = |v: Vec<String>| v.iter().map(|d| color::gray(d)).collect::<Vec<_>>();
    if let Some(list) = &s.containers {
        let exposure = docker::exposure_findings(list, s.docker_user_rules, s.docker_bind);
        let flagged = exposure.iter().any(|x| x.level >= sys::Level::Warn);
        let published = list.iter().any(|c| c.running && !c.exposed().is_empty());
        f.extend(exposure);
        if flagged && published {
            f.push(sys::info("why ufw doesn't apply to Docker's ports").with_details(gray(why)));
        } else if !published {
            f.push(sys::info(
                "Docker installed: a port it publishes on all interfaces (-p 8080:80) would skip ufw; publish on 127.0.0.1 (sq linux docker review)",
            ));
        }
        return;
    }
    let published = docker_ports(s, public);
    if published.is_empty() {
        f.push(sys::info(
            "Docker installed: a port it publishes on all interfaces (-p 8080:80) would skip ufw; publish on 127.0.0.1 (sq linux docker review)",
        ));
        return;
    }
    let mut details = why;
    details.push(format!(
        "{} only needed here (reverse proxy, SSH tunnel): publish as 127.0.0.1:<port>:<port>, or {}",
        if published.len() == 1 { "is it" } else { "are they" },
        "sq linux docker update --bind local"
    ));
    details.push("needed from outside, but only from some addresses: filter in the DOCKER-USER chain or the cloud firewall".to_string());
    details.push(format!(
        "public on purpose: end its compose ports line with # {} (per container: sq linux docker review)",
        docker::EXCEPTION
    ));
    f.push(sys::warn(format!("open to everyone through Docker, past ufw: {}", published.join(", "))).with_details(gray(details)));
}

/// ufw commands that move the current state to: default deny incoming, SSH ports via `ssh_rule`, `wanted` open.
pub fn plan_commands(s: &FwState, wanted: &[String], ssh_rule: &str) -> Vec<String> {
    let status = s.ufw.clone().unwrap_or_default();
    let mut cmds = Vec::new();
    // An inactive ufw doesn't print its policies: set both. An active one keeps `reject` incoming (as strict as deny)
    // and whatever outgoing policy was chosen on purpose.
    if !status.active || !matches!(status.incoming.as_str(), "deny" | "reject") {
        cmds.push("ufw default deny incoming".to_string());
    }
    if !status.active {
        cmds.push("ufw default allow outgoing".to_string());
    }
    let managed = status.managed_rules();
    let ssh_specs: Vec<String> = s.ssh_ports.iter().map(|p| format!("{}/tcp", p)).collect();
    let removed: Vec<&(String, String)> = managed.iter().filter(|(spec, _)| !ssh_specs.contains(spec) && !wanted.contains(spec)).collect();
    let removed_specs: Vec<String> = removed.iter().map(|(spec, _)| spec.clone()).collect();
    // SSH always ends up open to everyone: it is how you reach the server, so sq never leaves it to a guess.
    for spec in &ssh_specs {
        if !managed.iter().any(|(m, action)| m == spec && action == ssh_rule) {
            cmds.push(format!("ufw {} {} comment 'sq: ssh'", ssh_rule, spec));
        }
    }
    for spec in wanted.iter().filter(|w| !ssh_specs.contains(w)) {
        if !managed.iter().any(|(m, _)| m == spec) && !status.covers_spec(spec, &removed_specs) {
            cmds.push(format!("ufw allow {} comment 'sq'", spec));
        }
    }
    for (spec, action) in removed {
        cmds.push(format!("ufw delete {} {}", action, spec));
    }
    if !status.active {
        cmds.push("ufw --force enable".to_string());
    }
    // `ufw enable` turns the firewall on now; whether it comes back after a reboot is the unit's business
    if s.ufw_boot == Some(false) {
        cmds.push("systemctl enable ufw".to_string());
    }
    cmds
}

// ---------------------------------------------------------------------------------------------------------------------
// `update --allow` / `--blocked`: change only the ports named
// ---------------------------------------------------------------------------------------------------------------------

/// The `--comment` reason, kept in the rule as `sq: <reason>`. A leading `sq:` isn't doubled. Single quotes, control
/// characters and `#` are refused: the comment is passed to ufw in single quotes, and `ufw status` prints it after `#`.
pub fn rule_comment(raw: &str) -> Result<String, String> {
    let text = raw.trim();
    let text = text.strip_prefix("sq:").map(str::trim).unwrap_or(text);
    if text.is_empty() {
        return Err("write the reason, e.g. --comment \"client API\"".to_string());
    }
    if text.chars().any(|c| c == '\'' || c == '#' || c.is_control()) {
        return Err("use plain text: no ', # or control characters".to_string());
    }
    if text.chars().count() > 80 {
        return Err("keep it under 80 characters".to_string());
    }
    Ok(text.to_string())
}

/// `--allow` / `--blocked` values, comma-separated: `443/tcp`, `51820/udp`, `6000:6007/tcp`. A port or range without a
/// protocol means both: `443` → `443/tcp`, `443/udp`.
pub fn expand_ports(raw: &str) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for item in raw.split([',', ' ']).map(str::trim).filter(|s| !s.is_empty()) {
        let err = |_| {
            format!(
                "invalid port '{}': use a port (443 = tcp and udp), port/proto (443/tcp, 51820/udp) or a range (6000:6007, 6000:6007/tcp)",
                item
            )
        };
        let specs = if item.contains('/') {
            vec![sys::normalize_port_spec(item).map_err(err)?]
        } else {
            vec![
                sys::normalize_port_spec(&format!("{}/tcp", item)).map_err(err)?,
                sys::normalize_port_spec(&format!("{}/udp", item)).map_err(err)?,
            ]
        };
        for spec in specs {
            if !out.contains(&spec) {
                out.push(spec);
            }
        }
    }
    if out.is_empty() {
        return Err("enter at least one port, e.g. 443 (tcp and udp) or 443/tcp".to_string());
    }
    Ok(out)
}

/// `443/tcp` → (`443`, `tcp`); a spec without a protocol has an empty one.
fn spec_parts(spec: &str) -> (&str, &str) {
    spec.split_once('/').unwrap_or((spec, ""))
}

/// Simple rules for everyone (no address, no interface, one port or range), IPv4 line only, as (spec, action, comment):
/// the ones that open a port (`allow` / `limit`) or the ones that close it (`deny` / `reject`).
fn simple_rules(status: &UfwStatus, opening: bool) -> Vec<(String, String, String)> {
    let mut out: Vec<(String, String, String)> = Vec::new();
    for r in status.rules.iter().filter(|r| !r.v6 && rule_iface(r).is_none() && r.from.starts_with("Anywhere")) {
        let incoming = !r.action.contains("OUT") && !r.action.contains("FWD");
        let action = r.action.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
        let kind_ok = if opening { matches!(action.as_str(), "allow" | "limit") } else { matches!(action.as_str(), "deny" | "reject") };
        if !incoming || !kind_ok {
            continue;
        }
        if let Ok(spec) = sys::normalize_port_spec(&r.to)
            && !out.iter().any(|(s, ..)| *s == spec)
        {
            out.push((spec, action, r.comment.clone()));
        }
    }
    out
}

/// What `update --allow` / `--blocked` runs, and notes on ports that need nothing or stay as they are.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PortPlan {
    pub cmds: Vec<String>,
    pub notes: Vec<String>,
}

/// Plan `--allow` / `--blocked` (specs with a protocol, from `expand_ports`) against the current rules. Only these ports
/// change: every other rule stays.
/// - allow: a `deny` / `reject` rule for the port is deleted first (ufw uses the first rule that matches), then
///   `ufw allow <port> comment 'sq'`, unless a rule already opens it to everyone.
/// - blocked: the simple rules that open the port to everyone are deleted. With `deny` / `reject` incoming that blocks
///   it; with `allow` incoming a `ufw deny` rule is added. A port kept open by a rule sq doesn't edit (`80,443/tcp`, an
///   app profile, a range) is reported, not hidden, and so are rules for some addresses or interfaces, which stay.
/// - A rule for both protocols (`443`) that covers only one of the ports named is deleted and written again for the
///   other protocol, so that one stays as it was.
/// - `comment` (`--comment`) is the reason, kept in the rule as `sq: <reason>`: each port named gets a rule of its own
///   that carries it. A rule that exists gets the new comment (ufw updates it in place, the rule keeps its position);
///   a blocked port gets a `deny` rule even when ufw denies incoming by default, so the reason is recorded.
pub fn plan_ports(status: &UfwStatus, allow: &[String], block: &[String], comment: Option<&str>) -> PortPlan {
    let mut deletes: Vec<String> = Vec::new();
    let mut readds: Vec<(String, String, String)> = Vec::new();
    let mut removed: Vec<String> = Vec::new();
    let mut removed_for: Vec<String> = Vec::new();
    let mut remove = |rules: Vec<(String, String, String)>, targets: &[String]| {
        for (spec, action, comment) in rules {
            let hits: Vec<&String> =
                targets.iter().filter(|t| **t == spec || (spec_parts(&spec).1.is_empty() && spec_parts(t).0 == spec)).collect();
            if hits.is_empty() || removed.contains(&spec) {
                continue;
            }
            deletes.push(format!("ufw delete {} {}", action, spec));
            removed.push(spec.clone());
            removed_for.extend(hits.into_iter().cloned());
            if spec_parts(&spec).1.is_empty() {
                // `443` was both protocols: keep the one not named as it was
                for proto in ["tcp", "udp"] {
                    let other = format!("{}/{}", spec, proto);
                    if !targets.contains(&other) {
                        let comment = if comment.is_empty() { "sq".to_string() } else { comment.replace('\'', "") };
                        readds.push((action.clone(), other, comment.clone()));
                    }
                }
            }
        }
    };
    remove(simple_rules(status, false), allow);
    remove(simple_rules(status, true), block);

    let mut notes = Vec::new();
    let mut adds = Vec::new();
    let readded =
        |spec: &str, opening: bool| readds.iter().any(|(a, s, _)| s == spec && matches!(a.as_str(), "allow" | "limit") == opening);
    let tag = comment.map(|c| format!("sq: {}", c));
    // with a reason: the port's own rule carries it (written, or its comment replaced)
    let tagged = |t: &str, opening: bool, fallback: &str| -> Option<String> {
        let tag = tag.as_ref()?;
        match simple_rules(status, opening).into_iter().find(|(spec, ..)| spec == t && !removed.contains(spec)) {
            Some((_, _, c)) if c == *tag => None,
            Some((_, action, _)) => Some(format!("ufw {} {} comment '{}'", action, t, tag)),
            None => Some(format!("ufw {} {} comment '{}'", fallback, t, tag)),
        }
    };
    for t in allow {
        if tag.is_some() {
            match tagged(t, true, "allow") {
                Some(cmd) => adds.push(cmd),
                None => notes.push(format!("{} is already open to everyone, with this comment", t)),
            }
        } else if status.covers_spec(t, &removed) || readded(t, true) {
            notes.push(format!("{} is already open to everyone", t));
        } else {
            adds.push(format!("ufw allow {} comment 'sq'", t));
        }
    }
    let deny_default = matches!(status.incoming.as_str(), "deny" | "reject");
    for t in block {
        let (ports, proto) = spec_parts(t);
        if status.covers_spec(t, &removed) {
            let port = ports.parse::<u16>().unwrap_or(0);
            let rule = status
                .rules
                .iter()
                .find(|r| {
                    is_open_rule(r)
                        && rule_iface(r).is_none()
                        && !sys::normalize_port_spec(&r.to).is_ok_and(|s| removed.contains(&s))
                        && to_covers(&r.to, port, proto)
                })
                .map(|r| r.to.clone())
                .unwrap_or_default();
            notes.push(format!(
                "{} stays open through the rule {}, which sq doesn't edit: sudo ufw status numbered, then sudo ufw delete <number>",
                t, rule
            ));
            continue;
        }
        if tag.is_some() {
            if let Some(cmd) = tagged(t, false, "deny") {
                adds.push(cmd);
            } else if !removed_for.contains(t) {
                notes.push(format!("{} is already blocked, with this comment", t));
            }
        } else if !deny_default && !readded(t, false) {
            adds.push(format!("ufw deny {} comment 'sq: blocked'", t));
        } else if !removed_for.contains(t) {
            notes.push(format!("{} is already blocked (no rule opens it, and ufw denies incoming by default)", t));
        }
        if let Ok(port) = ports.parse::<u16>() {
            let only = status.restricted_to(port, proto);
            if !only.is_empty() {
                notes.push(format!("{} stays allowed {}: those rules are kept", t, only.join(", ")));
            }
        }
    }
    let mut cmds = deletes;
    cmds.extend(readds.into_iter().map(|(action, spec, comment)| format!("ufw {} {} comment '{}'", action, spec, comment)));
    cmds.extend(adds);
    PortPlan { cmds, notes }
}

/// One port question of `update`: keep a port open, or open a listener nothing lets in.
struct PortQuestion {
    key: String,
    port: String,
    /// What the port is now, for the list of answers: `open`, `blocked`, or `reachable` (no firewall is active).
    was: &'static str,
    /// The answer Enter gives.
    default_yes: bool,
    why: String,
    breaks: String,
    advice: String,
    now: String,
    about: String,
    ask: String,
}

impl PortQuestion {
    fn spec(&self) -> PromptSpec<'_> {
        PromptSpec {
            flag: &self.key,
            label: &self.port,
            about: &self.about,
            hint: "yes, no",
            default: if self.default_yes { "yes" } else { "no" }.into(),
            kind: ValueKind::Choice(sys::YES_NO),
            optional: false,
            now: self.now.clone(),
            why: &self.why,
            breaks: &self.breaks,
            advice: &self.advice,
            ask: &self.ask,
        }
    }
}

const WEB: &[&str] = &["80/tcp", "443/tcp"];

/// The questions of an interactive `update`: the ports to keep (rules sq manages; when the firewall is turned on for
/// the first time also the web ports with a listener), the other public listeners, and notes about ports that stay
/// open through a rule sq doesn't manage. SSH ports are always kept and not asked; Docker's ports aren't asked (ufw
/// doesn't filter them).
fn port_questions(s: &FwState) -> (Vec<PortQuestion>, Vec<PortQuestion>, Vec<String>) {
    let public = public_ports(&s.listeners);
    // without a running firewall nothing is blocked, whatever rules ufw has stored
    let active = s.ufw.as_ref().is_some_and(|u| u.active);
    let split = |spec: &str| spec.split_once('/').and_then(|(p, proto)| p.parse::<u16>().ok().map(|p| (p, proto.to_string())));
    let listener = |spec: &str| -> String {
        split(spec).and_then(|(p, proto)| public.get(&(p, proto))).map(|(_, process)| process.clone()).unwrap_or_default()
    };
    let managed: Vec<String> = s.ufw.as_ref().map(|u| u.managed_rules().into_iter().map(|(spec, _)| spec).collect()).unwrap_or_default();
    // the rule that opens a port to everyone when it is not one sq manages: `80,443/tcp`, an app profile, `Anywhere`
    let unmanaged = |port: u16, proto: &str| -> Option<String> {
        s.ufw.as_ref().and_then(|u| {
            u.rules
                .iter()
                .find(|r| {
                    is_open_rule(r) && rule_iface(r).is_none() && sys::normalize_port_spec(&r.to).is_err() && to_covers(&r.to, port, proto)
                })
                .map(|r| r.to.clone())
        })
    };
    let mut by_rule: Vec<(String, Vec<String>)> = Vec::new();
    let mut stays = |rule: String, spec: String| match by_rule.iter_mut().find(|(r, _)| *r == rule) {
        Some((_, ports)) if !ports.contains(&spec) => ports.push(spec),
        Some(_) => {}
        None => by_rule.push((rule, vec![spec])),
    };
    let single = |port: u16, proto: &str| format!("sudo ufw allow from <address> to any port {} proto {}", port, proto);

    let mut keep = Vec::new();
    for spec in default_allow(s).split(',').filter(|p| *p != "-") {
        let is_managed = managed.iter().any(|m| m == spec);
        if !is_managed
            && let Some((port, proto)) = split(spec)
            && let Some(rule) = unmanaged(port, &proto)
        {
            stays(rule, spec.to_string());
            continue;
        }
        let process = listener(spec);
        let who = if process.is_empty() { "nothing listens on it now".to_string() } else { format!("{} listens", process) };
        let web = WEB.contains(&spec);
        let risky = split(spec).and_then(|(port, proto)| risky_service(port, &process).map(|kind| (kind, single(port, &proto))));
        keep.push(PortQuestion {
            key: format!("keep {}", spec),
            port: spec.to_string(),
            // nothing listens: nothing is reachable, whatever the stored rule says
            was: if active || process.is_empty() { "open" } else { "reachable" },
            default_yes: true,
            now: match (active, is_managed, process.is_empty()) {
                (true, _, _) => format!("open to everyone · {}", who),
                (false, true, true) => format!("no firewall is active (a ufw rule for it is stored) · {}", who),
                (false, true, false) => format!("reachable: no firewall is active (a ufw rule for it is stored) · {}", who),
                (false, false, _) => format!("reachable: no firewall is active · {}", who),
            },
            about: if active {
                "a ufw rule that lets any address on the internet connect to this port".to_string()
            } else {
                "once ufw is on, only the ports you keep here stay reachable from the internet".to_string()
            },
            why: if web {
                "a public website or reverse proxy needs it".to_string()
            } else {
                "keep only the ports people or services outside this server must reach".to_string()
            },
            breaks: format!(
                "closing it: clients outside this server can no longer reach {} on it",
                if process.is_empty() { "anything" } else { process.as_str() }
            ),
            advice: match (&risky, process.is_empty(), web) {
                (Some((kind, cmd)), _, _) => format!(
                    "close it (n) unless outside clients must reach it directly: this is {}, a common target. Reach it through \
                     an SSH tunnel or a VPN, or allow single addresses afterwards ({})",
                    kind, cmd
                ),
                (None, true, _) => "close it (n) if no service will use it; keep it (y) if its service is only stopped".to_string(),
                (None, false, true) => "keep it (y) for a public website".to_string(),
                (None, false, false) => format!(
                    "keep it (y) if outside clients use {}; close it (n) if only this server, a reverse proxy or an SSH tunnel does",
                    process
                ),
            },
            ask: format!("keep {} open to everyone?", spec),
        });
    }
    let mut open = Vec::new();
    for ((port, proto), (_, process)) in &public {
        let spec = format!("{}/{}", port, proto);
        if s.docker_listener(*port, process) || (proto == "tcp" && s.ssh_ports.contains(port)) || keep.iter().any(|q| q.port == spec) {
            continue;
        }
        if s.ufw.as_ref().is_some_and(|u| u.allows(*port, proto)) {
            // open already: through a rule asked above (a range, `53` for both protocols) or one sq doesn't manage
            if let Some(rule) = unmanaged(*port, proto) {
                stays(rule, spec);
            }
            continue;
        }
        let name = if process.is_empty() { "a process".to_string() } else { process.clone() };
        let risky = risky_service(*port, process);
        let web = WEB.contains(&spec.as_str());
        let advice = match (risky, web) {
            (Some(kind), _) => format!("no (n): this is {}, a common target. Reach it through an SSH tunnel (ssh -L) or a VPN", kind),
            (None, true) => "yes (y) for a public website; no (n) if another proxy on this server faces the internet".to_string(),
            (None, false) => "no (n) if it sits behind a reverse proxy or you reach it through an SSH tunnel (ssh -L)".to_string(),
        };
        open.push(if active {
            PortQuestion {
                key: format!("open {}", spec),
                port: spec.clone(),
                was: "blocked",
                default_yes: false,
                now: format!("blocked · {} listens on all interfaces", name),
                about: format!("{} accepts connections from anywhere, but ufw blocks them from outside", name),
                why: format!("open it only if people or services outside this server must reach {} directly", name),
                breaks: format!("opening it: anyone on the internet can connect to {}, so it must handle logins and updates itself", name),
                advice,
                ask: format!("open {} to everyone?", spec),
            }
        } else {
            // reachable today: saying no here is what takes it off the internet
            PortQuestion {
                key: format!("open {}", spec),
                port: spec.clone(),
                was: "reachable",
                default_yes: false,
                now: format!("reachable: no firewall is active · {} listens on all interfaces", name),
                about: format!("{} accepts connections from anywhere and nothing filters them now; once ufw is on, it stays reachable only if you say yes here", name),
                why: format!("keep it only if people or services outside this server must reach {} directly", name),
                breaks: format!("no: clients outside this server lose {} on this port as soon as ufw is on. yes: anyone on the internet can keep connecting to it", name),
                advice,
                ask: format!("keep {} reachable for everyone?", spec),
            }
        });
    }
    let notes = by_rule
        .into_iter()
        .map(|(rule, ports)| {
            format!(
                "{} {} open through the rule \"{}\", which sq leaves alone (to change it: sudo ufw status numbered, then sudo ufw delete <number>)",
                ports.join(", "),
                if ports.len() == 1 { "stays" } else { "stay" },
                rule
            )
        })
        .collect();
    (keep, open, notes)
}

/// The default allow list: the simple rules that exist (minus SSH). When the firewall is turned on for the first time,
/// also 80 / 443 if a web server of this host listens there: it is reachable today, and enabling ufw should not take
/// a website down. With ufw active, a blocked web port stays blocked unless it is asked for.
fn default_allow(s: &FwState) -> String {
    let ssh: Vec<String> = s.ssh_ports.iter().map(|p| format!("{}/tcp", p)).collect();
    let mut out: Vec<String> = s
        .ufw
        .as_ref()
        .map(|u| u.managed_rules().into_iter().map(|(spec, _)| spec).filter(|spec| !ssh.contains(spec)).collect())
        .unwrap_or_default();
    if !s.ufw.as_ref().is_some_and(|u| u.active) {
        let public = public_ports(&s.listeners);
        for p in [80u16, 443] {
            let spec = format!("{}/tcp", p);
            if public.get(&(p, "tcp".to_string())).is_some_and(|(_, process)| !s.docker_listener(p, process)) && !out.contains(&spec) {
                out.push(spec);
            }
        }
    }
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
        // options without an action belong to the default one: `sq linux firewall --no-sudo`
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
    sys::print_review("firewall", &collect_review());
}

fn run_update(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &["--allow", "--blocked", "--comment", "--ssh"], &["--no-revert"]);
    if opts.help {
        return print_help();
    }
    let real = sys::require_linux(opts.dry_run);
    // before reading any state, held until sq exits: no second ssh/firewall update backs up or reverts over this one
    let _lock = if real && !opts.dry_run { sys::begin_guarded_update() } else { None };
    let mut state = if real {
        sys::prepare_root_reads(false);
        load_state()
    } else {
        FwState::default()
    };

    if real {
        match state.backend() {
            Backend::Firewalld | Backend::Nftables => {
                let name = if state.backend() == Backend::Firewalld { "firewalld" } else { "its own nftables / iptables rules" };
                eprintln!(
                    "{} this host already uses {}: sq manages ufw only, and running both conflicts",
                    color::bold_red("refused:"),
                    name
                );
                std::process::exit(1);
            }
            _ => {}
        }
        if state.ufw_installed && state.ufw.is_none() {
            eprintln!("{} reading ufw rules needs root (sudo failed)", color::bold_red("error:"));
            std::process::exit(1);
        }
        // Keep the port of the current SSH session reachable too (e.g. when connected through a forwarded port).
        if let Some((_, port)) = sys::ssh_session_endpoint()
            && !state.ssh_ports.contains(&port)
            && state.listeners.iter().any(|l| l.port == port && l.proto == "tcp")
        {
            state.ssh_ports.push(port);
        }
    }

    if opts.value("--allow").is_some() || opts.value("--blocked").is_some() {
        return run_port_update(&opts, real, &state);
    }
    if opts.value("--comment").is_some() {
        eprintln!("{} --comment goes with --allow or --blocked: it is the reason kept in those rules", color::bold_red("error:"));
        std::process::exit(1);
    }

    println!("{}", summary_line(&state));

    let ssh_specs: Vec<String> = state.ssh_ports.iter().map(|p| format!("{}/tcp", p)).collect();
    let ssh_list = ssh_specs.join(", ");
    let (keep, open, notes) = port_questions(&state);
    let interactive = !opts.yes && sys::stdin_is_terminal();
    let allow = if interactive {
        for note in &notes {
            println!("{} {}", color::gray("·"), color::gray(note));
        }
        // one question per port: keep the ones open now, open the blocked listeners, then any others
        let keys: Vec<String> =
            keep.iter().chain(open.iter()).map(|q| q.key.clone()).chain(["--allow".to_string(), "--ssh".to_string()]).collect();
        sys::begin_questions(&opts, &keys.iter().map(String::as_str).collect::<Vec<_>>());
        let mut wanted: Vec<String> = Vec::new();
        for q in keep.iter().chain(open.iter()) {
            let Some(answer) = sys::resolve_value(&opts, &q.spec()) else {
                return sys::cancelled();
            };
            sys::amend_answer(
                q.was,
                if answer == "yes" {
                    "open"
                } else if q.was == "blocked" {
                    "blocked"
                } else {
                    "closed"
                },
            );
            if answer == "yes" {
                wanted.push(q.port.clone());
            }
        }
        let Some(more) = sys::resolve_value(
            &opts,
            &PromptSpec {
                flag: "--allow",
                label: "other ports",
                about: "more ports to open to everyone, e.g. for a service you'll start later (comma-separated)",
                hint: "51820/udp, 8443/tcp   ('-' = none)",
                default: "-".into(),
                kind: ValueKind::Ports,
                optional: true,
                advice: "- (none), unless you know a port is needed",
                ask: "other ports to open?",
                ..Default::default()
            },
        ) else {
            return sys::cancelled();
        };
        wanted.extend(more.split(',').filter(|p| *p != "-" && !wanted.contains(&p.to_string())).map(String::from).collect::<Vec<_>>());
        if wanted.is_empty() { "-".to_string() } else { wanted.join(",") }
    } else {
        sys::begin_questions(&opts, &["--allow", "--ssh"]);
        let allow_hint = format!("80/tcp, 443/tcp, 51820/udp   (SSH {} is always kept; '-' = none)", ssh_list);
        let Some(allow) = sys::resolve_value(
            &opts,
            &PromptSpec {
                flag: "--allow",
                label: "allowed ports",
                about: "ports open to everyone besides SSH (comma-separated)",
                hint: &allow_hint,
                default: default_allow(&state),
                kind: ValueKind::Ports,
                optional: true,
                ..Default::default()
            },
        ) else {
            return sys::cancelled();
        };
        allow
    };
    let current_ssh_rule =
        state.ufw.as_ref().and_then(|u| u.managed_rules().into_iter().find(|(spec, _)| ssh_specs.contains(spec)).map(|(_, a)| a));
    let ssh_about = format!(
        "how ufw opens SSH ({}): allow = always; limit = an address that opens 6 or more connections within 30 seconds \
         is blocked for a while",
        ssh_list
    );
    let Some(ssh_rule) = sys::resolve_value(
        &opts,
        &PromptSpec {
            flag: "--ssh",
            label: "SSH rule",
            about: &ssh_about,
            hint: "allow, limit",
            default: current_ssh_rule.clone().unwrap_or_else(|| "allow".to_string()),
            kind: ValueKind::Choice(SSH_RULE),
            optional: false,
            now: current_ssh_rule.unwrap_or_default(),
            why: "limit slows down password guessing from one address",
            breaks: "limit can block you when a tool opens many SSH connections quickly (Ansible, scp or rsync in a loop, \
                     VS Code Remote)",
            advice: "limit while password logins are on; allow when SSH accepts keys only",
            ask: "how should ufw open SSH?",
        },
    ) else {
        return sys::cancelled();
    };
    sys::print_answers();

    let wanted: Vec<String> = if allow == "-" { Vec::new() } else { allow.split(',').map(String::from).collect() };
    let cmds = plan_commands(&state, &wanted, &ssh_rule);
    if let Some(u) = &state.ufw {
        for p in state.ssh_ports.iter().filter(|p| !u.allows(**p, "tcp")) {
            let mut only = u.restricted_to(*p, "tcp");
            for iface in u.allows_on(*p, "tcp") {
                let place = format!("on interface {}", iface);
                if !only.contains(&place) {
                    only.push(place);
                }
            }
            if !only.is_empty() {
                println!(
                    "{} SSH {}/tcp is allowed only {} now: this update also opens it to everyone (sq always keeps SSH reachable)",
                    color::yellow("⚠"),
                    p,
                    only.join(", ")
                );
            }
        }
    }
    if real && state.ufw_installed && cmds.is_empty() {
        println!();
        println!("{} already up to date (ufw active, rules match)", color::green("✓"));
        return;
    }

    println!();
    println!("will run:");
    if !state.ufw_installed {
        println!("  {}", color::yellow(&sys::apt_install_cmd(&["ufw"])));
    }
    for c in &cmds {
        println!("  {}", color::yellow(&sys::sudo(c)));
    }
    if let Some(u) = &state.ufw {
        let kept: Vec<String> = u
            .rules
            .iter()
            .filter(|r| !r.v6 && !(is_open_rule(r) && sys::normalize_port_spec(&r.to).is_ok()))
            .map(|r| format!("{} {} {}", r.to, r.action, r.from))
            .collect();
        if !kept.is_empty() {
            println!("{}", color::gray(&format!("kept as is (not managed by sq): {}", kept.join("; "))));
        }
    }
    // not with "iptables": false, where Docker writes no rules and its ports are filtered like any other
    if state.docker && !state.docker_iptables_off {
        println!("{} Docker-published ports bypass ufw: publish on 127.0.0.1 or filter in DOCKER-USER", color::yellow("⚠"));
    }
    if !opts.has("--no-revert") {
        println!(
            "{}",
            color::gray(&format!(
                "safety: if you don't confirm a fresh login within {}s, the previous ufw state is restored",
                sys::REVERT_SECS
            ))
        );
    }

    if real && !opts.dry_run {
        sys::require_revert_tools(opts.has("--no-revert"));
    }
    if !sys::confirm_apply(&opts, "apply these ufw changes now?") {
        return;
    }
    if !sys::sudo_validate() {
        std::process::exit(1);
    }
    if !state.ufw_installed && !sys::apt_install(&["ufw"]) {
        eprintln!("{} failed to install ufw", color::bold_red("error:"));
        std::process::exit(1);
    }

    // Back up after installing, so a fresh install's default files are what a revert restores.
    let was_active = state.ufw_active() && state.ufw_installed;
    let backup = sys::FileBackup::new("firewall", UFW_FILES);
    if let Err(e) = backup.take() {
        eprintln!("{} {}", color::bold_red("error:"), e);
        std::process::exit(1);
    }
    let revert_script = format!("{}; {}", backup.restore_script(), if was_active { "ufw reload" } else { "ufw --force disable" });
    let ssh_port = sys::ssh_session_endpoint().map(|(_, p)| p).unwrap_or_else(|| state.ssh_ports.first().copied().unwrap_or(22));

    let kept = sys::guarded_apply("firewall", &revert_script, &sys::ssh_test_command(ssh_port), opts.has("--no-revert"), || {
        for c in &cmds {
            if !sys::run_shown(&sys::sudo(c)) {
                return Err(format!("command failed: {}", c));
            }
        }
        Ok(())
    });
    if !kept {
        std::process::exit(1);
    }
    println!();
    util::print(render_show(&load_state()));
}

/// `update --allow <ports>` / `--blocked <ports>`: open or close only the ports named. Nothing else is asked or changed
/// (the SSH rule only with `--ssh`). Closing a port can cut a connection that runs through it (a VPN), so a plan that
/// removes access, and `--ssh`, keep the fresh-login check; one that only opens ports applies without it.
fn run_port_update(opts: &sys::ActionArgs, real: bool, state: &FwState) {
    let read = |flag: &str| match opts.value(flag) {
        None => Vec::new(),
        Some(raw) => expand_ports(raw).unwrap_or_else(|e| {
            eprintln!("{} {}: {}", color::bold_red("error:"), flag, e);
            std::process::exit(1);
        }),
    };
    let (allow, block) = (read("--allow"), read("--blocked"));
    let comment = opts.value("--comment").map(|raw| {
        rule_comment(raw).unwrap_or_else(|e| {
            eprintln!("{} --comment: {}", color::bold_red("error:"), e);
            std::process::exit(1);
        })
    });
    let refuse = |msg: String| -> ! {
        eprintln!("{} {}", color::bold_red("refused:"), msg);
        std::process::exit(1);
    };
    let both: Vec<&String> = allow.iter().filter(|a| block.contains(a)).collect();
    if !both.is_empty() {
        refuse(format!("{} is in both --allow and --blocked", both.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")));
    }
    for t in &block {
        if let Some(p) = state.ssh_ports.iter().find(|p| to_covers(t, **p, "tcp")) {
            refuse(format!("{} includes the SSH port {}/tcp: sq always keeps SSH reachable, or you would be locked out", t, p));
        }
    }
    // dry run off Linux: preview against an active ufw that denies incoming and has no rules yet
    let status = match (&state.ufw, real) {
        (Some(u), _) if u.active => u.clone(),
        (_, false) => UfwStatus { active: true, incoming: "deny".into(), outgoing: "allow".into(), rules: Vec::new() },
        _ => refuse(format!(
            "ufw is not {} yet: run {} first (it turns ufw on and keeps SSH open), then open or close single ports with --allow / --blocked",
            if state.ufw_installed { "active" } else { "installed" },
            FIX
        )),
    };
    println!("{}  {}", color::bold_green("firewall"), backend_label(state));

    let mut plan = plan_ports(&status, &allow, &block, comment.as_deref());
    if let Some(rule) = opts.value("--ssh") {
        let Ok(rule) = sys::validate_value(ValueKind::Choice(SSH_RULE), false, rule) else {
            refuse(format!("--ssh {}: use allow or limit", rule));
        };
        let managed = status.managed_rules();
        for spec in state.ssh_ports.iter().map(|p| format!("{}/tcp", p)) {
            if !managed.iter().any(|(m, action)| *m == spec && *action == rule) {
                plan.cmds.push(format!("ufw {} {} comment 'sq: ssh'", rule, spec));
            }
        }
    }
    for note in &plan.notes {
        println!("{} {}", color::gray("·"), color::gray(note));
    }
    // ufw never sees the traffic of a port Docker publishes: neither rule changes anything for it
    let published = docker_published(state);
    for t in allow.iter().chain(block.iter()) {
        let (ports, proto) = spec_parts(t);
        let docker: Vec<String> = public_ports(&state.listeners)
            .into_iter()
            .filter(|((p, pr), (_, process))| pr == proto && to_covers(ports, *p, proto) && state.docker_listener(*p, process))
            .map(|((p, pr), _)| match published.get(&(p, pr.clone())) {
                Some(c) => format!("{}/{} (container {})", p, pr, c.container),
                None => format!("{}/{}", p, pr),
            })
            .collect();
        if !docker.is_empty() {
            println!(
                "{} {} is published by Docker, which skips ufw: this rule changes nothing for it (see sq linux docker review)",
                color::yellow("⚠"),
                docker.join(", ")
            );
        }
    }
    if plan.cmds.is_empty() {
        println!("{} nothing to change", color::green("✓"));
        return;
    }

    println!();
    println!("will run:");
    for c in &plan.cmds {
        println!("  {}", color::yellow(&sys::sudo(c)));
    }
    // only a change that takes access away needs the fresh-login check
    let closes =
        plan.cmds.iter().any(|c| ["ufw delete allow ", "ufw delete limit ", "ufw deny ", "ufw reject "].iter().any(|p| c.starts_with(p)));
    let check = (closes || opts.value("--ssh").is_some()) && !opts.has("--no-revert");
    if check {
        println!(
            "{}",
            color::gray(&format!(
                "safety: closing a port can cut a connection that runs through it; if you don't confirm a fresh login within {}s, the previous ufw state is restored",
                sys::REVERT_SECS
            ))
        );
    }
    if real && !opts.dry_run {
        sys::require_revert_tools(!check);
    }
    if !sys::confirm_apply(opts, "apply these ufw changes now?") {
        return;
    }
    if !sys::sudo_validate() {
        std::process::exit(1);
    }
    let backup = sys::FileBackup::new("firewall", UFW_FILES);
    if let Err(e) = backup.take() {
        eprintln!("{} {}", color::bold_red("error:"), e);
        std::process::exit(1);
    }
    let revert_script = format!("{}; ufw reload", backup.restore_script());
    let ssh_port = sys::ssh_session_endpoint().map(|(_, p)| p).unwrap_or_else(|| state.ssh_ports.first().copied().unwrap_or(22));
    let kept = sys::guarded_apply("firewall", &revert_script, &sys::ssh_test_command(ssh_port), !check, || {
        for c in &plan.cmds {
            if !sys::run_shown(&sys::sudo(c)) {
                return Err(format!("command failed: {}", c));
            }
        }
        Ok(())
    });
    if !kept {
        std::process::exit(1);
    }
    println!();
    util::print(render_show(&load_state()));
}

pub fn print_help() {
    let actions = color::bold_green("actions:");
    let update_opts = color::bold_green("update options:");
    let common = color::bold_green("common options:");
    let examples = color::bold_green("examples:");
    util::print(format!(
        r#"
info : show, review & update the host firewall (ufw)
usage: sq linux firewall [show|review|update] [options]

{actions}
  show      (default) active firewall, ufw rules, public listening ports and whether they are allowed
  review    check that a firewall is active (now, and after a reboot), incoming is denied, SSH is allowed,
            and what is exposed: databases and the like open to everyone are flagged
  update    ufw: install if missing, default deny incoming (allow outgoing when enabling ufw), keep the
            SSH port open to everyone, ask one question per port (keep it / open it), remove the
            other simple port rules, enable; then asks you to confirm a fresh login (auto-revert)
            with --allow / --blocked: open or close only the ports named, nothing else is asked or changed

{update_opts}
  --allow <ports>       open only these ports to everyone, e.g. 443/tcp,51820/udp; other rules stay as they are
  --blocked <ports>     close only these ports for everyone (the SSH port is refused); other rules stay
  --comment <text>      with --allow / --blocked: why, kept in the rule as 'sq: <text>' and shown by
                        sq linux firewall (a blocked port then gets a deny rule to hold it)
                        a port without /tcp or /udp means both: 443 = 443/tcp and 443/udp
                        (needs ufw active; closing a port asks you to confirm a fresh login, opening one doesn't)
  --ssh <allow|limit>   how the SSH port is opened; limit blocks an IP after 6 connections in 30s
  --no-revert           apply without the auto-revert timer / confirmation

{common}
  -y, --yes          no value prompts and no "apply?" question (the keep-or-revert check still runs)
  --dry-run          preview the ufw commands and stop (also runs on macOS)
  --no-sudo          show/review: never ask for the sudo password (ufw rules are skipped)
  -h, --help         show this help message

notes: hosts already filtered by firewalld, an nftables ruleset or iptables rules are left alone.
       Docker-published ports bypass ufw. Rules restricted to an address or interface, multi-port rules
       (80,443/tcp) and app profiles are kept as they are.

{examples}
  sq linux firewall
  sq linux firewall review
  sq linux firewall update
  sq linux firewall update --allow 443/tcp
  sq linux firewall update --allow 8443 --blocked 8080/tcp
  sq linux firewall update --allow 51820/udp --comment "wireguard vpn"
  sq linux firewall update --ssh limit -y"#
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    const SS: &str = "udp   UNCONN 0      0      127.0.0.53%lo:53        0.0.0.0:*    users:((\"systemd-resolve\",pid=420,fd=13))
tcp   LISTEN 0      128          0.0.0.0:22         0.0.0.0:*    users:((\"sshd\",pid=600,fd=3))
tcp   LISTEN 0      128             [::]:22            [::]:*    users:((\"sshd\",pid=600,fd=4))
tcp   LISTEN 0      4096               *:80               *:*    users:((\"nginx\",pid=7,fd=6))
tcp   LISTEN 0      80         127.0.0.1:3306       0.0.0.0:*
tcp   LISTEN 0      244          0.0.0.0:5432       0.0.0.0:*    users:((\"postgres\",pid=9,fd=5))
";

    const UFW: &str = "Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22/tcp                     LIMIT IN    Anywhere                   # sq: ssh
80,443/tcp                 ALLOW IN    Anywhere
8080/tcp                   ALLOW IN    Anywhere                   # sq
5432/tcp                   ALLOW IN    10.0.0.0/8
22/tcp (v6)                LIMIT IN    Anywhere (v6)              # sq: ssh
";

    fn state(ufw: Option<&str>) -> FwState {
        FwState {
            ufw_installed: true,
            ufw: ufw.map(parse_ufw_status),
            ufw_enabled_conf: ufw.is_some(),
            listeners: parse_ss(SS),
            ..Default::default()
        }
    }

    #[test]
    fn test_parse_ss_and_public() {
        let l = parse_ss(SS);
        assert_eq!(l.len(), 6);
        assert_eq!((l[1].proto.as_str(), l[1].addr.as_str(), l[1].port, l[1].process.as_str()), ("tcp", "0.0.0.0", 22, "sshd"));
        assert_eq!(l[2].addr, "[::]");
        assert!(!l[0].is_public() && l[1].is_public() && l[2].is_public() && l[3].is_public() && !l[4].is_public());
        assert_eq!(l[4].process, "");
        let public = public_ports(&l);
        assert_eq!(public.keys().cloned().collect::<Vec<_>>(), vec![(22, "tcp".into()), (80, "tcp".into()), (5432, "tcp".into())]);
        assert_eq!(public[&(22, "tcp".into())].0, vec!["0.0.0.0", "[::]"]);
    }

    #[test]
    fn test_parse_ufw_status_and_allows() {
        let u = parse_ufw_status(UFW);
        assert!(u.active);
        assert_eq!((u.incoming.as_str(), u.outgoing.as_str()), ("deny", "allow"));
        assert_eq!(u.rules.len(), 5);
        assert_eq!(u.rules[0].comment, "sq: ssh");
        assert!(u.rules[4].v6 && u.rules[4].to == "22/tcp");
        assert!(u.allows(22, "tcp") && u.allows(443, "tcp") && !u.allows(443, "udp"));
        assert!(!u.allows(5432, "tcp"), "restricted to 10.0.0.0/8 is not open to everyone");
        assert_eq!(
            u.managed_rules(),
            vec![("22/tcp".to_string(), "limit".to_string()), ("8080/tcp".to_string(), "allow".to_string())],
            "80,443/tcp is a multi-port rule, not a simple one"
        );
    }

    #[test]
    fn test_to_covers() {
        assert!(to_covers("6000:6007/tcp", 6003, "tcp"));
        assert!(!to_covers("6000:6007/tcp", 6008, "tcp"));
        assert!(to_covers("22", 22, "udp"));
        assert!(to_covers("OpenSSH", 22, "tcp"));
        assert!(to_covers("Nginx Full", 443, "tcp"));
        assert!(to_covers("Anywhere on eth0", 1234, "tcp"));
        assert!(!to_covers("Unknown App", 22, "tcp"));
    }

    #[test]
    fn test_review_no_firewall() {
        let s = FwState { ufw_installed: false, listeners: parse_ss(SS), ..Default::default() };
        let f = review(&s);
        assert_eq!(f[0].level, sys::Level::Fail);
        assert!(f[1].message.contains("22/tcp (sshd)") && f[1].message.contains("5432/tcp (postgres)") && !f[1].message.contains("3306"));
    }

    #[test]
    fn test_review_ufw_active() {
        let f = review(&state(Some(UFW)));
        assert!(f.iter().any(|x| x.level == sys::Level::Ok && x.message.contains("default deny incoming")));
        assert!(f.iter().any(|x| x.message.starts_with("open to everyone: 22/tcp (sshd), 80/tcp (nginx)")));
        assert!(f.iter().any(|x| x.message == "blocked by ufw: 5432/tcp (postgres)"));
        assert!(f.iter().any(|x| x.message == "allowed but nothing listens: 8080/tcp"));
        assert!(sys::worst_level(&f) <= sys::Level::Info, "{:?}", f);

        let mut s = state(Some(UFW));
        s.ssh_ports = vec![2222];
        assert!(review(&s).iter().any(|x| x.level == sys::Level::Fail && x.message.contains("2222/tcp is not allowed")));
    }

    #[test]
    fn test_review_docker_warning() {
        let mut s = state(Some(UFW));
        s.docker = true;
        assert!(review(&s).iter().any(|x| x.level == sys::Level::Info && x.message.starts_with("Docker installed: a port it publishes")));
        s.listeners.push(Listener { proto: "tcp".into(), addr: "0.0.0.0".into(), port: 8081, process: "docker-proxy".into() });
        s.listeners.push(Listener { proto: "tcp".into(), addr: "::".into(), port: 8081, process: "docker-proxy".into() });
        let f = review(&s);
        let docker = f.iter().find(|x| x.message == "open to everyone through Docker, past ufw: 8081/tcp").unwrap();
        assert_eq!(docker.level, sys::Level::Warn);
        assert!(docker.details.iter().any(|d| d.contains("sq linux docker update --bind local")), "{:?}", docker.details);
        // ufw has no rule for 8081, but it isn't "blocked by ufw"
        assert!(!f.iter().any(|x| x.message.starts_with("blocked by ufw") && x.message.contains("8081")), "{:?}", f);
        let show = render_show(&s);
        let row = show.lines().find(|l| l.contains("8081/tcp") && l.contains("docker-proxy")).unwrap();
        assert!(row.contains("open (Docker, not filtered by ufw)") && !row.contains("blocked"), "{}", row);
        assert!(show.contains("8081/tcp published to everyone, past ufw"), "{}", show);
    }

    #[test]
    fn test_port_questions() {
        let mut s = state(Some(UFW));
        s.listeners = vec![
            Listener { proto: "tcp".into(), addr: "0.0.0.0".into(), port: 22, process: "sshd".into() },
            Listener { proto: "tcp".into(), addr: "0.0.0.0".into(), port: 80, process: "caddy".into() },
            Listener { proto: "tcp".into(), addr: "0.0.0.0".into(), port: 8080, process: "api".into() },
            Listener { proto: "tcp".into(), addr: "0.0.0.0".into(), port: 9000, process: "node".into() },
            Listener { proto: "tcp".into(), addr: "0.0.0.0".into(), port: 5244, process: "docker-proxy".into() },
            Listener { proto: "tcp".into(), addr: "127.0.0.1".into(), port: 5432, process: "postgres".into() },
        ];
        let (keep, open, notes) = port_questions(&s);
        let ports = |v: &[PortQuestion]| v.iter().map(|q| q.port.clone()).collect::<Vec<_>>();
        assert_eq!(ports(&keep), vec!["8080/tcp"], "the rules sq manages");
        assert!(!ports(&keep).iter().chain(ports(&open).iter()).any(|p| p == "22/tcp"), "SSH is always kept, not asked");
        assert_eq!(ports(&open), vec!["9000/tcp"], "allowed, docker-proxy and loopback listeners aren't asked");
        let node = open[0].spec();
        assert_eq!((node.default.as_str(), node.ask), ("no", "open 9000/tcp to everyone?"));
        assert!(node.now.contains("blocked · node listens"), "{}", node.now);
        let api = keep[0].spec();
        assert!(api.now.starts_with("open to everyone · api listens"), "{}", api.now);
        // 80 is open through `80,443/tcp`, a rule sq leaves alone: asking "keep it?" would promise what a no can't do
        assert_eq!(notes.len(), 1, "{:?}", notes);
        assert!(notes[0].starts_with("80/tcp stays open through the rule \"80,443/tcp\", which sq leaves alone"), "{}", notes[0]);

        // ufw active and a web server that nothing lets in: blocked on purpose until asked for, never opened by default
        let head = "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW IN    Anywhere\n";
        let mut s = state(Some(head));
        s.listeners = vec![
            Listener { proto: "tcp".into(), addr: "0.0.0.0".into(), port: 80, process: "nginx".into() },
            Listener { proto: "tcp".into(), addr: "0.0.0.0".into(), port: 5432, process: "postgres".into() },
            Listener { proto: "tcp".into(), addr: "0.0.0.0".into(), port: 8095, process: "dockerd".into() },
            Listener { proto: "tcp".into(), addr: "0.0.0.0".into(), port: 2375, process: "dockerd".into() },
        ];
        assert_eq!(default_allow(&s), "-");
        let (keep, open, _) = port_questions(&s);
        assert!(keep.is_empty());
        // dockerd holds 8095 for a container (userland proxy off): not ufw's to open. Its API port 2375 is.
        assert_eq!(ports(&open), vec!["80/tcp", "2375/tcp", "5432/tcp"]);
        assert!(open.iter().all(|q| !q.default_yes && q.was == "blocked"));
        assert!(open[0].advice.starts_with("yes (y) for a public website"), "{}", open[0].advice);
        assert!(open[1].advice.contains("this is the Docker API without TLS"), "{}", open[1].advice);
        assert!(open[2].advice.starts_with("no (n): this is a database, a common target"), "{}", open[2].advice);
        assert!(plan_commands(&s, &[], "allow").is_empty(), "-y on an active firewall opens nothing new");

        // no firewall yet: everything is reachable today, and the questions say so
        let mut s = FwState {
            ufw_installed: true,
            ufw: Some(parse_ufw_status("Status: inactive\n")),
            listeners: s.listeners,
            ..Default::default()
        };
        assert_eq!(default_allow(&s), "80/tcp", "a web server stays reachable when the firewall is turned on");
        let (keep, open, _) = port_questions(&s);
        let web = keep[0].spec();
        assert_eq!((web.default.as_str(), web.ask, keep[0].was), ("yes", "keep 80/tcp open to everyone?", "reachable"));
        assert_eq!(web.now, "reachable: no firewall is active · nginx listens");
        let db = open.iter().find(|q| q.port == "5432/tcp").unwrap();
        assert_eq!((db.was, db.default_yes, db.ask.as_str()), ("reachable", false, "keep 5432/tcp reachable for everyone?"));
        assert!(db.now.starts_with("reachable: no firewall is active · postgres listens"), "{}", db.now);
        assert!(db.breaks.starts_with("no: clients outside this server lose postgres on this port as soon as ufw is on"), "{}", db.breaks);
        // a rule stored in an inactive ufw
        s.ufw.as_mut().unwrap().rules = parse_ufw_added("ufw allow 8443/tcp\nufw allow 'Nginx Full'\n");
        let (keep, _, notes) = port_questions(&s);
        assert_eq!(ports(&keep), vec!["8443/tcp"]);
        // nothing listens on 8443: nothing is "reachable" there, the stored rule is all there is
        assert_eq!(keep[0].now, "no firewall is active (a ufw rule for it is stored) · nothing listens on it now");
        assert_eq!(keep[0].was, "open");
        assert!(notes[0].starts_with("80/tcp stays open through the rule \"Nginx Full\""), "{:?}", notes);
    }

    #[test]
    fn test_other_packet_filters_boot_state_and_risky_ports() {
        // nftables: policy drop, or a chain that ends by dropping / rejecting everything
        let policy = "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\ttcp dport 22 accept\n\t}\n}\n";
        assert!(nft_input_filter(policy));
        let tail = "table ip filter {\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy accept;\n\t\tiifname \"lo\" counter packets 1 bytes 2 accept\n\t\ttcp dport 22 counter packets 3 bytes 180 accept\n\t\tcounter packets 9 bytes 540 reject with icmp type host-prohibited\n\t}\n}\n";
        assert!(nft_input_filter(tail));
        assert!(nft_input_filter(&tail.replace("counter packets 9 bytes 540 reject with icmp type host-prohibited", "drop")));
        // not firewalls: Docker's tables, fail2ban's chain, Debian's empty default ruleset
        let docker = "table ip filter {\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy accept;\n\t}\n\tchain FORWARD {\n\t\ttype filter hook forward priority filter; policy drop;\n\t\tcounter packets 0 bytes 0 jump DOCKER-USER\n\t}\n}\n";
        assert!(!nft_input_filter(docker));
        let fail2ban = "table inet f2b-table {\n\tset addr-set-sshd {\n\t\ttype ipv4_addr\n\t}\n\tchain f2b-chain {\n\t\ttype filter hook input priority filter - 1; policy accept;\n\t\ttcp dport 22 ip saddr @addr-set-sshd reject with icmp port-unreachable\n\t}\n}\n";
        assert!(!nft_input_filter(fail2ban));
        assert!(!nft_input_filter("table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter;\n\t}\n}\n"));
        assert!(iptables_input_filter("-P INPUT DROP\n-A INPUT -p tcp --dport 22 -j ACCEPT\n"));
        assert!(iptables_input_filter(
            "-P INPUT ACCEPT\n-A INPUT -i lo -j ACCEPT\n-A INPUT -j REJECT --reject-with icmp-host-prohibited\n"
        ));
        assert!(!iptables_input_filter("-P INPUT ACCEPT\n-A INPUT -s 203.0.113.9/32 -j DROP\n"));

        // active now, but not after a reboot
        let mut s = state(Some(UFW));
        s.ufw_boot = Some(false);
        let f = review(&s);
        let boot = f.iter().find(|x| x.message.starts_with("ufw is active now, but ufw.service is not enabled")).expect("boot finding");
        assert_eq!((boot.level, boot.fix.as_deref()), (sys::Level::Warn, Some(FIX)));
        assert_eq!(plan_commands(&s, &["8080/tcp".into()], "limit"), vec!["systemctl enable ufw"]);
        s.ufw_boot = Some(true);
        s.ufw_ipv6_off = true;
        assert!(review(&s).iter().any(|x| x.level == sys::Level::Info && x.message.starts_with("ufw has IPV6=no")));

        // a database open to everyone is more than a note
        let open = format!("{}5432/tcp                   ALLOW IN    Anywhere\n", UFW);
        let f = review(&state(Some(&open)));
        let risky = f.iter().find(|x| x.message.starts_with("open to everyone, though rarely meant to be:")).expect("risky finding");
        assert_eq!(risky.level, sys::Level::Warn);
        assert!(risky.message.ends_with("5432/tcp (postgres) is a database"), "{}", risky.message);
        assert!(risky.details.iter().any(|d| d.contains("sudo ufw allow from <address> to any port <port> proto tcp")));
        let none = review(&FwState { ufw_installed: false, listeners: parse_ss(SS), ..Default::default() });
        assert!(
            none[1].details.iter().any(|d| d.contains("rarely meant to be public: 5432/tcp (postgres) is a database")),
            "{:?}",
            none[1]
        );
        assert_eq!(risky_service(8080, "node"), None);
        assert_eq!(risky_service(6380, "redis-server"), Some("a cache"));
        assert_eq!(risky_service(2376, "dockerd"), None, "the TLS port is how the API is meant to be exposed");

        // dockerd holds a published port itself when the userland proxy is off: open past ufw, not "blocked by ufw"
        let mut s = state(Some(UFW));
        s.docker = true;
        s.listeners.push(Listener { proto: "tcp".into(), addr: "0.0.0.0".into(), port: 8095, process: "dockerd".into() });
        s.listeners.push(Listener { proto: "tcp".into(), addr: "0.0.0.0".into(), port: 2377, process: "dockerd".into() });
        assert!(s.docker_listener(8095, "dockerd") && !s.docker_listener(2377, "dockerd") && !s.docker_listener(8095, "nginx"));
        // Docker told to write no firewall rules: its ports are filtered like any other
        let quiet = FwState { docker_iptables_off: true, ..Default::default() };
        assert!(!quiet.docker_listener(8095, "docker-proxy") && !quiet.docker_listener(8095, "dockerd"));
        let f = review(&s);
        assert!(f.iter().any(|x| x.message == "open to everyone through Docker, past ufw: 8095/tcp"), "{:?}", f);
        let blocked = f.iter().find(|x| x.message.starts_with("blocked by ufw")).unwrap();
        assert!(blocked.message.contains("2377/tcp (dockerd)") && !blocked.message.contains("8095"), "{}", blocked.message);
        let show = render_show(&s);
        assert!(show.lines().any(|l| l.contains("8095/tcp") && l.contains("open (Docker, not filtered by ufw)")), "{}", show);
    }

    #[test]
    fn test_review_docker_containers() {
        let mut s = state(Some(UFW));
        s.docker = true;
        for (addr, port) in [("0.0.0.0", 5244), ("0.0.0.0", 5245)] {
            s.listeners.push(Listener { proto: "tcp".into(), addr: addr.into(), port, process: "docker-proxy".into() });
        }
        let bind =
            |port: u16| docker::PortBinding { host_ip: "0.0.0.0".into(), host_port: port, container_port: port, proto: "tcp".into() };
        let compose = "services:\n  alist:\n    ports:\n      - 5244:5244\n      - 5245:5245 # sq-firewall-exception\n";
        let alist = docker::Container {
            name: "alist".into(),
            running: true,
            ports: vec![bind(5244), bind(5245)],
            compose: Some(("/srv/alist/compose.yml".into(), "alist".into())),
            compose_ports: docker::compose_ports(compose, "/srv/alist/compose.yml", "alist"),
            ..Default::default()
        };
        s.containers = Some(vec![alist]);
        let f = review(&s);
        let w = f.iter().find(|x| x.level == sys::Level::Warn).expect("container warning");
        assert_eq!(w.message, "container alist publishes 5244/tcp to everyone (Docker's ports aren't filtered by ufw)");
        let d = w.details.join("\n");
        assert!(d.contains("/srv/alist/compose.yml line 4:") && d.contains("- 5244:5244 # sq-firewall-exception"), "{}", d);
        assert!(f.iter().any(|x| x.message == "why ufw doesn't apply to Docker's ports" && !x.details.is_empty()));
        assert!(f.iter().any(|x| x.level == sys::Level::Info && x.message == "public on purpose (sq-firewall-exception): alist 5245"));
        assert!(!f.iter().any(|x| x.message.starts_with("open to everyone through Docker")), "per container, not from the listeners");

        let show = render_show(&s);
        let row = |port: &str| show.lines().find(|l| l.contains(port)).unwrap().to_string();
        assert!(row("5244/tcp").contains("docker-proxy (alist)") && row("5244/tcp").contains("open (Docker, not filtered by ufw)"));
        assert!(row("5245/tcp").contains("open on purpose (# sq-firewall-exception)"), "{}", show);
        assert!(
            show.contains("installed · 5244/tcp published to everyone, past ufw") && show.contains("open on purpose: 5245/tcp"),
            "{}",
            show
        );
    }

    #[test]
    fn test_plan_commands_fresh_and_existing() {
        let fresh = FwState { ufw_installed: true, ufw: Some(parse_ufw_status("Status: inactive\n")), ..Default::default() };
        let cmds = plan_commands(&fresh, &["80/tcp".into(), "443/tcp".into()], "allow");
        assert_eq!(
            cmds,
            vec![
                "ufw default deny incoming",
                "ufw default allow outgoing",
                "ufw allow 22/tcp comment 'sq: ssh'",
                "ufw allow 80/tcp comment 'sq'",
                "ufw allow 443/tcp comment 'sq'",
                "ufw --force enable"
            ]
        );

        let existing = state(Some(UFW));
        let cmds = plan_commands(&existing, &["80/tcp".into(), "53".into()], "limit");
        assert_eq!(cmds, vec!["ufw allow 53 comment 'sq'", "ufw delete allow 8080/tcp"], "80/tcp is already open via 80,443/tcp");
        assert!(plan_commands(&existing, &["8080/tcp".into()], "limit").is_empty());
        assert_eq!(plan_commands(&existing, &["8080/tcp".into()], "allow"), vec!["ufw allow 22/tcp comment 'sq: ssh'"]);
    }

    #[test]
    fn test_expand_ports() {
        assert_eq!(expand_ports("443").unwrap(), vec!["443/tcp", "443/udp"]);
        assert_eq!(expand_ports("443/TCP, 51820/udp,443").unwrap(), vec!["443/tcp", "51820/udp", "443/udp"]);
        assert_eq!(expand_ports("6000:6007").unwrap(), vec!["6000:6007/tcp", "6000:6007/udp"]);
        assert!(expand_ports("-").unwrap_err().contains("invalid port '-'"));
        assert!(expand_ports("").is_err());
        assert!(expand_ports("70000").is_err());
        assert!(expand_ports("443/icmp").is_err());
    }

    const UFW_PORTS: &str = "Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere                   # sq: ssh
443/tcp                    ALLOW IN    Anywhere                   # sq
65056/tcp                  ALLOW IN    Anywhere                   # tailscale
53                         ALLOW IN    Anywhere                   # dns
80,443/tcp                 ALLOW IN    Anywhere
8080/tcp                   DENY IN     Anywhere                   # sq: blocked
5432/tcp                   ALLOW IN    10.0.0.0/8
22/tcp (v6)                ALLOW IN    Anywhere (v6)              # sq: ssh
443/tcp (v6)               ALLOW IN    Anywhere (v6)              # sq
65056/tcp (v6)             ALLOW IN    Anywhere (v6)              # tailscale
";

    #[test]
    fn test_plan_ports_touches_only_the_ports_named() {
        let u = parse_ufw_status(UFW_PORTS);
        let allow = |a: &str| plan_ports(&u, &expand_ports(a).unwrap(), &[], None);
        let block = |b: &str| plan_ports(&u, &[], &expand_ports(b).unwrap(), None);

        // the user's case: 443/tcp is already open, nothing else (65056/tcp) is deleted
        assert_eq!(allow("443/tcp"), PortPlan { cmds: vec![], notes: vec!["443/tcp is already open to everyone".into()] });
        // a bare port opens tcp and udp
        assert_eq!(allow("8443").cmds, vec!["ufw allow 8443/tcp comment 'sq'", "ufw allow 8443/udp comment 'sq'"]);
        // a deny rule for the port goes first: ufw uses the first rule that matches
        assert_eq!(allow("8080/tcp").cmds, vec!["ufw delete deny 8080/tcp", "ufw allow 8080/tcp comment 'sq'"]);

        // blocking deletes only that port's simple rules
        assert_eq!(block("65056/tcp"), PortPlan { cmds: vec!["ufw delete allow 65056/tcp".into()], notes: vec![] });
        // a rule for both protocols that covers only the one named is written again for the other
        assert_eq!(block("53/udp").cmds, vec!["ufw delete allow 53", "ufw allow 53/tcp comment 'dns'"]);
        assert_eq!(block("53").cmds, vec!["ufw delete allow 53"]);
        // a port kept open by a rule sq doesn't edit is reported
        let p = block("443/tcp");
        assert_eq!(p.cmds, vec!["ufw delete allow 443/tcp"]);
        assert!(p.notes[0].starts_with("443/tcp stays open through the rule 80,443/tcp"), "{:?}", p.notes);
        // nothing opens it: already blocked; rules for some addresses stay and are named
        let p = block("5432/tcp");
        assert!(p.cmds.is_empty());
        assert_eq!(
            p.notes,
            vec![
                "5432/tcp is already blocked (no rule opens it, and ufw denies incoming by default)",
                "5432/tcp stays allowed from 10.0.0.0/8: those rules are kept"
            ]
        );
        // both at once
        let p = plan_ports(&u, &expand_ports("9000/tcp").unwrap(), &expand_ports("65056/tcp").unwrap(), None);
        assert_eq!(p.cmds, vec!["ufw delete allow 65056/tcp", "ufw allow 9000/tcp comment 'sq'"]);
    }

    #[test]
    fn test_rule_comment() {
        assert_eq!(rule_comment("  client API ").unwrap(), "client API");
        assert_eq!(rule_comment("sq: vpn").unwrap(), "vpn", "sq's prefix isn't doubled");
        assert!(rule_comment(" ").is_err());
        assert!(rule_comment("it's").is_err() && rule_comment("a # b").is_err() && rule_comment("a\nb").is_err());
        assert!(rule_comment(&"x".repeat(81)).is_err());
    }

    #[test]
    fn test_plan_ports_with_comment() {
        let u = parse_ufw_status(UFW_PORTS);
        let plan = |a: &str, b: &str, c: &str| {
            let list = |v: &str| if v.is_empty() { Vec::new() } else { expand_ports(v).unwrap() };
            plan_ports(&u, &list(a), &list(b), Some(c))
        };
        // a new port: its rule carries the reason
        assert_eq!(plan("51820/udp", "", "wireguard").cmds, vec!["ufw allow 51820/udp comment 'sq: wireguard'"]);
        // an open port: ufw updates the comment in place
        assert_eq!(plan("443/tcp", "", "client API").cmds, vec!["ufw allow 443/tcp comment 'sq: client API'"]);
        assert_eq!(plan("22/tcp", "", "admins").cmds, vec!["ufw allow 22/tcp comment 'sq: admins'"]);
        // the same comment again: nothing to do
        let u2 =
            parse_ufw_status(&UFW_PORTS.replace("# sq\n80,443", "# sq: client API\n80,443").replacen("# sq\n", "# sq: client API\n", 1));
        assert!(plan_ports(&u2, &["443/tcp".into()], &[], Some("client API")).cmds.is_empty());
        // blocking: the open rule goes, a deny rule holds the reason (even though ufw denies incoming by default)
        assert_eq!(
            plan("", "65056/tcp", "old tailscale port").cmds,
            vec!["ufw delete allow 65056/tcp", "ufw deny 65056/tcp comment 'sq: old tailscale port'"]
        );
        // a deny rule that exists gets the new comment
        assert_eq!(plan("", "8080/tcp", "legacy app").cmds, vec!["ufw deny 8080/tcp comment 'sq: legacy app'"]);
        // still open through 80,443/tcp: no deny rule that ufw would never reach
        let p = plan("", "443/tcp", "x");
        assert_eq!(p.cmds, vec!["ufw delete allow 443/tcp"]);
        assert!(p.notes[0].contains("stays open through the rule 80,443/tcp"));
    }

    #[test]
    fn test_rule_reason() {
        let u = parse_ufw_status(&UFW_PORTS.replace("# tailscale", "# sq: tailscale direct"));
        assert_eq!(u.reason(65056, "tcp", true), Some("tailscale direct".into()));
        assert_eq!(u.reason(53, "udp", true), Some("dns".into()), "a comment of your own is shown as it is");
        assert_eq!(u.reason(443, "tcp", true), None, "sq's bare comment says nothing");
        assert_eq!(u.reason(8080, "tcp", false), None, "sq: blocked says nothing either");
        assert_eq!(u.reason(9999, "tcp", true), None);
    }

    #[test]
    fn test_plan_ports_with_allow_incoming_adds_deny() {
        let u = parse_ufw_status(
            "Status: active\nDefault: allow (incoming), allow (outgoing), disabled (routed)\n\nTo                         Action      From\n--                         ------      ----\n3000/tcp                   ALLOW IN    Anywhere\n",
        );
        let p = plan_ports(&u, &[], &expand_ports("3000/tcp").unwrap(), None);
        assert_eq!(p.cmds, vec!["ufw delete allow 3000/tcp", "ufw deny 3000/tcp comment 'sq: blocked'"]);
    }

    #[test]
    fn test_plan_never_skips_a_port_covered_by_a_rule_it_deletes() {
        let ufw = "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW IN    Anywhere\n53/tcp                     ALLOW IN    Anywhere\n53/udp                     ALLOW IN    Anywhere\n6000:6007/tcp              ALLOW IN    Anywhere\n";
        let s = state(Some(ufw));
        // "53" (tcp + udp) was covered by 53/tcp + 53/udp, which are deleted because they're not in the list
        let cmds = plan_commands(&s, &["53".into()], "allow");
        assert_eq!(
            cmds,
            vec!["ufw allow 53 comment 'sq'", "ufw delete allow 53/tcp", "ufw delete allow 53/udp", "ufw delete allow 6000:6007/tcp"]
        );
        // a port inside a range that is deleted must be added on its own
        let cmds = plan_commands(&s, &["6001/tcp".into(), "53/tcp".into(), "53/udp".into()], "allow");
        assert_eq!(cmds, vec!["ufw allow 6001/tcp comment 'sq'", "ufw delete allow 6000:6007/tcp"]);
        // a range that stays covers a port inside it
        assert!(plan_commands(&s, &["6000:6007/tcp".into(), "6001/tcp".into(), "53/tcp".into(), "53/udp".into()], "allow").is_empty());
    }

    #[test]
    fn test_default_policies_kept_when_deliberate() {
        let ufw = "Status: active\nDefault: reject (incoming), deny (outgoing), disabled (routed)\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW IN    Anywhere\n";
        assert!(plan_commands(&state(Some(ufw)), &[], "allow").is_empty(), "reject incoming and deny outgoing are left alone");
        let ufw = ufw.replace("reject (incoming)", "allow (incoming)");
        assert_eq!(plan_commands(&state(Some(&ufw)), &[], "allow"), vec!["ufw default deny incoming"]);
    }

    #[test]
    fn test_interface_rules_are_not_open_to_everyone() {
        let head = "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n\nTo                         Action      From\n--                         ------      ----\n";
        // a whole interface trusted (`ufw allow in on wg0`)
        let ufw = format!("{}Anywhere on wg0            ALLOW IN    Anywhere\n80/tcp on eth0             ALLOW IN    Anywhere\n", head);
        let u = parse_ufw_status(&ufw);
        assert!(!u.allows(22, "tcp") && !u.allows(80, "tcp"));
        assert_eq!(u.allows_on(22, "tcp"), vec!["wg0"]);
        assert_eq!(u.allows_on(80, "tcp"), vec!["wg0", "eth0"]);
        assert!(u.port_iface_rules(22, "tcp").is_empty());
        let s = state(Some(&ufw));
        let f = review(&s);
        // no rule for SSH itself: a VPN on purpose or a bridge (lxdbr0) by accident, so it needs attention
        assert!(
            f.iter().any(|x| x.level == sys::Level::Warn
                && x.message.starts_with("SSH port 22/tcp has no rule of its own: only interface wg0 (trusted as a whole)")),
            "{:?}",
            f
        );
        assert!(f.iter().any(|x| x.message.starts_with("open only on specific interfaces: 22/tcp (sshd) on wg0")), "{:?}", f);
        assert!(!f.iter().any(|x| x.message.starts_with("open to everyone")));
        assert!(render_show(&s).contains("allowed on wg0 only"));

        // SSH placed on a VPN with a port rule (any source): reported, and update still opens SSH to everyone
        let ufw =
            format!("{}22/tcp on wg0              ALLOW IN    10.8.0.0/24\n22/tcp (v6) on wg0         ALLOW IN    Anywhere (v6)\n", head);
        let s = state(Some(&ufw));
        assert_eq!(s.ufw.as_ref().unwrap().port_iface_rules(22, "tcp"), vec!["wg0"]);
        let f = review(&s);
        assert!(
            f.iter().any(|x| x.level == sys::Level::Info
                && x.message.starts_with("SSH port 22/tcp is allowed only from 10.8.0.0/24 on interface wg0, on interface wg0:")),
            "{:?}",
            f
        );
        assert!(!f.iter().any(|x| x.message.starts_with("blocked by ufw") && x.message.contains("22/tcp")), "{:?}", f);
        let last = s.ufw.as_ref().unwrap().rules.last().unwrap().clone();
        assert!(last.v6 && last.to == "22/tcp on wg0", "{:?}", last);
        let show = render_show(&s);
        assert!(show.contains("22/tcp (v6) on wg0") && show.contains("allowed on wg0 only"), "{}", show);
        assert!(plan_commands(&s, &[], "allow").contains(&"ufw allow 22/tcp comment 'sq: ssh'".to_string()));
    }

    #[test]
    fn test_app_profile_rules_in_status_verbose() {
        let ufw = "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n\nTo                         Action      From\n--                         ------      ----\n22/tcp (OpenSSH)           ALLOW IN    Anywhere\n80,443/tcp (Nginx Full)    ALLOW IN    Anywhere\n22/tcp (OpenSSH (v6))      ALLOW IN    Anywhere (v6)\n";
        let u = parse_ufw_status(ufw);
        assert_eq!(u.rules.len(), 3, "{:?}", u.rules);
        assert!(u.rules[2].v6 && u.rules[2].to == "22/tcp (OpenSSH)", "{:?}", u.rules[2]);
        assert!(u.allows(22, "tcp") && u.allows(80, "tcp") && u.allows(443, "tcp") && !u.allows(22, "udp"));
        assert!(u.managed_rules().is_empty(), "app rules are not simple port rules sq manages");
        let f = review(&state(Some(ufw)));
        assert!(!f.iter().any(|x| x.message.starts_with("SSH port")), "{:?}", f);
    }

    #[test]
    fn test_ssh_allowed_only_from_an_admin_ip() {
        let ufw = "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW IN    203.0.113.5\n22/tcp on wg0              ALLOW IN    10.8.0.0/24\n";
        let s = state(Some(ufw));
        let u = s.ufw.as_ref().unwrap();
        assert!(!u.allows(22, "tcp"));
        assert_eq!(u.restricted_to(22, "tcp"), vec!["from 203.0.113.5", "from 10.8.0.0/24 on interface wg0"]);
        let f = review(&s);
        assert!(
            f.iter().any(|x| x.level == sys::Level::Info
                && x.message.starts_with("SSH port 22/tcp is allowed only from 203.0.113.5, from 10.8.0.0/24 on interface wg0")),
            "{:?}",
            f
        );
        assert!(!f.iter().any(|x| x.level == sys::Level::Fail), "{:?}", f);
        // sq always keeps SSH open to everyone (update prints a notice first)
        assert!(plan_commands(&s, &[], "allow").contains(&"ufw allow 22/tcp comment 'sq: ssh'".to_string()));
    }

    #[test]
    fn test_long_to_column() {
        let ufw = "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n\nTo                         Action      From\n--                         ------      ----\nAnywhere (v6) on tailscale0 ALLOW IN    Anywhere (v6)\n51820:51830/udp on enp0s31f6 LIMIT IN    Anywhere                   # vpn\n";
        let u = parse_ufw_status(ufw);
        assert_eq!(u.rules.len(), 2, "{:?}", u.rules);
        assert_eq!((u.rules[0].to.as_str(), u.rules[0].action.as_str(), u.rules[0].v6), ("Anywhere on tailscale0", "ALLOW IN", true));
        assert_eq!(
            (u.rules[1].to.as_str(), u.rules[1].action.as_str(), u.rules[1].comment.as_str()),
            ("51820:51830/udp on enp0s31f6", "LIMIT IN", "vpn")
        );
    }

    #[test]
    fn test_parse_ufw_added_while_inactive() {
        let out = "Added user rules (see 'ufw status' for running firewall):\nufw limit 22/tcp comment 'sq: ssh'\nufw allow in 8080/tcp\nufw allow from 10.0.0.0/8 to any port 5432\n";
        let rules = parse_ufw_added(out);
        assert_eq!(rules.len(), 3);
        assert_eq!((rules[2].to.as_str(), rules[2].from.as_str()), ("5432", "10.0.0.0/8"));
        let vpn = parse_ufw_added(
            "ufw allow in on wg0 to any port 22 proto tcp\nufw allow from 1.2.3.4 port 53 to any port 5353 proto udp\nufw allow in on wg0\nufw allow to 10.0.0.5 port 80\nufw allow to any proto esp\nufw allow in on wg0 from 10.8.0.0/24 to any port 22 proto tcp\n",
        );
        assert_eq!((vpn[0].to.as_str(), vpn[0].from.as_str()), ("22/tcp on wg0", "Anywhere"));
        assert_eq!(vpn[1].to, "from 1.2.3.4 port 53 to any port 5353 proto udp", "a source port is not modeled: raw");
        assert_eq!(vpn[2].to, "Anywhere on wg0");
        assert_eq!(vpn[3].to, "to 10.0.0.5 port 80", "a specific destination address is kept as is");
        assert_eq!(vpn[4].to, "to any proto esp", "a protocol without a port is not 'every port'");
        assert_eq!((vpn[5].to.as_str(), vpn[5].from.as_str()), ("22/tcp on wg0", "10.8.0.0/24"));
        let open_raw = vpn.iter().filter(|r| is_open_rule(r) && rule_iface(r).is_none()).count();
        assert_eq!(open_raw, 0, "raw rules never count as open to everyone: {:?}", vpn);
        let st = UfwStatus { active: false, rules: vpn, ..Default::default() };
        assert_eq!(st.port_iface_rules(22, "tcp"), vec!["wg0"]);
        assert_eq!((rules[0].to.as_str(), rules[0].action.as_str(), rules[0].comment.as_str()), ("22/tcp", "LIMIT IN", "sq: ssh"));
        assert_eq!(rules[1].to, "8080/tcp");
        assert!(!is_open_rule(&rules[2]), "address-restricted rule is not open to everyone");
        let st = UfwStatus { active: false, rules, ..Default::default() };
        assert_eq!(st.managed_rules(), vec![("22/tcp".to_string(), "limit".to_string()), ("8080/tcp".to_string(), "allow".to_string())]);
    }

    #[test]
    fn test_default_allow() {
        assert_eq!(default_allow(&state(Some(UFW))), "8080/tcp", "an active firewall: the rules that exist, nothing new");
        assert_eq!(default_allow(&FwState::default()), "-");
        // first enable: nginx on 80 is reachable today and stays so; a container's 443 isn't ufw's to open
        let mut s = state(None);
        s.listeners.push(Listener { proto: "tcp".into(), addr: "0.0.0.0".into(), port: 443, process: "docker-proxy".into() });
        assert_eq!(default_allow(&s), "80/tcp");
    }
}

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
//! Review asks the packet filter rules that are really loaded (see `netfilter.rs`) who can open a connection to each
//! listening port: ufw's own, firewalld's, or rules of your own, for IPv4 and IPv6 separately. `update` manages ufw
//! only: default deny incoming, SSH always reachable (for everyone, or only from the places you name), plus the ports
//! you list. Every plan is checked against a simulation of its result before it runs, and changes are guarded by the
//! auto-revert timer (see `revert.rs`).

use super::docker;
use super::history;
use super::net::{self, Interface, Network, Place};
use super::netfilter::{self, AddrSet, Cond, Filter, Packet, Progress, Reach, Rule, Target};
use super::root_shell::Answer;
use super::ssh;
use super::ssh_keys;
use super::sys::{self, Finding, Level, PromptSpec, ValueKind};
use crate::{color, util};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::Path;

const CMD: &str = "sq linux firewall";
const FIX: &str = "sq linux firewall update";
const UFW_CONF: &str = "/etc/ufw/ufw.conf";
const UFW_DEFAULTS: &str = "/etc/default/ufw";
const UFW_RULES: [&str; 2] = ["/etc/ufw/user.rules", "/etc/ufw/user6.rules"];
pub const UFW_FILES: &[&str] = &[UFW_RULES[0], UFW_RULES[1], UFW_DEFAULTS, UFW_CONF];
const SSH_RULE: &[&str] = &["allow", "limit"];
/// The comment of the rules sq writes for SSH and for this server's containers: only these does it take back.
const SSH_COMMENT: &str = "sq: ssh";
const GUEST_COMMENT: &str = "sq: containers";

// ---------------------------------------------------------------------------------------------------------------------
// Listening sockets (`ss`)
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Listener {
    pub proto: String,
    pub addr: String,
    pub port: u16,
    pub process: String,
    /// 0 when unknown (without root only the user's own processes are named).
    pub pid: u32,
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
        // any user can call a program whatever they like, colours and line breaks included
        let (process, pid) = util::ss_users(line).first().copied().unwrap_or_default();
        list.push(Listener { proto, addr: addr.to_string(), port, process: util::printable(process, 40), pid });
    }
    list
}

pub fn listening_sockets() -> Vec<Listener> {
    if let Some(out) = sys::exec_root_noninteractive("ss -tulnpH") {
        return parse_ss(&out);
    }
    parse_ss(&util::exec("ss -tulnH 2>/dev/null", false, false).1)
}

/// The kernel's own WireGuard holds its port without a program, so `ss` names none.
const WIREGUARD: &str = "wireguard";
/// Programs clients connect to for a VPN. Tailscale and ZeroTier are not among them: they find a way through a closed port.
const VPN: &[&str] = &[WIREGUARD, "wireguard-go", "openvpn", "charon", "charon-systemd", "pluto"];
/// The ports WireGuard's documentation and most of its tools start with. Above `RANDOM_FROM` any other one is rather a
/// client's, picked anew at every start, unless a file says that it is fixed (`FIXED_VPN_PORTS`).
const WIREGUARD_PORTS: std::ops::RangeInclusive<u16> = 51820..=51830;
/// `ListenPort = 55555` (wg-quick, systemd-networkd), `listen-port=55555` (NetworkManager). The files hold keys, too: only
/// these lines are read.
const FIXED_VPN_PORTS: &str = "grep -hisE '^[[:space:]]*listen-?port[[:space:]]*=' /etc/wireguard/*.conf /etc/systemd/network/*.netdev \
                               /run/systemd/network/*.netdev /etc/NetworkManager/system-connections/*; true";

fn fixed_vpn_ports(out: &str) -> Vec<u16> {
    out.lines().filter_map(|l| l.split_once('=')?.1.split_whitespace().next()?.parse().ok()).filter(|port| *port > 0).collect()
}

/// Give the sockets `wg show all listen-port` names (`wg0<tab>51820`) their program.
fn name_wireguard(listeners: &mut [Listener], out: &str) {
    let ports: Vec<u16> = out.lines().filter_map(|l| l.split_whitespace().nth(1)?.parse().ok()).collect();
    for l in listeners.iter_mut().filter(|l| l.proto == "udp" && l.process.is_empty() && ports.contains(&l.port)) {
        l.process = WIREGUARD.to_string();
    }
}

/// The process Docker runs for each port it publishes on the host (`-p 8080:80`).
const DOCKER_PROXY: &str = "docker-proxy";
/// With the userland proxy off, and for Swarm services, dockerd holds the published ports itself.
const DOCKERD: &str = "dockerd";
/// Podman's watcher of a container: that of root's containers holds their published ports. An ordinary user's Podman
/// has other programs for it (rootlessport, pasta), and those are listeners like any other.
const CONMON: &str = "conmon";

/// Who publishes the port this process holds, for texts.
fn publisher(process: &str) -> &'static str {
    if process == CONMON { "Podman" } else { "Docker" }
}

/// A port something listens on beyond the loopback: one process, and the addresses it is bound to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PublicPort {
    pub port: u16,
    pub proto: String,
    pub process: String,
    pub addrs: Vec<String>,
}

impl PublicPort {
    pub fn spec(&self) -> String {
        format!("{}/{}", self.port, self.proto)
    }

    /// `5432/tcp (postgres)`
    fn label(&self) -> String {
        if self.process.is_empty() { self.spec() } else { format!("{} ({})", self.spec(), self.process) }
    }

    /// Where the network's DHCP answers arrive (`68/udp`, `546/udp`): no service, and ufw lets the answers in itself.
    fn is_dhcp_client(&self) -> bool {
        self.proto == "udp" && matches!(self.port, 68 | 546)
    }

    fn is_vpn(&self) -> bool {
        VPN.contains(&self.process.as_str())
    }

    fn on_all_interfaces(&self) -> bool {
        self.addrs.iter().any(|a| matches!(a.as_str(), "*" | "0.0.0.0" | "[::]" | "::"))
    }

    /// `listens on all interfaces`, `listens on 203.0.113.5`
    fn where_it_listens(&self) -> String {
        if self.on_all_interfaces() { "listens on all interfaces".into() } else { format!("listens on {}", self.addrs.join(", ")) }
    }
}

/// The listeners beyond the loopback, one entry per port and process, sorted.
fn public_ports(listeners: &[Listener]) -> Vec<PublicPort> {
    let mut map: BTreeMap<(u16, String, String), Vec<String>> = BTreeMap::new();
    for l in listeners.iter().filter(|l| l.is_public()) {
        let addrs = map.entry((l.port, l.proto.clone(), l.process.clone())).or_default();
        if !addrs.contains(&l.addr) {
            addrs.push(l.addr.clone());
        }
    }
    map.into_iter().map(|((port, proto, process), addrs)| PublicPort { port, proto, process, addrs }).collect()
}

/// What a listener is when it is something that should rarely face the internet, by its process (`true`: sure) or by
/// its port, which another program may use for something harmless.
fn risky_service(port: u16, process: &str) -> Option<(&'static str, bool)> {
    let by_process = match process {
        "mysqld" | "mariadbd" | "postgres" | "mongod" => Some("a database"),
        "redis-server" | "valkey-server" | "memcached" => Some("a cache"),
        "etcd" => Some("etcd"),
        "rpcbind" => Some("the RPC port mapper"),
        "smbd" | "nmbd" => Some("Windows file sharing"),
        DOCKERD if port == 2375 => Some("the Docker API without TLS"),
        _ => None,
    };
    by_process.map(|kind| (kind, true)).or(match port {
        3306 | 33060 | 5432 | 1433 | 1521 | 27017..=27019 => Some("the port of a database"),
        6379 | 11211 => Some("the port of a cache"),
        9200 | 9300 => Some("the port of a search index"),
        2375 => Some("the port of the Docker API without TLS"),
        2379 | 2380 => Some("the port of etcd"),
        111 => Some("the RPC port mapper"),
        2049 => Some("NFS"),
        139 | 445 => Some("Windows file sharing"),
        23 => Some("telnet"),
        3389 | 5900..=5903 => Some("a remote desktop"),
        _ => None,
    }
    .map(|kind| (kind, false)))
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

/// It is Podman that publishes the containers' ports here, not Docker.
fn by_podman(s: &FwState) -> bool {
    match &s.containers {
        Some(list) if !list.is_empty() => list.iter().all(|c| c.podman),
        _ => {
            let ports: Vec<PublicPort> = public_ports(&s.listeners).into_iter().filter(|p| s.docker_listener(p.port, &p.process)).collect();
            !ports.is_empty() && ports.iter().all(|p| p.process == CONMON)
        }
    }
}

/// Public ports Docker (or Podman) publishes (`5244/tcp`): ufw doesn't filter them.
fn docker_ports(s: &FwState) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for p in public_ports(&s.listeners).iter().filter(|p| s.docker_listener(p.port, &p.process)) {
        if !out.contains(&p.spec()) {
            out.push(p.spec());
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------------------------------
// ufw
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UfwRule {
    pub to: String,
    pub action: String,
    pub from: String,
    pub comment: String,
    pub v6: bool,
    /// One line for both families, as `ufw show added` prints a rule without an address.
    pub both: bool,
    /// `log` / `log-all`: ufw also writes down what the rule matches. Such a rule is another one than the same without it.
    pub log: String,
}

/// A rule as ufw writes it into its own files, in the words of the `ufw` command: `### tuple ### allow tcp 22 0.0.0.0/0
/// any 0.0.0.0/0 in comment=73713a20737368` → `allow 22/tcp (sq: ssh)`. `None`: the line is none.
pub fn rule_of_tuple(line: &str) -> Option<String> {
    let rule = line.split_once("### tuple ### ")?.1;
    let (rule, comment) = rule.split_once(" comment=").unwrap_or((rule, ""));
    let comment = filed_comment(comment);
    let words: Vec<&str> = rule.split_whitespace().collect();
    let mut text = match words[..] {
        [action, proto, port, to, from_port, from, way] => {
            let some = |word: &str, place: &str| {
                if matches!(place, "0.0.0.0/0" | "::/0" | "any") { String::new() } else { format!(" {} {}", word, place) }
            };
            let what = match (port, proto) {
                ("any", "any") => "everything".to_string(),
                ("any", proto) => format!("proto {}", proto),
                (port, "any") => port.to_string(),
                (port, proto) => format!("{}/{}", port, proto),
            };
            let on = match way.strip_prefix("in_") {
                Some(iface) => format!(" on {}", iface),
                None if way == "in" => String::new(),
                None => format!(" ({})", way),
            };
            format!("{} {}{}{}{}{}", action, what, on, some("to", to), some("from", from), some("port", from_port))
        }
        // rules with an application profile and the like have more words
        _ => rule.to_string(),
    };
    if !comment.is_empty() {
        text.push_str(&format!(" ({})", comment));
    }
    Some(util::printable(&text, 120))
}

/// `comment=73713a20737368` → `sq: ssh`
fn filed_comment(hex: &str) -> String {
    let byte = |i: usize| hex.get(i..i + 2).and_then(|two| u8::from_str_radix(two, 16).ok());
    let bytes: Vec<u8> = (0..hex.len()).step_by(2).map_while(byte).collect();
    String::from_utf8_lossy(&bytes).chars().filter(|c| !c.is_control()).collect()
}

/// The same line as a rule sq can judge and change, as `ufw status` prints it: `### tuple ### limit_log tcp 22 ::/0 any ::/0
/// OpenSSH - in`. The ports of an application profile stand in it as well. `None`: the line is no rule.
fn filed_rule(line: &str, v6: bool) -> Option<UfwRule> {
    let rule = line.split_once("### tuple ### ")?.1;
    let (rule, comment) = rule.split_once(" comment=").unwrap_or((rule, ""));
    let words: Vec<&str> = rule.split_whitespace().collect();
    let [action, proto, port, to, from_port, from, rest @ ..] = words.as_slice() else { return None };
    // the profiles stand before the direction, which the files of very old versions don't name
    let way = if rest.len() % 2 == 1 { rest.last()? } else { "in" };
    let app = rest.first().filter(|name| rest.len() > 1 && **name != "-").map(|name| name.replace("%20", " "));
    // `in_wg0`, and `in_wg0!out_eth0` for what passes through this server
    let on = |part: &str| part.split_once('_').map_or(part.to_string(), |(way, iface)| format!("{} on {}", way, iface));
    let way = way.split('!').map(on).collect::<Vec<_>>().join(" ");
    let (verb, log) = action.split_once('_').unwrap_or((action, ""));
    let (ufw, verb) = verb.strip_prefix("route:").map_or(("ufw", verb), |verb| ("ufw route", verb));
    let all = |addr: &str| matches!(addr, "0.0.0.0/0" | "::/0");
    let end = |word: &str, addr: &str, port: &str| match (all(addr), port) {
        // (a rule for traffic that passes through says only what it is about)
        (true, "any") if ufw != "ufw" => String::new(),
        (_, "any") => format!(" {} {}", word, if all(addr) { "any" } else { addr }),
        _ => format!(" {} {} port {}", word, if all(addr) { "any" } else { addr }, port),
    };
    let proto = if *proto == "any" { String::new() } else { format!(" proto {}", proto) };
    let cmd = format!("{} {} {}{}{}{}", ufw, verb, way, end("from", from, from_port), end("to", to, port), proto);
    let rule = parse_ufw_added(&cmd).into_iter().next()?;
    let to = match (app, rule.to.split_once(" on ")) {
        (Some(app), Some((to, iface))) => format!("{} ({}) on {}", to, app, iface),
        (Some(app), None) => format!("{} ({})", rule.to, app),
        (None, _) => rule.to,
    };
    let from = if v6 && !names_v6(&rule.from) { marked_v6(&rule.from) } else { rule.from };
    Some(UfwRule { to, from, v6, both: false, log: log.to_string(), comment: filed_comment(comment), ..rule })
}

/// A side of a rule for IPv6, as `ufw status` prints it: `Anywhere (v6)`, `Anywhere (v6) on wg0`.
fn marked_v6(side: &str) -> String {
    match side.split_once(" on ") {
        Some((what, iface)) => format!("{} (v6) on {}", what, iface),
        None => format!("{} (v6)", side),
    }
}

/// The rules in ufw's files, `[user.rules, user6.rules]`: one list for each family, in the order ufw asks them.
fn filed_rules([v4, v6]: [&str; 2]) -> Vec<UfwRule> {
    v4.lines().filter_map(|l| filed_rule(l, false)).chain(v6.lines().filter_map(|l| filed_rule(l, true))).collect()
}

/// What ufw does once its files read like this: `[user.rules, user6.rules]`, /etc/default/ufw and ufw.conf.
fn filed_status(rules: [&str; 2], defaults: &str, conf: &str) -> UfwStatus {
    let policy = |name: &str| match ufw_default(defaults, name).as_str() {
        "accept" => "allow",
        "reject" => "reject",
        _ => "deny",
    };
    UfwStatus {
        active: conf.lines().any(|l| l.trim().eq_ignore_ascii_case("ENABLED=yes")),
        incoming: policy("DEFAULT_INPUT_POLICY").into(),
        outgoing: policy("DEFAULT_OUTPUT_POLICY").into(),
        rules: filed_rules(rules),
        ipv6: Some(ufw_default(defaults, "IPV6") == "yes"),
        ..Default::default()
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UfwStatus {
    pub active: bool,
    pub incoming: String,
    pub outgoing: String,
    pub rules: Vec<UfwRule>,
    /// The interface to the internet: a rule for it is a rule for everyone. Empty when unknown.
    pub outside: String,
    /// The other ones, with the networks behind them: the people a rule names come in there.
    pub inside: Vec<(String, Vec<Network>)>,
    /// Those of them that are not for containers, whatever their name says.
    pub lans: Vec<String>,
    /// `IPV6=` in ufw's settings: with `no` its rules are about IPv4 alone. `None`: unknown.
    pub ipv6: Option<bool>,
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

/// `Anywhere (log)`, `10.0.0.0/8 (log-all)` → the side without it, and `log` / `log-all`.
fn split_log(from: &str) -> (&str, &str) {
    ["log-all", "log"]
        .into_iter()
        .find_map(|word| Some((from.strip_suffix(')')?.strip_suffix(word)?.strip_suffix(" (")?, word)))
        .unwrap_or((from, ""))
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
            let (from, log) = split_log(&from);
            let (from, log) = (from.to_string(), log.to_string());
            // `22/tcp (v6)`, and with an interface `22/tcp (v6) on wg0`; an IPv6 address needs no mark
            let v6 = to_col.contains("(v6)") || from.contains("(v6)") || [&to_col, &from].iter().any(|side| names_v6(side));
            let to = to_col.replace(" (v6)", "").replace("(v6)", "").trim().to_string();
            st.rules.push(UfwRule { to, action, from, comment, v6, both: false, log });
        }
    }
    st
}

/// A side of a rule that starts with an IPv6 address.
fn names_v6(side: &str) -> bool {
    parse_side(side).is_some_and(|s| s.net.is_some_and(|n| n.addr.is_ipv6()))
}

/// Parse `ufw show added` (rules are listed even while ufw is inactive, unlike `ufw status`), and the commands sq plans:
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
        let mut tokens: Vec<&str> = words.iter().map(String::as_str).collect();
        // `ufw route allow in on lxdbr0`: about traffic that passes through this server
        let route = tokens.get(1) == Some(&"route");
        if route {
            tokens.remove(1);
        }
        if tokens.len() < 3 {
            continue;
        }
        // `allow log 22/tcp`, `allow in on wg0 log to any port 22`: the word comes after the direction and the interfaces
        let mut at = 2;
        while let Some(word) = tokens.get(at).filter(|w| matches!(**w, "in" | "out" | "on")) {
            at += if *word == "on" { 2 } else { 1 };
        }
        let mut log = String::new();
        if at + 1 < tokens.len() && matches!(tokens[at], "log" | "log-all") {
            log = tokens.remove(at).to_string();
        }
        if route {
            let (to, from) = routed_rule(&tokens[2..]);
            let action = format!("{} FWD", tokens[1].to_uppercase());
            rules.push(UfwRule { to, action, from, comment, v6: false, both: true, log });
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
        // `from ::/0 to any port 22`: everybody, over IPv6 only
        let (all_v4, all_v6) = (tokens[idx..].contains(&ALL_V4), tokens[idx..].contains(&ALL_V6));
        let v6 = all_v6 || names_v6(&to) || names_v6(&from);
        let v4 = all_v4 || [&to, &from].iter().any(|side| parse_side(side).is_some_and(|s| s.net.is_some_and(|n| n.addr.is_ipv4())));
        let from = if all_v6 && !names_v6(&from) { marked_v6(&from) } else { from };
        let action = format!("{} {}", tokens[1].to_uppercase(), dir.to_uppercase());
        rules.push(UfwRule { to, action, from, comment, v6, both: !v4 && !v6, log });
    }
    rules
}

/// `in on lxdbr0` → (`Anywhere`, `Anywhere on lxdbr0`), `out on lxdbr0` → the other way round, as `ufw status` prints a
/// rule for traffic that passes through this server. Any other shape keeps its raw text: sq writes these two only.
fn routed_rule(rest: &[&str]) -> (String, String) {
    let on = |iface: &str| format!("Anywhere on {}", iface);
    match rest {
        ["in", "on", iface] => ("Anywhere".into(), on(iface)),
        ["out", "on", iface] => (on(iface), "Anywhere".into()),
        other => (other.join(" "), other.join(" ")),
    }
}

/// `on wg0 to any port 22 proto tcp`, `from 10.0.0.0/8 to 10.0.0.5 port 5432` → (To, From) as `ufw status` prints them:
/// `22/tcp on wg0` + `Anywhere`, `10.0.0.5 5432` + `10.0.0.0/8`. Text sq can't read stays as it is, which never counts as
/// open to everyone.
fn extended_rule(rest: &[&str]) -> (String, String) {
    /// An address, and what stands behind it: a port or an application profile.
    #[derive(Default)]
    struct End<'a> {
        addr: Option<&'a str>,
        port: Option<&'a str>,
        app: Option<&'a str>,
    }
    let raw = || (rest.join(" "), rest.join(" "));
    let (mut iface, mut proto) = (None, None);
    let (mut to, mut from): (End, End) = Default::default();
    // `from` or `to`, whichever came last
    let mut last = "";
    for pair in rest.chunks(2) {
        let [kw, val] = pair else {
            return raw();
        };
        let end = if last == "from" { &mut from } else { &mut to };
        let slot = match *kw {
            "on" => &mut iface,
            "proto" => &mut proto,
            "from" => &mut from.addr,
            "to" => &mut to.addr,
            "port" if !last.is_empty() && end.app.is_none() => &mut end.port,
            "app" if !last.is_empty() && end.port.is_none() => &mut end.app,
            _ => return raw(),
        };
        if slot.replace(*val).is_some() {
            return raw();
        }
        if matches!(*kw, "from" | "to") {
            last = kw;
        }
    }
    let ports = [&to, &from].iter().any(|e| e.port.is_some() || e.app.is_some());
    let named = |end: &End| end.addr.filter(|a| !["any", ALL_V4, ALL_V6].contains(a)).map(str::to_string);
    let addressed = [&to, &from].iter().any(|e| named(e).is_some());
    let side = |end: &End| {
        let addr = named(end);
        let port = end.port.map(|p| proto.map_or(p.to_string(), |proto| format!("{}/{}", p, proto))).or(end.app.map(str::to_string));
        match (addr, port) {
            (Some(addr), Some(port)) => format!("{} {}", addr, port),
            (None, Some(port)) => port,
            // without a port the protocol stands with the address, and on both sides when there is none
            (addr, None) => {
                let proto = proto.filter(|_| !ports && (addr.is_some() || !addressed));
                let addr = addr.unwrap_or_else(|| "Anywhere".into());
                proto.map_or(addr.clone(), |proto| format!("{}/{}", addr, proto))
            }
        }
    };
    let on = iface.map(|i| format!(" on {}", i)).unwrap_or_default();
    (format!("{}{}", side(&to), on), side(&from))
}

/// Everybody, in a command that is about one family only.
const ALL_V4: &str = "0.0.0.0/0";
const ALL_V6: &str = "::/0";

/// The rules `ufw show added` lists for a ufw that is off, where its files can't be read. It prints the ones about IPv6
/// addresses last, wherever they stand: a `deny` among them is taken for the first, or a door may look open that will be
/// shut. Nor does it say that a rule is there for one family only.
fn stored_rules(out: &str) -> Vec<UfwRule> {
    let (first, rest): (Vec<_>, Vec<_>) = parse_ufw_added(out).into_iter().partition(|r| r.v6 && r.closes());
    first.into_iter().chain(rest).collect()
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

/// One side of a ufw rule, taken apart: `22/tcp`, `10.0.0.5 80,443/tcp (Nginx Full) on eth0`, `Anywhere/esp`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Side {
    net: Option<Network>,
    ports: Option<Vec<(u16, u16)>>,
    proto: Option<String>,
    app: Option<String>,
    iface: Option<String>,
}

impl Side {
    /// `Anywhere on lxdbr0`
    fn is_iface_only(&self) -> bool {
        Side { iface: None, ..self.clone() } == Side::default()
    }
}

/// `None` for text sq doesn't understand.
fn parse_side(text: &str) -> Option<Side> {
    let mut side = Side::default();
    let mut t = text.trim();
    if let Some((rest, iface)) = t.split_once(" on ") {
        side.iface = Some(iface.trim().to_string());
        t = rest.trim();
    }
    // `80,443/tcp (Nginx Full)`, `Anywhere (v6)`
    if t.ends_with(')')
        && let Some((ports, name)) = t.split_once(" (")
    {
        let name = name.trim_end_matches(')').trim_end_matches(" (v6").trim();
        side.app = (name != "v6" && !name.contains('(')).then(|| name.to_string());
        t = ports.trim();
    }
    let (first, rest) = t.split_once(' ').unwrap_or((t, ""));
    let spec = if let Some(proto) = first.strip_prefix("Anywhere") {
        side.proto = proto.strip_prefix('/').map(str::to_string);
        rest
    } else if let Some(net) = Network::parse(first) {
        side.net = Some(net);
        rest
    } else if let Some((addr, proto)) = first.rsplit_once('/')
        && let Some(net) = Network::parse(addr)
    {
        side.net = Some(net);
        side.proto = Some(proto.to_string());
        rest
    } else {
        t
    };
    if !spec.is_empty() {
        let ports = match app_ports(spec) {
            Some(ports) => {
                side.app = Some(spec.to_string());
                ports
            }
            None => spec,
        };
        let (ports, proto) = spec_parts(ports);
        side.ports = Some(netfilter::parse_ports(ports)?);
        if !proto.is_empty() {
            side.proto = Some(proto.to_string());
        }
    }
    Some(side)
}

/// `80,443`, `6000:6007`
fn ports_text(ports: &[(u16, u16)]) -> String {
    ports.iter().map(|(a, b)| if a == b { a.to_string() } else { format!("{}:{}", a, b) }).collect::<Vec<_>>().join(",")
}

/// `443/tcp` → (`443`, `tcp`); a spec without a protocol has an empty one.
fn spec_parts(spec: &str) -> (&str, &str) {
    spec.split_once('/').unwrap_or((spec, ""))
}

/// Two specs with a protocol (`6000:6007/tcp`, `6003/tcp`) have a port in common.
fn overlap(a: &str, b: &str) -> bool {
    let ((a, proto), (b, other)) = (spec_parts(a), spec_parts(b));
    let ports = |list: &str| netfilter::parse_ports(list).unwrap_or_default();
    proto == other && ports(a).iter().any(|(from, to)| ports(b).iter().any(|(c, d)| from <= d && c <= to))
}

/// Does a port spec (`22/tcp`, `80,443/tcp`, `6000:6007/udp`, `22`, `OpenSSH`, `Anywhere`) cover port/proto?
pub fn to_covers(to: &str, port: u16, proto: &str) -> bool {
    parse_side(to).is_some_and(|side| {
        side.proto.as_deref().is_none_or(|p| p == proto)
            && side.ports.is_none_or(|ports| ports.iter().any(|(a, b)| (*a..=*b).contains(&port)))
    })
}

impl UfwRule {
    /// `IN`, `OUT`, or `FWD` for traffic that passes through this server.
    fn way(&self) -> &str {
        self.action.split_whitespace().nth(1).unwrap_or("IN")
    }

    /// A rule about traffic to this server, not from it or through it.
    fn incoming(&self) -> bool {
        self.way() == "IN"
    }

    fn opens(&self) -> bool {
        self.incoming() && (self.action.starts_with("ALLOW") || self.action.starts_with("LIMIT"))
    }

    fn closes(&self) -> bool {
        self.incoming() && (self.action.starts_with("DENY") || self.action.starts_with("REJECT"))
    }

    /// `allow`, `limit`, `deny`, `reject`
    fn verb(&self) -> String {
        self.action.split_whitespace().next().unwrap_or("").to_ascii_lowercase()
    }

    /// The interface of a rule restricted to one (`22/tcp on wg0`, `Anywhere on eth1`).
    fn iface(&self) -> Option<&str> {
        self.to.split_once(" on ").map(|(_, iface)| iface.trim())
    }

    /// Opens something to every address on every interface.
    fn is_open(&self) -> bool {
        self.opens() && self.from.starts_with("Anywhere") && self.iface().is_none()
    }

    /// (To, From), with the protocol on the first: `ufw status` prints it with a port, or else with an address.
    fn sides(&self) -> Option<(Side, Side)> {
        let (mut to, mut from) = (parse_side(&self.to)?, parse_side(&self.from)?);
        let proto = from.proto.take();
        to.proto = to.proto.or(proto);
        Some((to, from))
    }

    /// The rule as the packet filter applies it.
    fn as_rule(&self) -> Rule {
        let mut c = Cond { v6: (!self.both).then_some(self.v6), ..Default::default() };
        match self.sides() {
            Some((to, from)) => {
                if let Some(net) = &from.net {
                    c.narrow_src(AddrSet::network(net));
                }
                if let Some(net) = &to.net {
                    c.narrow_dst(AddrSet::network(net));
                }
                c.iface.extend(to.iface.map(|i| (vec![i], false)));
                c.protos.extend(to.proto.map(|p| (vec![p], false)));
                c.ports.extend(to.ports.map(|p| (p, false)));
                c.unknown.extend(from.ports.as_deref().map(|ports| netfilter::sends_from(&ports_text(ports))));
            }
            _ => c.unknown.push(format!("the ufw rule \"{}\" applies", self.to)),
        }
        Rule { cond: c, target: if self.opens() { Target::Accept } else { Target::Drop } }
    }

    /// The same match, whatever is done with it: ufw replaces such a rule in place.
    fn same_match(&self, other: &UfwRule) -> bool {
        let plain = |r: &UfwRule| (r.to.clone(), r.from.replace(" (v6)", ""));
        match (self.sides(), other.sides()) {
            (Some(a), Some(b)) => a == b,
            _ => plain(self) == plain(other),
        }
    }

    /// `log ` or `log-all `, as it stands in a command.
    fn log_word(&self) -> String {
        if self.log.is_empty() { String::new() } else { format!("{} ", self.log) }
    }

    /// The rule in ufw's own words, after the verb: `22/tcp`, `in on wg0 from 10.8.0.0/24 to any port 22 proto tcp`,
    /// `log 22/tcp`. Without an address ufw takes them for both families; for one only (`true`: IPv6) they are
    /// `from ::/0 to any port 22 proto tcp`.
    fn words(&self, only: Option<bool>) -> Option<String> {
        let (to, from) = self.sides()?;
        // an address says itself which family it is of
        let only = only.filter(|_| to.net.is_none() && from.net.is_none());
        let log = self.log_word();
        if self.way() == "FWD" {
            // the two shapes sq writes, see `routed_rule`
            let anywhere = Side::default();
            return match (&to.iface, &from.iface) {
                (None, Some(iface)) if log.is_empty() && to == anywhere && from.is_iface_only() => Some(format!("in on {}", iface)),
                (Some(iface), None) if log.is_empty() && from == anywhere && to.is_iface_only() => Some(format!("out on {}", iface)),
                _ => None,
            };
        }
        if from.ports.is_some() {
            return None;
        }
        let ports = to.ports.as_deref().map(ports_text);
        let app = to.app.as_ref().map(|a| if a.contains(' ') { format!("'{}'", a) } else { a.clone() });
        let proto = to.proto.as_ref();
        if to.net.is_none() && from.net.is_none() && to.iface.is_none() && only.is_none() {
            let args = match (app, ports, proto) {
                (Some(app), ..) => app,
                (None, Some(ports), Some(proto)) => format!("{}/{}", ports, proto),
                (None, Some(ports), None) => ports,
                (None, None, None) => "from any".to_string(),
                (None, None, Some(proto)) => format!("from any proto {}", proto),
            };
            return Some(format!("{}{}", log, args));
        }
        let mut out = String::new();
        if let Some(iface) = &to.iface {
            out += &format!("in on {} ", iface);
        }
        out += &log;
        if let Some(net) = &from.net {
            out += &format!("from {} ", net);
        }
        if let Some(v6) = only {
            out += &format!("from {} ", if v6 { ALL_V6 } else { ALL_V4 });
        }
        if to.net.is_some() || ports.is_some() || app.is_some() {
            out += &format!("to {} ", to.net.map(|n| n.to_string()).unwrap_or_else(|| "any".into()));
        }
        match (app, ports) {
            (Some(app), _) => out += &format!("app {} ", app),
            (None, Some(ports)) => {
                out += &format!("port {} ", ports);
                if let Some(proto) = proto {
                    out += &format!("proto {} ", proto);
                }
            }
            (None, None) => {
                if let Some(proto) = proto {
                    out += &format!("proto {} ", proto);
                }
            }
        }
        Some(out.trim_end().to_string())
    }

    /// The rule with another verb, in its own words: ufw changes it where it stands. A new one would land behind the others.
    fn with_verb(&self, list: &UfwStatus, verb: &str) -> Option<String> {
        self.rewritten(verb, list.alone(self))
    }

    /// The same for this family, or for both.
    fn rewritten(&self, verb: &str, only: Option<bool>) -> Option<String> {
        let comment = if self.comment.is_empty() { SSH_COMMENT.to_string() } else { self.comment.replace('\'', "") };
        Some(format!("ufw {} {} comment '{}'", verb, self.words(only)?, comment))
    }

    /// A rule without an address is two for ufw, one in the list of each family.
    fn halves(self, both: bool) -> Vec<UfwRule> {
        if !self.both {
            return vec![self];
        }
        let v4 = UfwRule { both: false, ..self };
        let v6 = both.then(|| UfwRule { v6: true, from: marked_v6(&v4.from), ..v4.clone() });
        std::iter::once(v4).chain(v6).collect()
    }

    /// It stands in the list of this family.
    fn is_for(&self, v6: bool) -> bool {
        self.both || self.v6 == v6
    }

    /// `ufw delete allow OpenSSH`: for both families, whether it is there for one or for two. (A rule with a profile that is
    /// there for IPv6 alone is found only when that is named, see `finds`.)
    fn delete_cmd(&self, list: &UfwStatus) -> Option<String> {
        let ufw = if self.way() == "FWD" { "ufw route delete" } else { "ufw delete" };
        let twin =
            |r: &UfwRule| r.is_for(false) && r.verb() == self.verb() && r.log == self.log && r.way() == self.way() && r.same_match(self);
        let alone = !self.is_for(false) && self.profile().is_some() && !list.rules.iter().any(twin);
        Some(format!("{} {} {}", ufw, self.verb(), self.words(alone.then_some(true))?))
    }

    /// The application profile it names: `OpenSSH`.
    fn profile(&self) -> Option<String> {
        parse_side(&self.to)?.app
    }

    /// The same for people. (`ufw delete <number>` takes away one half of a rule only, and the other family stays open.)
    fn how_to_delete(&self, list: &UfwStatus) -> String {
        match self.delete_cmd(list) {
            Some(cmd) => format!("sudo {}", cmd),
            // a rule about the port a client sends from
            None => "sudo ufw status numbered, then sudo ufw delete <number>, for IPv4 and for IPv6".to_string(),
        }
    }

    /// `8080/tcp DENY IN Anywhere`, as `ufw status` shows it.
    fn text(&self) -> String {
        let log = if self.log.is_empty() { String::new() } else { format!(" ({})", self.log) };
        format!("{} {} {}{}", self.to, self.action, self.from.replace(" (v6)", ""), log)
    }
}

/// The rules of a `UfwStatus` in their order, ready to be asked about ports.
struct Judge<'a> {
    status: &'a UfwStatus,
    filter: Filter,
}

impl Judge<'_> {
    /// Who gets in on the interface to the internet.
    fn reach(&self, port: u16, proto: &str, v6: bool) -> Reach {
        self.filter.reach(&Packet { v6, iface: &self.status.outside, dst: None, proto, port })
    }

    fn everyone(&self, port: u16, proto: &str) -> bool {
        self.reach(port, proto, false).everyone() || self.reach(port, proto, true).everyone()
    }

    /// Who gets in to a TCP port on this interface, over the family of the place.
    fn reach_on(&self, iface: &str, place: &Place, port: u16) -> AddrSet {
        let v6 = place.net.is_some_and(|n| n.addr.is_ipv6());
        self.filter.reach(&Packet { v6, iface, dst: None, proto: "tcp", port }).open
    }

    /// The protocols and the ports of a spec at which the answer can change: a range is asked at each edge of a rule.
    fn steps(&self, spec: &str) -> Vec<(u16, &'static str)> {
        let (ports, proto) = spec_parts(spec);
        let protos: Vec<&'static str> = ["tcp", "udp"].into_iter().filter(|p| proto.is_empty() || *p == proto).collect();
        let edges: Vec<(u16, u16)> = self.status.rules.iter().filter_map(|r| parse_side(&r.to)?.ports).flatten().collect();
        let mut out = Vec::new();
        for (from, to) in netfilter::parse_ports(ports).unwrap_or_default() {
            let mut at: Vec<u16> = edges.iter().flat_map(|(a, b)| [*a, b.saturating_add(1)]).filter(|p| (from..=to).contains(p)).collect();
            at.push(from);
            at.sort_unstable();
            at.dedup();
            out.extend(protos.iter().flat_map(|proto| at.iter().map(|p| (*p, *proto)).collect::<Vec<_>>()));
        }
        out
    }

    /// The whole spec is open to everyone, over IPv6 too when ufw filters it (it then lists rules for both).
    fn all_open(&self, spec: &str) -> bool {
        let v6 = self.status.filters_v6();
        let steps = self.steps(spec);
        !steps.is_empty() && steps.iter().all(|step| self.fully_open(step, v6))
    }

    fn fully_open(&self, (port, proto): &(u16, &'static str), v6: bool) -> bool {
        self.reach(*port, proto, false).everyone() && (!v6 || self.reach(*port, proto, true).everyone())
    }

    /// Something of the spec is open to everyone.
    fn any_open(&self, spec: &str) -> bool {
        self.steps(spec).iter().any(|(port, proto)| self.everyone(*port, proto))
    }

    /// The rule that opens a port of the spec to everyone at one address of this server: `ufw allow to 203.0.113.5 port 80`.
    fn opener_at_address(&self, spec: &str) -> Option<&UfwRule> {
        let iface = &self.status.outside;
        self.steps(spec).into_iter().find_map(|(port, proto)| {
            self.status.rules.iter().filter(|r| r.opens() && r.from.starts_with("Anywhere") && to_covers(&r.to, port, proto)).find(|r| {
                let Some(net) = parse_side(&r.to).and_then(|to| to.net) else { return false };
                // (an earlier rule may refuse it)
                r.iface().is_none_or(|i| i == iface)
                    && self.filter.reach(&Packet { v6: net.addr.is_ipv6(), iface, dst: Some(net.addr), proto, port }).everyone()
            })
        })
    }

    /// The rule that opens a port of the spec to everyone.
    fn opener(&self, spec: &str) -> Option<&UfwRule> {
        let (port, proto) = self.steps(spec).into_iter().find(|(port, proto)| self.everyone(*port, proto))?;
        let v6 = !self.reach(port, proto, false).everyone();
        self.status.rules.iter().find(|r| {
            r.opens()
                && r.is_for(v6)
                && r.from.starts_with("Anywhere")
                && r.iface().is_none_or(|i| i == self.status.outside)
                && !r.at_one_address()
                && to_covers(&r.to, port, proto)
        })
    }
}

impl UfwStatus {
    /// The rules in their order as one chain: the first that matches decides, then the default policy.
    pub fn filter(&self) -> Filter {
        let rules = self.rules.iter().filter(|r| r.opens() || r.closes()).map(UfwRule::as_rule).collect();
        Filter::from_rules(netfilter::UFW_LIST, netfilter::merged(rules), self.incoming == "allow")
    }

    fn judge(&self) -> Judge<'_> {
        Judge { status: self, filter: self.filter() }
    }

    /// Its rules are about IPv6 as well: a command without an address writes one for each family. (So a new ufw does it.)
    fn filters_v6(&self) -> bool {
        self.ipv6 != Some(false)
    }

    /// The rule that reads the same in the list of the other family.
    fn twin(&self, rule: &UfwRule) -> Option<&UfwRule> {
        self.rules.iter().find(|r| !r.both && !rule.both && r.v6 != rule.v6 && r.way() == rule.way() && r.same_match(rule))
    }

    /// Does `ufw delete` find what this command names? It looks for a profile among the rules for IPv4, and with none about
    /// the same there it finds nothing for IPv6 either, unless that is named: `from ::/0 to any app OpenSSH`.
    fn finds(&self, rule: &UfwRule) -> bool {
        let there = || self.rules.iter().any(|r| r.is_for(false) && r.way() == rule.way() && r.same_match(rule));
        !rule.both || rule.profile().is_none() || there()
    }

    /// A command names a profile without its ports: they are the ones of the rules that are there with this name. (Somebody
    /// may have changed the profile, or written it.)
    fn with_ports(&self, rule: UfwRule) -> Vec<UfwRule> {
        let (what, on) = rule.to.split_once(" on ").map_or((rule.to.as_str(), String::new()), |(what, on)| (what, format!(" on {}", on)));
        let mut found: Vec<String> = Vec::new();
        for r in &self.rules {
            let Some(Side { app: Some(app), ports: Some(ports), proto, .. }) = parse_side(&r.to) else { continue };
            // `OpenSSH`, `10.0.0.5 OpenSSH`
            let Some(at) = what.strip_suffix(app.as_str()).filter(|at| at.is_empty() || Network::parse(at.trim()).is_some()) else {
                continue;
            };
            let proto = proto.map(|p| format!("/{}", p)).unwrap_or_default();
            let to = format!("{}{}{} ({}){}", at, ports_text(&ports), proto, app, on);
            if !found.contains(&to) {
                found.push(to);
            }
        }
        if found.is_empty() { vec![rule] } else { found.into_iter().map(|to| UfwRule { to, ..rule.clone() }).collect() }
    }

    /// The family a command has to name to change this rule and nothing else (`true`: IPv6): the other one has no such rule,
    /// or one that does the opposite, and without a word about it ufw would write one there.
    fn alone(&self, rule: &UfwRule) -> Option<bool> {
        let alone = !rule.both && self.filters_v6() && self.twin(rule).is_none_or(|twin| twin.opens() != rule.opens());
        alone.then_some(rule.v6)
    }

    /// The command that writes a rule without an address for these families: in ufw's short words, unless that changes
    /// something in the other one.
    fn write_for(&self, families: &[bool], verb: &str, rule: &UfwRule, comment: &str) -> Option<String> {
        let as_new = |r: &UfwRule| r.verb() == verb && r.comment == comment && r.log == rule.log;
        let stays = |v6: bool| self.rules.iter().any(|r| r.is_for(v6) && r.incoming() && r.same_match(rule) && as_new(r));
        let only = match families {
            [v6] if self.filters_v6() && !stays(!v6) => Some(*v6),
            _ => None,
        };
        let comment = if comment.is_empty() { String::new() } else { format!(" comment '{}'", comment.replace('\'', "")) };
        Some(format!("ufw {} {}{}", verb, rule.words(only)?, comment))
    }

    /// ufw is on and closes what no rule opens. Off, or with `allow (incoming)`, every service is reachable.
    fn closes_by_default(&self) -> bool {
        self.active && self.incoming != "allow"
    }

    /// Open to everyone.
    #[cfg(test)]
    pub fn allows(&self, port: u16, proto: &str) -> bool {
        self.judge().everyone(port, proto)
    }

    /// The same status without some of its rules.
    fn without(&self, gone: impl Fn(&UfwRule) -> bool) -> UfwStatus {
        UfwStatus { rules: self.rules.iter().filter(|r| !gone(r)).cloned().collect(), ..self.clone() }
    }

    /// Where port rules open `port/proto` to only part of the world: `from 203.0.113.5`, `on interface wg0`,
    /// `from 10.8.0.0/24 on interface wg0`. A generic `Anywhere on wg0` doesn't count (it trusts a whole interface,
    /// it doesn't place the port), nor does a rule open to everyone.
    pub fn restricted_to(&self, port: u16, proto: &str) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for r in self.rules.iter().filter(|r| r.opens() && !r.to.starts_with("Anywhere") && to_covers(&r.to, port, proto)) {
            let mut parts = Vec::new();
            if !r.from.starts_with("Anywhere") {
                parts.push(format!("from {}", r.from));
            }
            if let Some(iface) = r.iface() {
                parts.push(format!("on interface {}", iface));
            }
            let place = parts.join(" ");
            if !place.is_empty() && !out.contains(&place) {
                out.push(place);
            }
        }
        out
    }

    /// Why a port is open (`opening`) or closed: the comment of the rule that decides it for everyone, without sq's own
    /// prefix (`sq: client API` → `client API`). `None` for no comment, or sq's bare `sq` / `sq: blocked`.
    pub fn reason(&self, port: u16, proto: &str, opening: bool) -> Option<String> {
        let rule = self
            .rules
            .iter()
            .filter(|r| !r.v6 && r.iface().is_none() && r.from.starts_with("Anywhere") && (r.opens() || r.closes()))
            .find(|r| to_covers(&r.to, port, proto))
            .filter(|r| r.opens() == opening)?;
        let comment = rule.comment.trim();
        let reason = comment.strip_prefix("sq:").map(str::trim).unwrap_or(comment);
        (!reason.is_empty() && comment != "sq" && reason != "blocked").then(|| reason.to_string())
    }

    /// Simple `port/proto` rules open to everyone, without v6 duplicates: the set `update` manages.
    pub fn managed_rules(&self) -> Vec<Simple> {
        simple_rules(self, true)
    }
}

/// The status as it will be after these commands: every plan is checked against it before it runs. ufw keeps one list for
/// IPv4 and one for IPv6, and takes a command without an address for two: each is carried out in its own list.
pub fn simulate(status: &UfwStatus, cmds: &[String]) -> UfwStatus {
    let mut st = status.clone();
    let (both, refused) = (st.filters_v6(), st.ipv6 == Some(false));
    st.rules = st.rules.into_iter().flat_map(|r| r.halves(both)).collect();
    let named = |st: &UfwStatus, cmd: &str| parse_ufw_added(cmd).into_iter().flat_map(|r| st.with_ports(r)).collect::<Vec<_>>();
    // (with IPV6=no ufw has no use for an IPv6 address: it says so, and changes nothing)
    let halves = |rules: Vec<UfwRule>| rules.into_iter().flat_map(|r| r.halves(both)).filter(|r| !(refused && r.v6)).collect::<Vec<_>>();
    let rules_of = |st: &UfwStatus, cmd: &str| halves(named(st, cmd));
    // a rule for traffic to this server and one for traffic through it can read the same
    let same = |a: &UfwRule, b: &UfwRule| a.v6 == b.v6 && a.way() == b.way() && a.same_match(b);
    for cmd in cmds {
        let delete =
            [("ufw delete ", "ufw"), ("ufw route delete ", "ufw route")].iter().find_map(|(p, ufw)| Some((cmd.strip_prefix(p)?, ufw)));
        if let Some((rest, ufw)) = delete {
            let there = named(&st, &format!("{} {}", ufw, rest)).into_iter().filter(|r| st.finds(r)).collect();
            for gone in halves(there) {
                // ufw deletes a rule only when its log setting is named as well
                st.rules.retain(|r| !(r.verb() == gone.verb() && r.log == gone.log && same(r, &gone)));
            }
        } else if let Some(policy) = cmd.strip_prefix("ufw default ").and_then(|r| r.strip_suffix(" incoming")) {
            st.incoming = policy.to_string();
        } else if cmd == "ufw --force enable" {
            st.active = true;
        } else if let Some(rule) = cmd.strip_prefix("ufw prepend ") {
            // ufw skips it, with exit code 0, when it has a rule about the same already, whatever that one does
            for new in rules_of(&st, &format!("ufw {}", rule)) {
                if !st.rules.iter().any(|r| same(r, &new)) {
                    st.rules.insert(0, new);
                }
            }
        } else {
            for new in rules_of(&st, cmd).into_iter().filter(|_| !cmd.starts_with("ufw default ")) {
                let mut found = false;
                for r in st.rules.iter_mut().filter(|r| same(r, &new)) {
                    r.action = new.action.clone();
                    r.comment = new.comment.clone();
                    r.log = new.log.clone();
                    found = true;
                }
                if !found {
                    st.rules.push(new);
                }
            }
        }
    }
    st
}

/// A simple rule for everyone: no address, no interface, one port or range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Simple {
    /// `443/tcp`, `53`, `6000:6007/udp`
    pub spec: String,
    /// `allow`, `limit`, `deny`, `reject`
    pub action: String,
    comment: String,
    /// `log ` / `log-all ` in front of the port, or nothing.
    log: String,
    /// Only the list of this family has it (`true`: IPv6), although ufw filters both.
    half: Option<bool>,
}

impl Simple {
    fn delete(&self) -> String {
        format!("ufw delete {} {}{}", self.action, self.log, self.spec)
    }

    /// The same rule for another port, or with another comment: ufw changes one that exists in place, and writes the half
    /// that is not there.
    fn rewrite(&self, spec: &str, comment: &str) -> String {
        let comment = if comment.is_empty() { String::new() } else { format!(" comment '{}'", comment.replace('\'', "")) };
        format!("ufw {} {}{}{}", self.action, self.log, spec, comment)
    }

    /// ` over IPv4 only`
    fn half_note(&self) -> &'static str {
        match self.half {
            Some(false) => " over IPv4 only",
            Some(true) => " over IPv6 only",
            None => "",
        }
    }
}

/// The simple rules, one entry for both families: the ones that open a port (`allow` / `limit`) or the ones that close it
/// (`deny` / `reject`).
fn simple_rules(status: &UfwStatus, opening: bool) -> Vec<Simple> {
    let mut out: Vec<Simple> = Vec::new();
    let both = status.filters_v6();
    for r in status.rules.iter().filter(|r| r.iface().is_none() && r.from.starts_with("Anywhere")) {
        if (if opening { r.opens() } else { r.closes() })
            && let Ok(spec) = sys::normalize_port_spec(&r.to)
        {
            // (`limit` for one family and `allow` for the other are two rules, also for the command that deletes them)
            match out.iter_mut().find(|s| s.spec == spec && s.action == r.verb() && s.log == r.log_word()) {
                Some(s) if s.half.is_some_and(|v6| r.is_for(!v6)) => s.half = None,
                Some(_) => {}
                None => {
                    let half = (both && !r.both).then_some(r.v6);
                    out.push(Simple { spec, action: r.verb(), comment: r.comment.clone(), log: r.log_word(), half });
                }
            }
        }
    }
    out
}

/// What `/etc/default/ufw` sets `name` to, in lower case: the last line counts. Empty when none does.
fn ufw_default(content: &str, name: &str) -> String {
    let value = |l: &str| Some(l.trim().strip_prefix(name)?.strip_prefix('=')?.trim().trim_matches(['"', '\'']).to_ascii_lowercase());
    content.lines().filter_map(value).next_back().unwrap_or_default()
}

/// Global unicast (2000::/3) with scope 00 in /proc/net/if_inet6.
fn has_public_ipv6() -> bool {
    std::fs::read_to_string("/proc/net/if_inet6")
        .is_ok_and(|c| c.lines().any(|l| l.starts_with(['2', '3']) && l.split_whitespace().nth(3) == Some("00")))
}

/// ufw installed and enabled at boot (`/etc/ufw/ufw.conf` is world-readable, no root needed).
pub fn ufw_enabled() -> bool {
    sys::command_exists("ufw") && sys::read_text(UFW_CONF).is_ok_and(|c| c.lines().any(|l| l.trim() == "ENABLED=yes"))
}

/// What became of asking ufw for its rules.
enum UfwAnswer {
    Status(UfwStatus),
    /// See `BUSY`.
    Busy,
    /// It needs root, or it failed.
    Unreadable,
}

/// While a ufw asks "Proceed with operation (y|n)?" it holds a lock, and every other one waits for that.
const BUSY: &str = "ufw gave no answer within 20 seconds: probably another ufw command waits for its answer in some terminal \
                    (find it: ps aux | grep '[u]fw')";

/// `ufw status verbose`, with the stored rules while ufw is inactive (needs root).
fn read_ufw(interfaces: &[Interface]) -> UfwAnswer {
    let ask = |what: &str| sys::read_as_root(&format!("timeout 20 ufw {}", what));
    let mut u = match ask("status verbose") {
        Some(Answer::Done(out)) => parse_ufw_status(&out),
        Some(Answer::GaveUp) => return UfwAnswer::Busy,
        Some(Answer::Failed) | None => return UfwAnswer::Unreadable,
    };
    u.ipv6 = sys::read_text(UFW_DEFAULTS).ok().map(|defaults| ufw_default(&defaults, "IPV6") == "yes");
    if !u.active {
        // its files say which family a rule is for, and that decides whether anybody can log in once ufw is on
        match (UFW_RULES.map(sys::read_file_maybe_root), u.ipv6) {
            ([Some(v4), _], Some(false)) => u.rules = filed_rules([&v4, ""]),
            ([Some(v4), Some(v6)], _) => u.rules = filed_rules([&v4, &v6]),
            _ => match ask("show added") {
                Some(Answer::Done(out)) => u.rules = stored_rules(&out),
                Some(Answer::GaveUp) => return UfwAnswer::Busy,
                Some(Answer::Failed) | None => {}
            },
        }
    }
    UfwAnswer::Status(u.placed(interfaces))
}

// ---------------------------------------------------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Ufw,
    Firewalld,
    /// Rules of its own (nftables / iptables) that drop incoming traffic by default.
    Own,
    None,
}

/// This SSH session, as the packet filter sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub client: IpAddr,
    pub server: IpAddr,
    pub port: u16,
    pub iface: String,
}

impl Session {
    /// The first packet of its next login, on this port.
    fn packet(&self, port: u16) -> Packet<'_> {
        Packet { v6: self.client.is_ipv6(), iface: &self.iface, dst: Some(self.server), proto: "tcp", port }
    }

    fn address(&self) -> AddrSet {
        AddrSet::network(&Network::single(self.client))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FwState {
    pub ufw_installed: bool,
    /// `ufw status verbose` (needs root); `None` when unavailable.
    pub ufw: Option<UfwStatus>,
    pub ufw_enabled_conf: bool,
    pub firewalld_active: bool,
    /// Every packet filter rule that is loaded, ufw's and others (needs root; `None`: can't be read).
    pub loaded: Option<Filter>,
    /// The interfaces of this server; empty when `ip` can't tell.
    pub interfaces: Vec<Interface>,
    /// `ufw.service` is enabled, so the firewall comes back after a reboot (`None`: not installed, or no systemd).
    pub ufw_boot: Option<bool>,
    /// ufw's rules can't be read now: another ufw waits for an answer in some terminal, and holds the lock.
    pub ufw_busy: bool,
    /// ufw has `IPV6=no`: once it is on, it drops all IPv6 traffic.
    pub ufw_no_ipv6: bool,
    /// The same, while the server has a public IPv6 address.
    pub ufw_ipv6_off: bool,
    /// This server passes traffic on (containers, a VPN), and ufw stops that once it is on, where no rule lets it through.
    pub forward_drop: bool,
    pub listeners: Vec<Listener>,
    /// Every port people may log in on over SSH, configured or listening.
    pub ssh_ports: Vec<u16>,
    /// sshd writes logins to its log, so the login test after an update can be looked up.
    pub ssh_logins_logged: bool,
    pub session: Option<Session>,
    pub docker: bool,
    /// Docker containers with their compose `ports:` entries (`None`: Docker not installed, or `docker` unusable).
    pub containers: Option<Vec<docker::Container>>,
    /// DOCKER-USER rules besides the default (`None`: unknown).
    pub docker_user_rules: Option<usize>,
    /// What daemon.json makes of a port published without an address.
    pub docker_bind: docker::BindDefaults,
    /// The ports a VPN's configuration names.
    pub vpn_ports: Vec<u16>,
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
            loaded: None,
            interfaces: Vec::new(),
            ufw_boot: None,
            ufw_busy: false,
            ufw_no_ipv6: false,
            ufw_ipv6_off: false,
            forward_drop: false,
            listeners: Vec::new(),
            ssh_ports: vec![22],
            ssh_logins_logged: true,
            session: None,
            docker: false,
            containers: None,
            docker_user_rules: None,
            docker_bind: docker::BindDefaults::default(),
            vpn_ports: Vec::new(),
            dockerd_ports: vec![2375, 2376, 2377, 7946],
            docker_iptables_off: false,
        }
    }
}

/// A place where packets come in: an interface with one of the server's addresses on it.
#[derive(Debug, Clone, Copy)]
struct Door<'a> {
    iface: &'a str,
    /// `None`: `ip` could not tell.
    addr: Option<IpAddr>,
    v6: bool,
    /// The internet is behind it.
    outside: bool,
}

/// Who gets in to a port at this door, one way or another.
fn let_in_at(ways: &[Filter], door: &Door, port: u16, proto: &str) -> AddrSet {
    let packet = Packet { v6: door.v6, iface: door.iface, dst: door.addr, proto, port };
    ways.iter().fold(AddrSet::default(), |all, f| all.union(&f.reach(&packet).open))
}

fn lets_everybody_in(ways: &[Filter], door: &Door, port: u16, proto: &str) -> bool {
    let_in_at(ways, door, port, proto).is_everyone(door.v6)
}

/// Does a socket bound to `addr`, as `ss` prints it (`*`, `0.0.0.0`, `[::]`, `10.8.0.1`, `*%wg0`), take connections that
/// come in at this door?
fn listens_at(addr: &str, door: &Door) -> bool {
    let (host, device) = addr.split_once('%').unwrap_or((addr, ""));
    let device = device.trim_end_matches(']');
    if !device.is_empty() && !door.iface.is_empty() && device != door.iface {
        return false;
    }
    match host.trim_matches(['[', ']']) {
        "*" => true,
        "0.0.0.0" => !door.v6,
        "::" => door.v6,
        other => match (net::parse_ip(other), door.addr) {
            (Some(ip), Some(own)) => ip == own,
            (Some(ip), None) => ip.is_ipv6() == door.v6,
            (None, _) => false,
        },
    }
}

/// A chain by its name; for one that holds a file of ufw's, which `ufw status` doesn't show, with the file.
fn chain_text(chain: &str) -> String {
    let file = match chain {
        "ufw-before-input" => "before.rules",
        "ufw6-before-input" => "before6.rules",
        "ufw-after-input" => "after.rules",
        "ufw6-after-input" => "after6.rules",
        _ => return chain.to_string(),
    };
    format!("{} of /etc/ufw/{}", chain, file)
}

fn chains_text(chains: &[&str]) -> String {
    chains.iter().map(|c| chain_text(c)).collect::<Vec<_>>().join(", ")
}

/// `chain ts-input, not ufw`
fn past_text(chains: &[&str]) -> String {
    let own = chains.iter().all(|c| c.starts_with("ufw"));
    format!("chain {}{}", chains_text(chains), if own { "" } else { ", not ufw" })
}

/// The command that shows the rules of a chain.
fn show_chain(chain: &str) -> String {
    format!("sudo {} -S {}", if chain.starts_with("ufw6-") { "ip6tables" } else { "iptables" }, chain)
}

/// Who can open a connection to one port: from the internet, and on the server's other networks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Access {
    /// Over IPv4 / IPv6, on an interface that leads to the internet. `None`: the port can't be reached there at all.
    pub v4: Option<Reach>,
    pub v6: Option<Reach>,
    /// On other interfaces (a VPN, a private network, a bridge of containers), where somebody gets in.
    pub inside: Vec<(String, Reach)>,
}

impl Access {
    fn outside(&self) -> impl Iterator<Item = &Reach> {
        self.v4.iter().chain(&self.v6)
    }

    /// Anybody on the internet gets in, over one of the two at least.
    pub fn everyone(&self) -> bool {
        self.outside().any(Reach::everyone)
    }

    pub fn nobody(&self) -> bool {
        self.outside().all(Reach::nobody) && self.inside.is_empty()
    }

    /// Nobody gets in who simply connects, see `Reach::no_client`.
    fn no_client(&self) -> bool {
        self.outside().chain(self.inside.iter().map(|(_, r)| r)).all(Reach::no_client)
    }

    /// The internet can't reach it whatever the firewall says: it listens on internal addresses only.
    fn internal(&self) -> bool {
        self.v4.is_none() && self.v6.is_none()
    }

    /// Open over IPv6 while IPv4 is closed: easy to miss, most people look at IPv4 alone.
    fn family_note(&self) -> &'static str {
        match (&self.v4, &self.v6) {
            (Some(a), Some(b)) if !a.everyone() && b.everyone() => " over IPv6 only",
            _ => "",
        }
    }

    /// `from 10.0.0.0/8`, `on wg0`, `from 10.8.0.0/24 on wg0`, `if in the set office`.
    fn places(&self) -> Vec<String> {
        let mut out: Vec<String> = self.outside().flat_map(Reach::places).collect();
        for (iface, reach) in &self.inside {
            if reach.everyone() {
                out.push(format!("on {}", iface));
            } else if !self.outside().any(|o| reach.within(o)) {
                // (`allow from 172.17.0.0/16` counts on every interface: named once is enough)
                out.extend(reach.places().iter().map(|p| format!("{} on {}", p, iface)));
            }
        }
        // IPv6 beside IPv4 says nothing new when both are open to the same places
        let mut seen: Vec<String> = Vec::new();
        out.retain(|place| {
            let new = !seen.contains(place);
            seen.push(place.clone());
            new
        });
        out
    }

    /// Chains besides the ones ufw writes from its list that let the internet in.
    fn past_ufw(&self) -> Vec<&str> {
        let mut out: Vec<&str> = self.outside().filter(|r| r.everyone()).flat_map(Reach::past_ufw).collect();
        out.sort_unstable();
        out.dedup();
        out
    }
}

/// Somebody who reaches every port: a VPN interface trusted as a whole, or the address in `ufw allow from <address>`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Trusted {
    /// Empty: on the interface to the internet.
    iface: String,
    reach: Reach,
}

impl Trusted {
    /// `everybody on tailscale0`, `203.0.113.7`, `10.8.0.0/24 on wg0`
    fn text(&self, by_ufw: bool) -> String {
        let who = if self.reach.everyone() {
            "everybody".to_string()
        } else {
            self.reach.places().iter().map(|p| p.trim_start_matches("from ").to_string()).collect::<Vec<_>>().join(", ")
        };
        let place = if self.iface.is_empty() { String::new() } else { format!(" on {}", self.iface) };
        let past = if by_ufw { self.reach.past_ufw() } else { Vec::new() };
        let by = if past.is_empty() { String::new() } else { format!(" (chain {}, which ufw doesn't show)", chains_text(&past)) };
        format!("{}{}{}", who, place, by)
    }
}

/// Each once: IPv4 and IPv6 mostly say the same, and a rule without an interface counts on all of them.
fn trusted_text(list: &[Trusted], by_ufw: bool) -> String {
    let named = |t: &&Trusted| t.iface.is_empty() || !list.iter().any(|o| o.iface.is_empty() && t.reach.within(&o.reach));
    let mut out: Vec<String> = Vec::new();
    for text in list.iter().filter(named).map(|t| t.text(by_ufw)) {
        if !out.contains(&text) {
            out.push(text);
        }
    }
    out.join("; ")
}

impl FwState {
    /// The same port at every start: clients can be told to connect to it.
    fn is_fixed(&self, p: &PublicPort) -> bool {
        p.port < RANDOM_FROM || self.vpn_ports.contains(&p.port) || (p.proto == "udp" && WIREGUARD_PORTS.contains(&p.port))
    }

    /// The port of a VPN server on this machine: its clients come in there.
    fn is_vpn_server(&self, p: &PublicPort) -> bool {
        p.is_vpn() && self.is_fixed(p)
    }

    /// A website or a VPN: meant for people outside, so no firewall that is turned on should take it down by itself.
    fn faces_the_internet(&self, p: &PublicPort) -> bool {
        WEB.contains(&p.spec().as_str()) || self.is_vpn_server(p)
    }

    pub fn ufw_active(&self) -> bool {
        self.ufw.as_ref().map(|u| u.active).unwrap_or(self.ufw_enabled_conf)
    }

    /// The listener is a port Docker publishes for a container: its traffic never passes ufw's rules. Unless Docker
    /// was told to write no firewall rules: then docker-proxy is a listener like any other.
    /// The same goes for root's Podman.
    pub fn docker_listener(&self, port: u16, process: &str) -> bool {
        process == CONMON
            || (!self.docker_iptables_off && (process == DOCKER_PROXY || (process == DOCKERD && !self.dockerd_ports.contains(&port))))
    }

    pub fn backend(&self) -> Backend {
        if self.ufw_installed && self.ufw_active() {
            Backend::Ufw
        } else if self.firewalld_active {
            Backend::Firewalld
        } else if [false, true].into_iter().any(|v6| self.closed_by_default(v6) == Some(true)) {
            Backend::Own
        } else {
            Backend::None
        }
    }

    /// Where packets come in. When `ip` can't tell, one nameless interface to the internet for each family.
    fn doors(&self) -> Vec<Door<'_>> {
        let mut out: Vec<Door> = Vec::new();
        for i in &self.interfaces {
            for n in &i.nets {
                let v6 = n.addr.is_ipv6();
                // a private IPv4 address there is a cloud server behind NAT; IPv6 has no NAT, so only global ones count
                if i.outside && v6 && !net::is_global_v6(n.addr) {
                    continue;
                }
                out.push(Door { iface: &i.name, addr: Some(n.addr), v6, outside: i.outside });
            }
        }
        if !out.iter().any(|d| d.outside) {
            out.extend([false, true].map(|v6| Door { iface: "", addr: None, v6, outside: true }));
        }
        out
    }

    /// The rules to judge by: the loaded ones; ufw's own list when those can't be read; none without a firewall.
    fn rules(&self) -> Option<Filter> {
        if self.loaded.is_some() {
            return self.loaded.clone();
        }
        match &self.ufw {
            Some(u) if u.active => Some(u.filter()),
            _ => None,
        }
    }

    /// Is a port no rule names closed to the internet over this family? `None`: unknown, or no such address here.
    pub fn closed_by_default(&self, v6: bool) -> Option<bool> {
        let rules = self.rules()?;
        let port = rules.unnamed_port();
        let doors: Vec<Door> = self.doors().into_iter().filter(|d| d.outside && d.v6 == v6).collect();
        let first = doors.first()?;
        Some(!rules.reach(&Packet { v6, iface: first.iface, dst: first.addr, proto: "tcp", port }).everyone())
    }

    /// The doors at which something that listens on these addresses answers.
    fn doors_at(&self, addrs: &[String]) -> Vec<Door<'_>> {
        let doors = self.doors();
        let mut at: Vec<Door> = doors.iter().filter(|d| addrs.iter().any(|a| listens_at(a, d))).copied().collect();
        if at.is_empty() {
            // an address on no interface (a floating IP, one on lo): it can only come in from outside
            let own: Vec<IpAddr> = addrs.iter().filter_map(|a| net::parse_ip(a)).collect();
            for door in doors.iter().filter(|d| d.outside) {
                at.extend(own.iter().filter(|ip| ip.is_ipv6() == door.v6).map(|ip| Door { addr: Some(*ip), ..*door }));
            }
        }
        at
    }

    /// Who gets in to a port, asked at every door it listens at.
    fn access(&self, rules: &Filter, addrs: &[String], port: u16, proto: &str) -> Access {
        self.access_by(addrs, port, proto, |p| rules.reach(p))
    }

    /// The people who get in to a port: `access` without the containers and virtual machines of this server. A rule for all
    /// they do here (`sq: containers`) lets them in to SSH as well, and nobody logs in from there. It is another matter when
    /// a rule is about this very port, or when you are connected that way: a VPN or a tunnel can run in a container.
    fn people(&self, rules: &Filter, addrs: &[String], port: u16, proto: &str) -> Access {
        let guests = [false, true].map(|v6| {
            let nets = self.guest_nets().filter(|n| n.addr.is_ipv6() == v6);
            nets.fold(AddrSet::default(), |all, n| all.union(&AddrSet::network(&n)))
        });
        let is_guest = |me: &Session| self.is_guest_iface(&me.iface) || guests[usize::from(me.client.is_ipv6())].contains(me.client);
        if self.session.as_ref().is_some_and(is_guest) {
            return self.access(rules, addrs, port, proto);
        }
        self.access_by(addrs, port, proto, |p| {
            let mut reach = rules.reach(p);
            let bridge = self.is_guest_iface(p.iface);
            let guests = &guests[usize::from(p.v6)];
            if reach.nobody() || (guests.is_empty() && !bridge) {
                return reach;
            }
            let named = rules.named(p);
            if bridge && named.is_empty() {
                return Reach::none(p.v6);
            }
            let meant = reach.open.intersect(&named);
            // (the address of an office never comes in on a bridge)
            reach.open = if bridge { meant.intersect(guests) } else { reach.open.without_parts(guests).union(&meant) };
            reach
        })
    }

    /// `reach_at` answers for one door.
    fn access_by(&self, addrs: &[String], port: u16, proto: &str, reach_at: impl Fn(&Packet) -> Reach) -> Access {
        let mut out = Access::default();
        for door in self.doors_at(addrs) {
            let mut reach = reach_at(&Packet { v6: door.v6, iface: door.iface, dst: door.addr, proto, port });
            if !door.outside {
                // (a rule may be about an office, or refuse the very network that is behind this one)
                let nets = self.interfaces.iter().filter(|i| i.name == door.iface).flat_map(Interface::behind);
                let there = reach.open.intersect(&people_in(nets, door.v6));
                if there.is_empty() || !reach.everyone() {
                    reach.open = there;
                }
            }
            if door.outside {
                let slot = if door.v6 { &mut out.v6 } else { &mut out.v4 };
                slot.get_or_insert_with(|| Reach::none(door.v6)).merge(&reach);
            } else if !reach.nobody() {
                match out.inside.iter_mut().find(|(name, r)| name == door.iface && r.v6 == door.v6) {
                    Some((_, r)) => r.merge(&reach),
                    None => out.inside.push((door.iface.to_string(), reach)),
                }
            }
        }
        out
    }

    /// The addresses of this server at which everybody gets in to a port now and not then.
    fn lost_doors(&self, now: &[Filter], then: &[Filter], addrs: &[String], port: u16, proto: &str) -> Vec<Door<'_>> {
        let lost = |d: &Door| lets_everybody_in(now, d, port, proto) && !lets_everybody_in(then, d, port, proto);
        self.doors_at(addrs).into_iter().filter(lost).collect()
    }

    /// docker-proxy answers what Docker's own rules don't send to the container: visitors over IPv6, as long as the
    /// container's network has only IPv4 (Docker's default), and containers that call the port at this server's own address.
    /// Both come in like to any other program, and there ufw's rules count.
    fn proxied(&self, p: &PublicPort) -> bool {
        p.process == DOCKER_PROXY && self.docker_listener(p.port, &p.process)
    }

    /// The addresses at which everybody outside reaches this service now and not then. For a port of Docker's, only where
    /// its proxy answers (a website's port over IPv4 as well: containers call it there).
    fn lost_outside(&self, now: &[Filter], then: &[Filter], p: &PublicPort) -> Vec<Door<'_>> {
        let ours = |d: &Door| !self.docker_listener(p.port, &p.process) || (self.proxied(p) && (d.v6 || self.faces_the_internet(p)));
        self.lost_doors(now, then, &p.addrs, p.port, &p.proto).into_iter().filter(|d| d.outside && ours(d)).collect()
    }

    /// The services that everybody outside reaches now and not then, at one address of this server at least; SSH aside.
    fn closed_somewhere(&self, now: &[Filter], then: &[Filter]) -> Vec<PublicPort> {
        public_ports(&self.listeners)
            .into_iter()
            .filter(|p| !p.is_dhcp_client() && (p.proto != "tcp" || !self.ssh_ports.contains(&p.port)))
            .filter(|p| !self.lost_outside(now, then, p).is_empty())
            .collect()
    }

    /// One of them, for people: `8080/tcp (docker-proxy: over IPv6, and for containers)`.
    fn closed_label(&self, p: &PublicPort) -> String {
        if self.proxied(p) { format!("{} ({}: over IPv6, and for containers)", p.spec(), p.process) } else { p.label() }
    }

    /// Who reaches every port, by rules that name none. Where everybody does, nobody is worth naming.
    fn trusted(&self, rules: &Filter) -> Vec<Trusted> {
        let all = self.access(rules, &["*".to_string()], rules.unnamed_port(), "tcp");
        let mut out: Vec<Trusted> = Vec::new();
        if all.everyone() {
            return out;
        }
        for reach in all.outside().filter(|r| !r.nobody() && !r.everyone()) {
            out.push(Trusted { iface: String::new(), reach: reach.clone() });
        }
        out.extend(all.inside.into_iter().map(|(iface, reach)| Trusted { iface, reach }));
        out
    }

    /// Who gets in to this port besides the ones who reach every port anyway. For a port on internal addresses they are
    /// the ones worth naming.
    fn access_besides(&self, rules: &Filter, trusted: &[Trusted], port: &PublicPort) -> Access {
        let mut a = self.access(rules, &port.addrs, port.port, &port.proto);
        if a.internal() {
            return a;
        }
        for t in trusted {
            if t.iface.is_empty() {
                for r in [&mut a.v4, &mut a.v6].into_iter().flatten().filter(|r| r.v6 == t.reach.v6 && !r.everyone()) {
                    *r = r.without(&t.reach);
                }
            } else {
                for (_, r) in a.inside.iter_mut().filter(|(name, r)| *name == t.iface && r.v6 == t.reach.v6) {
                    *r = r.without(&t.reach);
                }
            }
        }
        a.inside.retain(|(_, r)| !r.nobody());
        a
    }

    /// The one who is connected can't open a connection to this TCP port by these rules; from the console: nobody can.
    fn shut_out(&self, rules: &Filter, port: u16) -> bool {
        match self.session.as_ref().filter(|me| !me.iface.is_empty()) {
            Some(me) => rules.reach_of(&me.packet(port), &me.address()).no_client(),
            None => self.people(rules, &["*".into()], port, "tcp").no_client(),
        }
    }

    /// What lets connections in once ufw's rules are these: the rules themselves, and any chain that is asked before them
    /// (Tailscale's, one of your own).
    fn ways_in(&self, ufw: &UfwStatus) -> Vec<Filter> {
        std::iter::once(ufw.filter()).chain(self.loaded.as_ref().map(Filter::without_ufw)).collect()
    }

    /// The chains that let everybody in to a port of this spec before ufw's list is asked: no rule of ufw's closes it.
    fn open_before_ufw(&self, spec: &str) -> Option<String> {
        let rules = self.loaded.as_ref()?.without_ufw();
        let (ports, proto) = spec_parts(spec);
        let named = netfilter::parse_ports(ports)?.into_iter().map(|(from, _)| (from, proto.to_string()));
        let listening = public_ports(&self.listeners).into_iter().filter(|p| to_covers(spec, p.port, &p.proto)).map(|p| (p.port, p.proto));
        named.chain(listening).find_map(|(port, proto)| {
            let a = self.access(&rules, &["*".into()], port, &proto);
            a.everyone().then(|| chains_text(&a.past_ufw()))
        })
    }

    /// With these rules none of the ports lets in the one who is connected, or anybody at all when nobody is.
    fn drops(&self, ufw: &UfwStatus, ports: &[u16]) -> bool {
        let ways = self.ways_in(ufw);
        ports.iter().all(|port| ways.iter().all(|f| self.shut_out(f, *port)))
    }

    /// No SSH port lets in the one who is connected, or anybody at all when nobody is, whichever way they come.
    fn ssh_shut(&self, ways: &[Filter]) -> bool {
        self.ssh_ports.iter().all(|p| ways.iter().all(|f| self.shut_out(f, *p)))
    }

    /// sshd answers on the loopback only: people come in through a tunnel (cloudflared, an agent), and no rule of a
    /// firewall is about that.
    fn ssh_by_tunnel(&self, port: u16) -> bool {
        let mut on = self.listeners.iter().filter(|l| l.proto == "tcp" && l.port == port).peekable();
        on.peek().is_some() && on.all(|l| !l.is_public())
    }

    /// Who gets in to SSH now, in words, where no rule of ufw's says it.
    fn ssh_now(&self) -> String {
        if self.ssh_ports.iter().all(|p| self.ssh_by_tunnel(*p)) {
            return "sshd listens on this server's loopback only: logins come through a tunnel".to_string();
        }
        let Some(rules) = self.rules() else {
            return "no ufw rule opens it".to_string();
        };
        let all: Vec<Access> = self.ssh_ports.iter().map(|p| self.access(&rules, &self.ssh_addrs(*p), *p, "tcp")).collect();
        if let Some(open) = all.iter().find(|a| a.everyone()) {
            return match open.past_ufw().as_slice() {
                [] => "open to everybody by a ufw rule for one address of this server".to_string(),
                chains => format!("no ufw rule opens it, but the chain {} lets everybody in", chains_text(chains)),
            };
        }
        let mut places: Vec<String> = Vec::new();
        for place in all.iter().flat_map(Access::places) {
            if !places.contains(&place) {
                places.push(place);
            }
        }
        if places.is_empty() {
            "closed: no rule lets anybody in".to_string()
        } else if self.closed_for_ssh() {
            format!("closed: only this server's containers get in ({})", places.join(", "))
        } else {
            format!("no ufw rule for everybody: open only {}", places.join(", "))
        }
    }

    /// Nobody gets in to SSH now, whatever ufw's own list says about it.
    fn closed_for_ssh(&self) -> bool {
        let Some(rules) = self.rules() else { return false };
        let shut = |p: &u16| !self.ssh_by_tunnel(*p) && self.people(&rules, &self.ssh_addrs(*p), *p, "tcp").nobody();
        !self.ssh_ports.is_empty() && self.ssh_ports.iter().all(shut)
    }

    /// The places people log in from by ufw's rules, see `UfwStatus::ssh_from` and `people`.
    fn logins_from(&self, u: &UfwStatus, ports: &[u16]) -> SshFrom {
        let SshFrom::Only(mut places) = u.ssh_from(ports) else { return SshFrom::Anyone };
        let names_ssh = |r: &UfwRule| {
            r.opens() && r.sides().is_some_and(|(to, _)| to.ports.is_some()) && ports.iter().any(|p| to_covers(&r.to, *p, "tcp"))
        };
        let meant = |place: &Place| u.rules.iter().any(|r| names_ssh(r) && r.place().as_ref() == Some(place));
        let is_guest = self.guest_places();
        places.retain(|place| !is_guest(place) || meant(place));
        // (with ufw off, a rule for containers decides nothing about people)
        if places.is_empty() && !u.active { SshFrom::Anyone } else { SshFrom::Only(places) }
    }

    /// What opens a port sshd is about to answer on: to as many as reach SSH now, never to everybody where that is a few.
    fn how_to_open(&self, port: u16) -> String {
        let now = self.ufw.as_ref().map(UfwStatus::judge);
        if now.is_some_and(|judge| self.ssh_ports.iter().any(|p| judge.everyone(*p, "tcp"))) {
            return format!("{} --allow {}/tcp", FIX, port);
        }
        let from = self.session.as_ref().map_or("<the address you log in from>".to_string(), |me| me.client.to_string());
        format!("sudo ufw allow from {} to any port {} proto tcp", from, port)
    }

    /// Everybody outside can open a connection to it now.
    fn reachable_now(&self, p: &PublicPort) -> bool {
        self.access(&self.rules().unwrap_or_default(), &p.addrs, p.port, &p.proto).everyone()
    }

    /// The services everybody can reach now and nobody named after this update, SSH aside: for the one who runs it, what
    /// goes off the internet. (Not Docker's: `port_questions` has a word about them.)
    fn closed_by(&self, after: &UfwStatus) -> Vec<PublicPort> {
        let mut out = self.closed_somewhere(&[self.rules().unwrap_or_default()], &self.ways_in(after));
        out.retain(|p| !self.proxied(p));
        out
    }

    /// The same behind the other interfaces, for a service on every address: `443/tcp (caddy) on wg0`, with its rule in
    /// ufw's words.
    fn closed_inside(&self, after: &UfwStatus) -> Vec<(String, String)> {
        let (now, then) = ([self.rules().unwrap_or_default()], self.ways_in(after));
        let mut out = Vec::new();
        for p in public_ports(&self.listeners).iter().filter(|p| !p.is_dhcp_client() && !self.docker_listener(p.port, &p.process)) {
            let lost = self.lost_doors(&now, &then, &p.addrs, p.port, &p.proto);
            if lost.iter().any(|d| d.outside) || !self.doors_at(&p.addrs).iter().any(|d| d.outside) {
                continue;
            }
            for door in lost.iter().filter(|d| !self.is_guest_iface(d.iface)) {
                let item = (
                    format!("{} on {}", p.label(), door.iface),
                    format!("ufw allow in on {} to any port {} proto {}", door.iface, p.port, p.proto),
                );
                if !out.contains(&item) {
                    out.push(item);
                }
            }
        }
        out
    }

    /// The addresses sshd is bound to on this port; every address when nothing listens there (yet).
    fn ssh_addrs(&self, port: u16) -> Vec<String> {
        let mut out: Vec<String> = self.listeners.iter().filter(|l| l.proto == "tcp" && l.port == port).map(|l| l.addr.clone()).collect();
        if out.is_empty() {
            out.push("*".into());
        }
        out
    }

    /// Says of a place whether it is one of the containers and virtual machines of this server.
    fn guest_places(&self) -> impl Fn(&Place) -> bool {
        let nets: Vec<Network> = self.guest_nets().collect();
        move |place| {
            let net = |n: &Network| nets.iter().any(|guests| guests.contains(n.addr) && guests.prefix <= n.prefix);
            place.iface.as_deref().is_some_and(|i| self.is_guest_iface(i)) || place.net.as_ref().is_some_and(net)
        }
    }

    /// A bridge of theirs, there or gone.
    fn is_guest_iface(&self, name: &str) -> bool {
        self.interfaces.iter().find(|i| i.name == name).map_or_else(|| net::is_guest_bridge(name), Interface::is_for_guests)
    }

    /// Their networks, IPv4 and IPv6, and those that are gone while sq's rule for them is still there. (Every interface has
    /// the link-local one.)
    fn guest_nets(&self) -> impl Iterator<Item = Network> {
        let (bridges, others): (Vec<&Interface>, Vec<&Interface>) = self.interfaces.iter().partition(|i| self.is_guest_iface(&i.name));
        let rules = self.ufw.iter().flat_map(|u| &u.rules).filter(|r| r.opens() && r.comment == GUEST_COMMENT);
        let gone = rules.filter_map(|r| r.place()?.net).filter(move |n| !others.iter().any(|i| i.behind().any(|o| o.contains(n.addr))));
        let there = bridges.into_iter().flat_map(|i| i.nets.iter().chain(&i.routes).copied());
        there.chain(gone).filter(|n| !net::is_link_local(n.addr))
    }

    /// Bridges of containers and virtual machines on this server, with their IPv4 networks.
    fn guest_networks(&self) -> Vec<(String, Network)> {
        self.interfaces
            .iter()
            .filter(|i| i.is_for_guests())
            .flat_map(|i| i.nets.iter().filter(|n| n.addr.is_ipv4()).map(|n| (i.name.clone(), AddrSet::network(n).networks(false)[0])))
            .collect()
    }
}

/// SSH is about to answer on these ports: what would drop the next login on every one of them, in words? ufw, even with
/// the rules sq adds (the old port is open in a way sq can't copy), or rules this server loaded itself.
pub fn drops_ssh_ports(ports: &[u16], rules: &[String]) -> Option<String> {
    let s = load_state();
    let first = *ports.first()?;
    if !s.ufw_active() {
        let shut = s.loaded.as_ref().is_some_and(|f| ports.iter().all(|p| s.shut_out(f, *p)));
        return shut.then(|| "this server's own firewall rules (nftables / iptables, not ufw)".to_string());
    }
    let after = simulate(s.ufw.as_ref()?, rules);
    s.drops(&after, ports).then(|| match first_refusal(&after, first) {
        Some(rule) => format!("ufw (its rule \"{}\" comes first; to delete it: {})", rule.text(), rule.how_to_delete(&after)),
        None => format!("ufw (no rule of its own opens this port: {})", s.how_to_open(first)),
    })
}

fn first_refusal(ufw: &UfwStatus, port: u16) -> Option<&UfwRule> {
    ufw.rules.iter().find(|r| r.closes() && to_covers(&r.to, port, "tcp"))
}

/// Copies of ufw's files are about to come back, and sshd answers on these ports: do their rules drop the next login on
/// every one of them? With why, and whether the rules of now drop it as well. `copy` names what a file will be: `Some("")`
/// goes away, `None` stays.
pub fn old_rules_drop(ports: &[u16], copy: impl Fn(&str) -> Option<String>) -> Option<(String, bool)> {
    let read = |path: &str| match copy(path) {
        Some(copy) if copy.is_empty() => Some(String::new()),
        Some(copy) => sys::read_file_maybe_root(&copy),
        None => sys::read_file_maybe_root(path),
    };
    let s = load_state();
    let ([v4, v6], defaults, conf) = (UFW_RULES.map(read), read(UFW_DEFAULTS)?, read(UFW_CONF)?);
    let mut after = filed_status([&v4?, &v6?], &defaults, &conf);
    after = after.placed(&s.interfaces);
    if !after.active {
        return None;
    }
    // with IPV6=no ufw drops all of it, whatever its rules say
    let no_ipv6 = |u: &UfwStatus| u.ipv6 == Some(false) && s.session.as_ref().is_some_and(|me| me.client.is_ipv6());
    if no_ipv6(&after) {
        let why = format!("you are connected over IPv6, and with IPV6=no in {} it drops all of that", UFW_DEFAULTS);
        return Some((why, s.ufw.as_ref().is_some_and(|u| u.active && no_ipv6(u))));
    }
    if !s.drops(&after, ports) {
        return None;
    }
    let now_too = s.ufw.as_ref().is_some_and(|u| u.active && s.drops(u, ports));
    let why = match first_refusal(&after, *ports.first()?) {
        Some(rule) => format!("its rule \"{}\" comes first", rule.text()),
        None => "none of its rules opens that port".to_string(),
    };
    Some((why, now_too))
}

/// Address, interface and port of this SSH session; `None` outside of one, or when it comes through the loopback (a
/// tunnel on this server), which no firewall blocks.
fn read_session(interfaces: &[Interface]) -> Option<Session> {
    let (client, _) = ssh_keys::session_client()?;
    let (address, port) = sys::ssh_session_endpoint()?;
    let server = net::parse_ip(&address)?;
    if client.is_loopback() {
        return None;
    }
    let iface = match address.split_once('%') {
        // a link-local address says itself where it is
        Some((_, zone)) => zone.to_string(),
        None => {
            let way_back = util::exec(&format!("ip -o route get {} from {} 2>/dev/null", client, server), false, false).1;
            session_iface(interfaces, server, &way_back)
        }
    };
    (iface != "lo").then_some(Session { client, server, port, iface })
}

/// The interface a session comes in on, by `ip route get <client> from <server>`: the way back to the client. The server's
/// address doesn't tell, since people reach its public address through its own VPN as well. Only where the way back is the
/// default route it says little: with two ways to the internet, both answer through one of them.
fn session_iface(interfaces: &[Interface], server: IpAddr, way_back: &str) -> String {
    let by_address = interfaces.iter().find(|i| i.nets.iter().any(|n| n.addr == server)).map(|i| i.name.as_str());
    let words: Vec<&str> = way_back.lines().next().unwrap_or("").split_whitespace().collect();
    let dev = words.windows(2).find(|w| w[0] == "dev").map(|w| w[1]);
    let sure = |dev: &&str| !words.contains(&"via") || interfaces.iter().any(|i| i.tunnel && i.name == *dev);
    dev.filter(sure).or(by_address).or(dev).unwrap_or("").to_string()
}

pub fn load_state() -> FwState {
    let ufw_installed = sys::command_exists("ufw");
    let interfaces = net::read_interfaces();
    let (ufw, ufw_busy) = match ufw_installed.then(|| read_ufw(&interfaces)) {
        Some(UfwAnswer::Status(status)) => (Some(status), false),
        Some(UfwAnswer::Busy) => (None, true),
        Some(UfwAnswer::Unreadable) | None => (None, false),
    };
    let defaults = if ufw_installed { sys::read_text(UFW_DEFAULTS).ok() } else { None };
    let ufw_no_ipv6 = defaults.as_ref().is_some_and(|d| ufw_default(d, "IPV6") != "yes");
    // a new ufw comes with DROP
    let ufw_drops = defaults.as_ref().is_none_or(|d| ufw_default(d, "DEFAULT_FORWARD_POLICY") != "accept");
    let docker = docker::on_this_server();
    // `docker` talks to this user's rootless Docker: of the system's one, only what its proxies listen on can be seen
    let reachable = docker && !docker::system_too();
    let mut listeners = listening_sockets();
    let mut vpn_ports = Vec::new();
    if listeners.iter().any(|l| l.proto == "udp" && l.process.is_empty()) {
        if sys::command_exists("wg") {
            name_wireguard(&mut listeners, &sys::exec_root_noninteractive("wg show all listen-port").unwrap_or_default());
        }
        vpn_ports = fixed_vpn_ports(&sys::exec_root_noninteractive(FIXED_VPN_PORTS).unwrap_or_default());
    }
    let ssh = ssh::facts(&listeners);
    FwState {
        ufw_installed,
        ufw,
        ufw_busy,
        ufw_no_ipv6,
        ufw_ipv6_off: ufw_no_ipv6 && has_public_ipv6(),
        forward_drop: ufw_drops && std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward").is_ok_and(|v| v.trim() == "1"),
        ufw_enabled_conf: ufw_enabled(),
        firewalld_active: sys::unit_active("firewalld"),
        loaded: netfilter::load(),
        session: read_session(&interfaces),
        interfaces,
        ufw_boot: (ufw_installed && Path::new("/run/systemd/system").is_dir()).then(|| sys::unit_enabled("ufw")),
        listeners,
        ssh_ports: ssh.ports,
        ssh_logins_logged: ssh.logins_logged,
        docker,
        containers: if reachable { docker::inspect_containers() } else { None },
        docker_user_rules: if docker { docker::docker_user_rules() } else { None },
        docker_bind: if docker { docker::load_bind_defaults() } else { docker::BindDefaults::default() },
        vpn_ports,
        dockerd_ports: if docker { docker::load_daemon_ports() } else { Vec::new() },
        docker_iptables_off: reachable && docker::load_iptables_off(),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Rendering (pure)
// ---------------------------------------------------------------------------------------------------------------------

fn backend_label(s: &FwState) -> String {
    match s.backend() {
        Backend::Ufw => match &s.ufw {
            Some(u) => format!("ufw {} · default: {} incoming, {} outgoing", color::green("active"), u.incoming, u.outgoing),
            None => {
                let why = if s.ufw_busy { "(busy: another ufw command is still open)" } else { "(rules need root)" };
                format!("ufw {} {}", color::green("enabled"), color::gray(why))
            }
        },
        Backend::Firewalld => format!("firewalld {}", color::green("active")),
        Backend::Own => format!("nftables / iptables {} {}", color::green("input filter"), color::gray("(drops by default)")),
        Backend::None if s.ufw_installed => format!("ufw {}", color::yellow("inactive")),
        Backend::None => color::yellow("none (ufw not installed)"),
    }
}

/// What the firewall does with a port, for the `show` table.
fn port_status(s: &FwState, rules: Option<&Filter>, p: &PublicPort, container: Option<&Published>) -> String {
    let docker_port = s.docker_listener(p.port, &p.process);
    // the reason given with the rule (--comment) or after the compose marker, when there is one
    let why = |opening: bool| {
        let reason = s.ufw.as_ref().filter(|u| u.active).and_then(|u| u.reason(p.port, &p.proto, opening));
        reason.map(|r| format!(" ({})", r)).unwrap_or_default()
    };
    if let Some(c) = container.filter(|c| c.on_purpose) {
        let marker = if c.note.is_empty() { docker::EXCEPTION.to_string() } else { format!("{}: {}", docker::EXCEPTION, c.note) };
        return color::gray(&format!("open on purpose (# {})", marker));
    }
    match (s.backend(), rules) {
        // Docker forwards these to the container in its own iptables rules: ufw never sees the traffic
        (Backend::Ufw, _) if docker_port && s.ufw.is_some() => {
            color::yellow(&format!("open ({}, not filtered by ufw)", publisher(&p.process)))
        }
        (Backend::None, _) => {
            let everywhere = Filter::default();
            // rules about what comes in don't reach a port Docker publishes
            let a = s.access(rules.filter(|_| !docker_port).unwrap_or(&everywhere), &p.addrs, p.port, &p.proto);
            if p.is_dhcp_client() {
                color::gray("DHCP client")
            } else if a.everyone() {
                color::yellow(&format!("exposed{}", a.family_note()))
            } else if !s.access(&everywhere, &p.addrs, p.port, &p.proto).everyone() {
                color::gray("internal address")
            } else if a.nobody() {
                color::gray("closed by a rule")
            } else {
                color::yellow(&format!("only {}", a.places().join(", ")))
            }
        }
        (_, None) => color::gray("unknown (needs root)"),
        _ if docker_port => color::yellow(&format!("open ({})", publisher(&p.process))),
        (_, Some(rules)) => {
            let a = s.access(rules, &p.addrs, p.port, &p.proto);
            if p.is_dhcp_client() {
                color::gray("DHCP client")
            } else if a.everyone() {
                let past = a.past_ufw();
                let by = if past.is_empty() || s.backend() != Backend::Ufw { why(true) } else { format!(" ({})", past_text(&past)) };
                format!("{}{}{}", color::green("allowed"), a.family_note(), by)
            } else if !a.nobody() {
                color::yellow(&format!("only {}", a.places().join(", ")))
            } else {
                color::gray(&format!("blocked{}", why(false)))
            }
        }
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
                let to = match (r.v6 && r.from.contains("(v6)"), r.to.split_once(" on ")) {
                    (true, Some((spec, iface))) => format!("{} (v6) on {}", spec, iface),
                    (true, None) => format!("{} (v6)", r.to),
                    (false, _) => r.to.clone(),
                };
                let from = if r.log.is_empty() { r.from.clone() } else { format!("{} ({})", r.from, r.log) };
                vec![to, r.action.clone(), from, color::gray(&r.comment)]
            })
            .collect();
        lines.extend(sys::table(&["ufw rule", "action", "from", "comment"], &rows));
    }

    let rules = s.rules();
    let trusted = rules.as_ref().map(|r| s.trusted(r)).unwrap_or_default();
    let published = docker_published(s);
    lines.push(String::new());
    let rows: Vec<Vec<String>> = public_ports(&s.listeners)
        .into_iter()
        .map(|p| {
            let container = published.get(&(p.port, p.proto.clone())).filter(|_| s.docker_listener(p.port, &p.process));
            let status = port_status(s, rules.as_ref(), &p, container);
            let process = match container {
                Some(c) => format!("{} ({})", p.process, c.container),
                None => p.process.clone(),
            };
            vec![p.spec(), process, p.addrs.join(", "), status]
        })
        .collect();
    if rows.is_empty() {
        lines.push(sys::row("listening", color::gray("no public listeners")));
    } else {
        lines.extend(sys::table(&["listening", "process", "address", "firewall"], &rows));
    }
    lines.push(String::new());
    lines.push(sys::row("ssh port", s.ssh_ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ")));
    if s.backend() != Backend::None && !trusted.is_empty() {
        lines.push(sys::row("every port", format!("open to {}", trusted_text(&trusted, s.backend() == Backend::Ufw))));
    }
    lines.push(sys::row(if by_podman(s) { "podman" } else { "docker" }, docker_label(s, &published)));
    lines.join("\n")
}

fn docker_label(s: &FwState, published: &BTreeMap<(u16, String), Published>) -> String {
    let (mut open, mut on_purpose) = (Vec::new(), Vec::new());
    match &s.containers {
        Some(_) => {
            for ((port, proto), p) in published {
                let spec = format!("{}/{}", port, proto);
                if p.on_purpose { on_purpose.push(docker::with_note(&spec, &p.note)) } else { open.push(spec) }
            }
        }
        None => open = docker_ports(s),
    }
    let purpose =
        if on_purpose.is_empty() { String::new() } else { color::gray(&format!(" · open on purpose: {}", on_purpose.join(", "))) };
    if !s.docker && open.is_empty() {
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
    }
}

fn summary_line(s: &FwState) -> String {
    let public: Vec<String> = public_ports(&s.listeners).iter().map(PublicPort::label).collect();
    format!(
        "{}  {} · listening publicly: {}",
        color::bold_green("firewall"),
        backend_label(s),
        if public.is_empty() { "none".to_string() } else { public.join(", ") }
    )
}

// ---------------------------------------------------------------------------------------------------------------------
// Review (pure)
// ---------------------------------------------------------------------------------------------------------------------

pub fn review(s: &FwState) -> Vec<Finding> {
    let mut f = Vec::new();
    let backend = s.backend();
    match backend {
        Backend::Ufw if s.ufw_busy => f.push(sys::unchecked(format!("ufw is enabled; its rules could not be read: {}", BUSY))),
        Backend::Ufw if s.ufw.is_none() => f.push(sys::unchecked("ufw is enabled; its rules need root (run without --no-sudo)")),
        Backend::None => review_without_firewall(s, &mut f),
        _ => {
            review_policy(s, &mut f);
            match s.rules() {
                Some(rules) => review_ports(s, &rules, &mut f),
                None => f.push(sys::unchecked("the loaded packet filter rules need root to check (run without --no-sudo)")),
            }
        }
    }
    if backend == Backend::Ufw
        && let Some(u) = &s.ufw
    {
        review_ufw(s, u, &mut f);
    }
    // Podman needs no `docker` command
    if s.docker || !docker_ports(s).is_empty() {
        review_docker(s, &mut f);
    }
    f
}

/// Does the firewall close what no rule opens, over IPv4 and over IPv6?
fn review_policy(s: &FwState, f: &mut Vec<Finding>) {
    let backend = s.backend();
    let closed = [s.closed_by_default(false), s.closed_by_default(true)];
    let ufw = s.ufw.as_ref().filter(|_| backend == Backend::Ufw);
    match (backend, ufw) {
        (Backend::Ufw, Some(u)) if !matches!(u.incoming.as_str(), "deny" | "reject") => {
            f.push(
                sys::fail("default-allow", format!("ufw default incoming policy is {}: everything is reachable", u.incoming)).with_fix(FIX),
            );
            return;
        }
        // ufw denies, and yet a port nobody opened is open: something lets it in before ufw is asked, or ufw's rules are gone
        (Backend::Ufw, Some(u)) if closed.contains(&Some(false)) => {
            let rules = s.rules().unwrap_or_default();
            let door = s.doors().into_iter().find(|d| d.outside && closed[usize::from(d.v6)] == Some(false));
            let reach =
                door.map(|d| rules.reach(&Packet { v6: d.v6, iface: d.iface, dst: d.addr, proto: "tcp", port: rules.unnamed_port() }));
            let by = reach.as_ref().map(Reach::past_ufw).unwrap_or_default();
            let family = match closed {
                [Some(false), Some(true)] => " over IPv4",
                [Some(true), Some(false)] => " over IPv6",
                _ => "",
            };
            let judge = u.judge();
            let finding = if !by.is_empty() {
                sys::fail("not-filtering", format!("everything is let in{} before ufw is asked, by the chain {}", family, chains_text(&by)))
                    .with_details(vec![color::gray(&format!("see its rules: {}", show_chain(by[0])))])
            } else if let Some(rule) = judge.opener(&format!("{}/tcp", rules.unnamed_port())) {
                opens_everything(s, u, rule, rules.unnamed_port(), family)
            } else {
                sys::fail("not-filtering", format!("ufw says it is active, but the rules that are loaded let everything in{}", family))
                    .with_details(vec![color::gray("something removed or replaced ufw's rules after it loaded them")])
                    .with_fix("sudo ufw reload")
            };
            f.push(finding);
            return;
        }
        (Backend::Ufw, Some(u)) => f.push(sys::ok(format!("ufw active · default {} incoming", u.incoming))),
        (Backend::Firewalld, _) => f.push(sys::ok("firewalld active")),
        _ => f.push(sys::ok("a packet filter of its own is active (nftables / iptables: incoming is dropped by default)")),
    }
    if backend != Backend::Ufw {
        for (v6, name, other) in [(false, "IPv4", "IPv6"), (true, "IPv6", "IPv4")] {
            if closed[usize::from(v6)] == Some(false) {
                f.push(
                    sys::fail(
                        format!("{}-open", name.to_lowercase()),
                        format!("the firewall filters {} only: over {} everything is reachable", other, name),
                    )
                    .with_details(vec![color::gray(&format!(
                        "every service that listens on all interfaces can be reached at this server's {} address",
                        name
                    ))]),
                );
            }
        }
        f.push(sys::info("sq manages ufw only: change the rules with nft, iptables or firewall-cmd"));
    }
}

/// Rules of ufw's own that open every port to everybody (`ufw allow from any`, `ufw allow in on eth0`), `rule` first: with
/// one of them, denying what no rule opens closes nothing.
fn opens_everything(s: &FwState, u: &UfwStatus, rule: &UfwRule, unnamed: u16, family: &str) -> Finding {
    let (mut rules, mut gone): (Vec<String>, Vec<String>) = (vec![rule.text()], Vec::new());
    let mut next = rule.delete_cmd(u);
    while let Some(cmd) = next.filter(|cmd| !gone.contains(cmd)) {
        gone.push(cmd);
        let left = simulate(u, &gone);
        let another = left.judge().opener(&format!("{}/tcp", unnamed)).cloned();
        next = another.as_ref().and_then(|r| r.delete_cmd(&left));
        rules.extend(another.map(|r| r.text()));
    }
    let message = match rules.as_slice() {
        [one] => format!("the ufw rule \"{}\" lets everybody in to every port{}", one, family),
        _ => format!("the ufw rules \"{}\" let everybody in to every port{}", rules.join("\", \""), family),
    };
    let finding = sys::fail("rule-opens-all", message);
    let left = simulate(u, &gone);
    if let Some(rule) = left.judge().opener(&format!("{}/tcp", unnamed)) {
        return finding.with_details(vec![color::gray(&format!("delete it: {}", rule.how_to_delete(&left)))]);
    }
    // SSH, a website or a VPN may be open through these rules alone: they get one of their own first
    let (now, then) = (s.ways_in(u), s.ways_in(&left));
    let mut keep: Vec<Keep> = Vec::new();
    for port in s.ssh_ports.iter().filter(|p| !s.ssh_by_tunnel(**p)) {
        let lost = s.lost_doors(&now, &then, &s.ssh_addrs(*port), *port, "tcp");
        let addrs = s.ssh_addrs(*port);
        if lost.iter().any(|d| d.outside) {
            keep.push(Keep { port: *port, proto: "tcp".into(), iface: None, doors: lost, addrs });
            continue;
        }
        // closed to the internet and open to a VPN: it stays like that
        for door in lost.into_iter().filter(|d| !s.is_guest_iface(d.iface)) {
            match keep.iter_mut().find(|k| k.port == *port && k.iface.as_deref() == Some(door.iface)) {
                Some(k) => k.doors.push(door),
                None => keep.push(Keep {
                    port: *port,
                    proto: "tcp".into(),
                    iface: Some(door.iface.to_string()),
                    doors: vec![door],
                    addrs: addrs.clone(),
                }),
            }
        }
    }
    for p in s.closed_somewhere(&now, &then).into_iter().filter(|p| s.faces_the_internet(p)) {
        let doors = s.lost_outside(&now, &then, &p);
        keep.push(Keep { port: p.port, proto: p.proto, iface: None, doors, addrs: p.addrs });
    }
    let mut cmds: Vec<String> = Vec::new();
    for k in &keep {
        // (a `deny` that had no effect until now may be about the one who is connected)
        let mine = |ways: &[Filter]| !ways.iter().all(|f| s.shut_out(f, k.port));
        let keeps_me = k.proto == "tcp" && s.ssh_ports.contains(&k.port) && mine(&now);
        // open as before, and to nobody who is refused now
        let as_now = |d: &Door, ways: &[Filter]| {
            let open = let_in_at(ways, d, k.port, &k.proto);
            open.is_everyone(d.v6) && let_in_at(&now, d, k.port, &k.proto).covers(&open)
        };
        // nor to anybody new over the other family, where a rule for some places may stand
        let others: Vec<Door> = s.doors_at(&k.addrs).into_iter().filter(|d| d.outside || k.iface.as_deref() == Some(d.iface)).collect();
        let nobody_new =
            |ways: &[Filter]| others.iter().all(|d| let_in_at(&now, d, k.port, &k.proto).covers(&let_in_at(ways, d, k.port, &k.proto)));
        let fine = |after: &UfwStatus| {
            let ways = s.ways_in(after);
            k.doors.iter().all(|d| as_now(d, &ways)) && nobody_new(&ways) && (!keeps_me || mine(&ways))
        };
        match keep_open(u, &cmds, &gone, k, fine) {
            Some(more) => cmds.extend(more),
            None => {
                let what = format!("{}/{}", k.port, k.proto);
                let why = format!("deleting it would close {}, and sq knows no rule that keeps it open: look at the list first", what);
                return finding.with_details(vec![color::gray(&why), color::gray("sudo ufw status numbered")]);
            }
        }
    }
    cmds.extend(gone.iter().cloned());
    let after = simulate(u, &cmds);
    let then = s.ways_in(&after);
    let mut details = vec![color::gray("ufw denies what no rule opens, and this opens everything")];
    let rest = s.closed_somewhere(&now, &then);
    if !rest.is_empty() {
        let list = rest.iter().map(|p| s.closed_label(p)).collect::<Vec<_>>().join(", ");
        details.push(color::gray(&format!("without it these close as well: {} (to keep one: sudo ufw allow <port> first)", list)));
    }
    // a VPN or a network of containers may reach the whole server through it
    let lost = s.lost_doors(&now, &then, &["*".to_string()], unnamed, "tcp");
    let mut inside: Vec<&str> = lost.iter().filter(|d| !d.outside).map(|d| d.iface).collect();
    inside.dedup();
    if !inside.is_empty() {
        let text =
            format!("whoever is behind {} loses the other ports (to keep that: sudo ufw allow in on <interface> first)", inside.join(", "));
        details.push(color::gray(&text));
    }
    // what refuses somebody and stood behind it had no effect until now
    let first = u.rules.iter().position(|r| r.delete_cmd(u).is_some_and(|cmd| gone.contains(&cmd))).unwrap_or(0);
    let mut wake: Vec<&UfwRule> = u.rules[first..].iter().filter(|r| r.closes()).collect();
    if wake.len() <= 20 {
        let idle = |st: &UfwStatus, r: &UfwRule| changes_nothing(st, r, &simulate(st, r.delete_cmd(st).as_slice()));
        wake.retain(|r| idle(u, r) && !idle(&after, r));
    }
    let mut wake: Vec<String> = wake.into_iter().map(UfwRule::text).collect();
    wake.dedup();
    if let [first, more @ ..] = wake.as_slice() {
        let more = if more.is_empty() { String::new() } else { format!(" (and {} more)", more.len()) };
        details.push(color::gray(&format!("a rule behind it had no effect and gets one: \"{}\"{}", first, more)));
    }
    if keep.iter().any(|k| k.iface.is_none() && k.proto == "tcp" && s.ssh_ports.contains(&k.port)) {
        let places = match s.logins_from(&left, &s.ssh_ports) {
            places if places != SshFrom::Anyone && places.can_be_named() => places.to_string(),
            _ => "<places>".to_string(),
        };
        details
            .push(color::gray(&format!("SSH stays open to everyone. Only for the places you log in from: {} --ssh-from {}", FIX, places)));
    }
    finding.with_details(details).with_fix(&sudo_line(&cmds))
}

/// ufw commands as one line for a shell.
fn sudo_line(cmds: &[String]) -> String {
    cmds.iter().map(|cmd| format!("sudo {}", cmd)).collect::<Vec<_>>().join(" && ")
}

/// A port that has to stay open when a rule goes: to everybody, or on one interface.
struct Keep<'a> {
    port: u16,
    proto: String,
    iface: Option<String>,
    /// Where that rule alone lets everybody in.
    doors: Vec<Door<'a>>,
    /// The addresses it listens at.
    addrs: Vec<String>,
}

impl Keep<'_> {
    /// The rules that open it, in ufw's words after the verb: for both families, and for the one it is about when there is
    /// only one.
    fn args(&self) -> Vec<String> {
        let on = self.iface.as_ref().map(|iface| format!("in on {} ", iface)).unwrap_or_default();
        let both = match &self.iface {
            Some(_) => format!("{}to any port {} proto {}", on, self.port, self.proto),
            None => format!("{}/{}", self.port, self.proto),
        };
        let v6 = self.doors.iter().any(|d| d.v6);
        let one = self
            .doors
            .iter()
            .all(|d| d.v6 == v6)
            .then(|| format!("{}from {} to any port {} proto {}", on, if v6 { ALL_V6 } else { ALL_V4 }, self.port, self.proto));
        std::iter::once(both).chain(one).collect()
    }
}

/// The commands that keep a port open once the rules `gone` are deleted, behind the ones planned `before`. A `deny` that had
/// no effect until now may come first then, so each way is tried on a copy of the list: is it `fine` like that?
fn keep_open(u: &UfwStatus, before: &[String], gone: &[String], keep: &Keep, fine: impl Fn(&UfwStatus) -> bool) -> Option<Vec<String>> {
    let now = simulate(u, before);
    keep.args().iter().find_map(|args| ways_to_keep(&now, args, gone, keep, &fine))
}

fn ways_to_keep(now: &UfwStatus, args: &str, gone: &[String], keep: &Keep, fine: impl Fn(&UfwStatus) -> bool) -> Option<Vec<String>> {
    let allow = format!("ufw allow {}", args);
    // without the rules that refuse everybody at this port and nothing else
    let is_about = |to: &Side| to.ports == Some(vec![(keep.port, keep.port)]) && to.proto.as_ref().is_none_or(|p| *p == keep.proto);
    let closers = now.rules.iter().filter(|r| r.closes() && r.sides().is_some_and(|(to, from)| is_about(&to) && from == Side::default()));
    let mut without: Vec<String> = closers.filter_map(|r| r.delete_cmd(now)).collect();
    without.sort();
    without.dedup();
    let plain = parse_ufw_added(&allow);
    let is_same = |r: &&UfwRule| plain.iter().any(|p| p.same_match(r) && r.incoming() && (p.both || r.is_for(p.v6)));
    let same = now.rules.iter().find(is_same);
    if !same.is_some_and(UfwRule::opens) {
        without.push(allow.clone());
    }
    let mut ways = vec![vec![allow], vec![format!("ufw prepend allow {}", args)], without];
    // ufw puts no second rule about the same port in front
    if let Some(same) = same
        && let Some(args) = same.words(plain.first().filter(|p| !p.both).map(|p| p.v6))
    {
        let verb = if same.opens() { same.verb() } else { "allow".to_string() };
        ways.push(vec![format!("ufw delete {} {}", same.verb(), args), format!("ufw prepend {} {}", verb, args)]);
    }
    ways.into_iter().find(|cmds| fine(&simulate(now, &[cmds.as_slice(), gone].concat())))
}

/// How to give a `deny` that comes too late the effect it was meant to have: a command, and what to know about it. Nobody
/// checks a login after such a command, so each one is tried on a copy of the list first: it may shut out neither the one who
/// is connected nor somebody another rule lets in by name.
fn late_fix(s: &FwState, u: &UfwStatus, deny: &UfwRule) -> (Option<String>, Vec<String>) {
    let (Some(args), Some(delete)) = (deny.words(u.alone(deny)), deny.delete_cmd(u)) else { return (None, Vec::new()) };
    let comment = if deny.comment.is_empty() { String::new() } else { format!(" comment '{}'", deny.comment.replace('\'', "")) };
    let front = [delete.clone(), format!("ufw prepend {} {}{}", deny.verb(), args, comment)];
    let now = s.ways_in(u);
    // the one who is connected, or everybody there is
    let someone = |ways: &[Filter]| s.ssh_ports.iter().any(|p| ways.iter().any(|f| !s.people(f, &s.ssh_addrs(*p), *p, "tcp").no_client()));
    let (shut, anybody) = (s.ssh_shut(&now), someone(&now));
    let loses_ssh = |after: &UfwStatus| {
        let then = s.ways_in(after);
        (!shut && s.ssh_shut(&then)) || (anybody && !someone(&then))
    };
    // an interface is a place of its own unless the internet is behind it, or none of the ones who are refused
    let apart = |iface: &str, net: Option<&Network>| {
        let mut nets = s.interfaces.iter().filter(|i| i.name == iface).flat_map(|i| &i.nets);
        iface != u.outside && net.is_none_or(|net| nets.any(|n| n.contains(net.addr) || net.contains(n.addr)))
    };
    let is_exception = |r: &UfwRule| r.opens() && deny.has_exception(r, apart);
    let exception = u.rules.iter().find(|r| is_exception(r));
    let who = if loses_ssh(&simulate(u, &front)) {
        match s.session.as_ref().filter(|_| !shut) {
            Some(me) => format!("the address you are connected from ({})", me.client),
            None => "everybody who logs in over SSH".to_string(),
        }
    } else if let Some(rule) = exception {
        format!("the ones that \"{}\" lets in", rule.text())
    } else {
        let then = s.ways_in(&simulate(u, &front));
        let lost = |port: &&u16| !s.lost_doors(&now, &then, &s.ssh_addrs(**port), **port, "tcp").is_empty();
        let mut closes: Vec<String> = s.ssh_ports.iter().filter(lost).map(|p| format!("{}/tcp (SSH)", p)).collect();
        closes.extend(s.closed_somewhere(&now, &then).iter().map(|p| s.closed_label(p)));
        let note = color::gray(&format!("in front it closes what everybody reaches now: {}", closes.join(", ")));
        return (Some(sudo_line(&front)), if closes.is_empty() { Vec::new() } else { vec![note] });
    };
    let mut details = vec![color::gray(&format!("moved to the front it would refuse {} as well", who))];
    // the rules before it that are open to all of those it refuses: without them, only the exceptions get in
    let (mut wide, mut wider): (Vec<String>, bool) = (Vec::new(), false);
    let before = u.rules.iter().take_while(|r| !std::ptr::eq(*r, deny));
    for rule in before.filter(|r| r.opens() && r.meets(deny) && !is_exception(r)) {
        wider |= !deny.has_ports_of(rule);
        match rule.delete_cmd(u) {
            Some(cmd) if !wide.contains(&cmd) => wide.push(cmd),
            Some(_) => {}
            None => return (None, details),
        }
    }
    let after = simulate(u, &wide);
    let about = |port: u16, proto: &str| to_covers(&deny.to, port, proto);
    let ssh = s.ssh_ports.iter().any(|p| about(*p, "tcp"));
    // nothing else closes: no other port, and nobody but the ones it refuses
    let harmless = deny.place() == Some(Place::default())
        && !deny.at_one_address()
        && !wider
        && s.closed_somewhere(&now, &s.ways_in(&after)).iter().all(|p| about(p.port, &p.proto));
    let places = s.logins_from(&after, &s.ssh_ports);
    if exception.is_some() && !wide.is_empty() && harmless && !loses_ssh(&after) {
        if !ssh {
            details.push(color::gray("so the rule that lets everybody in has to go"));
            return (Some(sudo_line(&wide)), details);
        }
        if places.can_be_named() && places != SshFrom::Anyone {
            details.push(color::gray(&format!("so the rule that lets everybody in has to go: SSH is open only from {} then", places)));
            return (Some(format!("{} --ssh-from {}", FIX, places)), details);
        }
    }
    if ssh && deny.place().is_some_and(|p| p.net.is_none()) {
        details.push(color::gray(&format!("to let in only the places you log in from: {} --ssh-from <places>", FIX)));
    }
    // without it the list says what it does
    if changes_nothing(u, deny, &simulate(u, std::slice::from_ref(&delete))) {
        details.push(color::gray("as it stands it refuses nobody, and can be deleted"));
        return (Some(sudo_line(&[delete])), details);
    }
    let mut either: Vec<String> = wide.iter().take(3).map(|cmd| format!("sudo {}", cmd)).collect();
    either.push(format!("sudo {}", delete));
    details.push(color::gray(&format!("decide which of the rules should go: {}", either.join(", or "))));
    (None, details)
}

/// `without` is the list without this rule: does every packet the rule is about get the same answer from both?
fn changes_nothing(u: &UfwStatus, rule: &UfwRule, without: &UfwStatus) -> bool {
    rule.sides().is_some() && same_answers(u, without, &rule.to, &["tcp", "udp"])
}

/// Does every packet that `about` covers (`443`, `22/tcp on wg0`) get the same answer from both lists? Asked at every
/// interface and address of this server and at every edge of a port range that a rule names. `false` where that is too much.
fn same_answers(u: &UfwStatus, without: &UfwStatus, about: &str, protos: &[&'static str]) -> bool {
    let all = u.rules.iter().chain(&without.rules);
    let sides: Vec<Side> = all.filter(|r| r.opens() || r.closes()).filter_map(|r| Some(r.sides()?.0)).collect();
    let once = |list: Vec<String>| list.into_iter().collect::<BTreeSet<_>>();
    let ifaces = once(sides.iter().filter_map(|s| s.iface.clone()).chain([u.outside.clone(), String::new()]).collect());
    let addrs: BTreeSet<Option<IpAddr>> = sides.iter().map(|s| s.net.map(|n| n.addr)).chain([None]).collect();
    let (now, then) = (u.filter(), without.filter());
    let edges = sides.iter().flat_map(|s| s.ports.iter().flatten()).flat_map(|(a, b)| [*a, b.saturating_add(1)]);
    let covered = |port: u16| ["tcp", "udp"].iter().any(|proto| to_covers(about, port, proto));
    let ports: BTreeSet<u16> = edges.chain([now.unnamed_port()]).filter(|p| covered(*p)).collect();
    if ifaces.len() * addrs.len() * ports.len() * now.size() > 200_000 {
        return false;
    }
    ifaces.iter().all(|iface| {
        addrs.iter().all(|dst| {
            [false, true].into_iter().filter(|v6| dst.is_none_or(|a| a.is_ipv6() == *v6)).all(|v6| {
                ports.iter().all(|port| {
                    protos.iter().all(|proto| {
                        let packet = Packet { v6, iface, dst: *dst, proto, port: *port };
                        let (a, b) = (now.reach(&packet), then.reach(&packet));
                        (a.open, a.maybe) == (b.open, b.maybe)
                    })
                })
            })
        })
    })
}

impl UfwRule {
    /// Some packet is about both rules.
    fn meets(&self, other: &UfwRule) -> bool {
        let (Some((to, from)), Some((o_to, o_from))) = (self.sides(), other.sides()) else { return false };
        let nets = |a: &Option<Network>, b: &Option<Network>| match (a, b) {
            (Some(a), Some(b)) => a.contains(b.addr) || b.contains(a.addr),
            _ => true,
        };
        let either = |a: &Option<String>, b: &Option<String>| a.is_none() || b.is_none() || a == b;
        let ports = match (&to.ports, &o_to.ports) {
            (Some(a), Some(b)) => a.iter().any(|(from, to)| b.iter().any(|(c, d)| from <= d && c <= to)),
            _ => true,
        };
        ports
            && either(&to.proto, &o_to.proto)
            && either(&to.iface, &o_to.iface)
            && nets(&to.net, &o_to.net)
            && nets(&from.net, &o_from.net)
    }

    /// Every port of `rule` is one of this rule's.
    fn has_ports_of(&self, rule: &UfwRule) -> bool {
        let ports = |r: &UfwRule| parse_side(&r.to).map(|to| to.ports);
        match (ports(self), ports(rule)) {
            (Some(None), Some(_)) => true,
            (Some(Some(all)), Some(Some(some))) => some.iter().all(|(a, b)| all.iter().any(|(from, to)| from <= a && b <= to)),
            _ => false,
        }
    }

    /// `rule` is about some of the places this one is about, and not about all of them: an office, a VPN. `apart`: is an
    /// interface a place of its own for these sources (everybody: `None`)?
    fn has_exception(&self, rule: &UfwRule, apart: impl Fn(&str, Option<&Network>) -> bool) -> bool {
        let (Some((to, from)), Some((r_to, r_from))) = (self.sides(), rule.sides()) else { return false };
        let part = |all: &Option<Network>, some: &Option<Network>| match (all, some) {
            (None, Some(_)) => true,
            (Some(all), Some(some)) => all.prefix < some.prefix && all.contains(some.addr),
            _ => false,
        };
        let iface = to.iface.is_none() && r_to.iface.is_some_and(|i| apart(&i, from.net.as_ref()));
        // (whoever refuses one address means all of this server)
        let at = from.net.is_none() && part(&to.net, &r_to.net);
        self.meets(rule) && (part(&from.net, &r_from.net) || at || iface)
    }
}

/// Nothing closes what no rule names. A server with SSH, a website or a VPN alone is a weakness to fix; anything else in
/// the open is exposed. Single rules may be loaded all the same: a port they close is not.
fn review_without_firewall(s: &FwState, f: &mut Vec<Finding>) {
    let (everywhere, rules) = (Filter::default(), s.rules().unwrap_or_default());
    let ports: Vec<PublicPort> = public_ports(&s.listeners).into_iter().filter(|p| !p.is_dhcp_client()).collect();
    let (facing, inside): (Vec<_>, Vec<_>) = ports.into_iter().partition(|p| s.access(&everywhere, &p.addrs, p.port, &p.proto).everyone());
    let access = |p: &PublicPort| {
        let by = if s.docker_listener(p.port, &p.process) { &everywhere } else { &rules };
        s.access(by, &p.addrs, p.port, &p.proto)
    };
    let (outside, closed): (Vec<_>, Vec<_>) = facing.into_iter().partition(|p| access(p).everyone());
    let expected = |p: &PublicPort| {
        (p.proto == "tcp" && s.ssh_ports.contains(&p.port)) || s.faces_the_internet(p) || s.docker_listener(p.port, &p.process)
    };
    let message = "no host firewall is active (your provider's cloud firewall may still filter traffic)";
    let level = if outside.iter().all(expected) { Level::Warn } else { Level::Fail };
    let mut details = Vec::new();
    if !outside.is_empty() {
        let list = outside.iter().map(|p| format!("{}{}", p.label(), access(p).family_note())).collect::<Vec<_>>().join(", ");
        details.push(format!("reachable from the internet: {}", list));
    }
    if !closed.is_empty() {
        let shown = |p: &PublicPort| match access(p) {
            a if a.nobody() => p.label(),
            a => format!("{} (open only {})", p.label(), a.places().join(", ")),
        };
        details.push(color::gray(&format!("closed by a rule: {}", closed.iter().map(shown).collect::<Vec<_>>().join(", "))));
    }
    if !inside.is_empty() {
        let list = inside.iter().map(|p| format!("{} on {}", p.label(), p.addrs.join(", "))).collect::<Vec<_>>().join(", ");
        details.push(color::gray(&format!("on internal addresses: {}", list)));
    }
    f.push(Finding::new(level, message).named("no-firewall").with_details(details).with_fix(FIX));
    risky_findings(s, outside.iter().filter(|p| !s.docker_listener(p.port, &p.process)), false, f);
    if s.loaded.is_none() {
        f.push(sys::unchecked("the loaded packet filter rules need root to check (run without --no-sudo)"));
    }
}

/// Services that should rarely face the internet and do: one finding each, so one of them can be accepted.
fn risky_findings<'a>(s: &FwState, open: impl Iterator<Item = &'a PublicPort>, past_ufw: bool, f: &mut Vec<Finding>) {
    let mut explained = false;
    for p in open {
        let Some((kind, sure)) = risky_service(p.port, &p.process) else { continue };
        let message = format!("{} is {} and open to everyone", p.label(), kind);
        let mut finding = Finding::new(if sure { Level::Fail } else { Level::Warn }, message).named(format!("open-service:{}", p.spec()));
        if !explained {
            finding.details = vec![
                color::gray("anyone on the internet can try passwords and exploits against it"),
                color::gray(&format!(
                    "close it and reach it through {}, or allow single addresses: sudo ufw allow from <address> to any port <port> proto {}",
                    if p.proto == "tcp" { "an SSH tunnel or a VPN" } else { "a VPN" },
                    p.proto
                )),
            ];
            explained = true;
        }
        if s.backend() == Backend::Ufw && !past_ufw {
            finding.fix = Some(format!("{} --blocked {}", FIX, p.spec()));
        }
        f.push(finding);
    }
}

/// Who can open a connection to what listens, by the rules that are loaded.
fn review_ports(s: &FwState, rules: &Filter, f: &mut Vec<Finding>) {
    let by_ufw = s.backend() == Backend::Ufw;
    let trusted = s.trusted(rules);
    for port in &s.ssh_ports {
        f.extend(ssh_finding(s, rules, *port));
    }
    if !trusted.is_empty() {
        f.push(sys::info(format!("every port is open to {}", trusted_text(&trusted, by_ufw))));
    }
    let list = |items: Vec<String>| items.join(", ");
    // Docker's ports aren't ufw's to allow or block: reported with Docker below
    let ports: Vec<(PublicPort, Access)> = public_ports(&s.listeners)
        .into_iter()
        .filter(|p| !p.is_dhcp_client() && !s.docker_listener(p.port, &p.process))
        .map(|p| {
            let access = s.access_besides(rules, &trusted, &p);
            (p, access)
        })
        .collect();
    let (open, rest): (Vec<_>, Vec<_>) = ports.into_iter().partition(|(_, a)| a.everyone());
    let (some, blocked): (Vec<_>, Vec<_>) = rest.into_iter().partition(|(_, a)| !a.nobody());
    if !open.is_empty() {
        let label = |(p, a): &(PublicPort, Access)| {
            let past = if by_ufw { a.past_ufw() } else { Vec::new() };
            let by = if past.is_empty() { String::new() } else { format!(" [{}]", past_text(&past)) };
            format!("{}{}{}", p.label(), a.family_note(), by)
        };
        f.push(sys::info(format!("open to everyone: {}", list(open.iter().map(label).collect()))));
    }
    let (past, own): (Vec<_>, Vec<_>) = open.iter().partition(|(_, a)| by_ufw && !a.past_ufw().is_empty());
    risky_findings(s, own.into_iter().map(|(p, _)| p), false, f);
    risky_findings(s, past.into_iter().map(|(p, _)| p), true, f);
    if !some.is_empty() {
        let shown = some.iter().map(|(p, a)| format!("{} {}", p.label(), a.places().join(", "))).collect::<Vec<_>>();
        f.push(sys::info(format!("open only for some: {}", shown.join(" · "))));
    }
    if !blocked.is_empty() {
        let who = if trusted.is_empty() { "" } else { " for everybody else" };
        f.push(sys::ok(format!(
            "blocked{}{}: {}",
            if by_ufw { " by ufw" } else { "" },
            who,
            list(blocked.iter().map(|(p, _)| p.label()).collect())
        )));
    }
}

/// Who may log in over SSH after an update, and whether that is as it was.
fn ssh_after(s: &FwState, now: &UfwStatus, after: &UfwStatus) -> (SshFrom, bool) {
    let [was, then] = [now, after].map(|u| s.logins_from(u, &s.ssh_ports));
    // (a rule about one address of this server refused them all, and now they get in at another port)
    let somebody = |u: &UfwStatus| {
        let filter = u.filter();
        s.ssh_ports.iter().any(|p| !s.people(&filter, &s.ssh_addrs(*p), *p, "tcp").nobody())
    };
    let same = now.active && was == then && (somebody(now) || !somebody(after));
    // (nobody, unless the network of the containers was asked for by name)
    (if then.is_nobody() && !same { after.ssh_from(&s.ssh_ports) } else { then }, same)
}

/// What an update says about SSH unless everybody gets in. `same`: ufw is on, and the update leaves its rules for SSH alone.
/// `asked`: it was told who may log in, and what stands in the way of that has been said.
fn ssh_line(state: &FwState, from: &SshFrom, same: bool, asked: bool) -> Option<String> {
    let note = |text: String| Some(format!("{} {}", color::gray("·"), text));
    match from {
        _ if same && state.closed_for_ssh() => {
            let why = if *from == SshFrom::Anyone {
                "ufw's rules are for anyone, and another rule comes first (see: sq linux firewall review)".to_string()
            } else if from.is_nobody() {
                let rules = state.rules().unwrap_or_default();
                let guests = state.ssh_ports.iter().any(|p| !state.access(&rules, &state.ssh_addrs(*p), *p, "tcp").nobody());
                if guests { "only this server's containers get in" } else { "no rule lets anybody in" }.to_string()
            } else {
                format!("ufw's rules are for {}, and nobody reaches this server that way", from.text())
            };
            let way = format!(" (to open it: --ssh-from {}, or the places you log in from)", net::ANYONE);
            let way = if asked || *from == SshFrom::Anyone { "" } else { way.as_str() };
            Some(format!("{} SSH stays closed, new logins are blocked: {}{}", color::yellow("⚠"), why, way))
        }
        SshFrom::Anyone => None,
        _ if from.is_nobody() => {
            let rules = state.rules().unwrap_or_default();
            let open = state.ssh_ports.iter().any(|p| state.access(&rules, &state.ssh_addrs(*p), *p, "tcp").everyone());
            note(format!("SSH stays as it is: {}{}", state.ssh_now(), if open { "" } else { " (to open it: --ssh-from)" }))
        }
        _ => {
            note(format!("SSH {} reachable only from {} (change it with --ssh-from)", if same { "stays" } else { "will be" }, from.text()))
        }
    }
}

/// SSH is open to everybody over IPv6, and not over IPv4: what is left of a rule when `ufw delete <number>` took one of its
/// two halves away. Whoever did it thinks that SSH is closed, or wonders why nobody gets in.
fn ssh_over_ipv6(s: &FwState, u: &UfwStatus, a: &Access, port: u16) -> Option<Finding> {
    // (what is left of the rule lets everybody in over IPv6 on the interface of a VPN as well)
    let four = Access { v4: a.v4.clone(), v6: None, inside: a.inside.iter().filter(|(_, r)| !r.v6).cloned().collect() };
    let closed_there = four.v4.as_ref().is_some_and(|r| !r.everyone());
    if !closed_there || !a.v6.as_ref().is_some_and(Reach::everyone) || !u.judge().reach(port, "tcp", true).everyone() {
        return None;
    }
    let places = four.places();
    let mut details =
        vec![color::gray("a ufw rule without an address is two, one for IPv4 and one for IPv6: sudo ufw delete <number> takes away one")];
    let key = format!("ssh-ipv6-only:{}", port);
    if four.nobody() {
        let message = format!("SSH port {}/tcp is open over IPv6 only: over IPv4 new logins are blocked", port);
        return Some(sys::warn(key, message).with_details(details).with_fix(&format!("{} --ssh-from {}", FIX, net::ANYONE)));
    }
    let message = format!("SSH port {}/tcp is open to everyone over IPv6, although over IPv4 only {}", port, places.join(", "));
    let named = match s.logins_from(u, &[port]) {
        SshFrom::Only(all) => SshFrom::Only(all.into_iter().filter(|p| p.net.is_none_or(|n| !n.is_everyone())).collect()),
        anyone => anyone,
    };
    if named.can_be_named() {
        return Some(sys::warn(key, message).with_details(details).with_fix(&format!("{} --ssh-from {}", FIX, named)));
    }
    // (a VPN's own chain lets the others in: ufw knows no place for them)
    if let Some(rule) = u.judge().opener(&format!("{}/tcp", port)) {
        details.push(color::gray(&format!("to close it there too, unless you log in over IPv6: {}", rule.how_to_delete(u))));
    }
    Some(sys::warn(key, message).with_details(details))
}

/// The rule that refuses everybody outside at this SSH port after `--ssh-from anyone` as well, tried on a copy of the list:
/// one about an address of this server, or about more than SSH.
fn refuses_anyway(s: &FwState, u: &UfwStatus, port: u16) -> Option<UfwRule> {
    let plan = plan_ssh(u, &s.interfaces, &[], &[port], None, Some(&SshFrom::Anyone));
    let after = simulate(u, &[plan.adds, plan.deletes, plan.unblocks].concat());
    let by = |door: Door| {
        let people = People { iface: door.iface, dst: door.addr, from: vec![(door.v6, AddrSet::all(door.v6))] };
        let rule = people.refusals(&after, port).into_iter().find(|r| people.all_hit_by(r, port))?;
        (!people.is_all(&people.let_in(&after.filter(), port))).then(|| rule.clone())
    };
    let rules: Vec<Option<UfwRule>> = s.doors_at(&s.ssh_addrs(port)).into_iter().filter(|d| d.outside).map(by).collect();
    rules.into_iter().collect::<Option<Vec<_>>>()?.into_iter().next()
}

/// Can people still log in? SSH from everywhere needs no word here; from some places only is a choice worth showing.
fn ssh_finding(s: &FwState, rules: &Filter, port: u16) -> Option<Finding> {
    let (a, people) = (s.access(rules, &s.ssh_addrs(port), port, "tcp"), s.people(rules, &s.ssh_addrs(port), port, "tcp"));
    let by_ufw = s.backend() == Backend::Ufw;
    if let Some(finding) = s.ufw.as_ref().filter(|_| by_ufw).and_then(|u| ssh_over_ipv6(s, u, &people, port)) {
        return Some(finding);
    }
    if a.everyone() || s.ssh_by_tunnel(port) {
        return None;
    }
    // `update` alone opens SSH no further than it is
    let open = |finding: Finding| {
        if !by_ufw {
            return finding;
        }
        let fix = format!("{} --ssh-from {}", FIX, net::ANYONE);
        let some = color::gray("or only for the places you log in from, e.g. --ssh-from 203.0.113.7,wg0");
        let Some(rule) = s.ufw.as_ref().and_then(|u| refuses_anyway(s, u, port)) else {
            return finding.with_details(vec![some]).with_fix(&fix);
        };
        let how = s.ufw.as_ref().map(|u| rule.how_to_delete(u)).unwrap_or_default();
        let text = format!("the rule \"{}\" refuses them: delete it ({}), then: {}", rule.text(), how, fix);
        // (rules for some places go in front of one about more)
        let some = (!rule.at_one_address()).then_some(some);
        finding.with_details(std::iter::once(color::gray(&text)).chain(some).collect())
    };
    if a.nobody() {
        let message = format!("SSH port {}/tcp is not allowed: new logins are blocked", port);
        return Some(open(sys::fail(format!("ssh-blocked:{}", port), message)));
    }
    // only the containers get in, by a rule for all they do here: nobody meant that as the way in
    if people.nobody() {
        return Some(open(sys::warn(
            format!("ssh-blocked:{}", port),
            format!(
                "SSH port {}/tcp is open only {} (this server's containers): logins from anywhere else are blocked",
                port,
                a.places().join(", ")
            ),
        )));
    }
    Some(sys::info(format!("SSH port {}/tcp is open only {}: logins from anywhere else are blocked", port, a.places().join(", "))))
}

/// ufw's own list: does it come back after a reboot, and do its rules do what they say?
fn review_ufw(s: &FwState, u: &UfwStatus, f: &mut Vec<Finding>) {
    if s.ufw_boot == Some(false) {
        f.push(
            sys::warn("not-at-boot", "ufw is active now, but ufw.service is not enabled: after a reboot the firewall stays off")
                .with_fix("sudo systemctl enable ufw"),
        );
    }
    if s.ufw_ipv6_off {
        f.push(
            sys::info(format!(
                "ufw has IPV6=no ({}): it drops all IPv6 traffic, in and out, although this server has an IPv6 address",
                UFW_DEFAULTS
            ))
            .with_details(vec![color::gray(&format!(
                "to filter IPv6 like IPv4 instead: set IPV6=yes there, then sudo ufw reload. The rules written until now are about IPv4 \
                 only, so over IPv6 everybody stays shut out, from SSH as well: {} then names what is missing",
                FIX
            ))]),
        );
    }
    if s.loaded.is_none() {
        f.push(sys::unchecked("the loaded packet filter rules can't be read: judged by ufw's own list"));
    }
    let public = public_ports(&s.listeners);
    f.extend(useless_rules(s, u, &public));
    let idle: Vec<String> = u
        .managed_rules()
        .into_iter()
        .map(|r| r.spec)
        .filter(|spec| !public.iter().any(|p| to_covers(spec, p.port, &p.proto)))
        .filter(|spec| !s.ssh_ports.iter().any(|p| to_covers(spec, *p, "tcp")))
        .collect();
    if !idle.is_empty() {
        f.push(sys::info(format!("allowed but nothing listens: {}", idle.join(", "))));
    }
}

/// One kind of packet: over IPv6 or not, the interface, the address of this server when a rule names one, port and protocol.
type PacketKind = (bool, String, Option<IpAddr>, u16, &'static str);

/// ufw uses the first rule that matches. A `deny` behind an `allow` for the same traffic blocks nobody, and whoever wrote
/// it believes it does; an `allow` behind a `deny` opens nothing. A tool can add thousands of such rules (one per address
/// it blocks), so each packet goes through the list once, and takes neighbours in one step.
fn useless_rules(s: &FwState, u: &UfwStatus, public: &[PublicPort]) -> Vec<Finding> {
    let own: Vec<(&UfwRule, Rule)> = u.rules.iter().filter(|r| r.closes() || r.opens()).map(|r| (r, r.as_rule())).collect();
    let word = |proto: &str| -> &'static str { if proto == "udp" { "udp" } else { "tcp" } };
    let listening: Vec<(u16, &'static str)> =
        public.iter().filter(|p| !s.docker_listener(p.port, &p.process)).map(|p| (p.port, word(&p.proto))).collect();
    // where the answer for a range of ports can change
    let mut edges: Vec<u16> =
        own.iter().flat_map(|(_, rule)| &rule.cond.ports).flat_map(|(list, _)| list).flat_map(|(a, b)| [*a, b.saturating_add(1)]).collect();
    edges.sort_unstable();
    edges.dedup();
    // how far the packets got: up to which rule, and who was let in by then
    let mut walked: BTreeMap<PacketKind, (usize, Progress)> = BTreeMap::new();
    let mut named: BTreeSet<(String, String)> = BTreeSet::new();
    let mut late: Vec<(&UfwRule, String)> = Vec::new();
    let mut idle: Vec<&UfwRule> = Vec::new();
    // behind the last rule that opens something, and behind the last one that closes something: only a rule that says the
    // opposite can come in the way of another
    let (mut opened, mut closed) = (0, 0);
    for (i, (rule, _)) in own.iter().enumerate() {
        let denies = rule.closes();
        // whom the rules let in is settled at the last `allow`; whom they refuse, only at the rule itself
        let (opposed, upto) = if denies { (opened > 0, opened) } else { (closed > 0, i) };
        *(if denies { &mut closed } else { &mut opened }) = i + 1;
        let (true, Some((to, from))) = (opposed, rule.sides()) else { continue };
        // a closing "deny everything" is no mistake, and one entry is enough for IPv4 and IPv6
        let entry = (rule.to.clone(), rule.from.replace(" (v6)", ""));
        if (to.ports.is_none() && from.net.is_none()) || from.ports.is_some() || named.contains(&entry) {
            continue;
        }
        let v6 = rule.v6 && !rule.both;
        let sources = from.net.map(|n| AddrSet::network(&n)).unwrap_or_else(|| AddrSet::all(v6));
        let about = |proto: &str| to.proto.as_deref().is_none_or(|own| own == proto);
        // the ports the rule names, a range at every edge of another rule; for a rule about an address, the ports that listen
        let steps = |a: u16, b: u16| -> Vec<u16> {
            let inside = &edges[edges.partition_point(|e| *e <= a)..edges.partition_point(|e| *e <= b)];
            std::iter::once(a).chain(inside.iter().copied()).collect()
        };
        let ports: Vec<(String, Vec<u16>, &str)> = match &to.ports {
            Some(ranges) => ranges
                .iter()
                .flat_map(|(a, b)| ["tcp", "udp"].into_iter().filter(|p| about(p)).map(|p| (*a, *b, p)).collect::<Vec<_>>())
                .map(|(a, b, p)| (if a == b { format!("{}/{}", a, p) } else { format!("{}:{}/{}", a, b, p) }, steps(a, b), p))
                .collect(),
            None => {
                listening.iter().filter(|(_, proto)| about(proto)).map(|(port, p)| (format!("{}/{}", port, p), vec![*port], *p)).collect()
            }
        };
        let iface = to.iface.clone().unwrap_or_else(|| u.outside.clone());
        let mut decided = |port: u16, proto: &'static str| {
            let dst = to.net.map(|n| n.addr);
            let (at, so_far) = walked.entry((v6, iface.clone(), dst, port, proto)).or_insert_with(|| (0, Progress::new(v6)));
            if *at < upto {
                so_far.steps(&Packet { v6, iface: &iface, dst, proto, port }, own[*at..upto].iter().map(|(_, rule)| rule));
                *at = upto;
            }
            // the rules before it decide for these sources already: all in, or all out
            if denies { so_far.open.covers(&sources) } else { sources.intersect(&so_far.open.union(&so_far.rest)).is_empty() }
        };
        let mut hit: Vec<&str> = Vec::new();
        for (name, steps, proto) in &ports {
            if steps.iter().all(|port| decided(*port, word(proto))) {
                hit.push(name);
            }
        }
        if hit.is_empty() || (to.ports.is_some() && hit.len() < ports.len()) {
            continue;
        }
        if denies {
            let who = from.net.map(|n| n.to_string()).unwrap_or_else(|| "everybody".into());
            late.push((rule, format!("an earlier rule lets {} in to {} already", who, hit.join(", "))));
        } else {
            idle.push(rule);
        }
        named.insert(entry);
    }
    const FIRST: &str = "ufw uses the first rule that matches";
    let some = |rules: Vec<&UfwRule>| -> Vec<String> {
        let mut out: Vec<String> = rules.iter().take(5).map(|r| color::gray(&r.text())).collect();
        out.push(color::gray(&format!("… and {} more", rules.len().saturating_sub(5))));
        out
    };
    let mut out = Vec::new();
    if late.len() > 5 {
        let mut details = some(late.iter().map(|(r, _)| *r).collect());
        details.push(
            "rules that refuse somebody belong in front: sudo ufw delete deny from <address> && sudo ufw prepend deny from <address> (not \
             for an address you log in from: nobody checks that)"
                .into(),
        );
        out.push(
            sys::warn(
                "late-deny",
                format!("{} ufw rules come too late: earlier ones let the same traffic in already ({})", late.len(), FIRST),
            )
            .with_details(details),
        );
    } else {
        for (rule, why) in late {
            let text = format!("the ufw rule \"{}\" comes too late: {} ({})", rule.text(), why, FIRST);
            let (fix, details) = late_fix(s, u, rule);
            let mut finding = sys::warn(format!("late-deny:{}", rule.text()), text).with_details(details);
            finding.fix = fix;
            out.push(finding);
        }
    }
    if idle.len() > 5 {
        let text = format!("{} ufw rules open nothing: earlier ones refuse the same traffic ({})", idle.len(), FIRST);
        out.push(sys::info(text).with_details(some(idle)));
    } else {
        out.extend(idle.into_iter().map(|rule| {
            sys::info(format!("the ufw rule \"{}\" opens nothing: an earlier rule refuses the same traffic ({})", rule.text(), FIRST))
        }));
    }
    out
}

/// Ports Docker publishes to everyone: per container (with the compose line to change, or how to mark it public on
/// purpose) when `docker inspect` works, else from the `docker-proxy` listeners.
fn review_docker(s: &FwState, f: &mut Vec<Finding>) {
    if s.docker_iptables_off {
        f.push(sys::info(
            "Docker writes no firewall rules here (it is rootless, or \"iptables\" is false): the ports it publishes are filtered like \
             any other port",
        ));
        return;
    }
    let podman = by_podman(s);
    let engine = if podman { "Podman" } else { "Docker" };
    let why = if s.backend() == Backend::Ufw {
        vec![
            format!("{} sends traffic for a published port (-p) straight to the container with its own iptables rules", engine),
            "(nat PREROUTING → FORWARD); ufw only filters what is addressed to this host (INPUT), so its rules never apply".to_string(),
            "only a cloud firewall in front of the server can still block these ports".to_string(),
        ]
        .into_iter()
        .chain(public_ports(&s.listeners).iter().any(|p| s.proxied(p)).then(|| {
            "(where docker-proxy answers instead, ufw's rules do count: over IPv6 when the container's network has only IPv4, and for \
             containers that call this server's own address)"
                .to_string()
        }))
        .collect()
    } else {
        vec![format!("{} sends traffic for published ports (-p) to the container with its own iptables rules", engine)]
    };
    let gray = |v: Vec<String>| v.iter().map(|d| color::gray(d)).collect::<Vec<_>>();
    let nothing = format!(
        "{} installed: a port it publishes on all interfaces (-p 8080:80) would skip ufw; publish on 127.0.0.1 (sq linux docker review)",
        engine
    );
    if let Some(list) = &s.containers {
        let exposure: Vec<Finding> =
            docker::exposure_findings(list, s.docker_user_rules, s.docker_bind).into_iter().map(|x| x.owned_by("docker")).collect();
        let flagged = exposure.iter().any(|x| x.level >= Level::Warn);
        let published = list.iter().any(|c| c.running && !c.exposed().is_empty());
        f.extend(exposure);
        if flagged && published {
            f.push(sys::info(format!("why ufw doesn't apply to {}'s ports", engine)).with_details(gray(why)));
        } else if !published {
            f.push(sys::info(nothing));
        }
        return;
    }
    let published = docker_ports(s);
    if published.is_empty() {
        f.push(sys::info(nothing));
        return;
    }
    let mut details = why;
    let (local, filter) = if podman {
        ("", "the cloud firewall")
    } else {
        (", or sq linux docker update --bind local", "the DOCKER-USER chain or the cloud firewall")
    };
    details.push(format!("only needed here (reverse proxy, SSH tunnel): publish as 127.0.0.1:<port>:<port>{}", local));
    details.push(format!("needed from outside, but only from some addresses: filter in {}", filter));
    details.push(match (podman, s.docker) {
        // no `docker` command: sq can't read the labels of these containers
        (true, false) => format!("public on purpose: sq linux accept firewall:docker-port:{}", published[0]),
        (true, true) => format!(
            "public on purpose: end its compose ports line with # {} (per container: {})",
            docker::EXCEPTION,
            sys::sudo("sq linux docker review")
        ),
        _ => format!("public on purpose: end its compose ports line with # {} (per container: sq linux docker review)", docker::EXCEPTION),
    });
    for (i, spec) in published.iter().enumerate() {
        let finding = sys::warn(format!("docker-port:{}", spec), format!("open to everyone through {}, past ufw: {}", engine, spec));
        f.push(if i == 0 { finding.with_details(gray(std::mem::take(&mut details))) } else { finding });
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Plan: who may reach SSH
// ---------------------------------------------------------------------------------------------------------------------

/// Who may open SSH connections, as far as ufw decides it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshFrom {
    Anyone,
    /// No place at all: no rule of ufw's lets anybody in.
    Only(Vec<Place>),
}

/// The answer "leave it as it is", where no rule of ufw's could be named instead.
const AS_IT_IS: &str = "-";

impl SshFrom {
    fn is_nobody(&self) -> bool {
        matches!(self, SshFrom::Only(places) if places.is_empty())
    }

    /// `--ssh-from` has words for it: not for nobody, nor for everybody over one family only.
    fn can_be_named(&self) -> bool {
        match self {
            SshFrom::Anyone => true,
            SshFrom::Only(places) => !places.is_empty() && !places.iter().any(|p| p.net.is_some_and(|n| n.is_everyone())),
        }
    }

    /// For people: `203.0.113.7, everybody over IPv6`.
    fn text(&self) -> String {
        match self {
            SshFrom::Only(places) if !places.is_empty() => places.iter().map(place_name).collect::<Vec<_>>().join(", "),
            other => other.to_string(),
        }
    }

    /// `--ssh-from`: `anyone`, or places (`203.0.113.7,10.8.0.0/24,wg0`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        Ok(match net::parse_places(raw)? {
            Some(places) => SshFrom::Only(places),
            None => SshFrom::Anyone,
        })
    }
}

impl std::fmt::Display for SshFrom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SshFrom::Anyone => write!(f, "{}", net::ANYONE),
            SshFrom::Only(places) if places.is_empty() => write!(f, "{}", AS_IT_IS),
            SshFrom::Only(places) => write!(f, "{}", places.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",")),
        }
    }
}

/// `203.0.113.7`, `everybody over IPv6 on wg0`
fn place_name(place: &Place) -> String {
    let Some(net) = place.net.filter(|n| n.is_everyone()) else { return place.to_string() };
    let on = place.iface.as_ref().map(|i| format!(" on {}", i)).unwrap_or_default();
    format!("everybody over {}{}", if net.addr.is_ipv6() { "IPv6" } else { "IPv4" }, on)
}

/// Everybody of one family.
fn all_over(v6: bool) -> Place {
    Place { net: Network::parse(if v6 { ALL_V6 } else { ALL_V4 }), iface: None }
}

impl UfwRule {
    /// Where the rule lets people in from: an address, an interface, both, or neither (everywhere). `None` when it asks for
    /// more: a port the client sends from.
    fn place(&self) -> Option<Place> {
        let (to, from) = self.sides()?;
        from.ports.is_none().then_some(Place { net: from.net, iface: to.iface })
    }

    /// Only for one address of this server.
    fn at_one_address(&self) -> bool {
        self.sides().is_some_and(|(to, _)| to.net.is_some())
    }

    /// A rule about this TCP port and nothing else: `22/tcp`, `22`, `OpenSSH`, also for some places only.
    fn is_for_port(&self, port: u16) -> bool {
        parse_side(&self.to)
            .is_some_and(|to| to.net.is_none() && to.ports == Some(vec![(port, port)]) && to.proto.as_deref().is_none_or(|p| p == "tcp"))
    }
}

impl UfwStatus {
    /// The same rules on a server with these interfaces.
    fn placed(mut self, interfaces: &[Interface]) -> Self {
        self.outside = interfaces.iter().find(|i| i.outside).map(|i| i.name.clone()).unwrap_or_default();
        let others: Vec<&Interface> = interfaces.iter().filter(|i| !i.outside).collect();
        self.inside = others.iter().map(|i| (i.name.clone(), i.behind().copied().collect())).collect();
        self.lans = others.iter().filter(|i| !i.is_for_guests()).map(|i| i.name.clone()).collect();
        self
    }

    /// The people behind an interface: its networks; everybody when none is known.
    fn behind(&self, iface: &str, v6: bool) -> AddrSet {
        people_in(self.inside.iter().filter(|(name, _)| name == iface).flat_map(|(_, nets)| nets), v6)
    }

    /// The interfaces the people at a place come in on: the one it names; the one its network is behind; or the one to the
    /// internet, and those with a part of the network behind them (`10.0.0.0/8`).
    fn doors_of<'a>(&'a self, place: &'a Place) -> Vec<&'a str> {
        let Some(net) = place.net.filter(|n| place.iface.is_none() && !n.is_everyone()) else {
            return vec![place.iface.as_deref().unwrap_or(&self.outside)];
        };
        let mut behind = self.inside.iter().filter(|(_, nets)| nets.iter().any(|n| n.contains(net.addr) && n.prefix <= net.prefix));
        if let Some((name, _)) = behind.next() {
            return vec![name];
        }
        let part = self.inside.iter().filter(|(_, nets)| nets.iter().any(|n| net.contains(n.addr)));
        std::iter::once(self.outside.as_str()).chain(part.map(|(name, _)| name.as_str())).collect()
    }

    /// The addresses of this server that rules are about (`ufw deny to 203.0.113.5 port 22`): others may get in there. The
    /// first eight are enough.
    fn own_addresses(&self) -> Vec<IpAddr> {
        let all: BTreeSet<IpAddr> = self.rules.iter().filter_map(|r| Some(r.sides()?.0.net?.addr)).collect();
        all.into_iter().take(8).collect()
    }

    /// Where a rule lets people in from. One without an address that is there for IPv6 alone says nothing about IPv4.
    fn place_of(&self, rule: &UfwRule) -> Option<Place> {
        let place = rule.place()?;
        let alone = rule.v6 && place.net.is_none() && self.alone(rule).is_some();
        Some(if alone { Place { iface: place.iface, ..all_over(true) } } else { place })
    }

    /// The sources in this place that get in to a TCP port.
    fn lets_in(&self, judge: &Judge, place: &Place, port: u16) -> AddrSet {
        self.reach_from(judge, place, port).intersect(&all_of(place))
    }

    fn reach_from(&self, judge: &Judge, place: &Place, port: u16) -> AddrSet {
        judge.reach_on(place.iface.as_deref().unwrap_or(&self.outside), place, port)
    }

    /// Who may open SSH connections on these ports, by ufw's rules. When none of them lets anybody in, the port is closed
    /// on purpose or opened in another way (Tailscale's own chain, a rule for one address of this server): then the answer
    /// is `Only` without a place, and no update opens it by itself. With ufw off, nobody has decided yet: `Anyone`, also
    /// when it has rules for this server's containers already, which let them in to every port.
    /// `Anyone` is about IPv4: where only the IPv6 half of a rule is left, "everybody over IPv6" is one of the places.
    pub fn ssh_from(&self, ports: &[u16]) -> SshFrom {
        let judge = self.judge();
        let open = |v6: bool| ports.iter().any(|p| judge.reach(*p, "tcp", v6).everyone());
        if open(false) {
            return SshFrom::Anyone;
        }
        let (mut places, decided) = self.ssh_places(ports);
        // (by the policy: a rule closes it over IPv4 only)
        if self.filters_v6() && open(true) && !places.contains(&all_over(true)) {
            places.push(all_over(true));
        }
        if self.active || decided { SshFrom::Only(places) } else { SshFrom::Anyone }
    }

    /// The places that rules let in besides everybody, and whether one of them is about people. A place counts as long as
    /// somebody there is left for its rule: one that comes first may refuse them all, or all but the few it is meant for.
    fn ssh_places(&self, ports: &[u16]) -> (Vec<Place>, bool) {
        let list: Vec<(&UfwRule, Rule)> = self.rules.iter().filter(|r| r.opens() || r.closes()).map(|r| (r, r.as_rule())).collect();
        let (mut places, mut decided): (Vec<Place>, bool) = (Vec::new(), false);
        // (an allowlist may have thousands of rules: each kind of packet goes through them once)
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut walked: BTreeMap<(u16, String, bool), (usize, Progress)> = BTreeMap::new();
        // behind the last rule that refuses somebody
        let mut upto = 0;
        for (i, (r, _)) in list.iter().enumerate() {
            if r.closes() {
                upto = i + 1;
                continue;
            }
            let here: Vec<u16> = ports.iter().copied().filter(|p| to_covers(&r.to, *p, "tcp")).collect();
            let Some(place) = self.place_of(r).filter(|_| !r.at_one_address() && !here.is_empty()) else { continue };
            // a rule for everybody lets the other networks in where the internet is shut out
            let others = || {
                let on = |name: &String| Place { net: None, iface: Some(name.clone()) };
                self.inside.iter().map(|(name, _)| on(name)).filter(|p| !self.on_guest_bridge(p)).collect()
            };
            let all: Vec<Place> = if place == Place::default() { others() } else { vec![place] };
            for place in all {
                let inside = place.net.is_some() || place.iface.as_ref().is_some_and(|i| *i != self.outside);
                if !inside || seen.contains(&place.to_string()) {
                    continue;
                }
                let v6 = place.net.map_or(r.v6 && !r.both, |n| n.addr.is_ipv6());
                let mut some_left = |port: u16, iface: &str| {
                    let (at, so_far) = walked.entry((port, iface.to_string(), v6)).or_insert_with(|| (0, Progress::new(v6)));
                    if *at < upto {
                        so_far.steps(&Packet { v6, iface, dst: None, proto: "tcp", port }, list[*at..upto].iter().map(|(_, rule)| rule));
                        *at = upto;
                    }
                    let there = if iface == self.outside { AddrSet::all(v6) } else { self.behind(iface, v6) };
                    let there = place.net.map_or_else(|| there.clone(), |n| there.intersect(&AddrSet::network(&n)));
                    !so_far.rest.intersect(&there).is_empty()
                };
                let doors = self.doors_of(&place);
                if here.iter().any(|port| doors.iter().any(|iface| some_left(*port, iface))) {
                    let everybody = place.net.is_some_and(|n| n.is_everyone()) && place.iface.as_ref().is_none_or(|i| *i == self.outside);
                    decided |= r.comment != GUEST_COMMENT && !self.on_guest_bridge(&place) && !everybody;
                    seen.insert(place.to_string());
                    places.push(place);
                }
            }
        }
        (places, decided)
    }

    /// A bridge of this server's containers, there or gone. An uplink (`br-ex`) or a LAN can have such a name as well.
    fn is_guest_iface(&self, name: &str) -> bool {
        net::is_guest_bridge(name) && name != self.outside && !self.lans.iter().any(|lan| lan == name)
    }

    fn on_guest_bridge(&self, place: &Place) -> bool {
        place.iface.as_deref().is_some_and(|i| self.is_guest_iface(i))
    }

    /// A rule for all that containers do here, sq's or somebody else's: it says nothing about people who log in.
    fn is_for_guests(&self, r: &UfwRule) -> bool {
        let bridges = || self.inside.iter().filter(|(name, _)| self.is_guest_iface(name)).flat_map(|(_, nets)| nets);
        let theirs = |p: Place| {
            self.on_guest_bridge(&p) || p.net.is_some_and(|net| bridges().any(|n| n.contains(net.addr) && n.prefix <= net.prefix))
        };
        r.opens() && (r.comment == GUEST_COMMENT || (r.sides().is_some_and(|(to, _)| to.ports.is_none()) && r.place().is_some_and(theirs)))
    }

    /// `allow` or `limit`: how the SSH port is opened now, by the rule for everybody when there is one. An office may be let
    /// in without the limit that holds for the rest.
    fn ssh_verb(&self, ports: &[u16]) -> Option<String> {
        let judge = self.judge();
        let for_all = ports.iter().find_map(|p| judge.opener(&format!("{}/tcp", p)));
        for_all.or_else(|| self.rules.iter().find(|r| r.opens() && ports.iter().any(|p| r.is_for_port(*p)))).map(UfwRule::verb)
    }
}

/// Everybody in the networks behind an interface; all there are when none is known. Where all are IPv4, nobody comes in
/// over IPv6.
fn people_in<'a>(nets: impl Iterator<Item = &'a Network>, v6: bool) -> AddrSet {
    let mut nets = nets.peekable();
    if nets.peek().is_none() {
        return AddrSet::all(v6);
    }
    nets.filter(|n| n.addr.is_ipv6() == v6).fold(AddrSet::default(), |all, n| all.union(&AddrSet::network(n)))
}

/// The addresses of a place; all of IPv4 when it names none.
fn all_of(place: &Place) -> AddrSet {
    place.net.map_or_else(|| AddrSet::all(false), |n| AddrSet::network(&n))
}

#[derive(Debug, Default, PartialEq, Eq)]
struct SshPlan {
    adds: Vec<String>,
    deletes: Vec<String>,
    /// Deletes `deny` / `reject` rules that would come before the ones wished for.
    unblocks: Vec<String>,
    notes: Vec<String>,
    /// Places that were wished for and stay shut out, by a rule sq doesn't change.
    warnings: Vec<String>,
}

/// `verb` is `allow`, `limit`, `prepend allow`, …
fn ssh_cmd(verb: &str, place: &Place, port: u16) -> String {
    let iface = place.iface.as_ref().map(|i| format!("in on {} ", i)).unwrap_or_default();
    let from = place.net.as_ref().map(|n| format!("from {} ", n)).unwrap_or_default();
    format!("ufw {} {}{}to any port {} proto tcp comment '{}'", verb, iface, from, port, SSH_COMMENT)
}

/// Whom a place stands for: where they come in, and the addresses they come from.
struct People<'a> {
    iface: &'a str,
    /// The address of this server they connect to; `None`: one that no rule names.
    dst: Option<IpAddr>,
    /// For each family (`true`: IPv6).
    from: Vec<(bool, AddrSet)>,
}

impl<'a> People<'a> {
    fn at(place: &'a Place, outside: &'a str, interfaces: &'a [Interface]) -> Self {
        if let Some(net) = &place.net {
            let behind = interfaces.iter().find(|i| !i.outside && i.behind().any(|n| n.contains(net.addr)));
            let iface = place.iface.as_deref().or(behind.map(|i| i.name.as_str())).unwrap_or(outside);
            return People { iface, dst: None, from: vec![(net.addr.is_ipv6(), AddrSet::network(net))] };
        }
        let iface = place.iface.as_deref().unwrap_or(outside);
        let here: Vec<&Network> = interfaces.iter().filter(|i| i.name == iface && !i.outside).flat_map(Interface::behind).collect();
        let family = |v6: bool| {
            let mut own = here.iter().filter(|n| n.addr.is_ipv6() == v6).map(|n| AddrSet::network(n));
            own.next().map(|first| (v6, own.fold(first, |all, n| all.union(&n))))
        };
        let from: Vec<(bool, AddrSet)> = [false, true].into_iter().filter_map(family).collect();
        People { iface, dst: None, from: if from.is_empty() { vec![(false, AddrSet::all(false))] } else { from } }
    }

    /// The same people at one address of this server.
    fn who_connect_to(mut self, own: IpAddr) -> Self {
        self.from.retain(|(v6, _)| *v6 == own.is_ipv6());
        self.dst = Some(own);
        self
    }

    /// The ones of them who get in to a TCP port.
    fn let_in(&self, rules: &Filter, port: u16) -> Vec<AddrSet> {
        let packet = |v6: bool| Packet { v6, iface: self.iface, dst: self.dst, proto: "tcp", port };
        self.from.iter().map(|(v6, all)| rules.reach_of(&packet(*v6), all).open).collect()
    }

    /// The ones of them a rule is about, whether it lets them in or refuses them.
    fn hit_by(&self, rule: &UfwRule, port: u16) -> Vec<AddrSet> {
        let opened = Rule { target: Target::Accept, ..rule.as_rule() };
        self.let_in(&Filter::from_rules(netfilter::UFW_LIST, vec![opened], false), port)
    }

    /// Nearly all of them: of everybody, some refused addresses don't count.
    fn is_all(&self, some: &[AddrSet]) -> bool {
        self.from.iter().zip(some).all(|((v6, all), some)| some.covers(all) || (some.is_everyone(*v6) && all.is_everyone(*v6)))
    }

    /// The same for a rule: ufw lists one for IPv4 and one for IPv6.
    fn all_hit_by(&self, rule: &UfwRule, port: u16) -> bool {
        let hit = self.hit_by(rule, port);
        let families = self.from.iter().zip(&hit).filter(|(_, hit)| !hit.is_empty());
        hit.iter().any(|h| !h.is_empty())
            && families.into_iter().all(|((v6, all), hit)| hit.covers(all) || (hit.is_everyone(*v6) && all.is_everyone(*v6)))
    }

    /// The rules that refuse some of them at this port, in their order.
    fn refusals<'u>(&self, ufw: &'u UfwStatus, port: u16) -> Vec<&'u UfwRule> {
        let closes = ufw.rules.iter().filter(|r| r.closes() && to_covers(&r.to, port, "tcp"));
        closes.filter(|r| self.hit_by(r, port).iter().any(|hit| !hit.is_empty())).collect()
    }
}

/// `: the rule "…" comes first (…)`
fn comes_first(list: &UfwStatus, rule: Option<&UfwRule>) -> String {
    rule.map(|r| format!(": the rule \"{}\" comes first (to delete it: {})", r.text(), r.how_to_delete(list))).unwrap_or_default()
}

/// The commands that open SSH to the places wished for. Without a wish every port stays as open as it is: SSH from an
/// office address or a VPN only is the strongest setup there is, and no update may undo it by itself. `verb` (`allow` /
/// `limit`) is given when it was asked for or changes; without it every place keeps the one it has. `others` is what the
/// update runs besides: a range of ports it deletes may be what opens SSH.
fn plan_ssh(
    status: &UfwStatus,
    interfaces: &[Interface],
    others: &[String],
    ports: &[u16],
    verb: Option<&str>,
    wish: Option<&SshFrom>,
) -> SshPlan {
    let mut plan = SshPlan::default();
    let push = |list: &mut Vec<String>, cmd: String| {
        if !list.contains(&cmd) {
            list.push(cmd);
        }
    };
    // who gets in by the policy alone needs a rule: an update sets it to deny
    let closed = simulate(&UfwStatus { incoming: "deny".into(), ..status.clone() }, others);
    let now = status.judge();
    let anyone = |p: &Place| p.net.is_none() && p.iface.as_ref().is_none_or(|i| *i == status.outside);
    // the same for one family only
    let all = |p: &Place| anyone(&Place { net: p.net.filter(|n| !n.is_everyone()), ..p.clone() });
    let families: &[bool] = if status.filters_v6() { &[false, true] } else { &[false] };
    // a rule on an interface is about this place, also when only one of its halves is left
    let within =
        |p: &Place, place: &Place| p == place || (place.net.is_none() && p.iface == place.iface && p.net.is_some_and(|n| n.is_everyone()));
    for port in ports {
        let from = wish.cloned().unwrap_or_else(|| status.ssh_from(&[*port]));
        if from.is_nobody() && verb.is_some() {
            push(&mut plan.notes, format!("no ufw rule opens {}/tcp: there is nothing --ssh could change (--ssh-from opens it)", port));
        }
        // the rules about this port alone: the ones sq may change
        let own: Vec<(&UfwRule, Place)> =
            status.rules.iter().filter(|r| r.opens() && r.is_for_port(*port)).filter_map(|r| Some((r, status.place_of(r)?))).collect();
        // for a place without a rule of its own yet: as everybody is let in now
        let action = verb.map(str::to_string).or_else(|| status.ssh_verb(&[*port])).unwrap_or_else(|| "allow".into());
        let mut gone: Vec<&UfwRule> = Vec::new();
        let everywhere = [Place::default()];
        let places: &[Place] = match &from {
            SshFrom::Anyone => &everywhere,
            SshFrom::Only(places) => places,
        };
        if wish.is_some() {
            for (r, place) in &own {
                if places.iter().any(|wished| within(place, wished)) || (from == SshFrom::Anyone && all(place)) {
                    continue;
                }
                // sq takes back what it wrote itself, and the rule for everyone once places are named
                if r.comment == SSH_COMMENT || all(place) {
                    gone.push(r);
                } else if from != SshFrom::Anyone {
                    let how = r.delete_cmd(status).map(|c| format!(" (remove it: sudo {})", c)).unwrap_or_default();
                    push(&mut plan.notes, format!("SSH also stays open {}, by a rule sq didn't write{}", place_text(place), how));
                }
            }
        }
        let rest = closed.without(|r| gone.iter().any(|g| g.same_match(r) && g.verb() == r.verb()));
        let judge = rest.judge();
        let for_people = rest.without(|r| rest.is_for_guests(r));
        let for_people = for_people.judge();
        for place in places {
            if place.net.is_some_and(|n| n.addr.is_ipv6()) && !status.filters_v6() {
                let text = format!("SSH port {}/tcp stays closed {}: ufw has IPV6=no ({})", port, place_text(place), UFW_DEFAULTS);
                push(&mut plan.warnings, text);
                continue;
            }
            // the first of them decides, in the list of each family. (The rule for everybody is also the one for a VPN, where
            // the internet is shut out)
            let is_mine = |p: &Place| within(p, place) || ((anyone(place) || (wish.is_none() && place.net.is_none())) && all(p));
            let first = |v6: &bool| own.iter().find(|(r, p)| r.is_for(*v6) && is_mine(p)).map(|(r, _)| *r);
            let mine: Vec<&UfwRule> = families.iter().filter_map(first).collect();
            let mut cmds: Vec<String> = Vec::new();
            for r in mine.iter().filter(|r| verb.is_some_and(|verb| r.verb() != verb)) {
                r.with_verb(status, verb.unwrap_or_default()).into_iter().for_each(|cmd| push(&mut cmds, cmd));
            }
            // `ufw allow from <address>` lets it in to every port, SSH included
            let people = People::at(place, &status.outside, interfaces);
            let inside = || {
                // without a wish: everybody who gets in there now, whoever else a rule refuses
                if wish.is_none() {
                    let there = all_of(place);
                    return status.doors_of(place).iter().all(|door| {
                        let [before, then] = [&now, &judge].map(|judge| judge.reach_on(door, place, *port).intersect(&there));
                        then.covers(&before)
                    });
                }
                let (open, wanted) = (rest.lets_in(&for_people, place, *port), all_of(place));
                (open.covers(&wanted) || [false, true].iter().any(|v6| wanted == AddrSet::all(*v6) && open.is_everyone(*v6)))
                    // (an interface has addresses of both families)
                    && (place.net.is_some() || !status.filters_v6() || people.is_all(&people.let_in(&for_people.filter, *port)))
            };
            let halved = place.net.is_none() && mine.len() < families.len();
            // (without a wish, everybody has the rule below)
            let below = wish.is_none() && all(place);
            if !anyone(place) && !below && (mine.is_empty() || halved) && !inside() {
                let whole = mine.first().and_then(|r| r.rewritten(verb.unwrap_or(&r.verb()), None));
                cmds = vec![whole.unwrap_or_else(|| ssh_cmd(&action, place, *port))];
            }
            if wish.is_some() && !anyone(place) {
                let own_verb = verb.map(str::to_string).or_else(|| mine.first().map(|r| r.verb())).unwrap_or_else(|| action.clone());
                match in_front(&rest, &cmds, &people, place, *port, &own_verb) {
                    Standing::Fine => {}
                    Standing::Partly(note) => push(&mut plan.notes, note),
                    Standing::Moved(front) => cmds = front,
                    Standing::Shut(warning) => push(&mut plan.warnings, warning),
                }
            }
            cmds.into_iter().for_each(|cmd| push(&mut plan.adds, cmd));
        }
        // everybody: where the port is open to them now, also on the interface of a VPN; everywhere when that is wished for, or
        // nobody has decided yet
        let open = |judge: &Judge, iface: &str, v6: bool| {
            judge.filter.reach(&Packet { v6, iface, dst: None, proto: "tcp", port: *port }).everyone()
        };
        // (with ufw off, everybody comes in over both now: a family that has no rule about SSH goes with the other one)
        let undecided = |v6: bool| !status.rules.iter().any(|r| r.is_for(v6) && (r.opens() || r.closes()) && r.is_for_port(*port));
        let everywhere = |v6: bool| {
            let asked = wish.is_some() || !now.everyone(*port, "tcp") || (!status.active && (!v6 || undecided(v6)));
            from == SshFrom::Anyone && asked
        };
        let missing = |iface: &str, v6: bool| (everywhere(v6) || open(&now, iface, v6)) && !open(&judge, iface, v6);
        let for_all = |r: &UfwRule| r.opens() && r.is_for_port(*port) && r.place() == Some(Place::default());
        let has_rule = |v6: bool| own.iter().any(|(r, _)| r.is_for(v6) && for_all(r));
        let need: Vec<bool> = families
            .iter()
            .copied()
            .filter(|v6| !has_rule(*v6) && [status.outside.as_str(), ""].iter().any(|iface| missing(iface, *v6)))
            .collect();
        if (wish.is_none() || from == SshFrom::Anyone) && !need.is_empty() {
            let so_far = simulate(&rest, &plan.adds);
            let new = parse_ufw_added(&format!("ufw {} {}/tcp comment '{}'", action, port, SSH_COMMENT));
            // like its other half, when that is there
            let rule = so_far.rules.iter().find(|r| for_all(r)).or(new.first());
            let cmd = rule.and_then(|r| so_far.write_for(&need, &r.verb(), r, &r.comment));
            // the range that opened the port until now stood in front of a rule that refuses some: this one has to as well
            let own = status.own_addresses().into_iter().map(|ip| (ip.is_ipv6(), Some(ip)));
            let kinds: Vec<(bool, Option<IpAddr>)> = families.iter().map(|v6| (*v6, None)).chain(own).collect();
            let who = |st: &UfwStatus| -> Vec<AddrSet> {
                let filter = st.filter();
                let on = |iface| kinds.iter().map(move |(v6, dst)| Packet { v6: *v6, iface, dst: *dst, proto: "tcp", port: *port });
                [status.outside.as_str(), ""].into_iter().flat_map(on).map(|packet| filter.reach(&packet).open).collect()
            };
            let before = who(status);
            let loses =
                |cmd: &String| who(&simulate(&so_far, std::slice::from_ref(cmd))).iter().zip(&before).any(|(then, now)| !then.covers(now));
            let same = |cmd: &String| who(&simulate(&so_far, std::slice::from_ref(cmd))) == before;
            let front = cmd.as_ref().map(|cmd| cmd.replacen("ufw ", "ufw prepend ", 1));
            let first = wish.is_none() && status.active && cmd.as_ref().is_some_and(loses) && front.as_ref().is_some_and(same);
            (if first { front } else { cmd }).into_iter().for_each(|cmd| push(&mut plan.adds, cmd));
        }
        for cmd in gone.iter().filter_map(|r| r.delete_cmd(status)) {
            push(&mut plan.deletes, cmd);
        }
        // open over IPv4 only, since one half of the rule is gone or ufw had IPV6=no when it was written
        let ours = |r: &&UfwRule| !r.v6 && for_all(r) && status.alone(r).is_some();
        if let Some(rule) = status.rules.iter().find(ours).filter(|_| {
            let six = interfaces.iter().any(|i| i.outside && i.nets.iter().any(|n| net::is_global_v6(n.addr)));
            wish.is_none() && status.active && six && undecided(true) && !open(&now, &status.outside, true)
        }) {
            let how = status.write_for(&[true], &rule.verb(), rule, &rule.comment).map(|cmd| format!(" (to open it there: sudo {})", cmd));
            push(
                &mut plan.notes,
                format!("SSH port {}/tcp is open over IPv4 only: ufw has no rule for it over IPv6{}", port, how.unwrap_or_default()),
            );
        }
        // tried on a copy of the list
        let mut after = simulate(&closed, &[plan.adds.as_slice(), &plan.deletes].concat());
        let then = after.judge();
        let shut = |v6: &&bool| open(&now, &status.outside, **v6) && !open(&then, &status.outside, **v6);
        if let Some(v6) = families.iter().find(shut).filter(|_| wish.is_none() && status.active) {
            let place = all_over(*v6);
            let people = People::at(&place, &status.outside, interfaces);
            let by = people.refusals(&after, *port).into_iter().find(|r| people.all_hit_by(r, *port));
            let over = if *v6 { "IPv6" } else { "IPv4" };
            push(&mut plan.warnings, format!("SSH port {}/tcp closes for everybody over {}{}", port, over, comes_first(&after, by)));
        }
        if wish == Some(&SshFrom::Anyone) {
            // a `deny` that comes first and is about this port alone goes, one about more is not sq's to change
            let refusals: Vec<String> = after
                .rules
                .iter()
                .filter(|r| r.closes() && r.is_for_port(*port) && r.place().is_some_and(|p| anyone(&p)))
                .filter_map(|r| r.delete_cmd(&after))
                .collect();
            let gets_in = |st: &UfwStatus| {
                let judge = st.judge();
                families.iter().map(|v6| st.reach_from(&judge, &all_over(*v6), *port)).collect::<Vec<_>>()
            };
            let without = simulate(&after, &refusals);
            if gets_in(&without) != gets_in(&after) {
                refusals.into_iter().for_each(|cmd| push(&mut plan.unblocks, cmd));
                after = without;
            }
            let shut: Vec<bool> =
                families.iter().zip(gets_in(&after)).filter(|(v6, open)| !open.is_everyone(**v6)).map(|(v6, _)| *v6).collect();
            if let Some(v6) = shut.first() {
                let place = all_over(*v6);
                let people = People::at(&place, &status.outside, interfaces);
                let by = people.refusals(&after, *port).into_iter().find(|r| people.all_hit_by(r, *port));
                let over = match (shut.len() == families.len(), v6) {
                    (true, _) => "",
                    (_, true) => " over IPv6",
                    _ => " over IPv4",
                };
                push(&mut plan.warnings, format!("SSH port {}/tcp stays closed{}{}", port, over, comes_first(&after, by)));
            }
        }
        // a rule about one address of this server refuses them there, whatever holds for the others
        let own = |net: Network| interfaces.iter().flat_map(|i| &i.nets).map(|n| n.addr).find(|ip| net.contains(*ip));
        let at_one = after.rules.iter().filter(|r| r.closes() && to_covers(&r.to, *port, "tcp"));
        for (rule, ip) in at_one.filter_map(|r| Some((r, own(r.sides()?.0.net?)?))).filter(|_| wish.is_some()) {
            for place in places {
                let all = all_over(ip.is_ipv6());
                let (place, who) = if anyone(place) { (&all, String::new()) } else { (place, format!(" {}", place_text(place))) };
                let people = People::at(place, &status.outside, interfaces).who_connect_to(ip);
                let open = people.let_in(&after.filter(), *port);
                if people.all_hit_by(rule, *port) && !people.is_all(&open) {
                    let what = if open.iter().all(AddrSet::is_empty) { "stays closed" } else { "is not open to all" };
                    push(&mut plan.warnings, format!("SSH port {}/tcp {}{} at {}{}", port, what, who, ip, comes_first(&after, Some(rule))));
                }
            }
        }
        // `--ssh limit` behind a rule that lets the same people in without a limit
        for place in places.iter().filter(|p| !status.on_guest_bridge(p)) {
            let Some(verb) = verb else { break };
            let people = People::at(place, &status.outside, interfaces);
            let opens = after.rules.iter().filter(|r| r.opens() && to_covers(&r.to, *port, "tcp"));
            let Some(first) = opens.into_iter().find(|r| people.all_hit_by(r, *port)) else { continue };
            if first.verb() == verb || first.comment == GUEST_COMMENT || first.is_for_port(*port) {
                continue;
            }
            let who = if anyone(place) { String::new() } else { format!(" {}", place_text(place)) };
            let text = format!("--ssh {} has no effect on port {}/tcp{}: the rule \"{}\" comes first", verb, port, who, first.text());
            push(if anyone(place) { &mut plan.warnings } else { &mut plan.notes }, text);
        }
    }
    plan
}

/// What became of the ones who should get in at a place.
enum Standing {
    Fine,
    /// A rule about some of them refuses these: most likely on purpose.
    Partly(String),
    /// All of them are refused by a rule that stands in front and reaches further. These commands put the rule for them
    /// before it.
    Moved(Vec<String>),
    /// The same, and sq leaves it like that.
    Shut(String),
}

/// `cmds` let the people at a place in to SSH, as far as no other rule comes first: tried on a copy of the list.
fn in_front(rest: &UfwStatus, cmds: &[String], people: &People, place: &Place, port: u16, verb: &str) -> Standing {
    let trial = simulate(rest, cmds);
    let open = people.let_in(&trial.filter(), port);
    if people.is_all(&open) {
        return Standing::Fine;
    }
    let refusals = people.refusals(&trial, port);
    let (wide, narrow): (Vec<&UfwRule>, Vec<&UfwRule>) = refusals.into_iter().partition(|r| people.all_hit_by(r, port));
    if open.iter().any(|set| !set.is_empty()) {
        let Some(rule) = narrow.first().or(wide.first()) else { return Standing::Fine };
        return Standing::Partly(format!(
            "SSH port {}/tcp is not open to all {}: the rule \"{}\" comes first",
            port,
            place_text(place),
            rule.text()
        ));
    }
    // (ufw puts no second rule about the same in front)
    let same = |r: &&UfwRule| (r.opens() || r.closes()) && r.is_for_port(port) && r.place().as_ref() == Some(place);
    let mut front: Vec<String> = Vec::new();
    for cmd in rest.rules.iter().filter(same).filter_map(|r| r.delete_cmd(rest)) {
        if !front.contains(&cmd) {
            front.push(cmd);
        }
    }
    let first = ssh_cmd(&format!("prepend {}", verb), place, port);
    // with the reason somebody gave
    let reason = rest.rules.iter().filter(same).find(|r| r.opens() && !r.comment.is_empty()).map(|r| r.comment.replace('\'', ""));
    front.push(match reason {
        Some(reason) => first.replace(&format!("comment '{}'", SSH_COMMENT), &format!("comment '{}'", reason)),
        None => first,
    });
    // somebody there who is refused by a rule about them alone would get in as well
    if narrow.is_empty() && people.is_all(&people.let_in(&simulate(rest, &front).filter(), port)) {
        return Standing::Moved(front);
    }
    let by = wide.first().or(narrow.first()).copied();
    Standing::Shut(format!("SSH port {}/tcp stays closed {}{}", port, place_text(place), comes_first(rest, by)))
}

/// `from 10.8.0.0/24 on wg0`
fn place_text(p: &Place) -> String {
    let from = p.net.as_ref().map(|n| format!("from {}", n));
    let on = p.iface.as_ref().map(|i| format!("on {}", i));
    [from, on].into_iter().flatten().collect::<Vec<_>>().join(" ")
}

/// The ufw rules for a new SSH port.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct NewPort {
    pub rules: Vec<String>,
    /// Who gets in there and not at the old port, or the other way round.
    pub note: Option<String>,
}

/// The ufw rules for a new SSH port: open to the same places as the ports used until now, never to more.
pub fn ssh_port_rules(old: &[u16], new: u16) -> Result<NewPort, String> {
    let interfaces = net::read_interfaces();
    match read_ufw(&interfaces) {
        UfwAnswer::Status(status) => Ok(new_port(&status, &interfaces, old, new)),
        UfwAnswer::Busy => Err(BUSY.to_string()),
        UfwAnswer::Unreadable => Err("ufw is on, and its rules can't be read: sq needs them to open the new port like the old one".into()),
    }
}

/// So many rules about the old port are repeated for a new one, not a whole blocklist: each is a command of its own.
const MOST_COPIES: usize = 200;

fn new_port(status: &UfwStatus, interfaces: &[Interface], old: &[u16], new: u16) -> NewPort {
    let by_place = rules_by_place(status, interfaces, old, new);
    if !status.active {
        return NewPort { rules: by_place, note: None };
    }
    // who gets in at some ports: on every interface there is or a rule names, and at every address of this server that one
    // is about. Containers that sq lets in to every port don't count, unless a rule about SSH names their network or bridge
    let (guests, others): (Vec<&UfwRule>, Vec<&UfwRule>) = status.rules.iter().partition(|r| r.comment == GUEST_COMMENT);
    let net_of = |r: &UfwRule| r.place()?.net;
    let bridges: Vec<&str> = guests.iter().filter_map(|r| r.iface()).collect();
    let mut guests: Vec<Network> = guests.into_iter().filter_map(net_of).collect();
    let about_ssh = |r: &UfwRule| r.sides().is_some_and(|(to, _)| to.ports.is_some()) && old.iter().any(|p| to_covers(&r.to, *p, "tcp"));
    guests.retain(|n| !others.iter().any(|r| r.opens() && net_of(r) == Some(*n) && about_ssh(r)));
    let guests = [false, true].map(|v6| {
        let nets = guests.iter().filter(|n| n.addr.is_ipv6() == v6);
        nets.fold(AddrSet::default(), |all, n| all.union(&AddrSet::network(n)))
    });
    let there = status.inside.iter().map(|(name, _)| name.as_str()).filter(|name| !bridges.contains(name));
    let named = others.iter().filter_map(|r| r.iface());
    let ifaces: BTreeSet<&str> = named.chain(there).chain([status.outside.as_str(), ""]).collect();
    let own = status.own_addresses().into_iter().map(|ip| (ip.is_ipv6(), Some(ip)));
    let ways: Vec<(&str, bool, Option<IpAddr>)> =
        [(false, None), (true, None)].into_iter().chain(own).flat_map(|(v6, dst)| ifaces.iter().map(move |i| (*i, v6, dst))).collect();
    let who = |st: &UfwStatus, ports: &[u16]| -> Vec<AddrSet> {
        let filter = st.filter();
        let at = |(iface, v6, dst): &(&str, bool, Option<IpAddr>)| {
            let open = |p: &u16| filter.reach(&Packet { v6: *v6, iface, dst: *dst, proto: "tcp", port: *p }).open;
            let all = ports.iter().map(open).fold(AddrSet::default(), |all, some| all.union(&some));
            all.subtract(&guests[usize::from(*v6)])
        };
        ways.iter().map(at).collect()
    };
    let now = who(status, old);
    // the ones who lose a way in, and the ones who get one although they are refused at the old port
    let differs = |cmds: &[String]| -> [Vec<AddrSet>; 2] {
        let then = who(&simulate(status, cmds), &[new]);
        let without = |some: &[AddrSet], others: &[AddrSet]| some.iter().zip(others).map(|(a, b)| a.subtract(b)).collect();
        [without(&now, &then), without(&then, &now)]
    };
    let count = |sets: &[Vec<AddrSet>; 2]| sets.each_ref().map(|sets| sets.iter().filter(|set| !set.is_empty()).count());
    let mut best = (differs(&by_place), by_place);
    // a rule refuses somebody at the old port (`ufw deny from <network> to any port 22`), or one about every port decides
    // before a new one would. The same rules in the same order: behind the others, in front of them, or together with those
    // that come before the last of them. At last with IPv4 and IPv6 apart, where the two lists of ufw differ
    for apart in [false, true] {
        if count(&best.0) == [0, 0] {
            break;
        }
        let copies = copied_rules(status, old, new, apart);
        let about_ssh: Vec<String> = copies.iter().filter(|(_, more)| !more).map(|(cmd, _)| cmd.clone()).collect();
        let all: Vec<String> = copies.into_iter().map(|(cmd, _)| cmd).collect();
        let front = |cmds: &[String]| cmds.iter().rev().map(|cmd| cmd.replacen("ufw ", "ufw prepend ", 1)).collect::<Vec<String>>();
        for cmds in [about_ssh.clone(), front(&about_ssh), front(&all)].into_iter().filter(|cmds| cmds.len() <= MOST_COPIES) {
            let differs = differs(&cmds);
            if count(&differs) < count(&best.0) {
                best = (differs, cmds);
            }
        }
    }
    let ([lost, more], rules) = best;
    let some = |sets: &[AddrSet]| -> Option<String> {
        let mut out: Vec<String> = Vec::new();
        for ((_, v6, _), set) in ways.iter().zip(sets).filter(|(_, set)| !set.is_empty()) {
            let nets: Vec<String> = if set.is_everyone(*v6) {
                vec!["most addresses".into()]
            } else {
                set.networks(*v6).iter().map(Network::to_string).collect()
            };
            out.extend(nets.into_iter().filter(|n| !out.contains(n)).collect::<Vec<_>>());
        }
        let rest = out.len().saturating_sub(3);
        out.truncate(3);
        (!out.is_empty()).then(|| format!("{}{}", out.join(", "), if rest > 0 { format!(" and {} more", rest) } else { String::new() }))
    };
    let lost = some(&lost).map(|who| format!("{} no longer get in (another rule comes first)", who));
    let more = some(&more).map(|who| format!("{} are refused at the old port and get in at this one", who));
    let note = [lost, more].into_iter().flatten().collect::<Vec<_>>().join("; ");
    NewPort { rules, note: (!note.is_empty()).then_some(note) }
}

/// The rules that decide about the old SSH port, for the new one, up to the last one about SSH. `true`: it is about more
/// than SSH (every port, most likely). `apart`: with a command for each family, also where ufw has the same rule in both.
fn copied_rules(status: &UfwStatus, old: &[u16], new: u16, apart: bool) -> Vec<(String, bool)> {
    // (`22,80,443/tcp` as well, but none that is about the new port too)
    let about_ssh = |r: &UfwRule| parse_side(&r.to).is_some_and(|to| to.ports.is_some()) && !to_covers(&r.to, new, "tcp");
    let mut out: Vec<(String, bool)> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for v6 in [false, true] {
        let decides = |r: &&UfwRule| (r.opens() || r.closes()) && r.is_for(v6) && old.iter().any(|p| to_covers(&r.to, *p, "tcp"));
        let mut list: Vec<(&UfwRule, bool)> = status.rules.iter().filter(decides).map(|r| (r, !about_ssh(r))).collect();
        list.truncate(list.iter().rposition(|(_, more)| !more).map_or(0, |last| last + 1));
        for (r, more) in list.into_iter().filter(|(r, _)| r.comment != GUEST_COMMENT) {
            let at = r.sides().and_then(|(to, _)| to.net).map(|net| format!("{} ", net)).unwrap_or_default();
            let on = r.iface().map(|i| format!(" on {}", i)).unwrap_or_default();
            let comment = if r.opens() { SSH_COMMENT.to_string() } else { r.comment.replace('\'', "") };
            let comment = if comment.is_empty() { comment } else { format!(" comment '{}'", comment) };
            let only = if apart && status.filters_v6() { Some(v6) } else { status.alone(r) };
            let words = UfwRule { to: format!("{}{}/tcp{}", at, new, on), ..r.clone() }.words(only);
            // (of two about the same people the first one decides, and ufw keeps one)
            if let Some(words) = words.filter(|words| seen.insert(words.clone())) {
                out.push((format!("ufw {} {}{}", r.verb(), words, comment), more));
            }
        }
    }
    out
}

/// The rules that open the new port to each place the old ones are open to.
fn rules_by_place(status: &UfwStatus, interfaces: &[Interface], old: &[u16], new: u16) -> Vec<String> {
    let for_all = status.ssh_verb(old).unwrap_or_else(|| "allow".into());
    let about_ssh = status.rules.iter().filter(|r| r.opens() && old.iter().any(|p| r.is_for_port(*p)));
    let own: Vec<(Place, String)> = about_ssh.filter_map(|r| Some((status.place_of(r)?, r.verb()))).collect();
    let judge = status.judge();
    // containers that a rule lets in to every port need none about SSH, and nobody logs in from there
    let guests: Vec<Place> = status.rules.iter().filter(|r| status.is_for_guests(r)).filter_map(|r| status.place_of(r)).collect();
    let is_guest = |place: &Place| guests.contains(place) && !own.iter().any(|(p, _)| p == place);
    let open_over =
        |iface: &str, v6: bool| old.iter().any(|p| judge.filter.reach(&Packet { v6, iface, dst: None, proto: "tcp", port: *p }).everyone());
    let open_on = |iface: &str| open_over(iface, false) || open_over(iface, true);
    // `ufw allow in on eth0 …`: the internet gets in, and what is behind a VPN doesn't
    let outside_only = open_on(&status.outside) && !open_on("");
    let places = |list: Vec<Place>| -> Vec<(SshFrom, String)> {
        let verb_of = |place: &Place| own.iter().find(|(p, _)| p == place).map_or(&for_all, |(_, verb)| verb).clone();
        // (neighbours with the same word together: every step goes through the whole list)
        let mut out: Vec<(Vec<Place>, String)> = Vec::new();
        for place in list.into_iter().filter(|p| !is_guest(p)) {
            let verb = verb_of(&place);
            match out.last_mut().filter(|(_, last)| *last == verb) {
                Some((places, _)) => places.push(place),
                None => out.push((vec![place], verb)),
            }
        }
        out.into_iter().map(|(places, verb)| (SshFrom::Only(places), verb)).collect()
    };
    // each place as it is let in now: the office without the limit that holds for everybody else
    let steps: Vec<(SshFrom, String)> = match status.ssh_from(old) {
        _ if outside_only => places(status.ssh_places(old).0),
        SshFrom::Anyone => {
            let first = own.iter().take_while(|(p, _)| p.net.is_some() || p.iface.as_ref().is_some_and(|i| *i != status.outside));
            let other = first.filter(|(_, verb)| *verb != for_all).map(|(p, verb)| (SshFrom::Only(vec![p.clone()]), verb.clone()));
            let all = if status.filters_v6() && open_over(&status.outside, false) && !open_over(&status.outside, true) {
                // to everybody over IPv4, and over IPv6 to the places a rule names there
                let six = status.ssh_places(old).0.into_iter().filter(|p| p.net.is_some_and(|n| n.addr.is_ipv6()));
                let four = (!judge.reach(new, "tcp", false).everyone()).then(|| all_over(false));
                places(six.chain(four).collect())
            } else {
                vec![(SshFrom::Anyone, for_all.clone())]
            };
            other.chain(all).collect()
        }
        SshFrom::Only(list) => places(list),
    };
    let mut out: Vec<String> = Vec::new();
    for (from, verb) in steps {
        let plan = plan_ssh(status, interfaces, &[], &[new], Some(&verb), Some(&from));
        for cmd in plan.adds.into_iter().chain(plan.unblocks) {
            if !out.contains(&cmd) {
                out.push(cmd);
            }
        }
    }
    if outside_only && !judge.everyone(new, "tcp") {
        let net = match (open_over(&status.outside, false), open_over(&status.outside, true) || !status.filters_v6()) {
            (true, true) => None,
            (four, _) => all_over(!four).net,
        };
        let cmd = ssh_cmd(&for_all, &Place { net, iface: Some(status.outside.clone()) }, new);
        if !out.contains(&cmd) {
            out.push(cmd);
        }
    }
    out
}

/// An interface to the internet is no place: everybody comes in there.
fn refuse_outside(from: &SshFrom, outside: &str) {
    if let SshFrom::Only(places) = from
        && places.iter().any(|p| p.net.is_none() && p.iface.as_deref() == Some(outside))
    {
        refuse(&format!("--ssh-from {}: this interface leads to the internet, so that would be anyone (--ssh-from anyone)", outside));
    }
}

/// What lets the one who is connected in to SSH, when this state would refuse them.
fn way_in_for(s: &FwState, me: &Session, after: &UfwStatus) -> String {
    let ports = &s.ssh_ports;
    // tried on a copy of the list: another rule may refuse it all the same
    let works = |from: &SshFrom| {
        let plan = plan_ssh(after, &s.interfaces, &[], ports, None, Some(from));
        !s.ssh_shut(&s.ways_in(&simulate(after, &[plan.adds, plan.deletes, plan.unblocks].concat())))
    };
    let own = Place { net: Some(Network::single(me.client)), iface: None };
    let now = s.logins_from(after, ports);
    let with_me = match &now {
        SshFrom::Only(places) if now.is_nobody() || now.can_be_named() => Some(places.iter().cloned().chain([own]).collect()),
        // no list of places can say "anyone, and this address too"
        _ => None,
    };
    let with_me = with_me.map(SshFrom::Only).filter(works);
    let people = People { iface: &me.iface, dst: Some(me.server), from: vec![(me.client.is_ipv6(), me.address())] };
    let refusal = || ports.iter().find_map(|p| people.refusals(after, *p).first().copied());
    match (with_me, works(&SshFrom::Anyone)) {
        (Some(places), anyone) => format!("--ssh-from {}{}", places, if anyone { "   or: --ssh-from anyone" } else { "" }),
        (None, false) if let Some(rule) = refusal() => {
            format!("the ufw rule \"{}\" refuses it (delete it: {})", rule.text(), rule.how_to_delete(after))
        }
        (None, _) => format!("--ssh-from {}", net::ANYONE),
    }
}

/// Look at the result before anything runs: can this session log in again, and is SSH closed where it should be? `Ok` with
/// a warning: by the rules sq can read, nobody gets in now either, so the update takes nothing away.
fn check_ssh(s: &FwState, after: &UfwStatus, wish: Option<&SshFrom>) -> Result<Option<String>, String> {
    let judge = after.judge();
    let ways = s.ways_in(after);
    let before = s.ufw.as_ref().filter(|u| u.active).map(|u| s.ways_in(u));
    if let Some(SshFrom::Only(_)) = wish {
        if let Some(port) = s.ssh_ports.iter().find(|p| judge.everyone(**p, "tcp")) {
            let Some(rule) = judge.opener(&format!("{}/tcp", port)) else {
                return Err(format!(
                    "ufw lets in what no rule closes (default: {}), so SSH port {}/tcp would stay open to everyone: run {} --ssh-from \
                     without --allow and --blocked first, which sets the default to deny",
                    after.incoming, port, FIX
                ));
            };
            return Err(format!(
                "SSH port {}/tcp would stay open to everyone through the rule \"{}\", which opens other ports too: replace that rule \
                 first (to delete it: {})",
                port,
                rule.text(),
                rule.how_to_delete(after)
            ));
        }
        // the first way in is ufw's list, seen above; the other one is asked before it
        for port in &s.ssh_ports {
            let accesses: Vec<Access> = ways[1..].iter().map(|f| s.access(f, &s.ssh_addrs(*port), *port, "tcp")).collect();
            if let Some(by) = accesses.iter().find(|a| a.everyone()).map(Access::past_ufw) {
                return Err(format!(
                    "SSH port {}/tcp would stay open to everyone: a rule in the chain {} lets them in before ufw is asked. Change it first \
                     (see it: {})",
                    port,
                    chains_text(&by),
                    show_chain(by.first().unwrap_or(&"INPUT"))
                ));
            }
        }
    }
    if let Some(me) = s.session.as_ref().filter(|me| !me.iface.is_empty()) {
        if me.client.is_ipv6() && s.ufw_no_ipv6 {
            return Err(format!(
                "you are connected over IPv6, and ufw has IPV6=no ({}): it would drop all IPv6 traffic, this connection as well.\n  \
                 set IPV6=yes there first, or connect over IPv4",
                UFW_DEFAULTS
            ));
        }
        if s.ssh_shut(&ways) {
            let way_in = way_in_for(s, me, after);
            if before.is_some_and(|ways| s.ssh_shut(&ways)) {
                return Ok(Some(format!(
                    "by the rules sq can read, SSH refuses the address you are connected from ({}), now as well as after this update: \
                     keep this session open until a new login works. To let it in: {}",
                    me.client, way_in
                )));
            }
            return Err(format!(
                "you are connected from {}, and after this update SSH would refuse that address: you could not log in again.\n  \
                 to keep it: {}",
                me.client, way_in
            ));
        }
    }
    let any = ["*".to_string()];
    // (with a session, its address says whether that is the way in)
    if let Some(from @ SshFrom::Only(places)) = wish.filter(|_| s.session.is_none())
        && !places.is_empty()
        && places.iter().all(s.guest_places())
        && s.ssh_ports.iter().any(|p| ways.iter().any(|f| !s.access(f, &any, *p, "tcp").no_client()))
    {
        return Ok(Some(format!(
            "{} is where containers of this server are: nobody else can log in over SSH then, which is right only when a VPN or a \
             tunnel runs in one of them",
            from.text()
        )));
    }
    let someone = |f: &Filter| s.ssh_ports.iter().any(|p| !s.people(f, &any, *p, "tcp").no_client());
    let by_tunnel = s.ssh_ports.iter().any(|p| s.ssh_by_tunnel(*p));
    // closed before this update as well: somebody wanted it that way
    if !by_tunnel && !ways.iter().any(someone) && s.rules().as_ref().is_none_or(someone) {
        if before.is_some_and(|ways| !ways.iter().any(someone)) {
            return Ok(Some("by the rules sq can read, nobody can log in over SSH, now as well as after this update".to_string()));
        }
        let all = Place::default();
        let people = People::at(&all, &after.outside, &s.interfaces);
        let by = s.ssh_ports.iter().find_map(|p| people.refusals(after, *p).into_iter().find(|r| people.all_hit_by(r, *p)));
        return Err(format!("after this update nobody could log in over SSH any more{}", comes_first(after, by)));
    }
    Ok(None)
}

/// SSH through a VPN lasts as long as the VPN does, so the port its clients come in at has to stay open. The login test
/// can't show that: ufw lets a running tunnel go on, and the next one, after a restart or a short silence, is refused.
/// `Ok` with a warning: by its number the port is rather a client's, picked anew at every start, and nobody connects there.
fn check_vpn(s: &FwState, after: &UfwStatus) -> Result<Option<String>, String> {
    // Tailscale and ZeroTier need no open port
    let vpn =
        |name: &str| s.interfaces.iter().any(|i| i.tunnel && i.name == name) && !name.starts_with("tailscale") && !name.starts_with("zt");
    let ways = s.ways_in(after);
    // without `wg` nobody can name the kernel's WireGuard: any UDP port without a program may be it
    let named = public_ports(&s.listeners).iter().any(PublicPort::is_vpn);
    let carries = |p: &PublicPort| p.is_vpn() || (!named && p.proto == "udp" && p.process.is_empty());
    let nobody_outside = |p: &PublicPort| ways.iter().all(|f| s.people(f, &p.addrs, p.port, &p.proto).outside().all(Reach::no_client));
    let closed: Vec<PublicPort> = s.closed_by(after).into_iter().filter(|p| carries(p) && nobody_outside(p)).collect();
    let Some(port) = closed.iter().find(|p| s.is_fixed(p)).or(closed.first()) else {
        return Ok(None);
    };
    let ssh: Vec<Access> =
        s.ssh_ports.iter().flat_map(|port| ways.iter().map(|f| s.people(f, &s.ssh_addrs(*port), *port, "tcp"))).collect();
    let mut inside: Vec<&str> = ssh.iter().flat_map(|a| a.inside.iter().map(|(name, _)| name.as_str())).collect();
    inside.dedup();
    let (depends, through) = match s.session.as_ref().filter(|me| !me.iface.is_empty()) {
        Some(me) => (vpn(&me.iface) && !ssh.iter().any(Access::everyone), format!("you are connected through {}", me.iface)),
        None => {
            let outside = ssh.iter().any(|a| !a.outside().all(Reach::no_client));
            (
                !outside && !inside.is_empty() && inside.iter().all(|name| vpn(name)),
                format!("SSH is reachable only through {}", inside.join(", ")),
            )
        }
    };
    if !depends {
        return Ok(None);
    }
    if !s.is_fixed(port) {
        return Ok(Some(format!(
            "{}, and this update closes {}. If that is a port the VPN's clients connect to, keep it open: sudo ufw allow {}",
            through,
            port.label(),
            port.spec()
        )));
    }
    Err(format!(
        "{}, and this update closes {}, {}.\n  The running tunnel goes on, so the login test would pass; the next one, after a restart \
         or a short silence, would not get through, and nobody could log in any more.\n  \
         keep the port open (sudo ufw allow {}), or let people in to SSH from outside as well (--ssh-from)",
        through,
        port.label(),
        if port.is_vpn() { "the port of a VPN" } else { "which may be the port of that VPN" },
        port.spec()
    ))
}

// ---------------------------------------------------------------------------------------------------------------------
// Plan: ports
// ---------------------------------------------------------------------------------------------------------------------

/// What an update runs, what it leaves alone, and what it does not reach.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub cmds: Vec<String>,
    pub notes: Vec<String>,
    /// Asked for and not reached: a rule sq doesn't edit stands in the way.
    pub warnings: Vec<String>,
}

/// What `update` was told about SSH.
#[derive(Debug, Default, Clone)]
pub struct SshWish {
    /// `allow` / `limit`, when given or changed.
    pub verb: Option<String>,
    /// `None`: as open as it is now.
    pub from: Option<SshFrom>,
}

/// ufw commands that move the current state to: default deny incoming, SSH as wished, `wanted` open to everyone, every
/// other simple rule gone.
pub fn plan_commands(s: &FwState, wanted: &[String], ssh: &SshWish) -> Plan {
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
    // the rules for the SSH ports are planned on their own
    let is_ssh = |spec: &str| s.ssh_ports.iter().any(|p| spec == p.to_string() || spec == format!("{}/tcp", p));
    let managed: Vec<Simple> = status.managed_rules().into_iter().filter(|r| !is_ssh(&r.spec)).collect();
    let deletes: Vec<String> = managed.iter().filter(|r| !wanted.contains(&r.spec)).map(Simple::delete).collect();
    // an sshd that answers on the loopback only gets its logins through a tunnel: no rule, unless one is asked for
    let ssh_ports: Vec<u16> = s.ssh_ports.iter().copied().filter(|p| ssh.from.is_some() || !s.ssh_by_tunnel(*p)).collect();
    let ssh_plan = plan_ssh(&status, &s.interfaces, &deletes, &ssh_ports, ssh.verb.as_deref(), ssh.from.as_ref());
    cmds.extend(ssh_plan.adds);
    // judged with the policy this plan sets: what is open by `allow (incoming)` alone needs a rule now
    let left = simulate(&status, &[cmds.clone(), deletes.clone()].concat());
    let judge = left.judge();
    let mut notes = ssh_plan.notes;
    // open over one family only, as somebody left it, and what to say about that
    let mut halves: Vec<(&String, String)> = Vec::new();
    for spec in wanted.iter().filter(|w| !is_ssh(w)) {
        match managed.iter().find(|m| m.spec == *spec) {
            None if !judge.all_open(spec) => cmds.push(format!("ufw allow {} comment 'sq'", spec)),
            // its other half: while nothing is closed by default both families are open now, unless a rule closes the port there
            Some(rule) if rule.half.is_some() && !judge.all_open(spec) => {
                let closed = simple_rules(&left, false).iter().any(|r| r.spec == *spec);
                if !status.closes_by_default() && !closed {
                    cmds.push(rule.rewrite(spec, &rule.comment));
                } else if judge.any_open(spec) {
                    let how = if closed { "a rule closes it over the other one" } else { "ufw has no rule for the other one" };
                    halves.push((spec, format!("{} is open{}: {} (to open both: {} --allow {})", spec, rule.half_note(), how, FIX, spec)));
                }
            }
            _ => {}
        }
    }
    cmds.extend(deletes);
    cmds.extend(ssh_plan.deletes);
    cmds.extend(ssh_plan.unblocks);
    if !status.active {
        cmds.push("ufw --force enable".to_string());
    }
    // `ufw enable` turns the firewall on now; whether it comes back after a reboot is the unit's business
    if s.ufw_boot == Some(false) {
        cmds.push("systemctl enable ufw".to_string());
    }
    let after = simulate(&status, &cmds);
    // (another rule of this plan may open the rest: `443` over IPv6, and `443/tcp` over both)
    let judge = after.judge();
    halves.retain(|(spec, _)| !judge.all_open(spec));
    let asked: Vec<String> = wanted.iter().filter(|spec| !halves.iter().any(|(half, _)| half == spec)).cloned().collect();
    notes.extend(halves.into_iter().map(|(_, note)| note));
    let warnings = [ssh_plan.warnings, still_closed(&after, &asked)].concat();
    Plan { cmds, notes, warnings }
}

/// Ports that should be open to everyone and aren't, with the rule that comes first.
fn still_closed(after: &UfwStatus, wanted: &[String]) -> Vec<String> {
    let judge = after.judge();
    wanted
        .iter()
        .filter(|spec| !judge.all_open(spec))
        .map(|spec| {
            let steps = judge.steps(spec);
            // where it is closed, and whether that is so for one family only
            let families: &[bool] = if after.filters_v6() { &[false, true] } else { &[false] };
            let closed = |v6: bool| steps.iter().find(|(port, proto)| !judge.reach(*port, proto, v6).everyone());
            let shut = families.iter().find_map(|v6| closed(*v6).map(|step| (*v6, step)));
            let over = match shut {
                Some((v6, _)) if families.iter().filter(|v6| closed(**v6).is_some()).count() < families.len() => {
                    if v6 {
                        " over IPv6"
                    } else {
                        " over IPv4"
                    }
                }
                _ => "",
            };
            // (one that refuses a single address doesn't close the port)
            let everybody = |r: &&UfwRule| {
                r.place().is_some_and(|p| p.net.is_none() && p.iface.as_ref().is_none_or(|i| *i == after.outside)) && !r.at_one_address()
            };
            let rule = shut.and_then(|(v6, (port, proto))| {
                let closes = || after.rules.iter().filter(|r| r.closes() && r.is_for(v6) && to_covers(&r.to, *port, proto));
                closes().find(everybody).or_else(|| closes().next())
            });
            // `443` or a range, of which a part is open: the port that isn't
            let what = match shut {
                Some((_, (port, proto))) if judge.any_open(spec) => format!("{}/{}", port, proto),
                _ => spec.clone(),
            };
            format!("{} stays closed{}{}", what, over, comes_first(after, rule))
        })
        .collect()
}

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

/// Plan `--allow` / `--blocked` (specs with a protocol, from `expand_ports`) against the current rules. Only these ports
/// change: every other rule stays.
/// - allow: a `deny` / `reject` rule for the port is deleted first (ufw uses the first rule that matches), then
///   `ufw allow <port> comment 'sq'`, unless a rule already opens it to everyone.
/// - blocked: the simple rules that open the port to everyone are deleted. With `deny` / `reject` incoming that blocks
///   it; with `allow` incoming a `ufw deny` rule is added. A port kept open by a rule sq doesn't edit (`80,443/tcp`, an
///   app profile, a wider range) is reported as not reached, and rules for some addresses or interfaces stay.
/// - A rule for both protocols (`443`) that covers only one of the ports named is deleted and written again for the
///   other protocol, so that one stays as it was. Where no way of doing that keeps it, the rule stays, and the port is
///   reported as not reached.
/// - `comment` (`--comment`) is the reason, kept in the rule as `sq: <reason>`: each port named gets a rule of its own
///   that carries it. A rule that exists gets the new comment (ufw updates it in place, the rule keeps its position);
///   a blocked port gets a `deny` rule even when ufw denies incoming by default, so the reason is recorded.
/// - `past`: ports to block that another chain opens to everyone before ufw's rules are asked, with its name. They are
///   reported as not reached.
pub fn plan_ports(status: &UfwStatus, allow: &[String], block: &[String], comment: Option<&str>, past: &[(String, String)]) -> Plan {
    let (mut notes, mut warnings) = (Vec::new(), Vec::new());
    let mut cmds: Vec<String> = Vec::new();
    let mut removed_for: Vec<String> = Vec::new();
    // a rule for both protocols that sq can't take apart: named below, as what keeps the port open or closed
    let mut stuck: Vec<String> = Vec::new();
    for (rules, targets) in [(simple_rules(status, false), allow), (simple_rules(status, true), block)] {
        for rule in rules {
            let spec = &rule.spec;
            let both = spec_parts(spec).1.is_empty();
            let hits: Vec<&String> = targets.iter().filter(|t| *t == spec || (both && spec_parts(t).0 == spec)).collect();
            if hits.is_empty() {
                continue;
            }
            // `443` was both protocols: keep the one not named as it was
            let others = ["tcp", "udp"].into_iter().filter(|proto| both && !targets.contains(&format!("{}/{}", spec, proto)));
            match others.map(|proto| rule.split(&simulate(status, &cmds), proto)).collect::<Option<Vec<_>>>() {
                Some(kept) => {
                    cmds.push(rule.delete());
                    cmds.extend(kept.into_iter().flatten());
                    removed_for.extend(hits.into_iter().cloned());
                }
                None => stuck.extend(hits.into_iter().cloned()),
            }
        }
    }

    let mut adds = Vec::new();
    let left = simulate(status, &cmds);
    let judge = left.judge();
    let tag = comment.map(|c| format!("sq: {}", c));
    // with a reason: the port's own rule carries it (written, or its comment replaced)
    let tagged = |t: &str, opening: bool, fallback: &str| -> Option<String> {
        let tag = tag.as_ref()?;
        match simple_rules(&left, opening).into_iter().find(|r| r.spec == t) {
            Some(r) if r.comment == *tag && r.half.is_none() => None,
            Some(r) => Some(r.rewrite(t, tag)),
            None => Some(format!("ufw {} {} comment '{}'", fallback, t, tag)),
        }
    };
    for t in allow.iter().filter(|t| !stuck.contains(t)) {
        if tag.is_some() {
            match tagged(t, true, "allow") {
                Some(cmd) => adds.push(cmd),
                None => notes.push(format!("{} is already open to everyone, with this comment", t)),
            }
        } else if judge.all_open(t) {
            notes.push(format!("{} is already open to everyone", t));
        } else {
            // one that is there for one family only gets its other half
            let half = simple_rules(&left, true).into_iter().find(|r| r.spec == *t && r.half.is_some());
            adds.push(half.map_or(format!("ufw allow {} comment 'sq'", t), |r| r.rewrite(t, &r.comment)));
        }
    }
    let deny_default = matches!(status.incoming.as_str(), "deny" | "reject");
    for t in block {
        let (ports, proto) = spec_parts(t);
        if let Some((_, by)) = past.iter().find(|(spec, _)| spec == t) {
            warnings.push(format!(
                "{} stays open to everyone through the chain {}, which is asked before ufw: change that rule, no rule of ufw's closes the \
                 port",
                t, by
            ));
            continue;
        }
        if let Some(rule) = judge.opener(t) {
            warnings.push(format!(
                "{} stays open through the rule {}, which is about more than that, so sq leaves it. To delete it: {}",
                t,
                rule.to,
                rule.how_to_delete(&left)
            ));
            continue;
        }
        if let Some(rule) = judge.opener_at_address(t) {
            warnings.push(format!(
                "{} stays open to everyone at one address of this server, through the rule {}, which sq doesn't edit{}",
                t,
                rule.to,
                rule.delete_cmd(&left).map(|cmd| format!(": sudo {}", cmd)).unwrap_or_default()
            ));
            continue;
        }
        if tag.is_some() {
            if let Some(cmd) = tagged(t, false, "deny") {
                adds.push(cmd);
            } else if !removed_for.contains(t) {
                notes.push(format!("{} is already blocked, with this comment", t));
            }
        } else if !deny_default {
            if judge.any_open(t) {
                adds.push(format!("ufw deny {} comment 'sq: blocked'", t));
            } else {
                notes.push(format!("{} is already blocked", t));
            }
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
    cmds.extend(adds);
    let after = simulate(status, &cmds);
    warnings.extend(still_closed(&after, allow));
    // (the policy let everybody in over both families, a rule that stands in front only over one)
    let judge = after.judge();
    for t in block {
        let said = warnings.iter().any(|w| w.starts_with(&format!("{} stays open", t)));
        if let Some(rule) = judge.opener(t).filter(|_| !said) {
            warnings.push(format!("{} stays open through the rule {}. To delete it: {}", t, rule.text(), rule.how_to_delete(&after)));
        }
    }
    Plan { cmds, notes, warnings }
}

impl Simple {
    /// This rule is about both protocols (`443`) and goes. The commands that keep this protocol as it is in `list`, tried on a
    /// copy: the rule may have stood in front of another one, or behind a rule for that protocol alone.
    fn split(&self, list: &UfwStatus, proto: &'static str) -> Option<Vec<String>> {
        let rule = self.rewrite(&format!("{}/{}", self.spec, proto), if self.comment.is_empty() { "sq" } else { &self.comment });
        let front = rule.replacen("ufw ", "ufw prepend ", 1);
        // (written for both families, a rule that was there for one of them says something new about the other)
        let one = self.half.and_then(|v6| {
            let rule = parse_ufw_added(&rule).into_iter().next()?;
            list.write_for(&[v6], &rule.verb(), &rule, &rule.comment)
        });
        let front_one = one.as_ref().map(|cmd| cmd.replacen("ufw ", "ufw prepend ", 1));
        let ways = [Some(vec![rule]), one.map(|cmd| vec![cmd]), Some(Vec::new()), Some(vec![front]), front_one.map(|cmd| vec![cmd])];
        ways.into_iter().flatten().find(|cmds| {
            let after = simulate(list, &[&[self.delete()], cmds.as_slice()].concat());
            same_answers(list, &after, &self.spec, &[proto])
        })
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Plan: containers that use services of this server
// ---------------------------------------------------------------------------------------------------------------------

/// `ss -tnH state established`: the services of this server that a container is connected to now.
fn guest_connections(out: &str, networks: &[(String, Network)], listeners: &[Listener]) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    for line in out.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        let [_, _, local, peer, ..] = words.as_slice() else { continue };
        let (Some((_, port)), Some((peer, _))) = (local.rsplit_once(':'), peer.rsplit_once(':')) else { continue };
        let (Ok(port), Some(peer)) = (port.parse::<u16>(), net::parse_ip(peer)) else { continue };
        // the bridge's own address is this server
        if !networks.iter().any(|(_, n)| n.contains(peer)) {
            continue;
        }
        // (docker-proxy as well: a container calls another one at this server's own address or public name)
        if let Some(l) = listeners.iter().find(|l| l.port == port && l.proto == "tcp") {
            let label = if l.process.is_empty() { format!("{}/tcp", port) } else { format!("{}/tcp ({})", port, l.process) };
            if !found.contains(&label) {
                found.push(label);
            }
        }
    }
    found
}

impl FwState {
    /// The interface to the internet.
    fn wan(&self) -> &str {
        self.interfaces.iter().find(|i| i.outside).map(|i| i.name.as_str()).unwrap_or("")
    }

    /// Nothing but its policy decides about most of what passes through this server: the one thing ufw takes away there.
    fn passes_by_policy(&self) -> bool {
        self.loaded.as_ref().is_none_or(Filter::passes_by_policy)
    }

    /// Does traffic from this network still pass through this server to the internet with ufw on? By rules that hold beside
    /// ufw's: Docker's own, those of libvirt or LXD with iptables, or the ones of whoever set up the VPN. (Where another
    /// program's policy stops it already, there is nothing to keep.)
    fn forwards(&self, iface: &str, from: &Network) -> bool {
        let stops = self.forward_drop && (self.ufw_active() || self.passes_by_policy());
        let p = Packet { v6: false, iface, dst: None, proto: "tcp", port: 443 };
        !stops || self.loaded.as_ref().is_some_and(|f| f.passes(&p, self.wan()).open.covers(&AddrSet::network(from)))
    }

    /// What this server gives the guests on a bridge besides its services, and ufw with these rules takes away. Docker
    /// needs neither: it answers DNS inside the container, and writes its own rules for the way out.
    fn guests_lose(&self, status: &UfwStatus, bridge: &str, network: &Network) -> Vec<&'static str> {
        let mut out = Vec::new();
        if net::is_docker_bridge(bridge) {
            return out;
        }
        let ways = self.ways_in(status);
        for own in self.interfaces.iter().filter(|i| i.name == bridge).flat_map(|i| &i.nets).filter(|n| n.addr.is_ipv4()) {
            let door = Door { iface: bridge, addr: Some(own.addr), v6: false, outside: false };
            for (port, what) in [(67, "their addresses (DHCP)"), (53, "DNS")] {
                let served = self.listeners.iter().any(|l| l.proto == "udp" && l.port == port && listens_at(&l.addr, &door));
                let packet = Packet { v6: false, iface: bridge, dst: Some(own.addr), proto: "udp", port };
                let open = ways.iter().any(|f| f.reach(&packet).open.covers(&AddrSet::network(network)));
                if served && !open && !out.contains(&what) {
                    out.push(what);
                }
            }
        }
        if self.passes_by_policy() && !self.forwards(bridge, network) && !status.routes("in", bridge, false) {
            out.push("the internet");
        }
        out
    }
}

impl UfwStatus {
    /// ufw has the rule `ufw route allow in on <bridge>` (or `out`) for this family.
    fn routes(&self, way: &str, bridge: &str, v6: bool) -> bool {
        let (to, from) = routed_rule(&[way, "on", bridge]);
        let is_it = |r: &UfwRule| r.way() == "FWD" && r.verb() == "allow" && r.to == to && r.from.replace(" (v6)", "") == from;
        self.rules.iter().any(|r| r.is_for(v6) && is_it(r))
    }
}

/// The rules that let containers and virtual machines go on as they do without ufw (`allow`), or the ones sq wrote for
/// that, to take them back.
/// - Docker's: by their networks, since a bridge gets a new name when its network is created again.
/// - Any other bridge: by its name, since a new guest asks for its address before it has one. The way to the internet
///   needs a rule of its own there, unless one that ufw doesn't touch opens it (`FwState::forwards`).
fn guest_rules(s: &FwState, status: &UfwStatus, networks: &[(String, Network)], allow: bool) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |cmd: String| {
        if !out.contains(&cmd) {
            out.push(cmd);
        }
    };
    if !allow {
        status.rules.iter().filter(|r| !r.closes() && r.comment == GUEST_COMMENT).filter_map(|r| r.delete_cmd(status)).for_each(&mut push);
        return out;
    }
    // judged with the policy an update sets
    let then = UfwStatus { incoming: "deny".into(), ..status.clone() };
    let judge = then.judge();
    for (bridge, network) in networks {
        let p = Packet { v6: false, iface: bridge, dst: None, proto: "tcp", port: judge.filter.unnamed_port() };
        let open = judge.filter.reach(&p).open;
        if net::is_docker_bridge(bridge) {
            if !open.covers(&AddrSet::network(network)) {
                push(format!("ufw allow from {} comment '{}'", network, GUEST_COMMENT));
            }
            continue;
        }
        if !open.is_everyone(false) {
            push(format!("ufw allow in on {} comment '{}'", bridge, GUEST_COMMENT));
        }
        if !s.forwards(bridge, network) {
            let both = |way: &str| status.routes(way, bridge, false) && (!status.filters_v6() || status.routes(way, bridge, true));
            for way in ["in", "out"].into_iter().filter(|way| !both(way)) {
                push(format!("ufw route allow {} on {} comment '{}'", way, bridge, GUEST_COMMENT));
            }
        }
    }
    out
}

/// Containers and virtual machines that reach this server through a bridge, and what they have from it.
#[derive(Debug, Default)]
struct Guests {
    networks: Vec<(String, Network)>,
    /// The rules that keep all of it.
    rules: Vec<String>,
    /// Services of this server a container is connected to right now.
    used: Vec<String>,
    /// What else they lose once ufw is on, and on which bridges.
    lose: Vec<&'static str>,
    on: Vec<String>,
    /// Rules of sq's for them are stored: somebody said yes before.
    agreed: bool,
}

impl Guests {
    fn new(s: &FwState, used: Vec<String>) -> Self {
        let status = s.ufw.clone().unwrap_or_default();
        let networks = s.guest_networks();
        // the rules as they are, with the policy an update sets
        let then = UfwStatus { incoming: "deny".into(), ..status.clone() };
        let (mut lose, mut on): (Vec<&'static str>, Vec<String>) = Default::default();
        for (bridge, network) in &networks {
            let all = s.guests_lose(&then, bridge, network);
            if !all.is_empty() && !on.contains(bridge) {
                on.push(bridge.clone());
            }
            lose.extend(all.into_iter().filter(|what| !lose.contains(what)).collect::<Vec<_>>());
        }
        Guests {
            rules: guest_rules(s, &status, &networks, true),
            agreed: status.rules.iter().any(|r| !r.closes() && r.comment == GUEST_COMMENT),
            networks,
            used,
            lose,
            on,
        }
    }

    /// `their addresses (DHCP), DNS and the internet`
    fn lost(&self) -> String {
        match self.lose.split_last() {
            Some((last, [])) => last.to_string(),
            Some((last, rest)) => format!("{} and {}", rest.join(", "), last),
            None => String::new(),
        }
    }

    /// Without an answer: as it is today, where something needs that.
    fn default_yes(&self) -> bool {
        self.agreed || !self.used.is_empty() || !self.lose.is_empty()
    }

    /// The networks a yes is about when nobody was asked: only the ones that are cut off without it, unless a container
    /// uses this server right now, or somebody said yes before.
    fn unasked(&self) -> Vec<(String, Network)> {
        let all = self.agreed || !self.used.is_empty();
        self.networks.iter().filter(|(bridge, _)| all || self.on.contains(bridge)).cloned().collect()
    }
}

/// VPN interfaces whose clients may use this server as their way out by the policy alone, which ufw turns to drop.
fn vpn_gateways(s: &FwState, status: &UfwStatus) -> Vec<String> {
    let by_policy = s.forward_drop && s.loaded.is_some() && s.passes_by_policy();
    s.interfaces
        .iter()
        // (Tailscale and ZeroTier bring rules of their own)
        .filter(|i| by_policy && i.tunnel && !i.outside && !i.name.starts_with("tailscale") && !i.name.starts_with("zt"))
        .filter(|i| i.nets.iter().any(|n| n.addr.is_ipv4() && !s.forwards(&i.name, &n.masked())) && !status.routes("in", &i.name, false))
        .map(|i| i.name.clone())
        .collect()
}

// ---------------------------------------------------------------------------------------------------------------------
// Questions
// ---------------------------------------------------------------------------------------------------------------------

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

/// The ports of a website; 443/udp is HTTP/3, which Caddy serves by itself.
const WEB: &[&str] = &["80/tcp", "443/tcp", "443/udp"];
/// Where the kernel takes ports for outgoing connections from: a program with several of them there picks them anew at
/// every start.
const RANDOM_FROM: u16 = 32768;

/// The questions of an interactive `update`.
#[derive(Default)]
struct PortQuestions {
    /// Ports to keep: the rules sq manages, and the web ports with a listener when the firewall is turned on.
    keep: Vec<PortQuestion>,
    /// Other public listeners.
    open: Vec<PortQuestion>,
    notes: Vec<String>,
    /// Listeners on internal addresses, which nothing is asked about.
    inside: Vec<Inside>,
}

/// A listener on internal addresses only.
struct Inside {
    /// `5433/tcp (postgres) on 172.17.0.1`
    text: String,
    /// Only containers and virtual machines of this server can reach it.
    for_guests: bool,
    /// The chains that are asked before ufw and let connections in there.
    past_ufw: Vec<String>,
}

impl PortQuestions {
    /// What becomes of the listeners on internal addresses. `guests`: whether containers still reach theirs is a question
    /// of its own.
    fn inside_notes(&self, ufw: &UfwStatus, guests: bool) -> Vec<String> {
        let (stay, close): (Vec<&Inside>, Vec<&Inside>) =
            self.inside.iter().filter(|i| !(guests && i.for_guests)).partition(|i| !i.past_ufw.is_empty());
        let mut out: Vec<String> = Vec::new();
        if !close.is_empty() {
            out.push(format!(
                "only on internal addresses: {}. {} To let one of these networks in: sudo ufw allow in on <interface>",
                close.iter().map(|i| i.text.as_str()).collect::<Vec<_>>().join("; "),
                match (ufw.closes_by_default(), ufw.active) {
                    (true, _) => "ufw's rules count there too.",
                    (_, true) => "This update closes them as well.",
                    _ => "Once ufw is on, it closes them as well.",
                }
            ));
        }
        if !stay.is_empty() {
            let mut chains: Vec<&str> = stay.iter().flat_map(|i| &i.past_ufw).map(String::as_str).collect();
            chains.sort_unstable();
            chains.dedup();
            out.push(format!(
                "only on internal addresses, and open there through the chain {}, which is asked before ufw: {}",
                chains_text(&chains),
                stay.iter().map(|i| i.text.as_str()).collect::<Vec<_>>().join("; ")
            ));
        }
        out
    }
}

/// SSH ports are always kept and not asked here; Docker's ports aren't asked (ufw doesn't filter them), nor are random
/// ports and listeners on internal addresses.
fn port_questions(s: &FwState) -> PortQuestions {
    let mut out = PortQuestions::default();
    let public = public_ports(&s.listeners);
    let empty = UfwStatus::default();
    let ufw = s.ufw.as_ref().unwrap_or(&empty);
    // without a running firewall nothing is blocked, whatever rules ufw has stored; with `allow (incoming)` only what a
    // rule closes
    let active = ufw.closes_by_default();
    let (open_now, then) =
        if ufw.active { ("ufw lets in what no rule closes", "with this update") } else { ("no firewall is active", "once ufw is on") };
    let judge = ufw.judge();
    // what gets in whatever ufw's rules say
    let past = s.loaded.as_ref().map(Filter::without_ufw);
    let managed: Vec<String> = ufw.managed_rules().into_iter().map(|r| r.spec).collect();
    // the rule that opens a port to everyone when it is not one sq manages: `80,443/tcp`, an app profile, `Anywhere`
    let named = |r: &UfwRule| (r.to.clone(), r.how_to_delete(ufw));
    let unmanaged = |spec: &str| judge.opener(spec).filter(|r| !(r.is_open() && sys::normalize_port_spec(&r.to).is_ok())).map(named);
    let mut by_rule: Vec<((String, String), Vec<String>)> = Vec::new();
    let mut stays = |rule: (String, String), spec: String| match by_rule.iter_mut().find(|(r, _)| *r == rule) {
        Some((_, ports)) if !ports.contains(&spec) => ports.push(spec),
        Some(_) => {}
        None => by_rule.push((rule, vec![spec])),
    };
    let other_way = |proto: &str| if proto == "udp" { "a VPN" } else { "an SSH tunnel (ssh -L) or a VPN" };

    for spec in default_allow(s).split(',').filter(|p| *p != "-") {
        let is_managed = managed.iter().any(|m| m == spec);
        if !is_managed && let Some(rule) = unmanaged(spec) {
            stays(rule, spec.to_string());
            continue;
        }
        let here: Vec<&PublicPort> = public.iter().filter(|p| to_covers(spec, p.port, &p.proto)).collect();
        let mut names: Vec<&str> = here.iter().map(|p| p.process.as_str()).filter(|n| !n.is_empty()).collect();
        names.dedup();
        let process = names.join(", ");
        let who = match (here.is_empty(), process.is_empty()) {
            (true, _) => "nothing listens on it now".to_string(),
            (false, true) => "a process listens".to_string(),
            (false, false) => format!("{} listens", process),
        };
        let web = WEB.contains(&spec);
        let proxied = !here.is_empty() && here.iter().all(|p| s.proxied(p));
        let vpn = here.iter().any(|p| s.is_vpn_server(p));
        let risky = here.iter().find_map(|p| {
            let (kind, _) = risky_service(p.port, &p.process)?;
            Some((kind, p.proto.clone(), format!("sudo ufw allow from <address> to any port {} proto {}", p.port, p.proto)))
        });
        // a rule that opens nothing, because another one comes first
        let shut = active && !judge.any_open(spec);
        out.keep.push(PortQuestion {
            key: format!("keep {}", spec),
            port: spec.to_string(),
            // nothing listens: nothing is reachable, whatever the stored rule says
            was: if shut {
                "blocked"
            } else if active || here.is_empty() {
                "open"
            } else {
                "reachable"
            },
            default_yes: true,
            now: match (active, is_managed, here.is_empty()) {
                (true, ..) if shut => format!("a rule opens it, but an earlier rule refuses it · {}", who),
                (true, _, _) => format!("open to everyone · {}", who),
                (false, true, _) if ufw.active => format!("open to everyone · {}", who),
                (false, true, true) => format!("{} (a ufw rule for it is stored) · {}", open_now, who),
                (false, true, false) => format!("reachable: {} (a ufw rule for it is stored) · {}", open_now, who),
                (false, false, _) => format!("reachable: {} · {}", open_now, who),
            },
            about: if proxied {
                "Docker sends visitors over IPv4 to the container past ufw. This is about the ones over IPv6, and about containers \
                 that call the port at this server's own address or public name: there ufw decides"
                    .to_string()
            } else if active {
                "a ufw rule that lets any address on the internet connect to this port".to_string()
            } else {
                format!("{}, only the ports you keep here stay reachable from the internet", then)
            },
            why: if vpn {
                "the VPN's clients connect to it: closed, they can't reach this server any more".to_string()
            } else if web && spec_parts(spec).1 == "udp" {
                "a public website serves HTTP/3 through it (without it, browsers use 443/tcp)".to_string()
            } else if web {
                "a public website or reverse proxy needs it".to_string()
            } else {
                "keep only the ports people or services outside this server must reach".to_string()
            },
            breaks: if proxied {
                "closing it: nobody reaches the container over IPv6 any more, nor other containers by this server's name".to_string()
            } else {
                format!(
                    "closing it: clients outside this server can no longer reach {} on it",
                    if process.is_empty() { "anything" } else { process.as_str() }
                )
            },
            advice: match (&risky, here.is_empty(), web) {
                _ if vpn => "keep it (y): the port of a VPN is meant to face the internet".to_string(),
                (Some((kind, proto, cmd)), _, _) => format!(
                    "close it (n) unless outside clients must reach it directly: this is {}, a common target. Reach it through \
                     {}, or allow single addresses afterwards ({})",
                    kind,
                    other_way(proto),
                    cmd
                ),
                (None, true, _) => "close it (n) if no service will use it; keep it (y) if its service is only stopped".to_string(),
                (None, false, true) => "keep it (y) for a public website".to_string(),
                (None, false, false) => format!(
                    "keep it (y) if outside clients use {}; close it (n) if only this server, a reverse proxy or {} does",
                    if process.is_empty() { "it" } else { &process },
                    if spec_parts(spec).1 == "udp" { "a VPN" } else { "an SSH tunnel" }
                ),
            },
            ask: format!("keep {} open to everyone?", spec),
        });
    }

    let everywhere = Filter::default();
    let mut random: BTreeMap<(String, String), Vec<u16>> = BTreeMap::new();
    let mut candidates: Vec<&PublicPort> = Vec::new();
    let mut by_docker: Vec<String> = Vec::new();
    for p in &public {
        let spec = p.spec();
        // from now on closed where docker-proxy answers itself
        let kept = out.keep.iter().any(|q| to_covers(&q.port, p.port, &p.proto));
        if s.proxied(p) && !active && !kept && s.reachable_now(p) && !judge.everyone(p.port, &p.proto) {
            by_docker.push(spec.clone());
        }
        if s.docker_listener(p.port, &p.process)
            || p.is_dhcp_client()
            || (p.proto == "tcp" && s.ssh_ports.contains(&p.port))
            || out.keep.iter().any(|q| to_covers(&q.port, p.port, &p.proto))
        {
            continue;
        }
        // open already, through a rule sq doesn't manage
        if let Some(rule) = unmanaged(&spec).or_else(|| judge.opener_at_address(&spec).map(named)) {
            stays(rule, spec);
            continue;
        }
        if active && judge.everyone(p.port, &p.proto) {
            continue;
        }
        let all = s.access(&everywhere, &p.addrs, p.port, &p.proto);
        if !all.everyone() {
            let opened = past.as_ref().map(|f| s.access(f, &p.addrs, p.port, &p.proto)).unwrap_or_default();
            // (on every network it listens at, or ufw does close something)
            let stays = opened.inside.len() == all.inside.len();
            out.inside.push(Inside {
                text: format!("{} on {}", p.label(), p.addrs.join(", ")),
                for_guests: !all.inside.is_empty() && all.inside.iter().all(|(iface, _)| s.is_guest_iface(iface)),
                past_ufw: opened.inside.iter().filter(|_| stays).flat_map(|(_, r)| r.past_ufw()).map(String::from).collect(),
            });
            continue;
        }
        if let Some(a) = past.as_ref().map(|f| s.access(f, &p.addrs, p.port, &p.proto)).filter(Access::everyone) {
            out.notes.push(format!(
                "{} stays open through the chain {}, which is asked before ufw: no rule of ufw's changes that",
                p.label(),
                chains_text(&a.past_ufw())
            ));
            continue;
        }
        if !active && !s.reachable_now(p) {
            out.notes.push(format!("{} is closed already, by a firewall rule: it stays closed", p.label()));
            continue;
        }
        candidates.push(p);
        if p.port >= RANDOM_FROM && !p.process.is_empty() {
            random.entry((p.process.clone(), p.proto.clone())).or_default().push(p.port);
        }
    }
    if let Some(first) = by_docker.first() {
        out.notes.push(format!(
            "published by Docker, past ufw: {}. Over IPv4 {} open either way; visitors over IPv6 (unless the container's network has IPv6 \
             itself) and containers that call this server's own address get in through ufw, and {} them out. To keep one open for \
             them: first sudo ufw allow {}",
            by_docker.join(", "),
            if by_docker.len() == 1 { "it stays" } else { "they stay" },
            if ufw.active { "this update shuts" } else { "once it is on, it shuts" },
            first
        ));
    }
    random.retain(|_, ports| ports.len() >= 3);
    for ((process, proto), ports) in &random {
        out.notes.push(format!(
            "{} listens on {} {} ports that it picks anew at every start ({}, …): {}. To open a port for it, give it a fixed one, then --allow",
            process,
            ports.len(),
            proto,
            ports[0],
            if active { "blocked, and not asked about".to_string() } else { format!("closed {}, and not asked about", then) }
        ));
    }
    for p in candidates {
        if random.get(&(p.process.clone(), p.proto.clone())).is_some_and(|ports| ports.contains(&p.port)) {
            continue;
        }
        let spec = p.spec();
        let name = if p.process.is_empty() { "a process".to_string() } else { p.process.clone() };
        let listens = p.where_it_listens();
        let advice = match (risky_service(p.port, &p.process), WEB.contains(&spec.as_str())) {
            (Some((kind, _)), _) => format!("no (n): this is {}, a common target. Reach it through {}", kind, other_way(&p.proto)),
            (None, true) => "yes (y) for a public website; no (n) if another proxy on this server faces the internet".to_string(),
            (None, false) if p.proto == "udp" => {
                "no (n), unless clients outside this server are meant to use it (a VPN, DNS, a game server)".to_string()
            }
            (None, false) => "no (n) if it sits behind a reverse proxy or you reach it through an SSH tunnel (ssh -L)".to_string(),
        };
        out.open.push(if active {
            PortQuestion {
                key: format!("open {}", spec),
                port: spec.clone(),
                was: "blocked",
                default_yes: false,
                now: format!("blocked · {} {}", name, listens),
                about: format!("{} waits for connections there, but ufw blocks them from outside", name),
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
                now: format!("reachable: {} · {} {}", open_now, name, listens),
                about: format!(
                    "{} waits for connections there and nothing filters them now; {}, it stays reachable only if you say yes here",
                    name, then
                ),
                why: format!("keep it only if people or services outside this server must reach {} directly", name),
                breaks: format!(
                    "no: clients outside this server lose {} on this port {}. yes: anyone on the internet can keep connecting to it",
                    name, then
                ),
                advice,
                ask: format!("keep {} reachable for everyone?", spec),
            }
        });
    }
    out.notes.extend(by_rule.into_iter().map(|((rule, how), ports)| {
        format!(
            "{} {} open through the rule \"{}\", which sq leaves alone (to delete it: {})",
            ports.join(", "),
            if ports.len() == 1 { "stays" } else { "stay" },
            rule,
            how
        )
    }));
    out
}

/// The default allow list: the simple rules that exist (minus SSH). When the firewall starts to close ports, also 80 / 443
/// if a web server of this host listens there, and the port of a VPN server: they are reachable today, and enabling ufw
/// should not take a website or a VPN down. With ufw active, a blocked port stays blocked unless it is asked for.
fn default_allow(s: &FwState) -> String {
    let is_ssh = |spec: &str| s.ssh_ports.iter().any(|p| spec == p.to_string() || spec == format!("{}/tcp", p));
    let mut out: Vec<String> =
        s.ufw.as_ref().map(|u| u.managed_rules().into_iter().map(|r| r.spec).filter(|spec| !is_ssh(spec)).collect()).unwrap_or_default();
    // (a rule that is another one for each family)
    let mut seen = BTreeSet::new();
    out.retain(|spec| seen.insert(spec.clone()));
    let status = s.ufw.clone().unwrap_or_default();
    if !status.closes_by_default() {
        // a rule that closes such a port, if only for one family, is somebody's decision, stored or not
        let open = UfwStatus { incoming: "allow".into(), ..status };
        let judge = open.judge();
        for p in public_ports(&s.listeners).iter().filter(|p| !s.docker_listener(p.port, &p.process) || s.proxied(p)) {
            let spec = p.spec();
            if s.faces_the_internet(p) && !out.contains(&spec) && !is_ssh(&spec) && judge.all_open(&spec) && s.reachable_now(p) {
                out.push(spec);
            }
        }
    }
    if out.is_empty() { "-".to_string() } else { out.join(",") }
}

/// Review entry used by `sq linux review` (all topics).
pub fn collect_review() -> Vec<Finding> {
    let state = load_state();
    let mut f = review(&state);
    f.extend(super::revert::leftover_finding("firewall", sys::epoch_now() as i64, state.ssh_ports.first().copied().unwrap_or(22)));
    f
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
    let opts = sys::parse_or_exit(CMD, args, &[], sys::REVIEW_FLAGS);
    if opts.help {
        return print_help();
    }
    sys::require_linux(false);
    sys::prepare_root_reads(opts.has("--no-sudo"));
    sys::finish_topic_review("firewall", collect_review(), &opts);
}

fn refuse(msg: &str) -> ! {
    eprintln!("{} {}", color::bold_red("refused:"), msg);
    std::process::exit(1);
}

/// What was asked about SSH with `--ssh` / `--ssh-from`, or answered to the questions. `None`: cancelled.
fn ask_ssh(opts: &sys::ActionArgs, s: &FwState) -> Option<SshWish> {
    let empty = UfwStatus::default();
    let ufw = s.ufw.as_ref().unwrap_or(&empty);
    let ports = s.ssh_ports.iter().map(|p| format!("{}/tcp", p)).collect::<Vec<_>>().join(", ");
    let now = s.logins_from(ufw, &s.ssh_ports);
    // ufw is on, and no rule of its own opens SSH: closed on purpose, or open in a way ufw doesn't list. Or it is open to
    // everybody over IPv6 only, which no list of places can say
    let unnamed = !now.can_be_named();
    let shown = if now.is_nobody() { s.ssh_now() } else { now.text() };
    let hint = "anyone, or 203.0.113.7, 10.8.0.0/24, tailscale0";
    let or_leave = format!("{}   ('{}' = leave it as it is)", hint, AS_IT_IS);
    let about = format!(
        "who can open a connection to SSH ({}): anyone, or only the places you name: addresses, networks, or an interface such as a VPN's",
        ports
    );
    let answer = sys::resolve_value(
        opts,
        &PromptSpec {
            flag: "--ssh-from",
            label: "SSH from",
            about: &about,
            hint: if unnamed { &or_leave } else { hint },
            default: if unnamed { AS_IT_IS.to_string() } else { now.to_string() },
            kind: ValueKind::Places,
            optional: unnamed,
            now: shown,
            why: "from known places only: password guessing and attacks on sshd itself no longer reach it",
            breaks: "from anywhere else you can't log in any more. An address at home or on a phone changes: without a VPN, \
                     the way back in is your provider's console",
            advice: if unnamed {
                "- (leave it) when you log in the way it is now; a place only when people should reach SSH from there as well"
            } else {
                "anyone, with SSH keys only (sq linux ssh review); your VPN's interface when you always connect through it"
            },
            ask: "who may reach SSH?",
        },
    )?;
    if unnamed && answer == AS_IT_IS {
        if !opts.yes && opts.value("--ssh-from").is_none() {
            sys::amend_answer("as it is", "as it is");
        }
        // (no question about the rule: there is none, or it is only half of one)
        if opts.value("--ssh").is_none() {
            return Some(SshWish::default());
        }
    }
    let from = match answer.as_str() {
        AS_IT_IS if unnamed => now.clone(),
        _ => SshFrom::parse(&answer).unwrap_or_else(|e| refuse(&format!("--ssh-from: {}", e))),
    };
    refuse_outside(&from, &ufw.outside);
    let verb_now = ufw.ssh_verb(&s.ssh_ports);
    let about = format!(
        "how ufw opens SSH ({}): allow = always; limit = an address that opens 6 or more connections within 30 seconds \
         is blocked for a while",
        ports
    );
    let default = verb_now.clone().unwrap_or_else(|| "allow".to_string());
    let verb = sys::resolve_value(
        opts,
        &PromptSpec {
            flag: "--ssh",
            label: "SSH rule",
            about: &about,
            hint: "allow, limit",
            default: default.clone(),
            kind: ValueKind::Choice(SSH_RULE),
            optional: false,
            now: verb_now.unwrap_or_default(),
            why: "limit slows down password guessing from one address",
            breaks: "limit can block you when a tool opens many SSH connections quickly (Ansible, scp or rsync in a loop, \
                     VS Code Remote)",
            advice: "limit while password logins are on; allow when SSH accepts keys only",
            ask: "how should ufw open SSH?",
        },
    )?;
    // (turning ufw on with a rule for containers alone: without a wish, the plan would take their network for the place)
    let unsaid = from == SshFrom::Anyone && ufw.ssh_from(&s.ssh_ports) != SshFrom::Anyone;
    Some(SshWish {
        verb: (opts.value("--ssh").is_some() || verb != default).then_some(verb),
        from: (from != now || unsaid || (opts.value("--ssh-from").is_some() && !from.is_nobody())).then_some(from),
    })
}

/// Turning ufw on also closes this server to its own containers, which reach it through a bridge: a database or an API
/// on the host is gone for them, and what LXD, Incus, libvirt or Podman give their guests (an address, DNS, the way to the
/// internet) may be, too. Asked only then, or with `--containers`. `None`: cancelled.
fn ask_guests(opts: &sys::ActionArgs, s: &FwState, g: &Guests) -> Option<bool> {
    let names = g.networks.iter().map(|(i, n)| format!("{} ({})", i, n)).collect::<Vec<_>>().join(", ");
    let filters = s.ufw.as_ref().is_some_and(UfwStatus::closes_by_default);
    let open = if s.ufw_active() { "ufw lets in what no rule closes" } else { "no firewall is active" };
    let used = if g.used.is_empty() {
        "no connection to a service of this server right now".to_string()
    } else {
        format!("used right now: {}", g.used.join(", "))
    };
    let about = format!(
        "connections from containers and virtual machines of this server ({}) to services on the server itself \
         (host.docker.internal, the bridge's address){}",
        names,
        if g.lose.is_empty() { String::new() } else { format!(", and {} for the ones on {}", g.lost(), g.on.join(", ")) }
    );
    let (why, breaks) = if g.lose.is_empty() {
        (
            "traffic between containers, and from them to the internet, is not affected: this is about services on the server \
             itself, and about a published port that a container calls at this server's own address or public name"
                .to_string(),
            "no: a container that uses a database, an API or a DNS server on this server, or calls another container by this \
             server's public name, loses it (except the ports kept open above). yes: containers reach every port of this server"
                .to_string(),
        )
    } else {
        (
            format!(
                "ufw also drops what they ask this server for, and what passes through it: on {}, that is {}",
                g.on.join(", "),
                g.lost()
            ),
            format!(
                "no: the guests on {} lose {}, and all of them the services on this server. yes: they reach every port of it",
                g.on.join(", "),
                g.lost()
            ),
        )
    };
    let answer = sys::resolve_value(
        opts,
        &PromptSpec {
            flag: "--containers",
            label: "containers",
            about: &about,
            hint: "yes, no",
            default: if g.default_yes() { "yes" } else { "no" }.into(),
            kind: ValueKind::Choice(sys::YES_NO),
            optional: false,
            now: if filters { String::new() } else { format!("reachable: {} · {}", open, used) },
            why: &why,
            breaks: &breaks,
            advice: if !g.lose.is_empty() {
                "yes (y): without it they are cut off"
            } else if !g.used.is_empty() {
                "yes (y): a container is connected to a service of this server right now"
            } else if g.agreed {
                "yes (y), as it was answered before"
            } else {
                "no (n), unless a container uses a service that runs on this server itself"
            },
            ask: "let containers keep reaching this server?",
        },
    )?;
    Some(answer == "yes")
}

/// Packages apt would remove to make room for another one.
fn removed_by_installing(package: &str) -> Vec<String> {
    let cmd = format!("LC_ALL=C apt-get -s -o Debug::NoLocking=1 install {} 2>/dev/null", package);
    parse_removals(&util::exec(&cmd, false, false).1)
}

/// `Remv iptables-persistent [1.0.20]`
fn parse_removals(out: &str) -> Vec<String> {
    out.lines().filter_map(|l| l.strip_prefix("Remv ")?.split_whitespace().next()).map(str::to_string).collect()
}

fn run_update(args: &[String]) {
    const VALUES: &[&str] = &["--allow", "--blocked", "--comment", "--ssh", "--ssh-from", "--containers"];
    let opts = sys::parse_or_exit(CMD, args, VALUES, &["--no-revert"]);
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
            Backend::Firewalld | Backend::Own => {
                let name = if state.backend() == Backend::Firewalld { "firewalld" } else { "its own nftables / iptables rules" };
                refuse(&format!("this host already uses {}: sq manages ufw only, and running both conflicts", name));
            }
            _ => {}
        }
        if state.ufw_installed && state.ufw.is_none() {
            let why = if state.ufw_busy { BUSY } else { "reading ufw rules needs root (sudo failed)" };
            eprintln!("{} {}", color::bold_red("error:"), why);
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
    if real && !state.ufw_installed {
        let gone = removed_by_installing("ufw");
        if !gone.is_empty() {
            refuse(&format!(
                "installing ufw would remove {}, which loads your saved iptables rules at every start: rules of a VPN or of your own \
                 would be missing after the next reboot.\n  look at them: sudo iptables-save; sudo ls /etc/iptables\n  \
                 when ufw should take over: move what you need into /etc/ufw/before.rules, then sudo apt-get install ufw, and run this again",
                gone.join(", ")
            ));
        }
    }

    println!("{}", summary_line(&state));

    let status = state.ufw.clone().unwrap_or_default();
    // from now on what no rule opens is closed: until this update it was not
    let starts_closing = !status.closes_by_default();
    let connections = util::exec("ss -tnH state established 2>/dev/null", false, false).1;
    let guests = Guests::new(&state, guest_connections(&connections, &state.guest_networks(), &state.listeners));
    let guests_run = guests.networks.iter().any(|(bridge, _)| !net::is_docker_bridge(bridge) || net::has_guests(bridge));
    let ask_about_guests = opts.value("--containers").is_some() || (starts_closing && guests_run && !guests.rules.is_empty());

    let q = port_questions(&state);
    let interactive = !opts.yes && sys::stdin_is_terminal();
    let ssh_ports = state.ssh_ports.iter().map(|p| format!("{}/tcp", p)).collect::<Vec<_>>().join(", ");
    let mut keys: Vec<String> = Vec::new();
    if interactive {
        keys.extend(q.keep.iter().chain(&q.open).map(|q| q.key.clone()));
    }
    keys.extend(["--allow", "--ssh-from"].map(String::from));
    // (without a rule for SSH there is nothing to ask about it)
    if state.logins_from(&status, &state.ssh_ports).can_be_named() {
        keys.push("--ssh".into());
    }
    if ask_about_guests {
        keys.push("--containers".into());
    }
    for note in q.notes.iter().chain(&q.inside_notes(&status, ask_about_guests)) {
        util::print(sys::bullet(0, &color::gray("·"), note).join("\n"));
    }
    sys::begin_questions(&opts, &keys.iter().map(String::as_str).collect::<Vec<_>>());
    let allow = if interactive {
        // one question per port: keep the ones open now, open the blocked listeners, then any others
        let mut wanted: Vec<String> = Vec::new();
        for q in q.keep.iter().chain(&q.open) {
            let Some(answer) = sys::resolve_value(&opts, &q.spec()) else {
                return sys::cancelled();
            };
            let shown = match answer.as_str() {
                "yes" => "open",
                _ if q.was == "blocked" => "blocked",
                _ => "closed",
            };
            sys::amend_answer(q.was, shown);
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
        for port in more.split(',').filter(|p| *p != "-") {
            if !wanted.iter().any(|w| w == port) {
                wanted.push(port.to_string());
            }
        }
        wanted
    } else {
        let hint = format!("80/tcp, 443/tcp, 51820/udp   (SSH {} is always kept; '-' = none)", ssh_ports);
        let Some(allow) = sys::resolve_value(
            &opts,
            &PromptSpec {
                flag: "--allow",
                label: "allowed ports",
                about: "ports open to everyone besides SSH (comma-separated)",
                hint: &hint,
                default: default_allow(&state),
                kind: ValueKind::Ports,
                optional: true,
                ..Default::default()
            },
        ) else {
            return sys::cancelled();
        };
        allow.split(',').filter(|p| *p != "-").map(String::from).collect()
    };
    let Some(ssh) = ask_ssh(&opts, &state) else {
        return sys::cancelled();
    };
    let keep_guests = if ask_about_guests {
        let Some(answer) = ask_guests(&opts, &state, &guests) else {
            return sys::cancelled();
        };
        Some(answer)
    } else {
        None
    };
    sys::print_answers();

    let mut plan = plan_commands(&state, &allow, &ssh);
    // ports and places that were asked for and are not reached
    let missed = !plan.warnings.is_empty();
    if let Some(yes) = keep_guests {
        // before anything closes, so a container never loses its connection in between
        let at = plan.cmds.iter().position(|c| c.starts_with("ufw default deny") || c == "ufw --force enable").unwrap_or(plan.cmds.len());
        let unasked = !interactive && opts.value("--containers").is_none();
        let networks = if unasked { guests.unasked() } else { guests.networks.clone() };
        plan.cmds.splice(at..at, guest_rules(&state, &status, &networks, yes));
        plan.notes.extend((yes && guests.networks.is_empty()).then(|| "there is no bridge of containers on this server".to_string()));
        if unasked && !(yes && networks.len() == guests.networks.len()) {
            let note = "containers can't reach services on this server itself any more (--containers yes keeps that)";
            plan.notes.push(if yes { format!("Docker's {}", note) } else { note.to_string() });
        }
        if !yes && starts_closing {
            if !guests.used.is_empty() {
                plan.warnings
                    .push(format!("containers use services of this server right now and will lose them: {}", guests.used.join(", ")));
            }
            if !guests.lose.is_empty() {
                plan.warnings.push(format!("containers and virtual machines on {} lose {}", guests.on.join(", "), guests.lost()));
            }
        }
    }
    let after = simulate(&status, &plan.cmds);
    match check_ssh(&state, &after, ssh.from.as_ref()).and_then(|about_ssh| Ok((about_ssh, check_vpn(&state, &after)?))) {
        Ok((about_ssh, about_vpn)) => plan.warnings.extend(about_ssh.into_iter().chain(about_vpn)),
        Err(why) => refuse(&why),
    }
    if !interactive {
        // nobody was asked about these
        let closed = state.closed_by(&after);
        if let Some(first) = closed.first() {
            plan.warnings.push(format!(
                "this closes {} to the internet. To keep one of them open: run this without -y, or first sudo ufw allow {}",
                closed.iter().map(PublicPort::label).collect::<Vec<_>>().join(", "),
                first.spec()
            ));
        }
    }
    // (no question was about these: they are open to the internet as before, or closed to it as before)
    let inside = state.closed_inside(&after);
    if let Some((_, rule)) = inside.first() {
        let list = inside.iter().map(|(what, _)| what.as_str()).collect::<Vec<_>>().join(", ");
        plan.warnings.push(format!("this closes {}. To keep that: first sudo {}", list, rule));
    }
    if !status.active {
        if state.ufw_ipv6_off {
            plan.warnings.push(format!(
                "ufw has IPV6=no ({}): once it is on, it drops all IPv6 traffic, in and out, although this server has an IPv6 address. \
                 To filter IPv6 like IPv4: set IPV6=yes there first, and this update writes its rules for both",
                UFW_DEFAULTS
            ));
        }
        for vpn in vpn_gateways(&state, &status) {
            plan.notes.push(format!(
                "ufw also drops what passes through this server: clients of {} that reach the internet or other machines through it lose \
                 that. To keep it: sudo ufw route allow in on {} first",
                vpn, vpn
            ));
        }
    }
    print_notes(&plan);
    let (from, same) = ssh_after(&state, &status, &after);
    if let Some(line) = ssh_line(&state, &from, same, ssh.from.is_some()) {
        println!("{}", line);
    }
    if real && state.ufw_installed && plan.cmds.is_empty() {
        println!();
        if missed {
            println!("{} nothing sq can change", color::yellow("⚠"));
            std::process::exit(1);
        }
        println!("{} already up to date (ufw active, rules match)", color::green("✓"));
        return;
    }

    println!();
    println!("will run:");
    if !state.ufw_installed {
        println!("  {}", color::yellow(&sys::apt_install_cmd(&["ufw"])));
    }
    for c in &plan.cmds {
        println!("  {}", color::yellow(&sys::sudo(c)));
    }
    let kept: Vec<String> = status
        .rules
        .iter()
        .filter(|r| (!r.v6 || status.twin(r).is_none()) && !(r.is_open() && sys::normalize_port_spec(&r.to).is_ok()))
        .filter(|r| after.rules.iter().any(|a| a.is_for(r.v6) && a.same_match(r)))
        .map(|r| format!("{}{}", r.text(), if r.v6 && r.from.contains("(v6)") { " (v6)" } else { "" }))
        .collect();
    if !kept.is_empty() {
        println!("{}", color::gray(&format!("kept as is: {}", kept.join("; "))));
    }
    // not with "iptables": false, where Docker writes no rules and its ports are filtered like any other
    if state.docker && !state.docker_iptables_off {
        println!("{} Docker-published ports bypass ufw: publish on 127.0.0.1 or filter in DOCKER-USER", color::yellow("⚠"));
    }
    let check = !opts.has("--no-revert");
    if check {
        println!(
            "{}",
            color::gray(&format!(
                "safety: if you don't confirm a fresh login within {}s, the previous ufw state is restored",
                sys::REVERT_SECS
            ))
        );
    }
    apply(&opts, real, &state, &plan.cmds, check);
    if missed && !opts.dry_run {
        std::process::exit(1);
    }
}

fn print_notes(plan: &Plan) {
    for note in &plan.notes {
        util::print(sys::bullet(0, &color::gray("·"), note).join("\n"));
    }
    for warning in &plan.warnings {
        util::print(sys::bullet(0, &color::yellow("⚠"), warning).join("\n"));
    }
}

/// Ask, back up, and run the commands under the auto-revert guard (`check`: it needs a fresh login to be kept).
fn apply(opts: &sys::ActionArgs, real: bool, state: &FwState, cmds: &[String], check: bool) {
    if real && !opts.dry_run {
        sys::require_revert_tools(!check);
    }
    if !sys::confirm_apply(opts, "apply these ufw changes now?") {
        return;
    }
    if !sys::sudo_validate() {
        std::process::exit(1);
    }
    if !state.ufw_installed && !sys::apt_install(&["--no-remove", "ufw"]) {
        eprintln!("{} failed to install ufw", color::bold_red("error:"));
        std::process::exit(1);
    }

    // `ufw disable` lets everything pass through this server, whatever the policy was before ufw: with Docker's gone, machines
    // next to it reach the containers
    let policies = [(false, "iptables"), (true, "ip6tables")]
        .into_iter()
        .filter(|(v6, _)| !state.ufw_active() && state.loaded.as_ref().is_some_and(|f| f.stops_passing(*v6)))
        .map(|(_, tool)| format!(" && {} -P FORWARD DROP", tool))
        .collect::<String>();
    let off = format!("ufw --force disable{}", policies);
    // the files say themselves whether ufw is on, whichever version of them is there
    history::way_in(history::WayIn {
        activate: format!("if grep -qi '^ENABLED=yes' {}; then ufw reload; else {}; fi", UFW_CONF, off),
        before: state.ssh_ports.clone(),
        after: state.ssh_ports.clone(),
        logins_logged: state.ssh_logins_logged,
    });
    // Back up after installing, so a fresh install's default files are what a revert restores.
    let was_active = state.ufw_active() && state.ufw_installed;
    let backup = sys::FileBackup::new("firewall", UFW_FILES);
    if let Err(e) = backup.take() {
        eprintln!("{} {}", color::bold_red("error:"), e);
        std::process::exit(1);
    }
    let undo = sys::Undo {
        restore: backup.restore_script(),
        boot: String::new(),
        activate: if was_active { "ufw reload".to_string() } else { off },
        check: String::new(),
    };
    let ssh_port = state.session.as_ref().map(|me| me.port).unwrap_or_else(|| state.ssh_ports.first().copied().unwrap_or(22));
    let guard = sys::Guard { topic: "firewall", undo: &undo, port: ssh_port, no_revert: !check, logins_logged: state.ssh_logins_logged };
    let kept = guard.apply(|| {
        for c in cmds {
            let done = if c.starts_with("ufw ") { run_ufw(&sys::sudo(c)) } else { sys::run_shown(&sys::sudo(c)) };
            if !done {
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

/// Print a ufw command and run it. ufw ends with exit code 0 when it can't find the rule it should delete.
fn run_ufw(cmd: &str) -> bool {
    println!("{}", color::gray(&format!("$ {}", cmd)));
    history::step(cmd);
    let (is_err, out) = sys::exec_capture(cmd);
    if !out.trim().is_empty() {
        println!("{}", out.trim_end());
    }
    let done = !is_err && !rule_was_missing(&out);
    history::step_done(done);
    done
}

/// A rule is there for IPv4 and for IPv6; one written while ufw had `IPV6=no` only for IPv4, and that is no mistake. A ufw
/// that is off says `Rules updated` for a rule it deleted.
fn rule_was_missing(out: &str) -> bool {
    out.contains("Could not delete non-existent rule") && !["Rule deleted", "Rules updated"].iter().any(|done| out.contains(done))
}

/// `update --allow <ports>` / `--blocked <ports>`: open or close only the ports named. Nothing else is asked or changed
/// (SSH only with `--ssh` / `--ssh-from`, the containers only with `--containers`). Closing a port can cut a connection
/// that runs through it (a VPN), so a plan that removes access keeps the fresh-login check; one that only opens ports
/// applies without it.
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
    let both: Vec<&str> = allow.iter().filter(|a| block.contains(a)).map(String::as_str).collect();
    if !both.is_empty() {
        refuse(&format!("{} is in both --allow and --blocked", both.join(", ")));
    }
    if let Some((a, b)) = allow.iter().find_map(|a| Some((a, block.iter().find(|b| overlap(a, b))?))) {
        refuse(&format!("--allow {} and --blocked {} have ports in common: name the ports that should be open one range at a time", a, b));
    }
    for t in &block {
        if let Some(p) = state.ssh_ports.iter().find(|p| to_covers(t, **p, "tcp")) {
            refuse(&format!(
                "{} includes the SSH port {}/tcp: sq keeps SSH reachable, or you would be locked out (to open it only to some places: --ssh-from)",
                t, p
            ));
        }
    }
    // dry run off Linux: preview against an active ufw that denies incoming and has no rules yet
    let status = match (&state.ufw, real) {
        (Some(u), _) if u.active => u.clone(),
        (_, false) => UfwStatus { active: true, incoming: "deny".into(), outgoing: "allow".into(), ..Default::default() },
        _ => refuse(&format!(
            "ufw is not {} yet: run {} first (it turns ufw on and keeps SSH open), then open or close single ports with --allow / --blocked{}",
            if state.ufw_installed { "active" } else { "installed" },
            FIX,
            match allow.first().filter(|_| state.ufw_installed) {
                Some(port) => format!(".\n  to have a port open from the start: sudo ufw allow {}, before you turn it on", port),
                None => String::new(),
            }
        )),
    };
    println!("{}  {}", color::bold_green("firewall"), backend_label(state));

    let past: Vec<(String, String)> = block.iter().filter_map(|t| Some((t.clone(), state.open_before_ufw(t)?))).collect();
    let mut plan = plan_ports(&status, &allow, &block, comment.as_deref(), &past);
    let about_ssh = opts.value("--ssh").is_some() || opts.value("--ssh-from").is_some();
    if about_ssh {
        let verb = opts.value("--ssh").map(|raw| {
            sys::validate_value(ValueKind::Choice(SSH_RULE), false, raw)
                .unwrap_or_else(|_| refuse(&format!("--ssh {}: use allow or limit", raw)))
        });
        let from = opts.value("--ssh-from").map(|raw| {
            let places = sys::validate_value(ValueKind::Places, false, raw).and_then(|v| SshFrom::parse(&v));
            places.unwrap_or_else(|e| refuse(&format!("--ssh-from: {}", e)))
        });
        from.iter().for_each(|from| refuse_outside(from, &status.outside));
        // with SSH open to everyone by a rule of its own, `--ssh limit` alone changes that rule
        let ssh = plan_ssh(&status, &state.interfaces, &plan.cmds, &state.ssh_ports, verb.as_deref(), from.as_ref());
        plan.cmds.extend(ssh.adds);
        plan.cmds.extend(ssh.deletes);
        plan.cmds.extend(ssh.unblocks);
        plan.notes.extend(ssh.notes);
        plan.warnings.extend(ssh.warnings);
        match check_ssh(state, &simulate(&status, &plan.cmds), from.as_ref()) {
            Ok(warning) => plan.notes.extend(warning),
            Err(why) => refuse(&why),
        }
    }
    if let Some(raw) = opts.value("--containers") {
        let answer = sys::validate_value(ValueKind::Choice(sys::YES_NO), false, raw);
        let yes = answer.unwrap_or_else(|_| refuse(&format!("--containers {}: use yes or no", raw))) == "yes";
        plan.cmds.extend(guest_rules(state, &status, &state.guest_networks(), yes));
    }
    // (a warning here is one about the plan as it is; `plan.warnings` are about what it does not reach)
    match check_vpn(state, &simulate(&status, &plan.cmds)) {
        Ok(warning) => plan.notes.extend(warning),
        Err(why) => refuse(&why),
    }
    print_notes(&plan);
    // ufw never sees the traffic of a port Docker publishes: neither rule changes anything for it
    let published = docker_published(state);
    for t in allow.iter().chain(block.iter()) {
        for engine in ["Docker", "Podman"] {
            let listeners: Vec<PublicPort> = public_ports(&state.listeners)
                .into_iter()
                .filter(|p| to_covers(t, p.port, &p.proto) && state.docker_listener(p.port, &p.process) && publisher(&p.process) == engine)
                .collect();
            let ports: Vec<String> = listeners
                .iter()
                .map(|p| match published.get(&(p.port, p.proto.clone())) {
                    Some(c) => format!("{} (container {})", p.spec(), c.container),
                    None => p.spec(),
                })
                .collect();
            if !ports.is_empty() {
                let what = if listeners.iter().any(|p| state.proxied(p)) {
                    "past ufw over IPv4: this rule counts only for visitors over IPv6, and for containers that call this server's own address"
                } else {
                    "which skips ufw: this rule changes nothing for it"
                };
                println!("{} {} is published by {}, {} (see sq linux docker review)", color::yellow("⚠"), ports.join(", "), engine, what);
            }
        }
    }
    if plan.cmds.is_empty() {
        // asked for and not reached: a script must not read this as done
        if !plan.warnings.is_empty() {
            println!("{} nothing sq can change", color::yellow("⚠"));
            std::process::exit(1);
        }
        println!("{} nothing to change", color::green("✓"));
        return;
    }

    println!();
    println!("will run:");
    for c in &plan.cmds {
        println!("  {}", color::yellow(&sys::sudo(c)));
    }
    // only a change that takes access away needs the fresh-login check
    let closing = ["ufw delete allow ", "ufw delete limit ", "ufw route delete ", "ufw deny ", "ufw reject "];
    let closes = plan.cmds.iter().any(|c| closing.iter().any(|p| c.starts_with(p)));
    let check = (closes || about_ssh) && !opts.has("--no-revert");
    if check {
        println!(
            "{}",
            color::gray(&format!(
                "safety: closing a port can cut a connection that runs through it; if you don't confirm a fresh login within {}s, the previous ufw state is restored",
                sys::REVERT_SECS
            ))
        );
    }
    apply(opts, real, state, &plan.cmds, check);
    if !plan.warnings.is_empty() && !opts.dry_run {
        print_notes(&Plan { warnings: std::mem::take(&mut plan.warnings), ..Default::default() });
        std::process::exit(1);
    }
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
  show      (default) active firewall, ufw rules, public listening ports and who can reach them
  review    check that a firewall is active (now, and after a reboot) and closes what no rule opens, over
            IPv4 and IPv6; who can reach each listening port by the rules that are really loaded, ufw's or
            not (Tailscale, /etc/ufw/before.rules, your own iptables / nftables rules); databases and the
            like open to everyone; whether SSH is reachable; ufw rules that come too late to have an effect,
            or open everything (with commands that keep SSH, a website and a VPN open)
  update    ufw: install if missing, default deny incoming (allow outgoing when enabling ufw), leave SSH as
            reachable as it is, ask one question per port (keep it / open it), remove the other simple
            port rules, enable; then asks you to confirm a fresh login (auto-revert). A website's ports and
            the port of a VPN server on this machine are kept unless you say no
            with --allow / --blocked: open or close only the ports named, nothing else is asked or changed

{update_opts}
  --allow <ports>       open only these ports to everyone, e.g. 443/tcp,51820/udp; other rules stay as they are
  --blocked <ports>     close only these ports for everyone (the SSH port is refused); other rules stay
                        both: a port without /tcp or /udp means the two of them (443 = 443/tcp and 443/udp).
                        They need ufw active; closing a port asks you to confirm a fresh login, opening doesn't
  --comment <text>      with --allow / --blocked: why, kept in the rule as 'sq: <text>' and shown by
                        sq linux firewall (a blocked port then gets a deny rule to hold it)
  --ssh-from <places>   who may reach SSH: anyone, or addresses, networks and interfaces, e.g.
                        203.0.113.7,10.8.0.0/24 or tailscale0. Without it SSH stays as it is: an update never
                        opens it further by itself. A place that a deny rule refuses gets its rule in front
                        of that one. Refused when it would shut out the address you are connected from
  --ssh <allow|limit>   how the SSH port is opened; limit blocks an IP after 6 connections in 30s. Without it
                        every place keeps what it has
  --containers <yes|no> let containers and virtual machines of this server keep using it: its services, and
                        for LXD, Incus, libvirt and Podman also what they need to work at all (addresses,
                        DNS, the way to the internet). Asked when ufw is turned on; no removes these rules
  --no-revert           apply without the auto-revert timer / confirmation

{common}
  -y, --yes          no value prompts and no "apply?" question (the keep-or-revert check still runs)
  --dry-run          preview the ufw commands and stop (also runs on macOS)
  --no-sudo          show/review: never ask for the sudo password (firewall rules are skipped)
  -h, --help         show this help message

notes: hosts already filtered by firewalld, an nftables ruleset or iptables rules are reviewed, not changed.
       Docker-published ports bypass ufw. Rules restricted to an address or interface, multi-port rules
       (80,443/tcp) and app profiles are kept as they are. What was asked for and can't be reached because
       another rule comes first (a port that stays open or closed, a limit without effect) is reported, with
       exit code 1. An update that would close the port of a VPN while SSH can only be reached through that
       VPN is refused.
       A ufw rule without an address is two rules, one for IPv4 and one for IPv6, and ufw delete <number>
       takes away only one of them: review and update tell when a port is open over one of the two only.

{examples}
  sq linux firewall
  sq linux firewall review
  sq linux firewall update
  sq linux firewall update --allow 443/tcp
  sq linux firewall update --allow 8443 --blocked 8080/tcp
  sq linux firewall update --allow 51820/udp --comment "wireguard vpn"
  sq linux firewall update --ssh-from tailscale0,203.0.113.7 -y
  sq linux firewall update --containers yes"#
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
";

    /// ufw lists a rule without an address a second time for IPv6, after all the others.
    fn dual(mut st: UfwStatus) -> UfwStatus {
        let plain = |r: &&UfwRule| !r.v6 && [&r.to, &r.from].iter().all(|side| parse_side(side).is_some_and(|s| s.net.is_none()));
        let v6: Vec<UfwRule> =
            st.rules.iter().filter(plain).map(|r| UfwRule { v6: true, from: format!("{} (v6)", r.from), ..r.clone() }).collect();
        st.rules.extend(v6);
        st
    }

    /// An active ufw with these rules (`22/tcp  ALLOW IN  Anywhere`), deny incoming.
    fn ufw(rules: &str) -> UfwStatus {
        dual(parse_ufw_status(&format!(
            "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n\nTo                         Action      From\n--                         ------      ----\n{}",
            rules
        )))
    }

    fn state(status: Option<&str>) -> FwState {
        let ufw = status.map(|t| dual(parse_ufw_status(t)));
        FwState {
            ufw_installed: true,
            ufw_enabled_conf: ufw.is_some(),
            listeners: parse_ss(SS),
            // the loaded rules say what ufw's list says
            loaded: ufw.as_ref().map(UfwStatus::filter),
            ufw,
            ..Default::default()
        }
    }

    fn with_rules(rules: &str) -> FwState {
        let status = ufw(rules);
        FwState { ufw_installed: true, loaded: Some(status.filter()), ufw: Some(status), listeners: parse_ss(SS), ..Default::default() }
    }

    fn listen(proto: &str, addr: &str, port: u16, process: &str) -> Listener {
        Listener { proto: proto.into(), addr: addr.into(), port, process: process.into(), ..Default::default() }
    }

    fn new_port_rules(status: &UfwStatus, interfaces: &[Interface], old: &[u16], new: u16) -> Vec<String> {
        new_port(status, interfaces, old, new).rules
    }

    fn iface(name: &str, nets: &[&str], outside: bool) -> Interface {
        let tunnel = name.starts_with("wg") || name.starts_with("tailscale");
        let nets = nets.iter().map(|n| Network::parse(n).unwrap()).collect();
        Interface { name: name.into(), nets, outside, tunnel, ..Default::default() }
    }

    fn find<'a>(f: &'a [Finding], text: &str) -> &'a Finding {
        f.iter().find(|x| x.message.contains(text)).unwrap_or_else(|| panic!("no finding with {:?} in {:#?}", text, f))
    }

    fn cmds(s: &FwState, wanted: &[&str], verb: Option<&str>, from: Option<&str>) -> Vec<String> {
        let wanted: Vec<String> = wanted.iter().map(|w| w.to_string()).collect();
        let from = from.map(|f| if f == "anyone" { SshFrom::Anyone } else { SshFrom::Only(places(f)) });
        plan_commands(s, &wanted, &SshWish { verb: verb.map(String::from), from }).cmds
    }

    fn managed(status: &UfwStatus) -> Vec<String> {
        status.managed_rules().iter().map(|r| format!("{} {}", r.action, r.spec)).collect()
    }

    fn places(list: &str) -> Vec<Place> {
        list.split(',')
            .map(|p| match (Network::parse(p), p.split_once('@')) {
                (Some(n), _) => Place { net: Some(n), iface: None },
                (None, Some((n, i))) => Place { net: Network::parse(n), iface: Some(i.into()) },
                _ => Place { net: None, iface: Some(p.into()) },
            })
            .collect()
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
        assert_eq!(public.iter().map(PublicPort::label).collect::<Vec<_>>(), ["22/tcp (sshd)", "80/tcp (nginx)", "5432/tcp (postgres)"]);
        assert_eq!(public[0].addrs, ["0.0.0.0", "[::]"]);
        // two programs on one port, at different addresses
        let two = public_ports(&[listen("tcp", "10.0.0.5", 80, "nginx"), listen("tcp", "203.0.113.5", 80, "docker-proxy")]);
        assert_eq!(two.len(), 2);
        assert_eq!(two[0].where_it_listens(), "listens on 203.0.113.5");
        // names that look like an entry of `ss`
        let user = |list: &str| {
            let l = parse_ss(&format!("tcp LISTEN 0 5 0.0.0.0:31337 0.0.0.0:* users:(({}))\n", list)).remove(0);
            (l.process, l.pid)
        };
        assert_eq!(user("\"sshd\",pid=600,fd=3),(\"systemd\",pid=1,fd=95"), ("sshd".into(), 600));
        assert_eq!(user("\"sshd\",pid=600,\",pid=4321,fd=3"), ("sshd\",pid=600,".into(), 4321));
        assert_eq!(user("\"a\",pid=6,fd=3),\",pid=4321,fd=3"), ("a\",pid=6,fd=3),".into(), 4321));
        assert_eq!(user("\"a),(\"b\",pid=4321,fd=3"), ("a),(\"b".into(), 4321));
        assert_eq!(user("\"cut off"), (String::new(), 0));
    }

    #[test]
    fn test_parse_ufw_status_and_allows() {
        let u = parse_ufw_status(&format!("{}22/tcp (v6)                LIMIT IN    Anywhere (v6)              # sq: ssh\n", UFW));
        assert!(u.active);
        assert_eq!((u.incoming.as_str(), u.outgoing.as_str()), ("deny", "allow"));
        assert_eq!(u.rules.len(), 5);
        assert_eq!(u.rules[0].comment, "sq: ssh");
        assert!(u.rules[4].v6 && u.rules[4].to == "22/tcp");
        assert!(u.allows(22, "tcp") && u.allows(443, "tcp") && !u.allows(443, "udp"));
        assert!(!u.allows(5432, "tcp"), "restricted to 10.0.0.0/8 is not open to everyone");
        assert_eq!(managed(&u), ["limit 22/tcp", "allow 8080/tcp"], "80,443/tcp is a multi-port rule, not a simple one");
        // an IPv6 address carries no (v6) mark
        let u = ufw(
            "22/tcp                     ALLOW IN    2001:db8::/32\n5432/tcp                   ALLOW IN    10.0.0.0/8                 (log)\n",
        );
        assert!(u.rules[0].v6 && !u.rules[1].v6);
        assert_eq!(parse_side(&u.rules[1].from).unwrap().net.unwrap().to_string(), "10.0.0.0/8");
    }

    #[test]
    fn test_sides_of_a_rule() {
        assert!(to_covers("6000:6007/tcp", 6003, "tcp"));
        assert!(!to_covers("6000:6007/tcp", 6008, "tcp"));
        assert!(to_covers("22", 22, "udp"));
        assert!(to_covers("OpenSSH", 22, "tcp"));
        assert!(to_covers("Nginx Full", 443, "tcp"));
        assert!(to_covers("Anywhere on eth0", 1234, "tcp"));
        assert!(!to_covers("Unknown App", 22, "tcp"));
        let side = parse_side("10.0.0.5 80,443/tcp (Nginx Full) on eth0").unwrap();
        assert_eq!(
            (side.net.unwrap().to_string().as_str(), side.app.as_deref(), side.iface.as_deref()),
            ("10.0.0.5", Some("Nginx Full"), Some("eth0"))
        );
        assert_eq!(side.ports, Some(vec![(80, 80), (443, 443)]));
        assert_eq!(parse_side("Anywhere/esp").unwrap().proto.as_deref(), Some("esp"));
        // in ufw's own words again, to delete or move a rule
        for (line, args) in [
            ("22/tcp                     ALLOW IN    Anywhere", "22/tcp"),
            ("53                         ALLOW IN    Anywhere", "53"),
            ("22/tcp (OpenSSH)           ALLOW IN    Anywhere", "OpenSSH"),
            ("80,443/tcp (Nginx Full)    ALLOW IN    Anywhere", "'Nginx Full'"),
            ("5432/tcp                   ALLOW IN    10.0.0.0/8", "from 10.0.0.0/8 to any port 5432 proto tcp"),
            ("22/tcp on wg0              ALLOW IN    10.8.0.0/24", "in on wg0 from 10.8.0.0/24 to any port 22 proto tcp"),
            ("Anywhere on wg0            ALLOW IN    Anywhere", "in on wg0"),
            ("Anywhere                   DENY IN     198.51.100.7", "from 198.51.100.7"),
            ("10.0.0.5 80/tcp            ALLOW IN    Anywhere", "to 10.0.0.5 port 80 proto tcp"),
        ] {
            let rule = &ufw(line).rules[0];
            assert_eq!(rule.words(None).as_deref(), Some(args), "{}", line);
        }
    }

    #[test]
    fn test_review_no_firewall() {
        let s = FwState { ufw_installed: false, listeners: parse_ss(SS), loaded: Some(Filter::default()), ..Default::default() };
        let f = review(&s);
        assert_eq!((f[0].level, f[0].key.as_str(), f[0].fix.as_deref()), (Level::Fail, "no-firewall", Some(FIX)));
        let details = f[0].details.join("\n");
        assert!(details.contains("22/tcp (sshd)") && details.contains("5432/tcp (postgres)") && !details.contains("3306"), "{}", details);
        // a database is named on its own, and sure enough to be red
        let db = find(&f, "5432/tcp (postgres) is a database and open to everyone");
        assert_eq!((db.level, db.key.as_str(), db.fix.as_deref()), (Level::Fail, "open-service:5432/tcp", None));
        // a new server with SSH (and a website) only: a weakness, not a hole
        let fresh = FwState { listeners: vec![listen("tcp", "0.0.0.0", 22, "sshd"), listen("tcp", "*", 443, "caddy")], ..s.clone() };
        assert_eq!(review(&fresh)[0].level, Level::Warn);
        // rules that can't be read are no proof of anything
        let unknown = FwState { loaded: None, ..fresh };
        assert!(review(&unknown).iter().any(|x| x.unchecked));
    }

    #[test]
    fn test_review_ufw_active() {
        let f = review(&state(Some(UFW)));
        assert!(f.iter().any(|x| x.level == Level::Ok && x.message.contains("default deny incoming")));
        assert!(f.iter().any(|x| x.message.starts_with("open to everyone: 22/tcp (sshd), 80/tcp (nginx)")));
        // allowed for a network is not "blocked"
        assert!(f.iter().any(|x| x.message == "open only for some: 5432/tcp (postgres) from 10.0.0.0/8"), "{:#?}", f);
        assert!(!f.iter().any(|x| x.message.starts_with("blocked")));
        assert!(f.iter().any(|x| x.message == "allowed but nothing listens: 8080/tcp"));
        assert!(sys::worst_level(&f) <= Level::Info, "{:?}", f);
        assert!(!f.iter().any(|x| x.unchecked));

        let mut s = state(Some(UFW));
        s.ssh_ports = vec![2222];
        let f = review(&s);
        let shut = find(&f, "SSH port 2222/tcp is not allowed: new logins are blocked");
        assert_eq!((shut.level, shut.key.as_str()), (Level::Fail, "ssh-blocked:2222"));
        assert_eq!(shut.fix.as_deref(), Some("sq linux firewall update --ssh-from anyone"), "a plain update opens nothing by itself");
        // a rule for both protocols, and something that listens on UDP only
        let mut s = with_rules("22/tcp                     ALLOW IN    Anywhere\n53                         ALLOW IN    Anywhere\n");
        s.listeners.push(listen("udp", "0.0.0.0", 53, "dnsmasq"));
        assert!(!review(&s).iter().any(|x| x.message.contains("nothing listens")));
        // without root: enabled, and not known to be fine
        let blind = FwState { ufw_installed: true, ufw_enabled_conf: true, listeners: parse_ss(SS), ..Default::default() };
        assert!(review(&blind)[0].unchecked);
        assert!(render_show(&blind).contains("unknown (needs root)"));
    }

    /// What `iptables -S` shows on a server with ufw (SSH and 80 open) and Tailscale.
    fn tailscale_rules(input_policy: &str) -> String {
        format!(
            "-P INPUT {}\n-N ts-input\n-N ufw-user-input\n-A INPUT -j ts-input\n-A INPUT -j ufw-user-input\n\
             -A ts-input -i tailscale0 -j ACCEPT\n-A ts-input -p udp -m udp --dport 41641 -j ACCEPT\n\
             -A ufw-user-input -p tcp -m tcp --dport 22 -j ACCEPT\n-A ufw-user-input -p tcp -m tcp --dport 80 -j ACCEPT\n",
            input_policy
        )
    }

    fn tailscale_state() -> FwState {
        let mut s = with_rules("22/tcp                     ALLOW IN    Anywhere\n80/tcp                     ALLOW IN    Anywhere\n");
        s.interfaces = vec![
            iface("ens3", &["10.0.0.5/32"], true),
            iface("tailscale0", &["100.101.102.103/32"], false),
            iface("docker0", &["172.17.0.1/16"], false),
        ];
        s.ufw.as_mut().unwrap().outside = "ens3".into();
        s.loaded = netfilter::parse_iptables(&tailscale_rules("DROP"), false);
        s.listeners.push(listen("udp", "0.0.0.0", 41641, "tailscaled"));
        s.listeners.push(listen("tcp", "100.101.102.103%tailscale0", 443, "tailscaled"));
        s.listeners.push(listen("udp", "10.0.0.5%ens3", 68, "systemd-network"));
        s
    }

    #[test]
    fn test_rules_that_are_really_loaded() {
        let s = tailscale_state();
        let f = review(&s);
        // Tailscale's own chain lets its network in to everything, which ufw's list doesn't show
        find(&f, "every port is open to everybody on tailscale0 (chain ts-input, which ufw doesn't show)");
        find(&f, "open to everyone: 22/tcp (sshd), 80/tcp (nginx), 41641/udp (tailscaled) [chain ts-input, not ufw]");
        find(&f, "open only for some: 443/tcp (tailscaled) on tailscale0");
        let blocked = find(&f, "blocked by ufw for everybody else: 5432/tcp (postgres)");
        assert!(!blocked.message.contains("68/udp"), "the DHCP client is no service");
        assert!(sys::worst_level(&f) <= Level::Info, "{:#?}", f);
        let show = render_show(&s);
        let row = |port: &str| show.lines().find(|l| l.trim_start().starts_with(port) && !l.contains("ALLOW")).unwrap().to_string();
        assert!(row("5432/tcp").contains("only on tailscale0"), "{}", show);
        assert!(row("41641/udp").contains("(chain ts-input, not ufw)") && row("68/udp").contains("DHCP client"), "{}", show);

        // ufw says "active", but its rules are gone
        let mut flushed = tailscale_state();
        flushed.loaded = netfilter::parse_iptables("-P INPUT ACCEPT\n", false);
        let f = review(&flushed);
        let gone = find(&f, "ufw says it is active, but the rules that are loaded let everything in");
        assert_eq!((gone.level, gone.key.as_str(), gone.fix.as_deref()), (Level::Fail, "not-filtering", Some("sudo ufw reload")));
        find(&f, "5432/tcp (postgres) is a database and open to everyone");
        // a rule of somebody else's comes first and lets everything in
        let mut early = tailscale_state();
        early.loaded = netfilter::parse_iptables(
            &tailscale_rules("DROP").replace("-A INPUT -j ts-input", "-A INPUT -i ens3 -j ACCEPT\n-A INPUT -j ts-input"),
            false,
        );
        find(&review(&early), "everything is let in before ufw is asked, by the chain INPUT");
    }

    #[test]
    fn test_own_firewall_judged_for_both_families() {
        let v4 = "-P INPUT DROP\n-A INPUT -i lo -j ACCEPT\n-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n\
                  -A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n-A INPUT -s 192.0.2.0/24 -p tcp -m tcp --dport 5432 -j ACCEPT\n";
        let filter = |v6: &str| netfilter::parse_loaded(&format!("@@ v4\n{}\n@@ v6\n{}\n@@ end\n", v4, v6));
        let mut s = FwState {
            listeners: parse_ss(&SS.replace("0.0.0.0:5432", "*:5432")),
            interfaces: vec![iface("eth0", &["203.0.113.5/24", "2001:db8::5/64"], true)],
            loaded: filter("-P INPUT ACCEPT\n"),
            ..Default::default()
        };
        // 2001:db8::/32 is for documentation, yet inside 2000::/3
        assert_eq!(s.backend(), Backend::Own);
        let f = review(&s);
        let v6 = find(&f, "the firewall filters IPv4 only: over IPv6 everything is reachable");
        assert_eq!((v6.level, v6.key.as_str()), (Level::Fail, "ipv6-open"));
        let db = find(&f, "5432/tcp (postgres) is a database and open to everyone");
        assert_eq!(db.fix, None, "sq doesn't manage these rules");
        assert!(find(&f, "open to everyone:").message.contains("80/tcp (nginx) over IPv6 only"), "{:#?}", f);
        // both closed
        s.loaded = filter("-P INPUT DROP\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n");
        let f = review(&s);
        find(&f, "a packet filter of its own is active");
        find(&f, "open only for some: 5432/tcp (postgres) from 192.0.2.0/24");
        find(&f, "blocked: 80/tcp (nginx)");
        assert!(sys::worst_level(&f) <= Level::Info, "{:#?}", f);
        // moving SSH to a port these rules drop: from outside, from the network they let in, from the console
        let from = |client: &str| {
            Some(Session { client: client.parse().unwrap(), server: "203.0.113.5".parse().unwrap(), port: 22, iface: "eth0".into() })
        };
        let shut = |s: &FwState, port: u16| s.shut_out(s.loaded.as_ref().unwrap(), port);
        assert!(shut(&s, 2222) && !shut(&s, 22), "nobody is let in to 2222");
        s.session = from("198.51.100.9");
        assert!(shut(&s, 2222) && shut(&s, 5432) && !shut(&s, 22));
        s.session = from("192.0.2.9");
        assert!(!shut(&s, 5432));
        s.session = None;
        // a server without an IPv6 address has nothing open over IPv6
        s.interfaces = vec![iface("eth0", &["203.0.113.5/24", "fd00::5/64"], true)];
        s.loaded = filter("-P INPUT ACCEPT\n");
        assert!(!review(&s).iter().any(|x| x.key == "ipv6-open"));
        // fail2ban's drops alone are no firewall
        s.loaded = netfilter::parse_loaded(
            "@@ v4\n-P INPUT ACCEPT\n-N f2b-sshd\n-A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd\n-A f2b-sshd -s 192.0.2.9/32 -j REJECT\n-A f2b-sshd -j RETURN\n@@ end\n",
        );
        assert_eq!(s.backend(), Backend::None);
    }

    #[test]
    fn test_rule_order() {
        // denied first and allowed later: closed; the other way round: open, and the deny does nothing
        let s = with_rules(
            "22/tcp                     ALLOW IN    Anywhere\n80/tcp                     DENY IN     Anywhere\n80/tcp                     ALLOW IN    Anywhere                   # sq\nAnywhere                   DENY IN     198.51.100.7\n443/tcp                    DENY IN     198.51.100.7\n",
        );
        let u = s.ufw.as_ref().unwrap();
        assert!(!u.allows(80, "tcp") && u.allows(22, "tcp"));
        let f = review(&s);
        assert!(!find(&f, "open to everyone:").message.contains("80/tcp"));
        find(&f, "blocked by ufw: 80/tcp (nginx)");
        find(&f, "\"80/tcp ALLOW IN Anywhere\" opens nothing");
        let late = find(&f, "\"Anywhere DENY IN 198.51.100.7\" comes too late: an earlier rule lets 198.51.100.7 in to 22/tcp already");
        assert_eq!((late.level, late.key.as_str()), (Level::Warn, "late-deny:Anywhere-DENY-IN-198.51.100.7"));
        assert_eq!(late.fix.as_deref(), Some("sudo ufw delete deny from 198.51.100.7 && sudo ufw prepend deny from 198.51.100.7"));
        assert!(!f.iter().any(|x| x.message.contains("443/tcp DENY")), "nothing lets it in to 443");
        // the usual closing rule, and one that takes the rest after a network was let in, are fine
        let s = with_rules(
            "22/tcp                     ALLOW IN    Anywhere\n5432/tcp                   ALLOW IN    10.0.0.0/8\n5432/tcp                   DENY IN     Anywhere\nAnywhere                   DENY IN     Anywhere\n",
        );
        assert!(useless_rules(&s, s.ufw.as_ref().unwrap(), &public_ports(&s.listeners)).is_empty());
        // the same port opened and then closed for everyone
        let s = with_rules(
            "5432/tcp                   ALLOW IN    Anywhere\n5432/tcp                   DENY IN     Anywhere                   # old\n",
        );
        find(&review(&s), "comes too late: an earlier rule lets everybody in to 5432/tcp already");
        // the first rule that decides also gives the reason
        assert_eq!(s.ufw.as_ref().unwrap().reason(5432, "tcp", false), None);
        // `ufw allow 80/tcp` changes the deny rule in place
        assert!(
            plan_commands(&with_rules("80/tcp                     DENY IN     Anywhere\n"), &["80/tcp".into()], &SshWish::default())
                .warnings
                .is_empty()
        );
        // behind a wider deny it opens nothing, and the plan says so
        let p = plan_ports(&ufw("70:90/tcp                  DENY IN     Anywhere\n"), &["80/tcp".into()], &[], None, &[]);
        assert!(p.warnings[0].starts_with("80/tcp stays closed: the rule \"70:90/tcp DENY IN Anywhere\" comes first"), "{:?}", p);
        // the rule that closes it, not one that refuses a single address
        let listed = "Anywhere                   DENY IN     198.51.100.8\n8080                       DENY IN     Anywhere\n";
        let p = plan_commands(&with_rules(listed), &["8080/tcp".into()], &SshWish::default());
        assert!(p.warnings[0].starts_with("8080/tcp stays closed: the rule \"8080 DENY IN Anywhere\" comes first"), "{:?}", p);
    }

    #[test]
    fn test_review_docker_warning() {
        let mut s = state(Some(UFW));
        s.docker = true;
        assert!(review(&s).iter().any(|x| x.level == Level::Info && x.message.starts_with("Docker installed: a port it publishes")));
        s.listeners.push(listen("tcp", "0.0.0.0", 8081, "docker-proxy"));
        s.listeners.push(listen("tcp", "::", 8081, "docker-proxy"));
        s.listeners.push(listen("tcp", "203.0.113.5", 9000, "docker-proxy"));
        let f = review(&s);
        let docker = f.iter().find(|x| x.message == "open to everyone through Docker, past ufw: 8081/tcp").unwrap();
        assert_eq!((docker.level, docker.key.as_str()), (Level::Warn, "docker-port:8081/tcp"));
        assert!(docker.details.iter().any(|d| d.contains("sq linux docker update --bind local")), "{:?}", docker.details);
        assert_eq!(find(&f, "past ufw: 9000/tcp").key, "docker-port:9000/tcp", "one finding per port");
        // ufw has no rule for 8081, but it isn't "blocked by ufw"
        assert!(!f.iter().any(|x| x.message.starts_with("blocked by ufw") && x.message.contains("8081")), "{:?}", f);
        let show = render_show(&s);
        let row = show.lines().find(|l| l.contains("8081/tcp") && l.contains("docker-proxy")).unwrap();
        assert!(row.contains("open (Docker, not filtered by ufw)") && !row.contains("blocked"), "{}", row);
        assert!(show.contains("8081/tcp, 9000/tcp published to everyone, past ufw"), "{}", show);

        // Podman as root does the same, with or without a `docker` command; its ports are held by conmon
        let mut s = state(Some(UFW));
        s.listeners.push(listen("tcp", "0.0.0.0", 8096, "conmon"));
        for docker in [false, true] {
            s.docker = docker;
            // the `docker` command talks to the rootless Podman of this user
            s.docker_iptables_off = false;
            let f = review(&s);
            let podman = find(&f, "open to everyone through Podman, past ufw: 8096/tcp");
            assert_eq!(podman.key, "docker-port:8096/tcp");
            let text = podman.details.join("\n");
            assert!(!text.contains("DOCKER-USER") && !text.contains("--bind") && !text.contains("Docker sends"), "{}", text);
            assert_eq!(text.contains("sq linux accept firewall:docker-port:8096/tcp"), !docker, "{}", text);
            assert!(!f.iter().any(|x| x.message.starts_with("blocked by ufw") && x.message.contains("8096")), "{:?}", f);
            let show = render_show(&s);
            assert!(show.contains("open (Podman, not filtered by ufw)") && show.contains("8096/tcp published to everyone"), "{}", show);
            assert!(super::super::finding::plain(&show).lines().any(|l| l.trim_start().starts_with("podman ")), "{}", show);
        }
    }

    #[test]
    fn test_port_questions() {
        let mut s = state(Some(UFW));
        s.listeners = vec![
            listen("tcp", "0.0.0.0", 22, "sshd"),
            listen("tcp", "0.0.0.0", 80, "caddy"),
            listen("tcp", "0.0.0.0", 8080, "api"),
            listen("tcp", "0.0.0.0", 9000, "node"),
            listen("udp", "203.0.113.5", 5060, "sip"),
            listen("tcp", "0.0.0.0", 5244, "docker-proxy"),
            listen("tcp", "127.0.0.1", 5432, "postgres"),
            listen("udp", "10.0.0.5%ens3", 68, "systemd-network"),
        ];
        let q = port_questions(&s);
        let ports = |v: &[PortQuestion]| v.iter().map(|q| q.port.clone()).collect::<Vec<_>>();
        assert_eq!(ports(&q.keep), vec!["8080/tcp"], "the rules sq manages");
        assert_eq!(ports(&q.open), vec!["5060/udp", "9000/tcp"], "SSH, allowed, Docker's, DHCP and loopback listeners aren't asked");
        let node = q.open[1].spec();
        assert_eq!((node.default.as_str(), node.ask), ("no", "open 9000/tcp to everyone?"));
        assert!(node.now.contains("blocked · node listens on all interfaces"), "{}", node.now);
        // a port on one address, and UDP: no SSH tunnel carries it
        assert_eq!(q.open[0].now, "blocked · sip listens on 203.0.113.5");
        assert!(!q.open[0].advice.contains("ssh -L"), "{}", q.open[0].advice);
        let api = q.keep[0].spec();
        assert!(api.now.starts_with("open to everyone · api listens"), "{}", api.now);
        // 80 is open through `80,443/tcp`, a rule sq leaves alone: asking "keep it?" would promise what a no can't do
        assert_eq!(q.notes.len(), 1, "{:?}", q.notes);
        assert!(q.notes[0].starts_with("80/tcp stays open through the rule \"80,443/tcp\", which sq leaves alone"), "{}", q.notes[0]);

        // ufw active and a web server that nothing lets in: blocked on purpose until asked for, never opened by default
        let mut s = with_rules("22/tcp                     ALLOW IN    Anywhere\n");
        s.listeners = vec![
            listen("tcp", "0.0.0.0", 80, "nginx"),
            listen("tcp", "0.0.0.0", 5432, "postgres"),
            listen("tcp", "0.0.0.0", 8095, "dockerd"),
            listen("tcp", "0.0.0.0", 2375, "dockerd"),
        ];
        assert_eq!(default_allow(&s), "-");
        let q = port_questions(&s);
        assert!(q.keep.is_empty());
        // dockerd holds 8095 for a container (userland proxy off): not ufw's to open. Its API port 2375 is.
        assert_eq!(ports(&q.open), vec!["80/tcp", "2375/tcp", "5432/tcp"]);
        assert!(q.open.iter().all(|q| !q.default_yes && q.was == "blocked"));
        assert!(q.open[0].advice.starts_with("yes (y) for a public website"), "{}", q.open[0].advice);
        assert!(q.open[1].advice.contains("this is the Docker API without TLS"), "{}", q.open[1].advice);
        assert!(q.open[2].advice.starts_with("no (n): this is a database, a common target"), "{}", q.open[2].advice);
        assert!(cmds(&s, &[], None, None).is_empty(), "-y on an active firewall opens nothing new");

        // no firewall yet: everything is reachable today, and the questions say so
        let mut s = FwState {
            ufw_installed: true,
            ufw: Some(parse_ufw_status("Status: inactive\n")),
            loaded: Some(Filter::default()),
            listeners: s.listeners,
            ..Default::default()
        };
        assert_eq!(default_allow(&s), "80/tcp", "a web server stays reachable when the firewall is turned on");
        let q = port_questions(&s);
        let web = q.keep[0].spec();
        assert_eq!((web.default.as_str(), web.ask, q.keep[0].was), ("yes", "keep 80/tcp open to everyone?", "reachable"));
        assert_eq!(web.now, "reachable: no firewall is active · nginx listens");
        let db = q.open.iter().find(|q| q.port == "5432/tcp").unwrap();
        assert_eq!((db.was, db.default_yes, db.ask.as_str()), ("reachable", false, "keep 5432/tcp reachable for everyone?"));
        assert!(db.now.starts_with("reachable: no firewall is active · postgres listens"), "{}", db.now);
        assert!(db.breaks.starts_with("no: clients outside this server lose postgres on this port once ufw is on"), "{}", db.breaks);
        // a rule stored in an inactive ufw
        s.ufw.as_mut().unwrap().rules = parse_ufw_added("ufw allow 8443/tcp\nufw allow 'Nginx Full'\n");
        let q = port_questions(&s);
        assert_eq!(ports(&q.keep), vec!["8443/tcp"]);
        // nothing listens on 8443: nothing is "reachable" there, the stored rule is all there is
        assert_eq!(q.keep[0].now, "no firewall is active (a ufw rule for it is stored) · nothing listens on it now");
        assert_eq!(q.keep[0].was, "open");
        assert!(q.notes[0].starts_with("80/tcp stays open through the rule \"Nginx Full\""), "{:?}", q.notes);
    }

    #[test]
    fn test_questions_worth_asking() {
        // a rule for both protocols knows its listener; the rule `22` is SSH's
        let mut s = with_rules("22                         ALLOW IN    Anywhere\n53                         ALLOW IN    Anywhere\n");
        s.listeners = vec![listen("udp", "0.0.0.0", 53, "dnsmasq")];
        let q = port_questions(&s);
        assert_eq!((q.keep.len(), q.keep[0].now.as_str()), (1, "open to everyone · dnsmasq listens"));
        assert!(cmds(&s, &["53"], None, None).is_empty(), "SSH's rule for both protocols stays");
        // eleven random ports of one program: one line instead of eleven questions; a fixed one is asked
        let mut s = tailscale_state();
        s.listeners.extend((0..11).map(|i| listen("udp", "*", 40000 + i * 7, "node")));
        s.listeners.push(listen("udp", "*", 51820, ""));
        s.listeners.push(listen("tcp", "172.17.0.1", 5433, "postgres"));
        let q = port_questions(&s);
        assert_eq!(q.open.iter().map(|q| q.port.as_str()).collect::<Vec<_>>(), ["5432/tcp", "51820/udp"]);
        let open = "41641/udp (tailscaled) stays open through the chain ts-input, which is asked before ufw: no rule of ufw's changes that";
        assert!(q.notes.iter().any(|n| n == open), "a no would promise what ufw can't do: {:?}", q.notes);
        assert!(
            q.notes.iter().any(|n| n.starts_with("node listens on 11 udp ports that it picks anew at every start (40000, …)")),
            "{:?}",
            q.notes
        );
        let ufw = s.ufw.clone().unwrap();
        let notes = q.inside_notes(&ufw, false);
        assert_eq!(
            notes,
            [
                "only on internal addresses: 5433/tcp (postgres) on 172.17.0.1. ufw's rules count there too. To let one of these \
                 networks in: sudo ufw allow in on <interface>",
                "only on internal addresses, and open there through the chain ts-input, which is asked before ufw: 443/tcp \
                 (tailscaled) on 100.101.102.103%tailscale0",
            ]
        );
        assert_eq!(q.inside_notes(&ufw, true), notes[1..], "what containers reach is asked about");
        let off = UfwStatus { active: false, ..ufw };
        assert!(q.inside_notes(&off, false)[0].contains("Once ufw is on, it closes them as well."));
    }

    #[test]
    fn test_boot_state_and_risky_ports() {
        // active now, but not after a reboot
        let mut s = state(Some(UFW));
        s.ufw_boot = Some(false);
        let f = review(&s);
        let boot = find(&f, "ufw is active now, but ufw.service is not enabled");
        assert_eq!((boot.level, boot.key.as_str(), boot.fix.as_deref()), (Level::Warn, "not-at-boot", Some("sudo systemctl enable ufw")));
        assert_eq!(cmds(&s, &["8080/tcp"], None, None), vec!["systemctl enable ufw"]);
        s.ufw_boot = Some(true);
        s.ufw_ipv6_off = true;
        assert!(review(&s).iter().any(|x| x.level == Level::Info && x.message.starts_with("ufw has IPV6=no")));

        // a database open to everyone is more than a note
        let open = format!("{}5432/tcp                   ALLOW IN    Anywhere\n", UFW);
        let f = review(&state(Some(&open)));
        let risky = find(&f, "5432/tcp (postgres) is a database and open to everyone");
        assert_eq!((risky.level, risky.key.as_str()), (Level::Fail, "open-service:5432/tcp"));
        assert_eq!(risky.fix.as_deref(), Some("sq linux firewall update --blocked 5432/tcp"));
        assert!(risky.details.iter().any(|d| d.contains("sudo ufw allow from <address> to any port <port> proto tcp")));
        assert_eq!(risky_service(8080, "node"), None);
        assert_eq!(risky_service(6380, "redis-server"), Some(("a cache", true)));
        assert_eq!(risky_service(9200, "node"), Some(("the port of a search index", false)), "only the port says so");
        assert_eq!(risky_service(2375, "dockerd"), Some(("the Docker API without TLS", true)));
        assert_eq!(risky_service(2376, "dockerd"), None, "the TLS port is how the API is meant to be exposed");

        // dockerd holds a published port itself when the userland proxy is off: open past ufw, not "blocked by ufw"
        let mut s = state(Some(UFW));
        s.docker = true;
        s.listeners.push(listen("tcp", "0.0.0.0", 8095, "dockerd"));
        s.listeners.push(listen("tcp", "0.0.0.0", 2377, "dockerd"));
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
        for port in [5244, 5245] {
            s.listeners.push(listen("tcp", "0.0.0.0", port, "docker-proxy"));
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
        let w = f.iter().find(|x| x.level == Level::Warn).expect("container warning");
        assert_eq!(w.message, "container alist publishes 5244/tcp to everyone (Docker's ports aren't filtered by ufw)");
        assert_eq!(w.owner, "docker", "the docker review reports the same finding");
        let d = w.details.join("\n");
        assert!(d.contains("/srv/alist/compose.yml line 4:") && d.contains("- 5244:5244 # sq-firewall-exception"), "{}", d);
        assert!(f.iter().any(|x| x.message == "why ufw doesn't apply to Docker's ports" && !x.details.is_empty()));
        assert!(f.iter().any(|x| x.level == Level::Info && x.message == "public on purpose (sq-firewall-exception): alist 5245"));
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
        assert_eq!(
            cmds(&fresh, &["80/tcp", "443/tcp"], None, None),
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
        // 80/tcp is already open via 80,443/tcp
        assert_eq!(cmds(&existing, &["80/tcp", "53"], None, None), vec!["ufw allow 53 comment 'sq'", "ufw delete allow 8080/tcp"]);
        assert!(cmds(&existing, &["8080/tcp"], None, None).is_empty(), "SSH keeps its limit");
        assert!(cmds(&existing, &["8080/tcp"], Some("limit"), None).is_empty());
        assert_eq!(cmds(&existing, &["8080/tcp"], Some("allow"), None), vec!["ufw allow 22/tcp comment 'sq: ssh'"]);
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
";

    #[test]
    fn test_plan_ports_touches_only_the_ports_named() {
        let u = dual(parse_ufw_status(UFW_PORTS));
        let allow = |a: &str| plan_ports(&u, &expand_ports(a).unwrap(), &[], None, &[]);
        let block = |b: &str| plan_ports(&u, &[], &expand_ports(b).unwrap(), None, &[]);

        // the user's case: 443/tcp is already open, nothing else (65056/tcp) is deleted
        assert_eq!(allow("443/tcp"), Plan { notes: vec!["443/tcp is already open to everyone".into()], ..Default::default() });
        // a bare port opens tcp and udp
        assert_eq!(allow("8443").cmds, vec!["ufw allow 8443/tcp comment 'sq'", "ufw allow 8443/udp comment 'sq'"]);
        // a deny rule for the port goes first: ufw uses the first rule that matches
        assert_eq!(allow("8080/tcp").cmds, vec!["ufw delete deny 8080/tcp", "ufw allow 8080/tcp comment 'sq'"]);

        // blocking deletes only that port's simple rules
        assert_eq!(block("65056/tcp"), Plan { cmds: vec!["ufw delete allow 65056/tcp".into()], ..Default::default() });
        // a rule for both protocols that covers only the one named is written again for the other
        assert_eq!(block("53/udp").cmds, vec!["ufw delete allow 53", "ufw allow 53/tcp comment 'dns'"]);
        assert_eq!(block("53").cmds, vec!["ufw delete allow 53"]);
        // a port kept open by a rule sq doesn't edit is reported as not reached
        let p = block("443/tcp");
        assert_eq!(p.cmds, vec!["ufw delete allow 443/tcp"]);
        assert!(p.warnings[0].starts_with("443/tcp stays open through the rule 80,443/tcp"), "{:?}", p);
        // nothing opens it: already blocked; rules for some addresses stay and are named
        let p = block("5432/tcp");
        assert!(p.cmds.is_empty() && p.warnings.is_empty());
        assert_eq!(
            p.notes,
            vec![
                "5432/tcp is already blocked (no rule opens it, and ufw denies incoming by default)",
                "5432/tcp stays allowed from 10.0.0.0/8: those rules are kept"
            ]
        );
        // both at once
        let p = plan_ports(&u, &expand_ports("9000/tcp").unwrap(), &expand_ports("65056/tcp").unwrap(), None, &[]);
        assert_eq!(p.cmds, vec!["ufw delete allow 65056/tcp", "ufw allow 9000/tcp comment 'sq'"]);
    }

    #[test]
    fn test_plan_ports_with_ranges() {
        let u = ufw("6000:6100/tcp              ALLOW IN    Anywhere\n6005/udp                   ALLOW IN    Anywhere\n");
        let plan = |a: &str, b: &str| {
            let list = |v: &str| if v.is_empty() { Vec::new() } else { expand_ports(v).unwrap() };
            plan_ports(&u, &list(a), &list(b), None, &[])
        };
        // a port inside a wider range, and a range inside it: not closed by deleting nothing
        for blocked in ["6005/tcp", "6000:6007/tcp"] {
            let p = plan("", blocked);
            assert!(p.cmds.is_empty() && p.notes.is_empty(), "{:?}", p);
            assert!(p.warnings[0].starts_with(&format!("{} stays open through the rule 6000:6100/tcp", blocked)), "{:?}", p);
        }
        assert_eq!(plan("", "6000:6100/tcp"), Plan { cmds: vec!["ufw delete allow 6000:6100/tcp".into()], ..Default::default() });
        // a range that is open only in part is not "already open"
        assert_eq!(plan("6000:6200/tcp", "").cmds, vec!["ufw allow 6000:6200/tcp comment 'sq'"]);
        assert!(plan("6010:6020/tcp", "").cmds.is_empty());
        // part of a range opened for UDP
        assert!(plan("", "6000:6007/udp").warnings[0].contains("through the rule 6005/udp"));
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
        let u = dual(parse_ufw_status(UFW_PORTS));
        let plan = |a: &str, b: &str, c: &str| {
            let list = |v: &str| if v.is_empty() { Vec::new() } else { expand_ports(v).unwrap() };
            plan_ports(&u, &list(a), &list(b), Some(c), &[])
        };
        // a new port: its rule carries the reason
        assert_eq!(plan("51820/udp", "", "wireguard").cmds, vec!["ufw allow 51820/udp comment 'sq: wireguard'"]);
        // an open port: ufw updates the comment in place
        assert_eq!(plan("443/tcp", "", "client API").cmds, vec!["ufw allow 443/tcp comment 'sq: client API'"]);
        assert_eq!(plan("22/tcp", "", "admins").cmds, vec!["ufw allow 22/tcp comment 'sq: admins'"]);
        // the same comment again: nothing to do
        let u2 =
            parse_ufw_status(&UFW_PORTS.replace("# sq\n80,443", "# sq: client API\n80,443").replacen("# sq\n", "# sq: client API\n", 1));
        assert!(plan_ports(&dual(u2.clone()), &["443/tcp".into()], &[], Some("client API"), &[]).cmds.is_empty());
        // there for IPv4 only: the other half is written
        assert_eq!(plan_ports(&u2, &["443/tcp".into()], &[], Some("client API"), &[]).cmds, ["ufw allow 443/tcp comment 'sq: client API'"]);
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
        assert!(p.warnings[0].contains("stays open through the rule 80,443/tcp"));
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
        let p = plan_ports(&u, &[], &expand_ports("3000/tcp").unwrap(), None, &[]);
        assert_eq!(p.cmds, vec!["ufw delete allow 3000/tcp", "ufw deny 3000/tcp comment 'sq: blocked'"]);
        assert!(p.warnings.is_empty(), "{:?}", p);
    }

    #[test]
    fn test_plan_never_skips_a_port_covered_by_a_rule_it_deletes() {
        let s = with_rules(
            "22/tcp                     ALLOW IN    Anywhere\n53/tcp                     ALLOW IN    Anywhere\n53/udp                     ALLOW IN    Anywhere\n6000:6007/tcp              ALLOW IN    Anywhere\n",
        );
        // "53" (tcp + udp) was covered by 53/tcp + 53/udp, which are deleted because they're not in the list
        assert_eq!(
            cmds(&s, &["53"], None, None),
            vec!["ufw allow 53 comment 'sq'", "ufw delete allow 53/tcp", "ufw delete allow 53/udp", "ufw delete allow 6000:6007/tcp"]
        );
        // a port inside a range that is deleted must be added on its own
        assert_eq!(
            cmds(&s, &["6001/tcp", "53/tcp", "53/udp"], None, None),
            vec!["ufw allow 6001/tcp comment 'sq'", "ufw delete allow 6000:6007/tcp"]
        );
        // a range that stays covers a port inside it
        assert!(cmds(&s, &["6000:6007/tcp", "6001/tcp", "53/tcp", "53/udp"], None, None).is_empty());
    }

    #[test]
    fn test_default_policies_kept_when_deliberate() {
        let ufw = "Status: active\nDefault: reject (incoming), deny (outgoing), disabled (routed)\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW IN    Anywhere\n";
        assert!(cmds(&state(Some(ufw)), &[], None, None).is_empty(), "reject incoming and deny outgoing are left alone");
        let ufw = ufw.replace("reject (incoming)", "allow (incoming)");
        assert_eq!(cmds(&state(Some(&ufw)), &[], None, None), vec!["ufw default deny incoming"]);
        assert_eq!(review(&state(Some(&ufw)))[0].key, "default-allow");
    }

    #[test]
    fn test_interface_rules_are_not_open_to_everyone() {
        // a whole interface trusted (`ufw allow in on wg0`)
        let mut s = with_rules("Anywhere on wg0            ALLOW IN    Anywhere\n80/tcp on eth0             ALLOW IN    Anywhere\n");
        let u = s.ufw.as_ref().unwrap();
        assert!(!u.allows(22, "tcp") && !u.allows(80, "tcp"));
        assert_eq!(u.ssh_from(&[22]).to_string(), "wg0");
        s.interfaces = vec![iface("eth0", &["203.0.113.5/24"], true), iface("wg0", &["10.8.0.1/24"], false)];
        let f = review(&s);
        // SSH through a VPN only is a choice, not a mistake
        assert_eq!(find(&f, "SSH port 22/tcp is open only on wg0: logins from anywhere else are blocked").level, Level::Info);
        find(&f, "every port is open to everybody on wg0");
        find(&f, "blocked by ufw for everybody else: 22/tcp (sshd), 5432/tcp (postgres)");
        assert!(render_show(&s).contains("only on wg0"));
        // a rule for the interface to the internet is one for everyone
        find(&f, "open to everyone: 80/tcp (nginx)");
        s.ufw.as_mut().unwrap().outside = "eth0".into();
        assert!(s.ufw.as_ref().unwrap().allows(80, "tcp"));

        // a bridge of containers is not where anybody meant to log in from
        let mut s = with_rules("Anywhere on lxdbr0         ALLOW IN    Anywhere\n");
        s.interfaces = vec![iface("eth0", &["203.0.113.5/24"], true), iface("lxdbr0", &["10.77.0.1/24"], false)];
        let f = review(&s);
        let shut = find(&f, "SSH port 22/tcp is open only on lxdbr0 (this server's containers)");
        assert_eq!((shut.level, shut.fix.as_deref()), (Level::Warn, Some("sq linux firewall update --ssh-from anyone")));

        // SSH placed on a VPN with a port rule: reported, and an update leaves it there
        let rules = "22/tcp on wg0              ALLOW IN    10.8.0.0/24\n22/tcp (v6) on wg0         ALLOW IN    Anywhere (v6)\n";
        let mut s = with_rules(rules);
        s.interfaces = vec![iface("eth0", &["203.0.113.5/24"], true), iface("wg0", &["10.8.0.1/24", "fd00:8::1/64"], false)];
        let f = review(&s);
        find(&f, "SSH port 22/tcp is open only from 10.8.0.0/24 on wg0, on wg0: logins from anywhere else are blocked");
        assert!(!f.iter().any(|x| x.message.starts_with("blocked by ufw") && x.message.contains("22/tcp")), "{:?}", f);
        let last = s.ufw.as_ref().unwrap().rules.last().unwrap().clone();
        assert!(last.v6 && last.to == "22/tcp on wg0", "{:?}", last);
        assert!(render_show(&s).contains("22/tcp (v6) on wg0"));
        assert!(cmds(&s, &[], None, None).is_empty());
    }

    #[test]
    fn test_app_profile_rules_in_status_verbose() {
        let status = "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n\nTo                         Action      From\n--                         ------      ----\n22/tcp (OpenSSH)           ALLOW IN    Anywhere\n80,443/tcp (Nginx Full)    ALLOW IN    Anywhere\n22/tcp (OpenSSH (v6))      ALLOW IN    Anywhere (v6)\n";
        let u = parse_ufw_status(status);
        assert_eq!(u.rules.len(), 3, "{:?}", u.rules);
        assert!(u.rules[2].v6 && u.rules[2].to == "22/tcp (OpenSSH)", "{:?}", u.rules[2]);
        assert!(u.allows(22, "tcp") && u.allows(80, "tcp") && u.allows(443, "tcp") && !u.allows(22, "udp"));
        assert!(u.managed_rules().is_empty(), "app rules are not simple port rules sq manages");
        let s = state(Some(status));
        assert!(!review(&s).iter().any(|x| x.message.starts_with("SSH port")));
        assert!(cmds(&s, &[], None, None).is_empty(), "the profile opens SSH: no second rule");
        // changed in its own words, so it stays where it is
        assert_eq!(cmds(&s, &[], Some("limit"), None), vec!["ufw limit OpenSSH comment 'sq: ssh'"]);
    }

    #[test]
    fn test_ssh_from_some_places_only() {
        let rules = "22/tcp                     ALLOW IN    203.0.113.5\n22/tcp on wg0              ALLOW IN    10.8.0.0/24\n";
        let s = with_rules(rules);
        let u = s.ufw.as_ref().unwrap();
        assert!(!u.allows(22, "tcp"));
        assert_eq!(u.restricted_to(22, "tcp"), vec!["from 203.0.113.5", "from 10.8.0.0/24 on interface wg0"]);
        let f = review(&s);
        assert_eq!(find(&f, "SSH port 22/tcp is open only from 203.0.113.5").level, Level::Info);
        assert!(!f.iter().any(|x| x.level == Level::Fail && x.key.starts_with("ssh")), "{:?}", f);
        // no update opens it to everyone by itself; `--ssh limit` changes the rules that are there
        assert_eq!(u.ssh_from(&[22]).to_string(), "203.0.113.5,10.8.0.0/24@wg0");
        assert!(cmds(&s, &[], None, None).is_empty());
        assert_eq!(
            cmds(&s, &[], Some("limit"), None),
            vec![
                "ufw limit from 203.0.113.5 to any port 22 proto tcp comment 'sq: ssh'",
                "ufw limit in on wg0 from 10.8.0.0/24 to any port 22 proto tcp comment 'sq: ssh'"
            ]
        );
        assert_eq!(cmds(&s, &[], None, Some("anyone")), vec!["ufw allow 22/tcp comment 'sq: ssh'"], "rules sq didn't write stay");

        // the whole server trusts an address (`ufw allow from <address>`): that is a way in, no matter how it is written
        let s = with_rules("Anywhere                   ALLOW IN    203.0.113.5\n");
        let f = review(&s);
        find(&f, "SSH port 22/tcp is open only from 203.0.113.5: logins from anywhere else are blocked");
        find(&f, "every port is open to 203.0.113.5");
        assert!(cmds(&s, &[], None, None).is_empty(), "it used to be opened to everyone here");

        // from everyone to a VPN and one address: new rules first, then the open one goes
        let open = with_rules("22/tcp                     LIMIT IN    Anywhere                   # sq: ssh\n");
        assert_eq!(
            cmds(&open, &[], None, Some("tailscale0,203.0.113.7")),
            vec![
                "ufw limit in on tailscale0 to any port 22 proto tcp comment 'sq: ssh'",
                "ufw limit from 203.0.113.7 to any port 22 proto tcp comment 'sq: ssh'",
                "ufw delete limit 22/tcp"
            ]
        );
        // and another list later: sq takes back only its own rules
        let sq = with_rules(
            "22/tcp                     ALLOW IN    203.0.113.7                # sq: ssh\n22/tcp                     ALLOW IN    198.51.100.1\n",
        );
        let wish = SshWish { from: Some(SshFrom::Only(places("192.0.2.1"))), verb: None };
        let p = plan_commands(&sq, &[], &wish);
        assert_eq!(
            p.cmds,
            vec![
                "ufw allow from 192.0.2.1 to any port 22 proto tcp comment 'sq: ssh'",
                "ufw delete allow from 203.0.113.7 to any port 22 proto tcp"
            ]
        );
        assert!(
            p.notes[0].starts_with(
                "SSH also stays open from 198.51.100.1, by a rule sq didn't write (remove it: sudo ufw delete allow from 198.51.100.1"
            ),
            "{:?}",
            p.notes
        );
        // a new SSH port is opened to the same places, never to more
        assert_eq!(new_port_rules(sq.ufw.as_ref().unwrap(), &[], &[22], 2222).len(), 2);
        assert_eq!(new_port_rules(open.ufw.as_ref().unwrap(), &[], &[22], 2222), vec!["ufw limit 2222/tcp comment 'sq: ssh'"]);
        assert!(new_port_rules(s.ufw.as_ref().unwrap(), &[], &[22], 2222).is_empty(), "the address reaches every port already");
        assert_eq!(new_port_rules(&UfwStatus::default(), &[], &[22], 2222), vec!["ufw allow 2222/tcp comment 'sq: ssh'"]);
    }

    #[test]
    fn test_plan_is_checked_before_it_runs() {
        let session = |client: &str, iface: &str| {
            Some(Session { client: client.parse().unwrap(), server: "203.0.113.5".parse().unwrap(), port: 22, iface: iface.into() })
        };
        let check = |s: &FwState, from: Option<&str>| {
            let from = from.map(|f| SshFrom::Only(places(f)));
            let plan = plan_commands(s, &[], &SshWish { from: from.clone(), verb: None });
            check_ssh(s, &simulate(s.ufw.as_ref().unwrap(), &plan.cmds), from.as_ref())
        };
        let mut s = with_rules("22/tcp                     ALLOW IN    Anywhere                   # sq: ssh\n");
        s.interfaces = vec![iface("eth0", &["203.0.113.5/24"], true), iface("tailscale0", &["100.101.102.103/32"], false)];
        s.session = session("198.51.100.9", "eth0");
        assert!(check(&s, None).is_ok() && check(&s, Some("198.51.100.0/24")).is_ok());
        let why = check(&s, Some("192.0.2.1")).unwrap_err();
        assert!(why.contains("you are connected from 198.51.100.9") && why.contains("--ssh-from 192.0.2.1,198.51.100.9"), "{}", why);
        assert!(check(&s, Some("tailscale0")).is_err(), "connected over the internet, not over the VPN");
        s.session = session("100.101.102.104", "tailscale0");
        assert!(check(&s, Some("tailscale0")).is_ok());
        // Tailscale's own chain lets this session in whatever ufw says
        s.loaded = netfilter::parse_iptables(&tailscale_rules("DROP"), false);
        assert!(check(&s, Some("192.0.2.1")).is_ok());
        // an inactive ufw whose stored rules would shut this session out
        let mut s = FwState {
            ufw_installed: true,
            ufw: Some(UfwStatus { rules: parse_ufw_added("ufw allow from 192.0.2.1 to any port 22 proto tcp\n"), ..Default::default() }),
            loaded: Some(Filter::default()),
            interfaces: s.interfaces.clone(),
            session: session("198.51.100.9", "eth0"),
            ..Default::default()
        };
        assert!(check(&s, None).unwrap_err().contains("--ssh-from 192.0.2.1,198.51.100.9"));
        s.session = None;
        assert!(check(&s, None).is_ok(), "from the console: one way in is enough");
        // another rule keeps SSH open: say which, instead of promising it is closed
        let mut s = with_rules(
            "22/tcp                     ALLOW IN    Anywhere\n20:30/tcp                  ALLOW IN    Anywhere\n22,80/tcp                  ALLOW IN    Anywhere\n",
        );
        s.session = session("192.0.2.1", "eth0");
        let why = check(&s, Some("192.0.2.1")).unwrap_err();
        assert!(why.contains("would stay open to everyone through the rule \"22,80/tcp ALLOW IN Anywhere\""), "{}", why);
    }

    #[test]
    fn test_simulated_commands() {
        let run = |rules: &str, cmds: &[&str]| simulate(&ufw(rules), &cmds.iter().map(|c| c.to_string()).collect::<Vec<_>>());
        let both = "22/tcp                     ALLOW IN    Anywhere\n";
        assert!(run(both, &["ufw delete allow 22/tcp"]).rules.is_empty(), "one command for IPv4 and IPv6");
        assert!(run(both, &["ufw limit 22/tcp comment 'sq: ssh'"]).rules.iter().all(|r| r.verb() == "limit" && r.comment == "sq: ssh"));
        assert_eq!(run(both, &["ufw delete allow OpenSSH"]).rules.len(), 2, "the profile and the port are different rules for ufw");
        // somebody gave the profile another port, or wrote one with several
        let profiles = "2222/tcp (OpenSSH)         ALLOW IN    Anywhere\n22/tcp (Two)               ALLOW IN    Anywhere\n80/tcp (Two)               ALLOW IN    Anywhere\n";
        let st = run(profiles, &["ufw limit OpenSSH", "ufw delete allow Two"]);
        assert_eq!(
            st.rules.iter().map(|r| format!("{} {}", r.verb(), r.to)).collect::<Vec<_>>(),
            ["limit 2222/tcp (OpenSSH)", "limit 2222/tcp (OpenSSH)"]
        );
        let st = run(
            "22/tcp (OpenSSH)           ALLOW IN    Anywhere\n",
            &["ufw delete allow OpenSSH", "ufw allow in on wg0 to any port 22 proto tcp comment 'sq: ssh'"],
        );
        assert_eq!((st.rules.len(), st.rules[0].to.as_str()), (2, "22/tcp on wg0"), "one for IPv4 and one for IPv6");
        let st = simulate(
            &UfwStatus::default(),
            &[
                "ufw default deny incoming".into(),
                "ufw default allow outgoing".into(),
                "ufw --force enable".into(),
                "systemctl enable ufw".into(),
            ],
        );
        assert!(st.active && st.incoming == "deny" && st.rules.is_empty(), "{:?}", st);
    }

    #[test]
    fn test_containers_that_use_this_server() {
        let mut s = tailscale_state();
        s.interfaces.push(iface("br-0123456789ab", &["172.18.0.1/16"], false));
        let networks = s.guest_networks();
        assert_eq!(
            networks.iter().map(|(i, n)| format!("{} {}", i, n)).collect::<Vec<_>>(),
            ["docker0 172.17.0.0/16", "br-0123456789ab 172.18.0.0/16"]
        );
        let ss = "0 0 172.18.0.1:5432 172.18.0.5:41822\n0 0 [::ffff:172.17.0.1]:80 [::ffff:172.17.0.9]:50100\n0 0 172.18.0.1:39822 172.18.0.5:8080\n0 0 10.0.0.5:22 198.51.100.9:50222\n";
        assert_eq!(
            guest_connections(ss, &networks, &s.listeners),
            ["5432/tcp (postgres)", "80/tcp (nginx)"],
            "only connections to services of this server"
        );
        let status = ufw("22/tcp                     ALLOW IN    Anywhere\nAnywhere on docker0        ALLOW IN    Anywhere\n");
        assert_eq!(
            guest_rules(&s, &status, &networks, true),
            ["ufw allow from 172.18.0.0/16 comment 'sq: containers'"],
            "docker0 is let in already"
        );
        let own = ufw("Anywhere                   ALLOW IN    172.18.0.0/16              # sq: containers\n");
        assert_eq!(guest_rules(&s, &own, &networks, false), ["ufw delete allow from 172.18.0.0/16"]);
        // such a rule counts on every interface: its place is named once
        let mut s = with_rules(
            "22/tcp                     ALLOW IN    Anywhere\nAnywhere                   ALLOW IN    172.17.0.0/16              # sq: containers\n",
        );
        s.interfaces = vec![iface("ens3", &["10.0.0.5/32"], true), iface("docker0", &["172.17.0.1/16"], false)];
        s.ufw.as_mut().unwrap().outside = "ens3".into();
        let show = super::super::finding::plain(&render_show(&s));
        assert!(show.lines().any(|l| l.contains("5432/tcp") && l.trim_end().ends_with("only from 172.17.0.0/16")), "{}", show);
        assert!(show.lines().any(|l| l.contains("every port") && l.trim_end().ends_with("open to 172.17.0.0/16")), "{}", show);
        assert_eq!(
            parse_removals("Inst ufw (0.36.2-9)\nRemv iptables-persistent [1.0.23]\nRemv netfilter-persistent [1.0.23]\n"),
            ["iptables-persistent", "netfilter-persistent"]
        );
    }

    #[test]
    fn test_long_to_column() {
        let u = ufw(
            "Anywhere (v6) on tailscale0 ALLOW IN    Anywhere (v6)\n51820:51830/udp on enp0s31f6 LIMIT IN    Anywhere                   # vpn\n",
        );
        assert_eq!((u.rules[0].to.as_str(), u.rules[0].action.as_str(), u.rules[0].v6), ("Anywhere on tailscale0", "ALLOW IN", true));
        assert_eq!(
            (u.rules[1].to.as_str(), u.rules[1].action.as_str(), u.rules[1].comment.as_str()),
            ("51820:51830/udp on enp0s31f6", "LIMIT IN", "vpn")
        );
    }

    #[test]
    fn test_rule_of_tuple() {
        let rule = |line: &str| rule_of_tuple(line);
        assert_eq!(
            rule("-### tuple ### allow tcp 2222 0.0.0.0/0 any 0.0.0.0/0 in comment=73713a20737368").as_deref(),
            Some("allow 2222/tcp (sq: ssh)")
        );
        assert_eq!(rule("+### tuple ### limit any 443 ::/0 any ::/0 in").as_deref(), Some("limit 443"));
        assert_eq!(
            rule("### tuple ### allow tcp 22 0.0.0.0/0 any 10.8.0.0/24 in_wg0").as_deref(),
            Some("allow 22/tcp on wg0 from 10.8.0.0/24")
        );
        assert_eq!(
            rule("### tuple ### allow any any 0.0.0.0/0 any 172.17.0.0/16 in").as_deref(),
            Some("allow everything from 172.17.0.0/16")
        );
        assert_eq!(rule("### tuple ### deny udp any 10.0.0.5 53 0.0.0.0/0 in").as_deref(), Some("deny proto udp to 10.0.0.5 port 53"));
        assert_eq!(
            rule("### tuple ### allow tcp 80 0.0.0.0/0 any 0.0.0.0/0 Nginx%20HTTP - in").as_deref().map(|r| r.contains("Nginx")),
            Some(true)
        );
        assert_eq!(rule("-A ufw-user-input -p tcp --dport 2222 -j ACCEPT"), None);
        assert_eq!(rule("### tuple ### allow tcp 1 ::/0 any ::/0 in comment=zz").as_deref(), Some("allow 1/tcp"));
    }

    #[test]
    fn test_parse_ufw_added_while_inactive() {
        let out = "Added user rules (see 'ufw status' for running firewall):\nufw limit 22/tcp comment 'sq: ssh'\nufw allow in 8080/tcp\nufw allow from 10.0.0.0/8 to any port 5432\n";
        let rules = parse_ufw_added(out);
        assert_eq!(rules.len(), 3);
        assert_eq!((rules[2].to.as_str(), rules[2].from.as_str(), rules[2].both), ("5432", "10.0.0.0/8", false));
        assert!(rules[0].both, "one line for IPv4 and IPv6");
        let vpn = parse_ufw_added(
            "ufw allow in on wg0 to any port 22 proto tcp\nufw allow from 1.2.3.4 port 53 to any port 5353 proto udp\nufw allow in on wg0\nufw allow to 10.0.0.5 port 80\nufw allow to any proto esp\nufw allow in on wg0 from 10.8.0.0/24 to any port 22 proto tcp\n",
        );
        assert_eq!((vpn[0].to.as_str(), vpn[0].from.as_str()), ("22/tcp on wg0", "Anywhere"));
        assert_eq!((vpn[1].to.as_str(), vpn[1].from.as_str()), ("5353/udp", "1.2.3.4 53/udp"));
        assert_eq!(vpn[2].to, "Anywhere on wg0");
        assert_eq!(vpn[3].to, "10.0.0.5 80", "at one address of this server");
        assert_eq!(vpn[4].to, "Anywhere/esp", "a protocol without a port is not 'every port'");
        assert_eq!((vpn[5].to.as_str(), vpn[5].from.as_str()), ("22/tcp on wg0", "10.8.0.0/24"));
        let st = UfwStatus { active: false, rules: vpn, ..Default::default() };
        assert!(!st.allows(5353, "udp") && !st.allows(80, "tcp") && !st.allows(22, "tcp"));
        assert_eq!((rules[0].to.as_str(), rules[0].action.as_str(), rules[0].comment.as_str()), ("22/tcp", "LIMIT IN", "sq: ssh"));
        assert_eq!(rules[1].to, "8080/tcp");
        assert!(!rules[2].is_open(), "address-restricted rule is not open to everyone");
        let st = UfwStatus { active: false, rules, ..Default::default() };
        assert_eq!(managed(&st), ["limit 22/tcp", "allow 8080/tcp"]);
    }

    /// `ufw status` prints a rule in its own way: (command, To, From, its own words again).
    const SHAPES: &[(&str, &str, &str, Option<&str>)] = &[
        ("ufw allow 22/tcp", "22/tcp", "Anywhere", Some("22/tcp")),
        ("ufw allow to any proto esp", "Anywhere/esp", "Anywhere/esp", Some("from any proto esp")),
        ("ufw deny from 10.0.0.0/8 proto tcp", "Anywhere", "10.0.0.0/8/tcp", Some("from 10.0.0.0/8 proto tcp")),
        ("ufw deny from 10.0.0.0/8 to 10.0.0.5 proto tcp", "10.0.0.5/tcp", "10.0.0.0/8/tcp", Some("from 10.0.0.0/8 to 10.0.0.5 proto tcp")),
        ("ufw allow to 10.0.0.5 proto gre", "10.0.0.5/gre", "Anywhere", Some("to 10.0.0.5 proto gre")),
        ("ufw allow to 10.0.0.5 app OpenSSH", "10.0.0.5 22/tcp (OpenSSH)", "Anywhere", Some("to 10.0.0.5 app OpenSSH")),
        ("ufw allow in on eth0 proto esp", "Anywhere/esp on eth0", "Anywhere/esp", Some("in on eth0 proto esp")),
        ("ufw limit from 10.0.0.0/8 port 20 to any port 22 proto tcp", "22/tcp", "10.0.0.0/8 20/tcp", None),
        ("ufw deny from any port 53", "Anywhere", "53", None),
        (
            "ufw allow in on wg0 from 10.8.0.0/24 to 10.0.0.5 port 5432 proto tcp",
            "10.0.0.5 5432/tcp on wg0",
            "10.8.0.0/24",
            Some("in on wg0 from 10.8.0.0/24 to 10.0.0.5 port 5432 proto tcp"),
        ),
        ("ufw allow 'Nginx Full'", "80,443/tcp (Nginx Full)", "Anywhere", Some("'Nginx Full'")),
    ];

    #[test]
    fn test_a_rule_reads_the_same_everywhere() {
        for (cmd, to, from, args) in SHAPES {
            let added = parse_ufw_added(cmd);
            let verb = cmd.split_whitespace().nth(1).unwrap();
            let shown = ufw(&format!("{:<26} {:<11} {}\n", to, format!("{} IN", verb.to_uppercase()), from)).rules;
            assert!(added.len() == 1 && added[0].same_match(&shown[0]) && added[0].verb() == shown[0].verb(), "{:?} {:?}", added, shown);
            for rule in [&added[0], &shown[0]] {
                assert_eq!(rule.words(None).as_deref(), *args, "{}", cmd);
                assert_eq!(rule.place().is_none(), args.is_none(), "whoever sends from a certain port is no place: {}", cmd);
            }
            if let Some(args) = args {
                assert!(parse_ufw_added(&format!("ufw deny {}", args))[0].same_match(&added[0]), "{}", args);
            }
        }
        // what it opens, asked at the packet
        let st = |cmd: &str| UfwStatus { incoming: "deny".into(), rules: parse_ufw_added(cmd), ..Default::default() };
        for cmd in ["ufw allow to any proto esp", "ufw allow to 10.0.0.5 port 22 proto tcp", "ufw allow from any port 53"] {
            assert!(!st(cmd).allows(22, "tcp"), "{}", cmd);
        }
        // a rule for one address of this server is no way in sq can name, but one is there
        assert_eq!(UfwStatus { active: true, ..st("ufw allow to 10.0.0.5 port 22 proto tcp") }.ssh_from(&[22]).to_string(), AS_IT_IS);
    }

    #[test]
    fn test_ufw_files_as_rules() {
        let v4 = "*filter\n### RULES ###\n\n### tuple ### allow_log tcp 22 0.0.0.0/0 any 10.8.0.0/24 in_wg0 comment=73713a20737368\n\
                  -A ufw-user-input -i wg0 -p tcp --dport 22 -s 10.8.0.0/24 -j ACCEPT\n\
                  ### tuple ### deny any 53 0.0.0.0/0 any 0.0.0.0/0 in\n### tuple ### allow tcp 80,443 0.0.0.0/0 any 0.0.0.0/0 Nginx%20Full - in\n\
                  ### tuple ### route:allow any any 0.0.0.0/0 any 0.0.0.0/0 in_wg0!out_eth0\n### tuple ### deny any any 0.0.0.0/0 any 0.0.0.0/0 out\n\
                  ### tuple ### limit any any 0.0.0.0/0 any 203.0.113.7 in\n### tuple ### allow esp any 0.0.0.0/0 any 0.0.0.0/0 in\n";
        let v6 = "### tuple ### deny any 53 ::/0 any ::/0 in\n### tuple ### allow tcp 2222 ::/0 any 2001:db8::/32 in\n";
        let st = filed_status([v4, v6], "IPV6=yes\nDEFAULT_INPUT_POLICY=\"REJECT\"\n", "# comment\nENABLED=yes\n");
        assert_eq!((st.active, st.incoming.as_str()), (true, "reject"));
        assert_eq!(
            st.rules.iter().map(|r| format!("{}{}", r.text(), if r.v6 { " v6" } else { "" })).collect::<Vec<_>>(),
            [
                "22/tcp on wg0 ALLOW IN 10.8.0.0/24 (log)",
                "53 DENY IN Anywhere",
                "80,443/tcp (Nginx Full) ALLOW IN Anywhere",
                "in on wg0 out on eth0 ALLOW FWD in on wg0 out on eth0",
                "Anywhere DENY OUT Anywhere",
                "Anywhere LIMIT IN 203.0.113.7",
                "Anywhere/esp ALLOW IN Anywhere/esp",
                "53 DENY IN Anywhere v6",
                "2222/tcp ALLOW IN 2001:db8::/32 v6"
            ]
        );
        assert_eq!(st.rules[0].comment, "sq: ssh");
        assert_eq!(st.rules[2].delete_cmd(&st).as_deref(), Some("ufw delete allow 'Nginx Full'"));
        assert_eq!((st.rules[7].from.as_str(), st.rules[7].both), ("Anywhere (v6)", false));
        // what sq writes for containers reads as `ufw status` prints it
        let route = |line: &str, v6: bool| filed_rule(line, v6).unwrap();
        let way_in =
            route("### tuple ### route:allow any any 0.0.0.0/0 any 0.0.0.0/0 in_lxdbr0 comment=73713a20636f6e7461696e657273", false);
        assert_eq!((way_in.to.as_str(), way_in.from.as_str(), way_in.comment.as_str()), ("Anywhere", "Anywhere on lxdbr0", GUEST_COMMENT));
        assert_eq!(way_in.delete_cmd(&st).as_deref(), Some("ufw route delete allow in on lxdbr0"));
        let six = route("### tuple ### route:allow any any ::/0 any ::/0 in_lxdbr0", true);
        assert_eq!((six.from.as_str(), six.same_match(&way_in)), ("Anywhere (v6) on lxdbr0", true));
        let half = UfwStatus { rules: vec![six], ..Default::default() };
        assert_eq!([false, true].map(|v6| half.routes("in", "lxdbr0", v6)), [false, true]);
        assert!(!filed_status([v4, v6], "", "ENABLED=no\n").active);
        assert_eq!(filed_status(["", ""], "DEFAULT_INPUT_POLICY=ACCEPT", "").incoming, "allow");
    }

    #[test]
    fn test_stored_rules_and_where_a_new_one_stands() {
        // ufw prints the rules about IPv6 addresses last, wherever they stand
        let rules = stored_rules("ufw allow 22/tcp\nufw deny from 2001:db8::/32\nufw allow from 2001:db8:1::/48\n");
        assert_eq!(rules.iter().map(UfwRule::verb).collect::<Vec<_>>(), ["deny", "allow", "allow"]);
        assert!(rules[0].v6 && rules[1].both);
        // `prepend` does nothing when a rule about the same is there, whatever that one does
        let run = |cmds: &[&str]| {
            let st = simulate(
                &ufw("22/tcp                     ALLOW IN    Anywhere\n"),
                &cmds.iter().map(|c| c.to_string()).collect::<Vec<_>>(),
            );
            st.rules.iter().filter(|r| !r.v6).map(UfwRule::text).collect::<Vec<_>>()
        };
        assert_eq!(run(&["ufw prepend deny 22/tcp"]), ["22/tcp ALLOW IN Anywhere"]);
        assert_eq!(run(&["ufw prepend deny from 198.51.100.7"]), ["Anywhere DENY IN 198.51.100.7", "22/tcp ALLOW IN Anywhere"]);
    }

    /// The office comes in as often as it likes, everybody else is slowed down.
    #[test]
    fn test_each_place_keeps_its_verb() {
        let office = "22/tcp                     ALLOW IN    203.0.113.0/24\n22/tcp                     LIMIT IN    Anywhere                   # sq: ssh\n";
        let other = "22/tcp                     LIMIT IN    203.0.113.0/24\n22/tcp                     ALLOW IN    Anywhere                   # sq: ssh\n";
        for rules in [office, other] {
            assert!(cmds(&with_rules(rules), &[], None, None).is_empty(), "{}", rules);
        }
        assert_eq!(
            new_port_rules(&ufw(office), &[], &[22], 2222),
            ["ufw allow from 203.0.113.0/24 to any port 2222 proto tcp comment 'sq: ssh'", "ufw limit 2222/tcp comment 'sq: ssh'"]
        );
        assert_eq!(new_port_rules(&ufw(other), &[], &[22], 2222).last().map(String::as_str), Some("ufw allow 2222/tcp comment 'sq: ssh'"));
        // `--ssh limit` is about everybody: the office's rule is one of its own
        assert!(cmds(&with_rules(office), &[], Some("limit"), None).is_empty());
    }

    #[test]
    fn test_ssh_from_places_that_a_rule_refuses() {
        let plan = |rules: &str, from: &str| {
            let s = with_rules(rules);
            let wish = SshWish { from: Some(if from == "anyone" { SshFrom::Anyone } else { SshFrom::Only(places(from)) }), verb: None };
            let plan = plan_commands(&s, &[], &wish);
            let after = simulate(s.ufw.as_ref().unwrap(), &plan.cmds);
            (plan.cmds, plan.warnings, after.ssh_from(&[22]).to_string())
        };
        // whatever refuses the place, about SSH or about more: its rule goes in front, and everybody else stays refused
        let opens = "ufw prepend allow from 203.0.113.7 to any port 22 proto tcp comment 'sq: ssh'";
        for (to, from) in [
            ("22/tcp", "Anywhere"),
            ("22", "Anywhere"),
            ("20:30/tcp", "Anywhere"),
            ("Anywhere", "Anywhere"),
            ("Anywhere", "203.0.113.0/24"),
            ("22/tcp", "203.0.113.0/24"),
        ] {
            let (cmds, warnings, after) = plan(&format!("{:<27}DENY IN     {}\n", to, from), "203.0.113.7");
            assert_eq!(cmds, [opens], "{} {}", to, from);
            assert_eq!((warnings.len(), after.as_str()), (0, "203.0.113.7"));
        }
        let (cmds, warnings, after) = plan("22/tcp                     REJECT IN   Anywhere                   # closed\n", "anyone");
        assert_eq!(cmds, ["ufw allow 22/tcp comment 'sq: ssh'"], "ufw turns the rule into this one");
        assert_eq!((warnings.len(), after.as_str()), (0, "anyone"));
        // one that refuses this very place goes, one that refuses somebody else stays
        for (deny, more) in [("22/tcp", None), ("22", Some("ufw delete deny from 203.0.113.7 to any port 22"))] {
            let rules = format!(
                "{:<27}DENY IN     203.0.113.7\n22/tcp                     DENY IN     198.51.100.0/24\n\
                 22/tcp                     LIMIT IN    Anywhere                   # sq: ssh\n",
                deny
            );
            let (cmds, warnings, after) = plan(&rules, "203.0.113.7");
            // (ufw turns a rule about the very same into the new one)
            let new = "from 203.0.113.7 to any port 22 proto tcp comment 'sq: ssh'";
            let mut want = match more {
                Some(delete) => vec![delete.to_string(), format!("ufw prepend limit {}", new)],
                None => vec![format!("ufw limit {}", new)],
            };
            want.push("ufw delete limit 22/tcp".into());
            assert_eq!(cmds, want);
            assert_eq!((warnings.len(), after.as_str()), (0, "203.0.113.7"));
        }
        // a rule that comes too late already: it keeps its verb and its reason
        let (cmds, warnings, _) = plan(
            "Anywhere                   DENY IN     203.0.113.0/24\n22/tcp                     LIMIT IN    203.0.113.7                # office\n",
            "203.0.113.7",
        );
        assert_eq!(
            cmds,
            [
                "ufw delete limit from 203.0.113.7 to any port 22 proto tcp",
                "ufw prepend limit from 203.0.113.7 to any port 22 proto tcp comment 'office'"
            ]
        );
        assert!(warnings.is_empty());
        // everybody is not put in front of a list of refused addresses: said, and the exit code is 1
        let (_, warnings, after) =
            plan("Anywhere                   DENY IN     198.51.100.7\nAnywhere                   DENY IN     Anywhere\n", "anyone");
        assert!(
            warnings[0].starts_with("SSH port 22/tcp stays closed: the rule \"Anywhere DENY IN Anywhere\" comes first"),
            "{:?}",
            warnings
        );
        assert_eq!(after, AS_IT_IS);
    }

    #[test]
    fn test_ssh_from_a_network_with_refused_addresses() {
        let plan = |rules: &str, from: &str| {
            let mut s = with_rules(rules);
            s.interfaces = vec![iface("eth0", &["203.0.113.5/24"], true), iface("wg0", &["10.8.0.1/24", "fd00:8::1/64"], false)];
            let plan = plan_commands(&s, &[], &SshWish { from: Some(SshFrom::Only(places(from))), verb: None });
            (plan.cmds, plan.notes, plan.warnings)
        };
        // one address of the network is refused on purpose: it stays refused, and that is said
        let one = "Anywhere                   DENY IN     198.51.100.8\n";
        let (cmds, notes, warnings) = plan(one, "198.51.100.0/24");
        assert_eq!(cmds, ["ufw allow from 198.51.100.0/24 to any port 22 proto tcp comment 'sq: ssh'"]);
        assert!(warnings.is_empty());
        assert_eq!(
            notes,
            ["SSH port 22/tcp is not open to all from 198.51.100.0/24: the rule \"Anywhere DENY IN 198.51.100.8\" comes first"]
        );
        // the whole network is refused, and this address by a rule of its own: a rule in front would let it in
        let (_, _, warnings) = plan(&format!("{}Anywhere                   DENY IN     198.51.0.0/16\n", one), "198.51.100.0/24");
        assert!(warnings[0].contains("stays closed from 198.51.100.0/24: the rule \"Anywhere DENY IN 198.51.0.0/16\""), "{:?}", warnings);
        // behind an interface it is about the addresses there, over IPv4 and IPv6
        let (cmds, notes, warnings) = plan("Anywhere                   DENY IN     10.0.0.0/8\n", "wg0");
        assert!(warnings.is_empty() && notes[0].starts_with("SSH port 22/tcp is not open to all on wg0"), "{:?} {:?}", notes, warnings);
        assert_eq!(cmds, ["ufw allow in on wg0 to any port 22 proto tcp comment 'sq: ssh'"]);
        let refused = "Anywhere                   DENY IN     10.0.0.0/8\nAnywhere                   DENY IN     fd00::/8\n";
        let (cmds, _, warnings) = plan(refused, "wg0");
        assert_eq!(cmds, ["ufw prepend allow in on wg0 to any port 22 proto tcp comment 'sq: ssh'"]);
        assert!(warnings.is_empty());
        let (cmds, notes, _) = plan("Anywhere                   DENY IN     192.0.2.0/24\n", "wg0");
        assert!(notes.is_empty() && cmds[0].starts_with("ufw allow in on wg0 "), "{:?}", notes);
        // a network of the VPN comes in there, and not where the internet does
        let (cmds, ..) = plan("22/tcp on eth0             DENY IN     Anywhere\n", "10.8.0.0/24");
        assert_eq!(cmds, ["ufw allow from 10.8.0.0/24 to any port 22 proto tcp comment 'sq: ssh'"]);
    }

    /// What opens SSH may be a range of ports that goes, or a rule that stays.
    #[test]
    fn test_ssh_stays_open_as_far_as_it_is() {
        let server = |rules: &str| {
            let mut s = with_rules(rules);
            s.ufw.as_mut().unwrap().outside = "eth0".into();
            s.interfaces = vec![iface("eth0", &["203.0.113.5/24"], true), iface("wg0", &["10.8.0.1/24"], false)];
            s
        };
        let eth0 = "22/tcp on eth0             ALLOW IN    Anywhere\n";
        let s = server(&format!("20:25/tcp                  ALLOW IN    Anywhere\n{}", eth0));
        assert_eq!(cmds(&s, &[], None, None), ["ufw allow 22/tcp comment 'sq: ssh'", "ufw delete allow 20:25/tcp"], "open on wg0 as well");
        assert!(cmds(&server(eth0), &[], None, None).is_empty(), "closed on wg0 now, and after the update");
        assert_eq!(cmds(&server(eth0), &[], None, Some("anyone")), ["ufw allow 22/tcp comment 'sq: ssh'"], "asked for");
        // closed where the internet is, open behind it
        let s = server("22/tcp on eth0             DENY IN     Anywhere\n20:25/tcp                  ALLOW IN    Anywhere\n");
        assert_eq!(cmds(&s, &[], None, None), ["ufw allow 22/tcp comment 'sq: ssh'", "ufw delete allow 20:25/tcp"]);
        // a second SSH port that a rule for the whole interface opens
        let mut s = server("Anywhere on eth0           ALLOW IN    Anywhere\n22/tcp                     ALLOW IN    Anywhere\n");
        s.ssh_ports = vec![22, 2222];
        assert!(cmds(&s, &[], None, None).is_empty(), "{:?}", cmds(&s, &[], None, None));
        // a new port is opened where the old one is
        let new = |rules: &str| new_port_rules(server(rules).ufw.as_ref().unwrap(), &[], &[22], 2222);
        assert_eq!(new(eth0), ["ufw allow in on eth0 to any port 2222 proto tcp comment 'sq: ssh'"]);
        let office = format!("{}22/tcp on wg0              LIMIT IN    10.8.0.0/24\n", eth0);
        assert_eq!(
            new(&office),
            [
                "ufw limit in on wg0 from 10.8.0.0/24 to any port 2222 proto tcp comment 'sq: ssh'",
                "ufw allow in on eth0 to any port 2222 proto tcp comment 'sq: ssh'"
            ]
        );
        assert!(new("Anywhere on eth0           ALLOW IN    Anywhere\n").is_empty());
    }

    #[test]
    fn test_a_limit_behind_a_wider_rule() {
        let plan = |rules: &str, verb: &str, from: Option<&str>| {
            let from = from.map(|f| SshFrom::Only(places(f)));
            plan_commands(&with_rules(rules), &[], &SshWish { from, verb: Some(verb.into()) })
        };
        let p = plan("Anywhere                   ALLOW IN    Anywhere\n22/tcp                     ALLOW IN    Anywhere\n", "limit", None);
        assert_eq!(p.cmds, ["ufw limit 22/tcp comment 'sq: ssh'"]);
        assert_eq!(p.warnings, ["--ssh limit has no effect on port 22/tcp: the rule \"Anywhere ALLOW IN Anywhere\" comes first"]);
        // no rule of its own: another one behind this one would not help
        let p = plan("22,2222/tcp                ALLOW IN    Anywhere\n", "limit", None);
        assert!(p.cmds.is_empty() && p.warnings[0].contains("the rule \"22,2222/tcp ALLOW IN Anywhere\" comes first"), "{:?}", p);
        assert!(plan("22,2222/tcp                ALLOW IN    Anywhere\n", "allow", None).warnings.is_empty());
        // a trusted VPN is meant to have no limit: said, and nothing is missed
        let p =
            plan("Anywhere on wg0            ALLOW IN    Anywhere\n22/tcp                     ALLOW IN    203.0.113.7\n", "limit", None);
        assert_eq!(p.cmds, ["ufw limit from 203.0.113.7 to any port 22 proto tcp comment 'sq: ssh'"]);
        assert_eq!(
            p.notes,
            ["--ssh limit has no effect on port 22/tcp on wg0: the rule \"Anywhere on wg0 ALLOW IN Anywhere\" comes first"]
        );
        assert!(p.warnings.is_empty());
    }

    /// An answer from port 20 or 53 is let in (old rules for FTP and DNS): nobody logs in like that.
    #[test]
    fn test_a_client_does_not_choose_its_port() {
        let ftp = "1024:65535/tcp             ALLOW IN    Anywhere 20/tcp\n";
        let mut s = with_rules(ftp);
        s.interfaces = vec![iface("eth0", &["203.0.113.5/24"], true)];
        s.ssh_ports = vec![2222];
        for me in [None, session("198.51.100.9", "eth0")] {
            s.session = me;
            assert!(s.shut_out(s.loaded.as_ref().unwrap(), 2222));
        }
        let mut open = with_rules(&format!("2222/tcp                   ALLOW IN    Anywhere\n{}", ftp));
        (open.interfaces, open.ssh_ports, open.session) = (s.interfaces.clone(), vec![2222], s.session.clone());
        assert!(!open.shut_out(open.loaded.as_ref().unwrap(), 2222));
        let why = try_update(&open, "-", Some("192.0.2.1")).unwrap_err();
        assert!(why.contains("you are connected from 198.51.100.9"), "{}", why);
        // every port a client may have is no condition for it
        let any = with_rules("2222/tcp                   ALLOW IN    Anywhere 1024:65535/tcp\n");
        assert!(!any.shut_out(any.loaded.as_ref().unwrap(), 2222));
    }

    #[test]
    fn test_way_in_for_the_one_who_is_connected() {
        let refused = |rules: &str, from: Option<&str>| {
            let mut s = with_rules(rules);
            s.interfaces = vec![iface("eth0", &["203.0.113.5/24"], true)];
            s.session = session("198.51.100.9", "eth0");
            // (open until now)
            s.ufw.as_mut().unwrap().active = false;
            s.loaded = Some(Filter::default());
            try_update(&s, "-", from).unwrap_err()
        };
        let network = "Anywhere                   DENY IN     198.51.100.0/24\n22/tcp                     ALLOW IN    Anywhere\n";
        let why = refused(network, None);
        assert!(
            why.ends_with(
                "to keep it: the ufw rule \"Anywhere DENY IN 198.51.100.0/24\" refuses it (delete it: sudo ufw delete deny from 198.51.100.0/24)"
            ),
            "{}",
            why
        );
        assert!(refused(network, Some("192.0.2.1")).ends_with("to keep it: --ssh-from 192.0.2.1,198.51.100.9"), "anyone would not help");
        let why = refused("22/tcp                     DENY IN     Anywhere\n", Some("192.0.2.1"));
        assert!(why.ends_with("to keep it: --ssh-from 192.0.2.1,198.51.100.9   or: --ssh-from anyone"), "{}", why);
        // from the console: which rule keeps everybody out
        let mut s = with_rules("22/tcp                     ALLOW IN    Anywhere\n");
        s.ufw = Some(ufw("Anywhere                   DENY IN     192.0.2.1\nAnywhere                   DENY IN     Anywhere\n"));
        s.ufw.as_mut().unwrap().active = false;
        let why = try_update(&s, "-", Some("anyone")).unwrap_err();
        assert!(why.contains("nobody could log in over SSH any more: the rule \"Anywhere DENY IN Anywhere\" comes first"), "{}", why);
    }

    /// Open to the internet by a rule for that interface, and to a VPN by the policy alone.
    #[test]
    fn test_what_closes_behind_other_interfaces() {
        let rules = "443/tcp on eth0            ALLOW IN    Anywhere\n5432/tcp on eth0           DENY IN     Anywhere\n";
        let status = UfwStatus { incoming: "allow".into(), outside: "eth0".into(), ..ufw(rules) };
        let mut s = with_rules("");
        s.interfaces =
            vec![iface("eth0", &["203.0.113.5/24"], true), iface("wg0", &["10.8.0.1/24"], false), iface("lxdbr0", &["10.1.1.1/24"], false)];
        s.listeners = vec![
            listen("tcp", "0.0.0.0", 22, "sshd"),
            listen("tcp", "0.0.0.0", 443, "caddy"),
            listen("tcp", "0.0.0.0", 5432, "postgres"),
            listen("tcp", "10.8.0.1", 9090, "prometheus"),
            listen("tcp", "0.0.0.0", 25, "master"),
        ];
        (s.loaded, s.ufw) = (Some(status.filter()), Some(status));
        let after = try_update(&s, "-", None).unwrap();
        assert_eq!(s.closed_by(&after).iter().map(PublicPort::label).collect::<Vec<_>>(), ["25/tcp (master)"]);
        let inside = s.closed_inside(&after);
        assert_eq!(
            inside.iter().map(|(what, _)| what.as_str()).collect::<Vec<_>>(),
            ["443/tcp (caddy) on wg0", "5432/tcp (postgres) on wg0"]
        );
        assert_eq!(inside[0].1, "ufw allow in on wg0 to any port 443 proto tcp");
        let kept = simulate(&after, std::slice::from_ref(&inside[0].1));
        assert_eq!(s.closed_inside(&kept).len(), 1);
    }

    #[test]
    fn test_ssh_from_places_while_the_policy_is_allow() {
        let allow = |rules: &str| {
            let status = UfwStatus { incoming: "allow".into(), ..ufw(rules) };
            FwState { loaded: Some(status.filter()), ufw: Some(status), ..with_rules("") }
        };
        // the whole update closes what no rule opens
        let after = try_update(&allow(""), "-", Some("203.0.113.7")).unwrap();
        assert_eq!((after.incoming.as_str(), after.ssh_from(&[22]).to_string().as_str()), ("deny", "203.0.113.7"));
        // with --allow only the ports named change, and the policy keeps SSH open to everybody: refused, with the way there
        let s = allow("");
        let ssh = plan_ssh(s.ufw.as_ref().unwrap(), &[], &[], &[22], None, Some(&SshFrom::Only(places("203.0.113.7"))));
        let after = simulate(s.ufw.as_ref().unwrap(), &ssh.adds);
        let why = check_ssh(&s, &after, Some(&SshFrom::Only(places("203.0.113.7")))).unwrap_err();
        assert!(why.contains("would stay open to everyone") && why.contains("--ssh-from without --allow and --blocked first"), "{}", why);
    }

    #[test]
    fn test_interface_of_the_session() {
        let own =
            [iface("eth0", &["203.0.113.5/24"], true), iface("eth1", &["198.51.100.5/24"], true), iface("wg0", &["10.8.0.1/24"], false)];
        let of = |server: &str, way_back: &str| session_iface(&own, server.parse().unwrap(), way_back);
        assert_eq!(of("203.0.113.5", "192.0.2.9 from 203.0.113.5 via 203.0.113.1 dev eth0 uid 0 \\    cache "), "eth0");
        // a client of the VPN that connects to the public address, and one in a network behind the VPN
        assert_eq!(of("203.0.113.5", "10.8.0.2 from 203.0.113.5 dev wg0 uid 0 \\    cache "), "wg0");
        assert_eq!(of("203.0.113.5", "10.9.0.2 from 203.0.113.5 via 10.8.0.2 dev wg0 uid 0 \\    cache "), "wg0");
        // both ways to the internet answer through the first default route
        assert_eq!(of("198.51.100.5", "192.0.2.9 from 198.51.100.5 via 203.0.113.1 dev eth0 uid 0 \\    cache "), "eth1");
        // a floating address on no interface, and an `ip` that says nothing
        assert_eq!(of("192.0.2.1", "192.0.2.9 from 192.0.2.1 via 203.0.113.1 dev eth0 uid 0"), "eth0");
        assert_eq!((of("203.0.113.5", ""), of("192.0.2.1", "")), ("eth0".to_string(), String::new()));
    }

    /// Rules in /etc/ufw/before.rules let SSH and the website in; ufw's own list says nothing about them.
    #[test]
    fn test_rules_of_before_rules_count() {
        let loaded = |before: &str| {
            let rules = format!(
                "-P INPUT DROP\n-N ufw-before-input\n-N ufw-user-input\n-A INPUT -j ufw-before-input\n{}\
                 -A ufw-before-input -j ufw-user-input\n",
                before
            );
            netfilter::parse_iptables(&rules, false)
        };
        let before = "-A ufw-before-input -p tcp -m tcp --dport 22 -j ACCEPT\n-A ufw-before-input -p tcp -m tcp --dport 80 -j ACCEPT\n";
        let mut s = with_rules("");
        s.interfaces = vec![iface("eth0", &["203.0.113.5/24"], true)];
        s.session = session("198.51.100.7", "eth0");
        s.loaded = loaded(before);
        let f = review(&s);
        assert!(!f.iter().any(|x| x.key.starts_with("ssh-blocked")), "{:#?}", f);
        find(&f, "80/tcp (nginx) [chain ufw-before-input of /etc/ufw/before.rules]");
        let plan = plan_commands(&s, &[], &SshWish::default());
        let after = simulate(s.ufw.as_ref().unwrap(), &plan.cmds);
        assert_eq!(check_ssh(&s, &after, None), Ok(None));
        assert!(s.closed_by(&after).is_empty(), "the website stays open");
        // no rule of ufw's closes that port, and none keeps SSH to some places
        assert_eq!(s.open_before_ufw("80/tcp").as_deref(), Some("ufw-before-input of /etc/ufw/before.rules"));
        let past = [("80/tcp".to_string(), s.open_before_ufw("80/tcp").unwrap())];
        let ports = plan_ports(s.ufw.as_ref().unwrap(), &[], &["80/tcp".to_string()], None, &past);
        assert!(ports.cmds.is_empty() && ports.notes.is_empty());
        assert!(ports.warnings[0].starts_with("80/tcp stays open to everyone through the chain ufw-before-input"), "{:?}", ports.warnings);
        assert!(try_update(&s, "-", Some("198.51.100.7")).unwrap_err().contains("in the chain ufw-before-input"));
        // closed to this session before the update as well: a warning, no refusal
        s.loaded = loaded("");
        assert!(check_ssh(&s, s.ufw.as_ref().unwrap(), None).unwrap().unwrap().contains("now as well as after this update"));
        s.session = None;
        assert_eq!(check_ssh(&s, s.ufw.as_ref().unwrap(), None), Ok(None), "closed for everybody already: somebody wanted that");
    }

    #[test]
    fn test_default_allow() {
        assert_eq!(default_allow(&state(Some(UFW))), "8080/tcp", "an active firewall: the rules that exist, nothing new");
        assert_eq!(default_allow(&FwState::default()), "-");
        // first enable: nginx on 80 is reachable today and stays so
        let mut s = state(None);
        s.listeners.push(listen("tcp", "0.0.0.0", 8443, "docker-proxy"));
        assert_eq!(default_allow(&s), "80/tcp");
        // a website in a container as well: over IPv6, and for other containers, docker-proxy answers and ufw filters that
        s.listeners.push(listen("tcp", "0.0.0.0", 443, "docker-proxy"));
        assert_eq!(default_allow(&s), "80/tcp,443/tcp");
        s.listeners.last_mut().unwrap().process = "dockerd".into();
        assert_eq!(default_allow(&s), "80/tcp", "without the proxy nothing of it comes in through ufw");
    }

    fn session(client: &str, iface: &str) -> Option<Session> {
        Some(Session { client: client.parse().unwrap(), server: "203.0.113.5".parse().unwrap(), port: 22, iface: iface.into() })
    }

    /// A server with ufw off, reached at 203.0.113.5 and through WireGuard.
    fn vpn_server(listeners: Vec<Listener>) -> FwState {
        FwState {
            ufw_installed: true,
            ufw: Some(UfwStatus { outside: "eth0".into(), ..parse_ufw_status("Status: inactive\n") }),
            loaded: Some(Filter::default()),
            interfaces: vec![iface("eth0", &["203.0.113.5/24"], true), iface("wg0", &["10.8.0.1/24"], false)],
            listeners,
            ..Default::default()
        }
    }

    /// The state this plan leads to, or why it is refused.
    fn try_update(s: &FwState, allow: &str, from: Option<&str>) -> Result<UfwStatus, String> {
        checked_update(s, allow, from).map(|(after, _)| after)
    }

    fn checked_update(s: &FwState, allow: &str, from: Option<&str>) -> Result<(UfwStatus, Option<String>), String> {
        let allow: Vec<String> = allow.split(',').filter(|p| *p != "-").map(String::from).collect();
        let from = from.map(|f| if f == "anyone" { SshFrom::Anyone } else { SshFrom::Only(places(f)) });
        let plan = plan_commands(s, &allow, &SshWish { from: from.clone(), verb: None });
        let after = simulate(s.ufw.as_ref().unwrap(), &plan.cmds);
        check_ssh(s, &after, from.as_ref())?;
        let warning = check_vpn(s, &after)?;
        Ok((after, warning))
    }

    #[test]
    fn test_a_vpn_keeps_its_port() {
        let ssh = listen("tcp", "0.0.0.0", 22, "sshd");
        let wireguard = |name: &str| listen("udp", "0.0.0.0", 51820, name);
        // the kernel's WireGuard has no program: `wg` says which port is its
        let mut named = vec![ssh.clone(), wireguard(""), listen("udp", "0.0.0.0", 47000, "")];
        name_wireguard(&mut named, "wg0\t51820\nwg1\toff\n");
        assert_eq!(named.iter().map(|l| l.process.as_str()).collect::<Vec<_>>(), ["sshd", "wireguard", ""]);
        let mut s = vpn_server(named);
        assert_eq!(default_allow(&s), "51820/udp", "its clients would be cut off");
        assert!(try_update(&s, &default_allow(&s), Some("wg0")).is_ok());
        let q = port_questions(&s);
        assert_eq!((q.keep[0].port.as_str(), q.keep[0].default_yes), ("51820/udp", true));
        assert!(q.keep[0].advice.contains("the port of a VPN is meant to face the internet"), "{}", q.keep[0].advice);
        // answered with no, while the way in to SSH is this VPN
        let why = try_update(&s, "-", Some("wg0")).unwrap_err();
        assert!(
            why.starts_with("SSH is reachable only through wg0, and this update closes 51820/udp (wireguard), the port of a VPN."),
            "{}",
            why
        );
        assert!(why.contains("sudo ufw allow 51820/udp"), "{}", why);
        // SSH stays open to everyone: closing the VPN is the user's business
        assert!(try_update(&s, "-", None).is_ok());
        s.session = session("10.8.0.2", "wg0");
        assert!(try_update(&s, "-", None).is_ok());
        assert!(try_update(&s, "-", Some("10.8.0.0/24")).unwrap_err().starts_with("you are connected through wg0, and this update closes"));
        // `wg` isn't there to ask: some UDP port nobody can name, so it is only a guess
        let mut s = vpn_server(vec![ssh.clone(), wireguard("")]);
        assert_eq!(default_allow(&s), "-");
        assert!(try_update(&s, "-", Some("wg0")).unwrap_err().contains("51820/udp, which may be the port of that VPN"));
        // sshd listens at the VPN's address only, so a rule for everyone lets in nobody but the VPN's clients
        s.listeners[0].addr = "10.8.0.1".into();
        assert!(try_update(&s, "-", None).unwrap_err().contains("SSH is reachable only through wg0"));
        // a rule for the port is stored already
        s.ufw.as_mut().unwrap().rules = parse_ufw_added("ufw allow 51820/udp\n");
        assert!(try_update(&s, &default_allow(&s), None).is_ok());
        // closed before as well: this server calls the VPN's other end, nobody has to come in
        s.ufw = Some(UfwStatus { outside: "eth0".into(), ..ufw("22/tcp                     ALLOW IN    Anywhere\n") });
        s.loaded = Some(s.ufw.as_ref().unwrap().filter());
        assert!(try_update(&s, "-", Some("wg0")).is_ok());
        // a client of a VPN gets another port at every start, so nobody connects to it; a file may say that it is fixed
        let mut s = vpn_server(vec![ssh.clone(), listen("udp", "0.0.0.0", 53110, "wireguard")]);
        let (_, warning) = checked_update(&s, "-", Some("wg0")).unwrap();
        assert!(warning.is_some_and(|w| w.contains("closes 53110/udp (wireguard). If that is a port the VPN's clients connect to")));
        assert_eq!(default_allow(&s), "-");
        s.vpn_ports = fixed_vpn_ports("ListenPort = 53110\nlisten-port=0\nListenPort=51821 # office\nListenPort =\n");
        assert_eq!((s.vpn_ports.as_slice(), default_allow(&s).as_str()), ([53110, 51821].as_slice(), "53110/udp"));
        assert!(try_update(&s, "-", Some("wg0")).is_err());
        // Tailscale finds a way through a closed port
        let mut s = vpn_server(vec![ssh, listen("udp", "0.0.0.0", 41641, "tailscaled")]);
        s.interfaces[1] = iface("tailscale0", &["100.101.102.103/32"], false);
        assert!(try_update(&s, "-", Some("tailscale0")).is_ok());
        // an OpenVPN server, and a client of one: its port is another one at every start
        let openvpn = |port| listen("udp", "0.0.0.0", port, "openvpn");
        assert_eq!(default_allow(&vpn_server(vec![openvpn(1194), openvpn(50123)])), "1194/udp");
        // and nobody is asked: what goes off the internet is named
        let s = vpn_server(vec![listen("tcp", "0.0.0.0", 25, "master"), listen("tcp", "0.0.0.0", 22, "sshd"), openvpn(1194)]);
        let after = try_update(&s, &default_allow(&s), None).unwrap();
        assert_eq!(s.closed_by(&after).iter().map(PublicPort::label).collect::<Vec<_>>(), ["25/tcp (master)"]);
    }

    #[test]
    fn test_ports_meant_for_everybody() {
        // SSH, a website with HTTP/3 and a VPN server: in the open on purpose, and kept
        let web = |proto: &str| listen(proto, "*", 443, "caddy");
        let mut s =
            vpn_server(vec![listen("tcp", "0.0.0.0", 22, "sshd"), web("tcp"), web("udp"), listen("udp", "0.0.0.0", 51820, WIREGUARD)]);
        assert_eq!(default_allow(&s), "443/tcp,443/udp,51820/udp");
        let q = port_questions(&s);
        let http3 = q.keep.iter().find(|q| q.port == "443/udp").unwrap();
        assert!(http3.default_yes && http3.why.contains("HTTP/3"), "{}", http3.why);
        let level = |s: &FwState| find(&review(s), "no host firewall is active").level;
        assert_eq!(level(&s), Level::Warn);
        s.listeners.push(listen("tcp", "*", 9000, "python3"));
        assert_eq!(level(&s), Level::Fail);
    }

    #[test]
    fn test_no_update_opens_ssh_by_itself() {
        // open through Tailscale's own chain only
        let mut s = tailscale_state();
        s.ufw = Some(UfwStatus { outside: "ens3".into(), ..ufw("80/tcp                     ALLOW IN    Anywhere\n") });
        s.loaded = netfilter::parse_iptables(&tailscale_rules("DROP").replace("--dport 22 ", "--dport 2200 "), false);
        assert!(s.ufw.as_ref().unwrap().ssh_from(&[22]).is_nobody());
        assert_eq!(s.ssh_now(), "no ufw rule for everybody: open only on tailscale0");
        let web = ["80/tcp"];
        assert!(cmds(&s, &web, None, None).is_empty() && try_update(&s, "80/tcp", None).is_ok());
        assert!(new_port_rules(s.ufw.as_ref().unwrap(), &[], &[22], 2222).is_empty(), "a new port isn't opened further than the old one");
        assert_eq!(cmds(&s, &web, None, Some("anyone")), ["ufw allow 22/tcp comment 'sq: ssh'"], "asked for");
        // `--ssh limit` has no rule to change
        let plan = plan_commands(&s, &["80/tcp".into()], &SshWish { verb: Some("limit".into()), from: None });
        assert!(plan.cmds.is_empty() && plan.notes[0].contains("no ufw rule opens 22/tcp"), "{:?}", plan);
        // open at one address of this server
        let s = with_rules("10.0.0.5 22/tcp            ALLOW IN    Anywhere\n");
        assert!(cmds(&s, &[], None, None).is_empty() && s.ufw.as_ref().unwrap().ssh_from(&[22]).is_nobody());
        // the old port closed on purpose, the new one open
        let mut s = with_rules("22/tcp                     DENY IN     Anywhere\n2222/tcp                   ALLOW IN    Anywhere\n");
        s.ssh_ports = vec![22, 2222];
        assert!(cmds(&s, &[], None, None).is_empty());
        // sshd behind a tunnel: nothing to open, and nothing is wrong
        let mut s = with_rules("80/tcp                     ALLOW IN    Anywhere\n");
        s.listeners.retain(|l| l.port != 22);
        s.listeners.extend([listen("tcp", "127.0.0.1", 22, "sshd"), listen("tcp", "[::1]", 22, "sshd")]);
        assert!(!review(&s).iter().any(|x| x.message.contains("SSH port")), "{:#?}", review(&s));
        assert!(cmds(&s, &web, None, None).is_empty() && try_update(&s, "80/tcp", None).is_ok());
        assert!(s.ssh_now().contains("logins come through a tunnel"));
        let fresh = FwState { ufw: Some(parse_ufw_status("Status: inactive\n")), loaded: Some(Filter::default()), ..s };
        assert!(!cmds(&fresh, &web, None, None).iter().any(|c| c.contains("22/tcp")) && try_update(&fresh, "80/tcp", None).is_ok());
        // a rule for this server's containers says nothing about people
        let stored = |rules: &str| UfwStatus { rules: parse_ufw_added(rules), ..Default::default() };
        for rules in ["ufw allow in on lxdbr0\n", "ufw allow from 172.17.0.0/16 comment 'sq: containers'\n"] {
            assert_eq!(stored(rules).ssh_from(&[22]), SshFrom::Anyone, "{}", rules);
        }
        assert_eq!(stored("ufw allow in on wg0\n").ssh_from(&[22]).to_string(), "wg0");
    }

    #[test]
    fn test_default_policy_allow() {
        // ufw is on and closes nothing: what is reachable today has to be asked about, and needs a rule to stay
        let text = "Status: active\nDefault: allow (incoming), allow (outgoing), disabled (routed)\n\n\
                    To                         Action      From\n--                         ------      ----\n\
                    993/tcp                    DENY IN     Anywhere\n8080/tcp                   ALLOW IN    Anywhere                   # sq\n";
        let mut s = state(Some(text));
        s.interfaces = vec![iface("eth0", &["203.0.113.5/24"], true)];
        s.listeners = vec![
            listen("tcp", "0.0.0.0", 22, "sshd"),
            listen("tcp", "0.0.0.0", 25, "master"),
            listen("tcp", "0.0.0.0", 443, "caddy"),
            listen("tcp", "0.0.0.0", 993, "dovecot"),
            listen("udp", "0.0.0.0", 51820, "wireguard"),
        ];
        assert_eq!(default_allow(&s), "8080/tcp,443/tcp,51820/udp");
        let q = port_questions(&s);
        assert_eq!(q.open.iter().map(|q| (q.port.as_str(), q.was)).collect::<Vec<_>>(), [("25/tcp", "reachable")]);
        let smtp = q.open[0].spec();
        assert_eq!(smtp.now, "reachable: ufw lets in what no rule closes · master listens on all interfaces");
        assert!(smtp.breaks.starts_with("no: clients outside this server lose master on this port with this update"), "{}", smtp.breaks);
        assert_eq!(q.notes, ["993/tcp (dovecot) is closed already, by a firewall rule: it stays closed"]);
        assert_eq!(
            cmds(&s, &["8080/tcp", "443/tcp"], None, None),
            ["ufw default deny incoming", "ufw allow 22/tcp comment 'sq: ssh'", "ufw allow 443/tcp comment 'sq'"],
            "judged by the policy the plan sets"
        );
        let after = try_update(&s, "8080/tcp,443/tcp", None).unwrap();
        assert!(after.allows(443, "tcp") && !after.allows(25, "tcp") && after.closes_by_default());
        assert_eq!(s.closed_by(&after).iter().map(PublicPort::spec).collect::<Vec<_>>(), ["25/tcp", "51820/udp"]);
    }

    #[test]
    fn test_ufw_without_ipv6() {
        assert_eq!(ufw_default("# IPV6=no\nIPV6=yes\nDEFAULT_FORWARD_POLICY=\"DROP\"\n", "IPV6"), "yes");
        assert_eq!(ufw_default("IPV6=yes\nIPV6=\"NO\"\n", "IPV6"), "no", "the last line counts");
        assert_eq!(ufw_default("DEFAULT_FORWARD_POLICY=\"ACCEPT\"\n", "DEFAULT_FORWARD_POLICY"), "accept");
        assert_eq!(ufw_default("IPV6_X=yes\n", "IPV6"), "");
        let mut s = vpn_server(vec![listen("tcp", "*", 22, "sshd")]);
        s.interfaces[0] = iface("eth0", &["203.0.113.5/24", "2001:db8::5/64"], true);
        s.session = Some(Session { server: "2001:db8::5".parse().unwrap(), ..session("2001:db8:1::9", "eth0").unwrap() });
        assert!(try_update(&s, "-", None).is_ok());
        s.ufw_no_ipv6 = true;
        let why = try_update(&s, "-", None).unwrap_err();
        assert!(why.starts_with("you are connected over IPv6, and ufw has IPV6=no") && why.contains("set IPV6=yes there first"), "{}", why);
        s.session = session("198.51.100.9", "eth0");
        assert!(try_update(&s, "-", None).is_ok());
    }

    #[test]
    fn test_ports_open_at_one_address() {
        let mut s = with_rules("22/tcp                     ALLOW IN    Anywhere\n203.0.113.5 5432/tcp       ALLOW IN    Anywhere\n");
        s.interfaces = vec![iface("eth0", &["203.0.113.5/24"], true)];
        s.ufw.as_mut().unwrap().outside = "eth0".into();
        let f = review(&s);
        assert_eq!(find(&f, "5432/tcp (postgres) is a database").fix.as_deref(), Some("sq linux firewall update --blocked 5432/tcp"));
        let plan = plan_ports(s.ufw.as_ref().unwrap(), &[], &["5432/tcp".into()], None, &[]);
        assert!(plan.cmds.is_empty() && plan.notes.is_empty(), "{:?}", plan);
        assert_eq!(
            plan.warnings,
            ["5432/tcp stays open to everyone at one address of this server, through the rule 203.0.113.5 5432/tcp, which sq doesn't \
              edit: sudo ufw delete allow to 203.0.113.5 port 5432 proto tcp"]
        );
        let q = port_questions(&s);
        assert!(!q.open.iter().any(|q| q.port == "5432/tcp"), "it is not blocked");
        assert!(q.notes.iter().any(|n| n.starts_with("5432/tcp stays open through the rule \"203.0.113.5 5432/tcp\"")), "{:?}", q.notes);
    }

    #[test]
    fn test_rules_that_log() {
        let s = with_rules(
            "22/tcp                     ALLOW IN    Anywhere (log)             # sq: ssh\n8080/tcp                   ALLOW IN    Anywhere (log-all)\n",
        );
        let u = s.ufw.as_ref().unwrap();
        assert_eq!((u.rules[0].from.as_str(), u.rules[0].log.as_str(), u.rules[1].log.as_str()), ("Anywhere", "log", "log-all"));
        // ufw finds such a rule only when the word is named
        assert_eq!(
            cmds(&s, &[], None, Some("203.0.113.7")),
            [
                "ufw allow from 203.0.113.7 to any port 22 proto tcp comment 'sq: ssh'",
                "ufw delete allow log-all 8080/tcp",
                "ufw delete allow log 22/tcp"
            ]
        );
        assert_eq!(plan_ports(u, &[], &["8080/tcp".into()], None, &[]).cmds, ["ufw delete allow log-all 8080/tcp"]);
        assert_eq!(cmds(&s, &["8080/tcp"], Some("limit"), None), ["ufw limit log 22/tcp comment 'sq: ssh'"], "it goes on writing its log");
        let left = simulate(u, &["ufw delete allow 22/tcp".into()]);
        assert!(left.allows(22, "tcp"), "ufw: Could not delete non-existent rule");
        assert!(!simulate(u, &["ufw delete allow log 22/tcp".into()]).allows(22, "tcp"));
        assert!(render_show(&s).contains("Anywhere (log-all)"));
        // as `ufw show added` prints them
        let added = parse_ufw_added("ufw allow log 22/tcp\nufw allow in on wg0 log to any port 53\nufw deny log-all from 192.0.2.1\n");
        assert_eq!(
            added.iter().map(|r| (r.to.as_str(), r.from.as_str(), r.log.as_str())).collect::<Vec<_>>(),
            [("22/tcp", "Anywhere", "log"), ("53 on wg0", "Anywhere", "log"), ("Anywhere", "192.0.2.1", "log-all")]
        );
        assert_eq!(added[1].delete_cmd(&UfwStatus::default()).as_deref(), Some("ufw delete allow in on wg0 log to any port 53"));
        // what ufw says when a rule is not there, with exit code 0
        assert!(rule_was_missing("Could not delete non-existent rule\nCould not delete non-existent rule (v6)\n"));
        assert!(!rule_was_missing("Rule deleted\nCould not delete non-existent rule (v6)\n"), "written while ufw had IPV6=no");
        assert!(!rule_was_missing("Rule deleted\nRule deleted (v6)\n") && !rule_was_missing("Skipping adding existing rule\n"));
    }

    #[test]
    fn test_single_rules_without_a_firewall() {
        let rules = "-P INPUT ACCEPT\n-A INPUT -p tcp -m tcp --dport 5432 -j DROP\n-A INPUT -s 10.0.0.0/8 -p tcp -m tcp --dport 6379 -j ACCEPT\n\
                     -A INPUT -p tcp -m tcp --dport 6379 -j DROP\n";
        let mut s = vpn_server(parse_ss(SS));
        s.listeners.extend([
            listen("tcp", "0.0.0.0", 6379, "redis-server"),
            listen("tcp", "10.8.0.1", 9100, "node_exporter"),
            listen("tcp", "0.0.0.0", 5432, "docker-proxy"),
            listen("udp", "203.0.113.5%eth0", 68, "systemd-network"),
        ]);
        s.loaded = netfilter::parse_iptables(rules, false);
        assert_eq!(s.backend(), Backend::None);
        let f = review(&s);
        let details = super::super::finding::plain(&f[0].details.join("\n"));
        assert!(
            details.contains("closed by a rule: 5432/tcp (postgres), 6379/tcp (redis-server) (open only from 10.0.0.0/8)"),
            "{}",
            details
        );
        assert!(details.contains("on internal addresses: 9100/tcp (node_exporter) on 10.8.0.1"), "{}", details);
        assert!(!f.iter().any(|x| x.message.contains("is a database and open") || x.message.contains("is a cache")), "{:#?}", f);
        assert!(details.contains("5432/tcp (docker-proxy)"), "a rule about what comes in doesn't reach Docker's ports: {}", details);
        let show = super::super::finding::plain(&render_show(&s));
        let row = |process: &str| show.lines().find(|l| l.contains(process)).unwrap().trim_end().to_string();
        assert!(row("postgres").ends_with("closed by a rule") && row("redis-server").ends_with("only from 10.0.0.0/8"), "{}", show);
        assert!(row("node_exporter").ends_with("internal address") && row("nginx").ends_with("exposed"), "{}", show);
        assert!(row("docker-proxy").ends_with("exposed") && row("systemd-network").ends_with("DHCP client"), "{}", show);
        // turning ufw on doesn't open it, and nobody is asked
        let q = port_questions(&s);
        assert!(!q.open.iter().any(|q| q.port == "5432/tcp" || q.port == "6379/tcp"));
        assert!(q.notes.iter().any(|n| n == "5432/tcp (postgres) is closed already, by a firewall rule: it stays closed"), "{:?}", q.notes);
    }

    #[test]
    fn test_ufw_that_does_not_answer() {
        let s = FwState { ufw_installed: true, ufw_enabled_conf: true, ufw_busy: true, listeners: parse_ss(SS), ..Default::default() };
        let f = review(&s);
        assert!(f[0].unchecked && f[0].message.contains("another ufw command waits for its answer"), "{:?}", f);
        assert!(render_show(&s).contains("busy: another ufw command is still open"));
    }

    #[test]
    fn test_a_rule_that_opens_everything() {
        let outside = |mut s: FwState| {
            s.interfaces = vec![iface("eth0", &["203.0.113.5/24"], true)];
            s.ufw.as_mut().unwrap().outside = "eth0".into();
            s
        };
        for (rule, delete) in [
            ("Anywhere                   ALLOW IN    Anywhere\n", "from any"),
            ("Anywhere on eth0           ALLOW IN    Anywhere\n", "in on eth0"),
            ("1:65535/tcp                ALLOW IN    Anywhere\n", "1:65535/tcp"),
        ] {
            let ssh = "22/tcp                     ALLOW IN    Anywhere\n80/tcp                     ALLOW IN    Anywhere\n";
            let f = review(&outside(with_rules(&format!("{}{}", ssh, rule))));
            let all = find(&f, "lets everybody in to every port");
            assert_eq!((all.level, all.key.as_str()), (Level::Fail, "rule-opens-all"));
            assert_eq!(all.fix.as_deref(), Some(format!("sudo ufw delete allow {}", delete).as_str()), "{}", rule);
            assert!(!f.iter().any(|x| x.message.starts_with("every port is open to")), "{:#?}", f);
            // SSH and the website open through this rule alone: they get one of their own first
            let f = review(&outside(with_rules(rule)));
            let all = find(&f, "lets everybody in to every port");
            let fix = format!("sudo ufw allow 22/tcp && sudo ufw allow 80/tcp && sudo ufw delete allow {}", delete);
            assert_eq!(all.fix.as_deref(), Some(fix.as_str()));
            assert!(all.details[1].contains("these close as well: 5432/tcp (postgres)"), "{:?}", all.details);
        }
    }

    /// What a fix (`sudo ufw … && sudo ufw …`) leaves of the list.
    fn after_fix(s: &FwState, fix: &str) -> UfwStatus {
        let cmds: Vec<String> = fix.split(" && ").map(|c| c.trim_start_matches("sudo ").to_string()).collect();
        simulate(s.ufw.as_ref().unwrap(), &cmds)
    }

    #[test]
    fn test_a_rule_that_opens_everything_next_to_one_that_refuses() {
        // it opens everything, and what stands behind it had no effect until now
        for (deny, fix) in [
            ("22/tcp", "sudo ufw allow 22/tcp && sudo ufw allow 80/tcp && sudo ufw delete allow from any"),
            ("22", "sudo ufw prepend allow 22/tcp && sudo ufw allow 80/tcp && sudo ufw delete allow from any"),
            ("1:1024/tcp", "sudo ufw prepend allow 22/tcp && sudo ufw prepend allow 80/tcp && sudo ufw delete allow from any"),
        ] {
            let s = with_rules(&format!("Anywhere                   ALLOW IN    Anywhere\n{:<27}DENY IN     Anywhere\n", deny));
            let f = review(&s);
            let all = find(&f, "lets everybody in to every port");
            assert_eq!(all.fix.as_deref(), Some(fix), "{}", deny);
            let after = after_fix(&s, fix);
            assert!(after.allows(22, "tcp") && after.allows(80, "tcp") && !after.allows(5432, "tcp"), "{:?}", after.rules);
            let details = super::super::finding::plain(&all.details.join("\n"));
            assert!(details.contains("SSH stays open to everyone. Only for the places you log in from: "), "{}", details);
            assert!(details.contains("--ssh-from <places>"), "{}", details);
        }
        // SSH was closed before it already: no fix opens it
        let s = with_rules("22/tcp                     DENY IN     Anywhere\nAnywhere                   ALLOW IN    Anywhere\n");
        let f = review(&s);
        assert_eq!(find(&f, "to every port").fix.as_deref(), Some("sudo ufw allow 80/tcp && sudo ufw delete allow from any"));
        // open to a VPN as well: everybody keeps it, and the way to close it for the rest is named
        let s = with_rules("22/tcp on wg0              ALLOW IN    Anywhere\nAnywhere                   ALLOW IN    Anywhere\n");
        let f = review(&s);
        let all = find(&f, "to every port");
        assert_eq!(all.fix.as_deref(), Some("sudo ufw allow 22/tcp && sudo ufw allow 80/tcp && sudo ufw delete allow from any"));
        assert!(all.details.iter().any(|d| d.contains("--ssh-from wg0")), "{:?}", all.details);
    }

    #[test]
    fn test_ways_out_for_a_rule_that_comes_too_late() {
        const SSH: &str = "22                         ALLOW IN    Anywhere\n";
        let late = |rules: &str, client: Option<&str>| {
            let mut s = with_rules(rules);
            s.interfaces = vec![iface("eth0", &["203.0.113.5/24"], true), iface("wg0", &["10.8.0.1/24"], false)];
            s.ufw.as_mut().unwrap().outside = "eth0".into();
            s.session = client.and_then(|c| session(c, "eth0"));
            let f = review(&s);
            let found: Vec<&Finding> = f.iter().filter(|x| x.key.starts_with("late-deny")).collect();
            assert_eq!(found.len(), 1, "{}: {:#?}", rules, f);
            let details = super::super::finding::plain(&found[0].details.join("\n"));
            (found[0].fix.clone().unwrap_or_default(), details, s)
        };
        // nobody else is hurt: to the front, with the comment it has
        let attacker = "Anywhere                   DENY IN     198.51.100.7               # scans\n";
        let (fix, details, s) = late(&format!("{}{}", SSH, attacker), Some("192.0.2.9"));
        assert_eq!(fix, "sudo ufw delete deny from 198.51.100.7 && sudo ufw prepend deny from 198.51.100.7 comment 'scans'");
        assert!(
            details.is_empty() && !after_fix(&s, &fix).ssh_shut_for("198.51.100.8") && after_fix(&s, &fix).ssh_shut_for("198.51.100.7")
        );
        // the address you are connected from
        let (fix, details, _) = late(&format!("{}{}", SSH, attacker), Some("198.51.100.7"));
        assert_eq!(fix, "sudo ufw delete deny from 198.51.100.7");
        assert!(details.contains("it would refuse the address you are connected from (198.51.100.7) as well"), "{}", details);
        // meant to let in only the office: the login test of `--ssh-from` watches over that
        let office =
            format!("{}22/tcp                     ALLOW IN    192.0.2.0/24\n22/tcp                     DENY IN     Anywhere\n", SSH);
        let (fix, details, _) = late(&office, Some("192.0.2.9"));
        assert_eq!(fix, "sq linux firewall update --ssh-from 192.0.2.0/24");
        assert!(details.contains("SSH is open only from 192.0.2.0/24 then"), "{}", details);
        // from elsewhere it would shut you out: only the useless rule goes
        let (fix, details, _) = late(&office, Some("198.51.100.7"));
        assert_eq!(fix, "sudo ufw delete deny 22/tcp");
        assert!(details.contains("--ssh-from <places>") && details.contains("it refuses nobody, and can be deleted"), "{}", details);
        // nobody is connected, and the rule in front would close SSH for all
        let (fix, details, _) = late(&format!("{}22/tcp                     DENY IN     Anywhere\n", SSH), None);
        assert_eq!(fix, "sudo ufw delete deny 22/tcp");
        assert!(details.contains("everybody who logs in over SSH"), "{}", details);
        // a port besides SSH that only the VPN was meant to reach
        let vpn = format!(
            "{}5432                       ALLOW IN    Anywhere\n5432/tcp on wg0            ALLOW IN    Anywhere\n5432/tcp                   DENY IN     Anywhere\n",
            SSH
        );
        let (fix, details, s) = late(&vpn, Some("192.0.2.9"));
        assert_eq!(fix, "sudo ufw delete allow 5432", "{}", details);
        let after = after_fix(&s, &fix);
        assert!(!after.allows(5432, "tcp") && after.restricted_to(5432, "tcp") == ["on interface wg0"] && after.allows(22, "tcp"));
        // the rule to delete opens more than that: nothing is proposed that closes the website
        let wide = "1:1024/tcp                 ALLOW IN    Anywhere\n80/tcp                     ALLOW IN    192.0.2.0/24\n80/tcp                     DENY IN     Anywhere\n";
        let (fix, details, _) = late(wide, Some("192.0.2.9"));
        assert_eq!(fix, "sudo ufw delete deny 80/tcp", "{}", details);
        // the network of a scanner with one address in it that is let in by name
        let part =
            format!("{}Anywhere                   ALLOW IN    198.51.100.7\nAnywhere                   DENY IN     198.51.100.0/24\n", SSH);
        let (fix, _, s) = late(&part, Some("192.0.2.9"));
        assert!(fix.is_empty() || after_fix(&s, &fix).ssh_from(&[22]) == SshFrom::Anyone, "{}", fix);
    }

    /// Tools write a rule for each address they block, and a review must not take minutes because of that.
    #[test]
    fn test_a_blocklist_of_thousands_of_rules() {
        let deny = |to: &str, from: String| format!("{:<27}DENY IN     {}\n", to, from);
        let many: String = (0..20_000).map(|i| deny("Anywhere", format!("100.{}.{}.{}", i / 62500, i / 250 % 250, i % 250 + 1))).collect();
        let ports: String = (0..1_500).map(|i| deny(&format!("{}/tcp", 2000 + i), format!("100.99.{}.{}", i / 250, i % 250 + 1))).collect();
        let few: String = (1..4).map(|i| deny("Anywhere", format!("198.51.100.{}", i))).collect();
        let ssh = "22/tcp                     ALLOW IN    Anywhere\n";
        for (rules, late) in [
            (format!("{}{}", many, ssh), 0),
            (format!("{}{}", ssh, many), 1),
            (format!("{}{}{}", ssh, many, ports), 1),
            (format!("{}{}{}", many, ssh, few), 3),
        ] {
            let start = std::time::Instant::now();
            let s = FwState { session: session("192.0.2.9", ""), ..with_rules(&rules) };
            let f = review(&s);
            assert_eq!(f.iter().filter(|x| x.key.starts_with("late-deny")).count(), late);
            assert!(start.elapsed().as_secs() < 15, "{:?}", start.elapsed());
        }
    }

    impl UfwStatus {
        fn ssh_shut_for(&self, client: &str) -> bool {
            !self.judge().reach(22, "tcp", false).open.contains(client.parse().unwrap())
        }
    }

    #[test]
    fn test_ranges_that_come_too_late() {
        let late = |rules: &str| {
            let f = review(&with_rules(&format!("22/tcp                     ALLOW IN    Anywhere\n{}", rules)));
            f.iter().filter(|x| x.key.starts_with("late-deny")).map(|x| x.message.clone()).collect::<Vec<_>>()
        };
        // one port of the range is open on purpose, the rest is refused
        assert!(late("6000/tcp                   ALLOW IN    Anywhere\n6000:6007/tcp              DENY IN     Anywhere\n").is_empty());
        let all = late("5900:6100/tcp              ALLOW IN    Anywhere\n6000:6007/tcp              DENY IN     Anywhere\n");
        assert!(all[0].contains("lets everybody in to 6000:6007/tcp already"), "{:?}", all);
        // a protocol is a part as well: `53/udp` is open, the rest of 53 is not
        assert!(late("53/udp                     ALLOW IN    Anywhere\n53                         DENY IN     Anywhere\n").is_empty());
        // two rules together let in all of it
        assert_eq!(late("6000:6003/tcp              ALLOW IN    Anywhere\n6004:6007/tcp              ALLOW IN    Anywhere\n6000:6007/tcp              DENY IN     Anywhere\n").len(), 1);
    }

    #[test]
    fn test_ssh_let_in_by_another_chain() {
        let mut s = with_rules("22/tcp                     ALLOW IN    Anywhere                   # sq: ssh\n");
        s.interfaces = vec![iface("eth0", &["203.0.113.5/24"], true)];
        s.session = session("198.51.100.7", "eth0");
        s.loaded = netfilter::parse_iptables(
            "-P INPUT DROP\n-N ufw-user-input\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n-A INPUT -j ufw-user-input\n\
             -A ufw-user-input -p tcp -m tcp --dport 22 -j ACCEPT\n",
            false,
        );
        let why = try_update(&s, "-", Some("198.51.100.7")).unwrap_err();
        assert!(why.contains("would stay open to everyone: a rule in the chain INPUT lets them in before ufw is asked"), "{}", why);
        assert!(try_update(&s, "-", None).is_ok());
    }

    #[test]
    fn test_names_of_programs_are_cleaned() {
        let evil = parse_ss("tcp   LISTEN 0      128          0.0.0.0:8080       0.0.0.0:*    users:((\"\r\u{1b}[2Kx\",pid=600,fd=3))\n");
        assert_eq!((evil.len(), evil[0].port), (1, 8080));
        assert!(!evil[0].process.contains(['\r', '\u{1b}']) && evil[0].process.ends_with('x'), "{:?}", evil[0].process);
        assert_eq!(evil[0].pid, 600);
    }

    #[test]
    fn test_many_rules_that_come_too_late() {
        let denies = |n: usize| {
            (0..n).map(|i| format!("Anywhere                   DENY IN     198.51.{}.{}\n", i / 200, i % 200 + 1)).collect::<String>()
        };
        let ssh = "22/tcp                     ALLOW IN    Anywhere\n";
        // in front, as fail2ban writes them: nothing to say
        let front = with_rules(&format!("{}{}", denies(1200), ssh));
        assert!(!review(&front).iter().any(|x| x.key.starts_with("late-deny")));
        // behind: one finding, not a thousand
        let s = with_rules(&format!("{}{}", ssh, denies(1200)));
        let f = review(&s);
        let late: Vec<&Finding> = f.iter().filter(|x| x.key.starts_with("late-deny")).collect();
        assert_eq!((late.len(), late[0].key.as_str(), late[0].level), (1, "late-deny", Level::Warn));
        assert!(late[0].message.starts_with("1200 ufw rules come too late"), "{}", late[0].message);
        let details = super::super::finding::plain(&late[0].details.join("\n"));
        assert!(details.contains("Anywhere DENY IN 198.51.0.1") && details.contains("… and 1195 more"), "{}", details);
        assert!(details.contains("sudo ufw prepend deny from <address>"));
        let few = with_rules(&format!("{}{}", ssh, denies(3)));
        assert_eq!(review(&few).iter().filter(|x| x.key.starts_with("late-deny:")).count(), 3);
        // a rule about one protocol has nothing to do with the ports of another
        let esp = with_rules(&format!(
            "Anywhere                   ALLOW IN    198.51.100.0/24\nAnywhere/esp               DENY IN     198.51.100.7\n{}",
            ssh
        ));
        assert!(!review(&esp).iter().any(|x| x.key.starts_with("late-deny")), "{:#?}", review(&esp));
    }

    /// A server with ufw off and a bridge of LXD's: dnsmasq gives its containers addresses and DNS there.
    fn lxd_server(rules: &str) -> FwState {
        FwState {
            ufw_installed: true,
            ufw: Some(UfwStatus { outside: "eth0".into(), ..parse_ufw_status("Status: inactive\n") }),
            loaded: netfilter::parse_iptables(rules, false),
            forward_drop: true,
            interfaces: vec![
                iface("eth0", &["203.0.113.5/24"], true),
                iface("lxdbr0", &["10.77.0.1/24", "fd42::1/64"], false),
                iface("docker0", &["172.17.0.1/16"], false),
            ],
            listeners: vec![
                listen("tcp", "0.0.0.0", 22, "sshd"),
                listen("udp", "0.0.0.0%lxdbr0", 67, "dnsmasq"),
                listen("udp", "10.77.0.1", 53, "dnsmasq"),
            ],
            ..Default::default()
        }
    }

    #[test]
    fn test_guests_that_need_this_server() {
        // LXD's own rules are in a table ufw's drop comes after: they don't help
        let open = "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n";
        let s = lxd_server(open);
        let g = Guests::new(&s, Vec::new());
        assert_eq!((g.lost().as_str(), g.on.join(",").as_str()), ("their addresses (DHCP), DNS and the internet", "lxdbr0"));
        assert!(g.default_yes());
        assert_eq!(g.unasked().iter().map(|(bridge, _)| bridge.as_str()).collect::<Vec<_>>(), ["lxdbr0"], "Docker's need nothing");
        assert_eq!(Guests::new(&s, vec!["5432/tcp".into()]).unasked().len(), 2);
        let rules = [
            "ufw allow in on lxdbr0 comment 'sq: containers'",
            "ufw route allow in on lxdbr0 comment 'sq: containers'",
            "ufw route allow out on lxdbr0 comment 'sq: containers'",
            "ufw allow from 172.17.0.0/16 comment 'sq: containers'",
        ];
        assert_eq!(g.rules, rules);
        // they are written, read back, and taken back as they are
        let after = simulate(s.ufw.as_ref().unwrap(), &g.rules);
        assert!(guest_rules(&s, &after, &g.networks, true).is_empty(), "{:?}", after.rules);
        assert_eq!(
            guest_rules(&s, &after, &g.networks, false),
            [
                "ufw delete allow in on lxdbr0",
                "ufw route delete allow in on lxdbr0",
                "ufw route delete allow out on lxdbr0",
                "ufw delete allow from 172.17.0.0/16"
            ]
        );
        let again = Guests::new(&FwState { ufw: Some(after.clone()), ..s.clone() }, Vec::new());
        assert!(again.agreed && again.lose.is_empty() && again.rules.is_empty(), "{:?}", again);
        assert!(simulate(&after, &guest_rules(&s, &after, &g.networks, false)).rules.is_empty());
        // rules in iptables that ufw's come behind: LXD without nftables, or libvirt
        let own = "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-A INPUT -i lxdbr0 -p udp -m udp --dport 53 -j ACCEPT\n\
                   -A INPUT -i lxdbr0 -p udp -m udp --dport 67 -j ACCEPT\n-A FORWARD -o lxdbr0 -j ACCEPT\n-A FORWARD -i lxdbr0 -j ACCEPT\n";
        let g = Guests::new(&lxd_server(own), Vec::new());
        assert_eq!((g.lose.len(), g.rules.len(), g.default_yes()), (0, 2, false), "{:?}", g);
        assert_eq!(g.rules[0], "ufw allow in on lxdbr0 comment 'sq: containers'");
        // this server passes nothing on, or ufw is told to let it through
        let still = Guests::new(&FwState { forward_drop: false, ..lxd_server(open) }, Vec::new());
        assert_eq!(still.lost(), "their addresses (DHCP) and DNS");
        // Docker alone: only the services of this server are at stake
        let mut s = lxd_server(open);
        s.interfaces.remove(1);
        let g = Guests::new(&s, vec!["5432/tcp (postgres)".into()]);
        assert!(g.lose.is_empty() && g.default_yes() && !Guests::new(&s, Vec::new()).default_yes());
    }

    #[test]
    fn test_vpn_clients_that_pass_through() {
        let gateway = |rules: &str| {
            let mut s = vpn_server(Vec::new());
            (s.forward_drop, s.loaded) = (true, netfilter::parse_iptables(rules, false));
            s
        };
        let off = UfwStatus::default();
        let open = "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n";
        assert_eq!(vpn_gateways(&gateway(open), &off), ["wg0"]);
        assert!(vpn_gateways(&gateway(&format!("{}-A FORWARD -i wg0 -j ACCEPT\n", open)), &off).is_empty(), "as wg-quick's PostUp has it");
        assert!(vpn_gateways(&gateway("-P INPUT ACCEPT\n-P FORWARD DROP\n"), &off).is_empty(), "nothing passes today either");
        assert!(vpn_gateways(&gateway(open), &simulate(&off, &["ufw route allow in on wg0".into()])).is_empty());
        assert!(vpn_gateways(&FwState { forward_drop: false, ..gateway(open) }, &off).is_empty());
    }

    /// An active ufw with exactly these rules, as `ufw status` prints them: `22/tcp (v6)  LIMIT IN  Anywhere (v6)` is there
    /// for IPv6 alone.
    fn exact(rules: &str) -> UfwStatus {
        let head = "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n\nTo      Action      From\n--";
        UfwStatus { ipv6: Some(true), outside: "eth0".into(), ..parse_ufw_status(&format!("{}\n{}", head, rules)) }
    }

    /// The rules of a list in short: `22/tcp LIMIT IN Anywhere`, with ` v6` behind the ones for IPv6.
    fn listed(status: &UfwStatus) -> Vec<String> {
        status.rules.iter().map(|r| format!("{}{}", r.text(), if r.v6 { " v6" } else { "" })).collect()
    }

    fn run_on(status: &UfwStatus, cmds: &[&str]) -> UfwStatus {
        simulate(status, &cmds.iter().map(|c| c.to_string()).collect::<Vec<_>>())
    }

    /// A server with a public address of each family, and this ufw.
    fn on_both(status: UfwStatus) -> FwState {
        FwState {
            ufw_installed: true,
            loaded: Some(if status.active { status.filter() } else { Filter::default() }),
            ufw: Some(status),
            interfaces: vec![
                iface("eth0", &["203.0.113.5/24", "2a00:1450::5/64"], true),
                iface("wg0", &["10.8.0.1/24", "fd00::1/64"], false),
            ],
            listeners: parse_ss(SS),
            ..Default::default()
        }
    }

    const HALF: &str = "22/tcp (v6)     LIMIT IN    Anywhere (v6)      # sq: ssh\n";

    /// ufw keeps one list for IPv4 and one for IPv6. One half of a rule may be all there is: `ufw delete <number>` takes the
    /// other one, and what is written while ufw has IPV6=no never gets it.
    #[test]
    fn test_commands_in_the_list_of_each_family() {
        let run = |rules: &str, cmds: &[&str]| listed(&run_on(&exact(rules), cmds));
        let six = "22/tcp (v6)     ALLOW IN    Anywhere (v6)\n80/tcp (v6)     ALLOW IN    Anywhere (v6)\n";
        // changed in place where it is, written at the end where it isn't
        assert_eq!(
            run(six, &["ufw limit 22/tcp comment 'sq: ssh'"]),
            ["22/tcp LIMIT IN Anywhere v6", "80/tcp ALLOW IN Anywhere v6", "22/tcp LIMIT IN Anywhere"]
        );
        // everybody of one family
        let both = "22/tcp     ALLOW IN    Anywhere\n22/tcp (v6)     ALLOW IN    Anywhere (v6)\n";
        assert_eq!(
            run(both, &["ufw limit from ::/0 to any port 22 proto tcp"]),
            ["22/tcp ALLOW IN Anywhere", "22/tcp LIMIT IN Anywhere v6"]
        );
        assert_eq!(run(both, &["ufw delete allow from 0.0.0.0/0 to any port 22 proto tcp"]), ["22/tcp ALLOW IN Anywhere v6"]);
        assert_eq!(
            run(six, &["ufw allow from ::/0 to any port 443 proto tcp"]).last().map(String::as_str),
            Some("443/tcp ALLOW IN Anywhere v6")
        );
        assert!(run(six, &["ufw delete allow 22/tcp", "ufw delete allow 80/tcp"]).is_empty(), "without an address it is about both");
        // `prepend` is skipped only where there is a rule about the same
        assert_eq!(
            run(six, &["ufw prepend deny 22/tcp"]),
            ["22/tcp DENY IN Anywhere", "22/tcp ALLOW IN Anywhere v6", "80/tcp ALLOW IN Anywhere v6"]
        );
        // with IPV6=no there is one list, and an IPv6 address is an error
        let no = UfwStatus { ipv6: Some(false), ..exact("22/tcp     ALLOW IN    Anywhere\n") };
        assert_eq!(
            listed(&run_on(&no, &["ufw allow 80/tcp", "ufw allow from ::/0 to any port 443 proto tcp", "ufw allow from 2001:db8::7"])),
            ["22/tcp ALLOW IN Anywhere", "80/tcp ALLOW IN Anywhere"]
        );
        // half of a rule with a profile: ufw looks for it among the ones for IPv4, and finds nothing
        let app = "22/tcp (OpenSSH (v6))     LIMIT IN    Anywhere (v6)\n";
        let st = exact(app);
        assert_eq!(run(app, &["ufw delete limit OpenSSH"]), ["22/tcp (OpenSSH) LIMIT IN Anywhere v6"]);
        let delete = st.rules[0].delete_cmd(&st).unwrap();
        assert_eq!(delete, "ufw delete limit from ::/0 to any app OpenSSH");
        assert!(run(app, &[&delete]).is_empty());
        let whole = exact(&format!("22/tcp (OpenSSH)     LIMIT IN    Anywhere\n{}", app));
        assert!(whole.rules.iter().all(|r| r.delete_cmd(&whole).as_deref() == Some("ufw delete limit OpenSSH")), "once for both");
        assert!(run_on(&whole, &["ufw delete limit OpenSSH"]).rules.is_empty());
        // read back as they were written
        for cmd in [
            "from ::/0 to any port 22 proto tcp",
            "from 0.0.0.0/0 to any app OpenSSH",
            "in on wg0 from ::/0 to any port 22 proto tcp",
            "from ::/0",
        ] {
            let rule = parse_ufw_added(&format!("ufw allow {}", cmd)).remove(0);
            assert!(!rule.both && rule.v6 == cmd.contains("::/0"), "{:?}", rule);
            assert_eq!(rule.words(Some(rule.v6)).as_deref(), Some(cmd));
        }
    }

    /// Everybody comes in over IPv4 while ufw is off. It asks nobody when it is turned on with a list that lacks that half.
    #[test]
    fn test_turned_on_with_half_of_a_rule() {
        let off = |rules: &str| on_both(UfwStatus { active: false, ..exact(rules) });
        let open = |s: &FwState, cmds: &[String], port: u16| {
            let after = simulate(s.ufw.as_ref().unwrap(), cmds);
            let judge = after.judge();
            [judge.reach(port, "tcp", false).everyone(), judge.reach(port, "tcp", true).everyone()]
        };
        let s = off(HALF);
        assert_eq!(s.ufw.as_ref().unwrap().ssh_from(&[22]), SshFrom::Anyone, "nobody decided that IPv4 stays out");
        let run = cmds(&s, &[], None, None);
        assert!(run.contains(&"ufw limit 22/tcp comment 'sq: ssh'".to_string()), "{:?}", run);
        assert_eq!(open(&s, &run, 22), [true, true]);
        // the other half alone, as IPV6=no leaves it: the ports of a website as well
        let four = "22/tcp     LIMIT IN    Anywhere      # sq: ssh\n80/tcp     ALLOW IN    Anywhere      # sq\n443/tcp     ALLOW IN    Anywhere      # my site\n";
        let s = off(four);
        let run = cmds(&s, &["80/tcp", "443/tcp"], None, None);
        for cmd in ["ufw limit 22/tcp comment 'sq: ssh'", "ufw allow 80/tcp comment 'sq'", "ufw allow 443/tcp comment 'my site'"] {
            assert!(run.contains(&cmd.to_string()), "{}: {:?}", cmd, run);
        }
        assert_eq!([open(&s, &run, 22), open(&s, &run, 443)], [[true, true]; 2]);
        // an office was named: the half for everybody over IPv6 is no reason to let the whole IPv4 internet in
        let s = off(&format!("{}22/tcp     ALLOW IN    192.0.2.0/24\n", HALF));
        let run = cmds(&s, &[], None, None);
        assert_eq!(open(&s, &run, 22), [false, true], "{:?}", run);
        // a rule closes a port for one family: it stays closed there, and sq says so
        let s = off("443/tcp     ALLOW IN    Anywhere\n443/tcp (v6)     DENY IN    Anywhere (v6)\n");
        let plan = plan_commands(&s, &["443/tcp".to_string()], &SshWish::default());
        assert_eq!(open(&s, &plan.cmds, 443), [true, false], "{:?}", plan.cmds);
        assert!(
            plan.notes.iter().any(|n| n.starts_with("443/tcp is open over IPv4 only: a rule closes it over the other one")),
            "{:?}",
            plan
        );
    }

    /// While ufw is off it answers these commands without a word about what it did.
    #[test]
    fn test_what_ufw_says_about_a_rule_it_does_not_have() {
        for (said, missing) in [
            ("Could not delete non-existent rule\nCould not delete non-existent rule (v6)\n", true),
            ("Could not delete non-existent rule\n", true),
            ("Could not delete non-existent rule\nRule deleted (v6)\n", false),
            ("Rule deleted\nCould not delete non-existent rule (v6)\n", false),
            ("Could not delete non-existent rule\nRules updated (v6)\n", false),
            ("Rules updated\nCould not delete non-existent rule (v6)\n", false),
            ("Rules updated\nRules updated (v6)\n", false),
        ] {
            assert_eq!(rule_was_missing(said), missing, "{}", said);
        }
    }

    /// `sq: containers` is a rule for what the containers do on this server. Nobody logs in from one of them, unless a rule
    /// about SSH says so: a VPN can run in a container.
    #[test]
    fn test_nobody_logs_in_from_a_container() {
        const GUESTS: &str = "Anywhere     ALLOW IN    172.17.0.0/16      # sq: containers\n";
        const EVERYBODY: &str = "Anywhere     ALLOW IN    Anywhere\nAnywhere (v6)     ALLOW IN    Anywhere (v6)\n";
        const OFFICE: &str = "22/tcp     ALLOW IN    192.0.2.0/24\n";
        let server = |rules: &str| {
            let mut s = on_both(exact(rules));
            s.interfaces.push(iface("docker0", &["172.17.0.1/16", "fd17::1/64", "fe80::1/64"], false));
            s.interfaces.push(iface("lxdbr0", &["10.77.0.1/24"], false));
            s
        };
        let fix = |f: &Finding| (f.level, f.fix.clone().unwrap_or_default());
        let to = |places: &str| (Level::Warn, format!("sq linux firewall update --ssh-from {}", places));
        let line = |s: &FwState| {
            let from = s.logins_from(s.ufw.as_ref().unwrap(), &[22]);
            super::super::finding::plain(&ssh_line(s, &from, true, false).unwrap_or_default())
        };
        for (guests, place) in [
            (GUESTS, "from 172.17.0.0/16"),
            ("Anywhere on lxdbr0     ALLOW IN    Anywhere\n", "on lxdbr0"),
            ("Anywhere (v6)     ALLOW IN    fd17::/64\n", "from fd17::/64"),
        ] {
            // the IPv4 half of the rule for SSH is gone, or both are
            let s = server(&format!("{}{}", guests, HALF));
            let f = review(&s);
            assert_eq!(fix(find(&f, "SSH port 22/tcp is open over IPv6 only: over IPv4 new logins are blocked")), to("anyone"));
            let f = review(&server(&format!("{}{}{}", guests, OFFICE, HALF)));
            let half = find(&f, "SSH port 22/tcp is open to everyone over IPv6, although over IPv4 only from 192.0.2.0/24");
            assert_eq!(fix(half), to("192.0.2.0/24"));
            let s = server(guests);
            let f = review(&s);
            let shut = find(&f, "SSH port 22/tcp is open only");
            assert!(shut.message.contains(&format!("open only {} (this server's containers)", place)), "{}", shut.message);
            assert_eq!(fix(shut), to("anyone"));
            assert_eq!(s.ssh_now(), format!("closed: only this server's containers get in ({})", place));
            let says = line(&s);
            assert!(says.starts_with("⚠ SSH stays closed, new logins are blocked: only this server's containers get in"), "{}", says);
            // seen from the provider's console: old rules that come back, and a port that sshd moves to
            assert!(s.drops(s.ufw.as_ref().unwrap(), &[22]) && s.drops(s.ufw.as_ref().unwrap(), &[2222]));
            assert!(!s.drops(server(&format!("{}{}", guests, OFFICE)).ufw.as_ref().unwrap(), &[22]));
            // everybody gets in by a rule that has to go: their network is no place to name instead
            let f = review(&server(&format!("{}{}", EVERYBODY, guests)));
            let all = find(&f, "to every port").details.iter().map(|d| super::super::finding::plain(d)).collect::<Vec<_>>().join("\n");
            assert!(all.contains("Only for the places you log in from: sq linux firewall update --ssh-from <places>"), "{}", all);
        }
        // from the console: the rule for everybody goes, and nobody is left
        let both = format!("22/tcp     ALLOW IN    Anywhere\n22/tcp (v6)     ALLOW IN    Anywhere (v6)\n{}", GUESTS);
        let s = server(&both);
        let after = simulate(s.ufw.as_ref().unwrap(), &["ufw delete allow 22/tcp".to_string()]);
        let why = check_ssh(&s, &after, None).unwrap_err();
        assert!(why.starts_with("after this update nobody could log in over SSH any more"), "{}", why);
        let warned = |s: &FwState, from: &str| {
            let wish = SshFrom::Only(places(from));
            let plan = plan_commands(s, &[], &SshWish { from: Some(wish.clone()), verb: None });
            check_ssh(s, &simulate(s.ufw.as_ref().unwrap(), &plan.cmds), Some(&wish))
        };
        // asked for by name: somebody who says that may have a VPN in there
        assert!(
            warned(&s, "172.17.0.0/16").unwrap().is_some_and(|w| w.starts_with("172.17.0.0/16 is where containers of this server are"))
        );
        assert_eq!(warned(&s, "172.17.0.0/16,192.0.2.0/24"), Ok(None));
        let (from, same) = ssh_after(&s, s.ufw.as_ref().unwrap(), &after);
        assert_eq!((from.to_string().as_str(), same), ("172.17.0.0/16", false));
        assert_eq!(ssh_after(&s, &after, &after), (SshFrom::Only(Vec::new()), true));
        let mut connected = s.clone();
        connected.session = session("198.51.100.9", "eth0");
        assert!(warned(&connected, "172.17.0.0/16").is_err());
        connected.session = session("172.17.0.3", "docker0");
        assert_eq!(warned(&connected, "172.17.0.0/16"), Ok(None));

        // a rule about SSH itself, or a login that comes from there: a choice like any other
        let vpn = server("22/tcp     ALLOW IN    172.17.0.0/16\n");
        let mut inside = server(GUESTS);
        inside.session = session("172.17.0.3", "docker0");
        for s in [&vpn, &inside] {
            let f = review(s);
            let open = find(&f, "SSH port 22/tcp is open only from 172.17.0.0/16");
            assert_eq!((open.level, open.message.contains("containers")), (Level::Info, false), "{}", open.message);
            assert!(!s.drops(s.ufw.as_ref().unwrap(), &[22]) && !s.closed_for_ssh());
        }
        assert_eq!(vpn.logins_from(vpn.ufw.as_ref().unwrap(), &[22]).to_string(), "172.17.0.0/16");
        // the same with the rules as iptables lists them, `limit` too
        let rules = |ssh: &str| {
            let list = format!(
                "-P INPUT DROP\n-N ufw-user-input\n-N ufw-user-limit-accept\n-A INPUT -j ufw-user-input\n\
                 -A ufw-user-input -s 172.17.0.0/16 -j ACCEPT\n{}-A ufw-user-limit-accept -j ACCEPT\n",
                ssh
            );
            let mut s = server(GUESTS);
            s.interfaces.iter_mut().for_each(|i| i.nets.retain(|n| n.addr.is_ipv4()));
            s.loaded = netfilter::parse_iptables(&list, false);
            s
        };
        assert!(rules("").closed_for_ssh());
        assert!(!rules("-A ufw-user-input -s 172.17.0.0/16 -p tcp -m tcp --dport 22 -j ufw-user-limit-accept\n").closed_for_ssh());
        assert!(!rules("-A ufw-user-input -i docker0 -p tcp -m tcp --dport 22 -j ACCEPT\n").closed_for_ssh());
        assert!(rules("-A ufw-user-input -p tcp -m tcp --dport 22 -j DROP\n").closed_for_ssh());
        // a wider network is one of people, with some containers in it
        let s = server("Anywhere     ALLOW IN    10.0.0.0/8\n");
        find(&review(&s), "SSH port 22/tcp is open only from 10.0.0.0/8: logins from anywhere else are blocked");
        assert_eq!(s.logins_from(s.ufw.as_ref().unwrap(), &[22]).to_string(), "10.0.0.0/8");
        // ufw is off, and has a rule for containers: that says nothing about people
        let mut off = server("Anywhere     ALLOW IN    172.17.0.0/16\n");
        off.ufw.as_mut().unwrap().active = false;
        assert_eq!(off.logins_from(off.ufw.as_ref().unwrap(), &[22]), SshFrom::Anyone);

        // SSH comes through a VPN, and this update closes its port: Docker's network is no other way in
        let mut s = vpn_server(vec![listen("tcp", "0.0.0.0", 22, "sshd"), listen("udp", "0.0.0.0", 51820, WIREGUARD)]);
        s.interfaces.push(iface("docker0", &["172.17.0.1/16"], false));
        s.ufw.as_mut().unwrap().rules = parse_ufw_added("ufw allow from 172.17.0.0/16 comment 'sq: containers'\n");
        assert!(try_update(&s, "-", Some("wg0")).unwrap_err().starts_with("SSH is reachable only through wg0"));
    }

    /// `ufw delete 1` was meant to leave SSH open for the office alone, and it left the IPv6 half.
    #[test]
    fn test_ssh_open_to_everybody_over_one_family() {
        let s = on_both(exact(&format!("22/tcp     ALLOW IN    192.0.2.0/24\n{}", HALF)));
        let u = s.ufw.as_ref().unwrap();
        assert_eq!(u.ssh_from(&[22]).text(), "192.0.2.0/24, everybody over IPv6");
        assert!(!u.ssh_from(&[22]).can_be_named());
        let f = review(&s);
        let open = find(&f, "SSH port 22/tcp is open to everyone over IPv6, although over IPv4 only from 192.0.2.0/24");
        assert_eq!((open.level, open.key.as_str()), (Level::Warn, "ssh-ipv6-only:22"));
        assert_eq!(open.fix.as_deref(), Some("sq linux firewall update --ssh-from 192.0.2.0/24"));
        // no update opens it further, and none closes it without a word: `--ssh-from` is there for that
        assert!(cmds(&s, &[], None, None).is_empty(), "{:?}", cmds(&s, &[], None, None));
        assert_eq!(
            cmds(&s, &[], Some("allow"), None),
            ["ufw allow from ::/0 to any port 22 proto tcp comment 'sq: ssh'"],
            "only the half that is there changes"
        );
        let reach = |cmds: &[String], v6: bool| simulate(u, cmds).judge().reach(22, "tcp", v6);
        let office = cmds(&s, &[], None, Some("192.0.2.0/24"));
        assert!(reach(&office, true).nobody() && !reach(&office, false).nobody() && !reach(&office, false).everyone(), "{:?}", office);
        let all = cmds(&s, &[], None, Some("anyone"));
        assert!(all.contains(&"ufw limit 22/tcp comment 'sq: ssh'".to_string()), "{:?}", all);
        assert!(reach(&all, false).everyone() && reach(&all, true).everyone());

        // nothing for IPv4 at all
        let s = on_both(exact(HALF));
        let f = review(&s);
        let open = find(&f, "SSH port 22/tcp is open over IPv6 only: over IPv4 new logins are blocked");
        assert_eq!((open.level, open.fix.as_deref()), (Level::Warn, Some("sq linux firewall update --ssh-from anyone")));
        // what an update without a wish says: nobody gets in when the internet can't reach this server over IPv6
        let says = |s: &FwState, same: bool| {
            super::super::finding::plain(&ssh_line(s, &s.ufw.as_ref().unwrap().ssh_from(&[22]), same, false).unwrap_or_default())
        };
        assert_eq!(says(&s, true), "· SSH stays reachable only from everybody over IPv6 (change it with --ssh-from)");
        let mut four = s.clone();
        four.interfaces = vec![iface("eth0", &["203.0.113.5/24"], true)];
        assert_eq!(
            says(&four, true),
            "⚠ SSH stays closed, new logins are blocked: ufw's rules are for everybody over IPv6, and nobody reaches this server that \
             way (to open it: --ssh-from anyone, or the places you log in from)"
        );
        assert!(says(&four, false).starts_with("· SSH will be reachable only from"));
        let none = on_both(exact("443/tcp     ALLOW IN    Anywhere\n"));
        assert!(
            says(&none, true).starts_with("⚠ SSH stays closed, new logins are blocked: no rule lets anybody in"),
            "{}",
            says(&none, true)
        );
        let open = on_both(exact("22/tcp     ALLOW IN    Anywhere\n"));
        assert_eq!(says(&open, true), "");
        // the other way round is what every server without IPv6 has: a word in the update, and the command
        let s = on_both(exact("22/tcp     LIMIT IN    Anywhere      # sq: ssh\n443/tcp     ALLOW IN    Anywhere      # sq\n"));
        assert!(!review(&s).iter().any(|x| x.key.starts_with("ssh")), "{:#?}", review(&s));
        let plan = plan_commands(&s, &["443/tcp".to_string()], &SshWish::default());
        assert!(plan.cmds.is_empty() && plan.warnings.is_empty(), "{:?}", plan);
        let notes = plan.notes.join("\n");
        assert!(notes.contains("SSH port 22/tcp is open over IPv4 only"), "{}", notes);
        assert!(notes.contains("(to open it there: sudo ufw limit 22/tcp comment 'sq: ssh')"), "{}", notes);
        assert!(notes.contains("443/tcp is open over IPv4 only") && notes.contains("--allow 443/tcp"), "{}", notes);
        // (without an IPv6 address there is nobody to miss it)
        let mut four = s.clone();
        four.interfaces = vec![iface("eth0", &["203.0.113.5/24"], true)];
        let notes = plan_commands(&four, &[], &SshWish::default()).notes.join("\n");
        assert!(!notes.contains("22/tcp"), "{}", notes);
    }

    /// The new port is open to the ones who reach the old one, in each family.
    #[test]
    fn test_a_new_ssh_port_for_the_same_families() {
        let moved = |rules: &str| {
            let status = exact(rules);
            let interfaces = on_both(status.clone()).interfaces;
            let cmds = new_port_rules(&status, &interfaces, &[22], 2222);
            let judge = simulate(&status, &cmds);
            let judge = judge.judge();
            ([judge.reach(2222, "tcp", false).everyone(), judge.reach(2222, "tcp", true).everyone()], cmds)
        };
        assert_eq!(moved(HALF), ([false, true], vec!["ufw limit from ::/0 to any port 2222 proto tcp comment 'sq: ssh'".to_string()]));
        let (open, cmds) = moved("22/tcp     ALLOW IN    Anywhere\n");
        assert_eq!((open, cmds.len()), ([true, false], 1), "{:?}", cmds);
        let (open, cmds) = moved(&format!("22/tcp     ALLOW IN    192.0.2.0/24\n{}", HALF));
        assert_eq!((open, cmds.len()), ([false, true], 2), "{:?}", cmds);
        assert_eq!(
            moved("22/tcp     ALLOW IN    Anywhere\n22/tcp (v6)     ALLOW IN    Anywhere (v6)\n").1,
            ["ufw allow 2222/tcp comment 'sq: ssh'"]
        );
        // a network that somebody shut out of SSH stays out
        let (open, cmds) = moved(
            "22     DENY IN    198.51.100.0/24      # scans\n22/tcp     ALLOW IN    Anywhere\n22/tcp (v6)     ALLOW IN    Anywhere (v6)\n",
        );
        assert_eq!(open, [true, true]);
        assert_eq!(
            cmds,
            ["ufw deny from 198.51.100.0/24 to any port 2222 proto tcp comment 'scans'", "ufw allow 2222/tcp comment 'sq: ssh'"]
        );
    }

    /// `ufw allow in on eth0` lost its IPv4 half, and SSH over IPv4 is for the office.
    #[test]
    fn test_everything_open_over_one_family() {
        let s = on_both(exact("22/tcp     LIMIT IN    203.0.113.9\nAnywhere (v6) on eth0     ALLOW IN    Anywhere (v6)\n"));
        let f = review(&s);
        let all = find(&f, "lets everybody in to every port over IPv6");
        let after = after_fix(&s, all.fix.as_deref().unwrap());
        let judge = after.judge();
        let ssh = |v6: bool| judge.reach(22, "tcp", v6);
        assert!(!ssh(false).everyone() && !ssh(false).nobody(), "over IPv4 nobody new gets in: {:?}", all.fix);
        assert!(ssh(true).everyone() && !judge.reach(5432, "tcp", true).everyone(), "{:?}", all.fix);
    }

    /// `443` is about tcp and udp. Taken apart for one of them, the other one keeps the answer it had.
    #[test]
    fn test_rules_for_both_protocols() {
        let both = |rules: &str| {
            let six: String = rules.lines().map(|l| format!("{} (v6)\n", l.replacen(' ', " (v6) ", 1))).collect();
            exact(&format!("{}{}", rules, six))
        };
        let open = |st: &UfwStatus, port: u16, proto: &str| {
            let judge = st.judge();
            assert_eq!(judge.reach(port, proto, false).everyone(), judge.reach(port, proto, true).everyone());
            judge.everyone(port, proto)
        };
        // (the rules, --allow, --blocked, what has to be open afterwards and what closed)
        type Case = (
            &'static str,
            &'static [&'static str],
            &'static [&'static str],
            &'static [(u16, &'static str)],
            &'static [(u16, &'static str)],
        );
        let cases: [Case; 5] = [
            (
                "443     ALLOW IN    Anywhere\nAnywhere     DENY IN    Anywhere\n",
                &[],
                &["443/udp"],
                &[(443, "tcp")],
                &[(443, "udp"), (80, "tcp")],
            ),
            ("1194/udp     ALLOW IN    Anywhere\n1194     DENY IN    Anywhere\n", &["1194/tcp"], &[], &[(1194, "tcp"), (1194, "udp")], &[]),
            ("443/udp     DENY IN    Anywhere\n443     ALLOW IN    Anywhere\n", &[], &["443/tcp"], &[], &[(443, "tcp"), (443, "udp")]),
            ("8080     DENY IN    Anywhere\nAnywhere     ALLOW IN    Anywhere\n", &["8080/tcp"], &[], &[(8080, "tcp")], &[(8080, "udp")]),
            ("443     ALLOW IN    Anywhere\n", &[], &["443/udp"], &[(443, "tcp")], &[(443, "udp")]),
        ];
        for (rules, allow, block, opened, closed) in cases {
            let st = both(rules);
            let list = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
            let plan = plan_ports(&st, &list(allow), &list(block), None, &[]);
            let after = simulate(&st, &plan.cmds);
            for (port, proto) in opened {
                assert!(open(&after, *port, proto), "{} {:?}: {}/{} is closed: {:?}", rules, block, port, proto, plan);
            }
            for (port, proto) in closed {
                assert!(!open(&after, *port, proto), "{} {:?}: {}/{} is open: {:?}", rules, allow, port, proto, plan);
            }
        }
    }

    /// What a plan can't reach is said, and no command is written that ufw refuses.
    #[test]
    fn test_what_stays_as_it_is_is_said() {
        // an IPv6 address where ufw has no list for IPv6
        let no = UfwStatus { ipv6: Some(false), ..exact("22/tcp     LIMIT IN    Anywhere      # sq: ssh\n") };
        let wish = SshWish { from: Some(SshFrom::Only(places("203.0.113.7,2001:db8::/32"))), verb: None };
        let plan = plan_commands(&on_both(no), &[], &wish);
        assert!(!plan.cmds.iter().any(|c| c.contains("2001:db8")), "{:?}", plan.cmds);
        assert!(
            plan.warnings.iter().any(|w| w.starts_with("SSH port 22/tcp stays closed from 2001:db8::/32: ufw has IPV6=no")),
            "{:?}",
            plan
        );
        // with `allow (incoming)`: a rule for one family stands in front of the new one
        let open = UfwStatus { incoming: "allow".into(), ..exact("Anywhere (v6) on eth0     ALLOW IN    Anywhere (v6)\n") };
        let plan = plan_ports(&open, &[], &["53/udp".to_string()], None, &[]);
        assert_eq!(plan.cmds, ["ufw deny 53/udp comment 'sq: blocked'"]);
        assert!(
            plan.warnings[0].starts_with("53/udp stays open through the rule Anywhere on eth0 ALLOW IN Anywhere"),
            "{:?}",
            plan.warnings
        );
        // a part of a range
        let part = exact("8085/tcp     DENY IN    Anywhere\n");
        let plan = plan_ports(&part, &["8080:8090/tcp".to_string()], &[], None, &[]);
        assert!(plan.warnings[0].starts_with("8085/tcp stays closed over IPv4: the rule \"8085/tcp DENY IN"), "{:?}", plan.warnings);
        // `443` over IPv6 only, while the policy lets everybody in: both families are open, and stay it
        let mut s = on_both(UfwStatus { incoming: "allow".into(), ..exact("443 (v6)     LIMIT IN    Anywhere (v6)\n") });
        s.loaded = s.ufw.as_ref().map(UfwStatus::filter);
        let plan = plan_commands(&s, &["443".to_string()], &SshWish::default());
        assert!(plan.cmds.contains(&"ufw limit 443".to_string()) && plan.warnings.is_empty(), "{:?}", plan);
        assert!(!plan.notes.iter().any(|n| n.starts_with("443")), "{:?}", plan.notes);
        // SSH for a VPN: its clients have addresses of both families
        let s = on_both(exact(
            "22/tcp     LIMIT IN    Anywhere\n22/tcp (v6)     LIMIT IN    Anywhere (v6)\nAnywhere on wg0     ALLOW IN    Anywhere\n",
        ));
        let after = simulate(s.ufw.as_ref().unwrap(), &cmds(&s, &[], None, Some("wg0")));
        let there = |v6: bool| after.filter().reach(&Packet { v6, iface: "wg0", dst: None, proto: "tcp", port: 22 }).everyone();
        assert!(there(false) && there(true) && !after.allows(22, "tcp"), "{:?}", listed(&after));
        // one half of the rule for that VPN is there: it is completed, not taken back
        for half in
            ["22/tcp on wg0     ALLOW IN    Anywhere     # sq: ssh\n", "22/tcp (v6) on wg0     ALLOW IN    Anywhere (v6)     # sq: ssh\n"]
        {
            let s = on_both(exact(half));
            for (verb, word) in [(None, "allow"), (Some("limit"), "limit")] {
                let run = cmds(&s, &[], verb, Some("wg0"));
                assert_eq!(run, [format!("ufw {} in on wg0 to any port 22 proto tcp comment 'sq: ssh'", word)], "{}", half);
            }
            assert!(cmds(&s, &[], None, None).is_empty(), "without a wish it stays as it is");
        }
        let s = on_both(exact(
            "22/tcp on eth0     DENY IN    Anywhere\n20:25/tcp (v6)     ALLOW IN    Anywhere (v6)\n22/tcp (v6) on eth0     DENY IN    Anywhere (v6)\n",
        ));
        let plan = plan_commands(&s, &["80/tcp".to_string()], &SshWish::default());
        assert_eq!(plan.cmds[0], "ufw prepend allow from ::/0 to any port 22 proto tcp comment 'sq: ssh'", "{:?}", plan);
        assert!(plan.warnings.is_empty() && !plan.cmds.iter().any(|c| c.starts_with("ufw allow from ::/0")), "{:?}", plan);
        // the range that opened SSH goes, and stood in front of a rule that refuses everybody
        let s = on_both(exact("20:25/tcp     ALLOW IN    Anywhere\n22/tcp on eth0     DENY IN    Anywhere\n"));
        let plan = plan_commands(&s, &["80/tcp".to_string()], &SshWish::default());
        assert_eq!(plan.cmds[0], "ufw prepend allow from 0.0.0.0/0 to any port 22 proto tcp comment 'sq: ssh'", "{:?}", plan);
        assert!(simulate(s.ufw.as_ref().unwrap(), &plan.cmds).allows(22, "tcp") && plan.warnings.is_empty(), "{:?}", plan);
        // closed over IPv4 by a rule, and open over IPv6 while the policy lets everybody in: no update opens it by itself
        let mut s = on_both(UfwStatus { incoming: "allow".into(), ..exact("80/tcp     DENY IN    Anywhere\n") });
        s.loaded = s.ufw.as_ref().map(UfwStatus::filter);
        assert_eq!(default_allow(&s), "-");
    }

    /// A server with these interfaces, as `read_ufw` hands it over.
    fn on(rules: &str, interfaces: Vec<Interface>) -> FwState {
        let status = exact(rules).placed(&interfaces);
        FwState {
            ufw_installed: true,
            loaded: Some(status.filter()),
            ufw: Some(status),
            interfaces,
            listeners: parse_ss(SS),
            ..Default::default()
        }
    }

    /// The internet at eth0 and a VPN at wg0.
    fn uplink_and_vpn() -> Vec<Interface> {
        vec![iface("eth0", &["203.0.113.5/24", "2a00:1450::5/64"], true), iface("wg0", &["10.8.0.1/24"], false)]
    }

    /// Somebody who comes in on an interface, to this server's public address, gets in to a TCP port.
    fn gets_in(status: &UfwStatus, port: u16, on: &str, client: &str) -> bool {
        let client: IpAddr = client.parse().unwrap();
        let dst = Some(if client.is_ipv6() { "2a00:1450::5" } else { "203.0.113.5" }.parse().unwrap());
        status.filter().reach(&Packet { v6: client.is_ipv6(), iface: on, dst, proto: "tcp", port }).open.contains(client)
    }

    const VPN: (&str, &str) = ("wg0", "10.8.0.9");
    const NET: (&str, &str) = ("eth0", "8.8.4.4");
    const SIX: (&str, &str) = ("eth0", "2a00:db8::9");
    const OFFICE: (&str, &str) = ("eth0", "198.51.100.9");

    /// Whoever reaches the old SSH port reaches the new one, and whoever a rule refuses there stays refused.
    #[test]
    fn test_a_new_ssh_port_for_the_same_people() {
        const EVERYBODY: &str = "22/tcp     ALLOW IN    Anywhere\n22/tcp (v6)     ALLOW IN    Anywhere (v6)\n";
        let many: String = (0..150).map(|i| format!("22/tcp     DENY IN    192.0.2.{}\n", i + 1)).collect();
        let people = [
            VPN,
            NET,
            SIX,
            OFFICE,
            ("eth0", "192.0.2.66"),
            ("eth0", "10.0.0.66"),
            ("eth0", "10.0.0.7"),
            ("eth1", "192.168.7.9"),
            ("br-0123456789ab", "10.42.42.5"),
        ];
        for (rules, let_in) in [
            // closed on the uplink, open to the VPN: by its network, or by the rule for everybody
            ("22/tcp on eth0     DENY IN    Anywhere\n22/tcp     ALLOW IN    10.8.0.0/24\n".to_string(), vec![VPN]),
            (
                "22/tcp on eth0     DENY IN    Anywhere\n22/tcp     ALLOW IN    Anywhere\n".into(),
                vec![VPN, ("eth1", "192.168.7.9"), ("br-0123456789ab", "10.42.42.5")],
            ),
            // the same with the office in front
            (
                "22/tcp     ALLOW IN    198.51.100.0/24\n22/tcp on eth0     DENY IN    Anywhere\n22/tcp     ALLOW IN    10.8.0.0/24\n"
                    .into(),
                vec![VPN, OFFICE],
            ),
            // a rule about every port refuses the VPN, behind the one for SSH
            (format!("{}Anywhere     DENY IN    10.8.0.0/24\n", EVERYBODY), people.to_vec()),
            // one address is refused, in front of a list of ports, a range, or a network that may do everything
            (
                "22/tcp     DENY IN    192.0.2.66\n22,80,443/tcp     ALLOW IN    Anywhere\n".into(),
                people.iter().copied().filter(|(_, a)| *a != "192.0.2.66" && !a.contains(':')).collect(),
            ),
            (
                "22/tcp     DENY IN    192.0.2.66\n20:25/tcp     ALLOW IN    Anywhere\n".into(),
                people.iter().copied().filter(|(_, a)| *a != "192.0.2.66" && !a.contains(':')).collect(),
            ),
            ("22/tcp     DENY IN    10.0.0.66\nAnywhere     ALLOW IN    10.0.0.0/16\n".into(), vec![("eth0", "10.0.0.7")]),
            // refused at the public address alone, and allowed there alone
            (format!("203.0.113.5 22/tcp     DENY IN    Anywhere\n{}", EVERYBODY), vec![SIX]),
            ("203.0.113.5 22/tcp     ALLOW IN    198.51.100.0/24\n".into(), vec![OFFICE]),
            // the lists of the two families differ
            (
                "22/tcp     DENY IN    192.0.2.66\n22/tcp     ALLOW IN    Anywhere\n22/tcp (v6)     DENY IN    Anywhere (v6)\n\
                 22/tcp (v6)     ALLOW IN    2a00:db8::/32\n"
                    .into(),
                people.iter().copied().filter(|(_, a)| *a != "192.0.2.66" && !a.contains(':')).collect(),
            ),
            // refused over IPv4, whichever interface it comes in on: the half for IPv6 opens nothing there
            ("22     REJECT IN    Anywhere\n22/tcp (v6)     ALLOW IN    Anywhere (v6)\n".into(), vec![SIX]),
            // a VPN that runs in a container has a rule of its own next to the one for all containers
            (
                "22/tcp     ALLOW IN    10.42.42.0/24\nAnywhere     ALLOW IN    10.42.42.0/24     # sq: containers\n".into(),
                vec![("br-0123456789ab", "10.42.42.5")],
            ),
            (format!("{}{}", many, EVERYBODY), people.iter().copied().filter(|(_, a)| *a != "192.0.2.66").collect()),
        ] {
            let mut interfaces = uplink_and_vpn();
            interfaces.push(iface("eth1", &["192.168.7.1/24"], false));
            interfaces.push(iface("br-0123456789ab", &["10.42.42.1/24"], false));
            let s = on(&rules, interfaces);
            let u = s.ufw.as_ref().unwrap();
            let who = |st: &UfwStatus, port: u16| -> Vec<(&str, &str)> {
                people.into_iter().filter(|(on, client)| gets_in(st, port, on, client)).collect()
            };
            assert_eq!(who(u, 22), let_in, "{}", rules);
            let plan = new_port(u, &s.interfaces, &[22], 2222);
            let after = simulate(u, &plan.rules);
            assert_eq!(who(&after, 2222), let_in, "{}\n{:#?}", rules, plan);
            assert_eq!(who(&after, 22), let_in, "the old port stays as it is");
            assert_eq!(plan.note, None, "{}", rules);
        }
    }

    /// A blocklist is no list to copy: then it is said who gets in at the new port.
    #[test]
    fn test_a_new_ssh_port_that_differs() {
        let many: String = (0..250).map(|i| format!("22/tcp     DENY IN    192.0.2.{}\n", i + 1)).collect();
        let s = on(&format!("{}22/tcp     ALLOW IN    Anywhere\n", many), uplink_and_vpn());
        let plan = new_port(s.ufw.as_ref().unwrap(), &s.interfaces, &[22], 2222);
        assert_eq!(plan.rules, ["ufw allow from 0.0.0.0/0 to any port 2222 proto tcp comment 'sq: ssh'"]);
        let note = plan.note.unwrap();
        assert!(
            note.starts_with("192.0.2.1, 192.0.2.2/31, 192.0.2.4/30 and ") && note.contains(" more are refused at the old port"),
            "{}",
            note
        );
        // somebody refuses the VPN at the new port already
        let s = on(
            "22/tcp     ALLOW IN    Anywhere\n2222/tcp     DENY IN    10.8.0.0/24\n2222/tcp     ALLOW IN    Anywhere\n",
            uplink_and_vpn(),
        );
        let u = s.ufw.as_ref().unwrap();
        let plan = new_port(u, &s.interfaces, &[22], 2222);
        assert_eq!((plan.rules.len(), plan.note.as_deref()), (0, Some("10.8.0.0/24 no longer get in (another rule comes first)")));
        assert!(!gets_in(u, 2222, VPN.0, VPN.1) && gets_in(u, 2222, NET.0, NET.1));
        // the hint when sq has no rule to copy: never "for everybody" where SSH is for a few
        let mut s = on("22/tcp     ALLOW IN    198.51.100.0/24\n", uplink_and_vpn());
        assert_eq!(s.how_to_open(2222), "sudo ufw allow from <the address you log in from> to any port 2222 proto tcp");
        s.session = session("198.51.100.9", "eth0");
        assert_eq!(s.how_to_open(2222), "sudo ufw allow from 198.51.100.9 to any port 2222 proto tcp");
        let s = on("22/tcp     ALLOW IN    Anywhere\n", uplink_and_vpn());
        assert_eq!(s.how_to_open(2222), "sq linux firewall update --allow 2222/tcp");
    }

    /// SSH for the admin alone, everything else for the whole VPN: an update for a website leaves it like that. (The new rule
    /// would have replaced the one that refuses.)
    #[test]
    fn test_no_update_turns_a_refusal_round() {
        for rules in [
            "22/tcp     ALLOW IN    10.8.0.5\n22/tcp     DENY IN    10.8.0.0/24\nAnywhere     ALLOW IN    10.8.0.0/24\n",
            "22/tcp     ALLOW IN    10.8.0.5\n22/tcp     REJECT IN    10.8.0.0/24\nAnywhere     ALLOW IN    10.8.0.0/24\n",
            "22/tcp     ALLOW IN    10.8.0.5\n22/tcp on wg0     DENY IN    Anywhere\nAnywhere on wg0     ALLOW IN    Anywhere\n",
        ] {
            for active in [true, false] {
                let mut s = on(rules, uplink_and_vpn());
                s.ufw.as_mut().unwrap().active = active;
                let u = s.ufw.clone().unwrap();
                assert_eq!(u.ssh_from(&[22]).to_string(), "10.8.0.5", "{}", rules);
                let plan = cmds(&s, &["443/tcp"], None, None);
                assert!(!plan.iter().any(|c| c.contains("22")), "{:?}", plan);
                let after = simulate(&u, &plan);
                assert!(gets_in(&after, 22, "wg0", "10.8.0.5") && !gets_in(&after, 22, VPN.0, VPN.1), "{:?}", plan);
            }
        }
        // the range that opens SSH goes, and somebody shut the public address: it stays shut
        let s = on(
            "203.0.113.5 22/tcp     DENY IN    Anywhere\n20:25/tcp     LIMIT IN    Anywhere\nAnywhere     DENY IN    198.51.100.0/24\n",
            uplink_and_vpn(),
        );
        let u = s.ufw.as_ref().unwrap();
        let after = simulate(u, &cmds(&s, &["80/tcp"], None, None));
        assert!(!gets_in(u, 22, NET.0, NET.1) && !gets_in(&after, 22, NET.0, NET.1), "{:?}", listed(&after));
    }

    /// sq's rule for a network of containers stays when the network is removed: it is no place that people log in from.
    #[test]
    fn test_a_network_of_containers_that_is_gone() {
        const GONE: &str = "Anywhere     ALLOW IN    172.18.0.0/16     # sq: containers\n";
        let s = on(GONE, uplink_and_vpn());
        let shut = review(&s);
        let shut = find(&shut, "SSH port 22/tcp is open only from 172.18.0.0/16 (this server's containers)");
        assert_eq!((shut.level, shut.fix.as_deref()), (Level::Warn, Some("sq linux firewall update --ssh-from anyone")));
        // the IPv6 half of the rule for SSH is left
        let f = review(&on(&format!("{}{}", GONE, HALF), uplink_and_vpn()));
        let half = find(&f, "SSH port 22/tcp is open over IPv6 only");
        assert_eq!(half.fix.as_deref(), Some("sq linux firewall update --ssh-from anyone"));
        // from the console: the last rule for people goes
        let s = on(&format!("22/tcp     ALLOW IN    Anywhere\n{}", GONE), uplink_and_vpn());
        let after = simulate(s.ufw.as_ref().unwrap(), &["ufw delete allow 22/tcp".to_string()]);
        assert!(check_ssh(&s, &after, None).unwrap_err().starts_with("after this update nobody could log in over SSH any more"));
        // the network is another interface's now: then it is one of people
        let mut interfaces = uplink_and_vpn();
        interfaces.push(iface("eth1", &["172.18.0.1/16"], false));
        find(&review(&on(GONE, interfaces)), "SSH port 22/tcp is open only from 172.18.0.0/16: logins from anywhere else are blocked");
    }

    /// On a bridge of containers only their addresses count: the office never comes in there.
    #[test]
    fn test_an_office_does_not_come_in_on_a_bridge() {
        let docker = |rules: &str| {
            let mut interfaces = uplink_and_vpn();
            interfaces.push(iface("docker0", &["172.17.0.1/16"], false));
            on(rules, interfaces)
        };
        const SHUT: &str = "22/tcp on eth0     DENY IN    Anywhere\n22/tcp     ALLOW IN    198.51.100.0/24\n";
        let s = docker(SHUT);
        let f = review(&s);
        let shut = find(&f, "SSH port 22/tcp is not allowed: new logins are blocked");
        assert_eq!((shut.level, shut.fix.as_deref()), (Level::Fail, Some("sq linux firewall update --ssh-from anyone")));
        // the only rule that lets the office in goes, seen from the console
        let s = docker(&format!("22/tcp on eth0     ALLOW IN    198.51.100.0/24\n{}", SHUT));
        let gone = "ufw delete allow in on eth0 from 198.51.100.0/24 to any port 22 proto tcp".to_string();
        let why = check_ssh(&s, &simulate(s.ufw.as_ref().unwrap(), &[gone]), None).unwrap_err();
        assert!(why.contains("nobody could log in over SSH any more: the rule \"22/tcp on eth0 DENY IN Anywhere\" comes first"), "{}", why);
        // everything is closed on the way to the internet: one rule for SSH would not help
        let f = review(&docker(
            "Anywhere on eth0     DENY IN    Anywhere\n22/tcp     ALLOW IN    198.51.100.0/24\nAnywhere (v6) on eth0     DENY IN    Anywhere (v6)\n",
        ));
        let shut = find(&f, "SSH port 22/tcp is not allowed");
        assert_eq!((shut.level, &shut.fix), (Level::Fail, &None));
        let details = shut.details.iter().map(|d| super::super::finding::plain(d)).collect::<Vec<_>>();
        assert_eq!(
            details,
            [
                "the rule \"Anywhere on eth0 DENY IN Anywhere\" refuses them: delete it (sudo ufw delete deny in on eth0), then: sq linux \
                 firewall update --ssh-from anyone",
                "or only for the places you log in from, e.g. --ssh-from 203.0.113.7,wg0"
            ]
        );
        // a VPN that runs in a container
        let s = docker("22/tcp     ALLOW IN    172.17.0.0/16\n");
        assert!(!review(&s).iter().any(|x| x.key.starts_with("ssh-blocked")));
    }

    /// `br-…` is what Docker calls its bridges, and what people call theirs.
    #[test]
    fn test_bridges_that_are_not_for_containers() {
        const LATE: &str = "22     ALLOW IN    Anywhere\n22/tcp     DENY IN    Anywhere\n";
        for uplink in ["br0", "br-ex"] {
            let s = on(LATE, vec![iface(uplink, &["203.0.113.5/24"], true)]);
            let f = review(&s);
            let late = find(&f, "comes too late");
            assert_eq!(late.fix.as_deref(), Some("sudo ufw delete deny 22/tcp"), "moved to the front it would close SSH");
            let office = on("Anywhere     ALLOW IN    198.51.100.0/24\n", vec![iface(uplink, &["203.0.113.5/24"], true)]);
            find(&review(&office), "SSH port 22/tcp is open only from 198.51.100.0/24: logins from anywhere else are blocked");
            let after = simulate(s.ufw.as_ref().unwrap(), &["ufw delete allow 22".to_string()]);
            assert!(check_ssh(&s, &after, None).is_err());
        }
        // a LAN with a network card in the bridge, and one without
        for (card, people) in [(true, true), (false, false)] {
            let lan = Interface { card, ..iface("br-lan", &["192.168.7.1/24"], false) };
            let s = on("Anywhere on br-lan     ALLOW IN    Anywhere\n", vec![iface("eth0", &["203.0.113.5/24"], true), lan]);
            let open = review(&s).iter().any(|x| x.key.starts_with("ssh-blocked"));
            assert_eq!(
                (open, s.closed_for_ssh(), s.ufw.as_ref().unwrap().ssh_from(&[22]).to_string()),
                (!people, !people, "br-lan".into())
            );
        }
    }

    /// `ufw deny to <one address of this server> port 22`: what opens SSH everywhere else does nothing there.
    #[test]
    fn test_ssh_closed_at_one_address() {
        let shut = "203.0.113.5 22/tcp     REJECT IN    Anywhere\n";
        let s = on(&format!("{}22/tcp     ALLOW IN    Anywhere\n", shut), uplink_and_vpn());
        let warned = |from: &str| {
            let from = if from == "anyone" { SshFrom::Anyone } else { SshFrom::Only(places(from)) };
            plan_commands(&s, &[], &SshWish { from: Some(from), verb: None }).warnings
        };
        let by = "the rule \"203.0.113.5 22/tcp REJECT IN Anywhere\" comes first (to delete it: sudo ufw delete reject to 203.0.113.5 port 22 \
                  proto tcp)";
        assert_eq!(warned("anyone"), [format!("SSH port 22/tcp stays closed at 203.0.113.5: {}", by)]);
        assert_eq!(warned("198.51.100.0/24"), [format!("SSH port 22/tcp stays closed from 198.51.100.0/24 at 203.0.113.5: {}", by)]);
        // the review: no `--ssh-from` helps
        let mut only = s.clone();
        only.interfaces = vec![iface("eth0", &["203.0.113.5/24"], true)];
        let f = review(&only);
        let blocked = find(&f, "SSH port 22/tcp is not allowed: new logins are blocked");
        assert_eq!((blocked.fix.as_deref(), blocked.details.len()), (None, 1));
        assert!(
            blocked.details[0].contains("refuses them: delete it (sudo ufw delete reject to 203.0.113.5 port 22 proto tcp)"),
            "{:?}",
            f
        );
        let line = ssh_line(&only, &SshFrom::Anyone, true, false).unwrap();
        assert!(line.contains("another rule comes first (see: sq linux firewall review)"), "{}", line);
        // connected there, and ufw is about to be turned on
        let mut off = only.clone();
        off.ufw.as_mut().unwrap().active = false;
        off.loaded = Some(Filter::default());
        off.session = session("198.51.100.9", "eth0");
        let why = try_update(&off, "-", None).unwrap_err();
        assert!(why.ends_with("refuses it (delete it: sudo ufw delete reject to 203.0.113.5 port 22 proto tcp)"), "{}", why);
        // open at one address
        let s = on("203.0.113.5 22/tcp     ALLOW IN    Anywhere\n", uplink_and_vpn());
        let from = s.logins_from(s.ufw.as_ref().unwrap(), &[22]);
        let line = ssh_line(&s, &from, true, false).unwrap();
        assert!(line.ends_with("SSH stays as it is: open to everybody by a ufw rule for one address of this server"), "{}", line);
    }

    /// Who is behind an interface: its networks and the routes through it, not every address a rule names.
    #[test]
    fn test_who_is_behind_an_interface() {
        let site = Interface { routes: vec![Network::parse("192.168.50.0/24").unwrap()], ..iface("wg0", &["10.8.0.1/24"], false) };
        let s = on(
            "22/tcp on eth0     DENY IN    Anywhere\n22/tcp     ALLOW IN    192.168.50.0/24\n",
            vec![iface("eth0", &["203.0.113.5/24"], true), site],
        );
        find(&review(&s), "SSH port 22/tcp is open only from 192.168.50.0/24 on wg0");
        assert_eq!(s.ufw.as_ref().unwrap().ssh_from(&[22]).to_string(), "192.168.50.0/24");
        // nobody comes in there over IPv6, where all networks are IPv4
        let mut s = on("22/tcp on wg0     DENY IN    Anywhere\n22/tcp on wg0 (v6)     ALLOW IN    Anywhere (v6)\n", uplink_and_vpn());
        assert!(s.ufw.as_ref().unwrap().ssh_from(&[22]).is_nobody());
        // nothing is known about a VPN with single addresses
        s = on(
            "22/tcp on tailscale0     ALLOW IN    Anywhere\n",
            vec![iface("eth0", &["203.0.113.5/24"], true), iface("tailscale0", &["100.64.0.5"], false)],
        );
        assert_eq!(s.ufw.as_ref().unwrap().ssh_from(&[22]).to_string(), "tailscale0");
        assert!(!s.closed_for_ssh());
        // an update that was told who may log in doesn't offer it again
        let s = on("Anywhere on eth0     DENY IN    Anywhere\n", uplink_and_vpn());
        let says = |asked: bool| ssh_line(&s, &SshFrom::Only(Vec::new()), true, asked).unwrap();
        assert!(says(false).contains("(to open it: --ssh-from anyone") && !says(true).contains("--ssh-from"), "{}", says(true));
    }

    #[test]
    fn test_ports_named_twice() {
        assert!(overlap("6000:6007/tcp", "6003/tcp") && overlap("6003/tcp", "6000:6007/tcp") && overlap("443/tcp", "443/tcp"));
        assert!(overlap("6000:6007/tcp", "6007:6010/tcp") && overlap("80,443/tcp", "443/tcp"));
        assert!(!overlap("6000:6007/tcp", "6003/udp") && !overlap("6000:6007/tcp", "6008/tcp") && !overlap("80/tcp", "443/tcp"));
    }

    /// Docker sends visitors over IPv4 past ufw. The ones over IPv6 come in through its proxy, where ufw's rules count.
    #[test]
    fn test_ports_behind_dockers_proxy() {
        let docker = |status: UfwStatus| {
            let mut s = on_both(status);
            s.docker = true;
            s.listeners = vec![
                listen("tcp", "0.0.0.0", 22, "sshd"),
                listen("tcp", "[::]", 22, "sshd"),
                listen("tcp", "0.0.0.0", 443, DOCKER_PROXY),
                listen("tcp", "[::]", 443, DOCKER_PROXY),
                listen("tcp", "0.0.0.0", 8080, DOCKER_PROXY),
                listen("tcp", "[::]", 8080, DOCKER_PROXY),
            ];
            s
        };
        let off = docker(UfwStatus { active: false, ipv6: Some(true), outside: "eth0".into(), ..Default::default() });
        // the website is kept, the other one is named before ufw shuts it for them
        assert_eq!(default_allow(&off), "443/tcp");
        let q = port_questions(&off);
        let web = q.keep.iter().find(|q| q.port == "443/tcp").unwrap();
        assert!(web.about.contains("over IPv6") && web.breaks.contains("over IPv6") && web.default_yes, "{} {}", web.about, web.breaks);
        assert!(!q.open.iter().any(|q| q.port == "8080/tcp"));
        let note = q.notes.iter().find(|n| n.contains("8080/tcp")).unwrap_or_else(|| panic!("{:?}", q.notes));
        assert!(note.contains("sudo ufw allow 8080/tcp") && note.contains("over IPv6"), "{}", note);
        // a rule that opens everything goes: the website keeps its visitors over IPv6
        let all = "Anywhere     ALLOW IN    Anywhere\nAnywhere (v6)     ALLOW IN    Anywhere (v6)\n";
        let s = docker(exact(all));
        let f = review(&s);
        let open = find(&f, "lets everybody in to every port");
        assert!(after_fix(&s, open.fix.as_deref().unwrap()).allows(443, "tcp"), "{:?}", open.fix);
        assert!(open.details.iter().any(|d| d.contains("8080/tcp (docker-proxy: over IPv6, and for containers)")), "{:?}", open.details);
        // a container calls another one by this server's name
        let networks = [("docker0".to_string(), Network::parse("172.17.0.0/16").unwrap())];
        let talk = "0 0 203.0.113.5:8080 172.17.0.3:51022\n";
        assert_eq!(guest_connections(talk, &networks, &s.listeners), ["8080/tcp (docker-proxy)"]);
    }

    /// sshd answers on several ports: one of them is enough.
    #[test]
    fn test_all_ssh_ports_are_dropped() {
        let s = on_both(exact("2222/tcp     ALLOW IN    Anywhere\n2222/tcp (v6)     ALLOW IN    Anywhere (v6)\n"));
        let u = s.ufw.as_ref().unwrap();
        assert!(s.drops(u, &[22]) && !s.drops(u, &[2222]) && !s.drops(u, &[22, 2222]) && !s.drops(u, &[2222, 22]));
    }
}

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

use super::ssh;
use super::sys::{self, Finding, PromptSpec, ValueKind};
use crate::{color, util};
use std::collections::BTreeMap;
use std::path::Path;

const CMD: &str = "sq linux firewall";
const FIX: &str = "sq linux firewall update";
const UFW_CONF: &str = "/etc/ufw/ufw.conf";
const UFW_DEFAULTS: &str = "/etc/default/ufw";
const UFW_FILES: &[&str] = &["/etc/ufw/user.rules", "/etc/ufw/user6.rules", UFW_DEFAULTS, UFW_CONF];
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

fn split_columns(line: &str) -> Vec<String> {
    line.split("  ").map(str::trim).filter(|c| !c.is_empty()).map(String::from).collect()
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
            let cols = split_columns(t);
            if cols.len() < 3 {
                continue;
            }
            let (from, comment) = match cols[2..].join("  ").split_once('#') {
                Some((f, c)) => (f.trim().to_string(), c.trim().to_string()),
                None => (cols[2..].join(" "), String::new()),
            };
            let v6 = cols[0].ends_with("(v6)");
            st.rules.push(UfwRule { to: cols[0].trim_end_matches("(v6)").trim().to_string(), action: cols[1].clone(), from, comment, v6 });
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
        let tokens: Vec<&str> = main.split_whitespace().collect();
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
            (tokens[idx..].join(" "), tokens[idx..].join(" "))
        } else {
            (first.to_string(), "Anywhere".to_string())
        };
        rules.push(UfwRule { to, action: format!("{} {}", tokens[1].to_uppercase(), dir.to_uppercase()), from, comment, v6: false });
    }
    rules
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
pub fn to_covers(to: &str, port: u16, proto: &str) -> bool {
    let to = to.split(" on ").next().unwrap_or(to).trim();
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

impl UfwStatus {
    /// Open to everyone (ALLOW/LIMIT IN from Anywhere).
    pub fn allows(&self, port: u16, proto: &str) -> bool {
        self.rules.iter().any(|r| is_open_rule(r) && to_covers(&r.to, port, proto))
    }

    /// A simple spec (`80/tcp`, `53`) is already open through another rule (e.g. `80,443/tcp` or an app profile).
    fn covers_spec(&self, spec: &str) -> bool {
        let (port, proto) = match spec.split_once('/') {
            Some((p, pr)) => (p, Some(pr)),
            None => (spec, None),
        };
        let Ok(port) = port.parse::<u16>() else {
            return false;
        };
        let open = |proto: &str| self.rules.iter().any(|r| is_open_rule(r) && !r.to.contains(" on ") && to_covers(&r.to, port, proto));
        match proto {
            Some(p) => open(p),
            None => open("tcp") && open("udp"),
        }
    }

    /// Simple `port/proto` rules open to everyone: the set `update` manages. (spec, action) without v6 duplicates.
    pub fn managed_rules(&self) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = Vec::new();
        for r in self.rules.iter().filter(|r| is_open_rule(r) && !r.to.contains(" on ")) {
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
    /// An nftables `hook input` chain with `policy drop` exists (checked when ufw is not active; needs root).
    pub nft_input_drop: Option<bool>,
    pub listeners: Vec<Listener>,
    pub ssh_ports: Vec<u16>,
    pub docker: bool,
}

impl Default for FwState {
    fn default() -> Self {
        Self {
            ufw_installed: false,
            ufw: None,
            ufw_enabled_conf: false,
            firewalld_active: false,
            nft_input_drop: Some(false),
            listeners: Vec::new(),
            ssh_ports: vec![22],
            docker: false,
        }
    }
}

impl FwState {
    pub fn ufw_active(&self) -> bool {
        self.ufw.as_ref().map(|u| u.active).unwrap_or(self.ufw_enabled_conf)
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

    fn docker_published(&self) -> bool {
        self.listeners.iter().any(|l| l.process == "docker-proxy" && l.is_public())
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
    let nft_input_drop = if ufw_active || !sys::command_exists("nft") {
        Some(false)
    } else {
        sys::exec_root_noninteractive("nft list ruleset").map(|o| o.lines().any(|l| l.contains("hook input") && l.contains("policy drop")))
    };
    FwState {
        ufw_installed,
        ufw,
        ufw_enabled_conf: ufw_enabled(),
        firewalld_active: sys::unit_active("firewalld"),
        nft_input_drop,
        listeners: listening_sockets(),
        ssh_ports: ssh::current_ports(),
        docker: sys::command_exists("dockerd") || Path::new("/var/lib/docker").is_dir(),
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
        Backend::Nftables => format!("nftables {} {}", color::green("input filter"), color::gray("(policy drop)")),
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
                let to = if r.v6 { format!("{} (v6)", r.to) } else { r.to.clone() };
                vec![to, r.action.clone(), r.from.clone(), color::gray(&r.comment)]
            })
            .collect();
        lines.extend(sys::table(&["ufw rule", "action", "from", "comment"], &rows));
    }

    let ufw = s.ufw.as_ref().filter(|u| u.active);
    lines.push(String::new());
    let rows: Vec<Vec<String>> = public_ports(&s.listeners)
        .into_iter()
        .map(|((port, proto), (addrs, process))| {
            let status = match (s.backend(), ufw) {
                (Backend::Ufw, Some(u)) if u.allows(port, &proto) => color::green("allowed"),
                (Backend::Ufw, Some(_)) => color::gray("blocked"),
                (Backend::None, _) => color::yellow("exposed"),
                _ => color::gray("see firewall"),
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
    lines.push(sys::row(
        "docker",
        if s.docker { color::yellow("installed (published ports bypass ufw)") } else { color::gray("not installed") },
    ));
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
                    if !u.allows(*p, "tcp") {
                        f.push(sys::fail(format!("SSH port {}/tcp is not allowed: new logins are blocked", p)).with_fix(FIX));
                    }
                }
                let (open, blocked): (Vec<_>, Vec<_>) = public.iter().partition(|((p, proto), _)| u.allows(*p, proto));
                if !open.is_empty() {
                    f.push(sys::info(format!(
                        "open to everyone: {}",
                        list(open.iter().map(|((p, pr), (_, pc))| port_label(*p, pr, pc)).collect())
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
            f.push(sys::ok("nftables input filter active (policy drop)"));
            f.push(sys::info("sq manages ufw only: check the rules with nft list ruleset"));
        }
        Backend::None => {
            f.push(sys::fail("no host firewall is active (your provider's cloud firewall may still filter traffic)").with_fix(FIX));
            if !public.is_empty() {
                f.push(sys::warn(format!(
                    "reachable from the internet: {}",
                    list(public.iter().map(|((p, pr), (_, pc))| port_label(*p, pr, pc)).collect())
                )));
            }
            if s.nft_input_drop.is_none() {
                f.push(sys::info("nftables rules need root to check (run without --no-sudo)"));
            }
        }
    }

    if s.docker {
        let msg =
            "Docker publishes ports (-p) through its own iptables rules, bypassing ufw: publish on 127.0.0.1 or filter in DOCKER-USER";
        if s.docker_published() { f.push(sys::warn(msg)) } else { f.push(sys::info(format!("Docker installed: {}", msg))) }
    }
    f
}

/// ufw commands that move the current state to: default deny incoming, SSH ports via `ssh_rule`, `wanted` open.
pub fn plan_commands(s: &FwState, wanted: &[String], ssh_rule: &str) -> Vec<String> {
    let status = s.ufw.clone().unwrap_or_default();
    let mut cmds = Vec::new();
    if status.incoming != "deny" || !status.active {
        cmds.push("ufw default deny incoming".to_string());
    }
    if status.outgoing != "allow" || !status.active {
        cmds.push("ufw default allow outgoing".to_string());
    }
    let managed = status.managed_rules();
    let ssh_specs: Vec<String> = s.ssh_ports.iter().map(|p| format!("{}/tcp", p)).collect();
    for spec in &ssh_specs {
        if !managed.iter().any(|(m, action)| m == spec && action == ssh_rule) {
            cmds.push(format!("ufw {} {} comment 'sq: ssh'", ssh_rule, spec));
        }
    }
    for spec in wanted.iter().filter(|w| !ssh_specs.contains(w)) {
        if !managed.iter().any(|(m, _)| m == spec) && !status.covers_spec(spec) {
            cmds.push(format!("ufw allow {} comment 'sq'", spec));
        }
    }
    for (spec, action) in &managed {
        if !ssh_specs.contains(spec) && !wanted.contains(spec) {
            cmds.push(format!("ufw delete {} {}", action, spec));
        }
    }
    if !status.active {
        cmds.push("ufw --force enable".to_string());
    }
    cmds
}

/// Default allow list: existing simple rules (minus SSH) plus 80/443 when a web server listens publicly.
fn default_allow(s: &FwState) -> String {
    let ssh: Vec<String> = s.ssh_ports.iter().map(|p| format!("{}/tcp", p)).collect();
    let mut out: Vec<String> = s
        .ufw
        .as_ref()
        .map(|u| u.managed_rules().into_iter().map(|(spec, _)| spec).filter(|spec| !ssh.contains(spec)).collect())
        .unwrap_or_default();
    let public = public_ports(&s.listeners);
    for p in [80u16, 443] {
        let spec = format!("{}/tcp", p);
        if public.contains_key(&(p, "tcp".to_string())) && !out.contains(&spec) {
            out.push(spec);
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
    let opts = sys::parse_or_exit(CMD, args, &["--allow", "--ssh"], &["--no-revert"]);
    if opts.help {
        return print_help();
    }
    let real = sys::require_linux(opts.dry_run);
    let mut state = if real {
        sys::prepare_root_reads(false);
        load_state()
    } else {
        FwState::default()
    };

    if real {
        match state.backend() {
            Backend::Firewalld | Backend::Nftables => {
                let name = if state.backend() == Backend::Firewalld { "firewalld" } else { "an nftables ruleset" };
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

    println!("{}", summary_line(&state));

    let ssh_list = state.ssh_ports.iter().map(|p| format!("{}/tcp", p)).collect::<Vec<_>>().join(", ");
    let allow_hint = format!("80/tcp, 443/tcp, 51820/udp   (SSH {} is always kept)", ssh_list);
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
        },
    ) else {
        return sys::cancelled();
    };
    let current_ssh_rule = state
        .ufw
        .as_ref()
        .and_then(|u| u.managed_rules().into_iter().find(|(spec, _)| ssh_list.contains(spec.as_str())).map(|(_, a)| a))
        .unwrap_or_else(|| "allow".to_string());
    let Some(ssh_rule) = sys::resolve_value(
        &opts,
        &PromptSpec {
            flag: "--ssh",
            label: "SSH rule",
            about: "how the SSH port is opened",
            hint: "allow, limit (blocks an IP after 6 connections in 30s)",
            default: current_ssh_rule,
            kind: ValueKind::Choice(SSH_RULE),
            optional: false,
        },
    ) else {
        return sys::cancelled();
    };

    let wanted: Vec<String> = if allow == "-" { Vec::new() } else { allow.split(',').map(String::from).collect() };
    let cmds = plan_commands(&state, &wanted, &ssh_rule);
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
    if state.docker {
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

    if !sys::confirm_apply(&opts, "apply?") {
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
  review    check that a firewall is active, incoming is denied, SSH is allowed, and what is exposed
  update    ufw: install if missing, default deny incoming / allow outgoing, keep the SSH port open,
            allow the ports you list (removing other simple port rules), enable; then asks you to
            confirm a fresh login (auto-revert)

{update_opts}
  --allow <ports>       ports open to everyone besides SSH, e.g. 80/tcp,443/tcp; '-' = none
                        (default: current simple rules + 80/443 when a web server listens)
  --ssh <allow|limit>   how the SSH port is opened; limit blocks an IP after 6 connections in 30s
  --no-revert           apply without the auto-revert timer / confirmation

{common}
  -y, --yes          no value prompts and no "apply?" question (the keep-or-revert check still runs)
  --dry-run          preview the ufw commands and stop (also runs on macOS)
  --no-sudo          show/review: never ask for the sudo password (ufw rules are skipped)
  -h, --help         show this help message

notes: hosts already filtered by firewalld or an nftables ruleset are left alone. Docker-published
       ports bypass ufw. Rules restricted to an address or interface are kept as they are.

{examples}
  sq linux firewall
  sq linux firewall review
  sq linux firewall update
  sq linux firewall update --allow 80/tcp,443/tcp --ssh limit -y"#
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
        assert!(review(&s).iter().any(|x| x.level == sys::Level::Info && x.message.contains("DOCKER-USER")));
        s.listeners.push(Listener { proto: "tcp".into(), addr: "0.0.0.0".into(), port: 8081, process: "docker-proxy".into() });
        assert!(review(&s).iter().any(|x| x.level == sys::Level::Warn && x.message.contains("DOCKER-USER")));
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
    fn test_parse_ufw_added_while_inactive() {
        let out = "Added user rules (see 'ufw status' for running firewall):\nufw limit 22/tcp comment 'sq: ssh'\nufw allow in 8080/tcp\nufw allow from 10.0.0.0/8 to any port 5432\n";
        let rules = parse_ufw_added(out);
        assert_eq!(rules.len(), 3);
        assert_eq!((rules[0].to.as_str(), rules[0].action.as_str(), rules[0].comment.as_str()), ("22/tcp", "LIMIT IN", "sq: ssh"));
        assert_eq!(rules[1].to, "8080/tcp");
        assert!(!is_open_rule(&rules[2]), "address-restricted rule is not open to everyone");
        let st = UfwStatus { active: false, rules, ..Default::default() };
        assert_eq!(st.managed_rules(), vec![("22/tcp".to_string(), "limit".to_string()), ("8080/tcp".to_string(), "allow".to_string())]);
    }

    #[test]
    fn test_default_allow() {
        assert_eq!(default_allow(&state(Some(UFW))), "8080/tcp,80/tcp");
        assert_eq!(default_allow(&FwState::default()), "-");
    }
}

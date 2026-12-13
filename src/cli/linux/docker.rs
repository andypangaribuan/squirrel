/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! `sq linux docker` — container log size limits (`/etc/docker/daemon.json` log-opts), log cleanup, and what
//! containers expose.
//!
//! Docker's default `json-file` log driver keeps every line forever, a classic way to fill a VPS disk.
//! `update` merges `max-size` / `max-file` into daemon.json (other keys are kept). The limits only apply to
//! containers created afterwards, so review lists containers that still log without a limit.
//!
//! Exposure: Docker publishes ports (`-p 5432:5432`) through its own iptables rules, ahead of ufw, so a port
//! published on all interfaces is open to the internet whatever ufw says. Review lists them per container
//! (databases and internal services fail), plus privileged containers, mounted Docker sockets, host networking,
//! a Docker API on TCP, and the `docker` group (root without a password). `update --bind local` sets
//! daemon.json `"ip": "127.0.0.1"` so ports published without an address stay on this host.
//!
//! Each public port is matched to its entry in the compose file (`com.docker.compose.project.config_files`), so the
//! warning shows the line to change. A port that is public on purpose ends that line with `# sq-firewall-exception`
//! (or, for `docker run`, has the label `sq-firewall-exception=<port>`): it is then listed as a note, not a warning.

use super::firewall;
use super::sys::{self, Finding, PromptSpec, ValueKind};
use super::users;
use crate::{color, util};
use serde_json::{Map, Value};
use std::path::Path;

pub const DAEMON_JSON: &str = "/etc/docker/daemon.json";
const CMD: &str = "sq linux docker";
const FIX_UPDATE: &str = "sq linux docker update";
const FIX_CLEAN: &str = "sq linux docker clean";
const FIX_BIND: &str = "sq linux docker update --bind local";
const DEFAULT_MAX_SIZE: &str = "10M";
const DEFAULT_MAX_FILE: &str = "3";
const DEFAULT_TRUNCATE: &str = "100M";
const YES_NO: &[&str] = &["yes", "no"];
const BIND_CHOICES: &[&str] = &["all", "local"];
/// daemon.json `"ip"` for `--bind local`.
const LOCAL_BIND: &str = "127.0.0.1";

/// Ports of databases, caches, brokers and control APIs: never meant to face the internet.
const INTERNAL_PORTS: &[(u16, &str)] = &[
    (111, "rpcbind"),
    (1433, "sql server"),
    (1521, "oracle"),
    (2049, "nfs"),
    (2181, "zookeeper"),
    (2375, "docker api"),
    (2376, "docker api"),
    (2379, "etcd"),
    (3306, "mysql"),
    (4222, "nats"),
    (5432, "postgres"),
    (5672, "rabbitmq"),
    (5984, "couchdb"),
    (6379, "redis"),
    (6443, "kubernetes api"),
    (7687, "neo4j"),
    (8086, "influxdb"),
    (8500, "consul"),
    (9042, "cassandra"),
    (9092, "kafka"),
    (9200, "elasticsearch"),
    (9300, "elasticsearch"),
    (10250, "kubelet"),
    (11211, "memcached"),
    (15672, "rabbitmq admin"),
    (26257, "cockroachdb"),
    (27017, "mongodb"),
];
const WEB_PORTS: &[u16] = &[80, 443];

pub fn installed() -> bool {
    sys::command_exists("dockerd") || sys::command_exists("docker")
}

/// Run a docker CLI command directly (docker group) or via passwordless sudo.
fn docker_out(args: &str) -> Option<String> {
    let (is_err, out) = util::exec(&format!("docker {} 2>/dev/null", args), false, false);
    if !is_err {
        return Some(out);
    }
    sys::exec_root_noninteractive(&format!("docker {}", args))
}

// ---------------------------------------------------------------------------------------------------------------------
// Disk usage (`docker system df`), shared with `sq linux disk`
// ---------------------------------------------------------------------------------------------------------------------

/// `docker system df` per type, except unused images (see `unused_image_bytes`). The types are kept apart because
/// a plain `docker system prune` removes less (only dangling images / build cache) than `PRUNE_CMD`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DockerUsage {
    pub total: u64,
    /// Space freed by removing the images no container uses (dangling and tagged): their layers that no other image
    /// shares. Not Docker's own "reclaimable" column, which older Docker versions overstate.
    pub images: u64,
    /// Writable layers of stopped containers.
    pub containers: u64,
    /// Build cache not in use.
    pub build_cache: u64,
    /// Volumes no container uses: holds data, so sq only reports it and never deletes it.
    pub volumes: u64,
}

/// `docker system prune -a -f`: stopped containers, unused networks, every image no container uses, all build cache.
/// Volumes are kept.
pub const PRUNE_CMD: &str = "docker system prune -a -f";

impl DockerUsage {
    /// What `PRUNE_CMD` frees (at least: images of the stopped containers it removes go too).
    pub fn prunable(&self) -> u64 {
        self.images + self.containers + self.build_cache
    }

    /// `unused images 3.5G, build cache 200.0M` (non-zero parts only).
    pub fn prunable_parts(&self) -> String {
        [("unused images", self.images), ("stopped containers", self.containers), ("build cache", self.build_cache)]
            .iter()
            .filter(|(_, v)| *v > 0)
            .map(|(k, v)| format!("{} {}", k, sys::format_size(*v)))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Docker prints decimal sizes: `0B`, `12.3kB`, `512MB`, `1.234GB`.
pub fn parse_docker_size(raw: &str) -> Option<u64> {
    let s = raw.trim();
    let idx = s.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(s.len());
    let num: f64 = s[..idx].parse().ok()?;
    let mult = match s[idx..].trim().to_ascii_lowercase().as_str() {
        "b" | "" => 1.0,
        "kb" => 1e3,
        "mb" => 1e6,
        "gb" => 1e9,
        "tb" => 1e12,
        _ => return None,
    };
    Some((num * mult).round() as u64)
}

/// Parse `docker system df --format '{{.Type}}\t{{.Size}}\t{{.Reclaimable}}'` lines (`Images\t1.2GB\t300MB (25%)`).
pub fn parse_system_df(out: &str) -> DockerUsage {
    let mut u = DockerUsage::default();
    for line in out.lines() {
        let mut cols = line.split('\t');
        let (Some(kind), Some(size), Some(recl)) = (cols.next(), cols.next(), cols.next()) else {
            continue;
        };
        u.total += parse_docker_size(size).unwrap_or(0);
        let recl = parse_docker_size(recl.split(" (").next().unwrap_or("")).unwrap_or(0);
        match kind.trim().to_ascii_lowercase().as_str() {
            "images" => u.images += recl,
            "containers" => u.containers += recl,
            "build cache" => u.build_cache += recl,
            "local volumes" => u.volumes += recl,
            _ => {}
        }
    }
    u
}

/// What removing the images no container uses frees, from `docker system df -v --format '{{json .}}'`: the sum of
/// their unique sizes. Docker < 29 reports as "reclaimable" every layer shared between images (a common base such
/// as debian or alpine), even when only images in use share it: `docker system prune -a` then frees 0B while
/// `docker system df` keeps showing GBs. A layer shared only by unused images is freed too but not counted here,
/// so this is a lower bound: it never promises space a prune can't free. Unknown counts or sizes count as in use.
pub fn unused_image_bytes(verbose_json: &str) -> u64 {
    let Ok(v) = serde_json::from_str::<Value>(verbose_json.trim()) else {
        return 0;
    };
    let field = |img: &Value, key: &str| img.get(key).and_then(Value::as_str).unwrap_or("").to_string();
    v.get("Images")
        .and_then(Value::as_array)
        .map(|images| {
            images
                .iter()
                .filter(|img| field(img, "Containers").trim() == "0")
                .filter_map(|img| parse_docker_size(&field(img, "UniqueSize")))
                .sum()
        })
        .unwrap_or(0)
}

pub fn usage() -> Option<DockerUsage> {
    let mut u = docker_out("system df --format '{{.Type}}\t{{.Size}}\t{{.Reclaimable}}'").map(|o| parse_system_df(&o))?;
    u.images = docker_out("system df -v --format '{{json .}}'").map(|o| unused_image_bytes(&o)).unwrap_or(0);
    Some(u)
}

// ---------------------------------------------------------------------------------------------------------------------
// daemon.json & containers
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogConfig {
    pub driver: String,
    pub max_size: Option<String>,
    pub max_file: Option<String>,
}

/// Effective daemon logging defaults from daemon.json (json-file when unset).
pub fn log_config(doc: Option<&Value>) -> LogConfig {
    let driver = doc.and_then(|d| d.get("log-driver")).and_then(Value::as_str).unwrap_or("json-file").to_string();
    let opt = |k: &str| doc.and_then(|d| d.get("log-opts")).and_then(|o| o.get(k)).and_then(Value::as_str).map(String::from);
    LogConfig { driver, max_size: opt("max-size"), max_file: opt("max-file") }
}

/// daemon.json with `log-opts.max-size` / `max-file` set (docker requires string values); other keys are kept.
pub fn merge_log_opts(doc: Option<&Value>, max_size: &str, max_file: &str) -> Result<Value, String> {
    let mut root = match doc {
        Some(Value::Object(m)) => m.clone(),
        Some(_) => return Err(format!("{} is not a JSON object", DAEMON_JSON)),
        None => Map::new(),
    };
    let mut opts = match root.get("log-opts") {
        Some(Value::Object(m)) => m.clone(),
        Some(_) => return Err("\"log-opts\" in daemon.json is not an object".to_string()),
        None => Map::new(),
    };
    opts.insert("max-size".to_string(), Value::String(max_size.to_ascii_lowercase()));
    opts.insert("max-file".to_string(), Value::String(max_file.to_string()));
    root.insert("log-opts".to_string(), Value::Object(opts));
    Ok(Value::Object(root))
}

/// Set (`local` → `"ip": "127.0.0.1"`) or drop (`all`) daemon.json's default bind address.
pub fn set_default_bind(doc: &mut Value, bind: &str) {
    if let Value::Object(m) = doc {
        if bind == "local" {
            m.insert("ip".to_string(), Value::String(LOCAL_BIND.to_string()));
        } else {
            m.remove("ip");
        }
    }
}

pub fn render_json(doc: &Value) -> String {
    format!("{}\n", serde_json::to_string_pretty(doc).unwrap_or_else(|_| "{}".to_string()))
}

/// A published port as Docker bound it (`NetworkSettings.Ports`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortBinding {
    /// `0.0.0.0`, `::`, `127.0.0.1`, a specific address.
    pub host_ip: String,
    pub host_port: u16,
    pub container_port: u16,
    pub proto: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// All interfaces (`0.0.0.0` / `::`): the internet, unless a cloud firewall blocks it.
    Everyone,
    /// One specific non-loopback address (e.g. a private or VPN address).
    Address,
    /// Loopback: this host only.
    Local,
}

pub fn reach(host_ip: &str) -> Reach {
    let ip = host_ip.trim_matches(|c| c == '[' || c == ']');
    match ip {
        "" | "0.0.0.0" | "::" | "*" => Reach::Everyone,
        _ if ip.starts_with("127.") || ip == "::1" || ip == "localhost" => Reach::Local,
        _ => Reach::Address,
    }
}

/// `postgres` for 5432, … (checked on the container side first: `15432:5432` is still postgres).
pub fn internal_service(container_port: u16, host_port: u16) -> Option<&'static str> {
    let find = |p: u16| INTERNAL_PORTS.iter().find(|(port, _)| *port == p).map(|(_, name)| *name);
    find(container_port).or_else(|| find(host_port))
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Container {
    pub id: String,
    pub name: String,
    pub running: bool,
    /// `running`, `exited`, `restarting`, …
    pub status: String,
    /// `--memory` / compose `mem_limit` in bytes; 0 = no limit.
    pub memory_limit: u64,
    /// Restart policy: `no`, `always`, `unless-stopped`, `on-failure`.
    pub restart: String,
    pub driver: String,
    pub max_size: Option<String>,
    pub path: String,
    pub bytes: Option<u64>,
    /// Live bindings (running containers only), sorted by port.
    pub ports: Vec<PortBinding>,
    /// Host ports published without an address (`-p 8080:80`): they follow daemon.json `"ip"` at the next start.
    pub default_bound: Vec<u16>,
    pub privileged: bool,
    /// `--cap-add ALL` / `SYS_ADMIN`: nearly privileged.
    pub big_caps: Vec<String>,
    pub host_network: bool,
    pub host_pid: bool,
    /// The Docker socket is mounted: whoever controls the container is root on the host.
    pub docker_sock: bool,
    /// (compose file(s), service) from the compose labels.
    pub compose: Option<(String, String)>,
    /// The `sq-firewall-exception` label: host ports public on purpose (`5244,8080`, `all`).
    pub exception_label: Option<String>,
    /// The service's `ports:` entries in its compose file(s) (read for containers with public ports).
    pub compose_ports: Vec<ComposePort>,
}

impl Container {
    /// Ports published on all interfaces, one per `port/proto` (Docker binds `0.0.0.0` and `::` separately).
    pub fn exposed(&self) -> Vec<&PortBinding> {
        let mut out: Vec<&PortBinding> = Vec::new();
        for p in self.ports.iter().filter(|p| reach(&p.host_ip) == Reach::Everyone) {
            if !out.iter().any(|o| o.host_port == p.host_port && o.proto == p.proto) {
                out.push(p);
            }
        }
        out
    }

    /// ` (compose: /srv/app/compose.yml, service db)` or empty.
    pub fn compose_hint(&self) -> String {
        match &self.compose {
            Some((file, svc)) if !file.is_empty() => format!(" (compose: {}, service {})", file, svc),
            _ => String::new(),
        }
    }

    /// Ports published on all interfaces, each with its compose entry and whether it is public on purpose.
    pub fn exposure(&self) -> Vec<ExposedPort> {
        self.exposed()
            .into_iter()
            .map(|p| {
                let entry = find_entry(&self.compose_ports, p).cloned();
                let label = self.exception_label.as_deref().is_some_and(|l| label_covers(l, p.host_port));
                ExposedPort {
                    binding: p.clone(),
                    service: internal_service(p.container_port, p.host_port),
                    exception: label || entry.as_ref().is_some_and(|e| e.exception),
                    entry,
                }
            })
            .collect()
    }
}

/// A port a running container publishes on all interfaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExposedPort {
    pub binding: PortBinding,
    /// `postgres`, … for a database / internal port.
    pub service: Option<&'static str>,
    /// Its entry in the compose file, when found.
    pub entry: Option<ComposePort>,
    /// Public on purpose: `# sq-firewall-exception` on its compose line, or the container label.
    pub exception: bool,
}

impl ExposedPort {
    /// 80 / 443: a public reverse proxy is the normal case.
    pub fn web(&self) -> bool {
        self.service.is_none() && WEB_PORTS.contains(&self.binding.host_port)
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Compose `ports:` entries & `# sq-firewall-exception`
// ---------------------------------------------------------------------------------------------------------------------

/// Marks a published port as public on purpose, which turns its warning into a note: a comment on its compose
/// `ports:` line (`- 5244:5244 # sq-firewall-exception`), or for `docker run` a label
/// (`--label sq-firewall-exception=5244`: host ports separated by commas, or `all`).
pub const EXCEPTION: &str = "sq-firewall-exception";

/// One entry of a service's `ports:` list in a compose file.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ComposePort {
    pub file: String,
    /// 1-based line of the entry (its `-`).
    pub line: usize,
    /// That line without its indentation, e.g. `- "5244:5244" # web ui`.
    pub text: String,
    /// The short-syntax value as written (`5244:5244`, `${PORT:-8080}:80`); empty for the long syntax.
    pub spec: String,
    /// Host port range; `None` when it isn't a number (`${PORT}`) or isn't given (`- "80"`: a random host port).
    pub host: Option<(u16, u16)>,
    pub container: Option<(u16, u16)>,
    pub proto: String,
    /// Long syntax (`- target: 80` with `published:` / `host_ip:` keys).
    pub long: bool,
    /// One of a flow list on the `ports:` line itself (`ports: ["80:80", "443:443"]`).
    pub flow: bool,
    /// `sq-firewall-exception` in a comment on one of its lines.
    pub exception: bool,
}

/// (code, comment) of a YAML line: `#` starts a comment at the start or after whitespace, outside quotes.
fn split_comment(line: &str) -> (&str, &str) {
    let (mut single, mut double, mut prev) = (false, false, ' ');
    for (i, c) in line.char_indices() {
        match c {
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            '#' if !single && !double && prev.is_whitespace() => return (&line[..i], &line[i + 1..]),
            _ => {}
        }
        prev = c;
    }
    (line, "")
}

fn indent_of(line: &str) -> usize {
    line.len() - line.trim_start_matches(' ').len()
}

/// (key, value) of a `key: value` / `key:` line, quotes around the key removed. `None` for anything else,
/// including `5244:5244` (no space after the colon) and `"127.0.0.1:80:80"`.
fn yaml_key(code: &str) -> Option<(&str, &str)> {
    let t = code.trim();
    let (key, rest) = match t.chars().next()? {
        q @ ('"' | '\'') => {
            let end = t[1..].find(q)? + 1;
            (&t[1..end], &t[end + 1..])
        }
        _ => {
            let (i, _) = t.char_indices().find(|&(i, c)| c == ':' && t[i + 1..].chars().next().is_none_or(char::is_whitespace))?;
            (&t[..i], &t[i..])
        }
    };
    let value = rest.strip_prefix(':')?;
    (value.is_empty() || value.starts_with(char::is_whitespace)).then(|| (key.trim(), value.trim()))
}

/// `${PORT:-5244}` → its default; a variable without one becomes `?` (not a number).
fn expand_defaults(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find('$') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        match after.strip_prefix('{').and_then(|a| a.split_once('}')) {
            Some((body, tail)) => {
                out.push_str(body.split_once(":-").or_else(|| body.split_once('-')).map(|(_, d)| d).unwrap_or("?"));
                rest = tail;
            }
            None => {
                out.push('?');
                rest = after.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
            }
        }
    }
    out.push_str(rest);
    out
}

/// `5000-5010` / `5244` → a range.
fn port_range(s: &str) -> Option<(u16, u16)> {
    let s = s.trim();
    match s.split_once('-') {
        Some((a, b)) => Some((a.parse().ok()?, b.parse().ok()?)),
        None => s.parse().ok().map(|p| (p, p)),
    }
}

/// Short syntax `[ip:][host:]container[/proto]` → (host, container, proto).
type PortRange = (u16, u16);

fn parse_short_port(spec: &str) -> (Option<PortRange>, Option<PortRange>, String) {
    let s = expand_defaults(spec.trim().trim_matches(['"', '\'']));
    let (s, proto) = match s.rsplit_once('/') {
        Some((a, p)) => (a.to_string(), p.to_string()),
        None => (s.clone(), "tcp".to_string()),
    };
    let rest = match s.strip_prefix('[') {
        Some(r) => r.split_once("]:").map(|(_, r)| r.to_string()).unwrap_or_default(),
        None => s,
    };
    match rest.split(':').collect::<Vec<_>>().as_slice() {
        [c] => (None, port_range(c), proto),
        [h, c] | [_, h, c] => (port_range(h), port_range(c), proto),
        _ => (None, None, proto),
    }
}

/// Byte offsets of `:` outside `${…}`.
fn top_colons(s: &str) -> Vec<usize> {
    let mut depth = 0usize;
    let mut out = Vec::new();
    for (i, c) in s.char_indices() {
        match c {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            ':' if depth == 0 => out.push(i),
            _ => {}
        }
    }
    out
}

/// A short-syntax value published on 127.0.0.1 only: `5244:5244` → `127.0.0.1:5244:5244`, `0.0.0.0:80:80` /
/// `[::]:80:80` → `127.0.0.1:80:80`, `80` → `127.0.0.1::80`.
pub fn local_spec(spec: &str) -> String {
    let s = spec.trim().trim_matches(['"', '\'']);
    let rest = match s.strip_prefix('[') {
        Some(r) => r.split_once("]:").map_or(s, |(_, r)| r),
        None => match top_colons(s).as_slice() {
            [first, _] => &s[first + 1..],
            _ => s,
        },
    };
    if top_colons(rest).is_empty() { format!("127.0.0.1::{}", rest) } else { format!("127.0.0.1:{}", rest) }
}

fn compose_entry(lines: &[&str], idx: &[usize], file: &str) -> ComposePort {
    let first = idx[0];
    let body = split_comment(lines[first]).0.trim_start().trim_start_matches('-').trim();
    let mut e = ComposePort {
        file: file.to_string(),
        line: first + 1,
        text: lines[first].trim().to_string(),
        proto: "tcp".to_string(),
        exception: idx.iter().any(|&i| split_comment(lines[i]).1.contains(EXCEPTION)),
        ..Default::default()
    };
    if yaml_key(body).is_some() {
        e.long = true;
        let codes = std::iter::once(body).chain(idx[1..].iter().map(|&i| split_comment(lines[i]).0));
        for (k, v) in codes.filter_map(yaml_key) {
            let v = expand_defaults(v.trim_matches(['"', '\'']));
            match k {
                "target" => e.container = port_range(&v),
                "published" => e.host = port_range(&v),
                "protocol" => e.proto = v,
                _ => {}
            }
        }
    } else {
        e.spec = body.trim_matches(['"', '\'']).to_string();
        (e.host, e.container, e.proto) = parse_short_port(body);
    }
    e
}

/// The `ports:` entries of `service` in a compose file's text. A line scanner, not a YAML parser: a parser drops the
/// comments, which hold the `# sq-firewall-exception` marker.
pub fn compose_ports(text: &str, file: &str, service: &str) -> Vec<ComposePort> {
    let lines: Vec<&str> = text.lines().collect();
    let code = |i: usize| split_comment(lines[i]).0;
    let blank = |i: usize| code(i).trim().is_empty();
    // (index, indent) of the lines with content (a comment-only line has none)
    let content: Vec<(usize, usize)> = (0..lines.len()).filter(|&i| !blank(i)).map(|i| (i, indent_of(lines[i]))).collect();
    let after = |start: usize| content.iter().copied().filter(move |&(i, _)| i > start);

    // `services:` at the top level, then the service one level in
    let Some(&(top, _)) = content.iter().find(|&&(i, ind)| ind == 0 && yaml_key(code(i)).is_some_and(|(k, _)| k == "services")) else {
        return Vec::new();
    };
    let mut level = None;
    let mut svc = None;
    for (i, ind) in after(top) {
        if ind == 0 {
            break;
        }
        if ind == *level.get_or_insert(ind) && yaml_key(code(i)).is_some_and(|(k, _)| k == service) {
            svc = Some(i);
            break;
        }
    }
    let (Some(svc), Some(level)) = (svc, level) else {
        return Vec::new();
    };

    // its `ports:` key
    let mut child = None;
    let mut ports = None;
    for (i, ind) in after(svc) {
        if ind <= level {
            break;
        }
        if ind == *child.get_or_insert(ind)
            && let Some(("ports", value)) = yaml_key(code(i))
        {
            ports = Some((i, value.to_string()));
            break;
        }
    }
    let Some((pline, value)) = ports else {
        return Vec::new();
    };

    if let Some(list) = value.strip_prefix('[') {
        return list
            .trim_end_matches(']')
            .split(',')
            .filter(|v| !v.trim().is_empty())
            .map(|v| {
                let (host, container, proto) = parse_short_port(v);
                ComposePort {
                    file: file.to_string(),
                    line: pline + 1,
                    text: lines[pline].trim().to_string(),
                    spec: v.trim().trim_matches(['"', '\'']).to_string(),
                    host,
                    container,
                    proto,
                    flow: true,
                    exception: split_comment(lines[pline]).1.contains(EXCEPTION),
                    ..Default::default()
                }
            })
            .collect();
    }

    // block list: an entry starts with `-`; deeper lines continue it (long syntax)
    let pind = indent_of(lines[pline]);
    let mut items: Vec<Vec<usize>> = Vec::new();
    let mut item_indent = None;
    for (i, ind) in after(pline) {
        let t = code(i).trim_start();
        let starts = t == "-" || t.starts_with("- ");
        match item_indent {
            None if starts && ind >= pind => {
                item_indent = Some(ind);
                items.push(vec![i]);
            }
            Some(ii) if starts && ind == ii => items.push(vec![i]),
            Some(ii) if ind > ii => items.last_mut().into_iter().for_each(|it| it.push(i)),
            _ => break,
        }
    }
    items.iter().map(|idx| compose_entry(&lines, idx, file)).collect()
}

fn find_entry<'a>(entries: &'a [ComposePort], p: &PortBinding) -> Option<&'a ComposePort> {
    let within = |r: Option<(u16, u16)>, v: u16| r.is_some_and(|(a, b)| a <= v && v <= b);
    let same_proto = |e: &&ComposePort| if e.proto.is_empty() { p.proto == "tcp" } else { e.proto == p.proto };
    entries
        .iter()
        .filter(same_proto)
        .find(|e| within(e.host, p.host_port))
        .or_else(|| entries.iter().filter(same_proto).find(|e| e.host.is_none() && within(e.container, p.container_port)))
}

/// The `sq-firewall-exception` label covers this host port: `5244`, `5244,8080`, `5244/tcp`, `all`.
fn label_covers(label: &str, host_port: u16) -> bool {
    let port = host_port.to_string();
    label.split([',', ' ']).map(str::trim).filter(|x| !x.is_empty()).any(|x| x == "all" || x.split('/').next() == Some(port.as_str()))
}

/// Parse `docker inspect <id…>` (full JSON).
pub fn parse_inspect(out: &str) -> Vec<Container> {
    let Ok(Value::Array(list)) = serde_json::from_str::<Value>(out.trim()) else {
        return Vec::new();
    };
    let text = |v: Option<&Value>| v.and_then(Value::as_str).unwrap_or("").to_string();
    list.iter()
        .map(|c| {
            let hc = &c["HostConfig"];
            let mut ports = Vec::new();
            if let Some(map) = c.pointer("/NetworkSettings/Ports").and_then(Value::as_object) {
                for (key, bindings) in map {
                    let (cport, proto) = key.split_once('/').unwrap_or((key, "tcp"));
                    for b in bindings.as_array().into_iter().flatten() {
                        if let (Ok(container_port), Ok(host_port)) = (cport.parse(), text(b.get("HostPort")).parse()) {
                            ports.push(PortBinding { host_ip: text(b.get("HostIp")), host_port, container_port, proto: proto.to_string() });
                        }
                    }
                }
            }
            ports.sort_by(|a, b| (a.host_port, &a.proto, &a.host_ip).cmp(&(b.host_port, &b.proto, &b.host_ip)));
            let mut default_bound: Vec<u16> = hc["PortBindings"]
                .as_object()
                .into_iter()
                .flat_map(|m| m.values())
                .flat_map(|v| v.as_array().into_iter().flatten())
                .filter(|b| text(b.get("HostIp")).is_empty())
                .filter_map(|b| text(b.get("HostPort")).parse().ok())
                .collect();
            default_bound.sort();
            default_bound.dedup();
            let caps: Vec<String> = hc["CapAdd"].as_array().into_iter().flatten().filter_map(Value::as_str).map(String::from).collect();
            let labels = &c["Config"]["Labels"];
            let compose_file = text(labels.get("com.docker.compose.project.config_files"));
            let max = text(hc.pointer("/LogConfig/Config/max-size"));
            Container {
                id: text(c.get("Id")),
                name: text(c.get("Name")).trim_start_matches('/').to_string(),
                running: c["State"]["Running"].as_bool().unwrap_or(false),
                status: text(c.pointer("/State/Status")),
                memory_limit: hc["Memory"].as_u64().unwrap_or(0),
                restart: text(hc.pointer("/RestartPolicy/Name")),
                driver: text(hc.pointer("/LogConfig/Type")),
                max_size: (!max.is_empty()).then_some(max),
                path: text(c.get("LogPath")),
                bytes: None,
                ports,
                default_bound,
                privileged: hc["Privileged"].as_bool().unwrap_or(false),
                big_caps: caps
                    .into_iter()
                    .filter(|cap| matches!(cap.trim_start_matches("CAP_").to_ascii_uppercase().as_str(), "ALL" | "SYS_ADMIN"))
                    .collect(),
                host_network: text(hc.get("NetworkMode")) == "host",
                host_pid: text(hc.get("PidMode")) == "host",
                docker_sock: c["Mounts"].as_array().into_iter().flatten().any(|m| text(m.get("Source")).ends_with("docker.sock")),
                compose: (!compose_file.is_empty()).then(|| (compose_file, text(labels.get("com.docker.compose.service")))),
                exception_label: labels.get(EXCEPTION).and_then(Value::as_str).map(String::from),
                compose_ports: Vec::new(),
            }
        })
        .collect()
}

/// `stat -c '%s %n'` output → size per path.
fn parse_stat_sizes(out: &str) -> Vec<(String, u64)> {
    out.lines().filter_map(|l| l.split_once(' ').and_then(|(s, p)| Some((p.to_string(), s.parse().ok()?)))).collect()
}

/// One container by id or name; `None` when it doesn't exist (any more) or docker isn't reachable.
pub fn inspect_container(id: &str) -> Option<Container> {
    if !sys::command_exists("docker") {
        return None;
    }
    parse_inspect(&docker_out(&format!("inspect {}", util::shell_single_quote(id)))?).into_iter().next()
}

/// Every container (`docker inspect`), with the compose `ports:` entries of those that publish ports to everyone.
pub fn inspect_containers() -> Option<Vec<Container>> {
    let ids = docker_out("ps -aq")?;
    let ids: Vec<&str> = ids.split_whitespace().collect();
    if ids.is_empty() {
        return Some(Vec::new());
    }
    let mut list = parse_inspect(&docker_out(&format!("inspect {}", ids.join(" ")))?);
    for c in list.iter_mut().filter(|c| c.running && !c.exposed().is_empty()) {
        let Some((files, service)) = c.compose.clone() else {
            continue;
        };
        for file in files.split(',').map(str::trim).filter(|f| !f.is_empty()) {
            if let Some(text) = sys::read_file_maybe_root(file) {
                c.compose_ports.extend(compose_ports(&text, file, &service));
            }
        }
    }
    Some(list)
}

/// DOCKER-USER rules besides the default (`None`: iptables needs root).
pub fn docker_user_rules() -> Option<usize> {
    sys::exec_root_noninteractive("iptables -S DOCKER-USER").map(|o| count_docker_user_rules(&o))
}

/// daemon.json `"ip"` is a loopback address: ports published without one stay on this host.
pub fn local_default_bind() -> bool {
    sys::read_file_maybe_root(DAEMON_JSON)
        .and_then(|c| serde_json::from_str::<Value>(&c).ok())
        .and_then(|v| v.get("ip").and_then(Value::as_str).map(|ip| reach(ip) == Reach::Local))
        .unwrap_or(false)
}

fn read_containers() -> Option<Vec<Container>> {
    let mut list = inspect_containers()?;
    let paths: Vec<String> = list.iter().filter(|c| !c.path.is_empty()).map(|c| util::shell_single_quote(&c.path)).collect();
    // `; exit 0`: one missing log file (deleted by hand) must not hide the sizes of all the others.
    let script = format!("stat -c '%s %n' {} 2>/dev/null; exit 0", paths.join(" "));
    if !paths.is_empty()
        && let Some(out) = sys::exec_root_noninteractive(&format!("sh -c {}", util::shell_single_quote(&script)))
    {
        let sizes = parse_stat_sizes(&out);
        for c in list.iter_mut() {
            c.bytes = sizes.iter().find(|(p, _)| *p == c.path).map(|(_, s)| *s);
        }
    }
    Some(list)
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct DockerState {
    pub installed: bool,
    pub running: bool,
    /// Parsed daemon.json; `None` when the file doesn't exist.
    pub daemon_json: Option<Value>,
    pub daemon_json_error: Option<String>,
    /// `None` when the docker CLI is not reachable (needs root or the docker group).
    pub containers: Option<Vec<Container>>,
    /// Root reads work (log files are root-only): unknown sizes then mean missing files, not missing rights.
    pub root_reads: bool,
    /// Members of the `docker` group (they control dockerd: root without a password).
    pub docker_group: Vec<String>,
    /// Non-root accounts with sudo (a docker group member without sudo gains root through docker).
    pub sudo_users: Vec<String>,
    /// TCP addresses the Docker API listens on (daemon.json `hosts`, or a dockerd TCP listener).
    pub api_tcp: Vec<String>,
    /// Rules in the `DOCKER-USER` iptables chain besides the default RETURN (`None`: unknown / no chain).
    pub docker_user_rules: Option<usize>,
}

impl DockerState {
    pub fn log_config(&self) -> LogConfig {
        log_config(self.daemon_json.as_ref())
    }

    fn rotating_driver(&self) -> bool {
        matches!(self.log_config().driver.as_str(), "json-file" | "local")
    }

    /// daemon.json `"ip"`: the address ports published without one bind to (unset = all interfaces).
    pub fn default_bind(&self) -> Option<String> {
        self.daemon_json.as_ref().and_then(|d| d.get("ip")).and_then(Value::as_str).map(String::from)
    }

    fn tls(&self) -> bool {
        self.daemon_json.as_ref().is_some_and(|d| d.get("tlsverify").and_then(Value::as_bool) == Some(true))
    }
}

/// `tcp://0.0.0.0:2375` entries of daemon.json `hosts`, as `0.0.0.0:2375`.
pub fn tcp_hosts(doc: Option<&Value>) -> Vec<String> {
    doc.and_then(|d| d.get("hosts"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter_map(|h| h.strip_prefix("tcp://"))
        .map(|h| if h.starts_with(':') { format!("0.0.0.0{}", h) } else { h.to_string() })
        .collect()
}

/// `iptables -S DOCKER-USER` → rules besides `-N DOCKER-USER` and the default `-A DOCKER-USER -j RETURN`.
pub fn count_docker_user_rules(out: &str) -> usize {
    out.lines().map(str::trim).filter(|l| l.starts_with("-A DOCKER-USER") && *l != "-A DOCKER-USER -j RETURN").count()
}

pub fn load_state() -> DockerState {
    let mut s = DockerState { installed: installed(), running: sys::unit_active("docker"), ..Default::default() };
    if !s.installed {
        return s;
    }
    if Path::new(DAEMON_JSON).exists() {
        match sys::read_file_maybe_root(DAEMON_JSON).map(|c| serde_json::from_str::<Value>(&c)) {
            Some(Ok(v)) => s.daemon_json = Some(v),
            Some(Err(e)) => s.daemon_json_error = Some(format!("not valid JSON: {}", e)),
            None => s.daemon_json_error = Some("unreadable without root".to_string()),
        }
    }
    s.containers = if s.running { read_containers() } else { None };
    s.root_reads = sys::root_reads_available();
    s.docker_group = sys::group_members("docker");
    if !s.docker_group.is_empty() {
        s.sudo_users = users::sudo_users();
    }
    let mut api = tcp_hosts(s.daemon_json.as_ref());
    for l in firewall::listening_sockets().iter().filter(|l| l.process == "dockerd" && l.proto == "tcp") {
        let addr = format!("{}:{}", l.addr, l.port);
        if !api.iter().any(|a| a.ends_with(&format!(":{}", l.port))) {
            api.push(addr);
        }
    }
    s.api_tcp = api;
    if s.running {
        s.docker_user_rules = docker_user_rules();
    }
    s
}

// ---------------------------------------------------------------------------------------------------------------------
// Rendering & review (pure)
// ---------------------------------------------------------------------------------------------------------------------

fn unlimited(c: &Container) -> bool {
    c.driver == "json-file" && c.max_size.is_none()
}

pub fn review(s: &DockerState) -> Vec<Finding> {
    if !s.installed {
        return vec![sys::info("Docker is not installed (skipped)")];
    }
    let mut f = Vec::new();
    if let Some(e) = &s.daemon_json_error {
        f.push(sys::fail(format!("{} is {}", DAEMON_JSON, e)));
        return f;
    }
    let cfg = s.log_config();
    match cfg.driver.as_str() {
        "json-file" => match &cfg.max_size {
            None => f.push(sys::fail("container logs are unlimited: log driver json-file without max-size").with_fix(FIX_UPDATE)),
            Some(size) => {
                f.push(sys::ok(format!("log-opts max-size={} max-file={}", size, cfg.max_file.clone().unwrap_or_else(|| "1".into()))));
            }
        },
        "local" => f.push(sys::ok(format!(
            "log driver local (rotates: max-size {}, max-file {})",
            cfg.max_size.clone().unwrap_or("20m".into()),
            cfg.max_file.clone().unwrap_or("5".into())
        ))),
        "journald" => f.push(sys::ok("log driver journald: the journal's limits apply (sq linux journal)")),
        other => f.push(sys::info(format!("log driver {}: logs leave this host or are not kept", other))),
    }

    match &s.containers {
        Some(list) => {
            let old: Vec<&str> = list.iter().filter(|c| unlimited(c)).map(|c| c.name.as_str()).collect();
            if !old.is_empty() && cfg.max_size.is_some() {
                f.push(sys::warn(format!(
                    "{} container(s) created before the limit still log without one: {} (recreate them, e.g. docker compose up -d --force-recreate)",
                    old.len(),
                    old.join(", ")
                )));
            }
            let unknown: Vec<&str> = list.iter().filter(|c| !c.path.is_empty() && c.bytes.is_none()).map(|c| c.name.as_str()).collect();
            if !unknown.is_empty() && !s.root_reads {
                f.push(sys::info("container log sizes need root (sudo without a password prompt, or run as root)"));
            } else if !unknown.is_empty() {
                f.push(sys::info(format!("log size unknown (file missing?): {}", unknown.join(", "))));
            }
            let total: u64 = list.iter().filter_map(|c| c.bytes).sum();
            if let Some(big) = list.iter().filter(|c| c.bytes.is_some()).max_by_key(|c| c.bytes) {
                let msg = format!(
                    "container logs use {} (largest: {} {})",
                    sys::format_size(total),
                    big.name,
                    sys::format_size(big.bytes.unwrap_or(0))
                );
                if total > 1024 * 1024 * 1024 { f.push(sys::warn(msg).with_fix(FIX_CLEAN)) } else { f.push(sys::info(msg)) }
            }
        }
        None if s.running => f.push(sys::info("container details need root or the docker group (run without --no-sudo)")),
        None => f.push(sys::info("docker service is not running")),
    }
    review_exposure(s, &mut f);
    // `update --bind local` also asks for the log limits: one command fixes both
    if f.iter().any(|x| x.fix.as_deref() == Some(FIX_BIND)) {
        for x in f.iter_mut().filter(|x| x.fix.as_deref() == Some(FIX_UPDATE)) {
            x.fix = Some(FIX_BIND.to_string());
        }
    }
    f
}

/// `5432`, `53/udp`, joined by spaces.
fn port_list(ports: &[&PortBinding]) -> String {
    ports
        .iter()
        .map(|p| if p.proto == "tcp" { p.host_port.to_string() } else { format!("{}/{}", p.host_port, p.proto) })
        .collect::<Vec<_>>()
        .join(" ")
}

/// A compose line with the `# sq-firewall-exception` marker; a comment already there becomes its reason:
/// `- "5245:80"   # admin` → `- "5245:80"  # sq-firewall-exception: admin`.
fn marked(line: &str) -> String {
    match split_comment(line) {
        (code, comment) if !comment.trim().is_empty() => format!("{}  # {}: {}", code.trim_end(), EXCEPTION, comment.trim()),
        (code, _) => format!("{} # {}", code.trim_end(), EXCEPTION),
    }
}

/// One finding for a container's public ports that aren't meant to be public: where each is set, how to keep it on
/// this host, and how to mark it public on purpose (which silences the warning).
fn container_exposure(c: &Container, ports: &[ExposedPort], filtered: bool, offer_bind: bool) -> Finding {
    let what: Vec<String> = ports
        .iter()
        .map(|e| match e.service {
            Some(svc) => format!("{}/{} ({})", e.binding.host_port, e.binding.proto, svc),
            None => format!("{}/{}", e.binding.host_port, e.binding.proto),
        })
        .collect();
    let msg = format!("container {} publishes {} to everyone (Docker's ports aren't filtered by ufw)", c.name, what.join(", "));
    let g = |t: &str| color::gray(t);
    const LOCAL: &str = "keep it on this server →";
    const PUBLIC: &str = "public on purpose? silence this warning →";
    const UP: &str = "then: docker compose up -d";
    let mut details = Vec::new();
    let mut shown: Vec<(String, usize, String)> = Vec::new();
    let mut run: Vec<&PortBinding> = Vec::new();
    for e in ports {
        let b = &e.binding;
        match (&e.entry, &c.compose) {
            (Some(entry), _) => {
                let key = (entry.file.clone(), entry.line, entry.spec.clone());
                if shown.contains(&key) {
                    continue;
                }
                let first_on_line = !shown.iter().any(|(f, l, _)| *f == entry.file && *l == entry.line);
                shown.push(key);
                if first_on_line {
                    details.push(format!("{} {}", g(&format!("{} line {}:", entry.file, entry.line)), entry.text));
                }
                let fixed = match (entry.long, entry.flow) {
                    (true, _) => format!("add  host_ip: 127.0.0.1  to this entry  {}", g(UP)),
                    (false, true) => format!("\"{}\" in this list  {}", local_spec(&entry.spec), g(UP)),
                    (false, false) => format!("- \"{}\"  {}", local_spec(&entry.spec), g(UP)),
                };
                details.push(format!("{} {}", g(LOCAL), fixed));
                if first_on_line {
                    let whole = if entry.flow { g("  (covers the whole list)") } else { String::new() };
                    details.push(format!("{} {}{}", g(PUBLIC), marked(&entry.text), whole));
                }
            }
            (None, Some((file, svc))) if !file.is_empty() => {
                details.push(g(&format!("{} (service {}): no ports entry found for {}", file, svc, b.host_port)));
                details.push(format!("{} \"127.0.0.1:{}:{}\"  {}", g(LOCAL), b.host_port, b.container_port, g(UP)));
                details.push(format!("{} end its ports line with # {}", g(PUBLIC), EXCEPTION));
            }
            _ => run.push(b),
        }
    }
    if !run.is_empty() {
        let ports = run.iter().map(|b| format!("{}/{}", b.host_port, b.proto)).collect::<Vec<_>>().join(", ");
        let local = run
            .iter()
            .map(|b| {
                let proto = if b.proto == "tcp" { String::new() } else { format!("/{}", b.proto) };
                format!("-p 127.0.0.1:{}:{}{}", b.host_port, b.container_port, proto)
            })
            .collect::<Vec<_>>()
            .join(" ");
        let label = run.iter().map(|b| b.host_port.to_string()).collect::<Vec<_>>().join(",");
        details.push(g(&format!("started with docker run (no compose file): {}", ports)));
        details.push(format!("{} recreate it with {}", g(LOCAL), local));
        details.push(format!("{} recreate it with --label {}={}", g(PUBLIC), EXCEPTION, label));
    }
    let finding = if ports.iter().any(|e| e.service.is_some()) && !filtered { sys::fail(msg) } else { sys::warn(msg) };
    let finding = finding.with_details(details);
    if offer_bind && ports.iter().any(|e| c.default_bound.contains(&e.binding.host_port)) { finding.with_fix(FIX_BIND) } else { finding }
}

/// Findings for the ports running containers publish to everyone, shared by `sq linux docker review` and
/// `sq linux firewall review`: one warning per container (with the compose line to change, or how to mark it public
/// on purpose), and notes for web ports and ports public on purpose. `local_default`: daemon.json `"ip"` is loopback.
pub fn exposure_findings(containers: &[Container], docker_user_rules: Option<usize>, local_default: bool) -> Vec<Finding> {
    let filtered = docker_user_rules.filter(|n| *n > 0);
    let running: Vec<&Container> = containers.iter().filter(|c| c.running).collect();
    let mut f = Vec::new();
    // `--bind local` would also take web ports and ports public on purpose off the internet: offered only without them
    let bind_safe = !local_default
        && running
            .iter()
            .all(|c| c.exposure().iter().all(|e| !(e.exception || e.web()) || !c.default_bound.contains(&e.binding.host_port)));
    let (mut web, mut on_purpose) = (Vec::new(), Vec::new());
    for c in &running {
        let all = c.exposure();
        let flagged: Vec<ExposedPort> = all.iter().filter(|e| !e.exception && !e.web()).cloned().collect();
        let list = |keep: &dyn Fn(&ExposedPort) -> bool| {
            all.iter().filter(|e| keep(e)).map(|e| port_list(&[&e.binding])).collect::<Vec<_>>().join(" ")
        };
        let w = list(&|e| !e.exception && e.web());
        if !w.is_empty() {
            web.push(format!("{} {}", c.name, w));
        }
        let p = list(&|e| e.exception);
        if !p.is_empty() {
            on_purpose.push(format!("{} {}", c.name, p));
        }
        if !flagged.is_empty() {
            f.push(container_exposure(c, &flagged, filtered.is_some(), bind_safe));
        }
    }
    if !web.is_empty() {
        f.push(sys::info(format!("web ports open to everyone: {}", web.join(", "))));
    }
    if !on_purpose.is_empty() {
        f.push(sys::info(format!("public on purpose ({}): {}", EXCEPTION, on_purpose.join(", "))));
    }
    if !running.is_empty() && running.iter().all(|c| c.exposed().is_empty()) {
        f.push(sys::ok("no container publishes a port on all interfaces"));
    }
    if let Some(n) = filtered
        && running.iter().any(|c| !c.exposed().is_empty())
    {
        f.push(sys::info(format!("DOCKER-USER has {} rule(s): check they block the ports above (sq can't evaluate them)", n)));
    }
    f
}

fn review_exposure(s: &DockerState, f: &mut Vec<Finding>) {
    let local_default = s.default_bind().is_some_and(|ip| reach(&ip) == Reach::Local);
    if let Some(list) = &s.containers {
        f.extend(exposure_findings(list, s.docker_user_rules, local_default));
        let running: Vec<&Container> = list.iter().filter(|c| c.running).collect();
        let names = |pred: &dyn Fn(&Container) -> bool| running.iter().filter(|c| pred(c)).map(|c| c.name.clone()).collect::<Vec<_>>();
        let privileged: Vec<String> = running
            .iter()
            .filter(|c| c.privileged || !c.big_caps.is_empty())
            .map(|c| if c.privileged { c.name.clone() } else { format!("{} ({})", c.name, c.big_caps.join(", ")) })
            .collect();
        if !privileged.is_empty() {
            f.push(sys::warn(format!(
                "privileged containers (full access to the host's devices and kernel): {}: drop --privileged / cap_add unless required",
                privileged.join(", ")
            )));
        }
        let sock_exposed = names(&|c| c.docker_sock && !c.exposed().is_empty());
        if !sock_exposed.is_empty() {
            f.push(sys::warn(format!(
                "Docker socket mounted in containers reachable from the internet: {}: a flaw in them means root on this host \
                 (use a socket proxy, or don't publish them)",
                sock_exposed.join(", ")
            )));
        }
        let sock_local = names(&|c| c.docker_sock && c.exposed().is_empty());
        if !sock_local.is_empty() {
            f.push(sys::info(format!("Docker socket mounted (root on the host): {}: keep it to trusted tools", sock_local.join(", "))));
        }
        let host_net = names(&|c| c.host_network);
        if !host_net.is_empty() {
            f.push(sys::info(format!("host network (no isolation; its ports follow the host firewall): {}", host_net.join(", "))));
        }
        let host_pid = names(&|c| c.host_pid);
        if !host_pid.is_empty() {
            f.push(sys::info(format!("host PID namespace (sees every process on the host): {}", host_pid.join(", "))));
        }
    }
    if local_default {
        f.push(sys::ok(format!("ports published without an address bind to {} (daemon.json \"ip\")", LOCAL_BIND)));
    }

    for addr in &s.api_tcp {
        let host = addr.rsplit_once(':').map(|(h, _)| h).unwrap_or(addr);
        match reach(host) {
            Reach::Local => f.push(sys::info(format!("Docker API on tcp://{} (this host only)", addr))),
            _ if s.tls() => f.push(sys::warn(format!("Docker API on tcp://{} (TLS client certificates): keep it firewalled", addr))),
            _ => f.push(sys::fail(format!("Docker API on tcp://{} without TLS: anyone who reaches it is root on this host", addr))),
        }
    }

    if !s.docker_group.is_empty() {
        let without_sudo: Vec<&String> = s.docker_group.iter().filter(|u| *u != "root" && !s.sudo_users.contains(u)).collect();
        if without_sudo.is_empty() {
            f.push(sys::info(format!("docker group (root without a password): {}", s.docker_group.join(", "))));
        } else {
            let fix = without_sudo.iter().map(|u| sys::sudo(&format!("gpasswd -d {} docker", u))).collect::<Vec<_>>().join(" && ");
            f.push(
                sys::warn(format!(
                    "docker group members without sudo can still become root through Docker: {}",
                    without_sudo.iter().map(|u| u.as_str()).collect::<Vec<_>>().join(", ")
                ))
                .with_fix(&fix),
            );
        }
    }
}

pub fn render_show(s: &DockerState) -> String {
    let mut lines = vec![format!("{} {}", color::bold_green("docker"), color::gray("container logs & exposure"))];
    if !s.installed {
        lines.push(sys::row("docker", color::gray("not installed")));
        return lines.join("\n");
    }
    lines.push(sys::row("service", if s.running { color::green("running") } else { color::yellow("not running") }));
    match &s.daemon_json_error {
        Some(e) => lines.push(sys::row("daemon.json", color::red(e))),
        None => {
            let cfg = s.log_config();
            lines.push(sys::row(
                "daemon.json",
                if s.daemon_json.is_some() { DAEMON_JSON.to_string() } else { color::gray("not present (defaults)") },
            ));
            lines.push(sys::row("log driver", cfg.driver.clone()));
            lines.push(sys::row("max-size", cfg.max_size.clone().map(|v| color::cyan(&v)).unwrap_or_else(|| color::yellow("unlimited"))));
            lines.push(sys::row("max-file", cfg.max_file.clone().unwrap_or_else(|| color::gray("1 (default)"))));
        }
    }
    if let Some(list) = &s.containers
        && !list.is_empty()
    {
        lines.push(String::new());
        let rows: Vec<Vec<String>> = list
            .iter()
            .map(|c| {
                vec![
                    c.name.clone(),
                    c.driver.clone(),
                    c.max_size.clone().unwrap_or_else(|| if unlimited(c) { color::yellow("unlimited") } else { color::gray("-") }),
                    c.bytes.map(sys::format_size).unwrap_or_else(|| color::gray("?")),
                ]
            })
            .collect();
        lines.extend(sys::table(&["container", "driver", "max-size", "log size"], &rows));
    }
    lines.extend(render_exposure(s));
    lines.join("\n")
}

fn render_exposure(s: &DockerState) -> Vec<String> {
    let mut lines = vec![String::new()];
    if s.daemon_json_error.is_none() {
        lines.push(sys::row(
            "default bind",
            match s.default_bind() {
                Some(ip) if reach(&ip) == Reach::Local => color::green(&format!("{} (this host only)", ip)),
                Some(ip) => ip,
                None => format!("{} {}", color::yellow("all interfaces"), color::gray("(daemon.json \"ip\" not set)")),
            },
        ));
    }
    lines.push(sys::row(
        "docker API",
        if s.api_tcp.is_empty() {
            color::gray("unix socket only")
        } else {
            s.api_tcp.iter().map(|a| format!("tcp://{}", a)).collect::<Vec<_>>().join(", ")
        },
    ));
    if !s.docker_group.is_empty() {
        lines.push(sys::row("docker group", format!("{} {}", s.docker_group.join(", "), color::gray("(root without a password)"))));
    }
    if let Some(n) = s.docker_user_rules {
        lines.push(sys::row("DOCKER-USER", if n == 0 { color::gray("no rules") } else { format!("{} rule(s)", n) }));
    }

    let Some(list) = &s.containers else {
        return lines;
    };
    let mut rows: Vec<Vec<String>> = Vec::new();
    for c in list.iter().filter(|c| c.running) {
        let mut seen: Vec<(u16, &str)> = Vec::new();
        for p in &c.ports {
            if seen.contains(&(p.host_port, p.proto.as_str())) {
                continue;
            }
            seen.push((p.host_port, p.proto.as_str()));
            let addrs: Vec<&str> =
                c.ports.iter().filter(|q| q.host_port == p.host_port && q.proto == p.proto).map(|q| q.host_ip.as_str()).collect();
            let everyone = addrs.iter().any(|a| reach(a) == Reach::Everyone);
            let local = addrs.iter().all(|a| reach(a) == Reach::Local);
            let service = internal_service(p.container_port, p.host_port);
            let reach_label = match (everyone, local, service) {
                (true, _, Some(svc)) => format!("{} {}", color::red("everyone"), color::gray(&format!("({})", svc))),
                (true, _, None) if WEB_PORTS.contains(&p.host_port) => "everyone".to_string(),
                (true, _, None) => color::yellow("everyone"),
                (false, true, _) => color::gray("this host"),
                (false, false, _) => "this address".to_string(),
            };
            rows.push(vec![c.name.clone(), format!("{} → {}/{}", p.host_port, p.container_port, p.proto), addrs.join(", "), reach_label]);
        }
    }
    if !rows.is_empty() {
        lines.push(String::new());
        lines.extend(sys::table(&["container", "published", "address", "reachable by"], &rows));
    }
    let notes: Vec<String> = list
        .iter()
        .filter(|c| c.running)
        .filter_map(|c| {
            let mut n = Vec::new();
            if c.privileged {
                n.push("privileged".to_string());
            }
            if !c.big_caps.is_empty() {
                n.push(format!("cap_add {}", c.big_caps.join(",")));
            }
            if c.docker_sock {
                n.push("docker socket".to_string());
            }
            if c.host_network {
                n.push("host network".to_string());
            }
            if c.host_pid {
                n.push("host pid".to_string());
            }
            (!n.is_empty()).then(|| format!("{} ({})", c.name, n.join(", ")))
        })
        .collect();
    if !notes.is_empty() {
        lines.push(String::new());
        lines.push(sys::row("host access", notes.join(", ")));
    }
    lines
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
        Some("clean") => run_clean(&args[1..]),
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
    sys::print_review("docker", &collect_review());
}

/// docker log sizes use lowercase units (`10m`); prompts use sq's size format (`10M`).
fn to_prompt_size(v: &str) -> String {
    sys::normalize_size_input(v.trim_end_matches(['b', 'B'])).unwrap_or_else(|_| DEFAULT_MAX_SIZE.to_string())
}

fn run_update(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &["--max-size", "--max-file", "--bind", "--restart"], &[]);
    if opts.help {
        return print_help();
    }
    let real = sys::require_linux(opts.dry_run);
    let state = if real {
        sys::prepare_root_reads(false);
        let s = load_state();
        if !s.installed {
            eprintln!("{} Docker is not installed: nothing to configure", color::bold_red("error:"));
            std::process::exit(1);
        }
        if let Some(e) = &s.daemon_json_error {
            eprintln!("{} {} is {}: fix it first", color::bold_red("error:"), DAEMON_JSON, e);
            std::process::exit(1);
        }
        if !s.rotating_driver() {
            println!(
                "{} log driver is {}: max-size / max-file only apply to json-file and local",
                color::yellow("⚠"),
                s.log_config().driver
            );
            return;
        }
        s
    } else {
        DockerState { installed: true, ..Default::default() }
    };

    let cfg = state.log_config();
    println!(
        "{}  log driver {} · max-size {} · max-file {}",
        color::bold_green("docker"),
        cfg.driver,
        cfg.max_size.clone().unwrap_or_else(|| "unlimited".into()),
        cfg.max_file.clone().unwrap_or_else(|| "1".into())
    );

    // a specific address (not loopback) in "ip" was set on purpose: keep it, don't offer all/local
    let current_bind = state.default_bind();
    let ask_bind = !current_bind.as_deref().is_some_and(|ip| reach(ip) != Reach::Local);
    let mut keys = vec!["--max-size", "--max-file"];
    if ask_bind {
        keys.push("--bind");
    }
    keys.push("--restart");
    sys::begin_questions(&opts, &keys);
    let Some(max_size) = sys::resolve_value(
        &opts,
        &PromptSpec {
            flag: "--max-size",
            label: "max-size",
            about: "start a new log file when a container's log reaches this size (applies to containers created after it)",
            hint: "10M, 50M, 100M",
            default: cfg.max_size.as_deref().map(to_prompt_size).unwrap_or_else(|| DEFAULT_MAX_SIZE.into()),
            kind: ValueKind::Size,
            optional: false,
            now: if real { cfg.max_size.clone().unwrap_or_else(|| "unlimited".into()) } else { String::new() },
            why: "without a limit, json-file logs grow forever and a chatty container fills the disk",
            breaks: "docker logs shows less history",
            advice: "10M-50M",
            ask: "rotate container logs at?",
        },
    ) else {
        return sys::cancelled();
    };
    let Some(max_file) = sys::resolve_value(
        &opts,
        &PromptSpec {
            flag: "--max-file",
            label: "max-file",
            about: "log files kept per container: each takes at most max-size × max-file of disk",
            hint: "3, 5",
            default: cfg.max_file.clone().unwrap_or_else(|| DEFAULT_MAX_FILE.into()),
            kind: ValueKind::Int(1, 100),
            optional: false,
            now: if real { cfg.max_file.clone().unwrap_or_else(|| "1".into()) } else { String::new() },
            why: "a few files keep some history after a rotation",
            breaks: "nothing; more files use more disk",
            advice: "3",
            ask: "log files to keep per container?",
        },
    ) else {
        return sys::cancelled();
    };

    // ports that follow the default address and are public now: `local` takes them off the internet
    let affected: Vec<String> = state
        .containers
        .iter()
        .flatten()
        .filter(|c| c.running)
        .filter_map(|c| {
            let ports: Vec<&PortBinding> = c.exposed().into_iter().filter(|p| c.default_bound.contains(&p.host_port)).collect();
            (!ports.is_empty()).then(|| format!("{} {}", c.name, port_list(&ports)))
        })
        .collect();
    let bind_breaks = if affected.is_empty() {
        "local: a port published without an address is reachable from this server only (none is public now)".to_string()
    } else {
        format!(
            "local: at their next start, these ports become reachable from this server only: {} \
             (publish the public ones as \"0.0.0.0:443:443\" first)",
            affected.join(", ")
        )
    };
    let bind = match current_bind.as_deref() {
        Some(ip) if reach(ip) != Reach::Local => {
            println!("{} default bind {} (daemon.json \"ip\") kept as it is", color::gray("·"), ip);
            None
        }
        cur => {
            let Some(bind) = sys::resolve_value(
                &opts,
                &PromptSpec {
                    flag: "--bind",
                    label: "default bind",
                    about: "the address for ports published without one (-p 8080:80 or - 8080:80 in compose)",
                    hint: "all (every interface: open to everyone, past ufw; Docker's default), local (127.0.0.1: this server only)",
                    default: if cur.is_some() { "local".into() } else { "all".into() },
                    kind: ValueKind::Choice(BIND_CHOICES),
                    optional: false,
                    now: if real { if cur.is_some() { "local" } else { "all" }.into() } else { String::new() },
                    why: "local makes a forgotten -p 5432:5432 private by default instead of open to the internet",
                    breaks: &bind_breaks,
                    advice: "local when only a reverse proxy faces the internet and its ports are published with an address; \
                             otherwise all, and publish private ports as 127.0.0.1:<port>:<port>",
                    ask: "default address for published ports?",
                },
            ) else {
                return sys::cancelled();
            };
            Some(bind)
        }
    };

    let mut merged = match merge_log_opts(state.daemon_json.as_ref(), &max_size, &max_file) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{} {}", color::bold_red("error:"), e);
            std::process::exit(1);
        }
    };
    if let Some(b) = &bind {
        set_default_bind(&mut merged, b);
    }
    if real && state.daemon_json.as_ref() == Some(&merged) {
        println!();
        println!("{} already up to date ({})", color::green("✓"), DAEMON_JSON);
        return;
    }
    let live_restore = merged.get("live-restore").and_then(Value::as_bool).unwrap_or(false);
    let restart_about = if live_restore {
        "restart dockerd now to apply (live-restore is on: containers keep running)"
    } else {
        "restart dockerd now to apply (running containers restart with it)"
    };
    let Some(restart) = sys::resolve_value(
        &opts,
        &PromptSpec {
            flag: "--restart",
            label: "restart docker",
            about: restart_about,
            hint: "no (apply at the next restart), yes",
            default: "no".into(),
            kind: ValueKind::Choice(YES_NO),
            optional: false,
            why: "dockerd reads daemon.json when it starts; new log limits then apply to containers created after it",
            breaks: if live_restore { "nothing: containers keep running" } else { "every running container restarts (a short outage)" },
            advice: "no, and restart at a quiet time (sudo systemctl restart docker)",
            ask: "restart docker now?",
            ..Default::default()
        },
    ) else {
        return sys::cancelled();
    };

    sys::print_answers();
    let content = render_json(&merged);
    if bind.as_deref() == Some("local") && current_bind.is_none() {
        println!();
        if affected.is_empty() {
            println!("{} no running container publishes a port without an address", color::gray("·"));
        } else {
            println!("{} when they restart, these ports become reachable from this host only: {}", color::yellow("⚠"), affected.join(", "));
            println!("  {}", color::gray("publish the ones the internet needs with an address first, e.g. ports: [\"0.0.0.0:443:443\"]"));
            let keep: Vec<String> = state
                .containers
                .iter()
                .flatten()
                .filter(|c| c.running)
                .flat_map(|c| {
                    c.exposure()
                        .into_iter()
                        .filter(|e| (e.exception || e.web()) && c.default_bound.contains(&e.binding.host_port))
                        .map(|e| format!("{} {}", c.name, e.binding.host_port))
                        .collect::<Vec<_>>()
                })
                .collect();
            if !keep.is_empty() {
                println!(
                    "  {} {}",
                    color::yellow("public on purpose (sq-firewall-exception) or web: publish them as 0.0.0.0:<port>:<port> first:"),
                    keep.join(", ")
                );
            }
        }
    }
    println!();
    println!("will write {} {}:", color::cyan(DAEMON_JSON), color::gray("(previous copy: daemon.json.sq-bak)"));
    println!("{}", color::gray(&sys::indent(content.trim_end())));
    if restart == "yes" {
        println!("then: {}", color::yellow(&sys::sudo("systemctl restart docker")));
    }
    if !sys::confirm_apply(&opts, "write daemon.json now?") {
        return;
    }
    if !sys::sudo_validate() {
        std::process::exit(1);
    }
    let backup = format!("{}.sq-bak", DAEMON_JSON);
    if state.daemon_json.is_some() && !sys::run_shown(&sys::sudo(&format!("cp -a {} {}", DAEMON_JSON, backup))) {
        std::process::exit(1);
    }
    if let Err(e) = sys::write_root_file(DAEMON_JSON, &content) {
        eprintln!("{} {}", color::bold_red("error:"), e);
        std::process::exit(1);
    }
    println!("{} wrote {}", color::green("✓"), DAEMON_JSON);

    // `dockerd --validate` exists since Docker 23; skip quietly on older versions
    let (bad, out) = sys::exec_capture(&sys::sudo(&format!("dockerd --validate --config-file {}", DAEMON_JSON)));
    if bad && !out.contains("unknown flag") {
        let restore =
            if state.daemon_json.is_some() { format!("cp -a {} {}", backup, DAEMON_JSON) } else { format!("rm -f {}", DAEMON_JSON) };
        let _ = sys::exec_capture(&sys::sudo(&restore));
        eprintln!("{} dockerd rejected the config, previous file restored:\n{}", color::bold_red("error:"), sys::indent(out.trim()));
        std::process::exit(1);
    } else if !bad {
        println!("{} dockerd --validate: config is valid", color::green("✓"));
    }

    if restart == "yes" {
        if !sys::run_shown(&sys::sudo("systemctl restart docker")) {
            eprintln!("{} docker failed to restart: check journalctl -u docker", color::bold_red("error:"));
            std::process::exit(1);
        }
        println!("{} restarted docker", color::green("✓"));
    } else {
        println!("{} applies after: {}", color::gray("·"), color::yellow(&sys::sudo("systemctl restart docker")));
    }
    println!(
        "{} existing containers keep their old log settings until recreated (docker compose up -d --force-recreate)",
        color::gray("·")
    );
    if bind.is_some() && bind.as_deref() != Some(if current_bind.is_some() { "local" } else { "all" }) {
        println!("{} the default bind applies to each container when it (re)starts", color::gray("·"));
    }
}

fn run_clean(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &["--larger-than"], &[]);
    if opts.help {
        return print_help();
    }
    let real = sys::require_linux(opts.dry_run);
    let containers = if real {
        sys::prepare_root_reads(false);
        match load_state().containers {
            Some(c) => c,
            None => {
                eprintln!("{} cannot list containers (docker not running, or no root / docker group)", color::bold_red("error:"));
                std::process::exit(1);
            }
        }
    } else {
        Vec::new()
    };
    let with_log: Vec<&Container> = containers.iter().filter(|c| !c.path.is_empty()).collect();
    if real && with_log.iter().any(|c| c.bytes.is_none()) && !sys::root_reads_available() {
        eprintln!("{} cannot read the container log sizes (they need root)", color::bold_red("error:"));
        std::process::exit(1);
    }
    let unknown: Vec<&str> = with_log.iter().filter(|c| c.bytes.is_none()).map(|c| c.name.as_str()).collect();
    let total: u64 = containers.iter().filter_map(|c| c.bytes).sum();
    println!("{}  container logs {}", color::bold_green("docker"), color::cyan(&sys::format_size(total)));
    if !unknown.is_empty() {
        println!("{} log size unknown, skipped (file missing?): {}", color::yellow("⚠"), unknown.join(", "));
    }

    let Some(threshold) = sys::resolve_value(
        &opts,
        &PromptSpec {
            flag: "--larger-than",
            label: "truncate logs larger than",
            about: "empty the log file of every container whose log is bigger than this",
            hint: "100M, 500M, 1G",
            default: DEFAULT_TRUNCATE.into(),
            kind: ValueKind::Size,
            optional: false,
            why: "frees the space right away; set a max-size (sq linux docker update) so the logs don't grow back",
            breaks: "those containers lose their log history (docker logs starts empty)",
            advice: "100M",
            ask: "truncate logs larger than?",
            ..Default::default()
        },
    ) else {
        return sys::cancelled();
    };
    sys::print_answers();
    let limit = sys::parse_size(&threshold).unwrap_or(u64::MAX);
    let targets: Vec<&Container> = containers.iter().filter(|c| !c.path.is_empty() && c.bytes.is_some_and(|b| b > limit)).collect();
    if targets.is_empty() {
        println!();
        println!("{} no container log is larger than {}", color::green("✓"), threshold);
        return;
    }
    let cmd =
        sys::sudo(&format!("truncate -s 0 {}", targets.iter().map(|c| util::shell_single_quote(&c.path)).collect::<Vec<_>>().join(" ")));
    println!();
    println!("will truncate:");
    for c in &targets {
        println!("  {} {}", c.name, color::gray(&sys::format_size(c.bytes.unwrap_or(0))));
    }
    if !sys::confirm_apply(&opts, "truncate these logs now?") {
        return;
    }
    if !sys::sudo_validate() || !sys::run_shown(&cmd) {
        std::process::exit(1);
    }
    let freed: u64 = targets.iter().filter_map(|c| c.bytes).sum();
    println!("{} freed {}", color::green("✓"), sys::format_size(freed));
}

pub fn print_help() {
    let actions = color::bold_green("actions:");
    let update_opts = color::bold_green("update options:");
    let clean_opts = color::bold_green("clean options:");
    let common = color::bold_green("common options:");
    let examples = color::bold_green("examples:");
    util::print(format!(
        r#"
info : container log size limits (daemon.json log-opts), log cleanup, and what containers expose
usage: sq linux docker [show|review|update|clean] [options]

{actions}
  show      (default) log driver, max-size / max-file, each container's log limit and size; published
            ports and who can reach them, default bind, Docker API, docker group, host access
  review    logs: unlimited json-file logs, containers created before the limit, big log totals
            exposure: ports published on all interfaces (they bypass ufw; databases fail), privileged
            containers, mounted Docker sockets, host network / PID, Docker API on TCP, docker group
  update    merge log-opts max-size / max-file and the default bind into {DAEMON_JSON} (other keys
            are kept, a copy goes to daemon.json.sq-bak), validate with dockerd --validate, optionally
            restart docker
  clean     truncate container log files larger than a size

{update_opts}
  --max-size <size>      rotate each log file at this size, e.g. 10M, 50M  (default: current or 10M)
  --max-file <1-100>     files kept per container                          (default: current or 3)
  --bind <all|local>     address for ports published without one: local = 127.0.0.1 (this host only),
                         all = every interface (Docker's default)          (default: current)
  --restart <yes|no>     restart docker now (running containers restart unless live-restore)  (default: no)

{clean_opts}
  --larger-than <size>   truncate logs bigger than this                    (default: 100M)

{common}
  -y, --yes          no prompts: use flag values or defaults and apply without confirmation
  --dry-run          preview and stop (also runs on macOS)
  --no-sudo          show/review: never ask for the sudo password
  -h, --help         show this help message

note: log limits apply to containers created after the change: recreate existing ones
      (docker compose up -d --force-recreate). The default bind applies when a container (re)starts;
      ports published with an address ("0.0.0.0:443:443", "127.0.0.1:5432:5432") keep it.

{examples}
  sq linux docker
  sq linux docker review
  sq linux docker update --max-size 10M --max-file 3
  sq linux docker update --bind local --restart yes
  sq linux docker clean --larger-than 500M"#
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_unused_image_bytes_ignores_layers_shared_with_images_in_use() {
        // Docker 20.10: `docker system df` said "Images 99.69MB reclaimable (99%)" with every image but one in use;
        // `docker system prune -a -f` freed 20MB, the unique size of the unused image
        let out = r#"{"Images":[{"Containers":"0","ID":"sha256:575b","Repository":"sqtest-old","SharedSize":"49.69MB","Size":"69.7MB","Tag":"latest","UniqueSize":"20MB"},{"Containers":"1","ID":"sha256:b0b3","Repository":"sqtest-b","SharedSize":"79.69MB","Size":"79.7MB","Tag":"latest","UniqueSize":"2B"},{"Containers":"2","ID":"sha256:9686","Repository":"nginx","SharedSize":"49.69MB","Size":"49.69MB","Tag":"1.27-alpine","UniqueSize":"0B"}],"Containers":[],"Volumes":[],"BuildCache":[]}"#;
        assert_eq!(unused_image_bytes(out), 20_000_000);
        // Docker 29 (containerd store): 40.96MB freed
        let out = r#"{"Images":[{"Containers":"0","UniqueSize":"40.03MB"},{"Containers":"0","UniqueSize":"15kB"},{"Containers":"1","UniqueSize":"23.69kB"},{"Containers":"0","UniqueSize":"908.6kB"}]}"#;
        assert_eq!(unused_image_bytes(out), 40_953_600);
        // every image in use: nothing to free, whatever `docker system df` says
        assert_eq!(unused_image_bytes(r#"{"Images":[{"Containers":"3","UniqueSize":"1GB"}]}"#), 0);
        // unknown counts or sizes count as in use; bad output frees nothing
        assert_eq!(unused_image_bytes(r#"{"Images":[{"Containers":"N/A","UniqueSize":"1GB"},{"Containers":"0","UniqueSize":"N/A"}]}"#), 0);
        assert_eq!(unused_image_bytes("template parsing error"), 0);
    }

    #[test]
    fn test_parse_docker_size_and_system_df() {
        assert_eq!(parse_docker_size("0B"), Some(0));
        assert_eq!(parse_docker_size("12.5kB"), Some(12_500));
        assert_eq!(parse_docker_size("1.5GB"), Some(1_500_000_000));
        assert_eq!(parse_docker_size("bogus"), None);
        let u = parse_system_df(
            "Images\t4.1GB\t3.5GB (85%)\nContainers\t300MB\t0B (0%)\nLocal Volumes\t1.2GB\t1.2GB (100%)\nBuild Cache\t200MB\t200MB\nbogus line\n",
        );
        assert_eq!(u.total, 5_800_000_000);
        assert_eq!((u.images, u.containers, u.volumes, u.build_cache), (3_500_000_000, 0, 1_200_000_000, 200_000_000));
        // volumes are never part of what sq prunes
        assert_eq!(u.prunable(), 3_700_000_000);
        assert_eq!(u.prunable_parts(), "unused images 3.3G, build cache 190.7M");
        assert_eq!(DockerUsage::default().prunable_parts(), "");
    }

    #[test]
    fn test_log_config_and_merge_keeps_other_keys() {
        assert_eq!(log_config(None), LogConfig { driver: "json-file".into(), max_size: None, max_file: None });
        let doc = json!({"live-restore": true, "log-opts": {"labels": "app"}});
        let merged = merge_log_opts(Some(&doc), "50M", "5").unwrap();
        assert_eq!(merged["live-restore"], json!(true));
        assert_eq!(merged["log-opts"], json!({"labels": "app", "max-size": "50m", "max-file": "5"}));
        let cfg = log_config(Some(&merged));
        assert_eq!((cfg.max_size.as_deref(), cfg.max_file.as_deref()), (Some("50m"), Some("5")));
        assert_eq!(merge_log_opts(None, "10M", "3").unwrap(), json!({"log-opts": {"max-size": "10m", "max-file": "3"}}));
        assert!(merge_log_opts(Some(&json!([1])), "10M", "3").is_err());
        assert!(render_json(&merged).ends_with("}\n"));
    }

    /// Trimmed `docker inspect` output (Docker 29): a compose postgres on 0.0.0.0 + ::, a caddy on 80/443,
    /// a stopped job, and a portainer with the socket on 127.0.0.1.
    const INSPECT: &str = r#"[
      {"Id":"6c81e8c2bb0e","Name":"/db","State":{"Running":true,"Status":"running"},"LogPath":"/var/lib/docker/containers/a/a-json.log",
       "HostConfig":{"LogConfig":{"Type":"json-file","Config":{}},"Privileged":false,"NetworkMode":"app_default","PidMode":"",
         "Memory":536870912,"RestartPolicy":{"Name":"unless-stopped"},
         "CapAdd":null,"PortBindings":{"5432/tcp":[{"HostIp":"","HostPort":"5432"}]}},
       "Mounts":[{"Type":"volume","Source":"/var/lib/docker/volumes/pg/_data"}],
       "Config":{"Labels":{"com.docker.compose.project.config_files":"/srv/app/compose.yml","com.docker.compose.service":"postgres"}},
       "NetworkSettings":{"Ports":{"5432/tcp":[{"HostIp":"0.0.0.0","HostPort":"5432"},{"HostIp":"::","HostPort":"5432"}]}}},
      {"Name":"/caddy","State":{"Running":true},"LogPath":"/x/c.log",
       "HostConfig":{"LogConfig":{"Type":"json-file","Config":{"max-size":"10m"}},"Privileged":false,"NetworkMode":"bridge",
         "CapAdd":["NET_ADMIN"],"PortBindings":{"443/tcp":[{"HostIp":"0.0.0.0","HostPort":"443"}],"80/tcp":[{"HostIp":"","HostPort":"80"}]}},
       "Mounts":[],"Config":{"Labels":{}},
       "NetworkSettings":{"Ports":{"443/tcp":[{"HostIp":"0.0.0.0","HostPort":"443"}],"80/tcp":[{"HostIp":"0.0.0.0","HostPort":"80"}],"2019/tcp":null}}},
      {"Name":"/job","State":{"Running":false},"LogPath":"",
       "HostConfig":{"LogConfig":{"Type":"journald","Config":{}},"Privileged":true,"PortBindings":{}},
       "Mounts":[],"Config":{"Labels":null},"NetworkSettings":{"Ports":{}}},
      {"Name":"/portainer","State":{"Running":true},"LogPath":"/x/p.log",
       "HostConfig":{"LogConfig":{"Type":"json-file","Config":{}},"Privileged":false,"NetworkMode":"bridge","CapAdd":["CAP_SYS_ADMIN"],
         "PortBindings":{"9443/tcp":[{"HostIp":"127.0.0.1","HostPort":"9443"}]}},
       "Mounts":[{"Type":"bind","Source":"/var/run/docker.sock","Destination":"/var/run/docker.sock"}],"Config":{},
       "NetworkSettings":{"Ports":{"9443/tcp":[{"HostIp":"127.0.0.1","HostPort":"9443"}]}}}
    ]"#;

    #[test]
    fn test_parse_inspect() {
        let list = parse_inspect(INSPECT);
        assert_eq!(list.len(), 4);
        let (db, caddy, job, portainer) = (&list[0], &list[1], &list[2], &list[3]);
        assert_eq!((db.name.as_str(), db.max_size.as_deref(), db.running), ("db", None, true));
        assert_eq!(
            (db.id.as_str(), db.status.as_str(), db.memory_limit, db.restart.as_str()),
            ("6c81e8c2bb0e", "running", 512 << 20, "unless-stopped")
        );
        assert_eq!((caddy.memory_limit, caddy.restart.as_str()), (0, ""));
        assert!(unlimited(db) && !unlimited(caddy) && !unlimited(job));
        assert_eq!(db.ports.len(), 2);
        assert_eq!(db.exposed().len(), 1, "0.0.0.0 and :: are one port");
        assert_eq!(db.default_bound, vec![5432]);
        assert_eq!(db.compose, Some(("/srv/app/compose.yml".to_string(), "postgres".to_string())));
        assert_eq!(caddy.ports.iter().map(|p| p.host_port).collect::<Vec<_>>(), vec![80, 443], "sorted; 2019 is not published");
        assert_eq!(caddy.default_bound, vec![80]);
        assert!(caddy.big_caps.is_empty(), "NET_ADMIN is not flagged");
        assert!(job.privileged && !job.running && job.ports.is_empty() && job.compose.is_none());
        assert!(portainer.docker_sock && portainer.exposed().is_empty());
        assert_eq!(portainer.big_caps, vec!["CAP_SYS_ADMIN"]);
        assert!(parse_inspect("Error: No such object").is_empty());
        assert_eq!(parse_stat_sizes("1024 /x/y.log\n"), vec![("/x/y.log".to_string(), 1024)]);
    }

    #[test]
    fn test_reach_and_services() {
        assert_eq!(reach("0.0.0.0"), Reach::Everyone);
        assert_eq!(reach("::"), Reach::Everyone);
        assert_eq!(reach("*"), Reach::Everyone);
        assert_eq!(reach("127.0.0.1"), Reach::Local);
        assert_eq!(reach("[::1]"), Reach::Local);
        assert_eq!(reach("10.0.0.5"), Reach::Address);
        assert_eq!(internal_service(5432, 15432), Some("postgres"));
        assert_eq!(internal_service(80, 6379), Some("redis"));
        assert_eq!(internal_service(8080, 8080), None);
        assert_eq!(internal_service(2049, 2049), Some("nfs"));
        assert_eq!(
            tcp_hosts(Some(&json!({"hosts": ["unix:///var/run/docker.sock", "tcp://0.0.0.0:2375", "tcp://:2376"]}))),
            vec!["0.0.0.0:2375", "0.0.0.0:2376"]
        );
        assert_eq!(count_docker_user_rules("-N DOCKER-USER\n-A DOCKER-USER -j RETURN\n"), 0, "Docker's default chain filters nothing");
        assert_eq!(
            count_docker_user_rules("-N DOCKER-USER\n-A DOCKER-USER -i eth0 -p tcp --dport 5432 -j DROP\n-A DOCKER-USER -j RETURN\n"),
            1
        );
    }

    #[test]
    fn test_review_exposure() {
        let doc = json!({"log-opts": {"max-size": "10m", "max-file": "3"}});
        let mut s = state(Some(doc.clone()), Some(parse_inspect(INSPECT)));
        s.docker_group = vec!["andy".into(), "bob".into()];
        s.sudo_users = vec!["andy".into()];
        let f = review(&s);
        let db = f.iter().find(|x| x.message.starts_with("container db publishes")).expect("db finding");
        assert_eq!(db.level, sys::Level::Fail);
        assert_eq!(db.message, "container db publishes 5432/tcp (postgres) to everyone (Docker's ports aren't filtered by ufw)");
        let details = db.details.join("\n");
        assert!(details.contains("/srv/app/compose.yml (service postgres): no ports entry found for 5432"), "{}", details);
        assert!(details.contains("\"127.0.0.1:5432:5432\"") && details.contains("# sq-firewall-exception"), "{}", details);
        // caddy's 80 also follows the default address: `--bind local` would take the website offline, so it isn't offered
        assert_eq!(db.fix, None);
        assert!(f.iter().any(|x| x.level == sys::Level::Info && x.message == "web ports open to everyone: caddy 80 443"));
        assert!(
            f.iter().any(|x| x.level == sys::Level::Info && x.message.starts_with("Docker socket mounted (root on the host): portainer"))
        );
        assert!(f.iter().any(|x| x.level == sys::Level::Warn && x.message.contains("portainer (CAP_SYS_ADMIN)")));
        assert!(!f.iter().any(|x| x.message.contains("job")), "stopped containers expose nothing");
        let group = f.iter().find(|x| x.message.starts_with("docker group members without sudo")).expect("group finding");
        assert!(group.message.ends_with("bob") && group.fix.as_deref().unwrap_or("").contains("gpasswd -d bob docker"));

        // without caddy: the bind fix is offered, and covers the log limits too
        let no_caddy: Vec<Container> = parse_inspect(INSPECT).into_iter().filter(|c| c.name != "caddy").collect();
        let f = review(&state(Some(doc.clone()), Some(no_caddy.clone())));
        let db = f.iter().find(|x| x.message.starts_with("container db publishes")).unwrap();
        assert_eq!(db.fix.as_deref(), Some(FIX_BIND));
        let fixes = sys::render_findings(&f).join("\n");
        assert!(!fixes.contains("sq linux docker update &&"), "one update command, not two: {}", fixes);
        let no_limits = review(&state(None, Some(no_caddy)));
        assert!(no_limits.iter().all(|x| x.fix.as_deref() != Some(FIX_UPDATE)), "the bind fix covers the log limits too");

        // DOCKER-USER rules: sq can't evaluate them, so a database port is a warning, not a failure
        s.docker_user_rules = Some(2);
        let f = review(&s);
        assert_eq!(f.iter().find(|x| x.message.starts_with("container db publishes")).map(|x| x.level), Some(sys::Level::Warn));
        assert!(f.iter().any(|x| x.message.starts_with("DOCKER-USER has 2 rule(s)")));

        // daemon.json "ip": 127.0.0.1 → the bind fix is no longer offered
        let mut local = doc.clone();
        set_default_bind(&mut local, "local");
        assert_eq!(local["ip"], json!("127.0.0.1"));
        s.daemon_json = Some(local);
        s.docker_user_rules = None;
        let f = review(&s);
        assert!(f.iter().all(|x| x.fix.as_deref() != Some(FIX_BIND)));
        assert!(f.iter().any(|x| x.level == sys::Level::Ok && x.message.contains("bind to 127.0.0.1")));

        // nothing published publicly, a public Docker API without TLS
        let quiet: Vec<Container> = parse_inspect(INSPECT).into_iter().filter(|c| c.name == "portainer").collect();
        let mut s = state(Some(doc), Some(quiet));
        s.api_tcp = vec!["0.0.0.0:2375".into(), "127.0.0.1:2376".into()];
        let f = review(&s);
        assert!(f.iter().any(|x| x.level == sys::Level::Ok && x.message == "no container publishes a port on all interfaces"));
        assert!(f.iter().any(|x| x.level == sys::Level::Fail && x.message.starts_with("Docker API on tcp://0.0.0.0:2375 without TLS")));
        assert!(f.iter().any(|x| x.level == sys::Level::Info && x.message.contains("tcp://127.0.0.1:2376 (this host only)")));

        let show = render_show(&state(None, Some(parse_inspect(INSPECT))));
        assert!(show.contains("5432 → 5432/tcp") && show.contains("0.0.0.0, ::") && show.contains("(postgres)"));
        assert!(show.contains("all interfaces") && show.contains("portainer (cap_add CAP_SYS_ADMIN, docker socket)"));
    }

    const COMPOSE: &str = r#"name: app
services:
  alist:
    image: xhofe/alist
    ports:
      - 5244:5244 # sq-firewall-exception
      - "127.0.0.1:5245:5245"
      - '${WEB_PORT:-8080}:80'   # web ui
      - "[::]:9000-9001:9000-9001/udp"

      - 53
      - target: 3000
        published: "3001"
        host_ip: 0.0.0.0
        protocol: tcp  # sq-firewall-exception
    environment:
      - A=1:2
  "db":
    image: postgres
    ports: ["5432:5432", "6379:6379"]   # cache too
  other:
    image: x
    command: ["ports:", "- 1:1"]
volumes:
  data:
"#;

    #[test]
    fn test_compose_ports() {
        let file = "/srv/app/compose.yml";
        let e = compose_ports(COMPOSE, file, "alist");
        let hosts: Vec<Option<(u16, u16)>> = e.iter().map(|p| p.host).collect();
        assert_eq!(hosts, vec![Some((5244, 5244)), Some((5245, 5245)), Some((8080, 8080)), Some((9000, 9001)), None, Some((3001, 3001))]);
        assert_eq!((e[0].line, e[0].text.as_str(), e[0].exception), (6, "- 5244:5244 # sq-firewall-exception", true));
        assert_eq!((e[1].spec.as_str(), e[1].exception), ("127.0.0.1:5245:5245", false));
        assert_eq!((e[2].spec.as_str(), e[2].container, e[2].line), ("${WEB_PORT:-8080}:80", Some((80, 80)), 8));
        assert_eq!(e[3].proto, "udp");
        assert_eq!((e[4].container, e[4].line), (Some((53, 53)), 11));
        assert!(e[5].long && e[5].exception && e[5].container == Some((3000, 3000)) && e[5].line == 12, "{:?}", e[5]);
        assert!(e.iter().all(|p| p.file == file));

        let db = compose_ports(COMPOSE, file, "db");
        assert_eq!(db.len(), 2);
        assert!(db.iter().all(|p| p.flow && p.line == 20 && !p.exception));
        assert_eq!((db[1].spec.as_str(), db[1].host), ("6379:6379", Some((6379, 6379))));
        assert!(compose_ports(COMPOSE, file, "other").is_empty());
        assert!(compose_ports(COMPOSE, file, "missing").is_empty());
        assert!(compose_ports("version: '3'\n", file, "alist").is_empty());

        assert_eq!(local_spec("5244:5244"), "127.0.0.1:5244:5244");
        assert_eq!(local_spec("\"0.0.0.0:80:80/udp\""), "127.0.0.1:80:80/udp");
        assert_eq!(local_spec("[::]:80:80"), "127.0.0.1:80:80");
        assert_eq!(local_spec("80"), "127.0.0.1::80");
        assert_eq!(local_spec("${WEB_PORT:-8080}:80"), "127.0.0.1:${WEB_PORT:-8080}:80");
        assert_eq!(local_spec("${IP:-0.0.0.0}:${P:-1}:80"), "127.0.0.1:${P:-1}:80");
        assert_eq!(split_comment(r#"- "a#b" # c"#), (r#"- "a#b" "#, " c"));
        assert_eq!(split_comment("- 80:80#x"), ("- 80:80#x", ""));
        assert!(label_covers("5244, 8080", 8080) && label_covers("all", 1) && label_covers("5244/tcp", 5244));
        assert!(!label_covers("52440", 5244) && !label_covers("", 5244));
    }

    #[test]
    fn test_exposure_exceptions() {
        let bind = |port: u16| PortBinding { host_ip: "0.0.0.0".into(), host_port: port, container_port: port, proto: "tcp".into() };
        let mut alist = Container {
            name: "alist".into(),
            running: true,
            ports: vec![bind(5244), bind(5245), bind(8080), bind(3001)],
            default_bound: vec![5244, 5245, 8080, 3001],
            compose: Some(("/srv/app/compose.yml".into(), "alist".into())),
            compose_ports: compose_ports(COMPOSE, "/srv/app/compose.yml", "alist"),
            ..Default::default()
        };
        let f = exposure_findings(std::slice::from_ref(&alist), None, false);
        let w = f.iter().find(|x| x.level == sys::Level::Warn).expect("warning");
        assert_eq!(w.message, "container alist publishes 5245/tcp, 8080/tcp to everyone (Docker's ports aren't filtered by ufw)");
        let d = w.details.join("\n");
        assert!(d.contains("/srv/app/compose.yml line 7:") && d.contains("- \"127.0.0.1:5245:5245\""), "{}", d);
        assert!(d.contains("line 8:") && d.contains("- \"127.0.0.1:${WEB_PORT:-8080}:80\""), "{}", d);
        assert!(d.contains("- '${WEB_PORT:-8080}:80'  # sq-firewall-exception: web ui"), "{}", d);
        assert_eq!(w.fix, None, "--bind local would also close 5244 and 3001, which are public on purpose");
        assert!(f.iter().any(|x| x.level == sys::Level::Info && x.message == "public on purpose (sq-firewall-exception): alist 5244 3001"));

        // a long-syntax entry, a port without a compose entry
        alist.compose_ports[5].exception = false;
        alist.ports.push(bind(7000));
        let f = exposure_findings(std::slice::from_ref(&alist), None, false);
        let d = f.iter().find(|x| x.level == sys::Level::Warn).unwrap().details.join("\n");
        assert!(d.contains("line 12:") && d.contains("add  host_ip: 127.0.0.1  to this entry"), "{}", d);
        assert!(d.contains("no ports entry found for 7000"), "{}", d);

        // docker run: the label, no compose file
        let mut web = Container { name: "web".into(), running: true, ports: vec![bind(9000), bind(9001)], ..Default::default() };
        let f = exposure_findings(std::slice::from_ref(&web), None, false);
        let w = f.iter().find(|x| x.level == sys::Level::Warn).unwrap();
        assert_eq!(w.fix.as_deref(), None, "-p with an address: the default bind doesn't apply");
        let d = w.details.join("\n");
        assert!(d.contains("started with docker run (no compose file): 9000/tcp, 9001/tcp"), "{}", d);
        assert!(d.contains("recreate it with -p 127.0.0.1:9000:9000 -p 127.0.0.1:9001:9001"), "{}", d);
        assert!(d.contains("--label sq-firewall-exception=9000,9001"), "{}", d);
        web.exception_label = Some("9000,9001".into());
        let f = exposure_findings(std::slice::from_ref(&web), None, false);
        assert!(f.iter().all(|x| x.level < sys::Level::Warn), "{:?}", f);
        web.exception_label = Some("9000".into());
        let f = exposure_findings(&[web], None, false);
        assert!(f.iter().any(|x| x.message.starts_with("container web publishes 9001/tcp to")));
    }

    #[test]
    fn test_set_default_bind() {
        let mut doc = json!({"ip": "127.0.0.1", "live-restore": true});
        set_default_bind(&mut doc, "all");
        assert_eq!(doc, json!({"live-restore": true}));
    }

    fn state(doc: Option<Value>, containers: Option<Vec<Container>>) -> DockerState {
        DockerState { installed: true, running: true, daemon_json: doc, containers, root_reads: true, ..Default::default() }
    }

    #[test]
    fn test_review_cases() {
        assert_eq!(review(&DockerState::default())[0].message, "Docker is not installed (skipped)");

        let f = review(&state(None, Some(vec![])));
        assert_eq!(f[0].level, sys::Level::Fail);
        assert_eq!(f[0].fix.as_deref(), Some(FIX_UPDATE));

        let big = Container {
            name: "web".into(),
            running: true,
            driver: "json-file".into(),
            path: "/p".into(),
            bytes: Some(3 << 30),
            ..Default::default()
        };
        let f = review(&state(Some(json!({"log-opts": {"max-size": "10m", "max-file": "3"}})), Some(vec![big])));
        assert_eq!(f[0].message, "log-opts max-size=10m max-file=3");
        assert!(f.iter().any(|x| x.level == sys::Level::Warn && x.message.starts_with("1 container(s) created before the limit")));
        assert!(f.iter().any(|x| x.level == sys::Level::Warn && x.message.starts_with("container logs use 3.0G")));

        let f = review(&state(Some(json!({"log-driver": "journald"})), Some(vec![])));
        assert_eq!(sys::worst_level(&f), sys::Level::Ok);

        let mut bad = state(None, None);
        bad.daemon_json_error = Some("not valid JSON: x".into());
        assert_eq!(review(&bad)[0].level, sys::Level::Fail);
    }

    #[test]
    fn test_to_prompt_size() {
        assert_eq!(to_prompt_size("10m"), "10M");
        assert_eq!(to_prompt_size("100mb"), "100M");
        assert_eq!(to_prompt_size("weird"), DEFAULT_MAX_SIZE);
    }
}

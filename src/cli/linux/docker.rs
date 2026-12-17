/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! `sq linux docker` — container log size limits (`/etc/docker/daemon.json` log-opts), log cleanup, how old the
//! images are, and what containers expose.
//!
//! Docker's default `json-file` log driver keeps every line forever, a classic way to fill a VPS disk.
//! `update` merges `max-size` / `max-file` into daemon.json (other keys are kept). The limits only apply to
//! containers created afterwards, so review lists containers that still log without a limit.
//!
//! Exposure: Docker publishes ports (`-p 5432:5432`) through its own iptables rules, ahead of ufw, so a port
//! published on all interfaces is open to the internet whatever ufw says. Review lists them per container
//! (databases and internal services fail), plus privileged containers, mounted Docker sockets, host networking,
//! a Docker API on TCP, and the `docker` group (root without a password). `update --bind local` makes ports
//! published without an address stay on this host: daemon.json `"ip": "127.0.0.1"` covers the default bridge
//! (`docker run`), `default-network-opts` (Docker 24+) the bridge networks created afterwards, which is what compose
//! uses. A network that exists keeps the address it was created with.
//!
//! Each public port is matched to its entry in the compose file (`com.docker.compose.project.config_files`), so the
//! warning shows the line to change. A port that is public on purpose ends that line with `# sq-firewall-exception`
//! (or, for `docker run`, has the label `sq-firewall-exception=<port>`): it is then listed as a note, not a warning.
//!
//! Images: `sq linux updates` patches Debian, but a container keeps the image it was created with. Review lists the
//! running containers whose image was built more than 6 months ago (no fixes since, for the software in it and for
//! the system underneath), and the ones that still run an old image although a newer one (pulled or built) is here.
//!
//! AppArmor: when the host has it, Docker puts every container under its `docker-default` profile. Review says when
//! Docker doesn't use it although the kernel has it on, and which containers switched it off for themselves.

use super::apparmor;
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
const ALL_BIND: &str = "0.0.0.0";
/// The bridge driver option behind `"ip"`: in daemon.json `default-network-opts` it is the default for new networks.
const NET_BIND_OPT: &str = "com.docker.network.bridge.host_binding_ipv4";
/// `default-network-opts` is read (and honoured) from this Docker version on; older daemons refuse to start with it.
const NETWORK_OPTS_SINCE: (u32, u32) = (24, 0);
const UNREADABLE: &str = "unreadable without root";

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

/// Set (`local`) or drop (`all`) daemon.json's default bind address: `"ip"` for the default bridge (`docker run`) and,
/// with `networks` (Docker 24+), the same default for bridge networks created from now on (compose projects).
/// A network default that isn't loopback was put there on purpose and is left alone.
pub fn set_default_bind(doc: &mut Value, bind: &str, networks: bool) {
    let Value::Object(m) = doc else {
        return;
    };
    if bind == "local" {
        m.insert("ip".to_string(), Value::String(LOCAL_BIND.to_string()));
    } else {
        m.remove("ip");
    }
    if !networks || !matches!(m.get("default-network-opts"), None | Some(Value::Object(_))) {
        return;
    }
    let opts = m.entry("default-network-opts").or_insert_with(|| Value::Object(Map::new()));
    let Value::Object(opts) = opts else {
        return;
    };
    if !matches!(opts.get("bridge"), None | Some(Value::Object(_))) {
        return;
    }
    let bridge = opts.entry("bridge").or_insert_with(|| Value::Object(Map::new()));
    if let Value::Object(bridge) = bridge {
        let deliberate = bridge.get(NET_BIND_OPT).and_then(Value::as_str).is_some_and(|ip| reach(ip) != Reach::Local);
        if bind == "local" && !deliberate {
            bridge.insert(NET_BIND_OPT.to_string(), Value::String(LOCAL_BIND.to_string()));
        } else if bind != "local" && !deliberate {
            bridge.remove(NET_BIND_OPT);
        }
    }
    if opts.get("bridge").and_then(Value::as_object).is_some_and(Map::is_empty) {
        opts.remove("bridge");
    }
    if opts.is_empty() {
        m.remove("default-network-opts");
    }
}

/// What daemon.json makes of a port published without an address.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BindDefaults {
    /// `"ip"` is loopback: `docker run -p 8080:80` (the default bridge) binds this host only.
    pub bridge: bool,
    /// `default-network-opts` gives bridge networks created from now on a loopback default (compose projects).
    pub networks: bool,
}

pub fn bind_defaults(doc: Option<&Value>) -> BindDefaults {
    let local = |v: Option<&Value>| v.and_then(Value::as_str).is_some_and(|ip| reach(ip) == Reach::Local);
    BindDefaults {
        bridge: local(doc.and_then(|d| d.get("ip"))),
        networks: local(doc.and_then(|d| d.pointer("/default-network-opts/bridge")).and_then(|b| b.get(NET_BIND_OPT))),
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
    /// `HostConfig.NetworkMode`: `bridge` / `default` (Docker's own bridge, docker0), the name of a network (every
    /// compose project has one), `host`, `none`, `container:<id>`.
    pub network: String,
    pub host_pid: bool,
    /// The Docker socket is mounted: whoever controls the container is root on the host.
    pub docker_sock: bool,
    /// (compose file(s), service) from the compose labels.
    pub compose: Option<(String, String)>,
    /// The `sq-firewall-exception` label: host ports public on purpose (`5244,8080`, `all`).
    pub exception_label: Option<String>,
    /// The service's `ports:` entries in its compose file(s) (read for containers with public ports).
    pub compose_ports: Vec<ComposePort>,
    /// `Config.Image`: the image as it was named when the container was created (`postgres:16`, `ghcr.io/x/app:1.2`).
    pub image: String,
    /// `Image`: the id of the image the container runs (`sha256:…`).
    pub image_id: String,
    /// When that image was built (Unix time); `None`: not known (built without a date, or the image list is closed).
    pub image_built: Option<i64>,
    /// A newer image holds the same name by now, pulled or built (its build time): the container still runs the old one.
    pub image_newer: Option<i64>,
    /// `RestartCount`: restarts by the restart policy since the container was last started by hand.
    pub restart_count: u64,
    /// `State.ExitCode` of the last run.
    pub exit_code: i64,
    /// The kernel killed it for lack of memory.
    pub oom_killed: bool,
    /// `State.StartedAt` / `State.FinishedAt` as Unix time (`None`: never).
    pub started: Option<i64>,
    pub finished: Option<i64>,
    /// `State.Health.Status`: `healthy`, `unhealthy`, `starting`; empty without a health check.
    pub health: String,
    /// `AppArmorProfile`: `docker-default`, a profile of your own, `unconfined`; empty when Docker doesn't use AppArmor.
    pub apparmor: String,
}

impl Container {
    /// On Docker's default bridge (`docker run` without `--network`): its ports without an address follow daemon.json
    /// `"ip"` at the next start. On any other network they follow that network's own option, fixed when it was created.
    pub fn default_bridge(&self) -> bool {
        matches!(self.network.as_str(), "" | "bridge" | "default")
    }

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

    fn describe(&self, p: &PortBinding) -> ExposedPort {
        let entry = find_entry(&self.compose_ports, p).cloned();
        let label = self.exception_label.as_deref().is_some_and(|l| label_covers(l, p.host_port));
        ExposedPort {
            binding: p.clone(),
            service: internal_service(p.container_port, p.host_port),
            exception: label || entry.as_ref().is_some_and(|e| e.exception),
            note: entry.as_ref().filter(|e| e.exception).map(|e| e.note.clone()).unwrap_or_default(),
            entry,
        }
    }

    /// Ports published on all interfaces, each with its compose entry and whether it is public on purpose.
    pub fn exposure(&self) -> Vec<ExposedPort> {
        self.exposed().into_iter().map(|p| self.describe(p)).collect()
    }

    /// Public now and meant to be (a web port, or marked `sq-firewall-exception`), but written without an address: it
    /// follows the default bind. With a default of 127.0.0.1 it turns private the next time its container (docker run)
    /// or its network (compose) is created.
    pub fn unpinned_public(&self) -> Vec<ExposedPort> {
        self.exposure().into_iter().filter(|e| (e.exception || e.web()) && self.default_bound.contains(&e.binding.host_port)).collect()
    }

    /// Marked `sq-firewall-exception` (public on purpose) but bound to this host only, because it was written without
    /// an address and the default bind is 127.0.0.1: nobody outside reaches it.
    pub fn hidden_exceptions(&self) -> Vec<ExposedPort> {
        let mut out: Vec<ExposedPort> = Vec::new();
        for p in self.ports.iter().filter(|p| reach(&p.host_ip) == Reach::Local && self.default_bound.contains(&p.host_port)) {
            let e = self.describe(p);
            if e.exception && !out.iter().any(|o| o.binding.host_port == p.host_port && o.binding.proto == p.proto) {
                out.push(e);
            }
        }
        out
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
    /// Why, from the compose line: `# sq-firewall-exception: client API` → `client API` (empty: none given).
    pub note: String,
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
    /// The reason written after the marker: `# sq-firewall-exception: client API` → `client API`.
    pub note: String,
}

/// The reason after the marker in a comment: `sq-firewall-exception: client API` → `Some("client API")`, the bare
/// marker → `Some("")`, no marker → `None`.
pub fn exception_note(comment: &str) -> Option<String> {
    let (_, after) = comment.split_once(EXCEPTION)?;
    Some(after.trim_start().trim_start_matches(':').trim().to_string())
}

/// `5244` or `5244 (client API)`: a port public on purpose with its reason.
pub fn with_note(port: &str, note: &str) -> String {
    if note.is_empty() { port.to_string() } else { format!("{} ({})", port, note) }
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

/// A short-syntax value published on one address: `5244:5244` → `127.0.0.1:5244:5244`, `0.0.0.0:80:80` /
/// `[::]:80:80` → `127.0.0.1:80:80`, `80` → `127.0.0.1::80`.
fn spec_on(spec: &str, address: &str) -> String {
    let s = spec.trim().trim_matches(['"', '\'']);
    let rest = match s.strip_prefix('[') {
        Some(r) => r.split_once("]:").map_or(s, |(_, r)| r),
        None => match top_colons(s).as_slice() {
            [first, _] => &s[first + 1..],
            _ => s,
        },
    };
    if top_colons(rest).is_empty() { format!("{}::{}", address, rest) } else { format!("{}:{}", address, rest) }
}

/// A short-syntax value published on 127.0.0.1 only (this host).
pub fn local_spec(spec: &str) -> String {
    spec_on(spec, LOCAL_BIND)
}

/// A short-syntax value published on every IPv4 address whatever the default bind is: `5244:5244` → `0.0.0.0:5244:5244`.
pub fn public_spec(spec: &str) -> String {
    spec_on(spec, ALL_BIND)
}

fn compose_entry(lines: &[&str], idx: &[usize], file: &str) -> ComposePort {
    let first = idx[0];
    let body = split_comment(lines[first]).0.trim_start().trim_start_matches('-').trim();
    let note = idx.iter().find_map(|&i| exception_note(split_comment(lines[i]).1));
    let mut e = ComposePort {
        file: file.to_string(),
        line: first + 1,
        text: lines[first].trim().to_string(),
        proto: "tcp".to_string(),
        exception: note.is_some(),
        note: note.unwrap_or_default(),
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
                    note: exception_note(split_comment(lines[pline]).1).unwrap_or_default(),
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
                network: text(hc.get("NetworkMode")),
                host_pid: text(hc.get("PidMode")) == "host",
                docker_sock: c["Mounts"].as_array().into_iter().flatten().any(|m| text(m.get("Source")).ends_with("docker.sock")),
                compose: (!compose_file.is_empty()).then(|| (compose_file, text(labels.get("com.docker.compose.service")))),
                exception_label: labels.get(EXCEPTION).and_then(Value::as_str).map(String::from),
                compose_ports: Vec::new(),
                image: text(c.pointer("/Config/Image")),
                image_id: text(c.get("Image")),
                image_built: None,
                image_newer: None,
                restart_count: c["RestartCount"].as_u64().unwrap_or(0),
                exit_code: c["State"]["ExitCode"].as_i64().unwrap_or(0),
                oom_killed: c["State"]["OOMKilled"].as_bool().unwrap_or(false),
                started: docker_time(&text(c.pointer("/State/StartedAt"))),
                finished: docker_time(&text(c.pointer("/State/FinishedAt"))),
                health: text(c.pointer("/State/Health/Status")),
                apparmor: text(c.get("AppArmorProfile")),
            }
        })
        .collect()
}

/// `2026-12-13T13:11:16.090933806Z` → Unix time; Docker writes `0001-01-01T00:00:00Z` for "never".
pub fn docker_time(ts: &str) -> Option<i64> {
    sys::parse_iso_epoch(ts).filter(|t| *t > 0)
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

/// Every container with its state (`docker ps -aq`, then `docker inspect`); `None` when Docker can't be asked.
pub fn list_containers() -> Option<Vec<Container>> {
    let ids = docker_out("ps -aq")?;
    let ids: Vec<&str> = ids.split_whitespace().collect();
    if ids.is_empty() {
        return Some(Vec::new());
    }
    Some(parse_inspect(&docker_out(&format!("inspect {}", ids.join(" ")))?))
}

/// Every container (`docker inspect`), with the compose `ports:` entries of the running ones that publish ports.
pub fn inspect_containers() -> Option<Vec<Container>> {
    let mut list = list_containers()?;
    for c in list.iter_mut().filter(|c| c.running && !c.ports.is_empty()) {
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

// ---------------------------------------------------------------------------------------------------------------------
// Images: how old is the software a container runs?
// ---------------------------------------------------------------------------------------------------------------------

/// One row of `docker image ls`: an image under one of its names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image {
    pub id: String,
    /// `repository:tag` as Docker shows it (`nginx:1.27`, `ghcr.io/x/app:latest`); `<none>:<none>` without a name.
    pub name: String,
    /// When it was built (Unix time); `None` for an image built without a date.
    pub built: Option<i64>,
}

const IMAGE_LS: &str = "image ls --no-trunc --format '{{.ID}}\t{{.Repository}}\t{{.Tag}}\t{{.CreatedAt}}'";
/// 2013-01-01: Docker did not exist before. Reproducible builds stamp their images with 1970 or 1980, which is no age.
const FIRST_BUILD: i64 = 1_356_998_400;
/// From this age on an image has missed months of fixes, for the software in it and for the system underneath.
pub const IMAGE_OLD_DAYS: i64 = 180;

/// `2025-04-16 14:50:31 +0000 UTC` (`docker image ls`, in the time zone of the caller) → Unix time.
pub fn image_time(created: &str) -> Option<i64> {
    let mut words = created.split_whitespace();
    let (date, time, offset) = (words.next()?, words.next()?, words.next().unwrap_or("+0000"));
    sys::parse_iso_epoch(&format!("{}T{}{}", date, time, offset)).filter(|t| *t >= FIRST_BUILD)
}

/// `sha256:96868d…<TAB>nginx<TAB>1.27-alpine<TAB>2025-04-16 14:50:31 +0000 UTC`, one line per image name.
pub fn parse_images(out: &str) -> Vec<Image> {
    out.lines()
        .filter_map(|l| {
            let mut cols = l.split('\t');
            let (id, repo, tag, created) = (cols.next()?, cols.next()?, cols.next()?, cols.next()?);
            Some(Image { id: id.trim().to_string(), name: format!("{}:{}", repo, tag), built: image_time(created) })
        })
        .collect()
}

/// The name `docker image ls` shows for the image a container was created from: `nginx` → `nginx:latest`,
/// `docker.io/library/redis:7` → `redis:7`. `None` when that name can never point to a newer image: an image id, or a
/// name pinned by digest.
pub fn image_ref(image: &str) -> Option<String> {
    let is_id = image.starts_with("sha256:") || (image.len() >= 12 && image.chars().all(|c| c.is_ascii_hexdigit()));
    if image.is_empty() || image.contains('@') || is_id {
        return None;
    }
    let hub = image.strip_prefix("docker.io/").or_else(|| image.strip_prefix("index.docker.io/")).unwrap_or(image);
    let short = hub.strip_prefix("library/").unwrap_or(hub);
    let tagged = short.rsplit('/').next().unwrap_or(short).contains(':');
    Some(if tagged { short.to_string() } else { format!("{}:latest", short) })
}

/// Give each container the build time of its image, and the newer image that waits under the same name.
pub fn apply_images(containers: &mut [Container], images: &[Image]) {
    for c in containers.iter_mut() {
        c.image_built = images.iter().find(|i| i.id == c.image_id).and_then(|i| i.built);
        c.image_newer = image_ref(&c.image)
            .and_then(|name| images.iter().find(|i| i.name == name))
            .filter(|i| i.id != c.image_id)
            .and_then(|i| i.built)
            .filter(|built| c.image_built.is_some_and(|mine| *built > mine));
    }
}

/// `45 days`, `7 months`, `2.4 years`.
pub fn age_label(days: i64) -> String {
    match days {
        d if d < 1 => "less than a day".to_string(),
        1 => "1 day".to_string(),
        d if d < 60 => format!("{} days", d),
        d if d < 730 => format!("{} months", d / 30),
        d => format!("{:.1} years", d as f64 / 365.25),
    }
}

/// An image name that fits a table: the end (`…/project/app:1.2`) says more than the registry in front.
fn short_image(image: &str) -> String {
    const MAX: usize = 46;
    let count = image.chars().count();
    if count <= MAX { image.to_string() } else { format!("…{}", image.chars().skip(count - MAX + 1).collect::<String>()) }
}

/// What a restart of the Docker daemon does to the containers running now.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RestartFacts {
    pub running: usize,
    /// Running containers without a restart policy (`no`, the default of `docker run` and compose): when the daemon
    /// restarts or the server reboots, they stay stopped.
    pub stay_stopped: Vec<String>,
    /// Running containers with `on-failure`: Docker starts them again only if they stopped with an error (a non-zero
    /// exit code), which depends on how the program takes the stop signal.
    pub on_failure: Vec<String>,
    /// The running daemon has live-restore on: containers keep running while it restarts.
    pub live_restore: bool,
}

impl RestartFacts {
    /// Containers that are not sure to come back by themselves.
    pub fn at_risk(&self) -> usize {
        self.stay_stopped.len() + self.on_failure.len()
    }

    /// `2 of them will STAY stopped, for lack of a restart policy: a, b; c (restart policy on-failure) only comes back
    /// if it stopped with an error`. Empty when every running container has `always` / `unless-stopped`.
    pub fn outcome(&self, limit: usize) -> String {
        let listed = |names: &[String]| {
            let shown = names.iter().take(limit).cloned().collect::<Vec<_>>().join(", ");
            if names.len() > limit { format!("{}, … (+{})", shown, names.len() - limit) } else { shown }
        };
        let mut parts = Vec::new();
        if !self.stay_stopped.is_empty() {
            parts.push(format!(
                "{} of them will STAY stopped, for lack of a restart policy: {}",
                self.stay_stopped.len(),
                listed(&self.stay_stopped)
            ));
        }
        if !self.on_failure.is_empty() {
            let verb = if self.on_failure.len() == 1 { "only comes back if it" } else { "only come back if they" };
            parts.push(format!("{} (restart policy on-failure) {} stopped with an error", listed(&self.on_failure), verb));
        }
        parts.join("; ")
    }

    /// What restarting the daemon does to the containers, in one sentence.
    pub fn effect(&self) -> String {
        if self.running == 0 {
            "no container is running now".to_string()
        } else if self.live_restore {
            format!("live-restore is on, so the {} running container(s) keep running", self.running)
        } else if self.at_risk() == 0 {
            format!("the {} running container(s) stop for a moment and come back by themselves (restart policy)", self.running)
        } else {
            format!("the {} running container(s) stop; {}", self.running, self.outcome(6))
        }
    }
}

pub fn restart_facts(containers: &[Container], live_restore: bool) -> RestartFacts {
    let running: Vec<&Container> = containers.iter().filter(|c| c.running).collect();
    let names = |keep: &dyn Fn(&str) -> bool| running.iter().filter(|c| keep(&c.restart)).map(|c| c.name.clone()).collect();
    RestartFacts {
        running: running.len(),
        stay_stopped: names(&|policy| !matches!(policy, "always" | "unless-stopped" | "on-failure")),
        on_failure: names(&|policy| policy == "on-failure"),
        live_restore,
    }
}

/// `29.10.2 false`, `20.10.24+dfsg1 true` (`docker info --format '{{.ServerVersion}} {{.LiveRestoreEnabled}}'`) →
/// ((29, 10), false): the version and live-restore of the daemon that is running, whatever daemon.json says by now.
pub fn parse_daemon_info(out: &str) -> Option<((u32, u32), bool)> {
    let mut words = out.split_whitespace();
    let mut numbers = words.next()?.split('.').map(|part| {
        let digits: String = part.chars().take_while(char::is_ascii_digit).collect();
        digits.parse::<u32>().ok()
    });
    let version = (numbers.next()??, numbers.next().flatten().unwrap_or(0));
    Some((version, words.next() == Some("true")))
}

const INFO_FORMAT: &str = "info --format '{{.ServerVersion}} {{.LiveRestoreEnabled}} {{json .SecurityOptions}}'";

pub fn daemon_info() -> Option<((u32, u32), bool)> {
    docker_out(INFO_FORMAT).and_then(|o| parse_daemon_info(&o))
}

/// The security options that follow the two daemon facts, as JSON (`["name=apparmor","name=seccomp,profile=builtin"]`):
/// does Docker confine its containers with AppArmor? `None` when the daemon didn't say.
pub fn daemon_apparmor(out: &str) -> Option<bool> {
    let options = out.trim().splitn(3, char::is_whitespace).nth(2).map(str::trim).filter(|o| o.starts_with('['))?;
    Some(options.contains("\"name=apparmor\""))
}

/// `None` when Docker isn't installed or its daemon can't be asked.
pub fn load_restart_facts() -> Option<RestartFacts> {
    if !sys::command_exists("docker") {
        return None;
    }
    let ids = docker_out("ps -q")?;
    let ids: Vec<&str> = ids.split_whitespace().collect();
    let containers = if ids.is_empty() { Vec::new() } else { parse_inspect(&docker_out(&format!("inspect {}", ids.join(" ")))?) };
    Some(restart_facts(&containers, daemon_info().is_some_and(|(_, live)| live)))
}

/// DOCKER-USER rules besides the default (`None`: iptables needs root).
pub fn docker_user_rules() -> Option<usize> {
    sys::exec_root_noninteractive("iptables -S DOCKER-USER").map(|o| count_docker_user_rules(&o))
}

fn read_daemon_json() -> Option<Value> {
    sys::read_file_maybe_root(DAEMON_JSON).and_then(|c| serde_json::from_str::<Value>(&c).ok())
}

/// What daemon.json makes of a port published without an address (see `BindDefaults`).
pub fn load_bind_defaults() -> BindDefaults {
    bind_defaults(read_daemon_json().as_ref())
}

/// The daemon was told to write no firewall rules (`"iptables": false`, `--iptables=false`). What a container
/// publishes is then served by docker-proxy alone and passes through the host's firewall like any other port, and
/// containers reach the internet only through NAT rules the admin keeps.
pub fn iptables_off(doc: Option<&Value>, cmdline: &str) -> bool {
    doc.and_then(|d| d.get("iptables")).and_then(Value::as_bool) == Some(false)
        || cmdline.split_whitespace().any(|w| w == "--iptables=false")
}

/// `iptables_off` of this host.
pub fn load_iptables_off() -> bool {
    iptables_off(read_daemon_json().as_ref(), &dockerd_cmdline())
}

/// The command line of the running dockerd (`ps` shows it to every user).
fn dockerd_cmdline() -> String {
    util::exec("ps -o args= -C dockerd 2>/dev/null", false, false).1
}

/// `-H tcp://0.0.0.0:2375` / `--host=tcp://:2376` on a dockerd command line (a systemd override), as `0.0.0.0:2375`.
pub fn cmdline_tcp_hosts(cmdline: &str) -> Vec<String> {
    let words: Vec<&str> = cmdline.split_whitespace().collect();
    let mut out: Vec<String> = Vec::new();
    for (i, w) in words.iter().enumerate() {
        let value = if *w == "-H" || *w == "--host" {
            words.get(i + 1).copied()
        } else {
            w.strip_prefix("--host=").or_else(|| w.strip_prefix("-H=")).or_else(|| w.strip_prefix("-H").filter(|v| v.contains("://")))
        };
        if let Some(h) = value.and_then(|v| v.trim_matches(['"', '\'']).strip_prefix("tcp://")) {
            let addr = if h.starts_with(':') { format!("0.0.0.0{}", h) } else { h.to_string() };
            if !out.contains(&addr) {
                out.push(addr);
            }
        }
    }
    out
}

/// Ports dockerd listens on for itself: its API, its metrics endpoint, Swarm's control ports. ufw filters those like
/// any listener. Every other port dockerd holds is one it publishes for a container (it keeps the port itself when
/// the userland proxy is off, and for Swarm services), and those go past ufw.
pub fn daemon_ports(doc: Option<&Value>, api: &[String]) -> Vec<u16> {
    let port = |addr: &str| addr.rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok());
    let mut out: Vec<u16> = api.iter().filter_map(|a| port(a)).collect();
    out.extend(doc.and_then(|d| d.get("metrics-addr")).and_then(Value::as_str).and_then(port));
    out.extend([2377, 7946]);
    out.sort();
    out.dedup();
    out
}

/// `daemon_ports` of this host.
pub fn load_daemon_ports() -> Vec<u16> {
    let doc = read_daemon_json();
    let mut api = tcp_hosts(doc.as_ref());
    api.extend(cmdline_tcp_hosts(&dockerd_cmdline()));
    api.extend(["0.0.0.0:2375".to_string(), "0.0.0.0:2376".to_string()]);
    daemon_ports(doc.as_ref(), &api)
}

/// When a process started, in seconds since the epoch: the boot time (`btime` in /proc/stat) plus its start tick
/// (field 22 of /proc/<pid>/stat; the command name in field 2 may hold spaces and brackets).
pub fn process_start(pid_stat: &str, proc_stat: &str, ticks_per_sec: u64) -> Option<u64> {
    let after_name = pid_stat.rsplit_once(')')?.1;
    let ticks: u64 = after_name.split_whitespace().nth(19)?.parse().ok()?;
    let boot: u64 = proc_stat.lines().find_map(|l| l.strip_prefix("btime "))?.trim().parse().ok()?;
    Some(boot + ticks / ticks_per_sec.max(1))
}

/// daemon.json was written after the running dockerd started: the daemon has not read it yet.
fn config_newer_than_daemon() -> bool {
    let modified =
        std::fs::metadata(DAEMON_JSON).and_then(|m| m.modified()).ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok());
    let Some(modified) = modified else {
        return false;
    };
    let pid = util::exec("systemctl show docker -p MainPID --value 2>/dev/null", false, false).1;
    let pid = pid.trim();
    if pid.is_empty() || pid == "0" {
        return false;
    }
    let ticks = util::exec("getconf CLK_TCK 2>/dev/null", false, false).1.trim().parse().unwrap_or(100);
    let read = |path: String| std::fs::read_to_string(path).unwrap_or_default();
    process_start(&read(format!("/proc/{}/stat", pid)), &read("/proc/stat".to_string()), ticks)
        .is_some_and(|started| modified.as_secs() > started)
}

/// daemon.json exists? `None` when that can't be told: its directory is closed to this user and root isn't at hand.
fn daemon_json_exists() -> Option<bool> {
    match Path::new(DAEMON_JSON).try_exists() {
        Ok(found) => Some(found),
        Err(_) => {
            let script = format!("test -e {} && echo yes || echo no", DAEMON_JSON);
            sys::exec_root_noninteractive(&format!("sh -c {}", util::shell_single_quote(&script))).map(|o| o.trim() == "yes")
        }
    }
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
    /// Non-root accounts with sudo (a docker group member without sudo gains root through docker). `None`: not
    /// known, the sudoers rules need root to read.
    pub sudo_users: Option<Vec<String>>,
    /// TCP addresses the Docker API listens on (daemon.json `hosts`, `-H` on dockerd's command line, or a dockerd
    /// listener on the API ports 2375 / 2376).
    pub api_tcp: Vec<String>,
    /// `--tlsverify` on dockerd's command line.
    pub cmdline_tls: bool,
    /// Rules in the `DOCKER-USER` iptables chain besides the default RETURN (`None`: unknown / no chain).
    pub docker_user_rules: Option<usize>,
    /// (major, minor) of the running daemon; `None` when it can't be asked.
    pub version: Option<(u32, u32)>,
    /// live-restore as the running daemon has it (daemon.json alone may not be loaded yet).
    pub live_restore: bool,
    /// daemon.json was written after dockerd started: its settings are not in effect yet.
    pub pending_restart: bool,
    /// The daemon writes no firewall rules (`"iptables": false`): published ports pass through the host firewall.
    pub iptables_off: bool,
    /// Unix time of this run: image ages are counted from it (0: not set, no ages).
    pub now: i64,
    /// Docker confines its containers with AppArmor (`name=apparmor` among the daemon's security options);
    /// `None`: the daemon can't be asked.
    pub apparmor: Option<bool>,
    /// AppArmor is on in the kernel and the kernel is this system's own (not a container guest).
    pub host_apparmor: bool,
    /// `apparmor_parser` is installed: Docker loads its profile with it.
    pub apparmor_parser: bool,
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
        self.cmdline_tls || self.daemon_json.as_ref().is_some_and(|d| d.get("tlsverify").and_then(Value::as_bool) == Some(true))
    }

    /// The daemon can give new networks a default bind address (`default-network-opts`). An unknown version counts as
    /// too old: a daemon that doesn't know the key refuses to start.
    pub fn network_opts(&self) -> bool {
        self.version.is_some_and(|v| v >= NETWORK_OPTS_SINCE)
    }

    fn version_label(&self) -> String {
        self.version.map(|(major, minor)| format!("Docker {}.{}", major, minor)).unwrap_or_else(|| "this Docker".to_string())
    }

    /// What a restart of the daemon does to the containers running now (`None`: they can't be listed).
    pub fn restart_facts(&self) -> Option<RestartFacts> {
        self.containers.as_ref().map(|list| restart_facts(list, self.live_restore))
    }
}

/// Docker 28.0 fixed "neighbor hosts can connect to ports mapped on a loopback address" (moby/moby#49325).
const LOOPBACK_FIX_SINCE: (u32, u32) = (28, 0);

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
    // "can't tell" must never read as "no file": update would then write a new one over it
    match daemon_json_exists() {
        Some(true) => match sys::read_file_maybe_root(DAEMON_JSON).map(|c| serde_json::from_str::<Value>(&c)) {
            Some(Ok(v)) => s.daemon_json = Some(v),
            Some(Err(e)) => s.daemon_json_error = Some(format!("not valid JSON: {}", e)),
            None => s.daemon_json_error = Some(UNREADABLE.to_string()),
        },
        Some(false) => {}
        None => s.daemon_json_error = Some(UNREADABLE.to_string()),
    }
    s.containers = if s.running { read_containers() } else { None };
    s.now = sys::epoch_now() as i64;
    if let Some(list) = s.containers.as_mut()
        && !list.is_empty()
        && let Some(out) = docker_out(IMAGE_LS)
    {
        apply_images(list, &parse_images(&out));
    }
    if s.running {
        if let Some(out) = docker_out(INFO_FORMAT) {
            if let Some((version, live)) = parse_daemon_info(&out) {
                s.version = Some(version);
                s.live_restore = live;
            }
            s.apparmor = daemon_apparmor(&out);
        }
        s.pending_restart = s.daemon_json.is_some() && config_newer_than_daemon();
    }
    s.host_apparmor = apparmor::kernel_enabled() && sys::container_guest().is_none();
    s.apparmor_parser = sys::command_exists("apparmor_parser");
    s.root_reads = sys::root_reads_available();
    s.docker_group = sys::group_members("docker");
    if !s.docker_group.is_empty() {
        s.sudo_users = users::sudo_users();
    }
    let cmdline = dockerd_cmdline();
    s.iptables_off = iptables_off(s.daemon_json.as_ref(), &cmdline);
    s.cmdline_tls = cmdline.split_whitespace().any(|w| w == "--tlsverify" || w == "--tlsverify=true");
    let mut api = tcp_hosts(s.daemon_json.as_ref());
    for h in cmdline_tcp_hosts(&cmdline) {
        if !api.contains(&h) {
            api.push(h);
        }
    }
    // systemd socket activation shows in neither: there, only dockerd on the API's own ports counts. Any other port
    // dockerd holds is one it publishes for a container (userland proxy off, Swarm), not its API.
    for l in firewall::listening_sockets().iter().filter(|l| l.process == "dockerd" && l.proto == "tcp" && matches!(l.port, 2375 | 2376)) {
        if !api.iter().any(|a| a.ends_with(&format!(":{}", l.port))) {
            api.push(format!("{}:{}", l.addr, l.port));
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
        // missing rights are not a finding about the server
        f.push(if e == UNREADABLE {
            sys::info(format!("{} needs root to read (run without --no-sudo)", DAEMON_JSON))
        } else {
            sys::fail(format!("{} is {}", DAEMON_JSON, e))
        });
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
    if s.pending_restart {
        let mut details = vec![color::gray("dockerd reads the file only when it starts: sudo systemctl restart docker")];
        if let Some(facts) = s.restart_facts() {
            details.push(color::gray(&format!("a restart: {}", facts.effect())));
        }
        f.push(
            sys::info(format!("{} was changed after Docker started: its settings are not in effect yet", DAEMON_JSON))
                .with_details(details),
        );
    }

    match &s.containers {
        Some(list) => {
            let old: Vec<&str> = list.iter().filter(|c| unlimited(c)).map(|c| c.name.as_str()).collect();
            // "json-file without a limit anywhere" is the daemon-wide failure above; here: containers that differ from
            // the daemon's default (created before the limit, or with logging options of their own)
            let daemon_unlimited = cfg.driver == "json-file" && cfg.max_size.is_none();
            if !old.is_empty() && !daemon_unlimited {
                let (what, how) = if cfg.driver == "json-file" {
                    ("created before the limit still log without one", "recreate them, e.g. docker compose up -d --force-recreate")
                } else {
                    ("log to json-file without a size limit", "set logging options max-size / max-file for them, then recreate them")
                };
                f.push(sys::warn(format!("{} container(s) {}: {} ({})", old.len(), what, old.join(", "), how)));
            }
            let facts = restart_facts(list, s.live_restore);
            if !facts.stay_stopped.is_empty() {
                f.push(
                    sys::warn(format!(
                        "{} running container(s) have no restart policy: {}: they stay stopped after a reboot or a Docker restart",
                        facts.stay_stopped.len(),
                        facts.stay_stopped.join(", ")
                    ))
                    .with_details(vec![
                        color::gray("compose: add  restart: unless-stopped  to the service, then docker compose up -d"),
                        color::gray("docker run: sudo docker update --restart unless-stopped <name>"),
                    ]),
                );
            }
            if !facts.on_failure.is_empty() {
                f.push(sys::info(format!(
                    "restart policy on-failure: {}: after a reboot or a Docker restart, only back if stopped with an error",
                    facts.on_failure.join(", ")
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
            f.extend(review_images(list, s.now));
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

/// How old is the software the running containers use? `now` is the Unix time of this run (0: no ages).
pub fn review_images(list: &[Container], now: i64) -> Vec<Finding> {
    let mut f = Vec::new();
    let running: Vec<&Container> = list.iter().filter(|c| c.running).collect();
    if running.is_empty() || now <= 0 {
        return f;
    }
    // per image, not per container: the image is what gets updated, however many containers run it
    struct Used<'a> {
        image: &'a str,
        built: i64,
        days: i64,
        by: Vec<&'a Container>,
    }
    let mut used: Vec<Used> = Vec::new();
    for c in &running {
        let Some(built) = c.image_built else {
            continue;
        };
        match used.iter_mut().find(|u| u.image == c.image && u.built == built) {
            Some(u) => u.by.push(c),
            None => used.push(Used { image: &c.image, built, days: (now - built).max(0) / 86_400, by: vec![c] }),
        }
    }
    used.sort_by_key(|u| std::cmp::Reverse(u.days));
    let old: Vec<&Used> = used.iter().filter(|u| u.days >= IMAGE_OLD_DAYS).collect();
    if !old.is_empty() {
        let mut details: Vec<String> = old
            .iter()
            .map(|u| {
                let public: Vec<&PortBinding> = u.by.iter().flat_map(|c| c.exposed()).collect();
                let published = if public.is_empty() { String::new() } else { format!(" · published port {}", port_list(&public)) };
                format!(
                    "{} · built {} ({} ago) · used by {}{}",
                    u.image,
                    sys::format_date(u.built.div_euclid(86_400)),
                    age_label(u.days),
                    u.by.iter().map(|c| c.name.as_str()).collect::<Vec<_>>().join(", "),
                    published
                )
            })
            .collect();
        details.push(color::gray(
            "update: docker compose pull && docker compose up -d in the project's folder (docker run: pull the image, then create \
             the container again)",
        ));
        details.push(color::gray(
            "a tag with a full version (name:1.2.3) never changes: move to a newer tag. No newer build at all can mean the image is \
             no longer maintained",
        ));
        f.push(
            sys::warn(format!(
                "{} running container(s) use an image built more than 6 months ago: the software inside has had no fixes since",
                old.iter().map(|u| u.by.len()).sum::<usize>()
            ))
            .with_details(details),
        );
    } else if let Some(oldest) = used.first() {
        f.push(sys::ok(format!(
            "the images of the {} running container(s) are less than 6 months old (oldest: {}, {})",
            used.iter().map(|u| u.by.len()).sum::<usize>(),
            oldest.image,
            age_label(oldest.days)
        )));
    }
    let undated: Vec<&str> = running.iter().filter(|c| c.image_built.is_none() && !c.image.is_empty()).map(|c| c.name.as_str()).collect();
    if !undated.is_empty() {
        f.push(sys::info(format!("image age not known (built without a date, or the image is gone): {}", undated.join(", "))));
    }
    // pulled or built again, but the container was only restarted: it keeps the image it was created with
    let mut waiting: Vec<(&str, Vec<&str>)> = Vec::new();
    for c in running.iter().filter(|c| c.image_newer.is_some()) {
        match waiting.iter_mut().find(|(image, _)| *image == c.image) {
            Some((_, names)) => names.push(&c.name),
            None => waiting.push((&c.image, vec![&c.name])),
        }
    }
    if !waiting.is_empty() {
        let list: Vec<String> = waiting.iter().map(|(image, names)| format!("{} ({})", image, names.join(", "))).collect();
        f.push(
            sys::warn(format!("a newer image is already on this server, but the containers still run the old one: {}", list.join("; ")))
                .with_details(vec![color::gray(
                    "a container keeps the image it was created with, also after a restart: docker compose up -d creates it again \
                     (docker run: remove the container and run it again)",
                )]),
        );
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

/// Where and how to give one published port an address of its own, so that it stays public whatever the default bind
/// is: its compose line rewritten, or the `docker run` option.
fn pin_advice(c: &Container, e: &ExposedPort) -> String {
    let b = &e.binding;
    let proto = if b.proto == "tcp" { String::new() } else { format!("/{}", b.proto) };
    match (&e.entry, &c.compose) {
        (Some(entry), _) if entry.long => format!("{} line {}: add  host_ip: {}  to this entry", entry.file, entry.line, ALL_BIND),
        (Some(entry), _) if entry.flow => format!("{} line {}: \"{}\" in this list", entry.file, entry.line, public_spec(&entry.spec)),
        (Some(entry), _) => {
            let comment = split_comment(&entry.text).1.trim();
            let tail = if comment.is_empty() { String::new() } else { format!(" # {}", comment) };
            format!("{} line {}: - \"{}\"{}", entry.file, entry.line, public_spec(&entry.spec), tail)
        }
        (None, Some((file, svc))) if !file.is_empty() => {
            format!("{} (service {}): \"{}:{}:{}{}\"", file, svc, ALL_BIND, b.host_port, b.container_port, proto)
        }
        _ => format!("recreate it with -p {}:{}:{}{}", ALL_BIND, b.host_port, b.container_port, proto),
    }
}

/// With a default bind of 127.0.0.1, a port that has to be public needs an address of its own: findings for the ones
/// written without it. Public now (bound before the default changed) but private the next time the container or its
/// network is created; or marked public on purpose and private already.
fn pin_findings(running: &[&Container], bind: BindDefaults) -> Vec<Finding> {
    let mut f = Vec::new();
    let g = |t: &str| color::gray(t);
    for c in running.iter().filter(|c| !c.host_network) {
        let (follows, when) = if c.default_bridge() {
            (bind.bridge, "at its next start")
        } else {
            (bind.networks, "the next time its network is created (docker compose down, then up)")
        };
        if !follows {
            continue;
        }
        let ports = |list: &[ExposedPort]| port_list(&list.iter().map(|e| &e.binding).collect::<Vec<_>>());
        let advice = |list: &[ExposedPort], label: &str| -> Vec<String> {
            let mut out: Vec<String> = list.iter().map(|e| format!("{} {}", g(label), pin_advice(c, e))).collect();
            if c.compose.is_some() {
                out.push(g("then: docker compose up -d"));
            }
            out
        };
        let unpinned = c.unpinned_public();
        if !unpinned.is_empty() {
            f.push(
                sys::warn(format!(
                    "container {} publishes {} without an address: public now, but {} it binds to {} (the default bind) and \
                     nobody outside reaches it",
                    c.name,
                    ports(&unpinned),
                    when,
                    LOCAL_BIND
                ))
                .with_details(advice(&unpinned, "keep it public →")),
            );
        }
        let hidden = c.hidden_exceptions();
        if !hidden.is_empty() {
            f.push(
                sys::warn(format!(
                    "container {} has {} marked public on purpose ({}), but it is bound to {} by the default bind: nobody outside \
                     reaches it",
                    c.name,
                    ports(&hidden),
                    EXCEPTION,
                    LOCAL_BIND
                ))
                .with_details(advice(&hidden, "publish it →")),
            );
        }
    }
    f
}

/// Findings for the ports running containers publish to everyone, shared by `sq linux docker review` and
/// `sq linux firewall review`: one warning per container (with the compose line to change, or how to mark it public
/// on purpose), and notes for web ports and ports public on purpose. `bind`: what daemon.json sets as default address.
pub fn exposure_findings(containers: &[Container], docker_user_rules: Option<usize>, bind: BindDefaults) -> Vec<Finding> {
    let filtered = docker_user_rules.filter(|n| *n > 0);
    let running: Vec<&Container> = containers.iter().filter(|c| c.running).collect();
    let mut f = Vec::new();
    // `--bind local` moves the unaddressed ports of the default bridge (docker run) to 127.0.0.1; a container on a
    // network of its own (every compose project) keeps what that network was created with, so the fix is its compose
    // line. Offered only while "ip" isn't set, and when it would not take a web port or a port public on purpose
    // off the internet too: at once (docker run), or later, when a compose network is created again.
    let bind_safe = !bind.bridge && running.iter().all(|c| c.unpinned_public().is_empty());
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
        let p = all.iter().filter(|e| e.exception).map(|e| with_note(&port_list(&[&e.binding]), &e.note)).collect::<Vec<_>>().join(" ");
        if !p.is_empty() {
            on_purpose.push(format!("{} {}", c.name, p));
        }
        if !flagged.is_empty() {
            f.push(container_exposure(c, &flagged, filtered.is_some(), bind_safe && c.default_bridge()));
        }
    }
    if !web.is_empty() {
        f.push(sys::info(format!("web ports open to everyone: {}", web.join(", "))));
    }
    if !on_purpose.is_empty() {
        f.push(sys::info(format!("public on purpose ({}): {}", EXCEPTION, on_purpose.join(", "))));
    }
    f.extend(pin_findings(&running, bind));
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
    let bind = bind_defaults(s.daemon_json.as_ref());
    if let Some(list) = &s.containers {
        let running: Vec<&Container> = list.iter().filter(|c| c.running).collect();
        if s.iptables_off {
            f.push(sys::info(
                "Docker writes no firewall rules here (\"iptables\": false): what containers publish passes through the host \
                 firewall like any other port (sq linux firewall), and containers reach the internet only through NAT rules you keep",
            ));
        } else {
            f.extend(exposure_findings(list, s.docker_user_rules, bind));
            // before Docker 28, a port bound to loopback could still be reached by routing to the container itself
            let loopback: Vec<String> =
                running.iter().filter(|c| c.ports.iter().any(|p| reach(&p.host_ip) == Reach::Local)).map(|c| c.name.clone()).collect();
            if s.version.is_some_and(|v| v < LOOPBACK_FIX_SINCE) && !loopback.is_empty() {
                f.push(sys::info(format!(
                    "{}: a port bound to 127.0.0.1 ({}) can still be reached by another machine on the same network segment, \
                     which routes to the container itself; Docker 28 closes this. It matters when the server shares a network \
                     with machines you don't control: upgrade Docker there",
                    s.version_label(),
                    loopback.join(", ")
                )));
            }
        }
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
        // a privileged container is unconfined anyway, and is named above
        let unconfined = names(&|c| c.apparmor == "unconfined" && !c.privileged);
        if s.apparmor == Some(true) && !unconfined.is_empty() {
            f.push(sys::info(format!(
                "AppArmor is switched off for: {} (security_opt apparmor=unconfined): only the syscall filter and the dropped \
                 capabilities hold these containers back",
                unconfined.join(", ")
            )));
        }
    }
    if s.host_apparmor && s.apparmor == Some(false) {
        let how = if s.apparmor_parser {
            "Docker looks for AppArmor when it starts: sudo systemctl restart docker".to_string()
        } else {
            format!("Docker needs the apparmor package for it: {}, then sudo systemctl restart docker", sys::apt_install_cmd(&["apparmor"]))
        };
        let mut details = vec![color::gray(&how)];
        if let Some(facts) = s.restart_facts() {
            details.push(color::gray(&format!("a restart: {}", facts.effect())));
        }
        f.push(
            sys::warn(
                "Docker runs its containers without AppArmor, although this kernel has it on: a container that is taken over is \
                 held back by less",
            )
            .with_details(details),
        );
    }
    match (bind.bridge, bind.networks) {
        (true, true) => f.push(sys::ok(format!(
            "ports published without an address bind to {}: docker run, and compose networks created since (daemon.json)",
            LOCAL_BIND
        ))),
        // "ip" alone is what older sq versions wrote: it never reached compose projects
        (true, false) if s.network_opts() => f.push(
            sys::warn(format!(
                "daemon.json \"ip\" is {}, which covers docker run only: compose projects still publish on all interfaces by default",
                LOCAL_BIND
            ))
            .with_details(vec![color::gray(
                "the update adds the same default for networks; a project picks it up when its network is created again: docker compose down, then docker compose up -d",
            )])
            .with_fix(FIX_BIND),
        ),
        (true, false) => f.push(sys::info(format!(
            "docker run -p binds to {} by default (daemon.json \"ip\"); {} has no such default for compose projects: write {}:<port>:<port> there",
            LOCAL_BIND,
            s.version_label(),
            LOCAL_BIND
        ))),
        (false, true) => f.push(sys::ok(format!(
            "compose networks created from now on bind published ports to {} (daemon.json default-network-opts)",
            LOCAL_BIND
        ))),
        (false, false) => {}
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
        // with sudoers unread nobody is known to lack sudo: the members are named, not accused
        let without_sudo: Vec<&String> = match &s.sudo_users {
            Some(sudo) => s.docker_group.iter().filter(|u| *u != "root" && !sudo.contains(u)).collect(),
            None => Vec::new(),
        };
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
    let version = s.version.map(|(major, minor)| format!(" {}", color::gray(&format!("· Docker {}.{}", major, minor)))).unwrap_or_default();
    lines.push(sys::row(
        "service",
        if s.running { format!("{}{}", color::green("running"), version) } else { color::yellow("not running") },
    ));
    match &s.daemon_json_error {
        Some(e) => lines.push(sys::row("daemon.json", color::red(e))),
        None => {
            let cfg = s.log_config();
            lines.push(sys::row(
                "daemon.json",
                match (&s.daemon_json, s.pending_restart) {
                    (Some(_), true) => format!("{} {}", DAEMON_JSON, color::yellow("(changed after Docker started: not in effect yet)")),
                    (Some(_), false) => DAEMON_JSON.to_string(),
                    (None, _) => color::gray("not present (defaults)"),
                },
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
    lines.extend(render_images(s));
    lines.extend(render_exposure(s));
    lines.join("\n")
}

/// Each container's image and when it was built: yellow from 6 months on for a running container.
fn render_images(s: &DockerState) -> Vec<String> {
    let Some(list) = s.containers.as_ref().filter(|l| l.iter().any(|c| !c.image.is_empty())) else {
        return Vec::new();
    };
    let rows: Vec<Vec<String>> = list
        .iter()
        .map(|c| {
            let built = match c.image_built {
                Some(built) if s.now > 0 => {
                    let days = (s.now - built).max(0) / 86_400;
                    let text = format!("{} ({} ago)", sys::format_date(built.div_euclid(86_400)), age_label(days));
                    if c.running && days >= IMAGE_OLD_DAYS { color::yellow(&text) } else { text }
                }
                _ => color::gray("?"),
            };
            let note = match (c.image_newer.is_some(), c.running) {
                (true, true) => color::yellow("a newer one is on this server"),
                (_, false) => color::gray("stopped"),
                _ => String::new(),
            };
            vec![c.name.clone(), short_image(&c.image), built, note]
        })
        .collect();
    let mut lines = vec![String::new()];
    lines.extend(sys::table(&["container", "image", "built", ""], &rows));
    lines
}

fn render_exposure(s: &DockerState) -> Vec<String> {
    let mut lines = vec![String::new()];
    if s.daemon_json_error.is_none() {
        let networks = bind_defaults(s.daemon_json.as_ref()).networks;
        lines.push(sys::row(
            "default bind",
            match s.default_bind() {
                Some(ip) if reach(&ip) == Reach::Local && networks => {
                    color::green(&format!("{} (this host only: docker run, and compose networks created since)", ip))
                }
                Some(ip) if reach(&ip) == Reach::Local => {
                    format!("{} {}", color::green(&ip), color::yellow("(docker run only; compose networks: all interfaces)"))
                }
                Some(ip) => ip,
                None if networks => {
                    format!("{} {}", color::yellow("all interfaces"), color::gray("(docker run; new compose networks: 127.0.0.1)"))
                }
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
    // without AppArmor in the kernel there is nothing to say here: sq linux sysctl reports that
    match (s.apparmor, s.host_apparmor) {
        (Some(true), _) => lines.push(sys::row("AppArmor", color::green("containers are confined (profile docker-default)"))),
        (Some(false), true) => lines.push(sys::row("AppArmor", color::yellow("not used by Docker, although the kernel has it on"))),
        _ => {}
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
                // without Docker's own rules, a published port is one more port behind the host firewall
                (true, _, _) if s.iptables_off => color::gray("whom the host firewall lets in"),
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
        // options without an action belong to the default one: `sq linux docker --no-sudo`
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
    sys::print_review("docker", &collect_review());
}

/// docker log sizes use lowercase units (`10m`); prompts use sq's size format (`10M`).
fn to_prompt_size(v: &str) -> String {
    sys::normalize_size_input(v.trim_end_matches(['b', 'B'])).unwrap_or_else(|_| DEFAULT_MAX_SIZE.to_string())
}

/// `name port port` for the running containers that publish ports to everyone without an address: those on the default
/// bridge (`docker run`), or those on a network of their own (compose projects). Ports meant to be public (web, or
/// marked `sq-firewall-exception`) are left out: they are the ones to give an address, not to make private.
fn default_published(containers: &[Container], default_bridge: bool) -> Vec<String> {
    containers
        .iter()
        .filter(|c| c.running && !c.host_network && c.default_bridge() == default_bridge)
        .filter_map(|c| {
            let ports: Vec<PortBinding> = c
                .exposure()
                .into_iter()
                .filter(|e| !(e.exception || e.web()) && c.default_bound.contains(&e.binding.host_port))
                .map(|e| e.binding)
                .collect();
            (!ports.is_empty()).then(|| format!("{} {}", c.name, port_list(&ports.iter().collect::<Vec<_>>())))
        })
        .collect()
}

/// `name port (service)` for the running containers whose ports follow the default bind and sit on loopback now: with
/// the default back at every interface they open to everyone, when the container next starts (`docker run`) or when
/// its network is next created (compose).
fn default_private(containers: &[Container]) -> Vec<String> {
    containers
        .iter()
        .filter(|c| c.running && !c.host_network)
        .filter_map(|c| {
            let ports: Vec<String> = c
                .ports
                .iter()
                .filter(|p| reach(&p.host_ip) == Reach::Local && c.default_bound.contains(&p.host_port))
                .map(|p| match internal_service(p.container_port, p.host_port) {
                    Some(service) => format!("{} ({})", port_list(&[p]), service),
                    None => port_list(&[p]),
                })
                .collect();
            (!ports.is_empty()).then(|| format!("{} {}", c.name, ports.join(" ")))
        })
        .collect()
}

/// `name port: where to write the address` for the ports that are meant to be public but follow the default bind:
/// those of `docker run` containers, and with `networks` (Docker 24+) those of compose projects.
fn public_unpinned(containers: &[Container], networks: bool) -> Vec<String> {
    containers
        .iter()
        .filter(|c| c.running && !c.host_network && (c.default_bridge() || networks))
        .flat_map(|c| {
            c.unpinned_public()
                .into_iter()
                .map(|e| format!("{} {}: {}", c.name, port_list(&[&e.binding]), pin_advice(c, &e)))
                .collect::<Vec<_>>()
        })
        .collect()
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
        s
    } else {
        // macOS preview: a current Docker
        DockerState { installed: true, version: Some(NETWORK_OPTS_SINCE), ..Default::default() }
    };

    let cfg = state.log_config();
    // max-size / max-file exist for json-file and local only; the default bind is asked whatever the log driver
    let rotating = state.rotating_driver();
    if rotating {
        println!(
            "{}  log driver {} · max-size {} · max-file {}",
            color::bold_green("docker"),
            cfg.driver,
            cfg.max_size.clone().unwrap_or_else(|| "unlimited".into()),
            cfg.max_file.clone().unwrap_or_else(|| "1".into())
        );
    } else {
        println!(
            "{}  log driver {} {}",
            color::bold_green("docker"),
            cfg.driver,
            color::gray("(max-size / max-file only exist for json-file and local: not asked)")
        );
    }

    // a specific address (not loopback) in "ip" was set on purpose: keep it, don't offer all/local
    let current_bind = state.default_bind();
    let bind_now = bind_defaults(state.daemon_json.as_ref());
    let networks = state.network_opts();
    let ask_bind = !current_bind.as_deref().is_some_and(|ip| reach(ip) != Reach::Local);
    let mut keys = Vec::new();
    if rotating {
        keys.extend(["--max-size", "--max-file"]);
    }
    if ask_bind {
        keys.push("--bind");
    }
    keys.push("--restart");
    sys::begin_questions(&opts, &keys);
    let limits = if rotating {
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
        Some((max_size, max_file))
    } else {
        None
    };

    // Ports published without an address that are public now. On the default bridge (docker run) they follow "ip" at
    // the container's next start; on a network of their own (compose) they keep what that network was created with.
    let containers: &[Container] = state.containers.as_deref().unwrap_or(&[]);
    let affected = default_published(containers, true);
    let opening = default_private(containers);
    let own_net = default_published(containers, false);
    let pin = public_unpinned(containers, networks);
    let own_net_fix = if networks {
        "their network exists already: docker compose down, then up -d, or write 127.0.0.1:<port>:<port> in the compose file"
    } else {
        "write 127.0.0.1:<port>:<port> in their compose file"
    };
    let bind_about = if networks {
        "the address for ports published without one: docker run -p 8080:80 from the container's next start, compose \
         (- 8080:80) for projects whose network is created after the restart"
            .to_string()
    } else {
        format!(
            "the address for ports published without one: docker run -p 8080:80 from the container's next start. Not compose: \
             {} has no such default for the networks it creates",
            state.version_label()
        )
    };
    let mut bind_breaks = if affected.is_empty() {
        "local: a port published without an address is reachable from this server only (docker run publishes none to everyone now)"
            .to_string()
    } else {
        format!(
            "local: at their next start, these ports become reachable from this server only: {} \
             (publish the public ones as \"0.0.0.0:443:443\" first)",
            affected.join(", ")
        )
    };
    if !own_net.is_empty() {
        bind_breaks.push_str(&format!(". Not changed by it: {} ({})", own_net.join(", "), own_net_fix));
    }
    if !pin.is_empty() {
        bind_breaks.push_str(&format!(
            ". Meant to stay public (web port, or {}) but written without an address, so local takes them off the internet too \
             (listed again before anything is written): {}",
            EXCEPTION,
            pin.iter().filter_map(|p| p.split_once(':').map(|(name, _)| name)).collect::<Vec<_>>().join(", ")
        ));
    }
    if !opening.is_empty() {
        bind_breaks.push_str(&format!(
            ". all: these ports are private only through the default and open to everyone, past ufw, when their container next \
             starts: {} (publish them as \"127.0.0.1:<port>:<port>\" first)",
            opening.join(", ")
        ));
    }
    let bind = match current_bind.as_deref() {
        Some(ip) if reach(ip) != Reach::Local => {
            println!("{} default bind {} (daemon.json \"ip\") kept as it is", color::gray("·"), ip);
            None
        }
        cur => {
            let now = match (bind_now.bridge, bind_now.networks) {
                (true, false) if networks => "local (docker run only)",
                (true, _) => "local",
                (false, _) => "all",
            };
            let Some(bind) = sys::resolve_value(
                &opts,
                &PromptSpec {
                    flag: "--bind",
                    label: "default bind",
                    about: &bind_about,
                    hint: "all (every interface: open to everyone, past ufw; Docker's default), local (127.0.0.1: this server only)",
                    default: if cur.is_some() { "local".into() } else { "all".into() },
                    kind: ValueKind::Choice(BIND_CHOICES),
                    optional: false,
                    now: if real { now.into() } else { String::new() },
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

    let mut merged = match (&limits, &state.daemon_json) {
        (Some((max_size, max_file)), doc) => match merge_log_opts(doc.as_ref(), max_size, max_file) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("{} {}", color::bold_red("error:"), e);
                std::process::exit(1);
            }
        },
        (None, Some(Value::Object(m))) => Value::Object(m.clone()),
        (None, Some(_)) => {
            eprintln!("{} {} is not a JSON object", color::bold_red("error:"), DAEMON_JSON);
            std::process::exit(1);
        }
        (None, None) => Value::Object(Map::new()),
    };
    if let Some(b) = &bind {
        set_default_bind(&mut merged, b, networks);
    }
    // nothing to write: the same document, or no file and nothing to put in one
    let unchanged = match &state.daemon_json {
        Some(doc) => *doc == merged,
        None => merged.as_object().is_some_and(Map::is_empty),
    };
    if real && unchanged {
        println!();
        println!("{} already up to date ({})", color::green("✓"), DAEMON_JSON);
        return;
    }
    // what the restart does is decided by the daemon that runs now, not by the file being written
    let facts = state.restart_facts();
    let (restart_about, restart_breaks) = match &facts {
        Some(f) if f.running == 0 || f.live_restore => (format!("restart dockerd now to apply: {}", f.effect()), "nothing".to_string()),
        Some(f) if f.at_risk() == 0 => {
            (format!("restart dockerd now to apply: {}", f.effect()), "a short outage of every container".to_string())
        }
        Some(f) => (
            format!("restart dockerd now to apply: {}", f.effect()),
            "an outage, and those containers stay down until you start them (docker start <name>, or docker compose up -d)".to_string(),
        ),
        None => (
            "restart dockerd now to apply (running containers stop)".to_string(),
            "an outage; only containers with the restart policy always or unless-stopped come back by themselves".to_string(),
        ),
    };
    let Some(restart) = sys::resolve_value(
        &opts,
        &PromptSpec {
            flag: "--restart",
            label: "restart docker",
            about: &restart_about,
            hint: "no (apply at the next restart), yes",
            default: "no".into(),
            kind: ValueKind::Choice(YES_NO),
            optional: false,
            why: "dockerd reads daemon.json when it starts; new log limits then apply to containers created after it",
            breaks: &restart_breaks,
            advice: "no, and restart at a quiet time (sudo systemctl restart docker)",
            ask: "restart docker now?",
            ..Default::default()
        },
    ) else {
        return sys::cancelled();
    };

    sys::print_answers();
    let content = render_json(&merged);
    let to_local = bind.as_deref() == Some("local");
    let warn = |text: &str| sys::bullet(0, &color::yellow("⚠"), text).iter().for_each(|l| println!("{}", l));
    if to_local && !bind_now.bridge {
        println!();
        if affected.is_empty() {
            println!("{} no docker run container publishes a private port to everyone without an address", color::gray("·"));
        } else {
            warn(&format!(
                "when they restart, these ports become reachable from this host only: {}. Publish the ones the internet needs \
                 with an address first, e.g. -p 0.0.0.0:8080:80",
                affected.join(", ")
            ));
        }
    }
    if to_local && !own_net.is_empty() {
        warn(&format!("not changed by this: {} ({})", own_net.join(", "), own_net_fix));
    }
    // the other direction opens ports: the ones that are private only because the default says so
    if bind.as_deref() == Some("all") && (bind_now.bridge || bind_now.networks) && !opening.is_empty() {
        println!();
        warn(&format!(
            "these ports are on 127.0.0.1 only through the default bind, and open to everyone (Docker's ports aren't filtered by \
             ufw) when their container next starts or its compose network is created again: {}. Publish the ones that must \
             stay private with an address first, e.g. -p 127.0.0.1:6379:6379",
            opening.join(", ")
        ));
    }
    if to_local && !pin.is_empty() {
        warn(&format!(
            "meant to stay public (web port, or {}) but written without an address, so they follow the default too. Give them \
             an address first, or nobody outside reaches them: docker run from the container's next start{}",
            EXCEPTION,
            if networks { ", compose the next time its network is created (docker compose down, then up)" } else { "" }
        ));
        for line in &pin {
            println!("    {}", line);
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
        let before: Vec<&str> = containers.iter().filter(|c| c.running).map(|c| c.name.as_str()).collect();
        if !sys::run_shown(&sys::sudo("systemctl restart docker")) {
            eprintln!("{} docker failed to restart: check journalctl -u docker", color::bold_red("error:"));
            std::process::exit(1);
        }
        println!("{} restarted docker", color::green("✓"));
        // say which containers did not come back, instead of leaving it to be noticed later
        if !before.is_empty() {
            let up = docker_out("ps --format '{{.Names}}'").unwrap_or_default();
            let down: Vec<&str> = before.iter().copied().filter(|name| !up.lines().any(|l| l.trim() == *name)).collect();
            if down.is_empty() {
                println!("{} all {} container(s) are running again", color::green("✓"), before.len());
            } else {
                println!(
                    "{} not running after the restart: {}  {}",
                    color::yellow("⚠"),
                    down.join(", "),
                    color::gray(&format!("(start them: docker start {})", down.join(" ")))
                );
            }
        }
    } else {
        println!("{} applies after: {}", color::gray("·"), color::yellow(&sys::sudo("systemctl restart docker")));
    }
    if limits.is_some() {
        println!(
            "{} existing containers keep their old log settings until recreated (docker compose up -d --force-recreate)",
            color::gray("·")
        );
    }
    let bind_changed = bind_defaults(Some(&merged)) != bind_now;
    if bind_changed {
        println!("{} docker run containers follow the default bind when they (re)start", color::gray("·"));
        if to_local && networks {
            println!(
                "{} compose projects follow it once their network is created again: docker compose down, then docker compose up -d",
                color::gray("·")
            );
        } else if to_local {
            println!(
                "{} compose projects are not covered by {}: publish their private ports as 127.0.0.1:<port>:<port>",
                color::gray("·"),
                state.version_label()
            );
        }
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
info : container log size limits (daemon.json log-opts), log cleanup, image age, and what containers expose
usage: sq linux docker [show|review|update|clean] [options]

{actions}
  show      (default) log driver, max-size / max-file, each container's log limit and size; each
            container's image and when it was built; published ports and who can reach them, default
            bind, Docker API, docker group, AppArmor, host access
  review    logs: unlimited json-file logs, containers created before the limit, big log totals;
            running containers without a restart policy (they stay down after a reboot); a daemon.json
            changed after Docker started;
            images: running containers whose image was built more than 6 months ago (no fixes since),
            a newer image that is on this server (pulled or built) but not in use;
            exposure: ports published on all interfaces (they bypass ufw; databases fail), privileged
            containers, mounted Docker sockets, host network / PID, Docker API on TCP, docker group,
            Docker not using AppArmor although the kernel has it, containers that switched it off
  update    merge log-opts max-size / max-file and the default bind into {DAEMON_JSON} (other keys
            are kept, a copy goes to daemon.json.sq-bak), validate with dockerd --validate, optionally
            restart docker
  clean     truncate container log files larger than a size

{update_opts}
  --max-size <size>      rotate each log file at this size, e.g. 10M, 50M  (default: current or 10M)
  --max-file <1-100>     files kept per container                          (default: current or 3)
  --bind <all|local>     address for ports published without one: local = 127.0.0.1 (this host only),
                         all = every interface (Docker's default)          (default: current)
                         local covers docker run, and with Docker 24+ the compose networks created afterwards
  --restart <yes|no>     restart docker now: containers stop unless live-restore is on, and only those with
                         the restart policy always / unless-stopped come back by themselves  (default: no)

{clean_opts}
  --larger-than <size>   truncate logs bigger than this                    (default: 100M)

{common}
  -y, --yes          no prompts: use flag values or defaults and apply without confirmation
  --dry-run          preview and stop (also runs on macOS)
  --no-sudo          show/review: never ask for the sudo password
  -h, --help         show this help message

note: log limits apply to containers created after the change: recreate existing ones
      (docker compose up -d --force-recreate). The default bind applies to a docker run container when it
      (re)starts, and to a compose project when its network is created (docker compose down, then up -d);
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
        s.sudo_users = Some(vec!["andy".into()]);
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
        // sudoers unread (--no-sudo): nobody is known to lack sudo, so nobody is told to leave the group
        let unknown = DockerState { sudo_users: None, ..s.clone() };
        let f2 = review(&unknown);
        assert!(!f2.iter().any(|x| x.message.starts_with("docker group members without sudo")), "{:#?}", f2);
        assert!(f2.iter().any(|x| x.level == sys::Level::Info && x.message == "docker group (root without a password): andy, bob"));

        // without caddy: still no bind fix for db, a compose service. Its network keeps the address it was created
        // with, so "ip" would not move the port: the compose line is the fix
        let mut no_caddy: Vec<Container> = parse_inspect(INSPECT).into_iter().filter(|c| c.name != "caddy").collect();
        assert!(!no_caddy[0].default_bridge() && no_caddy[0].network == "app_default");
        let f = review(&state(Some(doc.clone()), Some(no_caddy.clone())));
        assert_eq!(f.iter().find(|x| x.message.starts_with("container db publishes")).unwrap().fix, None);
        // a docker run container on the default bridge: there the bind fix works, and covers the log limits too
        no_caddy.push(Container {
            name: "api".into(),
            running: true,
            restart: "always".into(),
            network: "bridge".into(),
            ports: vec![PortBinding { host_ip: "0.0.0.0".into(), host_port: 8080, container_port: 8080, proto: "tcp".into() }],
            default_bound: vec![8080],
            ..Default::default()
        });
        let f = review(&state(Some(doc.clone()), Some(no_caddy.clone())));
        let api = f.iter().find(|x| x.message.starts_with("container api publishes")).unwrap();
        assert_eq!(api.fix.as_deref(), Some(FIX_BIND));
        let fixes = sys::render_findings(&f).join("\n");
        assert!(!fixes.contains("sq linux docker update &&"), "one update command, not two: {}", fixes);
        let no_limits = review(&state(None, Some(no_caddy)));
        assert!(no_limits.iter().all(|x| x.fix.as_deref() != Some(FIX_UPDATE)), "the bind fix covers the log limits too");

        // DOCKER-USER rules: sq can't evaluate them, so a database port is a warning, not a failure
        s.docker_user_rules = Some(2);
        let f = review(&s);
        assert_eq!(f.iter().find(|x| x.message.starts_with("container db publishes")).map(|x| x.level), Some(sys::Level::Warn));
        assert!(f.iter().any(|x| x.message.starts_with("DOCKER-USER has 2 rule(s)")));

        // daemon.json "ip": 127.0.0.1 on a Docker that has no default for networks: said as it is, no fix to offer
        let mut local = doc.clone();
        set_default_bind(&mut local, "local", false);
        assert_eq!(local["ip"], json!("127.0.0.1"));
        s.daemon_json = Some(local.clone());
        s.docker_user_rules = None;
        s.version = Some((20, 10));
        let f = review(&s);
        assert!(f.iter().all(|x| x.fix.as_deref() != Some(FIX_BIND)));
        let note = f.iter().find(|x| x.message.starts_with("docker run -p binds to 127.0.0.1 by default")).expect("scope note");
        assert!(note.level == sys::Level::Info && note.message.contains("Docker 20.10 has no such default for compose projects"));
        // the same file on Docker 24+: "ip" alone never reached compose, and the update can now close that gap
        s.version = Some((27, 3));
        let f = review(&s);
        let gap = f.iter().find(|x| x.message.contains("which covers docker run only")).expect("gap warning");
        assert_eq!((gap.level, gap.fix.as_deref()), (sys::Level::Warn, Some(FIX_BIND)));
        assert!(render_show(&s).contains("(docker run only; compose networks: all interfaces)"));
        // both defaults set
        set_default_bind(&mut local, "local", true);
        s.daemon_json = Some(local);
        let f = review(&s);
        assert!(f.iter().any(|x| x.level == sys::Level::Ok && x.message.contains("docker run, and compose networks created since")));
        assert!(f.iter().all(|x| x.fix.as_deref() != Some(FIX_BIND)), "{:?}", f);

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
    fn test_exception_note() {
        assert_eq!(exception_note(" sq-firewall-exception: client API "), Some("client API".to_string()));
        assert_eq!(exception_note(" sq-firewall-exception"), Some(String::new()));
        assert_eq!(exception_note(" web ui"), None);
        assert_eq!(with_note("5241", "client API"), "5241 (client API)");
        assert_eq!(with_note("5241", ""), "5241");

        let yaml = "services:\n  web:\n    ports:\n      - 5241:5241 # sq-firewall-exception: client API\n      - 8080:80 # sq-firewall-exception\n      - target: 3000\n        published: 3000\n        # set by ops\n        protocol: tcp  # sq-firewall-exception: dashboard\n  api:\n    ports: [\"9000:9000\"] # sq-firewall-exception: flow list\n";
        let e = compose_ports(yaml, "c.yml", "web");
        assert_eq!(
            e.iter().map(|p| (p.exception, p.note.as_str())).collect::<Vec<_>>(),
            vec![(true, "client API"), (true, ""), (true, "dashboard")]
        );
        assert_eq!(compose_ports(yaml, "c.yml", "api")[0].note, "flow list");

        let bind = |port: u16| PortBinding { host_ip: "0.0.0.0".into(), host_port: port, container_port: port, proto: "tcp".into() };
        let web = Container {
            name: "web".into(),
            running: true,
            ports: vec![bind(5241), bind(3000)],
            compose: Some(("c.yml".into(), "web".into())),
            compose_ports: e,
            ..Default::default()
        };
        let x = web.exposure();
        assert_eq!((x[0].note.as_str(), x[1].note.as_str()), ("client API", "dashboard"));
        let f = exposure_findings(std::slice::from_ref(&web), None, BindDefaults::default());
        assert!(
            f.iter().any(|x| x.message == "public on purpose (sq-firewall-exception): web 5241 (client API) 3000 (dashboard)"),
            "{:?}",
            f.iter().map(|x| &x.message).collect::<Vec<_>>()
        );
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
        let f = exposure_findings(std::slice::from_ref(&alist), None, BindDefaults::default());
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
        let f = exposure_findings(std::slice::from_ref(&alist), None, BindDefaults::default());
        let d = f.iter().find(|x| x.level == sys::Level::Warn).unwrap().details.join("\n");
        assert!(d.contains("line 12:") && d.contains("add  host_ip: 127.0.0.1  to this entry"), "{}", d);
        assert!(d.contains("no ports entry found for 7000"), "{}", d);

        // docker run: the label, no compose file
        let mut web = Container { name: "web".into(), running: true, ports: vec![bind(9000), bind(9001)], ..Default::default() };
        let f = exposure_findings(std::slice::from_ref(&web), None, BindDefaults::default());
        let w = f.iter().find(|x| x.level == sys::Level::Warn).unwrap();
        assert_eq!(w.fix.as_deref(), None, "-p with an address: the default bind doesn't apply");
        let d = w.details.join("\n");
        assert!(d.contains("started with docker run (no compose file): 9000/tcp, 9001/tcp"), "{}", d);
        assert!(d.contains("recreate it with -p 127.0.0.1:9000:9000 -p 127.0.0.1:9001:9001"), "{}", d);
        assert!(d.contains("--label sq-firewall-exception=9000,9001"), "{}", d);
        web.exception_label = Some("9000,9001".into());
        let f = exposure_findings(std::slice::from_ref(&web), None, BindDefaults::default());
        assert!(f.iter().all(|x| x.level < sys::Level::Warn), "{:?}", f);
        web.exception_label = Some("9000".into());
        let f = exposure_findings(&[web], None, BindDefaults::default());
        assert!(f.iter().any(|x| x.message.starts_with("container web publishes 9001/tcp to")));
    }

    #[test]
    fn test_no_firewall_rules_and_loopback_before_docker_28() {
        let bind = |ip: &str, port: u16| PortBinding { host_ip: ip.into(), host_port: port, container_port: port, proto: "tcp".into() };
        let db = Container { name: "db".into(), running: true, ports: vec![bind("0.0.0.0", 5432)], ..Default::default() };
        let cache = Container { name: "cache".into(), running: true, ports: vec![bind("127.0.0.1", 6379)], ..Default::default() };

        // "iptables": false: docker-proxy is a listener like any other, the host firewall decides
        assert!(iptables_off(Some(&json!({"iptables": false})), ""));
        assert!(iptables_off(None, "/usr/bin/dockerd -H fd:// --iptables=false"));
        assert!(!iptables_off(Some(&json!({"iptables": true})), "/usr/bin/dockerd -H fd://") && !iptables_off(None, ""));
        let mut s = state(Some(json!({"iptables": false})), Some(vec![db.clone()]));
        s.iptables_off = true;
        let f = review(&s);
        assert!(f.iter().any(|x| x.level == sys::Level::Info && x.message.starts_with("Docker writes no firewall rules here")), "{:#?}", f);
        assert!(!f.iter().any(|x| x.message.contains("publishes 5432")), "no exposure verdict: the firewall topic has it");
        assert!(render_show(&s).contains("whom the host firewall lets in"), "{}", render_show(&s));
        s.iptables_off = false;
        assert!(review(&s).iter().any(|x| x.level >= sys::Level::Warn && x.message.contains("5432")));
        assert!(!render_show(&s).contains("whom the host firewall lets in"));

        // the default bind back at every interface: what is private only through the default opens up (with the
        // service a port belongs to); a port published with an address, or one that is public already, is not named
        let follows = Container { default_bound: vec![6379], ..cache.clone() };
        let web = Container {
            name: "web".into(),
            running: true,
            ports: vec![bind("127.0.0.1", 8080)],
            default_bound: vec![8080],
            ..Default::default()
        };
        let stopped = Container { name: "old".into(), running: false, ..follows.clone() };
        let open = Container { default_bound: vec![5432], ..db.clone() };
        assert_eq!(default_private(&[follows, cache.clone(), web, stopped, open]), vec!["cache 6379 (redis)", "web 8080"]);
        assert!(default_private(&[cache.clone(), db.clone()]).is_empty());

        // before Docker 28 a port on 127.0.0.1 was still reachable from the same network segment
        let mut s = state(None, Some(vec![cache]));
        s.version = Some((20, 10));
        let f = review(&s);
        let note = f.iter().find(|x| x.message.starts_with("Docker 20.10: a port bound to 127.0.0.1 (cache)")).unwrap();
        assert_eq!(note.level, sys::Level::Info);
        s.version = Some((28, 0));
        assert!(!review(&s).iter().any(|x| x.message.contains("can still be reached by another machine")));
        s.version = Some((20, 10));
        s.containers = Some(vec![db]);
        assert!(!review(&s).iter().any(|x| x.message.contains("can still be reached by another machine")), "nothing on loopback");
    }

    #[test]
    fn test_public_ports_without_an_address() {
        let bind = |ip: &str, port: u16| PortBinding { host_ip: ip.into(), host_port: port, container_port: 80, proto: "tcp".into() };
        const FILE: &str = "/srv/shop/compose.yml";
        let yaml = "services:\n  site:\n    image: nginx\n    ports:\n      - \"8443:80\" # sq-firewall-exception\n      - 443:80\n      - \"9000:80\"\n";
        let site = Container {
            name: "shop-site-1".into(),
            running: true,
            network: "shop_default".into(),
            ports: vec![bind("0.0.0.0", 443), bind("0.0.0.0", 8443), bind("::", 8443), bind("0.0.0.0", 9000)],
            default_bound: vec![443, 8443, 9000],
            compose: Some((FILE.into(), "site".into())),
            compose_ports: compose_ports(yaml, FILE, "site"),
            ..Default::default()
        };
        assert_eq!(public_spec("8443:80"), "0.0.0.0:8443:80");
        assert_eq!(public_spec("127.0.0.1:8443:80"), "0.0.0.0:8443:80");
        assert_eq!(local_spec("8443:80"), "127.0.0.1:8443:80");
        assert_eq!(site.unpinned_public().iter().map(|e| e.binding.host_port).collect::<Vec<_>>(), vec![443, 8443]);
        let unaddressed = |f: &[Finding]| f.iter().filter(|x| x.message.contains("without an address")).count();

        // no default bind: the usual findings only. "ip" alone covers docker run: a compose container isn't touched
        assert_eq!(unaddressed(&exposure_findings(std::slice::from_ref(&site), None, BindDefaults::default())), 0);
        assert_eq!(unaddressed(&exposure_findings(std::slice::from_ref(&site), None, BindDefaults { bridge: true, networks: false })), 0);

        // the default for networks: public now, private once the project's network is created again
        let both = BindDefaults { bridge: true, networks: true };
        let f = exposure_findings(std::slice::from_ref(&site), None, both);
        let w = f.iter().find(|x| x.message.contains("without an address")).expect("unpinned finding");
        assert_eq!(w.level, sys::Level::Warn);
        assert_eq!(
            w.message,
            "container shop-site-1 publishes 443 8443 without an address: public now, but the next time its network is created \
             (docker compose down, then up) it binds to 127.0.0.1 (the default bind) and nobody outside reaches it"
        );
        let d = w.details.join("\n");
        assert!(d.contains("keep it public →") && d.contains(" /srv/shop/compose.yml line 6: - \"0.0.0.0:443:80\"\n"), "{}", d);
        assert!(d.contains("/srv/shop/compose.yml line 5: - \"0.0.0.0:8443:80\" # sq-firewall-exception"), "{}", d);
        assert!(w.details.last().is_some_and(|l| l.contains("then: docker compose up -d")), "{}", d);
        assert!(
            f.iter().any(|x| x.message.starts_with("container shop-site-1 publishes 9000/tcp to everyone")),
            "9000 is the usual warning"
        );

        // a project created after the default: marked public on purpose, yet bound to this host only
        let mut hidden = site.clone();
        hidden.ports = vec![bind("127.0.0.1", 443), bind("127.0.0.1", 8443), bind("127.0.0.1", 9000)];
        assert!(hidden.exposed().is_empty() && hidden.unpinned_public().is_empty());
        let f = exposure_findings(&[hidden], None, both);
        let w = f.iter().find(|x| x.message.contains("marked public on purpose")).expect("hidden finding");
        assert!(
            w.message.starts_with(
                "container shop-site-1 has 8443 marked public on purpose (sq-firewall-exception), but it is bound to 127.0.0.1"
            ),
            "{}",
            w.message
        );
        let d = w.details.join("\n");
        assert!(
            d.contains("publish it →") && d.contains(" /srv/shop/compose.yml line 5: - \"0.0.0.0:8443:80\" # sq-firewall-exception"),
            "{}",
            d
        );

        // docker run on Docker's own bridge follows "ip" at its next start
        let api = Container {
            name: "api".into(),
            running: true,
            network: "bridge".into(),
            ports: vec![bind("0.0.0.0", 80)],
            default_bound: vec![80],
            ..Default::default()
        };
        let f = exposure_findings(std::slice::from_ref(&api), None, BindDefaults { bridge: true, networks: false });
        let w = f.iter().find(|x| x.message.contains("without an address")).expect("docker run finding");
        assert!(w.message.contains("public now, but at its next start it binds to 127.0.0.1"), "{}", w.message);
        assert_eq!(w.details, vec![color::gray("keep it public →") + " recreate it with -p 0.0.0.0:80:80"]);

        // what `update --bind local` lists: ports to make private, and ports that need an address to stay public
        let db = Container {
            name: "db".into(),
            running: true,
            network: "bridge".into(),
            ports: vec![PortBinding { host_ip: "0.0.0.0".into(), host_port: 5432, container_port: 5432, proto: "tcp".into() }],
            default_bound: vec![5432],
            ..Default::default()
        };
        let all = [site, api, db];
        assert_eq!(default_published(&all, true), vec!["db 5432"]);
        assert_eq!(default_published(&all, false), vec!["shop-site-1 9000"]);
        assert_eq!(public_unpinned(&all, false), vec!["api 80: recreate it with -p 0.0.0.0:80:80"], "before Docker 24: docker run only");
        let pins = public_unpinned(&all, true);
        assert_eq!(pins.len(), 3, "{:?}", pins);
        assert_eq!(pins[0], "shop-site-1 443: /srv/shop/compose.yml line 6: - \"0.0.0.0:443:80\"");
        // and while such a port exists, the review doesn't suggest --bind local for the database next to it
        let f = exposure_findings(&all, None, BindDefaults::default());
        assert_eq!(f.iter().find(|x| x.message.starts_with("container db publishes")).unwrap().fix, None);
        let f = exposure_findings(&all[2..], None, BindDefaults::default());
        assert_eq!(f.iter().find(|x| x.message.starts_with("container db publishes")).unwrap().fix.as_deref(), Some(FIX_BIND));
    }

    #[test]
    fn test_set_default_bind() {
        let mut doc = json!({"ip": "127.0.0.1", "live-restore": true});
        set_default_bind(&mut doc, "all", false);
        assert_eq!(doc, json!({"live-restore": true}));

        // Docker 24+: the same default for the networks compose creates; other network options are kept
        let mut doc = json!({"live-restore": true, "default-network-opts": {"bridge": {"com.docker.network.driver.mtu": "1400"}}});
        set_default_bind(&mut doc, "local", true);
        assert_eq!(
            doc,
            json!({"live-restore": true, "ip": "127.0.0.1", "default-network-opts": {"bridge": {
                "com.docker.network.driver.mtu": "1400", "com.docker.network.bridge.host_binding_ipv4": "127.0.0.1"}}})
        );
        assert_eq!(bind_defaults(Some(&doc)), BindDefaults { bridge: true, networks: true });
        set_default_bind(&mut doc, "all", true);
        assert_eq!(doc, json!({"live-restore": true, "default-network-opts": {"bridge": {"com.docker.network.driver.mtu": "1400"}}}));
        assert_eq!(bind_defaults(Some(&doc)), BindDefaults::default());
        // nothing else in there: the empty objects go too
        let mut doc = json!({});
        set_default_bind(&mut doc, "local", true);
        set_default_bind(&mut doc, "all", true);
        assert_eq!(doc, json!({}));
        // an older Docker refuses to start with a key it doesn't know: never written there
        let mut doc = json!({});
        set_default_bind(&mut doc, "local", false);
        assert_eq!(doc, json!({"ip": "127.0.0.1"}));
        assert_eq!(bind_defaults(Some(&doc)), BindDefaults { bridge: true, networks: false });
        // an address someone chose for new networks, or a value sq can't merge into, is left alone
        let mut doc = json!({"default-network-opts": {"bridge": {"com.docker.network.bridge.host_binding_ipv4": "10.0.0.5"}}});
        set_default_bind(&mut doc, "local", true);
        assert_eq!(doc["default-network-opts"]["bridge"]["com.docker.network.bridge.host_binding_ipv4"], json!("10.0.0.5"));
        set_default_bind(&mut doc, "all", true);
        assert_eq!(doc["default-network-opts"]["bridge"]["com.docker.network.bridge.host_binding_ipv4"], json!("10.0.0.5"));
        let mut doc = json!({"default-network-opts": "odd"});
        set_default_bind(&mut doc, "local", true);
        assert_eq!(doc, json!({"default-network-opts": "odd", "ip": "127.0.0.1"}));
    }

    #[test]
    fn test_restart_facts_and_daemon_facts() {
        let c = |name: &str, running: bool, restart: &str| Container {
            name: name.into(),
            running,
            restart: restart.into(),
            ..Default::default()
        };
        let list = vec![
            c("web", true, "always"),
            c("db", true, "unless-stopped"),
            c("job", true, "on-failure"),
            c("api", true, "no"),
            c("tmp", true, ""),
            c("old", false, "no"),
        ];
        let f = restart_facts(&list, false);
        assert_eq!(
            (f.running, f.stay_stopped.clone(), f.on_failure.clone()),
            (5, vec!["api".to_string(), "tmp".to_string()], vec!["job".to_string()])
        );
        assert_eq!(f.at_risk(), 3);
        assert_eq!(
            f.outcome(6),
            "2 of them will STAY stopped, for lack of a restart policy: api, tmp; job (restart policy on-failure) only comes back if it stopped with an error"
        );
        assert_eq!(f.outcome(1).split(';').next(), Some("2 of them will STAY stopped, for lack of a restart policy: api, … (+1)"));
        assert!(f.effect().starts_with("the 5 running container(s) stop; 2 of them will STAY stopped"));
        let safe = restart_facts(&list[..2], false);
        assert_eq!((safe.at_risk(), safe.outcome(6)), (0, String::new()));
        assert_eq!(safe.effect(), "the 2 running container(s) stop for a moment and come back by themselves (restart policy)");
        assert_eq!(restart_facts(&list, true).effect(), "live-restore is on, so the 5 running container(s) keep running");
        assert_eq!(restart_facts(&[], false).effect(), "no container is running now");

        assert_eq!(parse_daemon_info("29.10.2 false\n"), Some(((29, 10), false)));
        assert_eq!(parse_daemon_info("20.10.24+dfsg1 true"), Some(((20, 10), true)));
        assert_eq!(parse_daemon_info("26.1.5-1 false"), Some(((26, 1), false)));
        assert_eq!(parse_daemon_info(""), None);
        assert_eq!(parse_daemon_info("Cannot connect to the Docker daemon"), None);

        // the API: only what dockerd was told to listen on, not every port it holds
        let cmd = "/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock -H tcp://0.0.0.0:2375 --host=tcp://:2376 --host unix:///x.sock";
        assert_eq!(cmdline_tcp_hosts(cmd), vec!["0.0.0.0:2375", "0.0.0.0:2376"]);
        assert_eq!(cmdline_tcp_hosts("dockerd --host=unix:///var/run/docker.sock --host=tcp://127.0.0.1:2375"), vec!["127.0.0.1:2375"]);
        assert!(cmdline_tcp_hosts("/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock").is_empty());
        let doc = json!({"metrics-addr": "127.0.0.1:9323"});
        assert_eq!(daemon_ports(Some(&doc), &["0.0.0.0:2375".to_string()]), vec![2375, 2377, 7946, 9323]);
        assert_eq!(daemon_ports(None, &[]), vec![2377, 7946]);

        // start of a process: boot time + start tick; the name may hold spaces and brackets
        let stat = "19 (docker (d) x) S 1 19 19 0 -1 4194560 1 2 3 4 5 6 7 8 20 0 12 0 123456 1 2";
        assert_eq!(process_start(stat, "cpu 1 2\nbtime 1700000000\nprocesses 5\n", 100), Some(1_700_001_234));
        assert_eq!(process_start("garbage", "btime 1\n", 100), None);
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

        // a container that logs to json-file without a limit while the daemon's default is another driver
        let own =
            Container { name: "legacy".into(), running: true, restart: "always".into(), driver: "json-file".into(), ..Default::default() };
        let f = review(&state(Some(json!({"log-driver": "journald"})), Some(vec![own.clone()])));
        assert!(
            f.iter()
                .any(|x| x.level == sys::Level::Warn
                    && x.message.starts_with("1 container(s) log to json-file without a size limit: legacy")),
            "{:?}",
            f
        );
        // ... and not twice when the daemon-wide failure already says it
        let f = review(&state(None, Some(vec![own.clone()])));
        assert!(f[0].level == sys::Level::Fail && !f.iter().any(|x| x.message.contains("legacy")), "{:?}", f);

        // running without a restart policy: down after the next reboot
        let web = Container { name: "web".into(), running: true, restart: "no".into(), ..Default::default() };
        let job = Container { name: "job".into(), running: true, restart: "on-failure".into(), ..Default::default() };
        let stopped = Container { name: "old".into(), restart: "no".into(), ..Default::default() };
        let mut s = state(Some(json!({"log-opts": {"max-size": "10m"}})), Some(vec![web, job, own, stopped]));
        let f = review(&s);
        let policy = f.iter().find(|x| x.message.starts_with("1 running container(s) have no restart policy: web:")).expect("policy");
        assert_eq!(policy.level, sys::Level::Warn);
        assert!(
            policy.details.iter().any(|d| d.contains("restart: unless-stopped"))
                && policy.details.iter().any(|d| d.contains("docker update --restart"))
        );
        assert!(f.iter().any(|x| x.level == sys::Level::Info && x.message.starts_with("restart policy on-failure: job:")));
        assert!(!f.iter().any(|x| x.message.contains("old")), "a stopped container is not a finding: {:?}", f);

        // daemon.json written after dockerd started: nothing of it is in effect yet
        assert!(!f.iter().any(|x| x.message.contains("was changed after Docker started")));
        s.pending_restart = true;
        let f = review(&s);
        let pending = f.iter().find(|x| x.message.contains("was changed after Docker started")).expect("pending");
        assert_eq!(pending.level, sys::Level::Info);
        assert!(
            pending.details[1].contains("a restart: the 3 running container(s) stop; 1 of them will STAY stopped"),
            "{:?}",
            pending.details
        );
        assert!(render_show(&s).contains("(changed after Docker started: not in effect yet)"));

        let mut bad = state(None, None);
        bad.daemon_json_error = Some("not valid JSON: x".into());
        assert_eq!(review(&bad)[0].level, sys::Level::Fail);
        // no rights to read it is not a failure of the server
        bad.daemon_json_error = Some(UNREADABLE.into());
        assert_eq!(review(&bad)[0].level, sys::Level::Info);
    }

    #[test]
    fn test_inspect_state_and_image_fields() {
        // `docker inspect` (Docker 20.10): the state of the last run, the image, the AppArmor profile
        let list = parse_inspect(
            r#"[{"Id":"aa11","Name":"/web","RestartCount":3,"Image":"sha256:96868d","AppArmorProfile":"docker-default",
              "State":{"Status":"exited","Running":false,"OOMKilled":true,"ExitCode":137,"StartedAt":"2026-12-13T13:11:16.090933806Z",
                "FinishedAt":"2026-12-13T13:11:18.229848849Z","Health":{"Status":"unhealthy"}},
              "Config":{"Image":"nginx:1.27-alpine","Labels":{}},"HostConfig":{}},
             {"Name":"/new","Image":"sha256:1f","State":{"Status":"created","StartedAt":"0001-01-01T00:00:00Z","FinishedAt":"0001-01-01T00:00:00Z"},
              "Config":{"Image":"app"},"HostConfig":{}}]"#,
        );
        let web = &list[0];
        assert_eq!(
            (web.image.as_str(), web.image_id.as_str(), web.apparmor.as_str()),
            ("nginx:1.27-alpine", "sha256:96868d", "docker-default")
        );
        assert_eq!((web.restart_count, web.exit_code, web.oom_killed, web.health.as_str()), (3, 137, true, "unhealthy"));
        assert_eq!(web.started, sys::parse_iso_epoch("2026-12-13T13:11:16Z"));
        assert_eq!(web.finished.zip(web.started).map(|(end, start)| end - start), Some(2));
        // never started: Docker writes the year 1. No health check, no AppArmor: empty
        let new = &list[1];
        assert_eq!((new.started, new.finished, new.health.as_str(), new.apparmor.as_str()), (None, None, "", ""));
        assert_eq!((new.restart_count, new.exit_code, new.oom_killed), (0, 0, false));
        assert_eq!((docker_time("0001-01-01T00:00:00Z"), docker_time(""), docker_time("garbage")), (None, None, None));
    }

    /// `docker image ls --no-trunc --format '{{.ID}}\t{{.Repository}}\t{{.Tag}}\t{{.CreatedAt}}'`
    const IMAGES: &str = "sha256:new\tnginx\t1.27-alpine\t2026-11-20 08:00:00 +0000 UTC\n\
                          sha256:old\t<none>\t<none>\t2025-04-16 14:50:31 +0000 UTC\n\
                          sha256:app\tghcr.io/acme/app\t2.3\t2026-10-01 10:00:00 +0700 WIB\n\
                          sha256:nodate\tscratchy\tlatest\t1970-01-01 00:00:00 +0000 UTC\n\
                          broken line\n";

    #[test]
    fn test_images() {
        let images = parse_images(IMAGES);
        assert_eq!(images.len(), 4);
        assert_eq!((images[0].id.as_str(), images[0].name.as_str()), ("sha256:new", "nginx:1.27-alpine"));
        assert_eq!(images[0].built, sys::parse_iso_epoch("2026-11-20T08:00:00Z"));
        assert_eq!(images[2].built, sys::parse_iso_epoch("2026-10-01T03:00:00Z"), "the offset is read");
        assert_eq!(images[3].built, None, "the year 1970 is what a build without a date looks like");
        assert_eq!((image_time("0001-01-01 00:00:00 +0000 UTC"), image_time(""), image_time("yesterday")), (None, None, None));

        assert_eq!(image_ref("nginx").as_deref(), Some("nginx:latest"));
        assert_eq!(image_ref("docker.io/library/nginx:1.27-alpine").as_deref(), Some("nginx:1.27-alpine"));
        assert_eq!(image_ref("docker.io/grafana/grafana").as_deref(), Some("grafana/grafana:latest"));
        assert_eq!(image_ref("localhost:5000/app").as_deref(), Some("localhost:5000/app:latest"));
        assert_eq!(image_ref("ghcr.io/acme/app:2.3").as_deref(), Some("ghcr.io/acme/app:2.3"));
        // an id or a digest names one build for good: there is no "newer one under the same name"
        assert_eq!(
            (image_ref("sha256:96868d"), image_ref("96868d1a2b3c"), image_ref("nginx@sha256:aa"), image_ref("")),
            (None, None, None, None)
        );

        let c = |name: &str, image: &str, id: &str| Container {
            name: name.into(),
            image: image.into(),
            image_id: id.into(),
            ..Default::default()
        };
        let mut list = vec![
            c("web", "nginx:1.27-alpine", "sha256:old"),
            c("app", "ghcr.io/acme/app:2.3", "sha256:app"),
            c("gone", "x:1", "sha256:removed"),
            c("fresh", "docker.io/library/nginx:1.27-alpine", "sha256:new"),
        ];
        apply_images(&mut list, &images);
        assert_eq!(list[0].image_built, sys::parse_iso_epoch("2025-04-16T14:50:31Z"));
        assert_eq!(list[0].image_newer, images[0].built, "the name now belongs to a newer build");
        assert_eq!((list[1].image_built, list[1].image_newer), (images[2].built, None));
        assert_eq!((list[2].image_built, list[2].image_newer), (None, None), "the image was removed");
        assert_eq!((list[3].image_built, list[3].image_newer), (images[0].built, None), "it runs the newest build of its name");

        let labels: Vec<String> = [0, 1, 45, 200, 900].iter().map(|d| age_label(*d)).collect();
        assert_eq!(labels, vec!["less than a day", "1 day", "45 days", "6 months", "2.5 years"]);
        assert_eq!(short_image("nginx:1.27"), "nginx:1.27");
        let long = short_image("registry.example.com/team/project/service/backend-api:2026.12.01-abcdef0");
        assert!(long.starts_with('…') && long.ends_with("backend-api:2026.12.01-abcdef0") && long.chars().count() == 46, "{}", long);
    }

    #[test]
    fn test_review_images() {
        let now = sys::parse_iso_epoch("2026-12-14T00:00:00Z").unwrap();
        let day = 86_400;
        let c = |name: &str, image: &str, age_days: i64| Container {
            name: name.into(),
            image: image.into(),
            running: true,
            image_built: Some(now - age_days * day),
            ..Default::default()
        };
        // nothing runs, or the time of this run is not known: nothing to say
        let stopped = Container { running: false, ..c("old", "x:1", 900) };
        assert!(review_images(&[], now).is_empty() && review_images(std::slice::from_ref(&stopped), now).is_empty());
        assert!(review_images(&[c("a", "x:1", 400)], 0).is_empty());

        let f = review_images(&[c("web", "nginx:1.27-alpine", 30), c("db", "postgres:17", 100), stopped], now);
        assert_eq!(f.len(), 1);
        let young = "the images of the 2 running container(s) are less than 6 months old (oldest: postgres:17, 3 months)";
        assert_eq!((f[0].level, f[0].message.as_str()), (sys::Level::Ok, young));

        // per image: two containers on the same old build are one line, the oldest image first
        let mut web = c("web", "nginx:1.27-alpine", 607);
        web.ports = vec![PortBinding { host_ip: "0.0.0.0".into(), host_port: 8080, container_port: 80, proto: "tcp".into() }];
        let mut web2 = c("web2", "nginx:1.27-alpine", 607);
        web2.image_newer = Some(now - 10 * day);
        let mystery = Container { image_built: None, ..c("mystery", "scratchy", 0) };
        let f = review_images(&[c("db", "postgres:17", 100), web, web2, c("legacy", "acme/old:3", 1_200), mystery], now);
        let old = &f[0];
        assert_eq!(old.level, sys::Level::Warn);
        assert_eq!(
            old.message,
            "3 running container(s) use an image built more than 6 months ago: the software inside has had no fixes since"
        );
        assert_eq!(old.details[0], "acme/old:3 · built 2023-09-01 (3.3 years ago) · used by legacy");
        assert_eq!(old.details[1], "nginx:1.27-alpine · built 2025-04-16 (20 months ago) · used by web, web2 · published port 8080");
        assert!(old.details.iter().any(|d| d.contains("docker compose pull")) && old.details.iter().any(|d| d.contains("name:1.2.3")));
        assert!(!old.details.iter().any(|d| d.contains("postgres")), "100 days is not old");
        let unknown = f.iter().find(|x| x.message.starts_with("image age not known")).expect("unknown");
        assert_eq!(unknown.level, sys::Level::Info);
        assert!(unknown.message.ends_with(": mystery"));
        let waiting = f.iter().find(|x| x.message.starts_with("a newer image is already on this server")).expect("waiting");
        assert_eq!(waiting.level, sys::Level::Warn);
        assert_eq!(
            waiting.message,
            "a newer image is already on this server, but the containers still run the old one: nginx:1.27-alpine (web2)"
        );
        assert!(!f.iter().any(|x| x.level == sys::Level::Ok));

        // the topic's review carries them, and the show table marks what is old and what waits for a new image
        let limits = json!({"log-opts": {"max-size": "10m", "max-file": "3"}});
        let old_web = Container { restart: "always".into(), image_newer: Some(now - day), ..c("web", "nginx:1.27-alpine", 607) };
        let mut s = state(Some(limits), Some(vec![old_web, Container { running: false, ..c("job", "acme/job:1", 3) }]));
        assert!(!review(&s).iter().any(|x| x.message.contains("image")), "without the time of this run: no ages");
        s.now = now;
        assert!(review(&s).iter().any(|x| x.message.starts_with("1 running container(s) use an image built more than 6 months ago")));
        let out = render_show(&s);
        assert!(out.contains("2025-04-16 (20 months ago)") && out.contains("a newer one is on this server"), "{}", out);
        assert!(out.contains("acme/job:1") && out.contains("2026-12-11 (3 days ago)") && out.contains("stopped"), "{}", out);
    }

    #[test]
    fn test_apparmor_in_docker() {
        // `docker info --format '{{.ServerVersion}} {{.LiveRestoreEnabled}} {{json .SecurityOptions}}'`
        assert_eq!(daemon_apparmor("27.3.1 false [\"name=apparmor\",\"name=seccomp,profile=builtin\",\"name=cgroupns\"]\n"), Some(true));
        assert_eq!(daemon_apparmor("20.10.24+dfsg1 false [\"name=seccomp,profile=default\",\"name=cgroupns\"]"), Some(false));
        assert_eq!((daemon_apparmor("27.3.1 false"), daemon_apparmor(""), daemon_apparmor("27.3.1 false null")), (None, None, None));
        assert_eq!(parse_daemon_info("27.3.1 true [\"name=apparmor\"]"), Some(((27, 3), true)), "the two facts in front are still read");

        let web = Container {
            name: "web".into(),
            running: true,
            restart: "always".into(),
            driver: "json-file".into(),
            max_size: Some("10m".into()),
            apparmor: "docker-default".into(),
            ..Default::default()
        };
        let mut s = state(Some(json!({"log-opts": {"max-size": "10m", "max-file": "3"}})), Some(vec![web.clone()]));
        // the kernel has AppArmor on, Docker does not use it: the package is missing, or Docker started before it
        s.host_apparmor = true;
        s.apparmor = Some(false);
        let f = review(&s);
        let warned = f.iter().find(|x| x.message.starts_with("Docker runs its containers without AppArmor")).expect("warned");
        assert_eq!((warned.level, warned.fix.as_deref()), (sys::Level::Warn, None));
        assert!(warned.details[0].contains("apt-get install -y apparmor") && warned.details[0].contains("systemctl restart docker"));
        s.apparmor_parser = true;
        let f = review(&s);
        let warned = f.iter().find(|x| x.message.starts_with("Docker runs its containers without AppArmor")).expect("warned");
        assert!(warned.details[0].contains("Docker looks for AppArmor when it starts") && !warned.details[0].contains("apt-get"));
        assert!(render_show(&s).contains("not used by Docker, although the kernel has it on"));

        // Docker uses it: one container opted out. A privileged one is unconfined anyway and is named as privileged
        s.apparmor = Some(true);
        let free = Container { name: "free".into(), apparmor: "unconfined".into(), ..web.clone() };
        let root = Container { name: "root".into(), apparmor: "unconfined".into(), privileged: true, ..web.clone() };
        s.containers = Some(vec![web, free, root]);
        let f = review(&s);
        let named = f.iter().find(|x| x.message.starts_with("AppArmor is switched off for: ")).expect("named");
        assert_eq!(named.level, sys::Level::Info);
        assert!(named.message.starts_with("AppArmor is switched off for: free (security_opt apparmor=unconfined)"), "{}", named.message);
        assert!(!f.iter().any(|x| x.message.starts_with("Docker runs its containers without AppArmor")));
        assert!(render_show(&s).contains("containers are confined (profile docker-default)"));

        // a kernel without AppArmor: nothing for Docker to use, and `sq linux sysctl` is where that is said
        s.apparmor = Some(false);
        s.host_apparmor = false;
        assert!(!review(&s).iter().any(|x| x.message.contains("AppArmor")));
        assert!(!render_show(&s).contains("AppArmor"));
    }

    #[test]
    fn test_to_prompt_size() {
        assert_eq!(to_prompt_size("10m"), "10M");
        assert_eq!(to_prompt_size("100mb"), "100M");
        assert_eq!(to_prompt_size("weird"), DEFAULT_MAX_SIZE);
    }
}

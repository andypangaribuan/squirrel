/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! The process behind one tunnel (`sq tunnel _watch <id>`): starts `ssh` or a Docker container, finds out whether
//! connections really get through, and starts it again when it ends.

use super::config::{
    ActiveRecord, MAX_LOG_LINES, TRIM_LOG_LINES, TunnelItem, TunnelStatus, bracketed, current_timestamp, expand_tilde, find_item,
    is_worker_alive, load_items, logs_dir, modify_active, ssh_config_path, trim_log_file,
};
use super::manager;
use crate::cli::kube::secret_crypto;
use crate::cli::linux::sys;
use crate::util::{self, printable};

use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM, SIGUSR1};
use signal_hook::iterator::Signals;
use std::{
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Seek, SeekFrom, Write},
    net::{TcpListener, TcpStream, ToSocketAddrs},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicI32, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

/// Exit code: `items.json` has to be changed first, starting again does not help.
pub const EXIT_CONFIG: i32 = 78;
/// Exit code after SIGUSR1 (`sq tunnel restart`): the systemd unit of `sq tunnel boot` then starts the worker again, with
/// the settings and the sq of that moment.
pub const EXIT_RESTART: i32 = 75;
/// Set in that unit: its name.
pub const UNIT_ENV: &str = "SQ_TUNNEL_UNIT";

/// What makes ssh find out by itself that the other side is gone: after 45 seconds without an answer it ends, and the
/// worker starts it again. It also ends when it cannot open the local port.
const SSH_OPTIONS: [&str; 6] = [
    "ExitOnForwardFailure=yes",
    "ServerAliveInterval=15",
    "ServerAliveCountMax=3",
    "StrictHostKeyChecking=accept-new",
    "TCPKeepAlive=yes",
    CONNECT_TIMEOUT,
];
/// The keepalive only works once ssh has a connection. Before that, a server that takes the connection and says nothing, or
/// a `ProxyCommand` that hangs, would be waited for without an end. Long enough for a login in the browser (cloudflared).
pub const CONNECT_TIMEOUT: &str = "ConnectTimeout=120";

/// How long a test connection has to stay open. A far end that is switched off is only reported after about 3 seconds.
const PATIENCE: Duration = Duration::from_secs(4);
/// A connection that did not get through is mentioned this long.
const REMEMBER_FAILURE: Duration = Duration::from_secs(10 * 60);

/// Set when another live worker owns this tunnel's record: this worker is a duplicate and must stop
/// (without touching the other worker's docker container or record).
static SUPERSEDED: AtomicBool = AtomicBool::new(false);

// ---------------------------------------------------------------------------------------------------------------------
// The program of a tunnel
// ---------------------------------------------------------------------------------------------------------------------

/// `--mount` value for a bind mount. Docker parses `--mount` as CSV, so a source path that contains a comma
/// or a double quote is wrapped in quotes (inner quotes doubled) instead of breaking the field list.
fn bind_mount_arg(source: &Path, target: &str, readonly: bool) -> String {
    let src = format!("source={}", source.display());
    let src_field = if src.contains(',') || src.contains('"') { format!("\"{}\"", src.replace('"', "\"\"")) } else { src };
    format!("type=bind,{},target={}{}", src_field, target, if readonly { ",readonly" } else { "" })
}

/// The `ssh` of an `ssh-tunnel`. The order of the options stays as it is: a leftover of an older sq is found by its command.
pub fn ssh_command(item: &TunnelItem) -> Command {
    let mut c = Command::new("ssh");
    c.arg("-F").arg(ssh_config_path()).arg("-N");
    SSH_OPTIONS.iter().for_each(|o| {
        c.arg("-o").arg(o);
    });
    c.arg("-L").arg(format!("{}:{}:{}:{}", bracketed(&item.local_bind), item.local_port, item.remote_host(), item.remote_port()));
    c.arg("--").arg(item.host.as_deref().unwrap_or(&item.name));
    c
}

/// Does a container get this machine's network? It then opens the local port itself, and nobody else can reach it. On
/// Docker's bridge it has to listen on every address of the container, so all other containers of that bridge reach the
/// port as well (with `"iptables": false`, those of the other networks too).
fn shares_host_network(item: &TunnelItem) -> bool {
    match &item.network {
        Some(n) => n.eq_ignore_ascii_case("host"),
        // A tunnel that other machines use keeps the bridge: Docker lets them in past ufw, which would stop them at a port
        // of the host. Below 1024 only root may open a port, and the image of the Cloud SQL proxy runs as an ordinary user
        None => {
            cfg!(target_os = "linux")
                && is_loopback(&item.bind_address())
                && item.local_port >= 1024
                && docker_answer(&["info", "--format", "{{.OperatingSystem}} {{.SecurityOptions}}"], Duration::from_secs(10))
                    .is_some_and(|info| daemon_shares_network(&info))
        }
    }
}

fn is_loopback(address: &str) -> bool {
    address.trim_matches(['[', ']']).parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Docker Desktop and rootless Docker have a network of their own, and with user namespaces Docker refuses to share it.
fn daemon_shares_network(info: &str) -> bool {
    let info = info.to_lowercase();
    !info.trim().is_empty() && !["docker desktop", "name=rootless", "name=userns"].iter().any(|t| info.contains(t))
}

fn docker_run(item: &TunnelItem, host_net: bool, container_port: u16) -> Command {
    let mut c = Command::new("docker");
    // the worker writes the output into its own log and keeps that small: a copy of Docker's would grow without a limit
    c.args(["run", "--rm", "--log-driver", "none", "--name", &item.container_name()]);
    if host_net {
        c.args(["--network", "host"]);
    } else {
        c.arg("-p").arg(format!("{}:{}:{}", item.bind_address(), item.local_port, container_port));
    }
    c
}

/// A key file of `items.json` as a read-only mount; `false` when it is not there.
fn mount_key(c: &mut Command, key: Option<&String>, target: &str) -> bool {
    let Some(path) = key.map(expand_tilde).filter(|p| p.exists()) else { return false };
    c.arg("--mount").arg(bind_mount_arg(&path, target, true));
    true
}

fn cloud_sql_command(item: &TunnelItem, host_net: bool) -> Command {
    let mut c = docker_run(item, host_net, item.remote_port());
    let has_key = mount_key(&mut c, item.service_account_key.as_ref(), "/secrets/key.json");
    c.arg(item.docker_image());
    let bind = item.bind_address();
    let (address, port) = if host_net { (bind.trim_matches(['[', ']']), item.local_port) } else { ("0.0.0.0", item.remote_port()) };
    c.arg("--address").arg(address).arg("--port").arg(port.to_string());
    if has_key {
        c.args(["--credentials-file", "/secrets/key.json"]);
    }
    let instance = item.instance.as_deref().unwrap_or_default();
    c.arg(match &item.project {
        Some(project) if !instance.contains(':') => {
            format!("{}:{}:{}", project, item.zone.as_deref().unwrap_or("asia-southeast2"), instance)
        }
        _ => instance.to_string(),
    });
    c
}

/// Mount the SSH key of a gcloud tunnel. Returns the shell command that copies it to `/tmp/id_custom` (a mounted key has
/// the owner and the mode it has here, and ssh refuses it), or nothing when gcloud makes a key of its own.
fn mount_ssh_key(c: &mut Command, item: &TunnelItem) -> Option<String> {
    let copy = |from: &str| Some(format!("(umask 077 && cp -f {} /tmp/id_custom && chmod 600 /tmp/id_custom)", from));

    if let Some(key) = &item.ssh_key {
        let mut path = expand_tilde(key);
        // the public key was named by accident: the private one lies next to it
        let private = path.to_string_lossy().strip_suffix(".pub").map(PathBuf::from).filter(|p| p.exists());
        path = private.unwrap_or(path);
        if !path.exists() {
            return None;
        }
        c.arg("--mount").arg(bind_mount_arg(&path, "/root/.ssh/id_custom_src", true));
        let public = PathBuf::from(format!("{}.pub", path.display()));
        if public.exists() {
            c.arg("--mount").arg(bind_mount_arg(&public, "/root/.ssh/id_custom.pub", true));
        }
        return copy("/root/.ssh/id_custom_src");
    }

    // Fallback: persist / mount SSH keys securely (0700 dir, atomic 0600 key copies)
    let ssh_dir = expand_tilde("~/.squirrel/tunnel/.ssh");
    let _ = fs::create_dir_all(&ssh_dir);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&ssh_dir, fs::Permissions::from_mode(0o700));
    }
    let gce_key = expand_tilde("~/.ssh/google_compute_engine");
    let own_key = ssh_dir.join("google_compute_engine");
    for (from, to, mode) in [
        (gce_key.clone(), own_key.clone(), 0o600),
        (expand_tilde("~/.ssh/google_compute_engine.pub"), ssh_dir.join("google_compute_engine.pub"), 0o644),
    ] {
        if !to.exists()
            && let Ok(bytes) = fs::read(&from)
        {
            let _ = secret_crypto::atomic_write_file(&to, &bytes, Some(mode));
        }
    }

    // Squirrel's isolated ~/.squirrel/tunnel/.ssh dir (0700) must remain writable so gcloud compute ssh
    // can create/update its google_compute_engine key and known_hosts on first run.
    let own_dir = bind_mount_arg(&ssh_dir, "/root/.ssh", false);
    if own_key.exists() {
        c.arg("--mount").arg(own_dir);
        return copy("/root/.ssh/google_compute_engine");
    }
    for name in ["id_ed25519", "id_rsa"] {
        let key = expand_tilde(format!("~/.ssh/{}", name));
        if key.exists() {
            let target = format!("/root/.ssh/{}_src", name);
            c.arg("--mount").arg(bind_mount_arg(&key, &target, true));
            return copy(&target);
        }
    }
    c.arg("--mount").arg(own_dir);
    None
}

fn gcloud_command(item: &TunnelItem, host_net: bool) -> Command {
    let mut c = docker_run(item, host_net, item.local_port);
    c.args(["-e", "CLOUDSDK_CORE_DISABLE_PROMPTS=1"]);
    let copy_key = mount_ssh_key(&mut c, item);
    let has_account = mount_key(&mut c, item.service_account_key.as_ref(), "/sa.json");
    c.arg(item.docker_image());

    // Shell command inside container: strictly single-quote every external field!
    let quote = util::shell_single_quote;
    let mut steps: Vec<String> = Vec::new();
    if has_account {
        steps.push(format!("gcloud auth activate-service-account --key-file={} --quiet", quote("/sa.json")));
    }
    if let Some(project) = &item.project {
        steps.push(format!("gcloud config set project {} --quiet", quote(project)));
    }

    // `user` wins over the user of `user@instance`
    let whole = item.instance.as_deref().unwrap_or_default();
    let (named_user, instance) = whole.split_once('@').map_or((None, whole), |(user, instance)| (Some(user), instance));
    let user = match item.user.as_deref().map(str::trim) {
        Some("") => None,
        Some(user) => Some(user),
        None => named_user,
    };
    let q_instance = quote(instance);
    let zone = item.zone.as_ref().map(|z| format!(" --zone={}", quote(z))).unwrap_or_default();
    let bind = if host_net { item.bind_address() } else { "0.0.0.0".to_string() };
    let forward = quote(&format!("{}:{}:{}:{}", bind, item.local_port, item.remote_host(), item.remote_port()));
    let goes_further = !matches!(item.remote_bind.as_str(), "" | "127.0.0.1" | "localhost");

    if let Some(user) = user {
        let key = if copy_key.is_some() { format!("-i {} ", quote("/tmp/id_custom")) } else { String::new() };
        steps.extend(copy_key);
        let project = item.project.as_ref().map(|p| format!(" --project={}", quote(p))).unwrap_or_default();
        let proxy =
            format!("ProxyCommand gcloud compute start-iap-tunnel {q_instance} %p --listen-on-stdin{project}{zone} --verbosity=error");
        let options: String = SSH_OPTIONS.iter().map(|o| format!("-o {} ", o)).collect();
        steps.push(format!(
            "ssh {key}{options}-o UserKnownHostsFile=/dev/null -o {} -N -L {forward} -- {}",
            quote(&proxy),
            quote(&format!("{}@{}", user, instance))
        ));
    } else if goes_further {
        let options: String = SSH_OPTIONS.iter().map(|o| format!(" --ssh-flag='-o' --ssh-flag={}", quote(o))).collect();
        steps.push(format!("gcloud compute ssh {q_instance}{zone} --quiet --ssh-flag='-N' --ssh-flag='-L' --ssh-flag={forward}{options}"));
    } else {
        steps.push(format!(
            "gcloud compute start-iap-tunnel {q_instance} {}{zone} --local-host-port={} --quiet",
            item.remote_port(),
            quote(&format!("{}:{}", bind, item.local_port))
        ));
    }
    c.args(["sh", "-c"]).arg(steps.join(" && "));
    c
}

fn command(item: &TunnelItem, host_net: bool) -> Command {
    if item.is_cloud_sql_proxy() {
        cloud_sql_command(item, host_net)
    } else if item.is_gcloud() {
        gcloud_command(item, host_net)
    } else {
        ssh_command(item)
    }
}

/// The key files `items.json` names that are not there. The tunnel is tried without them: on a Google VM it can work.
fn missing_keys(item: &TunnelItem) -> Vec<String> {
    let keys = [("service-account-key", &item.service_account_key), ("ssh-key", &item.ssh_key)];
    let used = if item.is_docker() { &keys[..] } else { &[] };
    used.iter()
        .filter_map(|(field, key)| key.as_ref().filter(|k| !expand_tilde(k).exists()).map(|k| format!("{}: {} does not exist", field, k)))
        .collect()
}

/// Run `docker …` and return what it prints; `None` when it fails or takes too long (a daemon that hangs).
pub fn docker_answer(args: &[&str], limit: Duration) -> Option<String> {
    let mut child = Command::new("docker").args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
    let mut out = child.stdout.take()?;
    let reader = thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = out.read_to_end(&mut bytes);
        String::from_utf8_lossy(&bytes).to_string()
    });
    let until = Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return reader.join().ok().filter(|_| status.success()),
            Ok(None) if Instant::now() < until => thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

pub fn remove_container(name: &str) {
    let _ = docker_answer(&["rm", "-f", name], Duration::from_secs(20));
}

// ---------------------------------------------------------------------------------------------------------------------
// Does it carry a connection?
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Probe {
    /// Nothing listens on the local port.
    Refused,
    /// Somebody took the connection and hung up at once: Docker, while nothing listens in the container yet, or the
    /// tunnel, when nothing answers at its far end.
    Closed,
    /// The connection stays, or the other side said something.
    Open,
}

/// The addresses to connect to for a local port.
fn local_addresses(bind: &str, port: u16) -> Vec<std::net::SocketAddr> {
    let host = match bind.trim() {
        "" | "0.0.0.0" | "*" => "127.0.0.1",
        "::" | "[::]" => "::1",
        other => other.trim_matches(['[', ']']),
    };
    (host, port).to_socket_addrs().map(Iterator::collect).unwrap_or_default()
}

/// Connect to the local end and see for `patience` whether the connection is kept. Taking a connection proves nothing:
/// Docker takes every one, long before the tunnel behind it is there.
fn probe(bind: &str, port: u16, patience: Duration, go_on: &dyn Fn() -> bool) -> Probe {
    let connect = |a| TcpStream::connect_timeout(&a, Duration::from_millis(300)).ok();
    let Some(mut stream) = local_addresses(bind, port).into_iter().find_map(connect) else { return Probe::Refused };
    // macOS refuses that for a connection which the other side has reset by now
    if stream.set_read_timeout(Some(Duration::from_millis(100))).is_err() {
        return Probe::Closed;
    }
    let until = Instant::now() + patience;
    while Instant::now() < until && go_on() {
        match stream.read(&mut [0u8; 64]) {
            Ok(0) => return Probe::Closed,
            Ok(_) => return Probe::Open,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => {}
            Err(_) => return Probe::Closed,
        }
    }
    Probe::Open
}

/// Does another program have the local port? The worker would take its answers for those of the tunnel.
fn port_in_use(item: &TunnelItem) -> bool {
    port_taken(item, cfg!(target_os = "linux"))
}

/// `by_opening`: whoever can open the port himself is the only one who has it. That is only true on Linux: elsewhere, one
/// program can have it on every address and another one on a single address. macOS would also ask the user whether sq may
/// take connections from other machines. So there, a connection has to tell whether somebody answers.
fn port_taken(item: &TunnelItem, by_opening: bool) -> bool {
    let answers = || probe(&item.local_bind, item.local_port, Duration::ZERO, &|| true) != Probe::Refused;
    if !by_opening {
        return answers();
    }
    let bind = item.bind_address();
    match TcpListener::bind((bind.trim_matches(['[', ']']), item.local_port)) {
        Ok(_) => false,
        Err(e) if e.kind() == ErrorKind::AddrInUse => true,
        Err(_) => answers(),
    }
}

/// Is the port still served? Looks into the kernel's table instead of opening a connection: one that ends without a word
/// is an error for MySQL, which after 100 of them takes no more connections from there. `None`: this system has no table.
fn is_served(port: u16) -> Option<bool> {
    let tables: Vec<String> = ["/proc/net/tcp", "/proc/net/tcp6"].iter().filter_map(|f| fs::read_to_string(f).ok()).collect();
    (!tables.is_empty()).then(|| tables.iter().any(|t| listens_in(t, port)))
}

fn listens_in(table: &str, port: u16) -> bool {
    table.lines().any(|line| {
        let mut fields = line.split_whitespace().skip(1);
        let (local, state) = (fields.next(), fields.nth(1));
        state == Some("0A") && local.and_then(|l| l.rsplit(':').next()).is_some_and(|p| u16::from_str_radix(p, 16) == Ok(port))
    })
}

/// The line that says why a program ended: the last one that names a mistake, or else the last one.
fn reason(output: &str) -> Option<String> {
    const MISTAKES: [&str; 17] = [
        "error",
        "denied",
        "refused",
        "failed",
        "failure",
        "cannot",
        "can't",
        "could not",
        "unable",
        "not found",
        "in use",
        "no such",
        "timed out",
        "timeout",
        "not responding",
        "unreachable",
        "invalid",
    ];
    // what sq writes into the same file starts with [the time]
    let own = |l: &str| l.starts_with("===") || l.strip_prefix('[').is_some_and(|r| r.starts_with(|c: char| c.is_ascii_digit()));
    let lines: Vec<&str> = output.lines().map(str::trim).filter(|l| !l.is_empty() && !own(l)).collect();
    let names_one = |l: &&&str| {
        let l = l.to_lowercase();
        MISTAKES.iter().any(|m| l.contains(m))
    };
    lines.iter().rev().find(names_one).or(lines.last()).map(|l| printable(l, 200)).filter(|l| !l.is_empty())
}

/// The last line that says a connection was taken, but did not reach the far end: of ssh, of `start-iap-tunnel`, of the
/// Cloud SQL proxy.
fn failed_connection(output: &str) -> Option<String> {
    const SIGNS: [&str; 3] = [": open failed: ", "failed to connect to backend", "failed to connect to instance"];
    output.lines().rev().find(|l| SIGNS.iter().any(|s| l.contains(s))).map(|l| printable(l.trim(), 200))
}

/// Seconds until the next try.
fn backoff(retries: u32) -> u64 {
    (3u64 << retries.saturating_sub(1).min(4)).min(30)
}

// ---------------------------------------------------------------------------------------------------------------------
// The worker
// ---------------------------------------------------------------------------------------------------------------------

struct Worker {
    item: TunnelItem,
    pid: u32,
    unit: Option<String>,
    log_path: PathBuf,
    log: Option<File>,
    /// The signal that stops this worker, 0 for none.
    signal: Arc<AtomicI32>,
    retries: u32,
    /// Why the last try ended; kept until a connection gets through.
    error: Option<String>,
    /// Docker did not take the host's network: the next try goes over the bridge.
    over_bridge: bool,
    /// A container of this worker may be there.
    has_container: bool,
}

impl Worker {
    fn go_on(&self) -> bool {
        self.signal.load(Ordering::SeqCst) == 0 && !SUPERSEDED.load(Ordering::SeqCst)
    }

    fn pause(&self, time: Duration) {
        let until = Instant::now() + time;
        while self.go_on() && Instant::now() < until {
            thread::sleep(Duration::from_millis(50));
        }
    }

    fn say(&mut self, text: &str) {
        if let Some(log) = &mut self.log {
            let now = current_timestamp();
            let _ = writeln!(log, "[{}:{:02}] {}", sys::local_time(now as i64), now % 60, text);
        }
    }

    fn trim_log(&self) {
        let _ = trim_log_file(&self.log_path, MAX_LOG_LINES, TRIM_LOG_LINES);
    }

    fn log_size(&self) -> u64 {
        fs::metadata(&self.log_path).map(|m| m.len()).unwrap_or(0)
    }

    /// What the log got since it had this size; the last 8 KB are enough.
    fn log_since(&self, size: u64) -> Option<String> {
        let mut file = File::open(&self.log_path).ok()?;
        let end = file.metadata().ok()?.len();
        file.seek(SeekFrom::Start(size.max(end.saturating_sub(8_192)))).ok()?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).ok()?;
        Some(String::from_utf8_lossy(&bytes).to_string())
    }

    /// Why the program ended, or does not work.
    fn reason_since(&self, size: u64) -> Option<String> {
        // it was cut shorter in between
        reason(&self.log_since(if size > self.log_size() { 0 } else { size })?)
    }

    fn status(&self, status: TunnelStatus, tunnel_pid: Option<u32>) {
        let id = self.item.item_id();
        let _ = modify_active(|records| {
            let existing = records.get(id);
            if existing.is_some_and(|r| r.worker_pid != self.pid && is_worker_alive(r)) {
                // Another live worker owns this tunnel: this one is a duplicate and has to stop.
                SUPERSEDED.store(true, Ordering::SeqCst);
                return;
            }
            let mine = existing.filter(|r| r.worker_pid == self.pid);
            let same = |r: &ActiveRecord| {
                (r.status, r.tunnel_pid, &r.last_error, r.retry_count) == (status, tunnel_pid, &self.error, self.retries)
                    && r.item.is_some()
            };
            if mine.is_some_and(same) {
                return;
            }
            let since = mine.filter(|r| r.status == TunnelStatus::Connected).and_then(|r| r.connected_at);
            let record = ActiveRecord {
                id: id.to_string(),
                name: self.item.name.clone(),
                worker_pid: self.pid,
                tunnel_pid,
                is_docker: self.item.is_docker(),
                status,
                updated_at: current_timestamp(),
                connected_at: (status == TunnelStatus::Connected).then(|| since.unwrap_or_else(current_timestamp)),
                last_error: self.error.clone(),
                retry_count: self.retries,
                item: Some(Box::new(self.item.clone())),
                sq: Some(crate::VERSION.to_string()),
                unit: self.unit.clone(),
            };
            records.insert(id.to_string(), record);
        });
    }

    /// End the program of this try. The container goes first, and the `docker run` in front of it ends with it: the shell
    /// that is the first process of a container does not hear SIGTERM.
    fn end(&mut self, child: &mut Child) {
        if self.has_container && !SUPERSEDED.load(Ordering::SeqCst) {
            remove_container(&self.item.container_name());
            self.has_container = false;
        } else if let Ok(pid) = i32::try_from(child.id()) {
            unsafe { libc::kill(pid, libc::SIGTERM) };
        }
        let until = Instant::now() + Duration::from_secs(3);
        while Instant::now() < until {
            if let Ok(Some(_)) = child.try_wait() {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
        let _ = child.kill();
        let _ = child.wait();
    }

    /// One try. It lasts as long as the tunnel does, and returns why that ended; `None` when this worker is to stop.
    fn attempt(&mut self) -> Option<String> {
        self.status(TunnelStatus::Connecting, None);
        self.say(&format!("Attempting connection (retry count: {})...", self.retries));
        // a killed worker leaves its program behind, and that one still has the port
        if self.item.is_docker() {
            let name = self.item.container_name();
            if let Some(pid) = manager::worker_of_container(&name, self.pid) {
                return Some(format!(
                    "another worker (PID {}) runs a tunnel with this id, and the container {} is its: give this one another id in items.json",
                    pid, name
                ));
            }
            remove_container(&name);
        } else {
            for pid in manager::end_left_over_ssh(&self.item) {
                self.say(&format!("Ended the ssh that a killed worker had left behind (PID {})", pid));
            }
        }
        if port_in_use(&self.item) {
            let port = self.item.local_port;
            return Some(format!("local port {} is in use by another program: sq port {} shows which", self.item.local_address(), port));
        }

        let docker = self.item.is_docker();
        let host_net = docker && !std::mem::take(&mut self.over_bridge) && shares_host_network(&self.item);
        let mut cmd = command(&self.item, host_net);
        let program = cmd.get_program().to_string_lossy().to_string();
        let to_log = || self.log.as_ref().and_then(|f| f.try_clone().ok()).map_or_else(Stdio::null, Stdio::from);
        cmd.stdin(Stdio::null()).stdout(to_log()).stderr(to_log());
        let size = self.log_size();
        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(e) if e.kind() == ErrorKind::NotFound => return Some(format!("{} is not installed, or not in PATH", program)),
            Err(e) => return Some(format!("{} could not be started: {}", program, e)),
        };
        let child_pid = Some(child.id());
        self.has_container = docker;
        self.status(TunnelStatus::Connecting, child_pid);
        let network = if host_net { " on this machine's network" } else { "" };
        self.say(&format!("Child spawned with PID: {} ({}{})", child.id(), program, network));

        let started = Instant::now();
        let (mut connected, mut unserved) = (false, 0);
        let mut next_look = started;
        let mut last_trim = started;
        let (mut read_up_to, mut failed) = (size, started);
        while self.go_on() {
            match child.try_wait() {
                Ok(Some(status)) => {
                    let why = self.reason_since(size);
                    // 125: Docker itself said no
                    let about_network = why.as_ref().is_some_and(|w| w.to_lowercase().contains("network"));
                    self.over_bridge = host_net && self.item.network.is_none() && status.code() == Some(125) && about_network;
                    return Some(match why {
                        Some(why) => format!("{} ({})", why, status),
                        None => format!("{} ended ({})", program, status),
                    });
                }
                Ok(None) => {}
                Err(e) => {
                    self.end(&mut child);
                    return Some(format!("cannot wait for {}: {}", program, e));
                }
            }

            if Instant::now() >= next_look && connected {
                // the keepalive of ssh finds a dead line; this finds a port that nobody serves any more
                next_look = Instant::now() + Duration::from_secs(10);
                unserved = if is_served(self.item.local_port) == Some(false) { unserved + 1 } else { 0 };
                // a far end behind a firewall that drops everything only fails after about two minutes: this finds it too
                let end = self.log_size();
                if let Some(line) = self.log_since(read_up_to).filter(|_| end > read_up_to).and_then(|t| failed_connection(&t)) {
                    let when = sys::local_time(current_timestamp() as i64);
                    self.error = Some(format!("a connection at {} did not reach {}: {}", when, self.item.remote_address(), line));
                    failed = Instant::now();
                } else if failed.elapsed() > REMEMBER_FAILURE {
                    self.error = None;
                }
                read_up_to = end;
                // puts the record back when somebody deleted the file or an older sq wrote it anew
                self.status(TunnelStatus::Connected, child_pid);
                if unserved == 2 {
                    self.end(&mut child);
                    return Some(format!("nothing listens on {} any more", self.item.local_address()));
                }
            } else if Instant::now() >= next_look {
                let signal = self.signal.clone();
                let answer = probe(&self.item.local_bind, self.item.local_port, PATIENCE, &|| signal.load(Ordering::SeqCst) == 0);
                let waited = started.elapsed().as_secs();
                next_look = Instant::now() + Duration::from_millis(if waited < 60 { 500 } else { 15_000 });
                if !self.go_on() {
                    break;
                }
                match answer {
                    Probe::Open => {
                        connected = true;
                        (self.retries, self.error) = (0, None);
                        read_up_to = self.log_size();
                        self.status(TunnelStatus::Connected, child_pid);
                        self.say(&format!("Tunnel successfully connected on {}", self.item.local_address()));
                    }
                    // while the container starts, Docker's bridge gives the same answer
                    Probe::Closed if waited >= if docker && !host_net { 45 } else { 5 } => {
                        let far = self.item.remote_address();
                        let why = self.reason_since(size).map(|w| format!(": {}", w)).unwrap_or_default();
                        self.error = Some(format!("the tunnel is open, but {} behind it ends every connection{}", far, why));
                        self.status(TunnelStatus::Connecting, child_pid);
                    }
                    _ if waited >= 30 => {
                        let last = self.reason_since(size).unwrap_or_else(|| format!("{} has not said anything", program));
                        self.error = Some(format!("not ready after {} seconds: {}", waited / 30 * 30, last));
                        self.status(TunnelStatus::Connecting, child_pid);
                    }
                    _ => {}
                }
            }

            if last_trim.elapsed() >= Duration::from_secs(60) {
                last_trim = Instant::now();
                self.trim_log();
            }
            self.pause(Duration::from_millis(500));
        }
        self.end(&mut child);
        None
    }

    fn run(&mut self) {
        while self.go_on() {
            let Some(why) = self.attempt() else { break };
            self.retries = self.retries.saturating_add(1);
            let wait = backoff(self.retries);
            self.say(&format!("Tunnel disconnected: {}. Waiting {}s before retry...", why, wait));
            self.error = Some(why);
            self.status(TunnelStatus::Disconnected, None);
            self.trim_log();
            self.pause(Duration::from_secs(wait));
        }
    }
}

/// Returns the exit code.
pub fn run_worker(tunnel_target: &str) -> i32 {
    let items = match load_items() {
        Ok(items) => items,
        Err(e) => {
            eprintln!("Failed to load items: {}", e);
            return EXIT_CONFIG;
        }
    };
    let Some(item) = find_item(&items, tunnel_target).cloned() else {
        eprintln!("Tunnel item '{}' not found", tunnel_target);
        return EXIT_CONFIG;
    };

    let signal = Arc::new(AtomicI32::new(0));
    let seen = signal.clone();
    let mut signals = match Signals::new([SIGTERM, SIGINT, SIGHUP, SIGUSR1]) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Failed to register signals: {}", e);
            return 1;
        }
    };
    thread::spawn(move || {
        if let Some(number) = signals.forever().next() {
            seen.store(number, Ordering::SeqCst);
        }
    });

    let log_path = logs_dir().join(format!("{}.log", item.safe_name()));
    let mut worker = Worker {
        pid: std::process::id(),
        unit: std::env::var(UNIT_ENV).ok().filter(|u| !u.is_empty()),
        log: OpenOptions::new().create(true).append(true).open(&log_path).ok(),
        log_path,
        signal: signal.clone(),
        retries: 0,
        error: None,
        over_bridge: false,
        has_container: false,
        item,
    };
    worker.trim_log();
    if let Some(log) = &mut worker.log {
        let _ = writeln!(log);
    }
    let (name, id) = (worker.item.name.clone(), worker.item.item_id().to_string());
    worker.say(&format!("=== Starting tunnel '{}' (id: {}, worker pid: {}, sq {}) ===", name, id, worker.pid, crate::VERSION));
    if let Some(problem) = worker.item.problem() {
        eprintln!("Tunnel '{}' cannot work: {}", name, problem);
        worker.say(&format!("It cannot work: {}. Change it in items.json.", problem));
        return EXIT_CONFIG;
    }
    missing_keys(&worker.item).iter().for_each(|m| worker.say(&format!("WARNING: {}", m)));

    if let Some(record) = manager::claim(&worker.item, worker.pid) {
        manager::end_left_over(&record);
    }
    worker.status(TunnelStatus::Connecting, None);
    if SUPERSEDED.load(Ordering::SeqCst) {
        // Leave the other worker's record and docker container alone.
        worker.say(&format!("Another worker already runs tunnel '{}'; exiting.", name));
        return 0;
    }

    worker.run();

    // Cleanup when stopping (a superseded worker leaves the other worker's container alone)
    if worker.has_container && !SUPERSEDED.load(Ordering::SeqCst) {
        remove_container(&worker.item.container_name());
    }
    let _ = modify_active(|records| {
        if records.get(&id).is_some_and(|r| r.worker_pid == worker.pid) {
            records.remove(&id);
        }
    });
    worker.say(&format!("Tunnel '{}' stopped cleanly.\n", name));
    worker.trim_log();
    if signal.load(Ordering::SeqCst) == SIGUSR1 { EXIT_RESTART } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bind_mount_arg_quotes_commas_and_quotes() {
        assert_eq!(
            bind_mount_arg(Path::new("/home/u/key.json"), "/sa.json", true),
            "type=bind,source=/home/u/key.json,target=/sa.json,readonly"
        );
        assert_eq!(bind_mount_arg(Path::new("/home/u/.ssh"), "/root/.ssh", false), "type=bind,source=/home/u/.ssh,target=/root/.ssh");
        assert_eq!(
            bind_mount_arg(Path::new("/home/u/a,b/key.json"), "/sa.json", true),
            "type=bind,\"source=/home/u/a,b/key.json\",target=/sa.json,readonly"
        );
        assert_eq!(bind_mount_arg(Path::new("/x/\"q\",y"), "/t", false), "type=bind,\"source=/x/\"\"q\"\",y\",target=/t");
    }

    fn words(c: &Command) -> String {
        c.get_args().map(|a| a.to_string_lossy()).collect::<Vec<_>>().join(" ")
    }

    fn sql(bind: &str) -> TunnelItem {
        TunnelItem {
            tunnel_type: "cloud-sql-proxy".into(),
            name: "sql".into(),
            instance: Some("main".into()),
            project: Some("shop".into()),
            zone: Some("europe-west1".into()),
            local_bind: bind.into(),
            local_port: 5433,
            remote_port: 5432,
            ..Default::default()
        }
    }

    #[test]
    fn test_local_port_is_only_open_where_items_json_says() {
        // on the host's network: the program itself listens on 127.0.0.1, no other container can reach it
        let c = words(&command(&sql("127.0.0.1"), true));
        assert!(c.contains("--log-driver none --name sq-tunnel-sql --network host") && !c.contains(" -p "), "{}", c);
        assert!(c.ends_with("cloud-sql-proxy:2.26.0 --address 127.0.0.1 --port 5433 shop:europe-west1:main"), "{}", c);
        assert!(words(&command(&sql("::1"), true)).contains("--address ::1 --port 5433"));
        // over the bridge: it has to listen on every address of the container, Docker hands the port on
        let c = words(&command(&sql("localhost"), false));
        assert!(c.contains("-p 127.0.0.1:5433:5432") && c.contains("--address 0.0.0.0 --port 5432"), "{}", c);
        assert!(!c.contains("--network"), "{}", c);
        assert!(words(&command(&sql("::1"), false)).contains("-p [::1]:5433:5432"));

        assert!(daemon_shares_network("Debian GNU/Linux 13 (trixie) [name=apparmor name=seccomp,profile=builtin name=cgroupns]"));
        for info in ["Docker Desktop [name=seccomp]", "Ubuntu 24.04 [name=seccomp name=rootless name=cgroupns]", "Debian [name=userns]", ""]
        {
            assert!(!daemon_shares_network(info), "{:?}", info);
        }
        let with = |network: &str| TunnelItem { network: Some(network.into()), ..sql("127.0.0.1") };
        assert!(shares_host_network(&with("Host")) && !shares_host_network(&with("bridge")));
        assert!(!shares_host_network(&TunnelItem { local_port: 443, ..sql("127.0.0.1") }), "the proxy is no root in its container");
        // other machines use it: at a port of the host ufw would stop them, Docker's bridge lets them in as before
        for bind in ["0.0.0.0", "*", "", "10.0.0.2", "::", "fd00::2"] {
            assert!(!shares_host_network(&sql(bind)), "{:?}", bind);
        }
        assert!(["localhost", "127.0.0.1", "::1", "[::1]", "127.0.1.1"].iter().all(|b| is_loopback(&sql(b).bind_address())));
    }

    #[test]
    fn test_failed_connection() {
        let log = "Warning: Permanently added 'gate' (ED25519) to the list of known hosts.\n\
                   channel 2: open failed: connect failed: No route to host\nchannel 3: open failed: connect failed: Connection timed out\n";
        assert_eq!(failed_connection(log).as_deref(), Some("channel 3: open failed: connect failed: Connection timed out"));
        let iap = "ERROR: (gcloud.compute.start-iap-tunnel) Error while connecting [4003: 'failed to connect to backend']. (Failed to connect to port 5432)";
        assert_eq!(failed_connection(iap).as_deref(), Some(iap));
        let sql = "2026/12/24 10:00:00 [a:b:c] failed to connect to instance: Dial error: failed to dial (connection name = \"a:b:c\")";
        assert!(failed_connection(sql).is_some());
        assert_eq!(failed_connection("2026/12/24 10:00:00 [a:b:c] accepted connection from 127.0.0.1:50000\n"), None);
    }

    #[test]
    fn test_ssh_in_a_container_notices_a_dead_line() {
        let item = TunnelItem {
            tunnel_type: "docker-gcloud-tunnel".into(),
            name: "db".into(),
            instance: Some("ops@bastion".into()),
            project: Some("shop".into()),
            zone: Some("asia-southeast2-a".into()),
            ssh_key: Some("/nowhere/key".into()),
            local_bind: "127.0.0.1".into(),
            local_port: 5002,
            remote_bind: "10.0.0.5".into(),
            remote_port: 5432,
            ..Default::default()
        };
        let c = words(&command(&item, true));
        for option in SSH_OPTIONS {
            assert!(c.contains(&format!("-o {} ", option)), "{} is missing: {}", option, c);
        }
        assert!(c.contains("-N -L '127.0.0.1:5002:10.0.0.5:5432' -- 'ops@bastion'"), "{}", c);
        assert!(c.contains("ProxyCommand gcloud compute start-iap-tunnel '\\''bastion'\\'' %p --listen-on-stdin"), "{}", c);
        assert!(words(&command(&item, false)).contains("-N -L '0.0.0.0:5002:10.0.0.5:5432'"));

        // without a user gcloud calls ssh
        let item = TunnelItem { instance: Some("bastion".into()), ..item };
        let c = words(&command(&item, true));
        for option in SSH_OPTIONS {
            assert!(c.contains(&format!("--ssh-flag='-o' --ssh-flag='{}'", option)), "{} is missing: {}", option, c);
        }
        assert!(c.contains("--ssh-flag='-L' --ssh-flag='127.0.0.1:5002:10.0.0.5:5432'"), "{}", c);

        // and straight to a port of the instance there is no ssh at all
        let item = TunnelItem { remote_bind: "localhost".into(), ..item };
        let c = words(&command(&item, true));
        assert!(
            c.contains("start-iap-tunnel 'bastion' 5432 --zone='asia-southeast2-a' --local-host-port='127.0.0.1:5002' --quiet"),
            "{}",
            c
        );
        assert_eq!(missing_keys(&item), vec!["ssh-key: /nowhere/key does not exist"]);
    }

    #[test]
    fn test_native_ssh_command_stays_recognizable() {
        // a leftover of an older sq is found by this very command
        let item = TunnelItem {
            tunnel_type: "ssh-tunnel".into(),
            name: "db".into(),
            host: Some("gate".into()),
            local_bind: "127.0.0.1".into(),
            local_port: 5002,
            remote_bind: "fd00::5".into(),
            remote_port: 5432,
            ..Default::default()
        };
        let expected = format!(
            "-F {} -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -o StrictHostKeyChecking=accept-new \
             -o TCPKeepAlive=yes -o ConnectTimeout=120 -L 127.0.0.1:5002:[fd00::5]:5432 -- gate",
            ssh_config_path().display()
        );
        assert_eq!(words(&ssh_command(&item)), expected);
    }

    #[test]
    fn test_a_taken_connection_is_not_a_working_tunnel() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let patience = Duration::from_millis(400);
        let serve = |hold: Option<&'static [u8]>| {
            let listener = listener.try_clone().unwrap();
            thread::spawn(move || {
                let (mut client, _) = listener.accept().unwrap();
                if let Some(greeting) = hold {
                    client.write_all(greeting).unwrap();
                    // until the other side hangs up
                    let _ = client.read(&mut [0u8; 8]);
                }
            })
        };
        // docker-proxy with nothing behind it: takes the connection and hangs up
        let server = serve(None);
        assert_eq!(probe("127.0.0.1", port, patience, &|| true), Probe::Closed);
        server.join().unwrap();
        // PostgreSQL waits for the client, MySQL speaks first
        for greeting in ["", "5.7.0"] {
            let server = serve(Some(greeting.as_bytes()));
            let started = Instant::now();
            assert_eq!(probe("0.0.0.0", port, patience, &|| true), Probe::Open);
            assert_eq!(started.elapsed() >= patience, greeting.is_empty());
            server.join().unwrap();
        }
        assert_eq!(is_served(port), cfg!(target_os = "linux").then_some(true));
        let item = TunnelItem { local_bind: "127.0.0.1".into(), local_port: port, ..Default::default() };
        // both ways on every system, so that a mistake in the one for macOS shows on Linux too
        assert!(port_taken(&item, true) && port_taken(&item, false) && port_in_use(&item));
        drop(listener);
        assert_eq!(probe("127.0.0.1", port, patience, &|| true), Probe::Refused);
        assert!(!port_taken(&item, true) && !port_taken(&item, false) && !port_in_use(&item));
        assert_eq!(is_served(port), cfg!(target_os = "linux").then_some(false));
    }

    #[test]
    fn test_listens_in() {
        let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   \
                     0: 0100007F:13C4 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1 1 0000 100 0 0 10 0\n   \
                     1: 0100007F:1538 0100007F:C350 01 00000000:00000000 00:00000000 00000000  1000        0 2 1 0000 20 4 30 10 -1\n";
        assert!(listens_in(table, 5060));
        assert!(!listens_in(table, 5432), "a connection is not a listener");
        let v6 = "   0: 00000000000000000000000001000000:13C4 00000000000000000000000000000000:0000 0A 0 0 0\n";
        assert!(listens_in(v6, 5060));
        assert!(!listens_in("", 5060));
    }

    #[test]
    fn test_reason_names_the_mistake() {
        let of = |text: &str| reason(text).unwrap_or_default();
        assert_eq!(
            of("[2026-12-24 10:00:00] Child spawned with PID: 5\nssh: connect to host gate port 22: Connection refused\n"),
            "ssh: connect to host gate port 22: Connection refused"
        );
        assert_eq!(
            of(
                "docker: Cannot connect to the Docker daemon at unix:///var/run/docker.sock.\n\nRun 'docker run --help' for more information\n"
            ),
            "docker: Cannot connect to the Docker daemon at unix:///var/run/docker.sock."
        );
        // the last mistake, not one of yesterday
        assert_eq!(
            of("channel 2: open failed: connect failed: Connection refused\nTimeout, server gate not responding.\r\n"),
            "Timeout, server gate not responding."
        );
        assert_eq!(of("Unable to find image 'a:b' locally\nb: Pulling from a\n"), "Unable to find image 'a:b' locally");
        assert_eq!(of("one\n\u{1b}[31mtwo\u{1b}[0m\n"), "two");
        assert_eq!(reason("[2026-12-24 10:00:00] nothing else\n\n"), None);
    }

    #[test]
    fn test_backoff() {
        assert_eq!([1, 2, 3, 4, 5, 6, 60].map(backoff), [3, 6, 12, 24, 30, 30, 30]);
    }
}

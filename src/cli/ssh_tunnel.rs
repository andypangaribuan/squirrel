/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

use crate::cli::ssh;
use crate::{color, util};
use rand::RngCore;
use rand::rngs::OsRng;
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::iterator::Signals;
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::{IpAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread;
use std::time::{Duration, Instant};

const RETRY_DELAY_SECS: u64 = 3;
const MAX_RETRY_DELAY_SECS: u64 = 30;

#[derive(Debug, Clone, PartialEq, Eq)]
struct PortProcess {
    pid: u32,
    user: String,
    command: String,
    addrs: Vec<String>,
    full_cmd: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DockerPortEntry {
    container: String,
    image: String,
    remote_bind: String,
    host_port: u16,
    container_port: String,
    bind_display: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PortSource {
    Manual,
    Docker,
    Cancel,
}

pub fn run(args: &[String]) {
    if args.first().is_some_and(|a| a == "_filter-docker") {
        if let Some(data_file) = args.get(1) {
            let query = args.get(2..).map(|s| s.join(" ")).unwrap_or_default();
            let entries = load_docker_entries_file(Path::new(data_file));
            print!("{}", render_filtered_docker_ports(&entries, &query));
        }
        return;
    }

    let mut positional: Vec<String> = Vec::new();
    for arg in args {
        if arg == "-h" || arg == "--help" {
            print_help();
            return;
        } else if arg.starts_with('-') {
            eprintln!("{}", color::bold_red(&format!("Unknown option: {}", arg)));
            print_help();
            std::process::exit(1);
        } else {
            positional.push(arg.clone());
        }
    }

    let host = if let Some(h) = positional.first() {
        if h.starts_with('-') {
            eprintln!("{}", color::bold_red(&format!("Invalid SSH host: '{}'", h)));
            std::process::exit(1);
        }
        h.clone()
    } else {
        match ssh::select_ssh_host("ssh-tunnel: ") {
            Some(h) => h,
            None => return,
        }
    };

    println!("{} {}", color::bold_green("selected host:"), color::cyan(&host));

    let (remote_bind, remote_port, explicit_local_arg, should_prompt_local) = match positional.get(1).map(|s| s.as_str()) {
        Some("manual-port") => {
            let r_port = if let Some(raw) = positional.get(2) {
                match parse_port(raw) {
                    Some(p) => p,
                    None => {
                        eprintln!("{}", color::bold_red(&format!("Invalid remote port: '{}'", raw)));
                        std::process::exit(1);
                    }
                }
            } else {
                match prompt_port(&format!("remote port (on {}): ", color::cyan(&host)), None) {
                    Some(p) => p,
                    None => return,
                }
            };
            let explicit_local = positional.get(3).cloned();
            let prompt_local = positional.len() < 3;
            ("127.0.0.1".to_string(), r_port, explicit_local, prompt_local)
        }
        Some("docker-container") => match select_docker_container_port(&host) {
            Some(entry) => {
                println!(
                    "{} {} {}",
                    color::bold_green("selected port:"),
                    color::cyan(&entry.container),
                    color::yellow(&format!(":{} (-> {})", entry.host_port, entry.container_port))
                );
                let explicit_local = positional.get(2).cloned();
                let prompt_local = explicit_local.is_none();
                (entry.remote_bind, entry.host_port, explicit_local, prompt_local)
            }
            None => return,
        },
        Some(raw) => match parse_port(raw) {
            Some(p) => ("127.0.0.1".to_string(), p, positional.get(2).cloned(), false),
            None => {
                eprintln!(
                    "{}",
                    color::bold_red(&format!(
                        "Invalid option or remote port: '{}' (expected 'manual-port', 'docker-container', or a port 1-65535)",
                        raw
                    ))
                );
                std::process::exit(1);
            }
        },
        None => match select_port_source(&host) {
            PortSource::Cancel => return,
            PortSource::Manual => match prompt_port(&format!("remote port (on {}): ", color::cyan(&host)), None) {
                Some(p) => ("127.0.0.1".to_string(), p, None, true),
                None => return,
            },
            PortSource::Docker => match select_docker_container_port(&host) {
                Some(entry) => {
                    println!(
                        "{} {} {}",
                        color::bold_green("selected port:"),
                        color::cyan(&entry.container),
                        color::yellow(&format!(":{} (-> {})", entry.host_port, entry.container_port))
                    );
                    (entry.remote_bind, entry.host_port, None, true)
                }
                None => return,
            },
        },
    };

    let local_port = if let Some(raw) = explicit_local_arg {
        match parse_port(&raw) {
            Some(p) => p,
            None => {
                eprintln!("{}", color::bold_red(&format!("Invalid local port: '{}'", raw)));
                std::process::exit(1);
            }
        }
    } else if should_prompt_local {
        match prompt_port(&format!("local port [default: {}]: ", color::yellow(&remote_port.to_string())), Some(remote_port)) {
            Some(p) => p,
            None => return,
        }
    } else {
        remote_port
    };

    if !ensure_local_port_available(local_port) {
        return;
    }

    run_foreground_tunnel(&host, local_port, &remote_bind, remote_port);
}

fn select_port_source(host: &str) -> PortSource {
    let items = format!(
        "manual-port\t{}   {}\ndocker-container\t{}   {}\n",
        color::cyan("manual-port     "),
        color::gray("enter remote port manually"),
        color::cyan("docker-container"),
        color::gray(&format!("select published port from running docker containers on {}", host))
    );

    let mut cmd = Command::new("fzf");
    cmd.env("SHELL", "/bin/sh")
        .arg("--ansi")
        .arg("--no-sort")
        .arg("--layout=reverse")
        .arg(format!("--height={}", crate::cli::menu::HEIGHT))
        .arg("--highlight-line")
        .arg("--prompt=port source: ")
        .arg("--delimiter=\t")
        .arg("--with-nth=2")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());

    if let Ok(mut child) = cmd.spawn() {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(items.as_bytes());
        }
        if let Ok(out) = child.wait_with_output() {
            if !out.status.success() {
                return PortSource::Cancel;
            }
            let sel = String::from_utf8_lossy(&out.stdout);
            let key = sel.trim_end_matches(['\r', '\n']).split('\t').next().unwrap_or("");
            return match key {
                "manual-port" => PortSource::Manual,
                "docker-container" => PortSource::Docker,
                _ => PortSource::Cancel,
            };
        }
    }

    // Fallback when fzf is not installed
    println!("Select port source:");
    println!("  [1] manual-port (enter remote port manually)");
    println!("  [2] docker-container (list running containers on {})", host);
    loop {
        print!("choose [1/2]: ");
        let _ = io::stdout().flush();
        let mut input = String::new();
        if io::stdin().read_line(&mut input).unwrap_or(0) == 0 {
            return PortSource::Cancel;
        }
        match input.trim() {
            "1" | "manual-port" => return PortSource::Manual,
            "2" | "docker-container" => return PortSource::Docker,
            "" => return PortSource::Cancel,
            _ => eprintln!("{}", color::red("Please enter 1 or 2.")),
        }
    }
}

fn sanitize_field(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

fn fetch_remote_docker_ports(host: &str) -> Result<Vec<DockerPortEntry>, String> {
    if host.is_empty() || host.starts_with('-') {
        return Err(format!("Invalid SSH host: '{}'", host));
    }
    let output = Command::new("ssh")
        .args(["-o", "ConnectTimeout=10", "--", host, "docker ps --format '{{.Names}}\t{{.Image}}\t{{.Ports}}'"])
        .output()
        .map_err(|e| format!("Failed to execute ssh: {}", e))?;

    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let msg = if err.is_empty() { format!("ssh/docker exited with status {}", output.status) } else { err };
        return Err(msg);
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(parse_docker_ps_ports(&stdout))
}

fn parse_docker_ps_ports(stdout: &str) -> Vec<DockerPortEntry> {
    let mut entries: Vec<DockerPortEntry> = Vec::new();

    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut cols = trimmed.splitn(3, '\t');
        let container = sanitize_field(cols.next().unwrap_or("").trim());
        let image = sanitize_field(cols.next().unwrap_or("").trim());
        let raw_ports = cols.next().unwrap_or("").trim();

        if container.is_empty() || raw_ports.is_empty() {
            continue;
        }

        let mut seen: HashSet<(String, u16, String)> = HashSet::new();

        for part in raw_ports.split(',') {
            let item = part.trim();
            let Some((host_side, container_side)) = item.split_once("->") else {
                continue;
            };
            let host_side = host_side.trim();
            let container_side = container_side.trim();

            let Some((raw_bind, host_port_spec)) = host_side.rsplit_once(':') else {
                continue;
            };

            let clean_bind = sanitize_field(raw_bind.trim().trim_start_matches('[').trim_end_matches(']'));
            let (remote_bind, bind_display) =
                if clean_bind.is_empty() || clean_bind == "0.0.0.0" || clean_bind == "::" || clean_bind == "127.0.0.1" {
                    ("127.0.0.1".to_string(), if clean_bind == "127.0.0.1" { "127.0.0.1" } else { "0.0.0.0" }.to_string())
                } else {
                    // Strictly validate remote_bind as an IP address to prevent host/option injection in ssh -L
                    let Ok(ip) = clean_bind.parse::<IpAddr>() else {
                        continue;
                    };
                    let ip_str = ip.to_string();
                    (ip_str.clone(), ip_str)
                };

            let (c_port_spec, proto) = match container_side.split_once('/') {
                Some((cp, pr)) => (sanitize_field(cp.trim()), sanitize_field(pr.trim())),
                None => (sanitize_field(container_side), "tcp".to_string()),
            };

            // SSH -L only forwards TCP; skip UDP/SCTP published ports
            if !proto.eq_ignore_ascii_case("tcp") {
                continue;
            }

            if let (Some((h_start, h_end)), Some((c_start, c_end))) = (parse_port_range(host_port_spec), parse_port_range(&c_port_spec)) {
                let span = h_end.saturating_sub(h_start);
                if span == c_end.saturating_sub(c_start) && span <= 50 {
                    for offset in 0..=span {
                        let hp = h_start + offset;
                        let cp = format!("{}/{}", c_start + offset, proto);
                        if seen.insert((remote_bind.clone(), hp, cp.clone())) {
                            entries.push(DockerPortEntry {
                                container: container.clone(),
                                image: image.clone(),
                                remote_bind: remote_bind.clone(),
                                host_port: hp,
                                container_port: cp,
                                bind_display: bind_display.clone(),
                            });
                        }
                    }
                    continue;
                }
            }

            if let Some(hp) = parse_port(host_port_spec) {
                let cp = format!("{}/{}", c_port_spec, proto);
                if seen.insert((remote_bind.clone(), hp, cp.clone())) {
                    entries.push(DockerPortEntry {
                        container: container.clone(),
                        image: image.clone(),
                        remote_bind,
                        host_port: hp,
                        container_port: cp,
                        bind_display,
                    });
                }
            }
        }
    }

    entries.sort_by(|a, b| a.container.to_lowercase().cmp(&b.container.to_lowercase()).then(a.host_port.cmp(&b.host_port)));
    entries
}

fn parse_port_range(s: &str) -> Option<(u16, u16)> {
    let (a, b) = s.split_once('-')?;
    let start = parse_port(a)?;
    let end = parse_port(b)?;
    if end >= start { Some((start, end)) } else { None }
}

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn create_secure_docker_entries_file(entries: &[DockerPortEntry]) -> io::Result<TempFileGuard> {
    let mut content = String::new();
    for e in entries {
        content.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\n",
            sanitize_field(&e.container),
            sanitize_field(&e.image),
            sanitize_field(&e.remote_bind),
            e.host_port,
            sanitize_field(&e.container_port),
            sanitize_field(&e.bind_display)
        ));
    }

    let pid = std::process::id();
    for _ in 0..16 {
        let mut rnd = [0u8; 8];
        OsRng.fill_bytes(&mut rnd);
        let hex: String = rnd.iter().map(|b| format!("{:02x}", b)).collect();
        let path = std::env::temp_dir().join(format!("sq-docker-ports-{}-{}.tsv", pid, hex));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        match opts.open(&path) {
            Ok(mut f) => {
                if let Err(e) = f.write_all(content.as_bytes()) {
                    let _ = fs::remove_file(&path);
                    return Err(e);
                }
                return Ok(TempFileGuard(path));
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }

    Err(io::Error::new(io::ErrorKind::AlreadyExists, "failed to allocate temporary docker ports file"))
}

fn load_docker_entries_file(path: &Path) -> Vec<DockerPortEntry> {
    let Ok(content) = fs::read_to_string(path) else {
        return Vec::new();
    };
    content
        .lines()
        .filter_map(|line| {
            let mut cols = line.split('\t');
            let container = cols.next()?.to_string();
            let image = cols.next()?.to_string();
            let remote_bind = cols.next()?.to_string();
            let host_port = cols.next()?.parse::<u16>().ok()?;
            let container_port = cols.next()?.to_string();
            let bind_display = cols.next().unwrap_or("0.0.0.0").to_string();
            Some(DockerPortEntry { container, image, remote_bind, host_port, container_port, bind_display })
        })
        .collect()
}

fn fuzzy_match(hay: &str, needle: &str) -> bool {
    if needle.is_empty() || hay.contains(needle) {
        return true;
    }
    let mut hay_chars = hay.chars();
    for nc in needle.chars() {
        if !hay_chars.any(|hc| hc == nc) {
            return false;
        }
    }
    true
}

fn render_filtered_docker_ports(entries: &[DockerPortEntry], query: &str) -> String {
    let q_lower = query.to_lowercase();
    let terms: Vec<&str> = q_lower.split_whitespace().collect();

    let mut out = String::new();
    let mut last_container = "";

    for (idx, e) in entries.iter().enumerate() {
        let hay = format!("{} {} {} {}", e.container, e.image, e.host_port, e.container_port).to_lowercase();
        if !terms.iter().all(|t| fuzzy_match(&hay, t)) {
            continue;
        }

        if e.container.as_str() != last_container {
            if !last_container.is_empty() {
                out.push_str("S\t \t\n");
            }
            if e.image.is_empty() {
                out.push_str(&format!("H\t\x1b[1;96m{}\x1b[0m\t\n", e.container));
            } else {
                out.push_str(&format!("H\t\x1b[1;96m{}\x1b[0m \x1b[90m({})\x1b[0m\t\n", e.container, e.image));
            }
            last_container = e.container.as_str();
        }

        out.push_str(&format!(
            "I\t  \x1b[97m{:<5}\x1b[0m  \x1b[90m-> {:<10} ({})\x1b[0m\t{}\n",
            e.host_port, e.container_port, e.bind_display, idx
        ));
    }

    out
}

fn select_docker_container_port(host: &str) -> Option<DockerPortEntry> {
    println!("{}", color::gray(&format!("fetching docker container ports on {}...", host)));
    let entries = match fetch_remote_docker_ports(host) {
        Ok(list) => list,
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Failed to list docker containers on {}: {}", host, e)));
            std::process::exit(1);
        }
    };

    if entries.is_empty() {
        eprintln!("{}", color::yellow(&format!("No running docker containers with published TCP ports found on {}.", host)));
        return None;
    }

    let initial_output = render_filtered_docker_ports(&entries, "");

    let tmp_guard = match create_secure_docker_entries_file(&entries) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Failed to write temp file: {}", e)));
            std::process::exit(1);
        }
    };

    let exe_path = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("sq"));

    let mut cmd = Command::new("fzf");
    cmd.env("SHELL", "/bin/sh")
        .env("SQ_BIN", &exe_path)
        .env("SQ_DATA", &tmp_guard.0)
        .arg("--ansi")
        .arg("--disabled")
        .arg("--no-sort")
        .arg("--layout=reverse")
        .arg(format!("--height={}", crate::cli::menu::HEIGHT))
        .arg("--highlight-line")
        .arg(format!("--prompt=docker port ({}): ", host))
        .arg("--delimiter=\t")
        .arg("--with-nth=2")
        .arg("--bind")
        .arg("change:reload:\"$SQ_BIN\" ssh-tunnel _filter-docker \"$SQ_DATA\" {q}")
        .arg("--bind")
        .arg("load:pos(2)")
        .arg("--bind")
        .arg("down:down+transform:case {1} in S) echo down+down ;; H) echo down ;; esac")
        .arg("--bind")
        .arg("ctrl-n:down+transform:case {1} in S) echo down+down ;; H) echo down ;; esac")
        .arg("--bind")
        .arg("ctrl-j:down+transform:case {1} in S) echo down+down ;; H) echo down ;; esac")
        .arg("--bind")
        .arg("up:up+transform:case {1} in H) [ \"${FZF_POS:-0}\" -eq 1 ] && echo down || echo up+up ;; S) echo up ;; esac")
        .arg("--bind")
        .arg("ctrl-p:up+transform:case {1} in H) [ \"${FZF_POS:-0}\" -eq 1 ] && echo down || echo up+up ;; S) echo up ;; esac")
        .arg("--bind")
        .arg("ctrl-k:up+transform:case {1} in H) [ \"${FZF_POS:-0}\" -eq 1 ] && echo down || echo up+up ;; S) echo up ;; esac")
        .arg("--bind")
        .arg("enter:transform:[ {1} = I ] && echo accept")
        .arg("--bind")
        .arg("double-click:transform:[ {1} = I ] && echo accept")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());

    let result = match cmd.spawn() {
        Ok(mut child) => {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(initial_output.as_bytes());
            }
            match child.wait_with_output() {
                Ok(out) if out.status.success() => {
                    let stdout_str = String::from_utf8_lossy(&out.stdout);
                    let selected_line = stdout_str.trim_end_matches(['\r', '\n']);
                    let mut parts = selected_line.split('\t');
                    let kind = parts.next().unwrap_or("");
                    let _display = parts.next();
                    let idx_str = parts.next().unwrap_or("").trim();
                    if kind == "I" { idx_str.parse::<usize>().ok().and_then(|i| entries.get(i).cloned()) } else { None }
                }
                Ok(_) => None,
                Err(e) => {
                    eprintln!("{}", color::bold_red(&format!("Error running fzf: {}", e)));
                    None
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            println!("{}", color::bold_green(&format!("Docker container ports on {}:", host)));
            for (idx, e) in entries.iter().enumerate() {
                println!("  [{}] {} ({})  {} -> {}", idx + 1, e.container, e.image, e.host_port, e.container_port);
            }
            loop {
                print!("select port [1-{}]: ", entries.len());
                let _ = io::stdout().flush();
                let mut input = String::new();
                if io::stdin().read_line(&mut input).unwrap_or(0) == 0 {
                    break None;
                }
                let trimmed = input.trim();
                if trimmed.is_empty() {
                    break None;
                }
                if let Ok(num) = trimmed.parse::<usize>()
                    && num >= 1
                    && num <= entries.len()
                {
                    break Some(entries[num - 1].clone());
                }
                eprintln!("{}", color::red("Invalid selection."));
            }
        }
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Error spawning fzf: {}", e)));
            None
        }
    };

    drop(tmp_guard);
    result
}

fn parse_port(input: &str) -> Option<u16> {
    let trimmed = input.trim();
    let port = trimmed.parse::<u16>().ok()?;
    if port == 0 { None } else { Some(port) }
}

fn prompt_port(prompt: &str, default_port: Option<u16>) -> Option<u16> {
    loop {
        print!("{}", prompt);
        let _ = io::stdout().flush();

        let mut buf = String::new();
        match io::stdin().read_line(&mut buf) {
            Ok(0) => return None, // EOF / Ctrl+D
            Ok(_) => {
                let trimmed = buf.trim();
                if trimmed.is_empty() {
                    if let Some(def) = default_port {
                        return Some(def);
                    }
                    eprintln!("{}", color::red("Port is required (1-65535)."));
                    continue;
                }
                if let Some(p) = parse_port(trimmed) {
                    return Some(p);
                }
                eprintln!("{}", color::red("Invalid port number. Enter a value between 1 and 65535."));
            }
            Err(_) => return None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PortAvailability {
    Free,
    InUse,
    PermissionDenied,
}

fn check_port_availability(port: u16) -> PortAvailability {
    match TcpListener::bind(("127.0.0.1", port)) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return PortAvailability::PermissionDenied,
        Err(_) => return PortAvailability::InUse,
    }
    // Check IPv6 loopback too if IPv6 is enabled; ignore EADDRNOTAVAIL when IPv6 is disabled.
    match TcpListener::bind(("::1", port)) {
        Ok(_) => PortAvailability::Free,
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => PortAvailability::PermissionDenied,
        Err(e) if e.kind() == io::ErrorKind::AddrInUse => PortAvailability::InUse,
        Err(_) => PortAvailability::Free,
    }
}

fn find_port_processes(port: u16) -> Vec<PortProcess> {
    if let Some(procs) = find_port_processes_lsof(port) {
        return procs;
    }
    find_port_processes_ss(port)
}

fn find_port_processes_lsof(port: u16) -> Option<Vec<PortProcess>> {
    let filter = format!("-iTCP:{}", port);
    let output = Command::new("lsof").args(["-nP", "-F", "pcun", &filter, "-sTCP:LISTEN"]).output().ok()?;
    if !output.status.success() && !output.stderr.is_empty() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut procs = parse_lsof_field_output(&stdout);
    for p in &mut procs {
        p.full_cmd = get_full_command(p.pid).unwrap_or_else(|| p.command.clone());
    }
    Some(procs)
}

fn parse_lsof_field_output(stdout: &str) -> Vec<PortProcess> {
    let mut by_pid: BTreeMap<u32, PortProcess> = BTreeMap::new();
    let mut cur_pid: Option<u32> = None;

    for line in stdout.lines() {
        let mut chars = line.chars();
        let Some(tag) = chars.next() else {
            continue;
        };
        let val = chars.as_str().trim();
        match tag {
            'p' => {
                if let Ok(pid) = val.parse::<u32>()
                    && validate_killable_pid(pid).is_ok()
                {
                    cur_pid = Some(pid);
                    by_pid.entry(pid).or_insert_with(|| PortProcess {
                        pid,
                        user: String::new(),
                        command: String::new(),
                        addrs: Vec::new(),
                        full_cmd: String::new(),
                    });
                } else {
                    cur_pid = None;
                }
            }
            'c' => {
                if let Some(pid) = cur_pid
                    && let Some(entry) = by_pid.get_mut(&pid)
                {
                    entry.command = sanitize_field(val);
                }
            }
            'u' => {
                if let Some(pid) = cur_pid
                    && let Some(entry) = by_pid.get_mut(&pid)
                {
                    entry.user = sanitize_field(val);
                }
            }
            'n' => {
                if let Some(pid) = cur_pid
                    && let Some(entry) = by_pid.get_mut(&pid)
                {
                    let addr = sanitize_field(val.strip_suffix("(LISTEN)").unwrap_or(val).trim());
                    if !addr.is_empty() && !entry.addrs.contains(&addr) {
                        entry.addrs.push(addr);
                    }
                }
            }
            _ => {}
        }
    }

    by_pid.into_values().collect()
}

#[cfg(test)]
fn parse_lsof_output(stdout: &str) -> Vec<PortProcess> {
    let mut by_pid: BTreeMap<u32, PortProcess> = BTreeMap::new();

    for line in stdout.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        let command = cols[0].to_string();
        let Ok(pid) = cols[1].parse::<u32>() else {
            continue;
        };
        let user = cols[2].to_string();
        let name_start = if cols.get(7).is_some_and(|c| *c == "TCP" || *c == "UDP") { 8 } else { 7 };
        let raw_name = cols[name_start..].join(" ");
        let addr = raw_name.strip_suffix("(LISTEN)").unwrap_or(&raw_name).trim().to_string();

        let entry =
            by_pid.entry(pid).or_insert_with(|| PortProcess { pid, user, command: command.clone(), addrs: Vec::new(), full_cmd: command });
        if !addr.is_empty() && !entry.addrs.contains(&addr) {
            entry.addrs.push(addr);
        }
    }

    by_pid.into_values().collect()
}

fn find_port_processes_ss(port: u16) -> Vec<PortProcess> {
    let filter = format!("sport = :{}", port);
    let Ok(output) = Command::new("ss").args(["-ltnp", &filter]).output() else {
        return Vec::new();
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut by_pid: BTreeMap<u32, PortProcess> = BTreeMap::new();

    for line in stdout.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let addr = cols[3].to_string();
        let rest = cols[4..].join(" ");
        for segment in rest.split("pid=").skip(1) {
            let pid_str: String = segment.chars().take_while(|c| c.is_ascii_digit()).collect();
            let Ok(pid) = pid_str.parse::<u32>() else {
                continue;
            };
            if validate_killable_pid(pid).is_err() {
                continue;
            }
            let full_cmd = get_full_command(pid).unwrap_or_else(|| "unknown".to_string());
            let command = full_cmd.split_whitespace().next().unwrap_or("unknown").to_string();
            let entry = by_pid.entry(pid).or_insert_with(|| PortProcess { pid, user: String::new(), command, addrs: Vec::new(), full_cmd });
            if !addr.is_empty() && !entry.addrs.contains(&addr) {
                entry.addrs.push(addr.clone());
            }
        }
    }

    by_pid.into_values().collect()
}

fn get_full_command(pid: u32) -> Option<String> {
    let output = Command::new("ps").args(["-p", &pid.to_string(), "-o", "command="]).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let cmd = sanitize_field(String::from_utf8_lossy(&output.stdout).trim());
    if cmd.is_empty() { None } else { Some(cmd) }
}

fn validate_killable_pid(pid: u32) -> Result<libc::pid_t, String> {
    if pid <= 1 || pid == std::process::id() {
        return Err(format!("Refusing to signal protected PID {}", pid));
    }
    let raw = i32::try_from(pid).map_err(|_| format!("Refusing out-of-range PID {}", pid))?;
    if raw <= 1 {
        return Err(format!("Refusing invalid PID {}", pid));
    }
    Ok(raw)
}

fn is_pid_alive(pid: u32) -> bool {
    let Ok(raw_pid) = validate_killable_pid(pid) else {
        return false;
    };
    let res = unsafe { libc::kill(raw_pid, 0) };
    if res == 0 {
        return true;
    }
    io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

fn terminate_pid_on_port(pid: u32, port: u16) -> Result<(), String> {
    let raw_pid = validate_killable_pid(pid)?;

    // Re-verify right before signaling to guard against PID reuse after user prompt delay
    if !find_port_processes(port).iter().any(|p| p.pid == pid) {
        return Ok(());
    }

    let term_res = unsafe { libc::kill(raw_pid, libc::SIGTERM) };
    if term_res != 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ESRCH) {
            return Err(format!("Failed to terminate PID {}: {}", pid, err));
        }
        return Ok(());
    }

    // Wait for the process to exit with cheap kill(pid, 0) checks; the slow lsof/ss port lookup only runs
    // once, below, before escalating (running it every 50ms made this "1.5s" loop take several seconds).
    for _ in 0..30 {
        if !is_pid_alive(pid) {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(50));
    }

    // Re-verify still bound to port before escalating to SIGKILL
    if !find_port_processes(port).iter().any(|p| p.pid == pid) {
        return Ok(());
    }

    let kill_res = unsafe { libc::kill(raw_pid, libc::SIGKILL) };
    if kill_res != 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ESRCH) {
            return Err(format!("Failed to force-kill PID {}: {}", pid, err));
        }
        return Ok(());
    }

    for _ in 0..10 {
        if !is_pid_alive(pid) {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(50));
    }

    Err(format!("PID {} remained alive after SIGKILL", pid))
}

fn terminate_child(child: &mut Child) {
    if let Ok(Some(_)) = child.try_wait() {
        return;
    }

    if let Ok(raw_pid) = i32::try_from(child.id())
        && raw_pid > 1
    {
        unsafe {
            libc::kill(raw_pid, libc::SIGTERM);
        }
    }

    for _ in 0..30 {
        if let Ok(Some(_)) = child.try_wait() {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }

    let _ = child.kill();
    let _ = child.wait();
}

enum KillChoice {
    One(u32),
    All,
    Cancel,
}

fn select_process_to_kill(port: u16, procs: &[PortProcess]) -> KillChoice {
    let mut fzf_lines = String::new();
    for p in procs {
        let addrs = p.addrs.join(", ");
        let user_col = if p.user.is_empty() { "-".to_string() } else { p.user.clone() };
        let display = format!("PID {:<7}  {:<12}  {:<20}  {}", p.pid, user_col, addrs, p.full_cmd);
        fzf_lines.push_str(&format!("{}\t{}\n", p.pid, display));
    }
    if procs.len() > 1 {
        fzf_lines.push_str(&format!("ALL\t{}\n", color::bold_red(&format!("Kill ALL {} processes using port {}", procs.len(), port))));
    }
    fzf_lines.push_str(&format!("CANCEL\t{}\n", color::yellow("Cancel (do not terminate)")));

    let mut cmd = Command::new("fzf");
    cmd.env("SHELL", "/bin/sh")
        .arg("--ansi")
        .arg("--no-sort")
        .arg("--layout=reverse")
        .arg(format!("--height={}", crate::cli::menu::HEIGHT))
        .arg("--highlight-line")
        .arg(format!("--header=Local port {} is in use — select a process to terminate:", port))
        .arg("--prompt=kill> ")
        .arg("--delimiter=\t")
        .arg("--with-nth=2")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());

    if let Ok(mut child) = cmd.spawn() {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(fzf_lines.as_bytes());
        }
        if let Ok(out) = child.wait_with_output() {
            if !out.status.success() {
                return KillChoice::Cancel;
            }
            let sel = String::from_utf8_lossy(&out.stdout);
            let key = sel.trim_end_matches(['\r', '\n']).split('\t').next().unwrap_or("");
            return match key {
                "ALL" => KillChoice::All,
                "CANCEL" | "" => KillChoice::Cancel,
                pid_str => match pid_str.parse::<u32>() {
                    Ok(pid) if procs.iter().any(|p| p.pid == pid) => KillChoice::One(pid),
                    _ => KillChoice::Cancel,
                },
            };
        }
    }

    // Fallback when fzf is not installed
    println!("{}", color::yellow(&format!("Local port {} is already in use by:", port)));
    for (idx, p) in procs.iter().enumerate() {
        let addrs = p.addrs.join(", ");
        println!("  [{}] PID {:<7}  {:<12}  {:<20}  {}", idx + 1, p.pid, p.user, addrs, p.full_cmd);
    }
    if procs.len() > 1 {
        println!("  [a] Kill ALL processes");
    }
    println!("  [q] Cancel");

    loop {
        print!("select process to terminate: ");
        let _ = io::stdout().flush();
        let mut input = String::new();
        if io::stdin().read_line(&mut input).unwrap_or(0) == 0 {
            return KillChoice::Cancel;
        }
        let trimmed = input.trim().to_lowercase();
        if trimmed == "q" || trimmed.is_empty() {
            return KillChoice::Cancel;
        }
        if trimmed == "a" && procs.len() > 1 {
            return KillChoice::All;
        }
        if let Ok(idx) = trimmed.parse::<usize>()
            && idx >= 1
            && idx <= procs.len()
        {
            return KillChoice::One(procs[idx - 1].pid);
        }
        eprintln!("{}", color::red("Invalid selection."));
    }
}

fn ensure_local_port_available(port: u16) -> bool {
    loop {
        let avail = check_port_availability(port);
        if avail == PortAvailability::PermissionDenied {
            eprintln!(
                "{}",
                color::bold_red(&format!(
                    "Permission denied binding local port {} (privileged ports < 1024 require elevated privileges).",
                    port
                ))
            );
            return false;
        }

        let procs = find_port_processes(port);
        if procs.is_empty() && avail == PortAvailability::Free {
            return true;
        }

        if procs.is_empty() {
            eprintln!(
                "{}",
                color::bold_red(&format!(
                    "Local port {} is already in use, but no owning process could be inspected (it may belong to another user).",
                    port
                ))
            );
            return false;
        }

        match select_process_to_kill(port, &procs) {
            KillChoice::Cancel => {
                println!("{}", color::yellow("cancelled."));
                return false;
            }
            KillChoice::One(pid) => {
                println!("{}", color::yellow(&format!("terminating PID {}...", pid)));
                if let Err(e) = terminate_pid_on_port(pid, port) {
                    eprintln!("{}", color::bold_red(&e));
                    return false;
                }
                println!("{}", color::green(&format!("✓ terminated PID {}", pid)));
            }
            KillChoice::All => {
                for p in &procs {
                    println!("{}", color::yellow(&format!("terminating PID {}...", p.pid)));
                    if let Err(e) = terminate_pid_on_port(p.pid, port) {
                        eprintln!("{}", color::bold_red(&e));
                        return false;
                    }
                    println!("{}", color::green(&format!("✓ terminated PID {}", p.pid)));
                }
            }
        }

        // Wait briefly for the OS to release the socket before re-checking
        for _ in 0..15 {
            if check_port_availability(port) == PortAvailability::Free && find_port_processes(port).is_empty() {
                println!("{}", color::green(&format!("✓ local port {} is now available", port)));
                return true;
            }
            thread::sleep(Duration::from_millis(100));
        }
    }
}

fn is_child_listening_on_port(child_pid: u32, port: u16) -> Option<bool> {
    let filter = format!("-iTCP:{}", port);
    if let Ok(output) = Command::new("lsof").args(["-nP", "-a", "-p", &child_pid.to_string(), &filter, "-sTCP:LISTEN"]).output() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Some(stdout.lines().count() > 1);
    }
    let ss_filter = format!("sport = :{}", port);
    if let Ok(output) = Command::new("ss").args(["-ltn", &ss_filter]).output()
        && output.status.success()
    {
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Some(stdout.lines().count() > 1);
    }
    None
}

fn format_forward_spec(local_port: u16, remote_bind: &str, remote_port: u16) -> String {
    if remote_bind.contains(':') && !remote_bind.starts_with('[') {
        format!("{}:[{}]:{}", local_port, remote_bind, remote_port)
    } else {
        format!("{}:{}:{}", local_port, remote_bind, remote_port)
    }
}

fn run_foreground_tunnel(host: &str, local_port: u16, remote_bind: &str, remote_port: u16) {
    let running = Arc::new(AtomicBool::new(true));
    let running_flag = Arc::clone(&running);

    let signal_handle = match Signals::new([SIGINT, SIGTERM, SIGHUP]) {
        Ok(mut signals) => {
            let handle = signals.handle();
            thread::spawn(move || {
                if signals.forever().next().is_some() {
                    running_flag.store(false, Ordering::SeqCst);
                }
            });
            Some(handle)
        }
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Failed to register signal handler: {}", e)));
            None
        }
    };

    let forward_spec = format_forward_spec(local_port, remote_bind, remote_port);
    println!(
        "{} {} {}",
        color::bold_green("starting tunnel:"),
        color::cyan(&format!("localhost:{} -> {}:{}:{}", local_port, host, remote_bind, remote_port)),
        color::gray("(press Ctrl+C to exit)")
    );

    let mut attempt: u32 = 0;
    let mut consecutive_quick_failures: u32 = 0;

    while running.load(Ordering::SeqCst) {
        attempt += 1;
        if attempt == 1 {
            println!("{}", color::gray(&format!("connecting via ssh -N -L {} -- {}...", forward_spec, host)));
        } else {
            println!("{}", color::yellow(&format!("reconnecting (attempt #{}) to {}...", attempt, host)));
        }

        let mut cmd = Command::new("ssh");
        cmd.arg("-N")
            .arg("-o")
            .arg("ControlMaster=no")
            .arg("-o")
            .arg("ControlPath=none")
            .arg("-o")
            .arg("ExitOnForwardFailure=yes")
            .arg("-o")
            .arg("ServerAliveInterval=15")
            .arg("-o")
            .arg("ServerAliveCountMax=3")
            .arg("-o")
            .arg("TCPKeepAlive=yes")
            .arg("-L")
            .arg(&forward_spec)
            .arg("--")
            .arg(host)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                eprintln!("{}", color::bold_red("Error: ssh binary not found on PATH."));
                break;
            }
            Err(e) => {
                eprintln!("{}", color::bold_red(&format!("Error spawning ssh: {}", e)));
                if !wait_for_retry(&running, RETRY_DELAY_SECS) {
                    break;
                }
                continue;
            }
        };

        let child_pid = child.id();
        let start = Instant::now();
        let mut connected_announced = false;
        let mut last_probe: Option<Instant> = None;

        loop {
            if !running.load(Ordering::SeqCst) {
                terminate_child(&mut child);
                break;
            }

            match child.try_wait() {
                Ok(Some(status)) => {
                    if !running.load(Ordering::SeqCst) {
                        break;
                    }
                    if connected_announced {
                        consecutive_quick_failures = 0;
                    } else {
                        consecutive_quick_failures = consecutive_quick_failures.saturating_add(1);
                    }
                    let delay = (RETRY_DELAY_SECS << consecutive_quick_failures.saturating_sub(1).min(4)).min(MAX_RETRY_DELAY_SECS);
                    let code_str = status.code().map(|c| c.to_string()).unwrap_or_else(|| "signal".to_string());
                    eprintln!(
                        "{}",
                        color::yellow(&format!(
                            "⚠ tunnel disconnected (exit: {}). retrying in {}s... (press Ctrl+C to exit)",
                            code_str, delay
                        ))
                    );
                    if !wait_for_retry(&running, delay) {
                        break;
                    }
                    break;
                }
                Ok(None) => {
                    if !connected_announced && last_probe.is_none_or(|t| t.elapsed() >= Duration::from_millis(300)) {
                        last_probe = Some(Instant::now());
                        let ready = match is_child_listening_on_port(child_pid, local_port) {
                            Some(listening) => listening,
                            None => {
                                start.elapsed() >= Duration::from_secs(1)
                                    && std::net::TcpStream::connect_timeout(
                                        &([127, 0, 0, 1], local_port).into(),
                                        Duration::from_millis(200),
                                    )
                                    .is_ok()
                            }
                        };
                        if ready {
                            connected_announced = true;
                            consecutive_quick_failures = 0;
                            println!(
                                "{} {}",
                                color::bold_green("✓ tunnel connected:"),
                                color::cyan(&format!("127.0.0.1:{} -> {}:{}:{}", local_port, host, remote_bind, remote_port))
                            );
                        }
                    }
                    thread::sleep(Duration::from_millis(50));
                }
                Err(e) => {
                    eprintln!("{}", color::red(&format!("Error monitoring ssh process: {}", e)));
                    terminate_child(&mut child);
                    if !wait_for_retry(&running, RETRY_DELAY_SECS) {
                        break;
                    }
                    break;
                }
            }
        }
    }

    if let Some(h) = signal_handle {
        h.close();
    }

    println!("\n{}", color::green("✓ ssh-tunnel stopped."));
}

fn wait_for_retry(running: &AtomicBool, secs: u64) -> bool {
    let steps = secs * 20;
    for _ in 0..steps {
        if !running.load(Ordering::SeqCst) {
            return false;
        }
        thread::sleep(Duration::from_millis(50));
    }
    running.load(Ordering::SeqCst)
}

fn print_help() {
    let arguments = color::bold_green("arguments:");
    let options = color::bold_green("options:");
    let examples = color::bold_green("examples:");
    util::print(format!(
        r#"
info : interactively select an SSH host and open a foreground auto-retrying local port-forward tunnel
usage: sq ssh-tunnel [host] [manual-port|docker-container|<remote-port>] [local-port]

{arguments}
  host              optional SSH host alias (default: interactive fzf selector from ~/.ssh/config & config.d)
  manual-port       jump directly to manual remote/local port prompts
  docker-container  jump directly to interactive Docker container port selector on host
  remote-port       optional remote port on the SSH server
  local-port        optional local port to bind (defaults to remote-port)

{options}
  -h, --help        show this help message

{examples}
  sq ssh-tunnel                            pick host via fzf, choose port source
  sq ssh-tunnel computer                   use host directly, choose port source
  sq ssh-tunnel computer manual-port       prompt directly for remote & local ports
  sq ssh-tunnel computer docker-container  pick port from running Docker containers on host
  sq ssh-tunnel computer 5241              forward localhost:5241 -> computer:127.0.0.1:5241
  sq ssh-tunnel computer 5241 8080         forward localhost:8080 -> computer:127.0.0.1:5241"#
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_port() {
        assert_eq!(parse_port("5241"), Some(5241));
        assert_eq!(parse_port(" 80 "), Some(80));
        assert_eq!(parse_port("0"), None);
        assert_eq!(parse_port("65536"), None);
        assert_eq!(parse_port("abc"), None);
    }

    #[test]
    fn test_parse_lsof_output_dedupes_ipv4_and_ipv6() {
        let sample = "\
COMMAND     PID         USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
ssh       12345 apangaribuan    5u  IPv4 0x1234567890abcdef      0t0  TCP 127.0.0.1:5241 (LISTEN)
ssh       12345 apangaribuan    6u  IPv6 0x1234567890abcde0      0t0  TCP [::1]:5241 (LISTEN)
node      54321 apangaribuan   22u  IPv4 0x1234567890abcde1      0t0  TCP *:5241 (LISTEN)
";
        let procs = parse_lsof_output(sample);
        assert_eq!(procs.len(), 2);
        assert_eq!(procs[0].pid, 12345);
        assert_eq!(procs[0].user, "apangaribuan");
        assert_eq!(procs[0].command, "ssh");
        assert_eq!(procs[0].addrs, vec!["127.0.0.1:5241", "[::1]:5241"]);
        assert_eq!(procs[1].pid, 54321);
        assert_eq!(procs[1].addrs, vec!["*:5241"]);
    }

    #[test]
    fn test_parse_docker_ps_ports_and_render_filtered() {
        let sample = "\
supervise-pg\tpostgres:18-alpine\t0.0.0.0:15433->5432/tcp, [::]:15433->5432/tcp
supervise-ch\tclickhouse:26\t9009/tcp, 0.0.0.0:18123->8123/tcp, [::]:18123->8123/tcp, 127.0.0.1:19000->9000/tcp
no-ports\talpine:latest\t80/tcp
";
        let entries = parse_docker_ps_ports(sample);
        assert_eq!(entries.len(), 3);
        // Sorted by container name ascending: supervise-ch first, then supervise-pg
        assert_eq!(entries[0].container, "supervise-ch");
        assert_eq!(entries[0].host_port, 18123);
        assert_eq!(entries[0].container_port, "8123/tcp");
        assert_eq!(entries[1].container, "supervise-ch");
        assert_eq!(entries[1].host_port, 19000);
        assert_eq!(entries[2].container, "supervise-pg");
        assert_eq!(entries[2].host_port, 15433);

        let rendered = render_filtered_docker_ports(&entries, "");
        let lines: Vec<&str> = rendered.lines().collect();
        // H(ch), I(18123), I(19000), S, H(pg), I(15433) = 6 lines
        assert_eq!(lines.len(), 6);
        assert!(lines[0].starts_with("H\t") && lines[0].contains("supervise-ch"));
        assert!(lines[1].starts_with("I\t") && lines[1].ends_with("\t0"));
        assert!(lines[2].starts_with("I\t") && lines[2].ends_with("\t1"));
        assert_eq!(lines[3], "S\t \t");
        assert!(lines[4].starts_with("H\t") && lines[4].contains("supervise-pg"));
        assert!(lines[5].starts_with("I\t") && lines[5].ends_with("\t2"));

        let filtered = render_filtered_docker_ports(&entries, "15433");
        let f_lines: Vec<&str> = filtered.lines().collect();
        assert_eq!(f_lines.len(), 2);
        assert!(f_lines[0].starts_with("H\t") && f_lines[0].contains("supervise-pg"));
        assert!(f_lines[1].starts_with("I\t") && f_lines[1].ends_with("\t2"));
    }
}

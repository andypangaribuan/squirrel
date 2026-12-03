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
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::iterator::Signals;
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread;
use std::time::{Duration, Instant};

const RETRY_DELAY_SECS: u64 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
struct PortProcess {
    pid: u32,
    user: String,
    command: String,
    addrs: Vec<String>,
    full_cmd: String,
}

pub fn run(args: &[String]) {
    let mut positional: Vec<String> = Vec::new();
    for arg in args {
        if arg == "-h" || arg == "--help" {
            print_help();
            return;
        } else {
            positional.push(arg.clone());
        }
    }

    let host = if let Some(h) = positional.first() {
        h.clone()
    } else {
        match ssh::select_ssh_host("ssh-tunnel: ") {
            Some(h) => h,
            None => return,
        }
    };

    println!("{} {}", color::bold_green("selected host:"), color::cyan(&host));

    let remote_port = if let Some(raw) = positional.get(1) {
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

    let local_port = if let Some(raw) = positional.get(2) {
        match parse_port(raw) {
            Some(p) => p,
            None => {
                eprintln!("{}", color::bold_red(&format!("Invalid local port: '{}'", raw)));
                std::process::exit(1);
            }
        }
    } else if positional.len() >= 2 {
        remote_port
    } else {
        match prompt_port(&format!("local port [default: {}]: ", color::yellow(&remote_port.to_string())), Some(remote_port)) {
            Some(p) => p,
            None => return,
        }
    };

    if !ensure_local_port_available(local_port) {
        return;
    }

    run_foreground_tunnel(&host, local_port, remote_port);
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

fn is_port_free(port: u16) -> bool {
    let ipv4_free = TcpListener::bind(("127.0.0.1", port)).is_ok();
    if !ipv4_free {
        return false;
    }
    // Check IPv6 loopback too if IPv6 is enabled; ignore EADDRNOTAVAIL when IPv6 is disabled.
    match TcpListener::bind(("::1", port)) {
        Ok(_) => true,
        Err(e) if e.kind() == io::ErrorKind::AddrInUse => false,
        Err(_) => true,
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
    let output = Command::new("lsof").args(["-nP", &filter, "-sTCP:LISTEN"]).output().ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut procs = parse_lsof_output(&stdout);
    for p in &mut procs {
        p.full_cmd = get_full_command(p.pid).unwrap_or_else(|| p.command.clone());
    }
    Some(procs)
}

fn parse_lsof_output(stdout: &str) -> Vec<PortProcess> {
    let mut by_pid: BTreeMap<u32, PortProcess> = BTreeMap::new();

    for line in stdout.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 9 {
            continue;
        }
        let command = cols[0].to_string();
        let Ok(pid) = cols[1].parse::<u32>() else {
            continue;
        };
        let user = cols[2].to_string();
        // NAME column starts at index 8; strip trailing "(LISTEN)" if present
        let raw_name = cols[8..].join(" ");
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
    let cmd = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if cmd.is_empty() { None } else { Some(cmd) }
}

fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let res = unsafe { libc::kill(pid as i32, 0) };
    if res == 0 { true } else { io::Error::last_os_error().raw_os_error() == Some(libc::EPERM) }
}

fn terminate_pid(pid: u32) -> Result<(), String> {
    if !is_pid_alive(pid) {
        return Ok(());
    }

    let term_res = unsafe { libc::kill(pid as i32, libc::SIGTERM) };
    if term_res != 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ESRCH) {
            return Err(format!("Failed to terminate PID {}: {}", pid, err));
        }
        return Ok(());
    }

    for _ in 0..30 {
        if !is_pid_alive(pid) {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(50));
    }

    let kill_res = unsafe { libc::kill(pid as i32, libc::SIGKILL) };
    if kill_res != 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ESRCH) {
            return Err(format!("Failed to force-kill PID {}: {}", pid, err));
        }
    }

    for _ in 0..10 {
        if !is_pid_alive(pid) {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }

    Ok(())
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
    cmd.arg("--ansi")
        .arg("--no-sort")
        .arg("--layout=reverse")
        .arg("--height=~40%")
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
                pid_str => pid_str.parse::<u32>().map(KillChoice::One).unwrap_or(KillChoice::Cancel),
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
        let procs = find_port_processes(port);
        if procs.is_empty() && is_port_free(port) {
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
                if let Err(e) = terminate_pid(pid) {
                    eprintln!("{}", color::bold_red(&e));
                    return false;
                }
                println!("{}", color::green(&format!("✓ terminated PID {}", pid)));
            }
            KillChoice::All => {
                for p in &procs {
                    println!("{}", color::yellow(&format!("terminating PID {}...", p.pid)));
                    if let Err(e) = terminate_pid(p.pid) {
                        eprintln!("{}", color::bold_red(&e));
                        return false;
                    }
                    println!("{}", color::green(&format!("✓ terminated PID {}", p.pid)));
                }
            }
        }

        // Wait briefly for the OS to release the socket before re-checking
        for _ in 0..15 {
            if is_port_free(port) && find_port_processes(port).is_empty() {
                println!("{}", color::green(&format!("✓ local port {} is now available", port)));
                return true;
            }
            thread::sleep(Duration::from_millis(100));
        }
    }
}

fn is_child_listening_on_port(child_pid: u32, port: u16) -> Option<bool> {
    let filter = format!("-iTCP:{}", port);
    let output = Command::new("lsof").args(["-nP", "-a", "-p", &child_pid.to_string(), &filter, "-sTCP:LISTEN"]).output().ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    Some(stdout.lines().count() > 1)
}

fn run_foreground_tunnel(host: &str, local_port: u16, remote_port: u16) {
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

    let forward_spec = format!("{}:127.0.0.1:{}", local_port, remote_port);
    println!(
        "{} {} {}",
        color::bold_green("starting tunnel:"),
        color::cyan(&format!("localhost:{} -> {}:127.0.0.1:{}", local_port, host, remote_port)),
        color::gray("(press Ctrl+C to exit)")
    );

    let mut attempt: u32 = 0;

    while running.load(Ordering::SeqCst) {
        attempt += 1;
        if attempt == 1 {
            println!("{}", color::gray(&format!("connecting via ssh -N -L {} {}...", forward_spec, host)));
        } else {
            println!("{}", color::yellow(&format!("reconnecting (attempt #{}) to {}...", attempt, host)));
        }

        let mut cmd = Command::new("ssh");
        cmd.arg("-N")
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
            .arg(host)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());

        let mut child = match cmd.spawn() {
            Ok(c) => c,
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
        let mut last_probe = Instant::now() - Duration::from_secs(1);

        loop {
            if !running.load(Ordering::SeqCst) {
                let _ = terminate_pid(child_pid);
                let _ = child.wait();
                break;
            }

            match child.try_wait() {
                Ok(Some(status)) => {
                    if !running.load(Ordering::SeqCst) {
                        break;
                    }
                    let code_str = status.code().map(|c| c.to_string()).unwrap_or_else(|| "signal".to_string());
                    eprintln!(
                        "{}",
                        color::yellow(&format!(
                            "⚠ tunnel disconnected (exit: {}). retrying in {}s... (press Ctrl+C to exit)",
                            code_str, RETRY_DELAY_SECS
                        ))
                    );
                    break;
                }
                Ok(None) => {
                    if !connected_announced && last_probe.elapsed() >= Duration::from_millis(300) {
                        last_probe = Instant::now();
                        let ready = match is_child_listening_on_port(child_pid, local_port) {
                            Some(listening) => listening,
                            None => {
                                start.elapsed() >= Duration::from_secs(1)
                                    && TcpStream::connect_timeout(&([127, 0, 0, 1], local_port).into(), Duration::from_millis(200)).is_ok()
                            }
                        };
                        if ready {
                            connected_announced = true;
                            println!(
                                "{} {}",
                                color::bold_green("✓ tunnel connected:"),
                                color::cyan(&format!("127.0.0.1:{} -> {}:127.0.0.1:{}", local_port, host, remote_port))
                            );
                        }
                    }
                    thread::sleep(Duration::from_millis(50));
                }
                Err(e) => {
                    eprintln!("{}", color::red(&format!("Error monitoring ssh process: {}", e)));
                    break;
                }
            }
        }

        if !running.load(Ordering::SeqCst) {
            break;
        }

        if !wait_for_retry(&running, RETRY_DELAY_SECS) {
            break;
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
usage: sq ssh-tunnel [host] [remote-port] [local-port]

{arguments}
  host          optional SSH host alias (default: interactive fzf selector from ~/.ssh/config & config.d)
  remote-port   optional remote port on the SSH server (prompted interactively if omitted)
  local-port    optional local port to bind (defaults to remote-port)

{options}
  -h, --help    show this help message

{examples}
  sq ssh-tunnel                        pick host via fzf, prompt for remote & local ports
  sq ssh-tunnel psg-computer           use host directly, prompt for ports
  sq ssh-tunnel psg-computer 5241      forward localhost:5241 -> psg-computer:127.0.0.1:5241
  sq ssh-tunnel psg-computer 5241 8080 forward localhost:8080 -> psg-computer:127.0.0.1:5241"#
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
}

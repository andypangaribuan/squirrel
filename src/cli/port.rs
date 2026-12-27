/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

use crate::{color, util};
use std::collections::{BTreeMap, HashMap};
use std::io::IsTerminal;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

/// A stuck helper (e.g. `docker ps` while Docker Desktop is paused) must not hang `sq port`.
const HELPER_TIMEOUT: Duration = Duration::from_secs(5);

/// Who can reach a port, from the address it is bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Scope {
    /// Loopback (127.0.0.0/8, ::1): this machine only.
    Local,
    /// Every address (0.0.0.0, ::, *).
    Public,
    /// One address of this machine, e.g. its LAN, VPN or Docker bridge address.
    Interface,
}

impl Scope {
    fn of(addr: &str) -> Self {
        let a = addr.split('%').next().unwrap_or("").trim_matches(|c| c == '[' || c == ']');
        let v4 = a.strip_prefix("::ffff:").unwrap_or(a);
        if v4.starts_with("127.") || a == "::1" {
            Self::Local
        } else if matches!(v4, "" | "*" | "0.0.0.0" | "::") {
            Self::Public
        } else {
            Self::Interface
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Public => "public",
            Self::Interface => "interface",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Proc {
    pid: u32,
    name: String,
}

/// One listening socket as `ss` or `lsof` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Socket {
    proto: String,
    addr: String,
    port: u16,
    /// Empty when the process belongs to another user and sq isn't root.
    procs: Vec<Proc>,
    user: String,
    /// The systemd unit (Linux), known even when the process isn't.
    unit: String,
}

/// One printed line: the sockets of one process on the same port, IPv4 and IPv6 together.
#[derive(Debug, Clone)]
struct Row {
    scope: Scope,
    port: u16,
    proto: String,
    addrs: Vec<String>,
    process: String,
    pids: Vec<u32>,
    user: String,
    unit: String,
    location: String,
}

/// A port published by a running container.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Published {
    container: String,
    image: String,
    scope: Scope,
    proto: String,
    host: (u16, u16),
    target: u16,
}

pub fn run(args: &[String]) {
    if args.is_empty() || args.iter().any(|a| matches!(a.as_str(), "-h" | "--help" | "help")) {
        print_help();
        return;
    }

    let args: Vec<&str> = args.iter().map(|a| a.as_str()).collect();
    match args[..] {
        ["show"] => show(None),
        ["show", "local"] => show(Some(Scope::Local)),
        ["show", "public"] => show(Some(Scope::Public)),
        ["show", other] => fail(&format!("unknown filter '{}' (expected local or public)", other)),
        [pattern] if is_pattern(pattern) => search(pattern),
        [pattern] if pattern.starts_with(|c: char| c.is_ascii_digit() || c == '%') => {
            fail(&format!("invalid port '{}' (expected 1-65535, or digits with % and _, e.g. 1568%)", pattern))
        }
        [other] => fail(&format!("unknown command '{}'", other)),
        _ => fail(&format!("unexpected extra argument '{}'", args[if args[0] == "show" { 2 } else { 1 }])),
    }
}

fn fail(message: &str) -> ! {
    eprintln!("port: {}\nrun 'sq port --help' for usage", message);
    std::process::exit(1);
}

/// `1568` (that port), or digits with the SQL LIKE wildcards `%` (any digits, also none) and `_` (one digit).
fn is_pattern(s: &str) -> bool {
    if s.is_empty() || !s.chars().all(|c| c.is_ascii_digit() || matches!(c, '%' | '_')) {
        return false;
    }
    s.contains(['%', '_']) || s.parse::<u16>().is_ok_and(|p| p > 0)
}

fn like(pattern: &[u8], text: &[u8]) -> bool {
    match pattern.split_first() {
        None => text.is_empty(),
        Some((b'%', rest)) => (0..=text.len()).any(|i| like(rest, &text[i..])),
        Some((p, rest)) => text.split_first().is_some_and(|(t, tail)| (*p == b'_' || p == t) && like(rest, tail)),
    }
}

fn port_matches(pattern: &str, port: u16) -> bool {
    // "%%" means the same as "%": collapsing it keeps the matching cheap for any input
    let mut p = pattern.as_bytes().to_vec();
    p.dedup_by(|a, b| *a == b'%' && *b == b'%');
    like(&p, port.to_string().as_bytes())
}

// ---------------------------------------------------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------------------------------------------------

fn show(scope: Option<Scope>) {
    let (sockets, all_users) = load_sockets();
    let all = group(sockets);
    let elsewhere = all.iter().filter(|r| r.scope == Scope::Interface).count();
    let rows: Vec<Row> = all.into_iter().filter(|r| scope.is_none_or(|s| r.scope == s)).collect();
    let kind = scope.map(|s| format!("{} ", s.label())).unwrap_or_default();

    if rows.is_empty() {
        util::print(format!("no {}port is listening", kind));
    }
    print_rows(rows, all_users);
    if scope == Some(Scope::Public) && elsewhere > 0 {
        note(&format!("{} more on one address of this machine only (LAN, VPN, Docker, …): sq port show", elsewhere));
    }
}

fn search(pattern: &str) {
    let (sockets, all_users) = load_sockets();
    let rows: Vec<Row> = group(sockets).into_iter().filter(|r| port_matches(pattern, r.port)).collect();
    if rows.is_empty() {
        eprintln!("no listening port matches {}", pattern);
        if !pattern.contains('%') {
            note(&format!("ports that start with it: sq port {}%", pattern));
        }
        other_users_note(&rows, all_users);
        std::process::exit(1);
    }
    print_rows(rows, all_users);
}

fn print_rows(mut rows: Vec<Row>, all_users: bool) {
    if !rows.is_empty() {
        locate(&mut rows);
        let use_color = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
        util::print(render(&rows, use_color));
    }
    other_users_note(&rows, all_users);
}

/// Hints go to stderr, so the table can be piped.
fn note(text: &str) {
    let use_color = std::io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    eprintln!("{}", if use_color { color::gray(text) } else { text.to_string() });
}

fn other_users_note(rows: &[Row], all_users: bool) {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    if !all_users {
        note("only ports of your own processes are listed; for every user: sudo sq port …");
        return;
    }
    let hidden = rows.iter().filter(|r| r.pids.is_empty()).count();
    if hidden > 0 {
        note(&format!("PID \"-\" ({}): another user's process, only root can see it: sudo sq port …", hidden));
    }
}

fn render(rows: &[Row], use_color: bool) -> String {
    let paint = |f: fn(&str) -> String, s: &str| if use_color { f(s) } else { s.to_string() };
    let or_dash = |s: &str| if s.is_empty() { "-".to_string() } else { s.to_string() };

    let items: Vec<Vec<String>> = rows
        .iter()
        .map(|r| {
            let scope_color = match r.scope {
                Scope::Local => color::green,
                Scope::Public => color::yellow,
                Scope::Interface => color::gray,
            };
            let pid = match r.pids[..] {
                [] => "-".to_string(),
                [pid] => pid.to_string(),
                [pid, ref more @ ..] => format!("{} +{}", pid, more.len()),
            };
            vec![
                paint(scope_color, r.scope.label()),
                paint(color::cyan, &r.port.to_string()),
                r.proto.clone(),
                r.addrs.join(" "),
                paint(color::bold_green, &or_dash(&r.process)),
                pid,
                or_dash(&r.user),
                or_dash(&r.location),
            ]
        })
        .collect();
    util::table_print(&["SCOPE", "PORT", "PROTO", "ADDRESS", "PROCESS", "PID", "USER", "LOCATION"], &items)
}

/// Merge the sockets of one process on one port (IPv4 + IPv6, worker processes), sorted by scope, then port.
fn group(sockets: Vec<Socket>) -> Vec<Row> {
    let mut rows: BTreeMap<(Scope, u16, String, String, String, String), Row> = BTreeMap::new();
    for s in sockets {
        let scope = Scope::of(&s.addr);
        let process = s.procs.first().map(|p| p.name.clone()).unwrap_or_default();
        let key = (scope, s.port, s.proto.clone(), process.clone(), s.user.clone(), s.unit.clone());
        let row = rows.entry(key).or_insert_with(|| Row {
            scope,
            port: s.port,
            proto: s.proto,
            addrs: Vec::new(),
            process,
            pids: Vec::new(),
            user: s.user,
            unit: s.unit,
            location: String::new(),
        });
        if !row.addrs.contains(&s.addr) {
            row.addrs.push(s.addr);
        }
        row.pids.extend(s.procs.iter().map(|p| p.pid));
        row.pids.sort_unstable();
        row.pids.dedup();
    }
    rows.into_values().collect()
}

// ---------------------------------------------------------------------------------------------------------------------
// Listening sockets: `ss` on Linux, `lsof` on macOS (and on a Linux without ss)
// ---------------------------------------------------------------------------------------------------------------------

/// Stdout of a helper command, without its errors. None: not installed, or it took too long.
fn capture(bin: &str, args: &[&str]) -> Option<String> {
    let mut command = Command::new(bin);
    command.args(args).env("LC_ALL", "C").stdin(Stdio::null()).stderr(Stdio::null());
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(command.output());
    });
    let output = rx.recv_timeout(HELPER_TIMEOUT).ok()?.ok()?;
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// The sockets, and whether those of other users are included when sq isn't root (`ss`: yes, `lsof`: no).
fn load_sockets() -> (Vec<Socket>, bool) {
    if cfg!(target_os = "linux")
        && let Some(out) = capture("ss", &["-tulnpeH"])
    {
        let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
        return (parse_ss(&out, &user_names(&passwd)), true);
    }
    // two calls: with -sTCP:LISTEN, lsof leaves every UDP socket out. +c 0: the full process name, not 9 characters
    let list = |filter: &[&str]| capture("lsof", &[&["-nP", "+c", "0", "-F", "pcLtPn"], filter].concat());
    match (list(&["-iTCP", "-sTCP:LISTEN"]), list(&["-iUDP"])) {
        (Some(tcp), Some(udp)) => (parse_lsof(&(tcp + &udp)), false),
        _ => {
            eprintln!("port: {} not found, or it did not answer", if cfg!(target_os = "linux") { "ss (iproute2) or lsof" } else { "lsof" });
            std::process::exit(1);
        }
    }
}

fn clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

fn user_names(passwd: &str) -> HashMap<String, String> {
    passwd
        .lines()
        .filter_map(|l| {
            let mut cols = l.split(':');
            let name = cols.next()?;
            Some((cols.nth(1)?.to_string(), name.to_string()))
        })
        .collect()
}

/// `tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3)) uid:0 ino:1 sk:2 cgroup:/system.slice/ssh.service <->`
fn parse_ss(out: &str, users: &HashMap<String, String>) -> Vec<Socket> {
    let mut list = Vec::new();
    for line in out.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        let [proto @ ("tcp" | "udp"), _, _, _, local, ..] = cols[..] else {
            continue;
        };
        let Some((addr, port)) = local.rsplit_once(':') else {
            continue;
        };
        let Ok(port) = port.parse::<u16>() else {
            continue;
        };

        let mut procs: Vec<Proc> = Vec::new();
        for (name, pid) in util::ss_users(line) {
            if !procs.iter().any(|p| p.pid == pid) {
                procs.push(Proc { pid, name: clean(name) });
            }
        }

        let field = |key: &str| cols[5..].iter().rev().find_map(|c| c.strip_prefix(key));
        // ss leaves uid out for root
        let user = match field("uid:") {
            Some(uid) => users.get(uid).cloned().unwrap_or_else(|| uid.to_string()),
            None if field("ino:").is_some() => "root".to_string(),
            None => String::new(),
        };
        let unit = field("cgroup:").and_then(|path| path.rsplit('/').next()).unwrap_or("");
        list.push(Socket { proto: proto.to_string(), addr: clean(addr), port, procs, user, unit: clean(unit) });
    }
    list
}

/// `lsof -F pcLtPn`: one field per line, `p` starts a process and `f` one of its files.
fn parse_lsof(out: &str) -> Vec<Socket> {
    let mut list = Vec::new();
    let (mut pid, mut name, mut user) = (0u32, String::new(), String::new());
    let (mut ipv6, mut proto) = (false, String::new());
    for line in out.lines() {
        let Some(tag) = line.chars().next() else {
            continue;
        };
        let value = &line[tag.len_utf8()..];
        match tag {
            'p' => (pid, name, user) = (value.parse().unwrap_or(0), String::new(), String::new()),
            'c' => name = clean(&value.replace("\\x20", " ")),
            'L' => user = clean(value),
            'f' => (ipv6, proto) = (false, String::new()),
            't' => ipv6 = value == "IPv6",
            'P' => proto = value.to_lowercase(),
            // a connected UDP socket (`a->b`) is a client, `*:*` has no port yet
            'n' if pid > 0 && !value.contains("->") && matches!(proto.as_str(), "tcp" | "udp") => {
                let Some((addr, port)) = value.rsplit_once(':') else {
                    continue;
                };
                let Ok(port) = port.parse::<u16>() else {
                    continue;
                };
                let addr = match (addr, ipv6) {
                    ("*", false) => "0.0.0.0".to_string(),
                    ("*", true) => "[::]".to_string(),
                    _ => clean(addr),
                };
                let procs = vec![Proc { pid, name: name.clone() }];
                list.push(Socket { proto: proto.clone(), addr, port, procs, user: user.clone(), unit: String::new() });
            }
            _ => {}
        }
    }
    list
}

// ---------------------------------------------------------------------------------------------------------------------
// Where each process lives: its container, executable, or systemd unit
// ---------------------------------------------------------------------------------------------------------------------

fn locate(rows: &mut [Row]) {
    let pids: Vec<u32> = rows.iter().filter_map(|r| r.pids.first().copied()).collect();
    let files = process_files(&pids);
    for row in rows.iter_mut() {
        if let Some((exe, cwd)) = row.pids.first().and_then(|pid| files.get(pid)) {
            row.process = full_name(&row.process, exe);
            row.location = describe_files(exe, cwd, std::env::var("HOME").ok().as_deref());
        }
    }

    if rows.iter().any(may_be_container) {
        let format = "{{.Names}}\t{{.Image}}\t{{.Ports}}";
        let published = capture("docker", &["ps", "--format", format]).map(|out| parse_published(&out)).unwrap_or_default();
        name_containers(rows, &published);
    }

    let mut units: Vec<&str> = rows.iter().filter(|r| r.process.is_empty()).map(|r| r.unit.as_str()).collect();
    units.retain(|u| u.ends_with(".service") && !u.starts_with('-'));
    units.sort_unstable();
    units.dedup();
    let paths = if units.is_empty() {
        HashMap::new()
    } else {
        capture("systemctl", &[&["show", "-p", "Id", "-p", "ExecStart", "--"], &units[..]].concat())
            .map(|out| parse_exec_start(&out))
            .unwrap_or_default()
    };
    for row in rows.iter_mut().filter(|r| r.process.is_empty()) {
        row.location = paths.get(&row.unit).cloned().unwrap_or_default();
        row.process = row.unit.clone();
    }
}

/// Executable and working directory per PID, empty when not readable.
fn process_files(pids: &[u32]) -> HashMap<u32, (String, String)> {
    if pids.is_empty() {
        return HashMap::new();
    }
    if Path::new("/proc/self/exe").exists() {
        let link = |pid: &u32, name: &str| {
            std::fs::read_link(format!("/proc/{}/{}", pid, name)).map(|p| clean(&p.to_string_lossy())).unwrap_or_default()
        };
        return pids.iter().map(|pid| (*pid, (link(pid, "exe"), link(pid, "cwd")))).collect();
    }
    asked_process_files(pids)
}

/// Without `/proc`, as on macOS: from `ps` and `lsof`.
fn asked_process_files(pids: &[u32]) -> HashMap<u32, (String, String)> {
    let list = pids.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",");
    // one -o for each column: with a list, some systems take the rest of it for a header text
    let exes = capture("ps", &["-ww", "-o", "pid=", "-o", "comm=", "-p", &list]).unwrap_or_default();
    let cwds = capture("lsof", &["-a", "-d", "cwd", "-p", &list, "-F", "pn"]).unwrap_or_default();
    parse_process_files(&exes, &cwds)
}

/// macOS: `ps -o comm=` prints the program the way it was started, an app with its full path, and `lsof -d cwd -F pn` the
/// working directory.
fn parse_process_files(ps: &str, lsof: &str) -> HashMap<u32, (String, String)> {
    let mut files: HashMap<u32, (String, String)> = HashMap::new();
    for line in ps.lines() {
        if let Some((pid, exe)) = line.trim().split_once(' ')
            && let Ok(pid) = pid.parse()
        {
            files.entry(pid).or_default().0 = clean(exe.trim());
        }
    }
    let mut pid = 0;
    for line in lsof.lines() {
        if let Some(p) = line.strip_prefix('p') {
            pid = p.parse().unwrap_or(0);
        } else if let Some(dir) = line.strip_prefix('n')
            && dir.starts_with('/')
        {
            files.entry(pid).or_default().1 = clean(dir);
        }
    }
    files
}

/// Linux keeps only the first 15 characters of a process name: complete it from the executable.
fn full_name(name: &str, exe: &str) -> String {
    let exe = exe.strip_suffix(" (deleted)").unwrap_or(exe);
    let file = exe.rsplit('/').next().unwrap_or("");
    if name.is_empty() || (name.len() == 15 && file.starts_with(name)) { file.to_string() } else { name.to_string() }
}

/// `/usr/bin/node (in ~/app)`: the working directory tells apart programs run by the same interpreter.
fn describe_files(exe: &str, cwd: &str, home: Option<&str>) -> String {
    let short = |path: &str| match home.filter(|h| h.len() > 1).and_then(|h| path.strip_prefix(h)) {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => format!("~{}", rest),
        _ => path.to_string(),
    };
    let exe_dir = exe.rsplit_once('/').map_or("", |(dir, _)| dir);
    match (exe, cwd) {
        (_, "" | "/") => short(exe),
        ("", _) => format!("in {}", short(cwd)),
        _ if cwd == exe_dir => short(exe),
        _ => format!("{} (in {})", short(exe), short(cwd)),
    }
}

/// Published container ports are held by a helper of Docker, which another user (root) may own.
fn may_be_container(row: &Row) -> bool {
    let name = row.process.to_lowercase();
    name.is_empty() || ["docker", "orbstack", "limactl"].iter().any(|h| name.contains(h))
}

fn name_containers(rows: &mut [Row], published: &[Published]) {
    for row in rows.iter_mut().filter(|r| may_be_container(r)) {
        let hit = published.iter().find(|p| p.scope == row.scope && p.proto == row.proto && (p.host.0..=p.host.1).contains(&row.port));
        if let Some(p) = hit {
            row.process = p.container.clone();
            row.location = format!("docker container, image {}, container port {}", p.image, p.target + (row.port - p.host.0));
        }
    }
}

/// `name\timage\t0.0.0.0:8080->80/tcp, [::]:8080->80/tcp, 127.0.0.1:6000-6001->6000-6001/udp`
fn parse_published(out: &str) -> Vec<Published> {
    let range = |s: &str| -> Option<(u16, u16)> {
        let (from, to) = s.split_once('-').unwrap_or((s, s));
        Some((from.parse().ok()?, to.parse().ok()?))
    };
    let mut list = Vec::new();
    for line in out.lines() {
        let mut cols = line.split('\t');
        let (Some(container), Some(image), Some(ports)) = (cols.next(), cols.next(), cols.next()) else {
            continue;
        };
        for item in ports.split(", ") {
            if let Some((host, target)) = item.split_once("->")
                && let Some((addr, host)) = host.rsplit_once(':')
                && let Some((target, proto)) = target.split_once('/')
                && let (Some(host), Some((first, last))) = (range(host), range(target))
                && host.1.checked_sub(host.0) == last.checked_sub(first)
            {
                list.push(Published {
                    container: clean(container),
                    image: clean(image),
                    scope: Scope::of(addr),
                    proto: proto.to_string(),
                    host,
                    target: first,
                });
            }
        }
    }
    list
}

/// `systemctl show -p Id -p ExecStart a b`: unit name → path of the program it starts.
fn parse_exec_start(out: &str) -> HashMap<String, String> {
    let mut paths = HashMap::new();
    for block in out.split("\n\n") {
        let id = block.lines().find_map(|l| l.strip_prefix("Id="));
        let path = block.lines().find_map(|l| l.strip_prefix("ExecStart=")?.split_once("path=")?.1.split(" ;").next());
        if let (Some(id), Some(path)) = (id, path) {
            paths.insert(id.to_string(), clean(path));
        }
    }
    paths
}

fn print_help() {
    let commands = color::bold_green("commands:");
    let columns = color::bold_green("columns:");
    let examples = color::bold_green("examples:");
    util::print(format!(
        r#"
info : show the ports that are listening on this machine, and which process holds them
usage: sq port <command>

{commands}
  show          every listening port: local, public and interface
  show local    only this machine can reach them (127.0.0.1, ::1)
  show public   bound to every address (0.0.0.0, ::)
  <number>      search a port; % matches any digits and _ one digit, like SQL LIKE
  -h, --help    show this help message

{columns}
  SCOPE         local, public, or interface (one address only: LAN, VPN, Docker bridge, …)
  PROCESS       process name, docker container, or systemd service
  LOCATION      its executable (and the directory it runs in), or the container's image

{examples}
  sq port show           list all ports
  sq port show public    list the ports open on every address
  sq port 15683          who uses port 15683 (exit code 1: nobody)
  sq port 1568%          ports that start with 1568
  sq port %80            ports that end with 80
  sudo sq port show      also see the processes of other users"#
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    const SS: &str = concat!(
        "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* ino:1 sk:2f cgroup:/system.slice/ssh.service <-> \n",
        "tcp LISTEN 0 128 [::]:22 [::]:* ino:2 sk:36 cgroup:/system.slice/ssh.service v6only:1 <-> \n",
        "tcp LISTEN 0 511 127.0.0.1:3773 0.0.0.0:* users:((\"my app\",pid=1346,fd=26),(\"my app\",pid=1347,fd=26)) uid:1000 ino:3 sk:31 cgroup:/user.slice/t3.service <->\n",
        "tcp LISTEN 0 4096 100.101.102.103%tailscale0:443 0.0.0.0:* ino:4 sk:2e cgroup:/system.slice/tailscaled.service <-> \n",
        "tcp LISTEN 0 4096 *:20201 *:* uid:4242 ino:5 sk:37 cgroup:/system.slice/x.service v6only:0 <-> \n",
        "udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* uid:989 ino:6 sk:13 cgroup:/system.slice/systemd-resolved.service <-> \n",
        "Netid State garbage\n",
    );

    fn sockets() -> Vec<Socket> {
        parse_ss(SS, &user_names("root:x:0:0::/root:/bin/sh\nandy:x:1000:1000::/home/andy:/bin/sh\nresolve:x:989:989::/:/bin/false\n"))
    }

    #[test]
    fn test_scope() {
        for a in ["127.0.0.1", "127.0.0.53%lo", "[::1]", "::1", "[::ffff:127.0.0.1]"] {
            assert_eq!(Scope::of(a), Scope::Local, "{}", a);
        }
        for a in ["0.0.0.0", "*", "[::]", "::", "", "[::ffff:0.0.0.0]"] {
            assert_eq!(Scope::of(a), Scope::Public, "{}", a);
        }
        for a in ["10.0.0.5%ens3", "[fe80::1]%eth0", "172.17.0.1"] {
            assert_eq!(Scope::of(a), Scope::Interface, "{}", a);
        }
    }

    #[test]
    fn test_patterns() {
        assert!(["80", "1568%", "%80", "15_83", "%"].iter().all(|p| is_pattern(p)));
        assert!(!["", "0", "65536", "80a", "-80", "show"].iter().any(|p| is_pattern(p)));

        assert!(port_matches("1568%", 1568) && port_matches("1568%", 15683) && !port_matches("1568%", 11568));
        assert!(port_matches("80", 80) && !port_matches("80", 8080) && !port_matches("80", 180));
        assert!(port_matches("%80", 8080) && !port_matches("%80", 8081));
        assert!(port_matches("%56%", 15683) && port_matches("1_683", 15683) && !port_matches("1_683", 1683));
        assert!(!port_matches(&"%".repeat(5000).replace("%%", "%%9"), 12345));
    }

    #[test]
    fn test_parse_ss() {
        let s = sockets();
        assert_eq!(s.len(), 6);
        assert_eq!((s[0].port, s[0].user.as_str(), s[0].unit.as_str()), (22, "root", "ssh.service"));
        assert!(s[0].procs.is_empty());
        let app = |pid| Proc { pid, name: "my app".into() };
        assert_eq!((s[2].procs.clone(), s[2].user.as_str()), (vec![app(1346), app(1347)], "andy"));
        assert_eq!(s[4].user, "4242", "a uid without a name stays a number");
    }

    #[test]
    fn test_group_and_render() {
        let mut rows = group(sockets());
        let order: Vec<(Scope, u16)> = rows.iter().map(|r| (r.scope, r.port)).collect();
        assert_eq!(
            order,
            vec![(Scope::Local, 53), (Scope::Local, 3773), (Scope::Public, 22), (Scope::Public, 20201), (Scope::Interface, 443)]
        );
        assert_eq!(rows[2].addrs, vec!["0.0.0.0", "[::]"], "IPv4 and IPv6 are one row");
        rows[1].location = "/usr/bin/node".into();
        let out = render(&rows, false);
        let line = out.lines().nth(2).unwrap();
        assert_eq!(
            line.split_whitespace().collect::<Vec<_>>(),
            vec!["local", "3773", "tcp", "127.0.0.1", "my", "app", "1346", "+1", "andy", "/usr/bin/node"]
        );
        assert!(!out.contains('\x1b') && render(&rows, true).contains('\x1b'));
    }

    #[test]
    fn test_parse_lsof() {
        let out = "p501\ncOrbStack\\x20Helper\nLandy\nf12\ntIPv4\nPTCP\nn*:8080\nf13\ntIPv6\nPTCP\nn*:8080\nf14\ntIPv6\nPTCP\nn[::1]:5432\n\
                   p502\ncnode\nLandy\nf3\ntIPv4\nPUDP\nn*:*\nf4\ntIPv4\nPUDP\nn10.0.0.2:5000->1.1.1.1:443\nf5\ntIPv4\nPUDP\nn*:5353\n";
        let rows = group(parse_lsof(out));
        let got: Vec<(Scope, u16, &str, String)> = rows.iter().map(|r| (r.scope, r.port, r.process.as_str(), r.addrs.join(" "))).collect();
        assert_eq!(
            got,
            vec![
                (Scope::Local, 5432, "OrbStack Helper", "[::1]".to_string()),
                (Scope::Public, 5353, "node", "0.0.0.0".to_string()),
                (Scope::Public, 8080, "OrbStack Helper", "0.0.0.0 [::]".to_string()),
            ]
        );
        assert_eq!((rows[2].pids.clone(), rows[2].user.as_str()), (vec![501], "andy"));
    }

    #[test]
    fn test_process_files() {
        let ps = "  501 /Applications/My App.app/Contents/MacOS/My App\n 1346 node\n";
        let files = parse_process_files(ps, "p501\nfcwd\nn/\np1346\nfcwd\nn/Users/andy/app\n");
        assert_eq!(files[&501], ("/Applications/My App.app/Contents/MacOS/My App".to_string(), "/".to_string()));
        assert_eq!(files[&1346], ("node".to_string(), "/Users/andy/app".to_string()));

        let home = Some("/home/andy");
        assert_eq!(describe_files("/usr/bin/node", "/home/andy/app", home), "/usr/bin/node (in ~/app)");
        assert_eq!(describe_files("/home/andy/app/server", "/home/andy/app", home), "~/app/server");
        assert_eq!(describe_files("/home/andyx/server", "/", home), "/home/andyx/server");
        assert_eq!(describe_files("", "/home/andy", home), "in ~");
        assert_eq!(describe_files("", "", home), "");

        // the real `ps`: every system has it, and prints at least the first letters of the name of this test program
        let me = std::process::id();
        let exe = asked_process_files(&[me]).remove(&me).unwrap_or_default().0;
        let name: String = std::env::current_exe().unwrap().file_name().unwrap().to_string_lossy().chars().take(8).collect();
        assert!(exe.rsplit('/').next().unwrap().starts_with(&name), "{:?} is not {}", exe, name);

        assert_eq!(full_name("partner-dashboa", "/srv/partner-dashboard (deleted)"), "partner-dashboard");
        assert_eq!(full_name("MainThread", "/usr/bin/python3"), "MainThread");
    }

    #[test]
    fn test_containers_and_units() {
        let ps = "web\tnginx:1.27\t0.0.0.0:22->80/tcp, [::]:22->80/tcp\nrange\tapp\t127.0.0.1:6000-6002->7000-7002/udp, 9000/tcp\n";
        let published = parse_published(ps);
        assert_eq!(published.len(), 3);
        let mut rows = group(vec![
            Socket {
                proto: "tcp".into(),
                addr: "0.0.0.0".into(),
                port: 22,
                procs: vec![],
                user: "root".into(),
                unit: "docker.service".into(),
            },
            Socket {
                proto: "udp".into(),
                addr: "127.0.0.1".into(),
                port: 6001,
                procs: vec![Proc { pid: 9, name: "docker-proxy".into() }],
                user: "root".into(),
                unit: String::new(),
            },
            Socket {
                proto: "tcp".into(),
                addr: "127.0.0.1".into(),
                port: 22,
                procs: vec![],
                user: "root".into(),
                unit: "ssh.service".into(),
            },
        ]);
        name_containers(&mut rows, &published);
        let row = |scope, port| rows.iter().find(|r| r.scope == scope && r.port == port).unwrap();
        assert_eq!(row(Scope::Public, 22).process, "web");
        assert_eq!(row(Scope::Local, 6001).location, "docker container, image app, container port 7001");
        assert_eq!(row(Scope::Local, 22).process, "", "same port, but not the address the container publishes");

        let show = "ExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D ; pid=0 }\nId=ssh.service\n\nId=gone.service\n";
        assert_eq!(parse_exec_start(show), HashMap::from([("ssh.service".to_string(), "/usr/sbin/sshd".to_string())]));
    }
}

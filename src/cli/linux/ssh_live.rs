/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! What the SSH servers of this machine really do, next to what sshd's files say. The two differ after an edit without
//! a reload, with options on sshd's command line, next to a second SSH server, and when sshd is stopped.

use super::firewall::Listener;
use super::sys;
use crate::util;
use std::collections::BTreeMap;
use std::path::Path;

// ---------------------------------------------------------------------------------------------------------------------
// Ways to log in
// ---------------------------------------------------------------------------------------------------------------------

/// The ways to log in with these settings: each is a list of steps that all have to pass. `methods` is
/// `AuthenticationMethods`: lists separated by spaces, the steps of a list by commas; a list with a step that is switched
/// off can never be completed.
pub fn ways_in(methods: &str, password: bool, kbd: bool, pubkey: bool) -> Vec<Vec<String>> {
    let on = |step: &str| match step.split(':').next().unwrap_or(step) {
        "publickey" => pubkey,
        "password" => password,
        "keyboard-interactive" => kbd,
        _ => true, // hostbased, gssapi-with-mic: not judged here
    };
    if methods.trim().is_empty() || methods.trim() == "any" {
        return ["publickey", "password", "keyboard-interactive"].into_iter().filter(|m| on(m)).map(|m| vec![m.to_string()]).collect();
    }
    methods
        .split_whitespace()
        .map(|list| list.split(',').map(String::from).collect::<Vec<_>>())
        .filter(|steps| steps.iter().all(|s| on(s)))
        .collect()
}

/// The method names an SSH server offers a client that has proven nothing yet: the first step of each way.
pub fn first_steps(ways: &[Vec<String>]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for step in ways.iter().filter_map(|w| w.first()) {
        let name = step.split(':').next().unwrap_or(step).to_string();
        if !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

/// A password (or whatever PAM asks for) is all this step needs.
pub fn is_password_step(step: &str) -> bool {
    matches!(step.split(':').next(), Some("password" | "keyboard-interactive"))
}

// ---------------------------------------------------------------------------------------------------------------------
// Running servers
// ---------------------------------------------------------------------------------------------------------------------

/// An SSH server that waits for logins.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Server {
    /// `sshd`, `dropbear`
    pub name: String,
    pub pid: u32,
    pub command: String,
    /// Address as `ss` prints it, and port.
    pub listens: Vec<(String, u16)>,
    /// The login methods it offers to anyone who asks; `none` when it lets people in without any proof. `None`: it did
    /// not answer, or was not asked.
    pub offers: Option<Vec<String>>,
}

impl Server {
    /// Ports other machines can reach.
    pub fn public_ports(&self) -> Vec<u16> {
        let mut out: Vec<u16> = Vec::new();
        for (addr, port) in &self.listens {
            if (Listener { addr: addr.clone(), ..Default::default() }).is_public() && !out.contains(port) {
                out.push(*port);
            }
        }
        out
    }
}

/// `sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups` → `/usr/sbin/sshd -D`. `None` for the process of a login
/// session (`sshd: andy@pts/0`): that one holds ports too when the session forwards some (`ssh -R`, X11).
pub fn daemon_command(cmdline: &str) -> Option<String> {
    let text = cmdline.replace('\0', " ");
    let text = text.trim();
    if let Some((head, _)) = text.split_once(" [listener]") {
        return Some(head.strip_prefix("sshd: ").unwrap_or(head).to_string());
    }
    let program = text.split_whitespace().next()?;
    matches!(program.rsplit('/').next(), Some("sshd" | "dropbear")).then(|| text.to_string())
}

/// The SSH servers among the listening programs. `cmdline` reads `/proc/<pid>/cmdline`, `owner` the account that started
/// the program (`None`: it is gone).
pub fn find_servers(listeners: &[Listener], cmdline: &dyn Fn(u32) -> Option<String>, owner: &dyn Fn(u32) -> Option<u32>) -> Vec<Server> {
    let mut out: Vec<Server> = Vec::new();
    for l in listeners.iter().filter(|l| l.proto == "tcp" && matches!(l.process.as_str(), "sshd" | "dropbear")) {
        if let Some(s) = out.iter_mut().find(|s| s.pid == l.pid) {
            s.listens.push((l.addr.clone(), l.port));
            continue;
        }
        // Any account can call its own program `sshd`. An SSH server that lets others in has to be root's; one of an
        // ordinary account is a listener like any other, and its port is not opened as "SSH".
        if owner(l.pid) != Some(0) {
            continue;
        }
        let command = match cmdline(l.pid) {
            Some(text) => match daemon_command(&text) {
                Some(c) => util::printable(&c, 200),
                None => continue,
            },
            None => l.process.clone(),
        };
        out.push(Server { name: l.process.clone(), pid: l.pid, command, listens: vec![(l.addr.clone(), l.port)], offers: None });
    }
    out
}

fn read_cmdline(pid: u32) -> Option<String> {
    let raw = std::fs::read(format!("/proc/{}/cmdline", pid)).ok()?;
    Some(String::from_utf8_lossy(&raw).to_string()).filter(|s| !s.is_empty())
}

/// The account that started a process (not the one of a set-user-ID program). As root where `/proc` is mounted with
/// `hidepid`.
fn read_owner(pid: u32) -> Option<u32> {
    let path = format!("/proc/{}/status", pid);
    let status = std::fs::read_to_string(&path).ok().or_else(|| sys::exec_root_noninteractive(&format!("cat {} 2>/dev/null", path)))?;
    status.lines().find_map(|l| l.strip_prefix("Uid:")?.split_whitespace().next()?.parse().ok())
}

pub fn running_servers(listeners: &[Listener]) -> Vec<Server> {
    find_servers(listeners, &read_cmdline, &read_owner)
}

/// Where to ask a server: on this machine itself when it listens everywhere, else on its own address.
pub fn probe_address(listens: &[(String, u16)]) -> Option<(String, u16)> {
    let bare = |a: &str| a.trim_matches(|c| c == '[' || c == ']').to_string();
    let at = |want: &[&str]| listens.iter().find(|(a, _)| want.contains(&bare(a).as_str())).map(|(_, p)| *p);
    if let Some(port) = at(&["0.0.0.0", "*"]) {
        return Some(("127.0.0.1".to_string(), port));
    }
    if let Some(port) = at(&["::"]) {
        return Some(("::1".to_string(), port));
    }
    listens.first().map(|(a, p)| (bare(a), *p))
}

/// What `ssh` says when it is refused: `andy@127.0.0.1: Permission denied (publickey,password).` → the methods.
pub fn parse_offer(is_err: bool, out: &str) -> Option<Vec<String>> {
    if !is_err {
        return Some(vec!["none".to_string()]);
    }
    let (_, rest) = out.rsplit_once("Permission denied (")?;
    Some(rest.split(')').next()?.split(',').map(|m| m.trim().to_string()).filter(|m| !m.is_empty()).collect())
}

/// Ask an SSH server which login methods it accepts from `user`: a client without key, agent or password is refused with
/// the list. Nothing is remembered and none of the caller's ssh settings are used.
pub fn probe(addr: &str, port: u16, user: &str) -> Option<Vec<String>> {
    if user.is_empty() || !sys::command_exists("ssh") {
        return None;
    }
    let options = [
        "BatchMode=yes",
        "PreferredAuthentications=none",
        "ConnectTimeout=3",
        "ControlMaster=no",
        "ControlPath=none",
        "IdentityAgent=none",
        "StrictHostKeyChecking=no",
        "UserKnownHostsFile=/dev/null",
        "GlobalKnownHostsFile=/dev/null",
        "LogLevel=ERROR",
    ]
    .map(|o| format!("-o {}", o))
    .join(" ");
    let q = util::shell_single_quote;
    let cmd = format!("timeout 10 ssh -F /dev/null -T {} -p {} -l {} -- {} true </dev/null 2>&1", options, port, q(user), q(addr));
    let (is_err, out) = util::exec(&cmd, false, false);
    parse_offer(is_err, &out)
}

// ---------------------------------------------------------------------------------------------------------------------
// The ssh service
// ---------------------------------------------------------------------------------------------------------------------

/// What systemd knows about the ssh service.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Service {
    /// 0 when it is not running.
    pub main_pid: u32,
    /// Options on sshd's command line (`-p 2222`, `-o PasswordAuthentication=yes`): they win over every file.
    pub options: Vec<String>,
    /// Seconds after boot at which sshd last read its files: when it was started, or its last `systemctl reload`.
    pub loaded_at: Option<i64>,
}

/// The words of `SSHD_OPTS="-p 2222 -o Foo=bar"` in /etc/default/ssh.
pub fn default_options(content: &str) -> Vec<String> {
    content
        .lines()
        .filter_map(|l| l.trim().strip_prefix("SSHD_OPTS="))
        .next_back()
        .map(|v| v.trim().trim_matches(['"', '\'']).split_whitespace().map(String::from).collect())
        .unwrap_or_default()
}

/// The options sshd is started with that decide settings: `-o Key=value`, `-p port`, `-f file`, `-4`, `-6`. The command
/// line is `argv[]=…` of `systemctl show -p ExecStart`, where `$SSHD_OPTS` stands for the words of /etc/default/ssh.
pub fn parse_options(exec_start: &str, defaults: &[String]) -> Vec<String> {
    let Some(argv) = exec_start.split("argv[]=").nth(1).and_then(|r| r.split(" ; ").next()) else {
        return Vec::new();
    };
    let words = argv.split_whitespace().flat_map(|w| match w {
        "$SSHD_OPTS" | "${SSHD_OPTS}" => defaults.to_vec(),
        w => vec![w.to_string()],
    });
    options_among(words)
}

/// The same of `/usr/sbin/sshd -D -p 2222`.
fn options_among(command: impl Iterator<Item = String>) -> Vec<String> {
    let mut out = Vec::new();
    let mut it = command.skip(1);
    while let Some(w) = it.next() {
        match w.as_str() {
            "-o" | "-p" | "-f" => {
                if let Some(value) = it.next() {
                    out.extend([w, value]);
                }
            }
            // options with a value that decides nothing sq looks at
            "-C" | "-c" | "-E" | "-g" | "-h" | "-u" => {
                it.next();
            }
            "-4" | "-6" => out.push(w),
            w2 if w2.len() > 2 && ["-o", "-p", "-f"].iter().any(|p| w2.starts_with(p)) => {
                let (flag, value) = w2.split_at(2);
                out.extend([flag.to_string(), value.to_string()]);
            }
            _ => {}
        }
    }
    out
}

/// Settings among those options: lowercase keyword → value (`-p` as `port`).
pub fn option_settings(options: &[String]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for pair in options.windows(2) {
        match pair[0].as_str() {
            "-o" => {
                if let Some((k, v)) = pair[1].split_once('=') {
                    out.entry(k.trim().to_ascii_lowercase()).or_insert_with(|| v.trim().to_string());
                }
            }
            "-p" => {
                out.entry("port".to_string()).or_insert_with(|| pair[1].clone());
            }
            _ => {}
        }
    }
    out
}

/// `systemctl show ssh.service -p MainPID -p ExecStart -p ExecMainStartTimestampMonotonic -p StateChangeTimestampMonotonic`.
/// Every start and every reload changes the state, and systemd keeps that time over a `daemon-reload` (the times of the
/// reload commands themselves are lost then).
pub fn parse_service(out: &str, defaults: &[String]) -> Service {
    let value = |key: &str| out.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix('=')).unwrap_or("").trim();
    let seconds = |key: &str| value(key).parse::<i64>().ok().filter(|v| *v > 0).map(|v| v / 1_000_000);
    let main_pid = value("MainPID").parse().unwrap_or(0);
    let loaded_at = seconds("ExecMainStartTimestampMonotonic").max(seconds("StateChangeTimestampMonotonic"));
    Service { main_pid, options: parse_options(value("ExecStart"), defaults), loaded_at: loaded_at.filter(|_| main_pid > 0) }
}

pub fn load_service() -> Service {
    let defaults = default_options(&sys::read_text("/etc/default/ssh").unwrap_or_default());
    let show = |unit: &str| {
        util::exec(
            &format!(
                "systemctl show {} -p LoadState -p MainPID -p ExecStart -p ExecMainStartTimestampMonotonic \
                 -p StateChangeTimestampMonotonic 2>/dev/null",
                unit
            ),
            false,
            false,
        )
        .1
    };
    let out = show("ssh.service");
    let out = if out.contains("LoadState=not-found") { show("sshd.service") } else { out };
    let mut service = parse_service(&out, &defaults);
    if !out.contains("argv[]=") {
        // started by hand, or by what runs a container: the options are on the command line of the one that is there
        let main = split_servers(running_servers(&super::firewall::listening_sockets()), 0).0;
        service.options = main.map(|s| options_among(s.command.split_whitespace().map(String::from))).unwrap_or_default();
    }
    service
}

/// Epoch seconds of the boot (`btime` in /proc/stat).
fn boot_epoch() -> Option<i64> {
    std::fs::read_to_string("/proc/stat").ok()?.lines().find_map(|l| l.strip_prefix("btime ")?.trim().parse().ok())
}

/// `journalctl -o short-unix`: the last time sshd said that it (re)opened its ports or got the reload signal, for a
/// reload that did not go through systemd (`kill -HUP`).
pub fn parse_last_reload(out: &str) -> Option<i64> {
    out.lines()
        .filter(|l| l.contains(": Server listening on ") || l.contains(": Received SIGHUP"))
        .filter_map(|l| l.split(['.', ' ']).next()?.parse().ok())
        .max()
}

/// The ports held for the SSH service now: those of its main process, or with socket activation, before anybody has logged
/// in, the ones of `named` that systemd holds.
pub fn held_ports(main: Option<&Server>, socket_activated: bool, named: &[u16], listeners: &[Listener]) -> Vec<u16> {
    let mut out: Vec<u16> = match main {
        Some(server) => server.listens.iter().map(|(_, port)| *port).collect(),
        None if socket_activated => {
            listeners.iter().filter(|l| l.proto == "tcp" && l.pid == 1 && named.contains(&l.port)).map(|l| l.port).collect()
        }
        None => Vec::new(),
    };
    out.sort_unstable();
    out.dedup();
    out
}

/// The configuration files that changed after sshd last read them.
pub fn changed_files(files: &[String], service: &Service) -> Vec<String> {
    let (Some(boot), Some(loaded)) = (boot_epoch(), service.loaded_at) else {
        return Vec::new();
    };
    let modified = |f: &String| {
        let at = std::fs::metadata(f).ok()?.modified().ok()?;
        Some(at.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs() as i64)
    };
    // two seconds: `sshd` reads the files a moment before systemd notes the time
    let newer = |since: i64| files.iter().filter(|f| modified(f).is_some_and(|m| m > since + 2)).cloned().collect::<Vec<_>>();
    let changed = newer(boot + loaded);
    if changed.is_empty() {
        return changed;
    }
    let journal = sys::read_journal(&format!("-o short-unix -t sshd --since @{}", boot + loaded));
    match journal.and_then(|(out, _)| parse_last_reload(&out)) {
        Some(at) => newer(at),
        None => changed,
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// All of it
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Live {
    pub service: Service,
    /// The sshd whose files this topic reviews.
    pub main: Option<Server>,
    /// Other SSH servers: a second sshd, dropbear.
    pub others: Vec<Server>,
    /// The programs behind the listening ports are known (root), so "no sshd listens" can be said.
    pub programs_known: bool,
    /// What the files say a login from this machine is offered, to compare with `main.offers`.
    pub expected: Option<Vec<String>>,
    /// Files changed after sshd last read them.
    pub changed: Vec<String>,
    /// The ports sshd (or systemd for it, with `ssh.socket`) holds now. Empty: not known.
    pub ports: Vec<u16>,
    /// `ssh.socket` is active, and nobody holds a port for it: systemd drops the old one when it reads its units again after
    /// the port changed, and opens the new one only when the socket is restarted.
    pub no_port: bool,
    /// The ssh service or socket starts at boot; `None` without systemd.
    pub at_boot: Option<bool>,
}

impl Live {
    /// The login methods the running sshd offers although its files say otherwise, and only those that let someone in with
    /// a password or with nothing.
    pub fn unexpected(&self) -> Vec<String> {
        let (Some(offers), Some(expected)) = (self.main.as_ref().and_then(|m| m.offers.as_ref()), &self.expected) else {
            return Vec::new();
        };
        offers.iter().filter(|m| !expected.contains(m) && (m.as_str() == "none" || is_password_step(m))).cloned().collect()
    }

    /// The running sshd works with older settings than the files hold.
    pub fn stale(&self) -> bool {
        !self.changed.is_empty() || !self.unexpected().is_empty()
    }
}

/// The servers that run, split into the one of the ssh service and the others. Without systemd the main one is the sshd
/// that uses the default files.
pub fn split_servers(servers: Vec<Server>, main_pid: u32) -> (Option<Server>, Vec<Server>) {
    let is_main = |s: &Server| {
        if main_pid > 0 { s.pid == main_pid } else { s.name == "sshd" && !s.command.split_whitespace().any(|w| w.starts_with("-f")) }
    };
    let mut main = None;
    let mut others = Vec::new();
    for s in servers {
        if main.is_none() && is_main(&s) { main = Some(s) } else { others.push(s) }
    }
    (main, others)
}

pub fn at_boot() -> Option<bool> {
    Path::new("/run/systemd/system").is_dir().then(|| ["ssh", "sshd", "ssh.socket"].iter().any(|u| sys::unit_enabled(u)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listener(addr: &str, port: u16, process: &str, pid: u32) -> Listener {
        Listener { proto: "tcp".into(), addr: addr.into(), port, process: process.into(), pid }
    }

    fn ways(methods: &str, password: bool, kbd: bool, pubkey: bool) -> Vec<String> {
        ways_in(methods, password, kbd, pubkey).iter().map(|w| w.join("+")).collect()
    }

    #[test]
    fn test_ways_in() {
        assert_eq!(ways("any", true, false, true), ["publickey", "password"]);
        assert_eq!(ways("", false, false, true), ["publickey"]);
        assert!(ways("", false, false, false).is_empty());
        assert_eq!(ways("publickey,password publickey,keyboard-interactive:pam", true, false, true), ["publickey+password"]);
        assert!(ways("publickey,password", false, true, true).is_empty(), "the password step is switched off: nobody gets in");
        assert_eq!(
            first_steps(&ways_in("publickey,password publickey,keyboard-interactive password", true, true, true)),
            ["publickey", "password"]
        );
        assert_eq!(first_steps(&ways_in("keyboard-interactive:pam", true, true, true)), ["keyboard-interactive"]);
    }

    #[test]
    fn test_servers_are_not_login_sessions() {
        assert_eq!(daemon_command("sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups").as_deref(), Some("/usr/sbin/sshd -D"));
        assert_eq!(daemon_command("/usr/sbin/sshd\0-D\0-p\x002222\0").as_deref(), Some("/usr/sbin/sshd -D -p 2222"));
        assert_eq!(daemon_command("sshd: andy@pts/0"), None);
        assert_eq!(daemon_command("sshd: andy [priv]"), None);
        assert_eq!(daemon_command(""), None);

        let list = [
            listener("0.0.0.0", 22, "sshd", 10),
            listener("[::]", 22, "sshd", 10),
            listener("0.0.0.0", 2222, "sshd", 20),
            listener("0.0.0.0", 9000, "sshd", 30), // `ssh -R` with GatewayPorts
            listener("127.0.0.1", 6010, "sshd-session", 31),
            listener("0.0.0.0", 443, "nginx", 40),
        ];
        let cmdline = |pid: u32| match pid {
            10 => Some("sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups".to_string()),
            20 => Some("sshd: /usr/sbin/sshd -f /etc/ssh/other [listener] 1 of 10-100 startups".to_string()),
            30 => Some("sshd: andy@pts/0".to_string()),
            _ => None,
        };
        let servers = find_servers(&list, &cmdline, &|_| Some(0));
        assert_eq!(servers.iter().map(|s| (s.pid, s.public_ports())).collect::<Vec<_>>(), [(10, vec![22]), (20, vec![2222])]);
        // an account's own program of that name is no SSH server of this machine, and one that is gone listens no more
        let own = |pid: u32| match pid {
            10 => Some(0),
            20 => Some(1000),
            _ => None,
        };
        assert_eq!(find_servers(&list, &cmdline, &own).iter().map(|s| s.pid).collect::<Vec<_>>(), [10]);
        let shout = |_: u32| Some("/usr/sbin/sshd\0-D\n\u{1b}[2K  ✓ fine\0".to_string());
        assert_eq!(find_servers(&list[..1], &shout, &|_| Some(0))[0].command, "/usr/sbin/sshd -D  ✓ fine");
        let (main, others) = split_servers(servers.clone(), 10);
        let first = main.as_ref().unwrap();
        assert_eq!((first.pid, others.len(), others[0].command.as_str()), (10, 1, "/usr/sbin/sshd -f /etc/ssh/other"));
        assert_eq!(held_ports(main.as_ref(), false, &[], &list), [22]);
        let systemd = [Listener { pid: 1, ..listener("0.0.0.0", 2200, "systemd", 1) }, listener("0.0.0.0", 9090, "systemd", 1)];
        assert_eq!(held_ports(None, true, &[22, 2200], &systemd), [2200], "nobody has logged in yet");
        assert!(held_ports(None, false, &[22, 2200], &systemd).is_empty());
        // no systemd: the one with the default files
        let (main, others) = split_servers(servers.into_iter().rev().collect(), 0);
        assert_eq!((main.unwrap().pid, others[0].pid), (10, 20));
        assert!(Server { listens: vec![("127.0.0.1".into(), 2222)], ..Default::default() }.public_ports().is_empty());
    }

    #[test]
    fn test_where_to_ask_and_the_answer() {
        let at = |list: &[(&str, u16)]| probe_address(&list.iter().map(|(a, p)| (a.to_string(), *p)).collect::<Vec<_>>());
        assert_eq!(at(&[("[::]", 22), ("0.0.0.0", 22)]), Some(("127.0.0.1".into(), 22)));
        assert_eq!(at(&[("*", 2200)]), Some(("127.0.0.1".into(), 2200)));
        assert_eq!(at(&[("[::]", 22)]), Some(("::1".into(), 22)));
        assert_eq!(at(&[("10.0.0.5", 22), ("[2001:db8::1]", 22)]), Some(("10.0.0.5".into(), 22)));
        assert_eq!(at(&[]), None);

        let denied = "andy@127.0.0.1: Permission denied (publickey,password).\n";
        assert_eq!(parse_offer(true, denied).unwrap(), ["publickey", "password"]);
        assert_eq!(parse_offer(true, "ssh: connect to host 127.0.0.1 port 22: Connection refused\n"), None);
        assert_eq!(parse_offer(false, "").unwrap(), ["none"], "let in without any proof");
    }

    #[test]
    fn test_command_line_options() {
        let defaults = default_options("# comment\nSSHD_OPTS=\n#SSHD_OPTS=-x\nSSHD_OPTS=\"-p 2222 -oPasswordAuthentication=yes\"\n");
        assert_eq!(defaults, ["-p", "2222", "-oPasswordAuthentication=yes"]);
        assert!(default_options("SSHD_OPTS=\n").is_empty());
        let start =
            "{ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D -h /etc/ssh/key -o PermitRootLogin=no $SSHD_OPTS ; ignore_errors=no }";
        let options = parse_options(start, &defaults);
        assert_eq!(options, ["-o", "PermitRootLogin=no", "-p", "2222", "-o", "PasswordAuthentication=yes"]);
        let set = option_settings(&options);
        assert_eq!((set["permitrootlogin"].as_str(), set["passwordauthentication"].as_str(), set["port"].as_str()), ("no", "yes", "2222"));
        assert!(parse_options("{ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D $SSHD_OPTS ; ignore_errors=no }", &[]).is_empty());
        assert!(parse_options("", &defaults).is_empty());
        let by_hand = |command: &str| options_among(command.split_whitespace().map(String::from)).join(" ");
        assert_eq!(
            by_hand("/usr/sbin/sshd -D -e -p 2222 -oPasswordAuthentication=no -E /var/log/x"),
            "-p 2222 -o PasswordAuthentication=no"
        );
        assert_eq!(by_hand("/usr/sbin/sshd -D"), "");

        let show = "MainPID=1865\nExecMainStartTimestampMonotonic=10611783\nStateChangeTimestampMonotonic=99645550\n\
                    ExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D $SSHD_OPTS ; ignore_errors=no }\n";
        let s = parse_service(show, &[]);
        assert_eq!((s.main_pid, s.loaded_at), (1865, Some(99)), "the reload is newer than the start");
        assert_eq!(parse_service("MainPID=0\nStateChangeTimestampMonotonic=99645550\n", &[]).loaded_at, None, "not running");
    }

    #[test]
    fn test_running_settings_differ_from_the_files() {
        let live = |offers: &[&str], expected: &[&str]| Live {
            main: Some(Server { offers: Some(offers.iter().map(|m| m.to_string()).collect()), ..Default::default() }),
            expected: Some(expected.iter().map(|m| m.to_string()).collect()),
            ..Default::default()
        };
        assert_eq!(live(&["publickey", "password"], &["publickey"]).unexpected(), ["password"]);
        assert!(live(&["publickey"], &["publickey", "password"]).unexpected().is_empty(), "stricter than the files: nothing exposed");
        assert!(live(&["publickey", "hostbased"], &["publickey"]).unexpected().is_empty());
        assert!(live(&["none"], &["publickey"]).stale() && !live(&["publickey"], &["publickey"]).stale());
        assert!(!Live::default().stale());
        assert_eq!(
            parse_last_reload(
                "1766566800.123456 host sshd[1]: Server listening on 0.0.0.0 port 22.\n1766566900.5 host sshd[1]: Received SIGHUP; restarting.\n\
                 1766567000.1 host sshd[9]: Accepted publickey for andy from 203.0.113.7 port 5 ssh2\n"
            ),
            Some(1766566900)
        );
    }
}

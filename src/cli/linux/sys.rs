/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Shared host helpers for `sq linux` topics: OS detection, binary lookup (incl. sbin), sudo execution,
//! read-only root access for show/review, root-owned file writes & backups, the lockout-safe auto-revert
//! timer, interactive prompts with hints, action flag parsing, value validation, and review findings.

use crate::{color, util};
use std::collections::HashMap;
use std::io::{self, IsTerminal, Write};
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------------------------------------------------
// OS detection
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct OsRelease {
    pub id: String,
    pub id_like: String,
    pub pretty_name: String,
    pub version_id: String,
    pub version_codename: String,
}

impl OsRelease {
    pub fn is_debian_like(&self) -> bool {
        self.id == "debian" || self.id_like.split_whitespace().any(|w| w == "debian")
    }

    pub fn label(&self) -> String {
        if !self.pretty_name.is_empty() {
            self.pretty_name.clone()
        } else if !self.id.is_empty() {
            self.id.clone()
        } else {
            "unknown linux".to_string()
        }
    }
}

pub fn parse_os_release(content: &str) -> OsRelease {
    let mut os = OsRelease::default();
    for line in content.lines() {
        let Some((key, raw)) = line.trim().split_once('=') else {
            continue;
        };
        let value = raw.trim().trim_matches('"').trim_matches('\'').to_string();
        match key.trim() {
            "ID" => os.id = value,
            "ID_LIKE" => os.id_like = value,
            "PRETTY_NAME" => os.pretty_name = value,
            "VERSION_ID" => os.version_id = value,
            "VERSION_CODENAME" => os.version_codename = value,
            _ => {}
        }
    }
    os
}

pub fn read_os_release() -> OsRelease {
    ["/etc/os-release", "/usr/lib/os-release"]
        .iter()
        .find_map(|p| std::fs::read_to_string(p).ok())
        .map(|c| parse_os_release(&c))
        .unwrap_or_default()
}

pub fn is_linux() -> bool {
    cfg!(target_os = "linux")
}

/// Returns `true` on a real Linux host (warning on non-Debian distros).
/// On other OSes it exits with an error, unless `dry_run` is set: then it returns `false` so the caller can
/// render a preview with default values (useful while developing on macOS).
pub fn require_linux(dry_run: bool) -> bool {
    if is_linux() {
        let os = read_os_release();
        if !os.is_debian_like() {
            eprintln!("{}", color::yellow(&format!("⚠ sq linux is built for Debian/Ubuntu; detected: {}", os.label())));
        }
        return true;
    }

    if dry_run {
        eprintln!("{}", color::gray(&format!("dry run on {}: not a Linux host, previewing with default values", std::env::consts::OS)));
        return false;
    }

    eprintln!("{} this command manages a Linux host (detected: {}).", color::bold_red("sq linux:"), std::env::consts::OS);
    eprintln!("  run it on the Linux server, or add {} to preview update/clean", color::yellow("--dry-run"));
    std::process::exit(1);
}

// ---------------------------------------------------------------------------------------------------------------------
// Binaries & services
// ---------------------------------------------------------------------------------------------------------------------

/// Debian leaves the sbin dirs out of a normal user's PATH, but tools like `sshd`, `ufw` and `sysctl` live there.
const SBIN_DIRS: &[&str] = &["/usr/local/sbin", "/usr/sbin", "/sbin"];

fn is_executable(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        path.metadata().map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0).unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        path.is_file()
    }
}

/// Environment for every command `sq linux` runs (through `util::exec`):
/// - the sbin dirs join PATH: root logged in with a plain `su` has none of them on Debian, and `ufw`, `sysctl`,
///   `mkswap`, `sshd`, `dockerd` live there (under sudo, `secure_path` already covers it);
/// - output that sq reads is the untranslated C text, whatever `LANG` the admin's terminal forwarded over SSH:
///   `ufw status`, `apt-get -s`, `timedatectl` and `systemctl` all translate their output (`LANGUAGE` too, which
///   Python's gettext, and so ufw, reads before `LC_ALL`). Commands shown on the terminal keep the admin's locale.
pub fn init_env() {
    let path = child_path(&std::env::var("PATH").unwrap_or_default());
    let captured =
        vec![("PATH".to_string(), path.clone()), ("LC_ALL".to_string(), "C".to_string()), ("LANGUAGE".to_string(), "C".to_string())];
    util::set_child_env(captured, vec![("PATH".to_string(), path)]);
}

/// `path` with the sbin dirs it lacks appended.
pub fn child_path(path: &str) -> String {
    let mut dirs: Vec<&str> = path.split(':').filter(|d| !d.is_empty()).collect();
    for d in SBIN_DIRS {
        if !dirs.contains(d) {
            dirs.push(d);
        }
    }
    dirs.join(":")
}

/// Full path of `name` from PATH or the sbin dirs.
pub fn find_bin(name: &str) -> Option<String> {
    let path_dirs = std::env::var("PATH").unwrap_or_default();
    path_dirs
        .split(':')
        .filter(|d| !d.is_empty())
        .chain(SBIN_DIRS.iter().copied())
        .map(|d| Path::new(d).join(name))
        .find(|p| is_executable(p))
        .map(|p| p.to_string_lossy().to_string())
}

/// Shell-style glob for one path component: `*`, `?`, `[0-9]`, `[!a]`.
pub fn wildcard_match(pattern: &str, name: &str) -> bool {
    let (p, n): (Vec<char>, Vec<char>) = (pattern.chars().collect(), name.chars().collect());
    let (mut pi, mut ni, mut star, mut mark) = (0usize, 0usize, None::<usize>, 0usize);
    while ni < n.len() {
        let step = match p.get(pi) {
            Some('*') => {
                star = Some(pi);
                mark = ni;
                pi += 1;
                continue;
            }
            Some('?') => Some(pi + 1),
            Some('[') => match class_match(&p, pi, n[ni]) {
                Some((true, next)) => Some(next),
                Some((false, _)) => None,
                None => (n[ni] == '[').then_some(pi + 1), // unterminated: a literal '['
            },
            Some(c) if *c == n[ni] => Some(pi + 1),
            _ => None,
        };
        match (step, star) {
            (Some(next), _) => {
                pi = next;
                ni += 1;
            }
            (None, Some(s)) => {
                pi = s + 1;
                mark += 1;
                ni = mark;
            }
            (None, None) => return false,
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// A glob character class at `p[pi] == '['` (`[0-9]`, `[!a]`, `[^a]`): (matches `c`, index after `]`), or `None`
/// when the class is not terminated.
fn class_match(p: &[char], pi: usize, c: char) -> Option<(bool, usize)> {
    let mut i = pi + 1;
    let negate = matches!(p.get(i), Some('!' | '^'));
    if negate {
        i += 1;
    }
    let start = i;
    let mut matched = false;
    while i < p.len() && (p[i] != ']' || i == start) {
        if i + 2 < p.len() && p[i + 1] == '-' && p[i + 2] != ']' {
            matched |= p[i] <= c && c <= p[i + 2];
            i += 3;
        } else {
            matched |= p[i] == c;
            i += 1;
        }
    }
    (i < p.len()).then_some((matched != negate, i + 1))
}

/// A glob over a whole path, component by component (`*` doesn't cross `/`): `/etc/ssh/*.d/[0-9]*.conf`.
pub fn glob_path_match(pattern: &str, path: &str) -> bool {
    // `//` and `/./` name the same directory (`Include ./sshd_config.d/*.conf` → `/etc/ssh/./sshd_config.d/…`)
    let parts = |s: &str| s.split('/').filter(|c| !c.is_empty() && *c != ".").map(String::from).collect::<Vec<_>>();
    let (pp, cp) = (parts(pattern), parts(path));
    pattern.starts_with('/') == path.starts_with('/') && pp.len() == cp.len() && pp.iter().zip(&cp).all(|(p, c)| wildcard_match(p, c))
}

pub fn command_exists(bin: &str) -> bool {
    find_bin(bin).is_some()
}

/// The container this system runs in (`docker`, `lxc`, `podman`, …); `None` on a virtual machine or real hardware.
/// A container shares its host's kernel: the clock, swap and the global kernel settings are the host's to set.
pub fn container_guest() -> Option<String> {
    let detected = util::exec("systemd-detect-virt --container 2>/dev/null", false, false).1;
    let pid1 = std::fs::read("/proc/1/environ").map(|b| String::from_utf8_lossy(&b).to_string()).unwrap_or_default();
    container_kind(detected.trim(), Path::new("/.dockerenv").exists(), Path::new("/run/.containerenv").exists(), &pid1)
}

/// `detected`: what `systemd-detect-virt --container` printed. Where systemd is not installed it prints nothing, and
/// the marks container runtimes leave decide: the `container=` variable of PID 1 (LXC, systemd-nspawn, Podman; only
/// root reads it), Docker's and Podman's marker files.
pub fn container_kind(detected: &str, dockerenv: bool, containerenv: bool, pid1_environ: &str) -> Option<String> {
    if !detected.is_empty() {
        return (detected != "none").then(|| detected.to_string());
    }
    if let Some(kind) = pid1_environ.split('\0').find_map(|v| v.strip_prefix("container=")).filter(|k| !k.is_empty()) {
        return Some(kind.to_string());
    }
    match (dockerenv, containerenv) {
        (true, _) => Some("docker".to_string()),
        (_, true) => Some("podman".to_string()),
        _ => None,
    }
}

pub fn unit_active(unit: &str) -> bool {
    !util::exec(&format!("systemctl is-active --quiet {} 2>/dev/null", util::shell_single_quote(unit)), false, false).0
}

pub fn unit_enabled(unit: &str) -> bool {
    !util::exec(&format!("systemctl is-enabled --quiet {} 2>/dev/null", util::shell_single_quote(unit)), false, false).0
}

pub fn pkg_installed(pkg: &str) -> bool {
    let (is_err, out) = util::exec(&format!("dpkg-query -W -f='${{Status}}' {} 2>/dev/null", util::shell_single_quote(pkg)), false, false);
    !is_err && out.contains("install ok installed")
}

pub fn apt_install_cmd(pkgs: &[&str]) -> String {
    sudo(&format!("env DEBIAN_FRONTEND=noninteractive apt-get install -y {}", pkgs.join(" ")))
}

/// Install packages (showing apt's output); refreshes the package lists once if the first attempt fails.
pub fn apt_install(pkgs: &[&str]) -> bool {
    let cmd = apt_install_cmd(pkgs);
    if run_shown(&cmd) {
        return true;
    }
    run_shown(&sudo("apt-get update")) && run_shown(&cmd)
}

// ---------------------------------------------------------------------------------------------------------------------
// Users
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswdEntry {
    pub name: String,
    pub uid: u32,
    /// Primary group id.
    pub gid: u32,
    pub home: String,
    pub shell: String,
}

impl PasswdEntry {
    /// An empty shell field means `/bin/sh` (passwd(5)), so that account can log in.
    pub fn has_login_shell(&self) -> bool {
        let base = self.shell.rsplit('/').next().unwrap_or("");
        !matches!(base, "nologin" | "false" | "sync" | "halt" | "shutdown")
    }
}

pub fn parse_passwd(content: &str) -> Vec<PasswdEntry> {
    content
        .lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() < 7 || f[0].is_empty() {
                return None;
            }
            Some(PasswdEntry {
                name: f[0].to_string(),
                uid: f[2].parse().ok()?,
                gid: f[3].parse().unwrap_or(u32::MAX),
                home: f[5].to_string(),
                shell: f[6].to_string(),
            })
        })
        .collect()
}

pub fn read_passwd() -> Vec<PasswdEntry> {
    std::fs::read_to_string("/etc/passwd").map(|c| parse_passwd(&c)).unwrap_or_default()
}

/// `extra` accounts added to `local` when their name isn't there yet (the local file wins).
pub fn merge_passwd(mut local: Vec<PasswdEntry>, extra: Vec<PasswdEntry>) -> Vec<PasswdEntry> {
    for e in extra {
        if !local.iter().any(|l| l.name == e.name) {
            local.push(e);
        }
    }
    local
}

/// Local accounts plus the ones other account sources list (`getent passwd`): a cloud login service such as Google
/// OS Login, or a directory that allows listing. They can log in and hold sudo like local accounts.
pub fn read_all_passwd() -> Vec<PasswdEntry> {
    let local = read_passwd();
    if !command_exists("getent") {
        return local;
    }
    merge_passwd(local, parse_passwd(&util::exec("timeout 5 getent passwd 2>/dev/null", false, false).1))
}

/// One account by name: the local file first, then every other source (`getent passwd <name>`).
pub fn passwd_entry(name: &str) -> Option<PasswdEntry> {
    read_passwd().into_iter().find(|p| p.name == name).or_else(|| {
        let out = util::exec(&format!("getent passwd {} 2>/dev/null", util::shell_single_quote(name)), false, false).1;
        parse_passwd(&out).into_iter().find(|p| p.name == name)
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupEntry {
    pub name: String,
    pub gid: u32,
    /// Supplementary members (the 4th field); users with this primary group are not listed there.
    pub members: Vec<String>,
}

impl GroupEntry {
    /// Supplementary members plus the users whose primary group this is.
    pub fn all_members(&self, passwd: &[PasswdEntry]) -> Vec<String> {
        let mut list = self.members.clone();
        for p in passwd.iter().filter(|p| p.gid == self.gid) {
            if !list.contains(&p.name) {
                list.push(p.name.clone());
            }
        }
        list
    }
}

pub fn parse_group(content: &str) -> Vec<GroupEntry> {
    content
        .lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() < 4 || f[0].is_empty() {
                return None;
            }
            let members = f[3].split(',').map(str::trim).filter(|m| !m.is_empty()).map(String::from).collect();
            Some(GroupEntry { name: f[0].to_string(), gid: f[2].parse().ok()?, members })
        })
        .collect()
}

pub fn read_group() -> Vec<GroupEntry> {
    std::fs::read_to_string("/etc/group").map(|c| parse_group(&c)).unwrap_or_default()
}

/// Every member of the named group (supplementary + primary); empty when the group doesn't exist.
pub fn group_members(name: &str) -> Vec<String> {
    let passwd = read_passwd();
    read_group().iter().find(|g| g.name == name).map(|g| g.all_members(&passwd)).unwrap_or_default()
}

/// The account named by `/proc/self/loginuid` (`4294967295`: not set, e.g. in a container or a service).
pub fn loginuid_user(raw: &str, passwd: &[PasswdEntry]) -> Option<String> {
    let uid: u32 = raw.trim().parse().ok()?;
    if uid == u32::MAX {
        return None;
    }
    passwd.iter().find(|p| p.uid == uid).map(|p| p.name.clone())
}

/// The account this session logged in as. The kernel's login uid is set once at login (pam_loginuid) and survives
/// `su` and `sudo`: after `su -` or `sudo su -` it still names the account SSH logs in as, while `SUDO_USER` is gone
/// and `USER` says root. Without it: `SUDO_USER` when run via sudo, otherwise the current user.
pub fn login_user() -> String {
    if let Some(u) = loginuid_user(&std::fs::read_to_string("/proc/self/loginuid").unwrap_or_default(), &read_passwd()) {
        return u;
    }
    if let Ok(u) = std::env::var("SUDO_USER")
        && !u.is_empty()
    {
        return u;
    }
    if let Ok(u) = std::env::var("USER")
        && !u.is_empty()
    {
        return u;
    }
    util::exec("id -un", false, false).1.trim().to_string()
}

/// `(server_ip, server_port)` of the current SSH session, from `SSH_CONNECTION`.
pub fn ssh_session_endpoint() -> Option<(String, u16)> {
    let conn = std::env::var("SSH_CONNECTION").ok()?;
    let parts: Vec<&str> = conn.split_whitespace().collect();
    if parts.len() != 4 {
        return None;
    }
    Some((parts[2].to_string(), parts[3].parse().ok()?))
}

/// The `ssh` command to test a fresh login with, e.g. `ssh -p 2222 andy@203.0.113.10`. An IPv6 address goes in as it
/// is: ssh reads `user@[2001:db8::1]` as a host name with brackets and fails to resolve it.
pub fn ssh_test_command(port: u16) -> String {
    ssh_test_command_for(port, &login_user(), ssh_session_endpoint().map(|(ip, _)| ip).as_deref())
}

pub fn ssh_test_command_for(port: u16, user: &str, server_ip: Option<&str>) -> String {
    let port_arg = if port == 22 { String::new() } else { format!("-p {} ", port) };
    format!("ssh {}{}@{}", port_arg, user, server_ip.unwrap_or("<server>"))
}

/// An address only reachable inside the server's own network: RFC 1918, carrier NAT (100.64/10), link-local, IPv6
/// unique-local. A cloud VM behind NAT (EC2, GCE, Azure) sees this as "its" address in `SSH_CONNECTION`.
pub fn is_private_address(ip: &str) -> bool {
    match ip.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(a)) => {
            let o = a.octets();
            a.is_private() || a.is_link_local() || a.is_loopback() || (o[0] == 100 && (64..128).contains(&o[1]))
        }
        Ok(std::net::IpAddr::V6(a)) => {
            let first = a.segments()[0];
            a.is_loopback() || first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfe80
        }
        Err(_) => false,
    }
}

/// Shown under the login test command when the address in it is the server's internal one.
pub fn ssh_test_hint() -> Option<String> {
    let (ip, _) = ssh_session_endpoint()?;
    is_private_address(&ip)
        .then(|| format!("{} is this server's internal address: from outside, use the address or host name you normally connect to", ip))
}

// ---------------------------------------------------------------------------------------------------------------------
// sudo, root reads & root file writes
// ---------------------------------------------------------------------------------------------------------------------

pub fn is_root() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions and cannot fail
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Prefix `cmd` with `sudo ` unless already running as root.
pub fn sudo(cmd: &str) -> String {
    if is_root() { cmd.to_string() } else { format!("sudo {}", cmd) }
}

/// Ask for the sudo password once up front (`sudo -v`) so later commands run without prompting mid-output.
pub fn sudo_validate() -> bool {
    if is_root() {
        return true;
    }
    if !command_exists("sudo") {
        eprintln!("{} sudo is not installed; run this command as root.", color::bold_red("error:"));
        return false;
    }
    let (is_err, _) = util::exec("sudo -v", false, true);
    if is_err {
        eprintln!("{} sudo authentication failed.", color::bold_red("error:"));
    }
    !is_err
}

static NO_SUDO: AtomicBool = AtomicBool::new(false);

/// Prefix of sq's read-only root commands (`sudo -n env SQ_READ=1 cat /etc/shadow`): sudo logs it, so audit logs
/// and `sq linux logins` can tell sq's own checks from commands people ran.
pub const SUDO_READ_TAG: &str = "env SQ_READ=1";

fn sudo_ready() -> bool {
    !util::exec(&format!("sudo -n {} true >/dev/null 2>&1", SUDO_READ_TAG), false, false).0
}

/// Prepare read-only root access for `show` / `review`: several checks (`sshd -T`, `ufw status`, `/etc/shadow`)
/// need root. Asks for the sudo password once when needed and stdin is a terminal; `no_sudo` (or a failed
/// sudo) turns sudo off for this run, so root-only checks are reported as skipped.
pub fn prepare_root_reads(no_sudo: bool) {
    if is_root() {
        return;
    }
    if no_sudo || !command_exists("sudo") {
        NO_SUDO.store(true, Ordering::Relaxed);
        return;
    }
    if sudo_ready() || !stdin_is_terminal() {
        return;
    }
    eprintln!("{}", color::gray("some checks need root: sudo asks for your password once (skip them with --no-sudo)"));
    let (is_err, _) = util::exec("sudo -v", false, true);
    if is_err {
        eprintln!("{}", color::yellow("⚠ sudo failed: root-only checks are skipped"));
        NO_SUDO.store(true, Ordering::Relaxed);
    }
}

pub fn root_reads_available() -> bool {
    is_root() || (!NO_SUDO.load(Ordering::Relaxed) && sudo_ready())
}

/// Run a read-only command with root privileges only if that needs no password (`sudo -n`); `None` otherwise.
pub fn exec_root_noninteractive(cmd: &str) -> Option<String> {
    if !is_root() && NO_SUDO.load(Ordering::Relaxed) {
        return None;
    }
    let full = if is_root() { cmd.to_string() } else { format!("sudo -n {} {}", SUDO_READ_TAG, cmd) };
    let (is_err, out) = util::exec(&format!("{} 2>/dev/null", full), false, false);
    if is_err { None } else { Some(out) }
}

/// Read a file directly, or via `sudo -n cat` when it is root-only (e.g. 0600 / 0640 config files).
pub fn read_file_maybe_root(path: &str) -> Option<String> {
    match std::fs::read_to_string(path) {
        Ok(c) => Some(c),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            exec_root_noninteractive(&format!("cat {}", util::shell_single_quote(path)))
        }
        Err(_) => None,
    }
}

/// Read the journal: `journalctl -q --no-pager <args>` as root when sudo needs no password, otherwise as the user.
/// Returns `(output, complete)`; a user only sees every entry as a member of `adm` or `systemd-journal`.
/// `None` without journalctl or when the journal can't be read at all. Use `-t`/`-u` filters, not `-g`:
/// `--grep` exits 1 when nothing matches.
pub fn read_journal(args: &str) -> Option<(String, bool)> {
    if !command_exists("journalctl") {
        return None;
    }
    let cmd = format!("journalctl -q --no-pager {}", args);
    if let Some(out) = exec_root_noninteractive(&cmd) {
        return Some((out, true));
    }
    let (is_err, out) = util::exec(&format!("{} 2>/dev/null", cmd), false, false);
    if is_err {
        return None;
    }
    let groups = util::exec("id -Gn 2>/dev/null", false, false).1;
    let complete = groups.split_whitespace().any(|g| g == "adm" || g == "systemd-journal");
    Some((out, complete))
}

/// Split a `journalctl -o short-iso` line (`2026-12-13T09:58:01+0000 host sshd[42]: message`) into
/// `(timestamp, identifier, message)`. The identifier drops its `[pid]`.
pub fn parse_journal_line(line: &str) -> Option<(&str, &str, &str)> {
    let (ts, rest) = line.split_once(' ')?;
    let (_host, rest) = rest.split_once(' ')?;
    let (ident, msg) = rest.split_once(": ")?;
    let ident = ident.split('[').next().unwrap_or(ident);
    (ts.len() >= 19 && ts.as_bytes()[4] == b'-').then_some((ts, ident, msg))
}

/// `2026-12-13T09:58:01+0000` → `2026-12-13 09:58`.
pub fn short_time(ts: &str) -> String {
    ts.get(..16).map(|s| s.replacen('T', " ", 1)).unwrap_or_else(|| ts.to_string())
}

/// Run a command (sudo-prefixed by the caller) and capture its output. Requires a prior `sudo_validate`.
pub fn exec_capture(cmd: &str) -> (bool, String) {
    util::exec(cmd, false, false)
}

/// Print `$ cmd` and run it with the terminal attached; returns success.
pub fn run_shown(cmd: &str) -> bool {
    println!("{}", color::gray(&format!("$ {}", cmd)));
    !util::exec(cmd, false, true).0
}

/// Shell script (run as root, content on stdin) that writes `path` with `mode`, creating its parent directory.
/// The content goes into a temporary file next to the target, then one rename puts it in place: a full disk or a
/// dropped session leaves the old file as it was, never an empty or half-written one (`tee` truncates first).
/// A symlinked target is written through the link. `umask 022` keeps a directory this creates readable whatever
/// the admin's own umask is (sudo keeps a stricter one).
pub fn root_write_script(path: &str, mode: &str) -> String {
    let dir = Path::new(path).parent().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|| "/".to_string());
    format!(
        "umask 022; mkdir -p {d} || exit 1; f=$(readlink -f {p} 2>/dev/null); [ -n \"$f\" ] || f={p}; \
         t=$(mktemp \"${{f%/*}}/.sq-write.XXXXXX\") || exit 1; \
         if cat > \"$t\" && chmod {m} \"$t\" && mv -f \"$t\" \"$f\"; then exit 0; fi; rm -f \"$t\"; exit 1",
        d = util::shell_single_quote(&dir),
        p = util::shell_single_quote(path),
        m = mode
    )
}

/// Write `content` to a root-owned file with `mode`, creating its parent directory. Requires a prior `sudo_validate`.
pub fn write_root_file_mode(path: &str, content: &str, mode: &str) -> Result<(), String> {
    let cmd = sudo(&format!("sh -c {}", util::shell_single_quote(&root_write_script(path, mode))));
    let (is_err, out) = util::exec_stdin(&cmd, content, false, false);
    if is_err { Err(format!("failed to write {}: {}", path, out.trim())) } else { Ok(()) }
}

/// Write `content` to a root-owned file (mode 0644). Requires a prior `sudo_validate`.
pub fn write_root_file(path: &str, content: &str) -> Result<(), String> {
    write_root_file_mode(path, content, "0644")
}

// ---------------------------------------------------------------------------------------------------------------------
// Backups & auto-revert (lockout safety for ssh / firewall)
// ---------------------------------------------------------------------------------------------------------------------

pub const REVERT_DIR: &str = "/var/lib/sq/revert";
/// How long the user has to confirm a fresh SSH login before sq reverts the change.
pub const REVERT_SECS: u64 = 120;
/// The systemd timer fires a little later than the prompt times out, so sq reverts first when it can.
const REVERT_GRACE_SECS: u64 = 15;

/// Copies of files taken before a change, so a shell script can put them back (or delete files that did not exist).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileBackup {
    pub dir: String,
    pub files: Vec<String>,
}

fn backup_name(file: &str) -> String {
    file.trim_start_matches('/').replace('/', "__")
}

impl FileBackup {
    pub fn new(topic: &str, files: &[&str]) -> Self {
        Self { dir: format!("{}/{}", REVERT_DIR, topic), files: files.iter().map(|f| f.to_string()).collect() }
    }

    fn backup_path(&self, file: &str) -> String {
        format!("{}/{}", self.dir, backup_name(file))
    }

    /// Shell script that takes the backup (replacing an older one).
    pub fn take_script(&self) -> String {
        let q = util::shell_single_quote;
        let mut parts = vec![format!("rm -rf {d} && mkdir -p {d} && chmod 0700 {d}", d = q(&self.dir))];
        for f in &self.files {
            parts.push(format!("if [ -e {f} ]; then cp -a {f} {b}; fi", f = q(f), b = q(&self.backup_path(f))));
        }
        parts.join(" && ")
    }

    /// Shell script that restores every file: copies the backup back, or removes files that did not exist before.
    pub fn restore_script(&self) -> String {
        let q = util::shell_single_quote;
        self.files
            .iter()
            .map(|f| format!("if [ -e {b} ]; then cp -a {b} {f}; else rm -f {f}; fi", f = q(f), b = q(&self.backup_path(f))))
            .collect::<Vec<_>>()
            .join("; ")
    }

    pub fn take(&self) -> Result<(), String> {
        let (is_err, out) = util::exec(&sudo(&format!("sh -c {}", util::shell_single_quote(&self.take_script()))), false, false);
        if is_err { Err(format!("failed to back up {}: {}", self.files.join(", "), out.trim())) } else { Ok(()) }
    }

    pub fn restore(&self) -> bool {
        !util::exec(&sudo(&format!("sh -c {}", util::shell_single_quote(&self.restore_script()))), false, false).0
    }
}

/// A pending revert scheduled with `systemd-run --on-calendar`, so it still runs if this SSH session drops.
/// The script is stored as `/var/lib/sq/revert/<name>/revert.sh` (systemd would have to re-escape an inline
/// `sh -c` script, which breaks on `daemon-reload`).
pub struct RevertTimer {
    unit: String,
    script_path: String,
    /// Keep-or-revert lock: `mkdir` is atomic, so whoever creates this directory first decides. The revert script
    /// exits without touching anything when sq created it ("keep"), and sq knows the revert ran when the script did.
    decided: String,
    /// Epoch seconds at which the timer fires.
    deadline: u64,
}

/// The revert script: claims the keep-or-revert decision (`mkdir` is atomic), then restores. `revert.sh force`
/// (sq's own revert) restores even when the timer got there first, e.g. while a slow apply was still running.
pub fn revert_script_content(name: &str, decided: &str, script: &str) -> String {
    format!(
        "#!/bin/sh\n# written by sq: undoes the last `sq linux {}` change unless you confirmed it\n\
         # sq (keep) and this script (revert) both try to create the directory below: only the first one succeeds\n\
         # (if mkdir fails for another reason, e.g. a full disk, the revert still runs)\n\
         if [ \"$1\" = force ]; then mkdir -p {d} 2>/dev/null; \
         else mkdir {d} 2>/dev/null || {{ [ -d {d} ] && {{ echo 'sq: this change was already kept or reverted: nothing to do' >&2; exit 0; }}; }}; fi\n{s}\n",
        name,
        d = util::shell_single_quote(decided),
        s = script
    )
}

pub fn epoch_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Active `sq-revert-*` units (a timer still waiting, or a revert running) left by an earlier run of any topic:
/// the ssh revert restores ufw's files too, so an ssh and a firewall revert can undo each other's changes.
pub fn pending_reverts() -> Vec<(String, String)> {
    let (_, out) = util::exec("systemctl list-units --all --no-legend --plain 'sq-revert-*' 2>/dev/null", false, false);
    parse_pending_units(&out)
}

/// `systemctl list-units --plain` lines (`unit load active sub description…`) → active units with their sub-state:
/// a timer is still waiting (`waiting`) or has fired (`running`, while its revert service runs).
fn parse_pending_units(out: &str) -> Vec<(String, String)> {
    out.lines()
        .filter_map(|l| {
            let cols: Vec<&str> = l.split_whitespace().collect();
            (cols.len() >= 4 && matches!(cols[2], "active" | "activating" | "reloading"))
                .then(|| (cols[0].to_string(), cols[3].to_string()))
        })
        .collect()
}

/// Start of an ssh / firewall update on a real host (not --dry-run), before reading any state:
/// the update lock (a second terminal is told another update runs, and this run plans from current state), then
/// no earlier auto-revert may be waiting (it would undo what this run changes).
pub fn begin_guarded_update() -> Option<UpdateLock> {
    let lock = take_update_lock();
    refuse_if_revert_pending();
    lock
}

/// Before the first change (after "already up to date" and the plan): the keep-or-revert prompt needs a terminal and
/// systemd-run, unless --no-revert.
pub fn require_revert_tools(no_revert: bool) {
    if no_revert {
        return;
    }
    if !stdin_is_terminal() {
        eprintln!("{} the keep-or-revert confirmation needs a terminal: add --no-revert to apply without it", color::bold_red("error:"));
        std::process::exit(1);
    }
    if !command_exists("systemd-run") {
        eprintln!("{} systemd-run not found: the auto-revert timer needs systemd", color::bold_red("error:"));
        eprintln!("  add {} to apply without the safety timer", color::yellow("--no-revert"));
        std::process::exit(1);
    }
}

/// Held while an ssh / firewall update runs; the kernel releases it when sq exits (or dies).
pub struct UpdateLock {
    _file: std::fs::File,
}

/// Only one `sq linux ssh|firewall update` at a time: two terminals would back up and revert over each other.
/// `None` (with a warning) when no lock file can be opened; the pending-revert check still runs.
pub fn take_update_lock() -> Option<UpdateLock> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::os::unix::io::AsRawFd;
    let path = if Path::new("/run/lock").is_dir() { "/run/lock/sq-linux-update.lock" } else { "/tmp/sq-linux-update.lock" };
    // created by whoever runs first (root or a sudo user) as 0644 whatever the umask; others only need to read it
    let file = match OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o644).open(path) {
        Ok(f) => {
            let _ = f.set_permissions(std::fs::Permissions::from_mode(0o644));
            f
        }
        Err(_) => match OpenOptions::new().read(true).open(path) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("{}", color::yellow(&format!("⚠ could not open the update lock {} ({}): continuing without it", path, e)));
                return None;
            }
        },
    };
    // SAFETY: flock on a file descriptor we own; LOCK_NB never blocks.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        eprintln!("{} another `sq linux ssh/firewall update` is running on this server: finish it first", color::bold_red("refused:"));
        std::process::exit(1);
    }
    Some(UpdateLock { _file: file })
}

/// Exit when an earlier ssh / firewall update is still waiting to auto-revert (or reverting): it would undo what this
/// run changes, or a rerun would print "already up to date" seconds before the old change is rolled back.
pub fn refuse_if_revert_pending() {
    // `sq-revert-<topic>-<pid>.timer` → topic
    let topic = |unit: &str| {
        unit.trim_start_matches("sq-revert-")
            .rsplit_once('-')
            .map(|(t, _)| t.split('.').next().unwrap_or(t).to_string())
            .unwrap_or_default()
    };
    let pending = pending_reverts();
    if !pending.is_empty() {
        match pending.iter().find(|(u, sub)| u.ends_with(".timer") && sub == "waiting").map(|(u, _)| u) {
            Some(timer) => {
                eprintln!(
                    "{} an earlier `sq linux {} update` is still waiting to auto-revert ({})",
                    color::bold_red("refused:"),
                    topic(timer),
                    timer
                );
                eprintln!(
                    "  wait up to {}s for it to fire (it restores the previous configuration unless that change was confirmed),",
                    REVERT_SECS + REVERT_GRACE_SECS
                );
                eprintln!("  or keep that change now with:");
                eprintln!("    {}", color::yellow(&sudo(&format!("systemctl stop {}", timer))));
            }
            None => eprintln!(
                "{} an earlier `sq linux {} update` is being reverted right now ({}): wait a few seconds and run again",
                color::bold_red("refused:"),
                topic(&pending[0].0),
                pending[0].0
            ),
        }
        std::process::exit(1);
    }
}

impl RevertTimer {
    pub fn schedule(name: &str, script: &str) -> Result<Self, String> {
        if !command_exists("systemd-run") {
            return Err("systemd-run not found".to_string());
        }
        let script_path = format!("{}/{}/revert.sh", REVERT_DIR, name);
        let decided = format!("{}/{}/decided", REVERT_DIR, name);
        write_root_file_mode(&script_path, &revert_script_content(name, &decided, script), "0700")?;
        if util::exec(&sudo(&format!("rm -rf {}", util::shell_single_quote(&decided))), false, false).0 {
            return Err(format!("could not reset {}", decided));
        }
        let unit = format!("sq-revert-{}-{}", name, std::process::id());
        // An absolute time (not --on-active): a monotonic timer restarts its countdown on every
        // `systemctl daemon-reload` (e.g. a package install), which could postpone the revert indefinitely.
        let deadline = epoch_now() + REVERT_SECS + REVERT_GRACE_SECS;
        let at = format_utc_calendar(deadline);
        let cmd = sudo(&format!(
            "systemd-run --quiet --collect --unit={} --on-calendar={} --timer-property=AccuracySec=1s /bin/sh {}",
            unit,
            util::shell_single_quote(&at),
            script_path
        ));
        let (is_err, out) = util::exec(&cmd, false, false);
        if is_err { Err(out.trim().to_string()) } else { Ok(Self { unit, script_path, decided, deadline }) }
    }

    /// `false` when the timer could not be stopped (e.g. sudo failed): it is still armed.
    fn stop(&self) -> bool {
        !util::exec(&sudo(&format!("systemctl stop {}.timer", self.unit)), false, false).0
    }

    /// Seconds left to answer, keeping the grace period so sq reverts itself before the timer does.
    fn seconds_to_answer(&self) -> u64 {
        self.deadline.saturating_sub(epoch_now() + REVERT_GRACE_SECS)
    }

    /// Wait (up to 30s) for a revert the timer started to finish: stopping a timer doesn't stop the service it started.
    fn wait_revert_done(&self) {
        for _ in 0..60 {
            let (_, out) = util::exec(&format!("systemctl is-active {}.service", self.unit), false, false);
            if !matches!(out.trim(), "active" | "activating" | "deactivating" | "reloading") {
                return;
            }
            thread::sleep(Duration::from_millis(500));
        }
    }

    /// Keep the change. Race-free: sq and the revert script both try to create the `decided` directory and only one
    /// can, so a timer firing at the same moment either finds it (and exits) or wins (and sq reports the revert).
    pub fn cancel(&self) -> CancelResult {
        let d = util::shell_single_quote(&self.decided);
        let script = format!("mkdir {d} 2>/dev/null && echo kept || {{ [ -d {d} ] && echo reverted || echo error; }}", d = d);
        let (_, out) = util::exec(&sudo(&format!("sh -c {}", util::shell_single_quote(&script))), false, false);
        match out.trim() {
            "kept" => {
                if !self.stop() {
                    // Harmless: when the timer fires, the script finds the decision and exits.
                    eprintln!("{}", color::gray(&format!("note: {}.timer could not be stopped; it will fire and do nothing", self.unit)));
                }
                CancelResult::Cancelled
            }
            "reverted" => {
                self.wait_revert_done();
                CancelResult::AlreadyRan
            }
            _ => CancelResult::Failed(format!("could not cancel {}.timer (sudo failed?)", self.unit)),
        }
    }

    /// Run the revert now (and drop the timer). When the timer got there first, let its revert finish before
    /// restoring again: two restores at once would copy the same files and reload the service concurrently.
    pub fn revert_now(&self) -> bool {
        self.stop();
        self.wait_revert_done();
        !util::exec(&sudo(&format!("/bin/sh {} force", self.script_path)), false, false).0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CancelResult {
    Cancelled,
    AlreadyRan,
    Failed(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeepAnswer {
    Keep,
    Revert,
    Timeout,
}

/// `<question> [yes/N]` with a deadline; reading happens on a thread so the prompt can time out.
pub fn ask_keep(question: &str, timeout_secs: u64) -> KeepAnswer {
    print!("{} [yes/N] ", question);
    let _ = io::stdout().flush();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = String::new();
        let res = io::stdin().read_line(&mut buf);
        let _ = tx.send(match res {
            Ok(0) | Err(_) => None,
            Ok(_) => Some(buf),
        });
    });
    match rx.recv_timeout(Duration::from_secs(timeout_secs)) {
        Ok(Some(s)) if matches!(s.trim().to_ascii_lowercase().as_str(), "y" | "yes") => KeepAnswer::Keep,
        Ok(_) => KeepAnswer::Revert,
        Err(_) => {
            println!();
            KeepAnswer::Timeout
        }
    }
}

/// Apply a change that could lock you out of the server:
/// 1. schedule `revert_script` with systemd-run (fires after REVERT_SECS + grace even if this session dies),
/// 2. run `apply`, 3. ask you to test a fresh login (`test_cmd`) and confirm within REVERT_SECS,
/// 4. cancel the timer on "yes", otherwise revert right away.
///
/// `no_revert` skips the timer and the confirmation. Returns `true` when the change was kept.
pub fn guarded_apply(name: &str, revert_script: &str, test_cmd: &str, no_revert: bool, apply: impl FnOnce() -> Result<(), String>) -> bool {
    if no_revert {
        // --no-revert skips the timer and the confirmation, not the clean-up of a change that failed half-way
        if let Err(e) = apply() {
            eprintln!("{} {}", color::bold_red("error:"), e);
            let ok = !util::exec(&sudo(&format!("sh -c {}", util::shell_single_quote(revert_script))), false, false).0;
            eprintln!(
                "{}",
                if ok { color::yellow("↩ reverted: the previous configuration is back") } else { color::red("✗ revert failed") }
            );
            std::process::exit(1);
        }
        return true;
    }

    if !stdin_is_terminal() {
        eprintln!("{} the keep-or-revert confirmation needs a terminal: add --no-revert to apply without it", color::bold_red("error:"));
        std::process::exit(1);
    }

    let timer = match RevertTimer::schedule(name, revert_script) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{} could not schedule the auto-revert ({}); nothing changed.", color::bold_red("error:"), e);
            eprintln!("  add {} to apply without the safety timer", color::yellow("--no-revert"));
            std::process::exit(1);
        }
    };
    println!("{} auto-revert scheduled in {}s ({})", color::green("✓"), REVERT_SECS + REVERT_GRACE_SECS, color::gray(&timer.unit));

    if let Err(e) = apply() {
        eprintln!("{} {}", color::bold_red("error:"), e);
        let ok = timer.revert_now();
        eprintln!("{}", if ok { color::yellow("↩ reverted: the previous configuration is back") } else { color::red("✗ revert failed") });
        std::process::exit(1);
    }

    // The timer was set before apply: whatever apply took comes off the time to answer.
    let secs = timer.seconds_to_answer();
    let answer = if secs < 10 {
        println!("{} applying took too long to leave time for the login check", color::yellow("⚠"));
        KeepAnswer::Timeout
    } else {
        println!();
        println!("{} keep this session open. In a NEW terminal, check that you can still log in:", color::yellow("⚠"));
        println!("    {}", color::cyan(test_cmd));
        if let Some(hint) = ssh_test_hint() {
            println!("  {}", color::gray(&format!("({})", hint)));
        }
        println!("  {}", color::gray(&format!("no answer within {}s (or this session drops) → sq reverts the change automatically", secs)));
        ask_keep("does the new login work? keep the change?", secs)
    };
    match answer {
        KeepAnswer::Keep => match timer.cancel() {
            CancelResult::Cancelled => {
                println!("{} kept: auto-revert cancelled", color::green("✓"));
                true
            }
            CancelResult::AlreadyRan => {
                println!("{} the auto-revert already ran: the previous configuration is back; run the update again", color::yellow("⚠"));
                false
            }
            CancelResult::Failed(why) => {
                eprintln!("{} {}: the auto-revert may still restore the previous configuration", color::bold_red("✗"), why);
                eprintln!("  to keep the change, run now: {}", color::yellow(&sudo(&format!("systemctl stop {}.timer", timer.unit))));
                false
            }
        },
        answer => {
            let why = if answer == KeepAnswer::Timeout { "no confirmation" } else { "not confirmed" };
            let ok = timer.revert_now();
            if ok {
                println!("{} {}: reverted, the previous configuration is back", color::yellow("↩"), why);
            } else {
                eprintln!("{} {}: revert failed, check the configuration manually", color::bold_red("✗"), why);
            }
            false
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Action flags
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ActionArgs {
    pub values: HashMap<String, String>,
    pub flags: Vec<String>,
    pub yes: bool,
    pub dry_run: bool,
    pub help: bool,
}

impl ActionArgs {
    pub fn value(&self, flag: &str) -> Option<&String> {
        self.values.get(flag)
    }

    pub fn has(&self, flag: &str) -> bool {
        self.flags.iter().any(|f| f == flag)
    }
}

/// Parse `-y/--yes`, `--dry-run`, `-h/--help`, the given value flags (`--flag <v>` or `--flag=<v>`),
/// and the given boolean flags (e.g. `--no-sudo`).
pub fn parse_action_args(args: &[String], value_flags: &[&str], bool_flags: &[&str]) -> Result<ActionArgs, String> {
    let mut parsed = ActionArgs::default();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-y" | "--yes" => parsed.yes = true,
            "--dry-run" => parsed.dry_run = true,
            "-h" | "--help" => parsed.help = true,
            _ if bool_flags.contains(&arg) => parsed.flags.push(arg.to_string()),
            _ => {
                let (name, inline) = match arg.split_once('=') {
                    Some((n, v)) => (n, Some(v.to_string())),
                    None => (arg, None),
                };
                if !value_flags.contains(&name) {
                    return Err(format!("unknown option: {}", arg));
                }
                let value = match inline {
                    Some(v) => v,
                    None => {
                        i += 1;
                        match args.get(i) {
                            Some(v) if !v.starts_with("--") => v.clone(),
                            _ => return Err(format!("{} requires a value", name)),
                        }
                    }
                };
                parsed.values.insert(name.to_string(), value);
            }
        }
        i += 1;
    }
    Ok(parsed)
}

/// `parse_action_args`, printing `<cmd>: <error>` + a help pointer and exiting on failure.
pub fn parse_or_exit(cmd: &str, args: &[String], value_flags: &[&str], bool_flags: &[&str]) -> ActionArgs {
    match parse_action_args(args, value_flags, bool_flags) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{} {}", color::bold_red(&format!("{}:", cmd)), e);
            eprintln!("  see {}", color::yellow(&format!("{} --help", cmd)));
            std::process::exit(1);
        }
    }
}

/// Route `<topic> [action]`: no action → `show`; unknown actions exit with a help pointer.
pub fn unknown_action(cmd: &str, action: &str) -> ! {
    eprintln!("{} unknown action: {}", color::bold_red(&format!("{}:", cmd)), action);
    eprintln!("  see {}", color::yellow(&format!("{} --help", cmd)));
    std::process::exit(1);
}

// ---------------------------------------------------------------------------------------------------------------------
// Prompts & value validation
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueKind {
    /// systemd size: number + K/M/G/T
    Size,
    /// systemd timespan: number + unit
    Time,
    /// one of the listed words (case-insensitive)
    Choice(&'static [&'static str]),
    /// whole number in `min..=max`
    Int(u32, u32),
    /// TCP/UDP port 1-65535
    Port,
    /// `HH:MM` (24h)
    Clock,
    /// comma-separated `port[/tcp|udp]` or `from:to/proto` list
    Ports,
    /// comma-separated subset of the listed words
    Subset(&'static [&'static str]),
    /// a timezone in /usr/share/zoneinfo, e.g. `UTC`, `Asia/Jakarta`
    Timezone,
}

/// What to ask for when a value flag is missing. Asked as a guided question: the setting, its current value, what
/// it does, why the suggested answer (the default), what that can break, and advice; then the question itself.
pub struct PromptSpec<'a> {
    pub flag: &'a str,
    pub label: &'a str,
    /// What the setting does.
    pub about: &'a str,
    /// The options (a choice) or examples (a value).
    pub hint: &'a str,
    pub default: String,
    pub kind: ValueKind,
    /// Allow `-` to mean "leave unset / skip".
    pub optional: bool,
    /// The current value (`""`: not set / not applicable).
    pub now: String,
    /// Why the suggested answer: the risk or the benefit.
    pub why: &'a str,
    /// What the suggested answer can break, or the trade-off.
    pub breaks: &'a str,
    /// Which answer to pick, and when another one.
    pub advice: &'a str,
    /// The question, e.g. `allow logging in with a password?` (`""`: the label).
    pub ask: &'a str,
}

impl Default for PromptSpec<'_> {
    fn default() -> Self {
        Self {
            flag: "",
            label: "",
            about: "",
            hint: "",
            default: String::new(),
            kind: ValueKind::Choice(YES_NO),
            optional: false,
            now: String::new(),
            why: "",
            breaks: "",
            advice: "",
            ask: "",
        }
    }
}

pub const YES_NO: &[&str] = &["yes", "no"];

/// A yes/no choice: asked as `[Y/n]` / `[y/N]`.
fn is_yes_no(kind: ValueKind) -> bool {
    matches!(kind, ValueKind::Choice(o) if o.len() == 2 && o.contains(&"yes") && o.contains(&"no"))
}

// ---------------------------------------------------------------------------------------------------------------------
// Guided questions: numbered, explained, summarized
// ---------------------------------------------------------------------------------------------------------------------

struct Questions {
    /// Flags (or keys) of the questions this run may ask, in order: they get `[i/n]`; others are follow-ups (`↳`).
    counted: Vec<String>,
    asked: usize,
    /// (label, current value, answer) of every question answered at the prompt.
    answers: Vec<(String, String, String)>,
}

static QUESTIONS: Mutex<Questions> = Mutex::new(Questions { counted: Vec::new(), asked: 0, answers: Vec::new() });

/// Start a set of numbered questions: `keys` are the flags this run may ask (follow-ups that depend on an answer are
/// left out). Flags given on the command line aren't asked, and `-y` asks nothing.
pub fn begin_questions(opts: &ActionArgs, keys: &[&str]) {
    let mut q = QUESTIONS.lock().unwrap_or_else(|e| e.into_inner());
    q.counted = if opts.yes { Vec::new() } else { keys.iter().filter(|k| opts.value(k).is_none()).map(|k| k.to_string()).collect() };
    q.asked = 0;
    q.answers.clear();
}

/// `[2/5] ` for a counted question, `↳ ` for a follow-up, `` when no set was started.
pub fn question_number(key: &str) -> String {
    let mut q = QUESTIONS.lock().unwrap_or_else(|e| e.into_inner());
    if q.counted.is_empty() {
        return String::new();
    }
    if q.counted.iter().any(|k| k == key) {
        q.asked += 1;
        format!("[{}/{}] ", q.asked, q.counted.len())
    } else {
        "↳ ".to_string()
    }
}

/// Remember an answer for the `your answers:` summary (done by the prompts; for custom questions too).
pub fn record_answer(label: &str, now: &str, answer: &str) {
    let mut q = QUESTIONS.lock().unwrap_or_else(|e| e.into_inner());
    q.answers.push((label.to_string(), now.to_string(), answer.to_string()));
}

/// Replace how the last answer shows in the summary, e.g. `open` → `closed` instead of `yes` / `no`.
pub fn amend_answer(now: &str, answer: &str) {
    let mut q = QUESTIONS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(last) = q.answers.last_mut() {
        last.1 = now.to_string();
        last.2 = answer.to_string();
    }
}

/// `✓ label  now → answer` (a change, or yes), `· label  value (unchanged)` / `· label  no`.
pub fn render_answers(answers: &[(String, String, String)]) -> Vec<String> {
    let width = answers.iter().map(|(l, ..)| l.chars().count()).max().unwrap_or(0);
    let shown = |v: &str| if v == "-" { "none".to_string() } else { v.to_string() };
    answers
        .iter()
        .map(|(label, now, answer)| {
            let pad = format!("{:<width$}", label, width = width);
            if now.is_empty() {
                let yes = answer != "no" && answer != "-";
                let mark = if yes { color::green("✓") } else { color::gray("·") };
                format!("  {} {}  {}", mark, pad, if yes { shown(answer) } else { color::gray(&shown(answer)) })
            } else if now.eq_ignore_ascii_case(answer) || (now == "none" && answer == "-") {
                format!("  {} {}  {}", color::gray("·"), pad, color::gray(&format!("{} (unchanged)", shown(answer))))
            } else {
                format!("  {} {}  {} → {}", color::green("✓"), pad, now, shown(answer))
            }
        })
        .collect()
}

/// Print `your answers:` for the questions answered at the prompt (nothing when all came from flags / `-y`).
pub fn print_answers() {
    let answers = std::mem::take(&mut QUESTIONS.lock().unwrap_or_else(|e| e.into_inner()).answers);
    if answers.is_empty() {
        return;
    }
    println!();
    println!("{}", color::bold_green("your answers:"));
    for line in render_answers(&answers) {
        println!("{}", line);
    }
}

/// `text` wrapped at `width` columns; words are never split.
pub fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        if !line.is_empty() && line.chars().count() + 1 + word.chars().count() > width {
            out.push(std::mem::take(&mut line));
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    out.push(line);
    out
}

/// `<mark> text` wrapped at 100 columns with the following lines indented under the text: a note in a list.
pub fn bullet(indent: usize, mark: &str, text: &str) -> Vec<String> {
    let pad = indent + util::visible_width(mark) + 1;
    wrap(text, 100usize.saturating_sub(pad))
        .iter()
        .enumerate()
        .map(|(i, l)| if i == 0 { format!("{:indent$}{} {}", "", mark, l) } else { format!("{:pad$}{}", "", l) })
        .collect()
}

/// `label  text` lines (label gray, 7 wide), the text wrapped at `width` columns with a hanging indent.
pub fn labelled(label: &str, text: &str, width: usize, paint: &dyn Fn(&str) -> String) -> Vec<String> {
    let pad = 8;
    let out = wrap(text, width.saturating_sub(pad));
    out.iter()
        .enumerate()
        .map(
            |(i, l)| {
                if i == 0 { format!("{} {}", color::gray(&format!("{:<7}", label)), paint(l)) } else { format!("{:pad$}{}", "", paint(l)) }
            },
        )
        .collect()
}

/// The explanation block of a guided question: header (`[i/n] label   now: …`), then does / options / why / breaks /
/// advice, each wrapped at 100 columns.
pub fn render_question(spec: &PromptSpec, number: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let now = if spec.now.is_empty() { String::new() } else { format!("   {} {}", color::gray("now:"), spec.now) };
    lines.push(format!("{}{}{}", color::cyan(number), color::cyan(spec.label), now));
    let plain = |t: &str| t.to_string();
    let hint_label = match spec.kind {
        ValueKind::Choice(_) | ValueKind::Subset(_) => "options",
        _ => "e.g.",
    };
    let mut rows: Vec<(&str, &str)> = vec![("does", spec.about)];
    if !is_yes_no(spec.kind) {
        rows.push((hint_label, spec.hint));
    }
    rows.extend([("why", spec.why), ("breaks", spec.breaks)]);
    for (label, text) in rows.into_iter().filter(|(_, t)| !t.trim().is_empty()) {
        lines.extend(labelled(label, text, 96, &plain).into_iter().map(|l| format!("    {}", l)));
    }
    if !spec.advice.is_empty() {
        let green = |t: &str| color::green(t);
        lines.extend(labelled("advice", spec.advice, 96, &green).into_iter().map(|l| format!("    {}", l)));
    }
    lines
}

pub fn validate_value(kind: ValueKind, optional: bool, raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if optional && trimmed == "-" {
        return Ok("-".to_string());
    }
    match kind {
        ValueKind::Size => normalize_size_input(trimmed),
        ValueKind::Time => normalize_time_input(trimmed),
        ValueKind::Choice(options) => normalize_choice(trimmed, options),
        ValueKind::Int(min, max) => normalize_int(trimmed, min, max),
        ValueKind::Port => normalize_int(trimmed, 1, 65535).map_err(|_| format!("invalid port '{}': use 1-65535, e.g. 22, 2222", trimmed)),
        ValueKind::Clock => normalize_clock(trimmed),
        ValueKind::Ports => normalize_ports(trimmed),
        ValueKind::Subset(options) => normalize_subset(trimmed, options),
        ValueKind::Timezone => normalize_timezone(trimmed, ZONEINFO),
    }
}

pub const ZONEINFO: &str = "/usr/share/zoneinfo";

/// A timezone name with a zone file under `zoneinfo` (`UTC`, `Asia/Jakarta`); no `..`, no absolute path.
pub fn normalize_timezone(raw: &str, zoneinfo: &str) -> Result<String, String> {
    let tz = raw.trim();
    let safe = !tz.is_empty()
        && !tz.starts_with('/')
        && tz.split('/').all(|p| !p.is_empty() && p != "." && p != "..")
        && tz.chars().all(|c| c.is_ascii_alphanumeric() || "/_+-".contains(c));
    if safe && Path::new(zoneinfo).join(tz).is_file() {
        Ok(tz.to_string())
    } else {
        Err(format!("unknown timezone '{}': use a name from {}, e.g. UTC, Asia/Jakarta, Europe/Berlin", tz, zoneinfo))
    }
}

pub fn stdin_is_terminal() -> bool {
    io::stdin().is_terminal()
}

/// Resolve one value from (in order) its flag, the default when `-y` is set, or an interactive prompt.
/// Exits on an invalid flag value or when a prompt is needed but stdin is not a terminal.
/// Returns `None` when the user cancels the prompt (Ctrl+D).
pub fn resolve_value(opts: &ActionArgs, spec: &PromptSpec) -> Option<String> {
    if let Some(raw) = opts.value(spec.flag) {
        return match validate_value(spec.kind, spec.optional, raw) {
            Ok(v) => Some(v),
            Err(e) => {
                eprintln!("{} {}: {}", color::bold_red("error:"), spec.flag, e);
                std::process::exit(1);
            }
        };
    }

    if opts.yes {
        return Some(spec.default.clone());
    }

    if !stdin_is_terminal() {
        eprintln!(
            "{} stdin is not a terminal: pass {} <value> or -y to use the default ({})",
            color::bold_red("error:"),
            spec.flag,
            spec.default
        );
        std::process::exit(1);
    }

    prompt_value(spec)
}

fn prompt_value(spec: &PromptSpec) -> Option<String> {
    println!();
    for line in render_question(spec, &question_number(spec.flag)) {
        println!("{}", line);
    }
    let ask = if spec.ask.is_empty() { format!("{}?", spec.label) } else { spec.ask.to_string() };
    let value = if is_yes_no(spec.kind) {
        ask_yes_no(&format!("  {}", ask), spec.default == "yes").map(|yes| if yes { "yes" } else { "no" }.to_string())?
    } else {
        // a hint can say what `-` means for its own prompt
        if spec.optional && !spec.hint.contains("'-' =") {
            println!("    {}", color::gray("('-' = none / leave unset)"));
        }
        loop {
            print!("  {} [{}]: ", ask, color::yellow(&spec.default));
            let _ = io::stdout().flush();
            let mut buf = String::new();
            match io::stdin().read_line(&mut buf) {
                Ok(0) | Err(_) => {
                    println!();
                    return None;
                }
                Ok(_) => {
                    let input = buf.trim();
                    let candidate = if input.is_empty() { spec.default.as_str() } else { input };
                    match validate_value(spec.kind, spec.optional, candidate) {
                        Ok(v) => break v,
                        Err(e) => eprintln!("  {}", color::red(&e)),
                    }
                }
            }
        }
    };
    record_answer(spec.label, &spec.now, &value);
    Some(value)
}

/// `<question> [y/N]:` — only an explicit y/yes confirms. Without a terminal there is nobody to ask: exit 1 rather
/// than read "no" from a pipe or `/dev/null` and report `cancelled` with exit 0, which a script reads as success.
pub fn confirm(question: &str) -> bool {
    if !stdin_is_terminal() {
        eprintln!("{} stdin is not a terminal: add -y to apply without the confirmation", color::bold_red("error:"));
        std::process::exit(1);
    }
    print!("{} [y/N]: ", question);
    let _ = io::stdout().flush();
    let mut buf = String::new();
    match io::stdin().read_line(&mut buf) {
        Ok(0) | Err(_) => {
            println!();
            false
        }
        Ok(_) => matches!(buf.trim().to_ascii_lowercase().as_str(), "y" | "yes"),
    }
}

/// `<question> [Y/n]:` (or `[y/N]:`): Enter takes the default, anything but y / n asks again. `None` on end of input.
pub fn ask_yes_no(question: &str, default: bool) -> Option<bool> {
    loop {
        print!("{} {}: ", question, if default { "[Y/n]" } else { "[y/N]" });
        let _ = io::stdout().flush();
        let mut buf = String::new();
        match io::stdin().read_line(&mut buf) {
            Ok(0) | Err(_) => {
                println!();
                return None;
            }
            Ok(_) => match buf.trim().to_ascii_lowercase().as_str() {
                "" => return Some(default),
                "y" | "yes" => return Some(true),
                "n" | "no" => return Some(false),
                _ => println!("  {}", color::red("answer y (yes) or n (no)")),
            },
        }
    }
}

/// The usual "apply?" gate: stops on `--dry-run`, skips the question with `-y`. Returns `true` to go ahead.
pub fn confirm_apply(opts: &ActionArgs, question: &str) -> bool {
    if opts.dry_run {
        println!("{}", color::gray("dry run: nothing changed"));
        return false;
    }
    if !opts.yes && !confirm(question) {
        cancelled();
        return false;
    }
    true
}

pub fn cancelled() {
    println!("{}", color::gray("cancelled: nothing changed"));
}

pub fn normalize_choice(raw: &str, options: &[&'static str]) -> Result<String, String> {
    let lower = raw.trim().to_ascii_lowercase();
    options
        .iter()
        .find(|o| o.eq_ignore_ascii_case(&lower))
        .map(|o| o.to_string())
        .ok_or_else(|| format!("invalid value '{}': use one of: {}", raw.trim(), options.join(", ")))
}

pub fn normalize_int(raw: &str, min: u32, max: u32) -> Result<String, String> {
    match raw.trim().parse::<u32>() {
        Ok(v) if (min..=max).contains(&v) => Ok(v.to_string()),
        _ => Err(format!("invalid number '{}': use a whole number from {} to {}", raw.trim(), min, max)),
    }
}

pub fn normalize_clock(raw: &str) -> Result<String, String> {
    let err = || format!("invalid time '{}': use HH:MM (24h), e.g. 02:00, 04:00", raw.trim());
    let (h, m) = raw.trim().split_once(':').ok_or_else(err)?;
    let (h, m): (u32, u32) = (h.parse().map_err(|_| err())?, m.parse().map_err(|_| err())?);
    if h > 23 || m > 59 || raw.trim().split_once(':').is_some_and(|(_, mm)| mm.len() != 2) {
        return Err(err());
    }
    Ok(format!("{:02}:{:02}", h, m))
}

/// One firewall port spec: `22`, `22/tcp`, `51820/udp`, `6000:6007/tcp` (ufw requires a protocol for ranges).
pub fn normalize_port_spec(raw: &str) -> Result<String, String> {
    let s = raw.trim().to_ascii_lowercase();
    let err = || format!("invalid port '{}': use port/proto, e.g. 22/tcp, 80/tcp, 443/tcp, 51820/udp", raw.trim());
    let (ports, proto) = match s.split_once('/') {
        Some((p, proto)) if proto == "tcp" || proto == "udp" => (p.to_string(), Some(proto.to_string())),
        Some(_) => return Err(err()),
        None => (s.clone(), None),
    };
    let valid_port = |p: &str| p.parse::<u32>().is_ok_and(|v| (1..=65535).contains(&v));
    match ports.split_once(':') {
        Some((a, b)) => {
            let ok = valid_port(a) && valid_port(b) && a.parse::<u32>().ok() < b.parse::<u32>().ok() && proto.is_some();
            if !ok {
                return Err(err());
            }
        }
        None if !valid_port(&ports) => return Err(err()),
        None => {}
    }
    let ports = ports.split(':').map(|p| p.parse::<u32>().map(|v| v.to_string()).unwrap_or_default()).collect::<Vec<_>>().join(":");
    Ok(match proto {
        Some(p) => format!("{}/{}", ports, p),
        None => ports,
    })
}

pub fn normalize_ports(raw: &str) -> Result<String, String> {
    let mut out: Vec<String> = Vec::new();
    for item in raw.split([',', ' ']).filter(|s| !s.trim().is_empty()) {
        let spec = normalize_port_spec(item)?;
        if !out.contains(&spec) {
            out.push(spec);
        }
    }
    if out.is_empty() {
        return Err("enter at least one port, e.g. 22/tcp".to_string());
    }
    Ok(out.join(","))
}

pub fn normalize_subset(raw: &str, options: &[&'static str]) -> Result<String, String> {
    let mut out: Vec<&str> = Vec::new();
    for item in raw.split([',', ' ']).map(str::trim).filter(|s| !s.is_empty()) {
        let Some(o) = options.iter().find(|o| **o == item) else {
            return Err(format!("unknown item '{}': use a comma-separated list of: {}", item, options.join(", ")));
        };
        if !out.contains(o) {
            out.push(o);
        }
    }
    if out.is_empty() {
        return Err("enter at least one item, or '-' for none".to_string());
    }
    Ok(out.join(","))
}

// ---------------------------------------------------------------------------------------------------------------------
// Sizes (systemd / journalctl, base 1024)
// ---------------------------------------------------------------------------------------------------------------------

const SIZE_UNITS: &[(char, u32)] = &[('K', 1), ('M', 2), ('G', 3), ('T', 4), ('P', 5), ('E', 6)];

fn split_number(s: &str) -> (&str, &str) {
    let idx = s.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(s.len());
    (&s[..idx], &s[idx..])
}

fn is_plain_number(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_digit() || c == '.') && s.chars().filter(|c| *c == '.').count() <= 1 && s != "."
}

/// Parse a size as printed by journalctl or written in journald.conf: `1.8G`, `96.0M`, `512B`, `200MiB`, `4096` (bytes).
pub fn parse_size(raw: &str) -> Option<u64> {
    let s = raw.trim();
    let s = s.strip_suffix("iB").or_else(|| s.strip_suffix('B')).unwrap_or(s).trim();
    let (num, unit) = split_number(s);
    if !is_plain_number(num) {
        return None;
    }
    let value: f64 = num.parse().ok()?;
    if !value.is_finite() || value < 0.0 {
        return None;
    }
    let power = match unit.trim() {
        "" => 0,
        u if u.chars().count() == 1 => {
            let c = u.chars().next()?.to_ascii_uppercase();
            SIZE_UNITS.iter().find(|(uc, _)| *uc == c)?.1
        }
        _ => return None,
    };
    Some((value * 1024f64.powi(power as i32)) as u64)
}

/// Validate a user-entered size. An explicit K/M/G/T unit is required (a bare `200` would mean 200 bytes);
/// lowercase units are normalized: `200m` → `200M`.
pub fn normalize_size_input(raw: &str) -> Result<String, String> {
    let err = || format!("invalid size '{}': use a number + unit (K M G T), e.g. 200M, 500M, 1G", raw.trim());
    let s = raw.trim();
    let (num, unit) = split_number(s);
    if !is_plain_number(num) || unit.chars().count() != 1 {
        return Err(err());
    }
    let unit = unit.to_ascii_uppercase();
    if !matches!(unit.as_str(), "K" | "M" | "G" | "T") {
        return Err(err());
    }
    match num.parse::<f64>() {
        Ok(v) if v.is_finite() && v > 0.0 => Ok(format!("{}{}", num, unit)),
        _ => Err(err()),
    }
}

/// Human size in journalctl style: `512B`, `4.0K`, `96.0M`, `1.8G`.
pub fn format_size(bytes: u64) -> String {
    if bytes < 1024 {
        return format!("{}B", bytes);
    }
    let mut value = bytes as f64;
    let mut unit = 'B';
    for (c, _) in SIZE_UNITS {
        if value < 1024.0 {
            break;
        }
        value /= 1024.0;
        unit = *c;
    }
    format!("{:.1}{}", value, unit)
}

/// Size of a directory tree in bytes via `du -sk` (as root when possible, so unreadable subdirs are counted).
pub fn du_bytes(path: &str) -> Option<u64> {
    if !Path::new(path).exists() {
        return None;
    }
    let cmd = format!("du -sk {}", util::shell_single_quote(path));
    let out = exec_root_noninteractive(&cmd).unwrap_or_else(|| util::exec(&format!("{} 2>/dev/null", cmd), false, false).1);
    out.split_whitespace().next()?.parse::<u64>().ok().map(|k| k * 1024)
}

// ---------------------------------------------------------------------------------------------------------------------
// Timespans (systemd.time) & dates
// ---------------------------------------------------------------------------------------------------------------------

// Matched case-sensitively, as systemd does (`m` = minutes, `M` = months)
const TIME_UNITS: &[(&str, u64)] = &[
    ("seconds", 1),
    ("second", 1),
    ("sec", 1),
    ("s", 1),
    ("minutes", 60),
    ("minute", 60),
    ("min", 60),
    ("m", 60),
    ("hours", 3_600),
    ("hour", 3_600),
    ("hr", 3_600),
    ("h", 3_600),
    ("days", 86_400),
    ("day", 86_400),
    ("d", 86_400),
    ("weeks", 604_800),
    ("week", 604_800),
    ("w", 604_800),
    ("months", 2_629_800),
    ("month", 2_629_800),
    ("M", 2_629_800),
    ("years", 31_557_600),
    ("year", 31_557_600),
    ("y", 31_557_600),
];

/// Parse a systemd timespan into seconds: `7d`, `2w`, `1month`, `1w 2d`, `12h30min`; a bare number means seconds.
pub fn parse_timespan(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if is_plain_number(s) {
        return s.parse::<f64>().ok().map(|v| v as u64);
    }

    let mut total = 0f64;
    let mut rest = s;
    while !rest.is_empty() {
        rest = rest.trim_start();
        let (num, after) = split_number(rest);
        if !is_plain_number(num) {
            return None;
        }
        let after = after.trim_start();
        let unit_len = after.find(|c: char| !c.is_ascii_alphabetic()).unwrap_or(after.len());
        let unit = &after[..unit_len];
        let mult = TIME_UNITS.iter().find(|(u, _)| *u == unit)?.1;
        total += num.parse::<f64>().ok()? * mult as f64;
        rest = after[unit_len..].trim_start();
    }
    Some(total as u64)
}

/// Validate a user-entered timespan. A unit is required (a bare `7` would mean 7 seconds).
pub fn normalize_time_input(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    let err = || format!("invalid time '{}': use a number + unit (h d w month y), e.g. 7d, 2w, 1month", s);
    if is_plain_number(s) {
        return Err(err());
    }
    match parse_timespan(s) {
        // `1w 2d` → `1w2d`: systemd accepts both, and the value ends up unquoted in commands like --vacuum-time=
        Some(secs) if secs > 0 => Ok(s.split_whitespace().collect()),
        _ => Err(err()),
    }
}

/// Days since 1970-01-01 for a civil date (proleptic Gregorian).
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Civil date for days since 1970-01-01 (inverse of `days_from_civil`).
pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

/// `YYYY-MM-DD HH:MM:SS UTC` for a Unix timestamp, as accepted by systemd calendar specs.
pub fn format_utc_calendar(epoch_secs: u64) -> String {
    let (y, m, d) = civil_from_days((epoch_secs / 86_400) as i64);
    let rem = epoch_secs % 86_400;
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC", y, m, d, rem / 3_600, rem % 3_600 / 60, rem % 60)
}

/// `YYYY-MM-DD` for days since the epoch.
pub fn format_date(days: i64) -> String {
    let (y, m, d) = civil_from_days(days);
    format!("{:04}-{:02}-{:02}", y, m, d)
}

/// Parse `YYYY-MM-DD` into days since the epoch.
pub fn parse_date_days(s: &str) -> Option<i64> {
    let mut it = s.split('-');
    let (y, m, d) = (it.next()?.parse().ok()?, it.next()?.parse().ok()?, it.next()?.parse().ok()?);
    Some(days_from_civil(y, m, d))
}

/// Unix time of a journal / ISO timestamp: `2026-12-13T09:58:01+0000`, `…+07:00`, `…Z`, `2026-12-13 09:58:01`.
pub fn parse_iso_epoch(ts: &str) -> Option<i64> {
    let date = parse_date_days(ts.get(..10)?)?;
    let num = |r: std::ops::Range<usize>| ts.get(r)?.parse::<i64>().ok();
    let (h, m, s) = (num(11..13)?, num(14..16)?, num(17..19)?);
    let mut rest = &ts[19..];
    if let Some(r) = rest.strip_prefix('.').or_else(|| rest.strip_prefix(',')) {
        rest = r.trim_start_matches(|c: char| c.is_ascii_digit());
    }
    let offset = match rest.chars().next() {
        None | Some('Z') => 0,
        Some(sign @ ('+' | '-')) => {
            let digits: String = rest[1..].chars().filter(char::is_ascii_digit).collect();
            let (oh, om) = (digits.get(..2)?.parse::<i64>().ok()?, digits.get(2..4).unwrap_or("0").parse::<i64>().ok()?);
            let secs = oh * 3_600 + om * 60;
            if sign == '-' { -secs } else { secs }
        }
        _ => return None,
    };
    Some(date * 86_400 + h * 3_600 + m * 60 + s - offset)
}

/// `35 min ago`, `5 hours ago`, `12 days ago` for a time `secs` seconds back.
pub fn ago(secs: i64) -> String {
    match secs.max(0) {
        s if s < 120 => "just now".to_string(),
        s if s < 7_200 => format!("{} min ago", s / 60),
        s if s < 172_800 => format!("{} hours ago", s / 3_600),
        s => format!("{} days ago", s / 86_400),
    }
}

pub fn today_days() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| (d.as_secs() / 86_400) as i64).unwrap_or(0)
}

/// Age in whole days of a file's mtime.
pub fn file_age_days(path: &str) -> Option<i64> {
    let modified = std::fs::metadata(path).ok()?.modified().ok()?;
    let secs = SystemTime::now().duration_since(modified).map(|d| d.as_secs()).unwrap_or(0);
    Some((secs / 86_400) as i64)
}

// ---------------------------------------------------------------------------------------------------------------------
// Review findings & output
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Ok,
    Info,
    Warn,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub level: Level,
    pub message: String,
    pub fix: Option<String>,
    /// Lines shown indented under the message (what happened, how to fix it).
    pub details: Vec<String>,
}

impl Finding {
    pub fn new(level: Level, message: impl Into<String>) -> Self {
        Self { level, message: message.into(), fix: None, details: Vec::new() }
    }

    pub fn with_fix(mut self, fix: &str) -> Self {
        self.fix = Some(fix.to_string());
        self
    }

    pub fn with_details(mut self, details: Vec<String>) -> Self {
        self.details = details;
        self
    }
}

pub fn ok(message: impl Into<String>) -> Finding {
    Finding::new(Level::Ok, message)
}

pub fn info(message: impl Into<String>) -> Finding {
    Finding::new(Level::Info, message)
}

pub fn warn(message: impl Into<String>) -> Finding {
    Finding::new(Level::Warn, message)
}

pub fn fail(message: impl Into<String>) -> Finding {
    Finding::new(Level::Fail, message)
}

pub fn worst_level(findings: &[Finding]) -> Level {
    findings.iter().map(|f| f.level).max().unwrap_or(Level::Ok)
}

/// Render findings as `  ✓ / · / ⚠ / ✗ message` lines followed by a single deduplicated `fix:` line.
pub fn render_findings(findings: &[Finding]) -> Vec<String> {
    let mut lines = Vec::new();
    let mut fixes: Vec<&str> = Vec::new();
    for f in findings {
        let mark = match f.level {
            Level::Ok => color::green("✓"),
            Level::Info => color::gray("·"),
            Level::Warn => color::yellow("⚠"),
            Level::Fail => color::red("✗"),
        };
        let msg = if f.level == Level::Info { color::gray(&f.message) } else { f.message.clone() };
        lines.push(format!("  {} {}", mark, msg));
        lines.extend(f.details.iter().map(|d| format!("      {}", d)));
        if let Some(fix) = &f.fix
            && !fixes.contains(&fix.as_str())
        {
            fixes.push(fix);
        }
    }
    if !fixes.is_empty() {
        lines.push(format!("  {} {}", color::gray("fix:"), color::yellow(&fixes.join(" && "))));
    }
    lines
}

/// `<topic> review` output: a title line plus the rendered findings.
pub fn print_review(topic: &str, findings: &[Finding]) {
    let mut lines = vec![format!("{} {}", color::bold_green(topic), color::gray("review"))];
    lines.extend(render_findings(findings));
    util::print(lines.join("\n"));
}

pub fn indent(text: &str) -> String {
    text.lines().map(|l| format!("  {}", l)).collect::<Vec<_>>().join("\n")
}

/// `  label            value` row used by every `show` output.
pub fn row(label: &str, value: impl AsRef<str>) -> String {
    format!("  {:<18}{}", label, value.as_ref())
}

/// Simple left-aligned table; widths ignore ANSI color codes.
pub fn table(headers: &[&str], rows: &[Vec<String>]) -> Vec<String> {
    let mut widths: Vec<usize> = headers.iter().map(|h| h.len()).collect();
    for r in rows {
        for (i, cell) in r.iter().enumerate() {
            if i < widths.len() {
                widths[i] = widths[i].max(util::visible_width(cell));
            }
        }
    }
    let fmt_row = |cells: Vec<String>| {
        let mut line = String::from("  ");
        for (i, cell) in cells.iter().enumerate() {
            let pad = widths.get(i).copied().unwrap_or(0).saturating_sub(util::visible_width(cell));
            line.push_str(cell);
            if i + 1 < cells.len() {
                line.push_str(&" ".repeat(pad + 2));
            }
        }
        line
    };
    let mut out = vec![fmt_row(headers.iter().map(|h| color::gray(h)).collect())];
    out.extend(rows.iter().map(|r| fmt_row(r.clone())));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Text without ANSI colors.
    fn plain(t: &str) -> String {
        let mut out = String::new();
        let mut esc = false;
        for c in t.chars() {
            match c {
                '\x1b' => esc = true,
                'm' if esc => esc = false,
                _ if esc => {}
                _ => out.push(c),
            }
        }
        out
    }

    #[test]
    fn test_guided_question() {
        let spec = PromptSpec {
            flag: "--password-auth",
            label: "PasswordAuthentication",
            about: "allow logging in with a password",
            hint: "no, yes",
            default: "no".into(),
            kind: ValueKind::Choice(YES_NO),
            now: "yes".into(),
            why: "bots try passwords all day",
            breaks: "logging in without your key",
            advice: "no",
            ask: "allow logging in with a password?",
            ..Default::default()
        };
        let out = plain(&render_question(&spec, "[1/5] ").join("\n"));
        assert!(out.starts_with("[1/5] PasswordAuthentication   now: yes"), "{}", out);
        for part in ["does    allow logging", "why     bots", "breaks  logging in", "advice  no"] {
            assert!(out.contains(part), "{} missing in {}", part, out);
        }
        assert!(!out.contains("options"), "a yes/no question doesn't list its options: {}", out);
        let port = PromptSpec { label: "Port", about: "the port", hint: "22, 2222", kind: ValueKind::Port, ..Default::default() };
        let out = plain(&render_question(&port, "").join("\n"));
        assert!(out.contains("e.g.    22, 2222") && !out.contains("now:") && !out.contains("why"), "{}", out);
        assert!(is_yes_no(ValueKind::Choice(&["no", "yes"])) && !is_yes_no(ValueKind::Choice(&["allow", "limit"])));
    }

    #[test]
    fn test_question_numbers_and_answers() {
        let opts = parse_action_args(&["--port".to_string(), "22".to_string()], &["--port"], &[]).unwrap();
        begin_questions(&opts, &["--password-auth", "--port", "--x11"]);
        assert_eq!(question_number("--password-auth"), "[1/2] ", "--port comes from the command line: not counted");
        assert_eq!(question_number("--reboot-time"), "↳ ", "a follow-up");
        assert_eq!(question_number("--x11"), "[2/2] ");
        let yes = parse_action_args(&["-y".to_string()], &[], &[]).unwrap();
        begin_questions(&yes, &["--x11"]);
        assert_eq!(question_number("--x11"), "", "-y asks nothing");

        let answers = vec![
            ("PasswordAuthentication".to_string(), "yes".to_string(), "no".to_string()),
            ("Port".to_string(), "22".to_string(), "22".to_string()),
            ("apt cache".to_string(), String::new(), "yes".to_string()),
            ("rotated logs".to_string(), String::new(), "no".to_string()),
            ("MaxRetentionSec".to_string(), "none".to_string(), "-".to_string()),
        ];
        let out = plain(&render_answers(&answers).join("\n"));
        assert!(out.contains("✓ PasswordAuthentication  yes → no"), "{}", out);
        assert!(out.contains("· Port                    22 (unchanged)"), "{}", out);
        assert!(out.contains("✓ apt cache               yes") && out.contains("· rotated logs            no"), "{}", out);
        assert!(out.contains("· MaxRetentionSec         none (unchanged)"), "{}", out);
    }

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn test_parse_os_release() {
        let os =
            parse_os_release("PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n");
        assert_eq!(os.id, "debian");
        assert_eq!(os.pretty_name, "Debian GNU/Linux 12 (bookworm)");
        assert_eq!((os.version_id.as_str(), os.version_codename.as_str()), ("12", "bookworm"));
        assert!(os.is_debian_like());

        let ubuntu = parse_os_release("ID=ubuntu\nID_LIKE=debian\n");
        assert!(ubuntu.is_debian_like());
        assert_eq!(ubuntu.label(), "ubuntu");

        let fedora = parse_os_release("ID=fedora\n");
        assert!(!fedora.is_debian_like());
    }

    #[test]
    fn test_parse_passwd_and_login_shell() {
        let users = parse_passwd(
            "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nandy:x:1000:1000:,,,:/home/andy:/bin/zsh\nbroken\n",
        );
        assert_eq!(users.len(), 3);
        assert_eq!((users[2].name.as_str(), users[2].uid, users[2].home.as_str()), ("andy", 1000, "/home/andy"));
        assert!(users[0].has_login_shell() && !users[1].has_login_shell() && users[2].has_login_shell());
        assert_eq!(users[2].gid, 1000);
    }

    #[test]
    fn test_accounts_sessions_and_addresses() {
        // an empty shell field means /bin/sh: that account can log in
        let users = parse_passwd("svc:x:999:999::/srv/svc:\nandy:x:1000:1000::/home/andy:/bin/bash\n");
        assert!(users[0].has_login_shell(), "an empty shell is /bin/sh");
        // accounts from another source (a cloud login service, a directory) are added; a local one of that name wins
        let extra = parse_passwd("andy:x:2000:2000::/home/other:/bin/sh\nsa_123:x:3000:3000::/home/sa_123:/bin/bash\n");
        let all = merge_passwd(users.clone(), extra);
        assert_eq!(all.iter().map(|p| (p.name.as_str(), p.uid)).collect::<Vec<_>>(), vec![("svc", 999), ("andy", 1000), ("sa_123", 3000)]);

        // the kernel's login uid names the account SSH logged in as, also after `su -`; 4294967295 = not set
        assert_eq!(loginuid_user("1000\n", &users).as_deref(), Some("andy"));
        assert_eq!(loginuid_user("4294967295", &users), None);
        assert_eq!(loginuid_user("", &users), None);
        assert_eq!(loginuid_user("4242", &users), None, "no such account");

        assert_eq!(ssh_test_command_for(22, "andy", Some("203.0.113.5")), "ssh andy@203.0.113.5");
        assert_eq!(ssh_test_command_for(2222, "andy", None), "ssh -p 2222 andy@<server>");
        for private in ["10.0.0.5", "172.16.3.4", "192.168.1.9", "100.64.0.1", "169.254.169.254", "127.0.0.1", "fd00::1", "fe80::1", "::1"]
        {
            assert!(is_private_address(private), "{}", private);
        }
        for public in ["203.0.113.5", "8.8.8.8", "100.128.0.1", "172.32.0.1", "2001:db8::1", "not an address"] {
            assert!(!is_private_address(public), "{}", public);
        }
    }

    #[test]
    fn test_container_kind() {
        // systemd-detect-virt has the word where it is installed
        assert_eq!(container_kind("docker", false, false, ""), Some("docker".to_string()));
        assert_eq!(container_kind("lxc", true, false, ""), Some("lxc".to_string()));
        assert_eq!(container_kind("none", true, true, "container=lxc\0"), None, "a VM that happens to hold such a file");
        // without it (a container image without systemd): the marks the runtimes leave
        assert_eq!(container_kind("", true, false, ""), Some("docker".to_string()));
        assert_eq!(container_kind("", false, true, ""), Some("podman".to_string()));
        assert_eq!(container_kind("", false, false, "PATH=/usr/bin\0container=lxc\0HOME=/root\0"), Some("lxc".to_string()));
        assert_eq!(container_kind("", true, false, "container=podman\0"), Some("podman".to_string()));
        assert_eq!(container_kind("", false, false, "PATH=/usr/bin\0container=\0"), None);
        assert_eq!(container_kind("", false, false, ""), None);
    }

    #[test]
    fn test_child_path_root_writes_and_bullets() {
        // tools like ufw, nft, sysctl and blkid live in sbin, which a login user's PATH often lacks
        assert_eq!(child_path("/usr/bin:/bin"), "/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin");
        assert_eq!(child_path("/usr/sbin:/usr/bin::/sbin"), "/usr/sbin:/usr/bin:/sbin:/usr/local/sbin");
        assert_eq!(child_path(""), "/usr/local/sbin:/usr/sbin:/sbin");

        // a temporary file next to the target, then one rename: never a half-written or empty file
        let script = root_write_script("/etc/ssh/sshd_config.d/90-sq.conf", "0644");
        assert!(script.starts_with("umask 022; mkdir -p '/etc/ssh/sshd_config.d' || exit 1;"), "{}", script);
        assert!(script.contains("mktemp \"${f%/*}/.sq-write.XXXXXX\"") && script.contains("chmod 0644 \"$t\" && mv -f \"$t\" \"$f\""));
        assert!(script.contains("readlink -f '/etc/ssh/sshd_config.d/90-sq.conf'"), "a symlinked target is written through the link");
        assert!(script.ends_with("rm -f \"$t\"; exit 1") && !script.contains("tee "));

        let text = "one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen \
                    eighteen nineteen twenty twenty-one twenty-two";
        let lines = bullet(2, "-", text);
        assert!(lines.len() >= 2 && lines[0].starts_with("  - one two") && lines[1].starts_with("    "), "{:?}", lines);
        assert!(lines.iter().all(|l| l.chars().count() <= 100), "{:?}", lines);
        assert_eq!(bullet(0, "*", "short"), vec!["* short"]);
        assert_eq!(wrap("", 10), vec![""]);

        assert_eq!(format_date(0), "1970-01-01");
        assert_eq!(format_date(parse_date_days("2026-12-13").unwrap()), "2026-12-13");
        assert_eq!(format_date(parse_date_days("2028-02-29").unwrap() + 1), "2028-03-01");
    }

    #[test]
    fn test_parse_group_and_members() {
        let groups = parse_group("root:x:0:\nsudo:x:27:andy, bob\ngoogle-sudoers:x:1001:\nbroken\n");
        assert_eq!(groups.len(), 3);
        assert_eq!(groups[1].members, vec!["andy", "bob"]);
        let passwd = parse_passwd("carl:x:1002:1001::/home/carl:/bin/bash\nandy:x:1000:1000::/home/andy:/bin/bash\n");
        // carl's primary group is google-sudoers: not in the member field, still a member
        assert_eq!(groups[2].all_members(&passwd), vec!["carl"]);
        assert_eq!(groups[1].all_members(&passwd), vec!["andy", "bob"]);
    }

    #[test]
    fn test_parse_journal_line() {
        let l = "2026-12-13T09:58:01+0000 gce-sg sshd[4242]: Accepted publickey for andy from 203.0.113.5 port 51234 ssh2: ED25519";
        assert_eq!(
            parse_journal_line(l),
            Some(("2026-12-13T09:58:01+0000", "sshd", "Accepted publickey for andy from 203.0.113.5 port 51234 ssh2: ED25519"))
        );
        assert_eq!(parse_journal_line("-- Boot 1234 --"), None);
        assert_eq!(short_time("2026-12-13T09:58:01+0000"), "2026-12-13 09:58");
    }

    #[test]
    fn test_parse_size() {
        assert_eq!(parse_size("512B"), Some(512));
        assert_eq!(parse_size("4096"), Some(4096));
        assert_eq!(parse_size("200M"), Some(200 * 1024 * 1024));
        assert_eq!(parse_size("200MiB"), Some(200 * 1024 * 1024));
        assert_eq!(parse_size("1.5G"), Some(1_610_612_736));
        assert_eq!(parse_size("96.0M"), Some(100_663_296));
        assert_eq!(parse_size("1g"), Some(1024 * 1024 * 1024));
        assert_eq!(parse_size(""), None);
        assert_eq!(parse_size("abc"), None);
        assert_eq!(parse_size("10X"), None);
        assert_eq!(parse_size("1.2.3M"), None);
    }

    #[test]
    fn test_normalize_size_input() {
        assert_eq!(normalize_size_input("200M"), Ok("200M".to_string()));
        assert_eq!(normalize_size_input(" 500m "), Ok("500M".to_string()));
        assert_eq!(normalize_size_input("1.5G"), Ok("1.5G".to_string()));
        assert!(normalize_size_input("200").is_err(), "bare number would mean bytes");
        assert!(normalize_size_input("0M").is_err());
        assert!(normalize_size_input("200MB").is_err());
        assert!(normalize_size_input("200P").is_err());
        assert!(normalize_size_input("-").is_err());
        assert!(normalize_size_input("").is_err());
    }

    #[test]
    fn test_format_size() {
        assert_eq!(format_size(512), "512B");
        assert_eq!(format_size(4096), "4.0K");
        assert_eq!(format_size(100_663_296), "96.0M");
        assert_eq!(format_size(1_932_735_283), "1.8G");
    }

    #[test]
    fn test_parse_timespan() {
        assert_eq!(parse_timespan("7d"), Some(7 * 86_400));
        assert_eq!(parse_timespan("2w"), Some(2 * 604_800));
        assert_eq!(parse_timespan("1month"), Some(2_629_800));
        assert_eq!(parse_timespan("1M"), Some(2_629_800));
        assert_eq!(parse_timespan("30m"), Some(1_800));
        assert_eq!(parse_timespan("1w 2d"), Some(604_800 + 2 * 86_400));
        assert_eq!(parse_timespan("12h30min"), Some(12 * 3_600 + 1_800));
        assert_eq!(parse_timespan("604800"), Some(604_800));
        assert_eq!(parse_timespan("7x"), None);
        assert_eq!(parse_timespan("d"), None);
        assert_eq!(parse_timespan(""), None);
    }

    #[test]
    fn test_normalize_time_input() {
        assert_eq!(normalize_time_input("7d"), Ok("7d".to_string()));
        assert_eq!(normalize_time_input(" 1month "), Ok("1month".to_string()));
        assert_eq!(normalize_time_input("1w 2d"), Ok("1w2d".to_string()), "no spaces: the value is used unquoted in commands");
        assert_eq!(normalize_time_input("7 d"), Ok("7d".to_string()));
        assert!(normalize_time_input("7").is_err(), "bare number would mean seconds");
        assert!(normalize_time_input("0d").is_err());
        assert!(normalize_time_input("7days!").is_err());
    }

    #[test]
    fn test_validate_value_optional_dash() {
        assert_eq!(validate_value(ValueKind::Time, true, "-"), Ok("-".to_string()));
        assert!(validate_value(ValueKind::Time, false, "-").is_err());
        assert_eq!(validate_value(ValueKind::Size, true, "-"), Ok("-".to_string()));
        assert_eq!(validate_value(ValueKind::Ports, true, "-"), Ok("-".to_string()));
    }

    #[test]
    fn test_validate_choice_int_port_clock() {
        const YES_NO: &[&str] = &["yes", "no"];
        assert_eq!(validate_value(ValueKind::Choice(YES_NO), false, " YES "), Ok("yes".to_string()));
        assert!(validate_value(ValueKind::Choice(YES_NO), false, "maybe").unwrap_err().contains("yes, no"));
        assert_eq!(validate_value(ValueKind::Int(1, 10), false, "3"), Ok("3".to_string()));
        assert!(validate_value(ValueKind::Int(1, 10), false, "11").is_err());
        assert!(validate_value(ValueKind::Int(1, 10), false, "-1").is_err());
        assert_eq!(validate_value(ValueKind::Port, false, "2222"), Ok("2222".to_string()));
        assert!(validate_value(ValueKind::Port, false, "0").is_err());
        assert!(validate_value(ValueKind::Port, false, "70000").unwrap_err().contains("invalid port"));
        assert_eq!(validate_value(ValueKind::Clock, false, "4:00"), Ok("04:00".to_string()));
        assert_eq!(validate_value(ValueKind::Clock, false, "23:59"), Ok("23:59".to_string()));
        assert!(validate_value(ValueKind::Clock, false, "24:00").is_err());
        assert!(validate_value(ValueKind::Clock, false, "4:0").is_err());
        assert!(validate_value(ValueKind::Clock, false, "4").is_err());
    }

    #[test]
    fn test_normalize_ports() {
        assert_eq!(normalize_ports("22/tcp, 80/TCP,443/tcp"), Ok("22/tcp,80/tcp,443/tcp".to_string()));
        assert_eq!(normalize_ports("51820/udp 22"), Ok("51820/udp,22".to_string()));
        assert_eq!(normalize_ports("22/tcp,22/tcp"), Ok("22/tcp".to_string()));
        assert_eq!(normalize_ports("6000:6007/tcp"), Ok("6000:6007/tcp".to_string()));
        assert!(normalize_ports("6000:6007").is_err(), "ranges need a protocol");
        assert!(normalize_ports("7000:6000/tcp").is_err());
        assert!(normalize_ports("22/icmp").is_err());
        assert!(normalize_ports("http").is_err());
        assert!(normalize_ports("").is_err());
    }

    #[test]
    fn test_normalize_subset() {
        const KEYS: &[&str] = &["a.b", "c.d", "e.f"];
        assert_eq!(normalize_subset("c.d, a.b,c.d", KEYS), Ok("c.d,a.b".to_string()));
        assert!(normalize_subset("x.y", KEYS).unwrap_err().contains("unknown item"));
        assert!(normalize_subset(" ", KEYS).is_err());
    }

    #[test]
    fn test_parse_action_args() {
        let parsed =
            parse_action_args(&args(&["--max-use", "300M", "--max-age=7d", "-y", "--dry-run"]), &["--max-use", "--max-age"], &[]).unwrap();
        assert_eq!(parsed.value("--max-use").map(String::as_str), Some("300M"));
        assert_eq!(parsed.value("--max-age").map(String::as_str), Some("7d"));
        assert!(parsed.yes && parsed.dry_run && !parsed.help);

        // `-` is a valid value (leave unset / skip)
        let dash = parse_action_args(&args(&["--time", "-"]), &["--time"], &[]).unwrap();
        assert_eq!(dash.value("--time").map(String::as_str), Some("-"));

        let flags = parse_action_args(&args(&["--no-sudo", "--no-revert"]), &[], &["--no-sudo", "--no-revert"]).unwrap();
        assert!(flags.has("--no-sudo") && flags.has("--no-revert") && !flags.has("--other"));

        assert!(parse_action_args(&args(&["--bogus"]), &["--max-use"], &[]).is_err());
        assert!(parse_action_args(&args(&["--max-use"]), &["--max-use"], &[]).is_err());
        assert!(parse_action_args(&args(&["--max-use", "--yes"]), &["--max-use"], &[]).is_err());
        assert!(parse_action_args(&args(&["--no-sudo"]), &[], &[]).is_err());
    }

    #[test]
    fn test_render_findings_dedups_fixes_and_worst_level() {
        let findings = vec![
            fail("not set").with_fix("sq linux journal update"),
            warn("too big").with_fix("sq linux journal clean"),
            warn("again").with_fix("sq linux journal update"),
            info("optional"),
        ];
        let lines = render_findings(&findings);
        assert_eq!(lines.len(), 5);
        assert!(lines[4].contains("sq linux journal update") && lines[4].contains("&& ") && lines[4].contains("sq linux journal clean"));
        assert_eq!(lines[4].matches("journal update").count(), 1);
        assert_eq!(worst_level(&findings), Level::Fail);
        assert_eq!(worst_level(&[]), Level::Ok);
    }

    #[test]
    fn test_file_backup_scripts() {
        let b = FileBackup::new("ssh", &["/etc/ssh/sshd_config.d/10-sq.conf"]);
        assert_eq!(b.dir, "/var/lib/sq/revert/ssh");
        let take = b.take_script();
        assert!(take.starts_with("rm -rf '/var/lib/sq/revert/ssh' && mkdir -p"));
        assert!(take.contains("cp -a '/etc/ssh/sshd_config.d/10-sq.conf' '/var/lib/sq/revert/ssh/etc__ssh__sshd_config.d__10-sq.conf'"));
        let restore = b.restore_script();
        assert!(
            restore.contains("then cp -a '/var/lib/sq/revert/ssh/etc__ssh__sshd_config.d__10-sq.conf' '/etc/ssh/sshd_config.d/10-sq.conf'")
        );
        assert!(restore.contains("else rm -f '/etc/ssh/sshd_config.d/10-sq.conf'"));
    }

    #[test]
    fn test_glob_classes_and_paths() {
        assert!(wildcard_match("[0-9]*.conf", "10-sq.conf"));
        assert!(!wildcard_match("[!0-9]*.conf", "10-sq.conf"));
        assert!(wildcard_match("[a-z]?-sq.conf", "x0-sq.conf"));
        assert!(wildcard_match("*.conf", "10-sq.conf") && !wildcard_match("*.conf", "10-sq.conf~"));
        assert!(wildcard_match("a[", "a["), "an unterminated class is a literal '['");
        assert!(glob_path_match("/etc/ssh/sshd_config.d/[0-9]*.conf", "/etc/ssh/sshd_config.d/10-sq.conf"));
        assert!(glob_path_match("/etc/ssh/*.d/*.conf", "/etc/ssh/sshd_config.d/10-sq.conf"));
        assert!(!glob_path_match("/etc/ssh/*.conf", "/etc/ssh/sshd_config.d/10-sq.conf"), "* doesn't cross /");
        assert!(glob_path_match("/etc/ssh/./sshd_config.d/*.conf", "/etc/ssh/sshd_config.d/10-sq.conf"), "Include ./sshd_config.d/*.conf");
        assert!(glob_path_match("/etc/ssh//sshd_config.d/*.conf", "/etc/ssh/sshd_config.d/10-sq.conf"));
        assert!(!glob_path_match("etc/ssh/sshd_config.d/*.conf", "/etc/ssh/sshd_config.d/10-sq.conf"));
    }

    #[test]
    fn test_revert_script_claims_the_decision_first() {
        let s = revert_script_content("ssh", "/var/lib/sq/revert/ssh/decided", "cp -a a b; systemctl reload ssh");
        let lines: Vec<&str> = s.lines().filter(|l| !l.starts_with('#')).collect();
        // exits only when the decision directory already exists; any other mkdir failure still reverts;
        // `force` (sq's own revert) always restores
        assert_eq!(
            lines[0],
            "if [ \"$1\" = force ]; then mkdir -p '/var/lib/sq/revert/ssh/decided' 2>/dev/null; else mkdir '/var/lib/sq/revert/ssh/decided' 2>/dev/null || { [ -d '/var/lib/sq/revert/ssh/decided' ] && { echo 'sq: this change was already kept or reverted: nothing to do' >&2; exit 0; }; }; fi"
        );
        assert_eq!(lines[1], "cp -a a b; systemctl reload ssh");
        assert!(s.starts_with("#!/bin/sh\n"));
    }

    #[test]
    fn test_parse_pending_units() {
        let out = "sq-revert-ssh-41.timer   loaded active   waiting Run /bin/sh /var/lib/sq/revert/ssh/revert.sh\n\
                   sq-revert-ssh-40.service loaded inactive dead    /bin/sh /var/lib/sq/revert/ssh/revert.sh\n\
                   sq-revert-ssh-39.service loaded activating start /bin/sh /var/lib/sq/revert/ssh/revert.sh\n";
        assert_eq!(
            parse_pending_units(out),
            vec![
                ("sq-revert-ssh-41.timer".to_string(), "waiting".to_string()),
                ("sq-revert-ssh-39.service".to_string(), "start".to_string())
            ]
        );
        assert!(parse_pending_units("").is_empty());
    }

    #[test]
    fn test_parse_iso_epoch_and_ago() {
        assert_eq!(parse_iso_epoch("1970-01-01T00:00:00+0000"), Some(0));
        assert_eq!(parse_iso_epoch("2026-12-13T08:18:43+0000"), Some(days_from_civil(2026, 12, 13) * 86_400 + 8 * 3_600 + 18 * 60 + 43));
        assert_eq!(parse_iso_epoch("1970-01-01T07:00:00+0700"), Some(0));
        assert_eq!(parse_iso_epoch("1970-01-01T07:00:00+07:00"), Some(0));
        assert_eq!(parse_iso_epoch("1970-01-01T00:00:00-0130"), Some(5_400));
        assert_eq!(parse_iso_epoch("1970-01-01T00:00:01,123456+00:00"), Some(1));
        assert_eq!(parse_iso_epoch("1970-01-01 00:00:02"), Some(2));
        assert_eq!(parse_iso_epoch("1970-01-01T00:00:03Z"), Some(3));
        assert_eq!(parse_iso_epoch("garbage"), None);
        assert_eq!(
            (ago(30), ago(600), ago(18_000), ago(12 * 86_400)),
            ("just now".into(), "10 min ago".into(), "5 hours ago".into(), "12 days ago".into())
        );
    }

    #[test]
    fn test_days_from_civil() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        assert_eq!(parse_date_days("2028-06-30").unwrap() - parse_date_days("2028-06-01").unwrap(), 29);
        assert_eq!(parse_date_days("2026-12-12"), Some(days_from_civil(2026, 12, 12)));
        assert_eq!(parse_date_days("bad"), None);
    }

    #[test]
    fn test_civil_from_days_and_calendar() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        for d in [-1, 59, 60, 11_016, 11_017, 20_799, 21_000, 40_000] {
            let (y, m, dd) = civil_from_days(d);
            assert_eq!(days_from_civil(y, m, dd), d, "roundtrip {}", d);
        }
        assert_eq!(format_utc_calendar(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(format_utc_calendar(1_797_104_040), "2026-12-12 19:34:00 UTC");
    }

    #[test]
    fn test_table_alignment() {
        let lines = table(&["a", "bb"], &[vec!["xxx".into(), "y".into()], vec!["z".into(), "w".into()]]);
        assert_eq!(lines.len(), 3);
        assert!(lines[1].starts_with("  xxx  y"));
        assert!(lines[2].starts_with("  z    w"));
    }
}

/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Shared host helpers for `sq linux` topics: OS detection, binary lookup (incl. sbin), sudo execution,
//! read-only root access for show/review, root-owned file writes, interactive prompts with hints, action flag
//! parsing, and value validation. Findings live in `finding.rs`, the auto-revert in `revert.rs`, the root shell in
//! `root_shell.rs`; what topics need of them is re-exported here, so a topic needs one import.

#[cfg(test)]
pub use super::finding::worst_level;
pub use super::finding::{Finding, Level, REVIEW_FLAGS, fail, finish_topic_review, info, ok, render_findings, unchecked, warn};
pub use super::revert::{FileBackup, Guard, REVERT_SECS, Undo, begin_guarded_update, listening_check, require_revert_tools};
pub use super::root_shell::stop as stop_root_shell;

use super::history;
use super::root_shell::{self, Answer, Reading};
use crate::{color, util};
use std::collections::HashMap;
use std::io::{self, IsTerminal, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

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

pub fn apt_install_cmd(pkgs: &[&str]) -> String {
    sudo(&format!("env DEBIAN_FRONTEND=noninteractive apt-get install -y {}", pkgs.join(" ")))
}

/// Install packages (showing apt's output); refreshes the package lists once if the first attempt fails.
pub fn apt_install(pkgs: &[&str]) -> bool {
    let cmd = apt_install_cmd(pkgs);
    let names: Vec<&str> = pkgs.iter().copied().filter(|p| !p.starts_with('-')).collect();
    history::stays(format!("installed packages stay ({})", names.join(", ")));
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
    read_text("/etc/passwd").map(|c| parse_passwd(&c)).unwrap_or_default()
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
        let out = util::exec(&format!("timeout 5 getent passwd {} 2>/dev/null", util::shell_single_quote(name)), false, false).1;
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
    read_text("/etc/group").map(|c| parse_group(&c)).unwrap_or_default()
}

/// Groups that `/etc/group` does not have but another source does: a directory's.
pub fn groups_of_other_sources(names: &[&str]) -> Vec<GroupEntry> {
    if names.is_empty() || !command_exists("getent") {
        return Vec::new();
    }
    let names: Vec<String> = names.iter().map(|n| util::shell_single_quote(n)).collect();
    parse_group(&util::exec(&format!("timeout 5 getent group -- {} 2>/dev/null", names.join(" ")), false, false).1)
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

static LOGIN_USER: OnceLock<String> = OnceLock::new();

/// Say whose account the checks are about, where nobody is logged in (`sq linux watch run`, started by a timer).
pub fn set_login_user(name: &str) {
    let _ = LOGIN_USER.set(name.to_string());
}

/// The account this session logged in as. The kernel's login uid is set once at login (pam_loginuid) and survives
/// `su` and `sudo`: after `su -` or `sudo su -` it still names the account SSH logs in as, while `SUDO_USER` is gone
/// and `USER` says root. Without it: `SUDO_USER` when run via sudo, otherwise the current user.
pub fn login_user() -> String {
    if let Some(user) = LOGIN_USER.get() {
        return user.clone();
    }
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

/// The `ssh` command to test a fresh login with, e.g. `ssh -S none -p 2222 andy@203.0.113.10`. `-S none` switches
/// connection sharing off: with `ControlMaster auto` in the user's ssh config, a plain `ssh` reuses the session that is
/// already open and "works" while nobody can log in anymore. An IPv6 address goes in as it is: ssh reads
/// `user@[2001:db8::1]` as a host name with brackets and fails to resolve it.
pub fn ssh_test_command(port: u16) -> String {
    ssh_test_command_for(port, &login_user(), ssh_session_endpoint().map(|(ip, _)| ip).as_deref())
}

pub fn ssh_test_command_for(port: u16, user: &str, server_ip: Option<&str>) -> String {
    let port_arg = if port == 22 { String::new() } else { format!("-p {} ", port) };
    format!("ssh -S none {}{}@{}", port_arg, user, server_ip.unwrap_or("<server>"))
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

/// Whoever types the commands sq shows is root. `sq linux watch` runs as root itself, but the commands in its messages
/// are for the account it was set up for.
pub fn typed_by_root() -> bool {
    is_root() && LOGIN_USER.get().is_none_or(|u| u == "root")
}

/// Prefix `cmd` with `sudo ` unless root types it.
pub fn sudo(cmd: &str) -> String {
    if typed_by_root() { cmd.to_string() } else { format!("sudo {}", cmd) }
}

/// The command that runs `script` as root from here.
fn root_script_cmd(script: &str) -> String {
    let cmd = format!("sh -c {}", util::shell_single_quote(script));
    if is_root() { cmd } else { format!("sudo {}", cmd) }
}

/// `sudo sq linux ssh update --port 2222`: this very command, as root.
fn this_as_root(args: &[String]) -> String {
    let words: Vec<String> = ["sudo", "sq"].iter().map(|w| w.to_string()).chain(args.iter().map(|a| util::shell_word(a))).collect();
    words.join(" ")
}

/// Make sure later `sudo` commands run without a password prompt in the middle of the output. Tried without a password
/// first: the default user of a cloud image has no password at all, only a NOPASSWD rule, and `sudo -v` asks for one
/// that does not exist.
pub fn sudo_validate() -> bool {
    if is_root() {
        return true;
    }
    if !command_exists("sudo") {
        eprintln!("{} sudo is not installed; run this command as root.", color::bold_red("error:"));
        return false;
    }
    if sudo_ready() {
        return true;
    }
    let (is_err, _) = util::exec("sudo -v", false, true);
    if is_err {
        eprintln!("{} sudo authentication failed.", color::bold_red("error:"));
        return false;
    }
    // (an account that may run some commands only is refused by sudo itself)
    if !sudo_ready() && util::exec("sudo -n -v 2>/dev/null", false, false).0 {
        // half of a change, or one whose result can't be checked, would be worse than none
        eprintln!(
            "{} sudo asks for the password again for every single command here (timestamp_timeout=0 in its settings?), and this takes many. \
             Nothing was changed. Run it as root:\n  {}",
            color::bold_red("error:"),
            color::cyan(&this_as_root(&std::env::args().skip(1).collect::<Vec<_>>()))
        );
        return false;
    }
    // whoever pressed Ctrl-C at the first question for the password has given it now: from here on root reads
    NO_SUDO.store(false, Ordering::Relaxed);
    true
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
    if root_shell::start() {
        return;
    }
    if !stdin_is_terminal() {
        // nobody to ask: without this, every later read would try sudo again and leave a refusal in the log
        NO_SUDO.store(!sudo_ready(), Ordering::Relaxed);
        return;
    }
    eprintln!("{}", color::gray("some checks need root: sudo asks for your password once (skip them with --no-sudo)"));
    if !root_shell::start_asking() {
        eprintln!("{}", color::yellow("⚠ sudo failed: root-only checks are skipped"));
        NO_SUDO.store(true, Ordering::Relaxed);
    }
}

pub fn root_reads_available() -> bool {
    is_root() || (!NO_SUDO.load(Ordering::Relaxed) && (root_shell::available() || sudo_ready()))
}

/// Run a read-only command as root when that needs no password; `None` without sudo. For whoever has to know why there is
/// no output: `Answer::GaveUp` is also what a command gives that ended its own `timeout` (exit code 124).
pub fn read_as_root(cmd: &str) -> Option<Answer> {
    reading_as_root(Reading::new(cmd))
}

fn reading_as_root(reading: Reading) -> Option<Answer> {
    if is_root() {
        return Some(root_shell::run_directly("", reading).0);
    }
    if NO_SUDO.load(Ordering::Relaxed) {
        return None;
    }
    root_shell::run(reading).or_else(|| Some(root_shell::run_directly(&format!("sudo -n {} ", SUDO_READ_TAG), reading).0))
}

/// Run a read-only command with root privileges only if that needs no password; `None` when it can't or the command
/// fails.
pub fn exec_root_noninteractive(cmd: &str) -> Option<String> {
    match read_as_root(cmd)? {
        Answer::Done(out) => Some(out),
        Answer::Failed | Answer::GaveUp => None,
    }
}

/// Run a read-only command as root when that needs no password and works, else as this user: the output, and whether it
/// is root's.
fn read_as_anyone(reading: Reading) -> (String, bool) {
    if !is_root() {
        match reading_as_root(reading) {
            Some(Answer::Done(out)) => return (out, true),
            Some(Answer::GaveUp) => return (String::new(), true),
            Some(Answer::Failed) | None => {}
        }
    }
    (root_shell::run_directly("", reading).1, is_root())
}

/// The same when it doesn't matter who read it.
pub fn exec_root_or_user(cmd: &str) -> String {
    read_as_anyone(Reading::new(cmd)).0
}

/// Run a read-only script as root when that needs no password, else as this user: `(output, it ran as root)`. What it
/// read before the time limit or an unreadable file still counts. Neither the script nor its arguments are on a command
/// line, where every account could read them.
pub fn read_script(script: &str, args: &[String], seconds: u32) -> (String, bool) {
    let args: Vec<String> = args.iter().map(|a| util::shell_single_quote(a)).collect();
    read_as_anyone(Reading { cmd: &format!("set -- {}\n{}", args.join(" "), script), seconds, partly: true })
}

/// Read a text file. Bytes that are no UTF-8 (an old comment in Latin-1) don't make the rest unreadable.
pub fn read_text(path: impl AsRef<Path>) -> io::Result<String> {
    std::fs::read(path).map(util::text)
}

/// Read a file directly, or via `sudo -n cat` when it is root-only (e.g. 0600 / 0640 config files).
pub fn read_file_maybe_root(path: &str) -> Option<String> {
    match read_text(path) {
        Ok(c) => Some(c),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            exec_root_noninteractive(&format!("cat {}", util::shell_single_quote(path)))
        }
        Err(_) => None,
    }
}

/// Read the journal: `journalctl -q --no-pager <args>` as root when sudo needs no password, otherwise as the user.
/// Returns `(output, complete)`; a user only sees every entry as a member of `adm` or `systemd-journal`.
/// `None` without journalctl, when the journal can't be read at all, or when that took too long. Use `-t`/`-u` filters,
/// not `-g`: `--grep` exits 1 when nothing matches.
pub fn read_journal(args: &str) -> Option<(String, bool)> {
    if !command_exists("journalctl") {
        return None;
    }
    let cmd = format!("journalctl -q --no-pager {}", args);
    match read_as_root(&cmd) {
        Some(Answer::Done(out)) => return Some((out, true)),
        // for a user who sees less of it, it takes as long again
        Some(Answer::GaveUp) => return None,
        Some(Answer::Failed) | None => {}
    }
    match root_shell::run_directly("", Reading::new(&cmd)).0 {
        Answer::Done(out) => Some((out, is_root() || in_log_group())),
        Answer::Failed | Answer::GaveUp => None,
    }
}

fn in_log_group() -> bool {
    util::exec("id -Gn 2>/dev/null", false, false).1.split_whitespace().any(|g| g == "adm" || g == "systemd-journal")
}

/// This user sees the whole system log: root, or a member of `adm` / `systemd-journal`.
pub fn log_readable() -> bool {
    root_reads_available() || in_log_group()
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

/// Run a shell script as root and capture what it says: `(is_err, output)`. Requires a prior `sudo_validate`.
pub fn root_sh(script: &str) -> (bool, String) {
    util::exec(&root_script_cmd(script), false, false)
}

/// Print `$ cmd` and run it with the terminal attached; returns success. Ctrl-C goes to the command, and sq waits until
/// it has ended: apt finishes the step it is in, and leaving before that would show a prompt while dpkg still works.
/// An interrupted command counts as failed, so nothing that depends on it runs.
pub fn run_shown(cmd: &str) -> bool {
    println!("{}", color::gray(&format!("$ {}", cmd)));
    history::step(cmd);
    let (is_err, interrupted) = util::exec_attached(cmd);
    history::step_done(!is_err && !interrupted);
    if interrupted {
        eprintln!("{} interrupted with Ctrl-C", color::yellow("⚠"));
    }
    !is_err && !interrupted
}

/// Shell script (run as root, content on stdin) that writes `path` with `mode`, creating its parent directory.
/// The content goes into a temporary file next to the target, then one rename puts it in place: a full disk or a
/// dropped session leaves the old file as it was, never an empty or half-written one (`tee` truncates first).
/// A symlinked target is written through the link. `umask 022` keeps a directory this creates readable whatever
/// the admin's own umask is (sudo keeps a stricter one). `Perm::New` is for a new file only: one that exists keeps its
/// owner and its permissions, so a file the admin made private stays private.
pub fn root_write_script(path: &str, perm: Perm) -> String {
    let dir = Path::new(path).parent().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|| "/".to_string());
    let set_mode = match perm {
        Perm::New(mode) => format!(
            "if [ -e \"$f\" ]; then chown --reference=\"$f\" \"$t\" && chmod --reference=\"$f\" \"$t\"; else chmod {} \"$t\"; fi",
            mode
        ),
        Perm::Always(mode) => format!("chmod {} \"$t\"", mode),
    };
    format!(
        "umask 022; mkdir -p {d} || exit 1; f=$(readlink -f {p} 2>/dev/null); [ -n \"$f\" ] || f={p}; \
         if [ -d \"$f\" ]; then echo \"$f is a directory\"; exit 1; fi; \
         t=$(mktemp \"${{f%/*}}/.sq-write.XXXXXX\") || exit 1; mode() {{ {set_mode}; }}; \
         if cat > \"$t\" && mode && mv -f \"$t\" \"$f\"; then exit 0; fi; rm -f \"$t\"; exit 1",
        d = util::shell_single_quote(&dir),
        p = util::shell_single_quote(path),
    )
}

/// The permissions of a file sq writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Perm {
    /// For a new file; one that exists keeps its own.
    New(&'static str),
    /// Whatever the file had before: for files with secrets and for scripts.
    Always(&'static str),
}

/// Write `content` to a root-owned file, creating its parent directory; `sq linux history` keeps what was there before.
/// Requires a prior `sudo_validate`.
pub fn write_root_file_perm(path: &str, content: &str, perm: Perm) -> Result<(), String> {
    match perm {
        Perm::Always(_) => history::before_private_change(path),
        Perm::New(_) => history::before_change(&[path]),
    }
    write_as_root(path, content, perm)
}

/// The same for sq's own files, which are no change of this server.
pub fn write_as_root(path: &str, content: &str, perm: Perm) -> Result<(), String> {
    let (is_err, out) = util::exec_stdin(&root_script_cmd(&root_write_script(path, perm)), content, false, false);
    if is_err { Err(format!("failed to write {}: {}", path, out.trim())) } else { Ok(()) }
}

/// Write a file sq keeps for itself (0600).
pub fn write_state_file(path: &str, content: &str) -> Result<(), String> {
    write_as_root(path, content, Perm::Always("0600"))
}

/// Write `content` to a root-owned file (a new one gets mode 0644). Requires a prior `sudo_validate`.
pub fn write_root_file(path: &str, content: &str) -> Result<(), String> {
    write_root_file_perm(path, content, Perm::New("0644"))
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
                    let known = value_flags.iter().chain(bool_flags).copied().chain(["--yes", "--dry-run", "--help"]);
                    return Err(format!("unknown option: {}{}", arg, util::did_you_mean(name, known)));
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
    let near = util::did_you_mean(action, super::actions_of(cmd));
    eprintln!("{} unknown action: {}{}", color::bold_red(&format!("{}:", cmd)), action, near);
    eprintln!("  see {}", color::yellow(&format!("{} --help", cmd)));
    std::process::exit(1);
}

// ---------------------------------------------------------------------------------------------------------------------
// Prompts & value validation
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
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
    /// `anyone`, or comma-separated addresses, networks and interfaces
    Places,
    /// whatever this function accepts; it returns the value to use
    Checked(fn(&str) -> Result<String, String>),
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
        ValueKind::Places => super::net::normalize_places(trimmed),
        ValueKind::Checked(check) => check(trimmed),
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

/// Ask for one line on the terminal; `None` at the end of the input (Ctrl-D). Every question of `sq linux` goes through
/// here: nothing of sq runs as root while it waits for the answer.
pub fn ask_line(prompt: &str) -> Option<String> {
    stop_root_shell();
    print!("{}", prompt);
    let _ = io::stdout().flush();
    let mut line = String::new();
    match io::stdin().read_line(&mut line) {
        Ok(0) | Err(_) => {
            println!();
            None
        }
        Ok(_) => Some(line.trim().to_string()),
    }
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
            let input = ask_line(&format!("  {} [{}]: ", ask, color::yellow(&spec.default)))?;
            let candidate = if input.is_empty() { &spec.default } else { &input };
            match validate_value(spec.kind, spec.optional, candidate) {
                Ok(v) => break v,
                Err(e) => eprintln!("  {}", color::red(&e)),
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
    ask_line(&format!("{} [y/N]: ", question)).is_some_and(|answer| matches!(answer.to_ascii_lowercase().as_str(), "y" | "yes"))
}

/// `<question> [Y/n]:` (or `[y/N]:`): Enter takes the default, anything but y / n asks again. `None` on end of input.
pub fn ask_yes_no(question: &str, default: bool) -> Option<bool> {
    loop {
        let answer = ask_line(&format!("{} {}: ", question, if default { "[Y/n]" } else { "[y/N]" }))?;
        match answer.to_ascii_lowercase().as_str() {
            "" => return Some(default),
            "y" | "yes" => return Some(true),
            "n" | "no" => return Some(false),
            _ => println!("  {}", color::red("answer y (yes) or n (no)")),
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

/// Every step was answered with no.
pub fn nothing_chosen() {
    println!("{} nothing chosen: nothing changed", color::gray("·"));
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

/// How long sq looks through a folder. Below it can be a network share whose server is gone, and never answers.
pub const FOLDER_SECS: u32 = 20;

/// Size of a directory tree in bytes, without what is mounted below it (as root when possible, so unreadable subdirs are
/// counted). A folder that isn't there uses nothing: cloud images come without `/var/cache/apt/archives`, for example.
/// `None` when it can't be read, or that took too long: `du` only prints its sum at the end.
pub fn du_bytes(path: &str) -> Option<u64> {
    if matches!(std::fs::metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
        return Some(0);
    }
    let script = format!("timeout -k 2 {} du -xsk \"$1\"", FOLDER_SECS);
    let (out, _) = read_script(&script, &[path.to_string()], FOLDER_SECS + 10);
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

pub fn epoch_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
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

/// Parse `YYYY-MM-DD` into days since the epoch; `None` for a day that does not exist (`2026-02-30`).
pub fn parse_date_days(s: &str) -> Option<i64> {
    let mut it = s.split('-');
    let (y, m, d) = (it.next()?.parse().ok()?, it.next()?.parse().ok()?, it.next()?.parse().ok()?);
    let days = days_from_civil(y, m, d);
    (it.next().is_none() && civil_from_days(days) == (y, m, d)).then_some(days)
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

/// `btime 1798121026` of `/proc/stat`: Unix time of the last start.
pub fn parse_btime(text: &str) -> Option<i64> {
    text.lines().find_map(|l| l.strip_prefix("btime ")).and_then(|v| v.trim().parse().ok())
}

/// `2026-12-24 21:55` in this server's time zone.
pub fn local_time(epoch: i64) -> String {
    let time = epoch as libc::time_t;
    let mut tm = std::mem::MaybeUninit::<libc::tm>::uninit();
    // SAFETY: both pointers are valid for the call; localtime_r fills the buffer or returns null.
    if unsafe { libc::localtime_r(&time, tm.as_mut_ptr()) }.is_null() {
        return "?".to_string();
    }
    // SAFETY: filled just now.
    let tm = unsafe { tm.assume_init() };
    format!("{:04}-{:02}-{:02} {:02}:{:02}", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min)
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
// Output
// ---------------------------------------------------------------------------------------------------------------------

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

        assert_eq!(ssh_test_command_for(22, "andy", Some("203.0.113.5")), "ssh -S none andy@203.0.113.5");
        assert_eq!(ssh_test_command_for(2222, "andy", None), "ssh -S none -p 2222 andy@<server>");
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
        let script = root_write_script("/etc/ssh/sshd_config.d/90-sq.conf", Perm::New("0644"));
        assert!(script.starts_with("umask 022; mkdir -p '/etc/ssh/sshd_config.d' || exit 1;"), "{}", script);
        assert!(script.contains("mktemp \"${f%/*}/.sq-write.XXXXXX\"") && script.contains("&& mv -f \"$t\" \"$f\""));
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
    #[cfg(target_os = "linux")]
    fn test_root_write_keeps_the_permissions_of_a_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("sq-write-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("daemon.json");
        let p = path.to_string_lossy().to_string();
        let mode = || std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        let write = |content: &str, perm: Perm| util::exec_stdin(&root_write_script(&p, perm), content, false, false);
        assert!(!write("new", Perm::New("0644")).0);
        assert_eq!((std::fs::read_to_string(&path).unwrap().as_str(), mode()), ("new", 0o644));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(!write("changed", Perm::New("0644")).0);
        assert_eq!((std::fs::read_to_string(&path).unwrap().as_str(), mode()), ("changed", 0o600), "a private file stays private");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!write("secret", Perm::Always("0600")).0);
        assert_eq!(mode(), 0o600, "a file with secrets never keeps looser permissions");
        // `mv` into a directory of that name would report success without writing the file
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let (bad, out) = write("x", Perm::New("0644"));
        assert!(bad && out.contains("daemon.json is a directory"), "{}", out);
        assert_eq!(std::fs::read_dir(&dir).unwrap().chain(std::fs::read_dir(&path).unwrap()).count(), 1, "nothing left behind");
        let _ = std::fs::remove_dir_all(&dir);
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
        let l = "2026-12-13T09:58:01+0000 web-1 sshd[4242]: Accepted publickey for andy from 203.0.113.5 port 51234 ssh2: ED25519";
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
    fn test_this_as_root() {
        let args = |words: &[&str]| words.iter().map(|w| w.to_string()).collect::<Vec<_>>();
        assert_eq!(this_as_root(&args(&["linux", "ssh", "update", "--port", "2222"])), "sudo sq linux ssh update --port 2222");
        assert_eq!(
            this_as_root(&args(&["linux", "accept", "x", "--reason", "it's mine"])),
            "sudo sq linux accept x --reason 'it'\\''s mine'"
        );
    }

    #[test]
    fn test_a_folder_that_is_not_there_uses_nothing() {
        let missing = std::env::temp_dir().join(format!("sq-du-{}", std::process::id()));
        assert_eq!(du_bytes(&missing.to_string_lossy()), Some(0));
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

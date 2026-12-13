/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! `sq linux ssh` — show, review & update the OpenSSH server (sshd) login settings.
//!
//! `update` never edits `/etc/ssh/sshd_config`; it writes the drop-in `/etc/ssh/sshd_config.d/10-sq.conf`.
//! sshd keeps the FIRST value it reads for a keyword and Debian includes `sshd_config.d/*.conf` at the top of
//! `sshd_config`, so this file sorts before other drop-ins (e.g. cloud-init's `50-cloud-init.conf`).
//! Every change is validated with `sshd -t` and guarded by the auto-revert timer (see `sys::guarded_apply`).

use super::firewall;
use super::sys::{self, ActionArgs, Finding, PasswdEntry, PromptSpec, ValueKind, wildcard_match};
use crate::{color, util};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub const DROPIN_PATH: &str = "/etc/ssh/sshd_config.d/10-sq.conf";
const MAIN_CONFIG: &str = "/etc/ssh/sshd_config";
const CMD: &str = "sq linux ssh";
const FIX: &str = "sq linux ssh update";

const YES_NO: &[&str] = &["yes", "no"];
const ROOT_LOGIN: &[&str] = &["prohibit-password", "no", "forced-commands-only", "yes"];

/// Keys shown by `sq linux ssh`, lowercase as printed by `sshd -T`.
const SHOWN_KEYS: &[&str] = &[
    "passwordauthentication",
    "kbdinteractiveauthentication",
    "permitrootlogin",
    "pubkeyauthentication",
    "permitemptypasswords",
    "maxauthtries",
    "x11forwarding",
];

fn builtin_default(key: &str) -> &'static str {
    match key {
        "port" => "22",
        "permitrootlogin" => "prohibit-password",
        "passwordauthentication" => "yes",
        "kbdinteractiveauthentication" => "yes",
        "pubkeyauthentication" => "yes",
        "permitemptypasswords" => "no",
        "maxauthtries" => "6",
        "x11forwarding" => "no",
        "usepam" => "no",
        "authorizedkeysfile" => ".ssh/authorized_keys .ssh/authorized_keys2",
        _ => "",
    }
}

fn display_key(key: &str) -> &str {
    match key {
        "port" => "Port",
        "permitrootlogin" => "PermitRootLogin",
        "passwordauthentication" => "PasswordAuthentication",
        "kbdinteractiveauthentication" => "KbdInteractiveAuthentication",
        "pubkeyauthentication" => "PubkeyAuthentication",
        "permitemptypasswords" => "PermitEmptyPasswords",
        "maxauthtries" => "MaxAuthTries",
        "x11forwarding" => "X11Forwarding",
        "usepam" => "UsePAM",
        "authenticationmethods" => "AuthenticationMethods",
        other => other,
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Config parsing
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    pub value: String,
    pub source: String,
}

/// A login setting inside a `Match` block: it replaces the global value for the connections the block matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchSetting {
    /// The block's criteria as written: `User deploy`, `Address 10.0.0.0/8`.
    pub criteria: String,
    pub key: String,
    pub value: String,
    pub source: String,
}

/// Keywords worth reporting when a `Match` block sets them.
const MATCH_KEYS: &[&str] = &["passwordauthentication", "kbdinteractiveauthentication", "permitemptypasswords", "permitrootlogin"];

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SshdConfig {
    /// First value per lowercase keyword (global scope, i.e. outside `Match` blocks) and the file that set it.
    pub settings: BTreeMap<String, Setting>,
    /// Login settings inside `Match` blocks (the first value per block and keyword).
    pub match_settings: Vec<MatchSetting>,
    /// Every `Port` line: unlike most keywords, sshd listens on all of them.
    pub ports: Vec<Setting>,
    pub files: Vec<String>,
    pub unreadable: Vec<String>,
    pub has_match: bool,
    /// The main config includes `sshd_config.d/*.conf` (so sq's drop-in is read).
    pub includes_dropins: bool,
    /// Keywords whose first value is read before the place of sq's drop-in (a line above the `Include`, a drop-in
    /// that sorts before `10-sq.conf`): sshd keeps the first value, so sq's drop-in can't change these.
    pub early: BTreeSet<String>,
    /// While parsing: the place where sq's drop-in is read has been passed.
    past_dropin: bool,
}

fn canonical_key(raw: &str) -> String {
    match raw.to_ascii_lowercase().as_str() {
        "challengeresponseauthentication" => "kbdinteractiveauthentication".to_string(),
        other => other.to_string(),
    }
}

fn split_keyword(line: &str) -> (&str, &str) {
    let idx = line.find(|c: char| c.is_whitespace() || c == '=').unwrap_or(line.len());
    let rest = line[idx..].trim_start();
    let rest = rest.strip_prefix('=').unwrap_or(rest).trim();
    (&line[..idx], strip_comment(rest))
}

/// A `#` that starts a word begins a comment: `PasswordAuthentication no # keys only`. OpenSSH 8.7+ reads lines that
/// way; older versions reject such a line, so a working config never holds one that means something else.
fn strip_comment(rest: &str) -> &str {
    let (mut quoted, mut after_space) = (false, true);
    for (i, c) in rest.char_indices() {
        match c {
            '"' => quoted = !quoted,
            '#' if !quoted && after_space => return rest[..i].trim_end(),
            _ => {}
        }
        after_space = c.is_whitespace();
    }
    rest
}

/// Expand an `Include` pattern like glob(3) does: any component may hold `*`, `?` or `[...]` (`/etc/ssh/*.d/*.conf`),
/// `*` doesn't match a leading dot, results are sorted. Relative patterns are resolved by the caller.
fn expand_glob(pattern: &str) -> Vec<String> {
    let mut paths = vec![if pattern.starts_with('/') { "/".to_string() } else { ".".to_string() }];
    // `//` and `/./` are skipped, so file names come out clean (`/etc/ssh/sshd_config.d/10-sq.conf`)
    for comp in pattern.split('/').filter(|c| !c.is_empty() && *c != ".") {
        let join = |base: &str, name: &str| if base.ends_with('/') { format!("{}{}", base, name) } else { format!("{}/{}", base, name) };
        let mut next = Vec::new();
        for base in &paths {
            if !comp.contains(['*', '?', '[']) {
                next.push(join(base, comp));
                continue;
            }
            let Ok(entries) = std::fs::read_dir(base) else {
                continue;
            };
            for e in entries.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if (!name.starts_with('.') || comp.starts_with('.')) && wildcard_match(comp, &name) {
                    next.push(join(base, &name));
                }
            }
        }
        paths = next;
    }
    paths.retain(|p| Path::new(p).exists());
    paths.sort();
    paths
}

type ReadFn<'a> = &'a dyn Fn(&str) -> Option<String>;
type ExpandFn<'a> = &'a dyn Fn(&str) -> Vec<String>;

/// Parse sshd's configuration the way sshd reads it: `Include` expands in place (sorted), the first value of a
/// keyword wins, `Port` accumulates, and settings inside `Match` blocks are conditional (ignored here).
pub fn parse_sshd_config(main: &str, read: ReadFn, expand: ExpandFn) -> SshdConfig {
    let mut cfg = SshdConfig::default();
    parse_file(main, read, expand, &mut cfg, 0);
    if !cfg.includes_dropins {
        // no place for the drop-in at all: that is its own finding, not "read before it"
        cfg.early.clear();
    }
    cfg
}

fn parse_file(path: &str, read: ReadFn, expand: ExpandFn, cfg: &mut SshdConfig, depth: usize) {
    if depth > 8 {
        return;
    }
    let Some(content) = read(path) else {
        cfg.unreadable.push(path.to_string());
        return;
    };
    cfg.files.push(path.to_string());
    // a Match block ends at the next Match line or at the end of its own file (an included file can't leave one open)
    let mut in_match = false;
    let mut criteria = String::new();
    for line in content.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let (kw, rest) = split_keyword(t);
        let key = canonical_key(kw);
        let value = rest.trim_matches('"').to_string();
        match key.as_str() {
            "match" => {
                in_match = true;
                cfg.has_match = true;
                criteria = value.split_whitespace().collect::<Vec<_>>().join(" ");
            }
            "include" => {
                for pattern in value.split_whitespace() {
                    let full = if pattern.starts_with('/') { pattern.to_string() } else { format!("/etc/ssh/{}", pattern) };
                    // Directly in the main file or in a file it includes (but not inside a Match block: conditional).
                    let covers = !in_match && sys::glob_path_match(&full, DROPIN_PATH);
                    if covers {
                        cfg.includes_dropins = true;
                    }
                    if !in_match {
                        for f in expand(&full) {
                            // the files of a glob are read in sorted order: from this one on, sq's drop-in had its turn
                            if covers && f.as_str() >= DROPIN_PATH {
                                cfg.past_dropin = true;
                            }
                            parse_file(&f, read, expand, cfg, depth + 1);
                        }
                        if covers {
                            cfg.past_dropin = true;
                        }
                    }
                }
            }
            _ if in_match => {
                if MATCH_KEYS.contains(&key.as_str()) && !cfg.match_settings.iter().any(|m| m.criteria == criteria && m.key == key) {
                    let value = normalize_value(&key, &value);
                    cfg.match_settings.push(MatchSetting { criteria: criteria.clone(), key, value, source: path.to_string() });
                }
            }
            "port" => cfg.ports.push(Setting { value: value.clone(), source: path.to_string() }),
            _ => {
                if !cfg.settings.contains_key(&key) {
                    if !cfg.past_dropin && path != DROPIN_PATH {
                        cfg.early.insert(key.clone());
                    }
                    cfg.settings.insert(key, Setting { value, source: path.to_string() });
                }
            }
        }
    }
}

/// Parse `sshd -T` (`key value` per line); returns single-valued keys and the list of ports.
pub fn parse_sshd_t(out: &str) -> (BTreeMap<String, String>, Vec<u16>) {
    let mut map = BTreeMap::new();
    let mut ports = Vec::new();
    for line in out.lines() {
        let Some((k, v)) = line.trim().split_once(' ') else {
            continue;
        };
        if k == "port" {
            if let Ok(p) = v.trim().parse() {
                ports.push(p);
            }
        } else {
            map.entry(k.to_string()).or_insert_with(|| v.trim().to_string());
        }
    }
    (map, ports)
}

/// `Key value` lines of sq's drop-in, lowercase keys.
pub fn parse_dropin(content: &str) -> BTreeMap<String, String> {
    content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let (k, v) = split_keyword(l);
            (canonical_key(k), v.to_ascii_lowercase())
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------------------------------
// authorized_keys
// ---------------------------------------------------------------------------------------------------------------------

enum Probe {
    Content(String),
    Missing,
    Unknown,
}

/// Read a file, distinguishing "missing" from "unreadable without root".
fn probe_file(path: &str) -> Probe {
    match std::fs::read_to_string(path) {
        Ok(c) => Probe::Content(c),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Probe::Missing,
        Err(_) => {
            let q = util::shell_single_quote(path);
            let script = format!("if [ -e {q} ]; then cat {q}; else echo __SQ_MISSING__; fi", q = q);
            match sys::exec_root_noninteractive(&format!("sh -c {}", util::shell_single_quote(&script))) {
                Some(out) if out.trim() == "__SQ_MISSING__" => Probe::Missing,
                Some(out) => Probe::Content(out),
                None => Probe::Unknown,
            }
        }
    }
}

pub fn count_keys(content: &str) -> usize {
    content.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).count()
}

/// Number of keys in the user's AuthorizedKeysFile(s); `None` when it could not be read (no root).
pub fn authorized_keys_count(user: &PasswdEntry, authorized_keys_file: &str) -> Option<usize> {
    let mut total = 0;
    for token in authorized_keys_file.split_whitespace().filter(|t| *t != "none") {
        let path = token.replace("%h", &user.home).replace("%u", &user.name).replace("%%", "%");
        let path = if path.starts_with('/') { path } else { format!("{}/{}", user.home.trim_end_matches('/'), path) };
        match probe_file(&path) {
            Probe::Content(c) => total += count_keys(&c),
            Probe::Missing => {}
            Probe::Unknown => return None,
        }
    }
    Some(total)
}

// ---------------------------------------------------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SshState {
    pub installed: bool,
    pub config: SshdConfig,
    /// From `sshd -T` (needs root); `None` when unavailable.
    pub effective: Option<BTreeMap<String, String>>,
    pub effective_ports: Vec<u16>,
    pub login_user: String,
    pub login_keys: Option<usize>,
    pub root_keys: Option<usize>,
    pub dropin: Option<String>,
    pub socket_activated: bool,
    /// Ports `ssh.socket` listens on (when socket activated: systemd holds the port, not sshd).
    pub socket_ports: Vec<u16>,
    /// The generator that turns sshd's `Port` lines into `ssh.socket` listeners at every daemon-reload is installed.
    pub socket_generator: bool,
    pub service_active: bool,
    /// What `sshd -t` says when it rejects the configuration (asked when `sshd -T` failed although root could run it).
    pub config_error: Option<String>,
    /// OpenSSH version (major, minor), e.g. `(9, 2)`.
    pub version: Option<(u32, u32)>,
}

fn normalize_value(key: &str, value: &str) -> String {
    if key == "authorizedkeysfile" {
        return value.trim().to_string();
    }
    let v = value.trim().to_ascii_lowercase();
    if key == "permitrootlogin" && v == "without-password" { "prohibit-password".to_string() } else { v }
}

impl SshState {
    pub fn value(&self, key: &str) -> String {
        if let Some(v) = self.effective.as_ref().and_then(|m| m.get(key)) {
            return normalize_value(key, v);
        }
        match self.config.settings.get(key) {
            Some(s) => normalize_value(key, &s.value),
            None => builtin_default(key).to_string(),
        }
    }

    pub fn source(&self, key: &str) -> String {
        self.config.settings.get(key).map(|s| s.source.clone()).unwrap_or_else(|| "default".to_string())
    }

    pub fn ports(&self) -> Vec<u16> {
        if self.socket_activated && !self.socket_ports.is_empty() {
            return self.socket_ports.clone();
        }
        if !self.effective_ports.is_empty() {
            return self.effective_ports.clone();
        }
        let from_files: Vec<u16> = self.config.ports.iter().filter_map(|p| p.value.parse().ok()).collect();
        if from_files.is_empty() { vec![22] } else { from_files }
    }

    /// Port lines set outside sq's drop-in (a drop-in can't replace those: sshd listens on every Port line).
    fn foreign_ports(&self) -> Vec<&Setting> {
        self.config.ports.iter().filter(|p| p.source != DROPIN_PATH).collect()
    }

    /// Ways sshd accepts a key besides the files in a user's home: a command that looks keys up (cloud login agents
    /// like Google OS Login or EC2 Instance Connect, LDAP) and SSH certificates.
    pub fn other_key_sources(&self) -> Vec<&'static str> {
        let set = |key: &str| {
            let v = self.value(key);
            !v.is_empty() && v != "none"
        };
        let mut out = Vec::new();
        if set("authorizedkeyscommand") {
            out.push("AuthorizedKeysCommand");
        }
        if set("trustedusercakeys") {
            out.push("TrustedUserCAKeys");
        }
        out
    }

    /// `AuthenticationMethods` asks for keyboard-interactive (a second step such as a one-time code): turning
    /// KbdInteractiveAuthentication off would lock everyone out.
    pub fn kbd_required(&self) -> bool {
        self.value("authenticationmethods").contains("keyboard-interactive")
    }

    /// A password alone opens a session: PasswordAuthentication, or keyboard-interactive through PAM (which asks for
    /// the account's password). Not when AuthenticationMethods makes it one step of several (`publickey,password`).
    pub fn password_logins(&self) -> bool {
        let password = self.value("passwordauthentication") == "yes";
        let kbd = self.value("kbdinteractiveauthentication") == "yes" && self.value("usepam") == "yes";
        let methods = self.value("authenticationmethods");
        if methods.is_empty() || methods == "any" {
            return password || kbd;
        }
        // every list is one way in, and all the methods of a list (comma-separated) have to pass
        methods.split_whitespace().filter(|list| !list.contains(',')).any(|m| match m.split(':').next() {
            Some("password") => password,
            Some("keyboard-interactive") => kbd,
            _ => false,
        })
    }

    /// The value of `key` comes from a line sshd reads before sq's drop-in. sshd keeps the first value it reads, so
    /// `sq linux ssh update` can't change it: only that line can.
    pub fn read_first(&self, key: &str) -> bool {
        self.config.early.contains(key)
    }

    /// The keywords of a drop-in (`wanted`) that stay at another value because an earlier line decides them:
    /// (keyword, the value in force, the file it comes from).
    pub fn blocked(&self, wanted: &BTreeMap<String, String>) -> Vec<(String, String, String)> {
        wanted
            .iter()
            .filter(|(key, want)| key.as_str() != "port" && self.read_first(key) && &self.value(key) != *want)
            .map(|(key, _)| (key.clone(), self.value(key), self.source(key)))
            .collect()
    }

    /// Before OpenSSH 8.7, ChallengeResponseAuthentication was a setting of its own that switched keyboard-interactive
    /// back on (its default was yes); since 8.7 it is another name for KbdInteractiveAuthentication.
    pub fn legacy_challenge(&self) -> bool {
        self.version.is_some_and(|v| v < (8, 7))
    }

    /// The config is only partly known: `sshd -T` wasn't available and a file couldn't be read. sshd keeps the first
    /// value it reads, so that file may decide any setting.
    pub fn unsure(&self) -> bool {
        self.effective.is_none() && !self.config.unreadable.is_empty()
    }
}

/// `OpenSSH_9.2p1 Debian-2+deb12u3, OpenSSL 3.0.15` → `(9, 2)`.
pub fn parse_sshd_version(out: &str) -> Option<(u32, u32)> {
    let rest = &out[out.find("OpenSSH_")? + 8..];
    let (major, rest) = rest.split_once('.')?;
    let minor: String = rest.chars().take_while(char::is_ascii_digit).collect();
    Some((major.parse().ok()?, minor.parse().ok()?))
}

/// `systemctl show ssh.socket -p Listen --value`: `[::]:22 (Stream)` per line → ports.
pub fn parse_socket_listen(out: &str) -> Vec<u16> {
    let mut ports: Vec<u16> = Vec::new();
    for line in out.lines() {
        let addr = line.trim().trim_start_matches("Listen=").split(" (").next().unwrap_or("");
        if let Some(port) = addr.rsplit_once(':').and_then(|(_, p)| p.parse().ok())
            && !ports.contains(&port)
        {
            ports.push(port);
        }
    }
    ports
}

const SOCKET_GENERATORS: &[&str] =
    &["/usr/lib/systemd/system-generators/sshd-socket-generator", "/lib/systemd/system-generators/sshd-socket-generator"];

/// Ports sshd listens on (for the firewall topic); `[22]` when unknown.
pub fn current_ports() -> Vec<u16> {
    if !Path::new(MAIN_CONFIG).exists() {
        return vec![22];
    }
    load_state().ports()
}

pub fn load_state() -> SshState {
    let installed = Path::new(MAIN_CONFIG).exists() && sys::command_exists("sshd");
    let config = parse_sshd_config(MAIN_CONFIG, &sys::read_file_maybe_root, &expand_glob);
    let sshd = sys::find_bin("sshd").unwrap_or_else(|| "sshd".to_string());
    let (effective, effective_ports) = match sys::exec_root_noninteractive(&format!("{} -T", sshd)) {
        Some(out) if out.contains("permitrootlogin") => {
            let (map, ports) = parse_sshd_t(&out);
            (Some(map), ports)
        }
        _ => (None, Vec::new()),
    };

    // root could run it, so the failure is sshd's own: an invalid config also keeps sshd from starting again.
    // (The privilege separation directory is only missing while the service is stopped: systemd creates it.)
    let config_error = if installed && effective.is_none() && sys::root_reads_available() {
        let script = format!("{} -t 2>&1 || true", sshd);
        sys::exec_root_noninteractive(&format!("sh -c {}", util::shell_single_quote(&script)))
            .map(|o| o.trim().to_string())
            .filter(|o| !o.is_empty() && !o.contains("Missing privilege separation directory"))
    } else {
        None
    };
    let socket_activated = sys::unit_active("ssh.socket");
    let mut state = SshState {
        installed,
        config,
        effective,
        effective_ports,
        login_user: sys::login_user(),
        dropin: sys::read_file_maybe_root(DROPIN_PATH),
        socket_activated,
        socket_ports: if socket_activated {
            parse_socket_listen(&util::exec("systemctl show ssh.socket -p Listen --value 2>/dev/null", false, false).1)
        } else {
            Vec::new()
        },
        socket_generator: SOCKET_GENERATORS.iter().any(|g| Path::new(g).exists()),
        service_active: sys::unit_active("ssh") || sys::unit_active("sshd"),
        config_error,
        // `-V` prints the version; versions that don't know the option print it with their usage text
        version: if installed { parse_sshd_version(&util::exec(&format!("{} -V 2>&1", sshd), false, false).1) } else { None },
        ..Default::default()
    };
    let akf = state.value("authorizedkeysfile");
    let users = sys::read_passwd();
    // an account from another source than /etc/passwd (a cloud login service, a directory) is looked up by name
    let login = users.iter().find(|u| u.name == state.login_user).cloned().or_else(|| sys::passwd_entry(&state.login_user));
    state.login_keys = login.and_then(|u| authorized_keys_count(&u, &akf));
    state.root_keys = users.iter().find(|u| u.uid == 0).and_then(|u| authorized_keys_count(u, &akf));
    state
}

// ---------------------------------------------------------------------------------------------------------------------
// Rendering & review (pure)
// ---------------------------------------------------------------------------------------------------------------------

fn keys_label(n: Option<usize>) -> String {
    match n {
        Some(0) => color::yellow("none"),
        Some(n) => format!("{} key{}", n, if n == 1 { "" } else { "s" }),
        None => color::gray("unknown (needs root)"),
    }
}

pub fn render_show(s: &SshState) -> String {
    let mut lines = vec![format!("{} {}", color::bold_green("ssh"), color::gray("OpenSSH server (sshd)"))];
    let w = SHOWN_KEYS.iter().map(|k| display_key(k).len()).max().unwrap_or(20) + 2;
    let row = |label: &str, value: String| format!("  {:<w$}{}", label, value, w = w);

    let vw = SHOWN_KEYS.iter().map(|k| s.value(k).len()).max().unwrap_or(3);
    for key in SHOWN_KEYS {
        let source = s.source(key);
        let src = if source == "default" { color::gray("(default)") } else { color::gray(&format!("({})", source)) };
        lines.push(row(display_key(key), format!("{}   {}", color::cyan(&format!("{:<vw$}", s.value(key), vw = vw)), src)));
    }
    let ports = s.ports().iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ");
    lines.push(row("Port", color::cyan(&ports)));
    lines.push(row("authorized keys", format!("{}: {} · root: {}", s.login_user, keys_label(s.login_keys), keys_label(s.root_keys))));
    let service = match (s.service_active, s.socket_activated) {
        (_, true) => "ssh.socket (socket activated)".to_string(),
        (true, false) => color::green("ssh.service active"),
        (false, false) => color::yellow("ssh.service not running"),
    };
    lines.push(row("service", service));
    lines.push(row(
        "values from",
        if s.effective.is_some() { "sshd -T (effective)".to_string() } else { color::gray("config files (sshd -T needs root)") },
    ));
    for (i, f) in s.config.files.iter().enumerate() {
        lines.push(row(if i == 0 { "config files" } else { "" }, color::gray(f)));
    }
    for f in &s.config.unreadable {
        lines.push(row("", color::yellow(&format!("{} (unreadable without root)", f))));
    }
    lines.join("\n")
}

/// sshd rejects the configuration before sq changed anything: a change could not be validated, and no reload would
/// load it. Nothing is written.
fn refuse_invalid_config(err: &str) -> ! {
    eprintln!("{} sshd rejects its configuration as it is now, so a change can't be checked or loaded:", color::bold_red("refused:"));
    for line in err.lines().take(4) {
        eprintln!("  {}", color::gray(line.trim()));
    }
    eprintln!("  fix that first (check it with {}), then run this again. Nothing was changed.", color::yellow("sudo sshd -t"));
    std::process::exit(1);
}

/// One line per keyword an earlier file decides, for the update: the drop-in can say what it wants there.
fn blocked_lines(blocked: &[(String, String, String)]) -> Vec<String> {
    let mut out = Vec::new();
    for (key, value, source) in blocked {
        out.push(format!(
            "{} {} stays {}: {} is read before sq's drop-in, and sshd keeps the first value it reads",
            color::yellow("⚠"),
            display_key(key),
            value,
            source
        ));
    }
    if !blocked.is_empty() {
        out.push(color::gray("    change the line there, then: sudo systemctl reload ssh"));
    }
    out
}

fn summary_line(s: &SshState) -> String {
    let ports = s.ports().iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",");
    format!(
        "{}  PasswordAuthentication {} · PermitRootLogin {} · port {}",
        color::bold_green("ssh"),
        color::cyan(&s.value("passwordauthentication")),
        color::cyan(&s.value("permitrootlogin")),
        color::cyan(&ports)
    )
}

/// The block only applies to connections from internal addresses: `Address 10.0.0.0/8,192.168.*`.
fn match_is_internal(criteria: &str) -> bool {
    let words: Vec<&str> = criteria.split_whitespace().collect();
    let mut internal = false;
    for pair in words.chunks(2) {
        let [kw, patterns] = pair else { continue };
        if !kw.eq_ignore_ascii_case("address") {
            continue;
        }
        // `!pattern` only takes addresses away; what the block lets in is decided by the others
        let positive: Vec<&str> = patterns.split(',').map(str::trim).filter(|p| !p.is_empty() && !p.starts_with('!')).collect();
        let private = |p: &&str| {
            let mut ip = p.split('/').next().unwrap_or(p).replace('*', "0");
            while !ip.contains(':') && ip.matches('.').count() < 3 {
                ip.push_str(".0");
            }
            sys::is_private_address(&ip)
        };
        if positive.is_empty() || !positive.iter().all(private) {
            return false;
        }
        internal = true;
    }
    internal
}

/// The login user's keys: a warning when there is none and nothing else could provide one.
fn keys_finding(s: &SshState) -> Option<Finding> {
    let other = s.other_key_sources();
    match s.login_keys {
        Some(0) if !other.is_empty() => {
            Some(sys::info(format!("{} has no key in authorized_keys; sshd also takes keys through {}", s.login_user, other.join(" and "))))
        }
        // passwords are off already: nothing left to warn about, this account just has no way in over SSH
        Some(0) if !s.password_logins() => Some(sys::info(format!(
            "{} has no key in authorized_keys: with password logins off, this account can't log in over SSH",
            s.login_user
        ))),
        Some(0) => Some(sys::warn(format!(
            "{} has no key in authorized_keys: add one before disabling passwords (from your computer: ssh-copy-id {}@<server>)",
            s.login_user, s.login_user
        ))),
        Some(n) => Some(sys::ok(format!("{} has {} authorized key{}", s.login_user, n, if n == 1 { "" } else { "s" }))),
        None => None,
    }
}

/// Why `sq linux ssh update` can't change `key`, and what does: its value comes from a line read before sq's drop-in.
fn first_value_note(source: &str) -> Vec<String> {
    vec![
        color::gray(&format!(
            "set in {}, which sshd reads before sq's drop-in: the first value wins, so sq linux ssh update can't change it",
            source
        )),
        color::gray("change the line there, then: sudo systemctl reload ssh"),
    ]
}

pub fn review(s: &SshState) -> Vec<Finding> {
    if !s.installed {
        return vec![sys::info("openssh-server is not installed (skipped)")];
    }
    let mut f = Vec::new();
    let src = |key: &str| s.source(key);
    // the way out of a finding about `key`: sq's update, or the line that decides it when that one is read first
    let mut explained: Vec<&str> = Vec::new();
    let mut way_out = |finding: Finding, key: &'static str| {
        if s.read_first(key) {
            explained.push(key);
            finding.with_details(first_value_note(&s.source(key)))
        } else {
            finding.with_fix(FIX)
        }
    };

    if let Some(err) = &s.config_error {
        let mut details: Vec<String> = err.lines().take(4).map(|l| color::gray(l.trim())).collect();
        details.push(color::gray("see it yourself: sudo sshd -t"));
        f.push(
            sys::fail("sshd -t fails: sshd keeps running for now, but it will not start again after a restart or a reboot")
                .with_details(details),
        );
    }
    if s.unsure() {
        // sshd keeps the first value it reads: a file that can't be read may decide any of the settings below
        f.push(sys::info(format!(
            "sshd's settings can't be judged without root: {} can't be read, and its values may come first (run without --no-sudo)",
            s.config.unreadable.join(", ")
        )));
        f.extend(keys_finding(s));
        return f;
    }
    if !s.config.includes_dropins && s.config.unreadable.is_empty() {
        f.push(sys::warn(format!("{} does not include sshd_config.d/*.conf: sq's drop-in would be ignored", MAIN_CONFIG)));
    }

    let password = s.value("passwordauthentication");
    let pam = s.value("usepam") == "yes";
    // PAM asks for the account's password over keyboard-interactive, whatever PasswordAuthentication says
    let kbd_password = s.value("kbdinteractiveauthentication") == "yes" && pam && !s.kbd_required();
    let alone = s.password_logins();
    if password == "yes" && !alone {
        f.push(sys::info(format!(
            "PasswordAuthentication yes, but a password alone does not get in: AuthenticationMethods {}",
            s.value("authenticationmethods")
        )));
    } else if password == "yes" {
        f.push(way_out(
            sys::fail(format!("PasswordAuthentication yes: password logins are allowed ({})", src("passwordauthentication"))),
            "passwordauthentication",
        ));
    } else if kbd_password {
        // not key-only yet: the keyboard-interactive finding below says why
        f.push(sys::ok("PasswordAuthentication no"));
    } else {
        f.push(sys::ok("PasswordAuthentication no: key-only login"));
    }
    if s.value("pubkeyauthentication") == "no" {
        f.push(sys::warn(format!(
            "PubkeyAuthentication no ({}): SSH keys are switched off{}",
            src("pubkeyauthentication"),
            if alone { ", logins depend on passwords alone" } else { "" }
        )));
    }
    f.extend(keys_finding(s));

    let methods = s.value("authenticationmethods");
    match s.value("permitrootlogin").as_str() {
        "yes" if alone => f.push(way_out(
            sys::fail(format!("PermitRootLogin yes: root can log in with a password ({})", src("permitrootlogin"))),
            "permitrootlogin",
        )),
        // several steps for everyone, root included: prohibit-password would take root's password step away, and
        // with it root's way in
        "yes" if !methods.is_empty() && methods != "any" => f.push(sys::info(format!(
            "PermitRootLogin yes ({}): root logs in through the same steps as every account (AuthenticationMethods {})",
            src("permitrootlogin"),
            methods
        ))),
        "yes" => f.push(way_out(
            sys::warn(format!(
                "PermitRootLogin yes ({}): only PasswordAuthentication no keeps root's password out; prohibit-password says it \
                 for root itself",
                src("permitrootlogin")
            )),
            "permitrootlogin",
        )),
        "no" => f.push(sys::ok("PermitRootLogin no")),
        other => f.push(sys::ok(format!("PermitRootLogin {}: root only with a key", other))),
    }

    if password == "no" && s.value("kbdinteractiveauthentication") == "yes" && pam {
        if s.kbd_required() {
            // a one-time code or similar as a second step: switching it off would lock everyone out
            f.push(sys::info("KbdInteractiveAuthentication yes: AuthenticationMethods uses it as a login step (sq leaves it alone)"));
        } else {
            f.push(way_out(
                sys::warn("KbdInteractiveAuthentication yes: PAM can still prompt for a password"),
                "kbdinteractiveauthentication",
            ));
        }
    }
    if s.value("permitemptypasswords") == "yes" {
        f.push(way_out(sys::fail("PermitEmptyPasswords yes: accounts without a password can log in"), "permitemptypasswords"));
    }

    let tries: u32 = s.value("maxauthtries").parse().unwrap_or(6);
    if tries > 4 {
        f.push(sys::info(format!("MaxAuthTries {} (3 or 4 is stricter)", tries)));
    } else {
        f.push(sys::ok(format!("MaxAuthTries {}", tries)));
    }

    if s.value("x11forwarding") == "yes" {
        f.push(way_out(sys::warn(format!("X11Forwarding yes: not needed on a server ({})", src("x11forwarding"))), "x11forwarding"));
    }

    let ports = s.ports();
    let port_list = ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ");
    let note = if ports == [22] { " (default; a custom port only reduces log noise)" } else { "" };
    f.push(sys::info(format!("listening on port {}{}", port_list, note)));

    if let Some(content) = &s.dropin {
        for (key, want) in parse_dropin(content) {
            // a keyword a finding above explained already, or one sq keeps its hands off (a required login step)
            if key == "port" || explained.contains(&key.as_str()) || (key == "kbdinteractiveauthentication" && s.kbd_required()) {
                continue;
            }
            let source = src(&key);
            if source != DROPIN_PATH && source != "default" && s.value(&key) != want {
                let finding = sys::warn(format!("{} is {} from {} (overrides {})", display_key(&key), s.value(&key), source, DROPIN_PATH));
                f.push(if s.read_first(&key) { finding.with_details(first_value_note(&source)) } else { finding });
            }
        }
    }

    // A Match block replaces the global value for the connections it matches: report the ones that switch a
    // password path back on. (`Match all` is part of what `sshd -T` reports, so it shows up above.)
    let mut reported = false;
    for m in &s.config.match_settings {
        if m.value != "yes" || s.value(&m.key) == "yes" || (m.key == "kbdinteractiveauthentication" && !pam) {
            continue;
        }
        let effect = match m.key.as_str() {
            "permitrootlogin" => "root may log in with a password on those connections, wherever passwords are accepted",
            "permitemptypasswords" => "accounts without a password can log in on those connections",
            "kbdinteractiveauthentication" => "PAM can still ask those connections for a password",
            _ => "password logins stay on for those connections",
        };
        let msg = format!("Match {} sets {} yes ({}): {}", m.criteria, display_key(&m.key), m.source, effect);
        reported = true;
        if match_is_internal(&m.criteria) {
            f.push(sys::info(format!("{} (internal addresses only)", msg)));
        } else {
            f.push(
                sys::warn(msg).with_details(vec![color::gray("sq doesn't edit Match blocks: change it in that file if it isn't meant")]),
            );
        }
    }
    if s.config.has_match && !reported {
        f.push(sys::info("Match blocks found: some users or addresses may get different settings"));
    }
    if s.effective.is_none() && s.config_error.is_none() {
        f.push(sys::info("values read from config files: sshd -T (effective values) needs root"));
    }
    f
}

/// Recommended values used when sq's drop-in doesn't set a key yet.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Desired {
    pub password: String,
    pub root_login: String,
    pub port: u16,
    pub max_auth_tries: String,
    pub x11: String,
    /// Leave KbdInteractiveAuthentication as it is: AuthenticationMethods needs it (a second login step).
    pub keep_kbd: bool,
    /// OpenSSH before 8.7: ChallengeResponseAuthentication is a setting of its own and has to go off as well.
    pub legacy_challenge: bool,
}

/// `a` is stricter than `b` for this keyword (`no` over `yes`, fewer attempts, root further locked out).
pub fn stricter(key: &str, a: &str, b: &str) -> bool {
    let rank = |v: &str| -> Option<i64> {
        match key {
            "passwordauthentication" | "x11forwarding" => match v {
                "no" => Some(1),
                "yes" => Some(0),
                _ => None,
            },
            "permitrootlogin" => match v {
                "no" => Some(3),
                "forced-commands-only" => Some(2),
                "prohibit-password" => Some(1),
                "yes" => Some(0),
                _ => None,
            },
            "maxauthtries" => v.parse::<i64>().ok().filter(|n| *n >= 1).map(|n| -n),
            _ => None,
        }
    };
    matches!((rank(a), rank(b)), (Some(x), Some(y)) if x > y)
}

/// The value `update` proposes for a keyword: what sq's drop-in holds, else the recommendation. Unless the server is
/// stricter than the recommendation already: an update must never loosen a setting by itself.
pub fn proposed(dropin: &BTreeMap<String, String>, now: Option<&str>, key: &str, recommended: &str) -> String {
    if let Some(v) = dropin.get(key) {
        return v.clone();
    }
    match now {
        Some(n) if stricter(key, n, recommended) => n.to_string(),
        _ => recommended.to_string(),
    }
}

pub fn render_dropin(d: &Desired, write_port: bool) -> String {
    let mut out = String::from(
        "# managed by sq: `sq linux ssh update` rewrites this file, delete it to revert\n\
         # sshd keeps the first value it reads: this file sorts before other drop-ins (e.g. 50-cloud-init.conf)\n",
    );
    out.push_str(&format!("PasswordAuthentication {}\n", d.password));
    if d.password == "no" && !d.keep_kbd {
        out.push_str("KbdInteractiveAuthentication no\n");
        if d.legacy_challenge {
            out.push_str("ChallengeResponseAuthentication no\n");
        }
    }
    out.push_str("PermitEmptyPasswords no\n");
    out.push_str(&format!("PermitRootLogin {}\n", d.root_login));
    out.push_str(&format!("MaxAuthTries {}\n", d.max_auth_tries));
    out.push_str(&format!("X11Forwarding {}\n", d.x11));
    if write_port {
        out.push_str(&format!("Port {}\n", d.port));
    }
    out
}

/// Refuse settings that would lock the current user out. Returns the reason.
pub fn lockout_reason(s: &SshState, d: &Desired) -> Option<String> {
    let user = &s.login_user;
    // a value that is in effect already locks nobody out who can log in now
    let password_off = d.password == "no" && s.value("passwordauthentication") != "no";
    if password_off && s.value("pubkeyauthentication") == "no" && !s.kbd_required() {
        return Some(
            "PubkeyAuthentication is no: without passwords as well, nobody could log in.\n  set PubkeyAuthentication yes first and check that your key works, then rerun"
                .to_string(),
        );
    }
    // no key file, but sshd may get the key elsewhere (a cloud login agent, certificates): the login test decides
    if password_off && s.login_keys == Some(0) && s.other_key_sources().is_empty() {
        return Some(format!(
            "{} has no key in authorized_keys: PasswordAuthentication no would lock you out.\n  add your key first (from your computer: ssh-copy-id {}@<server>), then rerun",
            user, user
        ));
    }
    if user == "root" && d.root_login != s.value("permitrootlogin") {
        if d.root_login == "no" || d.root_login == "forced-commands-only" {
            return Some(format!(
                "you are logged in as root: PermitRootLogin {} would lock you out.\n  create a sudo user with an SSH key first (adduser NAME && usermod -aG sudo NAME)",
                d.root_login
            ));
        }
        if d.root_login == "prohibit-password" && s.root_keys == Some(0) {
            return Some("you are logged in as root without an SSH key: PermitRootLogin prohibit-password would lock you out.\n  add a key to /root/.ssh/authorized_keys first".to_string());
        }
    }
    None
}

/// Decide whether `Port` goes into the drop-in. `Err` when another file sets Port (a drop-in can't replace it).
pub fn port_plan(s: &SshState, port: u16) -> Result<bool, String> {
    let foreign = s.foreign_ports();
    if foreign.is_empty() {
        return Ok(port != 22);
    }
    if foreign.iter().any(|p| p.value.parse::<u16>().ok() == Some(port)) {
        return Ok(false);
    }
    let files: Vec<String> = foreign.iter().map(|p| format!("Port {} in {}", p.value, p.source)).collect();
    Err(format!(
        "{}: sshd listens on every Port line, so a drop-in can't replace it.\n  remove that line (or change it there) and rerun",
        files.join(", ")
    ))
}

fn reload_cmd(socket_activated: bool) -> String {
    if socket_activated {
        "systemctl daemon-reload && systemctl restart ssh.socket".to_string()
    } else {
        "systemctl reload ssh 2>/dev/null || systemctl reload sshd".to_string()
    }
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
        // options without an action belong to the default one: `sq linux ssh --no-sudo`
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
    let state = load_state();
    if !state.installed {
        println!("{} openssh-server is not installed", color::yellow("⚠"));
        return;
    }
    util::print(render_show(&state));
}

fn run_review(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &[], &["--no-sudo"]);
    if opts.help {
        return print_help();
    }
    sys::require_linux(false);
    sys::prepare_root_reads(opts.has("--no-sudo"));
    sys::print_review("ssh", &collect_review());
}

fn resolve_or_cancel(opts: &ActionArgs, spec: PromptSpec) -> String {
    match sys::resolve_value(opts, &spec) {
        Some(v) => v,
        None => {
            sys::cancelled();
            std::process::exit(0);
        }
    }
}

fn run_update(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &["--password-auth", "--root-login", "--port", "--max-auth-tries", "--x11"], &["--no-revert"]);
    if opts.help {
        return print_help();
    }
    let real = sys::require_linux(opts.dry_run);
    // before reading any state, held until sq exits: no second ssh/firewall update backs up or reverts over this one
    let _lock = if real && !opts.dry_run { sys::begin_guarded_update() } else { None };
    let state = if real {
        sys::prepare_root_reads(false);
        let s = load_state();
        if !s.installed {
            eprintln!("{} openssh-server is not installed: nothing to configure", color::bold_red("error:"));
            std::process::exit(1);
        }
        // An unreadable config file (main or included) may hold the Include: only refuse when every file was read.
        if !s.config.includes_dropins && s.config.unreadable.is_empty() && !opts.dry_run {
            eprintln!(
                "{} {} does not include sshd_config.d/*.conf, so sshd would ignore sq's drop-in {}",
                color::bold_red("refused:"),
                MAIN_CONFIG,
                DROPIN_PATH
            );
            eprintln!("  add this line at the top of {} (Debian's default has it), then run again:", MAIN_CONFIG);
            eprintln!("    {}", color::yellow("Include /etc/ssh/sshd_config.d/*.conf"));
            std::process::exit(1);
        }
        match &s.config_error {
            Some(err) if !opts.dry_run => refuse_invalid_config(err),
            Some(err) => {
                let first = err.lines().next().unwrap_or_default().trim();
                println!(
                    "{} sshd rejects its configuration as it is now ({}): a real run is refused until that is fixed",
                    color::yellow("⚠"),
                    first
                );
            }
            None => {}
        }
        s
    } else {
        SshState { installed: true, login_user: sys::login_user(), ..Default::default() }
    };

    println!("{}", summary_line(&state));

    let current = state.dropin.as_deref().map(parse_dropin).unwrap_or_default();
    // the value sshd uses now (`sshd -T`, else the config files); empty in the macOS preview
    let now = |key: &str| if real { state.value(key) } else { String::new() };
    // sq's own value, else the recommendation; a server that is stricter than the recommendation keeps its value
    let default = |key: &str, recommended: &str| {
        let live = now(key);
        proposed(&current, (real && !state.unsure()).then_some(live.as_str()), key, recommended)
    };
    sys::begin_questions(&opts, &["--password-auth", "--root-login", "--port", "--max-auth-tries", "--x11"]);

    let password = resolve_or_cancel(
        &opts,
        PromptSpec {
            flag: "--password-auth",
            label: "PasswordAuthentication",
            about: "allow logging in with a password; no = SSH keys only",
            hint: "no (keys only), yes",
            default: default("passwordauthentication", "no"),
            kind: ValueKind::Choice(YES_NO),
            optional: false,
            now: now("passwordauthentication"),
            why: "bots try passwords on every public server all day; an SSH key can't be guessed",
            breaks: "logging in with only a password, e.g. from a computer without your key \
                     (sq refuses no while your login user has no key in authorized_keys)",
            advice: "no, once you log in with an SSH key",
            ask: "allow logging in with a password?",
        },
    );
    let root_login = resolve_or_cancel(
        &opts,
        PromptSpec {
            flag: "--root-login",
            label: "PermitRootLogin",
            about: "whether and how root can log in over SSH directly",
            hint: "prohibit-password (root with an SSH key only), no (log in as a user, then sudo), yes (with a password too), \
                   forced-commands-only (a key that runs one fixed command)",
            default: default("permitrootlogin", "prohibit-password"),
            kind: ValueKind::Choice(ROOT_LOGIN),
            optional: false,
            now: now("permitrootlogin"),
            why: "root is the account every bot tries first, and a direct root login skips sudo's record of who did what",
            breaks: "no: scripts or tools that log in as root (backups, deploys) stop working; prohibit-password keeps \
                     root's SSH keys working (sq refuses a value that would lock out your own root session)",
            advice: "prohibit-password; no if everyone logs in as a user with sudo",
            ask: "how may root log in?",
        },
    );
    let port: u16 = resolve_or_cancel(
        &opts,
        PromptSpec {
            flag: "--port",
            label: "Port",
            about: "the TCP port sshd listens on",
            hint: "22, 2222",
            default: state.ports().first().copied().unwrap_or(22).to_string(),
            kind: ValueKind::Port,
            optional: false,
            now: if real { state.ports().iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ") } else { String::new() },
            why: "a port other than 22 only cuts the bot noise in the logs; keys and attempt limits are what keep logins safe",
            breaks: "a new port must also be open in your provider's firewall, and every ssh / scp needs -p <port> \
                     (sq opens it in ufw and restores the old setup if you can't log in again)",
            advice: "keep the current port unless the log noise bothers you",
            ask: "which port should sshd listen on?",
        },
    )
    .parse()
    .unwrap_or(22);
    let max_auth_tries = resolve_or_cancel(
        &opts,
        PromptSpec {
            flag: "--max-auth-tries",
            label: "MaxAuthTries",
            about: "authentication attempts allowed per connection before sshd drops it (sshd's default is 6)",
            hint: "3, 4, 6",
            default: default("maxauthtries", "3"),
            kind: ValueKind::Int(1, 10),
            optional: false,
            now: now("maxauthtries"),
            why: "fewer attempts per connection slow down password guessing",
            breaks: "every key your ssh-agent offers counts as an attempt: with more keys than the limit, the right one may \
                     never be tried (fix on your side: IdentitiesOnly yes, or ssh -i <key>)",
            advice: "3; 6 if you keep many keys in your ssh-agent",
            ask: "attempts allowed per connection?",
        },
    );
    let x11 = resolve_or_cancel(
        &opts,
        PromptSpec {
            flag: "--x11",
            label: "X11Forwarding",
            about: "show graphical programs running on the server on your screen (ssh -X)",
            hint: "no, yes",
            default: default("x11forwarding", "no"),
            kind: ValueKind::Choice(YES_NO),
            optional: false,
            now: now("x11forwarding"),
            why: "a server rarely needs it, and it gives the server a channel into your local display",
            breaks: "ssh -X / ssh -Y",
            advice: "no",
            ask: "allow X11 forwarding (ssh -X)?",
        },
    );

    let desired = Desired {
        password,
        root_login,
        port,
        max_auth_tries,
        x11,
        keep_kbd: state.kbd_required(),
        legacy_challenge: state.legacy_challenge(),
    };

    if real && let Some(reason) = lockout_reason(&state, &desired) {
        eprintln!("\n{} {}", color::bold_red("refused:"), reason);
        std::process::exit(1);
    }
    let write_port = match port_plan(&state, port) {
        Ok(w) => w,
        Err(e) if real => {
            eprintln!("\n{} {}", color::bold_red("refused:"), e);
            std::process::exit(1);
        }
        Err(_) => port != 22,
    };
    let old_ports = state.ports();
    let port_changed = !old_ports.contains(&port);
    if real
        && port_changed
        && let Some(l) = firewall::listening_sockets().into_iter().find(|l| l.proto == "tcp" && l.port == port)
    {
        let by = if l.process.is_empty() { String::new() } else { format!(" by {}", l.process) };
        eprintln!("\n{} port {} is already in use{}", color::bold_red("refused:"), port, by);
        std::process::exit(1);
    }

    // With socket activation systemd holds the port. Only where the generator is installed does it follow sshd's Port.
    if real && port_changed && state.socket_activated && !state.socket_generator {
        eprintln!(
            "\n{} sshd is started by ssh.socket, and that unit holds the port: a Port line in sshd's config changes nothing here",
            color::bold_red("refused:")
        );
        eprintln!("  change ListenStream in the socket (sudo systemctl edit ssh.socket), or return to the plain service first:");
        eprintln!("    {}", color::yellow("sudo systemctl disable --now ssh.socket && sudo systemctl enable --now ssh.service"));
        std::process::exit(1);
    }

    sys::print_answers();
    if desired.password == "no" && desired.keep_kbd {
        println!(
            "{} KbdInteractiveAuthentication stays as it is: AuthenticationMethods uses keyboard-interactive as a login step",
            color::gray("·")
        );
    }
    if real && desired.password == "no" && state.login_keys == Some(0) && !state.other_key_sources().is_empty() {
        println!(
            "{} {} has no key in authorized_keys: this relies on {} to accept your key (the login test below shows it)",
            color::yellow("⚠"),
            state.login_user,
            state.other_key_sources().join(" / ")
        );
    }
    let content = render_dropin(&desired, write_port);
    // A new port needs a ufw rule, open to everyone like the firewall topic keeps SSH.
    let ufw_rules: Vec<String> = if real && port_changed && firewall::ufw_enabled() {
        vec![format!("ufw allow {}/tcp comment 'sq: ssh'", port)]
    } else {
        Vec::new()
    };

    // what an earlier line decides: writing the drop-in changes nothing there
    let wanted = parse_dropin(&content);
    let blocked = if real && !state.unsure() { state.blocked(&wanted) } else { Vec::new() };
    if real && state.dropin.as_deref() == Some(content.as_str()) && !port_changed {
        let applied = wanted.iter().filter(|(k, _)| k.as_str() != "port").all(|(k, v)| &state.value(k) == v || state.read_first(k));
        if applied {
            println!();
            if blocked.is_empty() {
                println!("{} already up to date ({})", color::green("✓"), DROPIN_PATH);
            } else {
                println!("{} {} says this already: nothing to write", color::green("✓"), DROPIN_PATH);
                util::print(blocked_lines(&blocked).join("\n"));
            }
            return;
        }
    }

    let reload = reload_cmd(state.socket_activated);
    println!();
    if !blocked.is_empty() {
        util::print(blocked_lines(&blocked).join("\n"));
        println!();
    }
    println!("will write {}:", color::cyan(DROPIN_PATH));
    println!("{}", color::gray(&sys::indent(content.trim_end())));
    println!("then: {} → {}", color::yellow("sshd -t (validate)"), color::yellow(&reload));
    for rule in &ufw_rules {
        println!("      {}", color::yellow(rule));
    }
    if port_changed {
        println!(
            "{} port {} → {}: also open {}/tcp in your provider's firewall, and connect with {}",
            color::yellow("⚠"),
            old_ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(","),
            port,
            port,
            color::cyan(&sys::ssh_test_command(port))
        );
    }
    if !opts.has("--no-revert") {
        println!(
            "{}",
            color::gray(&format!("safety: if you don't confirm a fresh login within {}s, the previous file is restored", sys::REVERT_SECS))
        );
    }

    if real && !opts.dry_run {
        sys::require_revert_tools(opts.has("--no-revert"));
    }
    if !sys::confirm_apply(&opts, "write this file and reload sshd now?") {
        return;
    }
    if !sys::sudo_validate() {
        std::process::exit(1);
    }

    // A config sshd rejects already (seen only now, where reading it needed the sudo password): the check after the
    // write would blame sq's file, and the reload that a revert ends with would fail too.
    let sshd = sys::find_bin("sshd").unwrap_or_else(|| "sshd".to_string());
    let (bad, out) = sys::exec_capture(&sys::sudo(&format!("{} -t", sshd)));
    if bad {
        refuse_invalid_config(out.trim());
    }

    // A new port also gets a ufw rule: back up ufw's rule files too, so a revert closes that port again.
    let mut files = vec![DROPIN_PATH];
    if !ufw_rules.is_empty() {
        files.extend_from_slice(firewall::UFW_FILES);
    }
    let backup = sys::FileBackup::new("ssh", &files);
    if let Err(e) = backup.take() {
        eprintln!("{} {}", color::bold_red("error:"), e);
        std::process::exit(1);
    }
    let revert_script = format!("{}; {}{}", backup.restore_script(), reload, if ufw_rules.is_empty() { "" } else { "; ufw reload" });

    let kept = sys::guarded_apply("ssh", &revert_script, &sys::ssh_test_command(port), opts.has("--no-revert"), || {
        sys::write_root_file(DROPIN_PATH, &content)?;
        println!("{} wrote {}", color::green("✓"), DROPIN_PATH);
        let (bad, out) = sys::exec_capture(&sys::sudo(&format!("{} -t", sshd)));
        if bad {
            backup.restore();
            return Err(format!("sshd -t rejected the new config, previous file restored:\n{}", sys::indent(out.trim())));
        }
        println!("{} sshd -t: config is valid", color::green("✓"));
        for rule in &ufw_rules {
            if !sys::run_shown(&sys::sudo(rule)) {
                return Err(format!("failed to run: {}", rule));
            }
        }
        let (bad, out) = sys::exec_capture(&sys::sudo(&format!("sh -c {}", util::shell_single_quote(&reload))));
        if bad {
            return Err(format!("failed to reload sshd: {}", out.trim()));
        }
        println!("{} reloaded sshd", color::green("✓"));
        Ok(())
    });

    if !kept {
        std::process::exit(1);
    }
    let after = load_state();
    // what still differs from the file just written: an earlier line (named with its way out), or something else
    // that decides the value (a `Match all` block, an option on sshd's command line)
    let still = after.blocked(&wanted);
    if !still.is_empty() {
        util::print(blocked_lines(&still).join("\n"));
    }
    for (key, want) in wanted.iter().filter(|(k, _)| k.as_str() != "port" && !after.read_first(k)) {
        if &after.value(key) != want {
            println!("{} {} is still {} (not from {})", color::yellow("⚠"), display_key(key), after.value(key), DROPIN_PATH);
        }
    }
    println!();
    util::print(render_show(&after));
}

pub fn print_help() {
    let actions = color::bold_green("actions:");
    let update_opts = color::bold_green("update options:");
    let common = color::bold_green("common options:");
    let examples = color::bold_green("examples:");
    util::print(format!(
        r#"
info : show, review & update the OpenSSH server (sshd) login settings
usage: sq linux ssh [show|review|update] [options]

{actions}
  show      (default) effective sshd settings with their source files, ports, authorized keys
  review    check password login, root login, keyboard-interactive, empty passwords, MaxAuthTries, X11,
            Match blocks that switch passwords back on, a config sshd itself rejects; prints the fix
  update    write {DROPIN_PATH}, validate with sshd -t, reload sshd;
            prompts for each value with a hint, then asks you to confirm a fresh login (auto-revert)

{update_opts}
  --password-auth <yes|no>                PasswordAuthentication                (default: no)
  --root-login <prohibit-password|no|yes> PermitRootLogin                       (default: prohibit-password)
  --port <port>                           Port; opens it in ufw when ufw is on  (default: current port)
  --max-auth-tries <1-10>                 MaxAuthTries                          (default: 3)
  --x11 <yes|no>                          X11Forwarding                         (default: no)
  --no-revert                             apply without the auto-revert timer / confirmation

{common}
  -y, --yes          no value prompts and no "apply?" question (the keep-or-revert check still runs)
  --dry-run          preview the drop-in and stop (also runs on macOS)
  --no-sudo          show/review: never ask for the sudo password (sshd -T is skipped)
  -h, --help         show this help message

safety: update refuses PasswordAuthentication no when your user has no authorized key, and
        PermitRootLogin no when you are logged in as root. After applying, keep the session open and
        test a fresh login in a new terminal: no "yes" within {secs}s → the previous file is restored.
        A value the server already has stricter than sq's recommendation (PermitRootLogin no,
        MaxAuthTries 2) is proposed as it is: update never loosens a setting by itself.

{examples}
  sq linux ssh
  sq linux ssh review
  sq linux ssh update
  sq linux ssh update --password-auth no --root-login prohibit-password -y"#,
        secs = sys::REVERT_SECS
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn fs(files: &[(&str, &str)]) -> HashMap<String, String> {
        files.iter().map(|(p, c)| (p.to_string(), c.to_string())).collect()
    }

    fn parse_with(files: &HashMap<String, String>) -> SshdConfig {
        let read = |p: &str| files.get(p).cloned();
        let expand = |pattern: &str| {
            let mut v: Vec<String> = files
                .keys()
                .filter(|k| {
                    let (pd, pf) = pattern.rsplit_once('/').unwrap();
                    let (kd, kf) = k.rsplit_once('/').unwrap();
                    pd == kd && wildcard_match(pf, kf)
                })
                .cloned()
                .collect();
            v.sort();
            v
        };
        parse_sshd_config(MAIN_CONFIG, &read, &expand)
    }

    const DEBIAN_MAIN: &str = "Include /etc/ssh/sshd_config.d/*.conf\n#Port 22\nKbdInteractiveAuthentication no\nUsePAM yes\nX11Forwarding yes\nPrintMotd no\nSubsystem sftp /usr/lib/openssh/sftp-server\n";

    fn state(files: &[(&str, &str)]) -> SshState {
        SshState {
            installed: true,
            config: parse_with(&fs(files)),
            login_user: "andy".into(),
            login_keys: Some(1),
            root_keys: Some(0),
            ..Default::default()
        }
    }

    #[test]
    fn test_wildcard_match() {
        assert!(wildcard_match("*.conf", "10-sq.conf"));
        assert!(wildcard_match("??-*.conf", "50-cloud-init.conf"));
        assert!(!wildcard_match("*.conf", "10-sq.conf.bak"));
        assert!(wildcard_match("*", "anything"));
        assert!(!wildcard_match("a?c", "ac"));
    }

    #[test]
    fn test_first_value_wins_and_includes_in_order() {
        let cfg = parse_with(&fs(&[
            (MAIN_CONFIG, &format!("{}PasswordAuthentication no\n", DEBIAN_MAIN)),
            ("/etc/ssh/sshd_config.d/50-cloud-init.conf", "PasswordAuthentication yes\n"),
            (DROPIN_PATH, "PasswordAuthentication no\nPermitRootLogin no\n"),
        ]));
        assert!(cfg.includes_dropins);
        assert_eq!(cfg.files, vec![MAIN_CONFIG, DROPIN_PATH, "/etc/ssh/sshd_config.d/50-cloud-init.conf"]);
        let pw = cfg.settings.get("passwordauthentication").unwrap();
        assert_eq!((pw.value.as_str(), pw.source.as_str()), ("no", DROPIN_PATH), "10-sq.conf sorts first and wins");
        assert_eq!(cfg.settings.get("x11forwarding").unwrap().source, MAIN_CONFIG);
    }

    #[test]
    fn test_ports_accumulate_and_match_blocks_ignored() {
        let cfg = parse_with(&fs(&[(
            MAIN_CONFIG,
            "Port 22\nport=2222\nChallengeResponseAuthentication yes\nMatch User git\n  PasswordAuthentication yes\n  Port 9\n",
        )]));
        assert_eq!(cfg.ports.iter().map(|p| p.value.as_str()).collect::<Vec<_>>(), vec!["22", "2222"]);
        assert!(cfg.has_match);
        assert!(!cfg.settings.contains_key("passwordauthentication"), "Match block values are conditional");
        assert_eq!(cfg.settings.get("kbdinteractiveauthentication").unwrap().value, "yes", "alias is canonicalized");
        assert!(!cfg.includes_dropins);
    }

    #[test]
    fn test_expand_glob_like_sshd() {
        let root = std::env::temp_dir().join(format!("sq-glob-{}", std::process::id()));
        for d in ["a.d", "b.d", ".hidden.d"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        for f in ["a.d/20-x.conf", "a.d/10-y.conf", "b.d/05-z.conf", "b.d/notes.txt", ".hidden.d/1.conf"] {
            std::fs::write(root.join(f), "").unwrap();
        }
        let base = root.to_string_lossy().to_string();
        let got: Vec<String> = expand_glob(&format!("{}/*.d/*.conf", base)).into_iter().map(|p| p[base.len()..].to_string()).collect();
        assert_eq!(got, vec!["/a.d/10-y.conf", "/a.d/20-x.conf", "/b.d/05-z.conf"], "sorted, no dot dirs, directory globs expand");
        assert_eq!(expand_glob(&format!("{}/a.d/[1]*.conf", base)).len(), 1);
        assert_eq!(expand_glob(&format!("{}/b.d/notes.txt", base)).len(), 1, "a literal path that exists");
        assert!(expand_glob(&format!("{}/missing.conf", base)).is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_dropin_include_through_a_nested_file_counts() {
        let cfg = parse_with(&fs(&[
            (MAIN_CONFIG, "Include /etc/ssh/local.conf\n"),
            ("/etc/ssh/local.conf", "Include /etc/ssh/sshd_config.d/*.conf\n"),
            (DROPIN_PATH, "PasswordAuthentication no\n"),
        ]));
        assert!(cfg.includes_dropins);
        assert_eq!(cfg.settings.get("passwordauthentication").unwrap().source, DROPIN_PATH);
        // sshd globs the Include: character classes and globbed directories count too
        for pattern in ["/etc/ssh/sshd_config.d/[0-9]*.conf", "/etc/ssh/*.d/*.conf", "sshd_config.d/*.conf"] {
            let cfg = parse_with(&fs(&[(MAIN_CONFIG, &format!("Include {}\n", pattern))]));
            assert!(cfg.includes_dropins, "{}", pattern);
        }
        let cfg = parse_with(&fs(&[(MAIN_CONFIG, "Include /etc/ssh/sshd_config.d/[!0-9]*.conf\n")]));
        assert!(!cfg.includes_dropins);
        // an Include inside a Match block is conditional: it doesn't count
        let cfg = parse_with(&fs(&[(MAIN_CONFIG, "Match User git\n  Include /etc/ssh/sshd_config.d/*.conf\n")]));
        assert!(!cfg.includes_dropins);
    }

    #[test]
    fn test_parse_sshd_t() {
        let (map, ports) = parse_sshd_t("port 22\nport 2222\npermitrootlogin without-password\npasswordauthentication yes\n");
        assert_eq!(ports, vec![22, 2222]);
        assert_eq!(map.get("passwordauthentication").map(String::as_str), Some("yes"));
        let s = SshState { effective: Some(map), ..Default::default() };
        assert_eq!(s.value("permitrootlogin"), "prohibit-password");
        assert_eq!(s.value("maxauthtries"), "6", "falls back to the built-in default");
    }

    #[test]
    fn test_review_debian_defaults() {
        let s = state(&[(MAIN_CONFIG, DEBIAN_MAIN)]);
        let f = review(&s);
        assert!(f.iter().any(|x| x.level == sys::Level::Fail && x.message.starts_with("PasswordAuthentication yes")));
        assert!(f.iter().any(|x| x.level == sys::Level::Warn && x.message.starts_with("X11Forwarding yes")));
        assert!(f.iter().any(|x| x.level == sys::Level::Ok && x.message.contains("prohibit-password")));
        assert!(f.iter().any(|x| x.message.contains("andy has 1 authorized key")));
        assert!(f.iter().any(|x| x.message.contains("needs root")));
        let rendered = sys::render_findings(&f).join("\n");
        assert_eq!(rendered.matches(FIX).count(), 1);
    }

    #[test]
    fn test_review_hardened_and_override_warning() {
        let hardened = "PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin prohibit-password\nMaxAuthTries 3\nX11Forwarding no\n";
        let mut s = state(&[(MAIN_CONFIG, DEBIAN_MAIN), (DROPIN_PATH, hardened)]);
        s.dropin = Some(hardened.to_string());
        let f = review(&s);
        assert!(sys::worst_level(&f) <= sys::Level::Info, "{:?}", f);

        // a file sorting before 10-sq.conf wins for PasswordAuthentication: the update can't change that, so the
        // finding names the line that can instead of offering the update
        let mut s = state(&[
            (MAIN_CONFIG, DEBIAN_MAIN),
            ("/etc/ssh/sshd_config.d/00-vendor.conf", "PasswordAuthentication yes\nMaxAuthTries 6\n"),
            (DROPIN_PATH, hardened),
        ]);
        s.dropin = Some(hardened.to_string());
        assert!(s.read_first("passwordauthentication") && s.read_first("maxauthtries"));
        assert!(!s.read_first("x11forwarding") && !s.read_first("usepam"), "{:?}", s.config.early);
        let f = review(&s);
        let pw = f.iter().find(|x| x.message.starts_with("PasswordAuthentication yes")).unwrap();
        assert!(pw.fix.is_none(), "{:?}", pw);
        assert!(pw.details[0].contains("set in /etc/ssh/sshd_config.d/00-vendor.conf, which sshd reads before sq's drop-in"), "{:?}", pw);
        assert!(pw.details[1].contains("change the line there, then: sudo systemctl reload ssh"));
        // said once: the finding above covers PasswordAuthentication; the override line is for what nothing else names
        assert!(!f.iter().any(|x| x.message.starts_with("PasswordAuthentication is yes")), "{:?}", f);
        let tries =
            f.iter().find(|x| x.message.contains("MaxAuthTries is 6 from /etc/ssh/sshd_config.d/00-vendor.conf (overrides")).unwrap();
        assert_eq!(tries.details.len(), 2);
        assert!(!sys::render_findings(&f).join("\n").contains(&format!("fix: {}", FIX)), "nothing here is fixed by the update");
        let blocked: Vec<String> = s.blocked(&parse_dropin(hardened)).iter().map(|(k, v, src)| format!("{k}={v} {src}")).collect();
        assert_eq!(
            blocked,
            ["maxauthtries=6 /etc/ssh/sshd_config.d/00-vendor.conf", "passwordauthentication=yes /etc/ssh/sshd_config.d/00-vendor.conf"]
        );
        let lines = blocked_lines(&s.blocked(&parse_dropin(hardened)));
        assert_eq!(lines.len(), 3);
        assert!(
            lines[0].contains("MaxAuthTries stays 6: /etc/ssh/sshd_config.d/00-vendor.conf is read before sq's drop-in"),
            "{:?}",
            lines
        );
        assert!(blocked_lines(&[]).is_empty());

        // a line above the Include is read first too; the lines below it are not (the drop-in comes before them)
        let main_first = format!("PermitRootLogin yes\n{}", DEBIAN_MAIN);
        let s = state(&[(MAIN_CONFIG, &main_first), (DROPIN_PATH, hardened)]);
        assert_eq!(s.config.early.iter().map(String::as_str).collect::<Vec<_>>(), ["permitrootlogin"]);
        let root = review(&s).into_iter().find(|x| x.message.starts_with("PermitRootLogin yes")).unwrap();
        assert!(root.fix.is_none() && root.details[0].contains("set in /etc/ssh/sshd_config, which sshd reads before"), "{:?}", root);

        // a drop-in that sorts after sq's is no obstacle (with or without sq's file), one before it is
        let s = state(&[(MAIN_CONFIG, DEBIAN_MAIN), ("/etc/ssh/sshd_config.d/50-cloud-init.conf", "PasswordAuthentication yes\n")]);
        assert!(!s.read_first("passwordauthentication"));
        assert_eq!(review(&s)[0].fix.as_deref(), Some(FIX));
        let s = state(&[(MAIN_CONFIG, DEBIAN_MAIN), ("/etc/ssh/sshd_config.d/05-early.conf", "PasswordAuthentication yes\n")]);
        assert!(s.read_first("passwordauthentication"));
        assert_eq!(review(&s)[0].fix, None);
        // no Include at all: that is its own finding, nothing is "read before" a drop-in that is never read
        let s = state(&[(MAIN_CONFIG, "PasswordAuthentication yes\nX11Forwarding yes\n")]);
        assert!(s.config.early.is_empty());
    }

    #[test]
    fn test_lockout_guards() {
        let d = |password: &str, root: &str| Desired {
            password: password.into(),
            root_login: root.into(),
            port: 22,
            max_auth_tries: "3".into(),
            x11: "no".into(),
            ..Default::default()
        };
        let mut s = state(&[(MAIN_CONFIG, DEBIAN_MAIN)]);
        assert!(lockout_reason(&s, &d("no", "prohibit-password")).is_none());
        s.login_keys = Some(0);
        assert!(lockout_reason(&s, &d("no", "prohibit-password")).unwrap().contains("ssh-copy-id"));
        assert!(lockout_reason(&s, &d("yes", "prohibit-password")).is_none());
        // no key file, but sshd gets keys from a login agent (Google OS Login, EC2 Instance Connect) or certificates:
        // not refused, the fresh-login test decides
        let agent = format!("{}AuthorizedKeysCommand /usr/bin/google_authorized_keys\n", DEBIAN_MAIN);
        let mut cloud = state(&[(MAIN_CONFIG, &agent)]);
        cloud.login_keys = Some(0);
        assert_eq!(cloud.other_key_sources(), vec!["AuthorizedKeysCommand"]);
        assert!(lockout_reason(&cloud, &d("no", "prohibit-password")).is_none());
        let f = review(&cloud);
        assert!(f.iter().any(|x| x.level == sys::Level::Info && x.message.contains("sshd also takes keys through AuthorizedKeysCommand")));
        assert!(!f.iter().any(|x| x.message.contains("add one before disabling passwords")));
        // passwords are off already: writing "no" again locks nobody out
        let off = format!("{}PasswordAuthentication no\n", DEBIAN_MAIN);
        let mut already = state(&[(MAIN_CONFIG, &off)]);
        already.login_keys = Some(0);
        assert!(lockout_reason(&already, &d("no", "prohibit-password")).is_none());
        // keys switched off: without passwords nobody gets in
        let no_keys = format!("{}PubkeyAuthentication no\n", DEBIAN_MAIN);
        let s2 = state(&[(MAIN_CONFIG, &no_keys)]);
        assert!(lockout_reason(&s2, &d("no", "prohibit-password")).unwrap().starts_with("PubkeyAuthentication is no"));
        assert!(review(&s2).iter().any(|x| x.level == sys::Level::Warn && x.message.starts_with("PubkeyAuthentication no")));

        s.login_user = "root".into();
        s.login_keys = Some(2);
        assert!(lockout_reason(&s, &d("no", "no")).unwrap().contains("logged in as root"));
        s.root_keys = Some(0);
        // root is in with a password (PermitRootLogin yes): prohibit-password would end that
        let root_yes = format!("{}PermitRootLogin yes\n", DEBIAN_MAIN);
        let mut r = state(&[(MAIN_CONFIG, &root_yes)]);
        r.login_user = "root".into();
        assert!(lockout_reason(&r, &d("yes", "prohibit-password")).unwrap().contains("without an SSH key"));
        // the value in effect already (prohibit-password is sshd's default): nothing changes, nothing to refuse
        assert!(lockout_reason(&s, &d("yes", "prohibit-password")).is_none());
        s.root_keys = Some(1);
        assert!(lockout_reason(&s, &d("no", "prohibit-password")).is_none());
    }

    #[test]
    fn test_proposed_values_never_loosen() {
        let none = BTreeMap::new();
        // nothing set by sq yet: the recommendation, unless the server is stricter already
        assert_eq!(proposed(&none, Some("yes"), "permitrootlogin", "prohibit-password"), "prohibit-password");
        assert_eq!(proposed(&none, Some("no"), "permitrootlogin", "prohibit-password"), "no");
        assert_eq!(proposed(&none, Some("forced-commands-only"), "permitrootlogin", "prohibit-password"), "forced-commands-only");
        assert_eq!(proposed(&none, Some("2"), "maxauthtries", "3"), "2");
        assert_eq!(proposed(&none, Some("6"), "maxauthtries", "3"), "3");
        assert_eq!(proposed(&none, Some("0"), "maxauthtries", "3"), "3", "not a usable value");
        assert_eq!(proposed(&none, Some("yes"), "passwordauthentication", "no"), "no");
        assert_eq!(proposed(&none, None, "permitrootlogin", "prohibit-password"), "prohibit-password", "macOS preview / unknown");
        // a value sq wrote earlier is the user's own choice
        let mine: BTreeMap<String, String> = [("permitrootlogin".to_string(), "yes".to_string())].into();
        assert_eq!(proposed(&mine, Some("no"), "permitrootlogin", "prohibit-password"), "yes");
        assert!(stricter("x11forwarding", "no", "yes") && !stricter("x11forwarding", "no", "no") && !stricter("port", "1", "2"));
    }

    #[test]
    fn test_comments_match_blocks_and_unreadable_files() {
        // a comment after a value (OpenSSH 8.7+), also in sq's own drop-in
        assert_eq!(split_keyword("PasswordAuthentication no # keys only"), ("PasswordAuthentication", "no"));
        assert_eq!(split_keyword("Banner \"/etc/issue #1\""), ("Banner", "\"/etc/issue #1\""));
        assert_eq!(split_keyword("AuthorizedKeysFile .ssh/keys#old"), ("AuthorizedKeysFile", ".ssh/keys#old"));
        assert_eq!(parse_dropin("PermitRootLogin no   # no root\n").get("permitrootlogin").map(String::as_str), Some("no"));

        let main = format!(
            "{}PasswordAuthentication no # keys only\nMatch User deploy\n  PasswordAuthentication yes\n  X11Forwarding yes\n\
             Match Address 10.0.0.0/8,192.168.*\n  PasswordAuthentication yes\n  PermitRootLogin yes\nMatch User git\n  PasswordAuthentication no\n",
            DEBIAN_MAIN
        );
        let s = state(&[(MAIN_CONFIG, &main)]);
        assert_eq!(s.value("passwordauthentication"), "no");
        assert_eq!(s.config.match_settings.len(), 4, "{:?}", s.config.match_settings);
        let f = review(&s);
        let deploy = f.iter().find(|x| x.message.starts_with("Match User deploy sets PasswordAuthentication yes")).expect("deploy");
        assert_eq!(deploy.level, sys::Level::Warn);
        assert!(deploy.message.ends_with("(/etc/ssh/sshd_config): password logins stay on for those connections"), "{}", deploy.message);
        let lan: Vec<&Finding> = f.iter().filter(|x| x.message.starts_with("Match Address 10.0.0.0/8,192.168.* sets")).collect();
        assert_eq!(lan.len(), 2);
        assert!(lan.iter().all(|x| x.level == sys::Level::Info && x.message.ends_with("(internal addresses only)")), "{:?}", lan);
        assert!(!f.iter().any(|x| x.message.contains("Match User git")), "a block that tightens is not a finding");
        assert!(!f.iter().any(|x| x.message.starts_with("Match blocks found")));
        assert!(match_is_internal("Address 192.168.1.0/24 User bob") && match_is_internal("address fd00::/8"));
        assert!(
            !match_is_internal("Address 10.0.0.0/8,203.0.113.0/24")
                && !match_is_internal("User bob")
                && !match_is_internal("Address !10.0.0.0/8")
        );
        // a block that only tightens: the general note stays
        let s = state(&[(MAIN_CONFIG, &format!("{}Match User git\n  PasswordAuthentication no\n", DEBIAN_MAIN))]);
        assert!(review(&s).iter().any(|x| x.message.starts_with("Match blocks found")));

        // a drop-in that can't be read may come first: no verdict from the files that could be read
        let mut s = state(&[(MAIN_CONFIG, &format!("{}PasswordAuthentication no\n", DEBIAN_MAIN))]);
        s.config.unreadable.push("/etc/ssh/sshd_config.d/50-cloud-init.conf".into());
        assert!(s.unsure());
        let f = review(&s);
        assert!(f[0].message.starts_with("sshd's settings can't be judged without root: /etc/ssh/sshd_config.d/50-cloud-init.conf"));
        assert!(!f.iter().any(|x| x.message.starts_with("PasswordAuthentication")), "{:?}", f);
        assert!(f.iter().any(|x| x.message.contains("andy has 1 authorized key")));
        // with sshd -T the files don't matter
        s.effective = Some(parse_sshd_t("passwordauthentication no\npermitrootlogin no\n").0);
        assert!(!s.unsure());
        assert!(review(&s).iter().any(|x| x.message == "PasswordAuthentication no: key-only login"));

        // sshd rejects its own config
        let mut s = state(&[(MAIN_CONFIG, DEBIAN_MAIN)]);
        s.config_error = Some("/etc/ssh/sshd_config line 14: Bad configuration option: PermitRootLogn\n/etc/ssh/sshd_config: terminating, 1 bad configuration options".into());
        let f = review(&s);
        assert_eq!(f[0].level, sys::Level::Fail);
        assert!(f[0].message.starts_with("sshd -t fails") && f[0].details.len() == 3, "{:?}", f[0]);
        assert!(!f.iter().any(|x| x.message.contains("needs root")));
    }

    #[test]
    fn test_root_login_keyboard_interactive_and_versions() {
        // PermitRootLogin yes with passwords off: root's password is out, but only by the other setting
        let s = state(&[(MAIN_CONFIG, &format!("{}PasswordAuthentication no\nPermitRootLogin yes\n", DEBIAN_MAIN))]);
        let root = review(&s).into_iter().find(|x| x.message.starts_with("PermitRootLogin yes")).unwrap();
        assert_eq!((root.level, root.fix.as_deref()), (sys::Level::Warn, Some(FIX)));
        let s = state(&[(MAIN_CONFIG, &format!("{}PermitRootLogin yes\n", DEBIAN_MAIN))]);
        assert_eq!(review(&s).into_iter().find(|x| x.message.starts_with("PermitRootLogin yes")).unwrap().level, sys::Level::Fail);

        // keyboard-interactive as a second login step (a one-time code): not a finding to fix, and update keeps it
        let two_step = "Include /etc/ssh/sshd_config.d/*.conf\nUsePAM yes\nPasswordAuthentication no\nKbdInteractiveAuthentication yes\n\
                        AuthenticationMethods publickey,keyboard-interactive\n";
        let s = state(&[(MAIN_CONFIG, two_step)]);
        assert!(s.kbd_required());
        let f = review(&s);
        let kbd = f.iter().find(|x| x.message.starts_with("KbdInteractiveAuthentication yes")).unwrap();
        assert_eq!((kbd.level, kbd.fix.as_deref()), (sys::Level::Info, None));
        let plain = state(&[(MAIN_CONFIG, &two_step.replace("AuthenticationMethods publickey,keyboard-interactive\n", ""))]);
        let kbd = review(&plain).into_iter().find(|x| x.message.starts_with("KbdInteractiveAuthentication yes")).unwrap();
        assert_eq!((kbd.level, kbd.fix.as_deref()), (sys::Level::Warn, Some(FIX)));

        assert_eq!(parse_sshd_version("OpenSSH_9.2p1 Debian-2+deb12u3, OpenSSL 3.0.15 3 Sep 2024"), Some((9, 2)));
        assert_eq!(parse_sshd_version("unknown option -- V\nOpenSSH_8.4p1 Debian-5+deb11u3, OpenSSL 1.1.1w\nusage: sshd"), Some((8, 4)));
        assert_eq!(parse_sshd_version("OpenSSH_10.0p2 Debian-7"), Some((10, 0)));
        assert_eq!(parse_sshd_version("sshd: command not found"), None);
        let old = SshState { version: Some((8, 4)), ..Default::default() };
        assert!(old.legacy_challenge() && !SshState { version: Some((8, 7)), ..Default::default() }.legacy_challenge());
        assert!(!SshState::default().legacy_challenge());

        // socket activation: systemd holds the port
        assert_eq!(parse_socket_listen("[::]:22 (Stream)\n0.0.0.0:2222 (Stream)\n[::]:22 (Stream)\n"), vec![22, 2222]);
        assert_eq!(parse_socket_listen("Listen=[::]:22 (Stream)\n"), vec![22]);
        assert!(parse_socket_listen("").is_empty());
        let mut s = state(&[(MAIN_CONFIG, &format!("Port 2200\n{}", DEBIAN_MAIN))]);
        s.socket_activated = true;
        s.socket_ports = vec![22];
        assert_eq!(s.ports(), vec![22], "the socket's port, not the Port line sshd ignores");
        s.socket_ports.clear();
        assert_eq!(s.ports(), vec![2200]);
    }

    #[test]
    fn test_password_logins() {
        let conf = |extra: &str| state(&[(MAIN_CONFIG, &format!("Include /etc/ssh/sshd_config.d/*.conf\nUsePAM yes\n{}", extra))]);
        // PAM asks for the account's password over keyboard-interactive: PasswordAuthentication no is not key-only then
        let s = conf("PasswordAuthentication no\nKbdInteractiveAuthentication yes\n");
        assert!(s.password_logins());
        let f = review(&s);
        assert!(f.iter().any(|x| x.level == sys::Level::Ok && x.message == "PasswordAuthentication no"), "{:#?}", f);
        assert!(!f.iter().any(|x| x.message.contains("key-only login")));
        // with root allowed, that password is root's too
        let s = conf("PasswordAuthentication no\nKbdInteractiveAuthentication yes\nPermitRootLogin yes\n");
        assert_eq!(review(&s).into_iter().find(|x| x.message.starts_with("PermitRootLogin yes")).unwrap().level, sys::Level::Fail);

        assert!(!conf("PasswordAuthentication no\nKbdInteractiveAuthentication no\n").password_logins());
        assert!(conf("PasswordAuthentication yes\nKbdInteractiveAuthentication no\n").password_logins());
        // a key first, then the password or a code: a password alone does not get in
        let s = conf("PasswordAuthentication yes\nKbdInteractiveAuthentication no\nAuthenticationMethods publickey,password\n");
        assert!(!s.password_logins());
        let pw = review(&s).into_iter().find(|x| x.message.starts_with("PasswordAuthentication yes")).unwrap();
        assert_eq!((pw.level, pw.fix), (sys::Level::Info, None));
        let two_step =
            "PasswordAuthentication no\nKbdInteractiveAuthentication yes\nAuthenticationMethods publickey,keyboard-interactive\n";
        assert!(!conf(two_step).password_logins());
        // root goes through the same steps there: no advice to switch to prohibit-password, which would take root's
        // second step (and so root's login) away
        let root =
            review(&conf(&format!("{}PermitRootLogin yes\n", two_step))).into_iter().find(|x| x.message.starts_with("PermitRootLogin yes"));
        let root = root.unwrap();
        assert_eq!((root.level, root.fix.clone()), (sys::Level::Info, None), "{:?}", root);
        assert!(root.message.ends_with("(AuthenticationMethods publickey,keyboard-interactive)"), "{}", root.message);
        // key-only without steps: prohibit-password says the same for root itself
        let root = review(&conf("PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin yes\n"));
        let root = root.into_iter().find(|x| x.message.starts_with("PermitRootLogin yes")).unwrap();
        assert_eq!((root.level, root.fix.as_deref()), (sys::Level::Warn, Some(FIX)));
        // one of the ways in is the password alone
        assert!(conf("PasswordAuthentication yes\nAuthenticationMethods publickey password\n").password_logins());
        let pam_only = "PasswordAuthentication no\nKbdInteractiveAuthentication yes\nAuthenticationMethods keyboard-interactive:pam\n";
        assert!(conf(pam_only).password_logins());

        // no key file: advice while passwords are still on, a plain statement once they are off
        let key_note = |extra: &str| {
            let mut s = conf(extra);
            s.login_keys = Some(0);
            review(&s).into_iter().find(|x| x.message.starts_with("andy has no key in authorized_keys")).unwrap()
        };
        let on = key_note("PasswordAuthentication yes\n");
        assert!(on.level == sys::Level::Warn && on.message.contains("add one before disabling passwords"), "{:?}", on);
        let off = key_note("PasswordAuthentication no\nKbdInteractiveAuthentication no\n");
        assert!(off.level == sys::Level::Info && off.message.ends_with("this account can't log in over SSH"), "{:?}", off);
    }

    #[test]
    fn test_port_plan() {
        let s = state(&[(MAIN_CONFIG, DEBIAN_MAIN)]);
        assert_eq!(port_plan(&s, 22), Ok(false));
        assert_eq!(port_plan(&s, 2222), Ok(true));

        let s = state(&[(MAIN_CONFIG, &format!("Port 2200\n{}", DEBIAN_MAIN))]);
        assert_eq!(port_plan(&s, 2200), Ok(false), "already set in the main config");
        assert!(port_plan(&s, 22).unwrap_err().contains("Port 2200 in /etc/ssh/sshd_config"));
    }

    #[test]
    fn test_render_dropin() {
        let d = Desired {
            password: "no".into(),
            root_login: "prohibit-password".into(),
            port: 2222,
            max_auth_tries: "3".into(),
            x11: "no".into(),
            ..Default::default()
        };
        let out = render_dropin(&d, true);
        assert!(out.starts_with("# managed by sq"));
        assert!(out.contains(
            "PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitEmptyPasswords no\nPermitRootLogin prohibit-password\n"
        ));
        assert!(out.ends_with("X11Forwarding no\nPort 2222\n"));
        let yes = render_dropin(&Desired { password: "yes".into(), ..d.clone() }, false);
        assert!(!yes.contains("KbdInteractiveAuthentication") && !yes.contains("Port") && yes.contains("PermitEmptyPasswords no\n"));
        // a second login step needs keyboard-interactive: left alone
        let two_step = render_dropin(&Desired { keep_kbd: true, ..d.clone() }, false);
        assert!(!two_step.contains("KbdInteractive") && !two_step.contains("ChallengeResponse"));
        // before OpenSSH 8.7 the older keyword switches it back on unless it is off too
        let old = render_dropin(&Desired { legacy_challenge: true, ..d.clone() }, false);
        assert!(old.contains("KbdInteractiveAuthentication no\nChallengeResponseAuthentication no\nPermitEmptyPasswords no\n"));
        assert_eq!(parse_dropin(&old).get("kbdinteractiveauthentication").map(String::as_str), Some("no"));
        let parsed = parse_dropin(&out);
        assert_eq!(parsed.get("permitrootlogin").map(String::as_str), Some("prohibit-password"));
        assert_eq!(parsed.get("port").map(String::as_str), Some("2222"));
    }

    #[test]
    fn test_count_keys() {
        assert_eq!(count_keys("# comment\n\nssh-ed25519 AAAA a@b\nssh-rsa BBBB c@d\n"), 2);
        assert_eq!(count_keys(""), 0);
    }
}

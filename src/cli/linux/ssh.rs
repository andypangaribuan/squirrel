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
//! Every change is validated with `sshd -t` and guarded by the auto-revert timer (see `revert.rs`). Which keys really
//! let an account in is judged in `ssh_keys.rs`, what the running servers do in `ssh_live.rs`.

use super::firewall::{self, Listener};
use super::history;
use super::revert;
use super::ssh_keys::{self, KeyReport};
use super::ssh_live::{self, Live, is_password_step, ways_in};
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
        "strictmodes" => "yes",
        "requiredrsasize" => "1024",
        "loglevel" => "info",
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

/// The option of `sq linux ssh update` that sets a keyword.
fn update_flag(key: &str) -> Option<&'static str> {
    match key {
        "passwordauthentication" => Some("--password-auth"),
        "permitrootlogin" => Some("--root-login"),
        "maxauthtries" => Some("--max-auth-tries"),
        "x11forwarding" => Some("--x11"),
        _ => None,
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
const MATCH_KEYS: &[&str] = &[
    "passwordauthentication",
    "kbdinteractiveauthentication",
    "pubkeyauthentication",
    "permitemptypasswords",
    "permitrootlogin",
    "authenticationmethods",
];

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SshdConfig {
    /// First value per lowercase keyword (global scope, i.e. outside `Match` blocks) and the file that set it.
    pub settings: BTreeMap<String, Setting>,
    /// Login settings inside `Match` blocks (the first value per block and keyword).
    pub match_settings: Vec<MatchSetting>,
    /// Every `Port` line: unlike most keywords, sshd listens on all of them.
    pub ports: Vec<Setting>,
    /// Every `ListenAddress` line; one that names a port does not use the `Port` lines.
    pub listen: Vec<Setting>,
    /// What another file says about a keyword that sq's drop-in decides because it is read first.
    pub shadowed: BTreeMap<String, Setting>,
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

/// The files an `Include` pattern stands for.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Expanded {
    pub files: Vec<String>,
    /// Directories whose content could not be listed: files in them may decide settings.
    pub unreadable: Vec<String>,
}

/// The names in a directory, as root when the user may not list it; `None` when neither works.
fn list_dir(dir: &str) -> Option<Vec<String>> {
    match std::fs::read_dir(dir) {
        Ok(entries) => Some(entries.flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect()),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            sys::exec_root_noninteractive(&format!("ls -1A {}", util::shell_single_quote(dir)))
                .map(|out| out.lines().map(String::from).collect())
        }
        // it does not exist, or is no directory: nothing to include
        Err(_) => Some(Vec::new()),
    }
}

/// Expand an `Include` pattern like glob(3) does: any component may hold `*`, `?` or `[...]` (`/etc/ssh/*.d/*.conf`),
/// `*` doesn't match a leading dot, results are sorted. Relative patterns are resolved by the caller.
fn expand_glob(pattern: &str) -> Expanded {
    let mut unreadable = Vec::new();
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
            let Some(names) = list_dir(base) else {
                unreadable.push(base.clone());
                continue;
            };
            for name in names {
                if (!name.starts_with('.') || comp.starts_with('.')) && wildcard_match(comp, &name) {
                    next.push(join(base, &name));
                }
            }
        }
        paths = next;
    }
    // an error is not "does not exist": the file may sit in a directory only root can enter
    paths.retain(|p| Path::new(p).try_exists().unwrap_or(true));
    paths.sort();
    Expanded { files: paths, unreadable }
}

type ReadFn<'a> = &'a dyn Fn(&str) -> Option<String>;
type ExpandFn<'a> = &'a dyn Fn(&str) -> Expanded;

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
                        let found = expand(&full);
                        cfg.unreadable.extend(found.unreadable);
                        for f in found.files {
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
            "listenaddress" => cfg.listen.push(Setting { value: value.clone(), source: path.to_string() }),
            _ => match cfg.settings.get(&key) {
                None => {
                    if !cfg.past_dropin && path != DROPIN_PATH {
                        cfg.early.insert(key.clone());
                    }
                    cfg.settings.insert(key, Setting { value, source: path.to_string() });
                }
                Some(first) if first.source == DROPIN_PATH && path != DROPIN_PATH => {
                    cfg.shadowed.entry(key).or_insert(Setting { value, source: path.to_string() });
                }
                Some(_) => {}
            },
        }
    }
}

/// The port a `ListenAddress` names itself: `0.0.0.0:2200`, `[::]:2200`, `host:2200`. None in `10.0.0.5`, `::1`, `[::1]`.
fn address_port(value: &str) -> Option<u16> {
    let addr = value.split_whitespace().next()?;
    match addr.rsplit_once("]:") {
        Some((_, port)) => port.parse().ok(),
        None if addr.matches(':').count() == 1 => addr.split_once(':')?.1.parse().ok(),
        None => None,
    }
}

/// The ports sshd listens on: an address that names a port uses that one, an address without uses every `Port`, and
/// without any `ListenAddress` the `Port` lines count alone.
pub fn listen_ports(addresses: &[&str], ports: &[u16]) -> Vec<u16> {
    let mut out: Vec<u16> = Vec::new();
    let mut add = |list: &[u16]| {
        for p in list {
            if !out.contains(p) {
                out.push(*p);
            }
        }
    };
    let ports = if ports.is_empty() { &[22] } else { ports };
    if addresses.is_empty() {
        add(ports);
    }
    for a in addresses {
        match address_port(a) {
            Some(p) => add(&[p]),
            None => add(ports),
        }
    }
    out
}

/// Parse `sshd -T` (`key value` per line); returns single-valued keys and the ports sshd listens on. Its `port` lines
/// are not enough: with `ListenAddress 0.0.0.0:2200` they still say 22, the `listenaddress` lines say where it listens.
pub fn parse_sshd_t(out: &str) -> (BTreeMap<String, String>, Vec<u16>) {
    let mut map = BTreeMap::new();
    let (mut ports, mut addresses) = (Vec::new(), Vec::new());
    for line in out.lines() {
        let Some((k, v)) = line.trim().split_once(' ') else {
            continue;
        };
        match k {
            "port" => ports.extend(v.trim().parse::<u16>().ok()),
            "listenaddress" => addresses.push(v.trim()),
            _ => {
                map.entry(k.to_string()).or_insert_with(|| v.trim().to_string());
            }
        }
    }
    let ports = if ports.is_empty() && addresses.is_empty() { Vec::new() } else { listen_ports(&addresses, &ports) };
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
// State
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SshState {
    pub installed: bool,
    pub config: SshdConfig,
    /// From `sshd -T` (needs root), with the options of its command line; `None` when unavailable.
    pub effective: Option<BTreeMap<String, String>>,
    pub effective_ports: Vec<u16>,
    pub login_user: String,
    /// What the login user's keys are worth; `None` when they could not be read (no root).
    pub login_keys: Option<KeyReport>,
    pub root_keys: Option<KeyReport>,
    /// sshd's log says that this very session logged in with a key, and what the keys are judged by has not changed since:
    /// the best proof that a key works.
    pub session_key: bool,
    pub dropin: Option<String>,
    pub socket_activated: bool,
    /// Ports `ssh.socket` listens on (when socket activated: systemd holds the port, not sshd).
    pub socket_ports: Vec<u16>,
    /// `ssh.socket` follows sshd's `Port` lines: the generator that reads them at every daemon-reload is installed, and no
    /// unit file names other ports.
    pub socket_generator: bool,
    pub service_active: bool,
    /// What `sshd -t` says when it rejects the configuration (asked when `sshd -T` failed although root could run it).
    pub config_error: Option<String>,
    /// OpenSSH version (major, minor), e.g. `(9, 2)`.
    pub version: Option<(u32, u32)>,
    /// What the running servers do.
    pub live: Live,
}

fn normalize_value(key: &str, value: &str) -> String {
    if key == "authorizedkeysfile" {
        return value.trim().to_string();
    }
    let v = value.trim().to_ascii_lowercase();
    if key == "permitrootlogin" && v == "without-password" { "prohibit-password".to_string() } else { v }
}

/// Where a value on sshd's command line comes from, as shown next to it.
const COMMAND_LINE: &str = "sshd's command line";

impl SshState {
    pub fn value(&self, key: &str) -> String {
        if let Some(v) = self.effective.as_ref().and_then(|m| m.get(key)) {
            return normalize_value(key, v);
        }
        if let Some(v) = self.option(key) {
            return normalize_value(key, &v);
        }
        match self.config.settings.get(key) {
            Some(s) => normalize_value(key, &s.value),
            None => builtin_default(key).to_string(),
        }
    }

    /// The value sshd's command line gives a keyword (`-o Key=value`): it wins over every file.
    fn option(&self, key: &str) -> Option<String> {
        ssh_live::option_settings(&self.live.service.options).remove(key)
    }

    pub fn source(&self, key: &str) -> String {
        if self.option(key).is_some() {
            return COMMAND_LINE.to_string();
        }
        self.config.settings.get(key).map(|s| s.source.clone()).unwrap_or_else(|| "default".to_string())
    }

    /// The ports the configuration names (with socket activation: the ports of the socket).
    pub fn ports(&self) -> Vec<u16> {
        if self.socket_activated && !self.socket_ports.is_empty() {
            return self.socket_ports.clone();
        }
        self.configured_ports()
    }

    /// What the `Port` and `ListenAddress` lines say, whoever holds the port.
    fn configured_ports(&self) -> Vec<u16> {
        if !self.effective_ports.is_empty() {
            return self.effective_ports.clone();
        }
        let addresses: Vec<&str> = self.config.listen.iter().map(|l| l.value.as_str()).collect();
        let ports = match self.option("port").and_then(|p| p.parse().ok()) {
            Some(p) => vec![p],
            None => self.config.ports.iter().filter_map(|p| p.value.parse().ok()).collect(),
        };
        listen_ports(&addresses, &ports)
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

    /// `AuthenticationMethods` asks for keyboard-interactive (a second step such as a one-time code), for everyone or in a
    /// `Match` block: turning KbdInteractiveAuthentication off would lock those people out.
    pub fn kbd_required(&self) -> bool {
        self.value("authenticationmethods").contains(KBD) || self.kbd_block().is_some()
    }

    /// A `Match` block that needs the global KbdInteractiveAuthentication: one that switches it on itself does not.
    fn kbd_block(&self) -> Option<&MatchSetting> {
        let blocks = &self.config.match_settings;
        let own = |criteria: &str| blocks.iter().any(|o| o.criteria == criteria && o.key == "kbdinteractiveauthentication");
        blocks.iter().find(|m| m.key == "authenticationmethods" && m.value.contains(KBD) && !own(&m.criteria))
    }

    /// The ways in for the connections a `Match` block applies to, when those that set nothing themselves get these two.
    fn block_ways(&self, criteria: &str, password: bool, kbd: bool) -> Vec<Vec<String>> {
        let own = |key: &str| self.config.match_settings.iter().find(|o| o.criteria == criteria && o.key == key).map(|o| o.value.as_str());
        let on = |key: &str| own(key).map(|v| v != "no");
        let kbd = on("kbdinteractiveauthentication").map_or(kbd, |on| on && self.value("usepam") == "yes");
        let pubkey = on("pubkeyauthentication").unwrap_or(self.value("pubkeyauthentication") != "no");
        let methods = own("authenticationmethods").map_or_else(|| self.value("authenticationmethods"), String::from);
        ways_in(&methods, on("passwordauthentication").unwrap_or(password), kbd, pubkey)
    }

    /// A `Match` block lets a password alone in.
    fn password_in_a_block(&self) -> bool {
        let (password, kbd) = (self.value("passwordauthentication") == "yes", self.kbd_password());
        self.config.match_settings.iter().any(|m| password_alone(&self.block_ways(&m.criteria, password, kbd)))
    }

    /// `Match` blocks whose `AuthenticationMethods` can't be completed when the connections that set nothing themselves get
    /// these two: nobody the block matches can log in.
    fn closed_blocks(&self, password: bool, kbd: bool) -> Vec<&MatchSetting> {
        let methods = self.config.match_settings.iter().filter(|m| m.key == "authenticationmethods");
        methods.filter(|m| self.block_ways(&m.criteria, password, kbd).is_empty()).collect()
    }

    /// The ports the running server holds and the ones its files name, when it will leave or take one of them once it reads
    /// the files again. With `ssh.socket` the files count from the next start on, where systemd's generator turns their
    /// `Port` into the socket's; without the generator, and with a port somebody wrote into the socket, they never do.
    fn moved(&self) -> Option<(Vec<u16>, Vec<u16>)> {
        let mut named = match (self.socket_activated, self.socket_generator) {
            (false, _) => self.ports(),
            (true, true) => self.configured_ports(),
            (true, false) => return None,
        };
        named.sort_unstable();
        let held = &self.live.ports;
        // no file has to be newer for that: its line was taken out, or the whole file
        let leaves = held.iter().any(|p| !named.contains(p));
        // a port that another program had when sshd started is missing too, and nobody has changed anything
        let takes = (self.socket_activated || !self.live.changed.is_empty()) && named.iter().any(|p| !held.contains(p));
        (!held.is_empty() && (leaves || takes)).then(|| (held.clone(), named))
    }

    /// The running sshd accepts passwords, and its files say no: they were changed, and it has not read them since.
    fn closes_passwords(&self) -> bool {
        self.live.unexpected().iter().any(|m| is_password_step(m))
    }

    /// The blocks that let nobody in now.
    fn closed_now(&self) -> Vec<&MatchSetting> {
        self.closed_blocks(self.value("passwordauthentication") == "yes", self.kbd_password())
    }

    /// PAM asks for the account's password over keyboard-interactive.
    fn kbd_password(&self) -> bool {
        self.value("kbdinteractiveauthentication") == "yes" && self.value("usepam") == "yes"
    }

    /// The ways to log in as the files are now.
    pub fn ways(&self) -> Vec<Vec<String>> {
        ways_in(
            &self.value("authenticationmethods"),
            self.value("passwordauthentication") == "yes",
            self.kbd_password(),
            self.value("pubkeyauthentication") != "no",
        )
    }

    /// A password alone opens a session: PasswordAuthentication, or keyboard-interactive through PAM (which asks for
    /// the account's password). Not when AuthenticationMethods makes it one step of several (`publickey,password`).
    pub fn password_logins(&self) -> bool {
        password_alone(&self.ways())
    }

    /// PasswordAuthentication is off (or will be), and a password alone gets in all the same: over keyboard-interactive.
    fn password_over_kbd(&self) -> bool {
        let pubkey = self.value("pubkeyauthentication") != "no";
        password_alone(&ways_in(&self.value("authenticationmethods"), false, self.kbd_password(), pubkey))
    }

    /// sq's own line keeps keyboard-interactive off, somebody needs it by now, and without that line a password alone would
    /// get in over PAM: for everyone, or where a `Match` block applies.
    fn kbd_held_off(&self) -> bool {
        let own = self.dropin.as_deref().map(parse_dropin).unwrap_or_default();
        if own.get("kbdinteractiveauthentication").is_none_or(|v| v != "no") || self.kbd_password() || !self.kbd_required() {
            return false;
        }
        let (pam, pubkey) = (self.value("usepam") == "yes", self.value("pubkeyauthentication") != "no");
        let blocks = self.config.match_settings.iter().map(|m| self.block_ways(&m.criteria, false, pam));
        password_alone(&ways_in(&self.value("authenticationmethods"), false, pam, pubkey))
            || blocks.into_iter().any(|ways| password_alone(&ways))
    }

    /// What to do where KbdInteractiveAuthentication stays on although a password alone gets in then, or off (`kbd_held_off`)
    /// although somebody needs it.
    fn kbd_way_out(&self) -> Vec<String> {
        let line = match self.kbd_block() {
            Some(m) if self.kbd_held_off() => format!(
                "Match {} ({}) needs it as a login step: write KbdInteractiveAuthentication yes into that block, then {}",
                m.criteria,
                m.source,
                reload_ssh()
            ),
            Some(m) => format!(
                "sq leaves it on, because Match {} ({}) needs it as a login step. Write KbdInteractiveAuthentication yes into that \
                 block, then sq can switch it off for all others: {} --password-auth no",
                m.criteria, m.source, FIX
            ),
            None => format!(
                "AuthenticationMethods {} ({}) takes that step alone: write publickey,{} to ask for a key first, or take {} out",
                self.value("authenticationmethods"),
                self.source("authenticationmethods"),
                KBD,
                KBD
            ),
        };
        vec![color::gray(&line)]
    }

    /// The login user can get in with a key: one in the key files, one this session used, or one sshd gets elsewhere.
    /// `None` when the key files could not be read.
    fn key_works(&self) -> Option<bool> {
        if self.session_key || !self.other_key_sources().is_empty() {
            return Some(true);
        }
        self.login_keys.as_ref().map(|k| k.usable > 0 || k.authorities > 0)
    }

    /// sshd writes logins to its log.
    pub fn logins_logged(&self) -> bool {
        !matches!(self.value("loglevel").as_str(), "quiet" | "fatal" | "error")
    }

    /// The value of `key` comes from a line sshd reads before sq's drop-in, or from its command line. sshd keeps the
    /// first value it reads, so `sq linux ssh update` can't change it: only that place can.
    pub fn read_first(&self, key: &str) -> bool {
        self.config.early.contains(key) || self.option(key).is_some()
    }

    /// Keywords for which another file asks for something stricter than sq's drop-in, which wins because it is read first:
    /// (keyword, the stricter value, its file).
    pub fn loosened(&self) -> Vec<(String, String, String)> {
        self.config
            .shadowed
            .iter()
            .filter(|(key, _)| self.source(key) == DROPIN_PATH)
            .map(|(key, theirs)| (key.clone(), normalize_value(key, &theirs.value), theirs.source.clone()))
            .filter(|(key, theirs, _)| stricter(key, theirs, &self.value(key)))
            .collect()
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

const KBD: &str = "keyboard-interactive";

/// One of the ways in is a password and nothing else.
fn password_alone(ways: &[Vec<String>]) -> bool {
    ways.iter().any(|w| w.len() == 1 && is_password_step(&w[0]))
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

/// Files with ports for the socket that somebody wrote by hand: they win over what the generator makes of sshd's files.
const SOCKET_PORTS_BY_HAND: &str =
    "grep -lsE '^[[:space:]]*ListenStream' /etc/systemd/system/ssh.socket /etc/systemd/system/ssh.socket.d/*.conf; true";

fn socket_follows_files() -> bool {
    SOCKET_GENERATORS.iter().any(|g| Path::new(g).exists()) && util::exec(SOCKET_PORTS_BY_HAND, false, false).1.trim().is_empty()
}

fn sshd_bin() -> String {
    sys::find_bin("sshd").unwrap_or_else(|| "sshd".to_string())
}

/// sshd does nothing without its runtime directory, not even look at its files. systemd makes it when the ssh service
/// starts and takes it away when that stops: with `ssh.socket` there is none until somebody logs in.
const RUNTIME_DIR: &str = "/run/sshd";

/// `sshd -t` as root, before and after a change: whether sshd rejects its files, and what it says. A missing runtime
/// directory is made the way the service makes it.
pub fn test_files() -> (bool, String) {
    let test = format!("{} -t", sshd_bin());
    let missing = format!("*'separation directory: {}'*", RUNTIME_DIR);
    sys::root_sh(&format!("case \"$({} 2>&1)\" in {}) mkdir -m 755 {} ;; esac; {}", test, missing, RUNTIME_DIR, test))
}

/// A question to sshd (`-T`, `-t`) that changes nothing: where the runtime directory is missing, sshd gets one in a `/run`
/// of its own, which nobody else sees and which is gone with the command.
fn asking(question: &str) -> String {
    if Path::new(RUNTIME_DIR).exists() || !Path::new("/run/systemd/system").exists() { question.to_string() } else { in_own_run(question) }
}

fn in_own_run(question: &str) -> String {
    let own = format!("mount -t tmpfs -o mode=755 tmpfs /run && mkdir -m 755 {}", RUNTIME_DIR);
    let alone = |script: &str| format!("unshare -m sh -c {}", util::shell_single_quote(script));
    // a container may not be allowed to mount anything
    format!("if {} 2>/dev/null; then {}; else {}; fi", alone(&own), alone(&format!("{} && exec {}", own, question)), question)
}

/// `sshd -T` as root, with the options the service starts sshd with; `connection` adds `-C`, which applies the `Match`
/// blocks for that login.
fn effective_settings(options: &[String], connection: Option<&str>) -> Option<(BTreeMap<String, String>, Vec<u16>)> {
    let ask = |options: &[String]| {
        let mut cmd = format!("{} -T", sshd_bin());
        for o in options {
            cmd.push(' ');
            cmd.push_str(&util::shell_single_quote(o));
        }
        if let Some(c) = connection {
            cmd.push_str(&format!(" -C {}", util::shell_single_quote(c)));
        }
        sys::exec_root_noninteractive(&asking(&cmd)).filter(|out| out.contains("permitrootlogin"))
    };
    let out = ask(options).or_else(|| if options.is_empty() { None } else { ask(&[]) })?;
    Some(parse_sshd_t(&out))
}

/// The configuration, without the accounts and the running servers.
pub fn load_config() -> SshState {
    let installed = Path::new(MAIN_CONFIG).exists() && sys::command_exists("sshd");
    let config = parse_sshd_config(MAIN_CONFIG, &sys::read_file_maybe_root, &expand_glob);
    let service = ssh_live::load_service();
    let (effective, effective_ports) = match effective_settings(&service.options, None) {
        Some((map, ports)) => (Some(map), ports),
        None => (None, Vec::new()),
    };
    let socket_activated = sys::unit_active("ssh.socket");
    SshState {
        installed,
        config,
        effective,
        effective_ports,
        socket_activated,
        socket_ports: if socket_activated {
            parse_socket_listen(&util::exec("systemctl show ssh.socket -p Listen --value 2>/dev/null", false, false).1)
        } else {
            Vec::new()
        },
        socket_generator: socket_activated && socket_follows_files(),
        // `-V` prints the version; versions that don't know the option print it with their usage text
        version: installed.then(|| util::exec(&format!("{} -V 2>&1", sshd_bin()), false, false).1).and_then(|out| parse_sshd_version(&out)),
        live: Live { service, ..Default::default() },
        ..Default::default()
    }
}

/// What the firewall topic needs to know about SSH.
pub struct SshFacts {
    /// Every port people may log in on: the configured ones, and those a running SSH server listens on (a second sshd, a
    /// change that was not loaded yet).
    pub ports: Vec<u16>,
    pub logins_logged: bool,
}

pub fn facts(listeners: &[Listener]) -> SshFacts {
    let running = ssh_live::running_servers(listeners);
    let (mut ports, logins_logged) = if Path::new(MAIN_CONFIG).exists() {
        let s = load_config();
        (s.ports(), s.logins_logged())
    } else {
        (Vec::new(), true)
    };
    for p in running.iter().flat_map(|r| r.public_ports()) {
        if !ports.contains(&p) {
            ports.push(p);
        }
    }
    SshFacts { ports: if ports.is_empty() { vec![22] } else { ports }, logins_logged }
}

/// What the keys of these accounts are worth to someone who comes from where this session does; `None` for an account
/// whose key files could not be read.
pub fn key_reports(accounts: &[PasswdEntry], s: &SshState) -> Vec<Option<KeyReport>> {
    let (passwd, groups) = (sys::merge_passwd(sys::read_passwd(), accounts.to_vec()), sys::read_group());
    let strict = s.value("strictmodes") != "no";
    // the name before OpenSSH 8.5
    let algorithms = ["pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes"].map(|key| s.value(key)).into_iter().find(|v| !v.is_empty());
    let ctx = ssh_keys::KeyContext {
        now: sys::epoch_now() as i64,
        client: ssh_keys::session_client().map(|(ip, _)| ip),
        min_rsa_bits: s.value("requiredrsasize").parse().unwrap_or(1024),
        algorithms: algorithms.as_deref().unwrap_or_default(),
        utc_expiry: s.version.is_none_or(|v| v >= (9, 1)),
    };
    let files = ssh_keys::read_key_files(accounts, &s.value("authorizedkeysfile"));
    accounts
        .iter()
        .zip(files)
        .map(|(entry, files)| {
            Some(ssh_keys::judge_files(&files?, &ssh_keys::Account { entry, passwd: &passwd, groups: &groups, strict }, ctx))
        })
        .collect()
}

/// The configuration and the keys of the login user and root.
fn load_state() -> SshState {
    let mut state = load_config();
    // root could run it, so the failure is sshd's own: an invalid config also keeps sshd from starting again
    if state.installed && state.effective.is_none() && sys::root_reads_available() {
        let script = format!("{} 2>&1 || true", asking(&format!("{} -t", sshd_bin())));
        state.config_error = sys::exec_root_noninteractive(&script)
            .map(|o| o.trim().to_string())
            .filter(|o| !o.is_empty() && !o.contains("Missing privilege separation directory"));
    }
    state.login_user = sys::login_user();
    state.dropin = sys::read_file_maybe_root(DROPIN_PATH);
    state.service_active = sys::unit_active("ssh") || sys::unit_active("sshd");
    // an account from another source than /etc/passwd (a cloud login service, a directory) is looked up by name
    if let Some(login) = sys::passwd_entry(&state.login_user) {
        state.login_keys = key_reports(&[login], &state).pop().flatten();
    }
    if let Some(root) = sys::passwd_entry("root") {
        state.root_keys = key_reports(&[root], &state).pop().flatten();
    }
    if !state.login_keys.as_ref().is_some_and(|k| k.usable > 0) {
        // a file that was emptied, or a folder opened to others, after that login would refuse the next one
        let unchanged = |login: i64| state.login_keys.as_ref().is_none_or(|k| k.changed <= login);
        state.session_key = ssh_keys::session_key_login(&state.login_user).is_some_and(unchanged);
    }
    state
}

/// The running servers, the ports they hold, and the files sshd has not read since they changed.
fn load_running(s: &mut SshState) {
    let listeners = firewall::listening_sockets();
    let (main, others) = ssh_live::split_servers(ssh_live::running_servers(&listeners), s.live.service.main_pid);
    let named: Vec<u16> = s.ports().into_iter().chain(s.configured_ports()).collect();
    let live = &mut s.live;
    live.changed = ssh_live::changed_files(&s.config.files, &live.service);
    live.ports = ssh_live::held_ports(main.as_ref(), s.socket_activated, &named, &listeners);
    // said only where the programs behind the ports are known, and for a socket that has a TCP port at all
    let known = listeners.iter().any(|l| l.pid > 0) && sys::root_reads_available();
    live.no_port = known && !s.socket_ports.is_empty() && main.is_none() && live.ports.is_empty();
    live.others = others;
    live.main = main;
}

/// Look at the running servers: which ones listen, what they accept, and whether sshd still uses older settings.
fn load_live(s: &mut SshState) {
    load_running(s);
    let live = &mut s.live;
    live.programs_known = sys::root_reads_available();
    live.at_boot = ssh_live::at_boot();
    let ask = |server: &mut ssh_live::Server| {
        let (addr, port) = ssh_live::probe_address(&server.listens)?;
        server.offers = ssh_live::probe(&addr, port, &s.login_user);
        Some((addr, port))
    };
    if let Some((addr, port)) = live.main.as_mut().and_then(ask) {
        let connection = format!("user={},host=localhost,addr={},laddr={},lport={}", s.login_user, addr, addr, port);
        live.expected = effective_settings(&live.service.options, Some(&connection)).map(|(map, _)| {
            let on = |key: &str| map.get(key).is_some_and(|v| v == "yes");
            let methods = map.get("authenticationmethods").map(String::as_str).unwrap_or("any");
            ssh_live::first_steps(&ways_in(
                methods,
                on("passwordauthentication"),
                on("kbdinteractiveauthentication"),
                on("pubkeyauthentication"),
            ))
        });
    }
    for server in live.others.iter_mut().filter(|o| !o.public_ports().is_empty()).take(3) {
        ask(server);
    }
}

/// Everything, for `show`, `review` and `update`.
fn load_full_state() -> SshState {
    let mut s = load_state();
    load_live(&mut s);
    s
}

// ---------------------------------------------------------------------------------------------------------------------
// Rendering & review (pure)
// ---------------------------------------------------------------------------------------------------------------------

fn port_list(ports: &[u16]) -> String {
    ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ")
}

fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

fn keys_label(s: &SshState, report: Option<&KeyReport>) -> String {
    let Some(k) = report else {
        return color::gray(if s.effective.is_some() { "unknown (the file could not be read)" } else { "unknown (needs root)" });
    };
    let rest = k.total() - k.usable;
    match (k.usable, rest) {
        (0, 0) => color::yellow("none"),
        (0, n) => color::yellow(&format!("{} key{}, none opens a normal session for you", n, plural(n))),
        (n, 0) => format!("{} key{}", n, plural(n)),
        (n, m) => format!(
            "{} key{} {}",
            n,
            plural(n),
            color::gray(&format!("(and {} that {} not usable here)", m, if m == 1 { "is" } else { "are" }))
        ),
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
    lines.push(row("Port", color::cyan(&port_list(&s.ports()))));
    let (login, root) = (keys_label(s, s.login_keys.as_ref()), keys_label(s, s.root_keys.as_ref()));
    lines.push(row("authorized keys", if s.login_user == "root" { root } else { format!("{}: {} · root: {}", s.login_user, login, root) }));
    let service = match (s.service_active, s.socket_activated) {
        (_, true) => "ssh.socket (socket activated)".to_string(),
        (true, false) => color::green("ssh.service active"),
        (false, false) if s.live.main.is_some() => color::green("sshd runs (not as a systemd service)"),
        (false, false) => color::yellow("ssh.service not running"),
    };
    lines.push(row("service", service));
    if s.live.stale() {
        lines.push(row("", color::yellow(&format!("runs with older settings than the files hold: {}", reload_ssh()))));
    }
    for o in s.live.others.iter().filter(|o| !o.public_ports().is_empty()) {
        lines.push(row("another server", format!("port {} {}", color::cyan(&port_list(&o.public_ports())), color::gray(&o.command))));
    }
    lines.push(row(
        "values from",
        match (s.effective.is_some(), s.live.programs_known) {
            (true, _) => "sshd -T (effective)".to_string(),
            (false, true) => color::gray("config files (sshd -T gave no answer)"),
            (false, false) => color::gray("config files (sshd -T needs root)"),
        },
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
    eprintln!("  fix that first (check it with {}), then run this again. Nothing was changed.", color::yellow(&sys::sudo("sshd -t")));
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
        out.push(color::gray(&format!("    change the line there, then: {}", reload_ssh())));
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

/// The reasons why keys that are there don't count, as lines under a finding.
fn key_problems(k: &KeyReport) -> Vec<String> {
    let mut lines: Vec<String> = k.problems(5).iter().map(|p| color::gray(p)).collect();
    if k.refused() > lines.len() {
        lines.push(color::gray(&format!("… and {} more", k.refused() - lines.len())));
    }
    lines
}

/// The login user's keys: which ones really let this account in, and a warning when none does.
fn keys_findings(s: &SshState) -> Vec<Finding> {
    let user = &s.login_user;
    let Some(k) = &s.login_keys else {
        // (sshd -T needs root too)
        return vec![sys::unchecked(if s.effective.is_some() {
            format!("{}'s authorized keys could not be read: {}", user, ssh_keys::UNREAD)
        } else {
            format!("{}'s authorized keys can't be read without root (run without --no-sudo)", user)
        })];
    };
    if k.usable > 0 {
        let mut f = vec![sys::ok(format!("{} has {} authorized key{}", user, k.usable, plural(k.usable)))];
        let rest = k.refused();
        if rest > 0 {
            f.push(
                sys::info(format!(
                    "{} more key{} of {} {} not open a normal session",
                    rest,
                    plural(rest),
                    user,
                    if rest == 1 { "does" } else { "do" }
                ))
                .with_details(key_problems(k)),
            );
        }
        return f;
    }
    if s.session_key {
        return vec![sys::ok(format!("{} logged in to this session with a key", user)).with_details(key_problems(k))];
    }
    let other = s.other_key_sources();
    if !other.is_empty() || k.authorities > 0 {
        let how = if other.is_empty() { "certificates (cert-authority in authorized_keys)".to_string() } else { other.join(" and ") };
        return vec![sys::info(format!("{} has no key in authorized_keys; sshd also takes keys through {}", user, how))];
    }
    let passwords = s.password_logins();
    if k.total() == 0 {
        // passwords are off already: nothing left to warn about, this account just has no way in over SSH
        return vec![if passwords {
            sys::warn(
                "no-key",
                format!(
                    "{} has no key in authorized_keys: add one before disabling passwords (from your computer: ssh-copy-id {}@<server>)",
                    user, user
                ),
            )
        } else {
            sys::info(format!("{} has no key in authorized_keys: with password logins off, this account can't log in over SSH", user))
        }];
    }
    let limited_only = k.broken.count == 0;
    let message = match (k.total(), limited_only) {
        (1, true) => format!("the only key of {} has a limit", user),
        (n, true) => format!("all {} keys of {} have a limit", n, user),
        (1, false) => format!("{} has a key in authorized_keys, but sshd does not accept it", user),
        (n, false) => format!("{} has {} keys in authorized_keys, but none opens a normal session", user, n),
    };
    let consequence = if passwords { "with passwords off, this account could be locked out" } else { "check that you can log in" };
    let finding = if limited_only && !passwords {
        sys::info(format!("{}: {}", message, consequence))
    } else {
        sys::warn("unusable-key", format!("{}: {}", message, consequence))
    };
    vec![finding.with_details(key_problems(k))]
}

/// Why `sq linux ssh update` can't change a value, and what does: it comes from a line read before sq's drop-in, or from
/// sshd's command line.
fn first_value_note(source: &str) -> Vec<String> {
    let lines = if source == COMMAND_LINE {
        [
            "set on sshd's command line (SSHD_OPTS in /etc/default/ssh, or the ssh service), which wins over every file".to_string(),
            format!("change it there, then: {}", sys::sudo("systemctl restart ssh")),
        ]
    } else {
        [
            format!(
                "set in {}, which sshd reads before sq's drop-in: the first value wins, so sq linux ssh update can't change it",
                source
            ),
            format!("change the line there, then: {}", reload_ssh()),
        ]
    };
    lines.iter().map(|l| color::gray(l)).collect()
}

/// What the running servers do that the files don't tell.
fn live_findings(s: &SshState) -> Vec<Finding> {
    let mut f = Vec::new();
    let live = &s.live;
    let running = s.service_active || s.socket_activated || live.main.is_some();
    if s.installed && !running && live.programs_known && live.at_boot.is_some() {
        f.push(
            sys::fail("not-running", "sshd is not running: nobody can log in over SSH once this session is closed")
                .with_fix(&sys::sudo("systemctl enable --now ssh")),
        );
    } else if s.installed && running && live.at_boot == Some(false) {
        f.push(
            sys::warn("not-at-boot", "sshd runs, but does not start by itself: after a reboot nobody can log in over SSH")
                .with_fix(&sys::sudo("systemctl enable ssh")),
        );
    }

    if live.no_port {
        let text = format!(
            "nothing listens for SSH, although ssh.socket is active (port {}): nobody can log in once this session is closed",
            port_list(&s.ports())
        );
        f.push(
            sys::fail("no-port", text)
                .with_details(vec![
                    color::gray("its port was changed, and systemd dropped the old one with its next systemctl daemon-reload"),
                    color::gray("the port has to be open in the firewall too (this server's, and the provider's)"),
                ])
                .with_fix(&sys::sudo("systemctl restart ssh.socket")),
        );
    }

    // sshd refuses to read a broken configuration again: that has to be fixed first, and is said above
    let reload = |f: Finding| {
        let careful = "keep this session open until a login from a second terminal works: what sshd reads then may shut you out";
        if s.config_error.is_none() { f.with_details(vec![color::gray(careful)]).with_fix(&reload_ssh()) } else { f }
    };
    let unexpected = live.unexpected();
    let moved = s.moved().filter(|_| s.config_error.is_none());
    if unexpected.iter().any(|m| m == "none") {
        f.push(sys::fail("no-auth", format!("sshd lets {} in without a password or a key", s.login_user)).with_fix(FIX));
    } else if !unexpected.is_empty() {
        f.push(reload(sys::fail(
            "running-config",
            "the running sshd still accepts passwords, although its files say no: it has not read them since the change",
        )));
    } else if let Some((held, named)) = moved {
        let text = format!(
            "sshd listens on port {} now, but its files say {}: it moves there {}",
            port_list(&held),
            port_list(&named),
            if s.socket_activated { "at the next start of the server" } else { "at its next reload or restart" }
        );
        let mut details =
            vec!["nobody has tried a login there, and a firewall may block it (this server's, or the provider's)".to_string()];
        if s.socket_activated {
            details.push(format!(
                "and any systemctl daemon-reload before that (package installations do one) makes systemd drop port {}: once the running \
                 sshd stops, nothing listens for SSH at all until the socket is restarted",
                port_list(&held)
            ));
        }
        details.push(upper_first(&move_port_steps(s, &held, &named)));
        f.push(sys::warn("port-moves", text).with_details(details.iter().map(|d| color::gray(d)).collect()));
    } else if !live.changed.is_empty() && s.config_error.is_none() {
        f.push(reload(sys::warn(
            "not-reloaded",
            format!("{} changed after sshd last read it: the running server may still use older settings", live.changed.join(", ")),
        )));
    }

    for o in &live.others {
        let ports = o.public_ports();
        let Some(first) = ports.first() else { continue };
        let what = format!("another SSH server listens on port {} ({})", port_list(&ports), o.command);
        let key = format!("other-sshd:{}", first);
        f.push(match &o.offers {
            Some(m) if m.iter().any(|m| m == "none") => sys::fail(key, format!("{} and lets {} in without any proof", what, s.login_user)),
            Some(m) if m.iter().any(|m| is_password_step(m)) => sys::fail(key, format!("{} and accepts passwords", what))
                .with_details(vec![color::gray("sq only manages the server of the ssh service: change this one in its own configuration")]),
            Some(_) => sys::info(format!("{}: keys only; its other settings are not checked here", what)),
            None => sys::warn(key, format!("{}: sq could not ask it which logins it accepts", what)),
        });
    }
    f
}

/// Makes sshd read its files again.
fn reload_ssh() -> String {
    sys::sudo("systemctl reload ssh")
}

/// How to let sq move sshd instead of a `Port` line that somebody wrote, changed or took out by hand: back to the port it
/// has first.
fn move_port_steps(s: &SshState, held: &[u16], named: &[u16]) -> String {
    let ports = held.iter().map(|p| format!("Port {}", p)).collect::<Vec<_>>().join(" and ");
    let back = if s.option("port").is_some() {
        format!("change it back to {} in /etc/default/ssh (SSHD_OPTS) or in the ssh service", port_list(held))
    } else if s.config.listen.iter().any(|l| address_port(&l.value).is_some()) {
        format!("change the ListenAddress lines back to port {}", port_list(held))
    } else if s.config.ports.is_empty() {
        format!("write {} into {} again", ports, if s.config.includes_dropins { DROPIN_PATH } else { MAIN_CONFIG })
    } else if held == [22] {
        "take the Port line out again".to_string()
    } else {
        format!("change the Port line back to {}", ports)
    };
    // systemd may have dropped the socket's port already: only a restart opens it again, and that needs sshd stopped
    let load = if s.socket_activated {
        let steps = ["systemctl daemon-reload", "systemctl stop ssh.service", "systemctl restart ssh.socket"].map(sys::sudo);
        format!("{} (open sessions stay)", steps.join(" && "))
    } else {
        reload_ssh()
    };
    format!(
        "to stay on port {}: {}, then {}. After that, sq can move it (it opens the port in ufw, lets you test a login and goes back \
         if that fails): {} --port {}",
        port_list(held),
        back,
        load,
        FIX,
        named.iter().find(|p| !held.contains(p)).or(named.first()).unwrap_or(&22)
    )
}

/// Why sq doesn't reload sshd now: its files changed after it last read them. Loading sq's settings loads that change too,
/// and when nobody gets in afterwards, sq can only take its own file back. What sshd does counts as much as the date of the
/// files: a file that was deleted has none, and a copy can bring an old one along. `None`: nothing waits there.
fn unread_change(s: &SshState) -> Option<Vec<String>> {
    let moved = s.moved();
    let closes = s.closes_passwords();
    let what = match &s.live.changed[..] {
        [] if moved.is_none() && !closes => return None,
        [] => "sshd has not read its files since their last change".to_string(),
        list => format!("sshd has not read the last change of {} yet", list.join(", ")),
    };
    let mut lines =
        vec![format!("{}: this would load that change too, and if nobody gets in after it, sq can only take back its own settings", what)];
    if let Some((held, named)) = &moved {
        let steps = upper_first(&move_port_steps(s, held, named));
        lines.push(format!("it moves sshd from port {} to {}. {}", port_list(held), port_list(named), steps));
        return Some(lines);
    }
    if closes {
        lines.push("it switches password logins off, which sshd still accepts now: make sure that your key works".to_string());
    }
    lines.push(format!(
        "load it by itself first ({}), and keep this session open until a login from a second terminal works. Then run this again",
        reload_ssh()
    ));
    Some(lines)
}

fn upper_first(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map_or(String::new(), |c| c.to_uppercase().chain(chars).collect())
}

/// The same for `sq linux history undo`, which makes sshd read its files too.
pub fn stop_undo_for_unread_change(goes_on: bool) {
    let mut s = load_config();
    s.login_user = sys::login_user();
    load_live(&mut s);
    stop_for_unread_change(&s, goes_on);
}

/// Say that, and stop: without the check of a new login (`--no-revert`) or in a dry run it is only a warning.
fn stop_for_unread_change(s: &SshState, goes_on: bool) {
    let Some(lines) = unread_change(s) else { return };
    let head = if goes_on { color::yellow("⚠") } else { color::bold_red("refused:") };
    eprintln!("{} {}", head, lines[0]);
    for line in &lines[1..] {
        eprintln!("  {}", line);
    }
    if !goes_on {
        eprintln!("  Nothing was changed.");
        std::process::exit(1);
    }
}

/// Login settings inside `Match` blocks that switch a password path back on for the connections they match. (`Match all`
/// is part of what `sshd -T` reports, so it shows up with the global settings.)
fn match_findings(s: &SshState, pam: bool) -> Vec<Finding> {
    let mut f = Vec::new();
    for m in s.closed_now() {
        let msg = format!(
            "Match {} lets nobody in ({}): AuthenticationMethods {} asks for a step that is switched off",
            m.criteria, m.source, m.value
        );
        let step = if m.value.contains(KBD) { "KbdInteractiveAuthentication" } else { "PasswordAuthentication" };
        f.push(sys::warn(format!("match-closed:{}", m.criteria), msg).with_details(vec![color::gray(&format!(
            "change AuthenticationMethods in that block, or switch the step on inside it ({} yes)",
            step
        ))]));
    }
    let (password, kbd) = (s.value("passwordauthentication") == "yes", s.kbd_password());
    let mut told: Vec<&str> = Vec::new();
    for m in s.config.match_settings.iter().filter(|m| m.key != "pubkeyauthentication") {
        let alone = password_alone(&s.block_ways(&m.criteria, password, kbd));
        let steps = m.key == "authenticationmethods";
        let effect = match m.key.as_str() {
            // other steps than for everyone else, and one of them is a password alone
            "authenticationmethods" if alone && !s.password_logins() => "a password alone gets in on those connections",
            _ if m.value != "yes" || s.value(&m.key) == "yes" => continue,
            "permitrootlogin" => "root may log in with a password on those connections, wherever passwords are accepted",
            "permitemptypasswords" => "accounts without a password can log in on those connections",
            "kbdinteractiveauthentication" if !pam => continue,
            // one step of several there
            "passwordauthentication" | "kbdinteractiveauthentication" if !alone => continue,
            "kbdinteractiveauthentication" => "PAM can still ask those connections for a password",
            _ => "password logins stay on for those connections",
        };
        if matches!(m.key.as_str(), "authenticationmethods" | "passwordauthentication" | "kbdinteractiveauthentication") {
            if told.contains(&m.criteria.as_str()) {
                continue;
            }
            told.push(&m.criteria);
        }
        let value = if steps { m.value.as_str() } else { "yes" };
        let msg = format!("Match {} sets {} {} ({}): {}", m.criteria, display_key(&m.key), value, m.source, effect);
        if match_is_internal(&m.criteria) {
            f.push(sys::info(format!("{} (internal addresses only)", msg)));
        } else {
            f.push(
                sys::warn(format!("match:{}:{}", m.key, m.criteria), msg)
                    .with_details(vec![color::gray("sq doesn't edit Match blocks: change it in that file if it isn't meant")]),
            );
        }
    }
    if s.config.has_match && f.is_empty() {
        f.push(sys::info("Match blocks found: some users or addresses may get different settings"));
    }
    f
}

pub fn review(s: &SshState) -> Vec<Finding> {
    if !s.installed {
        let mut f = vec![sys::info("openssh-server is not installed (skipped)")];
        f.extend(live_findings(s));
        return f;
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
        details.push(color::gray(&format!("see it yourself: {}", sys::sudo("sshd -t"))));
        // with ssh.socket the next login is what starts sshd
        let text = if s.socket_activated && s.live.programs_known && s.live.main.is_none() {
            "sshd -t fails, and ssh.socket starts sshd at the next login: nobody can log in over SSH once this session is closed"
        } else {
            "sshd -t fails: sshd keeps running for now, but it will not start again after a restart or a reboot"
        };
        f.push(sys::fail("config-invalid", text).with_details(details));
    }
    f.extend(live_findings(s));
    if s.unsure() {
        // sshd keeps the first value it reads: a file that can't be read may decide any of the settings below
        f.push(sys::unchecked(format!(
            "sshd's settings can't be judged without root: {} can't be read, and its values may come first (run without --no-sudo)",
            s.config.unreadable.join(", ")
        )));
        f.extend(keys_findings(s));
        return f;
    }
    if !s.config.includes_dropins && s.config.unreadable.is_empty() {
        f.push(sys::warn(
            "no-dropin-include",
            format!("{} does not include sshd_config.d/*.conf: sq's drop-in would be ignored", MAIN_CONFIG),
        ));
    }

    let password = s.value("passwordauthentication");
    let pam = s.value("usepam") == "yes";
    // PAM asks for the account's password over keyboard-interactive, whatever PasswordAuthentication says
    let alone = s.password_logins();
    if password == "yes" && !alone {
        f.push(sys::info(format!(
            "PasswordAuthentication yes, but a password alone does not get in: AuthenticationMethods {}",
            s.value("authenticationmethods")
        )));
    } else if password == "yes" {
        f.push(way_out(
            sys::fail(
                "password-auth",
                format!("PasswordAuthentication yes: password logins are allowed ({})", src("passwordauthentication")),
            ),
            "passwordauthentication",
        ));
    } else if alone {
        // not key-only: the keyboard-interactive finding below says why
        f.push(sys::ok("PasswordAuthentication no"));
    } else if s.password_in_a_block() {
        f.push(sys::ok("PasswordAuthentication no: key-only login, except in a Match block (below)"));
    } else {
        f.push(sys::ok("PasswordAuthentication no: key-only login"));
    }
    if s.ways().is_empty() {
        f.push(sys::fail(
            "no-way-in",
            format!(
                "nobody can log in: every login method is switched off, or AuthenticationMethods ({}) needs one that is",
                s.value("authenticationmethods")
            ),
        ));
    } else if s.value("pubkeyauthentication") == "no" {
        f.push(sys::warn(
            "pubkey-off",
            format!(
                "PubkeyAuthentication no ({}): SSH keys are switched off{}",
                src("pubkeyauthentication"),
                if alone { ", logins depend on passwords alone" } else { "" }
            ),
        ));
    }
    f.extend(keys_findings(s));

    let loosened = s.loosened();
    let methods = s.value("authenticationmethods");
    match s.value("permitrootlogin").as_str() {
        "yes" if alone => f.push(way_out(
            sys::fail("root-login", format!("PermitRootLogin yes: root can log in with a password ({})", src("permitrootlogin"))),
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
            sys::warn(
                "root-login",
                format!(
                    "PermitRootLogin yes ({}): only PasswordAuthentication no keeps root's password out; prohibit-password says it \
                     for root itself",
                    src("permitrootlogin")
                ),
            ),
            "permitrootlogin",
        )),
        "no" => f.push(sys::ok("PermitRootLogin no")),
        // the finding below says that it was meant to be stricter
        _ if loosened.iter().any(|(k, _, _)| k == "permitrootlogin") => {}
        other => f.push(sys::ok(format!("PermitRootLogin {}: root only with a key", other))),
    }
    for (key, theirs, file) in &loosened {
        let message =
            format!("{} {} comes from sq's file, but {} says {}: sshd reads sq's file first", display_key(key), s.value(key), file, theirs);
        // a stricter login rule is a decision somebody made; fewer attempts or no X11 are only a preference
        let finding = if matches!(key.as_str(), "permitrootlogin" | "passwordauthentication") {
            sys::warn(format!("looser-than-config:{}", key), message)
        } else {
            sys::info(message)
        };
        f.push(match update_flag(key) {
            Some(flag) if finding.is_open() => finding.with_fix(&format!("{} {} {}", FIX, flag, theirs)),
            _ => finding,
        });
    }

    if password == "no" && s.value("kbdinteractiveauthentication") == "yes" && pam {
        if s.kbd_required() && alone {
            let text = "KbdInteractiveAuthentication yes: a password alone still gets in, PAM asks for it";
            f.push(sys::warn("kbd-interactive", text).with_details(s.kbd_way_out()));
        } else if s.kbd_required() {
            // a one-time code or similar as a second step: switching it off would lock everyone out
            f.push(sys::info("KbdInteractiveAuthentication yes: AuthenticationMethods uses it as a login step (sq leaves it alone)"));
        } else {
            f.push(way_out(
                sys::warn("kbd-interactive", "KbdInteractiveAuthentication yes: PAM can still prompt for a password"),
                "kbdinteractiveauthentication",
            ));
        }
    }
    if s.value("permitemptypasswords") == "yes" {
        f.push(way_out(
            sys::fail("empty-passwords", "PermitEmptyPasswords yes: accounts without a password can log in"),
            "permitemptypasswords",
        ));
    }

    let tries: u32 = s.value("maxauthtries").parse().unwrap_or(6);
    if tries > 4 {
        f.push(sys::info(format!("MaxAuthTries {} (3 or 4 is stricter)", tries)));
    } else {
        f.push(sys::ok(format!("MaxAuthTries {}", tries)));
    }

    if s.value("x11forwarding") == "yes" {
        // Debian's and Ubuntu's default
        f.push(sys::info(format!("X11Forwarding yes ({}): not needed on a server", src("x11forwarding"))));
    }

    let ports = s.ports();
    let note = if ports == [22] { " (default; a custom port only reduces log noise)" } else { "" };
    if !s.live.no_port {
        f.push(sys::info(format!("listening on port {}{}", port_list(&ports), note)));
    }

    if let Some(content) = &s.dropin {
        for (key, want) in parse_dropin(content) {
            // a keyword a finding above explained already, or one sq keeps its hands off (a required login step)
            if key == "port" || explained.contains(&key.as_str()) || (key == "kbdinteractiveauthentication" && s.kbd_required()) {
                continue;
            }
            let source = src(&key);
            if source != DROPIN_PATH && source != "default" && s.value(&key) != want {
                let finding = sys::warn(
                    format!("overridden:{}", key),
                    format!("{} is {} from {} (overrides {})", display_key(&key), s.value(&key), source, DROPIN_PATH),
                );
                f.push(if s.read_first(&key) { finding.with_details(first_value_note(&source)) } else { finding });
            }
        }
    }
    f.extend(match_findings(s, pam));
    if s.effective.is_none() && s.config_error.is_none() {
        let why = if s.live.programs_known { "gave no answer" } else { "needs root" };
        f.push(sys::unchecked(format!("values read from config files: sshd -T (effective values) {}", why)));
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
/// stricter than the recommendation already: an update must never loosen a setting by itself. `own` is what the admin's
/// own files say behind sq's drop-in: when that is stricter, it is proposed (for a question, not for `-y`).
pub fn proposed(dropin: &BTreeMap<String, String>, now: Option<&str>, own: Option<&str>, key: &str, recommended: &str) -> String {
    if let Some(v) = dropin.get(key) {
        return match own {
            Some(o) if stricter(key, o, v) => o.to_string(),
            _ => v.clone(),
        };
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

/// The reasons under a refusal why keys that are there don't help.
fn problem_lines(k: &KeyReport) -> String {
    k.problems(5).iter().map(|p| format!("\n  · {}", p)).collect()
}

/// Refuse settings that would lock the current user out. Returns the reason.
pub fn lockout_reason(s: &SshState, d: &Desired) -> Option<String> {
    let user = &s.login_user;
    // what the drop-in changes: password, and with it keyboard-interactive unless that is a step somebody needs
    let password = d.password == "yes";
    let kbd = s.kbd_password() && (password || d.keep_kbd);
    let methods = s.value("authenticationmethods");
    let (now, after) = (s.ways(), ways_in(&methods, password, kbd, s.value("pubkeyauthentication") != "no"));
    // a state that is in effect already locks nobody out who can log in now
    if !now.is_empty() && after.is_empty() {
        return Some(if methods.is_empty() || methods == "any" {
            "PubkeyAuthentication is no: without passwords as well, nobody could log in.\n  set PubkeyAuthentication yes first and check that your key works, then rerun"
                .to_string()
        } else {
            format!(
                "AuthenticationMethods {} asks for a password step: with password logins off, nobody could log in.\n  change AuthenticationMethods first, or keep the password: --password-auth yes",
                methods
            )
        });
    }
    let closed_now = s.closed_now();
    if let Some(m) = s.closed_blocks(password, kbd).into_iter().find(|m| !closed_now.contains(m)) {
        return Some(format!(
            "Match {} in {} asks for AuthenticationMethods {}: with password logins off, nobody it matches could log in.\n  change that block first, or keep the password: --password-auth yes",
            m.criteria, m.source, m.value
        ));
    }
    let needs_no_key = |ways: &[Vec<String>]| ways.iter().any(|w| w.iter().all(|step| step.split(':').next() != Some("publickey")));
    if needs_no_key(&now) && !needs_no_key(&after) && s.key_works() == Some(false) {
        let keys = s.login_keys.clone().unwrap_or_default();
        return Some(if keys.total() == 0 {
            format!(
                "{} has no key in authorized_keys: PasswordAuthentication no would lock you out.\n  add your key first (from your computer: ssh-copy-id {}@<server>), then rerun",
                user, user
            )
        } else {
            format!(
                "none of {}'s keys in authorized_keys opens a normal session for you: PasswordAuthentication no would lock you out.{}\n  log in with a key once, then run this again from that session",
                user,
                problem_lines(&keys)
            )
        });
    }
    if user == "root" && d.root_login != s.value("permitrootlogin") {
        if d.root_login == "no" || d.root_login == "forced-commands-only" {
            return Some(format!(
                "you are logged in as root: PermitRootLogin {} would lock you out.\n  create a sudo user with an SSH key first (adduser NAME && usermod -aG sudo NAME)",
                d.root_login
            ));
        }
        if d.root_login == "prohibit-password" && s.key_works() == Some(false) {
            let keys = s.login_keys.clone().unwrap_or_default();
            return Some(format!(
                "you are logged in as root without an SSH key that works: PermitRootLogin prohibit-password would lock you out.{}\n  add a key to /root/.ssh/authorized_keys first",
                problem_lines(&keys)
            ));
        }
    }
    None
}

/// Without the login test (`--no-revert`), sq has to know that a key works before it ends password logins. Where the keys
/// can't be read (a home on NFS, say), it doesn't.
fn untested_lockout(s: &SshState, d: &Desired, no_revert: bool) -> Option<String> {
    let closes = s.password_logins() && d.password == "no" && !(d.keep_kbd && s.password_over_kbd());
    (no_revert && closes && s.key_works().is_none()).then(|| {
        format!(
            "{}'s authorized keys can't be read, so sq can't tell whether you get in without a password.\n  run it without --no-revert: \
             then you test a login, and it goes back if that fails",
            s.login_user
        )
    })
}

/// Decide whether `Port` goes into the drop-in. `Err` when another place sets the port (a drop-in can't replace it).
pub fn port_plan(s: &SshState, port: u16) -> Result<bool, String> {
    let in_dropin = s.config.ports.iter().any(|p| p.source == DROPIN_PATH && p.value.parse::<u16>().ok() == Some(port));
    if let Some(p) = s.option("port") {
        return if p.parse::<u16>().ok() == Some(port) {
            Ok(in_dropin)
        } else {
            Err(format!(
                "sshd is started with -p {}, which wins over every Port line.\n  change it in /etc/default/ssh (SSHD_OPTS) or in the ssh service, then: {}",
                p,
                sys::sudo("systemctl restart ssh")
            ))
        };
    }
    let own_port: Vec<String> = s
        .config
        .listen
        .iter()
        .filter(|l| address_port(&l.value).is_some())
        .map(|l| format!("ListenAddress {} in {}", l.value, l.source))
        .collect();
    if !own_port.is_empty() {
        return if s.ports().contains(&port) {
            Ok(in_dropin)
        } else {
            Err(format!("{}: that address has a port of its own.\n  change the port there and rerun", own_port.join(", ")))
        };
    }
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

/// Shell command that makes sshd use its files. With socket activation systemd holds the port: sshd itself only runs once
/// somebody has logged in, and a socket can't be restarted while its service is active (sessions stay open when the
/// service stops).
fn reload_cmd(socket_activated: bool, new_port: bool) -> String {
    match (socket_activated, new_port) {
        (false, _) => "systemctl reload-or-restart ssh 2>/dev/null || systemctl reload-or-restart sshd".to_string(),
        (true, false) => "! systemctl is-active -q ssh.service || systemctl reload ssh.service".to_string(),
        (true, true) => "systemctl daemon-reload && systemctl stop ssh.service && systemctl restart ssh.socket".to_string(),
    }
}

/// The same for the way back, when sshd or its socket may be down: at the end something has to listen.
fn undo_cmd(socket_activated: bool, new_port: bool) -> String {
    if !socket_activated {
        return reload_cmd(false, new_port);
    }
    let start = "systemctl restart ssh.socket || systemctl start ssh.service";
    if new_port {
        format!("systemctl daemon-reload; systemctl stop ssh.service; {}", start)
    } else {
        format!("systemctl is-active -q ssh.socket || {{ systemctl stop ssh.service; {}; }}; {}", start, reload_cmd(true, false))
    }
}

/// The same when ufw's rules went back too: both are tried.
fn undo_with_ufw(undo_reload: &str) -> String {
    format!("rc=0; ufw reload || rc=1; {{ {}; }} || rc=1; [ $rc = 0 ]", undo_reload)
}

/// After a restart: systemd reads sshd's port into the unit of the socket before anything else runs, so it has seen the
/// files from before the revert.
fn undo_at_boot(s: &SshState) -> String {
    let generated = SOCKET_GENERATORS.iter().any(|g| Path::new(g).exists());
    if s.socket_activated && generated { "systemctl daemon-reload".to_string() } else { String::new() }
}

/// What `sq linux history undo` needs to go back to older files, whatever happened to the ports since that change.
pub struct WayBack {
    /// The ports in force now.
    pub ports: Vec<u16>,
    pub logins_logged: bool,
    /// Makes the running sshd follow the files, from the ports of now to the ones before the change and back.
    pub activate: String,
    /// The same after a restart.
    pub boot: String,
}

/// `before`: the ports before that change; `ufw`: its rules go back too.
pub fn way_back(before: &[u16], ufw: bool) -> WayBack {
    let s = load_config();
    let ports = s.ports();
    let new_port = before.iter().any(|p| !ports.contains(p)) || ports.iter().any(|p| !before.contains(p));
    let reload = undo_cmd(s.socket_activated, new_port);
    WayBack { activate: if ufw { undo_with_ufw(&reload) } else { reload }, boot: undo_at_boot(&s), logins_logged: s.logins_logged(), ports }
}

/// Review entry used by `sq linux review` (all topics).
pub fn collect_review() -> Vec<Finding> {
    let state = load_full_state();
    let mut f = review(&state);
    f.extend(revert::leftover_finding("ssh", sys::epoch_now() as i64, state.ports().first().copied().unwrap_or(22)));
    f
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
    let state = load_full_state();
    if !state.installed {
        println!("{} openssh-server is not installed", color::yellow("⚠"));
        return;
    }
    util::print(render_show(&state));
}

fn run_review(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &[], sys::REVIEW_FLAGS);
    if opts.help {
        return print_help();
    }
    sys::require_linux(false);
    sys::prepare_root_reads(opts.has("--no-sudo"));
    sys::finish_topic_review("ssh", collect_review(), &opts);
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
        let s = load_full_state();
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
        stop_for_unread_change(&s, opts.dry_run || opts.has("--no-revert"));
        s
    } else {
        SshState { installed: true, login_user: sys::login_user(), ..Default::default() }
    };

    println!("{}", summary_line(&state));

    let current = state.dropin.as_deref().map(parse_dropin).unwrap_or_default();
    // the value sshd uses now (`sshd -T`, else the config files); empty in the macOS preview
    let now = |key: &str| if real { state.value(key) } else { String::new() };
    let loosened = state.loosened();
    let own = |key: &str| loosened.iter().find(|(k, _, _)| k == key);
    // sq's own value, else the recommendation; a server that is stricter than the recommendation keeps its value. What
    // the admin's files ask for behind sq's back is only proposed where somebody can say no.
    let ask = !opts.yes && sys::stdin_is_terminal();
    let default = |key: &str, recommended: &str| {
        let live = now(key);
        let theirs = own(key).filter(|_| ask).map(|(_, v, _)| v.as_str());
        proposed(&current, (real && !state.unsure()).then_some(live.as_str()), theirs, key, recommended)
    };
    let advice = |key: &str, usual: &str| match own(key) {
        Some((_, theirs, file)) => format!("{}: {} says so, but sq's file is read first and overrides it", theirs, file),
        None => usual.to_string(),
    };
    let password_advice = advice("passwordauthentication", "no, once you log in with an SSH key");
    let root_advice = advice("permitrootlogin", "prohibit-password; no if everyone logs in as a user with sudo");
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
                     (sq refuses no while your login user has no key that works)",
            advice: &password_advice,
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
            advice: &root_advice,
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
        keep_kbd: state.kbd_required() && !state.kbd_held_off(),
        legacy_challenge: state.legacy_challenge(),
    };

    if real && let Some(reason) = lockout_reason(&state, &desired).or_else(|| untested_lockout(&state, &desired, opts.has("--no-revert"))) {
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
        let edit = sys::sudo("systemctl edit ssh.socket");
        eprintln!("  change ListenStream in the socket ({}), or return to the plain service first:", edit);
        let back = [sys::sudo("systemctl disable --now ssh.socket"), sys::sudo("systemctl enable --now ssh.service")];
        eprintln!("    {}", color::yellow(&back.join(" && ")));
        std::process::exit(1);
    }

    sys::print_answers();
    if desired.password == "no" && desired.keep_kbd && state.password_over_kbd() {
        println!("{} KbdInteractiveAuthentication stays on: a password alone still gets in, PAM asks for it", color::yellow("⚠"));
        state.kbd_way_out().iter().for_each(|l| println!("    {}", l));
    } else if desired.password == "no" && state.kbd_held_off() {
        println!(
            "{} KbdInteractiveAuthentication stays off, although somebody needs it: switched on for everyone, it would let a password \
             alone in",
            color::yellow("⚠")
        );
        state.kbd_way_out().iter().for_each(|l| println!("    {}", l));
    } else if desired.password == "no" && desired.keep_kbd {
        println!(
            "{} KbdInteractiveAuthentication stays as it is: AuthenticationMethods uses keyboard-interactive as a login step",
            color::gray("·")
        );
    }
    for (key, theirs, file) in loosened.iter().filter(|(k, _, _)| k == "permitrootlogin" || k == "passwordauthentication") {
        let value = if key == "permitrootlogin" { &desired.root_login } else { &desired.password };
        if let Some(flag) = update_flag(key)
            && stricter(key, theirs, value)
        {
            println!(
                "{} {} stays {}, although {} says {} (sq's file is read first): {} {}",
                color::yellow("⚠"),
                display_key(key),
                value,
                file,
                theirs,
                flag,
                theirs
            );
        }
    }
    if real
        && desired.password == "no"
        && state.login_keys.as_ref().is_some_and(|k| k.usable == 0)
        && !state.session_key
        && !state.other_key_sources().is_empty()
    {
        println!(
            "{} {} has no key in authorized_keys: this relies on {} to accept your key (the login test below shows it)",
            color::yellow("⚠"),
            state.login_user,
            state.other_key_sources().join(" / ")
        );
    }
    let content = render_dropin(&desired, write_port);
    // A new port gets the ufw rules of the old one: open to the same places, never to more.
    let firewall::NewPort { rules: ufw_rules, note: not_the_same } = if real && port_changed && firewall::ufw_enabled() {
        firewall::ssh_port_rules(&old_ports, port).unwrap_or_else(|why| {
            eprintln!("{} {}", color::bold_red("refused:"), why);
            std::process::exit(1);
        })
    } else {
        Default::default()
    };

    // what an earlier line decides: writing the drop-in changes nothing there
    let wanted = parse_dropin(&content);
    let blocked = if real && !state.unsure() { state.blocked(&wanted) } else { Vec::new() };
    if real && state.dropin.as_deref() == Some(content.as_str()) && !port_changed {
        let applied = wanted.iter().filter(|(k, _)| k.as_str() != "port").all(|(k, v)| &state.value(k) == v || state.read_first(k));
        if applied && state.live.no_port {
            println!();
            println!("{} the file says this already, but nothing listens for SSH: the socket is restarted", color::yellow("⚠"));
        } else if applied && state.live.stale() {
            println!();
            println!("{} the file says this already, but the running sshd still uses older settings", color::yellow("⚠"));
        } else if applied {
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

    // a socket without a port only gets one when it is restarted
    let new_port = port_changed || state.live.no_port;
    let reload = reload_cmd(state.socket_activated, new_port);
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
        if let Some(note) = not_the_same {
            println!("{} ufw will not let the same addresses in to port {}: {}", color::yellow("⚠"), port, note);
        }
        if real && let Some(by) = firewall::drops_ssh_ports(&[port], &ufw_rules) {
            println!("{} {} drops {}/tcp: open it there first, or the login test can't work", color::yellow("⚠"), by, port);
        }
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
    let (bad, out) = test_files();
    if bad {
        refuse_invalid_config(out.trim());
    }

    // A new port also gets a ufw rule: back up ufw's rule files too, so a revert closes that port again.
    let mut files = vec![DROPIN_PATH];
    if !ufw_rules.is_empty() {
        files.extend_from_slice(firewall::UFW_FILES);
    }
    let undo_reload = undo_cmd(state.socket_activated, new_port);
    let activate = if ufw_rules.is_empty() { undo_reload } else { undo_with_ufw(&undo_reload) };
    history::way_in(history::WayIn {
        activate: String::new(),
        before: old_ports.clone(),
        after: vec![port],
        logins_logged: state.logins_logged(),
    });
    let backup = sys::FileBackup::new("ssh", &files);
    if let Err(e) = backup.take() {
        eprintln!("{} {}", color::bold_red("error:"), e);
        std::process::exit(1);
    }
    let undo =
        sys::Undo { restore: backup.restore_script(), boot: undo_at_boot(&state), activate, check: sys::listening_check(&old_ports) };
    let guard = sys::Guard { topic: "ssh", undo: &undo, port, no_revert: opts.has("--no-revert"), logins_logged: state.logins_logged() };

    let kept = guard.apply(|| {
        sys::write_root_file(DROPIN_PATH, &content)?;
        println!("{} wrote {}", color::green("✓"), DROPIN_PATH);
        let (bad, out) = test_files();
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
        history::step(&reload);
        let (bad, out) = sys::root_sh(&reload);
        history::step_done(!bad);
        if bad {
            return Err(format!("failed to reload sshd: {}", out.trim()));
        }
        if sys::root_sh(&sys::listening_check(&[port])).0 {
            return Err(format!("nothing listens on port {} after the reload", port));
        }
        println!("{} reloaded sshd, it listens on port {}", color::green("✓"), port);
        Ok(())
    });

    if !kept {
        std::process::exit(1);
    }
    let after = load_full_state();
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
  show      (default) effective sshd settings with their source files, ports, authorized keys, other SSH servers
  review    check password login, root login, keyboard-interactive, empty passwords, MaxAuthTries, X11,
            Match blocks that switch passwords back on, a config sshd itself rejects; prints the fix.
            Also: do the authorized keys really work (file rights, options, expiry, broken lines), does the
            running sshd use what the files say, is it started at boot, does a second SSH server listen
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

safety: update refuses a change that leaves you without a way in: PasswordAuthentication no when none of your
        authorized keys works, PermitRootLogin no when you are logged in as root. After applying, keep the
        session open and test a fresh login in a new terminal: no "yes" within {secs}s, a dropped session or a
        reboot → the previous file is restored.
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
            Expanded { files: v, unreadable: Vec::new() }
        };
        parse_sshd_config(MAIN_CONFIG, &read, &expand)
    }

    const DEBIAN_MAIN: &str = "Include /etc/ssh/sshd_config.d/*.conf\n#Port 22\nKbdInteractiveAuthentication no\nUsePAM yes\nX11Forwarding yes\nPrintMotd no\nSubsystem sftp /usr/lib/openssh/sftp-server\n";

    fn keys(usable: usize) -> Option<KeyReport> {
        Some(KeyReport { usable, ..Default::default() })
    }

    fn state(files: &[(&str, &str)]) -> SshState {
        SshState {
            installed: true,
            config: parse_with(&fs(files)),
            login_user: "andy".into(),
            login_keys: keys(1),
            root_keys: keys(0),
            ..Default::default()
        }
    }

    fn find<'a>(f: &'a [Finding], start: &str) -> &'a Finding {
        f.iter().find(|x| x.message.starts_with(start)).unwrap_or_else(|| panic!("no finding \"{}\" in {:#?}", start, f))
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
        let files = |pattern: &str| expand_glob(&format!("{}/{}", base, pattern)).files;
        let got: Vec<String> = files("*.d/*.conf").into_iter().map(|p| p[base.len()..].to_string()).collect();
        assert_eq!(got, vec!["/a.d/10-y.conf", "/a.d/20-x.conf", "/b.d/05-z.conf"], "sorted, no dot dirs, directory globs expand");
        assert_eq!(files("a.d/[1]*.conf").len(), 1);
        assert_eq!(files("b.d/notes.txt").len(), 1, "a literal path that exists");
        assert!(files("missing.conf").is_empty() && files("no.d/*.conf").is_empty());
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
        // where it listens decides, the port line still says 22
        let (_, ports) = parse_sshd_t("port 22\nlistenaddress 0.0.0.0:2200\nlistenaddress [::]:2200\npermitrootlogin no\n");
        assert_eq!(ports, vec![2200]);
        assert!(parse_sshd_t("permitrootlogin no\n").1.is_empty());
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
        assert_eq!(find(&f, "X11Forwarding yes").level, sys::Level::Info, "the distribution's default");
        assert!(f.iter().any(|x| x.level == sys::Level::Ok && x.message.contains("prohibit-password")));
        assert!(f.iter().any(|x| x.message.contains("andy has 1 authorized key")));
        assert!(find(&f, "values read from config files").unchecked);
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
        assert_eq!(find(&review(&s), "PasswordAuthentication yes").fix.as_deref(), Some(FIX));
        let s = state(&[(MAIN_CONFIG, DEBIAN_MAIN), ("/etc/ssh/sshd_config.d/05-early.conf", "PasswordAuthentication yes\n")]);
        assert!(s.read_first("passwordauthentication"));
        assert_eq!(find(&review(&s), "PasswordAuthentication yes").fix, None);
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
        s.login_keys = keys(0);
        assert!(lockout_reason(&s, &d("no", "prohibit-password")).unwrap().contains("ssh-copy-id"));
        assert!(lockout_reason(&s, &d("yes", "prohibit-password")).is_none());
        // no key file, but sshd gets keys from a login agent (Google OS Login, EC2 Instance Connect) or certificates:
        // not refused, the fresh-login test decides
        let agent = format!("{}AuthorizedKeysCommand /usr/bin/google_authorized_keys\n", DEBIAN_MAIN);
        let mut cloud = state(&[(MAIN_CONFIG, &agent)]);
        cloud.login_keys = keys(0);
        assert_eq!(cloud.other_key_sources(), vec!["AuthorizedKeysCommand"]);
        assert!(lockout_reason(&cloud, &d("no", "prohibit-password")).is_none());
        let f = review(&cloud);
        assert!(f.iter().any(|x| x.level == sys::Level::Info && x.message.contains("sshd also takes keys through AuthorizedKeysCommand")));
        assert!(!f.iter().any(|x| x.message.contains("add one before disabling passwords")));
        // passwords are off already: writing "no" again locks nobody out
        let off = format!("{}PasswordAuthentication no\n", DEBIAN_MAIN);
        let mut already = state(&[(MAIN_CONFIG, &off)]);
        already.login_keys = keys(0);
        assert!(lockout_reason(&already, &d("no", "prohibit-password")).is_none());
        // keys switched off: without passwords nobody gets in
        let no_keys = format!("{}PubkeyAuthentication no\n", DEBIAN_MAIN);
        let s2 = state(&[(MAIN_CONFIG, &no_keys)]);
        assert!(lockout_reason(&s2, &d("no", "prohibit-password")).unwrap().starts_with("PubkeyAuthentication is no"));
        assert!(review(&s2).iter().any(|x| x.level == sys::Level::Warn && x.message.starts_with("PubkeyAuthentication no")));

        // a block with a second step of its own: everybody in it is out once passwords go off
        let staff = |more: &str| {
            let main = format!(
                "{}Match Group staff\n  AuthenticationMethods publickey,password\n{}Match User ops\n  X11Forwarding no\n",
                DEBIAN_MAIN, more
            );
            let mut s = state(&[(MAIN_CONFIG, &main)]);
            s.login_keys = keys(1);
            s
        };
        let refused = lockout_reason(&staff(""), &d("no", "prohibit-password")).unwrap();
        assert!(
            refused.starts_with("Match Group staff in /etc/ssh/sshd_config asks for AuthenticationMethods publickey,password"),
            "{}",
            refused
        );
        assert!(lockout_reason(&staff(""), &d("yes", "prohibit-password")).is_none());
        assert!(
            lockout_reason(&staff("  PasswordAuthentication yes\n"), &d("no", "prohibit-password")).is_none(),
            "the block keeps passwords on"
        );
        // it is so already: the review says it, and an update that changes something else is not refused
        let off = format!("PasswordAuthentication no\n{}Match Group staff\n  AuthenticationMethods publickey,password\n", DEBIAN_MAIN);
        let mut closed = state(&[(MAIN_CONFIG, &off)]);
        closed.login_keys = keys(1);
        assert!(lockout_reason(&closed, &d("no", "prohibit-password")).is_none());
        let f = review(&closed);
        assert!(
            f.iter().any(|x| x.key == "match-closed:Group-staff" && x.message.starts_with("Match Group staff lets nobody in")),
            "{:#?}",
            f
        );
        assert!(review(&staff("")).iter().all(|x| !x.key.starts_with("match-closed")));

        s.login_user = "root".into();
        s.login_keys = keys(2);
        assert!(lockout_reason(&s, &d("no", "no")).unwrap().contains("logged in as root"));
        // root is in with a password (PermitRootLogin yes): prohibit-password would end that
        let root_yes = format!("{}PermitRootLogin yes\n", DEBIAN_MAIN);
        let mut r = state(&[(MAIN_CONFIG, &root_yes)]);
        r.login_user = "root".into();
        r.login_keys = keys(0);
        assert!(lockout_reason(&r, &d("yes", "prohibit-password")).unwrap().contains("without an SSH key"));
        r.session_key = true;
        assert!(lockout_reason(&r, &d("yes", "prohibit-password")).is_none(), "this session came in with a key");
        // the value in effect already (prohibit-password is sshd's default): nothing changes, nothing to refuse
        s.login_keys = keys(0);
        assert!(lockout_reason(&s, &d("yes", "prohibit-password")).is_none());
        s.login_keys = keys(1);
        assert!(lockout_reason(&s, &d("no", "prohibit-password")).is_none());
    }

    #[test]
    fn test_proposed_values_never_loosen() {
        let proposed = |mine: &BTreeMap<String, String>, now, key: &str, best: &str| super::proposed(mine, now, None, key, best);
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
        // unless the admin's own files ask for something stricter behind it: then the question proposes that
        assert_eq!(super::proposed(&mine, Some("yes"), Some("no"), "permitrootlogin", "prohibit-password"), "no");
        assert_eq!(super::proposed(&mine, Some("yes"), Some("yes"), "permitrootlogin", "prohibit-password"), "yes");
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
        assert!(f.iter().any(|x| x.message == "PasswordAuthentication no: key-only login, except in a Match block (below)"), "{:#?}", f);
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
        (s.socket_activated, s.live.programs_known) = (true, true);
        assert!(review(&s)[0].message.ends_with("nobody can log in over SSH once this session is closed"));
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

        // sq leaves keyboard-interactive on because somebody needs it, and a password alone gets in over it
        let either = "PasswordAuthentication no\nKbdInteractiveAuthentication yes\nAuthenticationMethods publickey keyboard-interactive\n";
        let some = "PasswordAuthentication no\nKbdInteractiveAuthentication yes\nMatch Group mfa\n  AuthenticationMethods publickey,keyboard-interactive\n";
        for (config, way) in [(either, "write publickey,keyboard-interactive"), (some, "Match Group mfa (/etc/ssh/sshd_config) needs it")] {
            let s = conf(config);
            assert!(s.password_logins() && s.kbd_required() && s.password_over_kbd());
            let f = review(&s);
            assert!(!f.iter().any(|x| x.message.contains("key-only")), "{:#?}", f);
            let kbd = f.iter().find(|x| x.key == "kbd-interactive").unwrap();
            assert!(kbd.level == sys::Level::Warn && kbd.fix.is_none() && kbd.details[0].contains(way), "{:?}", kbd);
        }
        // a block that switches it on itself doesn't need the global one: sq can switch that off
        let own = format!("{}  KbdInteractiveAuthentication yes\n", some);
        assert!(!conf(&own).kbd_required());
        assert_eq!(review(&conf(&own)).iter().find(|x| x.key == "kbd-interactive").unwrap().fix.as_deref(), Some(FIX));
        let off = conf(&own.replacen("KbdInteractiveAuthentication yes", "KbdInteractiveAuthentication no", 1));
        assert!(review(&off).iter().any(|x| x.message.ends_with("key-only login")) && off.closed_now().is_empty());

        // two steps for all, and a block where the password alone is enough
        let steps = "PasswordAuthentication yes\nKbdInteractiveAuthentication no\nAuthenticationMethods publickey,password\n";
        let loose = review(&conf(&format!("{}Match User backup\n  AuthenticationMethods any\n", steps)));
        let loose = loose.iter().find(|x| x.key == "match:authenticationmethods:User-backup").expect("the block");
        assert!(loose.level == sys::Level::Warn && loose.message.ends_with("a password alone gets in on those connections"), "{:?}", loose);
        let strict = review(&conf(&format!("{}Match User backup\n  AuthenticationMethods publickey\n", steps)));
        assert!(!strict.iter().any(|x| x.key.starts_with("match:")), "{:#?}", strict);
        // passwords on inside a block, where they are one step of two
        let step = format!("{}Match User x\n  PasswordAuthentication yes\n", steps.replacen("yes", "no", 1));
        assert!(!review(&conf(&step)).iter().any(|x| x.key.starts_with("match:")));

        // no key file: advice while passwords are still on, a plain statement once they are off
        let key_note = |extra: &str| {
            let mut s = conf(extra);
            s.login_keys = keys(0);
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
    fn test_ports_with_listen_address() {
        assert_eq!(listen_ports(&[], &[]), vec![22]);
        assert_eq!(listen_ports(&[], &[22, 2222]), vec![22, 2222]);
        assert_eq!(listen_ports(&["0.0.0.0:2200", "[::]:2200"], &[22]), vec![2200]);
        assert_eq!(listen_ports(&["10.0.0.5", "::1", "example.com:2022"], &[]), vec![22, 2022]);
        assert_eq!(address_port("[::1]"), None);
        assert_eq!(address_port("10.0.0.5:22 rdomain blue"), Some(22));

        let s = state(&[(MAIN_CONFIG, &format!("ListenAddress 0.0.0.0:2200\n{}", DEBIAN_MAIN))]);
        assert_eq!(s.ports(), vec![2200]);
        assert_eq!(port_plan(&s, 2200), Ok(false), "a Port line would change nothing");
        assert!(port_plan(&s, 2222).unwrap_err().starts_with("ListenAddress 0.0.0.0:2200 in /etc/ssh/sshd_config"));
        // sshd -p wins over the files
        let mut s = state(&[(MAIN_CONFIG, DEBIAN_MAIN)]);
        s.live.service.options = vec!["-p".into(), "2022".into()];
        assert_eq!((s.ports(), port_plan(&s, 2022)), (vec![2022], Ok(false)));
        assert!(port_plan(&s, 22).unwrap_err().contains("started with -p 2022"));
    }

    #[test]
    fn test_stricter_value_behind_sqs_file() {
        let mine = "PasswordAuthentication no\nPermitRootLogin prohibit-password\nMaxAuthTries 3\nX11Forwarding no\n";
        let main = format!("{}PermitRootLogin no\nMaxAuthTries 2\nPasswordAuthentication yes\n", DEBIAN_MAIN);
        let mut s = state(&[(MAIN_CONFIG, &main), (DROPIN_PATH, mine)]);
        s.dropin = Some(mine.to_string());
        let looser: Vec<(String, String)> = s.loosened().into_iter().map(|(k, v, _)| (k, v)).collect();
        assert_eq!(looser, [("maxauthtries".to_string(), "2".to_string()), ("permitrootlogin".to_string(), "no".to_string())]);
        let f = review(&s);
        let root = find(&f, "PermitRootLogin prohibit-password comes from sq's file, but /etc/ssh/sshd_config says no");
        assert_eq!((root.level, root.key.as_str()), (sys::Level::Warn, "looser-than-config:permitrootlogin"));
        assert_eq!(root.fix.as_deref(), Some("sq linux ssh update --root-login no"));
        assert_eq!(find(&f, "MaxAuthTries 3 comes from sq's file").level, sys::Level::Info, "a preference, not a hole");
        assert!(!f.iter().any(|x| x.message.contains("root only with a key")), "no check mark next to it: {:#?}", f);
        // a value that is not stricter than sq's is nobody's concern
        let s = state(&[(MAIN_CONFIG, &format!("{}PermitRootLogin yes\n", DEBIAN_MAIN)), (DROPIN_PATH, mine)]);
        assert!(s.loosened().is_empty());
    }

    #[test]
    fn test_lockout_with_pam_steps_and_unusable_keys() {
        let off = Desired {
            password: "no".into(),
            root_login: "prohibit-password".into(),
            port: 22,
            max_auth_tries: "3".into(),
            x11: "no".into(),
            ..Default::default()
        };
        let conf = |extra: &str| state(&[(MAIN_CONFIG, &format!("Include /etc/ssh/sshd_config.d/*.conf\nUsePAM yes\n{}", extra))]);
        // the password only comes in through PAM: the update switches that off as well
        let mut s = conf("PasswordAuthentication no\nKbdInteractiveAuthentication yes\n");
        s.login_keys = keys(0);
        assert!(lockout_reason(&s, &off).unwrap().starts_with("andy has no key in authorized_keys"));
        s.login_keys = keys(1);
        assert!(lockout_reason(&s, &off).is_none());
        // a password step that somebody needs
        let s = conf("AuthenticationMethods publickey,password\n");
        assert!(lockout_reason(&s, &off).unwrap().starts_with("AuthenticationMethods publickey,password asks for a password step"));
        // keyboard-interactive needed in a Match block only: kept for everyone
        let s = conf("PasswordAuthentication no\nMatch User ops\n  AuthenticationMethods publickey,keyboard-interactive\n");
        assert!(s.kbd_required());
        // keys are there, but none works
        let mut s = conf("PasswordAuthentication yes\n");
        s.login_keys = Some(KeyReport {
            limited: vec!["laptop: only from 10.0.0.0/8, which is not where you are now".to_string()].into(),
            broken: vec!["old: expired on 2026-01-01".to_string()].into(),
            ..Default::default()
        });
        let why = lockout_reason(&s, &off).unwrap();
        assert!(why.starts_with("none of andy's keys") && why.contains("\n  · old: expired on 2026-01-01"), "{}", why);
        let f = review(&s);
        let finding = find(&f, "andy has 2 keys in authorized_keys, but none opens a normal session");
        assert_eq!((finding.level, finding.key.as_str(), finding.details.len()), (sys::Level::Warn, "unusable-key", 2));
        assert!(render_show(&s).contains("2 keys, none opens a normal session for you"));
        s.session_key = true;
        assert!(lockout_reason(&s, &off).is_none(), "this session is the proof that a key works");
        assert_eq!(find(&review(&s), "andy logged in to this session with a key").level, sys::Level::Ok);
        // unknown keys (no root): not refused here, the login test decides
        s.session_key = false;
        s.login_keys = None;
        assert!(lockout_reason(&s, &off).is_none());
        assert!(find(&review(&s), "andy's authorized keys can't be read").unchecked);
        // every way in is closed
        let s = conf("PasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication no\n");
        assert_eq!(find(&review(&s), "nobody can log in").level, sys::Level::Fail);
    }

    #[test]
    fn test_what_the_running_server_does() {
        let hardened = "PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\n";
        let mut s = state(&[(MAIN_CONFIG, &format!("{}{}", hardened, DEBIAN_MAIN))]);
        s.service_active = true;
        s.live.at_boot = Some(true);
        s.live.programs_known = true;
        assert!(live_findings(&s).is_empty());
        let methods = |list: &[&str]| Some(list.iter().map(|m| m.to_string()).collect::<Vec<_>>());
        s.live.main = Some(ssh_live::Server { offers: methods(&["publickey", "password"]), ..Default::default() });
        s.live.expected = methods(&["publickey"]);
        s.live.changed = vec![MAIN_CONFIG.to_string()];
        let f = live_findings(&s);
        assert_eq!(f.len(), 1, "one line for one problem: {:#?}", f);
        assert_eq!(
            (f[0].level, f[0].key.as_str(), f[0].fix.as_deref()),
            (sys::Level::Fail, "running-config", Some("sudo systemctl reload ssh"))
        );
        assert!(render_show(&s).contains("runs with older settings"));
        s.live.main = Some(ssh_live::Server { offers: methods(&["publickey"]), ..Default::default() });
        let f = live_findings(&s);
        assert_eq!((f[0].level, f[0].key.as_str()), (sys::Level::Warn, "not-reloaded"));
        assert!(f[0].details[0].contains("until a login from a second terminal works"));
        s.config_error = Some("line 1: Bad configuration option: NoSuchOption".into());
        assert!(live_findings(&s).is_empty(), "a reload fails until that is fixed");
        s.config_error = None;
        s.live.main = Some(ssh_live::Server { offers: methods(&["none"]), ..Default::default() });
        assert_eq!(live_findings(&s)[0].key, "no-auth");

        // stopped, or only running until the next reboot
        s.live = Live { programs_known: true, at_boot: Some(false), ..Default::default() };
        assert_eq!(live_findings(&s)[0].key, "not-at-boot");
        s.service_active = false;
        let f = live_findings(&s);
        assert_eq!((f[0].level, f[0].fix.as_deref()), (sys::Level::Fail, Some("sudo systemctl enable --now ssh")));
        s.live.programs_known = false;
        assert!(live_findings(&s).is_empty(), "without root it is not known whether another sshd listens");
        s.socket_activated = true;
        s.live = Live { programs_known: true, at_boot: Some(true), ..Default::default() };
        assert!(live_findings(&s).is_empty(), "started on demand");
        // systemd dropped the port of the socket, and nobody has restarted it
        (s.live.no_port, s.socket_ports) = (true, vec![2222]);
        let f = live_findings(&s);
        assert_eq!(
            (f.len(), f[0].level, f[0].key.as_str(), f[0].fix.as_deref()),
            (1, sys::Level::Fail, "no-port", Some("sudo systemctl restart ssh.socket"))
        );
        assert!(f[0].message.contains("nothing listens for SSH, although ssh.socket is active (port 2222)"), "{}", f[0].message);
        assert!(!review(&s).iter().any(|f| f.message.contains("listening on port")));
        s.live.no_port = false;
        assert!(review(&s).iter().any(|f| f.message.contains("listening on port 2222")));

        // a second server
        let other = |offers: Option<Vec<String>>, addr: &str| ssh_live::Server {
            command: "/usr/sbin/sshd -f /etc/ssh/other".into(),
            listens: vec![(addr.into(), 2222)],
            offers,
            ..Default::default()
        };
        s.live.others = vec![other(methods(&["publickey", "password"]), "0.0.0.0")];
        assert_eq!((live_findings(&s)[0].level, live_findings(&s)[0].key.as_str()), (sys::Level::Fail, "other-sshd:2222"));
        s.live.others = vec![other(methods(&["publickey"]), "0.0.0.0")];
        assert_eq!(live_findings(&s)[0].level, sys::Level::Info);
        s.live.others = vec![other(None, "0.0.0.0")];
        assert_eq!(live_findings(&s)[0].level, sys::Level::Warn);
        s.live.others = vec![other(methods(&["password"]), "127.0.0.1")];
        assert!(live_findings(&s).is_empty(), "nobody outside can reach it");
    }

    #[test]
    fn test_values_from_the_command_line() {
        let mut s = state(&[(MAIN_CONFIG, &format!("{}PasswordAuthentication no\n", DEBIAN_MAIN))]);
        s.live.service.options = vec!["-o".into(), "PasswordAuthentication=yes".into()];
        assert_eq!((s.value("passwordauthentication"), s.source("passwordauthentication")), ("yes".into(), COMMAND_LINE.into()));
        assert!(s.read_first("passwordauthentication"));
        let f = review(&s);
        let pw = find(&f, "PasswordAuthentication yes");
        assert!(pw.fix.is_none() && pw.details[0].contains("SSHD_OPTS in /etc/default/ssh"), "{:?}", pw);
    }

    /// An edit nobody has loaded: sq's reload would load it too, and its revert could not take it back.
    #[test]
    fn test_an_unread_change_stops_the_update() {
        let on = |port: u16| ssh_live::Server { listens: vec![("0.0.0.0".into(), port), ("[::]".into(), port)], ..Default::default() };
        let mut s = state(&[(MAIN_CONFIG, &format!("Port 2200\n{}", DEBIAN_MAIN))]);
        s.service_active = true;
        s.live = Live { at_boot: Some(true), programs_known: true, main: Some(on(22)), ports: vec![22], ..Default::default() };
        s.live.changed = vec![MAIN_CONFIG.to_string()];
        let why = unread_change(&s).unwrap().join("\n");
        assert!(why.starts_with("sshd has not read the last change of /etc/ssh/sshd_config yet"), "{}", why);
        assert!(
            why.contains(
                "it moves sshd from port 22 to 2200. To stay on port 22: take the Port line out again, then sudo systemctl reload"
            ) && why.contains("sq linux ssh update --port 2200"),
            "{}",
            why
        );
        let f = live_findings(&s);
        assert_eq!((f.len(), f[0].key.as_str(), f[0].level), (1, "port-moves", sys::Level::Warn), "{:#?}", f);
        assert!(
            f[0].message.ends_with("sshd listens on port 22 now, but its files say 2200: it moves there at its next reload or restart")
        );
        assert!(f[0].fix.is_none(), "a plain reload is no way out");

        // the date of a file proves nothing: it can be a copy that kept its old one
        s.live.changed.clear();
        assert!(unread_change(&s).unwrap()[0].starts_with("sshd has not read its files since their last change"));
        assert_eq!(live_findings(&s)[0].key, "port-moves");
        s.live.changed = vec![MAIN_CONFIG.to_string()];

        // something else changed: loaded by hand first
        s.live = Live { main: Some(on(2200)), ports: vec![2200], ..s.live };
        let why = unread_change(&s).unwrap().join("\n");
        assert!(why.contains("load it by itself first (sudo systemctl reload ssh), and keep this session open"), "{}", why);
        assert_eq!(live_findings(&s)[0].key, "not-reloaded");
        s.live.changed.clear();
        assert_eq!(unread_change(&s), None);
        // password logins end with a change that left no newer file
        let methods = |list: &[&str]| Some(list.iter().map(|m| m.to_string()).collect::<Vec<_>>());
        s.live.main = Some(ssh_live::Server { offers: methods(&["publickey", "password"]), ..on(2200) });
        s.live.expected = methods(&["publickey"]);
        let why = unread_change(&s).unwrap().join("\n");
        assert!(why.contains("it switches password logins off, which sshd still accepts now"), "{}", why);
        assert!(why.contains("load it by itself first (sudo systemctl reload ssh)"), "{}", why);
        // an account without a password gets in: that is what the update ends
        s.live.main = Some(ssh_live::Server { offers: methods(&["none"]), ..on(2200) });
        assert_eq!(unread_change(&s), None);
        s.live.main = Some(on(2200));

        // a second port that another program had when sshd started is no unread change
        let mut two = state(&[(MAIN_CONFIG, &format!("Port 22\nPort 2200\n{}", DEBIAN_MAIN))]);
        two.service_active = true;
        two.live = Live { at_boot: Some(true), programs_known: true, main: Some(on(22)), ports: vec![22], ..Default::default() };
        assert_eq!((two.moved(), unread_change(&two)), (None, None));
        assert!(live_findings(&two).is_empty());
        two.live.changed = vec![MAIN_CONFIG.to_string()];
        assert_eq!(two.moved(), Some((vec![22], vec![22, 2200])));

        // sq had moved sshd, and somebody deleted sq's file: no file says 2222 any more, and none is newer
        let mut gone = state(&[(MAIN_CONFIG, DEBIAN_MAIN)]);
        gone.service_active = true;
        gone.live = Live { at_boot: Some(true), programs_known: true, main: Some(on(2222)), ports: vec![2222], ..Default::default() };
        let why = unread_change(&gone).unwrap().join("\n");
        assert!(
            why.contains(
                "it moves sshd from port 2222 to 22. To stay on port 2222: write Port 2222 into /etc/ssh/sshd_config.d/10-sq.conf again, \
                 then sudo systemctl reload ssh. After that, sq can move it"
            ) && why.ends_with("sq linux ssh update --port 22"),
            "{}",
            why
        );
        assert_eq!(live_findings(&gone)[0].key, "port-moves");
        let by_hand = state(&[(MAIN_CONFIG, &format!("Port 2200\n{}", DEBIAN_MAIN))]);
        assert!(move_port_steps(&by_hand, &[2222], &[2200]).contains("change the Port line back to Port 2222"));

        // ssh.socket: systemd holds the old port until the next start, whatever was reloaded
        s.socket_activated = true;
        s.socket_ports = vec![22];
        s.live.ports = vec![22];
        assert_eq!((s.moved(), unread_change(&s)), (None, None), "the socket's ports don't follow the files here");
        s.socket_generator = true;
        assert!(live_findings(&s)[0].message.ends_with("it moves there at the next start of the server"));
        assert!(unread_change(&s).unwrap()[1].contains("from port 22 to 2200"));
        // without a Port line the generator writes nothing, and the unit of the socket says 22
        let mut s = state(&[(MAIN_CONFIG, DEBIAN_MAIN)]);
        (s.socket_activated, s.socket_generator, s.socket_ports, s.live.ports) = (true, true, vec![2222], vec![2222]);
        assert_eq!(s.moved(), Some((vec![2222], vec![22])));
        let why = unread_change(&s).unwrap().join("\n");
        assert!(
            why.contains(
                "10-sq.conf again, then sudo systemctl daemon-reload && sudo systemctl stop ssh.service && sudo systemctl restart ssh.socket \
                 (open sessions stay). After that"
            ),
            "{}",
            why
        );
        let f = live_findings(&s);
        assert!(f[0].details[1].contains("makes systemd drop port 2222"), "{:?}", f[0]);
        s.socket_generator = false;
        assert_eq!(s.moved(), None, "somebody wrote that port into the socket");
    }

    /// sq switched keyboard-interactive off when nobody needed it, and later somebody set up one-time codes.
    #[test]
    fn test_a_login_step_added_behind_sqs_file() {
        let mine = "PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin prohibit-password\n";
        let conf = |extra: &str| {
            let main = format!("Include /etc/ssh/sshd_config.d/*.conf\nUsePAM yes\n{}", extra);
            let mut s = state(&[(MAIN_CONFIG, &main), (DROPIN_PATH, mine)]);
            s.dropin = Some(mine.to_string());
            s
        };
        let block = "Match Group mfa\n  AuthenticationMethods publickey,keyboard-interactive\n";
        for extra in [block.to_string(), format!("KbdInteractiveAuthentication yes\n{}", block)] {
            // without sq's line everybody else would get in with a password alone, asked for by PAM
            let s = conf(&extra);
            assert!(s.kbd_required() && s.kbd_held_off() && !s.password_logins(), "{}", extra);
            assert!(s.kbd_way_out()[0].contains("write KbdInteractiveAuthentication yes into that block, then sudo systemctl reload ssh"));
            let f = review(&s);
            let closed = find(&f, "Match Group mfa lets nobody in");
            assert!(closed.details[0].contains("switch the step on inside it (KbdInteractiveAuthentication yes)"), "{:?}", closed);
        }
        let either = conf("AuthenticationMethods publickey keyboard-interactive\n");
        assert!(either.kbd_held_off() && either.kbd_way_out()[0].contains("write publickey,keyboard-interactive"));
        // a step behind the key for everyone: a password alone never gets in, so sq's line goes
        let all = conf("AuthenticationMethods publickey,keyboard-interactive\n");
        assert!(all.kbd_required() && !all.kbd_held_off());
        // the block switches it on itself: sq's line is right
        let own = conf(&format!("{}  KbdInteractiveAuthentication yes\n", block));
        assert!(!own.kbd_required() && !own.kbd_held_off());
        // off in somebody else's file: sq has no line there, and needs none
        let mut theirs = conf(block);
        theirs.dropin = Some("PasswordAuthentication no\n".to_string());
        assert!(!theirs.kbd_held_off());
    }

    /// `--no-revert` leaves out the login test: then sq has to know that a key works.
    #[test]
    fn test_unknown_keys_without_a_login_test() {
        let mut s = state(&[(MAIN_CONFIG, &format!("{}PasswordAuthentication yes\n", DEBIAN_MAIN))]);
        let off = Desired { password: "no".into(), port: 22, ..Default::default() };
        assert_eq!(untested_lockout(&s, &off, true), None);
        s.login_keys = None;
        assert!(untested_lockout(&s, &off, true).unwrap().starts_with("andy's authorized keys can't be read"));
        assert_eq!(untested_lockout(&s, &off, false), None, "the login test decides");
        assert_eq!(untested_lockout(&s, &Desired { password: "yes".into(), ..off.clone() }, true), None);
        s.session_key = true;
        assert_eq!(untested_lockout(&s, &off, true), None);
        let mut s = state(&[(MAIN_CONFIG, &format!("{}PasswordAuthentication no\n", DEBIAN_MAIN))]);
        s.login_keys = None;
        assert_eq!(untested_lockout(&s, &off, true), None, "passwords are off already");
    }

    #[test]
    fn test_reload_commands() {
        assert!(reload_cmd(false, true).contains("reload-or-restart ssh"), "starts sshd again when it is down");
        assert_eq!(reload_cmd(true, false), "! systemctl is-active -q ssh.service || systemctl reload ssh.service");
        assert!(
            reload_cmd(true, true).starts_with("systemctl daemon-reload && systemctl stop ssh.service && systemctl restart ssh.socket")
        );
        assert!(undo_cmd(true, true).ends_with("systemctl restart ssh.socket || systemctl start ssh.service"));
        assert_eq!(undo_cmd(false, true), reload_cmd(false, true));
        for cmd in [undo_cmd(true, true), undo_cmd(true, false), reload_cmd(true, true), reload_cmd(false, false)] {
            let ok = std::process::Command::new("sh").args(["-n", "-c", &cmd]).status().unwrap().success();
            assert!(ok, "not a valid shell command: {}", cmd);
        }
    }

    /// Without the service there is no runtime directory, and sshd answers nothing. (The real commands need root: here `cat`
    /// stands in for sshd.)
    #[test]
    #[cfg(target_os = "linux")]
    fn test_a_question_without_the_runtime_directory() {
        let sh = |cmd: &str| std::process::Command::new("/bin/sh").args(["-c", cmd]).output().unwrap();
        // an ordinary account can't have a /run of its own: the question is asked as it is, with its own result
        let out = sh(&in_own_run("printf '%s|' a 'b c'"));
        assert_eq!((String::from_utf8_lossy(&out.stdout).as_ref(), out.status.code()), ("a|b c|", Some(0)));
        let out = sh(&in_own_run("sh -c 'echo no >&2; exit 7'"));
        assert_eq!((String::from_utf8_lossy(&out.stderr).as_ref(), out.status.code()), ("no\n", Some(7)));
        assert!(in_own_run("sshd -T").contains("mount -t tmpfs -o mode=755 tmpfs /run && mkdir -m 755 /run/sshd && exec sshd -T"));
    }

    #[test]
    fn test_an_unreadable_folder_is_reported() {
        let main = |p: &str| (p == MAIN_CONFIG).then(|| DEBIAN_MAIN.to_string());
        let expand = |_: &str| Expanded { files: Vec::new(), unreadable: vec!["/etc/ssh/sshd_config.d".into()] };
        let cfg = parse_sshd_config(MAIN_CONFIG, &main, &expand);
        assert_eq!(cfg.unreadable, vec!["/etc/ssh/sshd_config.d"]);
        let s = SshState { installed: true, config: cfg, ..Default::default() };
        assert!(s.unsure() && review(&s)[0].unchecked);
    }
}

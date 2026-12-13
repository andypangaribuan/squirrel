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
use std::collections::BTreeMap;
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

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SshdConfig {
    /// First value per lowercase keyword (global scope, i.e. outside `Match` blocks) and the file that set it.
    pub settings: BTreeMap<String, Setting>,
    /// Every `Port` line: unlike most keywords, sshd listens on all of them.
    pub ports: Vec<Setting>,
    pub files: Vec<String>,
    pub unreadable: Vec<String>,
    pub has_match: bool,
    /// The main config includes `sshd_config.d/*.conf` (so sq's drop-in is read).
    pub includes_dropins: bool,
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
    (&line[..idx], rest)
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
    let mut in_match = false;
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
            }
            "include" => {
                for pattern in value.split_whitespace() {
                    let full = if pattern.starts_with('/') { pattern.to_string() } else { format!("/etc/ssh/{}", pattern) };
                    // Directly in the main file or in a file it includes (but not inside a Match block: conditional).
                    if !in_match && sys::glob_path_match(&full, DROPIN_PATH) {
                        cfg.includes_dropins = true;
                    }
                    if !in_match {
                        for f in expand(&full) {
                            parse_file(&f, read, expand, cfg, depth + 1);
                        }
                    }
                }
            }
            _ if in_match => {}
            "port" => cfg.ports.push(Setting { value: value.clone(), source: path.to_string() }),
            _ => {
                cfg.settings.entry(key).or_insert(Setting { value, source: path.to_string() });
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
    pub service_active: bool,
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
}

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

    let mut state = SshState {
        installed,
        config,
        effective,
        effective_ports,
        login_user: sys::login_user(),
        dropin: sys::read_file_maybe_root(DROPIN_PATH),
        socket_activated: sys::unit_active("ssh.socket"),
        service_active: sys::unit_active("ssh") || sys::unit_active("sshd"),
        ..Default::default()
    };
    let akf = state.value("authorizedkeysfile");
    let users = sys::read_passwd();
    state.login_keys = users.iter().find(|u| u.name == state.login_user).and_then(|u| authorized_keys_count(u, &akf));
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

pub fn review(s: &SshState) -> Vec<Finding> {
    if !s.installed {
        return vec![sys::info("openssh-server is not installed (skipped)")];
    }
    let mut f = Vec::new();
    let src = |key: &str| s.source(key);

    if !s.config.includes_dropins && s.config.unreadable.is_empty() {
        f.push(sys::warn(format!("{} does not include sshd_config.d/*.conf: sq's drop-in would be ignored", MAIN_CONFIG)));
    }

    let password = s.value("passwordauthentication");
    if password == "yes" {
        f.push(
            sys::fail(format!("PasswordAuthentication yes: password logins are allowed ({})", src("passwordauthentication"))).with_fix(FIX),
        );
    } else {
        f.push(sys::ok("PasswordAuthentication no: key-only login"));
    }

    match s.login_keys {
        Some(0) => f.push(sys::warn(format!(
            "{} has no key in authorized_keys: add one before disabling passwords (from your computer: ssh-copy-id {}@<server>)",
            s.login_user, s.login_user
        ))),
        Some(n) => f.push(sys::ok(format!("{} has {} authorized key{}", s.login_user, n, if n == 1 { "" } else { "s" }))),
        None => {}
    }

    match s.value("permitrootlogin").as_str() {
        "yes" => {
            f.push(sys::fail(format!("PermitRootLogin yes: root can log in with a password ({})", src("permitrootlogin"))).with_fix(FIX))
        }
        "no" => f.push(sys::ok("PermitRootLogin no")),
        other => f.push(sys::ok(format!("PermitRootLogin {}: root only with a key", other))),
    }

    if password == "no" && s.value("kbdinteractiveauthentication") == "yes" && s.value("usepam") == "yes" {
        f.push(sys::warn("KbdInteractiveAuthentication yes: PAM can still prompt for a password").with_fix(FIX));
    }
    if s.value("permitemptypasswords") == "yes" {
        f.push(sys::fail("PermitEmptyPasswords yes: accounts without a password can log in").with_fix(FIX));
    }

    let tries: u32 = s.value("maxauthtries").parse().unwrap_or(6);
    if tries > 4 {
        f.push(sys::info(format!("MaxAuthTries {} (3 or 4 is stricter)", tries)));
    } else {
        f.push(sys::ok(format!("MaxAuthTries {}", tries)));
    }

    if s.value("x11forwarding") == "yes" {
        f.push(sys::warn(format!("X11Forwarding yes: not needed on a server ({})", src("x11forwarding"))).with_fix(FIX));
    }

    let ports = s.ports();
    let port_list = ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ");
    let note = if ports == [22] { " (default; a custom port only reduces log noise)" } else { "" };
    f.push(sys::info(format!("listening on port {}{}", port_list, note)));

    if let Some(content) = &s.dropin {
        for (key, want) in parse_dropin(content) {
            if key == "port" {
                continue;
            }
            let source = src(&key);
            if source != DROPIN_PATH && source != "default" && s.value(&key) != want {
                f.push(sys::warn(format!("{} is {} from {} (overrides {})", display_key(&key), s.value(&key), source, DROPIN_PATH)));
            }
        }
    }

    if s.config.has_match {
        f.push(sys::info("Match blocks found: some users or addresses may get different settings"));
    }
    if s.effective.is_none() {
        f.push(sys::info("values read from config files: sshd -T (effective values) needs root"));
    }
    f
}

/// Recommended values used when sq's drop-in doesn't set a key yet.
pub struct Desired {
    pub password: String,
    pub root_login: String,
    pub port: u16,
    pub max_auth_tries: String,
    pub x11: String,
}

pub fn render_dropin(d: &Desired, write_port: bool) -> String {
    let mut out = String::from(
        "# managed by sq: `sq linux ssh update` rewrites this file, delete it to revert\n\
         # sshd keeps the first value it reads: this file sorts before other drop-ins (e.g. 50-cloud-init.conf)\n",
    );
    out.push_str(&format!("PasswordAuthentication {}\n", d.password));
    if d.password == "no" {
        out.push_str("KbdInteractiveAuthentication no\n");
    }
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
    if d.password == "no" && s.login_keys == Some(0) {
        return Some(format!(
            "{} has no key in authorized_keys: PasswordAuthentication no would lock you out.\n  add your key first (from your computer: ssh-copy-id {}@<server>), then rerun",
            user, user
        ));
    }
    if user == "root" {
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
        s
    } else {
        SshState { installed: true, login_user: sys::login_user(), ..Default::default() }
    };

    println!("{}", summary_line(&state));

    let current = state.dropin.as_deref().map(parse_dropin).unwrap_or_default();
    let default = |key: &str, recommended: &str| current.get(key).cloned().unwrap_or_else(|| recommended.to_string());
    // the value sshd uses now (`sshd -T`, else the config files); empty in the macOS preview
    let now = |key: &str| if real { state.value(key) } else { String::new() };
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

    let desired = Desired { password, root_login, port, max_auth_tries, x11 };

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

    sys::print_answers();
    let content = render_dropin(&desired, write_port);
    // A new port needs a ufw rule, open to everyone like the firewall topic keeps SSH.
    let ufw_rules: Vec<String> = if real && port_changed && firewall::ufw_enabled() {
        vec![format!("ufw allow {}/tcp comment 'sq: ssh'", port)]
    } else {
        Vec::new()
    };

    if real && state.dropin.as_deref() == Some(content.as_str()) && !port_changed && review_dropin_applied(&state) {
        println!();
        println!("{} already up to date ({})", color::green("✓"), DROPIN_PATH);
        return;
    }

    let reload = reload_cmd(state.socket_activated);
    println!();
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
    let sshd = sys::find_bin("sshd").unwrap_or_else(|| "sshd".to_string());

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
    let overrides: Vec<Finding> = review(&after).into_iter().filter(|f| f.message.contains("overrides")).collect();
    for f in &overrides {
        println!("{} {}", color::yellow("⚠"), f.message);
    }
    println!();
    util::print(render_show(&after));
}

/// True when every key in sq's drop-in is effective (nothing earlier overrides it).
fn review_dropin_applied(s: &SshState) -> bool {
    let Some(content) = &s.dropin else {
        return false;
    };
    parse_dropin(content).iter().filter(|(k, _)| k.as_str() != "port").all(|(k, v)| &s.value(k) == v)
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
  review    check password login, root login, keyboard-interactive, MaxAuthTries, X11 and print the fix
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

        // a file sorting before 10-sq.conf wins for PasswordAuthentication
        let mut s = state(&[
            (MAIN_CONFIG, DEBIAN_MAIN),
            ("/etc/ssh/sshd_config.d/00-vendor.conf", "PasswordAuthentication yes\n"),
            (DROPIN_PATH, hardened),
        ]);
        s.dropin = Some(hardened.to_string());
        let f = review(&s);
        assert!(f.iter().any(|x| x.message.contains("00-vendor.conf (overrides")), "{:?}", f);
    }

    #[test]
    fn test_lockout_guards() {
        let d = |password: &str, root: &str| Desired {
            password: password.into(),
            root_login: root.into(),
            port: 22,
            max_auth_tries: "3".into(),
            x11: "no".into(),
        };
        let mut s = state(&[(MAIN_CONFIG, DEBIAN_MAIN)]);
        assert!(lockout_reason(&s, &d("no", "prohibit-password")).is_none());
        s.login_keys = Some(0);
        assert!(lockout_reason(&s, &d("no", "prohibit-password")).unwrap().contains("ssh-copy-id"));
        assert!(lockout_reason(&s, &d("yes", "prohibit-password")).is_none());

        s.login_user = "root".into();
        s.login_keys = Some(2);
        assert!(lockout_reason(&s, &d("no", "no")).unwrap().contains("logged in as root"));
        s.root_keys = Some(0);
        assert!(lockout_reason(&s, &d("yes", "prohibit-password")).unwrap().contains("without an SSH key"));
        s.root_keys = Some(1);
        assert!(lockout_reason(&s, &d("no", "prohibit-password")).is_none());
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
        };
        let out = render_dropin(&d, true);
        assert!(out.starts_with("# managed by sq"));
        assert!(out.contains("PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin prohibit-password\n"));
        assert!(out.ends_with("X11Forwarding no\nPort 2222\n"));
        let yes = render_dropin(&Desired { password: "yes".into(), ..d }, false);
        assert!(!yes.contains("KbdInteractiveAuthentication") && !yes.contains("Port"));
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

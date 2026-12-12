/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! `sq linux sysctl` — show, review & update kernel / network hardening settings.
//!
//! The recommended set is safe for servers that run Docker or a VPN: it never touches `ip_forward` or
//! `rp_filter`. `update` writes `/etc/sysctl.d/90-sq-hardening.conf` and applies it with `sysctl -p`.

use super::sys::{self, Finding, PromptSpec, ValueKind, wildcard_match};
use crate::{color, util};
use std::collections::BTreeMap;

pub const DROPIN_PATH: &str = "/etc/sysctl.d/90-sq-hardening.conf";
const CMD: &str = "sq linux sysctl";
const FIX: &str = "sq linux sysctl update";

/// Keys of the recommended set (same order as `RECOMMENDED`; also the allowed values for `--exclude`).
const KEYS: &[&str] = &[
    "net.ipv4.tcp_syncookies",
    "net.ipv4.conf.all.accept_redirects",
    "net.ipv4.conf.default.accept_redirects",
    "net.ipv6.conf.all.accept_redirects",
    "net.ipv6.conf.default.accept_redirects",
    "net.ipv4.conf.all.send_redirects",
    "net.ipv4.conf.default.send_redirects",
    "net.ipv4.conf.all.accept_source_route",
    "net.ipv4.conf.default.accept_source_route",
    "net.ipv6.conf.all.accept_source_route",
    "net.ipv6.conf.default.accept_source_route",
    "net.ipv4.icmp_echo_ignore_broadcasts",
    "net.ipv4.icmp_ignore_bogus_error_responses",
    "kernel.kptr_restrict",
    "kernel.dmesg_restrict",
    "kernel.yama.ptrace_scope",
    "fs.protected_hardlinks",
    "fs.protected_symlinks",
    "fs.suid_dumpable",
];

/// (key, recommended value, why)
const RECOMMENDED: &[(&str, &str, &str)] = &[
    ("net.ipv4.tcp_syncookies", "1", "SYN flood protection"),
    ("net.ipv4.conf.all.accept_redirects", "0", "ignore ICMP redirects (route hijacking)"),
    ("net.ipv4.conf.default.accept_redirects", "0", "ignore ICMP redirects (route hijacking)"),
    ("net.ipv6.conf.all.accept_redirects", "0", "ignore ICMP redirects (route hijacking)"),
    ("net.ipv6.conf.default.accept_redirects", "0", "ignore ICMP redirects (route hijacking)"),
    ("net.ipv4.conf.all.send_redirects", "0", "don't send ICMP redirects"),
    ("net.ipv4.conf.default.send_redirects", "0", "don't send ICMP redirects"),
    ("net.ipv4.conf.all.accept_source_route", "0", "drop source-routed packets"),
    ("net.ipv4.conf.default.accept_source_route", "0", "drop source-routed packets"),
    ("net.ipv6.conf.all.accept_source_route", "0", "drop source-routed packets"),
    ("net.ipv6.conf.default.accept_source_route", "0", "drop source-routed packets"),
    ("net.ipv4.icmp_echo_ignore_broadcasts", "1", "ignore broadcast pings"),
    ("net.ipv4.icmp_ignore_bogus_error_responses", "1", "ignore bogus ICMP errors"),
    ("kernel.kptr_restrict", "1", "hide kernel addresses from non-root"),
    ("kernel.dmesg_restrict", "1", "only root reads the kernel log"),
    ("kernel.yama.ptrace_scope", "1", "a process may only ptrace its children"),
    ("fs.protected_hardlinks", "1", "block hardlink tricks in shared dirs"),
    ("fs.protected_symlinks", "1", "block symlink tricks in shared dirs"),
    ("fs.suid_dumpable", "0", "no core dumps from setuid programs"),
];

/// Searched in priority order: a file in an earlier dir replaces a same-named file in a later one.
const SYSCTL_DIRS: &[&str] = &["/etc/sysctl.d", "/run/sysctl.d", "/usr/local/lib/sysctl.d", "/usr/lib/sysctl.d", "/lib/sysctl.d"];

fn proc_path(key: &str) -> String {
    format!("/proc/sys/{}", key.replace('.', "/"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    pub value: String,
    pub source: String,
}

/// Last value per key (of the recommended set) across sysctl config files, applied in boot order.
pub fn parse_sysctl_files(files: &[(String, String)]) -> BTreeMap<String, Setting> {
    let mut out = BTreeMap::new();
    for (path, content) in files {
        for line in content.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
                continue;
            }
            let Some((k, v)) = t.split_once('=') else {
                continue;
            };
            let key = k.trim().trim_start_matches('-').replace('/', ".");
            let value = v.trim().to_string();
            for rec in KEYS.iter().filter(|r| if key.contains('*') { wildcard_match(&key, r) } else { key == **r }) {
                out.insert(rec.to_string(), Setting { value: value.clone(), source: path.clone() });
            }
        }
    }
    out
}

/// sysctl.d files in boot order (by file name, `/etc` wins over `/usr/lib`), then `/etc/sysctl.conf`.
fn config_files() -> Vec<(String, String)> {
    let mut by_name: BTreeMap<String, String> = BTreeMap::new();
    for dir in SYSCTL_DIRS.iter().rev() {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.ends_with(".conf") {
                by_name.insert(name, e.path().to_string_lossy().to_string());
            }
        }
    }
    let mut seen = Vec::new();
    let mut files = Vec::new();
    for path in by_name.values().cloned().chain(std::iter::once("/etc/sysctl.conf".to_string())) {
        let canonical = std::fs::canonicalize(&path).map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|_| path.clone());
        if seen.contains(&canonical) {
            continue;
        }
        seen.push(canonical);
        if let Ok(c) = std::fs::read_to_string(&path) {
            files.push((path, c));
        }
    }
    files
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SysctlState {
    /// Current kernel value per recommended key; `None` when this kernel doesn't have it.
    pub current: BTreeMap<String, Option<String>>,
    pub sources: BTreeMap<String, Setting>,
    pub dropin: Option<String>,
    pub ip_forward: Option<String>,
}

impl SysctlState {
    pub fn differing(&self) -> Vec<(&'static str, String, &'static str, &'static str)> {
        RECOMMENDED
            .iter()
            .filter_map(|(k, want, why)| match self.current.get(*k) {
                Some(Some(cur)) if cur != want => Some((*k, cur.clone(), *want, *why)),
                _ => None,
            })
            .collect()
    }

    fn supported(&self) -> Vec<&'static str> {
        KEYS.iter().copied().filter(|k| matches!(self.current.get(*k), Some(Some(_)))).collect()
    }
}

fn read_value(key: &str) -> Option<String> {
    std::fs::read_to_string(proc_path(key)).ok().map(|v| v.split_whitespace().collect::<Vec<_>>().join(" "))
}

pub fn load_state() -> SysctlState {
    SysctlState {
        current: KEYS.iter().map(|k| (k.to_string(), read_value(k))).collect(),
        sources: parse_sysctl_files(&config_files()),
        dropin: std::fs::read_to_string(DROPIN_PATH).ok(),
        ip_forward: read_value("net.ipv4.ip_forward"),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Rendering & review (pure)
// ---------------------------------------------------------------------------------------------------------------------

pub fn render_show(s: &SysctlState) -> String {
    let mut lines = vec![format!("{} {}", color::bold_green("sysctl"), color::gray("kernel & network hardening"))];
    let rows: Vec<Vec<String>> = RECOMMENDED
        .iter()
        .map(|(k, want, _)| {
            let cur = s.current.get(*k).cloned().flatten();
            let cur_label = match &cur {
                Some(v) if v == want => color::green(v),
                Some(v) => color::yellow(v),
                None => color::gray("n/a"),
            };
            let source = s.sources.get(*k).map(|st| st.source.clone()).unwrap_or_else(|| "kernel default".to_string());
            vec![k.to_string(), cur_label, want.to_string(), color::gray(&source)]
        })
        .collect();
    lines.extend(sys::table(&["key", "current", "recommended", "set by"], &rows));
    if let Some(fwd) = &s.ip_forward {
        lines.push(String::new());
        lines.push(sys::row("ip_forward", format!("{} {}", fwd, color::gray("(left alone: Docker / VPN routing needs it)"))));
    }
    lines.join("\n")
}

pub fn review(s: &SysctlState) -> Vec<Finding> {
    let mut f = Vec::new();
    let differing = s.differing();
    let supported = s.supported();
    // keys deliberately left out of sq's drop-in (`--exclude`) are reported, but not as a problem
    let ours = s.dropin.as_ref().map(|c| parse_sysctl_files(&[(DROPIN_PATH.to_string(), c.clone())]));
    for (k, cur, want, why) in &differing {
        let source = s.sources.get(*k).map(|st| format!(", set by {}", st.source)).unwrap_or_default();
        if ours.as_ref().is_some_and(|o| !o.contains_key(*k)) {
            f.push(sys::info(format!("{} = {} (left out of {}; recommended {}: {})", k, cur, DROPIN_PATH, want, why)));
        } else {
            f.push(sys::warn(format!("{} = {} → {}: {}{}", k, cur, want, why, source)).with_fix(FIX));
        }
    }
    if differing.is_empty() {
        f.push(sys::ok(format!("all {} hardening settings match", supported.len())));
    } else {
        f.push(sys::info(format!("{} of {} settings match", supported.len() - differing.len(), supported.len())));
    }

    // Matching now, but a file later in boot order would set something else at the next boot
    if let Some(content) = &s.dropin {
        let ours = parse_sysctl_files(&[(DROPIN_PATH.to_string(), content.clone())]);
        for (k, want) in &ours {
            if let Some(st) = s.sources.get(k)
                && st.source != DROPIN_PATH
                && st.value != want.value
            {
                f.push(sys::warn(format!("{} = {} from {} overrides {} at boot", k, st.value, st.source, DROPIN_PATH)));
            }
        }
    }
    if let Some(fwd) = &s.ip_forward {
        f.push(sys::info(format!("net.ipv4.ip_forward = {} (left alone: Docker / VPN routing needs it)", fwd)));
    }
    f
}

pub fn render_dropin(keys: &[&str]) -> String {
    let mut out = String::from("# managed by sq: `sq linux sysctl update` rewrites this file, delete it to revert (after a reboot)\n");
    let mut last_why = "";
    for (k, want, why) in RECOMMENDED.iter().filter(|(k, _, _)| keys.contains(k)) {
        if *why != last_why {
            out.push_str(&format!("# {}\n", why));
            last_why = why;
        }
        out.push_str(&format!("{} = {}\n", k, want));
    }
    out
}

/// Keys left out of sq's existing drop-in (the default for `--exclude`).
fn excluded_in_dropin(s: &SysctlState) -> String {
    let Some(content) = &s.dropin else {
        return "-".to_string();
    };
    let ours = parse_sysctl_files(&[(DROPIN_PATH.to_string(), content.clone())]);
    let missing: Vec<&str> = s.supported().into_iter().filter(|k| !ours.contains_key(*k)).collect();
    if missing.is_empty() { "-".to_string() } else { missing.join(",") }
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
    util::print(render_show(&load_state()));
}

fn run_review(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &[], &["--no-sudo"]);
    if opts.help {
        return print_help();
    }
    sys::require_linux(false);
    sys::print_review("sysctl", &collect_review());
}

fn run_update(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &["--exclude"], &[]);
    if opts.help {
        return print_help();
    }
    let real = sys::require_linux(opts.dry_run);
    let state = if real {
        load_state()
    } else {
        // macOS preview: pretend every key exists with its recommended value
        SysctlState { current: RECOMMENDED.iter().map(|(k, v, _)| (k.to_string(), Some(v.to_string()))).collect(), ..Default::default() }
    };

    let differing = state.differing();
    println!("{}  {} of {} settings differ from recommended", color::bold_green("sysctl"), differing.len(), state.supported().len());
    for (k, cur, want, why) in &differing {
        println!("  {} {} → {}   {}", k, color::yellow(cur), color::cyan(want), color::gray(why));
    }

    let Some(exclude) = sys::resolve_value(
        &opts,
        &PromptSpec {
            flag: "--exclude",
            label: "leave out",
            about: "settings to skip (comma-separated keys)",
            hint: "kernel.yama.ptrace_scope (keeps gdb/strace -p working), net.ipv4.conf.all.send_redirects",
            default: excluded_in_dropin(&state),
            kind: ValueKind::Subset(KEYS),
            optional: true,
        },
    ) else {
        return sys::cancelled();
    };
    let excluded: Vec<&str> = if exclude == "-" { Vec::new() } else { exclude.split(',').collect() };
    let keys: Vec<&str> = state.supported().into_iter().filter(|k| !excluded.contains(k)).collect();
    let content = render_dropin(&keys);
    let pending: Vec<_> = differing.iter().filter(|(k, ..)| keys.contains(k)).collect();

    if real && state.dropin.as_deref() == Some(content.as_str()) && pending.is_empty() {
        println!();
        println!("{} already up to date ({})", color::green("✓"), DROPIN_PATH);
        return;
    }

    println!();
    println!("will write {}:", color::cyan(DROPIN_PATH));
    println!("{}", color::gray(&sys::indent(content.trim_end())));
    println!("then: {}", color::yellow(&sys::sudo(&format!("sysctl -p {}", DROPIN_PATH))));
    if !excluded.is_empty() {
        println!("{}", color::gray("left-out keys keep their current value (a value sq applied earlier stays until reboot)"));
    }
    if !sys::confirm_apply(&opts, "apply?") {
        return;
    }
    if !sys::sudo_validate() {
        std::process::exit(1);
    }
    if let Err(e) = sys::write_root_file(DROPIN_PATH, &content) {
        eprintln!("{} {}", color::bold_red("error:"), e);
        std::process::exit(1);
    }
    println!("{} wrote {}", color::green("✓"), DROPIN_PATH);
    let (bad, out) = sys::exec_capture(&sys::sudo(&format!("sysctl -p {}", DROPIN_PATH)));
    if bad {
        eprintln!("{} sysctl -p reported errors:\n{}", color::bold_red("error:"), sys::indent(out.trim()));
        std::process::exit(1);
    }
    println!("{} applied with sysctl -p", color::green("✓"));

    let after = load_state();
    for f in review(&after).iter().filter(|f| f.message.contains("overrides")) {
        println!("{} {}", color::yellow("⚠"), f.message);
    }
    let still: Vec<_> = after.differing().into_iter().filter(|(k, ..)| keys.contains(k)).collect();
    for (k, cur, want, _) in &still {
        println!("{} {} is {} (expected {})", color::yellow("⚠"), k, cur, want);
    }
    if still.is_empty() {
        println!("{} all {} applied settings are active", color::green("✓"), keys.len());
    }
}

pub fn print_help() {
    let actions = color::bold_green("actions:");
    let update_opts = color::bold_green("update options:");
    let common = color::bold_green("common options:");
    let examples = color::bold_green("examples:");
    util::print(format!(
        r#"
info : show, review & update kernel / network hardening settings (sysctl)
usage: sq linux sysctl [show|review|update] [options]

{actions}
  show      (default) each recommended setting: current value, recommended value, the file that sets it
  review    list settings that differ from the recommended set and files that override sq's at boot
  update    write {DROPIN_PATH} and apply it with sysctl -p

{update_opts}
  --exclude <keys>   comma-separated keys to leave out, e.g. kernel.yama.ptrace_scope; '-' = none

{common}
  -y, --yes          no prompts: use flag values or defaults and apply without confirmation
  --dry-run          preview the file and stop (also runs on macOS)
  -h, --help         show this help message

recommended set: tcp_syncookies, no ICMP redirects (accept/send), no source routing, ignore broadcast
                 pings and bogus ICMP errors, kptr_restrict, dmesg_restrict, yama.ptrace_scope=1,
                 protected hardlinks/symlinks, suid_dumpable=0. ip_forward and rp_filter are left alone
                 (Docker, Kubernetes and VPNs need them).

{examples}
  sq linux sysctl
  sq linux sysctl review
  sq linux sysctl update
  sq linux sysctl update --exclude kernel.yama.ptrace_scope -y"#
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(values: &[(&str, &str)]) -> SysctlState {
        let mut current: BTreeMap<String, Option<String>> =
            RECOMMENDED.iter().map(|(k, v, _)| (k.to_string(), Some(v.to_string()))).collect();
        for (k, v) in values {
            current.insert(k.to_string(), if *v == "n/a" { None } else { Some(v.to_string()) });
        }
        SysctlState { current, ..Default::default() }
    }

    #[test]
    fn test_keys_match_recommended() {
        assert_eq!(KEYS.len(), RECOMMENDED.len());
        for (k, (rk, _, _)) in KEYS.iter().zip(RECOMMENDED) {
            assert_eq!(k, rk);
        }
        assert_eq!(proc_path("net.ipv4.conf.all.accept_redirects"), "/proc/sys/net/ipv4/conf/all/accept_redirects");
    }

    #[test]
    fn test_parse_sysctl_files_order_globs_and_slashes() {
        let files = vec![
            (
                "/usr/lib/sysctl.d/50-default.conf".to_string(),
                "net.ipv4.conf.*.accept_redirects = 1\n-fs.protected_hardlinks=1\n".to_string(),
            ),
            (DROPIN_PATH.to_string(), "net.ipv4.conf.all.accept_redirects = 0\n".to_string()),
            ("/etc/sysctl.d/99-local.conf".to_string(), "# c\nnet/ipv4/tcp_syncookies = 0\n".to_string()),
        ];
        let m = parse_sysctl_files(&files);
        assert_eq!(m["net.ipv4.conf.all.accept_redirects"].source, DROPIN_PATH, "later file wins");
        assert_eq!(m["net.ipv4.conf.default.accept_redirects"].value, "1", "glob applies to matching keys");
        assert_eq!(m["fs.protected_hardlinks"].value, "1", "leading '-' is ignored");
        assert_eq!(m["net.ipv4.tcp_syncookies"].value, "0", "slash form is normalized");
    }

    #[test]
    fn test_review_differences_and_unsupported() {
        let s = state(&[("net.ipv4.conf.all.accept_redirects", "1"), ("kernel.yama.ptrace_scope", "n/a")]);
        let f = review(&s);
        assert_eq!(f[0].level, sys::Level::Warn);
        assert!(f[0].message.starts_with("net.ipv4.conf.all.accept_redirects = 1 → 0: ignore ICMP redirects"));
        assert_eq!(f[1].message, format!("{} of {} settings match", KEYS.len() - 2, KEYS.len() - 1));
        assert_eq!(review(&state(&[]))[0].message, format!("all {} hardening settings match", KEYS.len()));
    }

    #[test]
    fn test_review_excluded_keys_are_info() {
        let mut s = state(&[("kernel.yama.ptrace_scope", "0")]);
        let keep: Vec<&str> = KEYS.iter().copied().filter(|k| *k != "kernel.yama.ptrace_scope").collect();
        s.dropin = Some(render_dropin(&keep));
        let f = review(&s);
        assert_eq!(f[0].level, sys::Level::Info);
        assert!(f[0].message.contains("left out of"));
        assert_eq!(sys::worst_level(&f), sys::Level::Info);
    }

    #[test]
    fn test_review_boot_override() {
        let mut s = state(&[]);
        s.dropin = Some(render_dropin(KEYS));
        s.sources.insert("fs.suid_dumpable".into(), Setting { value: "2".into(), source: "/usr/lib/sysctl.d/50-coredump.conf".into() });
        let f = review(&s);
        assert!(f.iter().any(|x| x.level == sys::Level::Warn && x.message.contains("50-coredump.conf overrides")), "{:?}", f);
    }

    #[test]
    fn test_render_dropin_and_excluded_default() {
        let out = render_dropin(&["kernel.kptr_restrict", "fs.suid_dumpable"]);
        assert!(out.starts_with("# managed by sq"));
        assert!(out.contains("kernel.kptr_restrict = 1\n") && out.contains("fs.suid_dumpable = 0\n"));
        assert!(!out.contains("tcp_syncookies"));

        let mut s = state(&[]);
        assert_eq!(excluded_in_dropin(&s), "-");
        let keep: Vec<&str> = KEYS.iter().copied().filter(|k| *k != "kernel.yama.ptrace_scope").collect();
        s.dropin = Some(render_dropin(&keep));
        assert_eq!(excluded_in_dropin(&s), "kernel.yama.ptrace_scope");
    }
}

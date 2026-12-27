/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

use crate::{color, util};
use std::io::Write;
use std::process::{Command, Stdio};

#[derive(Debug, PartialEq, Eq)]
enum TmuxAction {
    Help,
    Shortcuts,
    ListInteractive { control_mode: bool },
    CreateOrAttach { session: String, control_mode: bool, extra_args: Vec<String> },
    Exec { tmux_args: Vec<String>, require_inside_tmux: bool },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TmuxSession {
    id: String,
    name: String,
    windows: usize,
    attached: bool,
}

pub fn run(args: &[String]) {
    if may_be_a_session(args)
        && let Ok(sessions) = list_sessions("tmux")
        && sessions.iter().any(|s| s.name == args[0][1..])
    {
        return exec_tmux(&["kill-session".to_string(), "-t".to_string(), format!("={}", &args[0][1..])]);
    }
    match resolve_tmux_action(args) {
        TmuxAction::Help => print_help(),
        TmuxAction::Shortcuts => print_shortcuts(),
        TmuxAction::ListInteractive { control_mode } => run_interactive_ls(control_mode),
        TmuxAction::CreateOrAttach { session, control_mode, extra_args } => {
            exec_create_or_attach(&session, control_mode, &extra_args);
        }
        TmuxAction::Exec { tmux_args, require_inside_tmux } => {
            if require_inside_tmux && !is_inside_tmux() {
                eprintln!("tmux: not currently inside a tmux session.");
                std::process::exit(1);
            }
            exec_tmux(&tmux_args);
        }
    }
}

fn is_inside_tmux() -> bool {
    std::env::var("TMUX").is_ok_and(|v| !v.is_empty())
}

/// `-frontend` is `-<session>`, and for tmux also the option `-f` with the file `rontend`, which would open a new session.
/// Whether it is a session only the list of sessions can tell.
fn may_be_a_session(args: &[String]) -> bool {
    matches!(args, [only] if only.len() > 2 && ["-L", "-S", "-f", "-T"].iter().any(|flag| only.starts_with(flag)))
}

fn is_known_tmux_flag(arg: &str) -> bool {
    // Common single-dash tmux client flags that must pass through untouched rather than being treated as `-<session>` kill shortcuts
    matches!(arg, "-CC" | "-C" | "-2" | "-8" | "-D" | "-l" | "-N" | "-u" | "-v" | "-V")
        || arg.starts_with("-L")
        || arg.starts_with("-S")
        || arg.starts_with("-f")
        || arg.starts_with("-T")
}

fn resolve_tmux_action(args: &[String]) -> TmuxAction {
    let Some(first) = args.first().map(|s| s.as_str()) else {
        return TmuxAction::Help;
    };
    let rest = &args[1..];

    if first == "-h" || first == "--help" {
        return TmuxAction::Help;
    }

    if first == "-s" || first == "--shortcuts" {
        return TmuxAction::Shortcuts;
    }

    if first == "ls" {
        if rest.is_empty() {
            return TmuxAction::ListInteractive { control_mode: false };
        }
        if rest.len() == 1 && (rest[0] == "-CC" || rest[0] == "--cc") {
            return TmuxAction::ListInteractive { control_mode: true };
        }
    }

    // Bare '+' or '++' is invalid — show help rather than creating a session named "+"
    if first == "+" || first == "++" {
        return TmuxAction::Help;
    }

    // ++{session_name} -> create or attach in control mode (-CC)
    if let Some(session) = first.strip_prefix("++")
        && !session.is_empty()
    {
        return TmuxAction::CreateOrAttach { session: session.to_string(), control_mode: true, extra_args: rest.to_vec() };
    }

    // +{session_name} -> create or attach
    if let Some(session) = first.strip_prefix('+')
        && !session.is_empty()
    {
        return TmuxAction::CreateOrAttach { session: session.to_string(), control_mode: false, extra_args: rest.to_vec() };
    }

    // . -> detach from current session (forwarding any extra flags like -s/-a)
    if first == "." {
        let mut out = vec!["detach-client".into()];
        out.extend_from_slice(rest);
        return TmuxAction::Exec { tmux_args: out, require_inside_tmux: !rest.iter().any(|a| a == "-t" || a == "-s") };
    }

    // - or --kill -> kill current session (or targeted session if -t is supplied)
    if first == "-" || first == "--kill" {
        let mut out = vec!["kill-session".into()];
        out.extend_from_slice(rest);
        let has_explicit_target = rest.iter().any(|a| a == "-t" || a.starts_with("-t"));
        return TmuxAction::Exec { tmux_args: out, require_inside_tmux: !has_explicit_target };
    }

    // --split-[btlr] or --s[btlr] -> split pane
    let split_dir = match first {
        "--split-b" | "--sb" => Some('b'),
        "--split-t" | "--st" => Some('t'),
        "--split-l" | "--sl" => Some('l'),
        "--split-r" | "--sr" => Some('r'),
        _ => None,
    };
    if let Some(dir) = split_dir {
        let mut out: Vec<String> = match dir {
            'b' => vec!["split-window".into(), "-v".into()],
            't' => vec!["split-window".into(), "-v".into(), "-b".into()],
            'l' => vec!["split-window".into(), "-h".into(), "-b".into()],
            'r' => vec!["split-window".into(), "-h".into()],
            _ => unreachable!(),
        };
        out.extend_from_slice(rest);
        return TmuxAction::Exec { tmux_args: out, require_inside_tmux: true };
    }

    // --w{num} or --h{num} -> resize pane percentage (UTF-8 safe prefix check)
    if let Some((dim_flag, pct)) = first.strip_prefix("--w").map(|p| ("-x", p)).or_else(|| first.strip_prefix("--h").map(|p| ("-y", p)))
        && !pct.is_empty()
        && pct.chars().all(|c| c.is_ascii_digit())
    {
        let mut out = vec!["resize-pane".into(), dim_flag.into(), format!("{}%", pct)];
        out.extend_from_slice(rest);
        return TmuxAction::Exec { tmux_args: out, require_inside_tmux: true };
    }

    // -{session_name} (2+ chars after '-', not '--', and not a known tmux client flag) -> exact-match kill-session
    if let Some(session) = first.strip_prefix('-')
        && !first.starts_with("--")
        && !is_known_tmux_flag(first)
        && session.chars().count() >= 2
    {
        let mut out = vec!["kill-session".into(), "-t".into(), format!("={}", session)];
        out.extend_from_slice(rest);
        return TmuxAction::Exec { tmux_args: out, require_inside_tmux: false };
    }

    // Fallback: pass through directly to tmux
    TmuxAction::Exec { tmux_args: args.to_vec(), require_inside_tmux: false }
}

fn exec_create_or_attach(session: &str, control_mode: bool, extra_args: &[String]) {
    if is_inside_tmux() && !control_mode {
        let exact = format!("={}", session);
        let exists = Command::new("tmux")
            .args(["has-session", "-t", &exact])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !exists {
            let mut create_args = vec!["new-session".to_string(), "-d".to_string(), "-s".to_string(), session.to_string()];
            create_args.extend_from_slice(extra_args);
            exec_tmux(&create_args);
        }
        exec_tmux(&["switch-client".to_string(), "-t".to_string(), exact]);
        return;
    }

    let mut out = Vec::new();
    if control_mode {
        out.push("-CC".to_string());
    }
    out.extend(["new-session".to_string(), "-A".to_string(), "-s".to_string(), session.to_string()]);
    out.extend_from_slice(extra_args);
    exec_tmux(&out);
}

fn sanitize_display(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

fn parse_sessions(output: &str) -> Vec<TmuxSession> {
    output
        .lines()
        .filter_map(|line| {
            let line = line.trim_end_matches('\r');
            if line.trim().is_empty() {
                return None;
            }
            let mut cols = line.splitn(4, '\t');
            let first = cols.next()?;
            let second = cols.next()?;
            let third = cols.next()?;
            if let Some(fourth) = cols.next() {
                // New format: id \t windows \t attached \t name
                let id = first.trim().to_string();
                let name = fourth.to_string();
                if id.is_empty() || name.is_empty() {
                    return None;
                }
                let windows = second.trim().parse::<usize>().unwrap_or(1);
                let attached = third.trim().parse::<usize>().unwrap_or(0) > 0;
                Some(TmuxSession { id, name, windows, attached })
            } else {
                // Legacy/test format: name \t windows \t attached
                let name = first.to_string();
                if name.is_empty() {
                    return None;
                }
                let windows = second.trim().parse::<usize>().unwrap_or(1);
                let attached = third.trim().parse::<usize>().unwrap_or(0) > 0;
                let id = format!("={}", name);
                Some(TmuxSession { id, name, windows, attached })
            }
        })
        .collect()
}

fn format_sessions_for_fzf(sessions: &[TmuxSession]) -> String {
    let safe_names: Vec<String> = sessions.iter().map(|s| sanitize_display(&s.name)).collect();
    let max_name = safe_names.iter().map(|n| n.chars().count()).max().unwrap_or(8);
    let mut out = String::new();
    for (s, safe_name) in sessions.iter().zip(safe_names.iter()) {
        let pad = " ".repeat(max_name.saturating_sub(safe_name.chars().count()) + 3);
        let win_label = if s.windows == 1 { "1 window ".to_string() } else { format!("{} windows", s.windows) };
        let status = if s.attached { color::green("(attached)") } else { color::gray("(detached)") };
        out.push_str(&format!("{}\t\x1b[97m{}\x1b[0m{}{}  {}\n", s.id, safe_name, pad, color::cyan(&win_label), status));
    }
    out
}

/// The sessions of the running tmux server; none when there is no server.
fn list_sessions(tmux: &str) -> Result<Vec<TmuxSession>, String> {
    // -u: sq reads UTF-8. Without it tmux goes by LANG / LC_ALL, and where those are not set (a bare ssh command, cron, a
    // container) it prints a "_" for every tab and for every letter that isn't ASCII.
    let output = Command::new(tmux)
        .args(["-u", "list-sessions", "-F", "#{session_id}\t#{session_windows}\t#{session_attached}\t#{session_name}"])
        .output()
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => "Error: tmux is not installed. Install it with: sq prereq --install tmux".to_string(),
            _ => format!("Error running tmux: {}", e),
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let lower = stderr.to_lowercase();
        // where tmux was never started since the last boot, its socket isn't there yet
        let no_socket = lower.contains("error connecting to") && lower.contains("no such file");
        if no_socket || ["no server running", "failed to connect to server", "no sessions"].iter().any(|s| lower.contains(s)) {
            return Ok(Vec::new());
        }
        return Err(stderr.trim().to_string());
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let sessions = parse_sessions(&stdout);
    if sessions.is_empty() && !stdout.trim().is_empty() {
        // never "no sessions" when tmux did answer
        return Err(format!("Error: can't read the list of sessions from tmux: {}", sanitize_display(stdout.trim())));
    }
    Ok(sessions)
}

fn run_interactive_ls(control_mode: bool) {
    let sessions = list_sessions("tmux").unwrap_or_else(|e| {
        eprintln!("{}", color::bold_red(&e));
        std::process::exit(1);
    });
    if sessions.is_empty() {
        println!("{}", color::yellow("no active tmux sessions"));
        return;
    }

    let fzf_input = format_sessions_for_fzf(&sessions);

    let mut cmd = Command::new("fzf");
    cmd.env("SHELL", "/bin/sh")
        .arg("--ansi")
        .arg("--no-sort")
        .arg("--layout=reverse")
        .arg(format!("--height={}", crate::cli::menu::HEIGHT))
        .arg("--highlight-line")
        .arg("--prompt=tmux: ")
        .arg("--delimiter=\t")
        .arg("--with-nth=2")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            for line in fzf_input.lines() {
                if let Some((_, display)) = line.split_once('\t') {
                    println!("{}", display);
                }
            }
            return;
        }
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Error spawning fzf: {}", e)));
            std::process::exit(1);
        }
    };

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(fzf_input.as_bytes());
    }

    let sel_out = match child.wait_with_output() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Error running fzf: {}", e)));
            std::process::exit(1);
        }
    };

    if !sel_out.status.success() {
        return;
    }

    let selected = String::from_utf8_lossy(&sel_out.stdout);
    let session_target = selected.trim_end_matches(['\r', '\n']).split('\t').next().unwrap_or("").trim();
    if session_target.is_empty() {
        return;
    }

    let attach_args: Vec<String> = if is_inside_tmux() {
        vec!["switch-client".into(), "-t".into(), session_target.to_string()]
    } else if control_mode {
        vec!["-CC".into(), "attach-session".into(), "-t".into(), session_target.to_string()]
    } else {
        vec!["attach-session".into(), "-t".into(), session_target.to_string()]
    };

    exec_tmux(&attach_args);
}

fn exec_tmux(tmux_args: &[String]) {
    let status = Command::new("tmux").args(tmux_args).stdin(Stdio::inherit()).stdout(Stdio::inherit()).stderr(Stdio::inherit()).status();

    match status {
        Ok(s) => {
            if !s.success() {
                std::process::exit(s.code().unwrap_or(1));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("{}", color::bold_red("Error: tmux is not installed. Install it with: sq prereq --install tmux"));
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Error executing tmux: {}", e)));
            std::process::exit(1);
        }
    }
}

fn print_shortcuts() {
    let groups: &[(&str, &[(&str, &str)])] = &[
        (
            "sessions",
            &[
                ("Ctrl+b d", "detach from current session (leave running)"),
                ("Ctrl+b s", "list and switch sessions interactively"),
                ("Ctrl+b $", "rename current session"),
                ("Ctrl+b ( / )", "switch to previous / next session"),
            ],
        ),
        (
            "windows (tabs)",
            &[
                ("Ctrl+b c", "create a new window"),
                ("Ctrl+b ,", "rename current window"),
                ("Ctrl+b &", "close current window (with confirmation)"),
                ("Ctrl+b n / p", "move to next / previous window"),
                ("Ctrl+b 0..9", "switch directly to window number 0–9"),
                ("Ctrl+b w", "list and select windows interactively"),
            ],
        ),
        (
            "panes (splits)",
            &[
                ("Ctrl+b \"", "split pane horizontally (top / bottom)"),
                ("Ctrl+b %", "split pane vertically (left / right)"),
                ("Ctrl+b Arrow", "move focus to pane in arrow direction"),
                ("Ctrl+b o", "cycle focus to next pane"),
                ("Ctrl+b q", "flash pane numbers (press digit to jump)"),
                ("Ctrl+b z", "toggle fullscreen zoom on current pane"),
                ("Ctrl+b x", "close current pane (with confirmation)"),
                ("Ctrl+b Space", "cycle through preset pane layouts"),
                ("Ctrl+b { / }", "swap current pane with previous / next"),
                ("Ctrl+b Alt+Arrow", "resize current pane (or Ctrl+b Ctrl+Arrow)"),
            ],
        ),
        (
            "copy mode & scrolling",
            &[
                ("Ctrl+b [", "enter scroll / copy mode (press q to exit)"),
                ("PageUp / PageDown", "scroll up / down while in copy mode"),
                ("Space / Enter", "start selection / copy selection (vi mode)"),
                ("Ctrl+b ]", "paste most recently copied buffer"),
            ],
        ),
        (
            "command & misc",
            &[
                ("Ctrl+b :", "open tmux command prompt"),
                ("Ctrl+b ?", "show all active tmux key bindings"),
                ("Ctrl+b t", "display clock in current pane (press q to close)"),
            ],
        ),
    ];

    let max_key = groups.iter().flat_map(|(_, items)| items.iter()).map(|(k, _)| k.len()).max().unwrap_or(16);

    let mut lines: Vec<String> = Vec::new();
    lines.push(format!("{} {}", color::bold_green("tmux keyboard shortcuts"), color::gray("(default prefix: Ctrl+b)")));

    for (title, items) in groups {
        lines.push(String::new());
        lines.push(color::yellow(title));
        for (key, desc) in *items {
            let pad = " ".repeat(max_key - key.len() + 3);
            lines.push(format!("  {}{}{}", color::cyan(key), pad, desc));
        }
    }

    util::print(lines.join("\n"));
}

fn print_help() {
    let shortcuts = color::bold_green("shortcuts:");
    let passthrough = color::bold_green("pass-through:");
    util::print(format!(
        r#"
info : manage tmux sessions, splits, and panes with ergonomic shortcuts
usage: sq tmux <shortcut | tmux-args...>

{shortcuts}
  ls [-CC]             interactively pick a tmux session with fzf and attach/switch
  -s, --shortcuts      show tmux keyboard shortcut cheatsheet (Ctrl+b ...)
  ++<session>          create or attach to session in control mode (-CC)
  +<session>           create or attach to session
  -<session>           kill specific session by exact name (2+ chars)
  .                    detach from current session (leave running)
  -, --kill            terminate (kill) current session
  --split-b, --sb      split new pane to bottom
  --split-t, --st      split new pane to top
  --split-l, --sl      split new pane to left
  --split-r, --sr      split new pane to right
  --w<num>             resize current pane width to <num>% (e.g. sq tmux --w30)
  --h<num>             resize current pane height to <num>% (e.g. sq tmux --h30)

{passthrough}
  any other arguments (e.g. 'sq tmux list-windows') are forwarded directly to 'tmux'"#
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| v.to_string()).collect()
    }

    #[test]
    fn test_resolve_tmux_shortcuts() {
        assert_eq!(resolve_tmux_action(&[]), TmuxAction::Help);
        assert_eq!(resolve_tmux_action(&s(&["--help"])), TmuxAction::Help);
        assert_eq!(resolve_tmux_action(&s(&["+"])), TmuxAction::Help);
        assert_eq!(resolve_tmux_action(&s(&["++"])), TmuxAction::Help);
        assert_eq!(resolve_tmux_action(&s(&["-s"])), TmuxAction::Shortcuts);
        assert_eq!(resolve_tmux_action(&s(&["--shortcuts"])), TmuxAction::Shortcuts);
        assert_eq!(resolve_tmux_action(&s(&["ls"])), TmuxAction::ListInteractive { control_mode: false });
        assert_eq!(resolve_tmux_action(&s(&["ls", "-CC"])), TmuxAction::ListInteractive { control_mode: true });
        assert_eq!(
            resolve_tmux_action(&s(&["++work"])),
            TmuxAction::CreateOrAttach { session: "work".into(), control_mode: true, extra_args: vec![] }
        );
        assert_eq!(
            resolve_tmux_action(&s(&["+dev"])),
            TmuxAction::CreateOrAttach { session: "dev".into(), control_mode: false, extra_args: vec![] }
        );
        assert_eq!(
            resolve_tmux_action(&s(&["-dev"])),
            TmuxAction::Exec { tmux_args: s(&["kill-session", "-t", "=dev"]), require_inside_tmux: false }
        );
        // a session can also be called like a flag with its value, but only when nothing follows
        assert!(may_be_a_session(&s(&["-frontend"])) && may_be_a_session(&s(&["-Staging"])));
        for other in [&["-dev"][..], &["-f"], &["-CC"], &["-Lmysock", "new", "-s", "x"], &["ls"], &[]] {
            assert!(!may_be_a_session(&s(other)), "{:?}", other);
        }
        // Standard tmux flags like -CC / -Lmysock must NOT be hijacked as kill-session
        assert_eq!(resolve_tmux_action(&s(&["-CC"])), TmuxAction::Exec { tmux_args: s(&["-CC"]), require_inside_tmux: false });
        assert_eq!(resolve_tmux_action(&s(&["-Lmysock"])), TmuxAction::Exec { tmux_args: s(&["-Lmysock"]), require_inside_tmux: false });
        // Non-ASCII `--é` must never panic
        assert_eq!(resolve_tmux_action(&s(&["--é"])), TmuxAction::Exec { tmux_args: s(&["--é"]), require_inside_tmux: false });
        assert_eq!(resolve_tmux_action(&s(&["."])), TmuxAction::Exec { tmux_args: s(&["detach-client"]), require_inside_tmux: true });
        assert_eq!(resolve_tmux_action(&s(&["-"])), TmuxAction::Exec { tmux_args: s(&["kill-session"]), require_inside_tmux: true });
        assert_eq!(resolve_tmux_action(&s(&["--kill"])), TmuxAction::Exec { tmux_args: s(&["kill-session"]), require_inside_tmux: true });
        assert_eq!(
            resolve_tmux_action(&s(&["--kill", "-t", "other"])),
            TmuxAction::Exec { tmux_args: s(&["kill-session", "-t", "other"]), require_inside_tmux: false }
        );
        assert_eq!(
            resolve_tmux_action(&s(&["--sb"])),
            TmuxAction::Exec { tmux_args: s(&["split-window", "-v"]), require_inside_tmux: true }
        );
        assert_eq!(
            resolve_tmux_action(&s(&["--split-t"])),
            TmuxAction::Exec { tmux_args: s(&["split-window", "-v", "-b"]), require_inside_tmux: true }
        );
        assert_eq!(
            resolve_tmux_action(&s(&["--sl"])),
            TmuxAction::Exec { tmux_args: s(&["split-window", "-h", "-b"]), require_inside_tmux: true }
        );
        assert_eq!(
            resolve_tmux_action(&s(&["--split-r"])),
            TmuxAction::Exec { tmux_args: s(&["split-window", "-h"]), require_inside_tmux: true }
        );
        assert_eq!(
            resolve_tmux_action(&s(&["--w30"])),
            TmuxAction::Exec { tmux_args: s(&["resize-pane", "-x", "30%"]), require_inside_tmux: true }
        );
        assert_eq!(
            resolve_tmux_action(&s(&["--h70"])),
            TmuxAction::Exec { tmux_args: s(&["resize-pane", "-y", "70%"]), require_inside_tmux: true }
        );
        assert_eq!(resolve_tmux_action(&s(&["-V"])), TmuxAction::Exec { tmux_args: s(&["-V"]), require_inside_tmux: false });
    }

    #[test]
    fn test_parse_sessions() {
        let sample = "$0\t3\t1\twork\n$1\t1\t0\tdev\n";
        let parsed = parse_sessions(sample);
        assert_eq!(
            parsed,
            vec![
                TmuxSession { id: "$0".to_string(), name: "work".to_string(), windows: 3, attached: true },
                TmuxSession { id: "$1".to_string(), name: "dev".to_string(), windows: 1, attached: false },
            ]
        );
    }

    #[test]
    fn test_list_sessions_without_a_locale() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::temp::TempDir::new().unwrap();
        let tmux = dir.path().join("tmux");
        let list = |script: &str| {
            std::fs::write(&tmux, format!("#!/bin/sh\n{}\n", script)).unwrap();
            std::fs::set_permissions(&tmux, std::fs::Permissions::from_mode(0o755)).unwrap();
            list_sessions(&tmux.to_string_lossy())
        };
        // what tmux prints where LANG is not set: tabs and accents only with -u
        let real = r"if [ $1 = -u ]; then printf '$0\t3\t1\tcafé\n'; else printf '$0_3_1_caf_\n'; fi";
        assert_eq!(list(real), Ok(vec![TmuxSession { id: "$0".to_string(), name: "café".to_string(), windows: 3, attached: true }]));
        assert_eq!(list("echo 'no server running on /tmp/tmux-0/default' >&2; exit 1"), Ok(vec![]));
        assert_eq!(list("echo 'error connecting to /tmp/tmux-0/default (No such file or directory)' >&2; exit 1"), Ok(vec![]));
        assert!(list("echo 'error connecting to /tmp/tmux-0/default (Permission denied)' >&2; exit 1").unwrap_err().contains("denied"));
        assert_eq!(list("echo 'lost server' >&2; exit 1"), Err("lost server".to_string()));
        // an answer sq can't read is an error, not "no sessions"
        assert!(list("echo '$0_3_1_work'").unwrap_err().contains("$0_3_1_work"));
        assert!(list_sessions("/nonexistent/tmux").unwrap_err().contains("not installed"));
    }
}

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
    Exec { tmux_args: Vec<String>, require_inside_tmux: bool },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TmuxSession {
    name: String,
    windows: usize,
    attached: bool,
}

pub fn run(args: &[String]) {
    match resolve_tmux_action(args) {
        TmuxAction::Help => print_help(),
        TmuxAction::Shortcuts => print_shortcuts(),
        TmuxAction::ListInteractive { control_mode } => run_interactive_ls(control_mode),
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

    // ++{session_name} -> create or attach in control mode (-CC)
    if let Some(session) = first.strip_prefix("++")
        && !session.is_empty()
    {
        let mut out = vec!["-CC".into(), "new-session".into(), "-A".into(), "-s".into(), session.to_string()];
        out.extend_from_slice(rest);
        return TmuxAction::Exec { tmux_args: out, require_inside_tmux: false };
    }

    // +{session_name} -> create or attach
    if let Some(session) = first.strip_prefix('+')
        && !session.is_empty()
    {
        let mut out = vec!["new-session".into(), "-A".into(), "-s".into(), session.to_string()];
        out.extend_from_slice(rest);
        return TmuxAction::Exec { tmux_args: out, require_inside_tmux: false };
    }

    // . -> detach from current session
    if first == "." {
        return TmuxAction::Exec { tmux_args: vec!["detach-client".into()], require_inside_tmux: true };
    }

    // - or --kill -> kill current session
    if first == "-" || first == "--kill" {
        return TmuxAction::Exec { tmux_args: vec!["kill-session".into()], require_inside_tmux: true };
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

    // --w{num} or --h{num} -> resize pane percentage
    if let Some(flag) = first.strip_prefix("--")
        && flag.len() >= 2
    {
        let axis = flag.as_bytes()[0] as char;
        let pct = &flag[1..];
        if (axis == 'w' || axis == 'h') && pct.chars().all(|c| c.is_ascii_digit()) {
            let dim_flag = if axis == 'w' { "-x" } else { "-y" };
            let mut out = vec!["resize-pane".into(), dim_flag.into(), format!("{}%", pct)];
            out.extend_from_slice(rest);
            return TmuxAction::Exec { tmux_args: out, require_inside_tmux: true };
        }
    }

    // -{session_name} (2+ chars after '-', and not starting with '--') -> kill specific session
    if let Some(session) = first.strip_prefix('-')
        && !first.starts_with("--")
        && session.len() >= 2
    {
        let mut out = vec!["kill-session".into(), "-t".into(), session.to_string()];
        out.extend_from_slice(rest);
        return TmuxAction::Exec { tmux_args: out, require_inside_tmux: false };
    }

    // Fallback: pass through directly to tmux
    TmuxAction::Exec { tmux_args: args.to_vec(), require_inside_tmux: false }
}

fn parse_sessions(output: &str) -> Vec<TmuxSession> {
    output
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return None;
            }
            let mut cols = trimmed.split('\t');
            let name = cols.next()?.trim().to_string();
            if name.is_empty() {
                return None;
            }
            let windows = cols.next().and_then(|w| w.trim().parse::<usize>().ok()).unwrap_or(1);
            let attached = cols.next().and_then(|a| a.trim().parse::<usize>().ok()).unwrap_or(0) > 0;
            Some(TmuxSession { name, windows, attached })
        })
        .collect()
}

fn format_sessions_for_fzf(sessions: &[TmuxSession]) -> String {
    let max_name = sessions.iter().map(|s| s.name.len()).max().unwrap_or(8);
    let mut out = String::new();
    for s in sessions {
        let pad = " ".repeat(max_name - s.name.len() + 3);
        let win_label = if s.windows == 1 { "1 window ".to_string() } else { format!("{} windows", s.windows) };
        let status = if s.attached { color::green("(attached)") } else { color::gray("(detached)") };
        out.push_str(&format!("{}\t\x1b[97m{}\x1b[0m{}{}  {}\n", s.name, s.name, pad, color::cyan(&win_label), status));
    }
    out
}

fn run_interactive_ls(control_mode: bool) {
    let output =
        match Command::new("tmux").args(["list-sessions", "-F", "#{session_name}\t#{session_windows}\t#{session_attached}"]).output() {
            Ok(o) => o,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                eprintln!("{}", color::bold_red("Error: tmux is not installed. Run 'sq prereq' for install instructions."));
                std::process::exit(1);
            }
            Err(e) => {
                eprintln!("{}", color::bold_red(&format!("Error running tmux: {}", e)));
                std::process::exit(1);
            }
        };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let lower = stderr.to_lowercase();
        if lower.contains("no server running") || lower.contains("failed to connect to server") || lower.contains("no sessions") {
            println!("{}", color::yellow("no active tmux sessions"));
            return;
        }
        eprintln!("{}", color::bold_red(stderr.trim()));
        std::process::exit(1);
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let sessions = parse_sessions(&stdout);
    if sessions.is_empty() {
        println!("{}", color::yellow("no active tmux sessions"));
        return;
    }

    let fzf_input = format_sessions_for_fzf(&sessions);

    let mut cmd = Command::new("fzf");
    cmd.arg("--ansi")
        .arg("--no-sort")
        .arg("--layout=reverse")
        .arg("--height=~50%")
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
    let session_name = selected.trim_end_matches(['\r', '\n']).split('\t').next().unwrap_or("").trim();
    if session_name.is_empty() {
        return;
    }

    let attach_args: Vec<String> = if is_inside_tmux() {
        vec!["switch-client".into(), "-t".into(), session_name.to_string()]
    } else if control_mode {
        vec!["-CC".into(), "attach-session".into(), "-t".into(), session_name.to_string()]
    } else {
        vec!["attach-session".into(), "-t".into(), session_name.to_string()]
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
            eprintln!("{}", color::bold_red("Error: tmux is not installed. Run 'sq prereq' for install instructions."));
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
  -<session>           kill specific session by name (2+ chars)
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
        assert_eq!(resolve_tmux_action(&s(&["-s"])), TmuxAction::Shortcuts);
        assert_eq!(resolve_tmux_action(&s(&["--shortcuts"])), TmuxAction::Shortcuts);
        assert_eq!(resolve_tmux_action(&s(&["ls"])), TmuxAction::ListInteractive { control_mode: false });
        assert_eq!(resolve_tmux_action(&s(&["ls", "-CC"])), TmuxAction::ListInteractive { control_mode: true });
        assert_eq!(
            resolve_tmux_action(&s(&["++work"])),
            TmuxAction::Exec { tmux_args: s(&["-CC", "new-session", "-A", "-s", "work"]), require_inside_tmux: false }
        );
        assert_eq!(
            resolve_tmux_action(&s(&["+dev"])),
            TmuxAction::Exec { tmux_args: s(&["new-session", "-A", "-s", "dev"]), require_inside_tmux: false }
        );
        assert_eq!(
            resolve_tmux_action(&s(&["-dev"])),
            TmuxAction::Exec { tmux_args: s(&["kill-session", "-t", "dev"]), require_inside_tmux: false }
        );
        assert_eq!(resolve_tmux_action(&s(&["."])), TmuxAction::Exec { tmux_args: s(&["detach-client"]), require_inside_tmux: true });
        assert_eq!(resolve_tmux_action(&s(&["-"])), TmuxAction::Exec { tmux_args: s(&["kill-session"]), require_inside_tmux: true });
        assert_eq!(resolve_tmux_action(&s(&["--kill"])), TmuxAction::Exec { tmux_args: s(&["kill-session"]), require_inside_tmux: true });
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
        let sample = "work\t3\t1\ndev\t1\t0\n";
        let parsed = parse_sessions(sample);
        assert_eq!(
            parsed,
            vec![
                TmuxSession { name: "work".to_string(), windows: 3, attached: true },
                TmuxSession { name: "dev".to_string(), windows: 1, attached: false },
            ]
        );
    }
}

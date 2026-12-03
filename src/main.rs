/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (andypangaribuan@treasury.id)
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

mod cli;
mod color;
mod util;

use std::io::Write;
use std::process::{Command, Stdio};

const VERSION: &str = "2.1.21";

const COMMAND_GROUPS: &[(&str, &[(&str, &str)])] = &[
    (
        "git",
        &[
            ("gitz", "fetch remote and show rich git status & commit sync info"),
            ("gitd", "print full, clean colorized git diff with line numbers"),
            ("gits", "secret-checked commit all changes and push with retries"),
            ("gitp", "pull remote commits with rebase, autostash & retries"),
            ("gitr", "hard reset local git repo to upstream (with confirmation)"),
            ("gitb", "interactively switch git branch with fzf"),
            ("gitl", "show compact visual git commit graph log"),
            ("git-account", "manage encrypted git personal access tokens (ls/add/edit/rm)"),
            ("git-clone", "clone HTTP(S) repo using a stored encrypted git account"),
            ("git-edit", "edit username or personal access token of a git account"),
            ("git-resolve", "refresh expired personal access token on the current repo"),
        ],
    ),
    (
        "ssh & tunnels",
        &[
            ("ssh", "interactively select and connect to an SSH host"),
            ("ssh-tunnel", "open a foreground auto-retrying SSH port-forward tunnel"),
            ("tunnel", "manage background ssh, gcloud & cloud-sql tunnels (TUI)"),
        ],
    ),
    (
        "containers & kubernetes",
        &[
            ("docker", "formatted docker ps, images & compose cli"),
            ("kube", "kubernetes pods viewer, templating, secret diff & ops"),
            ("y-secret", "scan & encrypt unencrypted .secret.yml files"),
        ],
    ),
    (
        "utilities",
        &[
            ("ls", "show files and directories in a colorized tree list"),
            ("tmux", "manage tmux sessions, splits & panes with shortcuts"),
            ("choose", "interactive fuzzy item selector with fzf"),
            ("taskfile", "parse and execute .taskfile tasks"),
            ("prereq", "check & show third-party CLI install guide for this OS"),
        ],
    ),
];

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.is_empty() {
        print_help();
        return;
    }

    match args[0].as_str() {
        "-i" | "--interactive" => run_interactive(),
        "_filter-cmd" => {
            let query = args.get(1..).map(|s| s.join(" ")).unwrap_or_default();
            print!("{}", render_interactive_commands(&query));
        }
        cmd => dispatch_command(cmd, &args[1..]),
    }
}

fn dispatch_command(cmd: &str, args: &[String]) {
    match cmd {
        "choose" => cli::choose::run(args),
        "docker" => cli::docker::run(args),
        "git-account" => cli::git_account::run_git_account(args),
        "git-clone" => cli::git_account::run_git_clone(args),
        "git-edit" => cli::git_account::run_git_edit(args),
        "git-resolve" => cli::git_account::run_git_resolve(args),
        "gitb" => cli::git::run_gitb(args),
        "gitd" => cli::git::run_gitd(args),
        "gitl" => cli::git::run_gitl(args),
        "gitp" => cli::git::run_gitp(args),
        "gitr" => cli::git::run_gitr(args),
        "gits" => cli::git::run_gits(args),
        "gitz" => cli::git::run_gitz(args),
        "kube" => cli::kube::run(args),
        "ls" => cli::ls::run(args),
        "prereq" => cli::prereq::run(args),
        "ssh" => cli::ssh::run(args),
        "ssh-tunnel" => cli::ssh_tunnel::run(args),
        "taskfile" => cli::taskfile::run(args),
        "tmux" => cli::tmux::run(args),
        "tunnel" => cli::tunnel::run(args),
        "y-secret" => cli::y_secret::run(args),
        "version" | "--version" | "-v" => println!("{}", VERSION),
        "--help" | "-h" | "help" => print_help(),
        _ => print_help(),
    }
}

fn run_interactive() {
    let initial_output = render_interactive_commands("");
    let exe_path = std::env::current_exe().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|_| "sq".to_string());
    let reload_cmd = format!("'{}' _filter-cmd {{q}}", exe_path.replace('\'', "'\\''"));

    let mut cmd = Command::new("fzf");
    cmd.arg("--ansi")
        .arg("--disabled")
        .arg("--no-sort")
        .arg("--layout=reverse")
        .arg("--height=~80%")
        .arg("--highlight-line")
        .arg("--prompt=sq: ")
        .arg("--delimiter=\t")
        .arg("--with-nth=2")
        .arg("--bind")
        .arg(format!("change:reload:{}", reload_cmd))
        .arg("--bind")
        .arg("load:pos(2)")
        .arg("--bind")
        .arg("down:down+transform:case {1} in S) echo down+down ;; H) echo down ;; esac")
        .arg("--bind")
        .arg("ctrl-n:down+transform:case {1} in S) echo down+down ;; H) echo down ;; esac")
        .arg("--bind")
        .arg("ctrl-j:down+transform:case {1} in S) echo down+down ;; H) echo down ;; esac")
        .arg("--bind")
        .arg("up:up+transform:case {1} in H) [ \"$FZF_POS\" -eq 1 ] && echo down || echo up+up ;; S) echo up ;; esac")
        .arg("--bind")
        .arg("ctrl-p:up+transform:case {1} in H) [ \"$FZF_POS\" -eq 1 ] && echo down || echo up+up ;; S) echo up ;; esac")
        .arg("--bind")
        .arg("ctrl-k:up+transform:case {1} in H) [ \"$FZF_POS\" -eq 1 ] && echo down || echo up+up ;; S) echo up ;; esac")
        .arg("--bind")
        .arg("enter:transform:[ {1} = I ] && echo accept")
        .arg("--bind")
        .arg("double-click:transform:[ {1} = I ] && echo accept")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("{}", color::bold_red("Error: fzf is not installed. Run 'sq prereq' for install instructions."));
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Error spawning fzf: {}", e)));
            std::process::exit(1);
        }
    };

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(initial_output.as_bytes());
    }

    let output = match child.wait_with_output() {
        Ok(out) => out,
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Error running fzf: {}", e)));
            std::process::exit(1);
        }
    };

    if !output.status.success() {
        return;
    }

    let stdout_str = String::from_utf8_lossy(&output.stdout);
    let selected_line = stdout_str.trim_end_matches(['\r', '\n']);
    let mut parts = selected_line.split('\t');
    let kind = parts.next().unwrap_or("");
    let _display = parts.next();
    let selected_cmd = parts.next().unwrap_or("").trim();

    if kind == "I" && !selected_cmd.is_empty() {
        dispatch_command(selected_cmd, &[]);
    }
}

fn fuzzy_match(hay: &str, needle: &str) -> bool {
    if needle.is_empty() || hay.contains(needle) {
        return true;
    }
    let mut hay_chars = hay.chars();
    for nc in needle.chars() {
        if !hay_chars.any(|hc| hc == nc) {
            return false;
        }
    }
    true
}

fn render_interactive_commands(query: &str) -> String {
    let q_lower = query.to_lowercase();
    let terms: Vec<&str> = q_lower.split_whitespace().collect();
    let max_len = COMMAND_GROUPS.iter().flat_map(|(_, cmds)| cmds.iter()).map(|(name, _)| name.len()).max().unwrap_or(10);

    let mut out = String::new();
    let mut has_prev_group = false;

    for (title, cmds) in COMMAND_GROUPS {
        let matched: Vec<(&str, &str)> = cmds
            .iter()
            .copied()
            .filter(|(name, desc)| {
                let title_name = format!("{} {}", title, name).to_lowercase();
                let desc_lower = desc.to_lowercase();
                terms.iter().all(|t| fuzzy_match(&title_name, t) || desc_lower.contains(t))
            })
            .collect();

        if matched.is_empty() {
            continue;
        }

        if has_prev_group {
            out.push_str("S\t \t\n");
        }
        has_prev_group = true;

        out.push_str(&format!("H\t\x1b[1;96m{}\x1b[0m \x1b[90m({})\x1b[0m\t\n", title, matched.len()));
        for (name, desc) in matched {
            let pad = " ".repeat(max_len - name.len() + 3);
            out.push_str(&format!("I\t  \x1b[97m{}\x1b[0m{}\x1b[37m{}\x1b[0m\t{}\n", name, pad, desc, name));
        }
    }

    out
}

fn print_help() {
    let max_len = COMMAND_GROUPS.iter().flat_map(|(_, cmds)| cmds.iter()).map(|(name, _)| name.len()).max().unwrap_or(10);

    let mut lines: Vec<String> = Vec::new();
    lines.push(format!(
        "{} {} {}",
        color::bold_green("sq"),
        color::gray(&format!("v{}", VERSION)),
        color::gray("— developer & devops cli toolkit")
    ));
    lines.push(format!("{} {}", color::yellow("usage:"), "sq <command> [options]"));

    for (title, cmds) in COMMAND_GROUPS {
        lines.push(String::new());
        lines.push(format!("{} {}", color::bold_green(title), color::gray(&format!("({})", cmds.len()))));
        for (name, desc) in *cmds {
            let pad = " ".repeat(max_len - name.len() + 3);
            lines.push(format!("  {}{}{}", color::cyan(name), pad, desc));
        }
    }

    lines.push(String::new());
    lines.push(format!(
        "{} {}  {}  {} {}  {}  {} {}",
        color::gray("help:"),
        color::yellow("sq <command> --help"),
        color::gray("·"),
        color::gray("interactive:"),
        color::yellow("sq -i"),
        color::gray("·"),
        color::gray("version:"),
        color::yellow("sq -v")
    ));

    util::print(lines.join("\n"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_render_interactive_commands_groups_and_separators() {
        let full = render_interactive_commands("");
        let lines: Vec<&str> = full.lines().collect();
        // 4 headers + 3 separators + 22 commands = 29 lines
        assert_eq!(lines.len(), 29);
        assert!(lines[0].starts_with("H\t") && lines[0].contains("git"));
        assert!(lines[1].starts_with("I\t") && lines[1].ends_with("\tgitz"));
        assert_eq!(lines[12], "S\t \t");
        assert!(lines[13].starts_with("H\t") && lines[13].contains("ssh & tunnels"));
    }

    #[test]
    fn test_render_interactive_commands_filters_by_query() {
        let filtered = render_interactive_commands("tunnel");
        let lines: Vec<&str> = filtered.lines().collect();
        assert!(lines[0].starts_with("H\t") && lines[0].contains("ssh & tunnels"));
        assert!(lines.iter().any(|l| l.ends_with("\tssh-tunnel")));
        assert!(lines.iter().any(|l| l.ends_with("\ttunnel")));
        assert!(!lines.iter().any(|l| l.ends_with("\tgitz")));
        assert!(!lines.iter().any(|l| l.ends_with("\tkube")));
    }
}

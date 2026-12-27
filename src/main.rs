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
mod temp;
mod util;

const VERSION: &str = "2.1.36";

const COMMAND_GROUPS: &[(&str, &[(&str, &str)])] = &[
    ("git", &[("git", "interactive git workflow (-z/-d/-s/-p/-r/-b/-l) & encrypted PAT manager")]),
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
            ("docker", "formatted docker ps, images, compose & single-use ghcr push"),
            ("kube", "kubernetes pods viewer, templating, secret diff & ops"),
            ("y-secret", "scan & encrypt unencrypted .secret.yml files"),
        ],
    ),
    (
        "utilities",
        &[
            ("ls", "show files and directories in a colorized tree list"),
            ("port", "show listening ports (local & public) and the process behind each"),
            ("tmux", "manage tmux sessions, splits & panes with shortcuts"),
            ("choose", "interactive fuzzy item selector with fzf"),
            ("taskfile", "parse and execute .taskfile tasks"),
            ("prereq", "check & install the third-party CLIs sq uses (fzf, kubectl, …)"),
            ("linux", "review & update a linux host / VPS: ssh, firewall, updates, disk, …"),
            ("update", "update sq itself to the latest GitHub release"),
        ],
    ),
];

/// `sq … | head` closes the pipe early, which makes `println!` panic. Leave quietly instead, with the exit code a
/// shell shows for SIGPIPE. (Restoring the signal's default action would also kill sq when a command it feeds, such
/// as a root write, ends early.)
fn exit_quietly_on_closed_pipe() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let msg = info.payload().downcast_ref::<String>().map(String::as_str).unwrap_or("");
        if msg.starts_with("failed printing to std") && msg.contains("Broken pipe") {
            std::process::exit(141);
        }
        default_hook(info);
    }));
}

/// The arguments as text. A name that is not UTF-8 can't be handed on as it is: better an error than work on another file.
fn read_args() -> Vec<String> {
    let text = |(i, arg): (usize, std::ffi::OsString)| {
        arg.into_string().unwrap_or_else(|raw| {
            eprintln!("{} argument {} is not valid UTF-8: {:?}", color::bold_red("error:"), i + 1, raw);
            std::process::exit(1);
        })
    };
    std::env::args_os().skip(1).enumerate().map(text).collect()
}

fn main() {
    exit_quietly_on_closed_pipe();
    let args = read_args();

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
        "_choose-filter" => cli::choose::filter_cmd(&args[1..]),
        cmd => dispatch_command(cmd, &args[1..]),
    }
}

fn dispatch_command(cmd: &str, args: &[String]) {
    match cmd {
        "choose" => cli::choose::run(args),
        "docker" => cli::docker::run(args),
        "git" => cli::git::run(args),
        // Hidden compatibility bridge for repos cloned earlier with `sq git-account _credential` in .git/config
        "git-account" if args.first().is_some_and(|a| a == "_credential") => cli::git_account::run_git_account(args),
        "kube" => cli::kube::run(args),
        "linux" => cli::linux::run(args),
        "ls" => cli::ls::run(args),
        "port" => cli::port::run(args),
        "prereq" => cli::prereq::run(args),
        "ssh" => cli::ssh::run(args),
        "ssh-tunnel" => cli::ssh_tunnel::run(args),
        "taskfile" => cli::taskfile::run(args),
        "tmux" => cli::tmux::run(args),
        "tunnel" => cli::tunnel::run(args),
        "update" => cli::update::run(args, VERSION),
        "y-secret" => cli::y_secret::run(args),
        "version" | "--version" | "-v" => println!("{}", VERSION),
        "--help" | "-h" | "help" => print_help(),
        other => unknown_command(other),
    }
}

/// A typo in a script must not look like success.
fn unknown_command(cmd: &str) -> ! {
    eprintln!("{} unknown command: {}", color::bold_red("error:"), cmd);
    let names = COMMAND_GROUPS.iter().flat_map(|(_, cmds)| cmds.iter()).map(|(name, _)| *name);
    if let Some(name) = util::closest_word(cmd, names) {
        eprintln!("  did you mean {}?", color::yellow(&format!("sq {}", name)));
    }
    eprintln!("  see {}", color::yellow("sq --help"));
    std::process::exit(1);
}

fn run_interactive() {
    let exe_path = std::env::current_exe().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|_| "sq".to_string());
    let selected = cli::menu::select(&render_interactive_commands(""), "sq: ", "\"$SQ_BIN\" _filter-cmd {q}", &[("SQ_BIN", exe_path)]);
    if let Some(cmd) = selected {
        dispatch_command(&cmd, &[]);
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

    let groups: Vec<cli::menu::Group> = COMMAND_GROUPS
        .iter()
        .map(|(title, cmds)| cli::menu::Group {
            title: Some(title.to_string()),
            blocks: vec![
                cmds.iter()
                    .map(|(name, desc)| cli::menu::Item {
                        key: name.to_string(),
                        rest: format!("{}{}", " ".repeat(max_len - name.len() + 3), desc),
                    })
                    .collect(),
            ],
        })
        .collect();
    let keep = |title: Option<&str>, item: &cli::menu::Item| {
        let title_name = format!("{} {}", title.unwrap_or(""), item.key).to_lowercase();
        let desc_lower = item.rest.trim().to_lowercase();
        terms.iter().all(|t| fuzzy_match(&title_name, t) || desc_lower.contains(t))
    };
    cli::menu::render(&groups, &keep, &[])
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

    fn key_of(line: &str) -> &str {
        line.split('\t').nth(3).unwrap_or("")
    }

    #[test]
    fn test_render_interactive_commands_groups_and_separators() {
        let full = render_interactive_commands("");
        let lines: Vec<&str> = full.lines().collect();
        // 4 headers + 3 separators + 15 commands = 22 lines
        assert_eq!(lines.len(), 22);
        assert!(lines[0].starts_with("H\t") && lines[0].contains("git"));
        assert!(lines[1].starts_with("I\t") && key_of(lines[1]) == "git");
        // separator: moving down skips it and the next header, moving up returns to the item above
        assert_eq!(lines[2], "S\tdown+down\tup\t\t ");
        assert!(lines[3].starts_with("H\t") && lines[3].contains("ssh & tunnels"));
    }

    #[test]
    fn test_render_interactive_commands_filters_by_query() {
        let filtered = render_interactive_commands("tunnel");
        let lines: Vec<&str> = filtered.lines().collect();
        assert!(lines[0].starts_with("H\t") && lines[0].contains("ssh & tunnels"));
        assert!(lines.iter().any(|l| key_of(l) == "ssh-tunnel"));
        assert!(lines.iter().any(|l| key_of(l) == "tunnel"));
        assert!(!lines.iter().any(|l| key_of(l) == "git"));
        assert!(!lines.iter().any(|l| key_of(l) == "kube"));
    }
}

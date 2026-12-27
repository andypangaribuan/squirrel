/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

use crate::cli::git_account;
use crate::{color, util};
use std::collections::HashSet;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

mod reset;
mod save;
mod secrets;
mod select;
mod status;

pub use status::show as show_path;
use status::{Status, Unfinished, show};

const RETRY_MAX_ATTEMPTS: usize = 3;
const RETRY_DELAY_SECS: u64 = 1;
const DEFAULT_LOG_COUNT: usize = 20;
/// Git's id for a folder without files: what a branch without commits is compared with
const EMPTY_TREE: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

const GIT_MENU_GROUPS: &[(&str, &[(&str, &str)])] = &[
    (
        "workflow",
        &[
            ("-z", "fetch remote and show rich git status & commit sync info"),
            ("-d", "print full, clean colorized git diff with line numbers"),
            ("-s", "secret-checked commit all changes and push with retries"),
            ("-p", "pull remote commits with rebase, autostash & retries"),
            ("-r", "hard reset local git repo to upstream (with confirmation)"),
            ("-b", "interactively switch git branch with fzf"),
            ("-l", "show compact visual git commit graph log"),
        ],
    ),
    (
        "account & auth",
        &[
            ("account", "manage encrypted git personal access tokens (ls/add/edit/rm/lock)"),
            ("clone", "clone HTTP(S) repo using a stored encrypted git account"),
            ("edit", "edit username, display name, email, or PAT of a git account"),
            ("resolve", "refresh expired PAT / bind encrypted auth on the current repo"),
        ],
    ),
];

pub fn run(args: &[String]) {
    if args.is_empty() {
        run_interactive();
        return;
    }

    if args[0] == "_filter" {
        let query = args.get(1..).map(|s| s.join(" ")).unwrap_or_default();
        print!("{}", render_interactive_git(&query));
        return;
    }

    dispatch_git(args[0].as_str(), &args[1..]);
}

fn dispatch_git(cmd: &str, args: &[String]) {
    match cmd {
        "-z" => run_gitz(args),
        "-d" => run_gitd(args),
        "-s" => save::run_gits(args),
        "-p" => run_gitp(args),
        "-r" => reset::run_gitr(args),
        "-b" => run_gitb(args),
        "-l" => run_gitl(args),
        "account" => git_account::run_git_account(args),
        "clone" => git_account::run_git_clone(args),
        "edit" => git_account::run_git_edit(args),
        "resolve" => git_account::run_git_resolve(args),
        "-h" | "--help" | "help" => print_git_help(),
        unknown => {
            eprintln!("{}", color::bold_red(&format!("Unknown git command: {}", unknown)));
            print_git_help();
            std::process::exit(1);
        }
    }
}

fn run_interactive() {
    let initial_output = render_interactive_git("");
    let exe_path = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("sq"));

    let mut cmd = Command::new("fzf");
    cmd.env("SHELL", "/bin/sh")
        .env("SQ_BIN", &exe_path)
        .arg("--ansi")
        .arg("--disabled")
        .arg("--no-sort")
        .arg("--layout=reverse")
        .arg(format!("--height={}", crate::cli::menu::HEIGHT))
        .arg("--highlight-line")
        .arg("--prompt=git: ")
        .arg("--delimiter=\t")
        .arg("--with-nth=2")
        .arg("--bind")
        .arg("change:reload:\"$SQ_BIN\" git _filter {q}")
        .arg("--bind")
        .arg("load:pos(2)")
        .arg("--bind")
        .arg("down:down+transform:case {1} in S) echo down+down ;; H) echo down ;; esac")
        .arg("--bind")
        .arg("ctrl-n:down+transform:case {1} in S) echo down+down ;; H) echo down ;; esac")
        .arg("--bind")
        .arg("ctrl-j:down+transform:case {1} in S) echo down+down ;; H) echo down ;; esac")
        .arg("--bind")
        .arg("up:up+transform:case {1} in H) [ \"${FZF_POS:-0}\" -eq 1 ] && echo down || echo up+up ;; S) echo up ;; esac")
        .arg("--bind")
        .arg("ctrl-p:up+transform:case {1} in H) [ \"${FZF_POS:-0}\" -eq 1 ] && echo down || echo up+up ;; S) echo up ;; esac")
        .arg("--bind")
        .arg("ctrl-k:up+transform:case {1} in H) [ \"${FZF_POS:-0}\" -eq 1 ] && echo down || echo up+up ;; S) echo up ;; esac")
        .arg("--bind")
        .arg("enter:transform:[ {1} = I ] && echo accept")
        .arg("--bind")
        .arg("double-click:transform:[ {1} = I ] && echo accept")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            print_git_help();
            return;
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
        dispatch_git(selected_cmd, &[]);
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

fn render_interactive_git(query: &str) -> String {
    let q_lower = query.to_lowercase();
    let terms: Vec<&str> = q_lower.split_whitespace().collect();
    let max_len = GIT_MENU_GROUPS.iter().flat_map(|(_, cmds)| cmds.iter()).map(|(name, _)| name.len()).max().unwrap_or(8);

    let mut out = String::new();
    let mut has_prev_group = false;

    for (title, cmds) in GIT_MENU_GROUPS {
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

fn print_git_help() {
    let max_len = GIT_MENU_GROUPS.iter().flat_map(|(_, cmds)| cmds.iter()).map(|(name, _)| name.len()).max().unwrap_or(8);
    let mut lines: Vec<String> = Vec::new();
    lines.push(format!("{} {}", color::bold_green("sq git"), color::gray("— interactive git workflow & encrypted PAT manager")));
    lines.push(format!("{} {}", color::yellow("usage:"), "sq git [command] [options]"));
    lines.push(format!("{} {}", color::gray("interactive:"), color::yellow("sq git")));

    for (title, cmds) in GIT_MENU_GROUPS {
        lines.push(String::new());
        lines.push(format!("{} {}", color::bold_green(title), color::gray(&format!("({})", cmds.len()))));
        for (name, desc) in *cmds {
            let pad = " ".repeat(max_len - name.len() + 3);
            lines.push(format!("  {}{}{}", color::cyan(name), pad, desc));
        }
    }

    lines.push(String::new());
    lines.push(format!("{} {}", color::gray("subcommand help:"), color::yellow("sq git <command> --help")));
    util::print(lines.join("\n"));
}

pub fn run_gitz(args: &[String]) {
    let mut no_fetch = false;
    for arg in args {
        if arg == "-h" || arg == "--help" {
            print_gitz_help();
            return;
        } else if arg == "--no-fetch" {
            no_fetch = true;
        } else {
            reject_argument(arg, print_gitz_help);
        }
    }

    ensure_git_repo();

    let mut fetch_warning: Option<String> = None;
    if !no_fetch {
        let (ok, _out, err) = git_cmd(&["fetch", "--prune", "--quiet"]);
        if !ok {
            let safe_err = git_account::redact_url_creds_in_text(&err);
            let reason = safe_err.lines().next().unwrap_or("remote unreachable").trim().to_string();
            fetch_warning = Some(reason);
        }
    }

    let repo_name = get_repo_name();
    let branch = get_current_branch();
    let upstream = get_upstream_ref();
    let follows_local = upstream.is_some() && is_upstream_local();
    let remote_url = get_remote_url(upstream.as_deref().filter(|_| !follows_local));
    let git_user = get_git_identity();

    let mut lines: Vec<String> = Vec::new();
    lines.push(format!("{}  {}", color::bold_green(&repo_name), color::cyan(&format!("[{}]", branch))));
    if let Some(ref url) = remote_url {
        lines.push(format!("  {}", color::gray(url)));
    }
    match git_user {
        Some(identity) => lines.push(format!("  {}", color::gray(&identity))),
        None => lines.push(format!("  {}", color::yellow("⚠ git user.name / user.email not configured"))),
    }

    if let Some(ref warn) = fetch_warning {
        lines.push(format!("  {} {}", color::yellow("⚠ fetch failed:"), color::gray(warn)));
    }

    let mut ahead: usize = 0;
    let mut behind: usize = 0;

    if let Some(ref up) = upstream {
        let compared = get_ahead_behind(up);
        (ahead, behind) = compared.clone().unwrap_or_default();

        let sync_status = match compared {
            Ok((0, 0)) => color::green(&format!("✓ up to date with {}", up)),
            Ok((a, 0)) => color::yellow(&format!("↑ {} unpushed commit{} (ahead of {})", a, plural(a), up)),
            Ok((0, b)) => color::bold_red(&format!("↓ {} incoming commit{} (behind {})", b, plural(b), up)),
            Ok((a, b)) => color::bold_red(&format!("⇅ diverged from {} (↑ {} ahead, ↓ {} behind)", up, a, b)),
            Err(e) => color::yellow(&format!("⚠ cannot compare with {}: {}", up, e.lines().next().unwrap_or_default())),
        };
        lines.push(format!("  {}", sync_status));
        if follows_local {
            lines.push(format!("  {}", color::yellow(&format!("⚠ {} is a branch of this repository, not of a server", up))));
        }
    } else {
        lines.push(format!("  {}", color::yellow("⚠ no upstream tracking branch configured")));
    }
    for op in read_unfinished() {
        let (go_on, cancel) = op.commands();
        lines.push(format!("  {}", color::yellow(&format!("⚠ {} is not finished: '{}' or '{}'", op.name(), go_on, cancel))));
    }

    if ahead > 0
        && let Some(ref up) = upstream
    {
        let commits = get_commit_list(&format!("{}..HEAD", up), 15);
        if !commits.is_empty() {
            lines.push(String::new());
            lines.push(color::yellow(&format!("unpushed commits ({}):", ahead)));
            for (sha, rel, subj) in commits {
                lines.push(format!("  {}  {}  {}", color::yellow(&sha), color::gray(&format!("{:<14}", rel)), subj));
            }
        }
    }

    if behind > 0
        && let Some(ref up) = upstream
    {
        let commits = get_commit_list(&format!("HEAD..{}", up), 15);
        if !commits.is_empty() {
            lines.push(String::new());
            lines.push(color::bold_red(&format!("incoming commits on {} ({}):", up, behind)));
            for (sha, rel, subj) in commits {
                lines.push(format!("  {}  {}  {}", color::red(&sha), color::gray(&format!("{:<14}", rel)), subj));
            }
        }
    }

    lines.push(String::new());
    let changes = status::read().and_then(|status| {
        let untracked = status::group_untracked(&get_repo_root(), &status.untracked)?;
        Ok(render_status(&status, &untracked))
    });
    match changes {
        Ok(changes) => lines.extend(changes),
        Err(e) => {
            util::print(lines.join("\n"));
            fail(&format!("Error running git status: {}", e));
        }
    }

    let (_, stash_out, _) = git_cmd(&["stash", "list"]);
    let stash_count = stash_out.lines().filter(|l| !l.trim().is_empty()).count();
    if stash_count > 0 {
        lines.push(String::new());
        lines.push(color::gray(&format!("stashes: {}", stash_count)));
    }

    util::print(lines.join("\n"));
}

/// The working tree part of `sq git -z`: every change git knows of, in the groups people think in.
fn render_status(status: &Status, untracked: &[status::Untracked]) -> Vec<String> {
    let mut lines = Vec::new();
    if status.is_clean() {
        lines.push(match status.warnings.is_empty() {
            true => color::green("✓ working tree clean"),
            false => color::yellow("no changes found, but git could not read everything:"),
        });
    }
    if !status.conflicts.is_empty() {
        lines.push(color::bold_red(&format!("conflicts ({}):", status.conflicts.len())));
        lines.extend(status.conflicts.iter().map(|path| format!("  {}  {}", change_badge('U'), show(path))));
    }
    let staged: Vec<_> = status.tracked.iter().filter(|c| c.staged != '.').collect();
    if !staged.is_empty() {
        lines.push(color::bold_green(&format!("staged ({}):", staged.len())));
        lines.extend(staged.iter().map(|c| format!("  {}  {}", color::green(&c.staged.to_string()), show(&c.path))));
    }
    let modified: Vec<_> = status.tracked.iter().filter(|c| c.unstaged != '.').collect();
    if !modified.is_empty() {
        lines.push(color::yellow(&format!("modified ({}):", modified.len())));
        lines.extend(modified.iter().map(|c| format!("  {}  {}", change_badge(c.unstaged), show(&c.path))));
    }
    if !untracked.is_empty() {
        lines.push(color::cyan(&format!("untracked ({}):", status.untracked.len())));
        lines.extend(untracked.iter().map(|entry| format!("  {}  {}", color::cyan("?"), entry.label())));
    }
    if !status.nested.is_empty() {
        lines.push(color::cyan(&format!("other git repositories in here ({}):", status.nested.len())));
        lines.extend(status.nested.iter().map(|path| format!("  {}  {}/", color::cyan("?"), show(path))));
    }
    if !status.dirty_submodules.is_empty() {
        lines.push(color::yellow(&format!("submodules with changes inside ({}):", status.dirty_submodules.len())));
        lines.extend(status.dirty_submodules.iter().map(|path| format!("  {}  {}", color::yellow("M"), show(path))));
    }
    lines.extend(status.warnings.iter().map(|warning| color::yellow(&format!("⚠ {}", warning))));
    lines
}

pub fn run_gitp(args: &[String]) {
    if args.iter().any(|arg| arg == "-h" || arg == "--help") {
        print_gitp_help();
        return;
    }
    if let Some(arg) = args.first() {
        reject_argument(arg, print_gitp_help);
    }

    ensure_git_repo();
    let old_stash = commit_id("refs/stash");

    for attempt in 1..=RETRY_MAX_ATTEMPTS {
        println!("{}", color::gray(&format!("pulling with rebase & autostash (attempt {}/{})...", attempt, RETRY_MAX_ATTEMPTS)));
        let (ok, out, err) = match fetch_incoming() {
            Ok(Incoming::Nothing) => {
                println!("{}", color::green("✓ already up to date"));
                return;
            }
            Ok(Incoming::Commits | Incoming::Unknown) => git_cmd(&["pull", "--rebase", "--autostash"]),
            Err(e) => (false, String::new(), e),
        };
        if ok {
            stop_on_stuck_autostash(old_stash.as_deref());
            let trimmed = out.trim();
            if trimmed.lines().any(|l| l.trim().eq_ignore_ascii_case("already up to date.")) {
                println!("{}", color::green("✓ already up to date"));
            } else {
                println!("{}", color::bold_green("✓ pulled successfully"));
                if !trimmed.is_empty() {
                    println!("{}", color::gray(trimmed));
                }
            }
            return;
        }

        let combined = format!("{}\n{}", err.trim(), out.trim());
        let raw_err = if !err.trim().is_empty() { err.trim() } else { out.trim() };
        let err_msg = git_account::redact_url_creds_in_text(raw_err);
        eprintln!("{}", color::red(&err_msg));

        if is_rebase_in_progress() {
            eprintln!("{}", color::bold_red("✗ rebase conflict detected — resolve conflicts manually, then run 'git rebase --continue'"));
            eprintln!("{}", color::yellow("(or go back to how it was before the pull: 'git rebase --abort')"));
            std::process::exit(1);
        }
        if is_rebase_conflict(&combined) {
            fail("✗ not pulled: resolve the open conflicts first ('sq git -z' lists them), then run 'git add <file>'");
        }

        if !is_transient_git_error(&combined) {
            std::process::exit(1);
        }

        if attempt < RETRY_MAX_ATTEMPTS {
            eprintln!("{}", color::yellow(&format!("pull failed (transient), retrying in {}s...", RETRY_DELAY_SECS)));
            thread::sleep(Duration::from_secs(RETRY_DELAY_SECS));
        }
    }

    eprintln!("{}", color::bold_red(&format!("✗ git pull failed after {} attempts", RETRY_MAX_ATTEMPTS)));
    std::process::exit(1);
}

/// What a pull is going to bring.
enum Incoming {
    Nothing,
    Commits,
    /// There is nothing to compare with, or something is in the way that git has to explain
    Unknown,
}

/// Fetches, and stops when the new commits would write over a local file that git ignores: git does that without a word.
/// `Err` is what git said when it could not fetch.
fn fetch_incoming() -> Result<Incoming, String> {
    let status = read_status();
    let Some(upstream) = get_upstream_ref().filter(|_| status.conflicts.is_empty() && read_unfinished().is_empty()) else {
        return Ok(Incoming::Unknown);
    };
    let (ok, _, err) = git_cmd(&["fetch", "--quiet"]);
    if !ok {
        return Err(err);
    }
    let (Some(new), true) = (commit_id("@{u}"), has_head()) else {
        return Ok(Incoming::Unknown);
    };
    match get_ahead_behind(&new) {
        Ok((_, 0)) => return Ok(Incoming::Nothing),
        Ok(_) => {}
        Err(_) => return Ok(Incoming::Unknown),
    }

    let replaced = reset::ignored_in_the_way(&get_repo_root(), &upstream, &new, None, &status);
    let replaced = replaced.unwrap_or_else(|e| fail(&format!("✗ not pulled: {}", e)));
    if replaced.is_empty() {
        return Ok(Incoming::Commits);
    }
    eprintln!("{}", color::bold_red(&format!("✗ not pulled: {} has files of its own in the place of these ignored files:", upstream)));
    for entry in &replaced {
        eprintln!("  {}  {}", color::red("!"), entry.label());
    }
    eprintln!("{}", color::yellow("Move them somewhere else, or delete them, then run 'sq git -p' again."));
    std::process::exit(1);
}

/// `git pull --autostash` also reports success when it could not put the local changes back.
fn stop_on_stuck_autostash(old_stash: Option<&str>) {
    let conflicts = read_status().conflicts;
    let is_kept = commit_id("refs/stash").is_some_and(|stash| Some(stash.as_str()) != old_stash);
    if conflicts.is_empty() && !is_kept {
        return;
    }
    if conflicts.is_empty() {
        eprintln!("{}", color::bold_red("✗ pulled, but your local changes could not be put back"));
        eprintln!("{}", color::yellow("They are in the stash. To try again: git stash pop"));
        std::process::exit(1);
    }
    eprintln!("{}", color::bold_red("✗ pulled, but your local changes conflict with the new commits:"));
    for path in &conflicts {
        eprintln!("  {}  {}", change_badge('U'), show(path));
    }
    eprintln!("{}", color::yellow("Fix the marked places in these files, then mark them as done: git add <file>"));
    if is_kept {
        eprintln!("{}", color::yellow("Your changes are also in the stash. Delete them there when everything is fixed: git stash drop"));
    }
    std::process::exit(1);
}

pub fn run_gitb(args: &[String]) {
    let mut direct: Option<String> = None;
    for arg in args {
        if arg == "-h" || arg == "--help" {
            print_gitb_help();
            return;
        } else if arg.starts_with('-') || direct.is_some() {
            reject_argument(arg, print_gitb_help);
        } else {
            direct = Some(arg.clone());
        }
    }

    ensure_git_repo();

    if let Some(branch) = direct {
        checkout_branch(&branch, false);
        return;
    }

    let current = get_current_branch();
    let (local_ok, local_out, local_err) = git_cmd_readonly(&["for-each-ref", "--format=%(refname:short)", "refs/heads"]);
    let (remote_ok, remote_out, remote_err) = git_cmd_readonly(&["for-each-ref", "--format=%(refname:short)\t%(symref)", "refs/remotes"]);
    if !local_ok || !remote_ok {
        fail(&format!("Error reading the branches: {}", format!("{}{}", local_err, remote_err).trim()));
    }

    let local_branches: Vec<String> = local_out.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect();
    let local_set: HashSet<&str> = local_branches.iter().map(|s| s.as_str()).collect();

    let remote_branches: Vec<String> = remote_out
        .lines()
        .filter_map(|line| {
            let (name, symref) = line.split_once('\t').unwrap_or((line, ""));
            let name = name.trim();
            if name.is_empty() || !symref.trim().is_empty() {
                return None;
            }
            if let Some((_, short)) = name.split_once('/')
                && local_set.contains(short)
            {
                return None;
            }
            Some(name.to_string())
        })
        .collect();

    if local_branches.is_empty() && remote_branches.is_empty() {
        eprintln!("{}", color::yellow("No git branches found"));
        return;
    }

    let fzf_input = format_branch_list(&local_branches, &remote_branches, &current);

    let mut cmd = Command::new("fzf");
    cmd.env("SHELL", "/bin/sh")
        .arg("--ansi")
        .arg("--no-sort")
        .arg("--layout=reverse")
        .arg(format!("--height={}", crate::cli::menu::HEIGHT))
        .arg("--highlight-line")
        .arg("--prompt=branch: ")
        .arg("--delimiter=\t")
        .arg("--with-nth=2")
        .arg("--bind")
        .arg("load:pos(2)")
        .arg("--bind")
        .arg("down:down+transform:case {1} in S) echo down+down ;; H) echo down ;; esac")
        .arg("--bind")
        .arg("ctrl-n:down+transform:case {1} in S) echo down+down ;; H) echo down ;; esac")
        .arg("--bind")
        .arg("ctrl-j:down+transform:case {1} in S) echo down+down ;; H) echo down ;; esac")
        .arg("--bind")
        .arg("up:up+transform:case {1} in H) [ \"${FZF_POS:-0}\" -eq 1 ] && echo down || echo up+up ;; S) echo up ;; esac")
        .arg("--bind")
        .arg("ctrl-p:up+transform:case {1} in H) [ \"${FZF_POS:-0}\" -eq 1 ] && echo down || echo up+up ;; S) echo up ;; esac")
        .arg("--bind")
        .arg("ctrl-k:up+transform:case {1} in H) [ \"${FZF_POS:-0}\" -eq 1 ] && echo down || echo up+up ;; S) echo up ;; esac")
        .arg("--bind")
        .arg("enter:transform:[ {1} = L ] || [ {1} = R ] && echo accept")
        .arg("--bind")
        .arg("double-click:transform:[ {1} = L ] || [ {1} = R ] && echo accept")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            for line in fzf_input.lines() {
                let mut cols = line.split('\t');
                let _ = cols.next();
                if let Some(display) = cols.next() {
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
    let target = parts.next().unwrap_or("").trim();

    if target.is_empty() {
        return;
    }

    if kind == "L" {
        if target == current {
            println!("{}", color::green(&format!("✓ already on '{}'", target)));
        } else {
            checkout_branch(target, false);
        }
    } else if kind == "R" {
        checkout_branch(target, true);
    }
}

pub fn run_gitl(args: &[String]) {
    let mut count: Option<usize> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "-h" || arg == "--help" {
            print_gitl_help();
            return;
        } else if arg == "-n" && count.is_none() {
            if i + 1 >= args.len() {
                eprintln!("{}", color::bold_red("Error: -n requires a positive integer count"));
                std::process::exit(1);
            }
            match args[i + 1].parse::<usize>() {
                Ok(n) if n > 0 && n <= i32::MAX as usize => count = Some(n),
                _ => {
                    eprintln!("{}", color::bold_red(&format!("Invalid commit count: '{}'", args[i + 1])));
                    std::process::exit(1);
                }
            }
            i += 2;
        } else if count.is_none()
            && let Ok(n) = arg.parse::<usize>()
            && n > 0
            && n <= i32::MAX as usize
        {
            count = Some(n);
            i += 1;
        } else {
            eprintln!("{}", color::bold_red(&format!("Invalid argument: '{}'", arg)));
            print_gitl_help();
            std::process::exit(1);
        }
    }

    ensure_git_repo();

    let count_arg = format!("-{}", count.unwrap_or(DEFAULT_LOG_COUNT));
    let status = Command::new("git")
        .args([
            "log",
            "--graph",
            "--decorate",
            "--color=always",
            &count_arg,
            "--pretty=tformat:%C(yellow)%h%C(reset)%C(auto)%d%C(reset) %s %C(dim white)(%cr)%C(reset) %C(cyan)<%an>%C(reset)",
        ])
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status();

    match status {
        Ok(s) if !s.success() => std::process::exit(s.code().unwrap_or(1)),
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Error running git log: {}", e)));
            std::process::exit(1);
        }
        _ => {}
    }
}

pub fn run_gitd(args: &[String]) {
    let mut staged_only = false;
    let mut paths: Vec<String> = Vec::new();
    let mut options_end = false;

    for arg in args {
        if options_end {
            paths.push(arg.clone());
        } else if arg == "-h" || arg == "--help" {
            print_gitd_help();
            return;
        } else if arg == "--staged" || arg == "--cached" || arg == "-s" {
            staged_only = true;
        } else if arg == "--" {
            options_end = true;
        } else if arg.starts_with('-') {
            reject_option(arg, print_gitd_help);
        } else {
            paths.push(arg.clone());
        }
    }

    ensure_git_repo();
    stop_on_unknown_paths(&paths);

    // Settings that change the format, or that hide files, are switched off
    let mut diff_args: Vec<String> = [
        "--no-pager",
        "-c",
        "diff.mnemonicPrefix=false",
        "-c",
        "diff.noprefix=false",
        "-c",
        "diff.srcPrefix=a/",
        "-c",
        "diff.dstPrefix=b/",
        "-c",
        "core.quotePath=false",
        "diff",
        "--no-color",
        "--no-ext-diff",
        "--no-relative",
        "--submodule=short",
        "--ignore-submodules=none",
    ]
    .map(String::from)
    .to_vec();
    if staged_only {
        diff_args.push("--cached".into());
    } else if has_head() {
        diff_args.push("HEAD".into());
    } else {
        // Unborn HEAD: diff against Git's empty tree so staged files are still displayed
        diff_args.push(EMPTY_TREE.into());
    }

    if !paths.is_empty() {
        diff_args.push("--".into());
        diff_args.extend(paths);
    }

    let arg_refs: Vec<&str> = diff_args.iter().map(|s| s.as_str()).collect();
    let (ok, out, err) = git_cmd(&arg_refs);
    if !ok {
        fail(&format!("Error running git diff: {}", err.trim()));
    }

    let files = parse_unified_diff(&out);
    if files.is_empty() {
        println!("{}", color::green("✓ no changes"));
        let untracked = if staged_only { 0 } else { read_status().untracked.len() };
        if untracked > 0 {
            println!(
                "{}",
                color::gray(&format!("  ({} untracked file{} not compared, 'sq git -z' lists them)", untracked, plural(untracked)))
            );
        }
        return;
    }

    util::print(render_clean_diff(&files));
}

/// A mistyped path would look like a file without changes.
fn stop_on_unknown_paths(paths: &[String]) {
    if paths.is_empty() {
        return;
    }
    let (root, prefix, status) = (get_repo_root(), get_repo_prefix(), read_status());
    let changed = status.changed_paths();
    let finder = select::Finder { root: &root, prefix: &prefix, status: &status, changed: &changed };
    let is_unknown =
        |path: &&String| finder.look(path) == select::Named::Unknown && !git_cmd_readonly(&["ls-files", "--error-unmatch", "--", path]).0;
    let unknown: Vec<&String> = paths.iter().filter(is_unknown).collect();
    for path in &unknown {
        let hint = select::closest(path, false, &changed, &prefix).map(|near| format!(", did you mean {}?", near)).unwrap_or_default();
        eprintln!("{}", color::bold_red(&format!("No such file or folder: '{}'{}", show(path.as_bytes()), hint)));
    }
    if !unknown.is_empty() {
        std::process::exit(1);
    }
}

#[derive(Debug, PartialEq, Eq)]
enum DiffLineKind {
    Context,
    Added,
    Deleted,
    HunkSep(String),
    Note,
}

#[derive(Debug, PartialEq, Eq)]
struct DiffLine {
    old_num: Option<usize>,
    new_num: Option<usize>,
    kind: DiffLineKind,
    text: String,
}

#[derive(Debug, Default)]
struct DiffFile {
    path: String,
    badge: Option<String>,
    is_binary: bool,
    added: usize,
    deleted: usize,
    lines: Vec<DiffLine>,
}

fn parse_hunk_header(line: &str) -> Option<(usize, usize, String)> {
    // Format: @@ -old_start[,old_count] +new_start[,new_count] @@[ context]
    let rest = line.strip_prefix("@@ ")?;
    let end_idx = rest.find(" @@")?;
    let range_part = &rest[..end_idx];
    let context = rest[end_idx + 3..].trim().to_string();

    let mut parts = range_part.split_whitespace();
    let old_part = parts.next()?.strip_prefix('-')?;
    let new_part = parts.next()?.strip_prefix('+')?;

    let old_start = old_part.split(',').next()?.parse::<usize>().ok()?;
    let new_start = new_part.split(',').next()?.parse::<usize>().ok()?;

    Some((old_start, new_start, context))
}

fn parse_combined_hunk_header(line: &str) -> Option<(usize, String)> {
    // Format: @@@ -old1 -old2 +new_start[,new_count] @@@[ context]
    let rest = line.strip_prefix("@@@ ")?;
    let end_idx = rest.find(" @@@")?;
    let range_part = &rest[..end_idx];
    let context = rest[end_idx + 4..].trim().to_string();
    let new_part = range_part.split_whitespace().find_map(|p| p.strip_prefix('+'))?;
    let new_start = new_part.split(',').next()?.parse::<usize>().ok()?;
    Some((new_start, context))
}

/// The file name in a header line of a diff, without its `a/` or `b/`. Git puts a tab behind a name with spaces, and
/// a name with special characters in quotes with backslashes.
fn diff_path(text: &str, prefix: &str) -> Option<String> {
    let Some(quoted) = text.strip_prefix('"').and_then(|t| t.trim_end().strip_suffix('"')) else {
        return text.strip_prefix(prefix).map(|p| p.trim_end_matches('\t').to_string()).filter(|p| !p.is_empty());
    };
    let mut path: Vec<u8> = Vec::new();
    let mut bytes = quoted.bytes();
    while let Some(byte) = bytes.next() {
        if byte != b'\\' {
            path.push(byte);
            continue;
        }
        path.push(match bytes.next()? {
            b'a' => 7,
            b'b' => 8,
            b't' => b'\t',
            b'n' => b'\n',
            b'v' => 11,
            b'f' => 12,
            b'r' => b'\r',
            // Three octal digits
            digit @ b'0'..=b'3' => {
                let (second, third) = (bytes.next()?.checked_sub(b'0')?, bytes.next()?.checked_sub(b'0')?);
                (digit - b'0') * 64 + second * 8 + third
            }
            other => other,
        });
    }
    path.strip_prefix(prefix.as_bytes()).filter(|p| !p.is_empty()).map(show)
}

fn parse_unified_diff(raw: &str) -> Vec<DiffFile> {
    let mut files: Vec<DiffFile> = Vec::new();
    let mut current: Option<DiffFile> = None;
    let mut old_line: usize = 0;
    let mut new_line: usize = 0;
    let mut in_hunk = false;
    let mut is_combined = false;
    let mut hunk_count: usize = 0;
    let mut rename_from: Option<String> = None;

    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            if let Some(f) = current.take() {
                files.push(f);
            }
            let quoted = rest.rsplit_once(" \"b/").map(|(_, b)| format!("\"b/{}", b));
            let path = quoted.and_then(|b| diff_path(&b, "b/")).or_else(|| rest.rsplit_once(" b/").map(|(_, b)| b.to_string()));
            let path = path.unwrap_or_else(|| rest.to_string());
            current = Some(DiffFile { path, ..Default::default() });
            in_hunk = false;
            is_combined = false;
            hunk_count = 0;
            rename_from = None;
            continue;
        }
        if let Some(rest) = line.strip_prefix("diff --cc ").or_else(|| line.strip_prefix("diff --combined ")) {
            if let Some(f) = current.take() {
                files.push(f);
            }
            current = Some(DiffFile { path: rest.trim().to_string(), badge: Some("conflict".to_string()), ..Default::default() });
            in_hunk = false;
            is_combined = true;
            hunk_count = 0;
            rename_from = None;
            continue;
        }

        let Some(file) = current.as_mut() else {
            continue;
        };

        if !in_hunk {
            if line.starts_with("new file mode") {
                file.badge = Some("new".to_string());
                continue;
            } else if line.starts_with("deleted file mode") {
                file.badge = Some("deleted".to_string());
                continue;
            } else if let Some(from) = line.strip_prefix("rename from ") {
                rename_from = diff_path(from, "");
                continue;
            } else if let Some(to) = line.strip_prefix("rename to ").and_then(|to| diff_path(to, "")) {
                file.path = to;
                if let Some(ref from) = rename_from {
                    file.badge = Some(format!("renamed from {}", from));
                } else {
                    file.badge = Some("renamed".to_string());
                }
                continue;
            } else if line.starts_with("Binary files ") && line.ends_with(" differ") {
                file.is_binary = true;
                continue;
            } else if let Some(plus_path) = line.strip_prefix("+++ ").and_then(|p| diff_path(p, "b/")) {
                file.path = plus_path;
                continue;
            } else if let Some(minus_path) = line.strip_prefix("--- ").and_then(|p| diff_path(p, "a/")) {
                if file.badge.as_deref() == Some("deleted") {
                    file.path = minus_path;
                }
                continue;
            } else if line.starts_with("index ")
                || line.starts_with("--- ")
                || line.starts_with("+++ ")
                || line.starts_with("old mode ")
                || line.starts_with("new mode ")
                || line.starts_with("similarity index ")
                || line.starts_with("dissimilarity index ")
                || line.starts_with("mode ")
            {
                continue;
            }
        }

        if !is_combined
            && line.starts_with("@@ ")
            && let Some((o_start, n_start, ctx)) = parse_hunk_header(line)
        {
            if hunk_count > 0 {
                file.lines.push(DiffLine { old_num: None, new_num: None, kind: DiffLineKind::HunkSep(ctx), text: String::new() });
            }
            old_line = o_start;
            new_line = n_start;
            in_hunk = true;
            hunk_count += 1;
            continue;
        }

        if is_combined
            && line.starts_with("@@@ ")
            && let Some((n_start, ctx)) = parse_combined_hunk_header(line)
        {
            if hunk_count > 0 {
                file.lines.push(DiffLine { old_num: None, new_num: None, kind: DiffLineKind::HunkSep(ctx), text: String::new() });
            }
            new_line = n_start;
            in_hunk = true;
            hunk_count += 1;
            continue;
        }

        if !in_hunk {
            continue;
        }

        if is_combined {
            let mut chars = line.chars();
            let c1 = chars.next();
            let c2 = chars.next();
            let rest_str = chars.as_str();
            if c1 == Some('+') || c2 == Some('+') {
                file.added += 1;
                file.lines.push(DiffLine { old_num: None, new_num: Some(new_line), kind: DiffLineKind::Added, text: line.to_string() });
                new_line += 1;
            } else if c1 == Some('-') || c2 == Some('-') {
                file.deleted += 1;
                file.lines.push(DiffLine { old_num: None, new_num: None, kind: DiffLineKind::Deleted, text: line.to_string() });
            } else if c1 == Some(' ') && c2 == Some(' ') {
                file.lines.push(DiffLine {
                    old_num: None,
                    new_num: Some(new_line),
                    kind: DiffLineKind::Context,
                    text: rest_str.to_string(),
                });
                new_line += 1;
            } else if line.starts_with('\\') {
                file.lines.push(DiffLine { old_num: None, new_num: None, kind: DiffLineKind::Note, text: line.to_string() });
            }
        } else if let Some(content) = line.strip_prefix('+') {
            file.added += 1;
            file.lines.push(DiffLine { old_num: None, new_num: Some(new_line), kind: DiffLineKind::Added, text: content.to_string() });
            new_line += 1;
        } else if let Some(content) = line.strip_prefix('-') {
            file.deleted += 1;
            file.lines.push(DiffLine { old_num: Some(old_line), new_num: None, kind: DiffLineKind::Deleted, text: content.to_string() });
            old_line += 1;
        } else if let Some(content) = line.strip_prefix(' ') {
            file.lines.push(DiffLine {
                old_num: Some(old_line),
                new_num: Some(new_line),
                kind: DiffLineKind::Context,
                text: content.to_string(),
            });
            old_line += 1;
            new_line += 1;
        } else if line.starts_with('\\') {
            file.lines.push(DiffLine { old_num: None, new_num: None, kind: DiffLineKind::Note, text: line.to_string() });
        }
    }

    if let Some(f) = current.take() {
        files.push(f);
    }

    files
}

/// A line of a file for the terminal. Sequences in it must not move the cursor or set the clipboard, so everything but
/// the tabs is written out.
fn show_content(text: &str) -> String {
    text.split('\t').map(|part| show(part.as_bytes())).collect::<Vec<_>>().join("\t")
}

fn render_clean_diff(files: &[DiffFile]) -> String {
    let mut blocks: Vec<String> = Vec::new();

    for file in files {
        let mut lines: Vec<String> = Vec::new();

        let mut header = format!("\x1b[1;36m{}\x1b[0m", file.path);
        if let Some(ref badge) = file.badge {
            header.push_str(&format!("  {}", color::yellow(&format!("[{}]", badge))));
        }
        if file.is_binary {
            header.push_str(&format!("  {}", color::gray("[binary]")));
        } else {
            let mut stats = Vec::new();
            if file.added > 0 {
                stats.push(color::green(&format!("+{}", file.added)));
            }
            if file.deleted > 0 {
                stats.push(color::red(&format!("-{}", file.deleted)));
            }
            if !stats.is_empty() {
                header.push_str(&format!("  {}", stats.join(" ")));
            }
        }
        lines.push(header);

        if file.is_binary {
            lines.push(format!("  {}", color::gray("(binary file changed)")));
            blocks.push(lines.join("\n"));
            continue;
        }

        let max_num = file.lines.iter().filter_map(|l| l.old_num.max(l.new_num)).max().unwrap_or(1);
        let w = max_num.to_string().len().max(3);

        for dl in &file.lines {
            let text = show_content(&dl.text);
            match &dl.kind {
                DiffLineKind::HunkSep(ctx) => {
                    let pad = " ".repeat(w * 2 + 1);
                    if ctx.is_empty() {
                        lines.push(color::gray(&format!("{} ⋮", pad)));
                    } else {
                        lines.push(color::gray(&format!("{} ⋮  {}", pad, show_content(ctx))));
                    }
                }
                DiffLineKind::Context => {
                    let o = dl.old_num.map(|n| n.to_string()).unwrap_or_default();
                    let n = dl.new_num.map(|n| n.to_string()).unwrap_or_default();
                    lines.push(format!("{} {}", color::gray(&format!("{:>w$} {:>w$} │", o, n, w = w)), text));
                }
                DiffLineKind::Added => {
                    let n = dl.new_num.map(|n| n.to_string()).unwrap_or_default();
                    let gutter = color::green(&format!("{:>w$} {:>w$} │", "", n, w = w));
                    lines.push(format!("{} {}", gutter, color::green(&format!("+{}", text))));
                }
                DiffLineKind::Deleted => {
                    let o = dl.old_num.map(|n| n.to_string()).unwrap_or_default();
                    let gutter = color::red(&format!("{:>w$} {:>w$} │", o, "", w = w));
                    lines.push(format!("{} {}", gutter, color::red(&format!("-{}", text))));
                }
                DiffLineKind::Note => {
                    let pad = " ".repeat(w * 2 + 1);
                    lines.push(color::gray(&format!("{} │ {}", pad, text)));
                }
            }
        }

        blocks.push(lines.join("\n"));
    }

    blocks.join("\n\n")
}

fn checkout_branch(target: &str, is_remote: bool) {
    if target.is_empty() || target.starts_with('-') {
        eprintln!("{}", color::bold_red(&format!("Invalid branch name: '{}'", target)));
        std::process::exit(1);
    }
    // Without the option git writes over a file that is ignored here and part of the other branch
    let mut args = vec!["switch", "--no-overwrite-ignore"];
    args.extend(is_remote.then_some("--track"));
    let (ok, out, err) = git_cmd(&[&args[..], &["--", target]].concat());
    if ok {
        let msg = if !err.trim().is_empty() { err.trim() } else { out.trim() };
        println!("{}", color::bold_green(&format!("✓ switched to {}", target)));
        if !msg.is_empty() {
            println!("{}", color::gray(msg));
        }
    } else {
        let msg = if !err.trim().is_empty() { err.trim() } else { out.trim() };
        eprintln!("{}", color::bold_red(msg));
        std::process::exit(1);
    }
}

fn format_branch_list(local: &[String], remote: &[String], current: &str) -> String {
    let mut out = String::new();
    let mut has_section = false;

    if !local.is_empty() {
        out.push_str("H\t\x1b[1;96mlocal\x1b[0m\t\n");
        has_section = true;
        for b in local {
            if b == current {
                out.push_str(&format!("L\t  \x1b[1;32m* {}\x1b[0m\t{}\n", b, b));
            } else {
                out.push_str(&format!("L\t    \x1b[97m{}\x1b[0m\t{}\n", b, b));
            }
        }
    }

    if !remote.is_empty() {
        if has_section {
            out.push_str("S\t \t\n");
        }
        out.push_str("H\t\x1b[1;96mremote\x1b[0m\t\n");
        for b in remote {
            out.push_str(&format!("R\t    \x1b[33m{}\x1b[0m\t{}\n", b, b));
        }
    }

    out
}

fn is_rebase_conflict(output: &str) -> bool {
    let lower = output.to_lowercase();
    lower.contains("conflict") || lower.contains("could not apply") || lower.contains("resolve all conflicts")
}

fn is_rebase_in_progress() -> bool {
    for dir in ["rebase-merge", "rebase-apply"] {
        let (ok, out, _) = git_cmd_readonly(&["rev-parse", "--git-path", dir]);
        let path_str = out.trim_end_matches(['\r', '\n']);
        if ok && !path_str.is_empty() && Path::new(path_str).exists() {
            return true;
        }
    }
    false
}

/// True when `code` appears in `text` as a standalone number, so "HTTP 502" or "error: 502" match but a
/// SHA, port or host name that merely contains the digits (e.g. `api-5003.local`, `a5003f`) does not.
fn contains_status_code(text: &str, code: &str) -> bool {
    text.match_indices(code).any(|(i, _)| {
        let before = text[..i].chars().next_back();
        let after = text[i + code.len()..].chars().next();
        !before.is_some_and(|c| c.is_ascii_alphanumeric()) && !after.is_some_and(|c| c.is_ascii_alphanumeric())
    })
}

fn is_transient_git_error(output: &str) -> bool {
    let lower = output.to_lowercase();
    // Permanent errors should never be retried
    if lower.contains("authentication failed")
        || lower.contains("could not read username")
        || lower.contains("could not read password")
        || lower.contains("permission denied")
        || contains_status_code(&lower, "401")
        || contains_status_code(&lower, "403")
        || lower.contains("certificate")
        || lower.contains("repository not found")
        || lower.contains("non-fast-forward")
        || lower.contains("rejected")
        || lower.contains("pre-receive hook declined")
        || lower.contains("protected branch")
        || lower.contains("no tracking information")
        || lower.contains("not currently on a branch")
    {
        return false;
    }
    lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("could not resolve host")
        || lower.contains("temporary failure")
        || lower.contains("connection reset")
        || lower.contains("connection refused")
        || lower.contains("early eof")
        || lower.contains("unexpected eof")
        || lower.contains("tls handshake")
        || lower.contains("gnutls_handshake")
        || lower.contains("ssl_read")
        || lower.contains("ssl_connect")
        || lower.contains("ssl connect error")
        || lower.contains("ssl_error_syscall")
        || ["500", "502", "503", "504"].iter().any(|c| contains_status_code(&lower, c))
        || lower.contains("unable to access")
}

/// Prints an error and ends sq.
fn fail(message: &str) -> ! {
    eprintln!("{}", color::bold_red(message));
    std::process::exit(1);
}

/// An option this command does not have. Going on without it would do something else than what was asked for.
fn reject_option(arg: &str, print_help: fn()) -> ! {
    eprintln!("{}", color::bold_red(&format!("Unknown option: {}", arg)));
    print_help();
    std::process::exit(1);
}

pub fn reject_argument(arg: &str, print_help: fn()) -> ! {
    if arg.starts_with('-') {
        reject_option(arg, print_help);
    }
    eprintln!("{}", color::bold_red(&format!("Unexpected extra argument: {}", arg)));
    print_help();
    std::process::exit(1);
}

fn ensure_git_repo() {
    let (ok, out, err) = git_cmd_readonly(&["rev-parse", "--is-inside-work-tree"]);
    if ok && out.trim() == "true" {
        return;
    }
    if ok || err.contains("not a git repository") {
        fail("Error: not inside a git repository");
    }
    // It is one, but git does not want to work in it (another owner, a broken config, ...)
    fail(&format!("Error: {}", err.trim()));
}

fn read_status() -> Status {
    status::read().unwrap_or_else(|e| fail(&format!("Error running git status: {}", e)))
}

fn read_unfinished() -> Vec<Unfinished> {
    status::git_dir().map(|dir| status::unfinished(&dir)).unwrap_or_else(|e| fail(&format!("Error: {}", e)))
}

/// Git's letter for a change, in the color of what happens to the file.
fn change_badge(letter: char) -> String {
    match letter {
        'A' => color::green("A"),
        'D' => color::red("D"),
        'U' => color::bold_red("U"),
        _ => color::yellow(&letter.to_string()),
    }
}

/// `git <args>`, with English messages and with paths read the normal way whatever the environment says.
fn git_command(args: &[&str]) -> Command {
    let mut cmd = Command::new("git");
    cmd.env("LC_ALL", "C").args(args);
    for name in ["GIT_LITERAL_PATHSPECS", "GIT_GLOB_PATHSPECS", "GIT_NOGLOB_PATHSPECS", "GIT_ICASE_PATHSPECS"] {
        cmd.env_remove(name);
    }
    cmd
}

/// Runs git with `input` on stdin. File names can be in any encoding, so the output stays as it is. `Ok` has the
/// output and what git printed on stderr, `Err` what git said when it failed.
fn run_git(cmd: &mut Command, input: &[u8]) -> Result<(Vec<u8>, String), String> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to execute git: {}", e))?;
    let stdin = child.stdin.take();
    let output = thread::scope(|scope| {
        // From a second thread: git can start to answer, and wait for a reader, before it has read everything
        scope.spawn(move || stdin.map(|mut pipe| pipe.write_all(input)));
        child.wait_with_output()
    });
    let output = output.map_err(|e| format!("failed to run git: {}", e))?;

    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).trim().to_string();
    let messages = text(&output.stderr);
    if output.status.success() {
        return Ok((output.stdout, messages));
    }
    let reason = [messages, text(&output.stdout)].into_iter().find(|t| !t.is_empty());
    Err(reason.unwrap_or_else(|| format!("git stopped with {}", output.status)))
}

fn git_cmd(args: &[&str]) -> (bool, String, String) {
    match Command::new("git").env("LC_ALL", "C").args(args).output() {
        Ok(out) => {
            (out.status.success(), String::from_utf8_lossy(&out.stdout).to_string(), String::from_utf8_lossy(&out.stderr).to_string())
        }
        Err(e) => (false, String::new(), format!("failed to execute git: {}", e)),
    }
}

fn git_cmd_readonly(args: &[&str]) -> (bool, String, String) {
    match Command::new("git").env("LC_ALL", "C").env("GIT_OPTIONAL_LOCKS", "0").args(args).output() {
        Ok(out) => {
            (out.status.success(), String::from_utf8_lossy(&out.stdout).to_string(), String::from_utf8_lossy(&out.stderr).to_string())
        }
        Err(e) => (false, String::new(), format!("failed to execute git: {}", e)),
    }
}

/// Output of a git command that prints one path, without the line break at its end.
fn git_path_output(args: &[&str]) -> Option<Vec<u8>> {
    let (mut path, _) = run_git(&mut git_command(args), &[]).ok()?;
    path.pop_if(|b| *b == b'\n');
    Some(path)
}

fn get_repo_root() -> PathBuf {
    use std::os::unix::ffi::OsStringExt;
    let root = git_path_output(&["rev-parse", "--show-toplevel"]).filter(|root| !root.is_empty());
    root.map_or(PathBuf::from("."), |root| std::ffi::OsString::from_vec(root).into())
}

/// The current folder below the repository root: empty, or with a slash at the end (`src/cli/`).
fn get_repo_prefix() -> Vec<u8> {
    git_path_output(&["rev-parse", "--show-prefix"]).unwrap_or_default()
}

/// The id of a commit, if there is one under this name.
fn commit_id(name: &str) -> Option<String> {
    let (ok, out, _) = git_cmd_readonly(&["rev-parse", "--verify", "--quiet", &format!("{}^{{commit}}", name)]);
    ok.then(|| out.trim().to_string())
}

fn has_head() -> bool {
    commit_id("HEAD").is_some()
}

fn get_repo_name() -> String {
    let root = get_repo_root();
    if let Some(name) = Path::new(&root).file_name().and_then(|n| n.to_str())
        && !name.is_empty()
    {
        return name.to_string();
    }
    "repo".to_string()
}

fn get_symbolic_branch() -> Option<String> {
    let (ok, out, _) = git_cmd_readonly(&["symbolic-ref", "--short", "HEAD"]);
    let trimmed = out.trim();
    if ok && !trimmed.is_empty() { Some(trimmed.to_string()) } else { None }
}

fn get_current_branch() -> String {
    if let Some(b) = get_symbolic_branch() {
        return b;
    }
    let (ok_sha, sha, _) = git_cmd_readonly(&["rev-parse", "--short", "HEAD"]);
    if ok_sha && !sha.trim().is_empty() { format!("detached@{}", sha.trim()) } else { "HEAD".to_string() }
}

fn resolve_default_remote() -> Option<String> {
    let (ok, out, _) = git_cmd_readonly(&["remote"]);
    if !ok {
        return None;
    }
    let remotes: Vec<String> = out.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect();
    if remotes.iter().any(|r| r == "origin") { Some("origin".to_string()) } else { remotes.into_iter().next() }
}

fn get_git_identity() -> Option<String> {
    let name = git_cmd_readonly(&["config", "user.name"]).1.trim().to_string();
    let email = git_cmd_readonly(&["config", "user.email"]).1.trim().to_string();
    format_git_identity(&name, &email)
}

fn format_git_identity(name: &str, email: &str) -> Option<String> {
    match (name.is_empty(), email.is_empty()) {
        (false, false) => Some(format!("{} <{}>", name, email)),
        (false, true) => Some(name.to_string()),
        (true, false) => Some(format!("<{}>", email)),
        (true, true) => None,
    }
}

fn get_upstream_ref() -> Option<String> {
    let (ok, out, _) = git_cmd_readonly(&["rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"]);
    let trimmed = out.trim();
    if ok && !trimmed.is_empty() { Some(trimmed.to_string()) } else { None }
}

/// Does this branch follow another one of this repository (`git switch -c x --track develop`), not one of a server?
fn is_upstream_local() -> bool {
    let (ok, out, _) = git_cmd_readonly(&["rev-parse", "--symbolic-full-name", "@{u}"]);
    ok && out.starts_with("refs/heads/")
}

fn get_remote_url(upstream: Option<&str>) -> Option<String> {
    let remote_name = upstream.and_then(|u| u.split_once('/').map(|(r, _)| r.to_string())).or_else(resolve_default_remote)?;

    let (ok, out, _) = git_cmd_readonly(&["remote", "get-url", "--", &remote_name]);
    let trimmed = out.trim();
    if ok && !trimmed.is_empty() { Some(sanitize_remote_url(trimmed)) } else { None }
}

fn sanitize_remote_url(url: &str) -> String {
    if let Some(scheme_idx) = url.find("://") {
        let after_scheme = &url[scheme_idx + 3..];
        let auth_end = after_scheme.find(['/', '?', '#']).unwrap_or(after_scheme.len());
        let authority = &after_scheme[..auth_end];
        if let Some(at_idx) = authority.rfind('@') {
            return format!("{}{}", &url[..scheme_idx + 3], &after_scheme[at_idx + 1..]);
        }
    }
    url.to_string()
}

/// How many commits only this branch has, and how many only the upstream has.
fn get_ahead_behind(upstream: &str) -> Result<(usize, usize), String> {
    let range = format!("HEAD...{}", upstream);
    let (ok, out, err) = git_cmd_readonly(&["rev-list", "--left-right", "--count", "--end-of-options", &range]);
    if !ok {
        return Err(err.trim().to_string());
    }
    let counts: Vec<usize> = out.split_whitespace().filter_map(|n| n.parse().ok()).collect();
    match counts[..] {
        [ahead, behind] => Ok((ahead, behind)),
        _ => Err(format!("cannot read the output of git rev-list: {}", out.trim())),
    }
}

/// The remote that git is set up to push this branch to, also when the branch has no commit or no upstream yet. `.` is
/// this repository itself, for a branch that was made with `--track <local branch>`: nothing would leave the machine.
fn get_push_remote(branch: &str) -> Option<String> {
    let setting = |key: &str| {
        let (ok, out, _) = git_cmd_readonly(&["config", "--get", key]);
        Some(out.trim().to_string()).filter(|remote| ok && !remote.is_empty() && remote != ".")
    };
    setting(&format!("branch.{}.pushRemote", branch))
        .or_else(|| setting("remote.pushDefault"))
        .or_else(|| setting(&format!("branch.{}.remote", branch)))
}

fn get_commit_list(range: &str, max_count: usize) -> Vec<(String, String, String)> {
    let max_arg = format!("--max-count={}", max_count);
    let (ok, out, _) = git_cmd_readonly(&["log", &max_arg, "--pretty=format:%h\t%cr\t%s", "--end-of-options", range]);
    if !ok {
        return Vec::new();
    }
    out.lines()
        .filter_map(|line| {
            let mut parts = line.splitn(3, '\t');
            let sha = parts.next()?.trim().to_string();
            let rel = parts.next()?.trim().to_string();
            let subj = show(parts.next().unwrap_or("").trim().as_bytes());
            if sha.is_empty() { None } else { Some((sha, rel, subj)) }
        })
        .collect()
}

fn resolve_commit_message(parts: &[String]) -> String {
    let joined = parts.join(" ").trim().to_string();
    if joined.is_empty() { "updated".to_string() } else { joined }
}

fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

fn print_gitz_help() {
    let options = color::bold_green("options:");
    util::print(format!(
        r#"
info : fetch remote and show rich local git status, unpushed commits, and remote diff
usage: sq git -z [options]

{options}
  --no-fetch    skip running 'git fetch --prune' before checking status
  -h, --help    show this help message"#
    ));
}

fn print_gits_help() {
    let arguments = color::bold_green("arguments:");
    let options = color::bold_green("options:");
    util::print(format!(
        r#"
info : check for unencrypted secrets, stage & commit all or only the given files (default message: "updated"), and push with 3 retries
usage: sq git -s [message] [file...] [options]
       sq git -s [message] -- [file...]

{arguments}
  message          optional commit message (default: "updated"); put it in quotes
  file...          commit only these files, folders or patterns ('src/*.rs'). Each one must match
                   a changed file, otherwise nothing is committed or pushed.
                   Files come after the message; use `--` to mark explicitly where they start.

{options}
  --allow-secret   skip the check for unencrypted .secret.yml files, in the working tree and in unpushed commits
  -h, --help       show this help message"#
    ));
}

fn print_gitp_help() {
    let options = color::bold_green("options:");
    util::print(format!(
        r#"
info : pull remote commits with rebase & autostash (up to 3 retries on transient errors)
usage: sq git -p

{options}
  -h, --help    show this help message"#
    ));
}

fn print_gitr_help() {
    let options = color::bold_green("options:");
    util::print(format!(
        r#"
info : hard reset local repo to upstream (drops unpushed commits and undoes all local/untracked changes)
       lists every commit and file first, and touches nothing that is not in the list
usage: sq git -r [options]

{options}
  -y, -f, --yes, --force   skip confirmation prompt
  -h, --help               show this help message"#
    ));
}

fn print_gitb_help() {
    let arguments = color::bold_green("arguments:");
    let options = color::bold_green("options:");
    util::print(format!(
        r#"
info : interactively select and switch git branch using fzf (local & remote)
usage: sq git -b [branch]

{arguments}
  branch        optional branch name to checkout directly without fzf

{options}
  -h, --help    show this help message"#
    ));
}

fn print_gitl_help() {
    let arguments = color::bold_green("arguments:");
    let options = color::bold_green("options:");
    util::print(format!(
        r#"
info : show compact visual git commit graph log
usage: sq git -l [count]

{arguments}
  count         number of commits to display (default: 20)

{options}
  -n <count>    number of commits to display
  -h, --help    show this help message"#
    ));
}

fn print_gitd_help() {
    let arguments = color::bold_green("arguments:");
    let options = color::bold_green("options:");
    util::print(format!(
        r#"
info : print full, clean colorized git diff with line numbers (no pager)
usage: sq git -d [options] [--] [path...]

{arguments}
  path...                optional file or directory path filter(s)

{options}
  -s, --staged, --cached show only staged changes
  -h, --help             show this help message"#
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_commit_message() {
        assert_eq!(resolve_commit_message(&[]), "updated");
        assert_eq!(resolve_commit_message(&["   ".to_string()]), "updated");
        assert_eq!(resolve_commit_message(&["fix".to_string(), "login".to_string()]), "fix login");
    }

    #[test]
    fn test_render_status_lists_every_kind_of_change() {
        use status::{Change, Untracked};
        let path = |p: &str| p.as_bytes().to_vec();
        let lines = |status: &Status, untracked: &[Untracked]| -> Vec<String> {
            let strip = |line: String| line.split('\x1b').map(|p| p.split_once('m').map_or(p, |(_, t)| t)).collect::<String>();
            render_status(status, untracked).into_iter().map(strip).collect()
        };
        assert_eq!(lines(&Status::default(), &[]), ["✓ working tree clean"]);

        let unreadable = Status { warnings: vec!["warning: could not open directory 'x/'".to_string()], ..Default::default() };
        let shown = lines(&unreadable, &[]);
        assert_eq!(shown, ["no changes found, but git could not read everything:", "⚠ warning: could not open directory 'x/'"]);

        let status = Status {
            conflicts: vec![path("both.rs")],
            tracked: vec![
                Change { staged: 'A', unstaged: 'M', is_submodule: false, path: path("new.rs") },
                Change { staged: '.', unstaged: 'D', is_submodule: false, path: path("old.rs") },
            ],
            untracked: vec![path("drafts/a"), path("drafts/b")],
            nested: vec![path("other")],
            dirty_submodules: vec![path("lib")],
            warnings: Vec::new(),
        };
        assert_eq!(
            lines(&status, &[Untracked::Folder(path("drafts"), 2)]),
            [
                "conflicts (1):",
                "  U  both.rs",
                "staged (1):",
                "  A  new.rs",
                "modified (2):",
                "  M  new.rs",
                "  D  old.rs",
                "untracked (2):",
                "  ?  drafts/  (2 files)",
                "other git repositories in here (1):",
                "  ?  other/",
                "submodules with changes inside (1):",
                "  M  lib",
            ]
        );
    }

    #[test]
    fn test_diff_path() {
        assert_eq!(diff_path("b/src/main.rs", "b/").as_deref(), Some("src/main.rs"));
        assert_eq!(diff_path("b/my notes.txt\t", "b/").as_deref(), Some("my notes.txt"));
        assert_eq!(diff_path(r#""b/we\"ird \\ \303\251.txt""#, "b/").as_deref(), Some("we\"ird \\ é.txt"));
        assert_eq!(diff_path(r#""old\nname""#, "").as_deref(), Some("old\\nname"));
        assert_eq!((diff_path("/dev/null", "b/"), diff_path("b/", "b/")), (None, None));

        let sample = "diff --git \"a/q\\\"1.txt\" \"b/q\\\"1.txt\"\nindex 1..2 100644\n--- \"a/q\\\"1.txt\"\n+++ \"b/q\\\"1.txt\"\n@@ -1 +1 @@\n-a\n+b\n";
        assert_eq!(parse_unified_diff(sample)[0].path, "q\"1.txt");
    }

    #[test]
    fn test_format_branch_list() {
        let local = vec!["main".to_string(), "feat/ui".to_string()];
        let remote = vec!["origin/dev".to_string()];
        let rendered = format_branch_list(&local, &remote, "main");
        let lines: Vec<&str> = rendered.lines().collect();
        assert_eq!(lines.len(), 6);
        assert!(lines[0].starts_with("H\t") && lines[0].contains("local"));
        assert!(lines[1].starts_with("L\t") && lines[1].contains("* main"));
        assert!(lines[2].starts_with("L\t") && lines[2].ends_with("\tfeat/ui"));
        assert_eq!(lines[3], "S\t \t");
        assert!(lines[4].starts_with("H\t") && lines[4].contains("remote"));
        assert!(lines[5].starts_with("R\t") && lines[5].ends_with("\torigin/dev"));
    }

    #[test]
    fn test_is_rebase_conflict() {
        assert!(is_rebase_conflict("CONFLICT (content): Merge conflict in src/main.rs"));
        assert!(is_rebase_conflict("error: could not apply abc1234"));
        assert!(!is_rebase_conflict("fatal: unable to access 'https://github.com/...': Could not resolve host"));
    }

    #[test]
    fn test_sanitize_remote_url() {
        assert_eq!(sanitize_remote_url("git@github.com:user/repo.git"), "git@github.com:user/repo.git");
        assert_eq!(sanitize_remote_url("https://github.com/user/repo.git"), "https://github.com/user/repo.git");
        assert_eq!(sanitize_remote_url("https://user:ghp_secret@github.com/user/repo.git"), "https://github.com/user/repo.git");
    }

    #[test]
    fn test_format_git_identity() {
        assert_eq!(format_git_identity("Andy Pangaribuan", "andy@example.com"), Some("Andy Pangaribuan <andy@example.com>".to_string()));
        assert_eq!(format_git_identity("Andy Pangaribuan", ""), Some("Andy Pangaribuan".to_string()));
        assert_eq!(format_git_identity("", "andy@example.com"), Some("<andy@example.com>".to_string()));
        assert_eq!(format_git_identity("", ""), None);
    }

    #[test]
    fn test_parse_unified_diff_clean() {
        let sample = r#"diff --git a/src/main.rs b/src/main.rs
index 66527a7..f27b1e0 100644
--- a/src/main.rs
+++ b/src/main.rs
@@ -11,3 +11,4 @@ mod cli;
 mod cli;
-const OLD: &str = "1";
+const NEW: &str = "2";
+const EXTRA: &str = "3";
"#;
        let files = parse_unified_diff(sample);
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, "src/main.rs");
        assert_eq!(files[0].added, 2);
        assert_eq!(files[0].deleted, 1);
        assert_eq!(files[0].lines.len(), 4);
        assert_eq!(files[0].lines[0].old_num, Some(11));
        assert_eq!(files[0].lines[0].new_num, Some(11));
        assert_eq!(files[0].lines[1].old_num, Some(12));
        assert_eq!(files[0].lines[1].new_num, None);
        assert_eq!(files[0].lines[2].old_num, None);
        assert_eq!(files[0].lines[2].new_num, Some(12));
        assert_eq!(files[0].lines[3].new_num, Some(13));
    }

    #[test]
    fn test_sanitize_remote_url_preserves_at_in_path_or_query() {
        assert_eq!(sanitize_remote_url("https://github.com/org/repo@v2?email=a@b.com"), "https://github.com/org/repo@v2?email=a@b.com");
        assert_eq!(sanitize_remote_url("https://user:ghp_12345@github.com/org/repo@v2"), "https://github.com/org/repo@v2");
    }

    #[test]
    fn test_parse_unified_diff_combined_merge_conflict() {
        let sample = r#"diff --cc src/app.rs
index 1111111,2222222..0000000
--- a/src/app.rs
+++ b/src/app.rs
@@@ -10,3 -10,3 +10,5 @@@ fn main() {
  let x = 1;
++<<<<<<< HEAD
 +let y = 2;
++=======
+ let y = 3;
++>>>>>>> feature
"#;
        let files = parse_unified_diff(sample);
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, "src/app.rs");
        assert!(files[0].added > 0);
    }

    #[test]
    fn test_is_transient_git_error_classification() {
        assert!(is_transient_git_error("fatal: unable to access 'https://github.com/x/y.git': Could not resolve host: github.com"));
        assert!(is_transient_git_error("error: RPC failed; HTTP 502 curl 22 The requested URL returned error: 502"));
        assert!(is_transient_git_error("fatal: unable to access: Operation timed out"));
        assert!(!is_transient_git_error("remote: Invalid username or token. Authentication failed (401)"));
        assert!(!is_transient_git_error("! [rejected] main -> main (non-fast-forward)"));
        assert!(!is_transient_git_error("remote: error: GH013: Repository rule violations found"));
        // Status-code digits inside host names, SHAs or paths must not decide the retry
        assert!(!is_transient_git_error("error: pathspec 'fix-5003' did not match any file(s) known to git"));
        assert!(!is_transient_git_error("fatal: bad object a5003fe"));
        assert!(!is_transient_git_error("fatal: 'ssl-config' does not appear to be a git repository"));
        assert!(is_transient_git_error("error: RPC failed; HTTP 503 curl 22"));
        // Certificate problems are permanent, even though they come with "unable to access"
        assert!(!is_transient_git_error("fatal: unable to access 'https://x/y.git/': SSL certificate problem: self-signed certificate"));
        assert!(is_transient_git_error(
            "fatal: unable to access 'https://x/y.git/': gnutls_handshake() failed: Error in the pull function."
        ));
    }

    #[test]
    fn test_render_interactive_git_menu_and_filter() {
        let full = render_interactive_git("");
        let lines: Vec<&str> = full.lines().collect();
        // 2 headers + 1 separator + 11 commands = 14 lines
        assert_eq!(lines.len(), 14);
        assert!(lines[0].starts_with("H\t") && lines[0].contains("workflow"));
        assert!(lines[1].starts_with("I\t") && lines[1].ends_with("\t-z"));
        assert_eq!(lines[8], "S\t \t");
        assert!(lines[9].starts_with("H\t") && lines[9].contains("account & auth"));
        assert!(lines[10].starts_with("I\t") && lines[10].ends_with("\taccount"));

        let filtered = render_interactive_git("clone");
        assert!(filtered.lines().any(|l| l.ends_with("\tclone")));
        assert!(!filtered.lines().any(|l| l.ends_with("\t-z")));
    }
}

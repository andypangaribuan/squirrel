/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

use crate::cli::{git_account, y_secret};
use crate::{color, util};
use std::collections::HashSet;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

const RETRY_MAX_ATTEMPTS: usize = 3;
const RETRY_DELAY_SECS: u64 = 1;
const DEFAULT_LOG_COUNT: usize = 20;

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
        "-s" => run_gits(args),
        "-p" => run_gitp(args),
        "-r" => run_gitr(args),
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
    let remote_url = get_remote_url(upstream.as_deref());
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
        let (a, b) = get_ahead_behind(up);
        ahead = a;
        behind = b;

        let sync_status = match (ahead, behind) {
            (0, 0) => color::green(&format!("✓ up to date with {}", up)),
            (a, 0) => color::yellow(&format!("↑ {} unpushed commit{} (ahead of {})", a, plural(a), up)),
            (0, b) => color::bold_red(&format!("↓ {} incoming commit{} (behind {})", b, plural(b), up)),
            (a, b) => color::bold_red(&format!("⇅ diverged from {} (↑ {} ahead, ↓ {} behind)", up, a, b)),
        };
        lines.push(format!("  {}", sync_status));
    } else {
        lines.push(format!("  {}", color::yellow("⚠ no upstream tracking branch configured")));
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

    let (_, status_out, _) = git_cmd_readonly(&["-c", "core.quotePath=false", "status", "--porcelain=v1"]);
    let parsed = parse_porcelain_status(&status_out);

    lines.push(String::new());
    if parsed.is_clean() {
        lines.push(color::green("✓ working tree clean"));
    } else {
        if !parsed.conflicts.is_empty() {
            lines.push(color::bold_red(&format!("conflicts ({}):", parsed.conflicts.len())));
            for file in &parsed.conflicts {
                lines.push(format!("  {}  {}", color::bold_red("U"), file));
            }
        }
        if !parsed.staged.is_empty() {
            lines.push(color::bold_green(&format!("staged ({}):", parsed.staged.len())));
            for (code, file) in &parsed.staged {
                lines.push(format!("  {}  {}", color::green(&code.to_string()), file));
            }
        }
        if !parsed.unstaged.is_empty() {
            lines.push(color::yellow(&format!("modified ({}):", parsed.unstaged.len())));
            for (code, file) in &parsed.unstaged {
                let badge = if *code == 'D' { color::red("D") } else { color::yellow(&code.to_string()) };
                lines.push(format!("  {}  {}", badge, file));
            }
        }
        if !parsed.untracked.is_empty() {
            lines.push(color::cyan(&format!("untracked ({}):", parsed.untracked.len())));
            for file in &parsed.untracked {
                lines.push(format!("  {}  {}", color::cyan("?"), file));
            }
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

pub fn run_gits(args: &[String]) {
    let mut allow_secret = false;
    let mut positional: Vec<String> = Vec::new();
    let mut explicit_paths: Option<Vec<String>> = None;
    for arg in args {
        if let Some(paths) = explicit_paths.as_mut() {
            paths.push(arg.clone());
        } else if arg == "-h" || arg == "--help" {
            print_gits_help();
            return;
        } else if arg == "--allow-secret" {
            allow_secret = true;
        } else if arg == "--" {
            explicit_paths = Some(Vec::new());
        } else {
            positional.push(arg.clone());
        }
    }

    ensure_git_repo();

    // Paths come after `--`, or are the trailing arguments that name a file or directory
    // (existing on disk or known to git, so deleted files count too).
    let (msg_parts, paths) = match explicit_paths {
        Some(paths) => (positional, paths),
        None => split_message_and_paths(&positional, is_commit_path),
    };

    let Some(branch) = get_symbolic_branch() else {
        eprintln!("{}", color::bold_red("✗ aborted: HEAD is detached — checkout a branch before running 'sq git -s'"));
        std::process::exit(1);
    };

    let (_, status_out, _) = git_cmd_readonly(&["-c", "core.quotePath=false", "status", "--porcelain=v1"]);
    let parsed_status = parse_porcelain_status(&status_out);
    if !parsed_status.conflicts.is_empty() {
        eprintln!("{}", color::bold_red("✗ aborted: unresolved merge conflict(s) detected:"));
        for path in &parsed_status.conflicts {
            eprintln!("  {}", color::red(path));
        }
        eprintln!("{}", color::yellow("Resolve conflicts before running 'sq git -s'."));
        std::process::exit(1);
    }

    if !allow_secret {
        let repo_root = get_repo_root();
        let unencrypted = y_secret::find_unencrypted_secrets(&repo_root);
        if !unencrypted.is_empty() {
            eprintln!("{}", color::bold_red("✗ aborted: unencrypted secret file(s) detected:"));
            for path in &unencrypted {
                eprintln!("  {}", color::red(path));
            }
            eprintln!("{}", color::yellow("Run 'sq y-secret -x' to encrypt them, or pass '--allow-secret' to override."));
            std::process::exit(1);
        }
    }

    let message = resolve_commit_message(&msg_parts);
    let upstream = get_upstream_ref();

    if !paths.is_empty() {
        let mut status_args = vec!["-c", "core.quotePath=false", "status", "--porcelain=v1", "--"];
        status_args.extend(paths.iter().map(|p| p.as_str()));
        let (status_ok, path_status, status_err) = git_cmd_readonly(&status_args);
        if !status_ok {
            eprintln!("{}", color::bold_red(&format!("Error running git status: {}", status_err.trim())));
            std::process::exit(1);
        }
        if path_status.trim().is_empty() {
            eprintln!("{}", color::bold_red(&format!("✗ aborted: no changes to commit in: {}", paths.join(" "))));
            std::process::exit(1);
        }
    }

    let has_changes = !parsed_status.is_clean();

    if has_changes {
        let mut add_args = vec!["add", "-A"];
        if !paths.is_empty() {
            add_args.push("--");
            add_args.extend(paths.iter().map(|p| p.as_str()));
        }
        let (add_ok, _, add_err) = git_cmd(&add_args);
        if !add_ok {
            eprintln!("{}", color::bold_red(&format!("Error running git add -A: {}", add_err.trim())));
            std::process::exit(1);
        }

        // With paths, `git commit -- <paths>` commits only those paths, even if other files are staged.
        let mut commit_args = vec!["commit", "-m", message.as_str()];
        if !paths.is_empty() {
            commit_args.push("--");
            commit_args.extend(paths.iter().map(|p| p.as_str()));
        }
        let (commit_ok, commit_out, commit_err) = git_cmd(&commit_args);
        if !commit_ok {
            let detail = if !commit_err.trim().is_empty() { commit_err.trim() } else { commit_out.trim() };
            eprintln!("{}", color::bold_red(&format!("Error running git commit: {}", detail)));
            std::process::exit(1);
        }

        let summary = commit_out.lines().next().unwrap_or("committed").trim();
        println!("{} {}", color::green("✓ committed:"), summary);
    } else {
        let (has_head, _, _) = git_cmd_readonly(&["rev-parse", "--verify", "HEAD"]);
        if !has_head {
            println!("{}", color::green("✓ nothing to commit (repository has no commits yet)"));
            return;
        }

        let has_unpushed = match &upstream {
            Some(up) => get_ahead_behind(up).0 > 0,
            None => true,
        };

        if !has_unpushed {
            println!("{}", color::green("✓ nothing to commit, branch is up to date"));
            return;
        }

        println!("{}", color::cyan("no local changes to commit — pushing unpushed commits..."));
    }

    let push_args: Vec<String> = if upstream.is_some() {
        vec!["push".to_string()]
    } else {
        let Some(remote) = resolve_default_remote() else {
            eprintln!("{}", color::bold_red("✗ no git remote configured; add one before pushing"));
            std::process::exit(1);
        };
        vec!["push".to_string(), "-u".to_string(), "--".to_string(), remote, format!("refs/heads/{}", branch)]
    };
    let push_arg_refs: Vec<&str> = push_args.iter().map(|s| s.as_str()).collect();

    for attempt in 1..=RETRY_MAX_ATTEMPTS {
        println!("{}", color::gray(&format!("pushing (attempt {}/{})...", attempt, RETRY_MAX_ATTEMPTS)));
        let (ok, out, err) = git_cmd(&push_arg_refs);
        if ok {
            println!("{}", color::bold_green("✓ pushed successfully"));
            if !out.trim().is_empty() {
                println!("{}", color::gray(out.trim()));
            }
            return;
        }

        let combined = format!("{}\n{}", err.trim(), out.trim());
        let raw_err = if !err.trim().is_empty() { err.trim() } else { out.trim() };
        let err_msg = git_account::redact_url_creds_in_text(raw_err);
        eprintln!("{}", color::red(&err_msg));

        if !is_transient_git_error(&combined) {
            std::process::exit(1);
        }

        if attempt < RETRY_MAX_ATTEMPTS {
            eprintln!("{}", color::yellow(&format!("push failed (transient), retrying in {}s...", RETRY_DELAY_SECS)));
            thread::sleep(Duration::from_secs(RETRY_DELAY_SECS));
        }
    }

    eprintln!("{}", color::bold_red(&format!("✗ git push failed after {} attempts", RETRY_MAX_ATTEMPTS)));
    std::process::exit(1);
}

pub fn run_gitp(args: &[String]) {
    for arg in args {
        if arg == "-h" || arg == "--help" {
            print_gitp_help();
            return;
        }
    }

    ensure_git_repo();

    for attempt in 1..=RETRY_MAX_ATTEMPTS {
        println!("{}", color::gray(&format!("pulling with rebase & autostash (attempt {}/{})...", attempt, RETRY_MAX_ATTEMPTS)));
        let (ok, out, err) = git_cmd(&["pull", "--rebase", "--autostash"]);
        if ok {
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

        if is_rebase_in_progress() || is_rebase_conflict(&combined) {
            eprintln!("{}", color::bold_red("✗ rebase conflict detected — resolve conflicts manually, then run 'git rebase --continue'"));
            std::process::exit(1);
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

pub fn run_gitr(args: &[String]) {
    let mut skip_confirm = false;
    for arg in args {
        if arg == "-h" || arg == "--help" {
            print_gitr_help();
            return;
        } else if arg == "-y" || arg == "--yes" || arg == "-f" || arg == "--force" {
            skip_confirm = true;
        } else if arg.starts_with('-') {
            eprintln!("{}", color::bold_red(&format!("Unknown option: {}", arg)));
            print_gitr_help();
            std::process::exit(1);
        }
    }

    ensure_git_repo();

    let branch = get_current_branch();
    let (fetch_ok, _, fetch_err) = git_cmd(&["fetch", "--quiet"]);
    if !fetch_ok {
        let safe_err = git_account::redact_url_creds_in_text(&fetch_err);
        eprintln!(
            "{} {}",
            color::yellow("⚠ git fetch failed (remote ref may be stale):"),
            color::gray(safe_err.lines().next().unwrap_or("fetch failed").trim())
        );
    }

    let (has_head, _, _) = git_cmd_readonly(&["rev-parse", "--verify", "HEAD"]);

    let target = if let Some(up) = get_upstream_ref() {
        up
    } else if has_head {
        let origin_branch = format!("origin/{}", branch);
        let (exists, _, _) = git_cmd_readonly(&["rev-parse", "--verify", "--", &origin_branch]);
        if exists {
            origin_branch
        } else {
            eprintln!("{}", color::yellow("⚠ no upstream branch found; resetting working tree to local HEAD"));
            "HEAD".to_string()
        }
    } else {
        "HEAD".to_string()
    };

    let (unpushed, behind) = if !has_head || target == "HEAD" { (0, 0) } else { get_ahead_behind(&target) };
    let (_, status_out, _) = git_cmd_readonly(&["-c", "core.quotePath=false", "status", "--porcelain=v1"]);
    let parsed = parse_porcelain_status(&status_out);

    let mut tracked_set: HashSet<&str> = HashSet::new();
    for p in &parsed.conflicts {
        tracked_set.insert(p.as_str());
    }
    for (_, p) in &parsed.staged {
        tracked_set.insert(p.as_str());
    }
    for (_, p) in &parsed.unstaged {
        tracked_set.insert(p.as_str());
    }
    let tracked_changes = tracked_set.len();
    let untracked_changes = parsed.untracked.len();

    if unpushed == 0 && behind == 0 && tracked_changes == 0 && untracked_changes == 0 {
        println!("{}", color::green("✓ nothing to reset, repository is already clean"));
        return;
    }

    let mut summary_parts = Vec::new();
    if unpushed > 0 {
        summary_parts.push(format!("{} unpushed commit{}", unpushed, plural(unpushed)));
    }
    if behind > 0 {
        summary_parts.push(format!("fast-forward {} incoming commit{}", behind, plural(behind)));
    }
    if tracked_changes > 0 {
        summary_parts.push(format!("{} modified/staged file{}", tracked_changes, plural(tracked_changes)));
    }
    if untracked_changes > 0 {
        summary_parts.push(format!("{} untracked item{}", untracked_changes, plural(untracked_changes)));
    }

    if !skip_confirm {
        println!("{} {} -> reset to {}", color::yellow("will apply:"), color::bold_red(&summary_parts.join(", ")), color::cyan(&target));
        print!("proceed with hard reset? [y/N]: ");
        let _ = io::stdout().flush();

        let mut input = String::new();
        if io::stdin().read_line(&mut input).is_err() {
            eprintln!("{}", color::yellow("cancelled"));
            return;
        }
        let ans = input.trim().to_lowercase();
        if ans != "y" && ans != "yes" {
            println!("{}", color::yellow("cancelled"));
            return;
        }
    }

    let mut reset_line = String::new();
    if has_head {
        if target.starts_with('-') {
            eprintln!("{}", color::bold_red(&format!("Refusing invalid reset target: {}", target)));
            std::process::exit(1);
        }
        let (reset_ok, reset_out, reset_err) = git_cmd(&["reset", "--hard", &target, "--"]);
        if !reset_ok {
            eprintln!("{}", color::bold_red(&format!("Error running git reset --hard {}: {}", target, reset_err.trim())));
            std::process::exit(1);
        }
        reset_line = reset_out.lines().next().unwrap_or("").trim().to_string();
    }

    let repo_root = get_repo_root();
    let repo_root_str = repo_root.to_string_lossy().to_string();
    let (clean_ok, clean_out, clean_err) = git_cmd(&["-C", &repo_root_str, "clean", "-fd"]);
    if !clean_ok {
        eprintln!("{}", color::bold_red(&format!("Error running git clean -fd: {}", clean_err.trim())));
        std::process::exit(1);
    }

    if has_head {
        println!("{} {} {}", color::bold_green("✓ hard reset to"), color::cyan(&target), color::gray(&reset_line));
    } else {
        println!("{}", color::bold_green("✓ cleaned untracked files"));
    }

    let removed_count = clean_out.lines().filter(|l| !l.trim().is_empty()).count();
    if removed_count > 0 {
        println!("{}", color::yellow(&format!("  cleaned {} untracked item{}", removed_count, plural(removed_count))));
    }
}

pub fn run_gitb(args: &[String]) {
    let mut direct: Option<String> = None;
    for arg in args {
        if arg == "-h" || arg == "--help" {
            print_gitb_help();
            return;
        } else if arg.starts_with('-') {
            eprintln!("{}", color::bold_red(&format!("Unknown option: {}", arg)));
            print_gitb_help();
            std::process::exit(1);
        } else if direct.is_none() {
            direct = Some(arg.clone());
        }
    }

    ensure_git_repo();

    if let Some(branch) = direct {
        checkout_branch(&branch, false);
        return;
    }

    let current = get_current_branch();
    let (_, local_out, _) = git_cmd_readonly(&["for-each-ref", "--format=%(refname:short)", "refs/heads"]);
    let (_, remote_out, _) = git_cmd_readonly(&["for-each-ref", "--format=%(refname:short)\t%(symref)", "refs/remotes"]);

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
    let mut count = DEFAULT_LOG_COUNT;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "-h" || arg == "--help" {
            print_gitl_help();
            return;
        } else if arg == "-n" {
            if i + 1 >= args.len() {
                eprintln!("{}", color::bold_red("Error: -n requires a positive integer count"));
                std::process::exit(1);
            }
            match args[i + 1].parse::<usize>() {
                Ok(n) if n > 0 && n <= i32::MAX as usize => count = n,
                _ => {
                    eprintln!("{}", color::bold_red(&format!("Invalid commit count: '{}'", args[i + 1])));
                    std::process::exit(1);
                }
            }
            i += 2;
        } else if let Ok(n) = arg.parse::<usize>()
            && n > 0
            && n <= i32::MAX as usize
        {
            count = n;
            i += 1;
        } else {
            eprintln!("{}", color::bold_red(&format!("Invalid argument: '{}'", arg)));
            print_gitl_help();
            std::process::exit(1);
        }
    }

    ensure_git_repo();

    let count_arg = format!("-{}", count);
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

    for arg in args {
        if arg == "-h" || arg == "--help" {
            print_gitd_help();
            return;
        } else if arg == "--staged" || arg == "--cached" || arg == "-s" {
            staged_only = true;
        } else {
            paths.push(arg.clone());
        }
    }

    ensure_git_repo();

    let mut diff_args: Vec<String> = vec![
        "--no-pager".into(),
        "-c".into(),
        "diff.mnemonicPrefix=false".into(),
        "-c".into(),
        "diff.noprefix=false".into(),
        "-c".into(),
        "core.quotePath=false".into(),
        "diff".into(),
        "--no-color".into(),
        "--no-ext-diff".into(),
    ];
    if staged_only {
        diff_args.push("--cached".into());
    } else {
        let (has_head, _, _) = git_cmd_readonly(&["rev-parse", "--verify", "HEAD"]);
        if has_head {
            diff_args.push("HEAD".into());
        } else {
            // Unborn HEAD: diff against Git's empty tree so staged files are still displayed
            diff_args.push("4b825dc642cb6eb9a060e54bf8d69288fbee4904".into());
        }
    }

    if !paths.is_empty() {
        diff_args.push("--".into());
        diff_args.extend(paths);
    }

    let arg_refs: Vec<&str> = diff_args.iter().map(|s| s.as_str()).collect();
    let (ok, out, err) = git_cmd(&arg_refs);
    if !ok {
        eprintln!("{}", color::bold_red(&format!("Error running git diff: {}", err.trim())));
        std::process::exit(1);
    }

    if out.trim().is_empty() {
        println!("{}", color::green("✓ no changes"));
        return;
    }

    let files = parse_unified_diff(&out);
    if files.is_empty() {
        println!("{}", color::green("✓ no changes"));
        return;
    }

    util::print(render_clean_diff(&files));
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
            let path = rest.rsplit_once(" b/").map(|(_, b)| b).unwrap_or(rest).to_string();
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
                rename_from = Some(from.to_string());
                continue;
            } else if let Some(to) = line.strip_prefix("rename to ") {
                file.path = to.to_string();
                if let Some(ref from) = rename_from {
                    file.badge = Some(format!("renamed from {}", from));
                } else {
                    file.badge = Some("renamed".to_string());
                }
                continue;
            } else if line.starts_with("Binary files ") && line.ends_with(" differ") {
                file.is_binary = true;
                continue;
            } else if let Some(plus_path) = line.strip_prefix("+++ b/") {
                if !plus_path.is_empty() {
                    file.path = plus_path.to_string();
                }
                continue;
            } else if let Some(minus_path) = line.strip_prefix("--- a/") {
                if file.badge.as_deref() == Some("deleted") && !minus_path.is_empty() {
                    file.path = minus_path.to_string();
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
            match &dl.kind {
                DiffLineKind::HunkSep(ctx) => {
                    let pad = " ".repeat(w * 2 + 1);
                    if ctx.is_empty() {
                        lines.push(color::gray(&format!("{} ⋮", pad)));
                    } else {
                        lines.push(color::gray(&format!("{} ⋮  {}", pad, ctx)));
                    }
                }
                DiffLineKind::Context => {
                    let o = dl.old_num.map(|n| n.to_string()).unwrap_or_default();
                    let n = dl.new_num.map(|n| n.to_string()).unwrap_or_default();
                    lines.push(format!("{} {}", color::gray(&format!("{:>w$} {:>w$} │", o, n, w = w)), dl.text));
                }
                DiffLineKind::Added => {
                    let n = dl.new_num.map(|n| n.to_string()).unwrap_or_default();
                    let gutter = color::green(&format!("{:>w$} {:>w$} │", "", n, w = w));
                    lines.push(format!("{} {}", gutter, color::green(&format!("+{}", dl.text))));
                }
                DiffLineKind::Deleted => {
                    let o = dl.old_num.map(|n| n.to_string()).unwrap_or_default();
                    let gutter = color::red(&format!("{:>w$} {:>w$} │", o, "", w = w));
                    lines.push(format!("{} {}", gutter, color::red(&format!("-{}", dl.text))));
                }
                DiffLineKind::Note => {
                    let pad = " ".repeat(w * 2 + 1);
                    lines.push(color::gray(&format!("{} │ {}", pad, dl.text)));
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
    let (ok, out, err) = if is_remote { git_cmd(&["switch", "--track", "--", target]) } else { git_cmd(&["switch", "--", target]) };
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

fn ensure_git_repo() {
    let (ok, out, _) = git_cmd_readonly(&["rev-parse", "--is-inside-work-tree"]);
    if !ok || out.trim() != "true" {
        eprintln!("{}", color::bold_red("Error: not inside a git repository"));
        std::process::exit(1);
    }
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

fn get_repo_root() -> PathBuf {
    let (ok, out, _) = git_cmd_readonly(&["rev-parse", "--show-toplevel"]);
    let trimmed = out.trim_end_matches(['\r', '\n']);
    if ok && !trimmed.is_empty() { PathBuf::from(trimmed) } else { PathBuf::from(".") }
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

fn get_ahead_behind(upstream: &str) -> (usize, usize) {
    let range = format!("HEAD...{}", upstream);
    let (ok, out, _) = git_cmd_readonly(&["rev-list", "--left-right", "--count", "--end-of-options", &range]);
    if !ok {
        return (0, 0);
    }
    let mut parts = out.split_whitespace();
    let ahead = parts.next().and_then(|s| s.parse::<usize>().ok()).unwrap_or(0);
    let behind = parts.next().and_then(|s| s.parse::<usize>().ok()).unwrap_or(0);
    (ahead, behind)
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
            let subj = parts.next().unwrap_or("").trim().to_string();
            if sha.is_empty() { None } else { Some((sha, rel, subj)) }
        })
        .collect()
}

/// Splits `sq git -s` arguments into commit message words and paths. Trailing arguments that are paths
/// are taken as the files to commit; everything before them is the message.
fn split_message_and_paths(args: &[String], is_path: impl Fn(&str) -> bool) -> (Vec<String>, Vec<String>) {
    let mut split = args.len();
    while split > 0 && is_path(&args[split - 1]) {
        split -= 1;
    }
    (args[..split].to_vec(), args[split..].to_vec())
}

fn is_commit_path(arg: &str) -> bool {
    if arg.is_empty() || arg.contains(char::is_whitespace) {
        return false;
    }
    if Path::new(arg).exists() {
        return true;
    }
    let (tracked, _, _) = git_cmd_readonly(&["ls-files", "--error-unmatch", "--", arg]);
    tracked
}

fn resolve_commit_message(parts: &[String]) -> String {
    let joined = parts.join(" ").trim().to_string();
    if joined.is_empty() { "updated".to_string() } else { joined }
}

fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

#[derive(Default, Debug, PartialEq, Eq)]
struct ParsedStatus {
    conflicts: Vec<String>,
    staged: Vec<(char, String)>,
    unstaged: Vec<(char, String)>,
    untracked: Vec<String>,
}

impl ParsedStatus {
    fn is_clean(&self) -> bool {
        self.conflicts.is_empty() && self.staged.is_empty() && self.unstaged.is_empty() && self.untracked.is_empty()
    }
}

fn parse_porcelain_status(output: &str) -> ParsedStatus {
    let mut parsed = ParsedStatus::default();
    for line in output.lines() {
        let bytes = line.as_bytes();
        if bytes.len() < 4 || !bytes[0].is_ascii() || !bytes[1].is_ascii() || bytes[2] != b' ' {
            continue;
        }
        let x = bytes[0] as char;
        let y = bytes[1] as char;
        let file = line[3..].to_string();

        if x == '?' && y == '?' {
            parsed.untracked.push(file);
            continue;
        }

        if x == 'U' || y == 'U' || (x == 'A' && y == 'A') || (x == 'D' && y == 'D') {
            parsed.conflicts.push(file);
            continue;
        }

        if x != ' ' {
            parsed.staged.push((x, file.clone()));
        }
        if y != ' ' {
            parsed.unstaged.push((y, file));
        }
    }
    parsed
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
       sq git -s [message] -- <file...>

{arguments}
  message          optional commit message (default: "updated")
  file...          commit only these files or directories; trailing arguments that exist
                   (or are tracked by git) are treated as files, the rest is the message.
                   Use `--` to mark where the files start explicitly.

{options}
  --allow-secret   skip the unencrypted .secret.yml safety check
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
usage: sq git -d [options] [path...]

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
    fn test_split_message_and_paths() {
        let files = ["src/a.rs", "README.md", "docs"];
        let is_path = |a: &str| files.contains(&a);
        let v = |xs: &[&str]| xs.iter().map(|x| x.to_string()).collect::<Vec<_>>();

        assert_eq!(split_message_and_paths(&v(&["fix login"]), is_path), (v(&["fix login"]), v(&[])));
        assert_eq!(split_message_and_paths(&v(&["fix", "login"]), is_path), (v(&["fix", "login"]), v(&[])));
        assert_eq!(
            split_message_and_paths(&v(&["fix login", "src/a.rs", "README.md"]), is_path),
            (v(&["fix login"]), v(&["src/a.rs", "README.md"]))
        );
        assert_eq!(split_message_and_paths(&v(&["src/a.rs", "docs"]), is_path), (v(&[]), v(&["src/a.rs", "docs"])));
        assert_eq!(split_message_and_paths(&v(&["update", "docs", "now"]), is_path), (v(&["update", "docs", "now"]), v(&[])));
        assert_eq!(split_message_and_paths(&v(&[]), is_path), (v(&[]), v(&[])));
    }

    #[test]
    fn test_resolve_commit_message() {
        assert_eq!(resolve_commit_message(&[]), "updated");
        assert_eq!(resolve_commit_message(&["   ".to_string()]), "updated");
        assert_eq!(resolve_commit_message(&["fix".to_string(), "login".to_string()]), "fix login");
    }

    #[test]
    fn test_parse_porcelain_status() {
        let sample = "M  src/main.rs\n M Cargo.toml\nAM src/new.rs\n?? temp.txt\nUU conflict.rs\n";
        let parsed = parse_porcelain_status(sample);
        assert!(!parsed.is_clean());
        assert_eq!(parsed.conflicts, vec!["conflict.rs"]);
        assert_eq!(parsed.staged, vec![('M', "src/main.rs".to_string()), ('A', "src/new.rs".to_string())]);
        assert_eq!(parsed.unstaged, vec![('M', "Cargo.toml".to_string()), ('M', "src/new.rs".to_string())]);
        assert_eq!(parsed.untracked, vec!["temp.txt"]);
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
    fn test_parse_porcelain_status_utf8_and_malformed_lines() {
        // Must never panic on non-ASCII bytes or short lines
        let sample = "é\nM  café/日本語.rs\n?? naïve.txt\n\nXY\n";
        let parsed = parse_porcelain_status(sample);
        assert_eq!(parsed.staged, vec![('M', "café/日本語.rs".to_string())]);
        assert_eq!(parsed.untracked, vec!["naïve.txt".to_string()]);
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

/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! `sq git -s`: commit all changes, or only the named files, and push. Everything that can stop it is checked before
//! the first change is made, and the list it prints is read from the finished commit.

use super::secrets::CommitCheck;
use super::select::{self, Finder, Selection};
use super::status::{GitPath, Status, Unfinished, show};
use super::*;
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;

/// The list of committed files stops here; a commit can have thousands
const MAX_LISTED_FILES: usize = 50;

pub fn run_gits(args: &[String]) {
    let mut allow_secret = false;
    let mut before: Vec<String> = Vec::new();
    let mut after: Option<Vec<String>> = None;
    for arg in args {
        if let Some(files) = after.as_mut() {
            files.push(arg.clone());
        } else if arg == "-h" || arg == "--help" {
            print_gits_help();
            return;
        } else if arg == "--allow-secret" {
            allow_secret = true;
        } else if arg == "--" {
            after = Some(Vec::new());
        } else if arg.starts_with('-') && !arg.contains(char::is_whitespace) {
            reject_option(arg, print_gits_help);
        } else {
            // Also a quoted message that starts with a dash: "- fix the port"
            before.push(arg.clone());
        }
    }

    ensure_git_repo();
    let unfinished = read_unfinished();
    let Some(branch) = get_symbolic_branch() else {
        let next = match unfinished.first() {
            Some(op) => format!("{} is not finished, run '{}' or '{}' first", op.name(), op.commands().0, op.commands().1),
            None => "checkout a branch before running 'sq git -s'".to_string(),
        };
        fail(&format!("✗ aborted: HEAD is detached — {}", next));
    };

    let root = get_repo_root();
    let status = read_status();
    if !status.conflicts.is_empty() {
        eprintln!("{}", color::bold_red("✗ aborted: unresolved merge conflict(s) detected:"));
        for path in &status.conflicts {
            eprintln!("  {}", color::red(&show(path)));
        }
        eprintln!("{}", color::yellow("Resolve conflicts before running 'sq git -s'."));
        std::process::exit(1);
    }

    let Selection { message, files } = select_files(&before, after.as_deref(), &status, &root);
    let files = files.as_ref();
    // Git refuses a commit of single files in these states, but only after they were staged
    let whole = unfinished.iter().find(|op| matches!(op, Unfinished::Merge | Unfinished::CherryPick | Unfinished::CherryPicks));
    if let (Some(op), Some(_)) = (whole, files) {
        fail(&format!("✗ aborted: {} is not finished and can only be committed as a whole: sq git -s \"message\"", op.name()));
    }

    let upstream = get_upstream_ref();
    let follows_local = upstream.is_some() && is_upstream_local();
    let remote = get_push_remote(&branch).or_else(resolve_default_remote);
    let mut check = CommitCheck::default();
    if !allow_secret {
        stop_on_plaintext_files(&root);
        stop_on_plaintext_commits(&mut check, &root, remote.as_deref(), Moment::BeforeCommit);
    }

    let merging = unfinished.contains(&Unfinished::Merge);
    let has_changes = merging || !status.changed_paths().is_empty();
    let committed = if has_changes { commit(&root, &resolve_commit_message(&message), files, &status, merging) } else { None };
    print_left_out(&status, files, committed.as_ref());
    if committed.is_none() {
        if !has_head() {
            println!("{}", color::green("✓ nothing to commit (repository has no commits yet)"));
            return;
        }
        if let Some(up) = upstream.as_ref().filter(|up| get_ahead_behind(up).is_ok_and(|(ahead, _)| ahead == 0)) {
            if follows_local {
                // that says nothing about a server
                println!(
                    "{}",
                    color::yellow(&format!(
                        "nothing to commit, and nothing pushed: {} follows {} in this repository",
                        show(branch.as_bytes()),
                        up
                    ))
                );
                print_push_command(&branch, remote.as_deref());
            } else {
                println!("{}", color::green("✓ nothing to commit, branch is up to date"));
            }
            return;
        }
        println!("{}", color::cyan("no local changes to commit — pushing unpushed commits..."));
    }
    if !allow_secret {
        let moment = if committed.is_some() { Moment::Committed } else { Moment::NothingToCommit };
        stop_on_plaintext_commits(&mut check, &root, remote.as_deref(), moment);
    }

    let report = match (&upstream, &remote) {
        (Some(_), _) => push(&[]),
        (None, Some(remote)) => push(&["-u", "--", remote, &format!("refs/heads/{}", branch)]),
        (None, None) => fail(NO_REMOTE),
    };
    let (sent, other) = parse_report(&report);
    let own = |s: &&Sent| s.is_from(&branch);
    if sent.iter().filter(own).any(|s| !s.stays_here()) {
        println!("{}", color::bold_green("✓ pushed successfully"));
        if !other.is_empty() {
            println!("{}", color::gray(&other.join("\n")));
        }
        return;
    }
    // Git was content, but its settings name something else than this branch
    eprintln!("{}", color::bold_red(&format!("✗ NOT pushed: git sent nothing of {} to a server", show(branch.as_bytes()))));
    let why = match sent.iter().find(own) {
        Some(s) => format!("It is set up to push it to {} in this repository (branch.{}.remote is '.').", s.to_name(), branch),
        None => "Its settings name other branches (push.default, or remote.<name>.push).".to_string(),
    };
    eprintln!("{}", color::yellow(&show(why.as_bytes())));
    print_push_command(&branch, remote.as_deref());
    std::process::exit(1);
}

const NO_REMOTE: &str = "✗ no git remote configured; add one before pushing";

/// How to send this branch to a server when the settings of git don't. A branch that follows one with another name there
/// goes to that one.
fn print_push_command(branch: &str, remote: Option<&str>) {
    let Some(remote) = remote else {
        return eprintln!("{}", color::yellow(NO_REMOTE.trim_start_matches("✗ ")));
    };
    let merge = git_cmd_readonly(&["config", "--get", &format!("branch.{}.merge", branch)]).1;
    let there = merge.trim().strip_prefix("refs/heads/").filter(|there| *there != branch && !is_upstream_local());
    let command = match there {
        Some(there) => format!("git push {} {}", util::shell_word(remote), util::shell_word(&format!("{}:{}", branch, there))),
        None => format!("git push -u {} {}", util::shell_word(remote), util::shell_word(branch)),
    };
    eprintln!("{} {}", color::yellow("To send it:"), show(command.as_bytes()));
}

/// What became of one name in a push: a line of `git push --porcelain`, `<sign>\t<from>:<to>\t<what happened>`, below
/// the line `To <address>`.
#[derive(Debug, PartialEq, Eq)]
struct Sent<'a> {
    address: &'a str,
    sign: &'a str,
    from: &'a str,
    to: &'a str,
    what: &'a str,
}

impl Sent<'_> {
    /// It is this branch, and it is there now: new, changed or as it was before.
    fn is_from(&self, branch: &str) -> bool {
        let own = self.from == "HEAD" || self.from.strip_prefix("refs/heads/") == Some(branch);
        own && matches!(self.sign, " " | "+" | "*" | "=")
    }

    /// A push from this repository to itself.
    fn stays_here(&self) -> bool {
        self.address == "."
    }

    fn to_name(&self) -> &str {
        self.to.strip_prefix("refs/heads/").unwrap_or(self.to)
    }
}

/// The names in the output of `git push --porcelain`, and the lines that are something else.
fn parse_report(output: &str) -> (Vec<Sent<'_>>, Vec<&str>) {
    let (mut sent, mut other) = (Vec::new(), Vec::new());
    let mut address = None;
    for line in output.lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        if let Some(to) = line.strip_prefix("To ") {
            address = Some(to);
        } else if let (Some(address), [sign, names, what]) = (address, &fields[..])
            && let Some((from, to)) = names.split_once(':')
            && sign.len() == 1
        {
            sent.push(Sent { address, sign, from, to, what });
        } else if !(line == "Done" && address.is_some()) && !line.trim().is_empty() {
            other.push(line);
        }
    }
    (sent, other)
}

/// Splits the arguments into message and files, or stops when one of them cannot be used.
fn select_files(before: &[String], after: Option<&[String]>, status: &Status, root: &Path) -> Selection {
    let changed = status.changed_paths();
    let prefix = get_repo_prefix();
    let finder = Finder { root, prefix: &prefix, status, changed: &changed };
    let near = |arg: &str, whole: bool| select::closest(arg, whole, &changed, &prefix);
    match select::choose(before, after, &changed, |arg| finder.look(arg), near) {
        Ok(selection) => selection,
        Err(refused) => {
            eprintln!("{}", color::bold_red("✗ aborted: nothing was committed or pushed"));
            for refused in refused {
                let arg = if refused.arg.is_empty() { "''".to_string() } else { show(refused.arg.as_bytes()) };
                eprintln!("  {}  {}", color::red(&arg), refused.why);
            }
            eprintln!("{}", color::yellow("'sq git -z' lists the changed files."));
            eprintln!("{}", color::yellow("If a word above belongs to the message: sq git -s \"message\" -- [file...]"));
            std::process::exit(1);
        }
    }
}

fn stop_on_plaintext_files(root: &Path) {
    let found = secrets::in_working_tree(root).unwrap_or_else(|e| fail(&format!("✗ aborted: could not check for secret files: {}", e)));
    if found.is_empty() {
        return;
    }
    eprintln!("{}", color::bold_red("✗ aborted: unencrypted secret file(s) detected:"));
    for path in &found {
        eprintln!("  {}", color::red(&show(path.as_os_str().as_bytes())));
    }
    eprintln!("{}", color::yellow("Run 'sq y-secret -x' to encrypt them, or pass '--allow-secret' to override."));
    std::process::exit(1);
}

/// When the commits are checked: once before the commit, and again right before the push.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Moment {
    BeforeCommit,
    Committed,
    NothingToCommit,
}

/// The commits that are not pushed yet, with the one just made.
fn stop_on_plaintext_commits(check: &mut CommitCheck, root: &Path, remote: Option<&str>, moment: Moment) {
    // Without a remote the push stops later on, so nothing can leak
    let Some(remote) = remote else {
        return;
    };
    let state = match moment {
        Moment::BeforeCommit => "✗ aborted, nothing was committed or pushed",
        Moment::Committed => "✗ committed, but NOT pushed",
        Moment::NothingToCommit => "✗ aborted, nothing was pushed",
    };
    let leaks = check
        .leaks(root, remote, moment != Moment::BeforeCommit)
        .unwrap_or_else(|e| fail(&format!("{}: could not check the commits for secrets: {}", state, e)));
    if leaks.is_empty() {
        return;
    }
    eprintln!("{}", color::bold_red(&format!("{}: unencrypted secret file(s) in commits that are not pushed yet:", state)));
    for line in secrets::describe(root, &leaks) {
        eprintln!("  {}", color::red(&line));
    }
    eprintln!("{}", color::yellow("Encrypting the file now does not change these commits; pushing them would publish the old content."));
    match secrets::undo_command(root, &leaks) {
        Some(undo) => {
            eprintln!("{}", color::yellow("To fix it, turn these commits (and all after them) back into uncommitted changes:"));
            eprintln!("  {}", undo);
            eprintln!("{}", color::yellow("Then encrypt the file ('sq y-secret -x') and run 'sq git -s' again."));
        }
        None => {
            eprintln!("{}", color::yellow("To fix it, take the file out of these commits:"));
            eprintln!("  git commit --amend  (the newest commit)  or  git rebase -i  (an older one)");
            let path = util::shell_word(&show(&leaks[0].path));
            eprintln!("  or, for the whole history:  git filter-repo --invert-paths --path {}", path);
        }
    }
    eprintln!("{}", color::yellow("Or pass '--allow-secret' to push them as they are."));
    std::process::exit(1);
}

/// Stages and commits. Returns the files in the new commit, or `None` when nothing was left to commit after staging.
fn commit(root: &Path, message: &str, files: Option<&BTreeSet<GitPath>>, status: &Status, merging: bool) -> Option<BTreeSet<GitPath>> {
    let index_only = files.is_some_and(|files| must_commit_index(root, files, status));
    if let Err(e) = stage(root, files, status) {
        fail(&format!("Error running git add: {}", e));
    }
    let is_nothing_staged = || {
        let args = ["diff", "--cached", "--quiet", "--ignore-submodules=none"];
        run_git(git_command(&args).current_dir(root), &[]).is_ok()
    };
    if files.is_none() && !merging && is_nothing_staged() {
        return None;
    }

    let old_head = commit_id("HEAD");
    let committed = match files.filter(|_| !index_only) {
        // `git commit` with paths commits only those, even if other files are staged
        Some(files) => {
            let args = ["--literal-pathspecs", "commit", "-m", message, "--pathspec-from-file=-", "--pathspec-file-nul"];
            run_git(git_command(&args).current_dir(root), &nul_separated(files))
        }
        None => run_git(git_command(&["commit", "-m", message]).current_dir(root), &[]),
    };
    match committed {
        Ok((out, _)) => {
            let summary = String::from_utf8_lossy(&out).lines().next().unwrap_or("committed").trim().to_string();
            println!("{} {}", color::green("✓ committed:"), summary);
        }
        Err(e) => fail(&format!("Error running git commit: {}", e)),
    }
    let committed = committed_files(root, old_head.as_deref()).unwrap_or_else(|e| fail(&format!("✗ committed, but not pushed: {}", e)));
    for (letter, path) in committed.iter().take(MAX_LISTED_FILES) {
        println!("  {}  {}", change_badge(*letter), show(path));
    }
    if committed.len() > MAX_LISTED_FILES {
        println!("{}", color::gray(&format!("  … and {} more files", committed.len() - MAX_LISTED_FILES)));
    }
    Some(committed.into_iter().map(|(_, path)| path).collect())
}

/// `git commit` with paths takes the files from disk. A file that was taken out of git but still exists
/// (`git rm --cached`) would come back that way, so then the index is committed as it is. That gives the same commit as
/// long as nothing else is staged.
fn must_commit_index(root: &Path, files: &BTreeSet<GitPath>, status: &Status) -> bool {
    let is_kept = |path: &GitPath| root.join(OsStr::from_bytes(path)).symlink_metadata().is_ok() && !status.untracked.contains(path);
    let removed = status.tracked.iter().find(|c| (c.staged, c.unstaged) == ('D', '.') && files.contains(&c.path) && is_kept(&c.path));
    let Some(removed) = removed else {
        return false;
    };
    if status.tracked.iter().any(|c| c.staged != '.' && !files.contains(&c.path)) {
        eprintln!("{}", color::bold_red("✗ aborted: nothing was committed or pushed"));
        eprintln!(
            "  {}  was taken out of git but is still on disk; git cannot commit that while other files are staged",
            show(&removed.path)
        );
        eprintln!(
            "{}",
            color::yellow("Commit everything (sq git -s \"message\"), or unstage the other files first (git restore --staged <file>).")
        );
        std::process::exit(1);
    }
    true
}

fn stage(root: &Path, files: Option<&BTreeSet<GitPath>>, status: &Status) -> Result<(), String> {
    let Some(files) = files else {
        return run_git(git_command(&["add", "-A"]).current_dir(root), &[]).map(|_| ());
    };
    // What is staged completely needs no `git add`, and git fails for a file that is gone from the index already
    let unstaged = status.tracked.iter().filter(|c| c.unstaged != '.').map(|c| &c.path);
    let paths: BTreeSet<GitPath> =
        unstaged.chain(&status.untracked).chain(&status.nested).filter(|p| files.contains(*p)).cloned().collect();
    if paths.is_empty() {
        return Ok(());
    }
    let args = ["--literal-pathspecs", "add", "-A", "--pathspec-from-file=-", "--pathspec-file-nul"];
    run_git(git_command(&args).current_dir(root), &nul_separated(&paths)).map(|_| ())
}

fn nul_separated(paths: &BTreeSet<GitPath>) -> Vec<u8> {
    paths.iter().flat_map(|p| p.iter().copied().chain([0])).collect()
}

/// What the new commit changed, as git recorded it.
fn committed_files(root: &Path, old_head: Option<&str>) -> Result<Vec<(char, GitPath)>, String> {
    let mut args = vec!["diff-tree", "-r", "-z", "--name-status", "--no-renames", "--no-commit-id", "--ignore-submodules=none"];
    match old_head {
        Some(old) => args.extend([old, "HEAD"]),
        None => args.extend(["--root", "HEAD"]),
    }
    args.push("--");
    let (output, _) = run_git(git_command(&args).current_dir(root), &[])?;
    let fields: Vec<&[u8]> = output.split(|b| *b == 0).filter(|f| !f.is_empty()).collect();
    Ok(fields.as_chunks::<2>().0.iter().map(|[letter, path]| (letter[0] as char, path.to_vec())).collect())
}

/// Every change that the commit does not have, so that a green line does not hide it.
fn print_left_out(status: &Status, files: Option<&BTreeSet<GitPath>>, committed: Option<&BTreeSet<GitPath>>) {
    let changed = status.changed_paths();
    let other = files.map_or(0, |files| changed.difference(files).count());
    if other > 0 {
        println!("{}", color::gray(&format!("  not committed: {} other changed file{} ('sq git -z' lists them)", other, plural(other))));
    }

    let none = BTreeSet::new();
    let committed = committed.unwrap_or(&none);
    let missing: Vec<&GitPath> = files.unwrap_or(&changed).difference(committed).collect();
    if !missing.is_empty() {
        // Mostly a change that was undone while it was staged, so there is nothing left of it
        let still_changed = read_status().changed_paths();
        for path in missing.into_iter().filter(|path| still_changed.contains(*path)) {
            println!("{}", color::yellow(&format!("  not committed: git left out {}", show(path))));
        }
    }
    for repo in status.nested.iter().filter(|repo| committed.contains(*repo)) {
        let text = format!("  {}/ is another git repository: the commit has only a link to it, not its files", show(repo));
        println!("{}", color::yellow(&text));
    }
    for lib in &status.dirty_submodules {
        println!("{}", color::yellow(&format!("  not committed: changes inside the submodule {} (commit them in that folder)", show(lib))));
    }
    for warning in &status.warnings {
        println!("{}", color::yellow(&format!("  ⚠ {}", warning)));
    }
}

/// Pushes, and returns what git says about each name. Exit code 0 only means that nothing it was set up to push failed.
fn push(args: &[&str]) -> String {
    let args = [&["push", "--porcelain"][..], args].concat();
    for attempt in 1..=RETRY_MAX_ATTEMPTS {
        println!("{}", color::gray(&format!("pushing (attempt {}/{})...", attempt, RETRY_MAX_ATTEMPTS)));
        let (ok, out, err) = git_cmd(&args);
        if ok {
            return out;
        }

        let (sent, other) = parse_report(&out);
        let refused = sent.iter().filter(|s| s.sign == "!").map(|s| format!("{} -> {}: {}", s.from, s.to_name(), s.what));
        let said = other.iter().map(|line| line.to_string()).chain(refused).chain([err.trim().to_string()]);
        let said = said.filter(|line| !line.is_empty()).collect::<Vec<_>>().join("\n");
        eprintln!("{}", color::red(&git_account::redact_url_creds_in_text(&said)));

        if !is_transient_git_error(&said) {
            std::process::exit(1);
        }

        if attempt < RETRY_MAX_ATTEMPTS {
            eprintln!("{}", color::yellow(&format!("push failed (transient), retrying in {}s...", RETRY_DELAY_SECS)));
            thread::sleep(Duration::from_secs(RETRY_DELAY_SECS));
        }
    }

    fail(&format!("✗ git push failed after {} attempts", RETRY_MAX_ATTEMPTS));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What git 2.47 prints.
    #[test]
    fn test_parse_report() {
        let output = "hook says hello\nTo ../remote.git\n*\trefs/heads/dev:refs/heads/dev\t[new branch]\n\
            =\trefs/heads/main:refs/heads/main\t[up to date]\nbranch 'dev' set up to track 'origin/dev'.\nDone\n";
        let (sent, other) = parse_report(output);
        assert_eq!(other, ["hook says hello", "branch 'dev' set up to track 'origin/dev'."]);
        assert!(sent[0].is_from("dev") && !sent[0].is_from("main") && !sent[0].stays_here());
        assert!(sent[1].is_from("main") && sent[1].to_name() == "main");

        let signs = |sign: &str, from: &str| {
            let output = format!("To .\n{sign}\t{from}:refs/heads/x\t[what] (why)\nDone\n");
            let (sent, other) = parse_report(&output);
            assert!(sent.len() == 1 && other.is_empty() && sent[0].stays_here() && sent[0].what == "[what] (why)");
            sent[0].is_from("main")
        };
        assert!([" ", "+", "*", "="].iter().all(|sign| signs(sign, "refs/heads/main") && signs(sign, "HEAD")));
        assert!(!signs("!", "refs/heads/main") && !signs("-", "") && !signs("*", "refs/heads/main2") && !signs("*", "refs/tags/main"));

        // Without the line about the server it is something that a hook prints
        assert_eq!(parse_report("*\ta:b\tc\nDone\n"), (vec![], vec!["*\ta:b\tc", "Done"]));
        assert_eq!(parse_report(""), (vec![], vec![]));
    }
}

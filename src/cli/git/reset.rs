/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! `sq git -r`: hard reset to the upstream. It throws work away, so it first lists everything it is going to touch,
//! and then touches nothing else.

use super::status::{self, Change, GitPath, Status, Untracked, show};
use super::*;
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;

/// Dropped commits listed by name; the total is always shown
const MAX_LISTED_COMMITS: usize = 15;
/// More paths than this do not fit on a command line safely
const MAX_PATH_ARGS: usize = 500;

/// Everything the reset is going to do.
struct Plan {
    /// As the user knows it: `origin/main`, or `HEAD` without an upstream
    target: String,
    /// The commit to go to; `None` in a repository without commits
    commit: Option<String>,
    old_head: Option<String>,
    dropped: usize,
    incoming: usize,
    status: Status,
    untracked: Vec<Untracked>,
    /// Edited files that git does not report, because they are marked `assume-unchanged`
    hidden: Vec<GitPath>,
    /// Ignored files in the place of a file from the target
    replaced: Vec<Untracked>,
    /// Merge, cherry-pick or revert that ends with the reset
    ends: Vec<&'static str>,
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
            reject_option(arg, print_gitr_help);
        } else {
            eprintln!("{}", color::bold_red("✗ aborted: 'sq git -r' takes no file names, it always resets the whole repository"));
            eprintln!("To undo the changes in one file: git restore --staged --worktree -- {}", util::shell_single_quote(arg));
            std::process::exit(1);
        }
    }

    ensure_git_repo();
    let unfinished = read_unfinished();
    if let Some(op) = unfinished.iter().find(|op| op.survives_reset()) {
        let (go_on, cancel) = op.commands();
        eprintln!("{}", color::bold_red(&format!("✗ aborted: {} is not finished, and a hard reset would leave it behind", op.name())));
        eprintln!("{}", color::yellow(&format!("Cancel it with '{}' (or go on with '{}'), then run 'sq git -r' again.", cancel, go_on)));
        std::process::exit(1);
    }

    let (fetch_ok, _, fetch_err) = git_cmd(&["fetch", "--quiet"]);
    if !fetch_ok {
        let safe_err = git_account::redact_url_creds_in_text(&fetch_err);
        eprintln!(
            "{} {}",
            color::yellow("⚠ git fetch failed (remote ref may be stale):"),
            color::gray(safe_err.lines().next().unwrap_or("fetch failed").trim())
        );
    }

    let root = get_repo_root();
    let git_dir = status::git_dir().unwrap_or_else(|e| fail(&format!("Error: {}", e)));
    let mut plan = make_plan(&root, &git_dir).unwrap_or_else(|e| fail(&format!("✗ aborted, nothing was reset: {}", e)));
    plan.ends = unfinished.iter().map(|op| op.name()).collect();

    let summary = summary(&plan);
    if summary.is_empty() {
        let clean = plan.status.is_clean() && plan.status.warnings.is_empty();
        println!("{}", color::green(if clean { "✓ nothing to reset, repository is already clean" } else { "✓ nothing to reset" }));
        print_not_touched(&plan.status);
        return;
    }
    print_plan(&plan);
    println!("{} {} -> reset to {}", color::yellow("will apply:"), color::bold_red(&summary.join(", ")), color::cyan(&plan.target));

    if !skip_confirm {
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
        if is_outdated(&plan, commit_id("HEAD"), &read_status()) {
            fail("✗ aborted, nothing was reset: something changed while the question was open. Run 'sq git -r' again to see the new list.");
        }
    }

    // The merge had put local changes aside when it started; ending it leaves them in the stash
    let has_autostash = git_dir.join("MERGE_AUTOSTASH").exists();
    apply(&plan, &root);
    if has_autostash {
        println!("{}", color::yellow("  the changes that the merge had put aside are in the stash now: git stash list"));
    }
}

fn make_plan(root: &Path, git_dir: &Path) -> Result<Plan, String> {
    let old_head = commit_id("HEAD");
    let origin = format!("origin/{}", get_current_branch());
    let (target, commit) = if let Some(upstream) = get_upstream_ref() {
        let commit = commit_id("@{u}").ok_or_else(|| format!("{} is not a commit", upstream))?;
        (upstream, Some(commit))
    } else if let Some(commit) = commit_id(&format!("refs/remotes/{}", origin)) {
        (origin, Some(commit))
    } else {
        if old_head.is_some() {
            eprintln!("{}", color::yellow("⚠ no upstream branch found; resetting working tree to local HEAD"));
        }
        ("HEAD".to_string(), old_head.clone())
    };

    let (dropped, incoming) = match &commit {
        Some(commit) if old_head.is_some() => get_ahead_behind(commit)?,
        // Without a commit of its own, the branch gets the whole history
        Some(commit) => (0, git_cmd_readonly(&["rev-list", "--count", commit]).1.trim().parse().unwrap_or(1)),
        None => (0, 0),
    };
    let status = status::read()?;
    let unmarked = UnmarkedIndex::create(root, git_dir)?;
    let hidden = unmarked.as_ref().map_or(Ok(Vec::new()), |index| hidden_edits(index, &status))?;
    // Also without incoming commits: a file that was taken out of git, or replaced by something else, comes back
    let replaced = match &commit {
        Some(new) => ignored_in_the_way(root, &target, new, unmarked.as_ref(), &status)?,
        None => Vec::new(),
    };
    let untracked = status::group_untracked(root, &status.untracked)?;
    Ok(Plan { target, commit, old_head, dropped, incoming, status, untracked, hidden, replaced, ends: Vec::new() })
}

/// Files marked with `git update-index --assume-unchanged` are left out of every status, but a hard reset still
/// overwrites edits in them. They show up in this copy of the index, which does not have the marks.
pub struct UnmarkedIndex(PathBuf);

impl UnmarkedIndex {
    /// `None` when no file is marked.
    fn create(root: &Path, git_dir: &Path) -> Result<Option<Self>, String> {
        let (files, _) = run_git(git_command(&["ls-files", "-v", "-z"]).current_dir(root), &[])?;
        // `<letter> <path>`; the letter is small for a marked file
        let marked = files.split(|b| *b == 0).filter(|r| r.len() > 2 && r[0].is_ascii_lowercase());
        let marked: Vec<u8> = marked.flat_map(|r| r[2..].iter().copied().chain([0])).collect();
        if marked.is_empty() {
            return Ok(None);
        }

        let copy = UnmarkedIndex(git_dir.join(format!("index.sq-{}", std::process::id())));
        fs::copy(git_dir.join("index"), &copy.0).map_err(|e| format!("cannot copy the index: {}", e))?;
        let mut unmark = git_command(&["update-index", "--no-assume-unchanged", "-z", "--stdin"]);
        run_git(unmark.current_dir(root).env("GIT_INDEX_FILE", &copy.0), &marked)?;
        Ok(Some(copy))
    }
}

impl Drop for UnmarkedIndex {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn hidden_edits(index: &UnmarkedIndex, status: &Status) -> Result<Vec<GitPath>, String> {
    let known: BTreeSet<&GitPath> = status.tracked.iter().map(|c| &c.path).collect();
    let seen = status::read_with_index(&index.0)?;
    Ok(seen.tracked.into_iter().map(|c| c.path).filter(|p| !known.contains(p)).collect())
}

/// Ignored files that a reset or a pull writes over, because the target has a file in that place. Another git repository
/// in such a place is an error: git would write into it, or delete it together with its history.
pub fn ignored_in_the_way(
    root: &Path,
    target: &str,
    new: &str,
    index: Option<&UnmarkedIndex>,
    status: &Status,
) -> Result<Vec<Untracked>, String> {
    // Every path that is not in the index and on disk the way the target has it: those are the places the reset writes to
    let mut cmd = git_command(&["diff-index", "-z", "--raw", "--no-renames", "--ignore-submodules=none", new, "--"]);
    if let Some(index) = index {
        cmd.env("GIT_INDEX_FILE", &index.0);
    }
    let (output, _) = run_git(cmd.current_dir(root).env("GIT_OPTIONAL_LOCKS", "0"), &[])?;
    let fields: Vec<&[u8]> = output.split(|b| *b == 0).filter(|f| !f.is_empty()).collect();
    let mut places: BTreeSet<GitPath> = BTreeSet::new();
    for [record, path] in fields.as_chunks::<2>().0 {
        // `:<mode in the target> <mode now> ...`; zeros when the target has nothing in this place
        let mode = record.get(1..7).filter(|mode| *mode != b"000000");
        let (Some(mode), Some(place)) = (mode, occupied(root, path)) else { continue };
        // Git leaves a folder alone when a submodule belongs there
        if mode == b"160000" && root.join(OsStr::from_bytes(place)).is_dir() {
            continue;
        }
        if is_repository(root, place) {
            return Err(repository_in_the_way(target, place));
        }
        places.insert(place.to_vec());
    }
    if places.is_empty() {
        return Ok(Vec::new());
    }

    let listed: BTreeSet<&GitPath> = status.untracked.iter().collect();
    let mut ignored = Vec::new();
    for path in not_in_git(root, &places)? {
        if let Some(repository) = path.strip_suffix(b"/") {
            return Err(repository_in_the_way(target, repository));
        }
        if !listed.contains(&path) {
            ignored.push(path);
        }
    }
    Ok(status::group(&ignored, &places.into_iter().collect()))
}

fn repository_in_the_way(target: &str, place: &[u8]) -> String {
    format!("{}/ is another git repository, and {} has files of its own in that place. Move the folder away first", show(place), target)
}

/// What is on disk where `path` has to go: the path itself, or something in the place of one of its folders.
fn occupied<'a>(root: &Path, path: &'a [u8]) -> Option<&'a [u8]> {
    let kind = |p: &[u8]| fs::symlink_metadata(root.join(OsStr::from_bytes(p))).ok();
    for folder in status::parents(path) {
        if !kind(folder)?.is_dir() || is_repository(root, folder) {
            return Some(folder);
        }
    }
    kind(path).map(|_| path)
}

fn is_repository(root: &Path, folder: &[u8]) -> bool {
    fs::symlink_metadata(root.join(OsStr::from_bytes(folder)).join(".git")).is_ok()
}

/// Everything in these places that is not in git, with the ignored files. A path with a slash at the end is another
/// repository.
fn not_in_git(root: &Path, places: &BTreeSet<GitPath>) -> Result<Vec<GitPath>, String> {
    let mut cmd = git_command(&["--literal-pathspecs", "ls-files", "-z", "--others", "--"]);
    if places.len() <= MAX_PATH_ARGS {
        cmd.args(places.iter().map(|path| OsStr::from_bytes(path)));
    }
    let (output, _) = run_git(cmd.current_dir(root), &[])?;
    let is_asked = |path: &[u8]| places.contains(path) || status::parents(path).any(|folder| places.contains(folder));
    Ok(output.split(|b| *b == 0).filter(|path| is_asked(path)).map(<[u8]>::to_vec).collect())
}

/// The listed changes that end with the reset. A submodule stays on the commit it is on, only its staged part ends.
fn undone(status: &Status) -> impl Iterator<Item = &Change> {
    status.tracked.iter().filter(|c| !c.is_submodule || c.staged != '.' || c.unstaged == 'D')
}

fn summary(plan: &Plan) -> Vec<String> {
    let mut parts = Vec::new();
    let mut add = |count: usize, before: &str, what: &str| {
        if count > 0 {
            parts.push(format!("{}{} {}{}", before, count, what, plural(count)));
        }
    };
    add(plan.dropped, "drop ", "unpushed commit");
    add(plan.incoming, "fast-forward ", "incoming commit");
    add(plan.status.conflicts.len() + undone(&plan.status).count() + plan.hidden.len(), "undo ", "modified/staged file");
    add(plan.replaced.iter().map(Untracked::files).sum(), "replace ", "ignored file");
    add(plan.status.untracked.len(), "delete ", "untracked file");
    parts.extend(plan.ends.iter().map(|name| format!("end {}", name)));
    parts
}

fn print_plan(plan: &Plan) {
    if plan.dropped > 0 {
        println!("{}", color::yellow(&format!("unpushed commits to drop ({}):", plan.dropped)));
        let range = format!("{}..HEAD", plan.commit.as_deref().unwrap_or("HEAD"));
        for (sha, rel, subj) in get_commit_list(&range, MAX_LISTED_COMMITS) {
            println!("  {}  {}  {}", color::yellow(&sha), color::gray(&format!("{:<14}", rel)), subj);
        }
        if plan.dropped > MAX_LISTED_COMMITS {
            println!("{}", color::gray(&format!("  … and {} more", plan.dropped - MAX_LISTED_COMMITS)));
        }
    }
    let changed = plan.status.conflicts.len() + undone(&plan.status).count();
    if changed > 0 {
        println!("{}", color::yellow(&format!("changes to undo ({}):", changed)));
        for path in &plan.status.conflicts {
            println!("  {}  {}", change_badge('U'), show(path));
        }
        for change in undone(&plan.status) {
            println!("  {}  {}", change_badge(if change.unstaged == '.' { change.staged } else { change.unstaged }), show(&change.path));
        }
    }
    if !plan.hidden.is_empty() {
        println!("{}", color::yellow(&format!("edits to undo that git does not show, marked assume-unchanged ({}):", plan.hidden.len())));
        for path in &plan.hidden {
            println!("  {}  {}", change_badge('M'), show(path));
        }
    }
    if !plan.replaced.is_empty() {
        let files: usize = plan.replaced.iter().map(Untracked::files).sum();
        println!("{}", color::yellow(&format!("ignored files to replace with the ones from {} ({}):", plan.target, files)));
        for entry in &plan.replaced {
            println!("  {}  {}", color::red("!"), entry.label());
        }
    }
    if !plan.untracked.is_empty() {
        println!("{}", color::yellow(&format!("untracked files to delete ({}):", plan.status.untracked.len())));
        for entry in &plan.untracked {
            println!("  {}  {}", color::red("?"), entry.label());
        }
    }
    print_not_touched(&plan.status);
}

fn print_not_touched(status: &Status) {
    let nested = status.nested.iter().map(|path| format!("  {}/  {}", show(path), color::gray("(another git repository)")));
    let dirty = status.dirty_submodules.iter().map(|path| format!("  {}  {}", show(path), color::gray("(changes inside a submodule)")));
    let submodules = status.tracked.iter().filter(|c| c.is_submodule && c.unstaged != 'D');
    let moved = submodules.map(|c| {
        let note = "(the submodule stays on its commit, 'git submodule update' changes that)";
        format!("  {}  {}", show(&c.path), color::gray(note))
    });
    let lines: Vec<String> = nested.chain(dirty).chain(moved).collect();
    if !lines.is_empty() {
        println!("{}\n{}", color::gray("not touched:"), lines.join("\n"));
    }
    for warning in &status.warnings {
        println!("{}", color::yellow(&format!("⚠ {}", warning)));
    }
}

/// Whether there is something now that was not in the list the user agreed to. New untracked files are no problem:
/// only listed ones are deleted.
fn is_outdated(plan: &Plan, head: Option<String>, now: &Status) -> bool {
    let old = &plan.status;
    let listed: BTreeSet<&GitPath> = old.tracked.iter().map(|c| &c.path).chain(&old.conflicts).chain(&old.untracked).collect();
    head != plan.old_head || now.tracked.iter().map(|c| &c.path).chain(&now.conflicts).any(|p| !listed.contains(p))
}

fn apply(plan: &Plan, root: &Path) {
    // Submodules keep their own work, also with `submodule.recurse` switched on
    let mut args = vec!["reset", "--hard", "--no-recurse-submodules"];
    args.extend(plan.commit.as_deref());
    args.push("--");
    let head_line = match run_git(git_command(&args).current_dir(root), &[]) {
        // `HEAD is now at <commit> <subject>`
        Ok((out, _)) => show(out.split(|b| *b == b'\n').next().unwrap_or_default().trim_ascii()),
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Error running git reset --hard {}: {}", plan.target, e)));
            if !plan.hidden.is_empty() {
                eprintln!("{}", color::yellow("The marked files may be in the way: git update-index --no-assume-unchanged <file>"));
            }
            std::process::exit(1);
        }
    };
    println!("{} {} {}", color::bold_green("✓ hard reset to"), color::cyan(&plan.target), color::gray(&head_line));

    let (deleted, failed) = delete_untracked(root, plan);
    if deleted > 0 {
        println!("{}", color::yellow(&format!("  deleted {} untracked file{}", deleted, plural(deleted))));
    }
    if let (true, Some(old)) = (plan.dropped > 0, &plan.old_head) {
        println!("{}", color::gray(&format!("  to get the dropped commits back: git reset --hard {}", &old[..old.len().min(12)])));
    }
    if !failed.is_empty() {
        eprintln!("{}", color::bold_red(&format!("✗ could not delete {} untracked file{}:", failed.len(), plural(failed.len()))));
        for line in &failed {
            eprintln!("  {}", line);
        }
        std::process::exit(1);
    }
}

/// Deletes the listed untracked files, and the folders that are empty afterwards. Returns how many, and what failed.
fn delete_untracked(root: &Path, plan: &Plan) -> (usize, Vec<String>) {
    if plan.untracked.is_empty() {
        return (0, Vec::new());
    }
    // After the reset one of these paths can belong to the new commit, or be reached through a link that came with it.
    // So git is asked again which of them are still untracked.
    let places = plan.untracked.iter().map(|entry| entry.path().clone()).collect();
    let still_there: BTreeSet<GitPath> = match not_in_git(root, &places) {
        Ok(paths) => paths.into_iter().collect(),
        Err(e) => return (0, vec![e]),
    };

    let mut deleted = 0;
    let mut failed = Vec::new();
    let mut folders: BTreeSet<&[u8]> = BTreeSet::new();
    for file in plan.status.untracked.iter().filter(|f| still_there.contains(*f)) {
        match fs::remove_file(root.join(OsStr::from_bytes(file))) {
            Ok(()) => {
                deleted += 1;
                folders.extend(status::parents(file));
            }
            Err(e) => failed.push(format!("{}  {}", show(file), e)),
        }
    }
    // Longer paths sort after the folder they are in, so this goes from the inside out. A folder with something in it
    // cannot be removed, and stays. So does the one the user is in, otherwise the shell would be nowhere.
    let current = std::env::current_dir().unwrap_or_default();
    for folder in folders.iter().rev().map(|folder| root.join(OsStr::from_bytes(folder))).filter(|folder| *folder != current) {
        let _ = fs::remove_dir(folder);
    }
    (deleted, failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(list: &[&str]) -> Vec<GitPath> {
        list.iter().map(|p| p.as_bytes().to_vec()).collect()
    }

    fn plan(tracked: &[&str], untracked: &[&str]) -> Plan {
        let change = |path: GitPath| Change { staged: '.', unstaged: 'M', is_submodule: path.starts_with(b"lib"), path };
        let tracked = paths(tracked).into_iter().map(change).collect();
        Plan {
            target: "origin/main".to_string(),
            commit: Some("new".to_string()),
            old_head: Some("old".to_string()),
            dropped: 0,
            incoming: 0,
            status: Status { tracked, untracked: paths(untracked), ..Default::default() },
            untracked: Vec::new(),
            hidden: Vec::new(),
            replaced: Vec::new(),
            ends: Vec::new(),
        }
    }

    #[test]
    fn test_summary_counts_files() {
        assert!(summary(&plan(&[], &[])).is_empty());
        let mut full = plan(&["a", "b"], &["drafts/1", "drafts/2", "notes"]);
        full.dropped = 1;
        full.incoming = 2;
        full.hidden = paths(&["local.yml"]);
        full.replaced = vec![Untracked::File(b"local.cfg".to_vec()), Untracked::Folder(b"cache".to_vec(), 4)];
        full.ends = vec!["a merge"];
        assert_eq!(
            summary(&full),
            [
                "drop 1 unpushed commit",
                "fast-forward 2 incoming commits",
                "undo 3 modified/staged files",
                "replace 5 ignored files",
                "delete 3 untracked files",
                "end a merge"
            ]
        );
    }

    #[test]
    fn test_a_submodule_stays_on_its_commit() {
        let mut moved = plan(&["lib", "a"], &[]);
        assert_eq!(summary(&moved), ["undo 1 modified/staged file"]);
        moved.status.tracked[0].staged = 'M';
        assert_eq!(summary(&moved), ["undo 2 modified/staged files"]);
        moved.status.tracked = vec![Change { staged: '.', unstaged: 'D', is_submodule: true, path: b"lib".to_vec() }];
        assert_eq!(summary(&moved), ["undo 1 modified/staged file"]);
        assert!(summary(&plan(&["lib"], &[])).is_empty());
    }

    #[test]
    fn test_is_outdated_only_for_changes_that_were_not_listed() {
        let listed = plan(&["a"], &["notes"]);
        let head = || Some("old".to_string());
        assert!(!is_outdated(&listed, head(), &plan(&["a"], &["notes"]).status));
        // Fewer changes, a listed file that was staged meanwhile, and a new untracked file
        assert!(!is_outdated(&listed, head(), &plan(&["notes"], &["new"]).status));
        assert!(is_outdated(&listed, head(), &plan(&["a", "b"], &[]).status));
        assert!(is_outdated(&listed, Some("other".to_string()), &plan(&["a"], &[]).status));
    }

    #[test]
    fn test_occupied() {
        let root = std::env::temp_dir().join(format!("sq-occupied-{}", std::process::id()));
        fs::create_dir_all(root.join("folder/cache")).unwrap();
        fs::create_dir_all(root.join("other/.git")).unwrap();
        fs::write(root.join("file"), "x").unwrap();
        std::os::unix::fs::symlink("folder", root.join("link")).unwrap();
        let what = |path: &str| occupied(&root, path.as_bytes()).map(show);
        assert_eq!(what("file").as_deref(), Some("file"));
        assert_eq!(what("file/below/x").as_deref(), Some("file"));
        assert_eq!(what("folder/cache").as_deref(), Some("folder/cache"));
        assert_eq!(what("link/x").as_deref(), Some("link"));
        assert_eq!(what("other/new/x").as_deref(), Some("other"));
        assert!(is_repository(&root, b"other") && !is_repository(&root, b"folder") && !is_repository(&root, b"file"));
        assert_eq!((what("folder/new"), what("new/x")), (None, None));
        fs::remove_dir_all(&root).unwrap();
    }
}

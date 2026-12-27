/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! The one place that asks git what changed. Every `sq git` mode shows, commits or resets the files listed here,
//! so what the user sees and what a command touches cannot drift apart.

use super::{git_command, run_git};
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

/// A path below the repository root, byte for byte as git stores it.
pub type GitPath = Vec<u8>;

/// Spelled out so that no git setting can hide a file (`status.showUntrackedFiles`, `diff.ignoreSubmodules`, ...):
/// `git add -A` and `git reset --hard` do not look at those settings. A rename counts as the two paths it changes.
const STATUS_ARGS: &[&str] =
    &["status", "--porcelain=v2", "-z", "--untracked-files=all", "--ignored=no", "--ignore-submodules=none", "--no-renames"];

/// A tracked file that differs from the last commit, with git's letters (`M`, `A`, `D`, `T`; `.` = no difference).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// Index compared with the last commit
    pub staged: char,
    /// Working tree compared with the index
    pub unstaged: char,
    /// The path is a submodule: the change is about which commit it is on
    pub is_submodule: bool,
    pub path: GitPath,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Status {
    pub conflicts: Vec<GitPath>,
    pub tracked: Vec<Change>,
    /// New files, one by one (never just their folder)
    pub untracked: Vec<GitPath>,
    /// Other git repositories inside this one that are not submodules
    pub nested: Vec<GitPath>,
    /// Submodules with uncommitted changes of their own; only a commit inside the submodule can save those
    pub dirty_submodules: Vec<GitPath>,
    /// What git complained about, e.g. a folder it may not read
    pub warnings: Vec<String>,
}

impl Status {
    pub fn is_clean(&self) -> bool {
        self.conflicts.is_empty()
            && self.tracked.is_empty()
            && self.untracked.is_empty()
            && self.nested.is_empty()
            && self.dirty_submodules.is_empty()
    }

    /// Every path that a commit of all changes would contain.
    pub fn changed_paths(&self) -> BTreeSet<GitPath> {
        self.tracked.iter().map(|c| &c.path).chain(&self.untracked).chain(&self.nested).cloned().collect()
    }
}

/// Reads the state of the whole repository, or what git says when it cannot tell.
pub fn read() -> Result<Status, String> {
    read_with(git_command(STATUS_ARGS))
}

/// The same, limited to one pathspec. `literal` switches off wildcards.
pub fn read_matching(pathspec: &str, literal: bool) -> Result<Status, String> {
    let mut args: Vec<&str> = if literal { vec!["--literal-pathspecs"] } else { Vec::new() };
    args.extend(STATUS_ARGS);
    args.extend(["--", pathspec]);
    read_with(git_command(&args))
}

/// The same, seen through another index file.
pub fn read_with_index(index: &Path) -> Result<Status, String> {
    let mut cmd = git_command(STATUS_ARGS);
    cmd.env("GIT_INDEX_FILE", index);
    read_with(cmd)
}

fn read_with(mut cmd: std::process::Command) -> Result<Status, String> {
    let (output, messages) = run_git(cmd.env("GIT_OPTIONAL_LOCKS", "0"), &[])?;
    let mut status = parse(&output)?;
    status.warnings = messages.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect();
    Ok(status)
}

/// Parses `git status --porcelain=v2 -z`. Anything unknown is an error: skipping it would hide a change.
fn parse(output: &[u8]) -> Result<Status, String> {
    let mut status = Status::default();
    for record in output.split(|b| *b == 0).filter(|r| !r.is_empty()) {
        // Number of space-separated fields before the path
        let fields = match record[0] {
            b'1' => 8,
            b'u' => 10,
            b'?' => 1,
            b'#' => continue,
            _ => return Err(unexpected(record)),
        };
        let parts: Vec<&[u8]> = record.splitn(fields + 1, |b| *b == b' ').collect();
        let path = parts.get(fields).filter(|p| !p.is_empty()).ok_or_else(|| unexpected(record))?.to_vec();

        match record[0] {
            b'?' => match path.strip_suffix(b"/") {
                Some(folder) => status.nested.push(folder.to_vec()),
                None => status.untracked.push(path),
            },
            b'u' => status.conflicts.push(path),
            _ => {
                let ([staged, unstaged], [kind, commit, content, untracked]) = (parts[1], parts[2]) else {
                    return Err(unexpected(record));
                };
                let mut unstaged = *unstaged as char;
                if *kind == b'S' && (*content != b'.' || *untracked != b'.') {
                    status.dirty_submodules.push(path.clone());
                    // `git add` records which commit the submodule is on, never what is edited inside it
                    if unstaged == 'M' && *commit == b'.' {
                        unstaged = '.';
                    }
                }
                if *staged != b'.' || unstaged != '.' {
                    // The modes in HEAD, in the index and on disk. `S` is also there for a file or a link that was
                    // replaced by the clone of another repository; git has no submodule in that place.
                    let tracked_mode = if parts[4] == b"000000" { parts[3] } else { parts[4] };
                    let is_submodule = *kind == b'S' && tracked_mode == b"160000";
                    status.tracked.push(Change { staged: *staged as char, unstaged, is_submodule, path });
                }
            }
        }
    }
    Ok(status)
}

fn unexpected(record: &[u8]) -> String {
    format!("cannot read the output of git status: {}", show(record))
}

/// A file name that is safe to print: control characters (line breaks, terminal sequences) and characters that
/// reverse the reading direction are written out, so that a name cannot pose as something else.
pub fn show(path: &[u8]) -> String {
    let mut out = String::with_capacity(path.len());
    for c in String::from_utf8_lossy(path).chars() {
        if c.is_control() || matches!(c, '\u{200e}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
            out.extend(c.escape_debug());
        } else {
            out.push(c);
        }
    }
    out
}

/// One line in a list of untracked files.
#[derive(Debug, PartialEq, Eq)]
pub enum Untracked {
    File(GitPath),
    /// A folder without any tracked file in it, and how many untracked files it holds
    Folder(GitPath, usize),
}

impl Untracked {
    pub fn label(&self) -> String {
        match self {
            Untracked::File(path) => show(path),
            Untracked::Folder(path, files) => format!("{}/  ({} file{})", show(path), files, super::plural(*files)),
        }
    }

    pub fn path(&self) -> &GitPath {
        match self {
            Untracked::File(path) | Untracked::Folder(path, _) => path,
        }
    }

    pub fn files(&self) -> usize {
        match self {
            Untracked::File(_) => 1,
            Untracked::Folder(_, files) => *files,
        }
    }
}

/// Untracked files the way people think of them: a folder that is new as a whole is one line with its number of files.
pub fn group_untracked(root: &Path, files: &[GitPath]) -> Result<Vec<Untracked>, String> {
    let mut new_folders = HashSet::new();
    if files.iter().any(|f| f.contains(&b'/')) {
        let args = ["ls-files", "-z", "--others", "--exclude-standard", "--directory", "--no-empty-directory"];
        let (output, _) = run_git(git_command(&args).current_dir(root), &[])?;
        new_folders = output.split(|b| *b == 0).filter_map(|p| p.strip_suffix(b"/")).map(<[u8]>::to_vec).collect();
    }
    Ok(group(files, &new_folders))
}

/// Files in one of `folders` become one line per folder.
pub fn group(files: &[GitPath], folders: &HashSet<GitPath>) -> Vec<Untracked> {
    let mut groups: Vec<Untracked> = Vec::new();
    for file in files {
        let folder = parents(file).find(|p| folders.contains(*p));
        match (folder, groups.last_mut()) {
            // git lists the files sorted, so the files of one folder follow each other
            (Some(folder), Some(Untracked::Folder(last, count))) if last == folder => *count += 1,
            (Some(folder), _) => groups.push(Untracked::Folder(folder.to_vec(), 1)),
            (None, _) => groups.push(Untracked::File(file.clone())),
        }
    }
    groups
}

/// The folders a path is in, outermost first: `a/b/c.txt` gives `a` and `a/b`.
pub fn parents(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    path.iter().enumerate().filter(|(_, b)| **b == b'/').map(|(i, _)| &path[..i])
}

/// Something git started in this repository that is waiting for the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unfinished {
    Rebase,
    Patches,
    Bisect,
    CherryPicks,
    Reverts,
    Merge,
    CherryPick,
    Revert,
}

impl Unfinished {
    pub fn name(self) -> &'static str {
        match self {
            Unfinished::Rebase => "a rebase",
            Unfinished::Patches => "applying patches (git am)",
            Unfinished::Bisect => "a bisect",
            Unfinished::CherryPicks => "a cherry-pick of several commits",
            Unfinished::Reverts => "a revert of several commits",
            Unfinished::Merge => "a merge",
            Unfinished::CherryPick => "a cherry-pick",
            Unfinished::Revert => "a revert",
        }
    }

    /// The commands that go on with it and that cancel it.
    pub fn commands(self) -> (&'static str, &'static str) {
        match self {
            Unfinished::Rebase => ("git rebase --continue", "git rebase --abort"),
            Unfinished::Patches => ("git am --continue", "git am --abort"),
            Unfinished::Bisect => ("git bisect good|bad", "git bisect reset"),
            Unfinished::CherryPicks | Unfinished::CherryPick => ("git cherry-pick --continue", "git cherry-pick --abort"),
            Unfinished::Reverts | Unfinished::Revert => ("git revert --continue", "git revert --abort"),
            Unfinished::Merge => ("git merge --continue", "git merge --abort"),
        }
    }

    /// `git reset --hard` ends a merge and a single cherry-pick or revert. The others go on afterwards, with a list
    /// of commits that no longer fits the branch.
    pub fn survives_reset(self) -> bool {
        !matches!(self, Unfinished::Merge | Unfinished::CherryPick | Unfinished::Revert)
    }
}

/// What is unfinished here, read from the files git keeps for it.
pub fn unfinished(git_dir: &Path) -> Vec<Unfinished> {
    let has = |name: &str| fs::symlink_metadata(git_dir.join(name)).is_ok();
    let mut found = Vec::new();
    if has("rebase-apply/applying") {
        found.push(Unfinished::Patches);
    } else if has("rebase-merge") || has("rebase-apply") {
        // A stopped rebase also leaves CHERRY_PICK_HEAD; it belongs to the rebase
        found.push(Unfinished::Rebase);
    } else if has("sequencer/todo") {
        let todo = fs::read(git_dir.join("sequencer/todo")).unwrap_or_default();
        found.push(if todo.starts_with(b"revert") { Unfinished::Reverts } else { Unfinished::CherryPicks });
    } else if has("CHERRY_PICK_HEAD") {
        found.push(Unfinished::CherryPick);
    } else if has("REVERT_HEAD") {
        found.push(Unfinished::Revert);
    }
    if has("MERGE_HEAD") {
        found.push(Unfinished::Merge);
    }
    if has("BISECT_LOG") {
        found.push(Unfinished::Bisect);
    }
    found
}

/// The folder with git's own files for this working tree.
pub fn git_dir() -> Result<PathBuf, String> {
    use std::os::unix::ffi::OsStringExt;
    let (mut output, _) = run_git(&mut git_command(&["rev-parse", "--absolute-git-dir"]), &[])?;
    output.pop_if(|b| *b == b'\n');
    Ok(PathBuf::from(std::ffi::OsString::from_vec(output)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const OID: &str = "7828c3b911a301afadcf9441a4f9cc02d409d65e";

    fn paths(list: &[&str]) -> Vec<GitPath> {
        list.iter().map(|p| p.as_bytes().to_vec()).collect()
    }

    fn change(staged: char, unstaged: char, path: &str) -> Change {
        Change { staged, unstaged, is_submodule: path == "lib", path: path.as_bytes().to_vec() }
    }

    fn ordinary(xy: &str, sub: &str, path: &str) -> String {
        format!("1 {} {} 100644 100644 100644 {} {} {}\0", xy, sub, OID, OID, path)
    }

    #[test]
    fn test_parse_status_groups_every_kind_of_change() {
        let sample = [
            ordinary("M.", "N...", "src/main.rs"),
            ordinary(".M", "N...", "Cargo.toml"),
            ordinary("AM", "N...", "src/new.rs"),
            ordinary("D.", "N...", "old name.txt"),
            format!("u UU N... 100644 100644 100644 100644 {} {} {} conflict.rs\0", OID, OID, OID),
            "? temp.txt\0? drafts/a.txt\0? other-repo/\0".to_string(),
        ]
        .concat();
        let status = parse(sample.as_bytes()).unwrap();
        assert!(!status.is_clean());
        assert_eq!(status.conflicts, paths(&["conflict.rs"]));
        assert_eq!(
            status.tracked,
            vec![
                change('M', '.', "src/main.rs"),
                change('.', 'M', "Cargo.toml"),
                change('A', 'M', "src/new.rs"),
                change('D', '.', "old name.txt")
            ]
        );
        assert_eq!(status.untracked, paths(&["temp.txt", "drafts/a.txt"]));
        assert_eq!(status.nested, paths(&["other-repo"]));
        assert_eq!(status.changed_paths().len(), 7);
        assert!(parse(b"").unwrap().is_clean());
    }

    #[test]
    fn test_parse_status_keeps_unusual_names_as_they_are() {
        // Quotes, line breaks, leading dashes, other languages and names that are not UTF-8
        for name in [&b"we\"ird \\ name.txt"[..], b"two\nlines", b"-dash.txt", "日本語 café.txt".as_bytes(), b"latin-\xe9.txt", b" x "]
        {
            let mut sample = b"? ".to_vec();
            sample.extend(name);
            sample.push(0);
            assert_eq!(parse(&sample).unwrap().untracked, vec![name.to_vec()]);
        }
    }

    #[test]
    fn test_parse_status_submodules() {
        // The modes are the ones in HEAD, in the index and on disk
        let submodule =
            |xy: &str, sub: &str, modes: &str| parse(format!("1 {} {} {} {} {} lib\0", xy, sub, modes, OID, OID).as_bytes()).unwrap();
        // Only edited inside: nothing this repository could commit
        let edited = submodule(".M", "S.M.", "160000 160000 160000");
        assert_eq!((edited.tracked.len(), edited.dirty_submodules.clone()), (0, paths(&["lib"])));
        assert!(!edited.is_clean() && edited.changed_paths().is_empty());
        // On another commit, and edited on top
        let moved = submodule(".M", "SCMU", "160000 160000 160000");
        assert_eq!((moved.tracked.clone(), moved.dirty_submodules.len()), (vec![change('.', 'M', "lib")], 1));
        // Its folder is gone
        let gone = submodule(".D", "S...", "160000 160000 000000");
        assert_eq!((gone.tracked.clone(), gone.dirty_submodules.len()), (vec![change('.', 'D', "lib")], 0));
        // Taken out of the index
        assert!(submodule("D.", "S...", "160000 000000 000000").tracked[0].is_submodule);
        // A link or a file with the clone of another repository in its place, before and after `git add`
        assert!(!submodule(".T", "SC..", "120000 120000 160000").tracked[0].is_submodule);
        assert!(submodule("T.", "S...", "120000 160000 160000").tracked[0].is_submodule);
    }

    #[test]
    fn test_parse_status_never_skips_what_it_does_not_know() {
        assert!(parse(b"9 something new\0").is_err());
        assert!(parse(b"1 M. N... 100644\0").is_err());
        assert!(parse(b"1 M N... 1 2 3 4 5 file\0").is_err());
        assert!(parse(b"? \0").is_err());
        assert!(parse(b"# stash 2\0").unwrap().is_clean());
    }

    #[test]
    fn test_show_writes_control_characters_out() {
        assert_eq!(show("naïve 日本.txt".as_bytes()), "naïve 日本.txt");
        assert_eq!(show(b"a\nb\x1b[2K.txt"), "a\\nb\\u{1b}[2K.txt");
        assert_eq!(show("txt\u{202e}cod.exe".as_bytes()), "txt\\u{202e}cod.exe");
        assert_eq!(show(b"it's \"ok\""), "it's \"ok\"");
    }

    #[test]
    fn test_group_untracked_counts_files_of_new_folders() {
        let new_folders: HashSet<GitPath> = paths(&["drafts", "src/gen"]).into_iter().collect();
        let files = paths(&["drafts/a.txt", "drafts/deep/b.txt", "drafts/c.txt", "notes.txt", "src/gen/x.rs", "src/new.rs"]);
        let groups = group(&files, &new_folders);
        assert_eq!(
            groups,
            vec![
                Untracked::Folder(b"drafts".to_vec(), 3),
                Untracked::File(b"notes.txt".to_vec()),
                Untracked::Folder(b"src/gen".to_vec(), 1),
                Untracked::File(b"src/new.rs".to_vec()),
            ]
        );
        assert_eq!(groups[0].label(), "drafts/  (3 files)");
        assert_eq!(groups[2].label(), "src/gen/  (1 file)");
        assert_eq!(groups.iter().map(Untracked::files).sum::<usize>(), files.len());
    }

    #[test]
    fn test_unfinished_operations() {
        let dir = std::env::temp_dir().join(format!("sq-unfinished-{}-{:?}", std::process::id(), std::thread::current().id()));
        let check = |files: &[(&str, &str)], expected: &[Unfinished]| {
            for (name, content) in files {
                let path = dir.join(name);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, content).unwrap();
            }
            fs::create_dir_all(&dir).unwrap();
            assert_eq!(unfinished(&dir), expected, "{:?}", files);
            fs::remove_dir_all(&dir).unwrap();
        };
        check(&[], &[]);
        check(&[("rebase-merge/msgnum", "1"), ("CHERRY_PICK_HEAD", "x")], &[Unfinished::Rebase]);
        check(&[("rebase-apply/next", "1")], &[Unfinished::Rebase]);
        check(&[("rebase-apply/applying", "")], &[Unfinished::Patches]);
        check(&[("sequencer/todo", "pick 123 x"), ("CHERRY_PICK_HEAD", "x")], &[Unfinished::CherryPicks]);
        check(&[("sequencer/todo", "revert 123 x")], &[Unfinished::Reverts]);
        check(&[("CHERRY_PICK_HEAD", "x")], &[Unfinished::CherryPick]);
        check(&[("REVERT_HEAD", "x"), ("BISECT_LOG", "x")], &[Unfinished::Revert, Unfinished::Bisect]);
        check(&[("MERGE_HEAD", "x")], &[Unfinished::Merge]);
        assert!(!Unfinished::Merge.survives_reset() && Unfinished::Bisect.survives_reset());
    }
}

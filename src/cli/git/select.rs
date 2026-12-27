/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! What `sq git -s [message] [file...]` was asked to commit. A name that matches nothing must never be taken as
//! message text: that would commit and push every change instead of the one file that was meant.

use super::status::{self, GitPath, Status};
use super::{git_command, run_git};
use crate::util;
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// What one argument stands for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Named {
    /// These changed files
    Changed(BTreeSet<GitPath>),
    /// `:!name`: everything except these changed files
    LeftOut(BTreeSet<GitPath>),
    /// It exists, but there is nothing to commit in it; the reason in words
    Nothing(String),
    /// No changed file, and nothing on disk either
    Unknown,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Selection {
    pub message: Vec<String>,
    /// The files to commit, or `None` for every change
    pub files: Option<BTreeSet<GitPath>>,
}

/// An argument that cannot be used, and why.
#[derive(Debug, PartialEq, Eq)]
pub struct Refused {
    pub arg: String,
    pub why: String,
}

/// Decides what is message and what is file. `before` are the arguments up to `--`, `after` the ones behind it
/// (`None` without a `--`). `look` finds out what a name stands for. `near` names the changed path a mistyped name
/// probably means; with `true` it only compares whole paths, not the names of files in some other folder.
///
/// Without `--` the files come last. A quoted message (`"fix the port" conf.yml`) is complete, so everything after it
/// is a file. In an unquoted one (`fix the port`) a word is refused when it is written like a file name, or when it is
/// among the last words, where the files go, and almost the path of a changed file.
pub fn choose(
    before: &[String],
    after: Option<&[String]>,
    all: &BTreeSet<GitPath>,
    look: impl Fn(&str) -> Named,
    near: impl Fn(&str, bool) -> Option<String>,
) -> Result<Selection, Vec<Refused>> {
    let mut named: Vec<(&String, Named)> = Vec::new();
    let mut refused = Vec::new();
    let mut words = before.len();

    if let Some(files) = after {
        named.extend(files.iter().map(|f| (f, look(f))));
    } else if let Some(first) = before.first() {
        named.extend(before.iter().map(|a| (a, look(a))));
        let quoted = (first.is_empty() || first.contains(char::is_whitespace)) && named[0].1 == Named::Unknown;
        if quoted {
            words = 1;
            if near(first, true).is_some() {
                refused.push(Refused { arg: first.clone(), why: unknown(first, &near) });
            }
        } else {
            words = named.iter().rposition(|(_, n)| *n == Named::Unknown).map_or(0, |last| last + 1);
            for i in not_message(&before[..words], &near) {
                let why = match named[i].1 {
                    Named::Unknown => unknown(&before[i], &near),
                    _ => format!("is a file, but '{}' after it is not: files come last", before[words - 1]),
                };
                refused.push(Refused { arg: before[i].clone(), why });
            }
        }
        named.drain(..words);
    }

    let mut picked = BTreeSet::new();
    let mut left_out = BTreeSet::new();
    let mut only_left_out = true;
    for (arg, name) in &named {
        match name {
            Named::Changed(paths) => {
                picked.extend(paths.iter().cloned());
                only_left_out = false;
            }
            Named::LeftOut(paths) => left_out.extend(paths.iter().cloned()),
            Named::Nothing(why) => refused.push(Refused { arg: arg.to_string(), why: why.clone() }),
            Named::Unknown => refused.push(Refused { arg: arg.to_string(), why: unknown(arg, &near) }),
        }
    }
    if refused.is_empty()
        && let Some((last, _)) = named.last()
    {
        let files = if only_left_out { all - &left_out } else { &picked - &left_out };
        if !files.is_empty() {
            return Ok(Selection { message: before[..words].to_vec(), files: Some(files) });
        }
        refused.push(Refused { arg: last.to_string(), why: "leaves nothing to commit".to_string() });
    }
    refused.dedup();
    if refused.is_empty() { Ok(Selection { message: before[..words].to_vec(), files: None }) } else { Err(refused) }
}

fn unknown(arg: &str, near: impl Fn(&str, bool) -> Option<String>) -> String {
    if arg.is_empty() {
        return "is empty (a variable that is not set?)".to_string();
    }
    match near(arg, false) {
        Some(path) => format!("matches no changed file, did you mean {}?", path),
        None => "matches no changed file".to_string(),
    }
}

/// The words of an unquoted message that could be a mistyped file name instead.
fn not_message(words: &[String], near: impl Fn(&str, bool) -> Option<String>) -> Vec<usize> {
    let almost = words.iter().rev().take_while(|w| near(w, true).is_some()).count();
    (0..words.len()).filter(|i| looks_like_path(&words[*i]) || *i >= words.len() - almost).collect()
}

/// Whether a word is written like a file name: with a slash, a wildcard, a dot in front or an extension.
fn looks_like_path(word: &str) -> bool {
    let has_extension = word.rsplit_once('.').is_some_and(|(stem, ext)| {
        !stem.is_empty()
            && ext.len() <= 10
            && ext.starts_with(|c: char| c.is_ascii_alphabetic())
            && ext.chars().all(|c| c.is_ascii_alphanumeric())
    });
    word.is_empty()
        || word.starts_with('.')
        || word.contains(|c: char| c.is_whitespace() || matches!(c, '/' | '*' | '[' | '\\'))
        || is_magic(word)
        || has_extension
}

/// Git's special pathspecs: `:/from/root`, `:!not/this`, `:(icase)name`.
fn is_magic(arg: &str) -> bool {
    [":/", ":!", ":^", ":("].iter().any(|m| arg.starts_with(m))
}

fn is_exclude(arg: &str) -> bool {
    match arg.strip_prefix(":(") {
        Some(long) => long.split(')').next().unwrap_or("").split(',').any(|word| word.trim() == "exclude"),
        None => arg.trim_start_matches([':', '/']).starts_with(['!', '^']),
    }
}

/// Looks names up in the list of changes, on disk, and for patterns in git itself.
pub struct Finder<'a> {
    pub root: &'a Path,
    /// The current folder below the root, `src/cli/` or empty
    pub prefix: &'a [u8],
    pub status: &'a Status,
    pub changed: &'a BTreeSet<GitPath>,
}

impl Finder<'_> {
    pub fn look(&self, arg: &str) -> Named {
        if arg.is_empty() {
            return Named::Unknown;
        }
        if is_magic(arg) {
            return self.look_pattern(arg);
        }
        let path = below_root(arg.as_bytes(), self.prefix, self.root.as_os_str().as_bytes());
        if let Some(found) = path.as_deref().and_then(|p| self.changed_below(p)) {
            return Named::Changed(found);
        }
        if fs::symlink_metadata(arg).is_ok() {
            return self.look_on_disk(arg, path.as_deref());
        }
        if arg.contains(['*', '?', '[']) {
            return self.look_pattern(arg);
        }
        Named::Unknown
    }

    /// The changed files at or below a path. The root itself is the empty path.
    fn changed_below(&self, path: &[u8]) -> Option<BTreeSet<GitPath>> {
        let below = |p: &&GitPath| path.is_empty() || p.strip_prefix(path).is_some_and(|rest| rest.is_empty() || rest[0] == b'/');
        let found: BTreeSet<GitPath> = self.changed.iter().filter(below).cloned().collect();
        (!found.is_empty()).then_some(found)
    }

    fn look_pattern(&self, arg: &str) -> Named {
        let found = match status::read_matching(arg, false) {
            Ok(found) => found.changed_paths(),
            Err(e) => return Named::Nothing(format!("is not accepted by git: {}", e)),
        };
        let (exclude, paths) = if is_exclude(arg) { (true, self.changed - &found) } else { (false, self.changed & &found) };
        match (paths.is_empty(), exclude) {
            (true, _) => Named::Unknown,
            (false, true) => Named::LeftOut(paths),
            (false, false) => Named::Changed(paths),
        }
    }

    /// Something that exists under this name but is not in the list of changes: find it under its real name, or say
    /// why there is nothing to commit.
    fn look_on_disk(&self, arg: &str, path: Option<&[u8]>) -> Named {
        let path = match real_path(arg) {
            Some(real) => below_root(&real, b"", self.root.as_os_str().as_bytes()),
            None => path.map(<[u8]>::to_vec),
        };
        let Some(path) = path else {
            return Named::Nothing("is outside this repository".to_string());
        };
        if let Some(found) = self.changed_below(&path) {
            return Named::Changed(found);
        }
        // Git may know the name in another spelling (letters with accents on macOS)
        if let Ok(found) = status::read_matching(arg, true) {
            let found = self.changed & &found.changed_paths();
            if !found.is_empty() {
                return Named::Changed(found);
            }
        }
        let inside = |folder: &GitPath| path == *folder || status::parents(&path).any(|p| p == folder.as_slice());
        if let Some(lib) = self.status.dirty_submodules.iter().find(|s| inside(s)) {
            return Named::Nothing(format!("is in the submodule {}: commit it inside that folder first", status::show(lib)));
        }
        if let Some(other) = self.status.nested.iter().find(|s| inside(s)) {
            return Named::Nothing(format!("belongs to another git repository: {}/", status::show(other)));
        }
        let ignored = run_git(&mut git_command(&["check-ignore", "--quiet", "--", arg]), &[]).is_ok();
        Named::Nothing(if ignored { "is ignored by git (.gitignore)" } else { "has no changes" }.to_string())
    }
}

/// Where an argument points to, below the repository root and without `.` and `..`. `None` when it leads outside.
fn below_root(arg: &[u8], prefix: &[u8], root: &[u8]) -> Option<GitPath> {
    let root = root.strip_suffix(b"/").unwrap_or(root);
    let full = match arg.first() {
        Some(b'/') => arg.strip_prefix(root).filter(|rest| rest.is_empty() || rest[0] == b'/')?.to_vec(),
        _ => [prefix, arg].concat(),
    };
    let mut parts: Vec<&[u8]> = Vec::new();
    for part in full.split(|b| *b == b'/') {
        match part {
            b"" | b"." => {}
            b".." => {
                parts.pop()?;
            }
            _ => parts.push(part),
        }
    }
    Some(parts.join(&b'/'))
}

/// The path with the links in its folders followed. A link at the end stays: git stores the link itself.
fn real_path(arg: &str) -> Option<Vec<u8>> {
    let path = Path::new(arg);
    let Some(name) = path.file_name() else {
        return Some(fs::canonicalize(path).ok()?.as_os_str().as_bytes().to_vec());
    };
    let folder = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    Some(fs::canonicalize(folder).ok()?.join(name).as_os_str().as_bytes().to_vec())
}

/// The changed file or folder that a mistyped name most likely means, ready to paste. `None` when nothing is close,
/// or when two paths are equally close. With `whole` the typed text has to be close to the complete path; otherwise
/// the right name in another folder and a missing extension count too.
pub fn closest(arg: &str, whole: bool, changed: &BTreeSet<GitPath>, prefix: &[u8]) -> Option<String> {
    let typed = arg.trim_start_matches("./").trim_end_matches('/').to_lowercase();
    let length = typed.chars().count();
    let allowed = match length {
        0..=2 => 0,
        3..=7 => 1,
        8..=12 => 2,
        _ => 3,
    };
    let mistakes = |candidate: &str| {
        let close = candidate.chars().count().abs_diff(length) <= allowed;
        close.then(|| util::typing_mistakes(&typed, candidate)).filter(|m| *m <= allowed)
    };

    let folders = changed.iter().flat_map(|p| status::parents(p));
    let candidates: BTreeSet<&[u8]> = changed.iter().map(Vec::as_slice).chain(folders).collect();
    let mut best: Option<((u8, usize), &[u8])> = None;
    let mut tie = false;
    for candidate in candidates {
        let from_root = String::from_utf8_lossy(candidate).to_lowercase();
        let from_here = String::from_utf8_lossy(&relative_to(candidate, prefix)).to_lowercase();
        // A message has spaces too; it can only be a mistyped name of a file that has them
        if typed.contains(char::is_whitespace) && !from_root.contains(char::is_whitespace) {
            continue;
        }
        let name = last_part(&from_root);
        let mut ranks: Vec<(u8, usize)> = [&from_here, &from_root].into_iter().filter_map(|p| mistakes(p)).map(|m| (0, m)).collect();
        if !whole {
            if !typed.contains('/') {
                ranks.extend(mistakes(name).map(|m| (1, m)));
            }
            let no_extension = [&from_here, &from_root, name].iter().any(|p| p.rsplit_once('.').is_some_and(|(stem, _)| stem == typed));
            if no_extension || last_part(&typed) == name {
                ranks.push((2, 0));
            }
        }
        let Some(rank) = ranks.into_iter().min() else {
            continue;
        };
        match best {
            Some((best_rank, _)) if best_rank < rank => {}
            Some((best_rank, _)) if best_rank == rank => tie = true,
            _ => (best, tie) = (Some((rank, candidate)), false),
        }
    }
    best.filter(|_| !tie).map(|(_, path)| to_paste(&relative_to(path, prefix)))
}

fn last_part(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// A path below the root as it is typed from the current folder (`prefix`, `src/cli/` or empty).
fn relative_to(path: &[u8], prefix: &[u8]) -> GitPath {
    let here: Vec<&[u8]> = prefix.split(|b| *b == b'/').filter(|p| !p.is_empty()).collect();
    let parts: Vec<&[u8]> = path.split(|b| *b == b'/').collect();
    let shared = here.iter().zip(&parts).take_while(|(a, b)| a == b).count().min(parts.len() - 1);
    let up = std::iter::repeat_n(&b".."[..], here.len() - shared);
    up.chain(parts[shared..].iter().copied()).collect::<Vec<_>>().join(&b'/')
}

fn to_paste(path: &[u8]) -> String {
    let name = status::show(path);
    let plain = |c: char| c.is_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+' | '@' | '=' | ',' | '%');
    if name.chars().all(plain) { name } else { util::shell_single_quote(&name) }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHANGED: &[&str] = &["config.yml", "README.md", "docs/guide.md", "src/a.rs", "my notes.txt", "Makefile", "a[1].txt", "a1.txt"];

    fn set(list: &[&str]) -> BTreeSet<GitPath> {
        list.iter().map(|p| p.as_bytes().to_vec()).collect()
    }

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|a| a.to_string()).collect()
    }

    /// Stands in for `Finder`: the changed files above, and `notes` / `old.txt` that exist without changes
    fn look(arg: &str) -> Named {
        let changed = set(CHANGED);
        let found: BTreeSet<GitPath> =
            changed.iter().filter(|p| p.strip_prefix(arg.as_bytes()).is_some_and(|r| r.is_empty() || r[0] == b'/')).cloned().collect();
        match arg {
            "notes" | "old.txt" => Named::Nothing("has no changes".to_string()),
            ":!docs" => Named::LeftOut(set(&["docs/guide.md"])),
            _ if arg.is_empty() || found.is_empty() => Named::Unknown,
            _ => Named::Changed(found),
        }
    }

    fn pick(before: &[&str], after: Option<&[&str]>) -> Result<(String, Option<BTreeSet<GitPath>>), Vec<String>> {
        let after = after.map(args);
        choose(&args(before), after.as_deref(), &set(CHANGED), look, |a, whole| closest(a, whole, &set(CHANGED), b""))
            .map(|s| (s.message.join(" "), s.files))
            .map_err(|refused| refused.into_iter().map(|r| format!("{} {}", r.arg, r.why)).collect())
    }

    fn all(message: &str) -> Result<(String, Option<BTreeSet<GitPath>>), Vec<String>> {
        Ok((message.to_string(), None))
    }

    fn only(message: &str, files: &[&str]) -> Result<(String, Option<BTreeSet<GitPath>>), Vec<String>> {
        Ok((message.to_string(), Some(set(files))))
    }

    #[test]
    fn test_message_and_files() {
        assert_eq!(pick(&[], None), all(""));
        assert_eq!(pick(&["fix login"], None), all("fix login"));
        assert_eq!(pick(&["fix", "login"], None), all("fix login"));
        assert_eq!(pick(&["fix"], None), all("fix"));
        assert_eq!(pick(&["release", "v2.1.36", "to", "1.5x"], None), all("release v2.1.36 to 1.5x"));
        assert_eq!(pick(&["fix login", "src/a.rs", "README.md"], None), only("fix login", &["src/a.rs", "README.md"]));
        assert_eq!(pick(&["fix", "login", "src"], None), only("fix login", &["src/a.rs"]));
        assert_eq!(pick(&["src/a.rs", "docs"], None), only("", &["src/a.rs", "docs/guide.md"]));
        assert_eq!(pick(&["", "src"], None), only("", &["src/a.rs"]));
        // A folder name in the middle of an unquoted message is just a word, and so is one from deep in the tree
        assert_eq!(pick(&["update", "docs", "now"], None), all("update docs now"));
        assert_eq!(pick(&["write", "the", "guide"], None), all("write the guide"));
        assert_eq!(pick(&["update", "readme"], None), all("update readme"));
        // Names with spaces and wildcard characters are names first
        assert_eq!(pick(&["my notes.txt"], None), only("", &["my notes.txt"]));
        assert_eq!(pick(&["add one", "a[1].txt"], None), only("add one", &["a[1].txt"]));
        // `--` settles it: words before, files after
        assert_eq!(pick(&["docs"], Some(&[])), all("docs"));
        assert_eq!(pick(&["fix", "confg.yml"], Some(&["config.yml"])), only("fix confg.yml", &["config.yml"]));
        assert_eq!(pick(&[], Some(&["config.yml"])), only("", &["config.yml"]));
    }

    #[test]
    fn test_unknown_names_are_never_message_text() {
        let refused = |list: &[&str]| pick(list, None).expect_err(&format!("{:?} must be refused", list));
        assert_eq!(refused(&["fix port", "confg.yml"]), ["confg.yml matches no changed file, did you mean config.yml?"]);
        assert_eq!(refused(&["fix port", "wat"]), ["wat matches no changed file"]);
        assert_eq!(refused(&["fix port", ""]), [" is empty (a variable that is not set?)"]);
        assert_eq!(refused(&["fix port", "my file.txt"]).len(), 1);
        assert_eq!(refused(&["my nots.txt"]), ["my nots.txt matches no changed file, did you mean 'my notes.txt'?"]);
        assert_eq!(refused(&["confg.yml"]), ["confg.yml matches no changed file, did you mean config.yml?"]);
        assert_eq!(refused(&["fix", "confg.yml", "config.yml"]).len(), 1);
        assert_eq!(refused(&["fix", "dosc"]), ["dosc matches no changed file, did you mean docs?"]);
        assert_eq!(refused(&["dosc"]).len(), 1);
        assert_eq!(refused(&["fix", "doc"]), ["doc matches no changed file, did you mean docs?"]);
        assert_eq!(refused(&["fix", "SRC"]), ["SRC matches no changed file, did you mean src?"]);
        assert_eq!(refused(&["fix", "makefile"]), ["makefile matches no changed file, did you mean Makefile?"]);
        assert_eq!(refused(&["fix port", "docs", "wat"]), ["wat matches no changed file"]);
        assert_eq!(refused(&["fix", "src/*.py"]).len(), 1);
        // Existing files without changes, and every bad name at once
        assert_eq!(refused(&["fix port", "old.txt"]), ["old.txt has no changes"]);
        assert_eq!(refused(&["notes", "notes"]), ["notes has no changes"]);
        assert_eq!(refused(&["fix port", "confg.yml", "old.txt", "config.yml"]).len(), 2);
        // The message in the wrong place
        let swapped = refused(&["config.yml", "fix port"]);
        assert_eq!(swapped.len(), 2);
        assert_eq!(swapped[0], "config.yml is a file, but 'fix port' after it is not: files come last");
        assert!(pick(&["fix"], Some(&["config.yml", "confg.yml"])).is_err());
        assert!(pick(&["fix"], Some(&[""])).is_err());
    }

    #[test]
    fn test_left_out_files() {
        let without_docs: Vec<&str> = CHANGED.iter().copied().filter(|p| *p != "docs/guide.md").collect();
        assert_eq!(pick(&["fix it", ":!docs"], None), only("fix it", &without_docs));
        assert_eq!(pick(&["fix it", "docs", "src", ":!docs"], None), only("fix it", &["src/a.rs"]));
        assert_eq!(pick(&["fix it", "docs", ":!docs"], None), Err(vec![":!docs leaves nothing to commit".to_string()]));
        assert!(is_exclude(":!x") && is_exclude(":^x") && is_exclude(":/!x") && is_exclude(":(top,exclude)x"));
        assert!(!is_exclude(":/x") && !is_exclude(":(glob)exclude") && !is_magic(":bug:"));
    }

    #[test]
    fn test_looks_like_path() {
        for word in ["main.rs", "src/x", ".env", "*.md", "a[1]", "", "a b", ":/x", "node.js"] {
            assert!(looks_like_path(word), "{}", word);
        }
        for word in ["fix", "v1.2.3", "2.1.36", "done.", "e.g.", "why?", "fix:", ":bug:", "it's", "C++", "日本"] {
            assert!(!looks_like_path(word), "{}", word);
        }
    }

    #[test]
    fn test_closest() {
        let changed = set(&["deploy/config.yml", "src/main.rs", "src/cli/ls.rs", "docs/a.md", "docs/b.md", "tests/x.rs"]);
        let near = |arg: &str, prefix: &str| closest(arg, false, &changed, prefix.as_bytes());
        let near_path = |arg: &str, prefix: &str| closest(arg, true, &changed, prefix.as_bytes());
        assert_eq!(near("confg.yml", "").as_deref(), Some("deploy/config.yml"));
        assert_eq!(near("deplyo/config.yml", "").as_deref(), Some("deploy/config.yml"));
        assert_eq!(near("config/config.yml", "").as_deref(), Some("deploy/config.yml"));
        assert_eq!(near("SRC/Main.rs", "").as_deref(), Some("src/main.rs"));
        assert_eq!(near("scr", "").as_deref(), Some("src"));
        assert_eq!(near("dosc/", "").as_deref(), Some("docs"));
        // From a subfolder: the name as typed there, also when the path was typed from the root
        assert_eq!(near("man.rs", "src/").as_deref(), Some("main.rs"));
        assert_eq!(near("src/main.rs", "src/").as_deref(), Some("main.rs"));
        assert_eq!(near("confg.yml", "src/cli/").as_deref(), Some("../../deploy/config.yml"));
        assert_eq!(near("Main", "").as_deref(), Some("src/main.rs"));
        // Whole paths only
        assert_eq!(near_path("deploy/confg.yml", "").as_deref(), Some("deploy/config.yml"));
        assert_eq!(near_path("clii", "src/").as_deref(), Some("cli"));
        assert_eq!((near_path("clii", ""), near_path("config.yml", ""), near_path("main", "src/")), (None, None, None));
        // Nothing close, or no single best one
        assert_eq!(near("something", ""), None);
        assert_eq!(near("c.md", ""), None);
        assert_eq!(near("fix the config.yml of deploy", ""), None);
        assert_eq!(near("", ""), None);
    }

    #[test]
    fn test_below_root() {
        let path = |arg: &str, prefix: &str| below_root(arg.as_bytes(), prefix.as_bytes(), b"/repo").map(|p| String::from_utf8(p).unwrap());
        assert_eq!(path("a.rs", "src/").as_deref(), Some("src/a.rs"));
        assert_eq!(path("./x//y/", "").as_deref(), Some("x/y"));
        assert_eq!(path("../docs", "src/").as_deref(), Some("docs"));
        assert_eq!(path(".", "").as_deref(), Some(""));
        assert_eq!(path(".", "src/").as_deref(), Some("src"));
        assert_eq!(path("/repo/src/a.rs", "docs/").as_deref(), Some("src/a.rs"));
        assert_eq!(path("/repo", "").as_deref(), Some(""));
        assert_eq!(path("../x", ""), None);
        assert_eq!(path("/repository/x", ""), None);
        assert_eq!(below_root(b"/etc/hosts", b"", b"/").as_deref(), Some(&b"etc/hosts"[..]));
        assert_eq!(path("/etc/passwd", ""), None);
    }

    #[test]
    fn test_relative_to() {
        let rel = |path: &str, prefix: &str| String::from_utf8(relative_to(path.as_bytes(), prefix.as_bytes())).unwrap();
        assert_eq!(rel("src/a.rs", ""), "src/a.rs");
        assert_eq!(rel("src/a.rs", "src/"), "a.rs");
        assert_eq!(rel("src/a.rs", "src/cli/"), "../a.rs");
        assert_eq!(rel("docs/a.md", "src/cli/"), "../../docs/a.md");
        assert_eq!(rel("src", "src/cli/"), "../../src");
        assert_eq!(to_paste(b"src/a.rs"), "src/a.rs");
        assert_eq!(to_paste(b"it's here.txt"), "'it'\\''s here.txt'");
    }
}

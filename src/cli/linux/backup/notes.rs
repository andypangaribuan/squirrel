/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! The owner's notes in `/etc/sq/backup.conf`: what sq can't find out by itself. People edit the file by hand, so sq
//! changes only the lines it has to, and says which ones it can't follow.

use super::DEFAULT_MAX_AGE;
use super::sys;
use crate::util::printable;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Conf {
    /// Files, folders or patterns to watch, each with how old the newest file may be (`26h`).
    pub paths: Vec<(String, String)>,
    /// Databases that need no backup from here, and why.
    pub ignored: Vec<(String, String)>,
    /// The provider makes snapshots of the whole server; `None`: never answered.
    pub snapshots: Option<bool>,
    /// `line 3: max-age = soon is no time (like 26h or 8d), so 26h counts`
    pub problems: Vec<String>,
}

/// What a line of the file says.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Entry {
    Path(String, String),
    Ignored(String, String),
    Snapshots(bool),
}

/// The text before a comment at the end of the line. `/srv/a#b` is a path.
fn without_comment(text: &str) -> &str {
    let start = text.match_indices('#').find(|(at, _)| *at == 0 || text[..*at].ends_with(char::is_whitespace));
    text[..start.map_or(text.len(), |(at, _)| at)].trim_end()
}

/// `/srv/backup   max-age = 26h` with `max-age` → (`/srv/backup`, `26h`)
fn split_option<'a>(value: &'a str, key: &str) -> (&'a str, &'a str) {
    for (at, _) in value.match_indices(key) {
        if value[..at].ends_with(char::is_whitespace)
            && let Some(rest) = value[at + key.len()..].trim_start().strip_prefix('=')
        {
            return (value[..at].trim(), rest.trim());
        }
    }
    (value.trim(), "")
}

/// One line: what it says, and what sq can't follow in it.
fn read_line(line: &str) -> (Option<Entry>, Option<String>) {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return (None, None);
    }
    let unknown = |what: &str| (None, Some(format!("{} says nothing to sq", printable(what, 60))));
    let Some((key, value)) = line.split_once('=') else {
        return unknown(line);
    };
    match key.trim().to_ascii_lowercase().as_str() {
        "path" => {
            let (path, age) = split_option(without_comment(value), "max-age");
            let path = path.trim_matches(['"', '\'']);
            let path = if path.len() > 1 { path.trim_end_matches('/') } else { path };
            if !path.starts_with('/') || path == "/" {
                return (None, Some(format!("{} is not a full path of a file or folder", printable(path, 80))));
            }
            let good = sys::parse_timespan(age).is_some_and(|s| s > 0);
            let problem = (!good && !age.is_empty())
                .then(|| format!("max-age = {} is no time (like 26h or 8d), so {} counts", printable(age, 40), DEFAULT_MAX_AGE));
            let age = if good { age } else { DEFAULT_MAX_AGE };
            (Some(Entry::Path(path.to_string(), age.to_string())), problem)
        }
        "ignore" => {
            // the reason is for people: everything up to the end of the line
            let (name, reason) = split_option(value, "reason");
            let name = without_comment(name);
            if name.is_empty() {
                return (None, Some("ignore names no database".to_string()));
            }
            (Some(Entry::Ignored(name.to_string(), reason.to_string())), None)
        }
        "provider-snapshots" | "provider_snapshots" => match without_comment(value).trim().to_ascii_lowercase().as_str() {
            "yes" | "true" | "on" | "1" => (Some(Entry::Snapshots(true)), None),
            "no" | "false" | "off" | "0" => (Some(Entry::Snapshots(false)), None),
            other => (None, Some(format!("provider-snapshots = {} is neither yes nor no", printable(other, 40)))),
        },
        key => unknown(&format!("{} = …", key)),
    }
}

/// Read the notes. A line sq does not understand must not hide the others. Of two lines for the same thing the last one
/// counts.
pub fn parse(text: &str) -> Conf {
    let mut conf = Conf::default();
    for (number, line) in text.lines().enumerate() {
        let (entry, problem) = read_line(line);
        conf.problems.extend(problem.map(|p| format!("line {}: {}", number + 1, p)));
        match entry {
            Some(Entry::Path(path, age)) => {
                conf.paths.retain(|(p, _)| *p != path);
                conf.paths.push((path, age));
            }
            Some(Entry::Ignored(name, reason)) => {
                conf.ignored.retain(|(n, _)| *n != name);
                conf.ignored.push((name, reason));
            }
            Some(Entry::Snapshots(yes)) => conf.snapshots = Some(yes),
            None => {}
        }
    }
    conf
}

const EXPLAINED: &str = "\
# What `sq linux backup review` can't see by itself. `sq linux backup update` writes this file; edit it if you like.
#
# Where backups land: a file, a folder or a pattern with `*`. The newest file there must be younger than max-age,
# not empty, not cut off, and not suddenly much smaller than the ones before it.
#   path = /srv/backup/db-*.sql.gz   max-age = 26h
# A database that needs no backup from this server, and why:
#   ignore = test-db   reason = only test data
# Does the provider make snapshots of the whole server?
#   provider-snapshots = yes
";

fn path_line(path: &str, age: &str) -> String {
    format!("path = {}   max-age = {}", path, age)
}

fn ignore_line(name: &str, reason: &str) -> String {
    format!("ignore = {}   reason = {}", name, reason)
}

fn snapshots_line(yes: bool) -> String {
    format!("provider-snapshots = {}", if yes { "yes" } else { "no" })
}

pub fn entries(conf: &Conf) -> Vec<String> {
    let mut out: Vec<String> = conf.paths.iter().map(|(path, age)| path_line(path, age)).collect();
    out.extend(conf.ignored.iter().map(|(name, reason)| ignore_line(name, reason)));
    out.extend(conf.snapshots.map(snapshots_line));
    out
}

/// The file with these notes in it. Every line that already says the right thing stays as it is, and so do comments and
/// lines sq does not understand. An error names the note that would not be read again as it is meant.
pub fn update(text: &str, conf: &Conf) -> Result<String, String> {
    let mut new = conf.clone();
    let mut lines: Vec<String> = Vec::new();
    // from the end: of two lines for the same thing the last one counts
    for line in text.lines().rev() {
        let comment = || line[without_comment(line).len()..].trim().to_string();
        let with_comment = |entry: String| [entry, comment()].join("   ").trim_end().to_string();
        let kept = match read_line(line).0 {
            None => Some(line.to_string()),
            Some(Entry::Path(path, age)) => match new.paths.iter().position(|(p, _)| *p == path) {
                Some(at) => {
                    let (path, wanted) = new.paths.remove(at);
                    Some(if age == wanted { line.to_string() } else { with_comment(path_line(&path, &wanted)) })
                }
                None => conf.paths.iter().any(|(p, _)| *p == path).then(|| line.to_string()),
            },
            Some(Entry::Ignored(name, reason)) => match new.ignored.iter().position(|(n, _)| *n == name) {
                Some(at) => {
                    let (name, wanted) = new.ignored.remove(at);
                    Some(if reason == wanted { line.to_string() } else { ignore_line(&name, &wanted) })
                }
                None => conf.ignored.iter().any(|(n, _)| *n == name).then(|| line.to_string()),
            },
            Some(Entry::Snapshots(yes)) => match new.snapshots.take() {
                Some(wanted) => Some(if yes == wanted { line.to_string() } else { with_comment(snapshots_line(wanted)) }),
                None => conf.snapshots.map(|_| line.to_string()),
            },
        };
        lines.extend(kept);
    }
    lines.reverse();
    if lines.is_empty() {
        lines.extend(EXPLAINED.lines().map(String::from));
        lines.push(String::new());
    }
    lines.extend(entries(&new));
    let text = format!("{}\n", lines.join("\n").trim_end());
    let read = entries(&parse(&text));
    // a comment starts at ` #`, and that can be part of a name
    match entries(conf).into_iter().find(|e| !read.contains(e)) {
        Some(lost) => Err(format!("this can't be noted, because it would be read differently: {}", printable(&lost, 200))),
        None => Ok(text),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
    }

    #[test]
    fn test_read_tolerantly() {
        let text = "# notes\n\npath = /srv/backup/db-*.sql.gz   max-age = 26h\nPATH=\"/srv/my backup\"\nignore = test-db   reason = only test data = nothing # 7\n\
                    provider-snapshots = yes # the panel shows them\nsomething else\npath = relative\npath = /x max-age = soon\n\
                    path = /srv/weekly/   max-age = 8d  # weekly\nretention = 7d\nprovider-snapshots = maybe\n";
        let conf = parse(text);
        let paths = [("/srv/backup/db-*.sql.gz", "26h"), ("/srv/my backup", "26h"), ("/x", "26h"), ("/srv/weekly", "8d")];
        assert_eq!(conf.paths, pairs(&paths));
        assert_eq!(conf.ignored, pairs(&[("test-db", "only test data = nothing # 7")]));
        assert_eq!(conf.snapshots, Some(true));
        assert_eq!(
            conf.problems,
            [
                "line 7: something else says nothing to sq",
                "line 8: relative is not a full path of a file or folder",
                "line 9: max-age = soon is no time (like 26h or 8d), so 26h counts",
                "line 11: retention = … says nothing to sq",
                "line 12: provider-snapshots = maybe is neither yes nor no"
            ]
        );
    }

    #[test]
    fn test_a_new_file_explains_itself() {
        let conf = Conf {
            paths: pairs(&[("/srv/backup/db-*.sql.gz", "26h"), ("/srv/a#b", "8d")]),
            ignored: pairs(&[("test-db", "only test data")]),
            snapshots: Some(false),
            ..Conf::default()
        };
        let text = update("", &conf).unwrap();
        assert!(text.starts_with("# What `sq linux backup review`") && text.ends_with("\nprovider-snapshots = no\n"));
        assert_eq!(parse(&text), conf);
        // the examples in its comments are no entries
        assert_eq!(parse(&update("", &Conf::default()).unwrap()), Conf::default());
    }

    #[test]
    fn test_what_can_not_be_noted_is_an_error() {
        for path in ["/srv/a #b", "/srv/a max-age = 3d", "/srv/it's 'mine'"] {
            let conf = Conf { paths: pairs(&[("/srv/b", "8d"), (path, "26h")]), ..Conf::default() };
            let error = update("path = /srv/b max-age = 8d\n", &conf).unwrap_err();
            assert!(error.ends_with(&format!("differently: path = {}   max-age = 26h", path)), "{}", error);
        }
        let conf = Conf { ignored: pairs(&[("a #1", "test")]), ..Conf::default() };
        assert!(update("", &conf).unwrap_err().ends_with("ignore = a #1   reason = test"));
        // the reason goes to the end of the line, whatever is in it
        let conf = Conf { ignored: pairs(&[("a", "test #1, see path = /x")]), ..Conf::default() };
        assert_eq!(parse(&update("", &conf).unwrap()), conf);
    }

    #[test]
    fn test_only_the_lines_concerned_change() {
        let text = "# lena, 2026: ask me first\npath = /srv/a/   max-age = 8d  # weekly\npath = /srv/b\n\n\
                    ignore = x   reason = test\n  provider-snapshots = no  # none yet\nodd line\n";
        let conf = parse(text);
        assert_eq!(update(text, &conf).unwrap(), text);
        let mut new = conf.clone();
        new.paths[0].1 = "9d".into();
        new.paths.push(("/srv/c".into(), "26h".into()));
        new.snapshots = Some(true);
        assert_eq!(
            update(text, &new).unwrap(),
            "# lena, 2026: ask me first\npath = /srv/a   max-age = 9d   # weekly\npath = /srv/b\n\n\
             ignore = x   reason = test\nprovider-snapshots = yes   # none yet\nodd line\npath = /srv/c   max-age = 26h\n"
        );
        // forgotten: also a line further up that did not count
        let text = "path = /srv/a max-age = 2d\npath = /srv/b\npath = /srv/a/ max-age = 8d\n";
        let mut new = parse(text);
        assert_eq!(update(text, &new).unwrap(), text);
        new.paths.retain(|(p, _)| p != "/srv/a");
        assert_eq!(update(text, &new).unwrap(), "path = /srv/b\n");
    }
}

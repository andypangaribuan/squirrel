/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Grouped fzf menu shared by `sq -i` and `sq choose`: bold headers with an item count, blank separators, and items.
//! Headers and separators can't be selected: the cursor jumps over them and Enter ignores them.
//!
//! Each fzf line is `kind \t down \t up \t key \t display` (fzf shows `display`, `--with-nth=5..`):
//! - `kind`: `I` item, `H` header, `S` separator.
//! - `down` / `up` (headers and separators only): the fzf actions that move the cursor off this line after moving
//!   down / up onto it (`down+down`), so any layout works: a separator without a header, a header on the first line, …
//! - `key`: what selecting an item returns.
//!
//! fzf's own search is disabled: typing reloads the list from sq (`reload`), which keeps the headers of the groups
//! that still match.

use crate::color;
use std::io::Write;
use std::process::{Command, Stdio};

/// fzf `--height`: up to 90% of the terminal, below the prompt (`~` shrinks it to fit a short list).
pub const HEIGHT: &str = "~90%";

const HEADER_STYLE: &str = "1;96";
const KEY_STYLE: &str = "97";
const REST_STYLE: &str = "37";
const COUNT_STYLE: &str = "90";
const MATCH_STYLE: &str = "1;92";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    /// Returned on selection; shown in bright white.
    pub key: String,
    /// Shown right after the key (its own spacing kept), in gray.
    pub rest: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Group {
    /// `None`: items before the first header (no header line, not indented).
    pub title: Option<String>,
    /// Runs of items; a blank line separates them inside the group.
    pub blocks: Vec<Vec<Item>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Item,
    Header,
    Sep,
}

struct Row {
    kind: Kind,
    key: String,
    display: String,
}

/// `text` in `base` style, with every case-insensitive occurrence of a (lowercase) term in `MATCH_STYLE`.
/// `parts` are consecutive pieces of one text, each with its own style, so a match is found across them.
fn paint(parts: &[(&str, &str)], terms: &[String]) -> String {
    let chars: Vec<(char, &str)> = parts.iter().flat_map(|(text, style)| text.chars().map(move |c| (c, *style))).collect();
    let lower: Vec<char> = chars.iter().map(|(c, _)| c.to_lowercase().next().unwrap_or(*c)).collect();
    let mut hit = vec![false; chars.len()];
    for term in terms {
        let t: Vec<char> = term.chars().collect();
        if t.is_empty() || t.len() > lower.len() {
            continue;
        }
        for i in 0..=lower.len() - t.len() {
            if lower[i..i + t.len()] == t[..] {
                hit[i..i + t.len()].fill(true);
            }
        }
    }
    let mut out = String::new();
    let mut current: Option<&str> = None;
    for ((c, style), h) in chars.iter().zip(&hit) {
        let style = if *h { MATCH_STYLE } else { style };
        if current != Some(style) {
            if current.is_some() {
                out.push_str("\x1b[0m");
            }
            out.push_str(&format!("\x1b[{}m", style));
            current = Some(style);
        }
        out.push(*c);
    }
    if current.is_some() {
        out.push_str("\x1b[0m");
    }
    out
}

/// fzf input for `groups`, keeping only the items `keep(group title, item)` accepts. Groups and blocks left empty
/// disappear with their header and separator, so leading, trailing and doubled separators never show.
/// `highlight`: lowercase terms to color in headers and items.
pub fn render(groups: &[Group], keep: &dyn Fn(Option<&str>, &Item) -> bool, highlight: &[String]) -> String {
    let mut rows: Vec<Row> = Vec::new();
    let sep = || Row { kind: Kind::Sep, key: String::new(), display: " ".to_string() };
    for g in groups {
        let blocks: Vec<Vec<&Item>> = g
            .blocks
            .iter()
            .map(|b| b.iter().filter(|i| keep(g.title.as_deref(), i)).collect::<Vec<_>>())
            .filter(|b| !b.is_empty())
            .collect();
        if blocks.is_empty() {
            continue;
        }
        if !rows.is_empty() {
            rows.push(sep());
        }
        let indent = match &g.title {
            Some(title) => {
                let count = blocks.iter().map(Vec::len).sum::<usize>();
                let display =
                    format!("{} {}", paint(&[(title, HEADER_STYLE)], highlight), paint(&[(&format!("({})", count), COUNT_STYLE)], &[]));
                rows.push(Row { kind: Kind::Header, key: String::new(), display });
                "  "
            }
            None => "",
        };
        for (n, block) in blocks.iter().enumerate() {
            if n > 0 {
                rows.push(sep());
            }
            for item in block {
                let display = format!("{}{}", indent, paint(&[(&item.key, KEY_STYLE), (&item.rest, REST_STYLE)], highlight));
                rows.push(Row { kind: Kind::Item, key: item.key.clone(), display });
            }
        }
    }
    to_lines(&rows)
}

fn steps(action: &str, n: usize) -> String {
    vec![action; n].join("+")
}

fn to_lines(rows: &[Row]) -> String {
    let is_item = |r: &Row| r.kind == Kind::Item;
    let mut out = String::new();
    for (i, r) in rows.iter().enumerate() {
        let (kind, down, up) = match r.kind {
            Kind::Item => ("I", String::new(), String::new()),
            k => {
                let next = rows[i + 1..].iter().position(is_item).map(|d| d + 1);
                let prev = rows[..i].iter().rev().position(is_item).map(|d| d + 1);
                // landed here going down: on to the next item (back up at the very end); going up: on to the
                // previous item, or back down when this is above the first item
                let down = match (next, prev) {
                    (Some(n), _) => steps("down", n),
                    (None, Some(p)) => steps("up", p),
                    _ => String::new(),
                };
                let up = match (prev, next) {
                    (Some(p), _) => steps("up", p),
                    (None, Some(n)) => steps("down", n),
                    _ => String::new(),
                };
                (if k == Kind::Header { "H" } else { "S" }, down, up)
            }
        };
        out.push_str(&format!("{}\t{}\t{}\t{}\t{}\n", kind, down, up, r.key, r.display));
    }
    out
}

/// The key of a selected fzf line (`None` for a header, a separator or nothing).
pub fn selected_key(line: &str) -> Option<String> {
    let mut parts = line.trim_end_matches(['\r', '\n']).splitn(5, '\t');
    let kind = parts.next()?;
    let key = parts.nth(2)?;
    (kind == "I" && !key.is_empty()).then(|| key.to_string())
}

/// Run fzf on `input` (from `render`). `reload` is the shell command that prints the list for the query `{q}`
/// (run with `SHELL=/bin/sh` and `env`). Returns the selected key; `None` when cancelled.
pub fn select(input: &str, prompt: &str, reload: &str, env: &[(&str, String)]) -> Option<String> {
    const SKIP_DOWN: &str = "transform:[ {1} = I ] || echo {2}";
    const SKIP_UP: &str = "transform:[ {1} = I ] || echo {3}";
    let mut cmd = Command::new("fzf");
    cmd.env("SHELL", "/bin/sh");
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.args(["--ansi", "--disabled", "--no-sort", "--layout=reverse", "--highlight-line"])
        .arg(format!("--height={}", HEIGHT))
        .arg(format!("--prompt={}", prompt))
        .args(["--delimiter=\t", "--with-nth=5.."])
        .arg("--bind")
        .arg(format!("change:reload:{}", reload))
        // the list starts (and restarts after each reload) on its first item, not on a header
        .arg("--bind")
        .arg(format!("load:{}", SKIP_DOWN));
    for key in ["down", "ctrl-n", "ctrl-j"] {
        cmd.arg("--bind").arg(format!("{}:down+{}", key, SKIP_DOWN));
    }
    for key in ["up", "ctrl-p", "ctrl-k"] {
        cmd.arg("--bind").arg(format!("{}:up+{}", key, SKIP_UP));
    }
    cmd.arg("--bind")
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
        let _ = stdin.write_all(input.as_bytes());
    }
    match child.wait_with_output() {
        Ok(out) if out.status.success() => selected_key(&String::from_utf8_lossy(&out.stdout)),
        Ok(_) => None,
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Error running fzf: {}", e)));
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(key: &str) -> Item {
        Item { key: key.to_string(), rest: format!("  {} desc", key) }
    }

    fn fields(line: &str) -> Vec<&str> {
        line.splitn(5, '\t').collect()
    }

    #[test]
    fn test_render_skips_headers_and_separators() {
        let groups = vec![
            Group { title: None, blocks: vec![vec![item("top")]] },
            Group { title: Some("build".into()), blocks: vec![vec![item("a"), item("b")], vec![], vec![item("c")]] },
            Group { title: Some("empty".into()), blocks: vec![vec![]] },
        ];
        let out = render(&groups, &|_, _| true, &[]);
        let lines: Vec<Vec<&str>> = out.lines().map(fields).collect();
        let kinds: Vec<&str> = lines.iter().map(|f| f[0]).collect();
        // empty blocks and the empty group vanish; one separator between groups, one between blocks
        assert_eq!(kinds, vec!["I", "S", "H", "I", "I", "S", "I"]);
        // separator after "top": going down jumps over it and the header, going up returns to "top"
        assert_eq!((lines[1][1], lines[1][2]), ("down+down", "up"));
        assert_eq!((lines[2][1], lines[2][2]), ("down", "up+up"));
        assert_eq!((lines[5][1], lines[5][2]), ("down", "up"));
        assert_eq!(lines[3][3], "a");
        assert!(lines[2][4].contains("build") && lines[2][4].contains("(3)"), "{:?}", lines[2]);
        assert!(lines[3][4].starts_with("  \x1b[97ma\x1b[0m"), "items under a header are indented: {:?}", lines[3][4]);
        assert!(lines[0][4].starts_with("\x1b[97mtop"), "no indent before the first header");
    }

    #[test]
    fn test_header_on_the_first_line_bounces_back_down() {
        let groups = vec![Group { title: Some("g".into()), blocks: vec![vec![item("x")]] }];
        let out = render(&groups, &|_, _| true, &[]);
        let first = fields(out.lines().next().unwrap());
        assert_eq!((first[0], first[1], first[2]), ("H", "down", "down"));
    }

    #[test]
    fn test_filter_and_highlight() {
        let groups = vec![Group { title: Some("build".into()), blocks: vec![vec![item("release"), item("debug")]] }];
        let out = render(&groups, &|_, i| i.key.contains("rel"), &["rel".to_string()]);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("(1)"));
        assert!(lines[1].contains("\x1b[1;92mrel\x1b[0m\x1b[97mease"), "{:?}", lines[1]);
        assert_eq!(render(&groups, &|_, _| false, &[]), "");
    }

    #[test]
    fn test_selected_key() {
        assert_eq!(selected_key("I\t\t\tcheck\tcheck  desc\n"), Some("check".to_string()));
        assert_eq!(selected_key("H\tdown\tdown\t\tbuild (2)"), None);
        assert_eq!(selected_key(""), None);
    }
}

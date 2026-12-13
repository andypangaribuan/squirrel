/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! `sq choose` — grouped fzf selector for `.taskfile` menus and shell scripts (see `menu.rs`).
//!
//! Items are `key  description` lines; `# title` starts a group with a header, a blank item is a separator.
//! Typing filters through `sq _choose-filter {q}`, which reads the items back from `SQ_CHOOSE_ITEMS`.

use super::menu::{self, Group, Item};
use crate::color;
use crate::util;

const ITEMS_ENV: &str = "SQ_CHOOSE_ITEMS";

pub fn run(args: &[String]) {
    if args.first().is_some_and(|arg| arg == "--help" || arg == "-h") {
        print_help();
        return;
    }

    let direct = args.first().map(|s| s.as_str()).unwrap_or("");
    if !direct.is_empty() {
        println!("{}", direct);
        return;
    }

    let prompt = args.get(1).map(|s| s.as_str()).unwrap_or("");
    let items: Vec<String> = args.iter().skip(2).map(|i| clean(i)).collect();
    let groups = parse_items(&items);
    if groups.iter().all(|g| g.blocks.iter().all(Vec::is_empty)) {
        return;
    }

    let exe = std::env::current_exe().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|_| "sq".to_string());
    let env = [("SQ_BIN", exe), (ITEMS_ENV, items.join("\n"))];
    if let Some(key) = menu::select(&render_query(&groups, ""), prompt, "\"$SQ_BIN\" _choose-filter {q}", &env) {
        println!("{}", key);
    }
}

/// Hidden `sq _choose-filter <query>`: the list for fzf's `reload` while typing.
pub fn filter_cmd(args: &[String]) {
    let items: Vec<String> = std::env::var(ITEMS_ENV).unwrap_or_default().split('\n').map(String::from).collect();
    print!("{}", render_query(&parse_items(&items), &args.join(" ")));
}

/// One line per item: no CR/LF, tabs as spaces (tabs separate fzf's fields).
fn clean(item: &str) -> String {
    item.chars().filter(|&c| c != '\r' && c != '\n').map(|c| if c == '\t' { ' ' } else { c }).collect()
}

/// `# title` → `Some(title)`; `#` alone (or `# `) → `Some("")`, which reads as a separator.
fn header_title(item: &str) -> Option<&str> {
    let rest = item.strip_prefix('#')?;
    (rest.is_empty() || rest.starts_with(char::is_whitespace)).then(|| rest.trim())
}

/// Items → groups: `# title` opens a group, a blank item starts a new block (separator) in the current one, other
/// items are `key description` (the key is the first word; the rest keeps its spacing).
pub fn parse_items(items: &[String]) -> Vec<Group> {
    let mut groups = vec![Group::default()];
    for raw in items {
        let t = raw.trim();
        let group = groups.last_mut().expect("at least one group");
        match header_title(t) {
            _ if t.is_empty() => group.blocks.push(Vec::new()),
            Some("") => group.blocks.push(Vec::new()),
            Some(title) => groups.push(Group { title: Some(title.to_string()), blocks: Vec::new() }),
            None => {
                let key = t.split_whitespace().next().unwrap_or("").to_string();
                let rest = t[key.len()..].to_string();
                if group.blocks.is_empty() {
                    group.blocks.push(Vec::new());
                }
                group.blocks.last_mut().expect("a block").push(Item { key, rest });
            }
        }
    }
    groups
}

/// Every word of the query must appear (case-insensitive) in the item line or its group title; a title match keeps
/// the whole group.
pub fn render_query(groups: &[Group], query: &str) -> String {
    let terms: Vec<String> = query.to_lowercase().split_whitespace().map(String::from).collect();
    let keep = |title: Option<&str>, item: &Item| {
        let line = format!("{}{}", item.key, item.rest).to_lowercase();
        let title = title.unwrap_or("").to_lowercase();
        terms.iter().all(|t| line.contains(t.as_str()) || title.contains(t.as_str()))
    };
    menu::render(groups, &keep, &terms)
}

fn print_help() {
    let options = color::bold_green("options:");
    let items = color::bold_green("items:");
    let example = color::bold_green("example:");
    util::print(format!(
        r##"
info : interactive item selector using fzf, with group headers and separators
usage: sq choose <direct> <prompt> [items...]

{options}
  <direct>    if non-empty, directly outputs the value without interactive fzf
  <prompt>    fzf prompt string (e.g. "options: ")
  [items...]  list of items to choose from

{items}
  "key  description"   selectable; the first word is printed when chosen
  "# title"            group header with an item count (not selectable)
  ""                   separator (not selectable); one is added before every header

  Typing filters the items (every word must appear in the line or its group title);
  headers stay visible. Arrow keys skip headers and separators.

{example}
  options=("# develop" "check  run checks" "test   run tests" "# build" "release  build release")
  selected=$(sq choose "$1" "options: " "${{options[@]}}")"##
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|i| i.to_string()).collect()
    }

    fn kinds_and_keys(out: &str) -> Vec<(String, String)> {
        out.lines()
            .map(|l| {
                let f: Vec<&str> = l.splitn(5, '\t').collect();
                (f[0].to_string(), f[3].to_string())
            })
            .collect()
    }

    #[test]
    fn test_parse_items_headers_and_separators() {
        let groups =
            parse_items(&s(&["intro  first", "", "# develop", "check  run checks", "", "test   run tests", "# build", "#tag  a key"]));
        assert_eq!(groups.len(), 3);
        assert_eq!(groups[0].title, None);
        assert_eq!(groups[1].title.as_deref(), Some("develop"));
        assert_eq!(groups[1].blocks.len(), 2, "a blank item splits the group");
        assert_eq!(groups[1].blocks[0][0], Item { key: "check".into(), rest: "  run checks".into() });
        assert_eq!(groups[2].blocks[0][0].key, "#tag", "'#' without a space is an ordinary key");
    }

    #[test]
    fn test_render_keeps_old_menus_working() {
        // the previous .taskfile style: no headers, blank items as separators (leading / trailing / doubled dropped)
        let out = render_query(&parse_items(&s(&["", "check  c", "", "", "test  t", "  "])), "");
        let rows = kinds_and_keys(&out);
        let expect: Vec<(String, String)> =
            [("I", "check"), ("S", ""), ("I", "test")].iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        assert_eq!(rows, expect);
    }

    #[test]
    fn test_search_keeps_headers_and_matches_titles() {
        let groups = parse_items(&s(&[
            "# develop",
            "check          check the code with cargo check, build, clippy and fmt",
            "test           run tests",
            "# build & install",
            "release        build the release version of sq cli",
            "cp-release     copy the sq release version into local machine",
            "debug          build the debug version of sq cli",
        ]));
        let rows = kinds_and_keys(&render_query(&groups, "REL"));
        let keys: Vec<&str> = rows.iter().map(|(_, k)| k.as_str()).collect();
        assert_eq!(rows[0].0, "H");
        assert_eq!(keys, vec!["", "release", "cp-release"]);
        // a word matching a group title keeps that whole group; other groups only keep matching items
        let out = render_query(&groups, "build");
        let keys: Vec<String> = kinds_and_keys(&out).into_iter().map(|(_, k)| k).collect();
        assert_eq!(keys, vec!["", "check", "", "", "release", "cp-release", "debug"]);
        assert!(out.contains("(1)") && out.contains("(3)"), "{}", out);
        // every word must match
        assert_eq!(render_query(&groups, "release debug"), "");
    }
}

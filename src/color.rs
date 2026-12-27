/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (andypangaribuan@treasury.id)
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

use std::io::IsTerminal;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

static DISABLED: AtomicBool = AtomicBool::new(false);

/// Plain text from here on, e.g. for `--json`.
pub fn disable() {
    DISABLED.store(true, Ordering::Relaxed);
}

/// Colors are for a person at a terminal: a file, a pipe or a log gets plain text. `NO_COLOR` switches them off
/// (no-color.org), `SQ_COLOR=always` (or `CLICOLOR_FORCE=1`) keeps them in a pipe, e.g. for `watch -c` or `less -R`.
pub fn enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    !DISABLED.load(Ordering::Relaxed)
        && *ENABLED.get_or_init(|| {
            let var = |name: &str| std::env::var(name).unwrap_or_default();
            cfg!(test) || wanted(&var("SQ_COLOR"), &var("NO_COLOR"), &var("CLICOLOR_FORCE"), std::io::stdout().is_terminal())
        })
}

fn wanted(sq_color: &str, no_color: &str, force: &str, terminal: bool) -> bool {
    match sq_color {
        "always" => true,
        "never" => false,
        _ if !no_color.is_empty() => false,
        _ if !matches!(force, "" | "0") => true,
        _ => terminal,
    }
}

fn paint(code: &str, text: &str) -> String {
    if enabled() { format!("\x1b[{}m{}\x1b[0m", code, text) } else { text.to_string() }
}

pub fn bold_green(text: &str) -> String {
    paint("1;32", text)
}

pub fn bold_red(text: &str) -> String {
    paint("1;31", text)
}

pub fn yellow(text: &str) -> String {
    paint("33", text)
}

pub fn cyan(text: &str) -> String {
    paint("36", text)
}

pub fn green(text: &str) -> String {
    paint("32", text)
}

pub fn red(text: &str) -> String {
    paint("31", text)
}

pub fn gray(text: &str) -> String {
    paint("90", text)
}

fn is_yaml_scalar_number_or_bool(s: &str) -> bool {
    s == "true" || s == "false" || s.parse::<f64>().is_ok_and(|n| n.is_finite())
}

fn split_yaml_key_val(rest: &str) -> Option<(&str, &str)> {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for (idx, ch) in rest.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double && ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
        } else if ch == '"' && !in_single {
            in_double = !in_double;
        } else if ch == ':' && !in_single && !in_double {
            let after = &rest[idx + 1..];
            if after.is_empty() || after.starts_with(' ') || after.starts_with('\t') {
                return Some((&rest[..idx], after));
            }
        }
    }
    None
}

pub fn colorize_yaml(yaml_content: &str) -> String {
    if !enabled() {
        return yaml_content.to_string();
    }
    colorize_yaml_ansi(yaml_content)
}

pub fn colorize_yaml_ansi(yaml_content: &str) -> String {
    let mut result = Vec::new();
    for line in yaml_content.lines() {
        let trimmed_start = line.trim_start();
        let indent_len = line.len() - trimmed_start.len();
        let indent = &line[..indent_len];

        if trimmed_start.is_empty() {
            result.push(line.to_string());
            continue;
        }

        if trimmed_start.starts_with('#') {
            result.push(format!("{}{}", indent, gray(trimmed_start)));
            continue;
        }

        if trimmed_start == "---" {
            result.push(format!("{}{}", indent, yellow("---")));
            continue;
        }

        let (dash_str, rest) = if let Some(stripped) = trimmed_start.strip_prefix("- ") {
            (yellow("- "), stripped)
        } else if trimmed_start == "-" {
            (yellow("-"), "")
        } else {
            (String::new(), trimmed_start)
        };

        if rest.is_empty() {
            result.push(format!("{}{}{}", indent, dash_str, rest));
            continue;
        }

        if let Some((key_part, val_part)) = split_yaml_key_val(rest) {
            let colored_key = cyan(key_part);
            let colored_val = if val_part.is_empty() {
                String::new()
            } else {
                let leading_space_count = val_part.len() - val_part.trim_start().len();
                let leading_spaces = &val_part[..leading_space_count];
                let val_no_lead = &val_part[leading_space_count..];
                let trimmed_val = val_no_lead.trim_end();
                let trailing_spaces = &val_no_lead[trimmed_val.len()..];

                let colored_v = if is_yaml_scalar_number_or_bool(trimmed_val) {
                    red(trimmed_val)
                } else if trimmed_val.starts_with('#') {
                    gray(trimmed_val)
                } else {
                    green(trimmed_val)
                };

                format!("{}{}{}", leading_spaces, colored_v, trailing_spaces)
            };

            result.push(format!("{}{}{}:{}", indent, dash_str, colored_key, colored_val));
        } else {
            let colored_rest = if is_yaml_scalar_number_or_bool(rest.trim()) { red(rest) } else { green(rest) };
            result.push(format!("{}{}{}", indent, dash_str, colored_rest));
        }
    }

    result.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_colors_only_where_a_person_reads() {
        assert!(wanted("", "", "", true) && !wanted("", "", "", false), "a pipe or a file gets plain text");
        assert!(!wanted("", "1", "", true) && !wanted("", "1", "1", true), "NO_COLOR wins over CLICOLOR_FORCE");
        assert!(wanted("", "", "1", false) && !wanted("", "", "0", false));
        assert!(wanted("always", "1", "", false) && !wanted("never", "", "1", true), "SQ_COLOR is the last word");
    }

    #[test]
    fn test_colorize_yaml_preserves_urls_and_finite_numbers() {
        let yaml = "url: http://example.com:8080\nflag: true\nword: infinity\nlist:\n  - http://localhost:3000\n";
        let colored = colorize_yaml_ansi(yaml);
        assert!(colored.contains("http://example.com:8080"));
        assert!(colored.contains(&red("true")));
        // "infinity" must not be colored red as a float
        assert!(colored.contains(&green("infinity")));
        assert!(colored.contains(&green("http://localhost:3000")));
    }
}

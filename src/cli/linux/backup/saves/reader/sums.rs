/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Calculations that fail: `$((day % 7))` on the 8th of a month, as `08` is no number for a shell, or `$(($day % 7))`
//! where nobody has set `day`. bash then drops the function or the block around it, whatever `set -e` says, and goes on in
//! the next line of the script. dash ends there.

use super::super::super::super::jobs::base;
use super::super::super::super::shell::{Command, OUTPUT, Pipeline};
use super::super::As;
use super::super::ways::{BAD, Door, SLOTS};
use super::{Dialect, Reader, enclosed, is_one_of, name_len, variable};

/// In front of a value that `date` has made: what stands behind it is the worst that it can be. Nobody has this character
/// on the keyboard.
const DATED: char = '\u{e003}';

/// Numbers that a shell has without anybody setting them.
const OF_SHELLS: &str = "RANDOM SRANDOM SECONDS EPOCHSECONDS EPOCHREALTIME BASHPID BASH_SUBSHELL PPID UID EUID LINENO OPTIND SHLVL \
                         HISTCMD COLUMNS LINES";

/// What `$(date +%d)` is on the worst of all days: `08`. `None`: another command.
pub(super) fn dated(inner: &[Pipeline]) -> Option<String> {
    let [Pipeline { commands, .. }] = inner else {
        return None;
    };
    let (_, args) = commands.first()?.program().filter(|(name, _)| commands.len() == 1 && base(name) == "date")?;
    let mut letters = args.iter().find_map(|a| a.strip_prefix('+'))?.chars();
    let mut out = String::from(DATED);
    while let Some(c) = letters.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        // `%-d`: without a zero in front, `%3N`: so many digits
        let mut letter = letters.next()?;
        let short = matches!(letter, '-' | '_');
        while matches!(letter, '-' | '_') || letter.is_ascii_digit() {
            letter = letters.next()?;
        }
        out.push_str(match letter {
            'd' | 'm' | 'H' | 'I' | 'M' | 'S' | 'y' | 'g' | 'U' | 'V' | 'W' | 'j' | 'N' if !short => "08",
            'Y' | 'G' | 's' => "2028",
            'F' => "2028-08-08",
            _ => "1",
        });
    }
    Some(out)
}

/// `08`, `5m`: a number that begins with a zero has no 8 and no 9.
fn is_wrong_number(word: &str) -> bool {
    let rest = word.strip_prefix('0').filter(|rest| !rest.is_empty());
    match rest {
        _ if word.contains('#') => word.ends_with('#'),
        Some(rest) => !rest.starts_with(['x', 'X']) && !rest.chars().all(|c| c.is_digit(8)),
        None => !word.chars().all(|c| c.is_ascii_digit()),
    }
}

/// What stands between the brackets of each `$((…))` in a word.
fn calculations(word: &str) -> impl Iterator<Item = &str> {
    let mut rest = word;
    std::iter::from_fn(move || {
        let at = rest.find("$((")?;
        let (sum, len) = enclosed(&rest[at + 1..], ['(', ')'])?;
        rest = &rest[at + 1 + len..];
        Some(sum)
    })
}

impl Reader<'_> {
    /// Does `NAME=$(date +%d)` stand there? Then the value is known well enough for a calculation, and for nothing else.
    pub(super) fn with_date(word: &str, inner: &[Pipeline]) -> Option<String> {
        let name = word.strip_suffix(OUTPUT)?.strip_suffix('=')?;
        dated(inner).map(|value| format!("{}={}", name, value))
    }

    /// The value of a variable, unless `date` has made it.
    pub(super) fn is_text(value: &str) -> bool {
        !value.starts_with(DATED)
    }

    /// Nobody has set this name: `$z` is nothing at all, and `z` in a calculation a 0.
    fn is_unset(&self, name: &str) -> bool {
        !self.is_open() && !self.shell.vars.contains_key(name) && !is_one_of(OF_SHELLS, name)
    }

    /// Is that a 0, as the number behind a `/`?
    fn is_nothing(&self, value: &str) -> bool {
        let is_name = value.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') && name_len(value) == value.len();
        matches!(value, "" | "0") || (is_name && self.is_unset(value))
    }

    /// A calculation with the values in it that sq knows. The others are taken for good numbers.
    fn filled(&self, sum: &str, output: Option<&str>) -> String {
        let (mut out, mut rest) = (String::new(), sum);
        while let Some(at) = rest.find('$') {
            out.push_str(&rest[..at]);
            rest = &rest[at + 1..];
            if let Some(behind) = rest.strip_prefix("()") {
                out.push_str(output.unwrap_or("1"));
                rest = behind;
            } else if let Some((name, more, len)) = variable(rest) {
                let value = self.shell.vars.get(name).and_then(|value| value.as_deref()).filter(|_| more.is_empty());
                let other = if more.is_empty() && self.is_unset(name) { "" } else { "1" };
                out.push_str(value.unwrap_or(other));
                rest = &rest[len..];
            } else if !rest.starts_with('(') {
                // `$#`, `$?`
                out.push('1');
                rest = rest.get(1..).unwrap_or_default();
            }
        }
        (out + rest).replace(DATED, "")
    }

    /// Is there something in this calculation that no shell can calculate with? `depth`: the value of a variable is a
    /// calculation too.
    fn is_wrong(&self, sum: &str, depth: usize) -> bool {
        // `$((all > 0 ? some / all : 0))`
        let asks = sum.contains(['?', '&', '|']);
        // the sign that waits for a number. `$(())` has none, and is fine
        let (mut rest, mut sign) = (sum.trim(), Some(' '));
        while let Some(c) = rest.chars().next() {
            let len = rest.find(|c: char| !c.is_ascii_alphanumeric() && !"_#@".contains(c)).unwrap_or(rest.len());
            if len == 0 {
                let long = ["++", "--", "**"].iter().any(|sign| rest.starts_with(sign));
                match (c, sign) {
                    ('"' | '\'' | '\\', _) => {}
                    // `n++`
                    ('+' | '-', _) if long => {}
                    // `1.5`, `5 (2)`, `(7 *)`, and `$day % 7` where nobody has set `day`
                    ('.', _) | ('(', None) | ('*' | '/' | '%', Some(_)) => return true,
                    (')' | ']', Some(sign)) if !matches!(sign, '(' | '[') => return true,
                    (')' | ']', _) => sign = None,
                    _ => sign = Some(c),
                }
                rest = rest[if long { 2 } else { c.len_utf8() }..].trim_start();
                continue;
            }
            let (word, behind) = rest.split_at(len);
            let value = if c.is_ascii_digit() { Some(word) } else { self.shell.vars.get(word).and_then(|value| value.as_deref()) };
            let value = value.or_else(|| self.is_unset(word).then_some("")).map(|value| value.trim_start_matches(DATED));
            let is_wrong = value.is_some_and(|value| {
                let divides = matches!(sign, Some('/' | '%')) && !asks;
                let is_zero = divides && self.is_nothing(value.trim());
                is_zero || if c.is_ascii_digit() { is_wrong_number(value) } else { depth > 0 && self.is_wrong(value, depth - 1) }
            });
            // (`1 2`: there is nothing between them)
            if is_wrong || sign.is_none() {
                return true;
            }
            (rest, sign) = (behind.trim_start(), None);
        }
        sign.is_some_and(|sign| sign != ' ')
    }

    /// Before a command runs, the shell calculates what stands in its words. Where that can fail, the ways go on behind the
    /// line it stands in, or nowhere.
    pub(super) fn calculate(&mut self, cmd: &Command) {
        let mut sums = cmd.words.iter().chain([&cmd.input]).flat_map(|word| calculations(word)).peekable();
        if sums.peek().is_none() {
            return;
        }
        let output = dated(&cmd.inner);
        if !sums.any(|sum| self.is_wrong(&self.filled(sum, output.as_deref()), 3)) {
            return;
        }
        if !self.comes_up(As::Calculating) {
            return;
        }
        let (ways, shell) = (self.ways.clone(), self.shell.clone());
        self.ways.step(BAD, |_| false);
        if self.dialect() != Dialect::Dash {
            let rest = self.ways.clone();
            if !self.locals.is_empty() {
                // the numbers behind these names are other ones again
                self.forget([true; SLOTS]);
            }
            self.go_out(Door::Line);
            self.ways.join(rest);
        }
        if self.dialect() != Dialect::Bash {
            self.go_out(Door::Shell);
        }
        self.ways.end();
        self.ways.join(ways);
        self.shell = shell;
    }
}

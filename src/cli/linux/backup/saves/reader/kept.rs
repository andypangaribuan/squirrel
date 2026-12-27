/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! What a script keeps to say later how something ended: `rc=$?`, `failed=1`, `ok=false`. The ways know two of these
//! variables at a time, and `[ $rc -eq 0 ]`, `exit $failed` or `$ok ||` end the way it says.

use super::super::super::super::shell::{Command, is_assignment, is_redirection};
use super::super::ways::{EITHER, GOOD, Number, SLOTS};
use super::{Asks, Reader, Shell, enclosed, name_len, names_in, variable};
use std::rc::Rc;

/// What such a variable can be now, as bits. 0 and 1:
const FLAG: u8 = 1;
/// Any number, and `$?`.
const NUMBER: u8 = 2;
/// `true` and `false`.
const TRUTH: u8 = 4;
const TEXT: u8 = 8;

/// A variable whose number the ways know.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Kept {
    /// Empty: none.
    name: String,
    was: u8,
}

/// What a value says, and what kind of value it is.
fn reading(value: &str) -> (Number, u8) {
    match value {
        "0" => (Number::Zero, FLAG),
        "1" => (Number::Other, FLAG),
        "true" => (Number::Zero, TRUTH),
        "false" => (Number::Other, TRUTH),
        // `[ 00 = 0 ]` says no
        _ if value.starts_with('0') && value.chars().all(|c| c.is_ascii_digit()) => (Number::Unknown, NUMBER),
        _ if value.chars().all(|c| c.is_ascii_digit()) => match value.parse::<u8>() {
            Ok(number) => (if number == 0 { Number::Zero } else { Number::Other }, NUMBER),
            Err(_) => (Number::Unknown, NUMBER),
        },
        _ => (Number::Unknown, TEXT),
    }
}

/// `failed=$((failed + 1))`: nothing in there makes it smaller.
fn goes_up(name: &str, value: &str) -> bool {
    let Some(sum) = value.strip_prefix("$((").and_then(|v| v.strip_suffix("))")) else {
        return false;
    };
    let sum: String = sum.chars().filter(|c| !c.is_whitespace() && !"${}".contains(*c)).collect();
    let mut more = false;
    sum.split('+').all(|part| {
        let counts = !part.starts_with('0') && part.parse::<u8>().is_ok();
        more |= counts;
        counts || part == name
    }) && more
}

/// `n += 1`, `n++`: does this sum set a variable, and not only look at some?
fn sets_one(sum: &str) -> bool {
    let is_equals = |(at, _): (usize, &str)| {
        let before = &sum[..at];
        let shifts = before.ends_with("<<") || before.ends_with(">>");
        !sum[at + 1..].starts_with('=') && (shifts || !before.ends_with(['=', '!', '<', '>']))
    };
    sum.contains("++") || sum.contains("--") || sum.match_indices('=').any(is_equals)
}

/// Where in a word a shell calculates: `$((n += 1))`, `${list[n++]}`, `${x:n=1}`, `list[n++]=x`.
fn sums(word: &str) -> Vec<&str> {
    let own = Some(&word[name_len(word)..]).filter(|rest| rest.starts_with('[') && is_assignment(word));
    let mut sums: Vec<&str> = own.and_then(|rest| enclosed(rest, ['[', ']'])).map(|(index, _)| index).into_iter().collect();
    // `${a:-${b:-…}}`: each of them costs a search for its end
    let (mut rest, mut left) = (word, 20);
    while let Some(at) = rest.find('$') {
        rest = &rest[at + 1..];
        if rest.starts_with("((") {
            let Some((sum, len)) = enclosed(rest, ['(', ')']) else {
                break;
            };
            sums.push(sum);
            rest = &rest[len..];
        } else if rest.starts_with('{') {
            let Some((inner, len)) = enclosed(rest, ['{', '}']) else {
                break;
            };
            let inner = inner.trim_start_matches(['!', '#']);
            let more = &inner[name_len(inner)..];
            let is_sum = more.starts_with('[') || more.strip_prefix(':').is_some_and(|more| !more.starts_with(['-', '=', '?', '+']));
            if is_sum || !inner.contains('$') {
                sums.extend(is_sum.then_some(more));
                rest = &rest[len..];
            } else if left == 0 {
                sums.push(rest);
                break;
            } else {
                left -= 1;
            }
        }
    }
    sums
}

/// `((x > 0))` → `x`, `>`, `0`; `((x))` → `x`, `!=`, `0`.
fn comparison(numbers: &str) -> Option<(&str, &str, &str)> {
    let text = numbers.strip_prefix("((")?.strip_suffix("))")?.trim();
    let Some((left, op)) = ["==", "!=", ">=", "<=", ">", "<"].iter().find_map(|op| Some((text.split_once(op)?.0, *op))) else {
        return Some(text.strip_prefix('!').map_or((text, "!=", "0"), |text| (text.trim(), "==", "0")));
    };
    Some((left.trim(), op, text[left.len() + op.len()..].trim()))
}

impl Shell {
    /// What still holds of these when another way joins this one. Gives back the slots that nothing is known about now.
    pub(super) fn meet_kept(&mut self, other: &Shell) -> [bool; SLOTS] {
        let mut lost = [false; SLOTS];
        for (slot, lost) in lost.iter_mut().enumerate() {
            let (mine, theirs) = (&mut self.kept[slot], &other.kept[slot]);
            if mine.name.is_empty() {
                *mine = theirs.clone();
            } else if !theirs.name.is_empty() && theirs.name != mine.name {
                *mine = Kept::default();
                *lost = true;
            } else {
                mine.was |= theirs.was;
            }
        }
        // one variable in two places
        if !self.kept[0].name.is_empty() && self.kept[0].name == self.kept[1].name {
            self.kept[1] = Kept::default();
            lost[1] = true;
        }
        lost
    }
}

impl Reader<'_> {
    fn slot(&self, name: &str) -> Option<usize> {
        self.shell.kept.iter().position(|k| k.name == name && !name.is_empty())
    }

    /// The slot of `$rc` or `${rc:-0}`, when its variable can be nothing but these.
    fn slot_of(&self, word: &str, kinds: u8) -> Option<usize> {
        let (name, more, len) = variable(word.strip_prefix('$')?)?;
        let slot = self.slot(name).filter(|_| len + 1 == word.len() && (more.is_empty() || more.starts_with([':', '-'])))?;
        Some(slot).filter(|slot| self.shell.kept[*slot].was & !kinds == 0)
    }

    fn write(&mut self, slot: usize, number: Number) {
        self.spend(self.actions.len() / 64);
        let number = if self.shell.loose.contains(&self.shell.kept[slot].name) { Number::Unknown } else { number };
        self.ways.set(slot, number);
        self.written[slot] |= 1 << number as u8;
    }

    /// Nothing is known any more about what stands in these slots.
    pub(super) fn forget(&mut self, slots: [bool; SLOTS]) {
        for slot in (0..SLOTS).filter(|slot| slots[*slot]) {
            self.write(slot, Number::Unknown);
        }
    }

    /// Something that sq does not know may have set any variable: `. x.conf`, `eval "$(a)"`. A path is still what it was: nobody
    /// takes that for the result of a command.
    pub(super) fn forget_numbers(&mut self) {
        self.forget([true; SLOTS]);
        let is_number = |value: &Option<String>| value.as_deref().is_some_and(|value| reading(value).1 != TEXT);
        if self.shell.vars.values().any(is_number) && self.spend(self.shell.vars.len() / 4) {
            Rc::make_mut(&mut self.shell.vars).values_mut().filter(|value| is_number(value)).for_each(|value| *value = None);
        }
    }

    /// The same for the variables that a signal can set.
    pub(super) fn forget_loose(&mut self) {
        let is_loose = |name: &str| self.shell.loose.contains(name);
        self.forget([0, 1].map(|slot: usize| is_loose(&self.shell.kept[slot].name)));
        if self.spend(self.shell.vars.len() / 4) {
            let loose = self.shell.loose.clone();
            Rc::make_mut(&mut self.shell.vars).iter_mut().filter(|(name, _)| loose.contains(*name)).for_each(|(_, value)| *value = None);
        }
    }

    /// Variables that a command sets besides what it does: `: $((n += 1))`, `exec {lock}> x.lock`.
    pub(super) fn set_inside(&mut self, cmd: &Command) {
        let sums = cmd.words.iter().chain([&cmd.input]).flat_map(|word| sums(word)).filter(|sum| sets_one(sum));
        let files = cmd.words.iter().filter(|w| is_redirection(w)).filter_map(|w| w.strip_prefix('{')?.split_once('}'));
        let names: Vec<&str> = sums.flat_map(names_in).chain(files.map(|(name, _)| name)).collect();
        names.into_iter().for_each(|name| self.put(name, None));
    }

    /// A slot for this variable: its own, a free one, or the one that was given away first.
    fn slot_for(&mut self, name: &str) -> usize {
        if let Some(slot) = self.slot(name) {
            return slot;
        }
        let free = self.shell.kept.iter().position(|k| k.name.is_empty());
        let slot = free.unwrap_or((self.shell.newest + 1) % SLOTS);
        // `failed=-1; failed=$((failed + 1))`
        let (number, was) = match self.var(name) {
            None => (Number::Unknown, 0),
            Some(value) => value.map_or((Number::Unknown, TEXT), reading),
        };
        self.shell.newest = slot;
        self.shell.kept[slot] = Kept { name: name.to_string(), was };
        self.write(slot, number);
        slot
    }

    /// Before a script sets this variable: is it one that the ways have to know from now on?
    pub(super) fn watch(&mut self, name: &str, value: &str) {
        if matches!(value, "0" | "1" | "true" | "false" | "$?") || goes_up(name, value) {
            self.slot_for(name);
        }
    }

    /// What this variable can be so far.
    pub(super) fn kinds(&self, name: &str) -> u8 {
        self.slot(name).map_or(0, |slot| self.shell.kept[slot].was)
    }

    /// A variable has another value now. `None`: sq does not know which one.
    pub(super) fn renumber(&mut self, name: &str, value: Option<&str>) {
        if let Some(slot) = self.slot(name) {
            let (number, kind) = value.map_or((Number::Unknown, TEXT), reading);
            self.shell.kept[slot].was = kind;
            self.write(slot, number);
        }
    }

    /// The end of `rc=$?` and `failed=$((failed + 1))`, whose value no text can say. `written`, `kinds`: what they were before.
    pub(super) fn keep(&mut self, name: &str, value: &str, (written, kinds): ([u8; SLOTS], u8)) {
        let slot = self.slot(name).filter(|_| !self.shell.loose.contains(name));
        let Some(slot) = slot.filter(|_| value == "$?" || goes_up(name, value)) else {
            return;
        };
        self.written = written;
        // the value itself was taken for a text
        self.shell.kept[slot].was = NUMBER;
        if value == "$?" {
            self.ways.keep(slot);
            self.written[slot] |= 1 << Number::Zero as u8 | 1 << Number::Other as u8;
        } else {
            // (with a -1 before it, that is a 0)
            let counts = kinds & !(FLAG | NUMBER) == 0;
            self.write(slot, if counts { Number::Other } else { Number::Unknown });
        }
    }

    /// `exit $rc`: does the way know that number? Then it ends like that.
    pub(super) fn recalls(&mut self, word: &str) -> bool {
        let slot = self.slot_of(word, FLAG | NUMBER);
        slot.inspect(|slot| self.ways.recall(*slot)).is_some()
    }

    /// `[ $? -ne 0 ]`, `[[ $rc == 0 ]]`, `((failed > 0))`, `$ok`: these end the way the number says. `false`: sq has to look
    /// at the command in another way.
    pub(super) fn compares(&mut self, raw: &[String]) -> bool {
        let words: Vec<&str> = raw.iter().map(String::as_str).filter(|w| !is_redirection(w)).collect();
        let (left, op, right) = match words[..] {
            ["[", left, op, right, "]"] | ["[[", left, op, right, "]]"] | ["test", left, op, right] => (left.to_string(), op, right),
            [numbers] if numbers.starts_with("((") => match comparison(numbers) {
                Some((left, op, right)) => (format!("${}", left.trim_start_matches('$')), op, right),
                None => return false,
            },
            [word] => (word.to_string(), "=", "true"),
            _ => return false,
        };
        // the values it may have for that, and whether the test ends well with a zero
        let (kinds, zero) = match (op, right) {
            ("-eq" | "=" | "==" | "-le" | "<=", "0") | ("-lt" | "<", "1") => (FLAG | NUMBER, true),
            ("-ne" | "!=" | "-gt" | ">", "0") | ("-ge" | ">=", "1") => (FLAG | NUMBER, false),
            ("-ne" | "!=", "1") => (FLAG, true),
            ("-eq" | "=" | "==", "1") => (FLAG, false),
            ("=" | "==", "true") | ("!=", "false") => (TRUTH, true),
            ("=" | "==", "false") | ("!=", "true") => (TRUTH, false),
            _ => return false,
        };
        if left != "$?" || kinds & NUMBER == 0 {
            let Some(slot) = self.slot_of(&left, kinds) else {
                return false;
            };
            self.ways.recall(slot);
        }
        if !zero {
            self.ways.negate();
        }
        true
    }

    /// `((failed++))`, `let failed+=1`
    pub(super) fn count(&mut self, numbers: &str, asks: Asks) {
        let text = numbers.strip_prefix("((").and_then(|n| n.strip_suffix("))")).unwrap_or(numbers);
        let text: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        let is_name = |name: &&str| !name.is_empty() && names_in(name).next() == Some(name);
        if let Some(name) = text.strip_suffix("++").filter(is_name) {
            // it ends well when there was a number before
            if let Some(slot) = self.slot_of(&format!("${}", name), FLAG | NUMBER) {
                self.ways.recall(slot);
                self.ways.negate();
            } else {
                self.ends(EITHER, asks);
            }
            return self.assign(name, &format!("$(({}+1))", name), asks);
        }
        let more = text.strip_prefix("++").map(|name| (name, format!("$(({}+1))", name)));
        let more = more.or_else(|| text.split_once("+=").map(|(name, by)| (name, format!("$(({}+{}))", name, by))));
        let more = more.or_else(|| text.split_once('=').map(|(name, sum)| (name, format!("$(({}))", sum))));
        if let Some((name, value)) = more.filter(|(name, value)| is_name(name) && goes_up(name, value)) {
            self.assign(name, &value, asks);
            return self.ends(GOOD, 0);
        }
        names_in(numbers).for_each(|name| self.assign(name, "$", asks));
        self.ends(EITHER, asks);
    }
}

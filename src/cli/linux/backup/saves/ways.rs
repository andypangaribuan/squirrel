/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! The ways a run can take through a script. A dump that failed is noticed when every way it can take from there ends
//! with an error, and a run that ended well has made the dump when no way around it does.
//!
//! sq does not try the ways one by one. At each point it knows for all of them together how the last command can have
//! ended: well, badly, or either. The same for the ways on which one of the dumps failed, and for the ones that went past
//! it. Any other command can end either way.
//!
//! Many scripts keep such a result for later: `rc=$?`, or `failed=1`. sq follows two of these numbers at a time.

use std::ops::Range;

/// How the last command can have ended, as bits.
pub const GOOD: u8 = 1;
pub const BAD: u8 = 2;
pub const EITHER: u8 = GOOD | BAD;
/// The same on ways that hang on something sq can't follow, like `$?` in a variable: `GOOD << ODD`.
const ODD: u8 = 2;
pub const UNSURE: u8 = EITHER << ODD;

/// A number that the script has kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Number {
    Zero,
    /// Any other one: something has failed.
    Other,
    Unknown,
}

/// How many of them sq follows.
pub const SLOTS: usize = 2;
/// Every pair that two of them can be.
const PAIRS: usize = 9;

/// Where a way stands: for each pair of numbers, the four bits of how the last command can have ended.
type Stand = u64;

/// The lowest bit for each of the pairs.
const EACH: Stand = 0x1_1111_1111;
const GOODS: Stand = EACH * (GOOD | GOOD << ODD) as Stand;
const BADS: Stand = EACH * (BAD | BAD << ODD) as Stand;

/// How ways leave a list of commands before its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Door {
    /// `exit`, or a failure with `set -e`
    Shell = 1,
    /// `return`
    Function = 2,
    /// `break`
    Loop = 3,
    /// `continue`
    Round = 4,
    /// A calculation has failed, and bash goes on in the next line of the script.
    Line = 5,
}

/// The ways that go on from here.
const LIVE: usize = 0;
/// These, and the doors.
pub const PLACES: usize = 6;

/// Where the ways stand that go on, and the ones that went out through each door.
type Way = [Stand; PLACES];

/// A command that ends like this on ways that are open so far.
fn after(live: Stand, ends: u8) -> Stand {
    let plain = (live | live >> 1) & EACH;
    let odd = (live >> ODD | live >> (ODD + 1)) & EACH;
    (plain * ends as Stand) | (odd * (((ends | ends >> ODD) << ODD) & UNSURE) as Stand)
}

/// How the last command can have ended, whatever the numbers are.
fn last(live: Stand) -> u8 {
    (0..PAIRS).fold(0, |sum, pair| sum | ((live >> (4 * pair)) as u8 & 15))
}

/// Every pair for which there is a way, with what becomes of it.
fn each(live: Stand, to: impl Fn(usize, u8) -> Stand) -> Stand {
    let ends = (0..PAIRS).map(|pair| (pair, (live >> (4 * pair)) as u8 & 15));
    ends.filter(|(_, ends)| *ends > 0).fold(0, |sum, (pair, ends)| sum | to(pair, ends))
}

/// The last command has ended like this. The numbers are the ones they were before.
fn with_ends(before: Stand, ends: u8) -> Stand {
    each(before, |pair, _| at(pair, ends))
}

fn at(pair: usize, ends: u8) -> Stand {
    (ends as Stand) << (4 * pair)
}

/// The pair in which this number is another one.
fn with_number(pair: usize, slot: usize, number: usize) -> usize {
    if slot == 0 { pair - pair % 3 + number } else { pair % 3 + 3 * number }
}

fn number_in(pair: usize, slot: usize) -> usize {
    if slot == 0 { pair % 3 } else { pair / 3 }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ways {
    all: Way,
    /// For each action, by its number: the ways on which it failed, and the ones that went past it.
    of: Vec<[Way; 2]>,
}

impl Ways {
    pub fn new() -> Self {
        // nothing is kept yet
        let nothing = 3 * Number::Unknown as usize + Number::Unknown as usize;
        let mut all = Way::default();
        all[LIVE] = at(nothing, GOOD);
        Ways { all, of: Vec::new() }
    }

    fn every(&mut self) -> impl Iterator<Item = &mut Way> {
        std::iter::once(&mut self.all).chain(self.of.iter_mut().flatten())
    }

    /// So many actions there are by now. The ones that came up somewhere else were not on any of these ways.
    pub fn grow(&mut self, actions: usize) {
        self.of.resize(actions.max(self.of.len()), [Way::default(), self.all]);
    }

    /// The next command, and how it can end. `odd`: the actions for which that depends on how they ended.
    pub fn step(&mut self, ends: u8, odd: impl Fn(usize) -> bool) {
        self.all[LIVE] = after(self.all[LIVE], ends);
        for (action, [failed, missed]) in self.of.iter_mut().enumerate() {
            failed[LIVE] = after(failed[LIVE], if odd(action) { ends << ODD } else { ends });
            missed[LIVE] = after(missed[LIVE], ends);
        }
    }

    /// The next command is the action with this number. `sure`: it runs, and its result is the one of the command.
    pub fn act(&mut self, number: usize, sure: bool, odd: impl Fn(usize) -> bool) {
        self.grow(number);
        let before = self.all;
        self.step(EITHER, odd);
        let (mut failed, mut missed) = (Way::default(), before);
        failed[LIVE] = after(before[LIVE], if sure { BAD } else { UNSURE });
        missed[LIVE] = if sure { 0 } else { after(before[LIVE], UNSURE) };
        self.of.push([failed, missed]);
    }

    // --- numbers ---

    /// `rc=$?`: how the last command ended is a number from now on.
    pub fn keep(&mut self, slot: usize) {
        self.every().for_each(|w| {
            w[LIVE] = each(w[LIVE], |pair, ends| {
                let to =
                    |bits: u8, number: Number, now: u8| if ends & bits > 0 { at(with_number(pair, slot, number as usize), now) } else { 0 };
                to(GOOD, Number::Zero, GOOD) | to(BAD, Number::Other, GOOD) | to(UNSURE, Number::Unknown, GOOD << ODD)
            })
        });
    }

    /// `failed=1`. It says nothing about how the last command ended.
    pub fn set(&mut self, slot: usize, number: Number) {
        self.every().for_each(|w| w[LIVE] = each(w[LIVE], |pair, ends| at(with_number(pair, slot, number as usize), ends)));
    }

    /// `[ $rc -eq 0 ]`, `exit $rc`: that ends the way the number says.
    pub fn recall(&mut self, slot: usize) {
        self.every().for_each(|w| {
            w[LIVE] = each(w[LIVE], |pair, ends| after(at(pair, ends), [GOOD, BAD, UNSURE][number_in(pair, slot)]));
        });
    }

    // --- branches ---

    /// Keeps the ways on which the last command ended well, or badly, and gives back the others.
    pub fn split(&mut self, good: bool) -> Ways {
        let keep = if good { GOODS } else { BADS };
        let mut others = self.clone();
        self.every().for_each(|w| w[LIVE] &= keep);
        others.every().for_each(|w| w[LIVE] &= !keep);
        others
    }

    /// Two groups of ways that meet again.
    pub fn join(&mut self, mut other: Ways) {
        self.grow(other.of.len());
        other.grow(self.of.len());
        for (mine, theirs) in self.every().zip(other.every()) {
            mine.iter_mut().zip(theirs).for_each(|(a, b)| *a |= *b);
        }
    }

    /// `! a`
    pub fn negate(&mut self) {
        self.every().for_each(|w| w[LIVE] = (w[LIVE] & GOODS) << 1 | (w[LIVE] & BADS) >> 1);
    }

    /// The ways that got here leave through this door.
    pub fn out(&mut self, door: Door) {
        for w in self.every() {
            w[door as usize] |= std::mem::take(&mut w[LIVE]);
        }
    }

    /// No new way goes on from here.
    pub fn end(&mut self) {
        self.every().for_each(|w| w[LIVE] = 0);
    }

    /// The last command can also have failed for another reason: a container that is not there, a script nobody may run.
    pub fn may_fail(&mut self) {
        self.every().for_each(|w| w[LIVE] |= (w[LIVE] & GOODS) << 1);
    }

    /// Nobody knows whether this shell goes on here, or ends with the last command.
    pub fn may_end(&mut self) {
        self.every().for_each(|w| w[Door::Shell as usize] |= w[LIVE]);
    }

    /// Has any way gone through this door?
    pub fn left(&self, door: Door) -> bool {
        self.of.iter().flatten().chain([&self.all]).any(|w| w[door as usize] > 0)
    }

    /// `set -e`: where the last command failed, the shell ends.
    pub fn stop(&mut self) {
        for w in self.every() {
            w[Door::Shell as usize] |= w[LIVE] & BADS;
            w[LIVE] &= GOODS;
        }
    }

    /// `trap … ERR`: where the last command failed, something else decides.
    pub fn trap(&mut self) {
        for w in self.every().filter(|w| w[LIVE] & BADS > 0) {
            let unsure = with_ends(w[LIVE] & BADS, UNSURE);
            w[Door::Shell as usize] |= unsure;
            w[LIVE] = w[LIVE] & GOODS | unsure;
        }
    }

    /// A shell, a function or a loop starts, with doors of its own. Gives back what `leave` needs at its end.
    pub fn enter(&mut self, doors: &[Door]) -> Ways {
        let outer = self.clone();
        self.every().for_each(|w| doors.iter().for_each(|d| w[*d as usize] = 0));
        outer
    }

    /// It has ended: who went out through its doors goes on here. Numbers that a shell has kept end with it.
    pub fn leave(&mut self, doors: &[Door], mut outer: Ways) {
        // an action in there was on none of the ways before, and failed on some that came in
        let (known, all) = (outer.of.len(), outer.all[LIVE]);
        outer.grow(self.of.len());
        for (number, (w, outer)) in self.every().zip(outer.every()).enumerate() {
            for door in doors.iter().map(|d| *d as usize) {
                w[LIVE] |= w[door];
                w[door] = outer[door];
            }
            if doors.contains(&Door::Shell) {
                w[LIVE] = with_ends(if number > 2 * known { all } else { outer[LIVE] }, last(w[LIVE]));
            }
        }
    }

    /// Here the ways come back that have left through this door: `continue` leads to the next round of a loop.
    pub fn come_back(&mut self, door: Door) {
        for w in self.every() {
            w[LIVE] |= std::mem::take(&mut w[door as usize]);
        }
    }

    /// Any number of further rounds. `tested`: the actions that decide whether there is another one. `kept`: the numbers
    /// that a round writes into each slot, as bits.
    pub fn more_rounds(&mut self, tested: Range<usize>, kept: [u8; SLOTS]) {
        self.come_back(Door::Round);
        self.further_rounds(kept);
        self.doubt(tested);
    }

    /// Where a round can start: the first one, and any other behind rounds that wrote these numbers.
    pub fn further_rounds(&mut self, kept: [u8; SLOTS]) {
        let written = |live: Stand, slot: usize| {
            let numbers = |pair: usize| (0..3).filter(move |n| *n == number_in(pair, slot) || kept[slot] & 1 << n > 0);
            each(live, |pair, ends| numbers(pair).fold(0, |sum, number| sum | at(with_number(pair, slot, number), ends)))
        };
        self.every().for_each(|w| w[LIVE] |= after((0..SLOTS).fold(w[LIVE], written), EITHER));
    }

    /// How these actions ended is not what goes on from here.
    pub fn doubt(&mut self, actions: Range<usize>) {
        let end = actions.end.min(self.of.len());
        for [failed, _] in self.of.get_mut(actions.start..end).unwrap_or_default() {
            failed[LIVE] = after(failed[LIVE], UNSURE);
        }
    }

    /// `trap 'exit $?' EXIT`: something else says how it ends.
    pub fn doubt_all(&mut self) {
        self.every().for_each(|w| w[LIVE] = after(w[LIVE], UNSURE));
    }

    /// After a pipe that started from here. `parts`: the number of the first action in each part, and the ways after it.
    /// `strict`: `set -o pipefail`, so that each part counts, and not only the last one.
    pub fn after_pipe(mut self, parts: &[(usize, Ways)], strict: bool) -> Ways {
        let actions = parts.last().map_or(0, |(_, ways)| ways.of.len());
        let first = parts.first().map_or(0, |(from, _)| *from);
        self.grow(actions);
        let ends = |live: &dyn Fn(usize) -> u8| {
            const GOODS: u8 = GOOD | GOOD << ODD;
            const BADS: u8 = BAD | BAD << ODD;
            let all: Vec<u8> = (0..parts.len()).map(live).collect();
            if !strict || all.contains(&0) {
                return all.last().copied().unwrap_or(0);
            }
            let each = |bits: u8| all.iter().all(|e| e & bits > 0);
            let any = |bits: u8| all.iter().fold(0, |sum, e| sum | e & bits);
            (if each(GOOD) { GOOD } else { 0 }) | (if each(GOODS) { any(GOOD << ODD) } else { 0 }) | any(BADS)
        };
        let all = self.all[LIVE];
        self.all[LIVE] = with_ends(all, ends(&|part| last(parts[part].1.all[LIVE])));
        for (action, ways) in self.of.iter_mut().enumerate() {
            // in the other parts nothing changes for an action of this one
            let mine = parts.iter().rposition(|(from, _)| *from <= action).filter(|_| action >= first);
            for (which, way) in ways.iter_mut().enumerate() {
                let own = |part: usize| last(parts[part].1.of[action][which][LIVE]);
                let ends = match mine {
                    Some(mine) if own(mine) == 0 => 0,
                    Some(mine) => ends(&|part| if part == mine { own(part) } else { last(parts[part].1.all[LIVE]) }),
                    None => ends(&own),
                };
                way[LIVE] = with_ends(if mine.is_some() { all } else { way[LIVE] }, ends);
            }
        }
        self
    }

    fn total(way: &Way) -> u8 {
        way.iter().fold(0, |sum, live| sum | last(*live))
    }

    /// Can a run end well although this action failed? `None`: sq can't tell.
    pub fn hides(&self, action: usize) -> Option<bool> {
        let ends = Self::total(&self.of[action][0]);
        // on no way at all: a loop without an end, or commands that nothing gets to
        if ends & GOOD > 0 { Some(true) } else { (ends > 0 && ends & (GOOD << ODD) == 0).then_some(false) }
    }

    /// Can a run end well that never got to this action?
    pub fn goes_past(&self, action: usize) -> bool {
        Self::total(&self.of[action][1]) & (GOOD | GOOD << ODD) > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn never(_: usize) -> bool {
        false
    }

    /// `(can hide its failure, can be left out)` of the only action.
    fn result(ways: &Ways) -> (Option<bool>, bool) {
        (ways.hides(0), ways.goes_past(0))
    }

    #[test]
    fn test_one_command_after_the_other() {
        let mut ways = Ways::new();
        ways.step(EITHER, never);
        ways.act(0, true, never);
        assert_eq!(result(&ways), (Some(false), false));
        ways.step(EITHER, never);
        assert_eq!(result(&ways), (Some(true), false), "the next command hides it");
        // `set -e`
        let mut ways = Ways::new();
        ways.act(0, true, never);
        ways.stop();
        ways.step(GOOD, never);
        assert_eq!(result(&ways), (Some(false), false));
        // `rc=$?; exit $rc`
        let mut ways = Ways::new();
        ways.act(0, true, never);
        ways.step(EITHER, |action| action == 0);
        ways.out(Door::Shell);
        assert_eq!(result(&ways), (None, false));
        // nothing gets there
        let mut ways = Ways::new();
        ways.out(Door::Shell);
        ways.act(0, true, never);
        assert_eq!(result(&ways), (None, true));
    }

    #[test]
    fn test_a_command_behind_a_condition() {
        // `a && dump`
        let mut ways = Ways::new();
        ways.step(EITHER, never);
        let aside = ways.split(true);
        ways.act(0, true, never);
        ways.join(aside);
        assert_eq!(result(&ways), (Some(false), false), "a run that ends well has made it");
        ways.step(GOOD, never);
        assert_eq!(result(&ways), (Some(true), true));
        // `dump || exit 1; b`
        let mut ways = Ways::new();
        ways.act(0, true, never);
        let aside = ways.split(false);
        ways.step(BAD, never);
        ways.out(Door::Shell);
        ways.join(aside);
        ways.step(EITHER, never);
        assert_eq!(result(&ways), (Some(false), false));
        // `! dump`
        let mut ways = Ways::new();
        ways.act(0, true, never);
        ways.negate();
        assert_eq!(result(&ways), (Some(true), false));
    }

    #[test]
    fn test_doors() {
        // `f() { [ -d /x ] || return 0; dump; }; f`
        let mut ways = Ways::new();
        let outer = ways.enter(&[Door::Function]);
        ways.step(EITHER, never);
        let aside = ways.split(false);
        ways.step(GOOD, never);
        ways.out(Door::Function);
        ways.join(aside);
        ways.act(0, true, never);
        ways.leave(&[Door::Function], outer);
        assert_eq!(result(&ways), (Some(false), true));
        // an action in a shell further in was not on the way that left the outer one
        let mut ways = Ways::new();
        ways.step(EITHER, never);
        let aside = ways.split(false);
        ways.step(GOOD, never);
        ways.out(Door::Shell);
        ways.join(aside);
        let outer = ways.enter(&[Door::Shell]);
        ways.act(0, true, never);
        ways.leave(&[Door::Shell], outer);
        assert!(ways.goes_past(0));
    }

    #[test]
    fn test_numbers_that_are_kept() {
        // `dump; rc=$?; ls; exit $rc`
        let mut ways = Ways::new();
        ways.act(0, true, never);
        ways.keep(0);
        ways.step(EITHER, never);
        let mut exits = ways.clone();
        exits.recall(0);
        exits.out(Door::Shell);
        assert_eq!(result(&exits), (Some(false), false));
        // `… rc=0; exit $rc`, and another number that says nothing about this one
        let mut other = ways.clone();
        other.set(0, Number::Zero);
        other.recall(0);
        assert_eq!(result(&other), (Some(true), false));
        ways.set(1, Number::Other);
        ways.recall(0);
        assert_eq!(result(&ways), (Some(false), false));
        // `dump || failed=1; ls; [ $failed -eq 0 ] || exit 1`, with a number that was not set before, and one that was
        for (before, expected) in [(None, None), (Some(Number::Zero), Some(false)), (Some(Number::Unknown), None)] {
            let mut ways = Ways::new();
            before.into_iter().for_each(|number| ways.set(1, number));
            ways.act(0, true, never);
            let aside = ways.split(false);
            ways.set(1, Number::Other);
            ways.step(GOOD, never);
            ways.join(aside);
            ways.step(EITHER, never);
            // whoever has the number 0 goes on
            ways.recall(1);
            let aside = ways.split(false);
            ways.step(BAD, never);
            ways.out(Door::Shell);
            ways.join(aside);
            assert_eq!(ways.hides(0), Some(false), "a way on which the dump failed has the number 1");
            // where it is set again on some ways, nothing is sure
            let mut ways = Ways::new();
            before.into_iter().for_each(|number| ways.set(1, number));
            ways.act(0, true, never);
            ways.recall(1);
            assert_eq!(ways.hides(0), if before == Some(Number::Zero) { Some(true) } else { expected }, "{:?}", before);
        }
    }

    #[test]
    fn test_numbers_in_loops_and_shells() {
        // `for …; do dump || failed=1; done; exit $failed`
        let round = |ways: &mut Ways| {
            ways.act(0, true, never);
            let aside = ways.split(false);
            ways.set(0, Number::Other);
            ways.step(GOOD, never);
            ways.join(aside);
        };
        let mut ways = Ways::new();
        ways.set(0, Number::Zero);
        let outer = ways.enter(&[Door::Loop, Door::Round]);
        round(&mut ways);
        ways.more_rounds(0..0, [1 << Number::Other as u8, 0]);
        ways.leave(&[Door::Loop, Door::Round], outer);
        ways.recall(0);
        assert_eq!(result(&ways), (Some(false), false));
        // `failed=0` in the loop: the next round forgets it
        let mut ways = Ways::new();
        let outer = ways.enter(&[Door::Loop, Door::Round]);
        ways.set(0, Number::Zero);
        round(&mut ways);
        ways.more_rounds(0..0, [1 << Number::Other as u8 | 1 << Number::Zero as u8, 0]);
        ways.leave(&[Door::Loop, Door::Round], outer);
        ways.recall(0);
        assert_eq!(result(&ways), (Some(true), false));
        // `failed=0; ( dump || failed=1 ); exit $failed`: what a shell of its own sets ends with it
        let mut ways = Ways::new();
        ways.set(0, Number::Zero);
        let outer = ways.enter(&[Door::Shell]);
        round(&mut ways);
        ways.leave(&[Door::Shell], outer);
        ways.recall(0);
        assert_eq!(result(&ways), (Some(true), false));
    }

    /// `docker exec db sh -c …` with a container that is gone, and a text whose rest somebody else has read.
    #[test]
    fn test_what_nobody_can_foresee() {
        // `docker exec db true || exit 0; dump`
        let mut ways = Ways::new();
        ways.step(GOOD, never);
        ways.may_fail();
        let aside = ways.split(false);
        assert_eq!(aside.all[LIVE], at(8, GOOD));
        ways.step(GOOD, never);
        ways.out(Door::Shell);
        ways.join(aside);
        ways.act(0, true, never);
        assert_eq!(result(&ways), (Some(false), true));
        // `dump; docker exec …; exit 1`: a failure that was there stays one
        let mut ways = Ways::new();
        ways.act(0, true, never);
        ways.may_fail();
        assert_eq!(result(&ways), (Some(false), false));
        ways.may_end();
        ways.step(EITHER, never);
        assert_eq!(result(&ways), (Some(true), false));
        // `ssh nas true; dump`, and the shell may find no `dump` any more
        let mut ways = Ways::new();
        ways.step(EITHER, never);
        ways.may_end();
        ways.act(0, true, never);
        assert_eq!(result(&ways), (Some(false), true));
    }

    #[test]
    fn test_traps() {
        // `trap … ERR` that may end the shell: nobody knows, and a run that ends well did not fail before
        let mut ways = Ways::new();
        ways.act(0, true, never);
        ways.trap();
        ways.step(EITHER, never);
        assert_eq!(result(&ways), (None, false));
        let mut ways = Ways::new();
        ways.step(EITHER, never);
        ways.trap();
        ways.act(0, true, never);
        assert!(ways.goes_past(0) && ways.hides(0) == Some(false));
        // `trap 'exit $?' EXIT` behind another command
        let mut ways = Ways::new();
        ways.act(0, true, never);
        ways.stop();
        ways.out(Door::Shell);
        assert_eq!(result(&ways), (Some(false), false));
        ways.doubt_all();
        assert_eq!(ways.hides(0), Some(false), "only the ways that go on");
    }

    #[test]
    fn test_pipes() {
        let run = |at: usize, strict: bool| {
            let start = Ways::new();
            let mut number = 0;
            let mut parts = Vec::new();
            for part in 0..2 {
                let mut ways = start.clone();
                ways.grow(number);
                let first = number;
                if part == at {
                    ways.act(number, true, never);
                    number += 1;
                } else {
                    ways.step(EITHER, never);
                }
                parts.push((first, ways));
            }
            result(&start.after_pipe(&parts, strict))
        };
        assert_eq!(run(0, false), (Some(true), false));
        assert_eq!(run(0, true), (Some(false), false));
        assert_eq!(run(1, false), (Some(false), false));
        assert_eq!(run(1, true), (Some(false), false));
    }
}

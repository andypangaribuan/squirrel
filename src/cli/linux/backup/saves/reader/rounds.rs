/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Loops. What one round changes is there for the next one: `[ $seen = 1 ] && exit 0; seen=1`. sq reads a loop again until
//! it knows everything that a round can find when it starts.

use super::super::super::super::shell::{Command, Step, is_redirection};
use super::super::ways::{Door, EITHER, GOOD};
use super::super::{Loss, braces};
use super::{MOST_ROUNDS, OnError, Reader, Shell, names_in};
use std::ops::Range;
use std::rc::Rc;

/// How often sq reads a loop before it gives up.
const MOST_READINGS: usize = 5;

impl Shell {
    /// Does it know the same, and do the same? `self` has come out of `other` and `meet`.
    fn is_as(&self, other: &Shell) -> bool {
        let sets = [(&self.tells, &other.tells), (&self.fixed, &other.fixed), (&self.loose, &other.loose)];
        let functions = |of: &Shell| of.functions.values().filter(|f| f.sure).count();
        let on_error = match (&self.on_error, &other.on_error) {
            (OnError::Code(a), OnError::Code(b)) => Rc::ptr_eq(a, b),
            (a, b) => std::mem::discriminant(a) == std::mem::discriminant(b),
        };
        let switches = |of: &Shell| (of.exports_all, of.errexit, of.pipefail, of.errtrace, of.open);
        on_error
            && switches(self) == switches(other)
            && self.kept == other.kept
            && self.here.folder == other.here.folder
            && self.at_exit == other.at_exit
            && (self.functions.len(), functions(self)) == (other.functions.len(), functions(other))
            && sets.iter().all(|(a, b)| Rc::ptr_eq(a, b) || a == b)
            && (Rc::ptr_eq(&self.exported, &other.exported) || self.exported == other.exported)
            && (Rc::ptr_eq(&self.vars, &other.vars) || self.vars == other.vars)
    }
}

impl Reader<'_> {
    /// `read`: one round of a loop, and any number of others behind it. It is read until the state at the start of a round
    /// covers what a round leaves behind.
    fn settled(&mut self, read: impl Fn(&mut Self)) {
        if !self.spend(self.actions.len() / 16) {
            return;
        }
        let (ways, waiting, losses) = (self.ways.clone(), self.waiting.clone(), self.losses.clone());
        let (actions, locals) = (self.actions.len(), self.locals.len());
        let (written, mut start) = (std::mem::take(&mut self.written), self.shell.clone());
        for reading in 1.. {
            let known = self.written;
            read(self);
            let mut next = start.clone();
            let lost = next.meet_kept(&self.shell);
            next.meet(&self.shell);
            if self.missed || (self.written == known && next.is_as(&start)) {
                break;
            }
            if reading == MOST_READINGS || !self.spend(1 + (next.vars.len() + self.actions.len()) / 4) {
                self.missed = true;
                break;
            }
            self.actions.truncate(actions);
            self.locals.truncate(locals);
            (self.ways, self.waiting, self.losses) = (ways.clone(), waiting.clone(), losses.clone());
            self.shell = next;
            self.ways.further_rounds(self.written);
            self.forget(lost);
            start = self.shell.clone();
        }
        self.written.iter_mut().zip(written).for_each(|(now, before)| *now |= before);
    }

    pub(super) fn while_block(&mut self, until: bool, test: &[Step], body: &[Step]) {
        let from = self.actions.len();
        let rounds = |r: &mut Self| {
            r.test(test);
            let tested = from..r.actions.len();
            let shell = r.shell.clone();
            let mut out = r.ways.split(!until);
            out.step(GOOD, |_| false);
            r.handlers.push((tested.clone(), Loss::Tested));
            r.condition(|r| r.steps(body));
            r.handlers.pop();
            r.more_rounds(tested);
            r.join(out, &shell);
        };
        self.with_doors(&[Door::Loop, Door::Round], |r| r.settled(rounds));
    }

    /// Any number of further rounds. `tested`: the actions that decide whether there is one.
    fn more_rounds(&mut self, tested: Range<usize>) {
        self.arrive(Door::Round);
        self.ways.more_rounds(tested, self.written);
    }

    pub(super) fn for_block(&mut self, line: &Command, skip: usize, body: &[Step]) {
        self.inner(line, false);
        let words: Vec<&String> = line.words[skip..].iter().filter(|w| !is_redirection(w)).collect();
        let name = words.get(1).map_or("", |w| w.as_str());
        let asks_somebody = words.first().is_some_and(|w| *w == "select");
        if asks_somebody {
            self.may_read("select", &[], true);
        }
        let values = self.values(&words);
        self.with_doors(&[Door::Loop, Door::Round], |r| {
            for value in values.iter().flatten() {
                // an empty round as well: there can be a dozen loops in each other
                if !r.spend(1) {
                    break;
                }
                r.set(name, value);
                r.steps(body);
                r.ways.come_back(Door::Round);
                r.arrive(Door::Round);
            }
            if values.is_some() {
                return;
            }
            // `for ((i = 0; i < 3; i++))`
            let names: Vec<&str> = if name.starts_with("((") { names_in(name).collect() } else { vec![name] };
            r.settled(|r| {
                names.iter().for_each(|name| r.put(name, None));
                let (shell, mut none) = (r.shell.clone(), r.ways.clone());
                // `select` fails when nobody answers
                none.step(if asks_somebody { EITHER } else { GOOD }, |_| false);
                r.condition(|r| r.steps(body));
                r.more_rounds(0..0);
                r.join(none, &shell);
            });
        });
    }

    /// The names a loop goes through: `for x in a b`. `None`: only the run knows them.
    fn values(&self, words: &[&String]) -> Option<Vec<String>> {
        let list = words.get(3..).filter(|_| words[0] == "for" && words[2] == "in")?;
        let list: Vec<String> = list.iter().flat_map(|w| braces(w)).map(|w| self.expand(&w)).collect();
        let values: Vec<String> = list.iter().flat_map(|w| w.split_whitespace()).map(String::from).collect();
        let known = values.iter().all(|v| !v.contains(['$', '*', '?', '[', '{']));
        (known && !values.is_empty() && values.len() <= MOST_ROUNDS).then_some(values)
    }
}

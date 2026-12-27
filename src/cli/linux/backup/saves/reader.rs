/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Follows the commands of a job the way a shell would: which backup programs they start with which words, what the
//! variables in them are, and which ways a run can take (`ways`). Nothing is ever run.
//!
//! Where sq can't follow, a failure counts as "can't tell", and never as one that somebody would notice.

use super::super::jobs::{Here, Script, Source, base, join, words};
use super::super::shell::{
    Apart, Command, DOLLAR, Language, Names, OUTPUT, Part, Passes, Pipeline, Step, Then, assignment, is_assignment, is_redirection,
    parse_for_dash, parse_whole, steps,
};
use super::ways::{BAD, Door, EITHER, GOOD, PLACES, SLOTS, Ways};
use super::{
    Action, As, At, CP, DOCKER, ELSEWHERE, Fate, Loss, MOST_OF_ACCOUNTS, Output, Project, RCLONE, RSYNC, Server, TAR, is_backup, is_one_of,
    tool_of,
};
use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::rc::Rc;

mod input;
mod kept;
mod rounds;
mod sums;

pub use input::FILLED_IN;
use input::{Shared, handed_on, hands_on_input, opens_file, ssh_has, ssh_host};
use kept::Kept;

/// Values of variables that are longer hold no path, and grow without an end in a script that wants them to.
const LONGEST_VALUE: usize = 1_024;
const MOST_VALUES: usize = 300;
/// A word can be a script: `bash -c '…'`.
const LONGEST_WORD: usize = 65_536;
/// Words, or 32 characters each.
const MOST_WORDS: usize = 100_000;
/// Blocks, functions and scripts in each other: a script can call itself.
const MOST_DEPTH: usize = 60;
const MOST_ACTIONS: usize = 500;
/// A script that starts itself again and again, with other values each time.
const MOST_STARTS: usize = 5;
/// Programs in one pipe.
const MOST_PARTS: usize = 100;
/// A loop over so many names is read once for each of them.
const MOST_ROUNDS: usize = 10;

/// Commands of the shell that end well …
const SURE: &str = "true : echo printf";
/// … and programs whose result is not what a script is about.
const HARMLESS: &str = "logger date sleep tee touch rm mail mailx sendmail curl wget";
/// Programs that only speak about another one, look for it, or install it.
const TALKERS: &str = "true : echo printf logger date tee touch rm sleep mail mailx sendmail curl wget which type hash whereis test [ [[ \
    grep egrep fgrep zgrep pgrep pkill killall kill ps ls mkdir chmod chown ln mv install cat stat apt apt-get aptitude dpkg pip pip3 \
    pipx snap npm man systemctl service wait shopt umask ulimit";
/// There is no file with one of these names: `sudo cd /srv` and `timeout 5 exit 1` find nothing.
const OF_SHELL: &str = "exit return break continue cd pushd popd set let trap local declare readonly typeset shift read mapfile readarray \
    getopts unset eval . source export : shopt wait type hash umask ulimit alias unalias jobs disown enable caller";
/// `failed=1 :`: in front of these, dash sets a variable for good.
const SPECIAL: &str = ": . break continue eval exec exit export readonly return set shift times trap unset";
/// Of these, the ones that dash does not have.
const OF_BASH: &str = "let source declare typeset shopt pushd popd mapfile readarray builtin enable disown caller";
/// These give a value to a variable: `local day=$(date +%d)`.
const DECLARES: &str = "export local declare readonly typeset";
/// Programs that end the way the command behind them does.
const PASS_ON: &str = "docker podman nerdctl docker-compose kubectl k3s lxc incus lxc-attach pct machinectl systemd-nspawn chroot su \
    runuser sg";
/// They only pack what they get, and hand it on.
const PACKERS: &str = "gzip pigz zstd zstdmt xz pixz bzip2 pbzip2 lz4 lzop brotli gpg gpg2 age openssl";
/// What comes out of these is no dump any more.
const COUNTERS: &str = "wc md5sum sha1sum sha256sum sha512sum cksum";

/// Which shell reads a text. In Debian and Ubuntu, `sh` is dash. A script that was written for bash runs there too, up to
/// a point: `[[ … ]]` and `((n++))` are programs that dash can't find. It says so where nobody looks, and goes on.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Dialect {
    #[default]
    Dash,
    Bash,
    /// It can be the one or the other: the shell that an account logs in with, or the `sh` of a container.
    Either,
}

impl Dialect {
    fn of(shell: &str) -> Self {
        if matches!(base(shell).trim_start_matches('-'), "sh" | "dash" | "ash") { Dialect::Dash } else { Dialect::Bash }
    }
}

/// A command that only bash knows: what to call it, and how it ends in dash. `None` there: sq can't tell.
fn only_bash(words: &[String]) -> Option<(&'static str, Option<u8>)> {
    let words: Vec<&str> = words.iter().map(String::as_str).filter(|w| !is_redirection(w)).collect();
    let first = words.first().copied().unwrap_or("");
    if first == "[[" {
        return Some(("[[ … ]]", Some(BAD)));
    }
    if let Some(numbers) = first.strip_prefix("((").and_then(|w| w.strip_suffix("))")) {
        if numbers.contains("<<") {
            // `((n = 1 << 2))`: up to a line with a `2`, all that follows is a text
            return Some(("(( … ))", None));
        }
        // `((n++))`: a program of that name in a shell of its own. `((n=1))` sets a variable there, which is gone behind it
        let ends = if numbers.contains(['|', '&', ';', '<', '>']) || numbers.trim().starts_with("! ") {
            EITHER
        } else if numbers.split_whitespace().all(|w| assignment(w).is_some()) {
            GOOD
        } else {
            BAD
        };
        return Some(("(( … ))", Some(ends)));
    }
    // (one that is only set is no program)
    if words.iter().find(|w| assignment(w).is_none()).is_some_and(|w| sets(w).is_some()) {
        return Some(("NAME+=… or NAME[…]=…", Some(BAD)));
    }
    if matches!(first, "[" | "test") && words.iter().any(|w| matches!(*w, "==" | "=~")) {
        return Some(("== in [ … ]", Some(BAD)));
    }
    if words.iter().any(|w| w.contains("PIPESTATUS")) {
        return Some(("PIPESTATUS", None));
    }
    OF_BASH.split_whitespace().find(|c| *c == first).map(|c| (c, Some(BAD)))
}

#[derive(Debug, Clone)]
struct Function {
    body: Rc<Vec<Pipeline>>,
    /// `f() ( … )`
    subshell: bool,
    /// Whatever way the script takes, this is what the name stands for.
    sure: bool,
    /// `export -f`: the shells that it starts know it too.
    exported: bool,
}

/// What runs after a failure.
#[derive(Debug, Default, Clone)]
enum OnError {
    #[default]
    Nothing,
    /// `trap … ERR`
    Code(Rc<Vec<Pipeline>>),
    /// That hangs on the way the script has taken.
    Unsure,
}

impl OnError {
    fn meet(&mut self, other: &OnError) {
        *self = match (std::mem::take(self), other) {
            (OnError::Nothing, OnError::Nothing) => OnError::Nothing,
            (OnError::Code(a), OnError::Code(b)) if Rc::ptr_eq(&a, b) => OnError::Code(a),
            _ => OnError::Unsure,
        }
    }
}

/// What one shell knows, and was told. `( … )`, `$( … )` and each part of a pipe start with a copy.
#[derive(Debug, Default, Clone)]
struct Shell {
    /// The variables it has set. `None`: to something sq does not know.
    vars: Rc<HashMap<String, Option<String>>>,
    /// The ones that the programs see that it starts. `false`: on some of the ways only.
    exported: Rc<HashMap<String, bool>>,
    /// `set -a`: all that is set from now on.
    exports_all: bool,
    functions: Rc<HashMap<String, Function>>,
    /// Variables that may say whether a command failed.
    tells: Rc<HashSet<String>>,
    /// Variables that nothing can set again: `readonly x=1`.
    fixed: Rc<HashSet<String>>,
    /// Variables that a signal can set at any time: `trap 'stop=1' TERM`.
    loose: Rc<HashSet<String>>,
    here: Here,
    dialect: Dialect,
    errexit: bool,
    pipefail: bool,
    on_error: OnError,
    /// `set -E`, so that functions and shells further in do that too: on some of the ways, and on all of them.
    errtrace: [bool; 2],
    /// What `trap … EXIT` runs; several: one of them.
    at_exit: Vec<String>,
    /// It has read settings that sq does not know: a `PGHOST` can be among them.
    open: bool,
    /// The variables whose numbers the ways know, and the one of them that came last.
    kept: [Kept; SLOTS],
    newest: usize,
}

impl Shell {
    /// What functions and shells further in do after a failure.
    fn inner_error(&self) -> OnError {
        match self.errtrace {
            [false, _] => OnError::Nothing,
            [_, false] if !matches!(self.on_error, OnError::Nothing) => OnError::Unsure,
            _ => self.on_error.clone(),
        }
    }

    /// Does everything that a script (`text`) does when it begins with this shell also hold for the shell `now`?
    fn stands_for(&self, now: &Shell, text: &str) -> bool {
        // `${NAME:-x}`: that is `x` as long as there is none
        let has_default = |name: &str| {
            text.split("${").skip(1).any(|rest| rest.strip_prefix(name).is_some_and(|rest| rest.starts_with([':', '-', '=', '+', '?'])))
        };
        let asked_by_programs = |name: &str| ["PG", "MYSQL", "DOCKER", "COMPOSE"].iter().any(|start| name.starts_with(start));
        let holds = |name: &String| {
            let (before, now) = (self.vars.get(name), now.vars.get(name));
            let any = before.is_none_or(|value| value.is_none()) && !has_default(name);
            before == now || (!asked_by_programs(name) && (any || !text.contains(name.as_str())))
        };
        (self.dialect, self.errexit, self.pipefail) == (now.dialect, now.errexit, now.pipefail)
            && self.here.folder == now.here.folder
            && self.functions.is_empty()
            && now.functions.is_empty()
            && (self.open || !now.open)
            && self.vars.keys().chain(now.vars.keys()).all(holds)
    }

    /// What still holds when the shell of another way joins this one.
    fn meet(&mut self, other: &Shell) {
        if !Rc::ptr_eq(&self.vars, &other.vars) && self.vars != other.vars {
            let vars = Rc::make_mut(&mut self.vars);
            for (name, value) in vars.iter_mut().filter(|(name, value)| other.vars.get(*name) != Some(value)) {
                (*value, _) = (None, name);
            }
            for name in other.vars.keys().filter(|name| !vars.contains_key(*name)).cloned().collect::<Vec<_>>() {
                vars.insert(name, None);
            }
        }
        if !Rc::ptr_eq(&self.exported, &other.exported) && self.exported != other.exported {
            let exported = Rc::make_mut(&mut self.exported);
            exported.iter_mut().for_each(|(name, sure)| *sure &= other.exported.get(name) == Some(&true));
            for name in other.exported.keys() {
                exported.entry(name.clone()).or_insert(false);
            }
        }
        self.exports_all |= other.exports_all;
        if !Rc::ptr_eq(&self.functions, &other.functions) {
            let functions = Rc::make_mut(&mut self.functions);
            for (name, function) in functions.iter_mut() {
                let same = |f: &Function| f.sure && f.exported == function.exported && Rc::ptr_eq(&f.body, &function.body);
                function.sure &= other.functions.get(name).is_some_and(same);
                function.exported |= other.functions.get(name).is_some_and(|f| f.exported);
            }
            for (name, function) in other.functions.iter() {
                functions.entry(name.clone()).or_insert_with(|| Function { sure: false, ..function.clone() });
            }
        }
        let sets = [(&mut self.tells, &other.tells), (&mut self.fixed, &other.fixed), (&mut self.loose, &other.loose)];
        for (names, others) in sets.into_iter().filter(|(names, others)| !Rc::ptr_eq(names, others)) {
            Rc::make_mut(names).extend(others.iter().cloned());
        }
        if self.here.folder != other.here.folder {
            self.here.folder.clear();
        }
        self.errexit &= other.errexit;
        self.pipefail &= other.pipefail;
        self.on_error.meet(&other.on_error);
        self.errtrace = [self.errtrace[0] || other.errtrace[0], self.errtrace[1] && other.errtrace[1]];
        self.open |= other.open;
        for code in &other.at_exit {
            if !self.at_exit.contains(code) {
                self.at_exit.push(code.clone());
            }
        }
    }
}

pub struct Reader<'a> {
    pub server: &'a Server<'a>,
    /// By their name without the folder.
    scripts: HashMap<&'a str, Vec<&'a Script>>,
    shell: Shell,
    ways: Ways,
    /// The shells of the ways that have left through each door, and go on behind it.
    waiting: [Option<Shell>; PLACES],
    /// The numbers that this round of a loop has written into each slot, as bits.
    written: [u8; SLOTS],
    /// Variables of the function that is read now, with what stood in them before.
    locals: Vec<(String, Option<Option<String>>)>,
    /// `set -e` rests: somebody asks how this ends.
    quiet: bool,
    /// It is in a function or a file read with `.`, where `return` means something.
    returns: bool,
    /// The scripts that are read now, one inside of the other.
    running: Vec<Running>,
    /// How many shells there are around the commands that are read now.
    shells: usize,
    /// `exec a`: that program takes the place of the script that is read now.
    replaces: bool,
    /// How many conditions the commands depend on that are read now.
    conditions: usize,
    /// These actions have failed, or may have, where commands run that are read now, and what those do to the failure.
    handlers: Vec<(Range<usize>, Loss)>,
    /// The words in front of a shell that gets other commands: `docker exec shop-db-1` of `docker exec shop-db-1 sh -c '…'`.
    pub around: Vec<String>,
    /// The project of the container it runs in.
    pub project: Option<Project>,
    /// It runs on another machine: `ssh db1 '…'`.
    pub away: bool,
    /// An ordinary account can write the job.
    of_account: bool,
    /// What becomes of the output of the commands that are read now.
    output: Output,
    /// Where the commands come from that are read now, when a program that they start can take the rest of them away.
    shared: Option<Shared>,
    /// So many actions there were when the shell around it handed on the text that is read now, with the values it has put in.
    text_from: usize,
    depth: usize,
    /// So deep are the commands that the shell reads one line after the other.
    by_line: usize,
    /// How much more sq looks at.
    left: usize,
    /// sq did not follow all of it.
    missed: bool,
    /// Only a run knows what this script starts: `"backup_$1"`.
    calls_anything: bool,
    /// Something in here that only bash knows, although dash runs it.
    pub foreign: Option<&'static str>,
    /// As what it is read.
    pub how: As,
    /// What came up in here that few know about: how to read it as if there was no such thing.
    pub odd: Vec<As>,
    /// The backup programs it came across, whatever they do there.
    seen: Vec<&'static str>,
    actions: Vec<Action>,
    /// What hid the failure of each action first.
    losses: Vec<Option<Loss>>,
}

/// So many of the first actions can be what a command asks about: all of them for `[ $? -eq 0 ]`, and none for `[ -d /srv ]`.
type Asks = usize;

/// A script that is read now.
struct Running {
    path: String,
    /// What its shell knew when it began.
    start: Shell,
    /// How many shells there are around its commands.
    shells: usize,
}

/// `{ a; } >> log`, `for … done < list`: a block that only runs when these files can be opened.
fn opens_first(part: &Part) -> bool {
    match part {
        Part::With(command, skip, _) => opens_file(&command.words[*skip..]),
        Part::One(command, skip) => !command.group.is_empty() && command.function.is_empty() && opens_file(&command.words[*skip..]),
        _ => false,
    }
}

/// How a shell of its own is started.
#[derive(Debug, Default, Clone, Copy)]
struct Start<'s> {
    dialect: Dialect,
    errexit: bool,
    pipefail: bool,
    /// `$0`
    name: &'s str,
    args: &'s [&'s str],
    /// It gets none of the variables: `ssh db1 '…'`, `docker exec db sh -c '…'`, `su - postgres -c '…'`.
    fresh: bool,
    /// Its commands are what it gets to read: `bash <<EOF`.
    reads: bool,
}

/// What the options at the start of `args` set an option of the shell to: `-e`, `-o pipefail`, `+e`. `None`: nothing. Where
/// it does not know one of them, it takes none.
fn switch(args: &[&str], letter: char, name: &str) -> Option<bool> {
    const LETTERS: &str = "abcefhiklmnoprstuvxBCDEHIOPTV";
    let (mut found, mut args) = (None, args.iter());
    while let Some(a) = args.next().filter(|a| a.starts_with(['-', '+']) && !matches!(**a, "-" | "--")) {
        let on = Some(a.starts_with('-'));
        // `--norc`
        for l in a.chars().skip(1).take_while(|_| !a.starts_with("--")) {
            if !LETTERS.contains(l) {
                return None;
            } else if l == letter || (matches!(l, 'o' | 'O') && args.next().is_some_and(|n| *n == name)) {
                found = on;
            }
        }
    }
    found
}

fn errexit(args: &[&str]) -> Option<bool> {
    switch(args, 'e', "errexit")
}

fn pipefail(args: &[&str]) -> Option<bool> {
    switch(args, '\0', "pipefail")
}

/// `printf '%s\n' "$x"` ends well whatever it gets. `%d` wants a number, and a format in a variable can be anything.
fn takes_anything(args: &[&str], bash: bool) -> bool {
    let args = args.strip_prefix(&["--"]).unwrap_or(args);
    let Some(format) = args.first().filter(|format| !format.starts_with('-') && !format.contains('$') && !format.contains(OUTPUT)) else {
        return false;
    };
    let mut rest = *format;
    while let Some((_, conversion)) = rest.split_once('%') {
        if let Some(more) = conversion.strip_prefix('%') {
            rest = more;
            continue;
        }
        let kind = conversion.trim_start_matches(|c: char| "-+ #.".contains(c) || c.is_ascii_digit());
        if !kind.starts_with(['s', 'b', 'c']) && !(bash && kind.starts_with('q')) {
            return false;
        }
        rest = &kind[1..];
    }
    true
}

/// The names in `((failed += 1))`.
fn names_in(numbers: &str) -> impl Iterator<Item = &str> {
    let names = numbers.split(|c: char| !c.is_ascii_alphanumeric() && c != '_');
    names.filter(|name| name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_'))
}

/// A script for a shell, and not one in Python or Perl.
fn is_shell_script(s: &Script) -> bool {
    let first = s.text.lines().next().unwrap_or("");
    match first.strip_prefix("#!") {
        Some(program) => program.split([' ', '/']).any(|w| Language::of(w) == Some(Language::Shell)),
        None => ![".py", ".pl", ".rb", ".php"].iter().any(|e| s.path.ends_with(e)),
    }
}

/// How many commands these are, with all that is in them.
fn size(list: &[Pipeline]) -> usize {
    list.iter().flatten().map(|c| 1 + size(&c.inner) + size(&c.group)).sum()
}

/// What stands between the bracket at the start of `text` and the one that closes it, and how long all of it is.
fn enclosed(text: &str, [open, close]: [char; 2]) -> Option<(&str, usize)> {
    let mut depth = 0;
    for (at, c) in text.char_indices() {
        if c == open {
            depth += 1;
        } else if c == close && depth == 1 {
            return Some((&text[1..at], at + 1));
        } else if c == close {
            depth -= 1;
        }
    }
    None
}

/// How long the name of a variable at the start of `text` is.
fn name_len(text: &str) -> usize {
    text.find(|c: char| !c.is_ascii_alphanumeric() && c != '_').unwrap_or(text.len())
}

/// The variable at the start of `NAME/x` or `{NAME:-x}/x`: its name, what stands behind the name in the braces, and the
/// length of all that.
fn variable(text: &str) -> Option<(&str, &str, usize)> {
    let (name, more, len) = if text.starts_with('{') {
        let (inner, len) = enclosed(text, ['{', '}'])?;
        // `${#failed[@]}`: how many there are
        let (number, inner) = inner.strip_prefix('#').map_or(("", inner), |rest| ("#", rest));
        let (name, more) = inner.split_at(name_len(inner));
        (name, if number.is_empty() { more } else { number }, len)
    } else {
        let len = name_len(text);
        (&text[..len], "", len)
    };
    (!name.is_empty()).then_some((name, more, len))
}

/// The names of the variables in a word. (Not asked of `variable`: a word can have thousands of braces in each other, and
/// each of them would be searched for its end.)
pub fn variables(word: &str) -> impl Iterator<Item = &str> {
    word.match_indices('$').filter_map(|(at, _)| {
        let rest = &word[at + 1..];
        let rest = rest.strip_prefix('{').map_or(rest, |inner| inner.strip_prefix('#').unwrap_or(inner));
        Some(&rest[..name_len(rest)]).filter(|name| !name.is_empty())
    })
}

/// `NAME=value`, or a value that only a run knows: `NAME+=more`, `NAME[x]=value`.
fn sets(word: &str) -> Option<(&str, &str)> {
    assignment(word).or_else(|| is_assignment(word).then(|| (&word[..name_len(word)], "$")))
}

/// `$DUMP`, `${DUMP}`: nothing else, so that the shell takes the value apart.
fn is_variable(word: &str) -> bool {
    word.strip_prefix('$').is_some_and(|rest| variable(rest).is_some_and(|(_, _, len)| len == rest.len()))
}

impl<'a> Reader<'a> {
    pub fn new(server: &'a Server<'a>, scripts: &[&'a Script], source: &Source) -> Self {
        let mut by_name: HashMap<&str, Vec<&Script>> = HashMap::new();
        scripts.iter().for_each(|s| by_name.entry(base(&s.path)).or_default().push(s));
        let mut reader = Reader {
            server,
            scripts: by_name,
            shell: Shell { here: source.here.clone(), ..Shell::default() },
            ways: Ways::new(),
            waiting: Default::default(),
            written: [0; SLOTS],
            locals: Vec::new(),
            quiet: false,
            returns: false,
            running: Vec::new(),
            shells: 0,
            replaces: false,
            conditions: 0,
            handlers: Vec::new(),
            around: Vec::new(),
            project: None,
            away: false,
            of_account: source.of_account,
            output: Output::Kept,
            shared: None,
            text_from: 0,
            depth: 0,
            by_line: 0,
            left: if source.of_account { MOST_WORDS.min(MOST_OF_ACCOUNTS.saturating_sub(server.used.get())) } else { MOST_WORDS },
            missed: false,
            calls_anything: false,
            foreign: None,
            how: As::Itself,
            odd: Vec::new(),
            seen: Vec::new(),
            actions: Vec::new(),
            losses: Vec::new(),
        };
        reader.shell.exports_all = true;
        source.env.iter().for_each(|(name, value)| reader.set(name, value));
        source.env_files.iter().for_each(|file| reader.settings(file));
        reader.shell.exports_all = false;
        if source.of_account {
            // what is left at the end is given back
            server.used.set(server.used.get() + reader.left);
        }
        reader
    }

    // --- a run ---

    /// A command that is started by itself.
    pub fn line(&mut self, text: &str) {
        // `SHELL=/bin/bash` in a crontab
        let dialect = self.env("SHELL").flatten().map_or(Dialect::Dash, Dialect::of);
        self.run(|r| r.process(text, Start { dialect, ..Start::default() }));
    }

    /// How many actions it has found so far.
    pub fn seen_until_now(&self) -> usize {
        self.actions.len()
    }

    /// A script that is started by itself.
    pub fn script(&mut self, script: &Script) {
        self.run(|r| r.run_script(script, &[], &[], None));
    }

    /// What a container starts.
    pub fn container(&mut self, words: Vec<String>) {
        self.run(|r| r.command(&Command { words, ..Command::default() }, 0));
    }

    fn run(&mut self, read: impl FnOnce(&mut Self)) {
        let from = self.actions.len();
        self.ways = Ways::new();
        read(self);
        self.ways.grow(self.actions.len());
        for at in from..self.actions.len() {
            self.actions[at].fate = match self.ways.hides(at) {
                Some(true) => Fate::Lost(self.losses[at].unwrap_or(Loss::GoesOn)),
                Some(false) => Fate::Fails,
                None => Fate::Unclear,
            };
            self.actions[at].skips = self.ways.goes_past(at);
        }
    }

    /// What it found. `texts`: all that it has read.
    pub fn found(mut self, texts: &[&str]) -> Vec<Action> {
        if self.of_account {
            self.server.used.set(self.server.used.get() - self.left);
        }
        if !self.missed && !self.calls_anything {
            return self.actions;
        }
        // a text sq did not follow to the end: what is certain is only that the names are in there
        for a in self.actions.iter_mut().filter(|a| self.missed && a.fate == Fate::Fails) {
            (a.fate, a.skips) = (Fate::Unclear, true);
        }
        let followed = std::mem::take(&mut self.actions);
        for word in texts.iter().flat_map(|text| words(text)) {
            self.actions.extend(self.mentioned(word).filter(|a| !self.seen.iter().any(|tool| Some(*tool) == a.tool)));
        }
        self.actions.splice(0..0, followed);
        self.actions
    }

    // --- the shell ---

    fn dialect(&self) -> Dialect {
        if self.how == As::InBash && self.shell.dialect == Dialect::Dash { Dialect::Bash } else { self.shell.dialect }
    }

    /// The commands of a text that this shell reads.
    fn parse(&mut self, text: &str) -> Vec<Pipeline> {
        let dialect = self.dialect();
        if dialect != Dialect::Bash {
            // `function save {`: dash runs at once what stands in there, and breaks off at the `}`
            let is_name = |rest: &str| rest.trim_start().starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_');
            self.missed |= text.lines().any(|l| l.trim_start().strip_prefix("function ").is_some_and(is_name));
        }
        if dialect == Dialect::Dash && text.contains("&>") {
            self.foreign.get_or_insert("&>");
        }
        let (list, whole) = match dialect {
            Dialect::Bash => parse_whole(text),
            Dialect::Dash => parse_for_dash(text),
            Dialect::Either => {
                let ((list, whole), (of_dash, whole_there)) = (parse_whole(text), parse_for_dash(text));
                let same = list == of_dash;
                (list, whole && whole_there && same)
            }
        };
        self.missed |= !whole;
        list
    }

    /// Commands in the shell that is read now, one step further in.
    fn nested(&mut self, list: &[Pipeline]) {
        let (steps, whole) = steps(list);
        self.missed |= !whole;
        self.steps(&steps);
    }

    /// The same for a text that the shell reads one line after the other: a script, or what `eval` gets.
    fn lines(&mut self, list: &[Pipeline]) {
        let before = std::mem::replace(&mut self.by_line, self.depth + 1);
        self.with_doors(&[Door::Line], |r| r.nested(list));
        self.by_line = before;
    }

    fn steps(&mut self, steps: &[Step]) {
        if self.depth >= MOST_DEPTH {
            self.missed = true;
            return;
        }
        self.depth += 1;
        // the commands that `&&` and `||` hold together
        let mut lists = steps.split_inclusive(|s| !matches!(s.then, Then::IfGood | Then::IfBad)).peekable();
        while let Some(list) = lists.next() {
            if list.last().is_some_and(|s| s.then == Then::Background) {
                // nobody waits for it, and it gets nothing to read: `a && b &`
                let from = self.actions.len();
                self.with_input(true, |r| r.apart(|r| r.chain(list)));
                // `a &> log` for dash: whoever wrote that does not know it, and there is no `wait` for it
                let by_mistake = |next: &&[Step]| match next.first().map(|s| &s.parts[..]) {
                    Some([Part::One(c, 0)]) => c.group.is_empty() && !c.words.is_empty() && c.words.iter().all(|w| is_redirection(w)),
                    _ => false,
                };
                if !lists.peek().is_some_and(by_mistake) {
                    self.ways.doubt(from..self.actions.len());
                }
                self.ways.step(GOOD, |_| false);
            } else {
                self.chain(list);
            }
            // `bash <<EOF`: that can have been its last command, when `ssh` has read all the others
            let shared = self.shared.as_mut().filter(|shared| shared.depth == self.depth);
            if shared.is_some_and(|shared| std::mem::take(&mut shared.read)) {
                self.ways.may_end();
            }
            if self.by_line == self.depth && list.last().is_some_and(|s| s.ends_line) {
                self.ways.come_back(Door::Line);
                self.arrive(Door::Line);
            }
        }
        self.depth -= 1;
    }

    /// `a && b || c`
    fn chain(&mut self, list: &[Step]) {
        let from = self.actions.len();
        let mut then = Then::Next;
        for step in list {
            if self.left == 0 {
                self.missed = true;
                return;
            }
            match then {
                Then::IfGood | Then::IfBad => self.behind(then, step, from),
                _ => self.step(step),
            }
            then = step.then;
        }
    }

    /// What stands behind `&&` or `||`.
    fn behind(&mut self, then: Then, step: &Step, from: usize) {
        let shell = self.shell.clone();
        let aside = self.ways.split(then == Then::IfGood);
        let handlers = self.handlers.len();
        if then == Then::IfBad {
            self.handlers.push((from..self.actions.len(), Loss::Swallowed));
        }
        self.condition(|r| r.step(step));
        self.handlers.truncate(handlers);
        self.join(aside, &shell);
    }

    /// Another group of ways meets the one that is followed now, with its shell.
    fn join(&mut self, ways: Ways, shell: &Shell) {
        self.ways.join(ways);
        self.meet(shell);
    }

    fn meet(&mut self, shell: &Shell) {
        let lost = self.shell.meet_kept(shell);
        self.shell.meet(shell);
        self.forget(lost);
    }

    /// Something with doors of its own: who leaves through one of them goes on behind it.
    fn with_doors(&mut self, doors: &[Door], read: impl FnOnce(&mut Self)) {
        let outer = self.ways.enter(doors);
        let before: Vec<Option<Shell>> = doors.iter().map(|d| self.waiting[*d as usize].take()).collect();
        read(self);
        self.ways.leave(doors, outer);
        for (door, before) in doors.iter().zip(before) {
            self.arrive(*door);
            self.waiting[*door as usize] = before;
        }
    }

    /// The shells of the ways that have left through this door join the one that is here.
    fn arrive(&mut self, door: Door) {
        if let Some(shell) = self.waiting[door as usize].take() {
            self.meet(&shell);
        }
    }

    /// Commands that only run under a condition.
    fn condition(&mut self, read: impl FnOnce(&mut Self)) {
        let losses = self.losses.clone();
        self.conditions += 1;
        read(self);
        self.conditions -= 1;
        // where these commands did not run, a failure that went missing before is still missing
        self.losses.iter_mut().zip(losses).for_each(|(loss, before)| *loss = before.or(*loss));
    }

    fn step(&mut self, step: &Step) {
        let from = self.actions.len();
        // `a; set -e`: when `a` failed, nothing stopped the script yet
        let (quiet, stops, trapped) = (self.quiet, self.shell.errexit, self.shell.on_error.clone());
        self.quiet |= step.negated || matches!(step.then, Then::IfGood | Then::IfBad);
        // `! { a; } >> log`: where bash can't open the file, it leaves out the block, and the `!` too
        let is_closed = step.negated && self.dialect() != Dialect::Dash && matches!(&step.parts[..], [part] if opens_first(part));
        let closed = (is_closed && self.comes_up(As::Turning)).then(|| (self.ways.clone(), self.shell.clone()));
        let own = match &step.parts[..] {
            [part] => {
                self.part(part);
                if matches!(part, Part::One(..)) && !step.negated { Loss::GoesOn } else { Loss::Tested }
            }
            parts => {
                self.pipe(parts);
                Loss::Pipe
            }
        };
        // `{ a && b; }`, `if`, `for`: whoever looked at a failure in there has let it pass
        let let_pass = matches!(&step.parts[..], [part] if !matches!(part, Part::One(c, _) if c.group.is_empty() || c.subshell));
        let early = matches!(&step.parts[..], [Part::One(c, skip)] if self.is_too_early(c.words.get(*skip..).unwrap_or_default()));
        if !self.quiet && !let_pass {
            // a trap that a function sets comes too late for the call of this function
            self.unanswered(match (trapped, self.shell.on_error.clone()) {
                (OnError::Nothing, _) | (_, OnError::Nothing) => OnError::Nothing,
                (OnError::Code(_), OnError::Code(code)) => OnError::Code(code),
                _ => OnError::Unsure,
            });
        }
        if step.negated {
            self.ways.negate();
        }
        if let Some((mut ways, shell)) = closed {
            ways.step(BAD, |_| false);
            self.join(ways, &shell);
        }
        self.quiet = quiet;
        self.note(from, own, stops && !quiet, early);
    }

    /// Something came up that few know about. `false`: this time the job is read as if there was no such thing.
    fn comes_up(&mut self, as_if: As) -> bool {
        if !self.odd.contains(&as_if) {
            self.odd.push(as_if);
        }
        self.how != as_if
    }

    /// Where the last command failed, and nothing asks how it ended: `trap … ERR` runs, and with `set -e` the shell ends.
    fn unanswered(&mut self, trap: OnError) {
        match trap {
            OnError::Nothing => {}
            OnError::Code(code) => self.after_error(&code),
            OnError::Unsure => self.ways.trap(),
        }
        if self.shell.errexit {
            self.ways.stop();
        }
    }

    /// Whose failure went missing just now, and why. `own`: what did that to the actions since `from`. `stops`: `set -e` was
    /// on before. `early`: this command asks for a result that the shell around it had put in before.
    fn note(&mut self, from: usize, own: Loss, stops: bool, early: bool) {
        self.ways.grow(self.actions.len());
        for action in 0..self.actions.len() {
            let hidden = self.ways.hides(action);
            if hidden == Some(false) {
                // `(echo failed; exit 1)`: it is there again
                self.losses[action] = None;
            } else if early && hidden == Some(true) && action >= self.text_from {
                self.losses[action] = Some(Loss::TooEarly);
            }
            if self.losses[action].is_some() || hidden != Some(true) {
                continue;
            }
            let handler = self.handlers.iter().find(|(actions, _)| actions.contains(&action));
            self.losses[action] = Some(match handler {
                Some((_, loss)) => *loss,
                None if action >= from => own,
                None if stops => Loss::Chained,
                None => Loss::GoesOn,
            });
        }
    }

    fn pipe(&mut self, parts: &[Part]) {
        let start = self.ways.clone();
        let output = self.output;
        let mut ends = Vec::new();
        self.missed |= parts.len() > MOST_PARTS;
        for (at, part) in parts.iter().enumerate().take(MOST_PARTS) {
            let from = self.actions.len();
            self.ways = start.clone();
            self.ways.grow(from);
            self.output = self.output_of(&parts[at + 1..], output);
            let told = at.checked_sub(1).and_then(|before| self.with_text(&parts[before], part));
            let read = |r: &mut Self| match &told {
                Some((command, skip)) => r.command(command, *skip),
                None => r.part(part),
            };
            self.with_input(at > 0, |r| r.apart(read));
            ends.push((from, self.ways.clone()));
        }
        self.output = output;
        self.ways = start.after_pipe(&ends, self.shell.pipefail);
    }

    /// What becomes of the output that these programs get. `output`: of the last one's.
    fn output_of(&self, rest: &[Part], output: Output) -> Output {
        let mut packed = false;
        for (at, part) in rest.iter().enumerate() {
            let Part::One(command, skip) = part else {
                return Output::Kept;
            };
            let words = Command { words: command.words[*skip..].to_vec(), ..Command::default() };
            let name = words.program().map_or("", |(name, _)| base(name));
            let last = at + 1 == rest.len();
            if is_one_of(COUNTERS, name) {
                return if last { Output::Nowhere } else { Output::Kept };
            }
            if !matches!(name, "cat" | "pv") && !is_one_of(PACKERS, name) {
                return Output::Kept;
            }
            packed |= is_one_of(PACKERS, name);
            if last && let Some(to) = Output::redirected(&command.words[*skip..]) {
                return to;
            }
        }
        if packed && output == Output::Kept { Output::Packed } else { output }
    }

    /// Something that has a shell for itself: nothing it sets stays, and it ends with one result.
    fn apart(&mut self, read: impl FnOnce(&mut Self)) {
        let (shell, written) = (self.shell.clone(), self.written);
        self.shell.on_error = shell.inner_error();
        self.shell.at_exit.clear();
        self.ends_here(read);
        (self.shell, self.written) = (shell, written);
    }

    /// Everything in here ends where the shell does.
    fn ends_here(&mut self, read: impl FnOnce(&mut Self)) {
        self.shells += 1;
        self.with_doors(&[Door::Shell, Door::Function, Door::Loop, Door::Round, Door::Line], read);
        self.shells -= 1;
        if self.exit_decides() {
            self.ways.doubt_all();
        }
    }

    /// Does what `trap … EXIT` runs say how this shell ends?
    fn exit_decides(&mut self) -> bool {
        self.shell.at_exit.clone().iter().any(|code| {
            // (a script can have thousands of them)
            let list = if self.spend(1 + code.len() / 32) { self.parse(code) } else { return true };
            self.decides(&list, &mut None, &mut 1_000)
        })
    }

    /// Does the code of `trap … EXIT` say itself how the shell ends? Not when it hands on the number it found:
    /// `rc=$?; rm -f "$LOCK"; exit $rc`. `kept`: the variable with that number, empty behind the first command. `left`: so many
    /// commands sq still looks at.
    fn decides(&self, list: &[Pipeline], kept: &mut Option<String>, left: &mut usize) -> bool {
        list.iter().flatten().any(|c| {
            *left = left.saturating_sub(1);
            if *left == 0 {
                return true;
            }
            let first = kept.is_none();
            let kept = kept.get_or_insert_default();
            if let Some((name, "$?")) = c.words.last().and_then(|w| assignment(w)).filter(|_| first) {
                *kept = name.to_string();
                return false;
            }
            let (called, exits) = self.in_shell(c, self.dialect() != Dialect::Dash);
            let ends = exits.is_some_and(|args| match args.first() {
                None | Some(&"$?") => !first,
                Some(code) => kept.is_empty() || variables(code).next() != Some(kept.as_str()),
            });
            // a function as the first command finds the number too
            let mut inside = if first { None } else { Some(kept.clone()) };
            ends || self.decides(&c.group, &mut Some(kept.clone()), left)
                || called.is_some_and(|f| self.decides(&f.body, &mut inside, left))
        })
    }

    /// A command has failed, and `trap … ERR` runs this.
    fn after_error(&mut self, code: &[Pipeline]) {
        let (cost, exits) = (self.reaches(code).len(), self.has_exit(code));
        if !self.spend(cost) || (exits && !self.fails(code, None, 0)) {
            self.ways.trap();
        } else if exits {
            self.ways.stop();
        }
    }

    /// What a command runs in the shell itself, if that is `bash`: a function, or `exit` with its arguments.
    fn in_shell<'c>(&self, c: &'c Command, bash: bool) -> (Option<&Function>, Option<Vec<&'c str>>) {
        let apart = c.taken_apart();
        let ((names, _), first) = (apart.names(bash), apart.starters().next());
        let Some((name, args)) = apart.program else {
            return (None, None);
        };
        let function = self.shell.functions.get(name).filter(|_| names == Names::Functions);
        // `exec a`: the shell ends the way `a` does
        let exits = match name {
            _ if first == Some("exec") => Some(vec!["?"]),
            "exit" => (names > Names::Files).then_some(args),
            _ => None,
        };
        (function, exits)
    }

    /// These commands with all that is in them, and in the functions that they call. sq looks into each function once.
    fn reaches<'r>(&'r self, list: &'r [Pipeline]) -> Vec<&'r Command> {
        let (mut all, mut open, mut known) = (Vec::new(), vec![list], HashSet::new());
        while let Some(list) = open.pop() {
            for c in list.iter().flatten() {
                all.push(c);
                open.push(&c.group);
                let called = self.in_shell(c, self.dialect() != Dialect::Dash).0;
                open.extend(called.filter(|f| known.insert(Rc::as_ptr(&f.body))).map(|f| f.body.as_slice()));
            }
        }
        all
    }

    /// Is there an `exit` in these commands, or in the functions that they call?
    fn has_exit(&self, list: &[Pipeline]) -> bool {
        self.reaches(list).into_iter().any(|c| self.in_shell(c, self.dialect() != Dialect::Dash).1.is_some())
    }

    /// Do these commands end the shell with an error, whatever happens? `echo failed; exit 1`, `rc=$?; echo $rc; exit $rc`.
    /// `kept`: the variable with the number of the command that failed.
    fn fails(&self, list: &[Pipeline], kept: Option<&str>, depth: usize) -> bool {
        let Some((last, before)) = list.split_last().filter(|(last, _)| last.commands.len() == 1) else {
            return false;
        };
        let first = list[0].commands.first().and_then(|c| c.words.last()).and_then(|w| assignment(w));
        let kept = kept.or(first.filter(|(_, value)| *value == "$?").map(|(name, _)| name));
        let chained = before.last().is_some_and(|p| p.then != Then::Next);
        if chained || self.has_exit(before) || !last.commands[0].group.is_empty() {
            return false;
        }
        match self.in_shell(&last.commands[0], self.dialect() == Dialect::Bash) {
            (_, Some(args)) => match args[..] {
                [] | ["$?"] => before.is_empty(),
                [code, ..] => code.parse::<u8>().map_or_else(|_| kept.is_some() && variables(code).next() == kept, |code| code > 0),
            },
            // as the first command it finds the number too
            (Some(f), None) if depth < 5 => (before.is_empty() || kept.is_none()) && self.fails(&f.body, None, depth + 1),
            _ => false,
        }
    }

    /// A new shell runs this text: nothing it sets stays.
    fn process(&mut self, text: &str, start: Start) {
        if !self.spend(text.len() / 32 + (self.shell.vars.len() + self.shell.functions.len()) / 4) {
            return;
        }
        let Start { dialect, errexit, pipefail, .. } = start;
        let new = Shell { here: self.shell.here.clone(), dialect, errexit, pipefail, ..Shell::default() };
        let outer = self.dialect();
        let old = std::mem::replace(&mut self.shell, new);
        let list = self.parse(text);
        if !start.fresh {
            self.shell.vars = if old.vars.keys().all(|name| old.exported.get(name) == Some(&true)) {
                old.vars.clone()
            } else {
                let passed = |(name, value): (&String, &Option<String>)| {
                    let sure = *old.exported.get(name)?;
                    Some((name.clone(), value.clone().filter(|_| sure)))
                };
                Rc::new(old.vars.iter().filter_map(passed).collect())
            };
            // only bash hands them on, and only bash takes them
            let shells = [outer, self.dialect()];
            let functions = old.functions.iter().filter(|(_, f)| f.exported && !shells.contains(&Dialect::Dash));
            let sure = !shells.contains(&Dialect::Either);
            let functions = functions.map(|(name, f)| (name.clone(), Function { sure: f.sure && sure, ..f.clone() }));
            self.shell.functions = Rc::new(functions.collect());
            (self.shell.exported, self.shell.open) = (old.exported.clone(), old.open);
        }
        // (in double quotes, the shell around it has put in some of these)
        self.shell.tells = old.tells.clone();
        if !start.name.is_empty() {
            self.put("0", Some(start.name.to_string()));
        }
        let (quiet, returns, written) = (std::mem::take(&mut self.quiet), std::mem::take(&mut self.returns), self.written);
        let (shared, text_from) = (self.shared, std::mem::replace(&mut self.text_from, self.actions.len()));
        if start.reads {
            self.shared = Some(Shared { depth: self.depth + 1, read: false });
        }
        if start.args == ["$@"] {
            // the same ones
            for name in (1..10).map(|n: usize| n.to_string()) {
                old.vars.get(&name).into_iter().for_each(|value| self.put(&name, value.clone()));
            }
        } else {
            self.arguments(start.args);
        }
        let replaces = std::mem::take(&mut self.replaces);
        if self.starts_again(start.name, text, replaces) {
            self.ways.end();
        } else {
            let (path, running) = (start.name.to_string(), self.running.len());
            self.running.extend((!path.is_empty()).then(|| Running { path, start: self.shell.clone(), shells: self.shells + 1 }));
            self.ends_here(|r| {
                r.forget([true; SLOTS]);
                r.lines(&list);
            });
            self.running.truncate(running);
        }
        if start.reads {
            self.shared = shared;
        }
        (self.shell, self.quiet, self.returns, self.written, self.text_from) = (old, quiet, returns, written, text_from);
    }

    /// A script starts itself: `[ "$LOCKED" ] || LOCKED=1 exec flock -n x.lock "$0"`. sq is already looking at all the ways
    /// that this run can take, when what it starts with is nothing new. `replaces`: with `exec`, how it ends is how the
    /// script ends. Without, sq has to know what the script does about that, and reads it once more.
    fn starts_again(&mut self, path: &str, text: &str, replaces: bool) -> bool {
        if path.is_empty() || !self.running.iter().any(|r| r.path == path) {
            return false;
        }
        let is_known = |r: &&Running| r.path == path && r.start.stands_for(&self.shell, text);
        let known = self.running.iter().filter(is_known).count();
        if known > 1 || (replaces && self.running.last().filter(is_known).is_some()) {
            return true;
        }
        let is_endless = self.running.iter().filter(|r| r.path == path).count() >= MOST_STARTS;
        self.missed |= is_endless;
        is_endless
    }

    /// `shell`: the one it is given to, `bash x.sh`, which reads the options of its first line as a remark.
    fn run_script(&mut self, script: &Script, options_of: &[&str], args: &[&str], shell: Option<Dialect>) {
        let first = script.text.lines().next().filter(|l| shell.is_none() && l.starts_with("#!")).unwrap_or("");
        // `#!/bin/bash -e`, `#!/usr/bin/env -S bash -e`
        let mut first = first.split([' ', '\t', '/']).skip_while(|w| Language::of(w) != Some(Language::Shell));
        // without a first line that names one, the shell that starts it reads it too
        let own = first.next().map(Dialect::of);
        let first: Vec<&str> = first.collect();
        let start = Start {
            dialect: shell.or(own).unwrap_or(self.shell.dialect),
            errexit: errexit(options_of).or(errexit(&first)).unwrap_or(false),
            pipefail: pipefail(options_of).or(pipefail(&first)).unwrap_or(false),
            name: &script.path,
            args,
            ..Start::default()
        };
        let folder = script.path.rsplit_once('/').map_or("", |(folder, _)| folder).to_string();
        let before = std::mem::replace(&mut self.shell.here.script, folder);
        self.process(&script.text, start);
        self.shell.here.script = before;
    }

    /// `$1`, `$2`, …: of a script, or of a function.
    fn arguments(&mut self, args: &[&str]) {
        for number in 1..10 {
            let value = args.get(number - 1).map(|a| a.to_string());
            if value.is_some() || self.shell.vars.contains_key(&number.to_string()) {
                self.put(&number.to_string(), value.filter(|v| !v.contains('$')));
            }
        }
    }

    // --- blocks ---

    fn part(&mut self, part: &Part) {
        match part {
            Part::One(command, skip) => self.command(command, *skip),
            Part::If(tests, rest) => self.if_block(tests, rest),
            Part::While(until, test, body) => self.while_block(*until, test, body),
            Part::For(line, skip, body) => self.for_block(line, *skip, body),
            Part::Case(line, body) => self.case_block(line, body),
            Part::With(command, skip, block) => {
                self.inner(command, false);
                self.redirected(&command.words[*skip..], |r| r.part(block));
            }
        }
    }

    fn test(&mut self, test: &[Step]) {
        let quiet = std::mem::replace(&mut self.quiet, true);
        self.steps(test);
        self.quiet = quiet;
    }

    fn if_block(&mut self, tests: &[(Vec<Step>, Vec<Step>)], rest: &[Step]) {
        let (from, handlers) = (self.actions.len(), self.handlers.len());
        let mut ends: Vec<(Ways, Shell)> = Vec::new();
        for (test, then) in tests {
            self.test(test);
            let (others, shell) = (self.ways.split(true), self.shell.clone());
            self.handlers.push((from..self.actions.len(), Loss::Tested));
            self.condition(|r| r.steps(then));
            ends.push((std::mem::replace(&mut self.ways, others), std::mem::replace(&mut self.shell, shell)));
        }
        if rest.is_empty() {
            self.ways.step(GOOD, |_| false);
        } else {
            self.condition(|r| r.steps(rest));
        }
        for (ways, shell) in ends {
            self.join(ways, &shell);
        }
        self.handlers.truncate(handlers);
    }

    /// Any of its commands can run or not: sq does not see where a branch begins.
    fn case_block(&mut self, line: &Command, body: &[Step]) {
        self.inner(line, false);
        // `case $? in`: the branches say what becomes of it
        let asks = self.asks(&line.words);
        self.ways.step(GOOD, |k| k < asks);
        let from = self.actions.len();
        for list in body.split_inclusive(|s| !matches!(s.then, Then::IfGood | Then::IfBad)) {
            let (ways, shell) = (self.ways.clone(), self.shell.clone());
            self.condition(|r| r.steps(list));
            self.join(ways, &shell);
        }
        self.ways.doubt(from..self.actions.len());
    }

    // --- variables ---

    /// Sets a variable. `None`: to something sq does not know.
    fn put(&mut self, name: &str, value: Option<String>) {
        // `read "list[0]"`
        let name = name.split('[').next().unwrap_or(name);
        if Rc::strong_count(&self.shell.vars) > 1 && !self.spend(self.shell.vars.len() / 4) {
            return;
        }
        if self.shell.vars.len() >= MOST_VALUES && !self.shell.vars.contains_key(name) {
            self.shell.open = true;
            return;
        }
        self.missed |= self.shell.fixed.contains(name);
        let value = value.filter(|_| !self.shell.loose.contains(name));
        self.renumber(name, value.as_deref());
        Rc::make_mut(&mut self.shell.vars).insert(name.to_string(), value);
        if self.shell.exports_all {
            self.export(name);
        }
    }

    /// `export NAME`: from now on the programs it starts see this variable.
    fn export(&mut self, name: &str) {
        if self.shell.exported.get(name) != Some(&true) && self.spend(self.shell.exported.len() / 4) {
            Rc::make_mut(&mut self.shell.exported).insert(name.to_string(), true);
        }
    }

    fn set(&mut self, name: &str, value: &str) {
        let value = self.expand(value);
        let known = !value.contains('$') && value.len() <= LONGEST_VALUE;
        self.put(name, known.then_some(value));
    }

    /// The commands of a script set a variable: does it say later how something ended?
    fn assign(&mut self, name: &str, value: &str, asks: Asks) {
        if (asks > 0 || self.conditions > 0) && !self.shell.tells.contains(name) {
            if !self.spend(self.shell.tells.len() / 4) {
                return;
            }
            Rc::make_mut(&mut self.shell.tells).insert(name.to_string());
        }
        self.watch(name, value);
        let before = (self.written, self.kinds(name));
        self.set(name, value);
        self.keep(name, value, before);
    }

    /// `None`: nothing in here has set it. `Some(None)`: sq does not know what to.
    fn var(&self, name: &str) -> Option<Option<&str>> {
        self.shell.vars.get(name).map(|value| value.as_deref().filter(|value| Self::is_text(value)))
    }

    /// The same for a program that is started here: it only sees what is exported.
    pub fn env(&self, name: &str) -> Option<Option<&str>> {
        let sure = *self.shell.exported.get(name)?;
        self.var(name).map(|value| value.filter(|_| sure))
    }

    pub fn here(&self) -> &Here {
        &self.shell.here
    }

    /// It has read settings that sq does not know.
    pub fn is_open(&self) -> bool {
        self.shell.open
    }

    /// What a command prints that only looks something up: `$(which pg_dump)`, `$(dirname "$0")`.
    fn looked_up(&self, inner: &[Pipeline]) -> Option<String> {
        let value = |word: &str, command: &Command| {
            let word = if word.contains(OUTPUT) { word.replace(OUTPUT, &self.looked_up(&command.inner)?) } else { word.to_string() };
            Some(self.path(&self.expand(&word))).filter(|p| !p.is_empty())
        };
        let last = inner.last().filter(|p| p.commands.len() == 1 && p.commands[0].group.is_empty())?;
        let first = &inner[0].commands[0];
        let words = |c: &'_ Command| c.words.iter().filter(|w| !is_redirection(w) && *w != "--").cloned().collect::<Vec<_>>();
        let (words, before) = (words(&last.commands[0]), words(first));
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        match words[..] {
            // `$(cd "$(dirname "$0")" && pwd)`
            ["pwd", ..] if inner.len() == 2 && before.len() == 2 && before[0] == "cd" => value(&before[1], first),
            _ if inner.len() > 1 => None,
            ["cat"] if !first.input.is_empty() => Some(first.input.trim_end_matches('\n').to_string()),
            ["which", name] | ["command" | "type", "-v" | "-p" | "-P", name] => Some(name.to_string()),
            ["pwd", ..] => Some(self.shell.here.folder.clone()).filter(|f| !f.is_empty()),
            ["readlink", "-f" | "-e", path] | ["realpath", path] => value(path, first),
            ["dirname", path] => value(path, first)?.rsplit_once('/').map(|(folder, _)| folder.to_string()),
            _ => None,
        }
    }

    /// `$NAME`, `${NAME}` and `${NAME:-x}` with the values sq knows.
    fn expand(&self, word: &str) -> String {
        let (mut out, mut rest) = (String::new(), word);
        while let Some(at) = rest.find('$').filter(|_| out.len() < LONGEST_WORD) {
            out.push_str(&rest[..at]);
            rest = &rest[at + 1..];
            let Some((name, more, len)) = variable(rest) else {
                out.push('$');
                if rest.starts_with('{') && enclosed(rest, ['{', '}']).is_none() {
                    // no shell gets past braces without an end
                    break;
                }
                continue;
            };
            let known = match name {
                "HOME" => Some(self.shell.here.home.as_str()),
                "PWD" => Some(self.shell.here.folder.as_str()),
                "BASH_SOURCE" => self.var("0").flatten(),
                _ => self.var(name).flatten(),
            };
            let known = known.filter(|v| !v.is_empty()).and_then(|v| match more {
                // the folder of a path, and the name in it
                "%/*" => v.rsplit_once('/').map(|(folder, _)| folder),
                "##*/" => Some(base(v)),
                "[0]" if name == "BASH_SOURCE" => Some(v),
                "" | "[@]" | "[*]" => Some(v),
                _ => (more.starts_with([':', '-', '?']) && !more.starts_with(":+")).then_some(v),
            });
            let otherwise = more.strip_prefix(":-").or_else(|| more.strip_prefix('-')).filter(|_| self.var(name) != Some(None));
            match (known, otherwise) {
                (Some(value), _) => out.push_str(value),
                // what stands there can have variables too, but only once
                (None, Some(value)) if !value.contains('$') => out.push_str(value),
                _ => {
                    out.push('$');
                    out.push_str(&rest[..len]);
                }
            }
            rest = &rest[len..];
        }
        out + rest
    }

    /// The path that a word means, as far as sq knows; empty: it does not.
    fn path(&self, word: &str) -> String {
        match word.strip_prefix('~') {
            Some(rest) if rest.is_empty() || rest.starts_with('/') => join(&self.shell.here.home, rest),
            _ if word.contains(['$', DOLLAR]) => String::new(),
            _ if word.starts_with('/') => word.to_string(),
            _ => join(&self.shell.here.folder, word),
        }
    }

    /// What is in a file with settings. `None`: sq has not read it.
    pub fn setting(&self, file: &str) -> Option<&'a str> {
        self.server.settings.get(&self.path(file), self.of_account)
    }

    /// A file with `NAME=value` lines.
    fn settings(&mut self, file: &str) {
        let Some(text) = self.setting(file) else {
            self.shell.open = true;
            return self.forget_numbers();
        };
        for command in parse_whole(text).0.iter().flatten() {
            let exports = command.words.first().is_some_and(|w| w == "export");
            for (name, value) in command.words.iter().skip(usize::from(exports)).map_while(|w| assignment(w)) {
                self.set(name, value);
                if exports {
                    self.export(name);
                }
            }
        }
    }

    /// `export $(grep -v '^#' .env | xargs)`, `eval "$(cat .env)"`: what it sets comes out of that file.
    fn settings_from(&mut self, cmd: &Command) {
        const READS: &str = "cat grep egrep sed awk xargs tr sort";
        // these only say where they can be reached
        const AGENTS: &str = "ssh-agent gpg-agent keychain";
        let first = cmd.inner.first().and_then(|p| p.commands.first());
        let Some((name, args)) = first.and_then(|c| c.program()).map(|(name, args)| (base(name), args)) else {
            return;
        };
        if is_one_of(AGENTS, name) {
            return;
        }
        let input = first.and_then(|c| c.words.iter().find_map(|w| w.strip_prefix('<')));
        let file = input.or(args.iter().rfind(|a| !a.starts_with('-')).copied()).filter(|_| is_one_of(READS, name));
        let all = std::mem::replace(&mut self.shell.exports_all, true);
        match file.map(|f| self.expand(f)) {
            Some(file) => self.settings(&file),
            None => {
                self.shell.open = true;
                self.forget_numbers();
            }
        }
        self.shell.exports_all = all;
    }

    // --- one command ---

    fn spend(&mut self, cost: usize) -> bool {
        let enough = cost <= self.left;
        self.left = if enough { self.left - cost } else { 0 };
        self.missed |= !enough;
        enough
    }

    /// The next command can end like this. `asks`: that hangs on how the ones before it did.
    fn ends(&mut self, ends: u8, asks: Asks) {
        self.spend(self.actions.len() / 64);
        let handlers = &self.handlers;
        // a program behind `||`: whether it ends well is up to it
        self.ways.step(ends, |k| ends == EITHER && (k < asks || handlers.iter().any(|(actions, _)| actions.contains(&k))));
    }

    /// The next command can fail, and that says nothing about the ones before it.
    fn either(&mut self) {
        self.spend(self.actions.len() / 64);
        self.ways.step(EITHER, |_| false);
    }

    /// Does it look at how something ended, or at the file that came out of it?
    fn asks(&self, words: &[String]) -> Asks {
        const ABOUT_FILES: &str = "-s -f -e -lt -le -gt -ge";
        let result = |w: &String| w.contains("$?") || w.to_ascii_uppercase().contains("PIPESTATUS");
        let tells = |name: &str| self.shell.tells.contains(name);
        let told = |w: &String| !self.shell.tells.is_empty() && (variables(w).any(tells) || (w.contains("((") && names_in(w).any(tells)));
        let first = words.iter().find(|w| assignment(w).is_none()).map_or("", String::as_str);
        let test = matches!(first, "[" | "[[" | "test");
        // `grep -q "dump complete" x.sql`: the last line of a dump
        let searches = matches!(first, "grep" | "egrep" | "fgrep" | "zgrep");
        let last_line = |w: &String| searches && w.to_ascii_lowercase().contains("complet");
        if words.iter().any(|w| result(w) || told(w) || last_line(w) || (test && is_one_of(ABOUT_FILES, w))) {
            return Asks::MAX;
        }
        // the shell around these commands knew nothing about them yet
        if self.has_result(words) { self.text_from } else { 0 }
    }

    /// `bash -c "a; exit $?"`: has another shell put in how something had ended?
    fn has_result(&self, words: &[String]) -> bool {
        let is_result = |name: &str| name == "?" || self.shell.tells.contains(name);
        words.iter().any(|w| w.contains(FILLED_IN) && w.split(FILLED_IN).skip(1).step_by(2).any(is_result))
    }

    /// Does this command ask for that?
    fn is_too_early(&self, words: &[String]) -> bool {
        let first = words.first().map_or("", String::as_str);
        let asks = matches!(first, "exit" | "return" | "[" | "[[" | "test") || first.starts_with("((") || assignment(first).is_some();
        asks && self.has_result(words)
    }

    /// `$( … )` in the words of a command. `result`: the command ends the way it does.
    fn inner(&mut self, cmd: &Command, result: bool) {
        self.calculate(cmd);
        if cmd.inner.is_empty() {
            return;
        }
        let from = self.actions.len();
        let (quiet, output) = (std::mem::take(&mut self.quiet), std::mem::replace(&mut self.output, Output::Kept));
        // `${x:-$(a)}` only runs that when `x` is empty
        let in_braces = |w: &String| w.split("${").skip(1).any(|rest| rest.split('}').next().is_some_and(|name| name.contains(OUTPUT)));
        let without = cmd.words.iter().any(in_braces).then(|| (self.ways.clone(), self.shell.clone()));
        self.apart(|r| {
            // bash switches it off in there
            r.shell.errexit = false;
            r.nested(&cmd.inner);
        });
        if let Some((mut ways, shell)) = without {
            ways.step(GOOD, |_| false);
            self.join(ways, &shell);
        }
        (self.quiet, self.output) = (quiet, output);
        if !result {
            self.ways.doubt(from..self.actions.len());
        }
    }

    fn command(&mut self, cmd: &Command, skip: usize) {
        let words = cmd.words.get(skip..).unwrap_or_default();
        if !self.spend(1 + size(&cmd.group) + words.iter().map(|w| 1 + w.len() / 32).sum::<usize>()) {
            return;
        }
        if !cmd.function.is_empty() {
            // `f() { a; } > x`: a call of it can fail before `a` runs
            self.missed |= opens_file(words);
            if Rc::strong_count(&self.shell.functions) == 1 || self.spend(self.shell.functions.len()) {
                if self.ways.left(Door::Shell) && self.shell.functions.contains_key(&cmd.function) && self.exit_decides() {
                    // who has left already ran the one that had this name before
                    self.shell.at_exit.push("exit 0".to_string());
                }
                let exported = self.shell.exports_all;
                let function = Function { body: Rc::new(cmd.group.clone()), subshell: cmd.subshell, sure: true, exported };
                Rc::make_mut(&mut self.shell.functions).insert(cmd.function.clone(), function);
            }
            return self.ends(GOOD, 0);
        }
        if self.dialect() != Dialect::Bash
            && let Some((name, ends)) = only_bash(words)
        {
            match ends.filter(|_| self.dialect() == Dialect::Dash) {
                Some(ends) => {
                    self.foreign.get_or_insert(name);
                    self.inner(cmd, false);
                    return self.ends(ends, 0);
                }
                None => self.missed = true,
            }
        }
        self.set_inside(cmd);
        if self.compares(words) {
            return;
        }
        // `coproc a`: nobody waits for it, and nobody hears how it ends
        self.missed |= words.first().is_some_and(|w| w == "coproc");
        let only_sets = words.iter().all(|w| sets(w).is_some());
        self.inner(cmd, only_sets);
        if !cmd.group.is_empty() {
            self.redirected(words, |r| if cmd.subshell { r.apart(|r| r.nested(&cmd.group)) } else { r.nested(&cmd.group) });
        }
        let found = Some(&cmd.inner).filter(|i| !i.is_empty()).and_then(|inner| self.looked_up(inner));
        let mut told = Command::default();
        let takes_value = only_sets || words.first().is_some_and(|w| is_one_of(DECLARES, w));
        for word in words.iter().filter(|w| !is_redirection(w)) {
            let dated = takes_value.then_some(word).and_then(|word| Self::with_date(word, &cmd.inner));
            let value = dated.unwrap_or_else(|| self.expand(&found.as_ref().map_or(word.clone(), |name| word.replace(OUTPUT, name))));
            // (below, it is asked again and again whether a program has come by now)
            let again = if is_variable(word) { told.words.len() / 16 } else { 0 };
            if !self.spend(value.len() / 64 + again) {
                return;
            }
            // `$DUMP | gzip` with `DUMP="docker exec shop-db-1 pg_dumpall"`, and `"${DUMP[@]}"` with `DUMP=(docker exec …)`
            let several = is_variable(word) && value.contains(' ') && (value.starts_with('-') || told.program().is_none());
            if several {
                told.words.extend(value.split_whitespace().map(String::from));
            } else {
                told.words.push(value);
            }
        }
        let asks = self.asks(words);
        match told.words.first() {
            Some(numbers) if numbers.starts_with("((") => return self.count(numbers, asks),
            Some(word) if word == "export" => {
                let args: Vec<&str> = told.words[1..].iter().map(String::as_str).collect();
                self.declare(cmd, "export", &args, asks);
                return self.either();
            }
            _ => {}
        }
        let apart = told.taken_apart();
        // `sudo() { "$@"; }`: sq does not follow what that does with the rest
        self.missed |= !self.shell.functions.is_empty() && apart.starters().any(|w| self.shell.functions.contains_key(w));
        let Some((program, args)) = apart.program.as_ref().filter(|_| !only_sets) else {
            // (`env A=1` sets nothing here)
            let is_own = apart.names(self.dialect() != Dialect::Dash).0 > Names::Files;
            for (name, value) in told.words.iter().filter(|_| is_own).filter_map(|w| sets(w)) {
                self.assign(name, value, asks);
            }
            // `failed=1 exec > x`: dash sets it too
            let stays = !is_own && self.dialect() != Dialect::Bash;
            for (name, _) in told.words.iter().filter(|_| stays).filter_map(|w| sets(w)) {
                self.put(name, None);
            }
            // a group, and `x=$(a)`, have ended already
            if cmd.group.is_empty() && (cmd.inner.is_empty() || !only_sets) {
                // `flock -n 9`, `exec 9> x.lock`, `> x.log`
                let can_fail = apart.starters().next().is_some() || opens_file(words);
                if can_fail { self.either() } else { self.ends(GOOD, 0) }
            }
            if let Some(shared) = self.shared.as_mut().filter(|_| Self::has_input(cmd) && apart.starters().any(|w| w == "exec")) {
                // the next commands come from somewhere else
                shared.read = true;
            }
            return;
        };
        // `PGHOST=db1 pg_dumpall`, `sudo PGHOST=db1 pg_dumpall`: only for this one
        let own: Vec<&str> = apart.front.iter().filter_map(|w| assignment(w)).map(|(name, _)| name).collect();
        type Before = (Option<Option<String>>, Option<bool>);
        let before = |name: &&str| (self.shell.vars.get(*name).cloned(), self.shell.exported.get(*name).copied());
        let before: Vec<Before> = own.iter().map(before).collect();
        let mut drops = apart.drops().peekable();
        let kept = drops.peek().is_some().then(|| (self.shell.exported.clone(), self.shell.functions.clone()));
        for (at, word) in apart.front.iter().enumerate() {
            if let Some((name, value)) = assignment(word) {
                self.set(name, value);
                self.export(name);
            } else if let Some((_, passes)) = drops.next_if(|(place, _)| *place == at) {
                self.pass(passes);
            }
        }
        let replaces = apart.front.iter().find(|w| assignment(w).is_none()) == Some(&"exec");
        self.replaces = replaces && !apart.is_detached() && self.running.last().is_some_and(|r| r.shells == self.shells);
        self.with_input(Self::has_input(cmd), |r| {
            if apart.is_detached() {
                let from = r.actions.len();
                r.apart(|r| r.start(cmd, words, &apart, program, args, asks));
                r.ways.doubt(from..r.actions.len());
                r.either();
            } else {
                r.start(cmd, words, &apart, program, args, asks);
            }
        });
        let is_special = apart.starters().next().map_or(is_one_of(SPECIAL, program), |w| matches!(w, "export" | "exec"));
        let stays = is_special && self.dialect() != Dialect::Bash;
        for (name, (value, exported)) in own.iter().zip(before) {
            match value {
                _ if stays => self.put(name, None),
                Some(value) => self.put(name, value),
                None => _ = Rc::make_mut(&mut self.shell.vars).remove(*name),
            }
            match exported {
                Some(true) => {}
                Some(sure) => _ = Rc::make_mut(&mut self.shell.exported).insert(name.to_string(), sure),
                None => _ = Rc::make_mut(&mut self.shell.exported).remove(*name),
            }
        }
        if let Some(kept) = kept {
            (self.shell.exported, self.shell.functions) = kept;
        }
        self.replaces = false;
        if replaces {
            // it takes the place of the shell
            self.ways.out(Door::Shell);
        }
    }

    /// What a program behind `sudo` or `env -i` still sees of this shell.
    fn pass(&mut self, passes: Passes) {
        if !self.spend(self.shell.exported.len() / 4) {
            return;
        }
        if let Passes::AllBut(names) = passes {
            let exported = Rc::make_mut(&mut self.shell.exported);
            names.iter().for_each(|name| _ = exported.remove(*name));
            return;
        }
        self.shell.functions = Rc::default();
        if let Passes::Only(names) = passes {
            let passed = names.iter().filter_map(|name| Some((name.to_string(), *self.shell.exported.get(*name)?)));
            self.shell.exported = Rc::new(passed.collect());
        }
    }

    /// `apart`: with what stands in front of the program, `sudo -u postgres`. `raw`: all of it, as it was written.
    fn start(&mut self, cmd: &Command, raw: &[String], apart: &Apart, program: &str, args: &[&str], asks: Asks) {
        let dialect = self.dialect();
        let is_own = is_one_of(OF_SHELL, program);
        let (names, needs_time) = apart.names(dialect != Dialect::Dash);
        let open = names != apart.names(dialect == Dialect::Bash).0 && (is_own || self.shell.functions.contains_key(program));
        self.missed |= open || (dialect == Dialect::Either && is_one_of(OF_BASH, program));
        if let Some(function) = self.shell.functions.get(program).filter(|_| names == Names::Functions).cloned() {
            return self.redirected(raw, |r| r.call(&function, args));
        }
        let unknown = dialect == Dialect::Dash && is_one_of(OF_BASH, program);
        if unknown || names == Names::Nothing || (is_own && names == Names::Files) {
            return self.ends(BAD, 0);
        }
        if needs_time {
            // without that program, the one behind it does not run either
            let mut without = self.ways.clone();
            without.step(BAD, |_| false);
            self.start_program(cmd, raw, apart, program, args, asks);
            return self.ways.join(without);
        }
        self.start_program(cmd, raw, apart, program, args, asks);
    }

    fn start_program(&mut self, cmd: &Command, raw: &[String], apart: &Apart, program: &str, args: &[&str], asks: Asks) {
        let name = base(program);
        if program != name && is_one_of(OF_SHELL, name) {
            // `/opt/x/set`
            return self.other(cmd, &apart.front, program, args, asks);
        }
        self.may_read(name, args, false);
        let looks_up = |w: &[&String]| w[0] == "command" && matches!(w[1].as_str(), "-v" | "-V");
        let raw_words: Vec<&String> = raw.iter().collect();
        // only the data of a database counts: anything else is copied all the time
        let of_redis = |a: &&str| a.contains(".rdb") || a.contains("appendonly");
        let from_container = is_one_of(DOCKER, name) && args.first().is_some_and(|a| *a == "cp") && args.iter().any(of_redis);
        if name == CP || from_container {
            let copied = self.copy(CP, &args[usize::from(from_container)..], &[&[program], args].concat());
            return if let Some(action) = copied { self.act(action, true) } else { self.ends(EITHER, asks) };
        }
        let ends = match name {
            "exit" | "return" | "break" | "continue" => {
                let code = raw.iter().skip_while(|w| *w != name).skip(1).find(|w| !is_redirection(w));
                if code.is_some_and(|code| self.recalls(code)) {
                    return self.leave(name, None, 0);
                }
                return self.leave(name, args.first().copied(), asks);
            }
            "false" => BAD,
            "cd" | "pushd" => {
                self.shell.here.folder = self.path(args.iter().find(|a| !a.starts_with('-')).unwrap_or(&"~"));
                EITHER
            }
            "set" => {
                if switch(args, 'n', "noexec") == Some(true) {
                    // from here on, the shell only reads
                    return self.leave("exit", Some("0"), 0);
                }
                let shell = &mut self.shell;
                shell.errexit = errexit(args).unwrap_or(shell.errexit);
                shell.pipefail = pipefail(args).unwrap_or(shell.pipefail);
                shell.exports_all = switch(args, 'a', "allexport").unwrap_or(shell.exports_all);
                shell.errtrace = switch(args, 'E', "errtrace").map_or(shell.errtrace, |on| [on; 2]);
                return self.either();
            }
            "let" => return self.count(&args.join(" "), asks),
            "trap" => return self.trap(raw),
            "local" | "declare" | "readonly" | "typeset" => {
                self.declare(cmd, name, args, asks);
                return self.either();
            }
            "shift" => {
                (1..10).for_each(|n: usize| self.put(&n.to_string(), None));
                return self.either();
            }
            "unset" if args.first() == Some(&"-f") => {
                if self.spend(self.shell.functions.len()) {
                    args.iter().for_each(|name| _ = Rc::make_mut(&mut self.shell.functions).remove(*name));
                }
                return self.either();
            }
            "read" | "mapfile" | "readarray" | "getopts" | "unset" => {
                for a in args.iter().filter(|a| !a.starts_with('-')) {
                    self.put(a, None);
                    if a.starts_with('$') {
                        self.forget_numbers();
                    }
                    if name == "unset" && self.shell.functions.contains_key(*a) && self.spend(self.shell.functions.len()) {
                        // where there is no such variable, bash takes the function away
                        Rc::make_mut(&mut self.shell.functions).entry(a.to_string()).and_modify(|f| f.sure = false);
                    }
                }
                EITHER
            }
            "eval" => {
                if args.iter().any(|a| a.contains(OUTPUT)) {
                    self.settings_from(cmd);
                }
                let list = self.parse(&handed_on(&args.join(" ")));
                if list.iter().flatten().any(|c| c.words.first().is_some_and(|w| w.starts_with('$'))) {
                    // `eval "$name=0"`
                    self.forget_numbers();
                }
                let before = std::mem::replace(&mut self.text_from, self.actions.len());
                self.lines(&list);
                self.text_from = before;
                return;
            }
            "alias" | "enable" if name == "enable" || self.dialect() != Dialect::Bash => {
                // a word can stand for something else now
                self.missed = true;
                return self.either();
            }
            "." | "source" if args.first().is_some_and(|a| a.contains(OUTPUT)) => {
                self.settings_from(cmd);
                EITHER
            }
            "." | "source" => return self.source(args, asks),
            _ if is_one_of(TALKERS, name) || raw_words.windows(2).any(looks_up) => {
                let mentioned = words_in(raw).into_iter().filter_map(|w| tool_of(&w, At::Other)).map(|(name, ..)| *name);
                self.seen.extend(mentioned.collect::<Vec<_>>());
                match (name, args) {
                    ("printf", ["-v", variable, ..]) => {
                        self.put(variable, None);
                        self.forget([variable.starts_with('$'); SLOTS]);
                    }
                    ("wait", args) => args.windows(2).filter(|w| w[0] == "-p").for_each(|w| self.put(w[1], None)),
                    // both change what the next words mean
                    ("hash", ["-p", ..]) => self.missed = true,
                    ("shopt", args) => self.missed |= args.iter().any(|a| matches!(*a, "lastpipe" | "expand_aliases")),
                    _ => {}
                }
                let by_shell = program == name && apart.names(self.dialect() != Dialect::Dash).0 >= Names::Builtins;
                let bash = self.dialect() == Dialect::Bash;
                // `echo a >&-`
                let silent = matches!(name, "echo" | "printf") && raw.iter().any(|w| matches!(w.as_str(), ">&-" | "1>&-"));
                let fails = silent || (name == "printf" && !takes_anything(args, bash));
                if is_one_of(SURE, name) && by_shell && !fails && !opens_file(raw) {
                    GOOD
                } else if is_one_of(SURE, name) || is_one_of(HARMLESS, name) {
                    return self.either();
                } else {
                    EITHER
                }
            }
            _ => return self.other(cmd, &apart.front, program, args, asks),
        };
        self.ends(ends, asks);
    }

    /// `exit 1`, `return $rc`, `break`
    fn leave(&mut self, name: &str, code: Option<&str>, asks: Asks) {
        if name == "return" && !self.returns {
            match self.dialect() {
                // "can only `return' from a function or sourced script", and it goes on
                Dialect::Bash => return self.ends(BAD, 0),
                // the end of the script
                Dialect::Dash => {}
                Dialect::Either => self.missed = true,
            }
        }
        let door = match name {
            "exit" => Door::Shell,
            "return" => Door::Function,
            "break" => Door::Loop,
            _ => Door::Round,
        };
        if matches!(door, Door::Loop | Door::Round) {
            // out of several loops at once
            self.missed |= code.is_some_and(|c| c != "1");
            self.ends(GOOD, 0);
        } else {
            match code {
                // it ends the way the command before it did
                None | Some("$?") => {}
                Some(code) if code.contains(FILLED_IN) => self.ways.step(EITHER, |k| k < self.text_from),
                Some(code) => match code.parse::<u32>() {
                    Ok(number) if asks == 0 => self.ends(if number % 256 == 0 { GOOD } else { BAD }, 0),
                    _ => self.ways.step(EITHER, |_| true),
                },
            }
        }
        self.go_out(door);
    }

    /// The ways that got here leave through this door, and go on behind it with this shell.
    fn go_out(&mut self, door: Door) {
        self.ways.out(door);
        if door != Door::Shell {
            let shell = self.shell.clone();
            if let Some(others) = self.waiting[door as usize].take() {
                self.meet(&others);
            }
            self.waiting[door as usize] = Some(std::mem::replace(&mut self.shell, shell));
        }
    }

    /// `export NAME=value`, `local x`, `export -f name`
    fn declare(&mut self, cmd: &Command, how: &str, args: &[&str], asks: Asks) {
        let option = |letter: char| args.iter().take_while(|a| a.starts_with(['-', '+'])).any(|a| a.contains(letter));
        let (functions, exports) = (option('f'), if how == "export" { !option('n') } else { option('x') && !args.contains(&"+x") });
        let local = matches!(how, "local" | "declare" | "typeset") && !option('g');
        // (what is fixed for one function only is forgotten with it)
        let fixes = how == "readonly" || (how != "export" && how != "local" && option('r') && !self.returns);
        // `declare -n a=b`: another name for a variable
        self.missed |= how != "export" && option('n');
        for a in args.iter().filter(|a| !a.starts_with(['-', '+'])) {
            let (name, value) = assignment(a).map_or((*a, None), |(name, value)| (name, Some(value)));
            if functions {
                if let Some(function) = Rc::make_mut(&mut self.shell.functions).get_mut(name) {
                    function.exported |= exports;
                }
                continue;
            }
            if local {
                self.locals.push((name.to_string(), self.shell.vars.get(name).cloned()));
            }
            match value {
                Some(value) => self.assign(name, value, asks),
                None if name.contains(OUTPUT) => self.settings_from(cmd),
                // `export "$name=$value"`
                None if name.starts_with('$') => self.forget_numbers(),
                None => {}
            }
            if fixes && !self.locals.iter().any(|(local, _)| local == name) && self.spend(self.shell.fixed.len() / 4) {
                Rc::make_mut(&mut self.shell.fixed).insert(name.to_string());
            }
            if exports && names_in(name).next() == Some(name) {
                self.export(name);
            } else if (how == "export" || args.contains(&"+x")) && self.shell.exported.contains_key(name) {
                Rc::make_mut(&mut self.shell.exported).remove(name);
            }
        }
    }

    /// `trap 'rm -f "$LOCK"' EXIT`
    fn trap(&mut self, raw: &[String]) {
        let words: Vec<&String> = raw.iter().skip_while(|w| *w != "trap").skip(1).filter(|w| *w != "--" && !is_redirection(w)).collect();
        let Some((code, mut signals)) = words.split_first() else {
            return self.ends(GOOD, 0);
        };
        let mut goes_on = true;
        let of_bash = |s: &&String| matches!(s.as_str(), "ERR" | "DEBUG" | "RETURN") || s.starts_with("SIG");
        if let Some(at) = signals.iter().position(of_bash).filter(|_| self.dialect() != Dialect::Bash) {
            // dash stops there, and what stands behind it is not done either
            self.missed |= self.dialect() == Dialect::Either;
            self.foreign.get_or_insert(if signals[at].starts_with("SIG") { "SIGTERM in trap" } else { "trap … ERR" });
            if self.dialect() == Dialect::Dash {
                (signals, goes_on) = (&signals[..at], false);
            }
        }
        let is = |names: &[&str]| signals.iter().any(|s| names.contains(&s.as_str()));
        if is(&["ERR"]) {
            self.shell.on_error = match code.as_str() {
                "-" | "" => OnError::Nothing,
                code => OnError::Code(Rc::new(self.parse(&handed_on(code)))),
            };
        }
        // these run in front of every command
        self.missed |= is(&["DEBUG", "RETURN"]);
        if signals.iter().any(|s| !matches!(s.as_str(), "EXIT" | "0")) {
            let list = self.parse(&handed_on(code));
            self.loosen(&list);
        }
        if is(&["EXIT", "0"]) {
            if !self.ways.left(Door::Shell) {
                self.shell.at_exit.clear();
            }
            // who has left before this one ran the other
            self.shell.at_exit.extend(Some(handed_on(code)).filter(|c| c != "-"));
        }
        if goes_on { self.either() } else { self.ends(BAD, 0) }
    }

    /// A signal can run these commands at any time. The variables that they set have no value to rely on, unless the shell ends
    /// there.
    fn loosen(&mut self, list: &[Pipeline]) {
        const SETTERS: &str = "read let unset getopts printf mapfile readarray export declare typeset local readonly";
        let mut names: Vec<String> = Vec::new();
        let all = self.reaches(list);
        for c in &all {
            let takes_names = c.words.first().is_some_and(|w| is_one_of(SETTERS, w) || w.starts_with("(("));
            for w in &c.words {
                names.extend(sets(w).map(|(name, _)| name.to_string()));
                names.extend(names_in(w).filter(|_| takes_names).map(String::from));
            }
        }
        let cost = all.len() + self.shell.loose.len() / 4;
        if self.spend(cost) && !names.is_empty() && !self.has_exit(list) {
            Rc::make_mut(&mut self.shell.loose).extend(names);
            self.forget_loose();
        }
    }

    fn call(&mut self, function: &Function, args: &[&str]) {
        let around = (!function.sure).then(|| (self.ways.clone(), self.shell.clone()));
        let numbers = |shell: &Shell| (1..10).map(|n: usize| shell.vars.get(&n.to_string()).cloned()).collect::<Vec<_>>();
        let before = numbers(&self.shell);
        if args != ["$@"] {
            self.arguments(args);
        }
        let locals = std::mem::take(&mut self.locals);
        let (inner, [some, all]) = (self.shell.inner_error(), self.shell.errtrace);
        let on_error = std::mem::replace(&mut self.shell.on_error, inner);
        let returns = std::mem::replace(&mut self.returns, true);
        self.with_doors(&[Door::Function], |r| {
            if function.subshell {
                r.apart(|r| r.nested(&function.body));
            } else {
                r.nested(&function.body);
            }
        });
        self.returns = returns;
        if some && !all {
            self.shell.on_error.meet(&on_error);
        } else if !some && matches!(self.shell.on_error, OnError::Nothing) {
            // it is back, unless the function has set another one
            self.shell.on_error = on_error;
        }
        for (name, value) in std::mem::replace(&mut self.locals, locals).into_iter().rev() {
            // the number behind that name is another one again
            self.renumber(&name, None);
            match value {
                Some(value) => self.put(&name, value),
                None => _ = Rc::make_mut(&mut self.shell.vars).remove(&name),
            }
        }
        for (number, value) in before.into_iter().enumerate() {
            let name = (number + 1).to_string();
            if self.shell.vars.contains_key(&name) || value.is_some() {
                self.put(&name, value.flatten());
            }
        }
        if let Some((mut ways, shell)) = around {
            // the same name can stand for something else
            ways.step(EITHER, |_| true);
            self.join(ways, &shell);
        }
    }

    /// `. file`: what it sets stays.
    fn source(&mut self, args: &[&str], asks: Asks) {
        let Some(file) = args.first() else {
            return self.ends(EITHER, asks);
        };
        let Some(script) = self.known_script(file).filter(|s| is_shell_script(s)) else {
            self.settings(file);
            return self.ends(EITHER, asks);
        };
        if self.spend(script.text.len() / 32) {
            let list = self.parse(&script.text);
            let returns = std::mem::replace(&mut self.returns, true);
            self.with_doors(&[Door::Function], |r| r.lines(&list));
            self.returns = returns;
        }
    }

    /// A program, or a script.
    fn other(&mut self, cmd: &Command, front: &[&str], program: &str, args: &[&str], asks: Asks) {
        let from = self.actions.len();
        self.calls_anything |= program.contains('$');
        let all: Vec<&str> = [&[program], args].concat();
        let before = self.ways.clone();
        let (followed, rest) = self.other_shells(base(program), &all, cmd);
        self.backups(&cmd.words, &all[..rest]);
        if !followed {
            self.may_read(base(program), args, true);
        }
        if !followed && self.actions.len() == from {
            self.ends(EITHER, asks);
        }
        // `flock -E 0 x.lock`: as long as the lock is taken nothing runs, and all is well
        let no_failure = |w: &[&str]| matches!(w[0], "-E" | "--conflict-exit-code") && w[1] == "0";
        if front.windows(2).any(no_failure) || front.contains(&"--conflict-exit-code=0") {
            let mut past = before;
            past.step(GOOD, |_| false);
            self.ways.join(past);
        }
    }

    /// Commands and scripts that another shell gets: `sh -c '…'`, `su postgres -c '…'`, `ssh db1 '…'`, `/opt/dump.sh`.
    /// Has sq followed them? And the number of words in front of them.
    fn other_shells(&mut self, name: &str, all: &[&str], cmd: &Command) -> (bool, usize) {
        let args = &all[1..];
        let mut start = Start::default();
        let shell = all.iter().position(|w| Language::of(w) == Some(Language::Shell));
        let (text, at) = if name == "ssh" {
            (ssh_host(args).map(|at| args[at + 1..].join(" ")).filter(|t| !t.is_empty()), 0)
        } else if matches!(name, "su" | "runuser" | "sg") {
            // (`su -lc '…' postgres`)
            let gives_code = |a: &&str| *a == "--command" || (a.starts_with('-') && !a.starts_with("--") && a.ends_with('c'));
            let code = args.iter().position(gives_code).and_then(|at| args.get(at + 1));
            (code.map(|c| c.to_string()).or_else(|| args.iter().find_map(|a| a.strip_prefix("--command=")).map(String::from)), 0)
        } else if let Some(at) = shell {
            let given = &all[at + 1..];
            if switch(given, 'n', "noexec") == Some(true) {
                // `bash -n x.sh` only looks whether bash can read it
                return (false, at);
            }
            (start.errexit, start.pipefail) = (errexit(given).unwrap_or(false), pipefail(given).unwrap_or(false));
            (Language::Shell.code(given).map(String::from), at)
        } else {
            (None, 0)
        };
        let reads_input = text.is_none()
            && match shell {
                Some(at) => Language::Shell.runs_input(&all[at + 1..]) && hands_on_input(&all[..at]),
                None if name == "ssh" => !ssh_has(args, "nf"),
                None => matches!(name, "su" | "runuser") && args.iter().filter(|a| !a.starts_with('-')).count() < 2,
            };
        start.reads = text.is_none();
        if let Some(text) = text.map(|text| handed_on(&text)).or_else(|| self.input(cmd).filter(|_| reads_input)) {
            // `su -`, `su -l`, `runuser --login`
            let login = |w: &&str| *w == "-" || *w == "--login" || (w.starts_with('-') && !w.starts_with("--") && w.contains('l'));
            start.fresh = match name {
                "su" | "runuser" => args.iter().take_while(|a| **a != "-c").any(login),
                _ => is_one_of(ELSEWHERE, name) || all[..at].iter().any(|w| is_one_of(ELSEWHERE, base(w))),
            };
            let given = shell.map(|at| Dialect::of(all[at]));
            start.dialect = match name {
                // the shell that this account logs in with
                "ssh" => Dialect::Either,
                // `sudo -s`: the same, or `$SHELL`
                "bash" if args == ["-s"] => Dialect::Either,
                "su" | "runuser" if args.iter().any(|a| matches!(*a, "postgres" | "root")) => given.unwrap_or(Dialect::Bash),
                "su" | "runuser" => given.unwrap_or(Dialect::Either),
                "sg" => Dialect::Dash,
                // the `sh` of an image can be any
                _ if start.fresh || self.project.is_some() || !self.around.is_empty() => {
                    given.filter(|d| *d == Dialect::Bash).unwrap_or(Dialect::Either)
                }
                _ => given.unwrap_or_default(),
            };
            let (around, away, output) = (self.around.len(), self.away, self.output);
            self.around.extend(all[..at].iter().map(|w| w.to_string()));
            self.away |= name == "ssh";
            if output == Output::Packed {
                // that happens outside
                self.output = Output::Kept;
            }
            let from = self.actions.len();
            // `ssh` itself reads what its commands get
            self.with_input(name == "ssh" || Self::is_cut_off(&all[..at]), |r| r.process(&text, start));
            // the container is gone, the account is locked, the other machine does not answer
            self.ways.may_fail();
            if !passes_on(&self.around[around..]) || (name == "ssh" && ssh_has(args, "f")) {
                self.ways.doubt(from..self.actions.len());
            }
            (self.away, self.output) = (away, output);
            self.around.truncate(around);
            return (true, at);
        }
        if is_one_of(ELSEWHERE, name) {
            return (false, all.len());
        }
        let known = |word: &str, first: bool| self.known_script(word).filter(|s| first || s.path == word);
        let script = match shell {
            Some(at) => Language::Shell.script(&all[at + 1..]).and_then(|s| self.known_script(s)),
            None => all.iter().enumerate().find_map(|(i, w)| known(w, i == 0)),
        };
        let Some(script) = script else {
            // `cat x | bash`, `bash "$1"`: only a run knows what that is
            let named = shell.and_then(|at| Language::Shell.script(&all[at + 1..]));
            self.calls_anything |= !self.away && ((shell.is_some() && reads_input) || named.is_some_and(|s| s.contains('$')));
            return (false, all.len());
        };
        if !is_shell_script(script) {
            // only the names of the programs in it can be told
            for word in words(&script.text) {
                if let Some(action) = self.mentioned(word) {
                    self.act(action, false);
                }
            }
            return (false, all.len());
        }
        let at = all.iter().position(|w| base(w) == base(&script.path)).unwrap_or(0);
        let given = shell.map_or(&all[..0], |shell| &all[shell + 1..at.max(shell + 1)]);
        let given: Vec<&str> = given.to_vec();
        let from = self.actions.len();
        self.run_script(script, &given, &all[at + 1..], shell.map(|at| Dialect::of(all[at])));
        self.ways.may_fail();
        if shell.is_none() && at > 0 {
            // `cronic /opt/dump.sh`: what becomes of the result is up to that program
            self.ways.doubt(from..self.actions.len());
        }
        (true, all.len())
    }

    /// An action for a word in a text that sq can't follow.
    fn mentioned(&self, word: &str) -> Option<Action> {
        let (name, ..) = tool_of(word, At::Other).filter(|(name, ..)| !matches!(*name, TAR | RSYNC | RCLONE | CP))?;
        let known = self.actions.iter().any(|a| a.tool == Some(name));
        (!known).then(|| Action { tool: Some(name), skips: true, ..Action::default() })
    }

    /// The script behind a name; of several with the same one, the one in this place.
    fn known_script(&self, name: &str) -> Option<&'a Script> {
        let known = self.scripts.get(base(name))?;
        let path = if name.starts_with('/') { name.to_string() } else { join(&self.shell.here.folder, name) };
        known.iter().find(|s| s.path == path).or(known.first()).copied()
    }

    /// The backup programs among the words of a command: `docker exec db pg_dump …`, `nice restic backup …`.
    fn backups(&mut self, raw: &[String], all: &[&str]) {
        let mut found: Vec<&str> = Vec::new();
        let in_container = self.project.is_some() || all.first().is_some_and(|w| is_one_of(ELSEWHERE, base(w)));
        for (at, word) in all.iter().enumerate() {
            let place = if at == 0 {
                At::Start
            } else if in_container {
                At::Container
            } else {
                At::Other
            };
            let Some((tool, kinds, _)) = tool_of(word, place).filter(|(tool, ..)| !found.contains(tool) && *tool != CP) else {
                continue;
            };
            found.push(tool);
            self.seen.push(tool);
            let args = &all[at + 1..];
            if !is_backup(tool, args) {
                continue;
            }
            let output = Output::redirected(raw).unwrap_or(self.output);
            let action = if kinds.is_empty() { self.copy(tool, args, all) } else { Some(self.dump(tool, kinds, &all[..at], args, output)) };
            if let Some(action) = action {
                self.act(action, at == 0 || passes_on(&all[..at]));
            }
        }
    }

    /// `sure`: it runs when its command does, and the command ends the way it does.
    fn act(&mut self, action: Action, sure: bool) {
        if self.actions.len() >= MOST_ACTIONS {
            self.missed = true;
            return self.ends(EITHER, 0);
        }
        let handlers = &self.handlers;
        self.ways.act(self.actions.len(), sure, |k| handlers.iter().any(|(actions, _)| actions.contains(&k)));
        self.actions.push(action);
        self.losses.push(None);
    }
}

/// Do these words in front of a command end the way it does? `docker exec -d` does not wait for it.
fn passes_on<T: AsRef<str>>(front: &[T]) -> bool {
    let detached =
        |w: &str| w == "--detach" || w.strip_prefix('-').is_some_and(|o| o.contains('d') && o.chars().all(|c| "itdP".contains(c)));
    front.first().is_none_or(|w| is_one_of(PASS_ON, base(w.as_ref()))) && !front.iter().any(|w| detached(w.as_ref()))
}

/// The words in the words of a command: `echo "pg_dump failed"`. One with several lines can be the rest of a text whose
/// quotes sq did not understand.
fn words_in(words: &[String]) -> Vec<String> {
    let lines = words.iter().filter(|w| !w.contains('\n'));
    lines.flat_map(|w| w.split(|c: char| c.is_whitespace() || ":,.;'\"()".contains(c))).map(String::from).collect()
}

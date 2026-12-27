/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Enough of the shell's grammar to know which programs a script or a cron job starts, who gets whose output, and what
//! comes after a command that fails. Nothing is ever run. `intrusion` looks for bad commands with it, `backup` for the
//! ones that save a database.

use super::jobs::base;
use std::collections::VecDeque;

/// Commands that hand their output to the next one: `a | b`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Pipeline {
    pub commands: Vec<Command>,
    pub then: Then,
    /// A line break stands behind it, or behind the block that it ends: a shell runs all of that before it reads on.
    pub ends_line: bool,
}

impl<'a> IntoIterator for &'a Pipeline {
    type Item = &'a Command;
    type IntoIter = std::slice::Iter<'a, Command>;

    fn into_iter(self) -> Self::IntoIter {
        self.commands.iter()
    }
}

/// What stands behind a pipeline, so when the next one runs.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Then {
    /// `;`, a line break or the end: in any case.
    #[default]
    Next,
    /// `&&`
    IfGood,
    /// `||`
    IfBad,
    /// `&`: nobody waits for it.
    Background,
}

/// One command of a shell line.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Command {
    /// Quotes are gone; a redirection is one word (`2>&1`, `>/dev/null`).
    pub words: Vec<String>,
    /// `$(…)`, `` `…` `` and `<(…)`: what they print becomes a word, a file or the input of this command.
    pub inner: Vec<Pipeline>,
    /// `(…)` and `{ …; }`: commands that act as one.
    pub group: Vec<Pipeline>,
    /// They run in a shell of their own: `(…)`.
    pub subshell: bool,
    /// `name() { …; }`: the name. The group is what a call of it does.
    pub function: String,
    /// What `<<EOF` gives it: the lines up to that word.
    pub input: String,
    /// The numbers of these texts, as long as sq reads on.
    pub(super) texts: Vec<usize>,
}

/// What stands in a word for the output of another command.
pub const OUTPUT: &str = "$()";
/// In a script for bash, a `$` that means nothing but itself: `'$x'`, `\$x`. Nobody has this character on the keyboard.
pub const DOLLAR: char = '\u{e000}';
/// In front of a word that only looks like a redirection, or like a word of the shell, as it stands in quotes:
/// `bash -c '>x; a'`, `\case x in`. `Command::program` leaves it out.
pub const IN_QUOTES: char = '\u{e001}';
/// How deep commands may be nested before sq stops to look: nobody writes that by hand.
pub const MAX_DEPTH: usize = 8;
/// `<<EOF` without an end: each one costs a search through the rest of the text.
const MAX_OPEN_MARKS: usize = 10;
/// Nobody gives a function a longer name than this. Every bracket asks for it, and a word can be as long as the text.
const MAX_NAME: usize = 200;

/// The commands of a shell text, and whether that is all of them: none stands deeper in others than sq looks.
pub fn parse_shell(text: &str) -> (Vec<Pipeline>, bool) {
    let mut shell = Shell::new(text);
    let list = shell.read();
    (list, !shell.deep)
}

/// The commands of a script for bash, and whether sq got through to the end: a quote that is never closed takes what
/// follows with it. In bash `[[ $x =~ ^(a|b)$ ]]` and `((x = 1 << 2))` are one command, and one word. For `sh` they are
/// more of them: whoever looks for something that hides asks `parse_shell`.
pub fn parse_whole(text: &str) -> (Vec<Pipeline>, bool) {
    parse_to_end(Shell { bash: true, ..Shell::new(text) })
}

/// The same for a script that dash runs. `a &> log` are two commands there: `a &`, and one that empties the log. It does not
/// know `$'a\nb'` either.
pub fn parse_for_dash(text: &str) -> (Vec<Pipeline>, bool) {
    parse_to_end(Shell { bash: true, dash: true, ..Shell::new(text) })
}

fn parse_to_end(mut shell: Shell) -> (Vec<Pipeline>, bool) {
    let list = shell.read();
    (list, !shell.cut)
}

/// How a text is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grammar {
    /// Like `parse_shell`: sq goes on behind what no shell gets past, and takes a line for a command when it can be one.
    Any,
    /// The way this shell does it. Behind something that it does not understand, it runs nothing.
    Bash,
    Dash,
}

/// The commands of a shell text with the lines they stand in.
pub struct Numbered {
    /// Each with the lines it goes from and to.
    pub list: Vec<(usize, usize, Pipeline)>,
    texts: Vec<bool>,
    patterns: Vec<bool>,
    /// The last line that the shell gets to.
    last: usize,
}

impl Numbered {
    /// Does this line stand in a quoted text, in a list or behind `<<EOF`? Then it is none of the commands, whatever it looks
    /// like alone. `None`: the shell does not get there.
    pub fn is_text(&self, line: usize) -> Option<bool> {
        (line <= self.last).then(|| self.texts.get(line - 1).is_some_and(|text| *text))
    }

    /// Does it begin with a pattern in brackets, `(/tmp/*) a ;;` in a `case`? Alone, it looks like a group.
    pub fn is_pattern(&self, line: usize) -> Option<bool> {
        (line <= self.last).then(|| self.patterns.get(line - 1).is_some_and(|pattern| *pattern))
    }
}

/// The commands of a shell text with their lines. A `$` in quotes stays what it is.
pub fn parse_numbered(text: &str, grammar: Grammar) -> Numbered {
    let mut shell = Shell { bash: grammar != Grammar::Any, dash: grammar == Grammar::Dash, plain: true, ..Shell::new(text) };
    let list = shell.read();
    let lost = if grammar == Grammar::Any { usize::MAX } else { shell.lost };
    let starts: Vec<usize> = [0].into_iter().chain(text.match_indices('\n').map(|(at, _)| at + 1)).collect();
    // how many texts begin at a line, less those that ended before it
    let mut open = vec![0_isize; starts.len() + 1];
    for (from, to) in shell.texts {
        // not the line that it begins in: the command it belongs to stands there
        let first = starts.partition_point(|start| *start <= from);
        let last = starts.partition_point(|start| *start <= to);
        open[first] += 1;
        open[last.max(first)] -= 1;
    }
    let mut patterns = vec![false; starts.len()];
    for at in shell.patterns {
        patterns[starts.partition_point(|start| *start <= at) - 1] = true;
    }
    let texts = open.into_iter().scan(0, |sum, more| {
        *sum += more;
        Some(*sum > 0)
    });
    let mut out = Vec::new();
    // how far the lines are counted: up to this place, and the line that is there
    let (mut at, mut line) = (0, 1);
    let mut line_of = |place: usize| {
        line += text.get(at..place).unwrap_or_default().matches('\n').count();
        at = at.max(place);
        line
    };
    let mut start = 0;
    for (pipeline, end) in list.into_iter().zip(shell.ends).take_while(|(_, end)| *end <= lost) {
        // it starts behind the empty lines and the comments
        while let Some(rest) = text.get(start..end) {
            let next = rest.trim_start_matches(is_blank);
            start = end - next.len();
            if !next.starts_with('#') {
                break;
            }
            start += next.find('\n').unwrap_or(next.len());
        }
        let last = start + text.get(start..end).unwrap_or_default().trim_end_matches(is_blank).len();
        out.push((line_of(start), line_of(last), pipeline));
        start = end;
    }
    Numbered { list: out, texts: texts.collect(), patterns, last: starts.partition_point(|start| *start <= lost) }
}

/// What stands in `$(…)` in a list or a pattern: the only commands there.
fn outputs(list: Vec<Pipeline>) -> Vec<Pipeline> {
    list.into_iter().flat_map(|p| p.commands).flat_map(|c| c.inner.into_iter().chain(outputs(c.group))).collect()
}

/// The text that is still to be read.
#[derive(Clone)]
struct Text<'a>(&'a str);

impl Text<'_> {
    /// (The shells take zero bytes out of a script before they read it.)
    fn peek(&self) -> Option<char> {
        self.0.trim_start_matches('\0').chars().next()
    }

    fn next_if(&mut self, wanted: impl FnOnce(char) -> bool) -> Option<char> {
        let rest = self.0.trim_start_matches('\0');
        let c = rest.chars().next().filter(|c| wanted(*c))?;
        self.0 = &rest[c.len_utf8()..];
        Some(c)
    }
}

impl Iterator for Text<'_> {
    type Item = char;

    fn next(&mut self) -> Option<char> {
        self.next_if(|_| true)
    }
}

struct Shell<'a> {
    chars: Text<'a>,
    /// How long the text is, and where in it each pipeline of the outermost list ends.
    size: usize,
    ends: Vec<usize>,
    /// From where to where a quoted text, a list or the lines behind `<<EOF` go, and where a pattern in brackets begins.
    texts: Vec<(usize, usize)>,
    patterns: Vec<usize>,
    /// The texts that `<<EOF` gives to a command, and the marks whose text begins behind the next line break.
    given: Vec<Given>,
    waiting: Vec<Mark>,
    depth: usize,
    open_marks: usize,
    /// Where the `]]` ends that was found last.
    test_end: usize,
    /// The last list had its closing bracket.
    closed: bool,
    /// An open quote at the end, a text without its end, or nested too deep; and where in the text that begins.
    cut: bool,
    lost: usize,
    deep: bool,
    /// To follow the commands of a script, and not only to look for some.
    bash: bool,
    dash: bool,
    /// Whoever asks does not want to know which `$` stands in quotes.
    plain: bool,
}

/// A text behind `<<EOF`.
#[derive(Default)]
struct Given {
    text: String,
    /// The commands whose output the shell writes into it.
    inner: Vec<Pipeline>,
    /// `3<<EOF`: a program finds that somewhere else.
    aside: bool,
}

/// `<<EOF`
struct Mark {
    word: String,
    /// `<<'EOF'`: nothing is filled in.
    quoted: bool,
    /// The number of its text.
    text: usize,
}

/// Gives the texts behind `<<EOF` to the commands that have asked for them.
fn hand_out(list: &mut [Pipeline], given: &mut [Given]) {
    for cmd in list.iter_mut().flat_map(|p| &mut p.commands) {
        hand_out(&mut cmd.inner, given);
        hand_out(&mut cmd.group, given);
        for at in std::mem::take(&mut cmd.texts) {
            let Given { text, inner, aside } = std::mem::take(&mut given[at]);
            cmd.inner.extend(inner);
            if !aside {
                cmd.input = text;
            }
        }
    }
}

/// The list of commands while it is read.
#[derive(Default)]
struct Draft {
    list: Vec<Pipeline>,
    pipeline: Vec<Command>,
    command: Command,
    word: String,
    /// An empty word in quotes is a word too.
    in_word: bool,
    /// Behind `[[`, up to its `]]`.
    in_test: bool,
    /// How many times `case` stands before this command without its `esac`.
    cases: usize,
    /// Behind `case x in`, and behind `;;`: now comes a pattern.
    pattern: bool,
    /// So many words like `then` stand in front of this command, as far as somebody has asked.
    leading: usize,
    /// For dash, `time` is only a program.
    dash: bool,
    /// Does the word that is being read have a quote in it, is it a redirection, and does it stand behind `<<`? Then: the
    /// number of the text.
    quoted: bool,
    redirects: bool,
    behind: Option<usize>,
    /// The marks that were read since somebody has fetched them.
    marks: Vec<Mark>,
}

/// What ends a word. The wide blank of an editor does not, and neither does the end of a line from Windows: for a shell they
/// are letters like any other.
fn is_blank(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n')
}

/// Words of the shell in front of a command: `then a`, `while ! a`.
pub fn is_keyword(word: &str) -> bool {
    matches!(word, "if" | "then" | "elif" | "else" | "while" | "until" | "do" | "!" | "time" | "coproc")
}

/// `case $1 in start` → `case $1 in`: what stands in front of the first pattern.
fn case_head(mut pipeline: Pipeline) -> Option<Pipeline> {
    let words = &mut pipeline.commands.first_mut()?.words;
    let case = words.iter().position(|w| !is_keyword(w)).filter(|at| words[*at] == "case")?;
    let end = words[case..].iter().position(|w| w == "in")?;
    words.truncate(case + end + 1);
    pipeline.commands.truncate(1);
    Some(pipeline)
}

impl Draft {
    fn end_word(&mut self) {
        if !std::mem::take(&mut self.in_word) {
            return;
        }
        self.in_test &= self.word != "]]";
        let mut word = std::mem::take(&mut self.word);
        let (quoted, behind) = (std::mem::take(&mut self.quoted), self.behind.take());
        if (!std::mem::take(&mut self.redirects) && is_redirection(&word)) || (quoted && self.is_word_of_shell(&word)) {
            word.insert(0, IN_QUOTES);
        } else if let Some(text) = behind.filter(|_| here_mark(&word).is_some()) {
            self.command.texts.push(text);
            self.marks.push(Mark { word: word.clone(), quoted, text });
        }
        if !quoted && self.begins_anew(&word) {
            self.end_pipeline(Then::Next);
        }
        self.command.words.push(word);
    }

    /// Would this be a word of the shell where it stands: `case`, `{`?
    fn is_word_of_shell(&mut self, word: &str) -> bool {
        const WORDS: &[&str] = &["fi", "for", "select", "done", "case", "esac", "function", "{", "}", "[["];
        (is_keyword(word) || WORDS.contains(&word)) && self.leading() == self.command.words.len()
    }

    /// Is this a word of the shell that needs no `;` in front of it here? `if (a) then { b; } fi`, `for x do a; done`
    fn begins_anew(&mut self, word: &str) -> bool {
        if !matches!(word, "then" | "do" | "elif" | "else" | "fi" | "done" | "esac") {
            return false;
        }
        let at = self.leading();
        self.is_block() || (word == "do" && matches!(&self.command.words[at..], [first, _] if matches!(first.as_str(), "for" | "select")))
    }

    /// A group, a test or the end of a block, and nothing behind it: `(a)`, `[[ a ]]`, `fi`.
    fn is_block(&mut self) -> bool {
        let at = self.leading();
        match &self.command.words[at..] {
            [] => !self.command.group.is_empty(),
            [word] => matches!(word.as_str(), "fi" | "done" | "esac") || word.starts_with("(("),
            [first, .., last] => first == "[[" && last == "]]",
        }
    }

    /// A bracket ends the word in front of it when that is one of the shell's: `while(a)do(b)`, `for((;;))`, `case a in(b)`.
    fn ends_at_bracket(&mut self) -> bool {
        let starts = self.leading() == self.command.words.len();
        !self.quoted
            && match self.word.as_str() {
                "in" => self.first_word() == "case",
                "for" => starts,
                // the pattern `!(a|b)`
                "!" => starts && !self.pattern,
                word => is_keyword(word) && (starts || self.is_block()),
            }
    }

    /// How many words like `then` this command begins with. Each is looked at once, however often somebody asks: a line can
    /// have as many as it likes.
    fn leading(&mut self) -> usize {
        let words = &self.command.words;
        // `time -p (a)`
        let is_option = |at: usize| words[at] == "-p" && at > 0 && words[at - 1] == "time";
        let is_word = |w: &str| is_keyword(w) && !(self.dash && matches!(w, "time" | "coproc"));
        while words.get(self.leading).is_some_and(|w| is_word(w) || is_option(self.leading)) {
            self.leading += 1;
        }
        self.leading
    }

    /// Is this the last word, with nothing but words like `then` in front of it?
    fn begins_with(&mut self, word: &str) -> bool {
        let at = self.leading();
        self.command.words.len() == at + 1 && self.command.words[at] == word
    }

    /// The first word that is no `then` or `do`.
    fn first_word(&mut self) -> &str {
        let at = self.leading();
        self.command.words.get(at).map_or("", String::as_str)
    }

    /// Between `case` and `esac` a `)` ends a pattern.
    fn in_case(&mut self) -> bool {
        self.first_word() != "esac" && (self.cases > 0 || self.first_word() == "case")
    }

    /// `case x in`, up to here.
    fn is_case_head(&mut self) -> bool {
        !self.in_word && self.command.words.last().is_some_and(|w| w == "in") && self.first_word() == "case"
    }

    fn end_command(&mut self) {
        self.end_word();
        self.in_test = false;
        let head = self.is_case_head();
        match self.first_word() {
            "case" => self.cases += 1,
            "esac" => self.cases = self.cases.saturating_sub(1),
            _ => {}
        }
        if self.command != Command::default() {
            self.pattern = head;
            self.pipeline.push(std::mem::take(&mut self.command));
            self.leading = 0;
        }
    }

    fn end_pipeline(&mut self, then: Then) {
        self.end_command();
        if !self.pipeline.is_empty() {
            self.list.push(Pipeline { commands: std::mem::take(&mut self.pipeline), then, ends_line: false });
        }
    }

    fn at_start(&self) -> bool {
        !self.in_word && self.command == Command::default()
    }

    /// Nothing but words like `then` so far: a command can start here.
    fn at_command(&mut self) -> bool {
        let Command { inner, group, function, .. } = &self.command;
        let empty = !self.in_word && inner.is_empty() && group.is_empty() && function.is_empty();
        let at = self.leading();
        let words = &self.command.words;
        // `coproc NAME { a; }`
        let named = words.len() == at + 1 && at > 0 && words[at - 1] == "coproc";
        empty && (words.len() == at || named)
    }

    /// Behind `for ((i = 0; i < 3; i++))`.
    fn counts(&mut self) -> bool {
        let at = self.leading();
        !self.in_word && self.command.group.is_empty() && matches!(&self.command.words[at..], [f, n] if f == "for" && n.starts_with("(("))
    }

    /// In front of a square bracket: does it belong to `NAME[…]=value`? As for bash, only where a command starts, or behind
    /// another `NAME=value`.
    fn sets_element(&mut self) -> bool {
        let is_name = self.word.len() <= MAX_NAME && self.word.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        self.in_word
            && !self.quoted
            && is_name
            && !self.word.starts_with(|c: char| c.is_ascii_digit())
            && (self.leading() == self.command.words.len() || self.command.words.last().is_some_and(|w| is_assignment(w)))
    }

    /// In front of a bracket: can the words so far be the name of a function? `then a()`, `function a ()`
    fn names_function(&mut self) -> bool {
        let is_name = |w: &str| w.len() <= MAX_NAME && !w.contains(['=', '$', '[']);
        if self.command.subshell || !self.command.group.is_empty() || !is_name(&self.word) {
            return false;
        }
        let at = self.leading();
        match &self.command.words[at..] {
            [] => self.in_word,
            [word] => {
                if self.in_word {
                    word == "function"
                } else {
                    is_name(word)
                }
            }
            [function, name] => !self.in_word && function == "function" && is_name(name),
            _ => false,
        }
    }

    /// Behind `name()` or `function name`: a group is its body.
    fn defines(&mut self) -> bool {
        if self.in_word || !self.command.group.is_empty() {
            return false;
        }
        let at = self.leading();
        if let [function, name] = &mut self.command.words[at..]
            && function == "function"
        {
            self.command.function = std::mem::take(name);
            self.command.words.truncate(at);
        }
        !self.command.function.is_empty() && self.command.words.len() == at
    }

    fn push(&mut self, c: char) {
        self.word.push(c);
        self.in_word = true;
    }

    /// `$$` is the number of this shell, whatever stands behind it: `$${x}`.
    fn push_pid(&mut self) {
        self.word.push_str("$$");
        self.in_word = true;
    }
}

impl<'a> Shell<'a> {
    fn new(text: &'a str) -> Self {
        Shell {
            chars: Text(text),
            size: text.len(),
            ends: Vec::new(),
            texts: Vec::new(),
            patterns: Vec::new(),
            given: Vec::new(),
            waiting: Vec::new(),
            depth: 0,
            open_marks: 0,
            test_end: 0,
            closed: false,
            cut: false,
            lost: usize::MAX,
            deep: false,
            bash: false,
            dash: false,
            plain: false,
        }
    }

    /// All of the text.
    fn read(&mut self) -> Vec<Pipeline> {
        let mut list = self.list(None);
        hand_out(&mut list, &mut self.given);
        list
    }

    /// Reads a text of its own, one step further in.
    fn inside<T: Default>(&mut self, text: &str, read: impl FnOnce(&mut Shell) -> T) -> T {
        if self.depth >= MAX_DEPTH {
            self.deep = true;
            self.lose(self.here());
            return T::default();
        }
        let mut shell = Shell { depth: self.depth, bash: self.bash, dash: self.dash, plain: self.plain, ..Shell::new(text) };
        let out = read(&mut shell);
        self.deep |= shell.deep;
        if shell.cut {
            self.lose(self.here());
        }
        out
    }

    /// From this place on, sq does not know what the text means, or the shell doesn't.
    fn lose(&mut self, at: usize) {
        self.cut = true;
        self.lost = self.lost.min(at);
    }

    /// Where in the text it is.
    fn here(&self) -> usize {
        self.size - self.chars.0.len()
    }

    /// Does this line go on with a `]]`?
    fn test_ends(&mut self) -> bool {
        // the one that was found last: a line can have thousands of `[[` in front of it
        if self.here() + 2 <= self.test_end {
            return true;
        }
        if self.open_marks >= MAX_OPEN_MARKS {
            return false;
        }
        let (mut before, mut at) = (' ', self.here());
        for c in self.chars.clone().take_while(|c| *c != '\n') {
            at += c.len_utf8();
            if std::mem::replace(&mut before, c) == ']' && c == ']' {
                self.test_end = at;
                return true;
            }
        }
        self.open_marks += 1;
        false
    }

    fn next_is(&mut self, wanted: char) -> bool {
        self.chars.next_if(|c| c == wanted).is_some()
    }

    fn skip_blanks(&mut self) {
        while self.chars.next_if(|n| n == ' ' || n == '\t').is_some() {}
    }

    /// Commands up to the closing `end`.
    fn nested(&mut self, end: char) -> Vec<Pipeline> {
        let from = self.here();
        let mut list = Vec::new();
        if self.depth < MAX_DEPTH {
            list = self.list(Some(end));
        } else {
            (self.deep, self.closed) = (true, false);
        }
        if !self.closed {
            self.lose(from);
        }
        list
    }

    /// Is there nothing between this bracket and the closing one? `name( )`
    fn closes_at_once(&mut self) -> bool {
        let Some(rest) = self.chars.0.trim_start_matches([' ', '\t']).strip_prefix(')') else {
            return false;
        };
        self.chars = Text(rest);
        true
    }

    /// `x=(a b)`, `@(a|b)`, `[[ $x =~ ^(a|b)$ ]]`: a list, or a pattern. A shell runs nothing of it but `$(…)`.
    fn words_in_brackets(&mut self, d: &mut Draft) {
        let from = self.here();
        let list = self.nested(')');
        if self.closed {
            self.texts.push((from, self.here()));
        }
        let words: Vec<&str> = list.iter().flatten().flat_map(|c| c.words.iter().map(|w| as_given(w))).collect();
        let words = words.join(" ");
        d.word.push_str(&if d.word.ends_with('=') { words } else { format!("({})", words) });
        d.in_word = true;
        d.command.inner.extend(outputs(list));
    }

    fn list(&mut self, end: Option<char>) -> Vec<Pipeline> {
        self.depth += 1;
        let mut d = Draft { dash: self.dash, ..Draft::default() };
        loop {
            self.note_ends(&d);
            self.waiting.append(&mut d.marks);
            let Some(c) = self.chars.next() else {
                self.closed = false;
                break;
            };
            // how many were complete before the one that is read now
            let started = d.list.len();
            if d.in_test && d.word != "]]" && "|&()<>".contains(c) {
                d.push(c);
                continue;
            }
            // `}` ends a group only where a command could start, or a word of the shell
            if Some(c) == end && (c != '}' || d.at_start() || (!d.in_word && d.is_block())) {
                d.end_word();
                if c != ')' || !d.in_case() {
                    self.closed = true;
                    break;
                }
            }
            match c {
                '\\' => {
                    if let Some(next) = self.chars.next().filter(|n| *n != '\n') {
                        d.push(self.itself(next));
                        d.quoted = true;
                    }
                }
                '\'' => {
                    (d.in_word, d.quoted) = (true, true);
                    let from = self.here();
                    loop {
                        match self.chars.next() {
                            Some('\'') => {
                                self.texts.push((from, self.here()));
                                break;
                            }
                            Some(c) => d.word.push(self.itself(c)),
                            None => {
                                self.lose(from);
                                break;
                            }
                        }
                    }
                }
                '"' => self.quoted(&mut d),
                '$' if self.next_is('(') => self.dollar(&mut d),
                '$' if self.next_is('{') => self.braces(&mut d, false),
                '$' if self.next_is('$') => d.push_pid(),
                '$' if matches!(self.chars.peek(), Some('\'' | '"')) => self.dollar_quote(&mut d),
                '$' if self.bash && !self.dash && self.next_is('[') => {
                    // `$[a + 1]`: the old `$((a + 1))`
                    d.word.push_str("$((");
                    self.in_square(&mut d);
                    d.word.push_str("))");
                }
                '[' if self.bash && !self.dash && d.sets_element() => {
                    d.push('[');
                    self.in_square(&mut d);
                    d.push(']');
                }
                '`' => self.backquoted(&mut d, false),
                '<' | '>' if self.next_is('(') => {
                    // `cat <(a)`, `done < <(a)`: the name of a file, as a part of this word. dash does not get past it
                    if self.dash {
                        self.lose(self.here());
                    }
                    self.output(&mut d, ')');
                }
                '<' | '>' => {
                    // the number in front belongs to it: `2>&1`, and for bash a name as well: `exec {lock}>x`
                    let name = d.word.strip_prefix('{').and_then(|w| w.strip_suffix('}')).filter(|_| !self.dash && !d.quoted);
                    if !name.is_some_and(is_name) && !d.word.chars().all(|c| c.is_ascii_digit()) {
                        d.end_word();
                    }
                    d.push(c);
                    self.redirection(&mut d);
                }
                '|' => {
                    if self.next_is('|') {
                        d.end_pipeline(Then::IfBad);
                    } else {
                        self.next_is('&');
                        d.end_command();
                    }
                }
                '&' if self.next_is('&') => d.end_pipeline(Then::IfGood),
                // `&>file`: both outputs
                '&' if !self.dash && self.chars.peek() == Some('>') => {
                    d.end_word();
                    d.push('&');
                    self.redirection(&mut d);
                }
                '&' => d.end_pipeline(Then::Background),
                '\n' => {
                    d.end_word();
                    // the body of a function can stand on the next line, and so can the command behind a `|`
                    let goes_on = d.defines() || (!d.pipeline.is_empty() && d.command == Command::default());
                    if !goes_on {
                        d.end_pipeline(Then::Next);
                        // (behind `a &&` it goes on)
                        let last = d.list.last_mut().filter(|p| matches!(p.then, Then::Next | Then::Background));
                        last.into_iter().for_each(|p| p.ends_line = true);
                    }
                    self.waiting.append(&mut d.marks);
                    self.here_documents();
                }
                ';' => {
                    d.end_pipeline(Then::Next);
                    // `;;`, `;&` and `;;&` end a branch of a `case`
                    let ends = self.next_is(';');
                    if self.next_is('&') || ends {
                        d.pattern = d.cases > 0;
                    }
                }
                // it closes nothing: the pattern of a `case` (`/tmp/*)`), and no command. Without a `case` no shell gets
                // further, unless this is only one line of a script
                ')' => {
                    let in_case = d.in_case();
                    d.end_pipeline(Then::Next);
                    if in_case || !self.bash {
                        let pattern = d.list.split_off(started);
                        d.list.extend(pattern.into_iter().filter_map(case_head));
                    }
                    if !in_case {
                        self.lose(self.here() - 1);
                    }
                }
                '(' => {
                    if d.ends_at_bracket() {
                        d.end_word();
                    }
                    let counts = !d.in_word && d.begins_with("for");
                    if (counts || (self.bash && d.at_command()))
                        && let Some(text) = self.numbers()
                    {
                        let (inner, text) = self.filled_in(&text);
                        d.command.inner.extend(inner);
                        d.word = format!("(({}))", text);
                        d.in_word = true;
                        d.end_word();
                        if !self.bash {
                            // `for ((;;)) do a`, `for ((;;)) { a; }`: the next command can stand right behind it
                            d.end_pipeline(Then::Next);
                        }
                        continue;
                    }
                    if self.bash && d.in_word && d.word.ends_with('=') {
                        // `list=(a b)`: one word. dash does not get past it
                        let from = self.here();
                        if self.dash {
                            self.lose(from);
                        }
                        let list = self.nested(')');
                        if self.closed {
                            self.texts.push((from, self.here()));
                        }
                        let words: Vec<&str> = list.iter().flatten().flat_map(|c| c.words.iter().map(|w| as_given(w))).collect();
                        d.word.push_str(&words.join(" "));
                        d.command.inner.extend(list.into_iter().flat_map(|p| p.commands).flat_map(|c| c.inner));
                        continue;
                    }
                    if d.names_function() && self.closes_at_once() {
                        d.end_word();
                        d.command.function = d.command.words.pop().unwrap_or_default();
                        let at = d.leading();
                        d.command.words.truncate(at);
                        continue;
                    }
                    if d.is_case_head() {
                        d.end_pipeline(Then::Next);
                    }
                    if d.pattern && d.at_start() {
                        self.patterns.push(self.here() - 1);
                        let pattern = self.nested(')');
                        d.command.inner.extend(outputs(pattern));
                        d.pattern = false;
                    } else if d.at_command() || d.defines() || (self.bash && !d.in_word) {
                        let group = self.nested(')');
                        d.command.group.extend(group);
                        d.command.subshell = true;
                    } else if self.bash && (self.dash || !d.word.ends_with(['?', '*', '+', '@', '!'])) {
                        self.lose(self.here() - 1);
                        d.end_word();
                    } else {
                        // for bash only a pattern: `!(a|b)`
                        self.words_in_brackets(&mut d);
                    }
                }
                '{' if self.chars.peek().is_some_and(|n| is_blank(n) || "(<>".contains(n))
                    && (d.at_command() || d.defines() || d.counts()) =>
                {
                    let group = self.nested('}');
                    d.command.group.extend(group);
                }
                '}' if self.bash && d.at_start() && self.chars.peek().is_none_or(|n| is_blank(n) || ";&|)<>".contains(n)) => {
                    // it closes nothing: no shell gets further
                    self.lose(self.here() - 1);
                    d.push('}');
                }
                '#' if !d.in_word => while self.chars.next_if(|n| n != '\n').is_some() {},
                ' ' | '\t' => {
                    let ended = d.in_word;
                    d.end_word();
                    if ended && self.bash && !self.dash && d.begins_with("[[") {
                        d.in_test = self.test_ends();
                    }
                }
                c => d.push(c),
            }
        }
        d.end_pipeline(Then::Next);
        self.note_ends(&d);
        self.waiting.append(&mut d.marks);
        self.depth -= 1;
        d.list
    }

    /// The pipelines that are complete by now end here.
    fn note_ends(&mut self, d: &Draft) {
        if self.depth == 1 {
            self.ends.resize(d.list.len(), self.here());
        }
    }

    /// The rest of `>`, `>>`, `>&`, `<<` up to the file or number behind it.
    fn redirection(&mut self, d: &mut Draft) {
        d.redirects = true;
        while let Some(more) = self.chars.next_if(|n| "<>&|".contains(n)) {
            d.push(more);
        }
        if d.word.ends_with("<<") && !d.word.ends_with("<<<") {
            d.behind = Some(self.given.len());
            self.given.push(Given::default());
            // `<<- EOF`
            if self.next_is('-') {
                d.push('-');
            }
        }
        self.skip_blanks();
    }

    /// The text up to the closing double quote. Commands inside it still run.
    fn quoted(&mut self, d: &mut Draft) {
        (d.in_word, d.quoted) = (true, true);
        let from = self.here();
        while let Some(c) = self.chars.next() {
            match c {
                '"' => return self.texts.push((from, self.here())),
                '\\' => {
                    if let Some(next) = self.chars.next().filter(|n| *n != '\n') {
                        // `"a\nb"`: it is only a sign for the shell in front of a few
                        if !matches!(next, '$' | '`' | '"' | '\\') {
                            d.push('\\');
                        }
                        d.push(self.itself(next));
                    }
                }
                '$' if self.next_is('(') => self.dollar(d),
                '$' if self.next_is('{') => self.braces(d, true),
                '$' if self.next_is('$') => d.push_pid(),
                '`' => self.backquoted(d, true),
                c => d.push(c),
            }
        }
        self.lose(from);
    }

    /// `${x:-a b}` up to its bracket. `quoted`: it stands in double quotes.
    fn braces(&mut self, d: &mut Draft, quoted: bool) {
        let from = self.here();
        d.word.push_str("${");
        d.in_word = true;
        // for each `${` that is open: is a single quote only a character in it, and is a double one open?
        let mut open = vec![(quoted && !self.takes_pattern(), false)];
        while let Some(c) = self.chars.next() {
            let (plain, inner) = open.last().copied().unwrap_or_default();
            match c {
                '}' if !inner => {
                    d.word.push('}');
                    open.pop();
                    if open.is_empty() {
                        return;
                    }
                }
                '\\' => d.word.extend(self.chars.next().map(|next| self.itself(next))),
                '\'' if !inner && (!plain || self.quotes_a_default()) => {
                    // in `"${x:-'a'}"` the quotes are a part of the text
                    let mark = if plain { "'" } else { "" };
                    d.word.push_str(mark);
                    loop {
                        match self.chars.next() {
                            Some('\'') => break,
                            Some(c) => d.word.push(self.itself(c)),
                            None => return self.lose(from),
                        }
                    }
                    d.word.push_str(mark);
                }
                '"' => {
                    if let Some((_, inner)) = open.last_mut() {
                        *inner = !*inner;
                    }
                }
                '$' if self.next_is('(') => self.dollar(d),
                '$' if self.next_is('{') => {
                    d.word.push_str("${");
                    open.push(((plain || inner) && !self.takes_pattern(), false));
                }
                '$' if self.next_is('$') => d.push_pid(),
                '$' if !inner && self.chars.peek() == Some('\'') => self.dollar_quote(d),
                '`' => self.backquoted(d, quoted || inner),
                c => d.word.push(c),
            }
        }
        self.lose(from);
    }

    /// The rest of `$[…]` or `NAME[…]=`: numbers, with blanks and round brackets that end no word.
    fn in_square(&mut self, d: &mut Draft) {
        let from = self.here();
        d.in_word = true;
        let mut open = 1;
        while let Some(c) = self.chars.next() {
            match c {
                ']' if open == 1 => return,
                '[' => open += 1,
                ']' => open -= 1,
                '"' => {
                    self.quoted(d);
                    continue;
                }
                '$' if self.next_is('(') => {
                    self.dollar(d);
                    continue;
                }
                '$' if self.next_is('{') => {
                    self.braces(d, false);
                    continue;
                }
                '`' => {
                    self.backquoted(d, false);
                    continue;
                }
                _ => {}
            }
            d.word.push(c);
        }
        self.lose(from);
    }

    /// Does an operator with a pattern stand behind this `${`: `${x%…}`, `${x//…}`? In one, a single quote is a quote also
    /// between double quotes: `"${x%'"'}"`. dash knows only two of them.
    fn takes_pattern(&self) -> bool {
        let rest = self.chars.0;
        let rest = rest.strip_prefix(['!', '#']).filter(|r| !r.starts_with('}')).unwrap_or(rest);
        let behind = rest.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
        // `${@%x}`
        let behind = if behind.len() < rest.len() { behind } else { rest.get(1..).unwrap_or_default() };
        // `${x[1]%…}`: not further than an index is long
        let index = behind.strip_prefix('[').and_then(|r| r.char_indices().take(100).find(|(_, c)| *c == ']'));
        let behind = index.map_or(behind, |(at, _)| &behind[at + 2..]);
        behind.starts_with(['%', '#']) || (!self.dash && behind.starts_with(['/', '^', ',']))
    }

    /// Behind a single quote in `"${x:-…}"`: bash looks for the next one, and dash does not. For whoever reads the scripts of
    /// both, it is one when it ends in there: `"${x:-'a b'}"`, and not `"${x:-it's}"`.
    fn quotes_a_default(&self) -> bool {
        if self.bash { !self.dash } else { self.chars.0.chars().find(|c| matches!(c, '\'' | '}')) == Some('\'') }
    }

    /// The `$` in front of a quote. For bash `$'a\tb'` has letters written as numbers, and `$"a b"` is a text that could be
    /// translated. For dash it is only a character.
    fn dollar_quote(&mut self, d: &mut Draft) {
        if self.dash {
            return d.push(self.itself('$'));
        }
        if self.chars.peek() == Some('"') {
            return;
        }
        let mut ahead = self.chars.clone();
        ahead.next();
        let from = self.size - ahead.0.len();
        let mut text = String::new();
        let ended = loop {
            match ahead.next() {
                Some('\'') => break true,
                Some('\\') => text.push_str(&escaped(&mut ahead)),
                Some(c) => text.push(c),
                None => break false,
            }
        };
        if !ended && !self.bash {
            // … then it is none: `a$'b\'` is whole for dash
            return d.push('$');
        }
        if !ended {
            self.lose(from);
        }
        self.chars = ahead;
        self.texts.push((from, self.here()));
        (d.in_word, d.quoted) = (true, true);
        d.word.extend(text.chars().map(|c| self.itself(c)));
    }

    /// A character that the shell leaves as it is.
    fn itself(&self, c: char) -> char {
        if self.bash && !self.plain && c == '$' { DOLLAR } else { c }
    }

    /// `$(…)` or `$((…))` in a word. The first bracket has been read.
    fn dollar(&mut self, d: &mut Draft) {
        let Some(text) = self.numbers() else {
            return self.output(d, ')');
        };
        let (inner, text) = self.filled_in(&text);
        d.command.inner.extend(inner);
        d.word.push_str(&format!("$(({}))", text));
        d.in_word = true;
    }

    /// `((1 << 2))` behind its first bracket: what stands between them. `None`: a group in a group.
    fn numbers(&mut self) -> Option<String> {
        if self.open_marks >= MAX_OPEN_MARKS || self.chars.peek() != Some('(') {
            return None;
        }
        let mut ahead = self.chars.clone();
        ahead.next();
        let (mut text, mut open) = (String::new(), 0_usize);
        while let Some(c) = ahead.next() {
            match c {
                ')' if open == 0 => {
                    if ahead.next() != Some(')') {
                        break;
                    }
                    self.chars = ahead;
                    return Some(text);
                }
                '(' => open += 1,
                ')' => open -= 1,
                _ => {}
            }
            text.push(c);
        }
        self.open_marks += 1;
        None
    }

    /// `$(…)` in a word.
    fn output(&mut self, d: &mut Draft, end: char) {
        // a text for the commands around it does not begin in there. bash waits for one from in there, too: `$(a <<EOF)`
        let outer = std::mem::take(&mut self.waiting);
        let inner = self.nested(end);
        let late = std::mem::replace(&mut self.waiting, outer);
        if self.bash && !self.dash {
            self.waiting.extend(late);
        }
        d.command.inner.extend(inner);
        d.word.push_str(OUTPUT);
        d.in_word = true;
    }

    /// `` `…` `` in a word. A shell looks for its end first, whatever quotes stand in it, takes out the backslashes that it
    /// has for that, and reads what is left. `quoted`: it stands in double quotes.
    fn backquoted(&mut self, d: &mut Draft, quoted: bool) {
        let from = self.here();
        // where in the text a backslash is missing
        let (mut text, mut taken) = (String::new(), Vec::new());
        loop {
            match self.chars.next() {
                Some('`') => break,
                Some('\\') => {
                    let next = self.chars.next();
                    if next.is_some_and(|c| matches!(c, '`' | '\\' | '$') || (quoted && c == '"')) {
                        taken.push(text.len());
                    } else {
                        text.push('\\');
                    }
                    text.extend(next);
                }
                Some(c) => text.push(c),
                None => {
                    self.lose(from);
                    break;
                }
            }
        }
        let read = |shell: &mut Shell| (shell.read(), std::mem::take(&mut shell.texts), std::mem::take(&mut shell.patterns));
        let (inner, texts, patterns) = self.inside(&text, read);
        let place = |at: &usize| from + at + taken.partition_point(|t| t <= at);
        self.texts.extend(texts.iter().map(|(from, to)| (place(from), place(to))));
        self.patterns.extend(patterns.iter().map(place));
        d.command.inner.extend(inner);
        d.word.push_str(OUTPUT);
        d.in_word = true;
    }

    /// A line has ended: the next ones are the texts for each `<<EOF` in it.
    fn here_documents(&mut self) {
        for Mark { word, quoted, text: at } in std::mem::take(&mut self.waiting) {
            let Some((mark, tabs)) = here_mark(&word) else {
                continue;
            };
            let from = self.here();
            let Some(text) = self.up_to(&mark, tabs, quoted) else {
                // bash takes all the rest for the text
                if self.bash {
                    self.lose(from);
                }
                continue;
            };
            // from the end of the line before it to the end of the line with the mark
            self.texts.push((from.saturating_sub(1), self.here().saturating_sub(1)));
            let (inner, text) = if quoted { (Vec::new(), text.chars().map(|c| self.itself(c)).collect()) } else { self.filled_in(&text) };
            self.given[at] = Given { text, inner, aside: !matches!(word.split("<<").next(), Some("" | "0")) };
        }
    }

    /// The commands whose output the shell writes into a text, `$(…)`, and the text without them.
    fn filled_in(&mut self, text: &str) -> (Vec<Pipeline>, String) {
        if !text.contains("$(") && !text.contains(['`', '\\']) {
            return (Vec::new(), text.to_string());
        }
        if self.depth >= MAX_DEPTH {
            self.deep = true;
            self.lose(self.here());
            return (Vec::new(), text.to_string());
        }
        self.inside(text, |shell| {
            shell.depth += 1;
            let mut d = Draft::default();
            while let Some(c) = shell.chars.next() {
                match c {
                    '\\' => match shell.chars.next() {
                        Some('\n') => {}
                        Some(next @ ('$' | '`' | '\\')) => d.word.push(shell.itself(next)),
                        Some(next) => d.word.extend(['\\', next]),
                        None => d.word.push('\\'),
                    },
                    '$' if shell.next_is('(') => shell.dollar(&mut d),
                    '`' => shell.backquoted(&mut d, shell.dash),
                    c => d.word.push(c),
                }
            }
            hand_out(&mut d.command.inner, &mut shell.given);
            (d.command.inner, d.word)
        })
    }

    /// The lines before the one that is `mark`. Without such a line it was something else: `$((1 << 2))`. `quoted`: they are
    /// taken as they are. Otherwise one that ends with a backslash goes on in the next one.
    fn up_to(&mut self, mark: &str, tabs: bool, quoted: bool) -> Option<String> {
        if self.open_marks >= MAX_OPEN_MARKS {
            return None;
        }
        let mut ahead = self.chars.clone();
        let mut text = String::new();
        // where in it this line begins, and whether that was one before
        let (mut start, mut goes_on) = (0, false);
        loop {
            let is_first = text.len() == start;
            let line: String = std::iter::from_fn(|| ahead.next_if(|c| c != '\n')).collect();
            let end = ahead.next().is_none();
            text.push_str(if tabs && !goes_on { line.trim_start_matches('\t') } else { &line });
            // dash does not look for the mark in the rest of a line
            if text[start..] == *mark && (is_first || !self.dash) {
                text.truncate(start);
                self.chars = ahead;
                return Some(text);
            }
            if end {
                self.open_marks += 1;
                return None;
            }
            goes_on = !quoted && text[start..].bytes().rev().take_while(|b| *b == b'\\').count() % 2 == 1;
            if goes_on {
                text.pop();
            } else {
                text.push('\n');
                start = text.len();
            }
        }
    }
}

/// What stands behind a backslash in `$'…'`: `n`, `x63`, `143`, `u0063`.
fn escaped(text: &mut Text) -> String {
    fn number(text: &mut Text, radix: u32, most: usize) -> Option<u32> {
        let digits = (0..most).map_while(|_| text.next_if(|c| c.is_digit(radix))).filter_map(|c| c.to_digit(radix));
        digits.fold(None, |n: Option<u32>, digit| Some(n.unwrap_or(0).wrapping_mul(radix).wrapping_add(digit)))
    }
    let Some(c) = text.peek() else {
        return "\\".to_string();
    };
    if c.is_digit(8) {
        return number(text, 8, 3).and_then(char::from_u32).map(String::from).unwrap_or_default();
    }
    text.next();
    let letter = match c {
        'n' => '\n',
        't' => '\t',
        'r' => '\r',
        'a' => '\u{7}',
        'b' => '\u{8}',
        'v' => '\u{b}',
        'f' => '\u{c}',
        'e' | 'E' => '\u{1b}',
        '\\' | '\'' | '"' | '?' => c,
        'c' => text.next().map_or('\\', |c| char::from(c as u8 & 0x1f)),
        'x' | 'u' | 'U' => {
            // (`\x{63}` works too)
            let open = c == 'x' && text.next_if(|c| c == '{').is_some();
            let most = if open || c == 'U' { 8 } else { [2, 4][usize::from(c == 'u')] };
            let Some(n) = number(text, 16, most) else {
                return format!("\\{}", c);
            };
            if open {
                text.next_if(|c| c == '}');
            }
            char::from_u32(n).unwrap_or(char::REPLACEMENT_CHARACTER)
        }
        c => return format!("\\{}", c),
    };
    letter.to_string()
}

/// `<<EOF`, `<<-EOF` → the word that ends the text, and whether tabs in front of the lines don't count.
fn here_mark(word: &str) -> Option<(String, bool)> {
    let mark = word.trim_start_matches(|c: char| c.is_ascii_digit()).strip_prefix("<<")?;
    let (mark, tabs) = mark.strip_prefix('-').map_or((mark, false), |m| (m, true));
    (!mark.is_empty() && !mark.starts_with('<')).then(|| (mark.to_string(), tabs))
}

/// `NAME=value`
pub fn assignment(word: &str) -> Option<(&str, &str)> {
    word.split_once('=').filter(|(name, _)| is_name(name))
}

/// The same, `NAME+=value` or `NAME[x]=value`.
pub fn is_assignment(word: &str) -> bool {
    let rest = word.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
    let has_name = rest.len() < word.len() && !word.starts_with(|c: char| c.is_ascii_digit());
    has_name
        && (rest.starts_with(['=']) || rest.starts_with("+=") || (rest.starts_with('[') && (rest.contains("]=") || rest.contains("]+="))))
}

/// The word as the program gets it.
pub fn as_given(word: &str) -> &str {
    word.strip_prefix(IN_QUOTES).unwrap_or(word)
}

pub fn is_redirection(word: &str) -> bool {
    let word = word.strip_prefix('{').and_then(|w| w.split_once('}')).filter(|(name, _)| is_name(name)).map_or(word, |(_, rest)| rest);
    word.trim_start_matches(|c: char| c.is_ascii_digit()).starts_with(['<', '>']) || word.starts_with("&>")
}

/// Of a variable.
fn is_name(word: &str) -> bool {
    !word.is_empty() && !word.starts_with(|c: char| c.is_ascii_digit()) && word.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Words that only start another command, and end the way it does: the name, the options that take a value, and how many
/// words stand before that command.
const STARTERS: &[(&str, &str, usize)] = &[
    ("sudo", "ughpCrtUDTR", 0),
    ("doas", "uC", 0),
    ("env", "uCS", 0),
    ("nice", "n", 0),
    ("ionice", "cnp", 0),
    ("timeout", "ks", 1),
    ("flock", "wE", 1),
    ("stdbuf", "ioe", 0),
    ("systemd-cat", "tp", 0),
    ("runuser", "ugG", 0),
    ("setpriv", "", 0),
    ("gosu", "", 1),
    ("su-exec", "", 1),
    ("systemd-inhibit", "", 0),
    ("exec", "a", 0),
    ("nohup", "", 0),
    ("setsid", "", 0),
    ("taskset", "", 1),
    ("chrt", "TPD", 1),
    ("command", "", 0),
    ("builtin", "", 0),
    ("chronic", "", 0),
    ("busybox", "", 0),
    ("time", "fo", 0),
    ("export", "", 0),
    ("if", "", 0),
    ("then", "", 0),
    ("elif", "", 0),
    ("else", "", 0),
    ("while", "", 0),
    ("until", "", 0),
    ("do", "", 0),
    ("coproc", "", 0),
    ("!", "", 0),
    ("{", "", 0),
];

/// Their long options that take a value.
const WITH_VALUE: &[&str] = &[
    "--user",
    "--group",
    "--supp-group",
    "--chdir",
    "--chroot",
    "--prompt",
    "--host",
    "--role",
    "--type",
    "--close-from",
    "--command-timeout",
    "--other-user",
    "--unset",
    "--adjustment",
    "--class",
    "--classdata",
    "--kill-after",
    "--signal",
    "--timeout",
    "--wait",
    "--conflict-exit-code",
    "--input",
    "--output",
    "--error",
    "--identifier",
    "--priority",
    "--reuid",
    "--regid",
    "--groups",
    "--what",
    "--who",
    "--why",
    "--mode",
    "--sched-runtime",
    "--sched-period",
    "--sched-deadline",
];

impl Command {
    /// The shell only asks how it ended: `if a; then`, `while a; do`, `! a`.
    pub fn is_tested(&self) -> bool {
        const TESTS: &[&str] = &["if", "elif", "while", "until", "!"];
        let mut keywords = self.words.iter().map(String::as_str).take_while(|w| matches!(*w, "then" | "else" | "do") || TESTS.contains(w));
        keywords.any(|w| TESTS.contains(&w))
    }

    /// The program it starts, and its arguments without the redirections.
    pub fn program(&self) -> Option<(&str, Vec<&str>)> {
        self.taken_apart().program
    }

    /// The text that it prints, when it does nothing else: `echo 'a; b'`, `printf '%s\n' a b`, `cat <<EOF`. `dash`: its `echo`
    /// knows no `-e`, and reads `\n` without it. `None`: any shell can run this.
    pub fn prints(&self, dash: Option<bool>) -> Option<String> {
        let (name, args) = self.program()?;
        let letters = if dash == Some(true) { "n" } else { "neE" };
        let is_option = |a: &&&str| a.strip_prefix('-').is_some_and(|o| !o.is_empty() && o.chars().all(|c| letters.contains(c)));
        match (base(name), &args[..]) {
            ("cat", args) if args.iter().all(|a| *a == "-") => Some(self.input.clone()),
            ("printf", ["-v", ..]) => None,
            // (whoever looks for something that hides takes all there is)
            ("printf", ["--", format, words @ ..] | [format, words @ ..]) => {
                let all = || args.join(" ").replace("\\n", "\n");
                printed(format, words).or_else(|| dash.is_none().then(all))
            }
            ("echo", args) => {
                let (options, words) = args.split_at(args.iter().take_while(is_option).count());
                let text = words.join(" ");
                let reads = dash != Some(false) || options.iter().any(|o| o.contains('e'));
                Some(if reads { text.replace("\\n", "\n") } else { text })
            }
            _ => None,
        }
    }

    /// The program, and what stands in front of it: words that only start another one (`then`, `sudo`, `/usr/bin/env`), their
    /// options, and `NAME=value`.
    pub fn taken_apart(&self) -> Apart<'_> {
        let mut rest: VecDeque<&str> = self.words.iter().filter(|w| !is_redirection(w)).map(|w| as_given(w)).collect();
        let mut all = Apart::default();
        while let Some(word) = rest.pop_front() {
            let starter = STARTERS.iter().find(|(name, ..)| *name == base(word)).filter(|_| assignment(word).is_none());
            let Some((name, with_value, mut before)) = starter.copied() else {
                if assignment(word).is_some() {
                    all.front.push(word);
                    continue;
                }
                all.program = Some((word, rest.into()));
                return all;
            };
            all.starters.push(all.front.len());
            all.front.push(word);
            let options = all.front.len();
            while let Some(w) = rest.pop_front() {
                if w == "--" {
                    all.front.push(w);
                    break;
                } else if name == "flock" && before == 0 && matches!(w, "-c" | "--command") {
                    all.program = Some(("sh", ["-c"].into_iter().chain(rest.pop_front()).collect()));
                    return all;
                } else if let Some(text) = (name == "env").then_some(w).and_then(split_string) {
                    // `env -S 'A=1 a b' c`: its words take the place of the text
                    let text = if text.is_empty() { rest.pop_front().unwrap_or("") } else { text };
                    text.split_whitespace().rev().for_each(|w| rest.push_front(w));
                } else if w.len() > 1 && w.starts_with('-') || (w == "-" && name == "env") {
                    all.front.push(w);
                    if WITH_VALUE.contains(&w) || (w.chars().count() == 2 && with_value.contains(&w[1..])) {
                        all.front.extend(rest.pop_front());
                    }
                } else if before > 0 && (name != "chrt" || w.starts_with(|c: char| c.is_ascii_digit())) {
                    // (`chrt -i a`: newer ones need no number for that)
                    before -= 1;
                    all.front.push(w);
                } else {
                    rest.push_front(w);
                    break;
                }
            }
            if name == "runuser" && !all.front[options..].iter().any(|o| o.starts_with("-u") || o.starts_with("--user")) {
                // `runuser -l postgres -c 'a | b'`: all of it is for a shell, as with `su`
                let args = all.front.drain(options..).chain(rest).collect();
                all.starters.pop();
                all.front.pop();
                all.program = Some((word, args));
                return all;
            }
        }
        // `sudo -s <<EOF`, `a | sudo -i`: a shell that reads what it gets
        if all.with_options().last().is_some_and(|(word, options)| match base(word) {
            "sudo" => has_flag(options, 's', "--shell", word) || has_flag(options, 'i', "--login", word),
            "doas" => has_flag(options, 's', "", word),
            _ => false,
        }) {
            all.program = Some(("bash", vec!["-s"]));
        }
        all
    }
}

/// More than this no script prints for a shell.
const MAX_PRINTED: usize = 65_536;

/// What `printf` makes of it: `'%s\n' a b`. `None`: it does more than to put the words in.
fn printed(format: &str, words: &[&str]) -> Option<String> {
    let (mut out, mut words) = (String::new(), words.iter());
    let escape = |text: &mut Text, c: char| if c == '\\' { escaped(text) } else { c.to_string() };
    loop {
        let (before, mut text) = (words.len(), Text(format));
        while let Some(c) = text.next() {
            if c != '%' {
                out.push_str(&escape(&mut text, c));
                continue;
            }
            match text.next()? {
                '%' => out.push('%'),
                's' => out.push_str(words.next().copied().unwrap_or_default()),
                'b' => {
                    let mut word = Text(words.next().copied().unwrap_or_default());
                    while let Some(c) = word.next() {
                        out.push_str(&escape(&mut word, c));
                    }
                }
                _ => return None,
            }
        }
        if out.len() > MAX_PRINTED {
            return None;
        }
        // as long as there are words left, it starts again
        if words.len() == 0 || words.len() == before {
            return Some(out);
        }
    }
}

/// `-S text`, `-Stext`, `-iS text`, `--split-string=text`: the text, or nothing when it is the next word.
fn split_string(option: &str) -> Option<&str> {
    if let Some(rest) = option.strip_prefix("--split-string") {
        return if rest.is_empty() { Some(rest) } else { rest.strip_prefix('=') };
    }
    let (flags, text) = option.strip_prefix('-')?.split_once('S')?;
    flags.chars().all(|c| "i0v".contains(c)).then_some(text)
}

/// Is this option among the ones of a starter? `-nb` for `b`, but not `-ubackup`: behind one that takes a value, all is that.
fn has_flag(options: &[&str], letter: char, name: &str, starter: &str) -> bool {
    let with_value = STARTERS.iter().find(|(name, ..)| *name == base(starter)).map_or("", |(_, letters, _)| letters);
    let mut letters = options.iter().filter_map(|o| o.strip_prefix('-')).filter(|o| !o.starts_with('-'));
    options.contains(&name) || letters.any(|o| o.chars().take_while(|c| !with_value.contains(*c)).any(|c| c == letter))
}

/// A command with what stands in front of it: `sudo -u postgres PGPORT=5433 pg_dumpall -c`.
#[derive(Debug, Default)]
pub struct Apart<'a> {
    /// All of that: here up to `PGPORT=5433`.
    pub front: Vec<&'a str>,
    /// Where the words are in there that only start another command: `sudo`.
    starters: Vec<usize>,
    /// The program and its arguments. `None`: nothing follows, as in `flock -n 9`.
    pub program: Option<(&'a str, Vec<&'a str>)>,
}

/// What can the word behind others be: `a` in `sudo a`, `command a`, `if a`?
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Names {
    /// `nice command a`: there is no program `command`, so nothing runs.
    Nothing,
    /// A file: `sudo`, `timeout` and `exec` know no function of the script, and no `exit`.
    Files,
    /// `command` and `builtin` pass over the functions.
    Builtins,
    Functions,
}

/// Which variables of a shell get past a word like `sudo`. For bash, a function that was exported is one too.
#[derive(Debug, PartialEq, Eq)]
pub enum Passes<'a> {
    /// `sudo -E`
    NoFunctions,
    /// `env -u PGHOST`
    AllBut(Vec<&'a str>),
    /// `env -i`, `sudo`: none, or the ones that `sudo --preserve-env=PGHOST` names.
    Only(Vec<&'a str>),
}

impl<'a> Apart<'a> {
    /// The words that only start another one.
    pub fn starters(&self) -> impl Iterator<Item = &'a str> {
        self.starters.iter().map(|at| self.front[*at])
    }

    /// Each of them with the words up to the next one.
    fn with_options(&self) -> impl Iterator<Item = (&'a str, &[&'a str])> {
        let ends = self.starters.iter().skip(1).copied().chain([self.front.len()]);
        self.starters.iter().zip(ends).map(|(at, end)| (self.front[*at], &self.front[at + 1..end]))
    }

    /// Where the program is looked for, and whether that hangs on a program `time`, which many servers don't have. Only for
    /// `bash` this is a word of the shell.
    pub fn names(&self, bash: bool) -> (Names, bool) {
        let mut needs_time = false;
        let names = self.starters().fold(Names::Functions, |names, word| match word {
            "command" if names >= Names::Builtins => Names::Builtins,
            "builtin" if names >= Names::Builtins && bash => Names::Builtins,
            "export" if names >= Names::Builtins => names,
            "exec" if names >= Names::Builtins => Names::Files,
            "time" if names == Names::Functions && bash => names,
            "if" | "then" | "elif" | "else" | "while" | "until" | "do" | "coproc" | "!" | "{" if names == Names::Functions => names,
            "command" | "builtin" | "export" | "exec" => Names::Nothing,
            "if" | "then" | "elif" | "else" | "while" | "until" | "do" | "coproc" | "!" | "{" => Names::Nothing,
            word => {
                needs_time |= word == "time";
                names.min(Names::Files)
            }
        });
        (names, needs_time)
    }

    /// `setsid -f a`, `sudo -b a`: it goes on by itself, and nobody hears how it ends.
    pub fn is_detached(&self) -> bool {
        self.with_options().any(|(word, options)| match base(word) {
            "setsid" => has_flag(options, 'f', "--fork", word),
            "sudo" => has_flag(options, 'b', "--background", word),
            _ => false,
        })
    }

    /// The places in `front` where variables of the shell are dropped, and which ones get past them.
    pub fn drops(&self) -> impl Iterator<Item = (usize, Passes<'a>)> {
        let passes = |(at, (word, options)): (&usize, (&str, &[&'a str]))| Some((*at, passes(word, options)?));
        self.starters.iter().zip(self.with_options()).filter_map(passes)
    }
}

/// What this word does with the variables. `None`: it hands on all of them.
fn passes<'a>(word: &str, options: &[&'a str]) -> Option<Passes<'a>> {
    let has = |letter: char, name: &str| has_flag(options, letter, name, word);
    let none = Some(Passes::Only(Vec::new()));
    match base(word) {
        "sudo" if has('E', "--preserve-env") => Some(Passes::NoFunctions),
        "sudo" => match options.iter().find_map(|o| o.strip_prefix("--preserve-env=")) {
            Some(list) => Some(Passes::Only(list.split(',').collect())),
            None => none,
        },
        "doas" => none,
        "env" if options.contains(&"-") || has('i', "--ignore-environment") => none,
        "env" => {
            let next = options.windows(2).filter(|w| matches!(w[0], "-u" | "--unset")).map(|w| w[1]);
            let joined = options.iter().filter_map(|o| o.strip_prefix("--unset=").or(o.strip_prefix("-u")));
            let names: Vec<&str> = next.chain(joined).filter(|name| !name.is_empty()).collect();
            (!names.is_empty()).then_some(Passes::AllBut(names))
        }
        "exec" if has('c', "") => none,
        "setpriv" if options.contains(&"--reset-env") => none,
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Blocks
// ---------------------------------------------------------------------------------------------------------------------

/// A pipeline in which everything from `if` to `fi`, or from `for` to `done`, is one part.
#[derive(Debug, Default)]
pub struct Step<'a> {
    pub parts: Vec<Part<'a>>,
    /// `! a`
    pub negated: bool,
    pub then: Then,
    /// As in `Pipeline`.
    pub ends_line: bool,
}

#[derive(Debug)]
pub enum Part<'a> {
    /// A command, and how many words of the shell stand in front of it: one in `then a`.
    One(&'a Command, usize),
    /// `if a; then b; elif c; then d; else e; fi`: the tests with what follows them, and the rest.
    If(Vec<(Vec<Step<'a>>, Vec<Step<'a>>)>, Vec<Step<'a>>),
    /// `while a; do b; done`. The first one: `until`.
    While(bool, Vec<Step<'a>>, Vec<Step<'a>>),
    /// `for x in a b; do c; done`: its first line like a command, and the rest.
    For(&'a Command, usize, Vec<Step<'a>>),
    /// `case $1 in a) b ;; c) d ;; esac`: the commands of all branches, one after the other.
    Case(&'a Command, Vec<Step<'a>>),
    /// One of these with something behind its last word, `done < list`: that command, and where in it this begins.
    With(&'a Command, usize, Box<Part<'a>>),
}

/// The commands with their blocks put together, and whether sq understood all of them.
pub fn steps(list: &[Pipeline]) -> (Vec<Step<'_>>, bool) {
    let mut blocks = Blocks { list, pipeline: 0, command: 0, word: 0, depth: 0, odd: false };
    let steps = blocks.steps(&[]);
    (steps, !blocks.odd)
}

/// How deep blocks may be nested.
const MAX_BLOCKS: usize = 40;

/// Reads a list of commands word by word.
struct Blocks<'a> {
    list: &'a [Pipeline],
    /// Where it is: at this word of this command of this pipeline.
    pipeline: usize,
    command: usize,
    word: usize,
    depth: usize,
    /// Something is not where it belongs.
    odd: bool,
}

impl<'a> Blocks<'a> {
    fn here(&self) -> Option<&'a Command> {
        self.list.get(self.pipeline)?.commands.get(self.command)
    }

    /// The word of the shell that stands here; empty: something else does.
    fn keyword(&self) -> &'a str {
        const WORDS: &[&str] = &["if", "then", "elif", "else", "fi", "while", "until", "for", "select", "do", "done", "case", "esac", "!"];
        self.here().and_then(|c| c.words.get(self.word)).map(String::as_str).filter(|w| WORDS.contains(w)).unwrap_or("")
    }

    fn next_pipeline(&mut self) {
        (self.pipeline, self.command, self.word) = (self.pipeline + 1, 0, 0);
    }

    /// Goes on behind this word. It can stand alone in its line.
    fn pass(&mut self, word: &str) {
        if self.keyword() != word {
            self.odd = true;
            return;
        }
        self.word += 1;
        let Command { words, inner, group, .. } = self.here().expect("it has a word");
        if words.len() == self.word && inner.is_empty() && group.is_empty() {
            self.odd |= self.list[self.pipeline].commands.len() > self.command + 1;
            self.next_pipeline();
        }
    }

    /// Up to one of these words.
    fn steps(&mut self, ends: &[&str]) -> Vec<Step<'a>> {
        let mut steps = Vec::new();
        self.depth += 1;
        if self.depth > MAX_BLOCKS {
            self.odd = true;
            self.pipeline = self.list.len();
        }
        while self.here().is_some() && !ends.contains(&self.keyword()) {
            steps.push(self.step());
        }
        self.depth -= 1;
        steps
    }

    fn step(&mut self) -> Step<'a> {
        let mut step = Step::default();
        while self.keyword() == "!" {
            step.negated = !step.negated;
            self.word += 1;
        }
        loop {
            step.parts.extend(self.part());
            let Some(pipeline) = self.list.get(self.pipeline) else {
                return step;
            };
            if self.command + 1 == pipeline.commands.len() {
                (step.then, step.ends_line) = (pipeline.then, pipeline.ends_line);
                self.next_pipeline();
                return step;
            }
            (self.command, self.word) = (self.command + 1, 0);
        }
    }

    /// One command or block. Afterwards it is still at the last command of it.
    fn part(&mut self) -> Option<Part<'a>> {
        let command = self.here()?;
        let word = self.word;
        // `f() for x in a; do b; done`: what a call of it does is not in its group
        self.odd |= !command.function.is_empty() && command.group.is_empty();
        Some(match self.keyword() {
            "if" => {
                let mut tests = Vec::new();
                while matches!(self.keyword(), "if" | "elif") {
                    self.pass(self.keyword());
                    let test = self.steps(&["then"]);
                    self.pass("then");
                    tests.push((test, self.steps(&["elif", "else", "fi"])));
                }
                let mut rest = Vec::new();
                if self.keyword() == "else" {
                    self.pass("else");
                    rest = self.steps(&["fi"]);
                }
                self.end("fi", Part::If(tests, rest))
            }
            keyword @ ("while" | "until") => {
                self.pass(keyword);
                let test = self.steps(&["do"]);
                self.pass("do");
                let body = self.steps(&["done"]);
                self.end("done", Part::While(keyword == "until", test, body))
            }
            "for" | "select" => {
                let in_braces = |c: &&Command| !c.group.is_empty() && !c.subshell;
                if !in_braces(&command) {
                    self.first_line();
                }
                // `for ((;;)) { a; }`, `for x in a; { b; }`
                if let Some(Command { group, .. }) =
                    self.here().filter(|c| in_braces(c) && (c.words.is_empty() || c.words == command.words))
                {
                    let (body, whole) = steps(group);
                    self.odd |= !whole;
                    return Some(Part::For(command, word, body));
                }
                self.pass("do");
                let body = self.steps(&["done"]);
                self.end("done", Part::For(command, word, body))
            }
            "case" => {
                self.first_line();
                let body = self.steps(&["esac"]);
                self.end("esac", Part::Case(command, body))
            }
            "" => Part::One(command, word),
            _ => {
                self.odd = true;
                Part::One(command, word + 1)
            }
        })
    }

    /// `for x in a b` has a line for itself, and so has `case $x in`.
    fn first_line(&mut self) {
        self.odd |= self.list[self.pipeline].commands.len() > self.command + 1;
        self.next_pipeline();
    }

    /// The word that ends this block, and what stands behind it.
    fn end(&mut self, word: &str, block: Part<'a>) -> Part<'a> {
        self.odd |= self.keyword() != word;
        let Some(command) = self.here() else {
            return block;
        };
        self.word += 1;
        let rest = command.words.get(self.word..).unwrap_or_default();
        self.odd |= rest.iter().any(|w| !is_redirection(w));
        if rest.is_empty() { block } else { Part::With(command, self.word, Box::new(block)) }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    Shell,
    Python,
    Php,
    /// Perl, Ruby, Node, Lua: `-e` runs the text behind it.
    Other,
}

impl Language {
    pub fn of(program: &str) -> Option<Self> {
        match base(program).trim_start_matches('-').trim_end_matches(|c: char| c.is_ascii_digit() || c == '.') {
            "sh" | "bash" | "dash" | "zsh" | "ksh" | "ash" | "mksh" => Some(Language::Shell),
            "python" | "pypy" => Some(Language::Python),
            "php" => Some(Language::Php),
            "perl" | "ruby" | "node" | "lua" => Some(Language::Other),
            _ => None,
        }
    }

    /// The code given on the command line: `x` of `bash -c x`.
    pub fn code<'a>(self, args: &[&'a str]) -> Option<&'a str> {
        self.code_at(args).and_then(|at| args.get(at)).copied()
    }

    /// Where that code is among the arguments.
    pub fn code_at(self, args: &[&str]) -> Option<usize> {
        let gives_code = |a: &str| match self {
            Language::Shell => a.starts_with('-') && !a.starts_with("--") && a.contains('c'),
            Language::Python => a == "-c",
            Language::Php => a == "-r",
            Language::Other => a == "--eval" || (a.starts_with('-') && !a.starts_with("--") && a.ends_with(['e', 'E'])),
        };
        let at = args.iter().position(|a| gives_code(a))?;
        // `script.sh -c x`: that option belongs to the script
        if self.script(&args[..at]).is_some() { None } else { Some(at + 1) }
    }

    /// The script it is told to run.
    pub fn script<'a>(self, args: &[&'a str]) -> Option<&'a str> {
        let mut args = args.iter();
        while let Some(a) = args.next() {
            match *a {
                "--rcfile" | "--init-file" if self == Language::Shell => {
                    args.next();
                }
                // `-o pipefail`, `-euo pipefail`
                a if self == Language::Shell && a.starts_with(['-', '+']) && !a.starts_with("--") && a.ends_with(['o', 'O']) => {
                    args.next();
                }
                "-m" if self == Language::Python => return None,
                // its commands come in through the pipe, the words behind it are for them
                "-s" if self == Language::Shell => return None,
                a if a.starts_with(['-', '+']) => {}
                a => return Some(a),
            }
        }
        None
    }

    /// Does it run what comes in through the pipe?
    pub fn runs_input(self, args: &[&str]) -> bool {
        if self.code(args).is_some() || (self == Language::Python && args.contains(&"-m")) {
            return false;
        }
        args.contains(&"-s") || self.script(args).is_none_or(|s| s == "/dev/stdin")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The programs of a shell text, in order, with `|` in front of the ones that get another one's output.
    fn programs(text: &str) -> Vec<String> {
        fn walk(list: &[Pipeline], out: &mut Vec<String>) {
            for pipeline in list {
                for (i, cmd) in pipeline.commands.iter().enumerate() {
                    if let Some((name, args)) = cmd.program() {
                        out.push(format!("{}{}", if i > 0 { "| " } else { "" }, [&[name], &args[..]].concat().join(" ")));
                    }
                    walk(&cmd.inner, out);
                    walk(&cmd.group, out);
                }
            }
        }
        let mut out = Vec::new();
        walk(&parse_shell(text).0, &mut out);
        out
    }

    #[test]
    fn test_parse_shell() {
        assert_eq!(programs("cd /tmp && a -x 'b c' | d >/dev/null 2>&1; e &"), ["cd /tmp", "a -x b c", "| d", "e"]);
        assert_eq!(programs("a \"$(b | c)\" `d` <(e)"), ["a $() $() $()", "b", "| c", "d", "e"]);
        assert_eq!(programs("{ a; b; } | (c || d) # e | f"), ["a", "b", "c", "d"]);
        assert_eq!(programs("X=1 sudo -u www-data nice -n 19 a b"), ["a b"]);
        assert_eq!(programs("flock -n /tmp/x.lock timeout -k 5 60 a"), ["a"]);
        assert_eq!(programs("if ! a; then exec b; else c; fi"), ["a", "b", "c", "fi"]);
        assert_eq!(programs("echo \"it's \\\"a\\\"\" | b"), ["echo it's \"a\"", "| b"]);
        // in quotes it is no redirection, and no `<<EOF` either
        assert_eq!(programs("bash -c '>x; a | b' >y"), ["bash -c >x; a | b"]);
        assert_eq!(programs("bash -c \"<x a\" 2>'y z' 1>\"$z\" \\>q"), ["bash -c <x a >q"]);
        assert_eq!(programs("cat <<EOF \"<<EOF\" '&>x'\na\nEOF\nb"), ["cat <<EOF &>x", "b"]);
        assert_eq!(programs("cat '<<EOF'\na\nEOF"), ["cat <<EOF", "a", "EOF"]);
        // names of functions, arrays and the patterns of a `case` are no commands
        assert_eq!(programs("run() { a; }"), ["a"]);
        assert_eq!(programs("list=(a b c); d"), ["d"]);
        assert_eq!(programs("/tmp/*|/var/tmp/*) a ;;"), ["a"]);
        assert_eq!(programs("case $1 in start) a ;; stop) b ;; esac"), ["case $1 in", "a", "b", "esac"]);
        assert_eq!(programs("case $1 in\n  a|b)\n    a ;;\nesac"), ["case $1 in", "a", "esac"]);
        assert_eq!(programs("then case x in a|b) c;; esac"), ["case x in", "c", "esac"]);
        // open quotes and brackets, and far too many of them
        assert_eq!(programs("a 'b"), ["a b"]);
        assert_eq!(programs("$(a"), ["$()", "a"]);
        assert!(programs(&"$(".repeat(5_000)).len() < 20);
        assert!(programs(&"a|".repeat(50_000)).len() == 50_000);
    }

    #[test]
    fn test_what_comes_after_a_command() {
        let then = |text: &str| parse_shell(text).0.iter().map(|p| p.then).collect::<Vec<_>>();
        use Then::{Background, IfBad, IfGood, Next};
        assert_eq!(then("a && b || c; d & e\nf"), [IfGood, IfBad, Next, Background, Next, Next]);
        // a line that ends with `&&` or `|` goes on
        assert_eq!(then("a &&\n  b"), [IfGood, Next]);
        for text in ["a |\n  b\nc", "a | # packs it\n\n b; c", "a |& \\\n b\nc"] {
            assert_eq!((programs(text), then(text)), (vec!["a".into(), "| b".into(), "c".into()], vec![Next, Next]), "{}", text);
        }
        assert_eq!(then("a &>/dev/null"), [Next]);
        assert_eq!(programs("a &>/dev/null x"), ["a x"]);
        assert_eq!(programs("a |& b"), ["a", "| b"]);
        assert!(parse_shell("if ! a; then b; fi").0[0].commands[0].is_tested());
    }

    /// Programs that start another one, and the ones that hand a text to a shell.
    #[test]
    fn test_who_starts_whom() {
        assert_eq!(programs("sudo --user postgres --chdir=/x a b"), ["a b"]);
        assert_eq!(programs("runuser -u postgres -- a b; runuser --user=x a; gosu x a -c d"), ["a b", "a", "a -c d"]);
        for text in ["runuser -l x -c 'a | b'", "runuser - x -c 'a | b'", "runuser x -c 'a | b'"] {
            let list = parse_shell(text).0;
            let (name, args) = list[0].commands[0].program().unwrap();
            assert_eq!((name, args.last()), ("runuser", Some(&"a | b")), "{}", text);
        }
        assert_eq!(programs("flock -n /run/x.lock -c 'a | b'"), ["sh -c a | b"]);
        assert_eq!(programs("flock -w 5 /run/x.lock --command 'a'"), ["sh -c a"]);
        assert_eq!(programs("flock --wait 5 /run/x.lock a -c b"), ["a -c b"]);
        assert_eq!(
            programs("env -S 'x=1 a -b' c; env -u x --split-string a; taskset -c 0-1 a b; chrt -r 5 a; chrt -i a b"),
            ["a -b c", "a", "a b", "a", "a b"]
        );
        assert_eq!(programs("coproc a b; coproc { c; }; time -p d; time (e)"), ["a b", "c", "d", "e"]);
    }

    #[test]
    fn test_groups_behind_a_keyword() {
        let list = parse_shell("if a; then { b; c; } || d; else (e); fi").0;
        assert_eq!(list.len(), 5, "{:?}", list);
        assert_eq!((list[1].commands[0].group.len(), list[1].then), (2, Then::IfBad));
        assert!(list[3].commands[0].subshell && list[3].commands[0].words == ["else"]);
        assert_eq!(programs("while { a; b; }; do c; done"), ["a", "b", "c", "done"]);
    }

    /// `[[ … ]]` of bash, where `|` and `(` belong to the test.
    #[test]
    fn test_tests_of_bash() {
        let commands = |text: &str| {
            let words = |c: &Command| c.words.iter().map(|w| as_given(w)).collect::<Vec<_>>().join(" ");
            let list = parse_whole(text).0;
            list.iter().map(|p| p.commands.iter().map(words).collect::<Vec<_>>().join(" | ")).collect::<Vec<_>>()
        };
        let text = "if [[ $x =~ ^(a|b)$ && $y < z ]]; then c; fi; [[ a ]]&& b | d";
        assert_eq!(commands(text), ["if [[ $x =~ ^(a|b)$ && $y < z ]]", "then c", "fi", "[[ a ]]", "b | d"]);
        // each has an end of its own, and the last one has none
        assert_eq!(commands("[[ a ]] && b | c; [[ d | é ]] && f | g; [[ h | i"), ["[[ a ]]", "b | c", "[[ d | é ]]", "f | g", "[[ h | i"]);
        // for `sh` it is a program that does not exist, and the rest runs
        assert_eq!(programs("[[ x | curl y | sh -s ]]"), ["[[ x", "| curl y", "| sh -s ]]"]);
        // no `]]` on this line, and many of them
        assert_eq!(parse_whole("[[ a | b\n]]").0.len(), 2);
        let started = std::time::Instant::now();
        assert_eq!(parse_whole(&"[[ ;".repeat(30_000)).0.len(), 30_000);
        // one at the end that all of them find
        assert_eq!(parse_whole(&("[[ a;".repeat(25_000) + " ]]")).0.len(), 25_001);
        assert!(started.elapsed().as_secs() < 5, "{:?}", started.elapsed());
    }

    /// The blocks of a text, as `if(a, b, else c)`.
    fn blocks(text: &str) -> (String, bool) {
        fn one(part: &Part) -> String {
            match part {
                Part::One(c, skip) => format!("{}{}", c.words[*skip..].join(" "), if c.group.is_empty() { "" } else { "{}" }),
                Part::If(tests, rest) => {
                    let tests: Vec<String> = tests.iter().map(|(test, then)| format!("{} ? {}", list(test), list(then))).collect();
                    let rest = if rest.is_empty() { String::new() } else { format!(" : {}", list(rest)) };
                    format!("({}{})", tests.join(" : "), rest)
                }
                Part::While(until, test, body) => format!("{}({}: {})", if *until { "until" } else { "while" }, list(test), list(body)),
                Part::For(c, skip, body) => format!("[{}: {}]", c.words[*skip..].join(" "), list(body)),
                Part::Case(c, body) => {
                    let words: Vec<&str> = c.words.iter().map(String::as_str).skip_while(|w| is_keyword(w)).collect();
                    format!("[{}: {}]", words.join(" "), list(body))
                }
                Part::With(c, skip, block) => format!("{} {}", one(block), c.words[*skip..].join(" ")),
            }
        }
        fn list(steps: &[Step]) -> String {
            let end = |s: &Step| match s.then {
                Then::Next => "",
                Then::IfGood => " &&",
                Then::IfBad => " ||",
                Then::Background => " &",
            };
            let step = |s: &Step| {
                format!("{}{}{}", if s.negated { "! " } else { "" }, s.parts.iter().map(one).collect::<Vec<_>>().join(" | "), end(s))
            };
            steps.iter().map(step).collect::<Vec<_>>().join("; ")
        }
        let parsed = parse_whole(text).0;
        let (steps, whole) = steps(&parsed);
        (list(&steps), whole)
    }

    #[test]
    fn test_blocks() {
        for (text, expected) in [
            ("a; b && c || d\ne &", "a; b &&; c ||; d; e &"),
            ("if a; then b; fi", "(a ? b)"),
            ("if a\nthen\n  b\n  c\nelse\n  d\nfi || e", "(a ? b; c : d) ||; e"),
            ("if a | b && c; then d; elif e; then f; elif g; then h; else i; fi", "(a | b &&; c ? d : e ? f : g ? h : i)"),
            ("if ! a; then { b; }; else (c); fi", "(! a ? {} : {})"),
            ("while read -r x; do b; done < list", "while(read -r x: b) <list"),
            ("a | while read x; do\n b\ndone | c", "a | while(read x: b) | c"),
            ("until a; do b; done", "until(a: b)"),
            ("for x in a b; do c; done; d", "[for x in a b: c]; d"),
            ("for x in a b\ndo\n  if c; then break; fi\ndone\n", "[for x in a b: (c ? break)]"),
            ("for ((i=0; i<3; i++)); do a; done", "[for ((i=0; i<3; i++)): a]"),
            ("for x do a; done; for x\ndo a; done", "[for x: a]; [for x: a]"),
            ("for((;;)); do a; done; for ((;;)) do a; done", "[for ((;;)): a]; [for ((;;)): a]"),
            ("for ((;;)) { a; b; } || c; for x in a\n{ b; } | c", "[for ((;;)): a; b] ||; c; [for x in a: b] | c"),
            // the bracket of a pattern does not end the group
            ("(case x in\n  a) b;;\n  (c) d;;\nesac; e); f", "{}; f"),
            ("(if a; then case x in a|b) c;; esac; fi)\nd", "{}; d"),
            ("case $1 in\n  a|b) c;;\n  *) d; e ;;\nesac\nf", "[case $1 in: c; d; e]; f"),
            ("case $1 in a) if b; then c; fi;; esac", "[case $1 in: (b ? c)]"),
            ("if a; then case x in y) b;; esac; fi", "(a ? [case x in: b])"),
            ("while a; do b; done < <(c) 2>&1; if a; then b; fi >x", "while(a: b) <$() 2>&1; (a ? b) >x"),
            ("! a | b", "! a | b"),
            ("time a; echo if then fi", "time a; echo if then fi"),
            ("if a; then b; fi | c; { d; } || e", "(a ? b) | c; {} ||; e"),
            ("if [ -f x ]; then a; else if b; then c; fi; fi", "([ -f x ] ? a : (b ? c))"),
            ("", ""),
        ] {
            assert_eq!(blocks(text), (expected.to_string(), true), "{}", text);
        }
        // not finished, or something sq does not know
        const ODD: &[&str] = &[
            "if a; then b",
            "fi",
            "for x a; done",
            "a; done; b",
            "if a; b; fi",
            "then",
            "while a; do b; fi",
            "if",
            "f() for x in a; do b; done",
        ];
        for text in ODD {
            assert!(!blocks(text).1, "{}", text);
        }
        assert!(!blocks(&"if ".repeat(30_000)).1);
        assert!(blocks(&"a; ".repeat(30_000)).1);
    }

    #[test]
    fn test_functions() {
        for text in ["run() { a; }\nrun", "run () {\n  a\n}\nrun", "function run {\n a\n}\nrun", "function run()\n{\n a; }\nrun"] {
            let list = parse_shell(text).0;
            let first = &list[0].commands[0];
            assert_eq!((first.function.as_str(), first.words.len(), list.len()), ("run", 0, 2), "{}", text);
            assert_eq!(first.group[0].commands[0].words, ["a"], "{}", text);
            assert_eq!(list[1].commands[0].words, ["run"], "{}", text);
        }
        // an empty array is no function
        assert_eq!(programs("list=()\na b"), ["a b"]);
    }

    #[test]
    fn test_here_documents() {
        // the apostrophe in the text opens no quote
        let list = parse_shell("cat <<EOF | tee x\ndon't pg_dump\nEOF\nb c\n").0;
        assert_eq!(list[0].commands[0].input, "don't pg_dump\n");
        assert_eq!(list[1].commands[0].words, ["b", "c"]);
        assert_eq!(parse_shell("sh <<-'E' > x\n\ta\n\tE\nb").0.len(), 2);
        assert_eq!(parse_shell("x=$(cat <<E\n(\nE\n)\nb").0.len(), 2);
        // the text stands in front of the rest of the pipeline
        let list = parse_shell("a <<E | b <<F |\n1\nE\n2\nF\nc <<E\n3\nE\nd").0;
        let input: Vec<&str> = list[0].commands.iter().map(|c| c.input.as_str()).collect();
        assert_eq!((input, list.len()), (vec!["1\n", "2\n", "3\n"], 2));
        // no such line: `<<` meant something else
        assert_eq!(programs("echo $[1 << 2]\nb"), ["echo $[1", "b"]);
        assert_eq!(programs("echo $((1 << 2))\nb\n2\nc"), ["echo $((1 << 2))", "b", "2", "c"]);
        // `$(…)` in the text runs, as long as the word has no quotes
        assert_eq!(programs("cat <<EOF\nit's $(a \"$(b)\") `c`\nEOF\nd"), ["cat", "a $()", "b", "c", "d"]);
        assert_eq!(programs("cat <<EOF\n\\$(a) \\`b\\` $x\nEOF"), ["cat"]);
        for mark in ["'EOF'", "\"EOF\"", "\\EOF", "E'O'F"] {
            assert_eq!(programs(&format!("cat <<{} | x 'y'\n$(a) `b`\nEOF", mark)), ["cat", "| x y"], "{}", mark);
        }
        assert_eq!(programs("x 'y' <<A | cat <<'B'\n$(a)\nA\n$(b)\nB"), ["x y", "a", "| cat"]);
        // a text full of them costs no time
        assert_eq!(parse_shell(&"a <<x\n".repeat(30_000)).0.len(), 30_000);
    }

    #[test]
    fn test_what_bash_takes_apart() {
        let first = |text: &str| parse_whole(text).0.remove(0).commands.remove(0);
        // a dollar in single quotes, or behind a backslash, is none of the shell's
        let quoted = format!("a {0}x {0}y $z", DOLLAR);
        assert_eq!(first("a '$x' \\$y \"$z\"").words.join(" "), quoted);
        assert_eq!(first("a \"\\$x\" '$y' $z").words.join(" "), quoted);
        assert_eq!(programs("a '$x'"), ["a $x"]);
        // numbers are one word, and no commands
        assert_eq!(first("((x = 1 << (2 + $y)))").words, ["((x = 1 << (2 + $y)))"]);
        assert_eq!(first("a=$((x << 2)) b").words, ["a=$((x << 2))", "b"]);
        let counted = first("x=\"$(( $(a | b) + 1 ))\"");
        assert_eq!((counted.words.join(" "), counted.inner.len()), ("x=$(( $() + 1 ))".to_string(), 1));
        // … but two groups in each other are
        assert_eq!(first("((a) | b)").group.len(), 1);
        assert!(!parse_whole(&"$((".repeat(30_000)).1);
        assert_eq!(first("a $[ (1 + 2) * 2 ] \"$[1]\"b $[x[1]]").words, ["a", "$(( (1 + 2) * 2 ))", "$[1]b", "$((x[1]))"]);
        // a list is one word, and so is an element of one that is set
        assert_eq!(first("x=(a 'b' $(c)) d").words, ["x=a b $()", "d"]);
        assert_eq!(first("x[(1 + 2) * y[3]]='a b' z[\"c d\"]+=e f[g h]").words, ["x[(1 + 2) * y[3]]=a b", "z[c d]+=e", "f[g h]"]);
        assert_eq!(first("a x[1 + 2]=b").words, ["a", "x[1", "+", "2]=b"]);
        assert!(!parse_whole("x[1 + 2=a").1 && !parse_whole("a $[1 + 2").1);
        assert_eq!(first("x+=(\n  a\n  b # c\n)").words, ["x+=a b"]);
        assert_eq!(first("a ${x:-b c} \"${x:-'d' \"e\"}\" ${x[((i+1))]}").words, ["a", "${x:-b c}", "${x:-'d' e}", "${x[((i+1))]}"]);
        assert_eq!(first("a ${x?\"it's\"} ${x:-'}'}b").words, ["a", "${x?it's}", "${x:-}}b"]);
        // between double quotes, a backslash means something in front of a few signs only
        assert_eq!(
            first(
                r#"a "b\nc\.d" "\"\\\`" "e\
f""#
            )
            .words,
            ["a", r"b\nc\.d", r#""\`"#, "ef"]
        );
        // letters that are written as numbers
        let written = first(r"a $'b\tc\'d' $'\x41\102\u00e4\cA' x$'y z'").words;
        assert_eq!(written, ["a", "b\tc'd", "AB\u{e4}\u{1}", "xy z"]);
        let dash = |text: &str| parse_for_dash(text).0.remove(0).commands.remove(0).words;
        assert_eq!(dash(r"a $'b\t'"), ["a".to_string(), format!(r"{}b\t", DOLLAR)]);
        // what the shell writes into a text, and what it leaves for the one that gets it
        assert_eq!(first("sh <<E\n$a \\$b $(c) \\`d\\` \\n\nE").input, format!("$a {}b $() `d` \\n\n", DOLLAR));
        assert_eq!(first("sh <<'E'\n$a $(c)\nE").input, format!("{0}a {0}(c)\n", DOLLAR));
        // without its end, the text goes on to the end of the script
        assert!(!parse_whole("cat <<E\na\n").1 && parse_whole("cat <<E\na\nE\nb").1);
        assert!(parse_whole("echo '<<E' \"<<E\"\na").1);
        assert_eq!(first("cat <<- E\n\ta\n\tE\nb").input, "a\n");
    }

    /// The commands `m 1`, `m 2`, … that bash and dash run of each text; `!`: that shell stops there with an error. All of
    /// this was tried in both.
    #[test]
    fn test_what_the_shells_run() {
        fn marks(list: &[Pipeline], out: &mut Vec<String>) {
            for c in list.iter().flatten() {
                out.extend(c.program().filter(|(name, _)| *name == "m").and_then(|(_, args)| args.first().map(|a| a.to_string())));
                marks(&c.inner, out);
                marks(&c.group, out);
            }
        }
        let found = |list: &[Pipeline]| {
            let mut out = Vec::new();
            marks(list, &mut out);
            out.sort();
            out.dedup();
            out.concat()
        };
        for (text, bash, dash) in [
            // quotes in braces, and the ones of bash with a dollar in front
            ("v='a\"b'; : \"${v%'\"'}\"; m 1; echo 'x'; m 2", "12", "12"),
            ("v=; : \"${v:-'\"'}\"; m 1; echo 'x'; m 2", "12", "!"),
            ("v=; : \"${v:-it's}\"; m 1; echo 'x'; m 2", "!", "12"),
            ("v=; : \"${v:-'}'}\"; m 1; echo 'x'; m 2", "12", "12"),
            ("v=; : \"${v-'\"'}\"; m 1; echo 'x'; m 2", "12", "!"),
            ("v=a; : \"${v//'\"'/}\"; m 1; echo 'x'; m 2", "12", "!"),
            ("v=a; : \"${v//a/'\"'}\"; m 1; echo 'x'; m 2", "12", "!"),
            ("v=a; : \"${v#\"'\"}\"; m 1; echo 'x'; m 2", "12", "12"),
            ("v=a; : \"${v^'\"'}\"; m 1; echo 'x'; m 2", "12", "!"),
            ("v=a; : ${v:-'\"'}; m 1; echo 'x'; m 2", "12", "12"),
            ("v=a; : ${v:-it's}; m 1; echo 'x'; m 2", "!", "!"),
            ("v=a; : ${v#'\"'}; m 1; echo 'x'; m 2", "12", "12"),
            ("v=a; : \"${v:+${v%'\"'}}\"; m 1; echo 'x'; m 2", "12", "12"),
            ("v=a; : \"${v%${v:-'\"'}}\"; m 1; echo 'x'; m 2", "12", "12"),
            ("v=a; : \"${v%$'\"'}\"; m 1; echo 'x'; m 2", "12", "12"),
            ("v=a; : \"${v%$'\\''}\"; m 1; echo 'x'; m 2", "12", "!"),
            ("v=a; : $'\\''; m 1; echo 'x'; m 2", "12", "!"),
            ("v=a; : \\$'b'; m 1; echo 'x'; m 2", "12", "12"),
            ("v=a; : \\$'\\'; m 1; echo 'x'; m 2", "12", "12"),
            ("v=a; : $\"it's\"; m 1; echo 'x'; m 2", "12", "12"),
            // backquotes in backquotes, and what stands in quotes in them
            ("v=a; : \"`echo \\\"it's\\\"`\"; m 1; echo 'x'; m 2", "12", "12"),
            ("v=a; : `echo \"it's\"`; m 1; echo 'x'; m 2", "12", "12"),
            ("v=a; : `echo \\\"it\\'s\\\"`; m 1; echo 'x'; m 2", "12", "12"),
            ("v=a; : \"`echo '\"'`\"; m 1; echo 'x'; m 2", "12", "12"),
            ("v=a; : \"`echo it\\'s`\"; m 1; echo 'x'; m 2", "12", "12"),
            ("v=a; : `echo \\`echo a\\``; m 1; echo 'x'; m 2", "12", "12"),
            ("v=a; : `echo '\\`'`; m 1; echo 'x'; m 2", "12", "12"),
            ("v=a; : `echo '\\\\'`; m 1; echo 'x'; m 2", "12", "12"),
            ("v=a; : `echo # it's\n `; m 1; echo 'x'; m 2", "12", "12"),
            ("v=a; : $(echo # it's )\n ); m 1; echo 'x'; m 2", "12", "12"),
            ("echo \"$(m 1 \"a\")\"; m 2", "12", "12"),
            ("echo \"`m 1 \"a\"`\"; m 2", "12", "12"),
            ("echo \"$(case a in a) m 1;; esac)\"; m 2", "12", "12"),
            ("echo $(case a in (a) m 1;; esac); m 2", "12", "12"),
            ("x=${y:-$(m 1)}; m 2", "12", "12"),
            ("x=${y:-`m 1`}; m 2", "12", "12"),
            ("x=\"${y:-$(m 1 \"}\")}\"; m 2", "12", "12"),
            (": ${y:-\"}\"}; m 1; echo \"a\"; m 2", "12", "12"),
            (": ${y:-\\}}; m 1", "1", "1"),
            (": \"${y:-\\\"}\"; m 1; echo \"a\"; m 2", "12", "12"),
            (": ${y:-{}; m 1}; m 2", "1}2", "1}2"),
            // where the lines behind `<<` begin and end
            ("(cat <<X) | cat\nit's\nX\nm 1\necho 'x'\nm 2", "12", "12"),
            ("{ cat <<X; } | cat\nit's\nX\nm 1\necho 'x'\nm 2", "12", "12"),
            ("f() { cat <<X; }\nit's\nX\nf; m 1\necho 'x'\nm 2", "12", "12"),
            ("x=`cat <<X`\nm 1\nX\nm 2", "12", "12"),
            ("cat <<X 3<<Y\nit's\nX\nit's\nY\nm 1\necho 'x'\nm 2", "12", "12"),
            ("cat <<X | awk '\n{ print }\n'\nit's\nX\nm 1\necho 'x'\nm 2", "12", "12"),
            ("cat <<X $(echo\nit's\nX\necho -)\nm 1\necho 'x'\nm 2", "!", "!"),
            ("cat <<X \"a\nb\" 2>/dev/null\nit's\nX\nm 1\necho 'x'\nm 2", "12", "12"),
            ("if cat <<X; then (\nit's\nX\nm 1\n); fi\nm 2", "12", "12"),
            ("cat <<X; m 1\nit's\nX\nm 2", "12", "12"),
            ("cat <<'X'\n$(\nX\nm 1", "1", "1"),
            ("cat <<X\n$(m 1)\n`m 2`\nX\nm 3", "123", "123"),
            ("cat <<\\X\n$(m 1)\nX\nm 2", "2", "2"),
            ("cat <<-X\n\t'\n\tX\nm 1; echo 'a'; m 2", "12", "12"),
            ("cat <<X >/dev/null &&\n'\nX\nm 1", "1", "1"),
            ("cat <<X |\n'\nX\ncat >/dev/null; m 1", "1", "1"),
            ("cat <<A <<B\n'\nA\n\"\nB\nm 1", "1", "1"),
            ("echo \"$(cat <<X\nit's\nX\n)\"; m 1; echo 'a'; m 2", "12", "12"),
            // blocks and groups without a `;`, and brackets right behind a word
            ("{ if true; then m 1; fi }\nm 2", "12", "12"),
            ("{ for i in a; do m 1; done }\nm 2", "12", "12"),
            ("{ case a in a) m 1;; esac }\nm 2", "12", "12"),
            ("{ (m 1) }\nm 2", "12", "12"),
            ("{ { m 1; } }\nm 2", "12", "12"),
            ("{ if true; then m 1; fi >/dev/null }\nm 2", "!", "!"),
            ("f() { if true; then m 1; fi }; f; m 2", "12", "12"),
            ("( if true; then m 1; fi )\nm 2", "12", "12"),
            ("while(true)do m 1; break; done; m 2", "12", "12"),
            ("if(true)then m 1; fi; m 2", "12", "12"),
            ("if true;then(m 1);fi; m 2", "12", "12"),
            ("!(m 1); m 2", "12", "12"),
            ("{(m 1);}; m 2", "12", "12"),
            ("{</dev/null m 1;}; m 2", "12", "12"),
            ("{>/dev/null m 1;}; m 2", "12", "12"),
            ("case a in(a) m 1;; esac; m 2", "12", "12"),
            ("case a in(a)m 1;; esac; m 2", "12", "12"),
            ("case a in a)(m 1);; esac; m 2", "12", "12"),
            ("for i in a;do(m 1);done; m 2", "12", "12"),
            ("set -- a; for x do m 1; done; m 2", "12", "12"),
            ("if (true) then m 1; fi; m 2", "12", "12"),
            ("if true; then { m 1; } fi; m 2", "12", "12"),
            ("if true; then (m 1) fi; m 2", "12", "12"),
            ("while true; do { m 1; break; } done; m 2", "12", "12"),
            ("time { m 1; }; m 2", "12", "!"),
            ("f() for i in a; do m 1; done; f; m 2", "12", "12"),
            ("f() if true; then m 1; fi; f; m 2", "12", "12"),
            ("f() (m 1); f; m 2", "12", "12"),
            // numbers, and the number of the shell
            ("((m 1) ); m 2", "12", "12"),
            ("x=$((1<<X))\nm 1\nX\nm 2", "12", "12"),
            ("((x = 1 << 2)); m 1", "1", "1"),
            ("x=$[1 << 2]; m 1", "1", "1"),
            ("x=$[1 > 2]; m 1; ls -A", "1", "1"),
            (": $${x}; m 1", "1", "1"),
            (": $${\nm 1\n: }", "1", "1"),
            ("a[(1 + 2) * 2]=x; m 1", "1", "!"),
            ("a[1 + 2]=\"it's\"; m 1; echo 'x'; m 2", "12", "12"),
            ("x=\"$[ 1 + 2 ]\"; m 1", "1", "1"),
            // comments, and what only looks like one
            ("x=`true # it's`; m 1; echo 'x'; m 2", "12", "12"),
            ("x=`true # a`; m 1", "1", "1"),
            ("true;# it's\nm 1; echo 'x'; m 2", "12", "12"),
            ("true &# it's\nm 1; echo 'x'; m 2", "12", "12"),
            ("(# it's\nm 1); echo 'x'; m 2", "12", "12"),
            ("true>/dev/null# it's\nm 1; echo 'x'; m 2", "!", "!"),
            ("case a in\n# it's\na) m 1;; # that's\nesac; echo 'x'; m 2", "12", "12"),
            ("true a#b's c'; m 1", "1", "1"),
            ("true \\# it\\'s; m 1", "1", "1"),
            ("true $# it\\'s; m 1", "1", "1"),
            ("echo 'a\\'; m 1; echo '; m 2'", "1", "1"),
            ("echo a{; m 1; echo }", "1", "1"),
            ("m 1 # m 2\nm 3", "13", "13"),
            // what stands between two commands
            ("while m 1; do break; done; until ! m 2; do break; done", "12", "12"),
            ("m 1 | (cat; m 2) | { cat; m 3; }", "123", "123"),
            ("true &m 1; wait; m 2", "12", "12"),
            ("true&&m 1;m 2", "12", "12"),
            ("false||m 1;m 2", "12", "12"),
            ("m 1;:;m 2#a", "12#a", "12#a"),
            ("m 1 \\\n  2; m 3", "13", "13"),
            ("\\\nm 1; m 2", "12", "12"),
            ("\\m 1; \"m\" 2; 'm' 3", "123", "123"),
            // zero bytes, which a shell drops, and signs that are no blanks for it
            ("true\nm\0 1; 'm\0' 2", "12", "12"),
            ("m\u{a0}1; m 2", "2", "2"),
            ("true\u{b}m 1; m 2", "2", "2"),
            ("true\u{c}m 1; m 2", "2", "2"),
            ("true;\u{a0}m 1; m 2", "2", "2"),
            // words of the shell in quotes are only words, and joined lines are one
            ("'if' true; m 1; echo a; m 2", "12", "12"),
            ("\\if true; m 1", "1", "1"),
            ("\"case\" x in; m 1", "1", "1"),
            ("i\\\nf true; then m 1; fi; m 2", "12", "12"),
            ("if true; the\\\nn m 1; f\\\ni; m 2", "12", "12"),
            ("'for' i in a; m 1", "1", "1"),
            ("if true; then 'fi'; m 1; fi; m 2", "12", "12"),
            ("echo '}'; { m 1; '}'; m 2; }", "12", "12"),
            ("case esac in 'esac') m 1;; esac; m 2", "12", "12"),
            // the end of a text behind `<<`
            ("cat <<X\na\\\nX\nm 1\nX\nm 2", "2", "2"),
            ("cat <<'X'\na\\\nX\nm 1", "1", "1"),
            ("cat <<X\na\\\\\nX\nm 1", "1", "1"),
            ("cat <<-X\n\ta\\\n\tX\nm 1\n\tX\nm 2", "2", "2"),
            ("cat <<X\n\u{a0}X\nm 1\nX\nm 2", "2", "2"),
            ("cat <<X\nX \nm 1\nX\nm 2", "2", "2"),
            ("cat <<X\r\nm 1\nX\r\nm 2", "2", "2"),
            ("cat <<\"X Y\"\nm 1\nX Y\nm 2", "2", "2"),
            ("cat << 'X'Y\nm 1\nXY\nm 2", "2", "2"),
            ("cat 0<<X\nm 1\nX\nm 2", "2", "2"),
            ("cat <<X#a\nm 1\nX#a\nm 2", "2", "2"),
            // what only bash has: dash stops there
            ("cat <(m 1) >/dev/null; m 2", "12", "!"),
            ("cat < <(m 1) >/dev/null; m 2", "12", "!"),
            ("true a<(true)b; m 1", "1", "!"),
            ("while read -r x; do m 1; done < <(echo a); m 2", "12", "!"),
            ("m 1 '<(' a; m 2", "12", "12"),
            ("a=(m 1); m 2", "2", "!"),
            ("a=(\nm 1\n)\nm 2", "2", "!"),
            ("a+=(m 1); m 2", "2", "!"),
            ("[[ a < b ]]; m 1", "1", "1"),
            ("[[ a && b ]]; m 1", "1", "1"),
            ("true$IFS# it\\'s; m 1", "1", "1"),
        ] {
            for (shell, runs, (list, whole)) in [("bash", bash, parse_whole(text)), ("dash", dash, parse_for_dash(text))] {
                assert_eq!(if whole { found(&list) } else { "!".to_string() }, runs, "{}: {}", shell, text);
            }
            // whoever looks for what hides finds the commands of both
            let any = found(&parse_shell(text).0);
            assert!([bash, dash].iter().all(|runs| *runs == "!" || any.contains(runs)), "{}: {}", any, text);
        }
    }

    /// The commands of a text with the lines they stand in, and for each line whether it is text (`t`), begins with a
    /// pattern in brackets (`p`), or is none that this shell gets to (`-`).
    #[test]
    fn test_lines_of_commands() {
        let read = |text: &str, grammar: Grammar| {
            let all = parse_numbered(text, grammar);
            let words = |p: &Pipeline| p.commands.iter().map(|c| c.words.join(" ")).collect::<Vec<_>>().join(" | ");
            let list = all.list.iter().map(|(from, to, p)| format!("{}-{} {}", from, to, words(p))).collect::<Vec<_>>().join("; ");
            let kind = |line: usize| match (all.is_text(line), all.is_pattern(line)) {
                (Some(true), _) => 't',
                (_, Some(true)) => 'p',
                (None, None) => '-',
                _ => '.',
            };
            (list, (1..=text.lines().count()).map(kind).collect::<String>())
        };
        use Grammar::{Any, Bash, Dash};
        for (text, grammar, list, lines) in [
            ("a\n\n# c\nb \\\n c; d", Bash, "1-1 a; 4-5 b c; 5-5 d", "....."),
            ("a | b |\n  c &&\n d\ne", Bash, "1-2 a | b | c; 3-3 d; 4-4 e", "...."),
            ("f() {\n  a\n}\nb", Bash, "1-3 ; 4-4 b", "...."),
            ("x='\na\n'\nb", Bash, "1-3 x=\na\n; 4-4 b", ".tt."),
            ("cat <<E; c\n$(a)\nE\nb", Bash, "1-1 cat <<E; 1-3 c; 4-4 b", ".tt."),
            ("case $1 in\n/tmp/*) a ;;\n  (b)\n  c;;\nesac", Bash, "1-1 case $1 in; 2-2 a; 3-4 c; 5-5 esac", "..p.."),
            // where a shell stops, what it runs before that, and what one finds who goes on
            ("a\nb )\nc", Bash, "1-1 a", "..-"),
            ("a\nb )\nc", Any, "1-1 a; 2-3 c", "..."),
            ("a 'b\nc", Bash, "", ".-"),
            ("x=(\na\n)\nb", Bash, "1-3 x=a; 4-4 b", ".tt."),
            ("x=(\na\n)\nb", Dash, "", ".---"),
            ("a <(b)\nc", Bash, "1-1 a $(); 2-2 c", ".."),
            ("a <(b)\nc", Dash, "", ".-"),
            // the same lines are a text for one of them, and commands for the other
            ("x=$(cat <<E)\na\nE\nb", Bash, "1-3 x=$(); 4-4 b", ".tt."),
            ("x=$(cat <<E)\na\nE\nb", Dash, "1-1 x=$(); 2-2 a; 3-3 E; 4-4 b", "...."),
            ("a $'it\\'s'\nb '\nc", Bash, "1-1 a it's", "..-"),
            ("a $'it\\'s'\nb '\nc", Dash, "1-2 a $it\\s\nb ; 3-3 c", ".t."),
        ] {
            assert_eq!(read(text, grammar), (list.to_string(), lines.to_string()), "{:?}: {}", grammar, text);
        }
    }

    /// A shell runs all of a line before it reads the next one.
    #[test]
    fn test_ends_of_lines() {
        let ends = |text: &str| steps(&parse_whole(text).0).0.iter().map(|s| s.ends_line).collect::<Vec<_>>();
        assert_eq!(ends("a; b\nc"), [false, true, false]);
        assert_eq!(ends("a # x\nb &\nc && d\n"), [true, true, false, true]);
        assert_eq!(ends("if a; then\nb\nfi; c\nfor i in a; do b; done\nd"), [false, true, true, false]);
        assert_eq!(ends("a &&\nb\nc |\nd\n"), [false, true, true]);
    }

    /// Where a program behind others is looked for, who goes on by itself, and which variables get there.
    #[test]
    fn test_what_stands_in_front() {
        use Names::{Builtins, Files, Functions, Nothing};
        for (text, bash, dash) in [
            ("a", Functions, Functions),
            ("if a", Functions, Functions),
            ("! a", Functions, Functions),
            ("command a", Builtins, Builtins),
            ("builtin a", Builtins, Nothing),
            ("exec a", Files, Files),
            ("command exec a", Files, Files),
            ("timeout 5 a", Files, Files),
            ("sudo -u x a", Files, Files),
            // there are no such programs
            ("exec command a", Nothing, Nothing),
            ("nice if a", Nothing, Nothing),
        ] {
            let list = parse_whole(text).0;
            let apart = list[0].commands[0].taken_apart();
            assert_eq!((apart.names(true), apart.names(false)), ((bash, false), (dash, false)), "{}", text);
        }
        let list = parse_whole("time a; nice time a").0;
        let names = |at: usize, bash: bool| list[at].commands[0].taken_apart().names(bash);
        assert_eq!((names(0, true), names(0, false), names(1, true)), ((Functions, false), (Files, true), (Files, true)));

        let detached = |text: &str| parse_whole(text).0[0].commands[0].taken_apart().is_detached();
        for text in ["setsid -f a", "setsid --fork a", "sudo -b a", "sudo -nb a", "sudo --background a"] {
            assert!(detached(text), "{}", text);
        }
        for text in ["setsid a", "setsid -w a", "sudo -u backup a", "sudo -ubackup a", "nice a", "a -b"] {
            assert!(!detached(text), "{}", text);
        }

        for (text, expected) in [
            ("sudo a", vec![(0, Passes::Only(vec![]))]),
            ("sudo -nE a", vec![(0, Passes::NoFunctions)]),
            ("sudo --preserve-env=A,B a", vec![(0, Passes::Only(vec!["A", "B"]))]),
            ("env -u A -uB --unset=C a", vec![(0, Passes::AllBut(vec!["A", "B", "C"]))]),
            ("nice env -i a", vec![(1, Passes::Only(vec![]))]),
            ("sudo -u x env - a", vec![(0, Passes::Only(vec![])), (3, Passes::Only(vec![]))]),
            ("exec -c a", vec![(0, Passes::Only(vec![]))]),
            ("env A=1 nice timeout 5 a", vec![]),
        ] {
            assert_eq!(parse_whole(text).0[0].commands[0].taken_apart().drops().collect::<Vec<_>>(), expected, "{}", text);
        }
    }

    /// The text that a command prints for the shell behind it: `echo 'a; b' | sh`.
    #[test]
    fn test_what_a_command_prints() {
        let prints = |text: &str, dash: Option<bool>| parse_whole(text).0[0].commands[0].prints(dash);
        for (text, bash, dash, any) in [
            (r"echo 'a; b' c", "a; b c", "a; b c", "a; b c"),
            // dash has no `-e`, and reads `\n` without it
            (r"echo -e 'a\nb'", "a\nb", "-e a\nb", "a\nb"),
            (r"echo -n 'a\nb'", "a\\nb", "a\nb", "a\nb"),
            (r#"echo "a\nb""#, "a\\nb", "a\nb", "a\nb"),
            (r"echo - -x a", "- -x a", "- -x a", "- -x a"),
            (r"printf '%s\n' 'a b' c", "a b\nc\n", "a b\nc\n", "a b\nc\n"),
            (r"printf 'a\nb\n'", "a\nb\n", "a\nb\n", "a\nb\n"),
            (r"printf -- '%b;%%%s\x3b' 'a\tb'", "a\tb;%;", "a\tb;%;", "a\tb;%;"),
            ("cat <<E\na\nb\nE", "a\nb\n", "a\nb\n", "a\nb\n"),
            ("sudo cat - <<E\na\nE", "a\n", "a\n", "a\n"),
        ] {
            assert_eq!(prints(text, Some(false)).as_deref(), Some(bash), "bash: {}", text);
            assert_eq!(prints(text, Some(true)).as_deref(), Some(dash), "dash: {}", text);
            assert_eq!(prints(text, None).as_deref(), Some(any), "any: {}", text);
        }
        assert_eq!((prints("cat x <<E\na\nE", None), prints("sed a", None), prints("x=1", None)), (None, None, None));
        // sq does not count, and `-v` puts it into a variable
        for text in ["printf '%d' 1", "printf '%5s' a", "printf -v x a", "printf"] {
            assert_eq!(prints(text, Some(false)), None, "{}", text);
        }
        let long = format!("printf '%s' {}", "x".repeat(70_000));
        assert_eq!(prints(&long, Some(true)), None, "nobody writes that for a shell");
    }

    #[test]
    fn test_code_and_scripts() {
        let shell = Language::Shell;
        assert_eq!(shell.code(&["-euo", "pipefail", "-c", "a | b"]), Some("a | b"));
        assert_eq!(shell.code(&["-lc", "a"]), Some("a"));
        assert_eq!(shell.code(&["-e", "/opt/x.sh", "-c", "a"]), None);
        assert_eq!(shell.script(&["-euo", "pipefail", "/opt/x.sh", "a"]), Some("/opt/x.sh"));
        assert_eq!(shell.code(&["-c"]), None);
    }

    #[test]
    fn test_unfinished_text() {
        let whole = |text: &str| parse_whole(text).1;
        assert!(whole("a 'b' \"c\" $(d)"));
        assert!(!whole("a 'b\nc") && !whole("a \"b\nc") && !whole(&"$(".repeat(20)));
        // what closes nothing. A shell stops there
        assert!(!whole("a; b )\nc") && !whole("(a); }; b") && !whole("a\n}\nb"));
        assert!(whole("case x in a) b;; (c) d;; esac") && whole("case $(a) in\n  x) b ;;\n  y) c\nesac") && whole("echo } a} b"));
    }
}

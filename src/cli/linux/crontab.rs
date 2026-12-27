/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! A crontab the way Debian's cron reads it (`load_env` and `load_entry` in its sources; the same from Debian 11 to 13
//! and Ubuntu 22.04 to 26.04). With one line it can't read, cron ignores the whole file, and at most a line in the log
//! says so. Some times it takes without a word, and the job never runs (`22-6` is an empty range). And the name of the
//! program a job starts, which is all that sq shows of a command.

use super::jobs;
use crate::util;

/// What separates the parts of a line.
const BLANKS: [char; 2] = [' ', '\t'];
/// The longest command cron takes, in bytes.
const MAX_COMMAND: usize = 998;
const MONTHS: &[&str] = &["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
const DAYS: &[&str] = &["sun", "mon", "tue", "wed", "thu", "fri", "sat", "sun"];
/// The days of each month, in the years that have the most of them.
const LENGTHS: [u32; 12] = [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
/// The parts of a time: name, lowest and highest value, and the names that stand for one.
const TIME: &[(&str, u32, u32, &[&str])] =
    &[("minute", 0, 59, &[]), ("hour", 0, 23, &[]), ("day", 1, 31, &[]), ("month", 1, 12, MONTHS), ("weekday", 0, 7, DAYS)];
const WORDS: &[&str] = &["reboot", "hourly", "daily", "midnight", "weekly", "monthly", "yearly", "annually"];
/// The byte order mark that some editors write in front of the first line: nobody sees it.
const MARK: char = '\u{feff}';

/// Whose crontab it is: in the system's ones (/etc/crontab, /etc/cron.d) an account stands between time and command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    System,
    User,
}

/// Why cron ignores a crontab, or runs its jobs in another way than they are written (`other_way`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    /// The last line has no line break at its end.
    NoLineBreak,
    /// Its lines end the Windows way (CRLF): cron finds a character in a line that looks empty.
    Windows,
    /// A job whose line ends that way: cron runs it, with that character at the end of the command.
    WindowsJob,
    /// The first line starts with an invisible mark.
    Mark,
    /// … and is a setting: for cron its name starts with that mark, so the jobs run without it.
    MarkedSetting,
    /// The line goes on with the command of the one before, which ends with a backslash.
    GoesOn,
    /// Neither a job nor a setting.
    NoJob,
    /// `@nightly`
    Word(String),
    /// The part of the time cron can't read: `hour`.
    Time(&'static str),
    /// Six parts in front of the command.
    SixParts,
    Account(String),
    NoCommand,
    TooLong,
}

impl Problem {
    /// cron runs the jobs, but not as they are written.
    pub fn other_way(&self) -> bool {
        matches!(self, Problem::WindowsJob | Problem::MarkedSetting)
    }

    /// `line 2 has a time cron can't read (its hour): cron then ignores the whole file`. No text of the line is in it,
    /// except for the word in the place of the account: a line can hold a password.
    pub fn why(&self, line: usize) -> String {
        let what = match self {
            Problem::NoLineBreak => "its last line has no line break at the end".to_string(),
            Problem::Windows => format!("its lines end the Windows way (CRLF), so its empty line {} is none for cron", line),
            Problem::WindowsJob => {
                return "its lines end the Windows way (CRLF), and cron takes the character at the end for a part of the command"
                    .to_string();
            }
            Problem::Mark => "an invisible mark (a byte order mark) stands in front of its first line".to_string(),
            Problem::MarkedSetting => {
                return "an invisible mark (a byte order mark) stands in front of its first line, so cron does not know this setting"
                    .to_string();
            }
            Problem::GoesOn => {
                format!(
                    "line {} goes on with the command of line {}, but a \\ at the end joins no lines here",
                    line,
                    line.saturating_sub(1)
                )
            }
            Problem::NoJob => format!("line {} is neither a job nor a setting (NAME=value)", line),
            Problem::Word(word) => format!("line {} starts with \"{}\", which cron does not know", line, word),
            Problem::Time(part) => format!("line {} has a time cron can't read (its {})", line, part),
            Problem::SixParts => format!("line {} has six parts in its time", line),
            Problem::Account(name) => format!("line {} runs as the user \"{}\", who does not exist", line, name),
            Problem::NoCommand => format!("line {} has no command", line),
            Problem::TooLong => format!("the command in line {} is longer than {} characters", line, MAX_COMMAND),
        };
        format!("{}: cron then ignores the whole file", what)
    }

    /// What lets it run, in words.
    pub fn way_out(&self, kind: Kind) -> &'static str {
        match (self, kind) {
            (Problem::Account(_) | Problem::NoCommand, Kind::System) => {
                "to let it run: in this file the user stands between the time and the command (0 3 * * * root /usr/local/bin/backup)"
            }
            (Problem::GoesOn | Problem::TooLong, _) => {
                "to let it run: put the whole command into one line, or into a script that the line starts"
            }
            (Problem::Word(_), _) => "to let it run: cron knows @reboot, @hourly, @daily, @weekly, @monthly and @yearly",
            (Problem::Time(_) | Problem::SixParts, _) => {
                "to let it run: a time has five parts: minute (0-59) hour (0-23) day (1-31) month (1-12) weekday (0-7)"
            }
            (Problem::NoLineBreak, _) => "to let it run: add an empty line at the end",
            (Problem::Windows | Problem::WindowsJob, _) => "to let it run: save it with Unix line ends (LF)",
            (Problem::Mark | Problem::MarkedSetting, _) => "to let it run: save it as UTF-8 without a byte order mark (BOM)",
            (Problem::NoJob | Problem::Account(_) | Problem::NoCommand, _) => {
                "to let it run: a line is a job (time and command), a setting (NAME=value) or a comment (#)"
            }
        }
    }
}

/// Lines that are meant as jobs: they start with the minute, or with an `@when`.
pub fn jobs(text: &str) -> usize {
    let starts = |c: char| c.is_ascii_digit() || c == '*' || c == '@';
    text.trim_start_matches(MARK).lines().filter(|l| l.trim_start().starts_with(starts)).count()
}

/// The first line cron can't read, and why, else the first job that it runs in another way. `None`: all is well.
pub fn first_problem(text: &str, kind: Kind, account_exists: &dyn Fn(&str) -> bool) -> Option<(usize, Problem)> {
    let mut before = "";
    let mut other_way = None;
    if text.starts_with(MARK) {
        if !is_setting(text.lines().next().unwrap_or("")) {
            return Some((1, Problem::Mark));
        }
        other_way = Some((1, Problem::MarkedSetting));
    }
    for (i, line) in text.split_inclusive('\n').enumerate() {
        let whole = line.strip_suffix('\n');
        let content = whole.unwrap_or(line).trim_start_matches(BLANKS);
        if !content.is_empty() && !content.starts_with('#') {
            let problem = if whole.is_some() { line_problem(content, kind, account_exists) } else { Some(Problem::NoLineBreak) };
            if problem == Some(Problem::WindowsJob) {
                other_way.get_or_insert((i + 1, Problem::WindowsJob));
            } else if let Some(problem) = problem {
                let goes_on = before.trim_end_matches('\r').ends_with('\\');
                let own = matches!(problem, Problem::NoLineBreak | Problem::Windows);
                return Some((i + 1, if goes_on && !own { Problem::GoesOn } else { problem }));
            }
        }
        before = whole.unwrap_or("");
    }
    other_way
}

fn line_problem(line: &str, kind: Kind, account_exists: &dyn Fn(&str) -> bool) -> Option<Problem> {
    if line == "\r" {
        return Some(Problem::Windows);
    }
    if is_setting(line) {
        return None;
    }
    let mut rest = line;
    if let Some(when) = line.strip_prefix('@') {
        let word = first_word(when);
        if !WORDS.contains(&word) {
            return Some(Problem::Word(format!("@{}", util::printable(word, 20))));
        }
        rest = &when[word.len()..];
    } else if line.starts_with(|c: char| c.is_ascii_digit() || c == '*') {
        for (name, low, high, names) in TIME {
            let part = first_word(rest);
            if ranges(part, *low, *high, names).is_none() {
                return Some(Problem::Time(name));
            }
            rest = rest[part.len()..].trim_start_matches(BLANKS);
        }
    } else {
        return Some(Problem::NoJob);
    }
    let rest = rest.trim_start_matches(BLANKS);
    let command = match kind {
        Kind::User if rest.starts_with('*') => return Some(Problem::SixParts),
        Kind::User => rest,
        Kind::System => {
            let account = first_word(rest);
            let name = account.trim_end_matches('\r');
            if name.is_empty() || (account.len() == rest.len() && account_exists(name)) {
                return Some(Problem::NoCommand);
            }
            if !account_exists(account) {
                // the first word of the command, when the account was forgotten: `PGPASSWORD=…`
                let shown = name.split_once('=').map_or(name.to_string(), |(name, _)| format!("{}=…", name));
                return Some(Problem::Account(util::printable(&shown, 40)));
            }
            &rest[account.len()..]
        }
    };
    if command.len() > MAX_COMMAND + usize::from(kind == Kind::System) {
        return Some(Problem::TooLong);
    }
    line.ends_with('\r').then_some(Problem::WindowsJob)
}

fn first_word(text: &str) -> &str {
    text.split(BLANKS).next().unwrap_or("")
}

/// `NAME=value`, also with blanks around the `=` and with quotes around the name or the value.
fn is_setting(line: &str) -> bool {
    let space = |c: char| matches!(c, ' ' | '\t' | '\r' | '\x0b' | '\x0c');
    let quoted = |text: &str| text.chars().next().filter(|c| matches!(c, '\'' | '"'));
    let rest = match quoted(line) {
        Some(quote) => match line[1..].split_once(quote) {
            Some((name, rest)) if !name.contains('=') => rest,
            _ => return false,
        },
        None => line.trim_start_matches(|c| !space(c) && c != '='),
    };
    let Some(value) = rest.trim_start_matches(space).strip_prefix('=') else {
        return false;
    };
    let value = value.trim_start_matches(space);
    match quoted(value) {
        // nothing may follow the closing quote
        Some(quote) => value[1..].split_once(quote).is_some_and(|(_, after)| after.chars().all(space)),
        None => true,
    }
}

/// A value or a range in one part of a time, as it is written and as cron reads it.
struct Range<'a> {
    text: &'a str,
    first: u32,
    last: u32,
    step: u32,
}

impl Range<'_> {
    /// `22-6`: cron counts from 22 up to 6, and that is nothing.
    fn backwards(&self) -> bool {
        self.first > self.last
    }

    /// The values cron takes, one bit for each.
    fn taken(&self) -> u64 {
        bits(&self.values(self.last))
    }

    fn values(&self, last: u32) -> Vec<u32> {
        (self.first..=last).step_by(self.step as usize).collect()
    }

    /// The values that somebody means with a range that goes backwards: up to the highest one, and on from the lowest one.
    fn meant(&self, low: u32, high: u32) -> [Vec<u32>; 2] {
        // Sunday is 0 and 7
        let (high, first) = if high == 7 { (6, self.first % 7) } else { (high, self.first) };
        let last = if first > self.last { self.last + high - low + 1 } else { self.last };
        let (before, after): (Vec<u32>, Vec<u32>) = Range { first, ..*self }.values(last).into_iter().partition(|n| *n <= high);
        [before, after.into_iter().map(|n| n + low - high - 1).collect()]
    }

    /// The same in a way that cron takes: `22-23,0-6`, `fri-sat,sun-mon`.
    fn forwards(&self, low: u32, high: u32, names: &[&str]) -> String {
        let named = self.text.contains(|c: char| c.is_ascii_alphabetic());
        let show = |n: u32| if named { names[(n - low) as usize].to_string() } else { n.to_string() };
        let piece = |values: &Vec<u32>| match values.as_slice() {
            [] => None,
            [one] => Some(show(*one)),
            [first, .., last] if self.step == 1 => Some(format!("{}-{}", show(*first), show(*last))),
            [first, .., last] => Some(format!("{}-{}/{}", show(*first), show(*last), self.step)),
        };
        self.meant(low, high).iter().filter_map(piece).collect::<Vec<_>>().join(",")
    }
}

fn bits(values: &[u32]) -> u64 {
    values.iter().fold(0, |bits, n| bits | 1 << n)
}

/// One part of a time: `*/5`, `1,15`, `8-18/2`, `mon-fri`. cron skips what follows a valid list up to the next blank
/// without a word. `None`: cron can't read it.
fn ranges<'a>(part: &'a str, low: u32, high: u32, names: &[&str]) -> Option<Vec<Range<'a>>> {
    let mut list = Vec::new();
    let mut rest = part;
    loop {
        let (range, left) = range(rest, low, high, names)?;
        list.push(range);
        match left.strip_prefix(',') {
            Some(next) => rest = next,
            None => return Some(list),
        }
    }
}

/// One value or range, and what is left after it. `None`: cron can't read it, or it is out of bounds.
fn range<'a>(text: &'a str, low: u32, high: u32, names: &[&str]) -> Option<(Range<'a>, &'a str)> {
    let number = |text: &'a str| after_number(text, low, names).filter(|(n, _)| (low..=high).contains(n));
    let (first, last, left) = match text.strip_prefix('*') {
        Some(left) => (low, high, left),
        None => {
            let (first, left) = number(text)?;
            match left.strip_prefix('-') {
                Some(range) => number(range).map(|(last, left)| (first, last, left))?,
                // a step needs a range: `1/20` is an error
                None if left.starts_with('/') => return None,
                None => (first, first, left),
            }
        }
    };
    let (step, left) = match left.strip_prefix('/') {
        Some(step) => after_number(step, 0, &[]).filter(|(n, _)| *n > 0)?,
        None => (1, left),
    };
    Some((Range { text: &text[..text.len() - left.len()], first, last, step }, left))
}

/// A number, or a name that stands for one (`mon`, `JAN`), and what follows it.
fn after_number<'a>(text: &'a str, low: u32, names: &[&str]) -> Option<(u32, &'a str)> {
    let left = text.trim_start_matches(|c: char| c.is_ascii_alphanumeric());
    let word = &text[..text.len() - left.len()];
    let named = names.iter().position(|n| n.eq_ignore_ascii_case(word)).map(|i| low + i as u32);
    // cron reads it with C's atoi: what is too long for a number becomes another one
    let digits = !word.is_empty() && word.chars().all(|c| c.is_ascii_digit());
    let number = || if digits { u32::try_from(word.parse::<i64>().unwrap_or(i64::MAX) as i32).ok() } else { None };
    named.or_else(number).map(|n| (n, left))
}

// ---------------------------------------------------------------------------------------------------------------------
// Times that never come
// ---------------------------------------------------------------------------------------------------------------------

/// A time that cron takes without a word, although it is not the one that is meant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrongTime {
    pub line: usize,
    /// The job never runs. Otherwise it runs less often than it is written.
    pub never: bool,
    pub mistake: Mistake,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mistake {
    /// A range that goes backwards, which is an empty one for cron: the part of the time it is in (`hour`), the range
    /// (`22-6`), and what says the same in a way that cron takes (`22-23,0-6`).
    Backwards(&'static str, String, String),
    /// A day that none of its months has: February 30.
    NoSuchDay,
}

impl WrongTime {
    /// `the hour in line 2 goes backwards (22-6), and that is no hour at all for cron`
    pub fn why(&self) -> String {
        match &self.mistake {
            Mistake::Backwards(part, range, _) => {
                format!("the {0} in line {1} goes backwards ({2}), and that is no {0} at all for cron", part, self.line, range)
            }
            Mistake::NoSuchDay => format!("line {} asks for a day that its months don't have (like February 30)", self.line),
        }
    }

    /// `22-23,0-6 instead of 22-6`
    pub fn instead(&self) -> String {
        match &self.mistake {
            Mistake::Backwards(_, range, forwards) => format!("{} instead of {}", forwards, range),
            Mistake::NoSuchDay => "a day that the month has (up to 29 in February, 30 in April, June, September and November)".to_string(),
        }
    }
}

/// The jobs that never run, or less often than they are written, because of their time. Only for a crontab that cron reads:
/// see `first_problem`.
pub fn wrong_times(text: &str) -> Vec<WrongTime> {
    let mut list = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim_start_matches(BLANKS);
        if line.starts_with(|c: char| c.is_ascii_digit() || c == '*')
            && !is_setting(line)
            && let Some((never, mistake)) = wrong_time(line)
        {
            list.push(WrongTime { line: i + 1, never, mistake });
        }
    }
    list
}

/// Whether the job never runs, and the mistake in its time. `None`: there is none, or cron can't read it.
fn wrong_time(line: &str) -> Option<(bool, Mistake)> {
    const DAY: usize = 2;
    const MONTH: usize = 3;
    const WEEKDAY: usize = 4;
    let mut rest = line;
    let mut taken = [0u64; 5];
    let mut stars = [false; 5];
    // in each part, the first range that goes backwards and takes something away
    let mut lost: [Option<Mistake>; 5] = Default::default();
    for (i, (name, low, high, names)) in TIME.iter().enumerate() {
        let part = first_word(rest);
        let list = ranges(part, *low, *high, names)?;
        taken[i] = list.iter().fold(0, |all, r| all | r.taken());
        if i == WEEKDAY && taken[i] & bits(&[0, 7]) != 0 {
            taken[i] |= bits(&[0, 7]);
        }
        stars[i] = part.starts_with('*');
        let loses = |r: &&Range| r.backwards() && r.meant(*low, *high).iter().any(|values| bits(values) & !taken[i] != 0);
        lost[i] = list.iter().find(loses).map(|r| {
            let range = util::printable(r.text, 20);
            Mistake::Backwards(name, range, r.forwards(*low, *high, names))
        });
        rest = rest[part.len()..].trim_start_matches(BLANKS);
    }
    let has = |part: usize, n: u32| taken[part] & bits(&[n]) != 0;
    let comes = |day: u32| LENGTHS.iter().zip(1..).any(|(length, month)| has(MONTH, month) && day <= *length);
    let day = (1..=31).any(|day| has(DAY, day) && comes(day));
    let weekday = taken[WEEKDAY] != 0 && taken[MONTH] != 0;
    // with a `*` in front of one of the two both have to fit, else one of them is enough
    let days = if stars[DAY] || stars[WEEKDAY] { day && weekday } else { day || weekday };
    if days && taken[0] != 0 && taken[1] != 0 {
        return lost.into_iter().flatten().next().map(|mistake| (false, mistake));
    }
    // the part that leaves nothing, else one that has to do with the day
    let empty = [0, 1, MONTH, DAY, WEEKDAY].into_iter().find(|i| taken[*i] == 0);
    let cause = empty.or([DAY, MONTH].into_iter().find(|i| lost[*i].is_some()));
    Some((true, cause.and_then(|i| lost[i].take()).unwrap_or(Mistake::NoSuchDay)))
}

// ---------------------------------------------------------------------------------------------------------------------
// The program a job starts
// ---------------------------------------------------------------------------------------------------------------------

/// The words of a command, with a `None` where a new command starts (`&&`, `|`, `;`, a bracket). Quotes keep a word
/// together.
fn pieces(command: &str) -> Vec<Option<&str>> {
    let mut list = Vec::new();
    let mut start = None;
    let (mut quote, mut escaped) = (None, false);
    for (i, c) in command.char_indices() {
        let inside = quote.is_some() || escaped;
        match (quote, c) {
            _ if escaped => escaped = false,
            (None | Some('"'), '\\') => escaped = true,
            (None, '\'' | '"') => quote = Some(c),
            (Some(open), _) if open == c => quote = None,
            _ => {}
        }
        // `2>&1` and `&>file` send the output somewhere
        let redirects = c == '&' && (command[..i].ends_with('>') || command[i + 1..].starts_with('>'));
        let ends = !inside && !redirects && (c.is_whitespace() || ";&|()`".contains(c));
        if !ends {
            start.get_or_insert(i);
            continue;
        }
        list.extend(start.take().map(|from: usize| Some(&command[from..i])));
        if !c.is_whitespace() {
            list.push(None);
        }
    }
    list.extend(start.map(|from| Some(&command[from..])));
    list
}

/// `NAME=value` in front of a command.
fn is_assignment(word: &str) -> bool {
    let name =
        |n: &str| n.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    word.split_once('=').is_some_and(|(n, _)| name(n))
}

/// The name of the program a cron job starts, to recognize the job by: `backup.sh` of `cd /srv && nice ./backup.sh -p x`.
/// Never more of the command: it can hold a password, and `watch` sends findings to other places. `None`: there is none.
pub fn program(command: &str) -> Option<String> {
    /// They only prepare what follows.
    const FIRST: &[&str] =
        &["cd", "test", "[", "[[", "export", "set", "umask", "ulimit", "sleep", ".", "source", ":", "true", "if", "then", "{", "!"];
    /// They start another program, which is the one that matters …
    const AROUND: &[&str] = &["nice", "ionice", "nohup", "setsid", "time", "timeout", "env", "exec", "chronic", "command", "flock"];
    /// … and these run a script (`python3.12`, `php8.2`).
    const RUNS: &[&str] = &["sh", "bash", "dash", "zsh", "perl", "ruby", "node", "python", "php"];
    let pieces = pieces(command);
    let runs = |name: &str| RUNS.contains(&name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.'));
    let plain = |w: &str| !w.is_empty() && w.chars().all(|c| c.is_alphanumeric() || "._/~+@-".contains(c));
    let name = |w: &str| jobs::base(w.trim_matches(['"', '\''])).to_string();

    let mut found: Vec<String> = Vec::new();
    for words in pieces.split(Option::is_none) {
        let mut words = words.iter().flatten().copied().skip_while(|w| is_assignment(w));
        let Some(mut program) = words.next().map(name) else {
            continue;
        };
        while AROUND.contains(&program.as_str()) || runs(&program) {
            let lock = usize::from(program == "flock");
            let value = |w: &&str| !w.starts_with('-') && !w.starts_with(|c: char| c.is_ascii_digit()) && !is_assignment(w);
            match words.by_ref().filter(value).nth(lock).filter(|w| plain(w)) {
                Some(next) if runs(&program) => {
                    program = name(next);
                    break;
                }
                Some(next) => program = name(next),
                None => break,
            }
        }
        found.push(program);
    }
    let best = found.iter().find(|p| !FIRST.contains(&p.as_str())).or(found.first())?;
    let clean: String = best.chars().filter(|c| c.is_alphanumeric() || "._-".contains(*c)).take(40).collect();
    (!clean.is_empty()).then_some(clean)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn accounts(name: &str) -> bool {
        matches!(name, "root" | "www-data")
    }

    fn system(text: &str) -> Option<(usize, Problem)> {
        first_problem(text, Kind::System, &accounts)
    }

    fn user(text: &str) -> Option<(usize, Problem)> {
        first_problem(text, Kind::User, &accounts)
    }

    #[test]
    fn test_files_cron_takes() {
        for text in [
            "",
            "\n\n",
            "# only a comment",
            "0 3 * * * root /usr/local/bin/backup\n",
            "0 3 * * * root /usr/local/bin/backup\n# the end",
            "0 3 * * * root /usr/local/bin/backup\n   \t ",
            "  \t*/5\t8-18/2 1,15 jan-DEC Mon-fri,0,7 www-data  php /srv/cron.php % x\n",
            "@reboot root /srv/up.sh\n@midnight root /srv/x\n@annually root /srv/x\n",
            "SHELL=/bin/sh\nPATH = /usr/bin:/bin\nMAILTO=\"\"\nEMPTY=\n'A B' = 'c d'  \n=x\n0 3 * * * root x\n",
            // what follows a valid part is skipped, up to the next blank
            "5; 3 * * * root x\n",
            // one command after the account, whatever it is
            "0 3 * * * root 0\n",
        ] {
            assert_eq!(system(text), None, "{:?}", text);
        }
        assert_eq!(user("0 3 * * * /usr/local/bin/backup\n@daily x\n"), None);
        assert_eq!(user("0 3 * * * root\n"), None, "in a user's crontab that is the command");
    }

    #[test]
    fn test_files_cron_ignores() {
        let time = |line: &str| match system(&format!("{} root x\n", line)) {
            Some((1, Problem::Time(part))) => part,
            other => panic!("{:?}: {:?}", line, other),
        };
        assert_eq!((time("60 3 * * *"), time("0 25 * * *"), time("0 3 0 * *"), time("0 3 32 * *")), ("minute", "hour", "day", "day"));
        assert_eq!((time("0 3 * 13 *"), time("0 3 * 0 *"), time("0 3 * * 8")), ("month", "month", "weekday"));
        assert_eq!(
            (time("*/0 * * * *"), time("1/20 * * * *"), time("5- * * * *"), time("5-70 * * * *")),
            ("minute", "minute", "minute", "minute")
        );
        assert_eq!(
            (time("5, * * * *"), time("0 jan * * *"), time("0 3 * * monday"), time("5x * * * *")),
            ("minute", "hour", "weekday", "minute")
        );
        // a part is missing: the account is read as the weekday
        assert_eq!(system("0 3 * * root /usr/local/bin/backup\n"), Some((1, Problem::Time("weekday"))));

        let good = "0 3 * * * root /usr/local/bin/backup\n";
        assert_eq!(system(&format!("{}every night\n", good)), Some((2, Problem::NoJob)));
        assert_eq!(system(&format!("# x\n{}@nightly root x\n", good)), Some((3, Problem::Word("@nightly".into()))));
        assert_eq!(system("0 3 * * * root /srv/x --all \\\n  --to /mnt/backup\n"), Some((2, Problem::GoesOn)));
        assert_eq!(system("0 3 * * * root\n"), Some((1, Problem::NoCommand)));
        assert_eq!(system("0 3 * * *\n"), Some((1, Problem::NoCommand)));
        assert_eq!(system("@daily\n"), Some((1, Problem::NoCommand)));
        assert_eq!(system("0 3 * * * /usr/local/bin/backup\n"), Some((1, Problem::Account("/usr/local/bin/backup".into()))));
        assert_eq!(system("0 3 * * * * root x\n"), Some((1, Problem::Account("*".into()))));
        assert_eq!(user("0 3 * * * * x\n"), Some((1, Problem::SixParts)));
        // no password of a forgotten account column goes into the finding
        assert_eq!(system("0 3 * * * PGPASSWORD=geheim pg_dump x\n"), Some((1, Problem::Account("PGPASSWORD=…".into()))));
        assert_eq!(system("A = 'b' c\n0 3 * * * root x\n"), Some((1, Problem::NoJob)), "text after the closing quote");
        assert_eq!(system("\"A=1\" = 2\n"), Some((1, Problem::NoJob)));

        // the line break at the end: only a line with something in it needs one
        assert_eq!(system(good.trim_end()), Some((1, Problem::NoLineBreak)));
        assert_eq!(system(&format!("{}MAILTO=root", good)), Some((2, Problem::NoLineBreak)));
        // a line cron can't read comes first when it stands first
        assert_eq!(system("0 25 * * * root x\n0 3 * * * root x"), Some((1, Problem::Time("hour"))));

        // Windows line ends: an empty line is one with a character in it
        assert_eq!(system("SHELL=/bin/sh\r\n\r\n0 3 * * * root x\r\n"), Some((2, Problem::Windows)));
        assert_eq!(system("# x\r\nMAILTO=root\r\n"), None);
        // cron runs this one, and looks for a program with that character in its name: only when nothing else is wrong
        assert_eq!(system("# x\r\n0 3 * * * root /srv/x\r\n0 4 * * * root /srv/y\r\n"), Some((2, Problem::WindowsJob)));
        assert_eq!(system("0 3 * * * root /srv/x\r\n\r\n"), Some((2, Problem::Windows)));
        // the mark in front of the only job: the file still counts as one with a job
        let marked = "\u{feff}0 3 * * * root /srv/x\n";
        assert_eq!((system(marked), jobs(marked)), (Some((1, Problem::Mark)), 1));
        // in front of a setting, only that one is lost
        let setting = format!("\u{feff}PATH=/opt/bin:/bin\n{}", good);
        assert_eq!(system(&setting), Some((1, Problem::MarkedSetting)));
        assert_eq!(system(&format!("{}0 25 * * * root x\n", setting)), Some((3, Problem::Time("hour"))));
        assert!(!Problem::MarkedSetting.why(1).contains("ignores") && Problem::MarkedSetting.other_way() && !Problem::Mark.other_way());

        let long = |n: usize| "x".repeat(n);
        assert_eq!(system(&format!("0 3 * * * root {}\n", long(998))), None);
        assert_eq!(system(&format!("0 3 * * * root {}\n", long(999))), Some((1, Problem::TooLong)));
        assert_eq!(
            (user(&format!("0 3 * * * {}\n", long(998))), user(&format!("@daily {}\n", long(999)))),
            (None, Some((1, Problem::TooLong)))
        );

        let all = [
            Problem::NoLineBreak,
            Problem::GoesOn,
            Problem::NoJob,
            Problem::Word("@nightly".into()),
            Problem::Time("hour"),
            Problem::SixParts,
            Problem::Account("x".into()),
            Problem::NoCommand,
            Problem::TooLong,
            Problem::Windows,
            Problem::Mark,
        ];
        for p in &all {
            assert!(p.why(2).ends_with(": cron then ignores the whole file") && p.way_out(Kind::User).starts_with("to let it run: "));
        }
        assert_eq!(all[4].why(2), "line 2 has a time cron can't read (its hour): cron then ignores the whole file");
        assert!(all[1].why(2).starts_with("line 2 goes on with the command of line 1, but a \\ at the end joins no lines here"));
        assert!(!all[6].way_out(Kind::User).contains("root /usr") && all[6].way_out(Kind::System).contains("* root /usr/local/bin/backup"));
        assert_eq!(jobs("# m h\nSHELL=/bin/sh\n17 * * * * root x\n*/5 * * * * root x\n @reboot root x\nMAILTO=root\n"), 3);
    }

    /// The mistake in one time, `never …` or `less …`.
    fn wrong(time: &str) -> String {
        let text = format!("# x\n{} root /srv/x\n", time);
        assert_eq!(system(&text), None, "cron takes it: {}", time);
        match wrong_times(&text).as_slice() {
            [] => String::new(),
            [x] => format!("{} {}", if x.never { "never" } else { "less" }, x.instead()),
            more => panic!("{:?}", more),
        }
    }

    #[test]
    fn test_times_that_never_come() {
        for (time, says) in [
            ("0 22-6 * * *", "never 22-23,0-6 instead of 22-6"),
            ("50-10 * * * *", "never 50-59,0-10 instead of 50-10"),
            ("0 3 * * sat-sun", "never sat,sun instead of sat-sun"),
            ("0 3 * * Fri-MON", "never fri-sat,sun-mon instead of Fri-MON"),
            ("0 3 * * 5-1", "never 5-6,0-1 instead of 5-1"),
            ("0 3 * * 7-1", "never 0-1 instead of 7-1"),
            ("0 3 25-5 * *", "never 25-31,1-5 instead of 25-5"),
            ("0 3 1 nov-feb *", "never nov-dec,jan-feb instead of nov-feb"),
            // a step goes on where the first part ends, and stands only behind a range
            ("0 22-6/2 * * *", "never 22,0-6/2 instead of 22-6/2"),
            ("0 20-5/3 * * *", "never 20-23/3,2-5/3 instead of 20-5/3"),
            ("0 23-1/12 * * *", "never 23 instead of 23-1/12"),
            // the rest of the time still comes
            ("0 22-6,12 * * *", "less 22-23,0-6 instead of 22-6"),
            // without a * one of the two is enough: on Mondays, on the first of the month
            ("0 3 25-5 * 1", "less 25-31,1-5 instead of 25-5"),
            ("0 3 1 * sat-sun", "less sat,sun instead of sat-sun"),
            // … and with one, both have to fit
            ("0 3 */2 * sat-sun", "never sat,sun instead of sat-sun"),
            ("0 3 25-5 * */2", "never 25-31,1-5 instead of 25-5"),
            // nothing is lost
            ("0 3 * * 0-6,sat-sun", ""),
            ("0 3 * * 6-0,7,6", ""),
            ("0 * 1,*,25-5 * *", ""),
        ] {
            assert_eq!(wrong(time), says, "{}", time);
        }
        // dates
        let gone = "never a day that the month has (up to 29 in February, 30 in April, June, September and November)";
        for time in ["0 3 30 2 *", "0 3 31 2,4,6,9,nov *", "0 3 31 4 */2"] {
            assert_eq!(wrong(time), gone, "{}", time);
        }
        // February 29 comes, the 31st of some months, and Mondays in February
        for time in
            ["0 3 29 2 *", "0 3 31 * *", "0 3 31 1-4 *", "0 3 31 2 1", "0 3 */30 2 *", "@reboot", "@daily", "* * * * *", "*/90 * * * *"]
        {
            assert_eq!(wrong(time), "", "{}", time);
        }
        // the range is the reason, not the date
        assert_eq!(wrong("0 3 31,25-5 2 *"), "never 25-31,1-5 instead of 25-5");
        assert_eq!(wrong("0 3 31 2,nov-feb *"), "never nov-dec,jan-feb instead of nov-feb");
        assert_eq!(wrong("0 3 31 2 sat-sun"), "never sat,sun instead of sat-sun");
        assert_eq!(wrong("0 22-6 31 2 *"), "never 22-23,0-6 instead of 22-6");

        let two = "A=1\n0 22-6 * * * root x\n# 0 22-6 * * *\n0 3 * * * root y\n\t5 3 30 2 * root z\n";
        let found = wrong_times(two);
        assert_eq!(found.iter().map(|x| x.line).collect::<Vec<_>>(), [2, 5]);
        assert_eq!(found[0].why(), "the hour in line 2 goes backwards (22-6), and that is no hour at all for cron");
        assert_eq!(found[1].why(), "line 5 asks for a day that its months don't have (like February 30)");
        // a setting is no job, and what cron can't read is told elsewhere
        assert!(wrong_times("5 = 22-6 * * *\n0 22-6 * * 9 x\n").is_empty());
        // the way out of every range that goes backwards means the same, and cron takes all of it
        for (name, low, high, names) in TIME {
            let top = if *name == "weekday" { 6 } else { *high };
            for (first, last) in (*low..=*high).flat_map(|first| (*low..first).map(move |last| (first, last))) {
                for step in [1, 2, 3, 5, 7, 40] {
                    let text = format!("{}-{}/{}", first, last, step);
                    let (range, _) = range(&text, *low, *high, names).unwrap();
                    assert!(range.backwards() && range.taken() == 0);
                    let start = if *name == "weekday" { first % 7 } else { first };
                    let end = if start > last { last + top - low + 1 } else { last };
                    let meant = (start..=end).step_by(step).map(|n| if n > top { n - top - 1 + low } else { n });
                    let forwards = range.forwards(*low, *high, names);
                    let list = ranges(&forwards, *low, *high, names).unwrap_or_else(|| panic!("{} {}: {}", name, text, forwards));
                    let taken = list.iter().fold(0, |all, r| all | r.taken());
                    assert!(
                        taken == bits(&meant.collect::<Vec<_>>()) && list.iter().all(|r| !r.backwards()),
                        "{} {}: {}",
                        name,
                        text,
                        forwards
                    );
                }
            }
        }
    }

    #[test]
    fn test_names_of_programs() {
        for (command, name) in [
            ("/usr/local/bin/backup.sh --all", "backup.sh"),
            ("mysqldump -u backup -pHunter2 shop | gzip > /srv/shop.gz", "mysqldump"),
            ("PGPASSWORD=geheim pg_dump shop", "pg_dump"),
            ("PGPASSWORD=\"ein zwei\" LANG=C /usr/bin/pg_dump shop", "pg_dump"),
            ("cd /srv/app && ./backup.sh -p geheim", "backup.sh"),
            ("cd /srv/app; PW='a && b' ./run", "run"),
            ("cd /srv/app >/dev/null 2>&1 && ./run &>/dev/null", "run"),
            ("[ -x /usr/lib/php/sessionclean ] && /usr/lib/php/sessionclean", "sessionclean"),
            ("test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; }", "run-parts"),
            ("/usr/bin/flock -n /tmp/x.lock /usr/local/bin/backup.sh", "backup.sh"),
            ("nice -n 19 ionice -c3 /root/backup.sh", "backup.sh"),
            ("timeout 1h env TOKEN=geheim python3 /srv/sync.py --token geheim", "sync.py"),
            ("bash /root/x.sh geheim", "x.sh"),
            ("/bin/bash -c 'curl -u me:geheim https://example.com'", "bash"),
            ("php8.2 -d memory_limit=1G /srv/cron.php geheim", "cron.php"),
            ("phpreport geheim", "phpreport"),
            ("\"/srv/my scripts/backup.sh\" --all", "backup.sh"),
            ("(cd /srv && tar cz .)", "tar"),
            ("docker exec -e PW=geheim db pg_dump shop", "docker"),
            ("cd /srv/app", "cd"),
            ("export A=geheim", "export"),
            ("echo \u{1b}]0;x", "echo"),
        ] {
            assert_eq!(program(command).as_deref(), Some(name), "{}", command);
        }
        for command in ["", "A=geheim", "\"'", "&&"] {
            assert_eq!(program(command), None, "{}", command);
        }
        assert_eq!(program(&"x".repeat(500)).unwrap().len(), 40);
    }
}

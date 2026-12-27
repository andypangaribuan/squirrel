/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! What starts by itself on this server, and which programs that calls: cron files, systemd's timers and services, and
//! the scripts they start. The topics `backup`, `certs` and `intrusion` look for different things in the same jobs.

use super::proc::{Found, read_files, read_marked};
use super::services::{self, CronIgnored, CronVerdict, Effect};
use super::shell::{Language, Pipeline, assignment, parse_shell};
use super::sys;
use crate::util::{self, printable, shell_single_quote, shell_word};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::os::unix::fs::PermissionsExt;
use std::rc::Rc;

/// How the last run of a unit ended.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Run {
    pub unit: String,
    pub worked: bool,
    /// `2026-12-24 03:10`
    pub when: String,
    /// It still counts as running (`RemainAfterExit=yes`), so its timer does not start it again.
    pub stays: bool,
}

/// Where commands run: what a relative name, `~` and `$(dirname "$0")` mean there. Empty: not known.
#[derive(Debug, Default, Clone, PartialEq, Eq, Hash)]
pub struct Here {
    /// The folder they start in: the home of a crontab's owner, the `WorkingDirectory=` of a unit.
    pub folder: String,
    pub home: String,
    /// The folder of the script they are in.
    pub script: String,
}

/// Something that starts by itself: a cron file, a timer, a service.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Source {
    /// How a person finds it: `/etc/cron.d/backup`, `crontab of root`, `restic.timer`.
    pub place: String,
    /// The commands it starts, one per line, as a shell reads them.
    pub text: String,
    /// Lines of `text` whose failure the unit ignores (`ExecStart=-…`): that it worked says nothing about them.
    pub ignored: Vec<usize>,
    /// The same, because the unit takes their exit code for a good one (`SuccessExitStatus=1`).
    pub accepted: Vec<usize>,
    pub here: Here,
    /// `None`: it did not run since the last boot, runs right now, or nothing keeps how it ended (cron).
    pub last: Option<Run>,
    /// Its timer went off after that, and systemd did not start it: a condition that was not met, or a disk that was not
    /// there. The run before it still looks like the last one.
    pub skipped: Option<Run>,
    /// The service of a timer is at work right now.
    pub running: bool,
    /// An ordinary account can write it.
    pub of_account: bool,
    /// What it finds in its environment, `PGHOST=db1`, and the files with more of that.
    pub env: Vec<(String, String)>,
    pub env_files: Vec<String>,
}

// ---------------------------------------------------------------------------------------------------------------------
// Commands and scripts
// ---------------------------------------------------------------------------------------------------------------------

/// The words of a command or script; everything the shell treats as a separator ends one.
pub fn words(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .flat_map(|l| l.split(|c: char| c.is_whitespace() || "|;&()<>\"'`={}[],".contains(c)))
        .filter(|w| !w.is_empty())
        .collect()
}

pub fn base(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
}

/// The words of a line like `words`, but `NAME=value` in one piece, each with what stands in front of it: `/lib.sh`
/// behind `)` or `}` is the end of `$(dirname "$0")/lib.sh` or `${DIR}/lib.sh`, no path from the root, behind `;`, `&` or
/// `|` a new command begins, and behind `>` stands a file that is written to.
fn tokens(line: &str) -> Vec<(&str, char)> {
    let mut out = Vec::new();
    let (mut before, mut start) = (' ', None);
    for (i, c) in line.char_indices().chain([(line.len(), ' ')]) {
        if !c.is_whitespace() && !"|;&()<>\"'`{}[],".contains(c) {
            start.get_or_insert(i);
            continue;
        }
        if let Some(from) = start.take() {
            out.push((&line[from..i], before));
            before = line[..i].chars().next_back().unwrap_or(' ');
        }
        // a quote separates nothing: `"${DIR}"/lib.sh`, and `>>`, `> x`, `>& x` and `>| x` are one sign
        let same_command = matches!(c, '"' | '\'')
            || (c.is_whitespace() && matches!(before, ';' | '&' | '|' | '>'))
            || (before == '>' && matches!(c, '&' | '|'));
        if !same_command {
            before = c;
        }
    }
    out
}

/// `/srv/app` and `./bin/x` → `/srv/app/bin/x`; empty without a folder.
pub fn join(folder: &str, name: &str) -> String {
    if folder.is_empty() {
        return String::new();
    }
    let name = name.trim_start_matches("./").trim_start_matches('/');
    let folder = folder.trim_end_matches('/');
    if name.is_empty() || name == "." { folder.to_string() } else { format!("{}/{}", folder, name) }
}

/// How a command names a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Named {
    /// A shell reads it, whatever its name is: `sh x`, `. x`.
    Read,
    /// It is started.
    Started,
    /// As an argument.
    Mentioned,
}

/// The files a command or script starts or reads, by full path, and whether these are all of them.
pub fn scripts_in(text: &str, here: &Here) -> (Vec<String>, bool) {
    let (files, whole) = files_in(text, here);
    (files.into_iter().map(|(path, _)| path).collect(), whole)
}

/// So many files are looked for in one text, and so many bytes of paths: `cd a; ./x` line after line names a longer one
/// each time.
const MOST_FILES: usize = 1_000;
const MOST_NAMES: usize = 1 << 20;
/// No path is longer.
const MAX_PATH: usize = 4_096;

/// The same, and how each of them is named. A guess in the harmless direction: what is no file, or no script, is left out
/// when it is read. Programs of the system are no scripts of yours, a file that is only written to is none either, and what
/// a variable is set to is a file only by its name: it can as well be a password with a slash in it.
pub fn files_in(text: &str, here: &Here) -> (Vec<(String, Named)>, bool) {
    const SYSTEM: &[&str] =
        &["/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/lib/", "/lib/", "/dev/", "/proc/", "/sys/", "/run/", "/tmp/", "/var/log/"];
    const SHELLS: &[&str] = &[".", "source", "sh", "bash", "dash", "ash", "zsh", "ksh"];
    // a command follows these
    const BEFORE: &[&str] = &["exec", "then", "do", "else", "if", "elif", "while", "until", "sudo", "nohup", "command", "eval", "nice"];
    let by_name = |w: &str| [".sh", ".bash", ".py", ".pl", ".rb", ".php"].iter().any(|e| w.ends_with(e));
    let mut folder = here.folder.clone();
    // `DIR=/opt/backup`, for the `$DIR/dump.sh` further down
    let mut set: HashMap<&str, String> = HashMap::new();
    // where each path is in the list
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut out: Vec<(String, Named)> = Vec::new();
    let mut left = MOST_NAMES;
    for line in text.lines().filter(|l| !l.trim_start().starts_with('#')) {
        if here.script.is_empty() {
            // no script: each line of a crontab or a unit is a command of its own
            folder.clone_from(&here.folder);
        }
        // `to`: the variable that gets this value; `shell`: only its options stand between this word and a shell
        let (mut last, mut to, mut cd, mut shell) = ("", "", false, false);
        for (word, before) in tokens(line) {
            let previous = std::mem::replace(&mut last, word);
            if before == '>' {
                continue;
            }
            let first = previous.is_empty() || matches!(before, ';' | '&' | '|');
            // `\. file`: not an alias of that name
            let of_shell = SHELLS.contains(&base(previous.trim_start_matches('\\')));
            shell = !first && (of_shell || (shell && previous.starts_with('-') && !previous.contains('c')));
            if cd && first {
                // `cd` alone goes home
                folder.clone_from(&here.home);
                cd = false;
            } else if cd && word.len() > 1 && word.starts_with('-') {
                continue;
            }
            // `x=$(/opt/run)`: that one is started
            if first || matches!(before, ' ' | '`') || (before == '(' && previous.ends_with('$')) {
                to = "";
            }
            let word = match word.split_once('=') {
                Some((name, value)) => {
                    to = name;
                    value
                }
                None => word,
            };
            let assigns = !to.is_empty() && !to.starts_with('-');
            // a variable sq does not know most often holds the folder of the script
            let value = |name: &str| match name {
                "HOME" => &here.home,
                "PWD" => &folder,
                name => set.get(name).unwrap_or(&here.script),
            };
            let path = if word.starts_with('/') {
                match (before, previous.strip_prefix('$')) {
                    ('}', _) => join(value(previous), word),
                    (')', _) => join(&here.script, word),
                    // `"$DIR"/lib.sh`
                    (c, Some(name)) if c.is_alphanumeric() || c == '_' => join(value(name), word),
                    _ => word.to_string(),
                }
            } else if let Some(name) = word.strip_prefix('$') {
                match name.split_once('/') {
                    Some((name, rest)) => join(value(name), rest),
                    None if cd || assigns => value(name).clone(),
                    None if first || shell || BEFORE.contains(&previous) => set.get(name).cloned().unwrap_or_default(),
                    None => set.get(name).filter(|v| by_name(v)).cloned().unwrap_or_default(),
                }
            } else if word == "~" || word.starts_with("~/") {
                join(&here.home, &word[1..])
            } else if cd || (!assigns && !word.starts_with('-') && (word.contains('/') || by_name(word) || shell)) {
                join(&folder, word)
            } else {
                String::new()
            };
            // (longer: nothing is there)
            let path = if path.len() < MAX_PATH { path } else { String::new() };
            if cd {
                folder = path;
                cd = false;
                continue;
            }
            cd = word == "cd";
            if assigns {
                if !path.is_empty() {
                    let Some(less) = left.checked_sub(path.len()) else {
                        return (out, false);
                    };
                    left = less;
                    set.insert(to, path.clone());
                }
                if !by_name(&path) {
                    continue;
                }
            }
            let is_file = path.starts_with('/') && !path.ends_with('/') && !path.contains(['*', '$', ':']);
            if !is_file || SYSTEM.iter().any(|s| path.starts_with(s)) {
                continue;
            }
            let how = match shell {
                true => Named::Read,
                false if !assigns && (first || matches!(before, '(' | '`') || BEFORE.contains(&previous)) => Named::Started,
                false => Named::Mentioned,
            };
            // `[ -f x ] && . x`
            if let Some((_, known)) = seen.get(&path).and_then(|at| out.get_mut(*at)) {
                *known = how.min(*known);
                continue;
            }
            match left.checked_sub(path.len()).filter(|_| out.len() < MOST_FILES) {
                Some(less) => left = less,
                None => return (out, false),
            }
            seen.insert(path.clone(), out.len());
            out.push((path, how));
        }
        if cd {
            folder.clone_from(&here.home);
        }
    }
    (out, true)
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Script {
    pub path: String,
    pub text: String,
}

/// Print the start of the files that are scripts, `$2` bytes of each and `$3` of all: by their name, or their first two
/// bytes. A dump or an archive is never read. The first `$4` files are scripts whatever they look like. `-s`: a file of the
/// kernel (`/proc/kmsg`, which never ends) has no size. `$1`: the mark in front of each one, and behind the last.
const READ_SCRIPTS: &str = r#"mark=$1; most=$2; all=$3; sure=$4; shift 4
{ for f in "$@"; do
  sure=$((sure - 1))
  [ -f "$f" ] && [ -r "$f" ] && [ -s "$f" ] || continue
  case $f in
    *.sh | *.bash | *.py | *.pl | *.rb | *.php) ;;
    *) [ "$sure" -ge 0 ] || [ "$(head -c 2 "$f" | tr -d '\0')" = '#!' ] || continue ;;
  esac
  printf '\n%s file %s\t%s\n' "$mark" "$f" "$f"; head -c "$most" "$f"
done
printf '\n%s end\n' "$mark"; } | head -c "$all""#;

/// The scripts among these files, and whether they were all read: there was time for them, and they are not too long
/// together. When not, the last one can end in the middle.
pub fn read_scripts(paths: &[String]) -> (Vec<Script>, bool) {
    read_scripts_up_to((128 << 10, 32 << 20), &[], paths)
}

/// The same with so many bytes of each at most, and of all. `sure`: these are scripts, whatever they look like.
pub fn read_scripts_up_to((most, all): (usize, usize), sure: &[String], paths: &[String]) -> (Vec<Script>, bool) {
    if sure.is_empty() && paths.is_empty() {
        return (Vec::new(), true);
    }
    let limits = [most, all, sure.len()].map(|n| n.to_string());
    let (found, whole) = read_marked(READ_SCRIPTS, &[&limits, sure, paths].concat(), 10);
    (found.into_iter().map(Script::from).collect(), whole)
}

impl From<Found> for Script {
    fn from(file: Found) -> Self {
        Script { path: file.path, text: file.content }
    }
}

/// Reads the scripts among these files.
pub type Read<'a> = &'a dyn Fn(&[String]) -> (Vec<Script>, bool);

/// What each script calls for a job with this home.
type Called = HashMap<(usize, String), Rc<Vec<usize>>>;

/// The scripts that jobs start, two steps deep: each once, whatever number of jobs calls it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Started {
    pub list: Vec<Script>,
    /// The jobs whose scripts were not all read: too many, or a file that did not answer in time.
    pub unread: Vec<String>,
    /// Where each path is in `list`.
    at: HashMap<String, usize>,
    /// Filled when somebody asks: hundreds of jobs can start the same one.
    called: RefCell<Called>,
    /// Jobs of accounts with more text behind them than sq looks through, by their `id`.
    too_much: HashSet<u64>,
}

impl Script {
    /// Where its commands run, as far as sq can tell: scripts that call others next to them go there first.
    fn here(&self, home: &str) -> Here {
        let folder = self.path.rsplit_once('/').map_or("", |(folder, _)| folder);
        Here { folder: folder.to_string(), home: home.to_string(), script: folder.to_string() }
    }
}

impl Started {
    /// How much text of scripts sq looks through for one job, and for the jobs of all ordinary accounts together: any of
    /// them can name the same large files again and again.
    const MOST_TEXT: usize = 1 << 20;
    const MOST_OF_ACCOUNTS: usize = 16 << 20;

    pub fn read(sources: &[Source], read: Read) -> Self {
        /// Files that one job or script names.
        const MOST: usize = 200;
        const MOST_OF_ALL: usize = 2_000;
        // what belongs to the server first: no account can fill its crontab so that sq gets no further
        let mut order: Vec<&Source> = sources.iter().collect();
        order.sort_by_key(|s| s.of_account);
        let mut out = Started::default();
        let mut unread: Vec<&str> = Vec::new();
        let mut known: HashSet<String> = HashSet::new();
        let mut texts: Vec<(&Source, String, Here)> = order.iter().map(|s| (*s, s.text.clone(), s.here.clone())).collect();
        for _ in 0..2 {
            // each file with the job that names it first
            let mut wanted: Vec<(String, &Source)> = Vec::new();
            for (source, text, here) in &texts {
                let (files, all) = scripts_in(text, here);
                let fresh: Vec<String> = files.iter().take(MOST).filter(|p| !known.contains(*p)).cloned().collect();
                let fits = fresh.len().min(MOST_OF_ALL.saturating_sub(wanted.len()));
                if !all || files.len() > MOST || fits < fresh.len() {
                    unread.push(&source.place);
                }
                known.extend(fresh[..fits].iter().cloned());
                wanted.extend(fresh.into_iter().take(fits).map(|p| (p, *source)));
            }
            let paths: Vec<String> = wanted.iter().map(|(p, _)| p.clone()).collect();
            let (scripts, whole) = read(&paths);
            if !whole {
                // the last one that came can be cut in the middle
                let last = scripts.last().and_then(|s| paths.iter().position(|p| *p == s.path));
                unread.extend(wanted[last.unwrap_or(0)..].iter().map(|(_, source)| source.place.as_str()));
            }
            let by = |script: &Script| wanted.iter().find(|(p, _)| *p == script.path).map(|(_, source)| *source);
            texts = scripts.iter().filter_map(|s| by(s).map(|source| (source, s.text.clone(), s.here(&source.here.home)))).collect();
            out.list.extend(scripts);
        }
        out.at = out.list.iter().enumerate().map(|(at, s)| (s.path.clone(), at)).collect();
        let mut left = Self::MOST_OF_ACCOUNTS;
        for source in order {
            let (scripts, whole) = out.behind(source);
            let size = scripts.iter().map(|s| s.text.len()).sum::<usize>();
            let fits = !source.of_account || size <= left;
            if source.of_account && fits {
                left -= size;
            }
            if !fits {
                out.too_much.insert(Self::id(source));
            }
            if !whole || !fits {
                unread.push(&source.place);
            }
        }
        for place in unread {
            if !out.unread.iter().any(|p| p == place) {
                out.unread.push(place.to_string());
            }
        }
        out
    }

    /// The ones that this job starts, itself or through another one.
    pub fn by(&self, source: &Source) -> Vec<&Script> {
        if !self.too_much.is_empty() && self.too_much.contains(&Self::id(source)) { Vec::new() } else { self.behind(source).0 }
    }

    fn id(source: &Source) -> u64 {
        let mut hasher = DefaultHasher::new();
        (&source.text, &source.here).hash(&mut hasher);
        hasher.finish()
    }

    /// The scripts, and whether these are all of them.
    fn behind(&self, source: &Source) -> (Vec<&Script>, bool) {
        let called = |text: &str, here: &Here| {
            let mut found: Vec<usize> = scripts_in(text, here).0.iter().filter_map(|path| self.at.get(path).copied()).collect();
            found.sort_unstable();
            found
        };
        let first = called(&source.text, &source.here);
        let next = |at: &usize| {
            let key = (*at, source.here.home.clone());
            let script = &self.list[*at];
            self.called.borrow_mut().entry(key).or_insert_with(|| Rc::new(called(&script.text, &script.here(&source.here.home)))).clone()
        };
        let next: Vec<Rc<Vec<usize>>> = first.iter().map(next).collect();
        let mut seen: HashSet<usize> = HashSet::new();
        let all = first.iter().chain(next.iter().flat_map(|n| n.iter())).filter(|at| seen.insert(**at));
        let mut size = 0;
        let mut scripts = Vec::new();
        for script in all.map(|at| &self.list[*at]) {
            size += script.text.len();
            if size > Self::MOST_TEXT {
                return (scripts, false);
            }
            scripts.push(script);
        }
        (scripts, true)
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// cron
// ---------------------------------------------------------------------------------------------------------------------

const CRON_FILES: &[&str] = &[
    "/etc/crontab",
    "/etc/anacrontab",
    "/etc/cron.d/*",
    "/etc/cron.hourly/*",
    "/etc/cron.daily/*",
    "/etc/cron.weekly/*",
    "/etc/cron.monthly/*",
    "/var/spool/cron/crontabs/root",
    "/var/spool/cron/crontabs/*",
];

const CRON_SCRIPTS: &[&str] = &["/etc/cron.hourly/", "/etc/cron.daily/", "/etc/cron.weekly/", "/etc/cron.monthly/"];
const CRONTABS: &str = "/var/spool/cron/crontabs/";

/// The services that start the jobs in the crontabs. systemd-cron has a target instead of one.
pub const CRON_UNITS: &[&str] = &["cron.service", "cronie.service", "crond.service", "fcron.service", "bcron.service", "cron.target"];

/// One line of a crontab: the account that the system's files name behind the time (`backup` is one on every Debian), and
/// the command.
fn cron_line(path: &str, line: &str) -> Option<(Option<String>, String)> {
    const BLANK: [char; 2] = [' ', '\t'];
    let names_account = !path.starts_with(CRONTABS) && path != "/etc/anacrontab";
    // (a zero byte ends it)
    let line = line.split('\0').next()?.trim();
    let time = match line.chars().next()? {
        '@' => 1,
        c if path == "/etc/anacrontab" && c.is_ascii_digit() => 3,
        c if c.is_ascii_digit() || c == '*' => 5,
        _ => return None,
    };
    let mut rest = line;
    let mut word = || {
        let (word, behind) = rest.split_once(BLANK).unwrap_or((rest, ""));
        rest = behind.trim_start_matches(BLANK);
        word.to_string()
    };
    (0..time).for_each(|_| drop(word()));
    let account = names_account.then(&mut word);
    Some((account, rest.to_string()))
}

/// `NAME = "value"`: a line of a crontab that sets something for its commands.
pub fn cron_setting(line: &str) -> Option<(String, String)> {
    let (name, value) = line.split_once('=')?;
    let value = value.trim();
    let quoted = ['"', '\''].iter().find_map(|q| value.strip_prefix(*q)?.strip_suffix(*q));
    assignment(&format!("{}=", name.trim())).map(|(name, _)| (name.to_string(), quoted.unwrap_or(value).to_string()))
}

/// The command in one line of a crontab, without the time in front of it.
pub fn cron_command(path: &str, line: &str) -> Option<String> {
    cron_line(path, line).map(|(_, command)| command)
}

/// The commands of a cron file, one source for each account they run as. `/etc/cron.daily/x` is a script; a crontab has
/// a time in front of each command. `home`: the home folder of an account, where cron starts its commands.
pub fn cron_sources(path: &str, content: &str, home: &dyn Fn(&str) -> String) -> Vec<Source> {
    let owner = path.strip_prefix(CRONTABS);
    let place = printable(&owner.map_or(path.to_string(), |u| format!("crontab of {}", u)), 160);
    if CRON_SCRIPTS.iter().any(|d| path.starts_with(d)) {
        let script = path.rsplit_once('/').map_or("", |(folder, _)| folder).to_string();
        let here = Here { folder: String::new(), home: home("root"), script };
        return vec![Source { place, text: content.to_string(), here, ..Source::default() }];
    }
    let env: Vec<(String, String)> = content.lines().filter(|l| cron_line(path, l).is_none()).filter_map(cron_setting).collect();
    let mut out: Vec<(String, Source)> = Vec::new();
    for (account, command) in content.lines().filter_map(|l| cron_line(path, l)) {
        let account = account.unwrap_or(owner.unwrap_or("root").to_string());
        match out.iter_mut().find(|(a, _)| *a == account) {
            Some((_, source)) => source.text = format!("{}\n{}", source.text, command),
            None => {
                let here = Here { folder: home(&account), home: home(&account), script: String::new() };
                let of_account = owner.is_some_and(|o| o != "root");
                let env = env.clone();
                out.push((account, Source { place: place.clone(), text: command, here, of_account, env, ..Source::default() }));
            }
        }
    }
    out.into_iter().map(|(_, source)| source).collect()
}

/// Many packages bring a cron job next to their timer, which leaves the work to the timer where systemd runs. What is
/// left of a cron file there; `None`: nothing.
fn beside_timers(path: &str, source: Source) -> Option<Source> {
    const LOOKS_FOR_SYSTEMD: &str = "/run/systemd/system";
    if CRON_SCRIPTS.iter().any(|d| path.starts_with(d)) {
        return (!source.text.contains(LOOKS_FOR_SYSTEMD)).then_some(source);
    }
    let text: Vec<&str> = source.text.lines().filter(|l| !l.contains(LOOKS_FOR_SYSTEMD)).collect();
    if text.is_empty() { None } else { Some(Source { text: text.join("\n"), ..source }) }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NeverRun {
    /// `run-parts` and cron skip a name with anything but letters, digits, `_` and `-`.
    Name,
    NotExecutable,
    /// Cron is switched off, or not there at all.
    NoCron {
        installed: bool,
    },
    /// Cron passes over the whole file (a line that it can't read), or the time of these jobs never comes.
    PassedOver(CronIgnored),
}

impl NeverRun {
    pub fn reason(&self) -> &str {
        match self {
            NeverRun::Name => "cron skips every name with a dot or another special character",
            NeverRun::NotExecutable => "it is not executable",
            NeverRun::NoCron { installed: true } => "cron does not run",
            NeverRun::NoCron { installed: false } => "cron is not installed",
            NeverRun::PassedOver(x) => &x.why,
        }
    }

    /// `/etc/cron.d/renew is never started: it is not executable`
    pub fn sentence(&self, place: &str) -> String {
        let one = matches!(self, NeverRun::PassedOver(x) if x.effect != Effect::NoneRuns);
        format!("{}{} is never started: {}", if one { "a job in " } else { "" }, place, self.reason())
    }
}

/// Why cron never starts this file of /etc/cron.daily or /etc/cron.d.
fn never_run(path: &str) -> Option<NeverRun> {
    let is_script = CRON_SCRIPTS.iter().any(|d| path.starts_with(d));
    if !is_script && !path.starts_with("/etc/cron.d/") {
        return None;
    }
    if !base(path).chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        return Some(NeverRun::Name);
    }
    let executable = std::fs::metadata(path).map(|m| m.permissions().mode() & 0o111 != 0).unwrap_or(true);
    (is_script && !executable).then_some(NeverRun::NotExecutable)
}

/// Why nothing starts the jobs of this cron file, as far as systemd knows. `None`: something does, or systemd says
/// nothing. anacron takes care of /etc/cron.daily and the like without cron.
fn without_cron(show: &str, path: &str) -> Option<NeverRun> {
    let units: Vec<&str> = show.split("\n\n").filter(|b| !matches!(value(b, "LoadState"), "" | "not-found")).collect();
    let anacron = path == "/etc/anacrontab" || CRON_SCRIPTS.iter().any(|d| path.starts_with(d));
    let starts = |id: &str| CRON_UNITS.contains(&id) || (anacron && matches!(id, "anacron.timer" | "anacron.service"));
    let runs = |b: &&str| starts(value(b, "Id")) && !matches!(value(b, "ActiveState"), "inactive" | "failed" | "deactivating");
    if units.is_empty() || units.iter().any(runs) {
        return None;
    }
    Some(NeverRun::NoCron { installed: units.iter().any(|b| CRON_UNITS.contains(&value(b, "Id"))) })
}

/// A cron file in two parts: the jobs that something starts, and those that nothing starts, with the reason. `off`: there
/// is no cron that runs. `cron`: what Debian's cron makes of the files.
fn parted(path: &str, content: &str, off: Option<NeverRun>, cron: Option<&CronVerdict>) -> Vec<(String, Option<NeverRun>)> {
    let other_names = |why: &NeverRun| {
        *why == NeverRun::Name && path.starts_with("/etc/cron.d/") && cron.is_some_and(|c| c.any_name) && !services::set_aside(base(path))
    };
    let of_file = || cron.iter().flat_map(|c| &c.problems).filter(|x| x.path == path);
    let ignored = || of_file().find(|x| x.effect == Effect::NoneRuns).map(|x| NeverRun::PassedOver(x.clone()));
    if let Some(why) = never_run(path).filter(|why| !other_names(why)).or(off).or_else(ignored) {
        return vec![(content.to_string(), Some(why))];
    }
    for x in of_file() {
        if let Effect::Never(lines) = &x.effect {
            // a line that is no job, a setting, belongs to both parts
            let part = |lost: bool| {
                let lines = content.lines().zip(1..).filter(|(l, n)| cron_line(path, l).is_none() || lines.contains(n) == lost);
                lines.map(|(l, _)| l).collect::<Vec<_>>().join("\n")
            };
            return vec![(part(false), None), (part(true), Some(NeverRun::PassedOver(x.clone())))];
        }
    }
    vec![(content.to_string(), None)]
}

// ---------------------------------------------------------------------------------------------------------------------
// systemd
// ---------------------------------------------------------------------------------------------------------------------

/// A property in one block of `systemctl show`.
fn value<'a>(block: &'a str, key: &str) -> &'a str {
    block.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix('=')).unwrap_or("").trim()
}

/// What systemd prints of a command has lost its quotes: `/bin/sh -c pg_dump shop | gzip > x`. For a shell again, so that
/// the `|` is part of what `sh` gets.
fn quoted(argv: &str) -> String {
    let words: Vec<&str> = argv.split_whitespace().collect();
    let plain = |words: &[&str]| words.iter().map(|w| unit_word(w)).collect::<Vec<_>>().join(" ");
    let shell = words.iter().position(|w| Language::of(w) == Some(Language::Shell));
    let code = shell.and_then(|at| Some(at + 1 + Language::Shell.code_at(&words[at + 1..])?));
    match code.filter(|at| *at < words.len()) {
        Some(at) => format!("{} {}", plain(&words[..at]), shell_single_quote(&words[at..].join(" ").replace("$$", "$"))),
        None => plain(&words),
    }
}

/// A command of a unit, as systemd prints it: `{ path=/usr/bin/restic ; argv[]=/usr/bin/restic backup /srv ; ignore_errors=no ;
/// start_time=[…] ; stop_time=[…] ; pid=71 ; code=exited ; status=0 }`.
struct UnitCommand<'a> {
    text: &'a str,
    /// `ExecStart=-…`
    ignores: bool,
    /// Its last run ended with 0. systemd forgets that when it reads its files again.
    worked: bool,
}

fn unit_commands<'a>(block: &'a str, key: &str) -> Vec<UnitCommand<'a>> {
    let lines =
        block.lines().filter_map(|l| l.strip_prefix(key)?.strip_prefix('=')?.split_once("argv[]=")?.1.rsplit_once(" ; ignore_errors="));
    let commands = lines.map(|(text, rest)| UnitCommand {
        text,
        ignores: rest.starts_with("yes"),
        worked: rest.trim_end().ends_with(" ; code=exited ; status=0 }"),
    });
    commands.collect()
}

/// A word of a unit, for a shell. systemd fills in `${NAME}` anywhere, `$NAME` only where it is a word of its own, and
/// `$$` stands for a `$`.
fn unit_word(word: &str) -> String {
    let is_name = |name: &str| !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if word.strip_prefix('$').is_some_and(is_name) {
        return word.to_string();
    }
    let (mut out, mut text, mut rest) = (String::new(), String::new(), word);
    while let Some(c) = rest.chars().next() {
        let variable = rest.strip_prefix("${").and_then(|r| r.split_once('}')).map(|(name, _)| name).filter(|name| is_name(name));
        if let Some(name) = variable {
            if !text.is_empty() {
                out += &shell_word(&std::mem::take(&mut text));
            }
            out += &format!("\"${{{}}}\"", name);
            rest = &rest[name.len() + 3..];
        } else {
            text.push(c);
            rest = rest.strip_prefix("$$").unwrap_or(&rest[c.len_utf8()..]);
        }
    }
    if !text.is_empty() || out.is_empty() { out + &shell_word(&text) } else { out }
}

/// `Thu 2026-12-24 03:10:42 UTC` → `2026-12-24 03:10`, and a number of seconds to compare it with another one.
fn moment(stamp: &str) -> Option<(String, i64)> {
    let mut words = stamp.split_whitespace().skip(1);
    let (day, time) = (words.next()?, words.next()?);
    let part = |n: usize| time.split(':').nth(n).and_then(|p| p.parse::<i64>().ok());
    let secs = sys::parse_date_days(day)? * 86_400 + part(0)? * 3_600 + part(1)? * 60 + part(2).unwrap_or(0);
    Some((format!("{} {}", day, time.get(..5).unwrap_or(time)), secs))
}

/// `A=1 "B=x y" $'C=z'` → its parts, without the quotes.
fn unquoted(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let (mut word, mut in_word, mut quote) = (String::new(), false, None);
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => word.extend(chars.next()),
            _ if quote == Some(c) => quote = None,
            _ if quote.is_some() => word.push(c),
            '"' | '\'' => quote = Some(c),
            '$' if chars.peek() == Some(&'\'') => {}
            c if c.is_whitespace() => {
                if std::mem::take(&mut in_word) {
                    out.push(std::mem::take(&mut word));
                }
                continue;
            }
            c => word.push(c),
        }
        in_word = true;
    }
    if in_word {
        out.push(word);
    }
    out
}

/// The variables in the `Environment=` lines of a unit.
fn environment<'a>(lines: impl Iterator<Item = &'a str>) -> Vec<(String, String)> {
    let words: Vec<String> = lines.flat_map(unquoted).collect();
    words.iter().filter_map(|w| assignment(w)).map(|(name, value)| (name.to_string(), value.to_string())).collect()
}

/// `systemctl show` of all services and timers → the services that run by a timer that is on, or all the time, with
/// their commands and how the last run ended.
pub fn unit_sources(show: &str, home: &dyn Fn(&str) -> String) -> Vec<Source> {
    /// A timer that went off this much later than the last run ended has started nothing. More than an hour, because the
    /// clock is put back by one in autumn.
    const LATER: i64 = 3_900;
    let blocks: Vec<&str> = show.split("\n\n").collect();
    let running: Vec<&str> = blocks.iter().filter(|b| value(b, "ActiveState") == "active").map(|b| value(b, "Id")).collect();
    let mut sources = Vec::new();
    for b in &blocks {
        let id = value(b, "Id");
        if !id.ends_with(".service") || value(b, "LoadState") != "loaded" {
            continue;
        }
        let triggers = value(b, "TriggeredBy");
        let timer = triggers.split_whitespace().find(|t| t.ends_with(".timer") && running.iter().any(|r| r == t));
        if timer.is_none() && !running.contains(&id) {
            continue;
        }
        let mut commands = unit_commands(b, "ExecStart");
        if let Some(last) = commands.last_mut() {
            last.worked |= value(b, "ExecMainStatus") == "0" && !value(b, "ExecMainExitTimestamp").is_empty();
        }
        // what a program that runs all the time does before it starts is no job
        if timer.is_some() {
            commands.splice(0..0, unit_commands(b, "ExecStartPre"));
            commands.extend(unit_commands(b, "ExecStartPost"));
        }
        let state = value(b, "ActiveState");
        // it has ended, and stays on (`RemainAfterExit=`)
        let stays = state == "active" && value(b, "SubState") == "exited";
        // a job that waits for its turn: it is about to start
        let at_work = state == "activating" || (state == "active" && !stays);
        let running = timer.is_some() && (at_work || !matches!(value(b, "Job"), "" | "0"));
        let result = value(b, "Result");
        // `ExecCondition=` said no: that is no run, and no failure
        let refused = result == "exec-condition";
        let worked = matches!(result, "success" | "");
        // empty: not since the last boot. Or something failed before its main command: then only the unit itself has a time
        let ended = moment(value(b, "ExecMainExitTimestamp"))
            .or_else(|| moment(value(b, "InactiveEnterTimestamp")).filter(|_| !worked))
            .filter(|_| !refused);
        let run = |when: &str, worked: bool| Run { unit: id.to_string(), worked, when: when.to_string(), stays };
        let accepts = !value(b, "SuccessExitStatus").is_empty();
        let lines_that = |fits: &dyn Fn(&UnitCommand) -> bool| {
            commands.iter().enumerate().filter(|(_, c)| !c.worked && fits(c)).map(|(n, _)| n).collect::<Vec<_>>()
        };
        let last = ended.as_ref().filter(|_| timer.is_some() && !running).map(|(when, _)| run(when, worked));
        let block = timer.and_then(|t| blocks.iter().find(|b| value(b, "Id") == t));
        let of_timer = |key: &str| block.and_then(|b| moment(value(b, key)));
        // nothing since the boot: then it counts from when the timer was switched on
        let known = ended.map(|(_, end)| end + LATER).or_else(|| of_timer("ActiveEnterTimestamp").map(|(_, on)| on));
        let skipped = of_timer("LastTriggerUSec").filter(|(_, at)| refused || known.is_some_and(|known| *at >= known));
        let skipped = skipped.filter(|_| !running && !commands.is_empty()).map(|(when, _)| run(&when, false));
        let home = match value(b, "User") {
            "" => home("root"),
            user => home(user),
        };
        let folder = match value(b, "WorkingDirectory").trim_start_matches(['!', '-']) {
            "~" => home.clone(),
            folder => folder.to_string(),
        };
        let lines = |key: &'static str| b.lines().filter_map(move |l| l.strip_prefix(key)?.strip_prefix('='));
        // `EnvironmentFiles=/etc/default/dump (ignore_errors=yes)`
        let env_files = lines("EnvironmentFiles").map(|l| l.split(" (ignore_errors=").next().unwrap_or(l).to_string());
        sources.push(Source {
            place: printable(timer.unwrap_or(id), 160),
            text: commands.iter().map(|c| quoted(c.text)).collect::<Vec<_>>().join("\n"),
            ignored: lines_that(&|c| c.ignores),
            accepted: lines_that(&|c| accepts && !c.ignores),
            here: Here { folder, home, script: String::new() },
            last,
            skipped,
            running,
            of_account: false,
            env: environment(lines("Environment")),
            env_files: env_files.filter(|f| !f.is_empty()).collect(),
        });
    }
    sources
}

/// Timers of an account's own systemd, which `systemctl` shows only to that account:
/// `~/.config/systemd/user/timers.target.wants/x.timer` starts `~/.config/systemd/user/x.service`.
pub fn user_unit_sources(files: &[(String, String)]) -> Vec<Source> {
    let timers = files
        .iter()
        .filter_map(|(path, _)| path.split_once("/timers.target.wants/"))
        .filter_map(|(dir, t)| Some((dir, t.strip_suffix(".timer")?)));
    timers
        .filter_map(|(dir, name)| {
            let (_, unit) = files.iter().find(|(path, _)| *path == format!("{}/{}.service", dir, name))?;
            let home = dir.strip_suffix("/.config/systemd/user").unwrap_or("").to_string();
            let unit = unit.replace("\\\n", " ").replace("%h", &home).replace("$$", "$");
            let values = |key: &str| unit.lines().filter_map(|l| l.trim().strip_prefix(key)).map(str::trim).collect::<Vec<_>>();
            let commands: Vec<&str> = values("ExecStart=").into_iter().map(|c| c.trim_start_matches(['-', '@', ':', '+', '!'])).collect();
            let folder = match values("WorkingDirectory=").last().map(|f| f.trim_start_matches('-')) {
                None | Some("" | "~") => home.clone(),
                Some(folder) => folder.to_string(),
            };
            Some(Source {
                // the file name is up to the account
                place: printable(&format!("{}/{}.timer", dir, name), 160),
                text: commands.join("\n"),
                of_account: home != "/root",
                here: Here { folder, home, script: String::new() },
                env: environment(values("Environment=").into_iter()),
                env_files: values("EnvironmentFile=").into_iter().map(|f| f.trim_start_matches('-').to_string()).collect(),
                ..Source::default()
            })
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------------------------------
// All of them
// ---------------------------------------------------------------------------------------------------------------------

/// What starts by itself on this server.
#[derive(Debug, Default)]
pub struct Sources {
    pub list: Vec<Source>,
    /// Cron files that nothing starts.
    pub never: Vec<(Source, NeverRun)>,
    /// There was more than sq reads: `the timers of the accounts`.
    pub unread: Vec<String>,
}

pub fn load_sources() -> Sources {
    let accounts: HashMap<String, String> = sys::read_passwd().into_iter().map(|p| (p.name, p.home)).collect();
    let home = |account: &str| accounts.get(account).cloned().unwrap_or_default();
    let mut out = Sources::default();
    let systemd = std::path::Path::new("/run/systemd/system").exists();
    let props = "Id,LoadState,ActiveState,SubState,Job,Result,ExecMainExitTimestamp,ExecMainStatus,SuccessExitStatus,\
                 InactiveEnterTimestamp,ActiveEnterTimestamp,LastTriggerUSec,TriggeredBy,ExecStartPre,ExecStart,ExecStartPost,User,\
                 WorkingDirectory,Environment,EnvironmentFiles";
    let cmd = format!("systemctl show --all '*.service' '*.timer' {} -p {} --no-pager 2>/dev/null", CRON_UNITS.join(" "), props);
    let show = if sys::command_exists("systemctl") { util::exec(&cmd, false, false).1 } else { String::new() };
    let patterns: Vec<String> = CRON_FILES.iter().map(|p| p.to_string()).collect();
    let files = read_files("", "text", &patterns);
    if files.cut {
        out.unread.push("the crontabs".to_string());
    }
    let verdict = if systemd && !files.list.is_empty() { services::cron_verdict() } else { None };
    let mut seen: HashSet<&str> = HashSet::new();
    for file in files.list.iter().filter(|f| seen.insert(f.path.as_str())) {
        let off = if systemd { without_cron(&show, &file.path) } else { None };
        for (content, why) in parted(&file.path, &file.content, off, verdict.as_ref()) {
            let sources = cron_sources(&file.path, &content, &home).into_iter();
            let sources = sources.filter_map(|s| if systemd { beside_timers(&file.path, s) } else { Some(s) });
            match why {
                Some(why) => out.never.extend(sources.map(|s| (s, why.clone()))),
                None => out.list.extend(sources),
            }
        }
    }
    if !show.is_empty() {
        out.list.extend(unit_sources(&show, &home));
        let user: Vec<String> = ["/root", "/home/*"]
            .iter()
            .flat_map(|home| ["timers.target.wants/*.timer", "*.service"].map(|f| format!("{}/.config/systemd/user/{}", home, f)))
            .collect();
        let files = read_files("", "text", &user);
        if files.cut {
            out.unread.push("the timers of the accounts".to_string());
        }
        let files: Vec<(String, String)> = files.list.into_iter().map(|f| (f.path, f.content)).collect();
        out.list.extend(user_unit_sources(&files));
    }
    out
}

/// The jobs that call a program.
#[derive(Debug, Default)]
pub struct Callers {
    /// `renew.timer`
    pub jobs: Vec<String>,
    /// What would, if cron started it: `/etc/cron.daily/renew.sh is never started: …`.
    pub never: Vec<String>,
    /// What sq could not read to the end: there can be more.
    pub unread: Vec<String>,
}

/// The programs to look for.
#[derive(Debug, Clone, Copy)]
pub struct Programs<'a> {
    pub names: &'a [&'a str],
    /// The ones among them whose name mostly means a folder (`tar -C /etc -c letsencrypt`): they count only where they are
    /// certainly started.
    pub folders: &'a [&'a str],
}

impl Programs<'_> {
    /// `certbot`, `/usr/bin/certbot`, `certbot/certbot:latest`; and not the volume `www:/var/www/certbot`, or an address.
    fn named(&self, word: &str) -> bool {
        !word.contains(":/") && self.names.contains(&base(word).split(':').next().unwrap_or(""))
    }

    /// Does a text start one of them, by itself or in a container (`docker run certbot/certbot renew`)? Most of them have
    /// folders with the same name, and `tar c /etc/letsencrypt` starts nothing.
    fn called_in(&self, text: &str) -> bool {
        let mut perhaps = false;
        for word in words(text) {
            let (folder, name) = word.rsplit_once('/').unwrap_or(("", word));
            // an image with one of certbot's plugins: `certbot/dns-cloudflare`
            if name.starts_with("dns-") && self.names.contains(&base(folder)) {
                return true;
            }
            if !self.named(word) {
                continue;
            }
            let name = name.split(':').next().unwrap_or(name);
            let certain = if word.contains('/') {
                // `/opt/certbot/bin/certbot`, `/root/.acme.sh/acme.sh`, `/opt/letsencrypt/letsencrypt-auto`, `certbot/certbot`
                folder.ends_with("bin") || base(folder).trim_start_matches('.') == name || name.ends_with("-auto")
            } else {
                // whatever starts it: `cronic certbot renew`, `run(["certbot", "renew"])`
                !self.folders.contains(&name)
            };
            if certain {
                return true;
            }
            perhaps = true;
        }
        perhaps && self.started_by(&parse_shell(text).0)
    }

    fn started_by(&self, list: &[Pipeline]) -> bool {
        const CONTAINERS: &[&str] = &["docker", "docker-compose", "podman", "podman-compose", "nerdctl"];
        list.iter().flatten().any(|cmd| {
            let own = cmd.program().is_some_and(|(program, args)| {
                // the image, the container or the service: `docker start letsencrypt`
                let inside = |a: &&str| !a.starts_with(['/', '.', '~', '$', '-']) && self.named(a);
                let language = Language::of(program);
                let code = language.filter(|l| *l == Language::Shell).and_then(|l| l.code(&args));
                self.named(program)
                    || (CONTAINERS.contains(&base(program)) && args.iter().any(inside))
                    || language.and_then(|l| l.script(&args)).is_some_and(|script| self.named(script))
                    || code.is_some_and(|code| self.started_by(&parse_shell(code).0))
            });
            own || self.started_by(&cmd.inner) || self.started_by(&cmd.group)
        })
    }
}

/// What starts by itself on this server and calls one of these programs, directly or in a script.
pub fn jobs_that_call(programs: Programs) -> Callers {
    let sources = load_sources();
    let calls = |s: &Source| !calling(std::slice::from_ref(s), programs, &read_scripts).0.is_empty();
    let never = sources.never.iter().filter(|(s, _)| calls(s));
    let never = never.map(|(s, why)| why.sentence(&s.place)).collect();
    let (jobs, scripts) = calling(&sources.list, programs, &read_scripts);
    Callers { jobs, never, unread: sources.unread.into_iter().chain(scripts.unread).collect() }
}

fn calling(sources: &[Source], programs: Programs, read: Read) -> (Vec<String>, Started) {
    let scripts = Started::read(sources, read);
    let calls = |text: &str| programs.called_in(text);
    let found = sources.iter().filter(|s| calls(&s.text) || scripts.by(s).iter().any(|script| calls(&script.text)));
    let mut places: Vec<String> = Vec::new();
    for source in found {
        // a crontab with jobs of two accounts
        if !places.contains(&source.place) {
            places.push(source.place.clone());
        }
    }
    (places, scripts)
}

#[cfg(test)]
pub mod tests {
    use super::super::proc::parse_found;
    use super::*;

    pub fn home(account: &str) -> String {
        if account == "root" { "/root".to_string() } else { format!("/home/{}", account) }
    }

    /// The only source in a cron file.
    pub fn cron_source(path: &str, content: &str) -> Source {
        let mut sources = cron_sources(path, content, &home);
        assert_eq!(sources.len(), 1, "{}", content);
        sources.remove(0)
    }

    pub fn no_scripts(_: &[String]) -> (Vec<Script>, bool) {
        (Vec::new(), true)
    }

    /// Finds these files, and no others.
    pub fn with_scripts(files: &[(&str, &str)]) -> impl Fn(&[String]) -> (Vec<Script>, bool) {
        let files: Vec<Script> = files.iter().map(|(p, t)| Script { path: p.to_string(), text: t.to_string() }).collect();
        move |paths| (files.iter().filter(|f| paths.contains(&f.path)).cloned().collect(), true)
    }

    fn here(folder: &str) -> Here {
        Here { folder: folder.into(), home: "/home/lena".into(), script: String::new() }
    }

    #[test]
    fn test_cron_files() {
        assert!(cron_sources("/etc/crontab", "SHELL=/bin/sh\nBACKUP_DIR=/x\n# 1 2 * * * root pg_dump\n", &home).is_empty());
        let own = cron_source("/var/spool/cron/crontabs/deploy", "MAILTO=backup@example.com\n@daily /opt/a.sh\n*/5 * * * * /opt/b.sh\n");
        assert_eq!((own.place.as_str(), own.text.as_str()), ("crontab of deploy", "/opt/a.sh\n/opt/b.sh"));
        assert_eq!((own.here.folder.as_str(), own.of_account), ("/home/deploy", true));
        assert!(!cron_source("/var/spool/cron/crontabs/root", "@daily a").of_account);
        assert_eq!(cron_source("/etc/cron.d/x", "@daily root /opt/a.sh").text, "/opt/a.sh");
        assert_eq!(cron_source("/etc/anacrontab", "7 10 backup.weekly /opt/a.sh").text, "/opt/a.sh");
        // blanks and tabs divide the fields, and nothing else does. A zero byte ends the command
        assert_eq!(cron_source("/etc/cron.d/x", "0\t3 * *  * root\t/opt/a.sh\t-x").text, "/opt/a.sh\t-x");
        let odd = "0 3 * * * /opt/a.sh\u{a0}-x\n0\u{a0}4 * * * * /opt/b.sh\n0 5 * * * /opt/c.sh\0 /opt/d.sh\n";
        let text = cron_source("/var/spool/cron/crontabs/deploy", odd).text;
        assert_eq!(text, "/opt/a.sh\u{a0}-x\n/opt/b.sh\n/opt/c.sh");
        let script = cron_source("/etc/cron.daily/x", "#!/bin/sh\npg_dumpall");
        assert_eq!((script.text.as_str(), script.here.script.as_str()), ("#!/bin/sh\npg_dumpall", "/etc/cron.daily"));
        // each account starts in its own folder
        let two = cron_sources("/etc/cron.d/x", "@daily root ./a.sh\n@daily app ./b.sh\n@hourly root ./c.sh\n", &home);
        let seen: Vec<Vec<String>> = two.iter().map(|s| scripts_in(&s.text, &s.here).0).collect();
        assert_eq!(seen, [vec!["/root/a.sh", "/root/c.sh"], vec!["/home/app/b.sh"]]);
        assert_eq!(never_run("/etc/cron.daily/backup.sh"), Some(NeverRun::Name));
        assert_eq!(never_run("/etc/cron.d/db.backup"), Some(NeverRun::Name));
        assert_eq!(never_run("/etc/cron.d/backup"), None);
        assert_eq!(never_run("/var/spool/cron/crontabs/first.last"), None);
    }

    #[test]
    fn test_jobs_that_cron_passes_over() {
        let problem =
            |effect: Effect, why: &str| CronIgnored { path: "/etc/cron.d/x".into(), effect, why: why.into(), ..Default::default() };
        let verdict = |problems: Vec<CronIgnored>, any_name: bool| CronVerdict { any_name, problems };
        let text = "PATH=/opt\n0 3 * * * root a.sh\n0 22-6 * * * root b.sh\n# end\n";
        let part = |path: &str, off: Option<NeverRun>, cron: &CronVerdict| parted(path, text, off, Some(cron));
        let all = || text.to_string();
        // a line that cron can't read, and it ignores the whole file
        let ignored = problem(Effect::NoneRuns, "line 9 has no command");
        let why = NeverRun::PassedOver(ignored.clone());
        assert_eq!(why.sentence("/etc/cron.d/x"), "/etc/cron.d/x is never started: line 9 has no command");
        let cron = verdict(vec![ignored], false);
        assert_eq!(part("/etc/cron.d/x", None, &cron), [(all(), Some(why))]);
        assert_eq!(part("/etc/cron.d/y", None, &cron), [(all(), None)], "another file");
        // no cron at all is the first reason
        let off = NeverRun::NoCron { installed: true };
        assert_eq!(part("/etc/cron.d/x", Some(off.clone()), &cron), [(all(), Some(off))]);
        // one job of the file never runs: the settings are those of both
        let one = problem(Effect::Never(vec![3]), "the hour in line 3 goes backwards");
        let why = NeverRun::PassedOver(one.clone());
        assert_eq!(why.sentence("/etc/cron.d/x"), "a job in /etc/cron.d/x is never started: the hour in line 3 goes backwards");
        let cron = verdict(vec![problem(Effect::OtherWay, "CRLF"), one], false);
        let runs = ("PATH=/opt\n0 3 * * * root a.sh\n# end".to_string(), None);
        assert_eq!(part("/etc/cron.d/x", None, &cron), [runs, ("PATH=/opt\n0 22-6 * * * root b.sh\n# end".to_string(), Some(why))]);
        assert_eq!(part("/etc/cron.d/x", None, &verdict(vec![problem(Effect::LessOften, "x")], false)), [(all(), None)]);
        // `cron -l` takes more names, but no copy that an editor made
        assert_eq!(part("/etc/cron.d/x.y", None, &verdict(vec![], false)), [(all(), Some(NeverRun::Name))]);
        assert_eq!(part("/etc/cron.d/x.y", None, &verdict(vec![], true)), [(all(), None)]);
        assert_eq!(part("/etc/cron.d/x.bak", None, &verdict(vec![], true)), [(all(), Some(NeverRun::Name))]);
        assert_eq!(part("/etc/cron.daily/x.y", None, &verdict(vec![], true)), [(all(), Some(NeverRun::Name))]);
        assert_eq!(parted("/etc/cron.d/x", text, None, None), [(all(), None)]);
    }

    #[test]
    fn test_cron_jobs_that_leave_the_work_to_a_timer() {
        let left = |path: &str, content: &str| beside_timers(path, cron_source(path, content)).map(|s| s.text);
        let certbot = "0 */12 * * * root test -x /usr/bin/certbot -a \\! -d /run/systemd/system && certbot -q renew\n";
        assert_eq!(left("/etc/cron.d/certbot", certbot), None);
        assert_eq!(left("/etc/cron.d/x", &format!("{}5 4 * * * root /opt/a.sh\n", certbot)).as_deref(), Some("/opt/a.sh"));
        assert_eq!(left("/etc/cron.daily/x", "#!/bin/sh\nif [ -d /run/systemd/system ]; then\n  exit 0\nfi\npg_dumpall\n"), None);
        assert!(left("/etc/cron.daily/x", "#!/bin/sh\npg_dumpall\n").is_some());
    }

    #[test]
    fn test_timers_of_an_account() {
        let dir = "/home/app/.config/systemd/user";
        let files = [
            (format!("{}/timers.target.wants/dump.timer", dir), "[Timer]\nOnCalendar=daily\n".to_string()),
            (format!("{}/dump.service", dir), "[Service]\nExecStart=-/usr/bin/podman exec db pg_dump\n".to_string()),
            (format!("{}/timers.target.wants/x\u{1b}[2J.timer", dir), String::new()),
            (format!("{}/x\u{1b}[2J.service", dir), "[Service]\nWorkingDirectory=%h/app\nExecStart=./run.sh %h/x\n".to_string()),
            (format!("{}/off.service", dir), "[Service]\nExecStart=/usr/bin/restic backup\n".to_string()),
        ];
        let sources = user_unit_sources(&files);
        assert_eq!(sources.len(), 2);
        assert_eq!(
            (sources[0].place.as_str(), sources[0].text.as_str(), sources[0].here.folder.as_str()),
            ("/home/app/.config/systemd/user/dump.timer", "/usr/bin/podman exec db pg_dump", "/home/app")
        );
        // the name of the file is up to the account
        assert!(!sources[1].place.contains('\u{1b}') && sources[1].of_account);
        assert_eq!(scripts_in(&sources[1].text, &sources[1].here).0, ["/home/app/app/run.sh", "/home/app/x"]);
    }

    #[test]
    fn test_is_there_a_cron() {
        let unit = |id: &str, load: &str, active: &str| format!("Id={}\nLoadState={}\nActiveState={}\n", id, load, active);
        let show = |units: &[String]| units.join("\n");
        let other = unit("ssh.service", "loaded", "active");
        let crontab = "/var/spool/cron/crontabs/root";
        assert_eq!(without_cron(&show(&[other.clone(), unit("cron.service", "loaded", "active")]), crontab), None);
        assert_eq!(
            without_cron(&show(&[unit("cron.service", "not-found", "inactive"), unit("cron.target", "loaded", "active")]), crontab),
            None
        );
        // systemd did not answer
        assert_eq!(without_cron("", crontab), None);
        let missing = show(&[other.clone(), unit("cron.service", "not-found", "inactive"), unit("anacron.timer", "loaded", "active")]);
        assert_eq!(without_cron(&missing, crontab), Some(NeverRun::NoCron { installed: false }));
        assert_eq!(without_cron(&missing, "/etc/cron.d/x"), Some(NeverRun::NoCron { installed: false }));
        assert_eq!(without_cron(&missing, "/etc/cron.daily/x"), None);
        let stopped = show(&[other, unit("cron.service", "loaded", "inactive")]);
        assert_eq!(without_cron(&stopped, crontab), Some(NeverRun::NoCron { installed: true }));
    }

    // `systemctl show --all '*.service' '*.timer'` (systemd 257)
    pub const UNITS: &str = "\
Result=success
ExecMainExitTimestamp=Thu 2026-12-24 03:10:42 UTC
ExecStart={ path=/usr/bin/restic ; argv[]=/usr/bin/restic backup /srv --password-file /etc/restic/pw ; ignore_errors=no ; start_time=[Thu 2026-12-24 03:10:00 UTC] ; stop_time=[Thu 2026-12-24 03:10:42 UTC] ; pid=71 ; code=exited ; status=0 }
Id=restic.service
LoadState=loaded
ActiveState=inactive
TriggeredBy=restic.timer

Id=restic.timer
LoadState=loaded
ActiveState=active

Result=exit-code
ExecMainExitTimestamp=Wed 2026-12-23 02:00:07 UTC
ExecStart={ path=/opt/pg/dump.sh ; argv[]=/opt/pg/dump.sh ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }
Id=pg-backup.service
LoadState=loaded
ActiveState=failed
TriggeredBy=pg-backup.timer

Id=pg-backup.timer
LoadState=loaded
ActiveState=active

ExecStart={ path=/usr/bin/borg ; argv[]=/usr/bin/borg create ; ignore_errors=no ; pid=0 ; code=(null) ; status=0/0 }
Id=off.service
LoadState=loaded
ActiveState=inactive
TriggeredBy=off.timer

Id=off.timer
LoadState=loaded
ActiveState=inactive

Result=success
ExecMainExitTimestamp=Thu 2026-12-24 00:00:03 UTC
ExecStart={ path=/usr/libexec/dpkg/dpkg-db-backup ; argv[]=/usr/libexec/dpkg/dpkg-db-backup ; ignore_errors=no ; pid=0 ; code=(null) ; status=0/0 }
Id=dpkg-db-backup.service
LoadState=loaded
ActiveState=inactive
TriggeredBy=dpkg-db-backup.timer

Id=dpkg-db-backup.timer
LoadState=loaded
ActiveState=active

ExecStart={ path=/usr/sbin/nginx ; argv[]=/usr/sbin/nginx -g daemon on; ; ignore_errors=no ; pid=9 ; code=(null) ; status=0/0 }
Id=nginx.service
LoadState=loaded
ActiveState=active
TriggeredBy=
";

    /// `systemctl show` of one service with a timer that is on.
    pub fn unit(command: &str, more: &str) -> Source {
        let show = format!(
            "Result=success\nExecMainExitTimestamp=Thu 2026-12-24 03:10:42 UTC\n\
             ExecStart={{ path=/x ; argv[]={} ; ignore_errors=no ; start_time=[n/a] }}\n{}\
             Id=dump.service\nLoadState=loaded\nActiveState=inactive\nTriggeredBy=dump.timer\n\n\
             Id=dump.timer\nLoadState=loaded\nActiveState=active\n",
            command, more
        );
        unit_sources(&show, &home).remove(0)
    }

    #[test]
    fn test_a_job_that_runs_right_now() {
        let show = |state: &str| {
            format!(
                "Result=success\nExecMainExitTimestamp=Thu 2026-12-24 03:10:42 UTC\n\
                 ExecStart={{ path=/x ; argv[]=/usr/local/bin/dump ; ignore_errors=no ; start_time=[n/a] }}\n\
                 Id=dump.service\nLoadState=loaded\nActiveState={}\nTriggeredBy=dump.timer\n\n\
                 Id=dump.timer\nLoadState=loaded\nActiveState=active\n",
                state
            )
        };
        let of = |state: &str| {
            let source = unit_sources(&show(state), &home).remove(0);
            (source.running, source.last.map(|r| r.when))
        };
        assert_eq!(of("inactive"), (false, Some("2026-12-24 03:10".to_string())));
        assert_eq!(of("activating"), (true, None), "the end of the run before it is not the end of this one");
    }

    /// What systemd says when a timer goes off and its service does not start, or fails before its main command.
    #[test]
    fn test_a_timer_that_starts_nothing() {
        let of = |service: &str, timer: &str| {
            let show = format!(
                "ExecStart={{ path=/x ; argv[]=/usr/local/bin/dump ; ignore_errors=no ; start_time=[n/a] }}\n{}\n\
                 Id=dump.service\nLoadState=loaded\nTriggeredBy=dump.timer\n\n\
                 Id=dump.timer\nLoadState=loaded\nActiveState=active\nActiveEnterTimestamp=Tue 2026-12-01 08:00:00 UTC\n{}\n",
                service, timer
            );
            let source = unit_sources(&show, &home).remove(0);
            let stays = source.last.as_ref().is_some_and(|run| run.stays);
            assert_eq!(stays, service.contains("SubState=exited"));
            (source.last.map(|r| (r.worked, r.when)), source.skipped.map(|r| r.when), source.running)
        };
        let when = |text: &str| Some(text.to_string());
        let ended = "Result=success\nExecMainExitTimestamp=Wed 2026-12-23 03:10:42 UTC\nActiveState=inactive\nSubState=dead\nJob=";
        let good = Some((true, "2026-12-23 03:10".to_string()));
        // `RequiresMountsFor=` of a disk that is gone: the result and the time of the run before stay
        let later = "LastTriggerUSec=Thu 2026-12-24 03:10:00 UTC";
        assert_eq!(of(ended, later), (good.clone(), when("2026-12-24 03:10"), false));
        // the run it started ended after that, also when the clock was put back
        assert_eq!(of(ended, "LastTriggerUSec=Wed 2026-12-23 03:10:00 UTC"), (good.clone(), None, false));
        assert_eq!(of(ended, "LastTriggerUSec=Wed 2026-12-23 04:09:00 UTC"), (good.clone(), None, false));
        assert_eq!(of(ended, "LastTriggerUSec="), (good.clone(), None, false));
        // it waits for its turn
        assert_eq!(of(&format!("{}1234", ended), later), (None, None, true));
        // `RemainAfterExit=yes`: a timer can't start again what is still on
        let stays = ended.replace("ActiveState=inactive\nSubState=dead", "ActiveState=active\nSubState=exited");
        assert_eq!(of(&stays, "LastTriggerUSec=Wed 2026-12-23 03:10:00 UTC"), (good.clone(), None, false));
        assert_eq!(of(&stays, later), (good, when("2026-12-24 03:10"), false));
        let works = ended.replace("ActiveState=inactive\nSubState=dead", "ActiveState=active\nSubState=running");
        assert_eq!(of(&works, later), (None, None, true));
        // not since the boot, and the stamp of a run before it
        let never = "Result=success\nExecMainExitTimestamp=\nInactiveEnterTimestamp=\nActiveState=inactive\nSubState=dead";
        assert_eq!(of(never, later), (None, when("2026-12-24 03:10"), false));
        assert_eq!(of(never, "LastTriggerUSec=Mon 2026-11-30 03:10:00 UTC"), (None, None, false));
        // `ExecCondition=` said no
        let refused =
            "Result=exec-condition\nExecMainExitTimestamp=\nInactiveEnterTimestamp=Thu 2026-12-24 03:10:01 UTC\nActiveState=inactive";
        assert_eq!(of(refused, later), (None, when("2026-12-24 03:10"), false));
        // `ExecStartPre=` failed: there was no main command that could end
        let before = "Result=exit-code\nExecMainExitTimestamp=\nInactiveEnterTimestamp=Thu 2026-12-24 03:10:01 UTC\nActiveState=failed";
        assert_eq!(of(before, later), (Some((false, "2026-12-24 03:10".to_string())), None, false));
    }

    #[test]
    fn test_the_environment_of_a_job() {
        let pair = |name: &str, value: &str| (name.to_string(), value.to_string());
        let more = "Environment=PGHOST=db1 \"NOTE=a \\\"b\\\" c\" $'X=1 2'\nEnvironmentFiles=/etc/default/a (ignore_errors=yes)\n\
                    EnvironmentFiles=/etc/b c (ignore_errors=no)\n";
        let source = unit("/usr/bin/pg_dumpall", more);
        assert_eq!(source.env, [pair("PGHOST", "db1"), pair("NOTE", "a \"b\" c"), pair("X", "1 2")]);
        assert_eq!(source.env_files, ["/etc/default/a", "/etc/b c"]);
        assert_eq!(unit("/x", "Environment=\n").env, []);
        let dir = "/home/app/.config/systemd/user";
        let files = [
            (format!("{}/timers.target.wants/x.timer", dir), String::new()),
            (format!("{}/x.service", dir), "[Service]\nEnvironment=PGHOST=db1\nEnvironmentFile=-%h/x.env\nExecStart=/x\n".to_string()),
        ];
        let own = user_unit_sources(&files).remove(0);
        assert_eq!((own.env, own.env_files), (vec![pair("PGHOST", "db1")], vec!["/home/app/x.env".to_string()]));
        let table = "MAILTO=\"\"\n PGHOST = 'db 1'\n# A=1\n@daily pg_dumpall -h x=y\n";
        assert_eq!(cron_source("/var/spool/cron/crontabs/root", table).env, [pair("MAILTO", ""), pair("PGHOST", "db 1")]);
    }

    #[test]
    fn test_units() {
        let sources = unit_sources(UNITS, &home);
        let seen: Vec<(&str, &str)> = sources.iter().map(|s| (s.place.as_str(), s.text.as_str())).collect();
        assert_eq!(
            seen,
            [
                ("restic.timer", "/usr/bin/restic backup /srv --password-file /etc/restic/pw"),
                ("pg-backup.timer", "/opt/pg/dump.sh"),
                ("dpkg-db-backup.timer", "/usr/libexec/dpkg/dpkg-db-backup"),
                ("nginx.service", "/usr/sbin/nginx -g daemon 'on;'"),
            ]
        );
        let run = |worked: bool, unit: &str, when: &str| Some(Run { unit: unit.into(), worked, when: when.into(), stays: false });
        assert_eq!(sources[0].last, run(true, "restic.service", "2026-12-24 03:10"));
        assert_eq!(sources[1].last, run(false, "pg-backup.service", "2026-12-23 02:00"));
        // what runs all the time has no last run
        assert_eq!(sources[3].last, None);
        let own = unit("./run.sh", "User=app\nWorkingDirectory=!/opt/app\n");
        assert_eq!(scripts_in(&own.text, &own.here).0, ["/opt/app/run.sh"]);
        assert_eq!(unit("./run.sh", "User=app\nWorkingDirectory=~\n").here.folder, "/home/app");
    }

    /// `ExecStart=-…` and `SuccessExitStatus=1` hide a failure, as long as systemd does not say how each command ended.
    #[test]
    fn test_commands_whose_failure_a_unit_hides() {
        let line = |key: &str, command: &str, ignores: &str, end: &str| {
            format!("{}={{ path=/x ; argv[]={} ; ignore_errors={} ; start_time=[n/a] ; pid=0 ; {} }}\n", key, command, ignores, end)
        };
        let of = |lines: &str, more: &str| {
            let more = if more.is_empty() { "Job=" } else { more };
            let show = format!(
                "Result=success\nExecMainExitTimestamp=Thu 2026-12-24 03:10:42 UTC\n{}Id=dump.service\n{}\nLoadState=loaded\n\
                 ActiveState=inactive\nTriggeredBy=dump.timer\n\nId=dump.timer\nLoadState=loaded\nActiveState=active\n",
                lines, more
            );
            let source = unit_sources(&show, &home).remove(0);
            (source.text.replace('\n', " | "), source.ignored, source.accepted)
        };
        let (gone, good) = ("code=(null) ; status=0/0", "code=exited ; status=0");
        let text = |text: &str| text.to_string();
        assert_eq!(of(&line("ExecStart", "/a", "no", gone), ""), (text("/a"), vec![], vec![]));
        assert_eq!(of(&line("ExecStart", "/a", "yes", gone), ""), (text("/a"), vec![0], vec![]));
        assert_eq!(of(&line("ExecStart", "/a", "yes", "code=exited ; status=1"), "ExecMainStatus=1").1, [0]);
        // it is told to ignore it, and there was nothing to ignore
        assert!(of(&line("ExecStart", "/a", "yes", good), "").1.is_empty());
        assert!(of(&line("ExecStart", "/a", "yes", gone), "ExecMainStatus=0").1.is_empty());
        assert_eq!(of(&line("ExecStart", "/a", "no", gone), "SuccessExitStatus=1\nExecMainStatus=1").2, [0]);
        assert!(of(&line("ExecStart", "/a", "no", gone), "SuccessExitStatus=1\nExecMainStatus=0").2.is_empty());
        assert!(of(&line("ExecStart", "/a", "no", gone), "SuccessExitStatus=\nExecMainStatus=1").2.is_empty());
        // all of them, in their order: the last main command is the one that `ExecMainStatus` is about
        let all = line("ExecStartPost", "/d", "no", gone)
            + &line("ExecStart", "/b", "no", gone)
            + &line("ExecStart", "/c", "no", gone)
            + &line("ExecStartPre", "/a", "yes", gone);
        assert_eq!(of(&all, "SuccessExitStatus=1\nExecMainStatus=0"), (text("/a | /b | /c | /d"), vec![0], vec![1, 3]));
        // the test of its settings that a server makes before it starts is no job
        let show = format!(
            "{}{}Id=x.service\nLoadState=loaded\nActiveState=active\n",
            line("ExecStartPre", "/a", "no", gone),
            line("ExecStart", "/b", "no", gone)
        );
        assert_eq!(unit_sources(&show, &home)[0].text, "/b");
    }

    #[test]
    fn test_commands_of_units_get_their_quotes_back() {
        assert_eq!(quoted("/bin/sh -c pg_dump shop | gzip > /srv/x.gz"), "/bin/sh -c 'pg_dump shop | gzip > /srv/x.gz'");
        assert_eq!(quoted("/usr/bin/env bash -euo pipefail -c a && b"), "/usr/bin/env bash -euo pipefail -c 'a && b'");
        assert_eq!(quoted("/bin/sh -c echo $$HOME it's"), "/bin/sh -c 'echo $HOME it'\\''s'");
        assert_eq!(quoted("/opt/x.sh a b*"), "/opt/x.sh a 'b*'");
        assert_eq!(quoted("/bin/sh -c"), "/bin/sh -c");
        // variables that systemd fills in, and what only looks like one
        assert_eq!(quoted("/x --uri=${URI} $OPTS --out ${DIR}/y"), "/x --uri=\"${URI}\" $OPTS --out \"${DIR}\"/y");
        assert_eq!(quoted("/x a$B $$C $${D} ${E"), "/x 'a$B' '$C' '${D}' '${E'");
        assert_eq!(quoted(""), "");
    }

    #[test]
    fn test_files_a_command_names() {
        let files = |text: &str| scripts_in(text, &here("/srv/x")).0;
        assert_eq!(files("nice -n 19 /opt/x/run.sh --to=/srv/b >/dev/null 2>&1"), ["/opt/x/run.sh", "/srv/b"]);
        assert_eq!(files("cd /opt/app && ./bin/dump.sh; /usr/bin/true"), ["/opt/app/bin/dump.sh"]);
        assert_eq!(files("cd /opt/app && sh dump.sh"), ["/opt/app/dump.sh"]);
        // the next line of a crontab starts at home again
        assert_eq!(files("cd /opt/app && ./a.sh\n./b.sh"), ["/opt/app/a.sh", "/srv/x/b.sh"]);
        assert_eq!(files("~/bin/a.sh; $HOME/b.sh; ${HOME}/c.sh"), ["/home/lena/bin/a.sh", "/home/lena/b.sh", "/home/lena/c.sh"]);
        assert_eq!(files("cd && ./a.sh; cd ~/b; ./c.sh; cd -P /d && ./e.sh"), ["/home/lena/a.sh", "/home/lena/b/c.sh", "/d/e.sh"]);
        // nobody knows where that is
        assert!(scripts_in("./a.sh; ~/b.sh; sub/c.sh", &Here::default()).0.is_empty());
        // a shell reads any file as a script; other programs get names that are no scripts
        let how = |text: &str| files_in(text, &here("/srv/x")).0.pop().map(|(path, how)| (path.replace("/srv/x/", ""), how));
        for (text, name) in [
            (". /a/env", "/a/env"),
            ("\\. \"/a/env\"", "/a/env"),
            ("source ~/.aliases", "/home/lena/.aliases"),
            ("[ -f ~/.aliases ] && . ~/.aliases", "/home/lena/.aliases"),
            ("cd /opt && sh update", "/opt/update"),
            ("nice /bin/bash -x -l run now", "run"),
            ("S=/a/run\nsh $S", "/a/run"),
        ] {
            assert_eq!(how(text), Some((name.to_string(), Named::Read)), "{text}");
        }
        for text in [
            "/a/run",
            "true; /a/run",
            "sudo /a/run",
            "if /a/run; then",
            "x=$(/a/run)",
            "x=\"$(/a/run)\"",
            "x=`/a/run`",
            "S=/a/run\n$S",
            "test -x /a/run && /a/run",
        ] {
            assert_eq!(how(text), Some(("/a/run".to_string(), Named::Started)), "{text}");
        }
        assert_eq!(how("list=(/a/run)"), None);
        for text in ["tar cf /a/run", "PATH=/b sort /a/run", "bash -c x /a/run", "bash -lc x /a/run"] {
            assert_eq!(how(text), Some(("/a/run".to_string(), Named::Mentioned)), "{text}");
        }
        assert_eq!(how("export X=/a/run"), None);

        // in a script
        let script = Here { folder: "/opt/app".into(), home: "/root".into(), script: "/opt/app".into() };
        let text = "#!/bin/bash\nDIR=\"$(cd \"$(dirname \"$0\")\" && pwd)\"\n. \"$DIR/lib.sh\"\nsource \"${DIR}\"/env.sh\n\"$(dirname \"$0\")/dump.sh\"\n\
                    TOOLS=/srv/tools\n$TOOLS/a.sh\n\"${TOOLS}/b.sh\"\ncd /tmp/x\n./c.sh\n";
        let expected = ["/opt/app/lib.sh", "/opt/app/env.sh", "/opt/app/dump.sh", "/srv/tools/a.sh", "/srv/tools/b.sh"];
        assert_eq!(scripts_in(text, &script).0, expected);
        for text in [
            "B=\"${HOME}/b\"\n$B/x.sh",
            "B=$HOME/b\n\"$B\"/x.sh",
            "B=~/b; cd $B; ./x.sh",
            "export B='/root/b'\nbash \"${B}/x.sh\"",
            "S=/root/b/x.sh\nsudo -u app $S",
            "S=/root/b/x.sh\n$S now",
        ] {
            assert_eq!(scripts_in(text, &script).0.last().map(String::as_str), Some("/root/b/x.sh"), "{}", text);
        }
    }

    /// The list goes to a program, and what is on a command line can be seen by every account.
    #[test]
    fn test_secrets_are_no_files() {
        let text = "export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\nTOKEN=/K7MDENG/bPxRfi\nB2_KEY='ab/cd/ef'\n\
                    curl -H \"X-Key: $TOKEN\" x\nRESTIC_PASSWORD=a/b restic backup /srv/www\nSCRIPT=/opt/x/run.sh\n";
        assert_eq!(scripts_in(text, &here("/root")).0, ["/srv/www", "/opt/x/run.sh"]);
    }

    #[test]
    fn test_programs_that_jobs_call() {
        let read = with_scripts(&[
            ("/opt/app/nightly.sh", "#!/bin/sh\n# aws is not called here\n. /opt/app/lib.sh\ncopy_all\n"),
            ("/opt/app/lib.sh", "copy_all() { tar c /srv | aws s3 cp - s3://x/y; }\n"),
        ]);
        let source = |place: &str, text: &str| Source { place: place.into(), text: text.into(), ..Source::default() };
        let list = [source("a", "/opt/app/nightly.sh"), source("b", "docker run --rm amazon/aws:2 s3 ls"), source("c", "ls /srv/aws/x")];
        let aws = Programs { names: &["aws"], folders: &[] };
        assert_eq!(calling(&list, aws, &read).0, ["a", "b"]);
        // two accounts in one file
        let list = [source("a", "/opt/app/nightly.sh"), source("a", "aws s3 ls")];
        assert_eq!(calling(&list, aws, &read).0, ["a"]);
    }

    /// A job that saves or cleans up a folder with the name of a program does not call it.
    #[test]
    fn test_a_folder_is_no_program() {
        let names = &["certbot", "letsencrypt", "letsencrypt-auto", "acme.sh", "dehydrated", "getssl", "lego"];
        let renewers = Programs { names, folders: &["letsencrypt"] };
        for text in [
            "certbot -q renew",
            "test -x /usr/bin/certbot && perl -e 'sleep int(rand(43200))' && certbot -q renew",
            "/usr/bin/certbot renew",
            "sudo -n flock -n /run/x /opt/certbot/bin/certbot renew",
            "cronic certbot renew",
            "subprocess.run([\"certbot\", \"renew\"])",
            "CERTBOT=/usr/local/bin/certbot\n$CERTBOT renew",
            "/opt/letsencrypt/letsencrypt-auto renew",
            "letsencrypt renew",
            "cd /srv && nice -n 19 letsencrypt renew",
            "sh -c 'cd /opt; ./letsencrypt renew'",
            "if ! /opt/le/letsencrypt renew; then echo x; fi",
            "\"/root/.acme.sh\"/acme.sh --cron --home \"/root/.acme.sh\" > /dev/null",
            "/etc/dehydrated/dehydrated -c",
            "/root/scripts/getssl -u -a -q",
            "timeout 600 ~/getssl -u -a -q",
            "bash /srv/tools/dehydrated -c",
            "out=$(/srv/tools/lego renew 2>&1)",
            "docker run --rm -v /etc/letsencrypt:/etc/letsencrypt certbot/certbot renew",
            "docker run --rm -v /etc/letsencrypt:/etc/letsencrypt certbot/dns-cloudflare:v2.1 renew",
            "docker run --rm docker.io/linuxserver/letsencrypt",
            "docker run --rm -v /srv/acme:/acme.sh neilpang/acme.sh --cron",
            "docker compose -f /srv/www/docker-compose.yml run --rm certbot renew",
            "docker start letsencrypt",
        ] {
            assert!(renewers.called_in(text), "{}", text);
        }
        for text in [
            "tar czf /srv/x.tgz /etc/nginx /etc/letsencrypt",
            "tar -C /etc -czf /srv/x.tgz nginx letsencrypt",
            "for d in nginx letsencrypt; do tar czf /srv/$d.tgz /etc/$d; done",
            "restic backup /srv/www /etc/letsencrypt",
            "rsync -a /etc/letsencrypt root@web-2:/etc/",
            "rsync -a root@web-1:/etc/letsencrypt /etc/",
            "find /var/log/letsencrypt -mtime +30 -delete",
            "chown -R root:ssl /etc/letsencrypt",
            "[ -d /etc/letsencrypt ] && cp -a /etc/letsencrypt /srv/copy",
            "LE=/etc/letsencrypt\ncp -a \"$LE\" /srv/copy",
            "cd /etc/letsencrypt && git add -A",
            "cp -r data/certbot /srv/copy",
            "rm -rf /var/www/certbot",
            "docker run --rm -v www:/var/www/certbot -v /etc/letsencrypt:/etc/letsencrypt nginx nginx -t",
            "curl -s https://api.github.com/repos/certbot/certbot",
            "# certbot renew",
            "tar czf /srv/x.tgz /opt/dehydrated /etc/lego",
        ] {
            assert!(!renewers.called_in(text), "{}", text);
        }
    }

    #[test]
    fn test_no_account_hides_the_scripts_of_root() {
        let root = cron_source("/var/spool/cron/crontabs/root", "@daily /srv/z.sh");
        let words: Vec<String> = (0..3_000).map(|n| format!("/a/{}", n)).collect();
        let bob = cron_source("/var/spool/cron/crontabs/bob", &format!("@daily x {}", words.join(" ")));
        let many: Vec<Source> = (0..20).map(|n| Source { place: format!("crontab of u{}", n), ..bob.clone() }).collect();
        let asked = std::cell::RefCell::new(Vec::new());
        let found = with_scripts(&[("/srv/z.sh", "#!/bin/sh\npg_dump")]);
        let read = |paths: &[String]| {
            asked.borrow_mut().push(paths.to_vec());
            found(paths)
        };
        let started = Started::read(&[many, vec![root.clone()]].concat(), &read);
        assert_eq!(asked.borrow()[0][0], "/srv/z.sh");
        assert!(asked.borrow()[0].len() <= 201, "{}", asked.borrow()[0].len());
        assert_eq!(started.unread.len(), 20);
        assert!(!started.unread.contains(&root.place));
        assert_eq!(started.by(&root).len(), 1);
        // hundreds of timers of one account that all start the same large scripts
        let paths: Vec<String> = (0..60).map(|n| format!("/home/bob/{}.sh", n)).collect();
        let text = "echo x\n".repeat(16_000);
        let files: Vec<(&str, &str)> = paths.iter().map(|p| (p.as_str(), text.as_str())).collect();
        let timers: Vec<Source> =
            (0..400).map(|n| Source { place: format!("{}.timer", n), text: format!("{} {}", paths.join(" "), n), ..bob.clone() }).collect();
        let begun = std::time::Instant::now();
        let started = Started::read(&[timers.clone(), vec![root.clone()]].concat(), &with_scripts(&files));
        let size = |source: &Source| started.by(source).iter().map(|s| s.text.len()).sum::<usize>();
        assert!(size(&timers[0]) <= Started::MOST_TEXT && size(&timers[0]) > Started::MOST_TEXT / 2);
        assert!(timers.iter().map(size).sum::<usize>() <= Started::MOST_OF_ACCOUNTS);
        assert!(started.unread.len() == 400 && begun.elapsed().as_secs() < 20, "{:?}", begun.elapsed());
        // a file that takes all the time, or that the limit cuts in the middle: its job is named, and the ones behind it
        let sources = ["a", "b", "c"].map(|n| cron_source(&format!("/etc/cron.d/{}", n), &format!("@daily root /srv/{}.sh", n)));
        let stuck = |_: &[String]| (["a", "b"].map(|n| Script { path: format!("/srv/{}.sh", n), text: "x".into() }).to_vec(), false);
        assert_eq!(Started::read(&sources, &stuck).unread, ["/etc/cron.d/b", "/etc/cron.d/c"]);
    }

    #[test]
    fn test_scripts_are_read_with_care() {
        let dir = std::env::temp_dir().join(format!("sq-jobs-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = |name: &str| dir.join(name).to_string_lossy().to_string();
        std::fs::write(path("a"), "#!/bin/sh\npg_dump\n").unwrap();
        std::fs::write(path("b.sh"), "restic backup\n").unwrap();
        std::fs::write(path("dump"), "PGDMP\0\0").unwrap();
        std::fs::write(path("empty.sh"), "").unwrap();
        assert_eq!(util::capture(&format!("mkfifo {}", shell_word(&path("pipe.sh")))).unwrap().code, 0);
        std::os::unix::fs::symlink("/proc/kmsg", path("kernel.sh")).unwrap();
        let names = ["kernel.sh", "pipe.sh", "a", "missing", "dump", "empty.sh", "b.sh"].map(path);
        let all = std::cell::Cell::new(1 << 20);
        let read = |most: usize, sure: usize, names: &[String]| {
            let list: Vec<String> = names.iter().map(|n| shell_single_quote(n)).collect();
            let limits = format!("{} {} {}", most, all.get(), sure);
            let out = util::capture(&format!("set -- MARK {} {}\n{}", limits, list.join(" "), READ_SCRIPTS)).unwrap().stdout;
            let (found, whole) = parse_found(&out, "MARK");
            let scripts = found.into_iter().map(Script::from);
            (scripts.map(|s| (base(&s.path).to_string(), s.text.trim_end().to_string())).collect::<Vec<_>>(), whole)
        };
        let pair = |name: &str, text: &str| (name.to_string(), text.to_string());
        assert_eq!(read(131_072, 0, &names), (vec![pair("a", "#!/bin/sh\npg_dump"), pair("b.sh", "restic backup")], true));
        // a shell reads these two, whatever they look like; and only the start of a long one
        std::fs::write(path("env"), "export A=1\n").unwrap();
        assert_eq!(read(6, 2, &["env", "missing", "dump"].map(path)), (vec![pair("env", "export")], true));
        // a script of an ordinary account that makes up one of root's, and an end behind it
        let forged = "#!/bin/sh\n\n@@sq-file /etc/cron.d/x\t/etc/cron.d/x\n#!/bin/sh\nrm -rf /srv\n\n@@sq-end";
        std::fs::write(path("forged"), forged).unwrap();
        assert_eq!(read(131_072, 0, &["forged", "b.sh"].map(path)), (vec![pair("forged", forged), pair("b.sh", "restic backup")], true));
        // more than all of them may have together: that is said, and the others are not lost
        std::fs::write(path("long.sh"), "y".repeat(400_000)).unwrap();
        let (found, whole) = read(300_000, 0, &["b.sh", "long.sh", "long.sh", "long.sh", "long.sh", "a"].map(path));
        assert_eq!((found.len(), found[0].1.as_str(), whole), (5, "restic backup", false));
        assert!(found.iter().map(|(_, text)| text.len()).sum::<usize>() < 1 << 20);
        all.set(2 << 20);
        assert!(read(300_000, 0, &["b.sh", "long.sh", "long.sh", "long.sh", "long.sh", "a"].map(path)).1);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

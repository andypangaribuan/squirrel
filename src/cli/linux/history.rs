/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! `sq linux history` — what sq changed on this server, and the way back.
//!
//! Every run that changes something leaves an entry in `/var/lib/sq/history/<number>/`, which only root can read: who ran
//! what and when, the commands, and a copy of each file as it was before. `undo` puts the copies back and makes the
//! running system use them. For ssh and the firewall it does that under the same guard as the change itself: a new login
//! has to work, or everything stays as it is. What no copy can bring back (installed packages, deleted data) is said.
//!
//! Recording never stands in the way of the work: when it fails, the change goes on without an entry, and sq says so.

use super::revert::REVERT_DIR;
use super::sys::{self, FileBackup, Guard, Undo, sudo};
use super::{docker, firewall, ssh};
use crate::util::fail;
use crate::{color, util};
use serde::{Deserialize, Serialize};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const CMD: &str = "sq linux history";
const DIR: &str = "/var/lib/sq/history";
/// Older entries are deleted when a new one is made.
const KEEP: usize = 100;

// ---------------------------------------------------------------------------------------------------------------------
// An entry
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct Entry {
    id: u32,
    time: i64,
    user: String,
    topic: String,
    command: String,
    /// The version of sq that did it.
    sq: String,
    steps: Vec<Step>,
    files: Vec<Changed>,
    /// Root commands that make the running system follow the files that were put back.
    after_undo: Vec<String>,
    /// What undo leaves as it is.
    stays: Vec<String>,
    /// The command that is the way back, for a change undo can't take back properly.
    instead: String,
    way_in: Option<WayIn>,
    /// The auto-revert that watched over it: `ssh`, `firewall`; empty: none.
    guard: String,
    /// Why the change was taken back right away: nobody confirmed that a new login works.
    taken_back: String,
    /// When it was undone (0: never).
    undone: i64,
}

/// A command that ran; `ok` is missing when sq was gone before it ended.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct Step {
    run: String,
    ok: Option<bool>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct Changed {
    path: String,
    existed: bool,
    /// It holds a secret: no copy was made.
    private: bool,
    /// What the file was when sq was done: its SHA-256, or `gone`. Empty: not known.
    after: String,
}

/// ssh and firewall changes: what it takes to go back without losing the way in.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WayIn {
    /// Makes the running system use the files, whichever version of them is there. Empty for ssh: what it takes there
    /// depends on the ports at the time of the undo.
    pub activate: String,
    /// The ports sshd listened on before the change, and after it.
    pub before: Vec<u16>,
    pub after: Vec<u16>,
    pub logins_logged: bool,
}

impl Entry {
    /// The files undo can put back.
    fn copies(&self) -> Vec<&Changed> {
        self.files.iter().filter(|f| !f.private).collect()
    }

    /// `None`: it can be undone; otherwise the reason why not.
    fn no_undo(&self) -> Option<String> {
        if self.undone > 0 {
            return Some("it was undone already".to_string());
        }
        if !self.taken_back.is_empty() {
            return Some(format!("it was taken back right away ({})", self.taken_back));
        }
        if !self.instead.is_empty() {
            return Some(format!("the way back is: {}", self.instead));
        }
        if self.copies().is_empty() && self.after_undo.is_empty() {
            return Some(if self.stays.is_empty() { "nothing in it can be taken back".to_string() } else { self.stays.join("; ") });
        }
        None
    }

    /// Its change counts now: it was not taken back, and it is not an undo itself.
    fn stands(&self) -> bool {
        self.undone == 0 && self.taken_back.is_empty() && self.topic != "history"
    }

    /// A command failed for good: not one that worked the second time (`apt-get install`, after the package lists).
    fn failed(&self) -> bool {
        let again = |i: usize| self.steps[i + 1..].iter().any(|s| s.run == self.steps[i].run && s.ok == Some(true));
        (0..self.steps.len()).any(|i| self.steps[i].ok == Some(false) && !again(i))
    }

    fn folder(&self) -> String {
        format!("{}/{}", DIR, self.id)
    }

    fn backup(&self) -> FileBackup {
        FileBackup { dir: format!("{}/files", self.folder()), files: self.copies().iter().map(|f| f.path.clone()).collect() }
    }

    fn title(&self) -> String {
        format!("#{} {}", self.id, self.command)
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Recording
// ---------------------------------------------------------------------------------------------------------------------

struct Recorder {
    entry: Entry,
    /// On disk: `None` not yet, `Some(false)` it could not be written (then this run is not recorded).
    on_disk: Option<bool>,
    saved: Instant,
    /// Something about the way back was added since: it has to be on disk before the next change.
    unsaved: bool,
    /// The entry this run undoes: its copies are needed, however old they are.
    undoing: Option<u32>,
}

static RECORDER: Mutex<Option<Recorder>> = Mutex::new(None);

/// Start of a `sq linux` command. Nothing is written until it changes something.
pub fn begin(args: &[String]) {
    let entry = Entry {
        time: sys::epoch_now() as i64,
        user: sys::login_user(),
        topic: args.first().cloned().unwrap_or_default(),
        command: format!("sq linux {}", args.iter().map(|a| util::shell_word(a)).collect::<Vec<_>>().join(" ")),
        sq: crate::VERSION.to_string(),
        ..Default::default()
    };
    let new = Recorder { entry, on_disk: None, saved: Instant::now(), unsaved: false, undoing: None };
    *RECORDER.lock().unwrap_or_else(|e| e.into_inner()) = Some(new);
    // a topic that fails ends the process itself: the entry has to be finished on that way too
    // SAFETY: the handler is a plain function without captured state.
    unsafe { libc::atexit(finish) };
}

/// A script as root, for the history itself. It never asks for a password: `sudo_validate` ran right before any change,
/// and a question in the middle of something else would be wrong.
fn as_root(script: &str, input: &str) -> Result<String, String> {
    let sudo = if sys::is_root() { "" } else { "sudo -n " };
    let (is_err, out) = util::exec_stdin(&format!("{}sh -c {}", sudo, util::shell_single_quote(script)), input, false, false);
    if is_err { Err(out.lines().map(str::trim).rfind(|l| !l.is_empty()).unwrap_or("sudo failed").to_string()) } else { Ok(out) }
}

/// Make the folder of the next entry and print its number; only the last `keep` entries stay, and `spare`.
fn folder_script(dir: &str, keep: usize, spare: Option<u32>) -> String {
    format!(
        "d={d}; umask 022; mkdir -p \"${{d%/*}}\" || exit 1; umask 077; mkdir -p \"$d\" && chmod 0700 \"$d\" || exit 1; ids() {{ ls \"$d\" | grep -E '^[0-9]+$' | sort -n; }}; \
         n=$(ids | tail -n 1); n=$((${{n:-0}} + 1)); while ! mkdir \"$d/$n\" 2>/dev/null; do [ -e \"$d/$n\" ] || exit 1; n=$((n + 1)); done; \
         ids | head -n -{keep} | while read -r old; do [ \"$old\" = \"{spare}\" ] || rm -rf \"$d/$old\"; done; echo $n",
        d = util::shell_single_quote(dir),
        spare = spare.map(|id| id.to_string()).unwrap_or_default(),
    )
}

/// What is in each file now, a line per file: a SHA-256, `gone`, or `?` when it can't be read.
fn sums_script(files: &[Changed]) -> String {
    let each = |f: &Changed| {
        let path = util::shell_single_quote(&f.path);
        format!("if [ -e {p} ]; then sha256sum < {p} || echo '?'; else echo gone; fi", p = path)
    };
    files.iter().map(each).collect::<Vec<_>>().join("; ")
}

/// Empty: not known.
fn parse_sums(out: &str) -> Vec<String> {
    out.lines().map(|l| l.split_whitespace().next().filter(|s| *s != "?").unwrap_or("").to_string()).collect()
}

fn save(entry: &Entry) -> Result<(), String> {
    let text = serde_json::to_string(entry).map_err(|e| e.to_string())?;
    sys::write_state_file(&format!("{}/entry.json", entry.folder()), &(text + "\n"))
}

/// Add something to the entry of this run, which is made first when there is none. `now`: it has to be on disk before
/// the work goes on.
fn record(now: bool, change: impl FnOnce(&mut Entry) -> Result<(), String>) {
    let mut guard = RECORDER.lock().unwrap_or_else(|e| e.into_inner());
    let Some(r) = guard.as_mut().filter(|r| r.on_disk != Some(false)) else { return };
    let write = || -> Result<(), String> {
        let new = r.on_disk.is_none();
        if new {
            let id = as_root(&folder_script(DIR, KEEP, r.undoing), "")?;
            r.entry.id = id.trim().parse().map_err(|_| format!("{} could not be used", DIR))?;
            r.on_disk = Some(true);
        }
        change(&mut r.entry)?;
        if new || now || r.unsaved {
            save(&r.entry)?;
            (r.saved, r.unsaved) = (Instant::now(), false);
        }
        Ok(())
    };
    if let Err(e) = write() {
        r.on_disk = Some(false);
        eprintln!("{}", color::gray(&format!("· this change can't be undone with sq linux history, it was not recorded: {}", e)));
    }
}

/// These files are about to change: keep a copy of each, once per run.
pub fn before_change(paths: &[&str]) {
    record(true, |entry| {
        let new: Vec<&str> = paths.iter().copied().filter(|p| entry.files.iter().all(|f| f.path != *p)).collect();
        if new.is_empty() {
            return Ok(());
        }
        let copies = FileBackup { dir: format!("{}/files", entry.folder()), files: new.iter().map(|p| p.to_string()).collect() };
        let existed = as_root(&copies.copy_script(), "")?;
        let existed: Vec<bool> = existed.lines().map(|l| l.trim() == "1").collect();
        if existed.len() != new.len() {
            return Err("the files could not be copied".to_string());
        }
        entry.files.extend(new.iter().zip(existed).map(|(p, existed)| Changed { path: p.to_string(), existed, ..Default::default() }));
        Ok(())
    });
}

/// A file with a secret in it is about to change: it is named, never copied.
pub fn before_private_change(path: &str) {
    record(true, |entry| {
        if entry.files.iter().all(|f| f.path != path) {
            entry.files.push(Changed { path: path.to_string(), private: true, ..Default::default() });
        }
        Ok(())
    });
}

/// A command that changes something is about to run.
pub fn step(cmd: &str) {
    // a long command (an upgrade) can outlive this session: what ran has to be on disk then
    let due = RECORDER.lock().is_ok_and(|r| r.as_ref().is_some_and(|r| r.saved.elapsed() > Duration::from_secs(5)));
    record(due, |entry| {
        entry.steps.push(Step { run: cmd.to_string(), ok: None });
        Ok(())
    });
}

/// How that command ended; written at the end.
pub fn step_done(ok: bool) {
    if let Some(r) = RECORDER.lock().unwrap_or_else(|e| e.into_inner()).as_mut()
        && let Some(last) = r.entry.steps.last_mut()
    {
        last.ok = Some(ok);
    }
}

/// Change the entry of this run, when it has one; it is on disk before the next change.
fn note(change: impl FnOnce(&mut Entry)) {
    if let Some(r) = RECORDER.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
        change(&mut r.entry);
        r.unsaved = true;
    }
}

/// A root command that undo has to run after it put the files back: `systemctl restart systemd-journald`, or the old
/// value of a setting (`sysctl -w vm.swappiness=60`). Call it before the change.
pub fn after_undo(cmd: impl Into<String>) {
    let cmd = cmd.into();
    note(|entry| {
        if !entry.after_undo.contains(&cmd) {
            entry.after_undo.push(cmd);
        }
    });
}

/// Something undo does not take back, in words.
pub fn stays(what: impl Into<String>) {
    let what = what.into();
    note(|entry| {
        if !entry.stays.contains(&what) {
            entry.stays.push(what);
        }
    });
}

/// Undo would only do half of it: this command is the way back.
pub fn instead(cmd: impl Into<String>) {
    let cmd = cmd.into();
    note(|entry| entry.instead = cmd);
}

/// This change could close the way into the server, and so could undoing it. Call it before the change.
pub fn way_in(way: WayIn) {
    note(|entry| entry.way_in = Some(way));
}

/// An auto-revert of this topic waits for the confirmation of this change.
pub fn guarded(topic: &str) {
    // written now: this session may not live to see how it ends
    record(true, |entry| {
        entry.guard = topic.to_string();
        Ok(())
    });
}

/// This run takes that entry back.
fn undoing(id: u32) {
    if let Some(r) = RECORDER.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
        r.undoing = Some(id);
    }
}

/// The guard took the change back.
pub fn taken_back(why: &str) {
    note(|entry| entry.taken_back = why.to_string());
}

/// End of the process: how the steps ended, and what the files are now.
extern "C" fn finish() {
    let Ok(mut guard) = RECORDER.try_lock() else { return };
    let Some(mut r) = guard.take().filter(|r| r.on_disk == Some(true)) else { return };
    if !r.entry.files.is_empty()
        && let Ok(out) = as_root(&sums_script(&r.entry.files), "")
    {
        for (file, sum) in r.entry.files.iter_mut().zip(parse_sums(&out)) {
            file.after = sum;
        }
    }
    let _ = save(&r.entry);
}

// ---------------------------------------------------------------------------------------------------------------------
// Showing
// ---------------------------------------------------------------------------------------------------------------------

/// `None`: only root can read them.
fn load() -> Option<Vec<Entry>> {
    Some(load_with_results()?.0)
}

/// Write down how the reverts that ran without sq ended. Only the folder of the revert says so, and the next change of
/// that topic uses it again. Called before that.
pub fn keep_results() {
    let Some((entries, news)) = load_with_results() else { return };
    for e in entries.iter().filter(|e| news.contains(&e.id)) {
        let _ = save(e);
    }
}

/// The entries, and the numbers of those that a revert without sq took back, which no file says yet.
fn load_with_results() -> Option<(Vec<Entry>, Vec<u32>)> {
    if !std::path::Path::new("/var/lib/sq").exists() {
        return Some((Vec::new(), Vec::new()));
    }
    let script = format!(
        "for f in {}/*/entry.json; do [ -f \"$f\" ] && cat \"$f\"; done; \
         for d in {}/*; do [ -f \"$d/result\" ] && echo \"result ${{d##*/}} $(cat \"$d/result\")\"; done; true",
        DIR, REVERT_DIR
    );
    let out = sys::exec_root_noninteractive(&script)?;
    let mut entries = parse_entries(&out);
    let news = note_reverts(&mut entries, &out);
    Some((entries, news))
}

/// A revert that ran without sq (its session dropped, the server restarted) could not write itself down here. Its script
/// says how the last guarded change of a topic ended: `result ssh timer 1798129053`. Returns the entries it is about.
fn note_reverts(entries: &mut [Entry], out: &str) -> Vec<u32> {
    let mut news = Vec::new();
    for line in out.lines().filter_map(|l| l.strip_prefix("result ")) {
        let words: Vec<&str> = line.split_whitespace().collect();
        let [topic, how, time] = words[..] else { continue };
        let why = match how {
            "timer" => "nobody confirmed it in time",
            "boot" => "the server restarted before anybody confirmed it",
            "force" => "the revert script was run",
            _ => continue,
        };
        let time = time.parse::<i64>().unwrap_or(0);
        if let Some(e) = entries.iter_mut().rfind(|e| e.guard == topic && e.time <= time).filter(|e| e.taken_back.is_empty()) {
            e.taken_back = why.to_string();
            news.push(e.id);
        }
    }
    news
}

fn parse_entries(out: &str) -> Vec<Entry> {
    let mut entries: Vec<Entry> = out.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
    entries.sort_by_key(|e: &Entry| e.id);
    entries
}

/// One line: what undo would mean for it.
fn status(e: &Entry, now: i64) -> String {
    let what = |n: usize, one: &str| (n > 0).then(|| format!("{} {}{}", n, one, if n == 1 { "" } else { "s" }));
    let did: Vec<String> = [what(e.files.len(), "file"), what(e.steps.len(), "command")].into_iter().flatten().collect();
    let state = if e.undone > 0 {
        color::gray(&format!("undone {}", sys::ago(now - e.undone)))
    } else if !e.taken_back.is_empty() {
        color::yellow(&format!("taken back: {}", e.taken_back))
    } else if e.failed() {
        color::red("a command failed")
    } else if e.no_undo().is_none() {
        color::green("can be undone")
    } else if !e.instead.is_empty() {
        format!("back with {}", color::yellow(&e.instead))
    } else {
        color::gray("no undo")
    };
    format!("{} {}", state, color::gray(&format!("({})", did.join(", "))))
}

fn render_list(entries: &[Entry], now: i64) -> String {
    let mut lines = vec![format!("{} {}", color::bold_green("history"), color::gray("what sq changed on this server"))];
    if entries.is_empty() {
        lines.push(format!("  {}", color::gray("nothing yet: this sq writes down what it changes from now on")));
        return lines.join("\n");
    }
    let rows: Vec<Vec<String>> = entries
        .iter()
        .rev()
        .map(|e| vec![format!("#{}", e.id), sys::local_time(e.time), e.user.clone(), util::printable(&e.command, 72), status(e, now)])
        .collect();
    lines.extend(sys::table(&["", "when", "who", "command", ""], &rows));
    lines.push(String::new());
    let hint = match entries.iter().rev().find(|e| e.no_undo().is_none()) {
        Some(e) => format!("details: {} {} · take it back: {} undo {}", CMD, e.id, CMD, e.id),
        None => format!("details: {} {}", CMD, entries[entries.len() - 1].id),
    };
    lines.push(format!("  {}", color::gray(&hint)));
    lines.join("\n")
}

/// What undo would do to one file: the lines that go and the ones that come back.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Difference {
    /// `diff -u` from now to before, without its two header lines. Empty: the same.
    lines: Vec<String>,
    /// The file is not what sq left behind: somebody changed it since.
    changed_since: bool,
    /// The copy is gone from the history folder.
    lost: bool,
}

/// What sq left in the file last, in this change or a later one (an undo counts too): the file's sum, empty when no entry
/// knows it.
fn left_behind<'a>(e: &'a Entry, path: &str, all: &'a [Entry]) -> &'a str {
    let stayed = all.iter().rev().filter(|o| o.id > e.id && o.taken_back.is_empty()).chain([e]);
    stayed.flat_map(|o| &o.files).find(|f| f.path == path).map_or("", |f| f.after.as_str())
}

fn load_difference(e: &Entry, file: &Changed, all: &[Entry]) -> Difference {
    let q = util::shell_single_quote;
    let copy = e.backup().backup_path(&file.path);
    let script = format!(
        "{sums}; [ -e {c} ] && echo copy || echo none; diff -uN {f} {c}; true",
        sums = sums_script(std::slice::from_ref(file)),
        c = q(&copy),
        f = q(&file.path)
    );
    let out = sys::exec_root_noninteractive(&script).unwrap_or_default();
    parse_difference(&out, file, left_behind(e, &file.path, all))
}

fn parse_difference(out: &str, file: &Changed, left: &str) -> Difference {
    let mut lines = out.lines();
    let sum = parse_sums(lines.next().unwrap_or("")).pop().unwrap_or_default();
    let copy = lines.next() == Some("copy");
    Difference {
        changed_since: !left.is_empty() && !sum.is_empty() && sum != left,
        lost: file.existed && !copy,
        lines: lines.skip_while(|l| l.starts_with("--- ") || l.starts_with("+++ ")).map(|l| util::printable_line(l, 160)).collect(),
    }
}

fn render_difference(file: &Changed, d: &Difference) -> Vec<String> {
    const LINES: usize = 40;
    let path = color::cyan(&file.path);
    if file.private {
        return vec![format!("  {} {}", path, color::gray("holds a secret: no copy was kept"))];
    }
    if d.lost {
        return vec![format!("  {} {}", path, color::red("its copy is gone: it can't be put back"))];
    }
    if d.lines.is_empty() {
        return vec![format!("  {} {}", path, color::gray("is the same as before the change"))];
    }
    let what = if file.existed { "goes back to:" } else { "did not exist before: it is deleted" };
    let mut lines = vec![format!("  {} {}", path, what)];
    // ufw's files are full of its own chains: the rules are what counts
    let ufw = file.path.starts_with("/etc/ufw/user") && file.path.ends_with(".rules");
    let rule = |l: &String| Some(format!("{} {}", l.get(..1).filter(|c| matches!(*c, "+" | "-"))?, firewall::rule_of_tuple(l)?));
    let shown: Vec<String> = if ufw { d.lines.iter().filter_map(rule).collect() } else { d.lines.clone() };
    if shown.is_empty() {
        return vec![format!("  {} {}", path, color::gray("goes back too: the rules in it are the same"))];
    }
    for l in shown.iter().take(LINES) {
        let painted = match l.chars().next() {
            Some('+') => color::green(l),
            Some('-') => color::red(l),
            _ => color::gray(l),
        };
        lines.push(format!("      {}", painted));
    }
    if shown.len() > LINES {
        lines.push(format!("      {}", color::gray(&format!("… {} more lines", shown.len() - LINES))));
    }
    lines
}

/// Later entries that changed one of the same files: undoing this one takes their change back too.
fn later_changes<'a>(e: &Entry, all: &'a [Entry]) -> Vec<&'a Entry> {
    let same = |other: &Entry| other.copies().iter().any(|f| e.copies().iter().any(|mine| mine.path == f.path));
    all.iter().filter(|o| o.id > e.id && o.stands() && same(o)).collect()
}

/// Nothing is left of that later entry once this one is undone.
fn covers(e: &Entry, later: &Entry) -> bool {
    later.copies().iter().all(|f| e.copies().iter().any(|mine| mine.path == f.path))
}

/// The commands after the files are back. The ones of later entries go first, the newest at the front: each knows the
/// value from before itself, so the oldest one has the last word.
fn commands_after(e: &Entry, all: &[Entry]) -> Vec<String> {
    let later = later_changes(e, all).into_iter().rev().filter(|o| covers(e, o));
    let every: Vec<&String> = later.chain([e]).flat_map(|o| &o.after_undo).collect();
    let last = |i: usize| !every[i + 1..].contains(&every[i]);
    (0..every.len()).filter(|i| last(*i)).map(|i| every[i].clone()).collect()
}

fn render_undo(e: &Entry, differences: &[Difference], all: &[Entry]) -> Vec<String> {
    let mut lines = Vec::new();
    for (file, d) in e.files.iter().zip(differences) {
        lines.extend(render_difference(file, d));
    }
    let commands = commands_after(e, all);
    if !commands.is_empty() {
        lines.push(format!("  {}", color::gray("then:")));
        lines.extend(commands.iter().map(|c| format!("      {}", color::yellow(&sudo(c)))));
    }
    for what in &e.stays {
        lines.push(format!("  {} {}", color::gray("·"), color::gray(what)));
    }
    for o in later_changes(e, all) {
        let own: Vec<&str> =
            o.copies().iter().filter(|f| !e.copies().iter().any(|mine| mine.path == f.path)).map(|f| f.path.as_str()).collect();
        lines.push(if own.is_empty() {
            format!("  {} a later change is taken back with it: {}", color::yellow("⚠"), o.title())
        } else {
            let half = format!("a later change is taken back only in part: {} ({} stays as it is now)", o.title(), own.join(", "));
            format!("  {} {}", color::yellow("⚠"), half)
        });
    }
    for (file, _) in e.files.iter().zip(differences).filter(|(_, d)| d.changed_since && !d.lines.is_empty()) {
        lines.push(format!("  {} {} was changed since, not by sq: that is lost too", color::yellow("⚠"), file.path));
    }
    lines
}

fn render_entry(e: &Entry, differences: &[Difference], all: &[Entry], now: i64) -> String {
    let mut lines = vec![format!("{} {}", color::bold_green("history"), e.title())];
    lines.push(sys::row("when", format!("{} {}", sys::local_time(e.time), color::gray(&format!("({})", sys::ago(now - e.time))))));
    lines.push(sys::row("who", format!("{} {}", e.user, color::gray(&format!("(sq {})", e.sq)))));
    lines.push(sys::row("state", status(e, now)));
    if !e.steps.is_empty() {
        lines.push(format!("\n{}", color::bold_green("what ran:")));
        for s in &e.steps {
            let mark = match s.ok {
                Some(true) => color::green("✓"),
                Some(false) => color::red("✗"),
                None => color::gray("?"),
            };
            lines.push(format!("  {} {}", mark, s.run));
        }
    }
    match e.no_undo() {
        None => {
            lines.push(format!("\n{} {}", color::bold_green("undo would do this:"), color::gray(&format!("{} undo {}", CMD, e.id))));
            lines.extend(render_undo(e, differences, all));
        }
        Some(why) => {
            for f in &e.files {
                lines.push(sys::row("file", &f.path));
            }
            if !e.copies().is_empty() {
                lines.push(sys::row("copies", color::gray(&format!("{} (as they were before)", e.backup().dir))));
            }
            lines.push(sys::row("undo", color::gray(&why)));
        }
    }
    lines.join("\n")
}

// ---------------------------------------------------------------------------------------------------------------------
// Actions
// ---------------------------------------------------------------------------------------------------------------------

fn entries() -> Vec<Entry> {
    sys::prepare_root_reads(false);
    load().unwrap_or_else(|| fail(&format!("{} can only be read as root", DIR)))
}

fn find<'a>(entries: &'a [Entry], id: &str) -> &'a Entry {
    let number = id.trim_start_matches('#').parse::<u32>().ok();
    let found = number.and_then(|n| entries.iter().find(|e| e.id == n));
    found.unwrap_or_else(|| fail(&format!("no entry {} (sq linux history lists them)", id)))
}

pub fn run(args: &[String]) {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        return print_help();
    }
    match args.first().map(String::as_str) {
        Some("help") => print_help(),
        None | Some("show") if args.len() <= 1 => {
            sys::require_linux(false);
            util::print(render_list(&entries(), sys::epoch_now() as i64));
        }
        Some("undo") => run_undo(&args[1..]),
        Some("show") => show_entry(&args[1]),
        Some(id) if id.trim_start_matches('#').chars().all(|c| c.is_ascii_digit()) => show_entry(id),
        Some(other) => sys::unknown_action(CMD, other),
        None => print_help(),
    }
}

fn show_entry(id: &str) {
    sys::require_linux(false);
    let all = entries();
    let e = find(&all, id);
    let differences: Vec<Difference> = e.files.iter().map(|f| load_difference(e, f, &all)).collect();
    util::print(render_entry(e, &differences, &all, sys::epoch_now() as i64));
}

/// How to do again what an undo takes back: one command, or the numbers of several.
fn way_back(gone: &[&Entry]) -> String {
    match gone {
        [one] => one.command.clone(),
        _ => format!("the commands of {}, in this order", gone.iter().map(|e| format!("#{}", e.id)).collect::<Vec<_>>().join(", ")),
    }
}

fn run_undo(args: &[String]) {
    let (ids, flags): (Vec<String>, Vec<String>) = args.iter().cloned().partition(|a| !a.starts_with('-'));
    let opts = sys::parse_or_exit(CMD, &flags, &[], &["--no-revert"]);
    sys::require_linux(false);
    if ids.len() > 1 {
        fail("one at a time: sq linux history undo <number>");
    }
    let all = entries();
    let e = match ids.first() {
        Some(id) => find(&all, id),
        None => all.iter().rev().find(|e| e.no_undo().is_none()).unwrap_or_else(|| fail("there is nothing to undo (sq linux history)")),
    };
    println!("{} {} {}", color::bold_green("undo"), e.title(), color::gray(&format!("({}, {})", e.user, sys::local_time(e.time))));
    if let Some(why) = e.no_undo() {
        fail(&why);
    }
    // ssh and firewall: one at a time, and never while a change still waits for its confirmation
    let _lock = if e.way_in.is_some() && !opts.dry_run { sys::begin_guarded_update() } else { None };
    if e.topic == "ssh" && e.way_in.is_some() {
        ssh::stop_undo_for_unread_change(opts.dry_run || opts.has("--no-revert"));
    }
    let differences: Vec<Difference> = e.files.iter().map(|f| load_difference(e, f, &all)).collect();
    let commands = commands_after(e, &all);
    println!("{}", render_undo(e, &differences, &all).join("\n"));
    if differences.iter().any(|d| d.lost) {
        fail("the copies are not complete: nothing was changed");
    }
    let restart = commands.iter().any(|c| c == docker::RESTART);
    let docker = (restart || (e.topic == "docker" && !e.files.is_empty())).then(docker::UndoRestart::load).flatten();
    if let Some(d) = &docker {
        let old: Vec<(String, String)> =
            e.copies().iter().filter(|f| f.existed).map(|f| (f.path.clone(), e.backup().backup_path(&f.path))).collect();
        d.effect(old.first().map(|(_, copy)| copy.as_str()), restart).iter().for_each(|l| println!("  {}", l));
        for (path, copy) in &old {
            if let Err(why) = d.check(copy) {
                fail(&format!("Docker would not start with the old {}: {}. Nothing was changed", path, why));
            }
        }
    }
    let docker = docker.filter(|_| restart);
    if differences.iter().zip(&e.files).all(|(d, f)| d.lines.is_empty() || f.private) && commands.is_empty() {
        println!("{} everything is as it was before that change: nothing to undo", color::green("✓"));
        return;
    }
    if let Some((why, now_too)) = e.way_in.as_ref().and_then(|way| drops_ssh(e, way)) {
        let no_test = opts.has("--no-revert");
        if no_test && !now_too && !opts.dry_run {
            fail(&format!("{}, and with --no-revert nothing brings the way in back", why));
        }
        let then = if no_test { "" } else { ": the login test can't work, and everything will go back to how it is now" };
        println!("  {} {}{}", color::yellow("⚠"), why, then);
    }
    if e.way_in.is_some() && !opts.dry_run {
        sys::require_revert_tools(opts.has("--no-revert"));
    }
    if !sys::confirm_apply(&opts, "\nundo it?") {
        return;
    }
    if !sys::sudo_validate() {
        std::process::exit(1);
    }
    // everything this takes back, in the order it was done
    let mut gone: Vec<&Entry> = later_changes(e, &all).into_iter().filter(|o| covers(e, o)).chain([e]).collect();
    gone.sort_by_key(|o| o.id);
    undoing(e.id);
    instead(way_back(&gone));
    let ok = match &e.way_in {
        Some(way) => undo_guarded(e, way, opts.has("--no-revert")),
        None => undo_plain(e, &commands, docker.as_ref(), !opts.yes),
    };
    let now = sys::epoch_now() as i64;
    for change in gone {
        if let Err(why) = save(&Entry { undone: now, ..change.clone() }) {
            eprintln!("{} {}", color::yellow("⚠"), why);
        }
    }
    if !ok {
        fail("the files are back, but not every command after it worked: see above");
    }
    println!("{} undone: {}", color::green("✓"), e.title());
}

/// Put the files back and run what makes them count; `false` when one of the commands failed. `docker`: Docker is what
/// has to read them.
fn undo_plain(e: &Entry, commands: &[String], docker: Option<&docker::UndoRestart>, ask: bool) -> bool {
    let copies = e.backup();
    let files: Vec<&str> = copies.files.iter().map(String::as_str).collect();
    before_change(&files);
    // Docker may not start with the old file: the one of now has to be at hand then
    let now = FileBackup::new(&e.topic, &files);
    if docker.is_some()
        && let Err(why) = now.take()
    {
        fail(&why);
    }
    if !copies.files.is_empty() {
        if !copies.restore() {
            fail("not every file could be put back");
        }
        println!("{} put back: {}", color::green("✓"), copies.files.join(", "));
    }
    let mut ok = true;
    for c in commands {
        match (docker, files.first()) {
            (Some(d), Some(file)) if c == docker::RESTART => {
                let kept =
                    Some(now.backup_path(file)).filter(|copy| !sys::root_sh(&format!("test -e {}", util::shell_single_quote(copy))).0);
                if !d.run(kept.as_deref(), ask) {
                    fail(&format!("not undone: Docker does not start with the old {}", file));
                }
            }
            // every one is tried: an old value that can't be set must not keep the next one from being set
            _ => ok &= sys::run_shown(&sudo(c)),
        }
    }
    ok
}

/// Would the firewall drop new logins once this is undone? Only one of the two may go back: the port sshd listens on, or
/// ufw's rules, and the other changed since. With whether that is so now as well.
fn drops_ssh(e: &Entry, way: &WayIn) -> Option<(String, bool)> {
    let ports = ssh::load_config().ports();
    // (with more than one, a login on any of them is enough)
    let then = if e.topic == "ssh" { &way.before } else { &ports };
    let list = then.iter().map(|p| format!("{}/tcp", p)).collect::<Vec<_>>().join(", ");
    let after = format!("after that, SSH on port {} is dropped by", list);
    let files = e.copies();
    if !files.iter().any(|f| f.path.starts_with("/etc/ufw/")) {
        return firewall::drops_ssh_ports(then, &[]).map(|by| (format!("{} {}", after, by), then.iter().all(|p| ports.contains(p))));
    }
    let copy = |path: &str| {
        let file = files.iter().find(|f| f.path == path)?;
        Some(if file.existed { e.backup().backup_path(path) } else { String::new() })
    };
    firewall::old_rules_drop(then, copy).map(|(why, now_too)| (format!("{} ufw ({})", after, why), now_too))
}

/// The same for a change that could lock the admin out: a new login has to work with the old files, or the ones of now
/// come back.
fn undo_guarded(e: &Entry, way: &WayIn, no_revert: bool) -> bool {
    let copies = e.backup();
    let now = FileBackup::new(&e.topic, &copies.files.iter().map(String::as_str).collect::<Vec<_>>());
    if let Err(why) = now.take() {
        fail(&why);
    }
    // the ports may have changed again since that change, and what makes sshd follow depends on that
    let ufw = e.files.iter().any(|f| f.path.starts_with("/etc/ufw/"));
    let back = ssh::way_back(&way.before, ufw);
    let (activate, boot, old_ports) = match e.topic.as_str() {
        "ssh" => (back.activate, back.boot, way.before.clone()),
        // a firewall change moves no port: the login test uses the one of now
        _ => (way.activate.clone(), String::new(), back.ports.clone()),
    };
    let undo = Undo { restore: now.restore_script(), boot, activate: activate.clone(), check: sys::listening_check(&back.ports) };
    let port = old_ports.first().copied().unwrap_or(22);
    let guard = Guard { topic: &e.topic, undo: &undo, port, no_revert, logins_logged: back.logins_logged };
    let kept = guard.apply(|| {
        if !copies.restore() {
            return Err("not every file could be put back".to_string());
        }
        println!("{} put back: {}", color::green("✓"), copies.files.join(", "));
        if e.topic == "ssh" {
            let (bad, out) = ssh::test_files();
            if bad {
                return Err(format!("sshd -t rejects the old config:\n{}", sys::indent(out.trim())));
            }
        }
        let (bad, out) = sys::root_sh(&activate);
        if bad {
            return Err(format!("the old files could not be put to use: {}", out.trim()));
        }
        if sys::root_sh(&sys::listening_check(&old_ports)).0 {
            return Err("sshd does not listen after that".to_string());
        }
        Ok(())
    });
    if !kept {
        std::process::exit(1);
    }
    true
}

pub fn print_help() {
    let actions = color::bold_green("actions:");
    let options = color::bold_green("options (undo):");
    let examples = color::bold_green("examples:");
    util::print(format!(
        r#"
info : what sq changed on this server, and the way back
usage: sq linux history [<number>]
       sq linux history undo [<number>] [options]

{actions}
  (none)          the last {KEEP} changes: who, when, which command, and whether it can be undone
  <number>        one of them: the commands that ran, the files, and what undoing it would change
  undo [<number>] put the files back as they were before it, and make the running system use them
                  (without a number: the last change that can be undone). It shows the difference and asks

  Each run of sq that changes a file keeps a copy of it first, in {DIR} (only root can read it).
  Undoing an ssh or firewall change works like the change itself: log in from a new terminal within
  {secs}s, or everything stays as it is now.
  Can't be undone: installed or upgraded packages and deleted data (clean). For sq linux watch use
  sq linux watch remove. An undo is an entry too, with a copy of what it replaced.

{options}
  -y, --yes       no questions (the check of a new login stays)
  --no-revert     ssh, firewall: without that check
  --dry-run       show what would change and stop
  -h, --help      show this help message

{examples}
  sq linux history
  sq linux history 12
  sq linux history undo 12"#,
        secs = sys::REVERT_SECS
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::linux::finding;
    #[cfg(target_os = "linux")]
    use crate::temp::TempDir;

    #[cfg(target_os = "linux")]
    fn sh(script: &str) -> (bool, String) {
        util::exec(&format!("sh -c {}", util::shell_single_quote(script)), false, false)
    }

    fn changed(path: &str, existed: bool) -> Changed {
        Changed { path: path.into(), existed, after: "abc".into(), ..Default::default() }
    }

    fn entry(id: u32, files: Vec<Changed>) -> Entry {
        Entry {
            id,
            time: 1_000,
            user: "andy".into(),
            topic: "sysctl".into(),
            command: "sq linux sysctl update".into(),
            files,
            ..Default::default()
        }
    }

    #[test]
    fn test_a_revert_that_ran_without_sq_is_noted() {
        let guarded = |id: u32, time: i64, guard: &str| Entry { time, guard: guard.into(), ..entry(id, vec![changed("/etc/x", true)]) };
        let all = [guarded(1, 1_000, "ssh"), guarded(2, 2_000, "ssh"), guarded(3, 2_500, ""), guarded(4, 3_000, "firewall")];
        let back = |out: &str| {
            let mut entries = all.to_vec();
            let news = note_reverts(&mut entries, out);
            assert!(entries.iter().all(|e| news.contains(&e.id) != e.taken_back.is_empty()), "what is new has to be written down");
            entries.iter().map(|e| e.taken_back.clone()).collect::<Vec<_>>()
        };
        assert_eq!(back("{}\nresult ssh timer 2135\n"), ["", "nobody confirmed it in time", "", ""]);
        assert_eq!(back("result firewall boot 9000\n"), ["", "", "", "the server restarted before anybody confirmed it"]);
        // `force`: by hand, or sq ended before it wrote that down
        assert_eq!(back("result ssh force 2100\nresult ssh\nresult firewall timer 2999\n"), ["", "the revert script was run", "", ""]);
        let mut known = [Entry { taken_back: "not confirmed".into(), ..guarded(1, 1_000, "ssh") }];
        assert!(note_reverts(&mut known, "result ssh force 1100\n").is_empty());
        assert_eq!(known[0].taken_back, "not confirmed");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn test_folders_are_numbered_and_old_ones_go() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("his tory").to_string_lossy().to_string();
        for n in 1..=12 {
            let (bad, out) = sh(&folder_script(&dir, 10, None));
            assert_eq!((bad, out.trim()), (false, n.to_string().as_str()));
        }
        std::fs::write(format!("{}/notes", dir), "x").unwrap();
        assert_eq!(sh(&folder_script(&dir, 10, None)).1.trim(), "13");
        let mut left: Vec<String> =
            std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().to_string()).collect();
        left.sort();
        assert_eq!(left.len(), 11, "{:?}", left);
        assert!(!left.contains(&"3".to_string()) && left.contains(&"4".to_string()) && left.contains(&"notes".to_string()), "{:?}", left);
        assert!(sh(&folder_script("/proc/sq", 10, None)).0, "a folder that can't be made is an error, not an endless loop");
        // the undo of the oldest entry is an entry too: the copies it needs stay
        assert_eq!(sh(&folder_script(&dir, 10, Some(4))).1.trim(), "14");
        let there = |id: u32| std::path::Path::new(&format!("{}/{}", dir, id)).exists();
        assert!(there(4) && there(5));
        assert_eq!(sh(&folder_script(&dir, 10, None)).1.trim(), "15");
        assert!(!there(4) && !there(5) && there(6));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn test_copies_and_the_way_back() {
        let tmp = TempDir::new().unwrap();
        let path = |name: &str| tmp.path().join(name).to_string_lossy().to_string();
        std::fs::write(path("a b.conf"), "old\n").unwrap();
        let copies = FileBackup { dir: path("entry/files"), files: vec![path("a b.conf"), path("new.conf")] };
        let (bad, out) = sh(&copies.copy_script());
        assert_eq!((bad, out.as_str()), (false, "1\n0\n"));
        // a second file of the same run is added, the first copy stays what it was
        std::fs::write(path("a b.conf"), "changed\n").unwrap();
        std::fs::write(path("new.conf"), "changed\n").unwrap();
        std::fs::write(path("later.conf"), "later\n").unwrap();
        let more = FileBackup { dir: path("entry/files"), files: vec![path("later.conf")] };
        assert_eq!(sh(&more.copy_script()).1, "1\n");
        assert!(!sh(&copies.restore_script()).0);
        assert_eq!(std::fs::read_to_string(path("a b.conf")).unwrap(), "old\n");
        assert!(!tmp.path().join("new.conf").exists(), "it was not there before");
        assert_eq!(std::fs::read_to_string(copies.backup_path(&path("later.conf"))).unwrap(), "later\n");

        let files = [changed(&path("a b.conf"), true), changed(&path("new.conf"), false)];
        let sums = parse_sums(&sh(&sums_script(&files)).1);
        assert_eq!((sums[0].len(), sums[1].as_str()), (64, "gone"));
    }

    #[test]
    fn test_difference() {
        let file = changed("/etc/x.conf", true);
        let d = parse_difference("abc  -\ncopy\n--- /etc/x.conf\n+++ /var/lib/sq/x\n@@ -1 +1 @@\n-a = 1\n+a\u{1b}[2J = 2\n", &file, "abc");
        assert_eq!(d.lines, ["@@ -1 +1 @@", "-a = 1", "+a = 2"]);
        assert!(!d.changed_since && !d.lost);
        assert!(parse_difference("def  -\ncopy\n", &file, "abc").changed_since);
        assert!(parse_difference("abc  -\nnone\n", &file, "abc").lost);
        assert!(!parse_difference("abc  -\nnone\n", &changed("/etc/new", false), "abc").lost, "there was nothing to copy");
        assert!(!parse_difference("def  -\ncopy\n", &file, "").changed_since, "not known");

        // what sq left there last counts, also when a later change of sq came after this one
        let left = |id: u32, after: &str| entry(id, vec![Changed { after: after.into(), ..file.clone() }]);
        let all = [left(1, "one"), left(2, "two"), Entry { taken_back: "not confirmed".into(), ..left(3, "three") }, entry(4, vec![])];
        assert_eq!(left_behind(&all[0], "/etc/x.conf", &all), "two");
        assert_eq!(left_behind(&all[1], "/etc/x.conf", &all), "two");
        assert_eq!(left_behind(&all[0], "/etc/x.conf", &all[..1]), "one");

        let long = Difference { lines: (0..50).map(|i| format!("+{}", i)).collect(), ..Default::default() };
        let out = render_difference(&file, &long).join("\n");
        assert!(out.contains("goes back to:") && out.contains("… 10 more lines"), "{}", out);
        assert!(render_difference(&changed("/etc/new", false), &long)[0].contains("it is deleted"));
        assert!(render_difference(&Changed { private: true, ..file }, &long)[0].contains("holds a secret"));

        // ufw's own chains say nothing to a reader
        let ufw = changed("/etc/ufw/user.rules", true);
        let mut d = Difference {
            lines: [
                "@@ -2,3 +2,2 @@",
                "-:ufw-logging-deny - [0:0]",
                "-### tuple ### allow tcp 80 0.0.0.0/0 any 0.0.0.0/0 in",
                "-A ufw-user-input -j ACCEPT",
            ]
            .map(String::from)
            .to_vec(),
            ..Default::default()
        };
        assert_eq!(finding::plain(&render_difference(&ufw, &d).join("|")), "  /etc/ufw/user.rules goes back to:|      - allow 80/tcp");
        d.lines.remove(2);
        assert!(render_difference(&ufw, &d).join("|").contains("the rules in it are the same"));
    }

    #[test]
    fn test_what_can_be_undone() {
        let e = entry(3, vec![changed("/etc/a", true)]);
        assert_eq!(e.no_undo(), None);
        assert_eq!(Entry { undone: 5, ..e.clone() }.no_undo().as_deref(), Some("it was undone already"));
        assert!(Entry { taken_back: "not confirmed".into(), ..e.clone() }.no_undo().unwrap().contains("not confirmed"));
        let clean = Entry { steps: vec![Step { run: "docker image prune".into(), ok: Some(true) }], ..entry(4, vec![]) };
        assert_eq!(clean.no_undo().as_deref(), Some("nothing in it can be taken back"));
        let ran = |cmds: &[(&str, bool)]| Entry {
            steps: cmds.iter().map(|(c, ok)| Step { run: c.to_string(), ok: Some(*ok) }).collect(),
            ..entry(4, vec![])
        };
        assert!(ran(&[("a", false), ("b", true)]).failed() && ran(&[("a", true), ("a", false)]).failed());
        assert!(!ran(&[("a", false), ("b", true), ("a", true)]).failed(), "it worked the second time");
        assert_eq!(Entry { after_undo: vec!["timedatectl set-timezone UTC".into()], ..entry(4, vec![]) }.no_undo(), None);
        let watch = entry(5, vec![Changed { private: true, ..changed("/etc/sq/watch.conf", true) }, changed("/etc/unit", false)]);
        assert_eq!((way_back(&[&watch]), way_back(&[&entry(5, vec![]), &entry(8, vec![])])), {
            (watch.command.clone(), "the commands of #5, #8, in this order".to_string())
        });
        let watch = Entry { instead: "sq linux watch remove".into(), ..watch };
        assert_eq!(watch.no_undo().as_deref(), Some("the way back is: sq linux watch remove"));

        let all = [
            e.clone(),
            entry(6, vec![changed("/etc/a", true), changed("/etc/b", true)]),
            entry(7, vec![changed("/etc/b", true)]),
            Entry { undone: 9, ..entry(8, vec![changed("/etc/a", true)]) },
        ];
        assert_eq!(later_changes(&e, &all).iter().map(|o| o.id).collect::<Vec<_>>(), [6]);
        let same = Difference { lines: vec!["-x".into()], changed_since: true, ..Default::default() };
        let out = render_undo(&e, std::slice::from_ref(&same), &all).join("\n");
        assert!(out.contains("back only in part: #6 sq linux sysctl update (/etc/b stays as it is now)"), "{}", out);
        assert!(out.contains("/etc/a was changed since, not by sq"), "{}", out);
        let whole = [e.clone(), entry(6, vec![changed("/etc/a", true)])];
        assert!(render_undo(&e, std::slice::from_ref(&same), &whole).join("\n").contains("a later change is taken back with it: #6"));
        assert!(render_undo(&e, &[same], &all[..1]).join("\n").contains("/etc/a was changed since, not by sq"));
    }

    #[test]
    fn test_commands_of_later_changes_run_first() {
        let with = |id: u32, files: &[&str], cmds: &[&str]| Entry {
            after_undo: cmds.iter().map(|c| c.to_string()).collect(),
            ..entry(id, files.iter().map(|f| changed(f, true)).collect())
        };
        let all = [
            with(1, &["/etc/a"], &["sysctl -w x=0", "restart"]),
            with(2, &["/etc/a"], &["sysctl -w x=1", "restart"]),
            with(3, &["/etc/a", "/etc/b"], &["other"]),
            Entry { topic: "history".into(), ..with(4, &["/etc/a"], &[]) },
        ];
        assert_eq!(commands_after(&all[0], &all), ["sysctl -w x=1", "sysctl -w x=0", "restart"], "not the one that also changed b");
        assert_eq!(commands_after(&all[1], &all), ["sysctl -w x=1", "restart"]);
        assert_eq!(later_changes(&all[0], &all).len(), 2);
        assert!(covers(&all[0], &all[1]) && !covers(&all[0], &all[2]));
    }

    #[test]
    fn test_word() {
        assert_eq!(util::shell_word("--timezone"), "--timezone");
        assert_eq!(util::shell_word("Etc/GMT+7"), "Etc/GMT+7");
        assert_eq!(util::shell_word("a b"), "'a b'");
        assert_eq!(util::shell_word(""), "''");
    }

    #[test]
    fn test_entries_are_read_back() {
        let mut e = entry(12, vec![changed("/etc/a", true)]);
        e.way_in = Some(WayIn { activate: "ufw reload".into(), before: vec![22], after: vec![2222], logins_logged: true });
        e.steps = vec![Step { run: "ufw allow 80/tcp".into(), ok: None }];
        let line = serde_json::to_string(&e).unwrap();
        assert!(!line.contains('\n'));
        let out = format!("{}\nnot json\n{{\"id\":2,\"later\":\"a field of a newer sq\"}}\n", line);
        let read = parse_entries(&out);
        assert_eq!(read.iter().map(|e| e.id).collect::<Vec<_>>(), [2, 12]);
        assert_eq!(read[1], e);

        let list = render_list(&read, 1_000);
        assert!(list.contains("sq linux sysctl update") && list.contains("sq linux history undo 12"), "{}", list);
        assert!(render_list(&[], 0).contains("nothing yet"));
        // one that has a command of its own for the way back, with a long list of options
        let command = format!("sq linux watch update {}", "--mail-to andy@example.com ".repeat(6));
        let watch = finding::plain(&render_list(&[Entry { instead: "sq linux watch remove".into(), command, ..entry(3, vec![]) }], 1_000));
        assert!(watch.contains("back with sq linux watch remove"), "{}", watch);
        assert!(watch.lines().nth(2).is_some_and(|l| l.contains("--mail-to andy@") && l.contains('…') && l.len() < 200), "{}", watch);
        let done = Entry { undone: 900, ..read[0].clone() };
        assert!(!render_list(&[done], 1_000).contains("take it back"), "nothing here can be undone");
        let text = render_entry(&read[1], &[Difference::default()], &read, 1_000);
        assert!(text.contains("ufw allow 80/tcp") && text.contains("is the same as before the change"), "{}", text);
    }
}

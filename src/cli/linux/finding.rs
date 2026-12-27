/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! What a review reports: findings with a level, a stable name and a fix; their text and JSON form, the ones the admin
//! accepted (`/etc/sq/accepted.conf`), and the exit code scripts can use.

use super::sys;
use crate::{color, util};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

/// How much a finding matters. The levels say what to do, so red stays rare enough to be read:
/// `Fail` is broken or exposed now, `Warn` is a real weakness to fix when you can, `Info` is optional or good to know
/// (a distribution's default that is merely not the strictest choice belongs here).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Ok,
    Info,
    Warn,
    Fail,
}

impl Level {
    pub fn name(self) -> &'static str {
        match self {
            Level::Ok => "ok",
            Level::Info => "info",
            Level::Warn => "warn",
            Level::Fail => "fail",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        [Level::Ok, Level::Info, Level::Warn, Level::Fail].into_iter().find(|l| l.name() == name)
    }

    pub fn mark(self) -> String {
        match self {
            Level::Ok => color::green("✓"),
            Level::Info => color::gray("·"),
            Level::Warn => color::yellow("⚠"),
            Level::Fail => color::red("✗"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub level: Level,
    /// Stable name inside its topic, e.g. `password-auth` or `public-port:db:5432/tcp`: accepted findings and the watch
    /// recognize a finding by it. It says what is wrong and where, never a count, a size or an age: those change while
    /// the finding stays the same. Empty for `✓` and most `·` lines, which nobody needs to accept.
    pub key: String,
    /// The topic whose finding this is, when another topic shows it too (the firewall review repeats Docker's public
    /// ports): it has one id then, and accepting it once is enough. Empty: the topic that reports it.
    pub owner: String,
    pub message: String,
    pub fix: Option<String>,
    /// Lines shown indented under the message (what happened, how to fix it).
    pub details: Vec<String>,
    /// This check could not run (no root, a tool that did not answer): the topic is not known to be fine.
    pub unchecked: bool,
}

impl Finding {
    pub fn new(level: Level, message: impl Into<String>) -> Self {
        Self { level, key: String::new(), owner: String::new(), message: message.into(), fix: None, details: Vec::new(), unchecked: false }
    }

    /// Name the finding. Names of files, accounts and services go into it as others wrote them, and people paste the id
    /// into a shell (`sq linux accept <id>`): spaces become `-`, and everything a shell could read as more than a letter
    /// becomes its code (`$` is `%24`).
    pub fn named(mut self, key: impl AsRef<str>) -> Self {
        self.key = String::new();
        for c in key.as_ref().split_whitespace().collect::<Vec<_>>().join("-").chars() {
            if c != '%' && util::is_plain(c) {
                self.key.push(c);
            } else {
                c.encode_utf8(&mut [0; 4]).bytes().for_each(|b| self.key.push_str(&format!("%{:02X}", b)));
            }
        }
        self
    }

    /// The finding is about this content of a file: with another one it is another finding, so what was accepted or told
    /// about the old content says nothing about the new one. Adds `@` and the start of its checksum to the name.
    pub fn about(mut self, content: &str) -> Self {
        self.key.push('@');
        self.key.extend(Sha256::digest(content.as_bytes()).iter().take(MARK / 2).map(|b| format!("{:02x}", b)));
        self
    }

    pub fn with_fix(mut self, fix: &str) -> Self {
        self.fix = Some(fix.to_string());
        self
    }

    pub fn with_details(mut self, details: Vec<String>) -> Self {
        self.details = details;
        self
    }

    /// The finding belongs to this topic, whichever topic shows it.
    pub fn owned_by(mut self, topic: &str) -> Self {
        self.owner = topic.to_string();
        self
    }

    /// `topic:key`, the name used by `sq linux accept`, the JSON output and the watch; empty without a key.
    pub fn id(&self, topic: &str) -> String {
        if self.key.is_empty() {
            return String::new();
        }
        format!("{}:{}", if self.owner.is_empty() { topic } else { &self.owner }, self.key)
    }

    /// Needs attention: `⚠` or `✗`.
    pub fn is_open(&self) -> bool {
        self.level >= Level::Warn
    }
}

/// Hex digits of a checksum in a name: so many that nobody can afford to look for another content with the same ones.
const MARK: usize = 16;

/// The name without the mark of the content (`Finding::about`): the same for every version of that file.
pub fn without_mark(id: &str) -> &str {
    let is_mark = |mark: &str| mark.len() == MARK && mark.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    id.rsplit_once('@').filter(|(_, mark)| is_mark(mark)).map_or(id, |(name, _)| name)
}

pub fn ok(message: impl Into<String>) -> Finding {
    Finding::new(Level::Ok, message)
}

pub fn info(message: impl Into<String>) -> Finding {
    Finding::new(Level::Info, message)
}

/// A check that could not run. It counts as "not checked" in the summary, never as ok.
pub fn unchecked(message: impl Into<String>) -> Finding {
    let message = way_to_check(message.into(), || sys::command_exists("sudo"));
    Finding { unchecked: true, ..Finding::new(Level::Info, message) }
}

/// Where sudo is not installed, "run without --no-sudo" helps nobody.
fn way_to_check(message: String, sudo: impl Fn() -> bool) -> String {
    const WITH_SUDO: &str = "run without --no-sudo";
    if message.contains(WITH_SUDO) && !sudo() { message.replace(WITH_SUDO, "run it as root") } else { message }
}

pub fn warn(key: impl AsRef<str>, message: impl Into<String>) -> Finding {
    Finding::new(Level::Warn, message).named(key)
}

pub fn fail(key: impl AsRef<str>, message: impl Into<String>) -> Finding {
    Finding::new(Level::Fail, message).named(key)
}

pub fn worst_level(findings: &[Finding]) -> Level {
    findings.iter().map(|f| f.level).max().unwrap_or(Level::Ok)
}

/// The fixes of a review, each once, in the order of the findings. A reboot comes last: whatever is listed after it
/// would never be run.
fn ordered_fixes(findings: &[Finding]) -> Vec<&str> {
    let mut seen: HashSet<&str> = HashSet::new();
    let fixes = findings.iter().filter_map(|f| f.fix.as_deref()).filter(|fix| seen.insert(fix));
    let (reboot, mut rest): (Vec<&str>, Vec<&str>) = fixes.partition(|f| f.trim_start_matches("sudo ").starts_with("reboot"));
    rest.extend(reboot);
    rest
}

/// Render findings as `  ✓ / · / ⚠ / ✗ message` lines, then the fixes, one command per line.
pub fn render_findings(findings: &[Finding]) -> Vec<String> {
    let mut lines = Vec::new();
    for f in findings {
        let msg = if f.level == Level::Info { color::gray(&f.message) } else { f.message.clone() };
        lines.push(format!("  {} {}", f.level.mark(), msg));
        lines.extend(f.details.iter().map(|d| format!("      {}", d)));
    }
    for (i, fix) in ordered_fixes(findings).into_iter().enumerate() {
        let label = if i == 0 { color::gray("fix:") } else { "    ".to_string() };
        lines.push(format!("  {} {}", label, color::yellow(fix)));
    }
    lines
}

// ---------------------------------------------------------------------------------------------------------------------
// Accepted findings
// ---------------------------------------------------------------------------------------------------------------------

pub const ACCEPTED_FILE: &str = "/etc/sq/accepted.conf";

/// A finding the admin knows about and keeps: it stays out of the review until it gets worse or the date passes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accepted {
    /// `topic:key`
    pub id: String,
    pub level: Level,
    /// Day it was accepted, `YYYY-MM-DD`.
    pub on: String,
    /// Last day it counts, `YYYY-MM-DD`; `None` without an end.
    pub until: Option<String>,
    pub reason: String,
}

pub fn parse_accepted(content: &str) -> Vec<Accepted> {
    content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| {
            let mut words = l.split_whitespace();
            let id = words.next()?.to_string();
            let level = Level::from_name(words.next()?)?;
            let on = words.next()?.to_string();
            let until = match words.next()? {
                "-" => None,
                day => {
                    sys::parse_date_days(day)?;
                    Some(day.to_string())
                }
            };
            sys::parse_date_days(&on)?;
            Some(Accepted { id, level, on, until, reason: words.collect::<Vec<_>>().join(" ") })
        })
        .collect()
}

const ACCEPTED_HEADER: &str = "# Findings of `sq linux review` that are accepted on this server: they are not shown and do not count.\n\
     # Written by `sq linux accept`; remove a line (or run `sq linux accept --remove <id>`) to see it again.\n\
     # A finding comes back by itself when it gets worse than the level here, or after the \"until\" day.\n\
     # id   level   accepted on   until   reason\n";

/// The content of the file with the entries of these ids gone and new ones added (each takes the place of an older one
/// with its id). Every other line stays as it is, also comments and lines sq does not understand.
pub fn update_accepted(content: &str, remove: &[String], add: &[Accepted]) -> String {
    let goes = |line: &&str| {
        let id = line.split_whitespace().next().unwrap_or_default();
        remove.iter().any(|r| r == id) || add.iter().any(|a| a.id == id)
    };
    let mut out = if content.trim().is_empty() { ACCEPTED_HEADER.to_string() } else { String::new() };
    for line in content.lines().filter(|l| !goes(l)) {
        out.push_str(line);
        out.push('\n');
    }
    for a in add {
        let line = format!("{}   {}   {}   {}   {}", a.id, a.level.name(), a.on, a.until.as_deref().unwrap_or("-"), a.reason);
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

pub fn load_accepted() -> Vec<Accepted> {
    sys::read_file_maybe_root(ACCEPTED_FILE).map(|c| parse_accepted(&c)).unwrap_or_default()
}

/// The entry that covers this finding now: same id, not worse than what was accepted, not past its last day.
pub fn accepted_entry<'a>(accepted: &'a [Accepted], topic: &str, f: &Finding, today: i64) -> Option<&'a Accepted> {
    if f.key.is_empty() || !f.is_open() {
        return None;
    }
    let id = f.id(topic);
    accepted
        .iter()
        .find(|a| a.id == id && f.level <= a.level && a.until.as_deref().and_then(sys::parse_date_days).is_none_or(|last| today <= last))
}

// ---------------------------------------------------------------------------------------------------------------------
// A whole review
// ---------------------------------------------------------------------------------------------------------------------

/// The findings of one topic, split into what counts and what was accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopicReview {
    pub name: String,
    pub findings: Vec<Finding>,
    pub accepted: Vec<(Finding, Accepted)>,
}

impl TopicReview {
    pub fn new(name: &str, all: Vec<Finding>, accepted: &[Accepted], today: i64) -> Self {
        let mut review = TopicReview { name: name.to_string(), findings: Vec::new(), accepted: Vec::new() };
        for f in all {
            match accepted_entry(accepted, name, &f, today) {
                Some(a) => review.accepted.push((f, a.clone())),
                None => review.findings.push(f),
            }
        }
        review
    }

    pub fn level(&self) -> Level {
        worst_level(&self.findings)
    }

    pub fn needs_attention(&self) -> bool {
        self.level() >= Level::Warn
    }

    /// Nothing wrong was found, but part of it could not be checked: not the same as ok.
    pub fn incomplete(&self) -> bool {
        !self.needs_attention() && self.findings.iter().any(|f| f.unchecked)
    }
}

/// Exit code for `--exit-code`: 0 nothing needs attention, 2 at least one `⚠`, 3 at least one `✗` (1 stays the code for
/// an error of sq itself, e.g. a wrong option).
pub fn exit_code(topics: &[TopicReview]) -> i32 {
    match topics.iter().map(TopicReview::level).max() {
        Some(Level::Fail) => 3,
        Some(Level::Warn) => 2,
        _ => 0,
    }
}

/// Text without color codes.
pub fn plain(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for s in chars.by_ref() {
                if ('@'..='~').contains(&s) {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

pub fn finding_json(topic: &str, f: &Finding, accepted: Option<&Accepted>) -> Value {
    let id = f.id(topic);
    let mut v = json!({
        "id": if id.is_empty() { Value::Null } else { json!(id) },
        "level": f.level.name(),
        "message": plain(&f.message),
        "details": f.details.iter().map(|d| plain(d)).collect::<Vec<_>>(),
        "fix": f.fix,
        "checked": !f.unchecked,
    });
    if let Some(a) = accepted {
        v["accepted"] = json!({ "on": a.on, "until": a.until, "reason": a.reason });
    }
    v
}

pub fn topic_json(t: &TopicReview) -> Value {
    let mut findings: Vec<Value> = t.findings.iter().map(|f| finding_json(&t.name, f, None)).collect();
    findings.extend(t.accepted.iter().map(|(f, a)| finding_json(&t.name, f, Some(a))));
    let status = if t.needs_attention() {
        "attention"
    } else if t.incomplete() {
        "incomplete"
    } else {
        "ok"
    };
    json!({ "topic": t.name, "status": status, "level": t.level().name(), "findings": findings })
}

/// Text of a review that ran on another server. Whoever is root there decides what it says: it must not be able to move
/// the cursor or hide a line here.
pub fn foreign_text(v: &Value) -> Option<String> {
    v.as_str().map(|s| util::printable_line(s, 2_000))
}

/// The most sq takes of one topic of another server: findings, and bytes of their text. A whole review has some 20 KB. One
/// server must not push the others off the screen, and on a good one an account may have found a way to make findings.
const MOST_FINDINGS: usize = 200;
const MOST_TEXT: usize = 50_000;

/// The other way round, for a review that ran on another server. What is too much is left out, and that is said.
pub fn topic_from_json(v: &Value) -> Option<TopicReview> {
    let text = |v: &Value, key: &str| foreign_text(&v[key]).unwrap_or_default();
    let mut t = TopicReview { name: foreign_text(&v["topic"])?, findings: Vec::new(), accepted: Vec::new() };
    let (mut room, mut left_out, mut more) = (MOST_TEXT, 0, sys::info(""));
    for item in v["findings"].as_array()? {
        let mut f = Finding::new(Level::from_name(item["level"].as_str()?)?, text(item, "message"));
        if let Some((topic, key)) = text(item, "id").split_once(':') {
            f.key = key.to_string();
            f.owner = if topic == t.name { String::new() } else { topic.to_string() };
        }
        f.fix = foreign_text(&item["fix"]);
        f.details = item["details"].as_array().map(|d| d.iter().filter_map(foreign_text).collect()).unwrap_or_default();
        f.unchecked = item["checked"].as_bool() == Some(false);
        let size = f.message.len() + f.fix.as_ref().map_or(0, String::len) + f.details.iter().map(String::len).sum::<usize>();
        let fits = t.findings.len() + t.accepted.len() < MOST_FINDINGS && size <= room;
        if !fits {
            left_out += 1;
            if item.get("accepted").is_none() {
                more.level = more.level.max(f.level);
                more.unchecked |= f.unchecked;
            }
            continue;
        }
        room -= size;
        match item.get("accepted") {
            Some(a) => {
                let until = foreign_text(&a["until"]);
                let entry = Accepted { id: f.id(&t.name), level: f.level, on: text(a, "on"), until, reason: text(a, "reason") };
                t.accepted.push((f, entry));
            }
            None => t.findings.push(f),
        }
    }
    if left_out > 0 {
        more.message = format!("{} more finding{} not shown here: look on that server", left_out, if left_out == 1 { "" } else { "s" });
        t.findings.push(more);
    }
    Some(t)
}

/// Output options every review takes: `--json`, `--all`, `--exit-code`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ReviewOutput {
    pub json: bool,
    /// Show the accepted findings too, with their reason.
    pub all: bool,
    pub exit_code: bool,
    /// Show each finding's id (for `sq linux accept`).
    pub ids: bool,
}

pub const REVIEW_FLAGS: &[&str] = &["--json", "--all", "--exit-code", "--ids", "--no-sudo"];

impl ReviewOutput {
    pub fn from_args(opts: &sys::ActionArgs) -> Self {
        let out =
            ReviewOutput { json: opts.has("--json"), all: opts.has("--all"), exit_code: opts.has("--exit-code"), ids: opts.has("--ids") };
        if out.json {
            color::disable();
        }
        out
    }
}

/// The lines of one topic below its title: findings, then accepted ones (or how many there are).
pub fn render_topic(t: &TopicReview, out: ReviewOutput) -> Vec<String> {
    let mut shown = t.findings.clone();
    if out.ids {
        for f in shown.iter_mut().filter(|f| !f.key.is_empty()) {
            f.message = format!("{} {}", f.message, color::gray(&format!("[{}]", f.id(&t.name))));
        }
    }
    let mut lines = render_findings(&shown);
    if t.accepted.is_empty() {
        return lines;
    }
    if out.all {
        for (f, a) in &t.accepted {
            let until = a.until.as_ref().map(|u| format!(" until {}", u)).unwrap_or_default();
            let reason = if a.reason.is_empty() { String::new() } else { format!(": {}", a.reason) };
            lines.push(format!("  {} {}", color::gray("○"), color::gray(&plain(&f.message))));
            lines.push(format!("      {}", color::gray(&format!("accepted on {}{}{} [{}]", a.on, until, reason, a.id))));
        }
    } else {
        lines.push(format!("  {} {}", color::gray("○"), color::gray(&accepted_note(t.accepted.len()))));
    }
    lines
}

fn accepted_note(n: usize) -> String {
    format!("{} accepted finding{} not shown (--all shows {})", n, if n == 1 { "" } else { "s" }, if n == 1 { "it" } else { "them" })
}

/// `<topic> review`: print the findings (or JSON) and leave with the exit code the caller asked for.
pub fn finish_topic_review(topic: &str, findings: Vec<Finding>, opts: &sys::ActionArgs) {
    let out = ReviewOutput::from_args(opts);
    let review = TopicReview::new(topic, findings, &load_accepted(), sys::today_days());
    if out.json {
        println!("{}", serde_json::to_string_pretty(&topic_json(&review)).unwrap_or_default());
    } else {
        let mut lines = vec![format!("{} {}", color::bold_green(topic), color::gray("review"))];
        lines.extend(render_topic(&review, out));
        util::print(lines.join("\n"));
    }
    if out.exit_code {
        std::process::exit(exit_code(std::slice::from_ref(&review)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fixes_one_per_line_reboot_last() {
        let findings = vec![
            warn("reboot", "reboot required").with_fix("sudo reboot"),
            ok("fine"),
            fail("limit", "not set").with_fix("sq linux journal update"),
            warn("again", "again").with_fix("sq linux journal update"),
            warn("big", "too big").with_fix("sq linux journal clean"),
        ];
        assert_eq!(ordered_fixes(&findings), vec!["sq linux journal update", "sq linux journal clean", "sudo reboot"]);
        let out: Vec<String> = render_findings(&findings).iter().map(|l| plain(l)).collect();
        assert_eq!(&out[5..], ["  fix: sq linux journal update", "       sq linux journal clean", "       sudo reboot"]);
        assert_eq!(worst_level(&findings), Level::Fail);
        assert_eq!(worst_level(&[]), Level::Ok);
    }

    #[test]
    fn test_the_way_to_a_check_that_needs_root() {
        let say = |sudo: bool| way_to_check("password checks need root: /etc/shadow (run without --no-sudo)".into(), || sudo);
        assert_eq!(say(true), "password checks need root: /etc/shadow (run without --no-sudo)");
        assert_eq!(say(false), "password checks need root: /etc/shadow (run it as root)");
    }

    #[test]
    fn test_a_finding_about_a_content() {
        let about = |content: &str| warn("changed-file:/etc/systemd/system/x@.service", "x changed").about(content).key;
        assert_eq!(about("abc"), "changed-file:/etc/systemd/system/x@.service@ba7816bf8f01cfea");
        assert_ne!(about("abc"), about("abd"));
        assert_eq!(without_mark(&about("abc")), "changed-file:/etc/systemd/system/x@.service");
        // no mark: a unit, and an address that looks nearly like one
        for id in ["services:failed-unit:x@.service", "users:nopasswd:a@ba7816bf8f0", "logins:x@BA7816BF8F01", "ssh:x11"] {
            assert_eq!(without_mark(id), id);
        }
        // accepted for one content only
        let accepted = parse_accepted(&format!("intrusion:{} warn 2026-12-01 - mine", about("abc")));
        let review = |content: &str| {
            let finding = warn("changed-file:/etc/systemd/system/x@.service", "x changed").about(content);
            TopicReview::new("intrusion", vec![finding], &accepted, 0).findings.len()
        };
        assert_eq!((review("abc"), review("abd")), (0, 1));
    }

    #[test]
    fn test_accepted_file_round_trip() {
        let list = vec![
            Accepted {
                id: "docker:public-port:alist:5244/tcp".into(),
                level: Level::Warn,
                on: "2026-12-24".into(),
                until: None,
                reason: "shared with friends, has a login".into(),
            },
            Accepted {
                id: "ssh:x11".into(),
                level: Level::Warn,
                on: "2026-12-01".into(),
                until: Some("2027-03-01".into()),
                reason: String::new(),
            },
        ];
        let file = update_accepted("", &[], &list);
        assert!(file.starts_with("# Findings of `sq linux review`"));
        assert_eq!(parse_accepted(&file), list);
        // a hand-made mistake drops that line only: the finding shows up again, which is the safe side
        let by_hand = "ssh:x11 warn\nssh:y maybe 2026-12-24 - x\nssh:w fail 2026-12-24 soon\nssh:z fail 2026-12-24 - ok\n";
        assert_eq!(parse_accepted(by_hand).len(), 1);
        // the lines of others stay, a new entry takes the place of the old one
        let newer = Accepted { reason: "other".into(), ..list[1].clone() };
        let file = update_accepted(
            &format!("# mine\n{}ssh:x11 warn 2026-01-01 - old\n", by_hand),
            &["ssh:z".into()],
            std::slice::from_ref(&newer),
        );
        assert_eq!(
            file,
            "# mine\nssh:y maybe 2026-12-24 - x\nssh:w fail 2026-12-24 soon\nssh:x11   warn   2026-12-01   2027-03-01   other\n"
        );
    }

    #[test]
    fn test_accepted_until_worse_or_expired() {
        let day = |s: &str| sys::parse_date_days(s).unwrap();
        let a = parse_accepted("ssh:x11 warn 2026-12-01 2027-03-01 needed for the old tool\nssh:port warn 2026-12-01 - \n");
        let x11 = warn("x11", "X11Forwarding yes");
        assert!(accepted_entry(&a, "ssh", &x11, day("2027-03-01")).is_some());
        assert!(accepted_entry(&a, "ssh", &x11, day("2027-03-02")).is_none(), "the last day has passed");
        assert!(accepted_entry(&a, "ssh", &fail("x11", "worse now"), day("2026-12-24")).is_none(), "worse than what was accepted");
        assert!(accepted_entry(&a, "firewall", &x11, day("2026-12-24")).is_none(), "another topic");
        assert!(accepted_entry(&a, "ssh", &ok("x11"), day("2026-12-24")).is_none());

        let t = TopicReview::new("ssh", vec![x11, fail("password-auth", "passwords"), ok("fine")], &a, day("2026-12-24"));
        assert_eq!((t.findings.len(), t.accepted.len()), (2, 1));
        assert!(t.needs_attention());
        let shown: String = render_topic(&t, ReviewOutput::default()).iter().map(|l| plain(l) + "\n").collect();
        assert!(!shown.contains("X11Forwarding") && shown.contains("1 accepted finding not shown (--all shows it)"), "{}", shown);
        let all: String = render_topic(&t, ReviewOutput { all: true, ..Default::default() }).iter().map(|l| plain(l) + "\n").collect();
        assert!(all.contains("accepted on 2026-12-01 until 2027-03-01: needed for the old tool [ssh:x11]"), "{}", all);
    }

    #[test]
    fn test_exit_codes_and_incomplete_topics() {
        let topic = |findings: Vec<Finding>| TopicReview::new("t", findings, &[], 0);
        assert_eq!(exit_code(&[topic(vec![ok("a"), info("b")])]), 0);
        assert_eq!(exit_code(&[topic(vec![ok("a")]), topic(vec![warn("w", "w")])]), 2);
        assert_eq!(exit_code(&[topic(vec![fail("f", "f")]), topic(vec![warn("w", "w")])]), 3);
        assert!(topic(vec![ok("a"), unchecked("needs root")]).incomplete());
        assert!(!topic(vec![warn("w", "w"), unchecked("needs root")]).incomplete(), "it needs attention already");
    }

    #[test]
    fn test_json_has_plain_text_and_ids() {
        let f =
            warn("public port", format!("{} is open", color::cyan("5432/tcp"))).with_details(vec![color::gray("why")]).with_fix("sudo x");
        let v = finding_json("firewall", &f, None);
        assert_eq!(v["id"], "firewall:public-port", "spaces never reach an id");
        assert_eq!(v["message"], "5432/tcp is open");
        assert_eq!(v["details"][0], "why");
        assert_eq!(v["fix"], "sudo x");
        assert_eq!(finding_json("ssh", &ok("fine"), None)["id"], Value::Null);
        assert_eq!(finding_json("firewall", &warn("port", "x").owned_by("docker"), None)["id"], "docker:port");
        assert_eq!(topic_json(&TopicReview::new("ssh", vec![unchecked("needs root")], &[], 0))["status"], "incomplete");
    }

    #[test]
    fn test_json_round_trip() {
        let a = parse_accepted("docker:public-port:db warn 2026-12-24 - behind the provider's firewall\n");
        let all = vec![
            ok("fine"),
            warn("public-port:db", "db is public").owned_by("docker").with_fix("x").with_details(vec!["why".into()]),
            unchecked("rules need root"),
            fail("off", "no firewall"),
        ];
        let t = TopicReview::new("firewall", all, &a, 0);
        assert_eq!((t.findings.len(), t.accepted.len()), (3, 1));
        assert_eq!(topic_from_json(&topic_json(&t)), Some(t));
        assert_eq!(topic_from_json(&json!({ "topic": "x" })), None);
    }
}

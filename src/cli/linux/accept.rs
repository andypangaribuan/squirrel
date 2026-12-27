/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! `sq linux accept` — findings you know about and keep. They stay out of the review, its exit code and the messages of
//! `sq linux watch` until they get worse or their last day passes. They are lines in `/etc/sq/accepted.conf`, see
//! `finding.rs`.

use super::finding::{self, ACCEPTED_FILE, Accepted, Finding};
use super::{TOPICS, Topic, review, sys};
use crate::{color, util};

const CMD: &str = "sq linux accept";

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Action {
    #[default]
    Accept,
    List,
    Remove,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Request {
    action: Action,
    ids: Vec<String>,
    reason: Option<String>,
    /// Last day it counts, `YYYY-MM-DD`.
    until: Option<String>,
    yes: bool,
    dry_run: bool,
    help: bool,
}

/// `90d`, `3 months` or a day like `2027-03-01` → the last day, `YYYY-MM-DD`.
fn last_day(raw: &str, today: i64) -> Result<String, String> {
    let raw = raw.trim();
    let day = match sys::parse_date_days(raw) {
        Some(day) => Some(day),
        // a unit is needed: `90` would be 90 seconds
        None => sys::normalize_time_input(raw)
            .ok()
            .and_then(|span| sys::parse_timespan(&span))
            .map(|secs| today + secs.div_ceil(86_400).min(36_500) as i64),
    };
    match day {
        Some(day) if day >= today => Ok(sys::format_date(day)),
        Some(_) => Err(format!("{} is in the past", raw)),
        None => Err(format!("not a time: {} (use 90d, 6months or a day like {})", raw, sys::format_date(today + 90))),
    }
}

/// One line without control characters: the file has one finding per line.
fn one_line(text: &str) -> String {
    text.split(|c: char| c.is_whitespace() || c.is_control()).filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ")
}

fn parse(args: &[String], today: i64) -> Result<Request, String> {
    let mut req = Request::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let (name, inline) = match arg.split_once('=') {
            Some((name, value)) if name.starts_with("--") => (name, Some(value.to_string())),
            _ => (arg.as_str(), None),
        };
        let mut value = || inline.clone().or_else(|| it.next().cloned()).ok_or_else(|| format!("{} needs a value", name));
        match name {
            "-h" | "--help" | "help" => req.help = true,
            "-y" | "--yes" => req.yes = true,
            "--dry-run" => req.dry_run = true,
            "--list" | "list" | "show" => req.action = Action::List,
            "--remove" | "remove" => req.action = Action::Remove,
            "--reason" => req.reason = Some(one_line(&value()?)),
            "--for" | "--until" => req.until = Some(last_day(&value()?, today).map_err(|e| format!("{}: {}", name, e))?),
            _ if arg.starts_with('-') => return Err(format!("unknown option: {}", arg)),
            _ => match arg.split_once(':') {
                Some((topic, key)) if !key.is_empty() && TOPICS.iter().any(|t| t.name == topic) => req.ids.push(arg.clone()),
                _ => return Err(format!("not the id of a finding: {} (sq linux review --ids shows them)", arg)),
            },
        }
    }
    match req.action {
        Action::Remove if req.ids.is_empty() => Err("--remove needs the id of an accepted finding (sq linux accept --list)".to_string()),
        Action::List if !req.ids.is_empty() => Err("--list takes no ids".to_string()),
        _ => Ok(req),
    }
}

fn fail(msg: &str) -> ! {
    eprintln!("{} {}", color::bold_red(&format!("{}:", CMD)), msg);
    eprintln!("  see {}", color::yellow(&format!("{} --help", CMD)));
    std::process::exit(1);
}

pub fn run(args: &[String]) {
    let today = sys::today_days();
    let req = parse(args, today).unwrap_or_else(|e| fail(&e));
    if req.help {
        return print_help();
    }
    sys::require_linux(false);
    match req.action {
        Action::List => util::print(render_list(&load(), today)),
        Action::Remove => remove(&req),
        Action::Accept => accept(&req, today),
    }
}

/// The accepted findings. When the file is there but can't be read, nothing may be written from "it is empty".
fn load() -> Vec<Accepted> {
    finding::parse_accepted(&load_file())
}

fn load_file() -> String {
    sys::prepare_root_reads(false);
    match sys::read_file_maybe_root(ACCEPTED_FILE) {
        Some(content) => content,
        None if std::path::Path::new(ACCEPTED_FILE).exists() => fail(&format!("{} can't be read", ACCEPTED_FILE)),
        None => String::new(),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Accept
// ---------------------------------------------------------------------------------------------------------------------

/// A finding that can be accepted, with its id and the entry that covers it already.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Candidate {
    id: String,
    finding: Finding,
    accepted: Option<Accepted>,
}

/// The open findings of these topics, each once: two topics can show the same one.
fn candidates(run: &review::ReviewRun) -> Vec<Candidate> {
    let mut list: Vec<Candidate> = Vec::new();
    for t in &run.topics {
        let open = t.findings.iter().filter(|f| f.is_open() && !f.key.is_empty()).map(|f| (f, None));
        let accepted = t.accepted.iter().map(|(f, a)| (f, Some(a.clone())));
        for (f, accepted) in open.chain(accepted) {
            let id = f.id(&t.name);
            if list.iter().all(|c| c.id != id) {
                list.push(Candidate { id, finding: f.clone(), accepted });
            }
        }
    }
    list
}

fn accept(req: &Request, today: i64) {
    if req.ids.is_empty() && !sys::stdin_is_terminal() {
        fail("say which findings: sq linux accept <id> (the ids: sq linux review --ids)");
    }
    let topics: Vec<&Topic> =
        TOPICS.iter().filter(|t| req.ids.is_empty() || req.ids.iter().any(|id| id.split(':').next() == Some(t.name))).collect();
    let content = load_file();
    let run = review::collect(&topics);
    let known = candidates(&run);
    // nothing of sq keeps running as root while it waits for an answer
    sys::stop_root_shell();

    let chosen: Vec<Candidate> = if req.ids.is_empty() {
        let open: Vec<Candidate> = known.into_iter().filter(|c| c.accepted.is_none()).collect();
        if open.is_empty() {
            println!("{} nothing to accept: no finding needs attention", color::green("✓"));
            return;
        }
        match pick(&open) {
            Some(chosen) if !chosen.is_empty() => chosen,
            _ => return sys::cancelled(),
        }
    } else {
        let find = |id: &String| {
            known.iter().find(|c| &c.id == id).cloned().unwrap_or_else(|| {
                let topic = id.split(':').next().unwrap_or_default();
                fail(&format!("{} is not reported right now, so there is nothing to accept (sq linux {} review --ids)", id, topic))
            })
        };
        req.ids.iter().map(find).collect()
    };
    if req.reason.is_none() && req.until.is_none() && chosen.iter().all(|c| c.accepted.is_some()) {
        println!("{} accepted already: {}", color::green("✓"), chosen.iter().map(|c| c.id.as_str()).collect::<Vec<_>>().join(", "));
        return;
    }

    let ask = !req.yes && sys::stdin_is_terminal();
    let old = |get: fn(&Accepted) -> Option<String>| chosen.iter().find_map(|c| c.accepted.as_ref()).and_then(get);
    let reason = match &req.reason {
        Some(reason) => reason.clone(),
        None if ask => match sys::ask_line("why is this fine here? (shown with --all, Enter: no reason): ") {
            Some(line) => one_line(&line),
            None => return sys::cancelled(),
        },
        None => old(|a| Some(a.reason.clone())).unwrap_or_default(),
    };
    let until = match &req.until {
        Some(until) => Some(until.clone()),
        None if ask => match ask_until(today) {
            Some(until) => until,
            None => return sys::cancelled(),
        },
        None => old(|a| a.until.clone()),
    };

    let on = sys::format_date(today);
    let entries: Vec<Accepted> = chosen
        .iter()
        .map(|c| Accepted { id: c.id.clone(), level: c.finding.level, on: on.clone(), until: until.clone(), reason: reason.clone() })
        .collect();
    println!("\n{}", render_plan(&chosen, &reason, until.as_deref()).join("\n"));
    let opts = sys::ActionArgs { yes: req.yes, dry_run: req.dry_run, ..Default::default() };
    if !sys::confirm_apply(&opts, "\naccept?") {
        return;
    }
    write(&finding::update_accepted(&content, &[], &entries));
    println!("{} accepted: {}", color::green("✓"), entries.iter().map(|a| a.id.as_str()).collect::<Vec<_>>().join(", "));
    println!("  {}", color::gray(&format!("see it again: sq linux review --all · take it back: {} --remove {}", CMD, entries[0].id)));
}

fn render_plan(chosen: &[Candidate], reason: &str, until: Option<&str>) -> Vec<String> {
    let mut lines = vec![color::bold_green("this will not be reported any more:")];
    for c in chosen {
        lines.push(format!("  {} {} {}", c.finding.level.mark(), c.finding.message, color::gray(&format!("[{}]", c.id))));
    }
    if !reason.is_empty() {
        lines.push(sys::row("reason", reason));
    }
    let worse = "until it gets worse";
    lines.push(sys::row("how long", until.map_or(worse.to_string(), |day| format!("to the end of {}, or {}", day, worse))));
    lines
}

/// The numbered list, and the numbers picked from it. `None`: cancelled.
fn pick(open: &[Candidate]) -> Option<Vec<Candidate>> {
    println!("{}", color::bold_green("needs attention now:"));
    let topic_width = open.iter().map(|c| c.id.split(':').next().unwrap_or("").len()).max().unwrap_or(0);
    for (i, c) in open.iter().enumerate() {
        let topic = c.id.split(':').next().unwrap_or("");
        println!("  {:>2} {} {} {}", i + 1, c.finding.level.mark(), color::cyan(&format!("{:<topic_width$}", topic)), c.finding.message);
    }
    println!();
    loop {
        let line = sys::ask_line("which of these do you know and keep? (e.g. 1,3-4, Enter: none): ")?;
        if line.trim().is_empty() {
            return None;
        }
        match parse_numbers(&line, open.len()) {
            Ok(numbers) => return Some(numbers.into_iter().map(|n| open[n - 1].clone()).collect()),
            Err(e) => println!("  {}", color::red(&e)),
        }
    }
}

/// `1,3-4` or `1 3 4` → 1, 3, 4
fn parse_numbers(raw: &str, max: usize) -> Result<Vec<usize>, String> {
    let bad = |w: &str| format!("not in the list: {} (1 to {})", w, max);
    let mut out: Vec<usize> = Vec::new();
    for word in raw.split([',', ' ']).map(str::trim).filter(|w| !w.is_empty()) {
        let (from, to) = word.split_once('-').unwrap_or((word, word));
        let number = |t: &str| t.parse::<usize>().ok().filter(|n| (1..=max).contains(n)).ok_or_else(|| bad(word));
        for n in number(from)?..=number(to)? {
            if !out.contains(&n) {
                out.push(n);
            }
        }
    }
    Ok(out)
}

/// The last day it counts (`Some(None)`: no end). `None`: cancelled.
fn ask_until(today: i64) -> Option<Option<String>> {
    loop {
        let line = sys::ask_line("for how long? (90d, 6months, 2027-03-01, Enter: until it gets worse): ")?;
        if line.trim().is_empty() {
            return Some(None);
        }
        match last_day(&line, today) {
            Ok(day) => return Some(Some(day)),
            Err(e) => println!("  {}", color::red(&e)),
        }
    }
}

fn write(content: &str) {
    if !sys::sudo_validate() {
        std::process::exit(1);
    }
    if let Err(e) = sys::write_root_file(ACCEPTED_FILE, content) {
        eprintln!("{} {}", color::bold_red("error:"), e);
        std::process::exit(1);
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// List & remove
// ---------------------------------------------------------------------------------------------------------------------

fn render_list(list: &[Accepted], today: i64) -> String {
    let mut lines = vec![format!("{} {}", color::bold_green("accepted findings"), color::gray(ACCEPTED_FILE))];
    if list.is_empty() {
        lines.push(format!("  {}", color::gray("none")));
        return lines.join("\n");
    }
    let rows: Vec<Vec<String>> = list
        .iter()
        .map(|a| {
            let until = match &a.until {
                None => color::gray("-"),
                Some(day) if sys::parse_date_days(day).is_none_or(|d| d < today) => color::yellow(&format!("{} (over)", day)),
                Some(day) => day.clone(),
            };
            vec![a.id.clone(), a.level.mark(), a.on.clone(), until, if a.reason.is_empty() { color::gray("-") } else { a.reason.clone() }]
        })
        .collect();
    lines.extend(sys::table(&["id", "", "accepted on", "until", "reason"], &rows));
    lines.join("\n")
}

fn remove(req: &Request) {
    let content = load_file();
    let list = finding::parse_accepted(&content);
    if let Some(id) = req.ids.iter().find(|id| list.iter().all(|a| &a.id != *id)) {
        fail(&format!("{} is not an accepted finding (sq linux accept --list)", id));
    }
    println!("{}", color::bold_green("this will be reported again:"));
    for a in list.iter().filter(|a| req.ids.contains(&a.id)) {
        println!("  {} {}", a.id, color::gray(&a.reason));
    }
    let opts = sys::ActionArgs { yes: req.yes, dry_run: req.dry_run, ..Default::default() };
    if !sys::confirm_apply(&opts, "\nremove?") {
        return;
    }
    write(&finding::update_accepted(&content, &req.ids, &[]));
    println!("{} removed: {}", color::green("✓"), req.ids.join(", "));
}

pub fn print_help() {
    let actions = color::bold_green("actions:");
    let options = color::bold_green("options:");
    let examples = color::bold_green("examples:");
    util::print(format!(
        r#"
info : findings you know about and keep: they stay out of the review until they get worse
usage: sq linux accept                      pick from what needs attention now
       sq linux accept <id>... [options]    (the ids: sq linux review --ids)
       sq linux accept --list
       sq linux accept --remove <id>...

{actions}
  (none)      accept findings: they are not shown, do not count for --exit-code and send no message
              (sq linux watch). A finding comes back by itself when it gets worse (⚠ becomes ✗) or
              its last day has passed. `sq linux review --all` always shows it, with your reason
  --list      show the accepted findings
  --remove    report these findings again

{options}
  --reason <text>              why it is fine here (no secrets: everybody on this server can read it)
  --for <90d|6months>          only that long
  --until <{example_day}>         only up to that day
  -y, --yes                    don't ask
  --dry-run                    show what would be written, change nothing
  -h, --help                   show this help message

{examples}
  sq linux accept
  sq linux accept docker:public-port:alist:5244/tcp --reason "has a login, shared with friends"
  sq linux accept memory:no-swap --for 90d
  sq linux accept --remove memory:no-swap

file: {ACCEPTED_FILE}"#,
        example_day = sys::format_date(sys::today_days() + 90),
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use finding::{Level, TopicReview, plain};

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn today() -> i64 {
        sys::parse_date_days("2026-12-24").unwrap()
    }

    #[test]
    fn test_parse() {
        let ok = |list: &[&str]| parse(&args(list), today()).unwrap();
        let err = |list: &[&str]| parse(&args(list), today()).unwrap_err();
        assert_eq!(ok(&[]), Request::default());
        let req = ok(&["ssh:x11", "docker:public-port:db:80/tcp", "--reason", " a\n tool \x1b[31m needs it ", "--for=90d", "-y"]);
        assert_eq!(req.ids, ["ssh:x11", "docker:public-port:db:80/tcp"]);
        assert_eq!((req.reason.as_deref(), req.until.as_deref(), req.yes), (Some("a tool [31m needs it"), Some("2027-03-24"), true));
        assert_eq!(ok(&["ssh:x11", "--until", "2027-03-01"]).until.as_deref(), Some("2027-03-01"));
        assert_eq!(ok(&["--list"]).action, Action::List);
        assert_eq!(ok(&["--remove", "ssh:x11"]).action, Action::Remove);

        assert!(err(&["x11"]).starts_with("not the id of a finding: x11"));
        assert!(err(&["sssh:x11"]).starts_with("not the id of a finding"));
        assert!(err(&["ssh:"]).starts_with("not the id of a finding"));
        assert!(err(&["ssh:x11", "--what"]).starts_with("unknown option"));
        assert!(err(&["ssh:x11", "--reason"]).ends_with("needs a value"));
        assert!(err(&["ssh:x11", "--until", "2026-12-23"]).contains("in the past"));
        assert!(err(&["ssh:x11", "--until", "2027-02-31"]).contains("not a time"));
        assert!(err(&["ssh:x11", "--for", "soon"]).contains("not a time"));
        assert!(err(&["ssh:x11", "--for", "90"]).contains("not a time"), "90 of what?");
        assert!(err(&["--remove"]).contains("needs the id"));
        assert!(err(&["--list", "ssh:x11"]).contains("takes no ids"));
    }

    #[test]
    fn test_last_day() {
        assert_eq!(last_day("1d", today()).as_deref(), Ok("2026-12-25"));
        assert_eq!(last_day("12h", today()).as_deref(), Ok("2026-12-25"), "never less than a day");
        assert_eq!(last_day("2026-12-24", today()).as_deref(), Ok("2026-12-24"));
        assert_eq!(last_day("9999999999d", today()).as_deref(), Ok("2126-11-30"), "a typo of a century is enough");
    }

    #[test]
    fn test_parse_numbers() {
        assert_eq!(parse_numbers("1,3-4 1", 4), Ok(vec![1, 3, 4]));
        assert_eq!(parse_numbers(" 2 ", 4), Ok(vec![2]));
        for bad in ["0", "5", "x", "3-9", "-", "1-"] {
            assert!(parse_numbers(bad, 4).is_err(), "{}", bad);
        }
    }

    #[test]
    fn test_candidates_and_plan() {
        let shared = || sys::warn("public-port:db:80/tcp", "db is open").owned_by("docker");
        let entry = finding::parse_accepted("ssh:x11 warn 2026-12-01 - old tool");
        let run = review::ReviewRun {
            topics: vec![
                TopicReview::new("ssh", vec![sys::warn("x11", "X11 on"), sys::fail("root", "root"), sys::ok("fine")], &entry, today()),
                TopicReview::new("firewall", vec![shared()], &[], today()),
                TopicReview::new("docker", vec![sys::warn("public-port:db:80/tcp", "db is open"), sys::info("x")], &[], today()),
            ],
            ..Default::default()
        };
        let list = candidates(&run);
        let ids: Vec<(&str, bool)> = list.iter().map(|c| (c.id.as_str(), c.accepted.is_some())).collect();
        assert_eq!(ids, [("ssh:root", false), ("ssh:x11", true), ("docker:public-port:db:80/tcp", false)], "each once");
        assert_eq!(list[0].finding.level, Level::Fail);

        let plan = plain(&render_plan(&list[..1], "a reason", Some("2027-03-01")).join("\n"));
        assert!(plan.contains("✗ root [ssh:root]") && plan.contains("a reason"), "{}", plan);
        assert!(plan.contains("to the end of 2027-03-01, or until it gets worse"));
        assert!(plain(&render_plan(&list[..1], "", None).join("\n")).ends_with("until it gets worse"));
    }

    #[test]
    fn test_render_list() {
        let list = finding::parse_accepted("ssh:x11 warn 2026-12-01 2026-12-20 old tool\nssh:port warn 2026-12-01 -\n");
        let out = plain(&render_list(&list, today()));
        assert!(out.contains("2026-12-20 (over)") && out.contains("old tool") && out.contains("ssh:port"), "{}", out);
        assert!(plain(&render_list(&[], today())).ends_with("none"));
    }
}

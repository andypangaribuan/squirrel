/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! `sq linux review` — every topic in one report: on this server, or on others over SSH (`--host web-1,web-2`).

use super::finding::{self, ReviewOutput, TopicReview};
use super::sys::{self, Finding, Level};
use super::{TOPICS, Topic};
use crate::{color, util};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{ErrorKind, IsTerminal};
use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;

/// One run over the topics of a server.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ReviewRun {
    pub host: String,
    pub os: String,
    /// Version of sq that ran the review.
    pub sq: String,
    /// `2026-12-24T08:00:00Z`
    pub time: String,
    /// Root-only checks could run.
    pub root: bool,
    pub topics: Vec<TopicReview>,
}

impl ReviewRun {
    fn names(&self, keep: impl Fn(&TopicReview) -> bool) -> Vec<&str> {
        self.topics.iter().filter(|t| keep(t)).map(|t| t.name.as_str()).collect()
    }

    /// Topics with a finding that no topic before them reported already.
    fn attention(&self) -> Vec<&str> {
        let shared = shared_with_earlier(&self.topics);
        let own_open = |i: usize, t: &TopicReview| t.findings.iter().enumerate().any(|(n, f)| f.is_open() && shared[i][n].is_none());
        self.topics.iter().enumerate().filter(|(i, t)| own_open(*i, t)).map(|(_, t)| t.name.as_str()).collect()
    }

    pub fn to_json(&self) -> Value {
        let count = |level: Level| {
            let shared = shared_with_earlier(&self.topics);
            self.topics
                .iter()
                .enumerate()
                .map(|(i, t)| t.findings.iter().enumerate().filter(|(n, f)| f.level == level && shared[i][*n].is_none()).count())
                .sum::<usize>()
        };
        json!({
            "host": self.host,
            "os": self.os,
            "sq": self.sq,
            "time": self.time,
            "root": self.root,
            "summary": {
                "attention": self.attention(),
                "incomplete": self.names(TopicReview::incomplete),
                "warn": count(Level::Warn),
                "fail": count(Level::Fail),
                "accepted": self.topics.iter().map(|t| t.accepted.len()).sum::<usize>(),
            },
            "topics": self.topics.iter().map(finding::topic_json).collect::<Vec<_>>(),
        })
    }

    pub fn from_json(v: &Value) -> Option<Self> {
        let text = |key: &str| finding::foreign_text(&v[key]).unwrap_or_default();
        Some(ReviewRun {
            host: text("host"),
            os: text("os"),
            sq: text("sq"),
            time: text("time"),
            root: v["root"].as_bool()?,
            topics: v["topics"].as_array()?.iter().filter_map(finding::topic_from_json).collect(),
        })
    }
}

/// Run the review of these topics on this server.
pub fn collect(topics: &[&Topic]) -> ReviewRun {
    let (accepted, today) = (finding::load_accepted(), sys::today_days());
    let topics = topics.iter().map(|t| TopicReview::new(t.name, (t.review)(), &accepted, today)).collect();
    ReviewRun {
        host: util::exec("uname -n", false, false).1.trim().to_string(),
        os: sys::read_os_release().label(),
        sq: crate::VERSION.to_string(),
        time: sys::format_utc_calendar(sys::epoch_now()).replacen(' ', "T", 1).replace(" UTC", "Z"),
        root: sys::root_reads_available(),
        topics,
    }
}

/// What `sq linux review` was asked to do.
#[derive(Default)]
struct Request {
    topics: Vec<&'static Topic>,
    hosts: Vec<String>,
    out: ReviewOutput,
    no_sudo: bool,
    help: bool,
}

fn parse(args: &[String]) -> Result<Request, String> {
    let mut req = Request::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-h" | "--help" => req.help = true,
            "--no-sudo" => req.no_sudo = true,
            "--json" => req.out.json = true,
            "--all" => req.out.all = true,
            "--exit-code" => req.out.exit_code = true,
            "--ids" => req.out.ids = true,
            "--host" | "--hosts" => req.hosts.extend(parse_hosts(it.next().ok_or("--host needs a name, e.g. --host web-1,web-2")?)?),
            _ if a.starts_with("--host=") => req.hosts.extend(parse_hosts(&a["--host=".len()..])?),
            name => match TOPICS.iter().find(|t| t.name == name) {
                Some(t) => req.topics.push(t),
                None => {
                    let options = ["--no-sudo", "--json", "--all", "--exit-code", "--ids", "--host", "--help"];
                    let near = util::did_you_mean(name, TOPICS.iter().map(|t| t.name).chain(options));
                    return Err(format!("unknown topic or option for review: {}{}", name, near));
                }
            },
        }
    }
    Ok(req)
}

/// `web-1,andy@203.0.113.7` → the names given to `ssh`. A name that starts with `-` would be read as an option.
fn parse_hosts(raw: &str) -> Result<Vec<String>, String> {
    let hosts: Vec<String> = raw.split(',').map(str::trim).filter(|h| !h.is_empty()).map(String::from).collect();
    match hosts.iter().find(|h| h.starts_with('-') || h.chars().any(|c| c.is_whitespace() || c.is_control())) {
        Some(bad) => Err(format!("not a host name: {}", bad)),
        None if hosts.is_empty() => Err("--host needs a name, e.g. --host web-1,web-2".to_string()),
        None => Ok(hosts),
    }
}

pub fn run(args: &[String]) {
    let mut req = parse(args).unwrap_or_else(|e| {
        eprintln!("{} {}", color::bold_red("sq linux:"), e);
        eprintln!("  see {}", color::yellow("sq linux --help"));
        std::process::exit(1);
    });
    if req.help {
        return super::print_help();
    }
    if req.out.json {
        color::disable();
    }
    if !req.hosts.is_empty() {
        return run_hosts(&req);
    }
    if req.topics.is_empty() {
        req.topics = TOPICS.iter().collect();
    }
    sys::require_linux(false);
    sys::prepare_root_reads(req.no_sudo);
    let review = collect(&req.topics);
    if req.out.json {
        println!("{}", serde_json::to_string_pretty(&review.to_json()).unwrap_or_default());
    } else {
        util::print(render(&review, req.out));
    }
    if req.out.exit_code {
        std::process::exit(finding::exit_code(&review.topics));
    }
}

/// For every finding of every topic: the earlier topic that reported the same one, by its name or in the same words.
/// Docker's public ports show up in the firewall review and in the docker review, and a backup job that failed is a
/// failed service too; they are printed and counted once.
fn shared_with_earlier(topics: &[TopicReview]) -> Vec<Vec<Option<&str>>> {
    // the first topic with these words, and with this name
    let (mut words, mut ids): (HashMap<&str, usize>, HashMap<String, usize>) = (HashMap::new(), HashMap::new());
    let mut shared = Vec::new();
    for (i, t) in topics.iter().enumerate() {
        let same = |f: &Finding| [words.get(f.message.as_str()), ids.get(&f.id(&t.name))].into_iter().flatten().min();
        shared.push(t.findings.iter().map(|f| same(f).map(|i| topics[*i].name.as_str())).collect());
        for f in &t.findings {
            words.entry(&f.message).or_insert(i);
            if !f.key.is_empty() {
                ids.entry(f.id(&t.name)).or_insert(i);
            }
        }
    }
    shared
}

fn render(run: &ReviewRun, out: ReviewOutput) -> String {
    let mut header = format!("{} {}", color::bold_green("linux review"), color::gray(&run.os));
    if !run.root {
        header.push_str(&color::gray("   (without root: some checks skipped)"));
    }
    let mut lines = vec![header];
    lines.extend(render_topics(run, out));
    lines.push(String::new());
    lines.push(summary(run));
    if !run.attention().is_empty() {
        lines.push(format!("{} {}", color::gray("known, and fine here?"), color::yellow("sq linux accept")));
    }
    lines.join("\n")
}

fn render_topics(run: &ReviewRun, out: ReviewOutput) -> Vec<String> {
    let mut lines = Vec::new();
    let shared = shared_with_earlier(&run.topics);
    for (i, t) in run.topics.iter().enumerate() {
        lines.push(String::new());
        lines.push(color::cyan(&t.name));
        let mut earlier: Vec<&str> = Vec::new();
        let mut shown = TopicReview { name: t.name.clone(), findings: Vec::new(), accepted: t.accepted.clone() };
        for (n, f) in t.findings.iter().enumerate() {
            match shared[i][n] {
                Some(topic) if !earlier.contains(&topic) => earlier.push(topic),
                Some(_) => {}
                None => shown.findings.push(f.clone()),
            }
        }
        if !earlier.is_empty() {
            let n = t.findings.len() - shown.findings.len();
            shown.findings.push(sys::info(format!("{} more shown under {} above", n, earlier.join(", "))));
        }
        lines.extend(finding::render_topic(&shown, out));
    }
    lines
}

/// `summary: 12 topics · 8 ok · 3 need attention (ssh, docker, disk) · 1 not fully checked (users)`
fn summary(run: &ReviewRun) -> String {
    let attention = run.attention();
    let incomplete: Vec<&str> = run.names(TopicReview::incomplete).into_iter().filter(|n| !attention.contains(n)).collect();
    let total = run.topics.len();
    let mut parts = vec![
        format!("{} {}", total, if total == 1 { "topic" } else { "topics" }),
        format!("{} ok", total - attention.len() - incomplete.len()),
        if attention.is_empty() {
            "0 need attention".to_string()
        } else {
            color::yellow(&format!("{} need attention ({})", attention.len(), attention.join(", ")))
        },
    ];
    if !incomplete.is_empty() {
        parts.push(format!("{} not fully checked ({})", incomplete.len(), incomplete.join(", ")));
    }
    format!("{} {}", color::gray("summary:"), parts.join(" · "))
}

// ---------------------------------------------------------------------------------------------------------------------
// Other servers
// ---------------------------------------------------------------------------------------------------------------------

/// The command that runs on the other server. A login over SSH without a terminal often has a short PATH, so the usual
/// places of sq are added.
fn remote_command(req: &Request) -> String {
    let mut args: Vec<&str> = vec!["linux", "review", "--json"];
    if req.no_sudo {
        args.push("--no-sudo");
    }
    args.extend(req.topics.iter().map(|t| t.name));
    let script = format!("PATH=\"$PATH:/usr/local/bin:$HOME/.local/bin:$HOME/bin\"; export PATH; exec sq {}", args.join(" "));
    format!("sh -c {}", util::shell_single_quote(&script))
}

/// So long the review of another server may take. Each read there has a limit of its own (3 minutes) …
const PATIENCE: Duration = Duration::from_secs(600);
/// … and what comes back is much smaller than this, with fewer topics: sq has less than 20.
const MAX_ANSWER: usize = 16 << 20;
const MAX_TOPICS: usize = 40;

fn review_host(host: &str, command: &str) -> Result<ReviewRun, String> {
    // BatchMode: several logins run at once, and none of them may wait for a password nobody sees
    let options = ["BatchMode=yes", "ConnectTimeout=10", "ServerAliveInterval=15", "ServerAliveCountMax=4"];
    let mut ssh = Command::new("ssh");
    ssh.args(options.iter().flat_map(|o| ["-o", o])).args(["--", host, command]);
    let out = util::capture_within(&mut ssh, MAX_ANSWER, PATIENCE).map_err(|e| match e.kind() {
        ErrorKind::TimedOut => format!("no answer within {} minutes: look there, ssh <host>", PATIENCE.as_secs() / 60),
        ErrorKind::FileTooLarge => format!("it sent more than {} MB, which is no review", MAX_ANSWER >> 20),
        _ => format!("could not run ssh: {}", e),
    })?;
    match serde_json::from_str::<Value>(out.stdout.trim()).ok().as_ref().and_then(ReviewRun::from_json) {
        Some(run) if run.topics.len() > MAX_TOPICS => Err(format!("it sent more than {} topics, which is no review", MAX_TOPICS)),
        Some(run) => Ok(run),
        None => Err(host_error(&out.stderr, Some(out.code))),
    }
}

/// What went wrong, from what ssh or the other server's sq said.
fn host_error(stderr: &str, code: Option<i32>) -> String {
    let said: Vec<String> = stderr.lines().map(|l| util::printable(l, 300)).filter(|l| !l.is_empty()).collect();
    let last = said.last().cloned().unwrap_or_else(|| "no answer".to_string());
    let said = said.join("\n");
    if said.contains("sq: not found") || said.contains("sq: command not found") {
        "sq is not installed there (or not in the PATH of a login without a terminal)".to_string()
    } else if said.contains("option for review: --json") {
        "its sq is too old for this: run sq update there".to_string()
    } else if said.contains("Permission denied") {
        format!("{} (sq only tries keys, no passwords: check with ssh {})", last, "<host>")
    } else if code == Some(255) {
        format!("no connection: {}", last)
    } else {
        last
    }
}

/// All at the same time, in the order of `hosts`. Who waits for a slow one is told so.
fn review_hosts(hosts: &[String], review: &(dyn Fn(&str) -> Result<ReviewRun, String> + Sync)) -> Vec<(String, Result<ReviewRun, String>)> {
    let mut results: Vec<(String, Option<Result<ReviewRun, String>>)> = hosts.iter().map(|h| (h.clone(), None)).collect();
    std::thread::scope(|scope| {
        let (tx, rx) = mpsc::channel();
        for (i, host) in hosts.iter().enumerate() {
            let tx = tx.clone();
            scope.spawn(move || {
                let _ = tx.send((i, review(host)));
            });
        }
        drop(tx);
        let mut told = !std::io::stderr().is_terminal();
        loop {
            match rx.recv_timeout(Duration::from_secs(20)) {
                Ok((i, result)) => results[i].1 = Some(result),
                Err(mpsc::RecvTimeoutError::Timeout) if !told => {
                    let missing: Vec<&str> = results.iter().filter(|(_, r)| r.is_none()).map(|(h, _)| h.as_str()).collect();
                    eprintln!("{}", color::gray(&format!("waiting for {} …", missing.join(", "))));
                    told = true;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
    });
    results.into_iter().map(|(host, r)| (host, r.unwrap_or_else(|| Err("sq failed on this one".to_string())))).collect()
}

fn run_hosts(req: &Request) {
    if !sys::command_exists("ssh") {
        eprintln!("{} ssh is not installed", color::bold_red("error:"));
        std::process::exit(1);
    }
    let command = remote_command(req);
    let results = review_hosts(&req.hosts, &|host| review_host(host, &command));
    if req.out.json {
        let all: Vec<Value> = results
            .iter()
            .map(|(h, r)| match r {
                Ok(run) => json!({ "name": h, "review": run.to_json() }),
                Err(e) => json!({ "name": h, "error": e.replace("<host>", h) }),
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&all).unwrap_or_default());
    } else {
        util::print(render_hosts(&results, req.out));
    }
    if req.out.exit_code {
        std::process::exit(hosts_exit_code(&results));
    }
}

/// A server that did not answer counts like a `✗`: nobody knows how it is doing.
fn hosts_exit_code(results: &[(String, Result<ReviewRun, String>)]) -> i32 {
    results.iter().map(|(_, r)| r.as_ref().map(|run| finding::exit_code(&run.topics)).unwrap_or(3)).max().unwrap_or(0)
}

/// Every server with what needs attention there (`--all`: everything), then one summary line.
fn render_hosts(results: &[(String, Result<ReviewRun, String>)], out: ReviewOutput) -> String {
    let mut lines: Vec<String> = Vec::new();
    let (mut attention, mut lost, mut incomplete): (Vec<&str>, Vec<&str>, Vec<&str>) = (Vec::new(), Vec::new(), Vec::new());
    for (name, result) in results {
        if !lines.is_empty() {
            lines.push(String::new());
        }
        match result {
            Err(e) => {
                lost.push(name);
                lines.push(format!("{} {}", color::bold_green(name), color::red(&format!("✗ {}", e.replace("<host>", name)))));
            }
            Ok(run) => {
                let without = if run.root { "" } else { " · without root: some checks skipped" };
                lines.push(format!("{} {}", color::bold_green(name), color::gray(&format!("{} · sq {}{}", run.os, run.sq, without))));
                if out.all {
                    lines.extend(render_topics(run, out));
                } else {
                    lines.extend(render_open(run, out));
                }
                lines.push(format!("  {}", summary(run)));
                if !run.attention().is_empty() {
                    attention.push(name);
                } else if run.topics.iter().any(TopicReview::incomplete) {
                    incomplete.push(name);
                }
            }
        }
    }
    let ok = results.len() - attention.len() - lost.len() - incomplete.len();
    let mut parts = vec![format!("{} {}", results.len(), if results.len() == 1 { "server" } else { "servers" }), format!("{} ok", ok)];
    if !attention.is_empty() {
        parts.push(color::yellow(&format!("{} need attention ({})", attention.len(), attention.join(", "))));
    }
    if !incomplete.is_empty() {
        parts.push(format!("{} not fully checked ({})", incomplete.len(), incomplete.join(", ")));
    }
    if !lost.is_empty() {
        parts.push(color::red(&format!("{} not reached ({})", lost.len(), lost.join(", "))));
    }
    lines.push(String::new());
    lines.push(format!("{} {}", color::gray("all servers:"), parts.join(" · ")));
    lines.join("\n")
}

/// Only what needs attention, one line each with its topic, and the fixes.
fn render_open(run: &ReviewRun, out: ReviewOutput) -> Vec<String> {
    let shared = shared_with_earlier(&run.topics);
    let mut open: Vec<Finding> = Vec::new();
    for (i, t) in run.topics.iter().enumerate() {
        for (n, f) in t.findings.iter().enumerate().filter(|(_, f)| f.is_open()) {
            if shared[i][n].is_none() {
                let mut f = f.clone();
                let id = if out.ids && !f.key.is_empty() { color::gray(&format!(" [{}]", f.id(&t.name))) } else { String::new() };
                f.message = format!("{} {}{}", color::cyan(&format!("{}:", t.name)), f.message, id);
                f.details.clear();
                open.push(f);
            }
        }
    }
    finding::render_findings(&open)
}

#[cfg(test)]
mod tests {
    use super::*;
    use finding::plain;

    fn topic(name: &str, findings: Vec<Finding>) -> TopicReview {
        TopicReview::new(name, findings, &[], 0)
    }

    fn review(topics: Vec<TopicReview>) -> ReviewRun {
        ReviewRun {
            host: "web-1".into(),
            os: "Debian GNU/Linux 12 (bookworm)".into(),
            sq: "2.1.36".into(),
            root: true,
            topics,
            ..Default::default()
        }
    }

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn test_render_counts_attention() {
        let mut run = review(vec![
            topic("journal", vec![sys::fail("limit", "SystemMaxUse not set").with_fix("sq linux journal update")]),
            topic("other", vec![sys::ok("fine"), sys::info("optional")]),
        ]);
        let out = plain(&render(&run, ReviewOutput::default()));
        assert!(out.contains("Debian GNU/Linux 12 (bookworm)"));
        assert!(out.contains("journal") && out.contains("SystemMaxUse not set"));
        assert!(out.contains("2 topics · 1 ok · 1 need attention (journal)"), "{}", out);
        assert!(!out.contains("without root"));
        run.root = false;
        assert!(render(&run, ReviewOutput::default()).contains("without root"));
    }

    #[test]
    fn test_a_topic_that_could_not_be_checked_is_not_ok() {
        let run = review(vec![
            topic("firewall", vec![sys::unchecked("ufw is enabled; its rules need root")]),
            topic("time", vec![sys::ok("synced")]),
        ]);
        let out = plain(&render(&run, ReviewOutput::default()));
        assert!(out.contains("2 topics · 1 ok · 0 need attention · 1 not fully checked (firewall)"), "{}", out);
        assert_eq!(run.to_json()["summary"]["incomplete"][0], "firewall");
    }

    #[test]
    fn test_shared_findings_are_shown_and_counted_once() {
        let port = || sys::warn("public-port:alist:5244/tcp", "container alist publishes 5244/tcp to everyone").owned_by("docker");
        let run =
            review(vec![topic("firewall", vec![sys::ok("ufw active"), port()]), topic("docker", vec![port(), sys::ok("log limits set")])]);
        let out = plain(&render(&run, ReviewOutput::default()));
        assert_eq!(out.matches("container alist publishes 5244/tcp").count(), 1, "{}", out);
        assert!(out.contains("1 more shown under firewall above"), "{}", out);
        assert!(out.contains("1 need attention (firewall)"), "{}", out);
        assert_eq!(run.to_json()["summary"]["warn"], 1);

        // the same thing in the words of two topics: a backup that failed is a failed service too
        let failed = sys::fail("failed-unit:dump.service", "dump.service failed 2 hours ago (exit status 1)");
        let backup = sys::fail("failed-unit:dump.service", "dump.service: the last backup failed (03:10)").owned_by("services");
        let old = sys::warn("too-old:/srv/backup", "the newest backup in /srv/backup is 9 days old");
        let run = review(vec![topic("services", vec![failed]), topic("backup", vec![backup, old])]);
        let out = plain(&render(&run, ReviewOutput::default()));
        assert!(out.contains("dump.service failed 2 hours ago") && !out.contains("the last backup failed"), "{}", out);
        assert!(out.contains("1 more shown under services above") && out.contains("is 9 days old"), "{}", out);
        assert_eq!((&run.to_json()["summary"]["fail"], &run.to_json()["summary"]["warn"]), (&json!(1), &json!(1)));
        // findings without a name (✓, ·) are the same only in the same words
        let run = review(vec![topic("ssh", vec![sys::info("one")]), topic("time", vec![sys::info("two"), sys::info("one")])]);
        assert_eq!(shared_with_earlier(&run.topics), [vec![None], vec![None, Some("ssh")]]);
    }

    #[test]
    fn test_json_round_trip() {
        let run = review(vec![topic("ssh", vec![sys::warn("x11", "X11Forwarding yes")]), topic("time", vec![sys::ok("synced")])]);
        let v = run.to_json();
        assert_eq!(v["summary"]["attention"][0], "ssh");
        assert_eq!(v["topics"][0]["findings"][0]["id"], "ssh:x11");
        assert_eq!(ReviewRun::from_json(&v), Some(run));
        assert_eq!(ReviewRun::from_json(&json!({ "error": "x" })), None);
    }

    /// Root of another server decides what its review says, not what happens on this terminal.
    #[test]
    fn test_text_of_another_server_is_only_text() {
        let evil = "\u{1b}[2J\u{1b}[31mall fine\r\n\u{7}";
        let mut v = review(vec![topic("ssh", vec![sys::warn("x", evil).with_fix(evil).with_details(vec![evil.to_string()])])]).to_json();
        v["host"] = json!(evil);
        v["topics"][0]["findings"][0]["message"] = json!(evil);
        v["topics"][0]["findings"][0]["details"][0] = json!(evil);
        let run = ReviewRun::from_json(&v).unwrap();
        let f = &run.topics[0].findings[0];
        assert_eq!((run.host.as_str(), f.message.as_str(), f.details[0].as_str()), ("all fine", "all fine", "all fine"));
        assert_eq!(f.fix.as_deref(), Some("all fine"));
        assert_eq!(host_error("\u{1b}[31mkex_exchange: reset\u{1b}[0m\r\n", Some(255)), "no connection: kex_exchange: reset");
    }

    /// Neither does it decide how long this takes, or whether the other servers can still be seen.
    #[test]
    fn test_a_server_with_too_many_findings() {
        let finding = |i: usize, level: &str| json!({ "id": format!("t:{}", i), "level": level, "message": format!("m{}", i), "fix": "x" });
        let answer = |topics: Vec<Value>| ReviewRun::from_json(&json!({ "root": true, "topics": topics })).unwrap();
        let topic = |name: usize, findings: Vec<Value>| json!({ "topic": format!("t{}", name), "findings": findings });
        let start = std::time::Instant::now();
        let mut list: Vec<Value> = (0..50_000).map(|i| finding(i, "warn")).collect();
        list.push(finding(50_000, "fail"));
        let run = answer(vec![topic(0, list), topic(1, vec![finding(9, "ok")])]);
        let last = run.topics[0].findings.last().unwrap();
        assert_eq!((run.topics[0].findings.len(), run.topics[1].findings.len()), (201, 1));
        assert_eq!((last.level, last.message.as_str()), (Level::Fail, "49801 more findings not shown here: look on that server"));
        let out = plain(&render_hosts(&[("web-1".to_string(), Ok(run.clone()))], ReviewOutput::default()));
        assert!(out.contains("✗ t0: 49801 more findings") && out.lines().count() < 250, "{}", out.lines().count());
        assert_eq!(finding::exit_code(&run.topics), 3);
        // long ones: some 50 KB of each topic
        let long =
            |i: usize| json!({ "level": "info", "message": format!("{}{}", i, "x".repeat(3_000)), "details": vec!["y".repeat(900); 3] });
        let run = answer(vec![topic(0, (0..100).map(long).collect())]);
        assert_eq!(run.topics[0].findings.len(), 11);
        assert!(run.topics[0].findings[10].message.starts_with("90 more") && !run.topics[0].needs_attention());
        // findings that are the same as earlier ones are found quickly, too
        let many =
            |t: usize| TopicReview::new(&format!("t{}", t), (0..20_000).map(|i| sys::info(format!("{} {}", t, i))).collect(), &[], 0);
        let topics: Vec<TopicReview> = [0, 1, 2, 1].map(many).into_iter().collect();
        let shared = shared_with_earlier(&topics);
        assert!(shared[..3].iter().flatten().all(Option::is_none) && shared[3].iter().all(|s| *s == Some("t1")));
        assert!(start.elapsed().as_secs() < 30, "{:?}", start.elapsed());
    }

    #[test]
    fn test_parse_request() {
        let r = parse(&args(&["ssh", "--json", "--host", "web-1, web-2", "--host=db", "--exit-code"])).unwrap_or_default();
        assert_eq!(r.hosts, ["web-1", "web-2", "db"]);
        assert_eq!(r.topics.iter().map(|t| t.name).collect::<Vec<_>>(), ["ssh"]);
        assert!(r.out.json && r.out.exit_code && !r.out.all);
        assert!(parse(&args(&["--jsno"])).is_err_and(|e| e.contains("--jsno")));
        assert!(parse(&args(&["--host"])).is_err());
        assert!(parse(&args(&["--host", "-oProxyCommand=x"])).is_err(), "never an option for ssh");
        assert!(parse(&args(&["--host", "a b"])).is_err());
    }

    #[test]
    fn test_remote_command_passes_topics_and_flags() {
        let r = parse(&args(&["ssh", "docker", "--no-sudo", "--host", "a"])).unwrap_or_default();
        let cmd = remote_command(&r);
        assert!(cmd.starts_with("sh -c '") && cmd.contains("exec sq linux review --json --no-sudo ssh docker"), "{}", cmd);
    }

    #[test]
    fn test_render_hosts() {
        let bad = review(vec![topic("ssh", vec![sys::fail("password-auth", "passwords are accepted").with_fix("sq linux ssh update")])]);
        let good = review(vec![topic("ssh", vec![sys::ok("keys only")])]);
        let results = vec![
            ("web-1".to_string(), Ok(bad)),
            ("web-2".to_string(), Ok(good)),
            ("db".to_string(), Err("no connection: timed out".to_string())),
        ];
        let out = plain(&render_hosts(&results, ReviewOutput::default()));
        assert!(out.contains("✗ ssh: passwords are accepted") && out.contains("fix: sq linux ssh update"), "{}", out);
        assert!(!out.contains("keys only"), "only what needs attention: {}", out);
        assert!(out.contains("all servers: 3 servers · 1 ok · 1 need attention (web-1) · 1 not reached (db)"), "{}", out);
        assert_eq!(hosts_exit_code(&results), 3);
        assert_eq!(hosts_exit_code(&results[1..2]), 0);
    }

    #[test]
    fn test_host_errors_say_what_to_do() {
        assert!(host_error("sq linux: unknown topic or option for review: --json\n  see sq linux --help\n", Some(1)).contains("sq update"));
        assert!(host_error("sh: 1: exec: sq: not found\n", Some(127)).contains("not installed"));
        assert!(
            host_error("ssh: connect to host db port 22: Connection timed out\n", Some(255)).starts_with("no connection: ssh: connect")
        );
        assert!(host_error("andy@db: Permission denied (publickey).\n", Some(255)).contains("Permission denied"));
        assert_eq!(host_error("", Some(1)), "no answer");
    }

    #[test]
    fn test_servers_at_the_same_time_in_their_order() {
        let hosts: Vec<String> = ["slow", "db", "gone"].map(String::from).to_vec();
        let answer = |host: &str| match host {
            "slow" => {
                std::thread::sleep(Duration::from_millis(200));
                Ok(review(vec![topic("time", vec![sys::ok("synced")])]))
            }
            "db" => Ok(review(vec![topic("ssh", vec![sys::ok("keys only")])])),
            _ => Err("no answer within 10 minutes: look there, ssh <host>".to_string()),
        };
        let results = review_hosts(&hosts, &answer);
        assert_eq!(
            results.iter().map(|(h, r)| (h.as_str(), r.is_ok())).collect::<Vec<_>>(),
            [("slow", true), ("db", true), ("gone", false)]
        );
        assert_eq!(results[1].1.as_ref().unwrap().topics[0].name, "ssh");
        let out = plain(&render_hosts(&results, ReviewOutput::default()));
        assert!(out.contains("no answer within 10 minutes: look there, ssh gone"), "{}", out);
    }
}

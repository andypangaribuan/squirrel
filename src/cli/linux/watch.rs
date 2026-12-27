/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! `sq linux watch` — runs the review by itself and sends a message when something changes: a new finding, one that got
//! worse, one that is gone. Nothing is sent while nothing changes, and accepted findings (`sq linux accept`) stay quiet.
//!
//! A systemd timer (`sq-watch.timer`) starts `sq linux watch run` as root. What was told already is remembered in
//! `/var/lib/sq/watch/state.json`; where messages go is in `/etc/sq/watch.conf` (0600, it holds a token or a password).

use super::finding::{Finding, Level, TopicReview, plain, without_mark};
use super::history;
use super::notify::{self, CHANNELS, Channel, Message};
use super::sys::{self, ActionArgs, Perm, PromptSpec, ValueKind};
use super::{TOPICS, Topic, disk, intrusion, review};
use crate::util::fail;
use crate::{color, util};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const CMD: &str = "sq linux watch";
const CONFIG: &str = "/etc/sq/watch.conf";
const STATE_DIR: &str = "/var/lib/sq/watch";
const STATE: &str = "/var/lib/sq/watch/state.json";
/// Where it is kept while the disk takes nothing: in RAM, until the next restart.
const STATE_IN_RAM: &str = "/run/sq-watch.json";
pub const SERVICE: &str = "/etc/systemd/system/sq-watch.service";
pub const TIMER: &str = "/etc/systemd/system/sq-watch.timer";
const UPDATE: &str = "sq linux watch update";
const HOUR: i64 = 3_600;
const DAY: i64 = 24 * HOUR;
/// Who can get in: nothing here comes and goes by itself. A new account that is gone and there again was made again.
const DONE_BY_SOMEBODY: &[&str] = &["ssh", "users", "intrusion"];
/// The findings of `intrusion` about what is not as the baseline knows it: a key, an account, a sudo rule, a cron job.
const CHANGES: &[&str] = &["new-", "changed-", "many-new-"];
/// So many findings that nobody could be told about are kept when they are gone.
const MISSED_AT_MOST: usize = 500;
/// The token, webhook address or password, for a setup without questions.
const SECRET_ENV: &str = "SQ_WATCH_SECRET";

// ---------------------------------------------------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// What messages call this server.
    name: String,
    /// The admin's account: the review asks whether *this* account can still log in.
    user: String,
    /// `1h`
    every: String,
    /// Tell findings of this level and above.
    level: Level,
    channel: Channel,
    /// Called after every run that worked: a service behind it tells you when this server has gone quiet.
    heartbeat: String,
}

impl Config {
    fn every_secs(&self) -> i64 {
        sys::parse_timespan(&self.every).unwrap_or(3_600).max(60) as i64
    }
}

fn parse_config(content: &str) -> Result<Config, String> {
    let mut values: BTreeMap<&str, &str> = BTreeMap::new();
    for line in content.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let (key, value) =
            line.split_once('=').ok_or_else(|| format!("not a setting: {}", line.split_whitespace().next().unwrap_or("")))?;
        values.insert(key.trim(), value.trim());
    }
    let text = |key: &str| values.get(key).copied().unwrap_or_default().to_string();
    let needed = |key: &str| Some(text(key)).filter(|v| !v.is_empty()).ok_or_else(|| format!("{} is missing", key));
    let channel = match text("send").as_str() {
        "telegram" => Channel::Telegram { token: needed("telegram-token")?, chat: needed("telegram-chat")? },
        "slack" => Channel::Slack { url: needed("url")? },
        "discord" => Channel::Discord { url: needed("url")? },
        "ntfy" => Channel::Ntfy { url: needed("url")? },
        "webhook" => Channel::Webhook { url: needed("url")? },
        "mail" => Channel::Mail {
            server: needed("mail-server")?,
            user: text("mail-user"),
            password: text("mail-password"),
            from: needed("mail-from")?,
            to: needed("mail-to")?,
        },
        other => return Err(format!("send = {}: use one of {}", other, CHANNELS.join(", "))),
    };
    Ok(Config {
        name: needed("name")?,
        user: needed("user")?,
        every: sys::normalize_time_input(&needed("every")?)?,
        level: Level::from_name(&text("level")).filter(|l| *l >= Level::Warn).ok_or("level: use warn or fail")?,
        channel,
        heartbeat: text("heartbeat"),
    })
}

fn render_config(c: &Config) -> String {
    let mut out = format!(
        "# Written by `sq linux watch update`: where `sq linux watch` sends its messages.\n\
         # Holds a token, an address or a password: only root may read this file.\n\
         name = {}\nuser = {}\nevery = {}\nlevel = {}\nsend = {}\n",
        c.name,
        c.user,
        c.every,
        c.level.name(),
        c.channel.name()
    );
    let mut add = |key: &str, value: &str| {
        if !value.is_empty() {
            out.push_str(&format!("{} = {}\n", key, value));
        }
    };
    match &c.channel {
        Channel::Telegram { token, chat } => {
            add("telegram-token", token);
            add("telegram-chat", chat);
        }
        Channel::Slack { url } | Channel::Discord { url } | Channel::Ntfy { url } | Channel::Webhook { url } => add("url", url),
        Channel::Mail { server, user, password, from, to } => {
            add("mail-server", server);
            add("mail-user", user);
            add("mail-password", password);
            add("mail-from", from);
            add("mail-to", to);
        }
    }
    add("heartbeat", &c.heartbeat);
    out
}

/// `None`: not set up. An error when the file is there but can't be used.
fn load_config() -> Option<Result<Config, String>> {
    if !Path::new(CONFIG).exists() {
        return None;
    }
    let content = sys::read_file_maybe_root(CONFIG).ok_or_else(|| format!("{} can only be read as root", CONFIG));
    Some(content.and_then(|c| parse_config(&c).map_err(|e| format!("{}: {}", CONFIG, e))))
}

pub fn service_unit(program: &str) -> String {
    format!(
        "# Written by `sq linux watch update`\n\
         [Unit]\n\
         Description=sq: review this server and tell when something changes\n\
         After=network-online.target\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         ExecStart={program} linux watch run\n\
         Nice=10\n\
         IOSchedulingClass=idle\n\
         TimeoutStartSec=15min\n\
         # when the memory runs out, this ends first, not a service of this server\n\
         MemoryMax=50%\n\
         OOMScoreAdjust=500\n"
    )
}

pub fn timer_unit(every: &str) -> String {
    format!(
        "# Written by `sq linux watch update`\n\
         [Unit]\n\
         Description=sq: review this server every {every}\n\
         \n\
         [Timer]\n\
         OnBootSec=5min\n\
         OnUnitActiveSec={every}\n\
         AccuracySec=1min\n\
         \n\
         [Install]\n\
         WantedBy=timers.target\n"
    )
}

// ---------------------------------------------------------------------------------------------------------------------
// What was told already
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct State {
    /// By id (`topic:key`).
    findings: BTreeMap<String, Known>,
    /// When a ⚠ was last told as new: one that comes and goes by itself is told once a day.
    told_at: BTreeMap<String, i64>,
    /// When the run began that goes on now; 0 after its end. One that was killed leaves it there.
    started: i64,
    /// When it was told that a run did not finish: once a day, as long as none does.
    told_unfinished: i64,
    last_run: i64,
    last_message: i64,
    /// Why the last message did not go out; empty when it did.
    error: String,
    heartbeat_error: String,
    /// Topics that could not be checked in full in the last run.
    unchecked: Vec<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct Known {
    level: String,
    message: String,
    fix: Option<String>,
    /// When it was first and last seen.
    since: i64,
    last: i64,
    /// Since when it has this level.
    level_since: i64,
    /// How many runs in a row it was there, or was gone.
    seen: u32,
    missing: u32,
    /// The level that was told; empty: nobody knows about it yet.
    told: String,
    /// It was news, and no message about it went out yet: the worst it was in that time.
    untold: Option<Untold>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct Untold {
    level: String,
    message: String,
    since: i64,
    last: i64,
}

impl State {
    /// The last run never came to its end, and the server was not restarted since: something stopped it.
    fn unfinished(&self, booted: i64) -> bool {
        self.started > booted
    }
}

impl Known {
    fn level(&self) -> Level {
        Level::from_name(&self.level).unwrap_or(Level::Warn)
    }

    fn told(&self) -> Option<Level> {
        Level::from_name(&self.told)
    }

    /// What a message has to say about it now goes into one, or is kept for the next one that goes out.
    fn keep_for_message(&mut self) {
        let (level, before) = (self.level(), self.untold.take());
        self.untold = match before {
            Some(worse) if worse.level() > level => Some(worse),
            before => {
                let since = before.filter(|u| u.level() == level).map_or(self.level_since, |u| u.since);
                Some(Untold { level: self.level.clone(), message: self.message.clone(), since, last: self.last })
            }
        };
    }
}

impl Untold {
    fn level(&self) -> Level {
        Level::from_name(&self.level).unwrap_or(Level::Warn)
    }
}

/// The ids worth a message.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct News {
    first_run: bool,
    new: Vec<String>,
    worse: Vec<String>,
    gone: Vec<String>,
    /// They were news in an earlier run, whose message did not go out, and are gone or not as bad any more.
    missed: Vec<String>,
}

impl News {
    fn is_empty(&self) -> bool {
        [&self.new, &self.worse, &self.gone, &self.missed].iter().all(|list| list.is_empty())
    }
}

/// Somebody did this. Whoever wants to hide it takes it back soon, so nobody waits for the next run to see it again.
fn is_change(id: &str) -> bool {
    id.strip_prefix("intrusion:").is_some_and(|key| CHANGES.iter().any(|start| key.starts_with(start)))
}

/// Bring the state up to date with a review, and say what is news. `patient`: with runs an hour apart, a ⚠ has to be
/// there twice and a finding has to be gone twice before anybody hears of it, so something that comes and goes (memory
/// pressure, a service that is restarting) does not send a message each time; when it keeps doing that, it is told once
/// a day. What somebody did is told each time; a ✗, and a change of who or what gets in, at once. What was due stays due
/// until a message about it went out, also when it is gone or only a ⚠ by then.
fn step(state: &mut State, topics: &[TopicReview], min: Level, patient: bool, now: i64) -> News {
    let mut news = News { first_run: state.last_run == 0, ..Default::default() };
    state.told_at.retain(|_, at| now - *at < DAY);
    // a file that changed again has a new finding: it was seen before when the one about its last content was
    let versions: BTreeMap<String, u32> =
        state.findings.iter().filter(|(id, _)| without_mark(id) != *id).map(|(id, k)| (without_mark(id).to_string(), k.seen)).collect();
    let mut open: BTreeMap<String, &Finding> = BTreeMap::new();
    let mut place: BTreeMap<String, usize> = BTreeMap::new();
    let mut accepted: Vec<String> = Vec::new();
    for t in topics {
        for f in t.findings.iter().filter(|f| f.is_open() && !f.key.is_empty()) {
            let next = place.len();
            place.entry(f.id(&t.name)).or_insert(next);
            let same = open.entry(f.id(&t.name)).or_insert(f);
            if f.level > same.level {
                *same = f;
            }
        }
        accepted.extend(t.accepted.iter().map(|(f, _)| f.id(&t.name)));
    }

    for (id, f) in &open {
        if f.level < min {
            continue;
        }
        let seen = versions.get(without_mark(id)).copied().unwrap_or(0);
        let k = state.findings.entry(id.clone()).or_insert_with(|| Known { since: now, seen, ..Default::default() });
        if k.level != f.level.name() {
            k.level_since = now;
        }
        (k.level, k.message, k.fix) = (f.level.name().to_string(), plain(&f.message), f.fix.clone());
        k.seen = k.seen.saturating_add(1);
        (k.missing, k.last) = (0, now);
        let due = news.first_run || !patient || k.seen >= 2 || is_change(id);
        let again = state.told_at.contains_key(id) && !DONE_BY_SOMEBODY.contains(&id.split(':').next().unwrap_or_default());
        match k.told() {
            None if f.level == Level::Fail || k.untold.is_some() || due && !again => {
                k.keep_for_message();
                news.new.push(id.clone());
            }
            None => {}
            Some(told) if f.level > told => {
                k.keep_for_message();
                news.worse.push(id.clone());
            }
            // it got better: the next time it gets worse is news again
            Some(_) => k.told = f.level.name().to_string(),
        }
        if k.untold.as_ref().is_some_and(|u| u.level() > f.level) {
            news.missed.push(id.clone());
        }
    }

    // in the order of the review, which starts with who can get in: a long message is cut at its end
    for list in [&mut news.new, &mut news.worse] {
        list.sort_by_key(|id| place.get(id).copied());
    }

    let unsure = |id: &str| {
        let topic = id.split(':').next().unwrap_or_default();
        topics.iter().find(|t| t.name == topic).is_none_or(|t| t.findings.iter().any(|f| f.unchecked))
    };
    let mut still: BTreeMap<&str, Level> = BTreeMap::new();
    for (id, f) in &open {
        let level = still.entry(without_mark(id)).or_insert(f.level);
        *level = (*level).max(f.level);
    }
    state.findings.retain(|id, k| {
        if open.get(id).is_some_and(|f| f.level >= min) {
            return true;
        }
        let untold = k.untold.as_ref().map(Untold::level);
        // not gone: the finding about the new content has taken its place, which says as much
        let next = still.get(without_mark(id)).filter(|_| without_mark(id) != id);
        if next.is_some_and(|level| untold.is_none_or(|u| u <= *level)) {
            return false;
        }
        k.seen = 0;
        k.missing = k.missing.saturating_add(1);
        if untold.is_some_and(|level| level >= min) && !accepted.contains(id) {
            news.missed.push(id.clone());
            return news.missed.len() <= MISSED_AT_MOST;
        }
        // nobody heard of it, it was accepted since, or its level is not asked for any more
        if k.told().is_none_or(|told| told < min) || accepted.contains(id) {
            return false;
        }
        // a topic that could not be checked in full may just not have looked: wait longer before calling it gone
        let enough = match (unsure(id), patient) {
            (true, _) => 6,
            (false, true) => 2,
            (false, false) => 1,
        };
        if k.missing >= enough {
            news.gone.push(id.clone());
        }
        true
    });
    news.missed.truncate(MISSED_AT_MOST);
    state.last_run = now;
    state.unchecked = topics.iter().filter(|t| t.findings.iter().any(|f| f.unchecked)).map(|t| t.name.clone()).collect();
    news
}

/// The message went out: remember what it said.
fn mark_told(state: &mut State, news: &News, now: i64) {
    for id in news.new.iter().chain(&news.worse) {
        if let Some(k) = state.findings.get_mut(id) {
            (k.told, k.untold) = (k.level.clone(), None);
            state.told_at.insert(id.clone(), now);
        }
    }
    for id in &news.missed {
        state.told_at.insert(id.clone(), now);
        // one that is still there was only worse for a while
        if let Some(k) = state.findings.get_mut(id).filter(|k| k.missing == 0) {
            k.untold = None;
        } else {
            state.findings.remove(id);
        }
    }
    for id in &news.gone {
        state.findings.remove(id);
    }
    state.last_message = now;
    state.error.clear();
}

fn count(n: usize, one: &str) -> String {
    format!("{} {}{}", n, one, if n == 1 { "" } else { "s" })
}

fn message(name: &str, state: &State, news: &News) -> Message {
    let topic = |id: &str| id.split(':').next().unwrap_or_default().to_string();
    let mark = |level: Level| if level == Level::Fail { "✗" } else { "⚠" };
    let known = |ids: &[String]| ids.iter().filter_map(|id| state.findings.get_key_value(id)).collect::<Vec<(&String, &Known)>>();
    let missed: Vec<(&String, &Known, &Untold)> =
        known(&news.missed).into_iter().filter_map(|(id, k)| Some((id, k, k.untold.as_ref()?))).collect();
    let mut told: Vec<(Level, String)> = Vec::new();
    for (id, k) in known(&news.new).into_iter().chain(known(&news.worse)) {
        let was = if news.worse.contains(id) { " (was ⚠)" } else { "" };
        let fix = k.fix.as_ref().map(|fix| format!("\n    fix: {}", fix)).unwrap_or_default();
        told.push((k.level(), format!("{} {}: {}{}{}", mark(k.level()), topic(id), k.message, was, fix)));
    }
    for (id, k, u) in &missed {
        let seen = match (sys::local_time(u.since), sys::local_time(u.last)) {
            (first, last) if first == last => first,
            (first, last) => format!("from {} to {}", first, last),
        };
        let now = if k.missing == 0 { format!("only {} now", mark(k.level())) } else { "not in this run".to_string() };
        let line = format!("{} {}: {}\n    seen {}, {}", mark(u.level()), topic(id), u.message, seen, now);
        told.push((u.level(), format!("{}; the message about it could not be sent then", line)));
    }
    let urgent = told.iter().any(|(level, _)| *level == Level::Fail);
    // the worst first: a list that is too long is cut
    told.sort_by_key(|(level, _)| std::cmp::Reverse(*level));
    let mut lines: Vec<String> = told.into_iter().map(|(_, line)| line).collect();
    for id in &news.gone {
        lines.extend(state.findings.get(id).map(|k| format!("✓ gone: {}: {}", topic(id), k.message)));
    }
    let is_listed = |id: &String, k: &Known| {
        // (one that was only worse for a while is still there)
        news.gone.contains(id) || news.worse.contains(id) || (k.missing > 0 && news.missed.contains(id))
    };
    let still = state.findings.iter().filter(|(id, k)| k.told().is_some() && !is_listed(id, k)).count();
    if still > 0 {
        lines.push(format!("\nstill open: {} from before", still));
    }
    lines.push(format!("{}details: sq linux review", if still > 0 { "" } else { "\n" }));

    let mut what: Vec<String> = Vec::new();
    if !news.new.is_empty() {
        what.push(count(news.new.len(), if news.first_run { "finding" } else { "new finding" }));
    }
    if !news.worse.is_empty() {
        what.push(format!("{} got worse", news.worse.len()));
    }
    if !news.gone.is_empty() {
        what.push(format!("{} gone", news.gone.len()));
    }
    let better = missed.iter().filter(|(_, k, _)| k.missing == 0).count();
    if better > 0 {
        what.push(format!("{} {} worse for a while", better, if better == 1 { "was" } else { "were" }));
    }
    if missed.len() > better {
        what.push(format!("{} came and went", missed.len() - better));
    }
    let item = |(id, k): (&String, &Known)| json!({ "id": id, "level": k.level, "message": k.message, "fix": k.fix, "since": k.since, "last": k.last });
    // the worst first here too: a list that is too long is cut
    let list = |ids: &[String]| {
        let mut list = known(ids);
        list.sort_by_key(|(_, k)| std::cmp::Reverse(k.level()));
        list.into_iter().map(item).collect::<Vec<Value>>()
    };
    let mut untold: Vec<Value> = Vec::new();
    for level in [Level::Fail, Level::Warn] {
        let of_level = missed.iter().filter(|(.., u)| u.level() == level);
        untold.extend(
            of_level.map(|(id, _, u)| json!({ "id": id, "level": u.level, "message": u.message, "since": u.since, "last": u.last })),
        );
    }
    Message {
        title: format!("{}: {}", name, what.join(", ")),
        text: lines.join("\n"),
        urgent,
        data: json!({
            "host": name,
            "sq": crate::VERSION,
            "new": list(&news.new),
            "worse": list(&news.worse),
            "gone": list(&news.gone),
            "missed": untold,
            "still_open": still,
        }),
    }
}

fn load_state() -> State {
    let read = |path: &str| sys::read_file_maybe_root(path).and_then(|c| serde_json::from_str(&c).ok());
    // the one in RAM goes as soon as the disk takes the other one again
    read(STATE_IN_RAM).or_else(|| read(STATE)).unwrap_or_default()
}

/// Written by root only; a new file takes the place of the old one in one step. Without what was told already, every run
/// would tell it again: a full or broken disk is the moment when that must not happen.
fn save_state(state: &State) -> Result<(), String> {
    let text = serde_json::to_string_pretty(state).map_err(|e| e.to_string())? + "\n";
    sys::exec_capture(&format!("mkdir -p {d} && chmod 0700 {d}", d = STATE_DIR));
    if let Err(e) = sys::write_state_file(STATE, &text) {
        eprintln!("<4>{}: kept in {} until the next restart", e, STATE_IN_RAM);
        return sys::write_state_file(STATE_IN_RAM, &text);
    }
    let _ = std::fs::remove_file(STATE_IN_RAM);
    Ok(())
}

/// When this system was started: a container has its own time for that, the one of its first process.
fn booted_at() -> i64 {
    let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
    // the 22nd field, in 1/100 seconds after the start of the machine; the name in brackets can hold spaces
    let first = read("/proc/1/stat").rsplit(')').next().and_then(|rest| rest.split_whitespace().nth(19)?.parse::<i64>().ok());
    sys::parse_btime(&read("/proc/stat")).unwrap_or(0) + first.unwrap_or(0) / 100
}

// ---------------------------------------------------------------------------------------------------------------------
// One run
// ---------------------------------------------------------------------------------------------------------------------

/// `sq linux watch run`, started by the timer.
fn run_once() {
    if !sys::is_root() {
        fail("this is run by sq-watch.timer, as root. To run it now: sudo systemctl start sq-watch");
    }
    let config = match load_config() {
        Some(Ok(config)) => config,
        Some(Err(e)) => fail(&e),
        None => fail(&format!("not set up: {}", UPDATE)),
    };
    sys::set_login_user(&config.user);
    // before the review: it says when a disk will be full
    if let Err(e) = disk::record_usage() {
        eprintln!("<4>how full the disks are was not noted: {}", e);
    }
    let mut state = load_state();
    // a run that was killed can't say so itself: this one does, before it looks at what may have stopped that one
    let now = sys::epoch_now() as i64;
    if state.unfinished(booted_at()) && now - state.told_unfinished >= DAY {
        eprintln!("<4>the last run did not finish");
        match config.channel.send(&unfinished_message(&config.name, state.started)) {
            Ok(()) => (state.told_unfinished, state.last_message) = (now, now),
            Err(e) => eprintln!("<3>not told: {}", e),
        }
    }
    state.started = now;
    if let Err(e) = save_state(&state) {
        eprintln!("<4>{}", e);
    }
    let topics: Vec<&Topic> = TOPICS.iter().filter(|t| t.name != "watch").collect();
    let run = review::collect(&topics);
    let now = sys::epoch_now() as i64;
    let news = step(&mut state, &run.topics, config.level, config.every_secs() < 6 * HOUR, now);
    let open = state.findings.values().filter(|k| k.missing == 0).count();
    println!("{} need attention, {} new, {} worse, {} gone", open, news.new.len(), news.worse.len(), news.gone.len());
    let sent = if news.is_empty() { Ok(()) } else { config.channel.send(&message(&config.name, &state, &news)) };
    match &sent {
        Ok(()) if news.is_empty() => state.error.clear(),
        Ok(()) => {
            mark_told(&mut state, &news, now);
            println!("told {}", config.channel.name());
        }
        // the next run tries again: nothing was marked as told
        Err(e) => {
            eprintln!("<3>not told: {}", e);
            state.error = e.clone();
        }
    }
    state.heartbeat_error.clear();
    (state.started, state.told_unfinished) = (0, 0);
    if let Err(e) = save_state(&state) {
        fail(&e);
    }
    // no heartbeat when the message did not go out, or nothing could be noted: then the service behind it tells you
    if !config.heartbeat.is_empty()
        && sent.is_ok()
        && let Err(e) = notify::ping(&config.heartbeat)
    {
        eprintln!("<3>{}", e);
        state.heartbeat_error = e;
        if let Err(e) = save_state(&state) {
            fail(&e);
        }
    }
}

/// The last run began and did not come to its end.
fn unfinished_message(name: &str, started: i64) -> Message {
    let began = sys::local_time(started);
    Message {
        title: format!("{}: the last check did not finish", name),
        text: format!(
            "⚠ watch: the check that began {} did not come to its end: it was stopped, took longer than 15 minutes or ran out of memory. \
             What it would have found is not known. The next one runs now. As long as none gets to its end, this is told once a day.\n    \
             look at it: journalctl -u sq-watch",
            began
        ),
        urgent: true,
        data: json!({ "host": name, "sq": crate::VERSION, "unfinished": began }),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The program that root runs
// ---------------------------------------------------------------------------------------------------------------------

/// Owner, group and mode of a path.
type Stat<'a> = &'a dyn Fn(&Path) -> Option<(u32, u32, u32)>;

/// Who besides root could change this file or a folder above it: (path, who). The timer runs it as root, so whoever can
/// swap it is root too.
fn others_who_can_change(program: &Path, stat: Stat) -> Vec<(PathBuf, String)> {
    let (passwd, groups) = (sys::read_passwd(), sys::read_group());
    let user = |uid: u32| passwd.iter().find(|p| p.uid == uid).map(|p| p.name.clone()).unwrap_or_else(|| format!("uid {}", uid));
    let mut found = Vec::new();
    for path in program.ancestors() {
        let Some((uid, gid, mode)) = stat(path) else { continue };
        let members = || {
            let group = groups.iter().find(|g| g.gid == gid);
            group.map(|g| g.all_members(&passwd)).unwrap_or_default().into_iter().filter(|m| m != "root").collect::<Vec<_>>()
        };
        let who = if uid != 0 {
            user(uid)
        } else if mode & 0o002 != 0 {
            "everybody".to_string()
        } else if mode & 0o020 != 0 && !members().is_empty() {
            members().join(", ")
        } else {
            continue;
        };
        found.push((path.to_path_buf(), who));
    }
    found
}

fn stat(path: &Path) -> Option<(u32, u32, u32)> {
    std::fs::metadata(path).ok().map(|m| (m.uid(), m.gid(), m.mode()))
}

/// The program named in the service, when there is one.
fn installed_program() -> Option<PathBuf> {
    let unit = std::fs::read_to_string(SERVICE).ok()?;
    let line = unit.lines().find_map(|l| l.strip_prefix("ExecStart="))?;
    Some(PathBuf::from(line.split_whitespace().next()?))
}

// ---------------------------------------------------------------------------------------------------------------------
// Show & review
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct WatchState {
    config: Option<Result<Config, String>>,
    timer_active: bool,
    /// A run goes on right now.
    running: bool,
    booted: i64,
    program: Option<PathBuf>,
    changeable: Vec<(PathBuf, String)>,
    /// `None`: it can't be read.
    state: Option<State>,
    now: i64,
}

fn load_watch() -> WatchState {
    let program = installed_program();
    let changeable = program.as_deref().map(|p| others_who_can_change(p, &stat)).unwrap_or_default();
    WatchState {
        config: load_config(),
        timer_active: sys::unit_active("sq-watch.timer"),
        running: util::exec("systemctl show -p ActiveState --value sq-watch.service 2>/dev/null", false, false).1.trim() == "activating",
        booted: booted_at(),
        changeable,
        program,
        state: sys::root_reads_available().then(load_state),
        now: sys::epoch_now() as i64,
    }
}

fn review_watch(s: &WatchState) -> Vec<Finding> {
    let config = match &s.config {
        None => return vec![sys::info(format!("nobody is told when something changes here: {} sends a message", UPDATE))],
        Some(Err(e)) if e.contains("only be read as root") => return vec![sys::unchecked(format!("watch: {} (run without --no-sudo)", e))],
        Some(Err(e)) => return vec![sys::warn("config", e.clone()).with_fix(UPDATE)],
        Some(Ok(config)) => config,
    };
    let mut f = Vec::new();
    match &s.program {
        None => f.push(sys::warn("no-service", format!("{} is missing: nothing is watched", SERVICE)).with_fix(UPDATE)),
        Some(p) if !p.exists() => {
            f.push(sys::warn("no-program", format!("{} is gone: the timer has nothing to start", p.display())).with_fix(UPDATE));
        }
        Some(p) => {
            for (path, who) in &s.changeable {
                let msg = format!("{} can change {}, which root runs every {}: that makes them root", who, path.display(), config.every);
                f.push(sys::fail(format!("program:{}", path.display()), msg).with_fix(&owner_fix(p, path)));
            }
        }
    }
    if !s.timer_active {
        f.push(
            sys::warn("off", "sq-watch.timer is not running: nothing is watched")
                .with_fix(&sys::sudo("systemctl enable --now sq-watch.timer")),
        );
    }
    let Some(state) = &s.state else {
        f.push(sys::unchecked("when it last ran can only be read as root (run without --no-sudo)"));
        return f;
    };
    let age = s.now - state.last_run;
    let last = if state.last_run == 0 { "never ran".to_string() } else { format!("last run {}", sys::ago(age)) };
    if s.timer_active && state.last_run > 0 && age > 3 * config.every_secs() + HOUR {
        f.push(
            sys::warn("stale", format!("the watch should run every {}, but the {}", config.every, last)).with_fix("journalctl -u sq-watch"),
        );
    }
    if state.unfinished(s.booted) && !s.running {
        let began = sys::ago(s.now - state.started);
        let text = format!("the run that began {} did not finish: it was stopped, took longer than 15 minutes or ran out of memory", began);
        f.push(sys::warn("unfinished", text).with_fix("journalctl -u sq-watch"));
    }
    if !state.error.is_empty() {
        f.push(sys::warn("not-told", format!("the last message did not go out: {}", state.error)).with_fix("sq linux watch test"));
    }
    if !state.heartbeat_error.is_empty() {
        f.push(sys::warn("heartbeat", state.heartbeat_error.clone()));
    }
    if f.is_empty() {
        f.push(sys::ok(format!("changes are told by {}, checked every {} ({})", config.channel.name(), config.every, last)));
    }
    f
}

/// A folder that belongs to the system, whoever owns it now: `/usr/local/bin`. A home folder does not.
fn is_of_system(folder: &Path) -> bool {
    ["/", "/usr", "/opt"].iter().any(|f| folder == Path::new(f)) || folder.starts_with("/usr/local")
}

/// Give the file or the folder of the system back to root. Somebody's own folder is not made for this: sq goes elsewhere.
fn owner_fix(program: &Path, path: &Path) -> String {
    if path == program || is_of_system(path) {
        let p = util::shell_word(&path.to_string_lossy());
        format!("{} && {}", sys::sudo(&format!("chown root:root {}", p)), sys::sudo(&format!("chmod go-w {}", p)))
    } else {
        let copy = sys::sudo("install -o root -g root -m 755 $(command -v sq) /usr/local/bin/sq");
        format!("{} && /usr/local/bin/sq linux watch update", copy)
    }
}

fn render_show(s: &WatchState) -> String {
    let mut lines = vec![color::bold_green("watch")];
    let config = match &s.config {
        None => {
            lines.push(sys::row("", color::gray(&format!("not set up: {} sends you a message when something changes", UPDATE))));
            return lines.join("\n");
        }
        Some(Err(e)) => {
            lines.push(sys::row("", color::yellow(e)));
            return lines.join("\n");
        }
        Some(Ok(config)) => config,
    };
    lines[0] = format!("{} {}", color::bold_green("watch"), color::gray(&config.name));
    let levels = if config.level == Level::Fail { "✗" } else { "⚠ and ✗" };
    lines.push(sys::row("tells", config.channel.label()));
    lines.push(sys::row("about", format!("new, worse and gone findings ({})", levels)));
    let off = if s.timer_active { String::new() } else { color::red("   the timer is not running") };
    lines.push(sys::row("checks", format!("every {} as root, for {}{}", config.every, config.user, off)));
    if !config.heartbeat.is_empty() {
        lines.push(sys::row("heartbeat", notify::mask_url(&config.heartbeat)));
    }
    let Some(state) = &s.state else {
        lines.push(sys::row("last run", color::yellow("can only be read as root")));
        return lines.join("\n");
    };
    let ago = |at: i64| if at == 0 { "never".to_string() } else { sys::ago(s.now - at) };
    let unfinished = if state.unfinished(s.booted) && !s.running { color::red("   the last one did not finish") } else { String::new() };
    lines.push(sys::row("last run", format!("{}{}", ago(state.last_run), unfinished)));
    lines.push(sys::row("last message", ago(state.last_message)));
    for e in [&state.error, &state.heartbeat_error].into_iter().filter(|e| !e.is_empty()) {
        lines.push(sys::row("problem", color::red(e)));
    }
    if !state.unchecked.is_empty() {
        lines.push(sys::row("not fully checked", state.unchecked.join(", ")));
    }
    lines.push(String::new());
    if state.findings.is_empty() {
        lines.push(format!("  {} nothing needs attention", color::green("✓")));
    }
    let mut open: Vec<(&String, &Known)> = state.findings.iter().collect();
    open.sort_by_key(|(id, k)| (std::cmp::Reverse(k.level()), (*id).clone()));
    for (id, k) in open {
        let note = match (k.missing > 0, k.told.is_empty() || k.untold.is_some()) {
            (true, true) => "gone in the last run, not told yet",
            (true, false) => "gone in the last run",
            (false, true) => "not told yet",
            (false, false) => "",
        };
        let since = format!("since {}{}{}", sys::ago(s.now - k.since).replace(" ago", ""), if note.is_empty() { "" } else { ", " }, note);
        lines.push(format!(
            "  {} {} {} {}",
            k.level().mark(),
            color::cyan(id.split(':').next().unwrap_or("")),
            k.message,
            color::gray(&format!("({})", since))
        ));
    }
    lines.join("\n")
}

/// Review entry used by `sq linux review` (all topics).
pub fn collect_review() -> Vec<Finding> {
    let watch = load_watch();
    // nothing to suggest where there is no systemd (a container)
    if watch.config.is_none() && !systemd_is_running() { Vec::new() } else { review_watch(&watch) }
}

fn systemd_is_running() -> bool {
    Path::new("/run/systemd/system").exists()
}

// ---------------------------------------------------------------------------------------------------------------------
// Set up
// ---------------------------------------------------------------------------------------------------------------------

/// Text for one line of the config file.
fn check_text(raw: &str) -> Result<String, String> {
    let text = raw.trim();
    if text.is_empty() || text.chars().any(char::is_control) || text.chars().count() > 60 {
        return Err("use up to 60 characters".to_string());
    }
    Ok(text.to_string())
}

fn check_chat(raw: &str) -> Result<String, String> {
    let chat = raw.trim();
    let number = chat.strip_prefix('-').unwrap_or(chat);
    let ok = !number.is_empty() && number.chars().all(|c| c.is_ascii_digit())
        || chat.strip_prefix('@').is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'));
    if ok { Ok(chat.to_string()) } else { Err("a chat is a number like 12345 or -100123, or @channel".to_string()) }
}

fn check_token(raw: &str) -> Result<String, String> {
    let token = raw.trim();
    let parts = token.split_once(':');
    let ok = parts.is_some_and(|(id, key)| {
        !id.is_empty()
            && id.chars().all(|c| c.is_ascii_digit())
            && key.len() >= 20
            && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    });
    if ok { Ok(token.to_string()) } else { Err("that is not a bot token: it looks like 123456789:AbCd…".to_string()) }
}

/// 5 minutes to a week.
fn check_every(raw: &str) -> Result<String, String> {
    let every = sys::normalize_time_input(raw)?;
    match sys::parse_timespan(&every) {
        Some(secs) if (300..=7 * 86_400).contains(&secs) => Ok(every),
        _ => Err("use 5min to 7d, e.g. 1h, 6h, 1d".to_string()),
    }
}

fn check_optional_url(raw: &str) -> Result<String, String> {
    if raw.trim() == "-" { Ok("-".to_string()) } else { notify::check_url(raw) }
}

/// A secret: from the environment, or typed without showing it. Enter keeps the one that is set.
fn ask_secret(
    opts: &ActionArgs,
    what: &str,
    about: &[&str],
    current: Option<&str>,
    check: fn(&str) -> Result<String, String>,
) -> Option<String> {
    if let Ok(secret) = std::env::var(SECRET_ENV)
        && !secret.is_empty()
    {
        return Some(check(&secret).unwrap_or_else(|e| fail(&format!("{}: {}", SECRET_ENV, e))));
    }
    if opts.yes || !sys::stdin_is_terminal() {
        return Some(
            current.map(String::from).unwrap_or_else(|| fail(&format!("put the {} in the environment variable {}", what, SECRET_ENV))),
        );
    }
    println!("\n{}{}", color::cyan(&sys::question_number("secret")), color::cyan(what));
    about.iter().for_each(|line| println!("    {}", line));
    let keep = if current.is_some() { " [keep the one that is set]" } else { "" };
    sys::stop_root_shell();
    loop {
        let typed = rpassword::prompt_password(format!("  {} (not shown){}: ", what, keep)).ok()?;
        match (typed.trim(), current) {
            ("", Some(current)) => return Some(current.to_string()),
            (typed, _) => match check(typed) {
                Ok(secret) => return Some(secret),
                Err(e) => println!("  {}", color::red(&e)),
            },
        }
    }
}

/// Which chat a Telegram bot writes to: the ones that wrote to it are offered.
fn ask_chat(opts: &ActionArgs, token: &str, current: Option<&str>) -> Option<String> {
    let mut known = Vec::new();
    if opts.value("--chat").is_none() && !opts.yes && sys::stdin_is_terminal() {
        loop {
            match notify::telegram_chats(token) {
                Ok(chats) => known = chats,
                Err(e) => {
                    println!("  {}", color::red(&e));
                    break;
                }
            }
            if !known.is_empty() || current.is_some() {
                break;
            }
            println!("  {}", color::yellow("nobody wrote to this bot yet: open it in Telegram and send it any message"));
            let line = sys::ask_line("  Enter when that is done (or a chat number): ")?;
            if let Ok(chat) = check_chat(&line) {
                return Some(chat);
            }
        }
        for (id, name) in &known {
            println!("  {} {}", id, color::gray(name));
        }
    }
    sys::resolve_value(
        opts,
        &PromptSpec {
            flag: "--chat",
            label: "chat",
            about: "the chat, group or channel the bot writes to",
            hint: "12345 (a person), -100123 (a group), @channel",
            default: current.map(String::from).or_else(|| known.first().map(|(id, _)| id.clone())).unwrap_or_default(),
            now: current.unwrap_or_default().to_string(),
            kind: ValueKind::Checked(check_chat),
            ..Default::default()
        },
    )
}

fn ask_channel(opts: &ActionArgs, now: Option<&Channel>) -> Option<Channel> {
    let kind = sys::resolve_value(
        opts,
        &PromptSpec {
            flag: "--send",
            label: "where messages go",
            about: "what sq uses to reach you. The messages name this server and what is wrong with it, so use a place only you read",
            hint: "telegram (a bot), slack / discord (an incoming webhook), ntfy (push to a phone), webhook (JSON to any address), mail",
            default: now.map_or("telegram", Channel::name).to_string(),
            now: now.map_or("not set", Channel::name).to_string(),
            kind: ValueKind::Choice(CHANNELS),
            advice: "the one you look at every day",
            ..Default::default()
        },
    )?;
    // what is set now is offered again, unless the channel changes
    let now = now.filter(|c| c.name() == kind);
    let url_now = now.and_then(|c| match c {
        Channel::Slack { url } | Channel::Discord { url } | Channel::Ntfy { url } | Channel::Webhook { url } => Some(url.as_str()),
        _ => None,
    });
    Some(match kind.as_str() {
        "telegram" => {
            let (token_now, chat_now) = match now {
                Some(Channel::Telegram { token, chat }) => (Some(token.as_str()), Some(chat.as_str())),
                _ => (None, None),
            };
            let about = [
                "In Telegram, write /newbot to @BotFather: it gives you the token of a new bot.",
                "Then open the new bot and send it any message.",
            ];
            let token = ask_secret(opts, "bot token", &about, token_now, check_token)?;
            let chat = ask_chat(opts, &token, chat_now)?;
            Channel::Telegram { token, chat }
        }
        "slack" => {
            let about =
                ["Slack: Apps → Incoming WebHooks → Add to a channel. It gives you an address like https://hooks.slack.com/services/…"];
            Channel::Slack { url: ask_secret(opts, "webhook address", &about, url_now, notify::check_url)? }
        }
        "discord" => {
            let about = ["Discord: the channel's settings → Integrations → Webhooks → New Webhook → Copy Webhook URL."];
            Channel::Discord { url: ask_secret(opts, "webhook address", &about, url_now, notify::check_url)? }
        }
        "webhook" => {
            let about = ["Gets a POST with JSON: title, text, host, new, worse and gone findings."];
            Channel::Webhook { url: ask_secret(opts, "webhook address", &about, url_now, notify::check_url)? }
        }
        "ntfy" => {
            let about = [
                "https://ntfy.sh/<topic>, or a server of your own. Install the ntfy app and subscribe to the same topic.",
                "On ntfy.sh everybody who knows the topic can read it: use a long random name.",
                "With a login: https://user:password@<server>/<topic>, or https://:tk_…@<server>/<topic> for an access token.",
            ];
            Channel::Ntfy { url: ask_secret(opts, "ntfy address", &about, url_now, notify::check_url)? }
        }
        _ => ask_mail(opts, now)?,
    })
}

fn ask_mail(opts: &ActionArgs, now: Option<&Channel>) -> Option<Channel> {
    let blank =
        Channel::Mail { server: String::new(), user: String::new(), password: String::new(), from: String::new(), to: String::new() };
    let Channel::Mail { server, user, password, from, to } = now.unwrap_or(&blank) else { return None };
    let ask = |flag: &'static str, label: &'static str, about: &'static str, hint: &'static str, now: &str, default: String, check| {
        let now = now.to_string();
        let spec = PromptSpec { flag, label, about, hint, default, now, kind: ValueKind::Checked(check), ..Default::default() };
        sys::resolve_value(opts, &spec)
    };
    let keep = |now: &str, other: &str| if now.is_empty() { other.to_string() } else { now.to_string() };
    let about = "the server that takes your mail; `local` uses the sendmail program of this server";
    let hint = "smtps://smtp.example.com:465, smtp://smtp.example.com:587, local (hosts often block port 25)";
    let local = if sys::command_exists("sendmail") { "local" } else { "" };
    let server = ask("--mail-server", "mail server", about, hint, server, keep(server, local), notify::check_mail_server)?;
    let to = ask(
        "--mail-to",
        "send to",
        "who gets the messages (several with commas)",
        "andy@example.com",
        to,
        to.clone(),
        notify::check_mail_address,
    )?;
    let from = ask(
        "--mail-from",
        "sender",
        "the sender; most servers want the address of the login",
        "sq@example.com",
        from,
        keep(from, &to),
        notify::check_mail_address,
    )?;
    let (mut user, mut password) = (user.clone(), password.clone());
    if server != "local" {
        let default = keep(&user, &from);
        user =
            ask("--mail-user", "login name", "the login at the mail server (- for none)", "andy@example.com", &user, default, check_text)?;
        if user == "-" {
            (user, password) = (String::new(), String::new());
        } else {
            let about = ["Use an app password when the provider has them (Google, Fastmail, …), never the one of your account."];
            let current = Some(password.as_str()).filter(|p| !p.is_empty());
            password = ask_secret(opts, "password", &about, current, check_password)?;
        }
    }
    Some(Channel::Mail { server, user, password, from, to })
}

fn check_password(raw: &str) -> Result<String, String> {
    match raw.trim() {
        "" => Err("it is empty".to_string()),
        p if p.chars().any(char::is_control) => Err("it holds a control character".to_string()),
        p => Ok(p.to_string()),
    }
}

const FLAGS: &[&str] =
    &["--send", "--chat", "--mail-server", "--mail-user", "--mail-from", "--mail-to", "--every", "--level", "--heartbeat", "--name"];

fn ask_config(opts: &ActionArgs, now: Option<&Config>) -> Option<Config> {
    sys::begin_questions(opts, &["--send", "secret", "--every", "--level", "--heartbeat", "--name"]);
    let channel = ask_channel(opts, now.map(|c| &c.channel))?;
    let every = sys::resolve_value(
        opts,
        &PromptSpec {
            flag: "--every",
            label: "how often",
            about: "the time between two reviews; each one takes a few seconds and runs with low priority",
            hint: "15min, 1h, 6h, 1d",
            default: now.map_or("1h", |c| &c.every).to_string(),
            now: now.map_or("", |c| &c.every).to_string(),
            kind: ValueKind::Checked(check_every),
            why: "a ✗ is told at once; a ⚠ only when it is still there the next time, so nothing that comes and goes wakes you up",
            ..Default::default()
        },
    )?;
    let level = sys::resolve_value(
        opts,
        &PromptSpec {
            flag: "--level",
            label: "what is told",
            about: "warn: ⚠ and ✗, fail: only ✗ (broken or exposed now)",
            hint: "warn, fail",
            default: now.map_or("warn", |c| c.level.name()).to_string(),
            now: now.map_or("", |c| c.level.name()).to_string(),
            kind: ValueKind::Choice(&["warn", "fail"]),
            advice: "warn: a ⚠ you know and keep goes quiet with sq linux accept",
            ..Default::default()
        },
    )?;
    let heartbeat_now = now.map(|c| c.heartbeat.clone()).filter(|h| !h.is_empty()).unwrap_or_else(|| "-".to_string());
    let heartbeat = sys::resolve_value(
        opts,
        &PromptSpec {
            flag: "--heartbeat",
            label: "heartbeat",
            about: "an address that is called after every run. A service behind it (healthchecks.io, Uptime Kuma, Better Stack) tells you when the calls stop",
            hint: "https://hc-ping.com/<id>, '-' = none",
            default: heartbeat_now.clone(),
            now: if heartbeat_now == "-" { "none".to_string() } else { notify::mask_url(&heartbeat_now) },
            kind: ValueKind::Checked(check_optional_url),
            optional: true,
            why: "a server that is down can't send a message that it is down",
            ..Default::default()
        },
    )?;
    let host = util::exec("uname -n", false, false).1.trim().to_string();
    let name = sys::resolve_value(
        opts,
        &PromptSpec {
            flag: "--name",
            label: "name",
            about: "what messages call this server",
            hint: "web-1, db-berlin",
            default: now.map(|c| c.name.clone()).unwrap_or_else(|| host.clone()),
            now: now.map(|c| c.name.clone()).unwrap_or_default(),
            kind: ValueKind::Checked(check_text),
            ..Default::default()
        },
    )?;
    // run as root itself, the account that set it up before knows better who the admin is
    let user =
        Some(sys::login_user()).filter(|u| u != "root").or_else(|| now.map(|c| c.user.clone())).unwrap_or_else(|| "root".to_string());
    Some(Config {
        name,
        user,
        every,
        level: Level::from_name(&level).unwrap_or(Level::Warn),
        channel,
        heartbeat: if heartbeat == "-" { String::new() } else { heartbeat },
    })
}

fn test_message(name: &str) -> Message {
    Message {
        title: format!("{}: this is a test", name),
        text: "sq watches this server from now on. You get a message like this one when something needs attention, gets worse or is gone."
            .into(),
        urgent: false,
        data: json!({ "host": name, "sq": crate::VERSION, "test": true }),
    }
}

/// The program the timer runs: this sq, when nobody but root can change it.
fn choose_program(opts: &ActionArgs) -> Option<PathBuf> {
    let program =
        std::env::current_exe().and_then(|p| p.canonicalize()).unwrap_or_else(|e| fail(&format!("cannot find the running sq: {}", e)));
    let text = program.to_string_lossy().to_string();
    if !text.chars().all(|c| c.is_ascii_alphanumeric() || "/._+-".contains(c)) {
        fail(&format!("{} has characters systemd would read differently: install sq as /usr/local/bin/sq", text));
    }
    let others = others_who_can_change(&program, &stat);
    if others.is_empty() {
        return Some(program);
    }
    println!("{} the timer runs {} as root, but others can change it:", color::yellow("⚠"), text);
    others.iter().for_each(|(path, who)| println!("    {} by {}", path.display(), who));
    let folders: Vec<&PathBuf> = others.iter().map(|(path, _)| path).filter(|path| **path != program).collect();
    if !folders.is_empty() {
        let elsewhere = folders.iter().find(|f| !is_of_system(f));
        println!(
            "  {}, then run this again:",
            if elsewhere.is_some() { "install it where only root can write" } else { "give it back to root" }
        );
        let fixes: Vec<String> = match elsewhere {
            Some(folder) => vec![owner_fix(&program, folder)],
            None => others.iter().map(|(path, _)| owner_fix(&program, path)).collect(),
        };
        fixes.iter().for_each(|fix| println!("    {}", color::yellow(fix)));
        if opts.dry_run {
            return Some(program);
        }
        std::process::exit(1);
    }
    let fix = owner_fix(&program, &program);
    println!("  this gives it back to root: {}", color::yellow(&fix));
    if opts.dry_run {
        return Some(program);
    }
    if !opts.yes && !sys::confirm("  do that?") {
        return None;
    }
    if !sys::sudo_validate() || !sys::run_shown(&fix) {
        fail("the owner could not be changed: nothing was set up");
    }
    Some(program)
}

fn update(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, FLAGS, &[]);
    if opts.help {
        return print_help();
    }
    let real = sys::require_linux(opts.dry_run);
    if real && !systemd_is_running() {
        fail("systemd is not running here: the timer of sq linux watch needs it");
    }
    if real && !sys::command_exists("curl") {
        println!("{} curl sends the messages, and it is not installed", color::yellow("⚠"));
        if opts.dry_run || (!opts.yes && !sys::confirm("install it?")) || !sys::sudo_validate() || !sys::apt_install(&["curl"]) {
            fail(&format!("curl is needed: {}", sys::sudo("apt-get install -y curl")));
        }
    }
    let Some(program) = choose_program(&opts) else { return sys::cancelled() };
    sys::prepare_root_reads(false);
    let now = match load_config() {
        Some(Ok(config)) => Some(config),
        Some(Err(e)) => {
            println!("{} {}: asking for everything again", color::yellow("⚠"), e);
            None
        }
        None => None,
    };
    sys::stop_root_shell();
    let Some(config) = ask_config(&opts, now.as_ref()) else { return sys::cancelled() };
    // with -y nobody was asked for what is missing
    if let Err(e) = parse_config(&render_config(&config)) {
        fail(&format!("{} (sq linux watch --help lists the options)", e));
    }
    sys::print_answers();

    println!();
    if opts.dry_run {
        println!("{}", color::gray(&format!("dry run: no test message was sent to {}", config.channel.label())));
    } else {
        match config.channel.send(&test_message(&config.name)) {
            Ok(()) => println!("{} a test message went to {}", color::green("✓"), config.channel.label()),
            Err(e) => fail(&format!("the test message did not go out, so nothing was changed: {}", e)),
        }
        if !opts.yes && sys::ask_yes_no("did it arrive?", true) != Some(true) {
            println!("{}", color::gray("nothing changed: check the settings and run this again"));
            return;
        }
    }

    println!("\n{}", color::bold_green("plan:"));
    println!("{}", sys::row("write", format!("{} {}", CONFIG, color::gray("(only root can read it)"))));
    println!("{}", sys::row("write", SERVICE));
    println!("{}", sys::row("write", TIMER));
    println!("{}", sys::row("start", format!("sq-watch.timer: {} linux watch run every {}", program.display(), config.every)));
    // the intrusion topic compares with it: without one it can't tell what is new
    let record = !intrusion::has_baseline();
    if record {
        println!("{}", sys::row("record", "today's keys, accounts, jobs and services as normal: you are told about new ones"));
    }
    let news = if now.is_some() { "a review; what is new since the last one" } else { "the first review; what needs attention" };
    println!("{}", sys::row("run now", format!("{} comes as one message", news)));
    if !sys::confirm_apply(&opts, "\napply?") {
        return;
    }
    if !sys::sudo_validate() {
        std::process::exit(1);
    }
    history::instead("sq linux watch remove");
    let written = sys::write_root_file_perm(CONFIG, &render_config(&config), Perm::Always("0600"))
        .and_then(|()| sys::write_root_file(SERVICE, &service_unit(&program.to_string_lossy())))
        .and_then(|()| sys::write_root_file(TIMER, &timer_unit(&config.every)));
    if let Err(e) = written {
        fail(&e);
    }
    println!("{} wrote {}, {} and {}", color::green("✓"), CONFIG, SERVICE, TIMER);
    // before the timer is started: on a server that is up for a while, that is a first run at once
    if record {
        sys::prepare_root_reads(false);
        match intrusion::save_baseline() {
            Ok(what) => println!("{} {}", color::green("✓"), what),
            Err(e) => println!("{} today's keys, accounts and jobs were not recorded: {}", color::yellow("⚠"), e),
        }
    }
    let started = sys::run_shown(&sys::sudo("systemctl daemon-reload"))
        && sys::run_shown(&sys::sudo("systemctl enable sq-watch.timer"))
        && sys::run_shown(&sys::sudo("systemctl restart sq-watch.timer"));
    if !started {
        fail("systemd did not take the timer: see journalctl -u sq-watch.timer");
    }
    if sys::run_shown(&sys::sudo("systemctl start sq-watch.service")) {
        println!(
            "{} watching {}: {} shows the state, {} takes it down again",
            color::green("✓"),
            config.name,
            color::yellow(CMD),
            color::yellow("sq linux watch remove")
        );
    } else {
        fail("the first run failed: see journalctl -u sq-watch");
    }
}

fn test(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &[], &[]);
    if opts.help {
        return print_help();
    }
    sys::require_linux(false);
    sys::prepare_root_reads(false);
    let config = match load_config() {
        Some(Ok(config)) => config,
        Some(Err(e)) => fail(&e),
        None => fail(&format!("not set up: {}", UPDATE)),
    };
    match config.channel.send(&test_message(&config.name)) {
        Ok(()) => println!("{} a test message went to {}", color::green("✓"), config.channel.label()),
        Err(e) => fail(&e),
    }
    if !config.heartbeat.is_empty() {
        match notify::ping(&config.heartbeat) {
            Ok(()) => println!("{} the heartbeat was taken by {}", color::green("✓"), notify::mask_url(&config.heartbeat)),
            Err(e) => fail(&e),
        }
    }
}

fn remove(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &[], &[]);
    if opts.help {
        return print_help();
    }
    sys::require_linux(opts.dry_run);
    if [CONFIG, SERVICE, TIMER].iter().all(|f| !Path::new(f).exists()) {
        println!("{} not set up: nothing to remove", color::green("✓"));
        return;
    }
    println!("{}", color::bold_green("this stops the timer and deletes:"));
    [CONFIG, SERVICE, TIMER, STATE_DIR].iter().for_each(|f| println!("  {}", f));
    if !sys::confirm_apply(&opts, "\nremove?") {
        return;
    }
    if !sys::sudo_validate() {
        std::process::exit(1);
    }
    sys::run_shown(&sys::sudo("systemctl disable --now sq-watch.timer"));
    // a run that goes on would send a message, and keep what it remembers again
    sys::run_shown(&sys::sudo("systemctl stop sq-watch.service"));
    // a service that failed stays on systemd's list of failed ones without its file
    if !util::exec("systemctl is-failed --quiet sq-watch.service 2>/dev/null", false, false).0 {
        sys::run_shown(&sys::sudo("systemctl reset-failed sq-watch.service"));
    }
    let gone = sys::run_shown(&sys::sudo(&format!("rm -rf {} {} {} {} {}", CONFIG, SERVICE, TIMER, STATE_DIR, STATE_IN_RAM)));
    sys::run_shown(&sys::sudo("systemctl daemon-reload"));
    if !gone {
        fail("not everything could be deleted");
    }
    println!("{} this server is not watched any more", color::green("✓"));
}

pub fn run(args: &[String]) {
    match args.first().map(String::as_str) {
        None => show(&[]),
        Some("-h" | "--help" | "help") => print_help(),
        Some("show") => show(&args[1..]),
        Some("review") => {
            let opts = sys::parse_or_exit(CMD, &args[1..], &[], sys::REVIEW_FLAGS);
            if opts.help {
                return print_help();
            }
            sys::require_linux(false);
            sys::prepare_root_reads(opts.has("--no-sudo"));
            sys::finish_topic_review("watch", collect_review(), &opts)
        }
        Some("update") => update(&args[1..]),
        Some("run") => run_once(),
        Some("test") => test(&args[1..]),
        Some("remove") => remove(&args[1..]),
        Some(a) if a.starts_with("--") => show(args),
        Some(other) => sys::unknown_action(CMD, other),
    }
}

fn show(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &[], &["--no-sudo"]);
    if opts.help {
        return print_help();
    }
    sys::require_linux(false);
    sys::prepare_root_reads(opts.has("--no-sudo"));
    util::print(render_show(&load_watch()));
}

pub fn print_help() {
    let actions = color::bold_green("actions:");
    let options = color::bold_green("options (update):");
    let examples = color::bold_green("examples:");
    util::print(format!(
        r#"
info : review this server by itself and send a message when something changes
usage: sq linux watch [show|review|update|test|run|remove] [options]

{actions}
  show      (default) where messages go, when it last ran, what needs attention
  review    is the watch itself working: timer, last run, last message, who can change its program
  update    set it up or change it: asks where messages go, sends a test, starts the timer. The first
            time it also records today's keys, accounts and jobs, so that you are told about new ones
            (sq linux intrusion)
  test      send a test message (and call the heartbeat)
  run       one run, as root: this is what the timer starts (by hand: sudo systemctl start sq-watch).
            A run that did not finish (15 minutes, out of memory) is told by the next one
  remove    stop the timer and delete its files

  You get a message when a finding is new, got worse (⚠ becomes ✗) or is gone, never for one you know.
  A ✗ is told at once, and so is what changed since the baseline (a new key, account, sudo rule, cron job);
  any other ⚠ when it is still there in the next run. What you accepted (sq linux accept) stays quiet.
  When a message can't be sent, the next run tries again, also when the finding is gone by then.

{options}
  --send <channel>       telegram | slack | discord | ntfy | webhook | mail
  --every <1h>           time between two reviews, 5min to 7d                  (default: 1h)
  --level <warn|fail>    warn: ⚠ and ✗, fail: only ✗                           (default: warn)
  --name <text>          what messages call this server                        (default: its host name)
  --heartbeat <url|->    called after every run, so that a service behind it can tell you when this
                         server has gone quiet (healthchecks.io, Uptime Kuma, …)
  --chat <id>            telegram: the chat the bot writes to (without it, sq shows who wrote to the bot)
  --mail-server <url>    mail: smtps://smtp.example.com:465, smtp://…:587, or local (sendmail)
  --mail-user / --mail-from / --mail-to
  -y, --yes              no questions: every value not given stays as it is, or takes its default
  --dry-run              ask and show the plan; send and change nothing
  -h, --help             show this help message

  The token, webhook address or password is asked for without showing it. Without a terminal it comes
  from the environment variable {SECRET_ENV}.

{examples}
  sq linux watch update
  {SECRET_ENV}=123:abc sq linux watch update --send telegram --chat 12345 -y
  sq linux watch update --every 6h --level fail
  sq linux watch test
  journalctl -u sq-watch

files: {CONFIG} (0600), {SERVICE}, sq-watch.timer, {STATE}"#
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(channel: Channel) -> Config {
        Config { name: "web-1".into(), user: "andy".into(), every: "1h".into(), level: Level::Warn, channel, heartbeat: String::new() }
    }

    fn telegram() -> Channel {
        Channel::Telegram { token: "123456:abcdefghijklmnopqrstuvwxyz".into(), chat: "42".into() }
    }

    #[test]
    fn test_config_round_trip() {
        let text = |t: &str| t.to_string();
        let channels = [
            telegram(),
            Channel::Slack { url: text("https://hooks.slack.com/services/a=b") },
            Channel::Discord { url: text("https://discord.com/api/webhooks/1/x") },
            Channel::Ntfy { url: text("https://:tk_1@ntfy.example.com/x") },
            Channel::Webhook { url: text("https://example.com/hook") },
            Channel::Mail {
                server: text("smtps://smtp.example.com:465"),
                user: text("andy"),
                password: text("a = #b"),
                from: text("sq <a@b>"),
                to: text("a@b, c@d"),
            },
        ];
        for channel in channels {
            let c = Config { heartbeat: text("https://hc-ping.com/x"), ..config(channel) };
            assert_eq!(parse_config(&render_config(&c)), Ok(c));
        }
        let good = render_config(&config(telegram()));
        assert_eq!(parse_config(&good.replace("telegram-chat = 42\n", "")).unwrap_err(), "telegram-chat is missing");
        assert!(parse_config(&good.replace("send = telegram", "send = pigeon")).unwrap_err().contains("use one of telegram"));
        assert!(parse_config(&good.replace("level = warn", "level = info")).unwrap_err().contains("use warn or fail"));
        assert_eq!(parse_config("sekret-token-without-key").unwrap_err(), "not a setting: sekret-token-without-key");
    }

    fn topic(name: &str, findings: Vec<Finding>) -> TopicReview {
        TopicReview::new(name, findings, &[], 0)
    }

    /// One run, told right away.
    fn tell(state: &mut State, topics: &[TopicReview], now: i64) -> News {
        let news = step(state, topics, Level::Warn, true, now);
        mark_told(state, &news, now);
        news
    }

    #[test]
    fn test_only_changes_are_news() {
        let full = || sys::warn("full:/", "/ is 91 % full");
        let open = || sys::fail("public:db", "db is open to everyone").with_fix("sq linux firewall update");
        let mut s = State::default();
        // the first run tells everything that is open, also a ⚠
        let news = tell(&mut s, &[topic("disk", vec![full(), sys::ok("fine")]), topic("docker", vec![open()])], 100);
        assert_eq!((news.first_run, news.new.len()), (true, 2));
        assert!(tell(&mut s, &[topic("disk", vec![full()]), topic("docker", vec![open()])], 200).is_empty(), "nothing changed");

        // worse: told at once. Gone: when it is gone twice
        let news = tell(&mut s, &[topic("disk", vec![sys::fail("full:/", "/ is 99 % full")]), topic("docker", vec![])], 300);
        assert_eq!((news.worse, news.gone), (vec!["disk:full:/".to_string()], vec![]));
        let news = tell(&mut s, &[topic("disk", vec![full()]), topic("docker", vec![])], 400);
        assert_eq!((news.new.len(), news.worse.len(), news.gone), (0, 0, vec!["docker:public:db".to_string()]));
        assert_eq!(s.findings.len(), 1);
        // it got better before, so getting worse again is news
        assert_eq!(tell(&mut s, &[topic("disk", vec![sys::fail("full:/", "99 %")]), topic("docker", vec![])], 500).worse.len(), 1);

        // a new ⚠ waits for the next run, a new ✗ does not
        let calm = |more: Vec<Finding>| [topic("disk", vec![sys::fail("full:/", "99 %")]), topic("services", more)];
        assert!(tell(&mut s, &calm(vec![sys::warn("restarts", "x restarts")]), 600).is_empty());
        assert!(tell(&mut s, &calm(vec![]), 700).is_empty(), "it was gone before anybody heard of it");
        assert!(tell(&mut s, &calm(vec![sys::warn("restarts", "x restarts")]), 800).is_empty());
        assert_eq!(tell(&mut s, &calm(vec![sys::warn("restarts", "x restarts")]), 900).new, ["services:restarts"]);
        assert_eq!(
            tell(&mut s, &calm(vec![sys::warn("restarts", ""), sys::fail("failed:nginx", "x")]), 1000).new,
            ["services:failed:nginx"]
        );
    }

    #[test]
    fn test_a_file_that_changes_again_is_news() {
        let changed = |content: &str| {
            let finding = sys::warn("changed-file:/etc/sudoers.d/ops", "/etc/sudoers.d/ops changed").about(content);
            [topic("intrusion", vec![finding])]
        };
        let mut s = State { last_run: 1, ..Default::default() };
        let first = tell(&mut s, &changed("a"), 200).new;
        assert_eq!(first.len(), 1, "somebody did this: it does not wait for the next run");
        assert!(tell(&mut s, &changed("a"), 300).is_empty());
        // changed again: told at once, as what it is now, and the old content is not "gone"
        let news = tell(&mut s, &changed("b"), 400);
        assert_eq!((news.new.len(), news.gone.len(), s.findings.len()), (1, 0, 1));
        assert_ne!(news.new, first);
        assert!(tell(&mut s, &changed("b"), 500).is_empty());
        // back to what the baseline knows
        tell(&mut s, &[topic("intrusion", vec![])], 600);
        assert_eq!(tell(&mut s, &[topic("intrusion", vec![])], 700).gone.len(), 1);
        // a file that changes with every run is told too
        let mut s = State { last_run: 1, ..Default::default() };
        assert_eq!((tell(&mut s, &changed("1"), 100).new.len(), tell(&mut s, &changed("2"), 200).new.len()), (1, 1));
        // the same for a finding that waits, because it was seen before
        let limited = |sum: &str| [topic("certs", vec![sys::warn("wrong:x", "x").about(sum)])];
        let mut s = State { last_run: 1, ..Default::default() };
        assert!(tell(&mut s, &limited("1"), 100).is_empty());
        assert_eq!(tell(&mut s, &limited("2"), 200).new.len(), 1);
    }

    /// Whoever gets in and takes the traces back before the next run is told all the same.
    #[test]
    fn test_a_change_is_told_at_once() {
        for key in ["new-key:lena:SHA256:x", "new-member:sudo:eve", "new-account:eve", "changed-file:/etc/sudoers", "many-new-keys:lena"] {
            let mut s = State { last_run: 1, ..Default::default() };
            assert_eq!(tell(&mut s, &[topic("intrusion", vec![sys::warn(key, "x")])], HOUR).new, [format!("intrusion:{key}")]);
            assert!(tell(&mut s, &[topic("intrusion", vec![])], 2 * HOUR).is_empty());
            assert_eq!(tell(&mut s, &[topic("intrusion", vec![])], 3 * HOUR).gone.len(), 1);
        }
        // what a program does may be over by the next run
        for (name, key) in [("intrusion", "running:x"), ("intrusion", "unread-files:lena"), ("services", "new-x")] {
            let mut s = State { last_run: 1, ..Default::default() };
            assert!(tell(&mut s, &[topic(name, vec![sys::warn(key, "x")])], HOUR).is_empty(), "{key}");
        }
    }

    #[test]
    fn test_a_run_that_did_not_finish() {
        let state = |started| State { started, last_run: 999_900, ..Default::default() };
        assert!(!state(0).unfinished(500), "every run that ends says so");
        assert!(state(1_000).unfinished(500));
        assert!(!state(1_000).unfinished(2_000), "a restart of the server ended it");
        let m = unfinished_message("web-1", 1_000);
        assert!(m.urgent && m.title == "web-1: the last check did not finish" && m.text.contains("journalctl -u sq-watch"));
        let watch =
            WatchState { config: Some(Ok(config(telegram()))), timer_active: true, booted: 500, now: 1_000_000, ..Default::default() };
        let ids = |s: WatchState| review_watch(&s).iter().map(|f| f.key.clone()).collect::<Vec<_>>();
        let of = |running| WatchState { state: Some(state(999_000)), running, program: Some("/bin/sh".into()), ..watch.clone() };
        assert_eq!(ids(of(false)), ["unfinished"]);
        assert_eq!(ids(of(true)), [""], "it goes on right now");
        assert!(plain(&render_show(&of(false))).contains("the last one did not finish"));
        // a state file of an older sq has no such entry
        let old: State = serde_json::from_str("{\"last_run\": 5}").unwrap();
        assert!(old.last_run == 5 && !old.unfinished(0));
    }

    #[test]
    fn test_what_comes_and_goes_is_told_once_a_day() {
        let mut s = State { last_run: 1, ..Default::default() };
        let (mut told, mut gone) = (0, 0);
        // two hours there, two hours gone, for two days
        for hour in 0..48 {
            let findings = if hour % 4 < 2 { vec![sys::warn("pressure", "memory is short")] } else { vec![] };
            let news = tell(&mut s, &[topic("memory", findings)], 10_000 + hour * HOUR);
            (told, gone) = (told + news.new.len(), gone + news.gone.len());
        }
        assert_eq!((told, gone), (2, 2));
        // there again, and it stays: told when the day is over
        s = State { last_run: 1, ..Default::default() };
        tell(&mut s, &[topic("memory", vec![sys::warn("pressure", "x")])], 0);
        tell(&mut s, &[topic("memory", vec![sys::warn("pressure", "x")])], HOUR);
        (2..4).for_each(|hour| drop(tell(&mut s, &[topic("memory", vec![])], hour * HOUR)));
        let hours: Vec<i64> =
            (4..40).filter(|h| !tell(&mut s, &[topic("memory", vec![sys::warn("pressure", "x")])], h * HOUR).is_empty()).collect();
        assert_eq!(hours, [25]);
        // an account that is made, deleted and made again is news each time
        s = State { last_run: 1, ..Default::default() };
        let eve = || vec![sys::warn("new-account:eve", "new account eve")];
        let news: Vec<(usize, usize)> = (0..12)
            .map(|hour| tell(&mut s, &[topic("intrusion", if hour % 4 < 2 { eve() } else { vec![] })], hour * HOUR))
            .map(|n| (n.new.len(), n.gone.len()))
            .collect();
        assert_eq!(news, [(1, 0), (0, 0), (0, 0), (0, 1)].repeat(3));
        // and a ✗ at once, every time
        tell(&mut s, &[topic("memory", vec![sys::fail("pressure", "x")])], 38 * HOUR);
        tell(&mut s, &[topic("memory", vec![])], 40 * HOUR);
        tell(&mut s, &[topic("memory", vec![])], 41 * HOUR);
        assert_eq!(tell(&mut s, &[topic("memory", vec![sys::fail("pressure", "x")])], 42 * HOUR).new.len(), 1);
    }

    #[test]
    fn test_daily_runs_do_not_wait() {
        let mut s = State { last_run: 1, ..Default::default() };
        let news = step(&mut s, &[topic("disk", vec![sys::warn("full", "x")])], Level::Warn, false, 2);
        assert_eq!(news.new.len(), 1);
        mark_told(&mut s, &news, 2);
        assert_eq!(step(&mut s, &[topic("disk", vec![])], Level::Warn, false, 3).gone.len(), 1);
    }

    #[test]
    fn test_message_that_did_not_go_out_is_told_later() {
        let topics = [topic("docker", vec![sys::fail("public:db", "db is open")])];
        let mut s = State { last_run: 1, ..Default::default() };
        assert_eq!(step(&mut s, &topics, Level::Warn, true, 2).new.len(), 1);
        // not marked as told: the same news again
        assert_eq!(step(&mut s, &topics, Level::Warn, true, 3).new.len(), 1);
        let news = step(&mut s, &topics, Level::Warn, true, 4);
        mark_told(&mut s, &news, 4);
        let none = [topic("docker", vec![])];
        step(&mut s, &none, Level::Warn, true, 5);
        assert_eq!(step(&mut s, &none, Level::Warn, true, 6).gone.len(), 1);
        assert_eq!(step(&mut s, &none, Level::Warn, true, 7).gone.len(), 1, "gone, but nobody heard of it yet");
    }

    /// The network was away for a moment, and so is the finding when it is back.
    #[test]
    fn test_what_was_due_is_not_forgotten() {
        let bad = |level| [topic("intrusion", vec![Finding::new(level, "x runs from /dev/shm").named("running:x")])];
        let (fail, warn) = (Level::Fail, Level::Warn);
        let none = [topic("intrusion", vec![])];
        let run = |s: &mut State, topics: &[TopicReview], now: i64| step(s, topics, Level::Warn, true, now);
        let mut s = State { last_run: 1, ..Default::default() };
        assert_eq!(run(&mut s, &bad(fail), HOUR).new.len(), 1);
        assert_eq!(run(&mut s, &bad(fail), 2 * HOUR).new.len(), 1);
        // not one message went out until now
        for hour in 3..5 {
            let news = run(&mut s, &none, hour * HOUR);
            assert_eq!((news.new.len(), news.gone.len(), news.missed.len(), news.is_empty()), (0, 0, 1, false));
        }
        let news = run(&mut s, &none, 5 * HOUR);
        let m = message("web-1", &s, &news);
        let seen = format!("from {} to {}", sys::local_time(HOUR), sys::local_time(2 * HOUR));
        assert_eq!((m.title.as_str(), m.urgent), ("web-1: 1 came and went", true));
        assert_eq!(
            m.text,
            format!(
                "✗ intrusion: x runs from /dev/shm\n    seen {seen}, not in this run; the message about it could not be sent then\n\ndetails: sq linux review"
            )
        );
        assert_eq!((m.data["missed"][0]["last"].as_i64(), m.data["still_open"].as_i64()), (Some(2 * HOUR), Some(0)));
        mark_told(&mut s, &news, 5 * HOUR);
        assert!(s.findings.is_empty() && run(&mut s, &none, 6 * HOUR).is_empty());

        // there again before the message went out: still the same news. As a ⚠ it does not hide that it was a ✗
        let mut s = State { last_run: 1, ..Default::default() };
        run(&mut s, &bad(fail), HOUR);
        run(&mut s, &none, 2 * HOUR);
        let news = run(&mut s, &bad(fail), 3 * HOUR);
        assert_eq!((news.new.len(), news.missed.len()), (1, 0));
        let news = run(&mut s, &bad(warn), 4 * HOUR);
        assert_eq!((news.new.len(), news.missed.len()), (1, 1));
        let m = message("web-1", &s, &news);
        let seen = format!("from {} to {}", sys::local_time(HOUR), sys::local_time(3 * HOUR));
        assert_eq!((m.title.as_str(), m.urgent), ("web-1: 1 new finding, 1 was worse for a while", true));
        assert_eq!(
            m.text.lines().take(3).collect::<Vec<_>>(),
            [
                "✗ intrusion: x runs from /dev/shm",
                &format!("    seen {seen}, only ⚠ now; the message about it could not be sent then"),
                "⚠ intrusion: x runs from /dev/shm"
            ]
        );
        assert_eq!((m.data["new"][0]["level"].as_str(), m.data["missed"][0]["level"].as_str()), (Some("warn"), Some("fail")));
        assert_eq!(run(&mut s, &none, 5 * HOUR).missed.len(), 1);
        // one that everybody knows as a ⚠, and was a ✗ in the meantime
        for (after, title, still) in [(&bad(warn), "web-1: 1 was worse for a while", 1), (&none, "web-1: 1 came and went", 0)] {
            let mut s = State { last_run: 1, ..Default::default() };
            (1..3).for_each(|hour| drop(tell(&mut s, &bad(warn), hour * HOUR)));
            assert_eq!(run(&mut s, &bad(fail), 3 * HOUR).worse.len(), 1);
            let shown = WatchState { config: Some(Ok(config(telegram()))), state: Some(s.clone()), ..Default::default() };
            assert!(plain(&render_show(&shown)).contains("not told yet"));
            let news = run(&mut s, after, 4 * HOUR);
            let m = message("web-1", &s, &news);
            assert!(m.title == title && m.urgent && m.text.starts_with("✗ intrusion: x runs"), "{}\n{}", m.title, m.text);
            assert!(m.text.contains(&format!("seen {}, ", sys::local_time(3 * HOUR))), "since it was a ✗: {}", m.text);
            assert_eq!(m.data["still_open"].as_i64(), Some(still), "{}", m.text);
            // told once, and what is still there is nothing new
            mark_told(&mut s, &news, 4 * HOUR);
            assert!((5..8).all(|hour| run(&mut s, after, hour * HOUR).is_empty()), "{title}");
            assert!(!run(&mut s, &bad(fail), 8 * HOUR).is_empty());
        }
        // the file changed again: what it is now does not hide what it was
        let file = |level, content: &str| [topic("intrusion", vec![Finding::new(level, "x").named("suspicious:/etc/x").about(content)])];
        for (level, missed) in [(warn, 1), (fail, 0)] {
            let mut s = State { last_run: 1, ..Default::default() };
            run(&mut s, &file(fail, "a"), HOUR);
            let news = step(&mut s, &file(level, "b"), Level::Warn, false, 2 * HOUR);
            assert_eq!((news.new.len(), news.missed.len()), (1, missed));
        }
        // with --level fail it is not asked for any more as a ⚠, but it was a ✗
        let mut s = State { last_run: 1, ..Default::default() };
        step(&mut s, &bad(fail), Level::Fail, true, HOUR);
        assert_eq!(step(&mut s, &bad(warn), Level::Fail, true, 2 * HOUR).missed.len(), 1);
        // accepted in the meantime, or nobody asks for ⚠ any more
        let mut s = State { last_run: 1, ..Default::default() };
        run(&mut s, &bad(fail), HOUR);
        let accepted = super::super::finding::parse_accepted("intrusion:running:x fail 2026-12-01 - known");
        let known = TopicReview::new("intrusion", vec![sys::fail("running:x", "x")], &accepted, 0);
        assert!(run(&mut s, &[known], 2 * HOUR).is_empty() && s.findings.is_empty());
        let mut s = State { last_run: 1, ..Default::default() };
        step(&mut s, &bad(warn), Level::Warn, false, HOUR);
        assert!(step(&mut s, &none, Level::Fail, false, 2 * HOUR).is_empty() && s.findings.is_empty());
        // however long nothing can be sent: the list has an end
        let mut s = State { last_run: 1, ..Default::default() };
        let many = (0..MISSED_AT_MOST + 100).map(|n| sys::fail(format!("running:{n}"), "x")).collect();
        run(&mut s, &[topic("intrusion", many)], HOUR);
        assert_eq!((run(&mut s, &none, 2 * HOUR).missed.len(), s.findings.len()), (MISSED_AT_MOST, MISSED_AT_MOST));
    }

    #[test]
    fn test_quiet_findings() {
        let accepted = super::super::finding::parse_accepted("disk:full warn 2026-12-01 - known");
        let full = || vec![sys::warn("full", "x")];
        let mut s = State::default();
        tell(&mut s, &[topic("disk", full())], 1);
        // accepted since: neither news nor "gone"
        assert!(tell(&mut s, &[TopicReview::new("disk", full(), &accepted, 0)], 2).is_empty());
        assert!(s.findings.is_empty());
        // only ✗ is asked for
        let mut s = State::default();
        assert!(step(&mut s, &[topic("disk", full())], Level::Fail, true, 1).is_empty() && s.findings.is_empty());
        // asked for since: a ⚠ that was told is dropped without a word, a ✗ that is only ⚠ now is gone
        let mut s = State::default();
        tell(&mut s, &[topic("disk", vec![sys::warn("full", "x"), sys::fail("dying", "x")])], 1);
        let topics = [topic("disk", vec![sys::warn("full", "x"), sys::warn("dying", "x")])];
        assert!(step(&mut s, &topics, Level::Fail, true, 2).is_empty());
        assert_eq!(step(&mut s, &topics, Level::Fail, true, 3).gone, ["disk:dying"]);

        // a check that could not run says nothing about what it found before
        let mut s = State::default();
        tell(&mut s, &[topic("disk", full())], 1);
        for run in 0..5 {
            assert!(tell(&mut s, &[topic("disk", vec![sys::unchecked("df did not answer")])], 2 + run).is_empty(), "{}", run);
        }
        assert_eq!(tell(&mut s, &[topic("disk", vec![sys::unchecked("df did not answer")])], 9).gone.len(), 1, "but not forever");
        assert_eq!(s.unchecked, ["disk"]);
        // a topic that is not there any more (an older sq): the same
        tell(&mut s, &[topic("disk", full())], 10);
        tell(&mut s, &[topic("disk", full())], 11);
        assert!(tell(&mut s, &[], 12).is_empty());

        // the same finding under two topics is one, with the worse level
        let shared = |level: fn(&str, &str) -> Finding| level("public:db", "db").owned_by("docker");
        let warn = |k: &str, m: &str| sys::warn(k, m);
        let fail = |k: &str, m: &str| sys::fail(k, m);
        let mut s = State::default();
        let news = step(&mut s, &[topic("firewall", vec![shared(warn)]), topic("docker", vec![shared(fail)])], Level::Warn, true, 1);
        assert_eq!((news.new.len(), s.findings["docker:public:db"].level()), (1, Level::Fail));
    }

    #[test]
    fn test_message_text() {
        let mut s = State::default();
        let disk = |f: Finding| topic("disk", vec![f]);
        tell(&mut s, &[disk(sys::warn("full:/", "/ is 91 % full")), topic("ssh", vec![sys::warn("x11", "X11 on")])], 1);
        let ssh = || topic("ssh", vec![]);
        tell(&mut s, &[disk(sys::warn("full:/", "/ is 91 % full")), ssh()], 2);
        let topics = [
            ssh(),
            disk(sys::fail("full:/", "/ is 99 % full").with_fix("sq linux disk clean")),
            topic("docker", vec![sys::fail("public:db", format!("{} is open", color::red("db"))).with_fix("sq linux firewall update")]),
        ];
        let news = step(&mut s, &topics, Level::Warn, true, 3);
        let m = message("web-1", &s, &news);
        assert_eq!(m.title, "web-1: 1 new finding, 1 got worse, 1 gone");
        assert_eq!(
            m.text,
            "✗ docker: db is open\n    fix: sq linux firewall update\n✗ disk: / is 99 % full (was ⚠)\n    fix: sq linux disk clean\n✓ gone: ssh: X11 on\n\ndetails: sq linux review"
        );
        assert!(m.urgent);
        assert_eq!(m.data["new"][0]["id"], "docker:public:db");
        // what is new stands in the order of the review: who got in comes before what they left behind
        let news_of = |key: &str| sys::warn(key, key);
        let found = [
            topic("ssh", vec![news_of("root-login")]),
            topic("intrusion", ["new-account:eve", "new-member:sudo:eve", "new-key:eve:x", "new-file:/etc/cron.d/x"].map(news_of).into()),
            topic("backup", vec![news_of("old:/srv")]),
        ];
        let first = step(&mut State::default(), &found, Level::Warn, true, 3);
        assert_eq!(
            first.new,
            [
                "ssh:root-login",
                "intrusion:new-account:eve",
                "intrusion:new-member:sudo:eve",
                "intrusion:new-key:eve:x",
                "intrusion:new-file:/etc/cron.d/x",
                "backup:old:/srv"
            ]
        );
        mark_told(&mut s, &news, 3);
        let more = [topics[1].clone(), topics[2].clone(), topic("services", vec![sys::fail("failed:x", "x failed")])];
        let news = step(&mut s, &more, Level::Warn, true, 4);
        assert!(message("web-1", &s, &news).text.ends_with("\n\nstill open: 2 from before\ndetails: sq linux review"));
    }

    #[test]
    fn test_review_of_the_watch() {
        let ran = |ago: i64| Some(State { last_run: 1_000_000 - ago, ..Default::default() });
        let good = WatchState {
            config: Some(Ok(config(telegram()))),
            timer_active: true,
            program: Some(PathBuf::from("/bin/sh")),
            changeable: Vec::new(),
            state: ran(600),
            now: 1_000_000,
            running: false,
            booted: 500,
        };
        let ids = |s: &WatchState| review_watch(s).iter().map(|f| f.id("watch")).collect::<Vec<_>>();
        assert_eq!(review_watch(&good)[0].message, "changes are told by telegram, checked every 1h (last run 10 min ago)");
        assert_eq!(ids(&good), [""]);
        assert_eq!(ids(&WatchState { timer_active: false, ..good.clone() }), ["watch:off"]);
        assert_eq!(ids(&WatchState { state: ran(5 * HOUR), ..good.clone() }), ["watch:stale"]);
        assert_eq!(ids(&WatchState { program: None, ..good.clone() }), ["watch:no-service"]);
        assert_eq!(ids(&WatchState { program: Some("/nonexistent/sq".into()), ..good.clone() }), ["watch:no-program"]);
        let state = State { error: "telegram: HTTP 401: Unauthorized".into(), heartbeat_error: "heartbeat: x".into(), ..ran(600).unwrap() };
        assert_eq!(ids(&WatchState { state: Some(state), ..good.clone() }), ["watch:not-told", "watch:heartbeat"]);
        let f = review_watch(&WatchState { changeable: vec![("/bin/sh".into(), "andy".into())], ..good.clone() });
        let back = |p: &str| format!("{} && {}", sys::sudo(&format!("chown root:root {}", p)), sys::sudo(&format!("chmod go-w {}", p)));
        assert_eq!((f[0].level, f[0].fix.clone()), (Level::Fail, Some(back("/bin/sh"))));
        // a folder of the system goes back to root too; from a home folder sq is copied to where only root can write
        let fix = |path: &str| owner_fix(Path::new("/usr/local/bin/sq"), Path::new(path));
        assert_eq!((fix("/usr/local/bin"), fix("/usr/local")), (back("/usr/local/bin"), back("/usr/local")));
        assert!(owner_fix(Path::new("/home/lena/bin/sq"), Path::new("/home/lena/bin")).contains("/usr/local/bin/sq && /usr/local/bin/sq"));
        assert_eq!(review_watch(&WatchState::default())[0].level, Level::Info, "not set up is no problem");
        assert!(review_watch(&WatchState { state: None, ..good.clone() })[0].unchecked);

        let show = render_show(&good);
        assert!(
            show.contains("telegram (chat 42)") && show.contains("nothing needs attention") && !show.contains("abcdefghij"),
            "{}",
            show
        );
        assert!(render_show(&WatchState::default()).contains("not set up"));
    }

    #[test]
    fn test_who_can_change_the_program() {
        let of = |file: (u32, u32, u32), dir: (u32, u32, u32)| {
            let stat = move |p: &Path| Some(if p.ends_with("sq") { file } else { dir });
            others_who_can_change(Path::new("/usr/local/bin/sq"), &stat).len()
        };
        let root = (0, 0, 0o755);
        assert_eq!(of(root, root), 0);
        assert_eq!(of((4_000_000_000, 0, 0o755), root), 1, "owned by somebody else");
        assert_eq!(of((0, 0, 0o757), root), 1, "writable by everybody");
        assert_eq!(of((0, 4_000_000_000, 0o775), root), 0, "a group without members");
        assert_eq!(of(root, (4_000_000_000, 0, 0o755)), 4, "every folder above it counts");
    }

    #[test]
    fn test_checks_of_the_answers() {
        assert!(check_every("1h").is_ok() && check_every("5min").is_ok() && check_every("7d").is_ok());
        assert!(check_every("1min").is_err() && check_every("8d").is_err() && check_every("60").is_err());
        assert!(check_chat("12345").is_ok() && check_chat("-100123").is_ok() && check_chat("@ops_channel").is_ok());
        assert!(check_chat("").is_err() && check_chat("-").is_err() && check_chat("a b").is_err() && check_chat("@").is_err());
        assert!(check_token("123456789:AAbbCCddEEffGGhhIIjjKKll_-1").is_ok());
        assert!(
            check_token("hello").is_err() && check_token("1:short").is_err() && check_token("123:abc/../sendMessage?x=yyyyyyyyyy").is_err()
        );
        assert_eq!(check_optional_url("-").as_deref(), Ok("-"));
        assert!(check_text("web-1").is_ok() && check_text("a\nb").is_err() && check_text("  ").is_err());
    }

    #[test]
    fn test_units() {
        assert!(service_unit("/usr/local/bin/sq").contains("\nExecStart=/usr/local/bin/sq linux watch run\n"));
        assert!(timer_unit("6h").contains("\nOnUnitActiveSec=6h\n"));
    }
}

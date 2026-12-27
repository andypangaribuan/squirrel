/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! `sq linux` — show, review & update Linux host configuration (Debian / Ubuntu), e.g. a VPS.
//!
//! Each topic exposes `show` / `review` and, where it makes sense, `update` / `clean` (+ `upgrade` and the
//! read-only `release` briefing for updates), and contributes its findings to the all-topics `sq linux review`.
//! Three commands work across the topics: `accept` (findings that are fine here), `history` (what sq changed, and
//! undo) and the topic `watch` (the review by itself, with a message when something changes).

mod accept;
mod apparmor;
mod auth_log;
mod backup;
mod certs;
mod crontab;
mod disk;
mod docker;
mod finding;
mod firewall;
mod history;
mod intrusion;
mod jobs;
mod journal;
mod logins;
mod memory;
mod net;
mod netfilter;
mod notify;
mod proc;
mod revert;
mod review;
mod root_shell;
mod services;
mod shell;
mod ssh;
mod ssh_keys;
mod ssh_live;
mod sudoers;
pub mod sys;
mod sysctl;
mod time;
mod unused;
mod updates;
mod updates_release;
mod users;
mod watch;

use crate::{color, util};
use sys::Finding;

pub struct Topic {
    pub name: &'static str,
    pub group: &'static str,
    pub actions: &'static str,
    pub about: &'static str,
    review: fn() -> Vec<Finding>,
    run: fn(&[String]),
}

const TOPICS: &[Topic] = &[
    Topic {
        name: "ssh",
        group: "security",
        actions: "show review update",
        about: "who can log in and how: passwords, root, keys, port (auto-revert)",
        review: ssh::collect_review,
        run: ssh::run,
    },
    Topic {
        name: "firewall",
        group: "security",
        actions: "show review update",
        about: "ufw: deny incoming, SSH stays open, allowed ports (auto-revert)",
        review: firewall::collect_review,
        run: firewall::run,
    },
    Topic {
        name: "users",
        group: "security",
        actions: "show review",
        about: "accounts, empty passwords, sudo / NOPASSWD, SSH keys",
        review: users::collect_review,
        run: users::run,
    },
    Topic {
        name: "logins",
        group: "security",
        actions: "show review",
        about: "SSH logins, failed attempts per address, sudo use & refusals",
        review: logins::collect_review,
        run: logins::run,
    },
    Topic {
        name: "sysctl",
        group: "security",
        actions: "show review update",
        about: "kernel & network hardening, forwarding for containers, AppArmor",
        review: sysctl::collect_review,
        run: sysctl::run,
    },
    Topic {
        name: "certs",
        group: "security",
        actions: "show review",
        about: "TLS certificates that run out, or were renewed but not loaded",
        review: certs::collect_review,
        run: certs::run,
    },
    Topic {
        name: "intrusion",
        group: "security",
        actions: "show review update",
        about: "signs of a break-in; keys, accounts & jobs that are new since then",
        review: intrusion::collect_review,
        run: intrusion::run,
    },
    Topic {
        name: "updates",
        group: "maintenance",
        actions: "show review release update upgrade clean",
        about: "pending & security updates, reboot needed, the next Debian release",
        review: updates::collect_review,
        run: updates::run,
    },
    Topic {
        name: "time",
        group: "maintenance",
        actions: "show review update",
        about: "clock sync (chrony, timesyncd, ntpd) & timezone",
        review: time::collect_review,
        run: time::run,
    },
    Topic {
        name: "memory",
        group: "maintenance",
        actions: "show review update",
        about: "RAM, swap, OOM kills, pressure, crashes; swapfile & swappiness",
        review: memory::collect_review,
        run: memory::run,
    },
    Topic {
        name: "disk",
        group: "maintenance",
        actions: "show review clean",
        about: "how full & how fast it fills, disk errors, RAID, SMART, cleanup",
        review: disk::collect_review,
        run: disk::run,
    },
    Topic {
        name: "journal",
        group: "maintenance",
        actions: "show review update clean",
        about: "how far back the system log goes, its size limit, cleanup",
        review: journal::collect_review,
        run: journal::run,
    },
    Topic {
        name: "docker",
        group: "maintenance",
        actions: "show review update clean",
        about: "log limits, ports past ufw, privileged containers, image age, cleanup",
        review: docker::collect_review,
        run: docker::run,
    },
    Topic {
        name: "services",
        group: "maintenance",
        actions: "show review",
        about: "failed & restarting services, timers & cron jobs, containers",
        review: services::collect_review,
        run: services::run,
    },
    Topic {
        name: "backup",
        group: "maintenance",
        actions: "show review update",
        about: "databases nobody backs up; backups that failed, stopped or shrank",
        review: backup::collect_review,
        run: backup::run,
    },
    Topic {
        name: "watch",
        group: "maintenance",
        actions: "show review update test remove",
        about: "the review by itself, with a message when something changes",
        review: watch::collect_review,
        run: watch::run,
    },
];

/// What can follow this command (`sq linux ssh`), for the word closest to a mistyped one.
fn actions_of(cmd: &str) -> Vec<&'static str> {
    let topic = cmd.rsplit(' ').next().unwrap_or("");
    TOPICS.iter().find(|t| t.name == topic).map_or(vec!["show", "undo"], |t| t.actions.split(' ').collect())
}

pub fn run(args: &[String]) {
    sys::init_env();
    history::begin(args);
    match args.first().map(String::as_str) {
        None | Some("-h" | "--help" | "help") => print_help(),
        Some("review") => review::run(&args[1..]),
        Some("accept") => accept::run(&args[1..]),
        Some("history") => history::run(&args[1..]),
        Some(name) => match TOPICS.iter().find(|t| t.name == name) {
            Some(topic) => (topic.run)(&args[1..]),
            None => {
                eprintln!("{} unknown topic or action: {}", color::bold_red("sq linux:"), name);
                if let Some(near) = util::closest_word(name, TOPICS.iter().map(|t| t.name).chain(["review", "accept", "history"])) {
                    eprintln!("  did you mean {}?", color::yellow(&format!("sq linux {}", near)));
                }
                eprintln!("  see {}", color::yellow("sq linux --help"));
                std::process::exit(1);
            }
        },
    }
}

fn topic_lines(group: &str) -> String {
    // `show` and `review` are the same everywhere: only what a topic can do besides them
    let more = |t: &Topic| t.actions.split(' ').filter(|a| !matches!(*a, "show" | "review")).collect::<Vec<_>>().join("|");
    let name_w = TOPICS.iter().map(|t| t.name.len()).max().unwrap_or(8);
    let actions_w = TOPICS.iter().map(|t| more(t).len()).max().unwrap_or(10) + 2;
    TOPICS
        .iter()
        .filter(|t| t.group == group)
        .map(|t| {
            let more = more(t);
            let actions = format!("{:<w$}", if more.is_empty() { more } else { format!("[{}]", more) }, w = actions_w);
            format!("  {:<name_w$}   {} {}", t.name, color::gray(&actions), t.about, name_w = name_w)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn print_help() {
    let security = color::bold_green("security topics:");
    let maintenance = color::bold_green("maintenance topics:");
    let actions = color::bold_green("actions:");
    let examples = color::bold_green("examples:");
    let options = color::bold_green("options:");
    let review_options = color::bold_green("review options:");
    let every = color::gray("each has show and review; what else it can do is in brackets");
    let security_lines = topic_lines("security");
    let maintenance_lines = topic_lines("maintenance");
    util::print(format!(
        r#"
info : show, review & update Linux host configuration (Debian / Ubuntu), e.g. a VPS
usage: sq linux review [topic ...] [options]
       sq linux <topic> [action] [options]
       sq linux accept | history [options]

{security} {every}
{security_lines}

{maintenance}
{maintenance_lines}

{actions}
  review             review every topic (or the ones listed) and summarize what needs attention
  accept             pick the findings that are fine here: they stay out of the review until they get worse
  history            what sq changed on this server; `history undo` takes the last change back
  <topic>            show the topic's current state (same as `<topic> show`)
  <topic> review     check the topic against recommended values and print the fix
  <topic> update     write recommended configuration (prompts for each value with a hint)
  <topic> clean      one-off cleanup (prompts for each step)
  updates upgrade    install this release's pending updates: every version change is shown before you decide
  updates release    read-only briefing for the upgrade to the next Debian release (sq never runs that one)
  intrusion update   record today's keys, accounts and jobs as normal; the review then says what is new
  watch update       set up the review by itself, with a message when something changes

{review_options}
  --host <a,b>       review other servers over SSH (names as for ssh; sq has to be installed there)
  --all              also show what you accepted; with --host every finding, not only what needs attention
  --exit-code        exit with 0 (nothing), 2 (⚠) or 3 (✗, or a server that did not answer); 1 is an error
  --json             the result for a program
  --ids              the name of each finding, for sq linux accept

{examples}
  sq linux review
  sq linux review ssh firewall
  sq linux review --host web-1,web-2
  sq linux ssh update
  sq linux firewall update --allow 80/tcp,443/tcp
  sq linux updates upgrade --dry-run
  sq linux updates release
  sq linux docker review
  sq linux services review
  sq linux memory update --swap 2G
  sq linux disk clean
  sq linux history undo

{options}
  --no-sudo          review/show: never ask for the sudo password (root-only checks are skipped)
  -h, --help         show this help message (also: sq linux <topic> --help)

safety: ssh and firewall updates schedule an automatic revert (systemd-run) and ask you to confirm a
        fresh SSH login within {secs}s; without a "yes" (or if your session drops) the change is undone.
        Every file sq changes is copied first: sq linux history shows the change and takes it back."#,
        secs = sys::REVERT_SECS
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_topics_registry() {
        let names: Vec<&str> = TOPICS.iter().map(|t| t.name).collect();
        assert_eq!(
            names,
            vec![
                "ssh",
                "firewall",
                "users",
                "logins",
                "sysctl",
                "certs",
                "intrusion",
                "updates",
                "time",
                "memory",
                "disk",
                "journal",
                "docker",
                "services",
                "backup",
                "watch"
            ]
        );
        assert!(TOPICS.iter().all(|t| t.group == "security" || t.group == "maintenance"));
        assert!(TOPICS.iter().all(|t| t.actions.starts_with("show review")));
        // every action the help lists for a topic is one its runner knows (updates: the release briefing too)
        let updates = TOPICS.iter().find(|t| t.name == "updates").unwrap();
        assert_eq!(updates.actions, "show review release update upgrade clean");
        assert!(topic_lines("maintenance").contains("[release|update|upgrade|clean]"));
    }
}

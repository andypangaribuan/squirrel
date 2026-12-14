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

mod apparmor;
mod disk;
mod docker;
mod firewall;
mod journal;
mod logins;
mod memory;
mod services;
mod ssh;
mod sys;
mod sysctl;
mod time;
mod updates;
mod updates_release;
mod users;

use crate::{color, util};
use sys::{Finding, Level};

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
        about: "sshd login: password & root login, MaxAuthTries, port (auto-revert)",
        review: ssh::collect_review,
        run: ssh::run,
    },
    Topic {
        name: "firewall",
        group: "security",
        actions: "show review update",
        about: "ufw: deny incoming, SSH always open, allowed ports (auto-revert)",
        review: firewall::collect_review,
        run: firewall::run,
    },
    Topic {
        name: "users",
        group: "security",
        actions: "show review",
        about: "accounts, empty passwords, sudo / NOPASSWD, SSH keys (review only)",
        review: users::collect_review,
        run: users::run,
    },
    Topic {
        name: "logins",
        group: "security",
        actions: "show review",
        about: "SSH logins, failed SSH attempts per address, sudo use & refusals (review only)",
        review: logins::collect_review,
        run: logins::run,
    },
    Topic {
        name: "sysctl",
        group: "security",
        actions: "show review update",
        about: "kernel & network hardening settings; AppArmor state",
        review: sysctl::collect_review,
        run: sysctl::run,
    },
    Topic {
        name: "updates",
        group: "maintenance",
        actions: "show review release update upgrade clean",
        about: "pending & security updates, reboot needed, unattended-upgrades, release briefing",
        review: updates::collect_review,
        run: updates::run,
    },
    Topic {
        name: "time",
        group: "maintenance",
        actions: "show review update",
        about: "clock sync (chrony / timesyncd) & timezone",
        review: time::collect_review,
        run: time::run,
    },
    Topic {
        name: "memory",
        group: "maintenance",
        actions: "show review update",
        about: "RAM, swap, OOM kills & pressure; swapfile & vm.swappiness",
        review: memory::collect_review,
        run: memory::run,
    },
    Topic {
        name: "disk",
        group: "maintenance",
        actions: "show review clean",
        about: "filesystem & inode usage, space users, guided cleanup",
        review: disk::collect_review,
        run: disk::run,
    },
    Topic {
        name: "journal",
        group: "maintenance",
        actions: "show review update clean",
        about: "systemd-journald disk usage, size limit & cleanup",
        review: journal::collect_review,
        run: journal::run,
    },
    Topic {
        name: "docker",
        group: "maintenance",
        actions: "show review update clean",
        about: "container log limits & cleanup; published ports past ufw, privileged, socket; image age",
        review: docker::collect_review,
        run: docker::run,
    },
    Topic {
        name: "services",
        group: "maintenance",
        actions: "show review",
        about: "failed & restarting services, scheduled jobs (timers, cron), containers (review only)",
        review: services::collect_review,
        run: services::run,
    },
];

pub fn run(args: &[String]) {
    sys::init_env();
    match args.first().map(String::as_str) {
        None | Some("-h" | "--help" | "help") => print_help(),
        Some("review") => run_review_all(&args[1..]),
        Some(name) => match TOPICS.iter().find(|t| t.name == name) {
            Some(topic) => (topic.run)(&args[1..]),
            None => {
                eprintln!("{} unknown topic or action: {}", color::bold_red("sq linux:"), name);
                eprintln!("  see {}", color::yellow("sq linux --help"));
                std::process::exit(1);
            }
        },
    }
}

fn run_review_all(args: &[String]) {
    let mut no_sudo = false;
    let mut selected: Vec<&Topic> = Vec::new();
    for a in args {
        match a.as_str() {
            "-h" | "--help" => return print_help(),
            "--no-sudo" => no_sudo = true,
            name => match TOPICS.iter().find(|t| t.name == name) {
                Some(t) => selected.push(t),
                None => {
                    eprintln!("{} unknown topic or option for review: {}", color::bold_red("sq linux:"), name);
                    eprintln!("  see {}", color::yellow("sq linux --help"));
                    std::process::exit(1);
                }
            },
        }
    }
    if selected.is_empty() {
        selected = TOPICS.iter().collect();
    }

    sys::require_linux(false);
    sys::prepare_root_reads(no_sudo);
    let os = sys::read_os_release();
    let results: Vec<(&str, Vec<Finding>)> = selected.iter().map(|t| (t.name, (t.review)())).collect();
    util::print(render_review_all(&os.label(), sys::root_reads_available(), &results));
}

fn render_review_all(os_label: &str, root: bool, results: &[(&str, Vec<Finding>)]) -> String {
    let mut header = format!("{} {}", color::bold_green("linux review"), color::gray(os_label));
    if !root {
        header.push_str(&color::gray("   (without root: some checks skipped)"));
    }
    let mut lines = vec![header];
    let mut attention: Vec<&str> = Vec::new();

    // a finding two topics share (Docker's public ports: firewall and docker) is shown under the first one only
    let mut printed: Vec<(&str, &str)> = Vec::new();
    for (name, findings) in results {
        lines.push(String::new());
        lines.push(color::cyan(name));
        let mut earlier: Vec<&str> = Vec::new();
        let own: Vec<&Finding> = findings
            .iter()
            .filter(|f| match printed.iter().find(|(_, msg)| *msg == f.message) {
                Some((topic, _)) => {
                    if !earlier.contains(topic) {
                        earlier.push(topic);
                    }
                    false
                }
                None => true,
            })
            .collect();
        let mut shown: Vec<Finding> = own.iter().map(|f| (*f).clone()).collect();
        if sys::worst_level(&shown) >= Level::Warn {
            attention.push(name);
        }
        if !earlier.is_empty() {
            let n = findings.len() - own.len();
            shown.push(Finding::new(Level::Info, format!("{} more shown under {} above", n, earlier.join(", "))));
        }
        lines.extend(sys::render_findings(&shown));
        printed.extend(own.iter().map(|f| (*name, f.message.as_str())));
    }

    let ok = results.len() - attention.len();
    let topic_word = if results.len() == 1 { "topic" } else { "topics" };
    let attention_label = if attention.is_empty() {
        "0 need attention".to_string()
    } else {
        color::yellow(&format!("{} need attention ({})", attention.len(), attention.join(", ")))
    };
    lines.push(String::new());
    lines.push(format!("{} {} {} · {} ok · {}", color::gray("summary:"), results.len(), topic_word, ok, attention_label));
    lines.join("\n")
}

fn topic_lines(group: &str) -> String {
    let name_w = TOPICS.iter().map(|t| t.name.len()).max().unwrap_or(8);
    let actions_w = TOPICS.iter().map(|t| t.actions.len()).max().unwrap_or(10) + 2;
    TOPICS
        .iter()
        .filter(|t| t.group == group)
        .map(|t| {
            let actions = format!("{:<w$}", format!("[{}]", t.actions.replace(' ', "|")), w = actions_w);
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
    let security_lines = topic_lines("security");
    let maintenance_lines = topic_lines("maintenance");
    util::print(format!(
        r#"
info : show, review & update Linux host configuration (Debian / Ubuntu), e.g. a VPS
usage: sq linux review [topic ...] [--no-sudo]
       sq linux <topic> [action] [options]

{security}
{security_lines}

{maintenance}
{maintenance_lines}

{actions}
  review             review every topic (or the ones listed) and summarize what needs attention
  <topic>            show the topic's current state (same as `<topic> show`)
  <topic> review     check the topic against recommended values and print the fix
  <topic> update     write recommended configuration (prompts for each value with a hint)
  <topic> clean      one-off cleanup (prompts for each step)
  updates upgrade    install this release's pending updates: every version change is shown before you decide
  updates release    read-only briefing for the upgrade to the next Debian release (sq never runs that one)

{examples}
  sq linux review
  sq linux review ssh firewall
  sq linux ssh update
  sq linux firewall update --allow 80/tcp,443/tcp
  sq linux updates upgrade --dry-run
  sq linux updates release
  sq linux docker review
  sq linux services review
  sq linux memory update --swap 2G
  sq linux disk clean

{options}
  --no-sudo     review/show: never ask for the sudo password (root-only checks are skipped)
  -h, --help    show this help message (also: sq linux <topic> --help)

safety: ssh and firewall updates schedule an automatic revert (systemd-run) and ask you to confirm a
        fresh SSH login within {secs}s; without a "yes" (or if your session drops) the change is undone."#,
        secs = sys::REVERT_SECS
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_render_review_all_counts_attention() {
        let results = vec![
            ("journal", vec![Finding::new(Level::Fail, "SystemMaxUse not set").with_fix("sq linux journal update")]),
            ("other", vec![Finding::new(Level::Ok, "fine"), Finding::new(Level::Info, "optional")]),
        ];
        let out = render_review_all("Debian GNU/Linux 12 (bookworm)", true, &results);
        assert!(out.contains("Debian GNU/Linux 12 (bookworm)"));
        assert!(out.contains("journal") && out.contains("SystemMaxUse not set"));
        assert!(out.contains("2 topics · 1 ok · "));
        assert!(out.contains("1 need attention (journal)"));
        assert!(!out.contains("without root"));
        assert!(render_review_all("x", false, &results).contains("without root"));
    }

    #[test]
    fn test_review_all_shared_findings() {
        let port = || Finding::new(Level::Warn, "container alist publishes 5244/tcp to everyone");
        let results = vec![
            ("firewall", vec![Finding::new(Level::Ok, "ufw active"), port()]),
            ("docker", vec![port(), Finding::new(Level::Ok, "log limits set")]),
        ];
        let out = render_review_all("x", true, &results);
        assert_eq!(out.matches("container alist publishes 5244/tcp").count(), 1, "{}", out);
        assert!(out.contains("1 more shown under firewall above"), "{}", out);
        assert!(out.contains("1 need attention (firewall)"), "{}", out);
    }

    #[test]
    fn test_topics_registry() {
        let names: Vec<&str> = TOPICS.iter().map(|t| t.name).collect();
        assert_eq!(
            names,
            vec!["ssh", "firewall", "users", "logins", "sysctl", "updates", "time", "memory", "disk", "journal", "docker", "services"]
        );
        assert!(TOPICS.iter().all(|t| t.group == "security" || t.group == "maintenance"));
        assert!(TOPICS.iter().all(|t| t.actions.starts_with("show review")));
        // every action the help lists for a topic is one its runner knows (updates: the release briefing too)
        let updates = TOPICS.iter().find(|t| t.name == "updates").unwrap();
        assert_eq!(updates.actions, "show review release update upgrade clean");
        assert!(topic_lines("maintenance").contains("[show|review|release|update|upgrade|clean]"));
    }
}

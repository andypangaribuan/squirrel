/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Is the server as well after an upgrade as it was before? apt ends without an error when a service it restarted dies
//! a second later, or when a container does not come back. `upgrade` looks at the services, the containers and the open
//! ports before and after, and reports what is worse.

use super::sys;
use crate::cli::linux::{docker, firewall};
use crate::{color, util};
use std::path::Path;
use std::time::{Duration, Instant};

/// How long a service gets to come back, and the pause between two looks.
const LIMIT: Duration = Duration::from_secs(20);
const PAUSE: Duration = Duration::from_secs(3);
/// From here on the kernel hands out ports by itself: they come and go.
const EPHEMERAL: u16 = 32_768;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Port {
    pub proto: String,
    pub port: u16,
    /// Empty without root.
    pub process: String,
}

/// What runs on the server at one moment. `None`: there is nothing to ask (no systemd, no Docker, no `ss`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Snapshot {
    /// Units in the state `failed`.
    pub failed: Option<Vec<String>>,
    /// Services that run.
    pub running: Option<Vec<String>>,
    /// (name, restart loop) of the running containers.
    pub containers: Option<Vec<(String, bool)>>,
    /// Docker is here, but only root could ask it, and sudo wants a password.
    pub docker_locked: bool,
    /// The docker command to print (`sudo docker`); empty: just `docker`.
    pub docker: String,
    /// Containers that exist but do not run.
    pub stopped_containers: Vec<String>,
    /// The ones among them that start together with Docker, by their restart policy.
    pub start_with_docker: Vec<String>,
    pub ports: Option<Vec<Port>>,
}

impl Snapshot {
    /// There was something to ask.
    pub fn sees_something(&self) -> bool {
        self.failed.is_some() || self.containers.is_some() || self.ports.is_some()
    }

    fn docker(&self, args: &str) -> String {
        format!("{} {}", if self.docker.is_empty() { "docker" } else { &self.docker }, args)
    }
}

/// `systemctl list-units --all --plain --no-legend --state=failed,running`: `nginx.service loaded active running …`.
pub fn parse_units(out: &str) -> (Vec<String>, Vec<String>) {
    let (mut failed, mut running) = (Vec::new(), Vec::new());
    for line in out.lines() {
        let words: Vec<&str> = line.trim_start_matches(['●', '*', ' ']).split_whitespace().collect();
        match words[..] {
            [unit, _, "failed", ..] => failed.push(unit.to_string()),
            [unit, _, "active", "running", ..] if unit.ends_with(".service") => running.push(unit.to_string()),
            _ => {}
        }
    }
    (failed, running)
}

/// A service that ran before and does not now, and what is wrong with it.
pub type Down = (String, &'static str);

/// Which of these units should run but do not, from `systemctl show -p Id,Type,ActiveState,SubState,UnitFileState` blocks:
/// services that start at boot (`generated`: from a script in /etc/init.d) and stopped, while one that only runs on demand
/// may be gone; and any that is started again and again. That one never gets into the state `failed` when its pause
/// between two starts is long enough.
pub fn parse_stopped(out: &str) -> Vec<Down> {
    out.split("\n\n")
        .filter_map(|block| {
            let get = |key: &str| block.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix('=')).unwrap_or("");
            let what = match (get("ActiveState"), get("SubState")) {
                _ if get("Type") == "oneshot" => return None,
                ("activating", "auto-restart" | "auto-restart-queued") => "stops right after every start",
                ("activating", _) => "has not finished starting",
                ("inactive", _) if matches!(get("UnitFileState"), "enabled" | "enabled-runtime" | "generated") => "is not running any more",
                _ => return None,
            };
            Some((get("Id").to_string(), what))
        })
        .collect()
}

pub fn snapshot() -> Snapshot {
    let mut s = Snapshot::default();
    if Path::new("/run/systemd/system").exists() {
        let (is_err, out) =
            util::exec("systemctl list-units --all --plain --no-legend --no-pager --state=failed,running 2>/dev/null", false, false);
        if !is_err {
            let (failed, running) = parse_units(&out);
            (s.failed, s.running) = (Some(failed), Some(running));
        }
    }
    if sys::command_exists("docker") {
        s.docker = docker::command();
        docker::ask_again();
        if let Some(list) = docker::list_containers() {
            s.stopped_containers = list.iter().filter(|c| !c.running).map(|c| c.name.clone()).collect();
            s.start_with_docker = list.iter().filter(|c| docker::starts_with_docker(c)).map(|c| c.name.clone()).collect();
            s.containers = Some(list.into_iter().filter(|c| c.running).map(|c| (c.name, c.status == "restarting")).collect());
        } else {
            s.docker_locked = !sys::root_reads_available();
        }
    }
    if sys::command_exists("ss") {
        let mut ports: Vec<Port> = Vec::new();
        for l in firewall::listening_sockets().into_iter().filter(|l| l.port < EPHEMERAL) {
            if !ports.iter().any(|p| (p.proto.as_str(), p.port) == (l.proto.as_str(), l.port)) {
                ports.push(Port { proto: l.proto, port: l.port, process: l.process });
            }
        }
        s.ports = Some(ports);
    }
    s
}

/// The part of a container's name that survives a restart of Docker. Swarm and Kubernetes do not start the old container
/// again, they make a new one: `web.1.<25 letters and digits>`, `k8s_app_pod_default_<id>_<how often>`.
fn lasting_name(name: &str) -> &str {
    let task = |id: &str| id.len() == 25 && id.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    match (name.rsplit_once('.'), name.rsplit_once('_')) {
        (Some((service, id)), _) if task(id) => service,
        (_, Some((pod, count))) if name.starts_with("k8s_") && count.chars().all(|c| c.is_ascii_digit()) => pod,
        _ => name,
    }
}

/// Something that ran before the upgrade and does not now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Worse {
    pub what: String,
    /// The command that shows why.
    pub look: String,
}

/// What is worse than before. `stopped`: services that ran before, should run, and do not (see `parse_stopped`).
pub fn worse(before: &Snapshot, after: &Snapshot, stopped: &[Down]) -> Vec<Worse> {
    let mut out = Vec::new();
    let journal = |unit: &str| format!("sudo journalctl -u {} -n 30 --no-pager", util::shell_word(unit));
    if let (Some(b), Some(a)) = (&before.failed, &after.failed) {
        for unit in a.iter().filter(|u| !b.contains(u)) {
            out.push(Worse { what: format!("{} failed", unit), look: journal(unit) });
        }
    }
    for (unit, what) in stopped {
        out.push(Worse { what: format!("{} {}", unit, what), look: journal(unit) });
    }
    if before.containers.is_some() && after.containers.is_none() && !after.docker_locked {
        out.push(Worse {
            what: "Docker does not answer any more, so its containers were not compared".to_string(),
            look: "sudo systemctl status docker --no-pager".to_string(),
        });
    }
    if let (Some(b), Some(a)) = (&before.containers, &after.containers) {
        for (name, looping) in b {
            match a.iter().find(|(n, _)| lasting_name(n) == lasting_name(name)) {
                Some((_, true)) if !looping => out.push(Worse {
                    what: format!("container {} restarts over and over", name),
                    look: before.docker(&format!("logs --tail 30 {}", name)),
                }),
                Some(_) => {}
                None if after.stopped_containers.contains(name) => out.push(Worse {
                    what: format!("container {} is not running any more", name),
                    look: format!(
                        "{}, then: {}",
                        before.docker(&format!("logs --tail 30 {}", name)),
                        before.docker(&format!("start {}", name))
                    ),
                }),
                None => out.push(Worse {
                    what: format!("container {} is gone (started with --rm, it is deleted when it stops)", name),
                    look: "create it again the way it was started".to_string(),
                }),
            }
        }
    }
    if let (Some(b), Some(a)) = (&before.ports, &after.ports) {
        let open = |list: &[Port], p: &Port| list.iter().any(|x| (&x.proto, x.port) == (&p.proto, p.port));
        // a service that picks a free port at every start (NFS helpers) has only moved
        let moved = |p: &Port| !p.process.is_empty() && a.iter().any(|x| x.process == p.process && x.proto == p.proto && !open(b, x));
        for p in b.iter().filter(|p| !open(a, p) && !moved(p)) {
            let who = if p.process.is_empty() { String::new() } else { format!(" ({})", p.process) };
            out.push(Worse {
                what: format!("nothing listens on port {}/{}{} any more", p.port, p.proto, who),
                look: format!("sudo ss -lntup 'sport = :{}'", p.port),
            });
        }
    }
    out
}

/// Services that ran before, run no longer, and should.
fn stopped_services(before: &Snapshot, after: &Snapshot) -> Vec<Down> {
    let (Some(b), Some(a), Some(failed)) = (&before.running, &after.running, &after.failed) else {
        return Vec::new();
    };
    let gone: Vec<String> = b.iter().filter(|u| !a.contains(u) && !failed.contains(u)).map(|u| util::shell_single_quote(u)).collect();
    if gone.is_empty() {
        return Vec::new();
    }
    let cmd = format!("systemctl show -p Id,Type,ActiveState,SubState,UnitFileState {} 2>/dev/null", gone.join(" "));
    parse_stopped(&util::exec(&cmd, false, false).1)
}

/// Compare with the state before, giving services a few seconds to come up: `(what is worse, the state now)`.
pub fn check(before: &Snapshot) -> (Vec<Worse>, Snapshot) {
    if !before.sees_something() {
        return (Vec::new(), before.clone());
    }
    let start = Instant::now();
    loop {
        std::thread::sleep(PAUSE);
        let after = snapshot();
        let list = worse(before, &after, &stopped_services(before, &after));
        if list.is_empty() || start.elapsed() + PAUSE > LIMIT {
            return (list, after);
        }
    }
}

/// Why nothing can be said about the containers. Empty: there is nothing to say, or `worse` names it.
fn not_compared(before: &Snapshot, after: &Snapshot) -> &'static str {
    match (&before.containers, &after.containers) {
        (Some(_), Some(_)) => "",
        _ if before.docker_locked || after.docker_locked => "only root may ask Docker here",
        (None, Some(_)) => "Docker gave no answer before the upgrade",
        _ => "",
    }
}

/// The result, to print after an upgrade.
pub fn render(before: &Snapshot, after: &Snapshot, worse: &[Worse]) -> Vec<String> {
    if !before.sees_something() {
        return vec![format!("{} not compared with the state before: no systemd, no Docker and no ss here", color::gray("·"))];
    }
    let mut lines = compared(before, after, worse);
    let runs = |name: &&String| after.containers.iter().flatten().any(|(n, _)| n == *name);
    let revived: Vec<&str> = before.start_with_docker.iter().filter(runs).map(String::as_str).collect();
    if !revived.is_empty() {
        lines.push(format!("{} stopped before, and running now by their restart policy: {}", color::yellow("⚠"), revived.join(", ")));
        let name = util::shell_word(revived[0]);
        let down = format!("{} && {}", before.docker(&format!("update --restart no {}", name)), before.docker(&format!("stop {}", name)));
        lines.push(format!("  to stop one for good: {}", color::yellow(&down)));
    }
    let why = not_compared(before, after);
    if !why.is_empty() {
        lines.push(format!("{} the containers were not compared: {}", color::gray("·"), why));
    }
    lines
}

fn compared(before: &Snapshot, after: &Snapshot, worse: &[Worse]) -> Vec<String> {
    if !worse.is_empty() {
        let mut lines = vec![format!("{} {}", color::red("✗"), color::red("worse than before the upgrade:"))];
        for w in worse {
            lines.push(format!("  {} {}", color::red("✗"), w.what));
            lines.push(format!("    {} {}", color::gray("look:"), color::yellow(&w.look)));
        }
        return lines;
    }
    let mut same = Vec::new();
    if let (Some(b), Some(_)) = (&before.failed, &after.failed) {
        same.push(if b.is_empty() { "no failed service".to_string() } else { format!("no new failed service ({} before)", b.len()) });
    }
    if let (Some(_), Some(a)) = (&before.containers, &after.containers)
        && !a.is_empty()
    {
        same.push(format!("{} container(s) running", a.len()));
    }
    if let (Some(_), Some(a)) = (&before.ports, &after.ports)
        && !a.is_empty()
    {
        same.push(format!("{} open port(s)", a.len()));
    }
    if same.is_empty() { Vec::new() } else { vec![format!("{} runs as before the upgrade: {}", color::green("✓"), same.join(", "))] }
}

#[cfg(test)]
mod tests {
    use super::super::plain;
    use super::*;

    fn strings(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn port(proto: &str, port: u16, process: &str) -> Port {
        Port { proto: proto.into(), port, process: process.into() }
    }

    fn before() -> Snapshot {
        Snapshot {
            failed: Some(strings(&["old-broken.service"])),
            running: Some(strings(&["nginx.service", "cron.service"])),
            containers: Some(vec![("web".into(), false), ("job".into(), false), ("flappy".into(), true)]),
            docker_locked: false,
            docker: String::new(),
            stopped_containers: Vec::new(),
            start_with_docker: Vec::new(),
            ports: Some(vec![port("tcp", 22, "sshd"), port("tcp", 443, "nginx"), port("udp", 891, "rpc.statd")]),
        }
    }

    #[test]
    fn test_parse_units() {
        let out = "nginx.service            loaded failed failed  A high performance web server and a reverse proxy server\n\
                   cron.service             loaded active running Regular background program processing daemon\n\
                   docker.socket            loaded active running Docker Socket for the API\n\
                   ● mnt-data.mount         loaded failed failed  /mnt/data\n";
        assert_eq!(parse_units(out), (strings(&["nginx.service", "mnt-data.mount"]), strings(&["cron.service"])));
        // what should run and does not: no oneshot, nothing that only runs on demand
        let unit = |id: &str, kind: &str, state: &str, sub: &str, file: &str| {
            format!("Type={}\nId={}\nActiveState={}\nSubState={}\nUnitFileState={}\n", kind, id, state, sub, file)
        };
        let show = [
            unit("nginx.service", "forking", "inactive", "dead", "enabled"),
            unit("postgresql@15-main.service", "forking", "inactive", "dead", "enabled-runtime"),
            unit("old-agent.service", "forking", "inactive", "dead", "generated"),
            unit("apt-daily.service", "oneshot", "inactive", "dead", "static"),
            unit("backup.service", "oneshot", "activating", "start", "enabled"),
            unit("packagekit.service", "dbus", "inactive", "dead", "static"),
            unit("redis.service", "notify", "active", "running", "enabled"),
        ];
        let gone = "is not running any more";
        let names: Vec<String> =
            parse_stopped(&show.join("\n")).into_iter().filter(|(_, what)| *what == gone).map(|(name, _)| name).collect();
        assert_eq!(names, ["nginx.service", "postgresql@15-main.service", "old-agent.service"]);
        assert_eq!(parse_stopped(&show.join("\n")).len(), 3);
        // `Restart=always` with a pause of ten seconds: systemd never calls it failed, and it never runs either
        let show = [
            unit("app.service", "simple", "activating", "auto-restart", "disabled"),
            unit("mariadb.service", "notify", "activating", "start", "enabled"),
        ];
        let list = parse_stopped(&show.join("\n"));
        assert_eq!(list[0], ("app.service".to_string(), "stops right after every start"));
        assert_eq!(list[1], ("mariadb.service".to_string(), "has not finished starting"));
        let text: Vec<String> = worse(&before(), &before(), &list).into_iter().map(|w| w.what).collect();
        assert_eq!(text, ["app.service stops right after every start", "mariadb.service has not finished starting"]);
    }

    #[test]
    fn test_worse_than_before() {
        assert!(worse(&before(), &before(), &[]).is_empty(), "what was broken before is not the upgrade's doing");
        let after = Snapshot {
            failed: Some(strings(&["old-broken.service", "nginx.service"])),
            running: Some(strings(&["cron.service"])),
            containers: Some(vec![("web".into(), true), ("flappy".into(), true)]),
            docker_locked: false,
            docker: String::new(),
            stopped_containers: strings(&["db"]),
            start_with_docker: Vec::new(),
            ports: Some(vec![port("tcp", 22, "sshd"), port("udp", 733, "rpc.statd")]),
        };
        let list = worse(&before(), &after, &[("cron2.service".into(), "is not running any more")]);
        let text = list.iter().map(|w| format!("{} | {}", w.what, w.look)).collect::<Vec<_>>();
        assert_eq!(
            text,
            [
                "nginx.service failed | sudo journalctl -u nginx.service -n 30 --no-pager",
                "cron2.service is not running any more | sudo journalctl -u cron2.service -n 30 --no-pager",
                "container web restarts over and over | docker logs --tail 30 web",
                "container job is gone (started with --rm, it is deleted when it stops) | create it again the way it was started",
                "nothing listens on port 443/tcp (nginx) any more | sudo ss -lntup 'sport = :443'",
            ]
        );
        let stopped = Snapshot {
            containers: Some(vec![("web".into(), false), ("flappy".into(), true)]),
            stopped_containers: strings(&["job"]),
            ..before()
        };
        assert_eq!(worse(&before(), &stopped, &[])[0].look, "docker logs --tail 30 job, then: docker start job");
        // whoever is not in the docker group needs sudo for it
        let as_root = Snapshot { docker: "sudo docker".into(), ..before() };
        assert_eq!(worse(&as_root, &stopped, &[])[0].look, "sudo docker logs --tail 30 job, then: sudo docker start job");
        let out = plain(&render(&before(), &after, &list).join("\n"));
        assert!(out.starts_with("✗ worse than before the upgrade:\n  ✗ nginx.service failed\n    look: sudo journalctl"), "{}", out);
    }

    #[test]
    fn test_a_new_container_in_place_of_the_old_one() {
        // Swarm: every start is a new container, and the old one stays behind stopped
        let (old, new) = ("web.1.x8k2v0q9z7w6t5r4e3a2s1d0f", "web.1.p0o9i8u7y6t5r4e3w2q1a2s3d");
        assert_eq!((lasting_name(old), lasting_name(new)), ("web.1", "web.1"));
        assert_eq!(lasting_name("k8s_app_pod-7d_default_0a1b-2c_3"), "k8s_app_pod-7d_default_0a1b-2c");
        for name in ["db_1", "app.prod", "my.registry.example.com", "k8s_tool", "web"] {
            assert_eq!(lasting_name(name), name);
        }
        let with = |running: &str, stopped: &[&str]| Snapshot {
            containers: Some(vec![(running.into(), false)]),
            stopped_containers: strings(stopped),
            ..Default::default()
        };
        assert!(worse(&with(old, &[]), &with(new, &[old]), &[]).is_empty());
        let gone = worse(&with(old, &[]), &with("other", &[old]), &[]);
        assert!(gone.len() == 1 && gone[0].what.contains(old), "{:?}", gone);
    }

    #[test]
    fn test_only_what_was_compared_is_called_fine() {
        let out = plain(&render(&before(), &before(), &[]).join("\n"));
        assert_eq!(out, "✓ runs as before the upgrade: no new failed service (1 before), 3 container(s) running, 3 open port(s)");
        // no systemd, no Docker, no ss: nothing was looked at, so nothing is claimed
        let blind = plain(&render(&Snapshot::default(), &Snapshot::default(), &[]).join("\n"));
        assert!(blind.starts_with("· not compared with the state before") && !blind.contains('✓'), "{}", blind);
        let only_ports = Snapshot { ports: Some(vec![port("tcp", 22, "")]), ..Default::default() };
        assert_eq!(plain(&render(&only_ports, &only_ports, &[]).join("")), "✓ runs as before the upgrade: 1 open port(s)");
        // Docker's daemon does not answer afterwards: that is one problem, not "every container is gone"
        let silent = worse(&before(), &Snapshot { containers: None, ..before() }, &[]);
        assert!(silent.len() == 1 && silent[0].what.starts_with("Docker does not answer any more"), "{:?}", silent);
        // the upgrade took longer than sudo remembers the password: Docker is fine, only nobody here may ask it
        let locked = Snapshot { containers: None, docker_locked: true, ..before() };
        assert!(worse(&before(), &locked, &[]).is_empty());
        let not_compared = "· the containers were not compared: only root may ask Docker here";
        for (b, a) in [(before(), locked.clone()), (locked.clone(), before()), (locked.clone(), locked)] {
            let out = plain(&render(&b, &a, &[]).join("\n"));
            assert!(out.starts_with("✓ runs as before") && !out.contains("container(s)") && out.ends_with(not_compared), "{}", out);
        }
        // it hung before the upgrade
        let out = plain(&render(&Snapshot { containers: None, ..before() }, &before(), &[]).join("\n"));
        assert!(out.ends_with("· the containers were not compared: Docker gave no answer before the upgrade"), "{}", out);
        // a server without Docker
        let without = Snapshot { containers: None, ..before() };
        assert!(!plain(&render(&without, &without, &[]).join("\n")).contains("not compared"));
    }

    /// Docker's update starts a container that somebody has stopped: that is not "as before".
    #[test]
    fn test_a_stopped_container_that_runs_now() {
        let of = |running: &[&str]| Snapshot {
            containers: Some(running.iter().map(|n| (n.to_string(), false)).collect()),
            start_with_docker: strings(&["db-old"]),
            ..Default::default()
        };
        let out = plain(&render(&of(&["db"]), &of(&["db", "db-old"]), &[]).join("\n"));
        assert!(out.contains("⚠ stopped before, and running now by their restart policy: db-old\n"), "{}", out);
        assert!(out.ends_with("to stop one for good: docker update --restart no db-old && docker stop db-old"), "{}", out);
        assert!(!plain(&render(&of(&["db"]), &of(&["db"]), &[]).join("\n")).contains("db-old"));
    }

    #[test]
    fn test_unit_names_in_commands() {
        // the shell would take the backslash away: `postgresql@15-myx2dcluster`
        let after = Snapshot { failed: Some(strings(&["old-broken.service", r"srv-my\x2ddata.mount"])), ..before() };
        let list = worse(&before(), &after, &[(r"postgresql@15-my\x2dcluster.service".into(), "is not running any more")]);
        assert_eq!(list[0].look, r"sudo journalctl -u 'srv-my\x2ddata.mount' -n 30 --no-pager");
        assert_eq!(list[1].look, r"sudo journalctl -u 'postgresql@15-my\x2dcluster.service' -n 30 --no-pager");
    }
}

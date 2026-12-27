/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! What restarts during an upgrade, and what keeps running the old code after it: Docker and its containers,
//! needrestart, packages that ask for a reboot, and services that still have a replaced program or library open.

use super::{ImpactCtx, Pending, Upgrade, listed, matching, names, names_preview, sys, unused};
use crate::cli::linux::docker::{self, RestartFacts};
use crate::{color, util};
use std::collections::BTreeMap;
use sys::Level;

// ---------------------------------------------------------------------------------------------------------------------
// Docker
// ---------------------------------------------------------------------------------------------------------------------

/// Docker's own packages restart the daemon.
const RESTARTING_ENGINES: &[&str] = &["docker-ce", "moby-engine"];
const DISTRO_ENGINE: &str = "docker.io";
/// It runs below Docker. Containers live on without it, and Docker reconnects.
const CONTAINERD: &[&str] = &["containerd.io", "containerd"];

/// Does this upgrade touch Docker? Only then its state is worth asking for.
pub fn touches_docker(p: &Pending) -> bool {
    !matching(p, RESTARTING_ENGINES).is_empty() || !matching(p, &[DISTRO_ENGINE]).is_empty() || !matching(p, CONTAINERD).is_empty()
}

/// The running containers and their restart policies. `None`: there is a daemon, but it can't be asked (no permission).
pub fn docker_facts() -> Option<RestartFacts> {
    docker::load_restart_facts().or_else(|| (!may_run("dockerd")).then(RestartFacts::default))
}

/// False only when it is certain that no program of this name runs: /proc can be set up to hide the others' processes.
fn may_run(name: &str) -> bool {
    let is = |pid: &str, name: &str| std::fs::read_to_string(format!("/proc/{}/comm", pid)).is_ok_and(|c| c.trim_end() == name);
    if std::fs::read_to_string("/proc/1/comm").is_err() {
        return true;
    }
    std::fs::read_dir("/proc").is_ok_and(|d| d.flatten().any(|e| is(&e.file_name().to_string_lossy(), name)))
}

/// `docker.service` cannot run without containerd (`Requires=`, in Docker's packages of 2021): when containerd
/// restarts, systemd restarts Docker as well.
pub fn docker_requires_containerd() -> bool {
    let (is_err, out) = util::exec("systemctl show docker.service -p Requires --value 2>/dev/null", false, false);
    !is_err && out.split_whitespace().any(|u| u == "containerd.service")
}

/// `5:27.5.1-1~debian.12~bookworm` → (27, 5).
fn docker_version(version: &str) -> Option<(u32, u32)> {
    let v = version.split_once(':').map(|(_, v)| v).unwrap_or(version);
    let mut parts = v.split('.').map(|p| p.chars().take_while(char::is_ascii_digit).collect::<String>().parse::<u32>().ok());
    Some((parts.next()??, parts.next()??))
}

/// What the restart of Docker's daemon does to the containers: (it can leave something down, the sentence).
/// `engine`: the package that changes, for live-restore, which only bridges patch updates.
fn restart_effect(docker: Option<&RestartFacts>, engine: Option<&Upgrade>) -> (bool, String) {
    let Some(d) = docker else {
        return (
            true,
            "running containers stop, and only those with the restart policy always or unless-stopped come back by themselves (Docker \
             can't be asked which ones have it)"
                .to_string(),
        );
    };
    let patch_only = engine.is_none_or(|u| docker_version(&u.old).is_some() && docker_version(&u.old) == docker_version(&u.new));
    if d.running > 0 && d.live_restore && !patch_only {
        let without = RestartFacts { live_restore: false, ..d.clone() };
        return (
            true,
            format!(
                "live-restore is on, but it only covers patch updates and this is a bigger step: count on it that {}",
                without.effect()
            ),
        );
    }
    let stay_down = d.running > 0 && !d.live_restore && d.not_back() > 0;
    let mut text = d.effect();
    if stay_down {
        text.push_str(
            ". Start them again afterwards (docker start <name>), or give them a restart policy first: docker update --restart \
             unless-stopped <name>. One that was started with --rm can't have a policy: it is gone then, and has to be created again",
        );
    }
    if !d.revived.is_empty() {
        text.push_str(". To keep a stopped one down: docker update --restart no <name>, before that");
    }
    (stay_down || !d.revived.is_empty(), text)
}

/// What an update of Docker's packages does here. Debian's `docker.io` does not restart the daemon, Ubuntu's asks
/// first (and takes no for an answer when nobody is there), `docker-ce` always restarts it, and an update of containerd
/// stops no container.
pub fn docker_note(p: &Pending, ctx: &ImpactCtx) -> Option<(Level, String)> {
    let level = |risky: bool| if risky { Level::Warn } else { Level::Info };
    let docker = ctx.docker.as_ref();
    let restarting = matching(p, RESTARTING_ENGINES);
    if let Some(engine) = restarting.first() {
        let (risky, effect) = restart_effect(docker, Some(engine));
        return Some((level(risky), format!("Docker is updated ({}): its daemon restarts; {}", listed(&names(&restarting), 4), effect)));
    }
    let containerd = matching(p, CONTAINERD);
    if !containerd.is_empty() && ctx.docker_requires_containerd {
        let (risky, effect) = restart_effect(docker, None);
        return Some((
            level(risky),
            format!(
                "{} is updated: it restarts, and Docker with it, because docker.service requires it here; {}",
                listed(&names(&containerd), 2),
                effect
            ),
        ));
    }
    if !matching(p, &[DISTRO_ENGINE]).is_empty() {
        let effect = restart_effect(docker, None).1;
        return Some((
            Level::Info,
            if ctx.distro == "ubuntu" {
                format!(
                    "Docker is updated (docker.io): the package asks whether it may restart Docker now. No is the default (and the \
                     answer with -y): every container keeps running, on the old Docker version until you restart it. With yes, {}",
                    effect
                )
            } else {
                format!(
                    "Docker is updated (docker.io): no container stops now, the running daemon keeps its old version until you restart \
                     it (sudo systemctl restart docker). At that moment, {}",
                    effect
                )
            },
        ));
    }
    (!containerd.is_empty()).then(|| {
        (Level::Info, format!("{} is updated: it restarts, running containers and Docker are not affected", listed(&names(&containerd), 2)))
    })
}

// ---------------------------------------------------------------------------------------------------------------------
// needrestart
// ---------------------------------------------------------------------------------------------------------------------

/// What happens to services that use a replaced library, when apt has finished.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Needrestart {
    /// Not installed, or it only prints a list: nothing restarts by itself.
    #[default]
    Off,
    /// It asks which services to restart.
    Asks,
    /// It restarts them without asking: Ubuntu's default since 24.04.
    Restarts,
}

/// The program apt starts at the end, through the hook below.
const NEEDRESTART: &str = "/usr/lib/needrestart/apt-pinvoke";
const NEEDRESTART_HOOK: &str = "/etc/apt/apt.conf.d/99needrestart";
const NEEDRESTART_CONF: &str = "/etc/needrestart/needrestart.conf";

/// `hook`: its apt hook (Ubuntu 24.04 and later pass `-m u`, "restart by yourself unless the admin configured
/// something"). `conf`: needrestart.conf and conf.d. `env`: NEEDRESTART_MODE, which wins over both.
pub fn needrestart_mode(hook: &str, conf: &str, env: Option<&str>, noninteractive: bool) -> Needrestart {
    let active = |text: &str| text.lines().map(str::trim).filter(|l| !l.starts_with(['#', '/'])).map(String::from).collect::<Vec<_>>();
    let Some(call) = active(hook).into_iter().find(|l| l.contains("apt-pinvoke")) else {
        return Needrestart::Off;
    };
    // the last assignment wins: `$nrconf{restart} = 'a';`
    let setting = |key: &str| {
        let name = format!("$nrconf{{{}}}", key);
        let line = active(conf).into_iter().rfind(|l| l.starts_with(&name))?;
        Some(line.split_once('=')?.1.trim().trim_end_matches(';').trim().trim_matches(['\'', '"']).to_string())
    };
    if setting("ui_mode").as_deref() == Some("e") {
        return Needrestart::Off;
    }
    let mode = env.map(String::from).or_else(|| setting("restart")).unwrap_or_else(|| {
        let by_itself = call.contains("-m u") && setting("ui").is_none();
        if by_itself { "a" } else { "i" }.to_string()
    });
    match mode.as_str() {
        "a" => Needrestart::Restarts,
        "i" if !noninteractive => Needrestart::Asks,
        _ => Needrestart::Off,
    }
}

pub fn load_needrestart(noninteractive: bool) -> Needrestart {
    if !super::Path::new(NEEDRESTART).exists() {
        return Needrestart::Off;
    }
    let read = |p: &str| sys::read_text(p).unwrap_or_default();
    let mut conf = read(NEEDRESTART_CONF);
    let mut extra: Vec<String> = std::fs::read_dir("/etc/needrestart/conf.d")
        .map(|d| d.flatten().map(|e| e.path().to_string_lossy().to_string()).filter(|p| p.ends_with(".conf")).collect())
        .unwrap_or_default();
    extra.sort();
    for f in extra {
        conf.push('\n');
        conf.push_str(&read(&f));
    }
    // sudo drops the variable: it only counts for root's own shell
    let env = if sys::is_root() { std::env::var("NEEDRESTART_MODE").ok() } else { None };
    needrestart_mode(&read(NEEDRESTART_HOOK), &conf, env.as_deref(), noninteractive)
}

// ---------------------------------------------------------------------------------------------------------------------
// What only a reboot brings into use
// ---------------------------------------------------------------------------------------------------------------------

/// Packages that ask for a reboot after every update, where their install script does that: `dbus` everywhere, NetworkManager
/// and (without needrestart) OpenSSL on Ubuntu 22.04. A script that can ask proves nothing by itself: docker.io and
/// polkitd only do after certain old versions. The kernel and the C library have notes of their own.
const REBOOT_ASKERS: &[&str] = &["dbus", "dbus-broker", "libssl1.1", "libssl3", "network-manager"];
/// Ubuntu's tool for it (update-notifier-common). Scripts that ask through it do not ask where it is missing.
const REBOOT_NOTIFIER: &str = "/usr/share/update-notifier/notify-reboot-required";
/// The processor gets it early at boot.
pub const MICROCODE: &[&str] = &["intel-microcode", "amd64-microcode"];

/// Does this install script leave /run/reboot-required behind? `notifier`: Ubuntu's tool is there. `needrestart`: that is
/// installed, and a script that knows it leaves the matter to it. `bus`: a message bus runs, which the scripts of dbus
/// look for first (Debian 13's does not).
fn script_asks(script: &str, notifier: bool, needrestart: bool, bus: bool) -> bool {
    let mut code = script.lines().map(str::trim).filter(|l| !l.starts_with('#'));
    let asks = code.any(|l| l.contains("/run/reboot-required") || (notifier && l.contains("/notify-reboot-required")));
    asks && !(needrestart && script.contains(NEEDRESTART)) && (bus || !script.contains("pidof -c /bin/dbus-daemon"))
}

/// The packages of this upgrade that will ask for a reboot, by the script of the version that is installed now.
pub fn reboot_askers(p: &Pending) -> Vec<String> {
    let there = |path: &str| super::Path::new(path).exists();
    let candidates = matching(p, REBOOT_ASKERS);
    if candidates.is_empty() {
        return Vec::new();
    }
    let (notifier, needrestart) = (there(REBOOT_NOTIFIER), there(NEEDRESTART));
    let bus = may_run("dbus-daemon") || may_run("dbus-broker");
    let asks = |u: &&Upgrade| unused::info_file(&u.name, "postinst").is_some_and(|s| script_asks(&s, notifier, needrestart, bus));
    candidates.into_iter().filter(asks).map(|u| u.name.clone()).collect()
}

/// This system can give its processor new microcode. In a virtual machine and in a container the host does that.
pub fn owns_processor() -> bool {
    let cpuinfo = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    !cpuinfo.is_empty() && !cpuinfo.split_whitespace().any(|flag| flag == "hypervisor") && sys::container_guest().is_none()
}

// ---------------------------------------------------------------------------------------------------------------------
// Services that still run replaced code
// ---------------------------------------------------------------------------------------------------------------------

/// Prints PID 1's cgroup (`root|…`), then `pid|cgroup|comm` of every process that still maps a program or library
/// file an update deleted. dpkg replaces a file by unlinking the old one; a running process keeps the old copy
/// until it restarts.
const STALE_SCRIPT: &str = r#"echo "root|$(tail -n 1 /proc/1/cgroup 2>/dev/null)"; for d in /proc/[0-9]*; do grep -qE '^[0-9a-f]+-[0-9a-f]+ ..x. .* /(usr/)?(lib|lib64|libexec|bin|sbin)/.* \(deleted\)$' "$d/maps" 2>/dev/null || continue; echo "${d#/proc/}|$(tail -n 1 "$d/cgroup" 2>/dev/null)|$(cat "$d/comm" 2>/dev/null)"; done"#;

/// The system service a cgroup path belongs to: `<prefix>/system.slice/[….slice/]name.service[/…]`. `None` for login
/// sessions and user services (they end with the session) and for anything inside a container (`….scope`,
/// `machine.slice`, `kubepods`): its files are not this system's.
fn service_unit(path: &str, prefix: &str) -> Option<String> {
    let mut parts = path.strip_prefix(prefix)?.split('/').filter(|c| !c.is_empty());
    if parts.next()? != "system.slice" {
        return None;
    }
    for part in parts {
        if let Some(unit) = part.strip_suffix(".service") {
            return Some(unit.to_string());
        }
        if !part.ends_with(".slice") {
            return None;
        }
    }
    None
}

/// A process that still has code an update replaced.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OldProcess {
    /// The system service it belongs to, without `.service`.
    unit: String,
    pid: u32,
    name: String,
}

/// What still runs code that an update replaced.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Stale {
    /// Services that have the new code after a restart, by unit name without `.service`.
    pub services: Vec<String>,
    /// Programs that a service started and that its restart does not end, by service: an `@reboot` line of cron, a login.
    pub left: Vec<(String, Vec<String>)>,
    /// Jobs that are at work at this moment (a backup, apt's own). They end by themselves; a restart would cut them short.
    pub jobs: Vec<String>,
    /// Started by a timer, and running for days: a service that a timer keeps alive, or a very long job.
    pub unsure: Vec<String>,
}

impl Stale {
    /// For one line of `show`; `None`: nothing.
    pub fn short(&self) -> Option<String> {
        let mut parts = Vec::new();
        if !self.services.is_empty() {
            parts.push(format!("{} service(s): {}", self.services.len(), names_preview(&self.services)));
        }
        parts.extend(self.left.iter().map(|(unit, programs)| format!("started by {}: {}", unit, listed(programs, 3))));
        if !self.unsure.is_empty() {
            parts.push(format!("started by a timer: {}", listed(&self.unsure, 3)));
        }
        (!parts.is_empty()).then(|| parts.join("; "))
    }
}

/// The processes of system services in `STALE_SCRIPT` output (`412|0::/system.slice/nginx.service|nginx`). PID 1 counts
/// as `systemd` where it is systemd: in an application container it is the application. A container's shim is left out:
/// it only restarts with its container.
fn parse_stale(out: &str) -> Vec<OldProcess> {
    let cgroup_path = |line: &str| line.splitn(3, ':').nth(2).unwrap_or("").to_string();
    // where this system's own cgroup tree starts: empty on a host, the container's cgroup inside a container
    let prefix = out
        .lines()
        .find_map(|l| l.strip_prefix("root|"))
        .map(|l| {
            let path = cgroup_path(l);
            path.strip_suffix("/init.scope").unwrap_or(&path).trim_end_matches('/').to_string()
        })
        .unwrap_or_default();
    let mut list = Vec::new();
    for line in out.lines().filter(|l| !l.starts_with("root|")) {
        let mut f = line.splitn(3, '|');
        let (Some(pid), Some(cgroup)) = (f.next(), f.next()) else {
            continue;
        };
        let comm = f.next().unwrap_or("").trim();
        let unit = if pid.trim() == "1" {
            matches!(comm, "systemd" | "init").then(|| "systemd".to_string())
        } else if comm.starts_with("containerd-shim") {
            None
        } else {
            service_unit(&cgroup_path(cgroup), &prefix)
        };
        if let (Some(unit), Ok(pid)) = (unit, pid.trim().parse()) {
            list.push(OldProcess { unit, pid, name: util::printable(comm, 30) });
        }
    }
    list
}

/// Shells and the forks of cron itself around a job: the program in it says more.
const AROUND_A_JOB: &[&str] = &["sh", "dash", "bash", "cron", "crond", "atd"];

/// What to ask systemctl about the services of these processes.
const JUDGED_BY: &str = "Id,Type,ActiveState,MainPID,KillMode,TriggeredBy,ExecMainStartTimestampMonotonic";
/// No job of a timer should take longer (a backup of everything, over a slow line).
const LONGEST_JOB: u64 = 3 * 86_400;

/// What a restart does for these processes. `shown`: `systemctl show -p <JUDGED_BY>` of their services, `uptime`: seconds
/// since the boot. With `KillMode=process` (cron, atd, ssh, libvirtd) a restart only ends the main process of the service.
fn judge(processes: &[OldProcess], shown: &str, uptime: u64) -> Stale {
    let get = |unit: &str, key: &str| -> String {
        let id = format!("Id={}.service", unit);
        let block = shown.split("\n\n").find(|b| b.lines().any(|l| l == id)).unwrap_or("");
        block.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix('=')).unwrap_or("").to_string()
    };
    let mut stale = Stale::default();
    let mut left: BTreeMap<String, Vec<&OldProcess>> = BTreeMap::new();
    for p in processes {
        // Docker's decide about the containers: they have a finding of their own
        let survives =
            matches!(get(&p.unit, "KillMode").as_str(), "process" | "none") && !matches!(p.unit.as_str(), "docker" | "containerd");
        // a unit for each login (`Accept=yes`): its restart is the end of that login
        let login = p.unit.split_once('@').map(|(name, _)| name).filter(|name| matches!(*name, "ssh" | "sshd"));
        // a backup script without `Type=` counts as a service that is up, and is a job all the same
        let by_timer = get(&p.unit, "TriggeredBy").split_whitespace().any(|t| t.ends_with(".timer"));
        let started = get(&p.unit, "ExecMainStartTimestampMonotonic").parse::<u64>().unwrap_or(0) / 1_000_000;
        if get(&p.unit, "Type") == "oneshot" && get(&p.unit, "ActiveState") == "activating" {
            stale.jobs.push(p.unit.clone());
        } else if login.is_some() || (survives && get(&p.unit, "MainPID") != p.pid.to_string()) {
            left.entry(login.unwrap_or(&p.unit).to_string()).or_default().push(p);
        } else if by_timer {
            let list = if uptime.saturating_sub(started) < LONGEST_JOB { &mut stale.jobs } else { &mut stale.unsure };
            list.push(p.unit.clone());
        } else {
            stale.services.push(p.unit.clone());
        }
    }
    for list in [&mut stale.services, &mut stale.jobs, &mut stale.unsure] {
        list.sort();
        list.dedup();
    }
    for (unit, mut processes) in left {
        if processes.iter().any(|p| !AROUND_A_JOB.contains(&p.name.as_str())) {
            processes.retain(|p| !AROUND_A_JOB.contains(&p.name.as_str()));
        }
        stale.left.push((unit, processes.iter().map(|p| format!("{} (process {})", p.name, p.pid)).collect()));
    }
    stale
}

/// `None` without root: other users' process maps can't be read.
pub fn load_stale() -> Option<Stale> {
    let processes = parse_stale(&sys::exec_root_noninteractive(STALE_SCRIPT)?);
    let mut units: Vec<String> = processes.iter().map(|p| util::shell_word(&format!("{}.service", p.unit))).collect();
    units.sort();
    units.dedup();
    let cmd = format!("systemctl show -p {} {} 2>/dev/null", JUDGED_BY, units.join(" "));
    let shown = if units.is_empty() { String::new() } else { util::exec(&cmd, false, false).1 };
    let uptime = std::fs::read_to_string("/proc/uptime").ok().and_then(|t| t.split('.').next()?.parse().ok()).unwrap_or(0);
    Some(judge(&processes, &shown, uptime))
}

/// Restarting these by hand is not a good idea (or not possible): reboot instead. `lxcfs` takes /proc/meminfo and the like
/// away from every container that runs; the scripts of `rc-local` and cloud-init would run a second time.
const REBOOT_INSTEAD: &[&str] = &[
    "systemd",
    "systemd-*",
    "elogind",
    "dbus",
    "dbus-broker",
    "polkit",
    "getty@*",
    "serial-getty@*",
    "gdm*",
    "lightdm",
    "sddm",
    "lxdm",
    "xdm",
    "lxcfs",
    "virtlogd",
    "virtlockd",
    "xendomains",
    "rc-local",
    "cloud-*",
];
/// The connection you are working through can depend on these.
const NETWORK: &[&str] = &[
    "networking",
    "ifup@*",
    "NetworkManager",
    "ModemManager",
    "wpa_supplicant*",
    "dhcpcd*",
    "wg-quick@*",
    "openvpn*",
    "strongswan*",
    "ipsec",
    "tailscaled",
    "zerotier-one",
    "netbird*",
    "nebula*",
    "tinc*",
    "frr",
    "bird*",
    "quagga*",
];

fn any_of(unit: &str, globs: &[&str]) -> bool {
    globs.iter().any(|g| sys::wildcard_match(g, unit))
}

/// Services that still run code an update replaced. Docker gets a finding of its own: restarting it is a decision about
/// the containers. `docker`: what its restart does to them, `None` when that can't be asked. `with_containerd`: Docker
/// restarts whenever containerd does.
pub fn stale_findings(stale: &Stale, docker: Option<&RestartFacts>, with_containerd: bool) -> Vec<sys::Finding> {
    let gray = |t: &str| color::gray(t);
    let (dockers, others): (Vec<String>, Vec<String>) =
        stale.services.iter().cloned().partition(|u| u == "docker" || (with_containerd && u == "containerd"));
    let network: Vec<String> = others.iter().filter(|u| any_of(u, NETWORK)).cloned().collect();
    let reboot = others.len() > 4 || !network.is_empty() || others.iter().any(|u| any_of(u, REBOOT_INSTEAD));
    let mut out = Vec::new();
    if !others.is_empty() {
        let mut f = sys::warn(
            "old-code-running",
            format!("{} service(s) still run code an update replaced on disk, without its fix: {}", others.len(), names_preview(&others)),
        );
        let mut details = Vec::new();
        if !network.is_empty() {
            details.push(gray(&format!("a restart of {} by hand can cut your connection: reboot instead", listed(&network, 3))));
        }
        if reboot && let Some(effect) = docker.and_then(|d| d.after_reboot(4)) {
            details.push(gray(&format!("with a reboot, {}", effect)));
        }
        f = f.with_details(details);
        let units: Vec<String> = others.iter().map(|u| util::shell_word(u)).collect();
        out.push(f.with_fix(&if reboot { "sudo reboot".to_string() } else { format!("sudo systemctl restart {}", units.join(" ")) }));
    }
    // a reboot ends them, and takes Docker along
    for (unit, programs) in stale.left.iter().filter(|_| !reboot) {
        let more = if programs.len() == 1 { "runs" } else { "run" };
        let message =
            format!("{}, started by {}, still {} code an update replaced on disk, without its fix", listed(programs, 4), unit, more);
        let what = match unit.as_str() {
            "cron" | "crond" | "cronie" | "atd" => {
                "A program that an @reboot line started has to be ended and started again by hand; a job that is just at work ends by itself"
            }
            "ssh" | "sshd" => "It ends with its login",
            _ => "It has the old code until it is started again itself",
        };
        let details = vec![gray(&format!("a restart of {} does not end that. {}", unit, what))];
        out.push(sys::warn(format!("old-code-running:{}", unit), message).with_details(details));
    }
    for unit in stale.unsure.iter().filter(|_| !reboot) {
        let message = format!("{}, started by its timer days ago, still runs code an update replaced on disk, without its fix", unit);
        let restart = format!("sudo systemctl restart {}", util::shell_word(unit));
        let details = vec![gray(&format!("a job ends by itself, and a restart cuts it short. A service that always runs: {}", restart))];
        out.push(sys::warn(format!("old-code-running:{}", unit), message).with_details(details));
    }
    if !stale.jobs.is_empty() {
        let what = match (reboot, stale.jobs.len()) {
            (true, 1) => "wait for its end before the reboot",
            (true, _) => "wait for their end before the reboot",
            (false, 1) => "it ends by itself: nothing to do",
            (false, _) => "they end by themselves: nothing to do",
        };
        out.push(sys::info(format!("at work right now, with code an update replaced: {} ({})", listed(&stale.jobs, 4), what)));
    }
    if !dockers.is_empty() && !reboot {
        let restart = format!("sudo systemctl restart {}", dockers.join(" "));
        let (_, effect) = restart_effect(docker, None);
        let message = if dockers.iter().any(|u| u == "docker") {
            format!("Docker still runs its old version, without the fixes of the installed one. When it restarts, {}", effect)
        } else {
            format!(
                "containerd still runs its old version, without the fixes of the installed one. When it restarts, Docker restarts \
                 with it, because docker.service requires it here; {}",
                effect
            )
        };
        let f = sys::warn("old-code-running:docker", message);
        // paste-safe only when no container stops, and none that was stopped starts
        let harmless = docker.is_some_and(|d| (d.running == 0 || d.live_restore) && d.revived.is_empty());
        out.push(if harmless { f.with_fix(&restart) } else { f.with_details(vec![gray(&format!("when it suits you: {}", restart))]) });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_stale() {
        let out = "root|0::/init.scope\n\
                   1|0::/init.scope|systemd\n\
                   412|0::/system.slice/nginx.service|nginx\n\
                   413|0::/system.slice/nginx.service|nginx\n\
                   700|0::/user.slice/user-1000.slice/session-3.scope|sshd\n\
                   701|0::/user.slice/user-1000.slice/user@1000.service/app.slice/dbus.service|dbus-daemon\n\
                   802|1:name=systemd:/system.slice/system-postgresql.slice/postgresql@15-main.service|postgres\n\
                   900|0::/system.slice/redis-server.service|we|ird:name\n\
                   950|0::/system.slice/docker-abc.scope|nginx\n\
                   951|0::/system.slice/docker-abc.scope/system.slice/ssh.service|sshd\n\
                   952|0::/machine.slice/systemd-nspawn@x.service/payload/system.slice/cron.service|cron\n\
                   953|0::/kubepods/burstable/pod1/abc|app\n\
                   960|0::/system.slice/containerd.service|containerd-shim\n\
                   961|0::/system.slice/docker.service/extra|dockerd\n";
        let units = |out: &str| judge(&parse_stale(out), "", 0).services;
        assert_eq!(units(out), ["docker", "nginx", "postgresql@15-main", "redis-server", "systemd"]);
        assert_eq!(parse_stale(out)[1], OldProcess { unit: "nginx".into(), pid: 412, name: "nginx".into() });
        // inside a container that runs systemd, its own services sit under the container's cgroup
        let inside = "root|1:name=systemd:/docker/abc/init.scope\n\
                      30|1:name=systemd:/docker/abc/system.slice/cron.service|cron\n\
                      31|1:name=systemd:/docker/abcdef/system.slice/ssh.service|sshd\n\
                      32|1:name=systemd:/system.slice/nginx.service|nginx\n";
        assert_eq!(units(inside), ["cron"]);
        // PID 1 of an application container is the application, not systemd
        assert!(parse_stale("root|0::/\n1|0::/|sh\n").is_empty());
        assert_eq!(units("root|0::/init.scope\n1|0::/init.scope|init\n"), ["systemd"]);
        assert!(parse_stale("").is_empty());
    }

    fn list(units: &[&str]) -> Stale {
        Stale { services: units.iter().map(|u| u.to_string()).collect(), ..Default::default() }
    }

    #[test]
    fn test_what_a_restart_does_not_end() {
        let processes = "root|0::/init.scope\n\
             700|0::/system.slice/cron.service|cron\n\
             811|0::/system.slice/cron.service|cron\n\
             812|0::/system.slice/cron.service|sh\n\
             813|0::/system.slice/cron.service|python3\n\
             820|0::/system.slice/atd.service|sh\n\
             830|0::/system.slice/ssh.service|sshd-session\n\
             840|0::/system.slice/system-ssh.slice/ssh@3-10.0.0.1:22-10.0.0.2:4711.service|sshd\n\
             900|0::/system.slice/borg.service|borg\n\
             910|0::/system.slice/firewall-up.service|tail\n\
             920|0::/system.slice/containerd.service|containerd\n\
             930|0::/system.slice/nginx.service|nginx\n\
             940|0::/system.slice/dump.service|pg_dump\n\
             950|0::/system.slice/mirror.service|rclone\n";
        let unit = |id: &str, kind: &str, state: &str, main: u32, kill: &str| {
            format!("Type={}\nMainPID={}\nId={}.service\nActiveState={}\nKillMode={}\n", kind, main, id, state, kill)
        };
        let day = 86_400_u64;
        let timed = |id: &str, main: u32, started: u64| {
            let text = unit(id, "simple", "active", main, "control-group");
            format!("{}TriggeredBy={}.timer\nExecMainStartTimestampMonotonic={}\n", text, id, started * 1_000_000)
        };
        let shown = [
            unit("cron", "simple", "active", 700, "process"),
            unit("atd", "forking", "active", 600, "process"),
            unit("ssh", "notify", "active", 601, "process"),
            unit("ssh@3-10.0.0.1:22-10.0.0.2:4711", "simple", "active", 840, "process"),
            // a backup that runs now: a restart would cut it short
            unit("borg", "oneshot", "activating", 900, "control-group"),
            unit("firewall-up", "oneshot", "active", 0, "control-group"),
            unit("containerd", "notify", "active", 602, "process"),
            unit("nginx", "forking", "active", 929, "mixed"),
            // started by a timer, without `Type=oneshot`: systemd calls it active while it is at work
            timed("dump", 940, 30 * day - 600),
            // since the boot: a service that a timer keeps alive, or a job that hangs
            timed("mirror", 950, 60),
        ];
        let stale = judge(&parse_stale(processes), &shown.join("\n"), 30 * day);
        assert_eq!(stale.services, ["containerd", "cron", "firewall-up", "nginx"], "cron itself is old as well");
        assert_eq!((&stale.jobs, &stale.unsure), (&vec!["borg".to_string(), "dump".to_string()], &vec!["mirror".to_string()]));
        // on a server that was started today, it can be both
        assert_eq!(judge(&parse_stale(processes), &shown.join("\n"), day).jobs, ["borg", "dump", "mirror"]);
        let left = |unit: &str, programs: &[&str]| (unit.to_string(), programs.iter().map(|p| p.to_string()).collect::<Vec<_>>());
        assert_eq!(
            stale.left,
            [
                left("atd", &["sh (process 820)"]),
                left("cron", &["python3 (process 813)"]),
                left("ssh", &["sshd-session (process 830)", "sshd (process 840)"])
            ]
        );
        let short = stale.short().unwrap();
        assert!(short.ends_with("started by ssh: sshd-session (process 830), sshd (process 840); started by a timer: mirror"), "{}", short);

        let f = stale_findings(&Stale { services: vec![], ..stale.clone() }, None, false);
        assert_eq!(
            f.iter().filter(|x| x.is_open()).map(|x| x.key.as_str()).collect::<Vec<_>>(),
            ["old-code-running:atd", "old-code-running:cron", "old-code-running:ssh", "old-code-running:mirror"]
        );
        assert!(f[3].fix.is_none() && f[3].details[0].contains("A service that always runs: sudo systemctl restart mirror"));
        assert_eq!(f[1].message, "python3 (process 813), started by cron, still runs code an update replaced on disk, without its fix");
        assert!(f[1].fix.is_none() && f[1].details[0].contains("a restart of cron does not end that. A program that an @reboot line"));
        assert!(f[4].level == Level::Info && f[4].message.contains("borg, dump (they end by themselves"), "{:?}", f[4]);
        // a reboot ends all of them, also the jobs
        let f = stale_findings(&Stale { services: vec!["systemd".into()], ..stale }, None, false);
        assert_eq!(f.iter().filter(|x| x.is_open()).count(), 1, "{:?}", f);
        assert!(f.last().unwrap().message.ends_with("borg, dump (wait for their end before the reboot)"), "{:?}", f);
        assert_eq!(Stale::default().short(), None);
        assert_eq!(list(&["nginx", "cron"]).short().as_deref(), Some("2 service(s): nginx, cron"));
    }

    #[test]
    fn test_what_to_do_with_old_code() {
        let few = stale_findings(&list(&["nginx", "cron"]), None, false);
        assert_eq!(
            (few.len(), few[0].key.as_str(), few[0].fix.as_deref()),
            (1, "old-code-running", Some("sudo systemctl restart nginx cron"))
        );
        // lxcfs: /proc/meminfo of every running container would be gone; rc-local, cloud-final: their scripts would run again
        for unit in ["systemd", "lxcfs", "rc-local", "cloud-final", "virtlogd"] {
            assert_eq!(stale_findings(&list(&["nginx", unit]), None, false)[0].fix.as_deref(), Some("sudo reboot"), "{}", unit);
        }
        assert_eq!(stale_findings(&list(&["a", "b", "c", "d", "e"]), None, false)[0].fix.as_deref(), Some("sudo reboot"));
        let odd = stale_findings(&list(&["cron", r"postgresql@15-my\x2dcluster"]), None, false);
        assert_eq!(odd[0].fix.as_deref(), Some(r"sudo systemctl restart cron 'postgresql@15-my\x2dcluster'"));
        // `systemctl restart networking` over SSH is how one loses a server
        for unit in ["networking", "wg-quick@wg0", "tailscaled", "NetworkManager", "frr", "bird6", "tinc@home"] {
            let f = &stale_findings(&list(&["nginx", unit]), None, false)[0];
            assert!(f.fix.as_deref() == Some("sudo reboot") && f.details[0].contains("can cut your connection"), "{}: {:?}", unit, f);
        }
    }

    #[test]
    fn test_docker_with_old_code_is_a_decision_about_containers() {
        // A9: the old fix line was a bare `systemctl restart docker`, which stopped every container without a word
        let facts = RestartFacts { running: 3, stay_stopped: vec!["web2".into()], ..Default::default() };
        let f = stale_findings(&list(&["docker", "nginx"]), Some(&facts), false);
        assert_eq!(f.iter().map(|x| x.key.as_str()).collect::<Vec<_>>(), ["old-code-running", "old-code-running:docker"]);
        assert_eq!(f[0].fix.as_deref(), Some("sudo systemctl restart nginx"));
        assert!(f[1].fix.is_none() && f[1].details[0].contains("sudo systemctl restart docker"), "{:?}", f[1]);
        assert!(f[1].message.contains("the 3 running container(s) stop; 1 of them will STAY stopped") && f[1].message.contains("web2"));
        // nothing stops: the command can be pasted
        for harmless in [RestartFacts::default(), RestartFacts { live_restore: true, ..facts.clone() }] {
            let f = stale_findings(&list(&["docker"]), Some(&harmless), false);
            assert_eq!(f[0].fix.as_deref(), Some("sudo systemctl restart docker"));
        }
        assert!(stale_findings(&list(&["docker"]), None, false)[0].fix.is_none(), "unknown containers are not restarted");
        // a stopped container that Docker starts: nothing to paste
        let revives = RestartFacts { live_restore: true, revived: vec!["db-old".into()], ..facts.clone() };
        let f = stale_findings(&list(&["docker"]), Some(&revives), false);
        assert!(f[0].fix.is_none() && f[0].message.contains("by its restart policy: db-old. To keep a stopped one down"), "{:?}", f);
        let f = stale_findings(&list(&["systemd"]), Some(&RestartFacts { revived: vec!["db-old".into()], ..Default::default() }), false);
        assert!(f[0].details[0].contains("with a reboot, Docker also starts 1 that is stopped now"), "{:?}", f);
        // containerd stops no container, except where docker.service cannot run without it
        let below = || list(&["containerd", "nginx"]);
        assert_eq!(stale_findings(&below(), Some(&facts), false)[0].fix.as_deref(), Some("sudo systemctl restart containerd nginx"));
        let f = stale_findings(&below(), Some(&facts), true);
        assert_eq!(f[0].fix.as_deref(), Some("sudo systemctl restart nginx"));
        assert!(f[1].key == "old-code-running:docker" && f[1].fix.is_none(), "{:?}", f[1]);
        assert!(f[1].message.contains("Docker restarts with it") && f[1].message.contains("web2"), "{}", f[1].message);
        let f = stale_findings(&list(&["containerd", "docker"]), Some(&RestartFacts::default()), true);
        assert_eq!((f.len(), f[0].fix.as_deref()), (1, Some("sudo systemctl restart containerd docker")));
        // a reboot covers Docker too, and the containers are named
        let f = stale_findings(&list(&["docker", "systemd"]), Some(&facts), false);
        assert!(f.len() == 1 && f[0].details[0].contains("web2"), "{:?}", f);
    }

    fn up(name: &str, old: &str, new: &str) -> Upgrade {
        Upgrade { name: name.into(), old: old.into(), new: new.into(), ..Default::default() }
    }

    #[test]
    fn test_docker_note_says_what_really_happens() {
        let facts = RestartFacts { running: 3, stay_stopped: vec!["web2".into()], ..Default::default() };
        let note = |pkgs: Vec<Upgrade>, distro: &str, docker: Option<RestartFacts>| {
            let ctx = ImpactCtx { distro: distro.into(), docker, ..Default::default() };
            docker_note(&Pending { upgrades: pkgs, ..Default::default() }, &ctx).unwrap()
        };
        let ce = |to: &str| vec![up("docker-ce", "5:27.5.0-1~debian.12~bookworm", to), up("docker-ce-cli", "5:27.5.0-1", to)];

        // Docker's own package restarts the daemon
        let (level, text) = note(ce("5:27.5.1-1~debian.12~bookworm"), "debian", Some(facts.clone()));
        assert_eq!(level, Level::Warn);
        assert!(text.starts_with(
            "Docker is updated (docker-ce): its daemon restarts; the 3 running container(s) stop; 1 of them will STAY stopped"
        ));
        assert!(text.contains("docker update --restart unless-stopped"), "{}", text);
        assert!(text.contains("One that was started with --rm can't have a policy: it is gone then"), "{}", text);
        let back = RestartFacts { running: 3, ..Default::default() };
        let (level, text) = note(ce("5:27.5.1-1"), "debian", Some(back.clone()));
        assert!(level == Level::Info && text.contains("come back by themselves"), "{}", text);
        // live-restore bridges a patch update, not a new version
        let live = RestartFacts { live_restore: true, ..facts.clone() };
        let (level, text) = note(ce("5:27.5.1-1"), "debian", Some(live.clone()));
        assert!(level == Level::Info && text.contains("keep running"), "{}", text);
        let (level, text) = note(ce("5:28.0.0-1"), "debian", Some(live));
        assert!(level == Level::Warn && text.contains("only covers patch updates") && text.contains("web2"), "{}", text);
        let (level, text) = note(ce("5:28.0.0-1"), "debian", None);
        assert!(level == Level::Warn && text.contains("can't be asked"), "{}", text);
        // installed, but no daemon runs: nothing can stop
        let (level, text) = note(ce("5:28.0.0-1"), "debian", Some(RestartFacts::default()));
        assert!(level == Level::Info && text.ends_with("its daemon restarts; no container is running now"), "{}", text);
        if let Ok(me) = std::fs::read_to_string("/proc/self/comm") {
            assert!(may_run(me.trim_end()) && !may_run("no-such-daemon"));
        }

        // A9: Debian's docker.io does not restart the daemon: no warning about containers that stop now
        let io = || vec![up("docker.io", "26.1.5+dfsg1-9", "26.1.5+dfsg1-9+deb13u1")];
        let (level, text) = note(io(), "debian", Some(facts.clone()));
        assert!(level == Level::Info && text.contains("no container stops now"), "{}", text);
        assert!(
            text.contains("until you restart it (sudo systemctl restart docker). At that moment, the 3 running container(s) stop"),
            "{}",
            text
        );
        // Ubuntu's asks, and no is the default
        let (level, text) = note(io(), "ubuntu", Some(facts.clone()));
        assert!(level == Level::Info && text.contains("asks whether it may restart Docker now. No is the default"), "{}", text);

        // containerd alone stops nothing, unless docker.service cannot run without it
        let (level, text) = note(vec![up("containerd.io", "1.7.24-1", "1.7.27-1")], "debian", Some(facts.clone()));
        assert!(level == Level::Info && text.contains("running containers and Docker are not affected"), "{}", text);
        let p = Pending { upgrades: vec![up("containerd.io", "1.7.24-1", "1.7.27-1")], ..Default::default() };
        let ctx = ImpactCtx { docker: Some(facts), docker_requires_containerd: true, ..Default::default() };
        let (level, text) = docker_note(&p, &ctx).unwrap();
        assert!(level == Level::Warn && text.contains("Docker with it") && text.contains("web2"), "{}", text);
        // the command line client changes nothing that runs
        let p = Pending { upgrades: vec![up("docker-ce-cli", "5:27.5.0-1", "5:27.5.1-1")], ..Default::default() };
        assert!(docker_note(&p, &ctx).is_none() && !touches_docker(&p));
        assert_eq!(docker_version("5:27.5.1-1~debian.12~bookworm"), Some((27, 5)));
        assert_eq!(docker_version("20.10.24+dfsg1-1+deb12u1"), Some((20, 10)));
    }

    #[test]
    fn test_scripts_that_ask_for_a_reboot() {
        // Debian 13's dbus, Debian 12's and Ubuntu's, and OpenSSL of Ubuntu 22.04
        let trixie = "if [ \"$1\" = configure ] && [ -n \"$2\" ]; then\n    touch /run/reboot-required || true\nfi\n";
        let older = "    if pidof -c /bin/dbus-daemon /usr/bin/dbus-daemon >/dev/null; then\n        touch /var/run/reboot-required || true\n    fi\n";
        let jammy = "    if [ ! -z \"$2\" ] && [ ! -x /usr/lib/needrestart/apt-pinvoke ] ; then\n\tif [ -x /usr/share/update-notifier/notify-reboot-required ]; then\n\t\t/usr/share/update-notifier/notify-reboot-required\n\tfi\n    fi\n";
        assert!(script_asks(trixie, false, true, true) && script_asks(older, false, true, true));
        assert!(script_asks(trixie, false, true, false) && !script_asks(older, false, true, false), "no bus runs");
        assert!(script_asks(jammy, true, false, false) && !script_asks(jammy, false, false, true), "its tool is not in a container image");
        assert!(!script_asks(jammy, true, true, true), "needrestart takes care of it, and Ubuntu's servers have that");
        assert!(!script_asks("# touch /run/reboot-required\nldconfig\n", true, false, true) && !script_asks("", true, false, true));
        // nothing is claimed about packages that can ask but mostly do not
        let up = |name: &str| up(name, "1", "2");
        let p = Pending { upgrades: vec![up("docker.io"), up("libpam0g"), up("no-such-package")], ..Default::default() };
        assert!(reboot_askers(&p).is_empty());
    }

    #[test]
    fn test_needrestart_mode() {
        // the hook of Debian and of Ubuntu 22.04, and that of Ubuntu 24.04 and later
        let debian = "# needrestart - Restart daemons after library updates.\nDPkg::Post-Invoke {\"test -x /usr/lib/needrestart/apt-pinvoke && /usr/lib/needrestart/apt-pinvoke || true\"; };\n";
        let ubuntu = debian.replace("apt-pinvoke ||", "apt-pinvoke -m u ||");
        let shipped = "# Restart mode: (l)ist only, (i)nteractive or (a)utomatically.\n#$nrconf{restart} = 'i';\n#$nrconf{ui} = 'NeedRestart::UI::stdio';\n";
        assert_eq!(needrestart_mode(debian, shipped, None, false), Needrestart::Asks);
        assert_eq!(needrestart_mode(debian, shipped, None, true), Needrestart::Off, "nobody to ask: it only prints a list");
        assert_eq!(needrestart_mode(&ubuntu, shipped, None, false), Needrestart::Restarts);
        assert_eq!(needrestart_mode(&ubuntu, shipped, None, true), Needrestart::Restarts);
        // the admin's own setting
        let own = |mode: &str| format!("{}$nrconf{{restart}} = '{}';\n", shipped, mode);
        assert_eq!(needrestart_mode(&ubuntu, &own("l"), None, false), Needrestart::Off);
        assert_eq!(needrestart_mode(&ubuntu, &own("i"), None, false), Needrestart::Asks);
        assert_eq!(needrestart_mode(debian, &own("a"), None, true), Needrestart::Restarts);
        assert_eq!(needrestart_mode(debian, &own("a"), Some("l"), true), Needrestart::Off, "NEEDRESTART_MODE wins");
        assert_eq!(needrestart_mode("", shipped, None, false), Needrestart::Off);
    }
}

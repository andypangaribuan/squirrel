/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Starts and stops the workers of the tunnels, for the TUI and for the commands.

use super::config::{
    ActiveRecord, Process, Running, TunnelItem, TunnelStatus, current_timestamp, find_item, is_left_over, is_worker_alive, left_over_ssh,
    load_active, load_items, modify_active, running_in, safe_name_for_id, signal_zero_ok, validate_signal_pid, workers_of_everyone,
};
use super::worker;
use crate::util::{self, shell_word};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

/// Shown for a tunnel whose worker was killed while its program lives on.
const WORKER_GONE: &str = "its worker was killed: the tunnel may still work, but nobody starts it again (stop it, then start it)";

/// Non-blockingly reap any exited worker child processes spawned by this process (prevents TUI zombies).
pub fn reap_zombies() {
    #[cfg(unix)]
    loop {
        let mut status: libc::c_int = 0;
        let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
        if pid <= 0 {
            break;
        }
    }
}

fn wait_until(limit: Duration, done: impl Fn() -> bool) -> bool {
    let until = Instant::now() + limit;
    loop {
        reap_zombies();
        if done() {
            return true;
        }
        if Instant::now() >= until {
            return false;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// SIGTERM, and SIGKILL when that was not heard. The caller made sure that the PID is still the process it means.
fn end_process(pid: u32) {
    let Some(raw) = validate_signal_pid(pid).filter(|_| pid != std::process::id()) else { return };
    unsafe { libc::kill(raw, libc::SIGTERM) };
    if !wait_until(Duration::from_secs(2), || !signal_zero_ok(pid)) {
        unsafe { libc::kill(raw, libc::SIGKILL) };
        wait_until(Duration::from_secs(1), || !signal_zero_ok(pid));
    }
}

/// End the `ssh` or `docker run` of a worker that is gone.
pub fn end_left_over(record: &ActiveRecord) {
    if let Some(pid) = record.tunnel_pid
        && is_left_over(pid, record.worker_pid)
    {
        end_process(pid);
    }
}

/// The program of this sq. After `sq update` it lies under the same name, but the kernel calls the old file that still runs
/// `/usr/local/bin/sq (deleted)`: a list of tunnels that was open during the update would stop them and start none.
pub fn own_program() -> Result<PathBuf, String> {
    let program = std::env::current_exe().map_err(|e| format!("cannot find the running sq: {}", e))?;
    let there = replaced(&program.to_string_lossy()).unwrap_or(program);
    if there.exists() { Ok(there) } else { Err(format!("{} is not there any more: nothing can be started with it", there.display())) }
}

fn replaced(program: &str) -> Option<PathBuf> {
    program.strip_suffix(" (deleted)").map(PathBuf::from)
}

fn command_line(item: &TunnelItem) -> String {
    let command = worker::ssh_command(item);
    let words = std::iter::once(command.get_program()).chain(command.get_args());
    words.map(|w| w.to_string_lossy()).collect::<Vec<_>>().join(" ").split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Every `ssh` a killed worker left behind for exactly these settings, also when `active.json` knows nothing of it.
fn left_over_of<'a>(item: &TunnelItem, all: &'a [Process]) -> Vec<&'a Process> {
    // sq 2.1.35 and older started it without the time limit
    let known = |line: &str| line.replace(&format!(" -o {}", worker::CONNECT_TIMEOUT), "");
    let line = known(&command_line(item));
    all.iter().filter(|p| known(&p.command) == line).collect()
}

pub fn end_left_over_ssh(item: &TunnelItem) -> Vec<u32> {
    let all = left_over_ssh();
    let pids: Vec<u32> = left_over_of(item, &all).iter().map(|p| p.pid).collect();
    pids.iter().for_each(|&pid| end_process(pid));
    pids
}

/// A worker takes over the record of its tunnel: what a dead worker left there, for `end_left_over`.
pub fn claim(item: &TunnelItem, worker_pid: u32) -> Option<ActiveRecord> {
    let record = load_active().ok()?.remove(item.item_id())?;
    (record.worker_pid != worker_pid && !is_worker_alive(&record)).then_some(record)
}

/// The record of this tunnel, and the id it runs under. That is another one when the `id` in `items.json` was changed or
/// added since it started: then the name leads to it.
pub fn record_of<'a>(
    records: &'a BTreeMap<String, ActiveRecord>,
    items: &[TunnelItem],
    item: &TunnelItem,
) -> Option<(&'a String, &'a ActiveRecord)> {
    let id = item.item_id();
    let own = records.get_key_value(id).or_else(|| records.iter().find(|(_, r)| r.id == id));
    own.or_else(|| records.iter().find(|(key, r)| item_of(items, key, r).is_some_and(|i| i.item_id() == id)))
}

/// What runs of this tunnel, for `ls` and the TUI.
pub fn status_of(
    item: &TunnelItem,
    items: &[TunnelItem],
    active: &BTreeMap<String, ActiveRecord>,
    running: &Running,
) -> (TunnelStatus, Option<ActiveRecord>) {
    match record_of(active, items, item).filter(|(_, r)| running.has(r)) {
        Some((_, record)) => (record.status, Some(record.clone())),
        None => (TunnelStatus::Inactive, None),
    }
}

/// Returns `false` when it runs already.
pub fn start_tunnel(item: &TunnelItem) -> Result<bool, String> {
    if let Some(problem) = item.problem() {
        return Err(format!("{} (see items.json)", problem));
    }
    let item_id = item.item_id();
    reap_zombies();

    let exe = own_program()?;
    let items = load_items()?;

    // Check, spawn and record under ONE exclusive lock on active.json, so two quick starts (double Enter in
    // the TUI, or `sq tunnel start` from two terminals) cannot both launch a worker for the same tunnel.
    // The new worker's own first status write simply waits for this lock to be released.
    modify_active(|records| -> Result<bool, String> {
        if let Some((key, record)) = record_of(records, &items, item).map(|(k, r)| (k.clone(), r.clone())) {
            if is_worker_alive(&record) {
                return Ok(false);
            }
            end_left_over(&record);
            records.remove(&key);
        }

        let mut cmd = Command::new(&exe);
        cmd.arg("tunnel").arg("_watch").arg(item_id).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        cmd.env_remove(worker::UNIT_ENV);

        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }

        let child = cmd.spawn().map_err(|e| format!("Failed to spawn tunnel worker: {}", e))?;

        records.insert(
            item_id.to_string(),
            ActiveRecord {
                id: item_id.to_string(),
                name: item.name.clone(),
                worker_pid: child.id(),
                is_docker: item.is_docker(),
                status: TunnelStatus::Connecting,
                updated_at: current_timestamp(),
                item: Some(Box::new(item.clone())),
                sq: Some(crate::VERSION.to_string()),
                ..Default::default()
            },
        );
        Ok(true)
    })?
}

/// Ask a worker to stop, and wait for it: it ends its `ssh` or its container itself, which takes Docker a moment.
fn stop_worker(record: &ActiveRecord) -> Result<(), String> {
    let pid = record.worker_pid;
    // is_worker_alive() also confirms that the PID still belongs to the worker of this tunnel: a stale record whose PID was
    // reused by another process must never get that process (or its group) killed.
    let Some(raw) = validate_signal_pid(pid).filter(|_| pid != std::process::id() && is_worker_alive(record)) else { return Ok(()) };
    let send = |signal| unsafe {
        libc::kill(-raw, signal);
        libc::kill(raw, signal);
    };
    send(libc::SIGTERM);
    if wait_until(Duration::from_secs(10), || !signal_zero_ok(pid)) || !is_worker_alive(record) {
        return Ok(());
    }
    if let Some(unit) = &record.unit {
        // killed, it would be started again by systemd
        return Err(format!("its worker (PID {}) does not stop: sudo systemctl stop {}", pid, unit));
    }
    send(libc::SIGKILL);
    wait_until(Duration::from_secs(1), || !signal_zero_ok(pid));
    Ok(())
}

/// Returns `false` when nothing of it runs.
pub fn stop_tunnel(tunnel_id_or_name: &str) -> Result<bool, String> {
    reap_zombies();

    // what runs can be stopped, also when items.json cannot be read
    let items = load_items();
    let known = items.as_deref().unwrap_or_default();
    let record = modify_active(|active| {
        let by = |same: &dyn Fn(&ActiveRecord) -> bool| active.iter().find(|(_, r)| same(r)).map(|(k, _)| k.clone());
        let key = if active.contains_key(tunnel_id_or_name) { Some(tunnel_id_or_name.to_string()) } else { None };
        let key = key.or_else(|| by(&|r| r.id == tunnel_id_or_name)).or_else(|| by(&|r| r.name == tunnel_id_or_name));
        let new_id = || find_item(known, tunnel_id_or_name).and_then(|item| record_of(active, known, item)).map(|(k, _)| k.clone());
        key.or_else(new_id).and_then(|k| active.remove(&k))
    })?;

    let Some(record) = record else {
        return Ok(find_item(&items?, tunnel_id_or_name).is_some_and(stop_left_over));
    };

    if let Err(e) = stop_worker(&record) {
        let _ = modify_active(|active| active.entry(record.id.clone()).or_insert(record).worker_pid);
        return Err(e);
    }
    // Stop tunnel child process directly if still lingering
    end_left_over(&record);

    // Only invoke docker rm -f for Docker-backed tunnels (avoid stalling on SSH tunnels when Docker isn't running).
    // For legacy active.json entries written before `is_docker` was persisted, fall back to checking items.json.
    let is_docker_tunnel = record.is_docker || {
        let matched = if !record.id.is_empty() { known.iter().find(|i| i.item_id() == record.id) } else { None };
        matched.or_else(|| known.iter().find(|i| i.name == record.name)).is_some_and(|i| i.is_docker())
    };

    if is_docker_tunnel {
        let name = format!("sq-tunnel-{}", safe_name_for_id(if !record.id.is_empty() { &record.id } else { &record.name }));
        // another account can run a tunnel with the same id: then the container is that one's
        if worker_of_container(&name, 0).is_none() {
            worker::remove_container(&name);
        }
    }

    reap_zombies();
    Ok(true)
}

/// What killed workers left behind without a record in `active.json`: an older sq forgot a tunnel as soon as its worker
/// was gone.
#[derive(Debug, Default)]
pub struct LeftOver {
    pub ssh: Vec<Process>,
    pub containers: Vec<String>,
}

impl LeftOver {
    pub fn find(items: &[TunnelItem]) -> LeftOver {
        let containers = if items.iter().any(TunnelItem::is_docker) { left_over_containers() } else { Vec::new() };
        LeftOver { ssh: left_over_ssh(), containers }
    }

    /// Take out what belongs to this tunnel and say what it is.
    pub fn take(&mut self, item: &TunnelItem) -> Option<String> {
        if item.is_docker() {
            let i = self.containers.iter().position(|c| *c == item.container_name())?;
            return Some(format!("the container {}", self.containers.remove(i)));
        }
        let pids: Vec<u32> = left_over_of(item, &self.ssh).iter().map(|p| p.pid).collect();
        self.ssh.retain(|p| !pids.contains(&p.pid));
        pids.first().map(|pid| format!("ssh, PID {}", pid))
    }
}

/// The worker, of whichever account, that has the running container of this name; `me` does not count. A worker without
/// one has nothing to lose: two of them that only looked at each other would both wait for good.
pub fn worker_of_container(name: &str, me: u32) -> Option<u32> {
    let other = owner_of(name, &workers_of_everyone(), me)?;
    // as long as Docker does not answer, it may have one
    running_containers().is_none_or(|names| names.iter().any(|n| n == name)).then_some(other)
}

/// The names of the tunnel containers that run. `None`: Docker does not say.
fn running_containers() -> Option<Vec<String>> {
    let names = worker::docker_answer(&["ps", "--filter", "name=^sq-tunnel-", "--format", "{{.Names}}"], Duration::from_secs(5))?;
    Some(names.lines().map(str::trim).filter(|name| !name.is_empty()).map(str::to_string).collect())
}

fn owner_of(container: &str, workers: &[(u32, String)], me: u32) -> Option<u32> {
    let named = |id: &str| format!("sq-tunnel-{}", safe_name_for_id(id)) == container;
    workers.iter().find(|(pid, id)| *pid != me && named(id)).map(|(pid, _)| *pid)
}

/// The tunnel containers that no worker looks after, of this user or of another one.
fn left_over_containers() -> Vec<String> {
    let names = running_containers().unwrap_or_default();
    let workers = workers_of_everyone();
    names.into_iter().filter(|name| owner_of(name, &workers, 0).is_none()).collect()
}

fn stop_left_over(item: &TunnelItem) -> bool {
    if !item.is_docker() {
        return !end_left_over_ssh(item).is_empty();
    }
    let name = item.container_name();
    let there = left_over_containers().contains(&name);
    if there {
        worker::remove_container(&name);
    }
    there
}

/// Drops records of which nothing runs any more and returns the remaining ones, with what runs of them (pass it to
/// `get_item_status`). Liveness is checked with one `ps` call for all records, the records are read under a shared lock,
/// and the exclusive lock is only taken when something actually has to be removed.
pub fn sync_active_records() -> (BTreeMap<String, ActiveRecord>, Running) {
    reap_zombies();
    let mut active = load_active().unwrap_or_default();
    let running = running_in(&active);

    let dead: Vec<(String, u32)> = active.iter().filter(|(_, r)| !running.has(r)).map(|(k, r)| (k.clone(), r.worker_pid)).collect();
    if !dead.is_empty() {
        let _ = modify_active(|records| {
            for (key, pid) in &dead {
                // Only remove it if the record still belongs to the dead worker (a new one may have replaced it)
                if records.get(key).is_some_and(|r| r.worker_pid == *pid) {
                    records.remove(key);
                }
            }
        });
        for (key, _) in &dead {
            active.remove(key);
        }
    }
    for record in active.values_mut().filter(|r| !running.has_worker(r)) {
        record.status = TunnelStatus::Disconnected;
        record.last_error = Some(WORKER_GONE.to_string());
    }

    (active, running)
}

pub fn stop_all_tunnels() -> Result<usize, String> {
    let mut count = 0;
    let mut failed = Vec::new();
    for key in load_active()?.keys() {
        match stop_tunnel(key) {
            Ok(stopped) => count += usize::from(stopped),
            Err(e) => failed.push(format!("{}: {}", key, e)),
        }
    }
    if failed.is_empty() { Ok(count) } else { Err(failed.join("; ")) }
}

/// Would systemd start this unit again when its worker ends with an error? After `sq tunnel boot remove` it knows nothing of
/// that any more, although the worker still runs in the unit.
fn systemd_starts_again(unit: &str) -> bool {
    let (is_err, show) = util::exec(&format!("systemctl show -p LoadState,Restart -- {} 2>/dev/null", shell_word(unit)), false, false);
    !is_err && starts_again(&show)
}

fn starts_again(show: &str) -> bool {
    let is = |line: &str| show.lines().any(|l| l.trim() == line);
    is("LoadState=loaded") && ["on-failure", "always"].iter().any(|r| is(&format!("Restart={}", r)))
}

/// Stop a tunnel and start it with the settings of now. One that systemd started stays with systemd: its worker is asked
/// to end in a way that makes systemd start it again, which needs no root.
pub fn restart_tunnel(item: &TunnelItem) -> Result<(), String> {
    if let Some(problem) = item.problem() {
        return Err(format!("{} (see items.json)", problem));
    }
    // before anything is stopped: without it nothing could be started again
    own_program()?;
    let items = load_items()?;
    let record = record_of(&load_active()?, &items, item).map(|(key, r)| (key.clone(), r.clone()));
    if let Some((key, record)) = &record
        // under its former id the unit would not find it in items.json any more
        && key == item.item_id()
        && let Some(unit) = record.unit.as_deref().filter(|u| systemd_starts_again(u))
        && let Some(raw) = validate_signal_pid(record.worker_pid).filter(|_| is_worker_alive(record))
    {
        unsafe { libc::kill(raw, libc::SIGUSR1) };
        let started_again = || {
            let now = load_active().unwrap_or_default().remove(key);
            now.is_some_and(|r| r.worker_pid != record.worker_pid && is_worker_alive(&r))
        };
        return if wait_until(Duration::from_secs(30), started_again) {
            Ok(())
        } else {
            Err(format!("systemd did not start it again: systemctl status {}", shell_word(unit)))
        };
    }
    if let Some((key, _)) = &record {
        stop_tunnel(key)?;
    }
    start_tunnel(item).map(|_| ())
}

/// Restart every tunnel that runs. Returns how many, and the names of those that stay as they are because they are not in
/// `items.json` any more: they could be stopped, but not started again.
pub fn restart_all_tunnels() -> Result<(usize, Vec<String>), String> {
    let active = load_active()?;
    let items = load_items()?;
    let (mut count, mut left, mut failed) = (0, Vec::new(), Vec::new());
    for (key, record) in &active {
        let Some(item) = item_of(&items, key, record) else {
            left.push(record.name.clone());
            continue;
        };
        match restart_tunnel(item) {
            Ok(()) => count += 1,
            Err(e) => failed.push(format!("{}: {}", item.name, e)),
        }
    }
    if failed.is_empty() { Ok((count, left)) } else { Err(failed.join("; ")) }
}

/// The item a record was started from: by its id, and by its name only when no id fits (two items can have the same name).
pub fn item_of<'a>(items: &'a [TunnelItem], key: &str, record: &ActiveRecord) -> Option<&'a TunnelItem> {
    items.iter().find(|i| i.item_id() == key || i.item_id() == record.id).or_else(|| items.iter().find(|i| i.name == record.name))
}

#[derive(Debug)]
pub enum Waited {
    Connected,
    /// The worker has ended.
    Ended,
    /// Still trying, with the reason of the last failure.
    NotYet(Option<String>),
}

/// Watch a tunnel until connections get through. `news` hears why a try failed, once for each reason.
pub fn wait_until_connected(item: &TunnelItem, limit: Duration, mut news: impl FnMut(&str)) -> Waited {
    let until = Instant::now() + limit;
    let mut told: Option<String> = None;
    let items = load_items().unwrap_or_default();
    loop {
        reap_zombies();
        let active = load_active().unwrap_or_default();
        let Some((_, record)) = record_of(&active, &items, item).filter(|(_, r)| is_worker_alive(r)) else { return Waited::Ended };
        if record.status == TunnelStatus::Connected {
            return Waited::Connected;
        }
        if record.last_error.is_some() && record.last_error != told {
            told = record.last_error.clone();
            news(told.as_deref().unwrap_or_default());
        }
        if Instant::now() >= until {
            return Waited::NotYet(told);
        }
        thread::sleep(Duration::from_millis(250));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(id: &str, name: &str, kind: &str) -> TunnelItem {
        TunnelItem {
            id: Some(id.to_string()),
            name: name.to_string(),
            tunnel_type: kind.to_string(),
            local_port: 3210,
            ..Default::default()
        }
    }

    #[test]
    fn test_restart_matching_prioritizes_id_over_name() {
        let items = [
            item("db_v2_id_prod_01", "db2 prod main", "ssh-tunnel"),
            item("db_v2_id_prod_01_bastion", "db2 prod main", "docker-gcloud-tunnel"),
        ];
        let key = "db_v2_id_prod_01_bastion";
        let record = ActiveRecord { id: key.to_string(), name: "db2 prod main".to_string(), ..Default::default() };
        let matched = item_of(&items, key, &record).expect("should match");
        assert_eq!(matched.item_id(), key, "Must match bastion item by ID, not first item with same name");
        assert_eq!(matched.tunnel_type, "docker-gcloud-tunnel");
        // the id is gone from items.json: the name decides
        assert_eq!(item_of(&items[..1], key, &record).map(TunnelItem::item_id), Some("db_v2_id_prod_01"));
        let other = ActiveRecord { id: "x".into(), name: "y".into(), ..Default::default() };
        assert!(item_of(&items, "x", &other).is_none());
    }

    #[test]
    fn test_record_of_finds_a_tunnel_whose_id_was_changed() {
        let records = |keys: &[&str]| -> BTreeMap<String, ActiveRecord> {
            keys.iter()
                .map(|k| (k.to_string(), ActiveRecord { id: k.to_string(), name: "db".into(), worker_pid: 7, ..Default::default() }))
                .collect()
        };
        let found = |records: &BTreeMap<String, ActiveRecord>, items: &[TunnelItem], i: usize| {
            record_of(records, items, &items[i]).map(|(key, _)| key.clone())
        };
        let (a, b) = (item("a", "db", "ssh"), item("b", "db", "ssh"));
        let both = [a.clone(), b.clone()];
        assert_eq!(found(&records(&["a"]), &both, 0).as_deref(), Some("a"));
        assert_eq!(found(&records(&["a"]), &both, 1), None, "another item with the same name is not running");
        // `a` is now called `b`: that is the tunnel which runs
        assert_eq!(found(&records(&["a"]), std::slice::from_ref(&b), 0).as_deref(), Some("a"));
        // it had no id when it was started, and got one since
        assert_eq!(found(&records(&["db"]), std::slice::from_ref(&b), 0).as_deref(), Some("db"));
        // its own record comes first
        assert_eq!(found(&records(&["a", "b"]), std::slice::from_ref(&b), 0).as_deref(), Some("b"));

        let active = records(&["a"]);
        let running = Running::with(&[&active["a"]]);
        assert_eq!(status_of(&b, std::slice::from_ref(&b), &active, &running).1.map(|r| r.id).as_deref(), Some("a"));
        assert!(status_of(&b, &both, &active, &running).1.is_none());
        assert_eq!(status_of(&a, &both, &active, &Running::default()).0, TunnelStatus::Inactive, "its worker is dead");
    }

    #[test]
    fn test_program_that_was_replaced_by_an_update() {
        assert_eq!(replaced("/usr/local/bin/sq (deleted)"), Some(PathBuf::from("/usr/local/bin/sq")));
        assert_eq!(replaced("/usr/local/bin/sq"), None);
        assert!(own_program().unwrap().exists());
    }

    #[test]
    fn test_restart_is_only_left_to_systemd_when_it_starts_the_unit_again() {
        assert!(starts_again("Restart=on-failure\nLoadState=loaded\n"));
        // after `sq tunnel boot remove`: the file is gone, the worker still runs
        assert!(!starts_again("Restart=no\nLoadState=not-found\n"));
        assert!(!starts_again("Restart=no\nLoadState=loaded\n"));
        assert!(!starts_again(""), "no systemd here");
    }

    #[test]
    fn test_container_belongs_to_the_worker_with_its_id() {
        let workers = [(10, "db".to_string()), (11, "main db".to_string())];
        assert_eq!(owner_of("sq-tunnel-db", &workers, 0), Some(10));
        assert_eq!(owner_of("sq-tunnel-db", &workers, 10), None, "its own worker");
        assert_eq!(owner_of(&format!("sq-tunnel-{}", safe_name_for_id("main db")), &workers, 0), Some(11));
        assert_eq!(owner_of("sq-tunnel-other", &workers, 0), None);
    }

    #[test]
    fn test_ssh_of_an_older_sq_is_still_recognized() {
        let db = TunnelItem { host: Some("gate".into()), ..item("db", "db", "ssh-tunnel") };
        let line = command_line(&db);
        let process = |command: &str| super::super::config::process(12, 11, command);
        let older = line.replace(&format!(" -o {}", worker::CONNECT_TIMEOUT), "");
        assert_ne!(line, older);
        let all = [process(&older), process(&line), process(&line.replace("gate", "gate2"))];
        assert_eq!(left_over_of(&db, &all).len(), 2);
    }

    #[test]
    fn test_validate_signal_pid_rejects_kill_minus_one_hazards() {
        assert_eq!(validate_signal_pid(0), None);
        assert_eq!(validate_signal_pid(1), None);
        assert_eq!(validate_signal_pid(u32::MAX), None);
        assert_eq!(validate_signal_pid(0x8000_0000), None);
        assert_eq!(validate_signal_pid(4242), Some(4242));
    }
}

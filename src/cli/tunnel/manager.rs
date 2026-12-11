/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

use super::config::{
    ActiveRecord, TunnelItem, TunnelStatus, current_timestamp, is_tunnel_child_alive, is_worker_alive, live_workers_in, load_active,
    load_items, modify_active, safe_name_for_id, validate_signal_pid,
};
use std::{
    collections::{BTreeMap, HashSet},
    process::{Command, Stdio},
    thread,
    time::Duration,
};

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

pub fn start_tunnel(item: &TunnelItem) -> Result<(), String> {
    let item_id = item.item_id();
    reap_zombies();

    let exe = std::env::current_exe().map_err(|e| format!("Failed to find current executable: {}", e))?;

    // Check, spawn and record under ONE exclusive lock on active.json, so two quick starts (double Enter in
    // the TUI, or `sq tunnel start` from two terminals) cannot both launch a worker for the same tunnel.
    // The new worker's own first status write simply waits for this lock to be released.
    modify_active(|records| -> Result<(), String> {
        let running_record = records
            .get(item_id)
            .or_else(|| records.values().find(|r| r.id == item_id))
            .or_else(|| if item.id.is_none() { records.values().find(|r| r.name == item.name) } else { None });
        if let Some(record) = running_record
            && is_worker_alive(record.worker_pid)
        {
            return Ok(());
        }

        let mut cmd = Command::new(&exe);
        cmd.arg("tunnel").arg("_watch").arg(item_id).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());

        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }

        let child = cmd.spawn().map_err(|e| format!("Failed to spawn tunnel worker: {}", e))?;
        let worker_pid = child.id();

        records.insert(
            item_id.to_string(),
            ActiveRecord {
                id: item_id.to_string(),
                name: item.name.clone(),
                worker_pid,
                tunnel_pid: None,
                is_docker: item.is_docker(),
                status: TunnelStatus::Connecting,
                updated_at: current_timestamp(),
                connected_at: None,
                last_error: None,
                retry_count: 0,
            },
        );
        Ok(())
    })?
}

pub fn stop_tunnel(tunnel_id_or_name: &str) -> Result<bool, String> {
    reap_zombies();

    let record = modify_active(|active| {
        let target_key = if active.contains_key(tunnel_id_or_name) {
            Some(tunnel_id_or_name.to_string())
        } else {
            active
                .iter()
                .find_map(|(k, v)| if v.id == tunnel_id_or_name { Some(k.clone()) } else { None })
                .or_else(|| active.iter().find_map(|(k, v)| if v.name == tunnel_id_or_name { Some(k.clone()) } else { None }))
        };

        target_key.and_then(|k| active.remove(&k))
    })?;

    let record = match record {
        Some(r) => r,
        None => return Ok(false),
    };

    let my_pid = std::process::id();

    // Stop worker process and its process group safely (never pass <= 1 or negative-wrapped PID to kill!).
    // is_worker_alive() also confirms the PID still belongs to an `sq tunnel _watch` worker: a stale record
    // whose PID was reused by an unrelated process must never get that process (or its group) killed.
    if record.worker_pid != my_pid
        && let Some(raw_pid) = validate_signal_pid(record.worker_pid)
        && is_worker_alive(record.worker_pid)
    {
        unsafe {
            libc::kill(-raw_pid, libc::SIGTERM);
            libc::kill(raw_pid, libc::SIGTERM);
        }

        for _ in 0..10 {
            reap_zombies();
            if !is_worker_alive(record.worker_pid) {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }

        if is_worker_alive(record.worker_pid) {
            unsafe {
                libc::kill(-raw_pid, libc::SIGKILL);
                libc::kill(raw_pid, libc::SIGKILL);
            }
            thread::sleep(Duration::from_millis(50));
            reap_zombies();
        }
    }

    // Stop tunnel child process directly if still lingering
    if let Some(tunnel_pid) = record.tunnel_pid
        && tunnel_pid != my_pid
        && let Some(raw_tpid) = validate_signal_pid(tunnel_pid)
        && is_tunnel_child_alive(tunnel_pid)
    {
        unsafe {
            libc::kill(raw_tpid, libc::SIGTERM);
        }
        thread::sleep(Duration::from_millis(50));
        if is_tunnel_child_alive(tunnel_pid) {
            unsafe {
                libc::kill(raw_tpid, libc::SIGKILL);
            }
        }
    }

    // Only invoke docker rm -f for Docker-backed tunnels (avoid stalling on SSH tunnels when Docker isn't running).
    // For legacy active.json entries written before `is_docker` was persisted, fall back to checking items.json.
    let is_docker_tunnel = record.is_docker
        || load_items().ok().is_some_and(|items| {
            let matched = if !record.id.is_empty() { items.iter().find(|i| i.item_id() == record.id) } else { None };
            matched.or_else(|| items.iter().find(|i| i.name == record.name)).is_some_and(|i| i.is_docker())
        });

    if is_docker_tunnel {
        let safe_id = if !record.id.is_empty() { &record.id } else { &record.name };
        let container_name = format!("sq-tunnel-{}", safe_name_for_id(safe_id));
        let _ = Command::new("docker").args(["rm", "-f", &container_name]).stdout(Stdio::null()).stderr(Stdio::null()).status();
    }

    reap_zombies();
    Ok(true)
}

/// Drops records whose worker is gone and returns the remaining records plus the set of live worker PIDs
/// (pass it to `get_item_status`). Liveness is checked with one `ps` call for all records, the records are
/// read under a shared lock, and the exclusive lock is only taken when something actually has to be removed.
pub fn sync_active_records() -> (BTreeMap<String, ActiveRecord>, HashSet<u32>) {
    reap_zombies();
    let mut active = load_active().unwrap_or_default();
    let live = live_workers_in(&active);

    let dead: Vec<(String, u32)> =
        active.iter().filter(|(_, r)| !live.contains(&r.worker_pid)).map(|(k, r)| (k.clone(), r.worker_pid)).collect();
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

    (active, live)
}

pub fn stop_all_tunnels() -> Result<usize, String> {
    let active = load_active().unwrap_or_default();
    if active.is_empty() {
        return Ok(0);
    }
    let keys: Vec<String> = active.keys().cloned().collect();
    let mut count = 0;
    for key in keys {
        if stop_tunnel(&key).unwrap_or(false) {
            count += 1;
        }
    }
    Ok(count)
}

pub fn restart_all_tunnels() -> Result<usize, String> {
    let active = load_active().unwrap_or_default();
    if active.is_empty() {
        return Ok(0);
    }
    let all_items = load_items()?;
    let mut to_restart = Vec::new();
    for (key, record) in &active {
        let item = all_items
            .iter()
            .find(|i| i.item_id() == key || i.item_id() == record.id)
            .or_else(|| all_items.iter().find(|i| i.name == record.name));
        if let Some(item) = item
            && !to_restart.iter().any(|existing: &TunnelItem| existing.item_id() == item.item_id())
        {
            to_restart.push(item.clone());
        }
    }

    let keys: Vec<String> = active.keys().cloned().collect();
    for key in keys {
        let _ = stop_tunnel(&key);
    }

    thread::sleep(Duration::from_millis(300));

    let mut count = 0;
    for (idx, item) in to_restart.iter().enumerate() {
        if idx > 0 {
            thread::sleep(Duration::from_millis(50));
        }
        if start_tunnel(item).is_ok() {
            count += 1;
        }
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_restart_matching_prioritizes_id_over_name() {
        let items = [
            TunnelItem {
                id: Some("db_v2_id_prod_01".to_string()),
                tunnel_type: "ssh-tunnel".to_string(),
                name: "db2 prod main".to_string(),
                description: "ssh direct".to_string(),
                host: Some("gcp-prod-v2".to_string()),
                local_bind: "127.0.0.1".to_string(),
                local_port: 3210,
                remote_bind: "andb-main".to_string(),
                remote_port: 5432,
                project: None,
                zone: None,
                instance: None,
                user: None,
                ssh_key: None,
                service_account_key: None,
                image: None,
            },
            TunnelItem {
                id: Some("db_v2_id_prod_01_bastion".to_string()),
                tunnel_type: "docker-gcloud-tunnel".to_string(),
                name: "db2 prod main".to_string(),
                description: "bastion".to_string(),
                host: None,
                local_bind: "127.0.0.1".to_string(),
                local_port: 3210,
                remote_bind: "10.181.96.2".to_string(),
                remote_port: 5432,
                project: Some("prj".to_string()),
                zone: Some("zone".to_string()),
                instance: Some("ark".to_string()),
                user: None,
                ssh_key: None,
                service_account_key: None,
                image: None,
            },
        ];

        let key = "db_v2_id_prod_01_bastion";
        let record = ActiveRecord {
            id: "db_v2_id_prod_01_bastion".to_string(),
            name: "db2 prod main".to_string(),
            worker_pid: 9999,
            tunnel_pid: None,
            is_docker: true,
            status: TunnelStatus::Connected,
            updated_at: 1000,
            connected_at: Some(1000),
            last_error: None,
            retry_count: 0,
        };

        let matched_item = items
            .iter()
            .find(|i| i.item_id() == key || i.item_id() == record.id)
            .or_else(|| items.iter().find(|i| i.name == record.name))
            .expect("should match");

        assert_eq!(matched_item.item_id(), "db_v2_id_prod_01_bastion", "Must match bastion item by ID, not first item with same name");
        assert_eq!(matched_item.tunnel_type, "docker-gcloud-tunnel");
    }

    #[test]
    fn test_validate_signal_pid_rejects_kill_minus_one_hazards() {
        assert_eq!(validate_signal_pid(0), None);
        assert_eq!(validate_signal_pid(1), None);
        assert_eq!(validate_signal_pid(u32::MAX), None);
        assert_eq!(validate_signal_pid(0x8000_0000), None);
        assert_eq!(validate_signal_pid(4242), Some(4242));
        assert!(!is_worker_alive(0));
        assert!(!is_worker_alive(1));
        assert!(!is_worker_alive(u32::MAX));
    }
}

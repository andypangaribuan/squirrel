/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

use super::config::{
    ActiveRecord, MAX_LOG_LINES, TRIM_LOG_LINES, TunnelStatus, current_timestamp, expand_tilde, is_worker_alive, load_items, logs_dir,
    modify_active, ssh_config_path, trim_log_file,
};
use crate::cli::kube::secret_crypto;
use crate::util;

use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::iterator::Signals;
use std::{
    fs::OpenOptions,
    io::Write,
    net::{TcpStream, ToSocketAddrs},
    path::PathBuf,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

/// Set when another live worker owns this tunnel's record: this worker is a duplicate and must stop
/// (without touching the other worker's docker container or record).
static SUPERSEDED: AtomicBool = AtomicBool::new(false);

/// True while the worker should keep going: no stop signal received and not superseded by another worker.
fn keep_running(running: &AtomicBool) -> bool {
    running.load(Ordering::SeqCst) && !SUPERSEDED.load(Ordering::SeqCst)
}

/// `--mount` value for a bind mount. Docker parses `--mount` as CSV, so a source path that contains a comma
/// or a double quote is wrapped in quotes (inner quotes doubled) instead of breaking the field list.
fn bind_mount_arg(source: &std::path::Path, target: &str, readonly: bool) -> String {
    let src = format!("source={}", source.display());
    let src_field = if src.contains(',') || src.contains('"') { format!("\"{}\"", src.replace('"', "\"\"")) } else { src };
    format!("type=bind,{},target={}{}", src_field, target, if readonly { ",readonly" } else { "" })
}

pub fn test_port_connected(bind: &str, port: u16) -> bool {
    let probe_host = match bind.trim() {
        "" | "0.0.0.0" | "*" => "127.0.0.1",
        "::" | "[::]" => "::1",
        other => other.trim_matches(|c| c == '[' || c == ']'),
    };
    let target = if probe_host.contains(':') { format!("[{}]:{}", probe_host, port) } else { format!("{}:{}", probe_host, port) };
    if let Ok(addrs) = target.to_socket_addrs() {
        for addr in addrs {
            if TcpStream::connect_timeout(&addr, Duration::from_millis(300)).is_ok() {
                return true;
            }
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn update_status(
    id: &str,
    name: &str,
    is_docker: bool,
    status: TunnelStatus,
    worker_pid: u32,
    tunnel_pid: Option<u32>,
    last_error: Option<String>,
    retry_count: u32,
) {
    let _ = modify_active(|records| {
        let mut connected_at = None;
        if let Some(existing) = records.get(id) {
            if existing.worker_pid != worker_pid && is_worker_alive(existing.worker_pid) {
                // Another live worker owns this tunnel: this one is a duplicate and has to stop.
                SUPERSEDED.store(true, Ordering::SeqCst);
                return;
            }
            if existing.status == status
                && existing.worker_pid == worker_pid
                && existing.tunnel_pid == tunnel_pid
                && existing.is_docker == is_docker
                && existing.last_error == last_error
                && existing.retry_count == retry_count
            {
                return;
            }
            if status == TunnelStatus::Connected {
                connected_at = existing.connected_at;
            }
        }

        if status == TunnelStatus::Connected && connected_at.is_none() {
            connected_at = Some(current_timestamp());
        }

        let entry = ActiveRecord {
            id: id.to_string(),
            name: name.to_string(),
            worker_pid,
            tunnel_pid,
            is_docker,
            status,
            updated_at: current_timestamp(),
            connected_at,
            last_error,
            retry_count,
        };
        records.insert(id.to_string(), entry);
    });
}

fn remove_active(id: &str, worker_pid: u32) {
    let _ = modify_active(|records| {
        if let Some(existing) = records.get(id)
            && existing.worker_pid == worker_pid
        {
            records.remove(id);
        }
    });
}

pub fn run_worker(tunnel_target: &str) {
    let items = match load_items() {
        Ok(it) => it,
        Err(e) => {
            eprintln!("Failed to load items: {}", e);
            return;
        }
    };

    let item = match items.iter().find(|i| i.item_id() == tunnel_target).or_else(|| items.iter().find(|i| i.name == tunnel_target)) {
        Some(it) => it.clone(),
        None => {
            eprintln!("Tunnel item '{}' not found", tunnel_target);
            return;
        }
    };

    let item_id = item.item_id().to_string();

    let running = Arc::new(AtomicBool::new(true));
    let r = running.clone();

    // Set up signal handling
    let mut signals = match Signals::new([SIGTERM, SIGINT, SIGHUP]) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Failed to register signals: {}", e);
            return;
        }
    };

    thread::spawn(move || {
        if signals.forever().next().is_some() {
            r.store(false, Ordering::SeqCst);
        }
    });

    let worker_pid = std::process::id();
    let safe_name = item.safe_name();
    let log_path = logs_dir().join(format!("{}.log", safe_name));
    let _ = trim_log_file(&log_path, MAX_LOG_LINES, TRIM_LOG_LINES);

    let mut log_file = OpenOptions::new().create(true).append(true).open(&log_path).ok();

    if let Some(ref mut f) = log_file {
        let _ = writeln!(
            f,
            "\n=== [{}] Starting tunnel '{}' (id: {}, worker pid: {}) ===",
            current_timestamp(),
            item.name,
            item_id,
            worker_pid
        );
    }

    let is_docker = item.is_docker();
    let docker_container_name = format!("sq-tunnel-{}", safe_name);

    update_status(&item_id, &item.name, is_docker, TunnelStatus::Connecting, worker_pid, None, None, 0);
    if SUPERSEDED.load(Ordering::SeqCst) {
        // Leave the other worker's record and docker container alone.
        if let Some(ref mut f) = log_file {
            let _ = writeln!(f, "[{}] Another worker already runs tunnel '{}'; exiting.", current_timestamp(), item.name);
        }
        return;
    }

    let mut retry_count: u32 = 0;

    while keep_running(&running) {
        update_status(&item_id, &item.name, is_docker, TunnelStatus::Connecting, worker_pid, None, None, retry_count);

        if let Some(ref mut f) = log_file {
            let _ = writeln!(f, "[{}] Attempting connection (retry count: {})...", current_timestamp(), retry_count);
        }

        let docker_bind = if item.local_bind.eq_ignore_ascii_case("localhost") {
            "127.0.0.1".to_string()
        } else if item.local_bind.contains(':') && !item.local_bind.starts_with('[') {
            format!("[{}]", item.local_bind)
        } else {
            item.local_bind.clone()
        };

        // Build command
        let mut cmd = if item.is_cloud_sql_proxy() {
            // Clean up any stale docker container with this name first
            let _ = Command::new("docker").args(["rm", "-f", &docker_container_name]).stdout(Stdio::null()).stderr(Stdio::null()).status();

            let mut c = Command::new("docker");
            c.arg("run").arg("--rm").arg("--name").arg(&docker_container_name);

            // Mount SA key if specified
            let mut internal_sa_path = String::new();
            if let Some(ref sa_key) = item.service_account_key {
                let expanded = expand_tilde(sa_key);
                if expanded.exists() {
                    c.arg("--mount").arg(bind_mount_arg(&expanded, "/secrets/key.json", true));
                    internal_sa_path = "/secrets/key.json".to_string();
                }
            }

            let container_port = item.remote_port();
            c.arg("-p").arg(format!("{}:{}:{}", docker_bind, item.local_port, container_port));

            let img = item.docker_image();
            if img.starts_with('-') {
                update_status(
                    &item_id,
                    &item.name,
                    is_docker,
                    TunnelStatus::Disconnected,
                    worker_pid,
                    None,
                    Some("invalid docker image".into()),
                    retry_count,
                );
                break;
            }
            c.arg(img);

            // cloud-sql-proxy flags
            c.arg("--address").arg("0.0.0.0");
            c.arg("--port").arg(container_port.to_string());

            if !internal_sa_path.is_empty() {
                c.arg("--credentials-file").arg(&internal_sa_path);
            }

            let connection_name = if let Some(ref inst) = item.instance {
                if inst.contains(':') {
                    inst.clone()
                } else if let Some(ref proj) = item.project {
                    let region = item.zone.as_deref().unwrap_or("asia-southeast2");
                    format!("{}:{}:{}", proj, region, inst)
                } else {
                    inst.clone()
                }
            } else {
                String::new()
            };

            if !connection_name.is_empty() && !connection_name.starts_with('-') {
                c.arg(&connection_name);
            }

            c
        } else if item.is_gcloud() {
            // Clean up any stale docker container with this name first
            let _ = Command::new("docker").args(["rm", "-f", &docker_container_name]).stdout(Stdio::null()).stderr(Stdio::null()).status();

            let mut c = Command::new("docker");
            c.arg("run").arg("--rm").arg("--name").arg(&docker_container_name);
            c.arg("-e").arg("CLOUDSDK_CORE_DISABLE_PROMPTS=1");

            let mut internal_ssh_key = None;
            let mut copy_prep_cmd = String::new();

            if let Some(ref k) = item.ssh_key {
                let mut p = expand_tilde(k);
                // If user accidentally specified the public key (.pub), auto-detect the private key
                if p.to_string_lossy().ends_with(".pub") {
                    let s = p.to_string_lossy();
                    let candidate = PathBuf::from(s.strip_suffix(".pub").unwrap_or(&s));
                    if candidate.exists() {
                        p = candidate;
                    }
                }

                if p.exists() {
                    c.arg("--mount").arg(bind_mount_arg(&p, "/root/.ssh/id_custom_src", true));
                    let pub_p = PathBuf::from(format!("{}.pub", p.display()));
                    if pub_p.exists() {
                        c.arg("--mount").arg(bind_mount_arg(&pub_p, "/root/.ssh/id_custom.pub", true));
                    }
                    copy_prep_cmd = "(umask 077 && cp -f /root/.ssh/id_custom_src /tmp/id_custom && chmod 600 /tmp/id_custom)".to_string();
                    internal_ssh_key = Some("/tmp/id_custom".to_string());
                }
            } else {
                // Fallback: persist / mount SSH keys securely (0700 dir, atomic 0600 key copies)
                let ssh_dir = expand_tilde("~/.squirrel/tunnel/.ssh");
                let _ = std::fs::create_dir_all(&ssh_dir);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&ssh_dir, std::fs::Permissions::from_mode(0o700));
                }

                let host_gce_priv = expand_tilde("~/.ssh/google_compute_engine");
                let host_gce_pub = expand_tilde("~/.ssh/google_compute_engine.pub");
                let target_priv = ssh_dir.join("google_compute_engine");
                let target_pub = ssh_dir.join("google_compute_engine.pub");
                if host_gce_priv.exists()
                    && !target_priv.exists()
                    && let Ok(bytes) = std::fs::read(&host_gce_priv)
                {
                    let _ = secret_crypto::atomic_write_file(&target_priv, &bytes, Some(0o600));
                }
                if host_gce_pub.exists()
                    && !target_pub.exists()
                    && let Ok(bytes) = std::fs::read(&host_gce_pub)
                {
                    let _ = secret_crypto::atomic_write_file(&target_pub, &bytes, Some(0o644));
                }

                if target_priv.exists() || host_gce_priv.exists() {
                    copy_prep_cmd =
                        "(umask 077 && cp -f /root/.ssh/google_compute_engine /tmp/id_custom && chmod 600 /tmp/id_custom)".to_string();
                    internal_ssh_key = Some("/tmp/id_custom".to_string());
                } else {
                    let host_ed25519 = expand_tilde("~/.ssh/id_ed25519");
                    let host_rsa = expand_tilde("~/.ssh/id_rsa");
                    if host_ed25519.exists() {
                        c.arg("--mount").arg(bind_mount_arg(&host_ed25519, "/root/.ssh/id_ed25519_src", true));
                        copy_prep_cmd =
                            "(umask 077 && cp -f /root/.ssh/id_ed25519_src /tmp/id_custom && chmod 600 /tmp/id_custom)".to_string();
                        internal_ssh_key = Some("/tmp/id_custom".to_string());
                    } else if host_rsa.exists() {
                        c.arg("--mount").arg(bind_mount_arg(&host_rsa, "/root/.ssh/id_rsa_src", true));
                        copy_prep_cmd = "(umask 077 && cp -f /root/.ssh/id_rsa_src /tmp/id_custom && chmod 600 /tmp/id_custom)".to_string();
                        internal_ssh_key = Some("/tmp/id_custom".to_string());
                    }
                }

                if internal_ssh_key.is_none() || target_priv.exists() {
                    // Squirrel's isolated ~/.squirrel/tunnel/.ssh dir (0700) must remain writable so gcloud compute ssh
                    // can create/update its google_compute_engine key and known_hosts on first run.
                    c.arg("--mount").arg(bind_mount_arg(&ssh_dir, "/root/.ssh", false));
                }
            }

            // Mount SA key if specified
            let mut internal_sa_path = String::new();
            if let Some(ref sa_key) = item.service_account_key {
                let expanded = expand_tilde(sa_key);
                if expanded.exists() {
                    c.arg("--mount").arg(bind_mount_arg(&expanded, "/sa.json", true));
                    internal_sa_path = "/sa.json".to_string();
                }
            }

            // Expose and map local port
            c.arg("-p").arg(format!("{}:{}:{}", docker_bind, item.local_port, item.local_port));

            let img = item.docker_image();
            if img.starts_with('-') {
                update_status(
                    &item_id,
                    &item.name,
                    is_docker,
                    TunnelStatus::Disconnected,
                    worker_pid,
                    None,
                    Some("invalid docker image".into()),
                    retry_count,
                );
                break;
            }
            c.arg(img);

            // Shell command inside container — strictly single-quote every external field!
            let mut sh_cmd = String::new();
            if !internal_sa_path.is_empty() {
                sh_cmd.push_str(&format!(
                    "gcloud auth activate-service-account --key-file={} --quiet",
                    util::shell_single_quote(&internal_sa_path)
                ));
            }

            if let Some(ref proj) = item.project {
                if !sh_cmd.is_empty() {
                    sh_cmd.push_str(" && ");
                }
                sh_cmd.push_str(&format!("gcloud config set project {} --quiet", util::shell_single_quote(proj)));
            }

            let raw_instance = item.instance.as_deref().unwrap_or("");
            let (target_user, instance_name) = if let Some(ref u) = item.user {
                let trimmed = u.trim();
                let clean_inst = raw_instance.split_once('@').map(|(_, i)| i).unwrap_or(raw_instance);
                if trimmed.is_empty() { (None, clean_inst) } else { (Some(trimmed), clean_inst) }
            } else if let Some((u, inst)) = raw_instance.split_once('@') {
                (Some(u), inst)
            } else {
                (None, raw_instance)
            };

            let instance = instance_name;
            let q_instance = util::shell_single_quote(instance);
            let zone_flag = item.zone.as_ref().map(|z| format!(" --zone={}", util::shell_single_quote(z))).unwrap_or_default();

            let is_remote_different = !item.remote_bind.is_empty() && item.remote_bind != "127.0.0.1" && item.remote_bind != "localhost";
            let use_ssh_forwarding = target_user.is_some() || is_remote_different;

            let remote_bind_fmt = if item.remote_bind.contains(':') && !item.remote_bind.starts_with('[') {
                format!("[{}]", item.remote_bind)
            } else {
                item.remote_bind.clone()
            };

            if use_ssh_forwarding {
                if !sh_cmd.is_empty() {
                    sh_cmd.push_str(" && ");
                }

                if let Some(user) = target_user {
                    if !copy_prep_cmd.is_empty() {
                        sh_cmd.push_str(&copy_prep_cmd);
                        sh_cmd.push_str(" && ");
                    }

                    let key_arg = internal_ssh_key.as_deref().map(|k| format!("-i {} ", util::shell_single_quote(k))).unwrap_or_default();
                    let proj_flag =
                        item.project.as_ref().map(|p| format!(" --project={}", util::shell_single_quote(p))).unwrap_or_default();
                    let proxy_cmd = format!(
                        "ProxyCommand gcloud compute start-iap-tunnel {} %p --listen-on-stdin{}{} --verbosity=error",
                        q_instance, proj_flag, zone_flag
                    );
                    let forward_spec = format!("0.0.0.0:{}:{}:{}", item.local_port, remote_bind_fmt, item.remote_port());
                    let user_host = format!("{}@{}", user, instance);

                    sh_cmd.push_str(&format!(
                        "ssh {}-o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null -o {} -N -L {} -- {}",
                        key_arg,
                        util::shell_single_quote(&proxy_cmd),
                        util::shell_single_quote(&forward_spec),
                        util::shell_single_quote(&user_host)
                    ));
                } else {
                    let forward_spec = format!("0.0.0.0:{}:{}:{}", item.local_port, remote_bind_fmt, item.remote_port());
                    sh_cmd.push_str(&format!(
                        "gcloud compute ssh {}{} --quiet --ssh-flag='-N' --ssh-flag='-L' --ssh-flag={} --ssh-flag='-o' --ssh-flag='StrictHostKeyChecking=accept-new'",
                        q_instance,
                        zone_flag,
                        util::shell_single_quote(&forward_spec)
                    ));
                }
            } else {
                if !sh_cmd.is_empty() {
                    sh_cmd.push_str(" && ");
                }
                sh_cmd.push_str(&format!(
                    "gcloud compute start-iap-tunnel {} {}{} --local-host-port=0.0.0.0:{} --quiet",
                    q_instance,
                    item.remote_port(),
                    zone_flag,
                    item.local_port
                ));
            }

            c.arg("sh").arg("-c").arg(sh_cmd);
            c
        } else {
            // SSH tunnel
            let ssh_cfg = ssh_config_path();
            let host = item.host.as_deref().unwrap_or(&item.name);
            if host.is_empty() || host.starts_with('-') {
                let err_msg = format!("Invalid SSH host '{}'", host);
                update_status(&item_id, &item.name, is_docker, TunnelStatus::Disconnected, worker_pid, None, Some(err_msg), retry_count);
                break;
            }
            let local_bind_fmt = if item.local_bind.contains(':') && !item.local_bind.starts_with('[') {
                format!("[{}]", item.local_bind)
            } else {
                item.local_bind.clone()
            };
            let remote_bind_fmt = if item.remote_bind.contains(':') && !item.remote_bind.starts_with('[') {
                format!("[{}]", item.remote_bind)
            } else {
                item.remote_bind.clone()
            };
            let forward_arg = format!("{}:{}:{}:{}", local_bind_fmt, item.local_port, remote_bind_fmt, item.remote_port());

            let mut c = Command::new("ssh");
            c.arg("-F")
                .arg(ssh_cfg.as_os_str())
                .arg("-N")
                .arg("-o")
                .arg("ExitOnForwardFailure=yes")
                .arg("-o")
                .arg("ServerAliveInterval=15")
                .arg("-o")
                .arg("ServerAliveCountMax=3")
                .arg("-o")
                .arg("StrictHostKeyChecking=accept-new")
                .arg("-o")
                .arg("TCPKeepAlive=yes")
                .arg("-L")
                .arg(forward_arg)
                .arg("--")
                .arg(host);
            c
        };

        // Redirect child stdout/stderr to log file
        if let Some(ref f) = log_file {
            if let Ok(stdout_fd) = f.try_clone() {
                cmd.stdout(Stdio::from(stdout_fd));
            }
            if let Ok(stderr_fd) = f.try_clone() {
                cmd.stderr(Stdio::from(stderr_fd));
            }
        } else {
            cmd.stdout(Stdio::null());
            cmd.stderr(Stdio::null());
        }

        // If something else already listens on the local port, the readiness probe below would report
        // "Connected" for that other process while our own child fails to bind and exits, over and over.
        if test_port_connected(&item.local_bind, item.local_port) {
            let err_msg = format!("Local port {}:{} is already in use by another process", item.local_bind, item.local_port);
            if let Some(ref mut f) = log_file {
                let _ = writeln!(f, "[{}] ERROR: {}", current_timestamp(), err_msg);
            }
            update_status(&item_id, &item.name, is_docker, TunnelStatus::Disconnected, worker_pid, None, Some(err_msg), retry_count);
            retry_count = retry_count.saturating_add(1);

            let backoff_secs = (3u64 << retry_count.saturating_sub(1).min(4)).min(30);
            for _ in 0..(backoff_secs * 2) {
                if !keep_running(&running) {
                    break;
                }
                thread::sleep(Duration::from_millis(500));
            }
            continue;
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                let err_msg = format!("Failed to spawn process: {}", e);
                if let Some(ref mut f) = log_file {
                    let _ = writeln!(f, "[{}] ERROR: {}", current_timestamp(), err_msg);
                }
                update_status(&item_id, &item.name, is_docker, TunnelStatus::Disconnected, worker_pid, None, Some(err_msg), retry_count);
                retry_count = retry_count.saturating_add(1);

                let backoff_secs = (3u64 << retry_count.saturating_sub(1).min(4)).min(30);
                for _ in 0..(backoff_secs * 2) {
                    if !keep_running(&running) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(500));
                }
                continue;
            }
        };

        let child_pid = child.id();
        update_status(&item_id, &item.name, is_docker, TunnelStatus::Connecting, worker_pid, Some(child_pid), None, retry_count);

        if let Some(ref mut f) = log_file {
            let _ = writeln!(f, "[{}] Child spawned with PID: {}", current_timestamp(), child_pid);
        }

        // Monitoring phase for this attempt
        let mut is_connected = false;
        let mut last_trim_check = Instant::now();

        loop {
            if !keep_running(&running) {
                // Graceful SIGTERM + wait before SIGKILL
                if let Ok(raw_pid) = i32::try_from(child_pid)
                    && raw_pid > 1
                {
                    unsafe {
                        libc::kill(raw_pid, libc::SIGTERM);
                    }
                }
                for _ in 0..10 {
                    if let Ok(Some(_)) = child.try_wait() {
                        break;
                    }
                    thread::sleep(Duration::from_millis(50));
                }
                let _ = child.kill();
                let _ = child.wait();
                if is_docker && !SUPERSEDED.load(Ordering::SeqCst) {
                    let _ = Command::new("docker")
                        .args(["rm", "-f", &docker_container_name])
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                }
                break;
            }

            // Check if child has exited
            match child.try_wait() {
                Ok(Some(status)) => {
                    let err = format!("Process exited with status: {}", status);
                    if let Some(ref mut f) = log_file {
                        let _ = writeln!(f, "[{}] {}", current_timestamp(), err);
                    }
                    update_status(&item_id, &item.name, is_docker, TunnelStatus::Disconnected, worker_pid, None, Some(err), retry_count);
                    break;
                }
                Ok(None) => {
                    // Child is still alive
                }
                Err(e) => {
                    let err = format!("Error waiting on child: {}", e);
                    if let Some(ref mut f) = log_file {
                        let _ = writeln!(f, "[{}] {}", current_timestamp(), err);
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    update_status(&item_id, &item.name, is_docker, TunnelStatus::Disconnected, worker_pid, None, Some(err), retry_count);
                    break;
                }
            }

            // Only probe port readiness while NOT yet connected — avoids spamming production DBs with 2 aborted connections/sec forever!
            if !is_connected && test_port_connected(&item.local_bind, item.local_port) {
                is_connected = true;
                retry_count = 0;
                update_status(&item_id, &item.name, is_docker, TunnelStatus::Connected, worker_pid, Some(child_pid), None, retry_count);
                if let Some(ref mut f) = log_file {
                    let _ =
                        writeln!(f, "[{}] Tunnel successfully connected on {}:{}", current_timestamp(), item.local_bind, item.local_port);
                }
            }

            if last_trim_check.elapsed() >= Duration::from_secs(60) {
                last_trim_check = Instant::now();
                let _ = trim_log_file(&log_path, MAX_LOG_LINES, TRIM_LOG_LINES);
            }

            // Sleep in short 50ms increments to react swiftly to termination signals
            for _ in 0..10 {
                if !keep_running(&running) {
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
        }

        if !keep_running(&running) {
            break;
        }

        // Child exited, prepare for retry with capped exponential backoff
        retry_count = retry_count.saturating_add(1);
        let backoff_secs = (3u64 << retry_count.saturating_sub(1).min(4)).min(30);
        let _ = trim_log_file(&log_path, MAX_LOG_LINES, TRIM_LOG_LINES);
        if let Some(ref mut f) = log_file {
            let _ = writeln!(f, "[{}] Tunnel disconnected. Waiting {}s before retry...", current_timestamp(), backoff_secs);
        }

        for _ in 0..(backoff_secs * 10) {
            if !keep_running(&running) {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    // Cleanup when stopping (a superseded worker leaves the other worker's container alone)
    if is_docker && !SUPERSEDED.load(Ordering::SeqCst) {
        let _ = Command::new("docker").args(["rm", "-f", &docker_container_name]).stdout(Stdio::null()).stderr(Stdio::null()).status();
    }

    remove_active(&item_id, worker_pid);

    if let Some(ref mut f) = log_file {
        let _ = writeln!(f, "[{}] Tunnel '{}' stopped cleanly.\n", current_timestamp(), item.name);
    }
    let _ = trim_log_file(&log_path, MAX_LOG_LINES, TRIM_LOG_LINES);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn test_bind_mount_arg_quotes_commas_and_quotes() {
        assert_eq!(
            bind_mount_arg(Path::new("/home/u/key.json"), "/sa.json", true),
            "type=bind,source=/home/u/key.json,target=/sa.json,readonly"
        );
        assert_eq!(bind_mount_arg(Path::new("/home/u/.ssh"), "/root/.ssh", false), "type=bind,source=/home/u/.ssh,target=/root/.ssh");
        assert_eq!(
            bind_mount_arg(Path::new("/home/u/a,b/key.json"), "/sa.json", true),
            "type=bind,\"source=/home/u/a,b/key.json\",target=/sa.json,readonly"
        );
        assert_eq!(bind_mount_arg(Path::new("/x/\"q\",y"), "/t", false), "type=bind,\"source=/x/\"\"q\"\",y\",target=/t");
    }
}

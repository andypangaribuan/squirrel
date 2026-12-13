/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

#[cfg(unix)]
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
#[cfg(unix)]
use signal_hook::iterator::Signals;
use std::collections::HashMap;
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicBool, Ordering},
};
use std::thread;
use std::time::{Duration, Instant};

const KUBE_MAX_RETRIES: usize = 2;

pub fn print<T: AsRef<str>>(text: T) {
    println!("{}", text.as_ref().trim_matches('\n'));
}

/// Extra environment for the children of `exec` / `exec_stdin`, set once by a command group (`sq linux`).
struct ChildEnv {
    /// For commands whose output is captured (and usually parsed).
    captured: Vec<(String, String)>,
    /// For commands that run attached to the terminal.
    shown: Vec<(String, String)>,
}

static CHILD_ENV: OnceLock<ChildEnv> = OnceLock::new();

/// Set the environment added to every later `exec` / `exec_stdin` child: `captured` for commands whose output is
/// read by sq, `shown` for commands that print to the terminal. The first call wins.
pub fn set_child_env(captured: Vec<(String, String)>, shown: Vec<(String, String)>) {
    let _ = CHILD_ENV.set(ChildEnv { captured, shown });
}

fn apply_child_env(command: &mut Command, show_output: bool) {
    if let Some(env) = CHILD_ENV.get() {
        command.envs((if show_output { &env.shown } else { &env.captured }).iter().map(|(k, v)| (k.as_str(), v.as_str())));
    }
}

pub fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// Shell-quoted path of the running `sq` binary, for commands that re-invoke sq (e.g. under `watch`),
/// so they never pick up a different `sq` version from PATH. Falls back to plain `sq`.
pub fn current_sq_bin() -> String {
    std::env::current_exe().ok().map(|p| shell_single_quote(&p.to_string_lossy())).unwrap_or_else(|| "sq".to_string())
}

pub fn is_valid_container_name(name: &str) -> bool {
    !name.is_empty() && !name.starts_with('-') && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

pub fn visible_width(s: &str) -> usize {
    let mut width = 0usize;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for seq_c in chars.by_ref() {
                if ('@'..='~').contains(&seq_c) {
                    break;
                }
            }
            continue;
        }
        width += 1;
    }
    width
}

pub fn split_shell_pipe_outside_quotes(cmd: &str) -> (&str, Option<&str>) {
    let bytes = cmd.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if !in_single && b == b'\\' {
            escaped = true;
            i += 1;
            continue;
        }
        if b == b'\'' && !in_double {
            in_single = !in_single;
            i += 1;
            continue;
        }
        if b == b'"' && !in_single {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if b == b'|' && !in_single && !in_double {
            if i + 1 < bytes.len() && bytes[i + 1] == b'|' {
                // Skip logical OR `||`
                i += 2;
                continue;
            }
            return (cmd[..i].trim(), Some(cmd[i + 1..].trim()));
        }
        i += 1;
    }

    (cmd.trim(), None)
}

fn quote_bin_if_needed(bin: &str) -> String {
    if bin.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '-' | '_')) && !bin.is_empty() {
        bin.to_string()
    } else {
        shell_single_quote(bin)
    }
}

fn is_executable_file(path: &std::path::Path) -> bool {
    if !path.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn custom_kube_timeout_secs() -> Option<u64> {
    let val = std::env::var("SQ_KUBE_TIMEOUT").or_else(|_| std::env::var("KYML_KUBE_TIMEOUT")).ok()?;
    let cleaned = val.trim().trim_end_matches('s').trim();
    let parsed = cleaned.parse::<u64>().ok()?;
    if parsed > 0 { Some(parsed.min(3600)) } else { None }
}

fn select_direct_kubectl_from_dir(dir: &std::path::Path) -> Option<String> {
    let entries = std::fs::read_dir(dir).ok()?;
    let mut candidates: Vec<(u32, String)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else { continue };
        if let Some(minor_str) = name.strip_prefix("kubectl.1.")
            && let Ok(minor) = minor_str.parse::<u32>()
        {
            candidates.push((minor, path.to_string_lossy().to_string()));
        }
    }
    candidates.sort_by_key(|(minor, _)| *minor);
    if candidates.len() >= 2 { Some(candidates[candidates.len() - 2].1.clone()) } else { candidates.pop().map(|(_, path)| path) }
}

fn resolve_host_kubectl_bin() -> &'static str {
    static HOST_KUBECTL: OnceLock<String> = OnceLock::new();
    HOST_KUBECTL.get_or_init(|| {
        if let Ok(custom) = std::env::var("SQ_KUBECTL_BIN") {
            let trimmed = custom.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }

        if let Ok(path_var) = std::env::var("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let candidate = dir.join("kubectl");
                if is_executable_file(&candidate) {
                    if let Ok(canon) = std::fs::canonicalize(&candidate)
                        && canon.to_string_lossy().ends_with("google-cloud-sdk/bin/kubectl")
                        && let Some(parent) = canon.parent()
                        && let Some(direct_bin) = select_direct_kubectl_from_dir(parent)
                    {
                        return direct_bin;
                    }
                    break;
                }
            }
        }

        "kubectl".to_string()
    })
}

fn prepare_kube_command(cmd: &str, use_host_kubectl: bool) -> (String, Duration) {
    let trimmed = cmd.trim();
    let Some(rest) = trimmed.strip_prefix("kubectl ") else {
        let secs = custom_kube_timeout_secs().unwrap_or(15);
        return (trimmed.to_string(), Duration::from_secs(secs.saturating_add(4)));
    };

    let kube_bin = if use_host_kubectl { quote_bin_if_needed(resolve_host_kubectl_bin()) } else { "kubectl".to_string() };
    let sub = rest.trim_start();

    if sub.starts_with("config ") {
        return (format!("{} {}", kube_bin, sub), Duration::from_secs(5));
    }

    let is_mutating = sub.starts_with("apply ")
        || sub.starts_with("diff ")
        || sub.starts_with("delete ")
        || sub.starts_with("rollout ")
        || sub.starts_with("scale ");

    let req_secs = custom_kube_timeout_secs().unwrap_or(if is_mutating { 15 } else { 6 });
    let hard_timeout = Duration::from_secs(req_secs.saturating_add(4));

    if sub.contains("--request-timeout") {
        (format!("{} {}", kube_bin, sub), hard_timeout)
    } else {
        (format!("{} --request-timeout={}s {}", kube_bin, req_secs, sub), hard_timeout)
    }
}

fn format_docker_container_arg(cloud_sdk_container: &str) -> Result<String, String> {
    if !is_valid_container_name(cloud_sdk_container) {
        return Err(format!("Invalid --cloud-sdk-container name '{}'", cloud_sdk_container));
    }
    Ok(shell_single_quote(cloud_sdk_container))
}

pub fn wrap_kube_tty_cmd(cmd: &str, cloud_sdk_container: &str) -> String {
    if cloud_sdk_container.is_empty() {
        if let Some(rest) = cmd.trim().strip_prefix("kubectl ") {
            return format!("{} {}", quote_bin_if_needed(resolve_host_kubectl_bin()), rest.trim_start());
        }
        return cmd.to_string();
    }

    let container_arg = match format_docker_container_arg(cloud_sdk_container) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error: {}", e);
            std::process::exit(1);
        }
    };
    let exec_inner = format!("exec {}", cmd.trim());
    format!("docker exec -it {} sh -c {}", container_arg, shell_single_quote(&exec_inner))
}

pub fn wrap_kube_watched_cmd(cmd: &str, cloud_sdk_container: &str) -> String {
    if cloud_sdk_container.is_empty() {
        return cmd.to_string();
    }

    let container_arg = match format_docker_container_arg(cloud_sdk_container) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error: {}", e);
            std::process::exit(1);
        }
    };

    let (first_part, rest_pipe) = match split_shell_pipe_outside_quotes(cmd) {
        (first, Some(rest)) => (first, format!(" | {}", rest)),
        (first, None) => (first, String::new()),
    };

    // Bind container process lifetime to docker exec stdin (duplicated to fd 3).
    // When host sq exits or receives Ctrl+C, stdin closes -> read wakes on EOF and terminates the process.
    let inner = format!(
        "exec 3<&0; {{ {}; }} </dev/null 3<&- & pid=$!; \
         (while read -r _ <&3; do :; done; if kill -0 $pid 2>/dev/null; then kill -TERM $pid 2>/dev/null; \
         sleep 1; kill -KILL $pid 2>/dev/null; fi) >/dev/null 2>&1 & watcher=$!; \
         exec 3<&-; wait $pid 2>/dev/null; ret=$?; kill -KILL $watcher 2>/dev/null; exit $ret",
        first_part
    );

    format!("docker exec -i {} sh -c {}{}", container_arg, shell_single_quote(&inner), rest_pipe)
}

fn wrap_kube_stdin_cmd(cmd: &str, cloud_sdk_container: &str, hard_timeout_secs: u64) -> String {
    if cloud_sdk_container.is_empty() {
        return cmd.to_string();
    }

    let container_arg = match format_docker_container_arg(cloud_sdk_container) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error: {}", e);
            std::process::exit(1);
        }
    };

    let (first_part, rest_pipe) = match split_shell_pipe_outside_quotes(cmd) {
        (first, Some(rest)) => (first, format!(" | {}", rest)),
        (first, None) => (first, String::new()),
    };

    let inner = format!(
        "if command -v timeout >/dev/null 2>&1; then exec timeout -k 1 {}s {}; else exec {}; fi",
        hard_timeout_secs, first_part, first_part
    );

    format!("docker exec -i {} sh -c {}{}", container_arg, shell_single_quote(&inner), rest_pipe)
}

fn kill_child_group(child: &mut Child, use_process_group: bool) {
    #[cfg(unix)]
    if use_process_group
        && let Ok(pid) = i32::try_from(child.id())
        && pid > 1
    {
        unsafe {
            let _ = libc::kill(-pid, libc::SIGKILL);
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn is_transient_kube_error(timed_out: bool, stderr_lower: &str, combined_lower: &str) -> bool {
    if timed_out {
        return true;
    }

    let patterns = [
        "i/o timeout",
        "tls handshake timeout",
        "context deadline exceeded",
        "unable to connect to the server",
        "connection reset by peer",
        "unexpected eof",
        "client connection lost",
        "temporary failure in name resolution",
        "client.timeout exceeded",
        "request canceled",
    ];

    patterns.iter().any(|p| stderr_lower.contains(p) || combined_lower.contains(p))
}

fn kube_subcommand(cmd: &str) -> Option<&str> {
    let mut parts = cmd.split_whitespace();
    let first = parts.next()?;
    if !first.ends_with("kubectl") && !first.contains("kubectl.") {
        return None;
    }
    let mut skip_next = false;
    for tok in parts {
        if skip_next {
            skip_next = false;
            continue;
        }
        if matches!(tok, "-n" | "--namespace" | "--context" | "--kubeconfig" | "--request-timeout") {
            skip_next = true;
            continue;
        }
        if tok.starts_with('-') {
            continue;
        }
        return Some(tok);
    }
    None
}

fn is_retryable_kube_cmd(cmd: &str, exit_code: Option<i32>, timed_out: bool, stderr_lower: &str, combined_lower: &str) -> bool {
    match kube_subcommand(cmd) {
        Some("config") => false,
        // `kubectl diff` returns exit code 1 when differences exist (never retry!)
        Some("diff") if exit_code == Some(1) && !timed_out => false,
        // For delete and rollout, only retry when connection/handshake failed before reaching the API server
        Some("delete") | Some("rollout") => {
            let pre_flight_patterns = ["i/o timeout", "tls handshake timeout", "unable to connect to the server"];
            pre_flight_patterns.iter().any(|p| stderr_lower.contains(p) || combined_lower.contains(p))
        }
        _ => is_transient_kube_error(timed_out, stderr_lower, combined_lower),
    }
}

fn combine_cmd_output(is_err: bool, stdout_str: String, stderr_str: String) -> String {
    if !is_err {
        return if !stdout_str.is_empty() { stdout_str } else { stderr_str };
    }
    match (stdout_str.is_empty(), stderr_str.is_empty()) {
        (true, true) => String::new(),
        (false, true) => stdout_str,
        (true, false) => stderr_str,
        (false, false) => format!("{}\n{}", stdout_str.trim_end_matches('\n'), stderr_str),
    }
}

fn run_captured_once(
    wrapped_cmd: &str,
    stdin_data: Option<&str>,
    keep_stdin_open: bool,
    hard_timeout: Duration,
) -> (bool, Option<i32>, bool, String, String) {
    let mut command = Command::new("sh");
    command.arg("-c").arg(wrapped_cmd);
    if stdin_data.is_some() || keep_stdin_open {
        command.stdin(Stdio::piped());
    } else {
        command.stdin(Stdio::null());
    }
    command.stdout(Stdio::piped());
    command.stderr(Stdio::piped());

    #[cfg(unix)]
    command.process_group(0);

    let mut child = match command.spawn() {
        Ok(c) => c,
        Err(e) => {
            let err_msg = format!("Error spawning command '{}': {}", wrapped_cmd, e);
            return (true, None, false, String::new(), err_msg);
        }
    };

    let mut stdin_guard = child.stdin.take();
    if let Some(data) = stdin_data
        && let Some(mut stdin_pipe) = stdin_guard.take()
    {
        let payload = data.as_bytes().to_vec();
        thread::spawn(move || {
            let _ = stdin_pipe.write_all(&payload);
        });
    }

    let stdout_handle = child.stdout.take().map(|mut out| {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = out.read_to_end(&mut buf);
            String::from_utf8_lossy(&buf).to_string()
        })
    });

    let stderr_handle = child.stderr.take().map(|mut err| {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = err.read_to_end(&mut buf);
            String::from_utf8_lossy(&buf).to_string()
        })
    });

    let start = Instant::now();
    let mut timed_out = false;
    let is_err;
    let exit_code;
    // Poll quickly at first (most kubectl calls finish fast), then back off to 50ms
    let mut poll_ms = 5;

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                is_err = !status.success();
                exit_code = status.code();
                break;
            }
            Ok(None) => {
                if start.elapsed() >= hard_timeout {
                    timed_out = true;
                    is_err = true;
                    exit_code = None;
                    drop(stdin_guard.take());
                    kill_child_group(&mut child, true);
                    break;
                }
                thread::sleep(Duration::from_millis(poll_ms));
                poll_ms = (poll_ms * 2).min(50);
            }
            Err(e) => {
                drop(stdin_guard.take());
                kill_child_group(&mut child, true);
                let _ = stdout_handle.map(|h| h.join());
                let _ = stderr_handle.map(|h| h.join());
                return (true, None, false, String::new(), format!("Error waiting for command '{}': {}", wrapped_cmd, e));
            }
        }
    }

    drop(stdin_guard);

    let stdout_str = stdout_handle.and_then(|h| h.join().ok()).unwrap_or_default();
    let stderr_str = stderr_handle.and_then(|h| h.join().ok()).unwrap_or_default();

    (is_err, exit_code, timed_out, stdout_str, stderr_str)
}

pub fn exec_kube_tty(cmd: &str, cloud_sdk_container: &str, check: bool) -> (bool, String) {
    let wrapped = wrap_kube_tty_cmd(cmd, cloud_sdk_container);
    exec(&wrapped, check, true)
}

pub fn exec_kube_stream(cmd: &str, cloud_sdk_container: &str, check: bool) -> (bool, String) {
    let wrapped = wrap_kube_watched_cmd(cmd, cloud_sdk_container);

    let interrupted = Arc::new(AtomicBool::new(false));
    #[cfg(unix)]
    let signal_handle = Signals::new([SIGINT, SIGTERM, SIGHUP]).ok().map(|mut signals| {
        let handle = signals.handle();
        let flag = Arc::clone(&interrupted);
        thread::spawn(move || {
            if signals.forever().next().is_some() {
                flag.store(true, Ordering::SeqCst);
            }
        });
        handle
    });

    let mut command = Command::new("sh");
    command.arg("-c").arg(&wrapped);
    if cloud_sdk_container.is_empty() {
        command.stdin(Stdio::null());
    } else {
        command.stdin(Stdio::piped());
    }
    command.stdout(Stdio::inherit());
    command.stderr(Stdio::inherit());

    #[cfg(unix)]
    command.process_group(0);

    let mut child = match command.spawn() {
        Ok(c) => c,
        Err(e) => {
            #[cfg(unix)]
            if let Some(h) = signal_handle {
                h.close();
            }
            eprintln!("Error executing command '{}': {}", wrapped, e);
            if check {
                std::process::exit(1);
            }
            return (true, String::new());
        }
    };

    // Keep stdin pipe open while streaming inside Docker; dropping it immediately signals the container watcher to stop.
    let mut stdin_guard = child.stdin.take();
    let is_err;

    loop {
        if interrupted.load(Ordering::SeqCst) {
            drop(stdin_guard.take());
            #[cfg(unix)]
            if cloud_sdk_container.is_empty()
                && let Ok(pid) = i32::try_from(child.id())
                && pid > 1
            {
                unsafe {
                    let _ = libc::kill(-pid, libc::SIGTERM);
                }
            }
            let mut reaped = false;
            let deadline = Instant::now() + Duration::from_millis(1200);
            while Instant::now() < deadline {
                if let Ok(Some(_)) = child.try_wait() {
                    reaped = true;
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
            if !reaped {
                kill_child_group(&mut child, true);
            }
            #[cfg(unix)]
            if let Some(h) = signal_handle {
                h.close();
            }
            std::process::exit(130);
        }

        match child.try_wait() {
            Ok(Some(status)) => {
                is_err = !status.success();
                break;
            }
            Ok(None) => {
                thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                eprintln!("Error waiting for command '{}': {}", wrapped, e);
                drop(stdin_guard.take());
                kill_child_group(&mut child, true);
                is_err = true;
                break;
            }
        }
    }

    drop(stdin_guard);
    #[cfg(unix)]
    if let Some(h) = signal_handle {
        h.close();
    }

    if is_err && check {
        std::process::exit(1);
    }

    (is_err, String::new())
}

pub fn exec_kube(cmd: &str, cloud_sdk_container: &str, check: bool, show_output: bool) -> (bool, String) {
    if show_output {
        if split_shell_pipe_outside_quotes(cmd).1.is_some() {
            return exec_kube_stream(cmd, cloud_sdk_container, check);
        }
        return exec_kube_tty(cmd, cloud_sdk_container, check);
    }

    let (prepared_cmd, hard_timeout) = prepare_kube_command(cmd, cloud_sdk_container.is_empty());
    let wrapped = wrap_kube_watched_cmd(&prepared_cmd, cloud_sdk_container);
    let keep_stdin_open = !cloud_sdk_container.is_empty();

    let mut last_err = false;
    let mut last_output = String::new();

    for attempt in 0..=KUBE_MAX_RETRIES {
        let (is_err, exit_code, timed_out, stdout_str, stderr_str) = run_captured_once(&wrapped, None, keep_stdin_open, hard_timeout);
        let stderr_lower = stderr_str.to_lowercase();
        let mut combined_output = combine_cmd_output(is_err, stdout_str, stderr_str);
        if timed_out && combined_output.trim().is_empty() {
            combined_output = format!("Error: command timed out after {}s: {}", hard_timeout.as_secs(), cmd);
        }

        last_err = is_err;
        last_output = combined_output;

        if !is_err {
            return (false, last_output);
        }

        let combined_lower = last_output.to_lowercase();
        if attempt < KUBE_MAX_RETRIES && is_retryable_kube_cmd(cmd, exit_code, timed_out, &stderr_lower, &combined_lower) {
            thread::sleep(Duration::from_millis(150 * (attempt as u64 + 1)));
            continue;
        }

        break;
    }

    if last_err && check {
        if !last_output.is_empty() {
            eprint!("{}", last_output);
            if !last_output.ends_with('\n') {
                eprintln!();
            }
        }
        std::process::exit(1);
    }

    (last_err, last_output)
}

pub fn exec_stdin(cmd: &str, stdin_data: &str, check: bool, show_output: bool) -> (bool, String) {
    let mut command = Command::new("sh");
    command.arg("-c").arg(cmd);
    command.stdin(Stdio::piped());
    apply_child_env(&mut command, show_output);

    if show_output {
        command.stdout(Stdio::inherit());
        command.stderr(Stdio::inherit());

        let mut child = match command.spawn() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("Error spawning command '{}': {}", cmd, e);
                if check {
                    std::process::exit(1);
                }
                return (true, String::new());
            }
        };

        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(stdin_data.as_bytes());
        }

        let status = child.wait();
        let is_err = match status {
            Ok(s) => !s.success(),
            Err(e) => {
                eprintln!("Error waiting for command '{}': {}", cmd, e);
                true
            }
        };

        if is_err && check {
            std::process::exit(1);
        }

        (is_err, String::new())
    } else {
        command.stdout(Stdio::piped());
        command.stderr(Stdio::piped());

        let mut child = match command.spawn() {
            Ok(c) => c,
            Err(e) => {
                let err_msg = format!("Error spawning command '{}': {}", cmd, e);
                if check {
                    eprintln!("{}", err_msg);
                    std::process::exit(1);
                }
                return (true, err_msg);
            }
        };

        // Write stdin on a background thread so wait_with_output() drains stdout/stderr concurrently without deadlocking
        if let Some(mut stdin) = child.stdin.take() {
            let payload = stdin_data.as_bytes().to_vec();
            thread::spawn(move || {
                let _ = stdin.write_all(&payload);
            });
        }

        let output = child.wait_with_output();
        match output {
            Ok(out) => {
                let is_err = !out.status.success();
                let stdout_str = String::from_utf8_lossy(&out.stdout).to_string();
                let stderr_str = String::from_utf8_lossy(&out.stderr).to_string();

                let combined_output = combine_cmd_output(is_err, stdout_str, stderr_str);

                if is_err && check {
                    if !combined_output.is_empty() {
                        eprint!("{}", combined_output);
                    }
                    std::process::exit(1);
                }

                (is_err, combined_output)
            }
            Err(e) => {
                let err_msg = format!("Error executing command '{}': {}", cmd, e);
                if check {
                    eprintln!("{}", err_msg);
                    std::process::exit(1);
                }
                (true, err_msg)
            }
        }
    }
}

pub fn exec_kube_stdin(cmd: &str, stdin_data: &str, cloud_sdk_container: &str, check: bool, show_output: bool) -> (bool, String) {
    let (prepared_cmd, hard_timeout) = prepare_kube_command(cmd, cloud_sdk_container.is_empty());
    let wrapped = wrap_kube_stdin_cmd(&prepared_cmd, cloud_sdk_container, hard_timeout.as_secs());

    if show_output {
        return exec_stdin(&wrapped, stdin_data, check, true);
    }

    let mut last_err = false;
    let mut last_output = String::new();

    for attempt in 0..=KUBE_MAX_RETRIES {
        let (is_err, exit_code, timed_out, stdout_str, stderr_str) = run_captured_once(&wrapped, Some(stdin_data), false, hard_timeout);
        let stderr_lower = stderr_str.to_lowercase();
        let mut combined_output = combine_cmd_output(is_err, stdout_str, stderr_str);
        if timed_out && combined_output.trim().is_empty() {
            combined_output = format!("Error: command timed out after {}s: {}", hard_timeout.as_secs(), cmd);
        }

        last_err = is_err;
        last_output = combined_output;

        if !is_err {
            return (false, last_output);
        }

        let combined_lower = last_output.to_lowercase();
        if attempt < KUBE_MAX_RETRIES && is_retryable_kube_cmd(cmd, exit_code, timed_out, &stderr_lower, &combined_lower) {
            thread::sleep(Duration::from_millis(150 * (attempt as u64 + 1)));
            continue;
        }

        break;
    }

    if last_err && check {
        if !last_output.is_empty() {
            eprint!("{}", last_output);
            if !last_output.ends_with('\n') {
                eprintln!();
            }
        }
        std::process::exit(1);
    }

    (last_err, last_output)
}

pub fn exec(cmd: &str, check: bool, show_output: bool) -> (bool, String) {
    let mut command = Command::new("sh");
    command.arg("-c").arg(cmd);
    apply_child_env(&mut command, show_output);

    if show_output {
        command.stdout(Stdio::inherit());
        command.stderr(Stdio::inherit());

        let status = command.status();
        let is_err = match status {
            Ok(s) => !s.success(),
            Err(e) => {
                eprintln!("Error executing command '{}': {}", cmd, e);
                true
            }
        };

        if is_err && check {
            std::process::exit(1);
        }

        (is_err, String::new())
    } else {
        let output = command.output();
        match output {
            Ok(out) => {
                let is_err = !out.status.success();
                let stdout_str = String::from_utf8_lossy(&out.stdout).to_string();
                let stderr_str = String::from_utf8_lossy(&out.stderr).to_string();

                let combined_output = combine_cmd_output(is_err, stdout_str, stderr_str);

                if is_err && check {
                    if !combined_output.is_empty() {
                        eprint!("{}", combined_output);
                    }
                    std::process::exit(1);
                }

                (is_err, combined_output)
            }
            Err(e) => {
                let err_msg = format!("Error executing command '{}': {}", cmd, e);
                if check {
                    eprintln!("{}", err_msg);
                    std::process::exit(1);
                }
                (true, err_msg)
            }
        }
    }
}

/// Parse column segments `(char_start_idx, trimmed_header)` separated by 2+ ASCII spaces.
fn parse_header_columns(line: &str) -> Vec<(usize, String)> {
    let chars: Vec<char> = line.chars().collect();
    let mut cols: Vec<(usize, String)> = Vec::new();
    let mut i = 0;

    while i < chars.len() {
        while i < chars.len() && chars[i] == ' ' {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let start = i;
        while i < chars.len() {
            if chars[i] == ' ' && i + 1 < chars.len() && chars[i + 1] == ' ' {
                break;
            }
            i += 1;
        }
        let text: String = chars[start..i].iter().collect();
        let trimmed = text.trim();
        if !trimmed.is_empty() {
            cols.push((start, trimmed.to_string()));
        }
    }

    cols
}

fn slice_chars(line: &str, start_char: usize, end_char: Option<usize>) -> String {
    let mut iter = line.char_indices().skip(start_char);
    let Some((start_byte, _)) = iter.next() else {
        return String::new();
    };
    let end_byte = match end_char {
        Some(ec) if ec > start_char => {
            let remaining = ec - start_char - 1;
            iter.nth(remaining).map(|(b, _)| b).unwrap_or(line.len())
        }
        Some(_) => start_byte,
        None => line.len(),
    };
    line[start_byte..end_byte].trim().to_string()
}

pub fn table_loader<S: AsRef<str>>(value: &str, headers: &[S]) -> Vec<HashMap<String, String>> {
    let lines: Vec<&str> = value.lines().collect();
    if lines.is_empty() || headers.is_empty() {
        return Vec::new();
    }

    let headers_str: Vec<&str> = headers.iter().map(|h| h.as_ref()).collect();

    let mut chosen_header: Option<(usize, Vec<(usize, String)>)> = None;
    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("WARNING:") {
            continue;
        }
        let cols = parse_header_columns(line);
        let exact_match = cols.iter().any(|(_, col_name)| headers_str.iter().any(|h| col_name.eq_ignore_ascii_case(h)));
        if exact_match {
            chosen_header = Some((i, cols));
            break;
        }
    }

    let Some((header_idx, parsed_cols)) = chosen_header else {
        return Vec::new();
    };

    let mut target_positions: Vec<(String, usize)> = Vec::new();
    for &hdr in &headers_str {
        if let Some((pos, _)) = parsed_cols.iter().find(|(_, col_name)| col_name.eq_ignore_ascii_case(hdr)) {
            target_positions.push((hdr.to_string(), *pos));
        }
    }

    if target_positions.is_empty() {
        return Vec::new();
    }

    let mut all_starts: Vec<usize> = parsed_cols.iter().map(|(pos, _)| *pos).collect();
    all_starts.sort();
    all_starts.dedup();

    let mut result = Vec::new();

    for line in &lines[header_idx + 1..] {
        if line.trim().is_empty() || line.starts_with("WARNING:") {
            continue;
        }

        let mut row_map = HashMap::new();

        for (hdr_name, start_pos) in &target_positions {
            let end_pos = all_starts.iter().copied().find(|&p| p > *start_pos);
            let val = slice_chars(line, *start_pos, end_pos);
            row_map.insert(hdr_name.clone(), val);
        }

        result.push(row_map);
    }

    result
}

pub fn table_print<S: AsRef<str>>(headers: &[S], items: &[Vec<String>]) -> String {
    if headers.is_empty() {
        return String::new();
    }

    let headers_str: Vec<&str> = headers.iter().map(|h| h.as_ref()).collect();
    let mut col_widths: Vec<usize> = headers_str.iter().map(|h| visible_width(h)).collect();

    for row in items {
        for (i, cell) in row.iter().enumerate() {
            if i < col_widths.len() {
                col_widths[i] = col_widths[i].max(visible_width(cell));
            }
        }
    }

    let mut lines = Vec::new();

    let mut header_line = String::new();
    for (i, &hdr) in headers_str.iter().enumerate() {
        if i == headers_str.len() - 1 {
            header_line.push_str(hdr);
        } else {
            let pad = col_widths[i].saturating_sub(visible_width(hdr)) + 3;
            header_line.push_str(hdr);
            header_line.push_str(&" ".repeat(pad));
        }
    }
    lines.push(header_line);

    for row in items {
        let mut row_line = String::new();
        for (i, _hdr) in headers_str.iter().enumerate() {
            let cell = row.get(i).map(|s| s.as_str()).unwrap_or("");
            if i == headers_str.len() - 1 {
                row_line.push_str(cell);
            } else {
                let pad = col_widths[i].saturating_sub(visible_width(cell)) + 3;
                row_line.push_str(cell);
                row_line.push_str(&" ".repeat(pad));
            }
        }
        lines.push(row_line);
    }

    lines.join("\n")
}

pub fn table_to_items<S: AsRef<str>>(loaded: &[HashMap<String, String>], headers: &[S]) -> Vec<Vec<String>> {
    loaded.iter().map(|row| headers.iter().map(|h| row.get(h.as_ref()).cloned().unwrap_or_default()).collect()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_prepare_kube_command() {
        let (cmd, timeout) = prepare_kube_command("kubectl get pod -n partner", false);
        assert_eq!(cmd, "kubectl --request-timeout=6s get pod -n partner");
        assert_eq!(timeout, Duration::from_secs(10));

        let (cmd_apply, timeout_apply) = prepare_kube_command("kubectl apply -f -", false);
        assert_eq!(cmd_apply, "kubectl --request-timeout=15s apply -f -");
        assert_eq!(timeout_apply, Duration::from_secs(19));

        let (cmd_cfg, timeout_cfg) = prepare_kube_command("kubectl config current-context", false);
        assert_eq!(cmd_cfg, "kubectl config current-context");
        assert_eq!(timeout_cfg, Duration::from_secs(5));

        let (cmd_existing, _) = prepare_kube_command("kubectl get pod --request-timeout=3s", false);
        assert_eq!(cmd_existing, "kubectl get pod --request-timeout=3s");
    }

    #[test]
    fn test_select_direct_kubectl_from_dir() {
        let tmp = std::env::temp_dir().join(format!("sq_kubectl_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("kubectl"), "").unwrap();
        std::fs::write(tmp.join("kubectl.1.35"), "").unwrap();
        std::fs::write(tmp.join("kubectl.1.36"), "").unwrap();
        std::fs::write(tmp.join("kubectl.1.37"), "").unwrap();

        let chosen = select_direct_kubectl_from_dir(&tmp).unwrap();
        assert!(chosen.ends_with("kubectl.1.36"));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_wrap_kube_commands_and_pipe_splitting() {
        let watched = wrap_kube_watched_cmd("stern --color always -e 'health|ready' app 2>&1 | sed -E -u \"s/a/b/g\"", "cloud-sdk-prod-id");
        assert!(watched.starts_with("docker exec -i 'cloud-sdk-prod-id' sh -c 'exec 3<&0;"));
        assert!(watched.ends_with("' | sed -E -u \"s/a/b/g\""));

        let tty = wrap_kube_tty_cmd("kubectl exec -it pod-1 -- bash", "cloud-sdk-prod-id");
        assert_eq!(tty, "docker exec -it 'cloud-sdk-prod-id' sh -c 'exec kubectl exec -it pod-1 -- bash'");

        let local = wrap_kube_watched_cmd("kubectl get pod", "");
        assert_eq!(local, "kubectl get pod");

        // Quoted pipe or `||` must NOT split
        assert_eq!(split_shell_pipe_outside_quotes("stern -e \"a|b\" app || true"), ("stern -e \"a|b\" app || true", None));
        assert!(!is_valid_container_name("sdk; id"));
        assert!(!is_valid_container_name("-u root"));
        assert!(is_valid_container_name("cloud-sdk_1.0"));
    }

    #[test]
    fn test_retryable_kube_cmd() {
        assert!(is_retryable_kube_cmd("kubectl get pod", Some(1), false, "unable to connect to the server: dial tcp: i/o timeout", ""));
        assert!(is_retryable_kube_cmd("kubectl top pod", None, true, "", ""));
        assert!(!is_retryable_kube_cmd("kubectl config current-context", Some(1), true, "i/o timeout", ""));
        assert!(!is_retryable_kube_cmd("kubectl apply -f -", Some(1), false, "error: invalid value", ""));
        assert!(is_retryable_kube_cmd("kubectl delete pods p1", Some(1), false, "net/http: tls handshake timeout", ""));
        assert!(!is_retryable_kube_cmd("kubectl delete pods p1", None, true, "context deadline exceeded", ""));
        assert!(!is_retryable_kube_cmd("kubectl -n prod delete pods p1", None, true, "context deadline exceeded", ""));
        assert!(!is_retryable_kube_cmd("kubectl rollout restart deploy/api", None, true, "context deadline exceeded", ""));
        assert!(!is_retryable_kube_cmd("kubectl diff -f -", Some(1), false, "i/o timeout", "i/o timeout"));
    }

    #[test]
    fn test_table_loader_utf8_safety_and_exact_headers() {
        // Multi-byte UTF-8 straddling byte offset 10 must never panic
        let raw = "WARNING: image platform mismatch\nIMAGE      AGE\n123456789é 2d\nnginx      5h\n";
        let loaded = table_loader(raw, &["IMAGE", "AGE"]);
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].get("IMAGE").map(String::as_str), Some("123456789é"));
        assert_eq!(loaded[0].get("AGE").map(String::as_str), Some("2d"));
        assert_eq!(loaded[1].get("IMAGE").map(String::as_str), Some("nginx"));
        assert_eq!(loaded[1].get("AGE").map(String::as_str), Some("5h"));
    }

    #[test]
    fn test_watched_shell_kills_child_on_stdin_eof() {
        let inner = "exec 3<&0; { sleep 30; } </dev/null 3<&- & pid=$!; \
                     (while read -r _ <&3; do :; done; if kill -0 $pid 2>/dev/null; then kill -TERM $pid 2>/dev/null; fi) >/dev/null 2>&1 & watcher=$!; \
                     exec 3<&-; wait $pid 2>/dev/null; ret=$?; kill -KILL $watcher 2>/dev/null; exit $ret";

        let mut child = Command::new("sh").arg("-c").arg(inner).stdin(Stdio::piped()).spawn().unwrap();
        thread::sleep(Duration::from_millis(100));
        let start = Instant::now();
        drop(child.stdin.take());
        let status = child.wait().unwrap();
        assert!(!status.success());
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}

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
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicBool, Ordering},
    mpsc,
};
use std::thread;
use std::time::{Duration, Instant};

const KUBE_MAX_RETRIES: usize = 2;

/// Where the kubectl / stern calls of one run go. Looked up once and handed to every call: when another terminal switches
/// the active context halfway, the rest of the run still goes to the same cluster.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct KubeTarget {
    /// Container whose kubectl / stern is used. Empty: the ones on this machine.
    pub container: String,
    /// `KUBECONFIG` inside that container. Empty: the container's own. On this machine the environment carries it.
    pub container_kubeconfig: String,
    /// Named in every call with `--context`. Empty: no context is set at all (inside a cluster, kubectl then uses the pod's
    /// service account).
    pub context: String,
}

pub fn print<T: AsRef<str>>(text: T) {
    println!("{}", text.as_ref().trim_matches('\n'));
}

/// Print an error and end sq with exit code 1.
pub fn fail(message: &str) -> ! {
    eprintln!("{} {}", crate::color::bold_red("error:"), message);
    std::process::exit(1);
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

/// A shell reads this character as itself, whatever is next to it.
pub fn is_plain(c: char) -> bool {
    c.is_ascii_alphanumeric() || "-_./:=,@+%".contains(c)
}

/// One word of a command line that people read or paste: quoted only when it has to be.
pub fn shell_word(text: &str) -> String {
    let plain = !text.is_empty() && text.chars().all(is_plain);
    if plain { text.to_string() } else { shell_single_quote(text) }
}

/// Shell-quoted path of the running `sq` binary, for commands that re-invoke sq (e.g. under `watch`),
/// so they never pick up a different `sq` version from PATH. Falls back to plain `sq`.
pub fn current_sq_bin() -> String {
    std::env::current_exe().ok().map(|p| shell_single_quote(&p.to_string_lossy())).unwrap_or_else(|| "sq".to_string())
}

/// Number of typing mistakes between two words: a letter missing, extra, wrong, or swapped with the next one.
pub fn typing_mistakes(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let mut rows = vec![vec![0; b.len() + 1]; a.len() + 1];
    for i in 0..=a.len() {
        for j in 0..=b.len() {
            if i == 0 || j == 0 {
                rows[i][j] = i + j;
                continue;
            }
            let wrong = usize::from(a[i - 1] != b[j - 1]);
            let mut fewest = (rows[i - 1][j] + 1).min(rows[i][j - 1] + 1).min(rows[i - 1][j - 1] + wrong);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                fewest = fewest.min(rows[i - 2][j - 2] + 1);
            }
            rows[i][j] = fewest;
        }
    }
    rows[a.len()][b.len()]
}

/// The word that a mistyped one most likely means: one mistake in a short word, two in a longer one.
pub fn closest_word<'a>(typed: &str, words: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    let typed = typed.to_lowercase();
    let allowed = match typed.chars().count() {
        0..=2 => 0,
        3..=7 => 1,
        _ => 2,
    };
    words.into_iter().map(|w| (typing_mistakes(&typed, w), w)).filter(|(mistakes, _)| *mistakes <= allowed).min().map(|(_, w)| w)
}

/// `, did you mean 'review'?` when one of the words is close to the mistyped one, else nothing.
pub fn did_you_mean<'a>(typed: &str, words: impl IntoIterator<Item = &'a str>) -> String {
    closest_word(typed, words).map(|word| format!(", did you mean '{}'?", word)).unwrap_or_default()
}

pub fn is_valid_container_name(name: &str) -> bool {
    !name.is_empty() && !name.starts_with('-') && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// Characters without a shape of their own that hide text or turn its direction around.
fn is_unseen(c: char) -> bool {
    matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
}

/// Text from a log or a unit file, safe to print: terminal escape sequences and control characters are dropped, a
/// long line is cut.
pub fn printable(text: &str, max: usize) -> String {
    printable_line(text.trim(), max)
}

/// The same with the spaces at the start: they mean something in a file.
pub fn printable_line(text: &str, max: usize) -> String {
    let mut out = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // ESC [ … letter: a colour or cursor sequence
            if chars.peek() == Some(&'[') {
                chars.next();
                for x in chars.by_ref() {
                    if ('@'..='~').contains(&x) {
                        break;
                    }
                }
            }
        } else if c == '\t' {
            out.push(' ');
        } else if !c.is_control() && !is_unseen(c) {
            out.push(c);
        }
    }
    let out = out.trim_end();
    if out.chars().count() > max { format!("{}…", out.chars().take(max.saturating_sub(1)).collect::<String>()) } else { out.to_string() }
}

/// The programs behind a line of `ss -p`: `users:(("sshd",pid=600,fd=3),("systemd",pid=1,fd=95))`. Any account can call its
/// program `sshd",pid=600,`, and `ss` prints that as it is: an entry ends with a pid and an fd before `)`, and is followed by
/// the next one or by the end of the list. (A name has 15 characters at most, too few to imitate all of that.)
pub fn ss_users(line: &str) -> Vec<(&str, u32)> {
    let number = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
    let mut out = Vec::new();
    let mut rest = line.split_once("users:((").map_or("", |(_, r)| r);
    while let Some(entry) = rest.strip_prefix('"') {
        let end = entry.match_indices(')').find_map(|(i, _)| {
            let (head, fd) = entry[..i].rsplit_once(",fd=")?;
            let (name, pid) = head.rsplit_once("\",pid=")?;
            let after = &entry[i + 1..];
            (number(fd) && number(pid) && (after.starts_with(')') || after.starts_with(",(\""))).then_some((name, pid, after))
        });
        let Some((name, pid, after)) = end else { break };
        out.extend(pid.parse().ok().map(|pid| (name, pid)));
        rest = after.strip_prefix(",(").unwrap_or("");
    }
    out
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
    if cfg!(test) {
        // whoever runs the tests may have set one
        return None;
    }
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

/// Names the context right after the program: `kubectl get pod` → `kubectl --context='x' get pod` (the same for stern).
fn pin_context(cmd: &str, context: &str) -> String {
    let trimmed = cmd.trim();
    if !context.is_empty() {
        for program in ["kubectl ", "stern "] {
            if let Some(rest) = trimmed.strip_prefix(program) {
                return format!("{}--context={} {}", program, shell_single_quote(context), rest.trim_start());
            }
        }
    }
    trimmed.to_string()
}

fn prepare_kube_command(cmd: &str, target: &KubeTarget) -> (String, Duration) {
    let trimmed = cmd.trim();
    let Some(rest) = trimmed.strip_prefix("kubectl ") else {
        let secs = custom_kube_timeout_secs().unwrap_or(15);
        return (pin_context(trimmed, &target.context), Duration::from_secs(secs.saturating_add(4)));
    };

    let mut kube_bin = if target.container.is_empty() { quote_bin_if_needed(resolve_host_kubectl_bin()) } else { "kubectl".to_string() };
    if !target.context.is_empty() {
        kube_bin.push_str(&format!(" --context={}", shell_single_quote(&target.context)));
    }
    let sub = rest.trim_start();

    if sub.starts_with("config ") {
        return (format!("{} {}", kube_bin, sub), Duration::from_secs(5));
    }

    let is_mutating = sub.starts_with("apply ")
        || sub.starts_with("create ")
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

/// `docker exec <flags> [-e KUBECONFIG=...] <container>`: `docker exec` hands nothing of this environment over by itself.
fn docker_exec_prefix(flags: &str, target: &KubeTarget) -> String {
    let container_arg = match format_docker_container_arg(&target.container) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error: {}", e);
            std::process::exit(1);
        }
    };
    if target.container_kubeconfig.is_empty() {
        return format!("docker exec {} {}", flags, container_arg);
    }
    let kubeconfig = shell_single_quote(&format!("KUBECONFIG={}", target.container_kubeconfig));
    format!("docker exec {} -e {} {}", flags, kubeconfig, container_arg)
}

pub fn wrap_kube_tty_cmd(cmd: &str, target: &KubeTarget) -> String {
    if target.container.is_empty() {
        if let Some(rest) = cmd.trim().strip_prefix("kubectl ") {
            return format!("{} {}", quote_bin_if_needed(resolve_host_kubectl_bin()), rest.trim_start());
        }
        return cmd.to_string();
    }

    let exec_inner = format!("exec {}", cmd.trim());
    format!("{} sh -c {}", docker_exec_prefix("-it", target), shell_single_quote(&exec_inner))
}

pub fn wrap_kube_watched_cmd(cmd: &str, target: &KubeTarget) -> String {
    if target.container.is_empty() {
        return cmd.to_string();
    }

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

    format!("{} sh -c {}{}", docker_exec_prefix("-i", target), shell_single_quote(&inner), rest_pipe)
}

fn wrap_kube_stdin_cmd(cmd: &str, target: &KubeTarget, hard_timeout_secs: u64) -> String {
    if target.container.is_empty() {
        return cmd.to_string();
    }

    let (first_part, rest_pipe) = match split_shell_pipe_outside_quotes(cmd) {
        (first, Some(rest)) => (first, format!(" | {}", rest)),
        (first, None) => (first, String::new()),
    };

    let inner = format!(
        "if command -v timeout >/dev/null 2>&1; then exec timeout -k 1 {}s {}; else exec {}; fi",
        hard_timeout_secs, first_part, first_part
    );

    format!("{} sh -c {}{}", docker_exec_prefix("-i", target), shell_single_quote(&inner), rest_pipe)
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

/// What a command had printed when the timeout ended it, and that it did. Without the reason the last line can be
/// `service/x configured`, which reads like a success.
fn with_timeout_reason(printed: &str, hard_timeout: Duration, cmd: &str) -> String {
    let reason = format!("Error: command timed out after {}s: {}", hard_timeout.as_secs(), cmd);
    if printed.trim().is_empty() { reason } else { format!("{}\n{}", printed.trim_end_matches('\n'), reason) }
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

pub fn exec_kube_tty(cmd: &str, target: &KubeTarget, check: bool) -> (bool, String) {
    let wrapped = wrap_kube_tty_cmd(&pin_context(cmd, &target.context), target);
    exec(&wrapped, check, true)
}

pub fn exec_kube_stream(cmd: &str, target: &KubeTarget, check: bool) -> (bool, String) {
    let wrapped = wrap_kube_watched_cmd(&pin_context(cmd, &target.context), target);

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
    if target.container.is_empty() {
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
            if target.container.is_empty()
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

/// What a call of kubectl printed.
pub struct KubeAnswer {
    pub is_err: bool,
    /// The output of a call that worked, or everything that one that failed has said
    pub text: String,
    /// What a call that worked said besides its output: warnings of kubectl and of the cluster
    pub warnings: String,
}

/// Runs the prepared command, again after an error of the network.
fn run_kube(cmd: &str, wrapped: &str, stdin_data: Option<&str>, keep_stdin_open: bool, hard_timeout: Duration) -> KubeAnswer {
    let mut attempt = 0;
    loop {
        let (is_err, exit_code, timed_out, stdout_str, stderr_str) = run_captured_once(wrapped, stdin_data, keep_stdin_open, hard_timeout);
        if !is_err {
            let warnings = if stdout_str.is_empty() { String::new() } else { stderr_str.clone() };
            return KubeAnswer { is_err, text: combine_cmd_output(is_err, stdout_str, stderr_str), warnings };
        }

        let stderr_lower = stderr_str.to_lowercase();
        let mut text = combine_cmd_output(is_err, stdout_str, stderr_str);
        if timed_out {
            text = with_timeout_reason(&text, hard_timeout, cmd);
        }
        if attempt == KUBE_MAX_RETRIES || !is_retryable_kube_cmd(cmd, exit_code, timed_out, &stderr_lower, &text.to_lowercase()) {
            return KubeAnswer { is_err, text, warnings: String::new() };
        }
        attempt += 1;
        thread::sleep(Duration::from_millis(150 * attempt as u64));
    }
}

pub fn exec_kube(cmd: &str, target: &KubeTarget, check: bool, show_output: bool) -> (bool, String) {
    if show_output {
        if split_shell_pipe_outside_quotes(cmd).1.is_some() {
            return exec_kube_stream(cmd, target, check);
        }
        return exec_kube_tty(cmd, target, check);
    }

    let (prepared_cmd, hard_timeout) = prepare_kube_command(cmd, target);
    let wrapped = wrap_kube_watched_cmd(&prepared_cmd, target);
    let answer = run_kube(cmd, &wrapped, None, !target.container.is_empty(), hard_timeout);
    if answer.is_err && check {
        if !answer.text.is_empty() {
            eprintln!("{}", answer.text.trim_end_matches('\n'));
        }
        std::process::exit(1);
    }
    (answer.is_err, answer.text)
}

/// The same with something to read for kubectl, usually a manifest.
pub fn exec_kube_stdin(cmd: &str, stdin_data: &str, target: &KubeTarget) -> KubeAnswer {
    let (prepared_cmd, hard_timeout) = prepare_kube_command(cmd, target);
    let wrapped = wrap_kube_stdin_cmd(&prepared_cmd, target, hard_timeout.as_secs());
    run_kube(cmd, &wrapped, Some(stdin_data), false, hard_timeout)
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

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

extern "C" fn note_interrupt(_: libc::c_int) {
    INTERRUPTED.store(true, Ordering::SeqCst);
}

/// Run a command with the terminal attached and wait for it to end, also when the user presses Ctrl-C: the terminal
/// sends the signal to the command as well, and it decides how to stop. Returns `(is_err, interrupted)`.
pub fn exec_attached(cmd: &str) -> (bool, bool) {
    INTERRUPTED.store(false, Ordering::SeqCst);
    // A handler, not SIG_IGN: an ignored signal would stay ignored in the command as well.
    // SAFETY: the handler only stores to an atomic; both structs live on this stack frame.
    let previous = unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = note_interrupt as extern "C" fn(libc::c_int) as libc::sighandler_t;
        libc::sigemptyset(&mut action.sa_mask);
        action.sa_flags = libc::SA_RESTART;
        let mut previous: libc::sigaction = std::mem::zeroed();
        libc::sigaction(libc::SIGINT, &action, &mut previous);
        previous
    };
    let (is_err, _) = exec(cmd, false, true);
    // SAFETY: puts back the action read above
    unsafe {
        libc::sigaction(libc::SIGINT, &previous, std::ptr::null_mut());
    }
    (is_err, INTERRUPTED.swap(false, Ordering::SeqCst))
}

/// Do something that must not stop half-way: Ctrl-C, a closed terminal and `kill` are ignored meanwhile, by sq and by the
/// commands it starts.
pub fn uninterrupted<T>(work: impl FnOnce() -> T) -> T {
    let signals = [libc::SIGINT, libc::SIGHUP, libc::SIGTERM];
    // SAFETY: the structs live on this stack frame; SIG_IGN needs no handler
    let previous = signals.map(|signal| unsafe {
        let mut ignore: libc::sigaction = std::mem::zeroed();
        ignore.sa_sigaction = libc::SIG_IGN;
        libc::sigemptyset(&mut ignore.sa_mask);
        let mut previous: libc::sigaction = std::mem::zeroed();
        libc::sigaction(signal, &ignore, &mut previous);
        previous
    });
    let result = work();
    for (signal, action) in signals.iter().zip(&previous) {
        // SAFETY: puts back the action read above
        unsafe { libc::sigaction(*signal, action, std::ptr::null_mut()) };
    }
    result
}

/// Text from bytes that need not be UTF-8 (an old name in Latin-1): what is odd becomes `\u{fffd}`, the rest stays.
pub fn text(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

/// The most of a command's output that is kept, far above what any command of sq has to say. A program that never stops
/// printing (a log, or `/dev/zero` in the place of a file) must not take the memory of the machine.
pub const MAX_OUTPUT: usize = 256 << 20;

/// What a command printed, and how it ended (a signal: `128 + n`, as in a shell).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Captured {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Run a command in a shell, with nothing to read, and keep what it prints. An error when it can't be started, or when
/// it prints more than `MAX_OUTPUT` (`FileTooLarge`): the command ends then, because nobody reads it any more.
pub fn capture(cmd: &str) -> io::Result<Captured> {
    capture_up_to(cmd, MAX_OUTPUT)
}

/// Run a command in a shell that reads `input`, for what must not be on a command line: every account can read those. What
/// it says on stderr is dropped.
///
/// It has `patience` to end. Then it is left behind, and what it printed so far comes back with the exit code 124, as from
/// `timeout`: a program that waits for a disk which doesn't answer (a network mount) can't be ended by anybody, and what
/// waits for that program would wait as long.
pub fn capture_with(cmd: &str, input: &str, patience: Duration) -> io::Result<Captured> {
    let mut command = Command::new("sh");
    command.arg("-c").arg(cmd).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    apply_child_env(&mut command, false);
    let mut child = command.spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        // next to reading: a command that prints before it has read everything must not wait for sq forever
        let input = input.to_string();
        thread::spawn(move || stdin.write_all(input.as_bytes()));
    }
    let printed = Arc::new(Mutex::new(Vec::new()));
    let (done, ended) = mpsc::channel();
    if let Some(stdout) = child.stdout.take() {
        let printed = Arc::clone(&printed);
        thread::spawn(move || done.send(read_into(stdout, &printed, MAX_OUTPUT)));
    }
    let end = ended.recv_timeout(patience);
    let stdout = text(std::mem::take(&mut *printed.lock().unwrap_or_else(|e| e.into_inner())));
    let code = match end {
        Err(mpsc::RecvTimeoutError::Timeout) => 124,
        end => {
            let status = child.wait()?;
            end.unwrap_or(Ok(()))?;
            exit_code(status)
        }
    };
    Ok(Captured { code, stdout, stderr: String::new() })
}

/// Read to the end, so that somebody else can see at any time what came. An error when that is more than `most`.
fn read_into(mut from: impl Read, out: &Mutex<Vec<u8>>, most: usize) -> io::Result<()> {
    let mut piece = [0; 1 << 16];
    loop {
        let n = match from.read(&mut piece) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let mut out = out.lock().unwrap_or_else(|e| e.into_inner());
        if out.len() + n > most {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        out.extend_from_slice(&piece[..n]);
    }
}

fn read_up_to(from: impl Read, most: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    from.take(most as u64 + 1).read_to_end(&mut out)?;
    if out.len() > most { Err(io::ErrorKind::FileTooLarge.into()) } else { Ok(out) }
}

fn exit_code(status: ExitStatus) -> i32 {
    let code = status.code().unwrap_or(1);
    #[cfg(unix)]
    let code = std::os::unix::process::ExitStatusExt::signal(&status).map_or(code, |signal| 128 + signal);
    code
}

/// Run a program with nothing to read, and keep what it prints. It is ended, with an error, when it prints more than `most`
/// bytes (`FileTooLarge`) or takes longer than `patience` (`TimedOut`): for what depends on somebody else, another server.
pub fn capture_within(command: &mut Command, most: usize, patience: Duration) -> io::Result<Captured> {
    fn reader(from: Option<impl Read + Send + 'static>, most: usize) -> mpsc::Receiver<io::Result<Vec<u8>>> {
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || tx.send(from.map_or(Ok(Vec::new()), |from| read_up_to(from, most))));
        rx
    }
    let end = Instant::now() + patience;
    let mut child = command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    let (stdout, stderr) = (reader(child.stdout.take(), most), reader(child.stderr.take(), most));
    let mut printed = None;
    let done = loop {
        if printed.is_none() {
            printed = stdout.try_recv().ok();
        }
        match child.try_wait() {
            Err(e) => break Err(e),
            _ if matches!(printed, Some(Err(_))) => break Err(io::ErrorKind::FileTooLarge.into()),
            Ok(Some(status)) => break Ok(status),
            Ok(None) if Instant::now() >= end => break Err(io::ErrorKind::TimedOut.into()),
            Ok(None) => thread::sleep(Duration::from_millis(20)),
        }
    };
    let status = match done {
        Ok(status) => status,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
    };
    // something that it left behind (the shared connection of ssh) can hold these open for good
    let rest = |from: mpsc::Receiver<_>| from.recv_timeout(Duration::from_secs(2)).unwrap_or_else(|_| Ok(Vec::new()));
    let printed = printed.unwrap_or_else(|| rest(stdout))?;
    Ok(Captured { code: exit_code(status), stdout: text(printed), stderr: text(rest(stderr).unwrap_or_default()) })
}

fn capture_up_to(cmd: &str, most: usize) -> io::Result<Captured> {
    let mut command = Command::new("sh");
    command.arg("-c").arg(cmd).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    apply_child_env(&mut command, false);
    let mut child = command.spawn()?;
    let (stdout, stderr) = (child.stdout.take(), child.stderr.take());
    let errors = thread::spawn(move || stderr.map_or(Ok(Vec::new()), |from| read_up_to(from, most)));
    let printed = stdout.map_or(Ok(Vec::new()), |from| read_up_to(from, most));
    let errors = errors.join().unwrap_or_else(|_| Ok(Vec::new()));
    let status = child.wait()?;
    Ok(Captured { code: exit_code(status), stdout: text(printed?), stderr: text(errors?) })
}

pub fn exec(cmd: &str, check: bool, show_output: bool) -> (bool, String) {
    if show_output {
        let mut command = Command::new("sh");
        command.arg("-c").arg(cmd);
        apply_child_env(&mut command, show_output);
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
        match capture(cmd) {
            Ok(out) => {
                let is_err = out.code != 0;
                let combined_output = combine_cmd_output(is_err, out.stdout, out.stderr);

                if is_err && check {
                    if !combined_output.is_empty() {
                        eprint!("{}", combined_output);
                    }
                    std::process::exit(1);
                }

                (is_err, combined_output)
            }
            Err(e) => {
                let why = if e.kind() == io::ErrorKind::FileTooLarge {
                    format!("it printed more than {} MB", MAX_OUTPUT >> 20)
                } else {
                    e.to_string()
                };
                let err_msg = format!("Error executing command '{}': {}", cmd, why);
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

    fn in_container(container: &str) -> KubeTarget {
        KubeTarget { container: container.to_string(), ..KubeTarget::default() }
    }

    #[test]
    fn test_prepare_kube_command() {
        let sdk = in_container("sdk");
        let (cmd, timeout) = prepare_kube_command("kubectl get pod -n partner", &sdk);
        assert_eq!(cmd, "kubectl --request-timeout=6s get pod -n partner");
        assert_eq!(timeout, Duration::from_secs(10));

        let (cmd_apply, timeout_apply) = prepare_kube_command("kubectl apply -f -", &sdk);
        assert_eq!(cmd_apply, "kubectl --request-timeout=15s apply -f -");
        assert_eq!(timeout_apply, Duration::from_secs(19));

        let (cmd_cfg, timeout_cfg) = prepare_kube_command("kubectl config current-context", &sdk);
        assert_eq!(cmd_cfg, "kubectl config current-context");
        assert_eq!(timeout_cfg, Duration::from_secs(5));

        let (cmd_existing, _) = prepare_kube_command("kubectl get pod --request-timeout=3s", &sdk);
        assert_eq!(cmd_existing, "kubectl get pod --request-timeout=3s");
    }

    #[test]
    fn test_printable() {
        assert_eq!(printable("  \u{1b}[31mred\u{1b}[0m\u{1b}[2K\tand\r\n plain\u{7}  ", 80), "red and plain");
        // `gpj.exe` that reads like a picture, and a space nobody sees
        assert_eq!(printable("photo\u{202e}gpj.exe\u{200b}", 80), "photogpj.exe");
        assert_eq!(printable_line("    kept: é ✓", 80), "    kept: é ✓");
        assert_eq!(printable("0123456789", 5), "0123…");
    }

    #[test]
    fn test_kube_calls_name_the_context() {
        let pinned = KubeTarget { context: "arn:aws:eks:x:1:cluster/demo".to_string(), ..in_container("sdk") };

        // The timeout still follows the subcommand, not the option in front of it
        let (apply, timeout) = prepare_kube_command("kubectl apply -n rc -f -", &pinned);
        assert_eq!(apply, "kubectl --context='arn:aws:eks:x:1:cluster/demo' --request-timeout=15s apply -n rc -f -");
        assert_eq!(timeout, Duration::from_secs(19));

        // A context name with a space or a quote stays one word
        let odd = KubeTarget { context: "my 'own' ctx".to_string(), ..in_container("sdk") };
        let (get, timeout) = prepare_kube_command("kubectl get pod", &odd);
        assert_eq!(get, "kubectl --context='my '\\''own'\\'' ctx' --request-timeout=6s get pod");
        assert_eq!(timeout, Duration::from_secs(10));

        assert_eq!(pin_context("kubectl exec -it p -- sh", "a"), "kubectl --context='a' exec -it p -- sh");
        assert_eq!(pin_context("stern --color always app 2>&1 | sed x", "a"), "stern --context='a' --color always app 2>&1 | sed x");
        assert_eq!(pin_context("kubectl get pod", ""), "kubectl get pod", "no context is set: nothing to name");
        assert_eq!(pin_context("test -r /x", "a"), "test -r /x");
    }

    #[test]
    fn test_a_timeout_is_always_named() {
        let reason = "Error: command timed out after 19s: kubectl apply -f -";
        let of = |printed: &str| with_timeout_reason(printed, Duration::from_secs(19), "kubectl apply -f -");
        assert_eq!(of(""), reason);
        assert_eq!(of("\n"), reason);
        assert_eq!(of("service/x configured\n"), format!("service/x configured\n{}", reason));
    }

    #[test]
    fn test_container_gets_the_given_kubeconfig() {
        let target = KubeTarget { container_kubeconfig: "/work/my kube.yml".to_string(), ..in_container("sdk") };
        let expected = "-e 'KUBECONFIG=/work/my kube.yml' 'sdk' sh -c ";
        assert!(wrap_kube_watched_cmd("kubectl get pod", &target).starts_with(&format!("docker exec -i {}", expected)));
        assert!(wrap_kube_stdin_cmd("kubectl apply -f -", &target, 19).starts_with(&format!("docker exec -i {}", expected)));
        assert!(wrap_kube_tty_cmd("kubectl exec -it p", &target).starts_with(&format!("docker exec -it {}", expected)));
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
        let watched = wrap_kube_watched_cmd(
            "stern --color always -e 'health|ready' app 2>&1 | sed -E -u \"s/a/b/g\"",
            &in_container("cloud-sdk-prod-id"),
        );
        assert!(watched.starts_with("docker exec -i 'cloud-sdk-prod-id' sh -c 'exec 3<&0;"));
        assert!(watched.ends_with("' | sed -E -u \"s/a/b/g\""));

        let tty = wrap_kube_tty_cmd("kubectl exec -it pod-1 -- bash", &in_container("cloud-sdk-prod-id"));
        assert_eq!(tty, "docker exec -it 'cloud-sdk-prod-id' sh -c 'exec kubectl exec -it pod-1 -- bash'");

        let local = wrap_kube_watched_cmd("kubectl get pod", &KubeTarget::default());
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
    fn test_a_program_that_never_ends_or_never_stops_talking() {
        let sh = |script: &str, most: usize, patience: u64| {
            let mut command = Command::new("sh");
            command.args(["-c", script]);
            let start = Instant::now();
            let out = capture_within(&mut command, most, Duration::from_millis(patience));
            assert!(start.elapsed() < Duration::from_secs(20), "{}: {:?}", script, start.elapsed());
            out.map(|c| (c.code, c.stdout, c.stderr)).map_err(|e| e.kind())
        };
        assert_eq!(sh("echo one; echo two >&2; exit 3", 100, 20_000), Ok((3, "one\n".into(), "two\n".into())));
        assert_eq!(sh("cat; kill -9 $$", 100, 20_000), Ok((137, String::new(), String::new())), "there is nothing to read");
        assert_eq!(sh("echo one; exec sleep 60", 100, 200), Err(io::ErrorKind::TimedOut));
        assert_eq!(sh("while :; do echo endless; done", 10_000, 20_000), Err(io::ErrorKind::FileTooLarge));
        assert_eq!(sh("echo 0123456789; exec sleep 60", 10, 20_000), Err(io::ErrorKind::FileTooLarge), "it need not end for that");
        // something it left behind keeps its output open
        assert_eq!(sh("sleep 60 >/dev/null & echo one", 100, 20_000), Ok((0, "one\n".into(), String::new())));
    }

    /// What a program that waits for a dead disk looks like from outside: it doesn't end, whatever is done.
    #[test]
    fn test_a_program_that_nothing_ends_is_left_behind() {
        let start = Instant::now();
        let ask = |cmd: &str, input: &str, patience: u64| capture_with(cmd, input, Duration::from_millis(patience)).unwrap();
        let captured = |code: i32, stdout: &str| Captured { code, stdout: stdout.into(), stderr: String::new() };
        assert_eq!(ask("sh", "echo \"$0\"; exit 3\n", 20_000), captured(3, "sh\n"), "it reads its input");
        assert_eq!(ask("echo part; echo why >&2; exec sleep 30", "x", 300), captured(124, "part\n"));
        assert_eq!(ask("exec sleep 30", "", 100), captured(124, ""));
        // more than a pipe holds, in both directions
        let long = "0123456789\n".repeat(100_000);
        assert_eq!(ask("cat", &long, 20_000).stdout, long);
        assert!(start.elapsed() < Duration::from_secs(20), "{:?}", start.elapsed());
        let out = Mutex::new(Vec::new());
        assert_eq!(read_into(&b"0123456789"[..], &out, 9).unwrap_err().kind(), io::ErrorKind::FileTooLarge);
        assert!(read_into(&b"0123456789"[..], &out, 10).is_ok() && out.lock().unwrap().len() == 10);
    }

    #[test]
    fn test_typing_mistakes() {
        for (a, b, n) in [("", "", 0), ("abc", "", 3), ("config", "confg", 1), ("docs", "dosc", 1), ("abc", "xbz", 2), ("é", "e", 1)] {
            assert_eq!(typing_mistakes(a, b), n, "{} / {}", a, b);
        }
    }

    #[test]
    fn test_closest_word() {
        let words = ["kube", "docker", "y-secret", "tunnel", "ls", "tmux"];
        let near = |typed: &str| closest_word(typed, words);
        assert_eq!(
            (near("y-secrets"), near("dokcer"), near("Kube"), near("tmxu")),
            (Some("y-secret"), Some("docker"), Some("kube"), Some("tmux"))
        );
        assert_eq!((near("sl"), near("deploy"), near("")), (None, None, None));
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

/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (andypangaribuan@treasury.id)
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

use super::args::PodsAction;
use super::gate::Run;
use super::{confirm, help, target, var};
use crate::util::KubeTarget;
use crate::{color, util};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// How long `pods delete` watches a pod before it reports that it is still stopping. The grace period of a pod can be much
/// longer, and is no failure.
const POD_DELETE_WAIT: Duration = Duration::from_secs(15);

pub(super) fn show_commands() {
    let commands_hdr = color::bold_green("commands:");
    let items: Vec<(&str, String)> = var::COMMAND_ACTION_PODS.iter().map(|(c, d)| (*c, d.to_string())).collect();
    let max_len = items.iter().map(|(c, _)| c.len()).max().unwrap_or(0);
    util::print(format!("{}\n{}", commands_hdr, help::print_two_center(&items, max_len)));
}

pub(super) fn cli_kube_action_pods(run: &Run, action: &PodsAction) {
    let app_name = run.app.as_str();
    match action {
        PodsAction::Overview => show_commands(),

        PodsAction::Ls => util::print(exec_kube_pods(&run.namespace, std::slice::from_ref(&run.app), &run.target)),

        PodsAction::Watch => watch_pods(&run.namespace, std::slice::from_ref(&run.app), &run.target),

        PodsAction::Rollout => {
            let mut namespace = run.namespace.clone();
            // Without a terminal it goes on: scripts rely on that, and a restart replaces the pods one after the other
            if !run.yes && confirm::has_terminal() {
                namespace = namespace_to_work_in(run);
                if !agrees(run, &namespace, &format!("restart the pods of deploy/{}, one after the other", app_name)) {
                    return;
                }
            }
            let cmd = format!("kubectl rollout restart deploy {}{}", util::shell_single_quote(app_name), help::namespace_flag(&namespace));
            let (_, out) = util::exec_kube(&cmd, &run.target, true, false);
            util::print(out);
        }

        PodsAction::Delete(pod) => {
            let namespace = namespace_to_work_in(run);
            let pod_name = get_target_pod_name(&namespace, app_name, pod.as_deref(), &run.target);
            if !run.yes && !agrees(run, &namespace, &format!("delete the pod {}, its deployment starts a new one", pod_name)) {
                return;
            }
            match delete_pod(&pod_name, &namespace, &run.target) {
                Ok(message) => util::print(message),
                Err(e) => {
                    eprintln!("{}", e);
                    std::process::exit(1);
                }
            }
        }

        PodsAction::Exec(pod) => {
            let pod_name = get_target_pod_name(&run.namespace, app_name, pod.as_deref(), &run.target);
            // One round trip: the pod picks bash when it has it, sh otherwise
            // (previously a separate `kubectl exec ... -- bash -c exit` probe ran first).
            let shell_pick = "command -v bash >/dev/null 2>&1 && exec bash || exec sh";
            let exec_cmd = format!(
                "kubectl exec -it {} -c {}{} -- sh -c {}",
                util::shell_single_quote(&pod_name),
                util::shell_single_quote(app_name),
                help::namespace_flag(&run.namespace),
                util::shell_single_quote(shell_pick)
            );
            util::exec_kube_tty(&exec_cmd, &run.target, false);
        }

        PodsAction::Scale(replicas) => {
            let mut namespace = run.namespace.clone();
            if *replicas == 0 {
                namespace = namespace_to_work_in(run);
                if !run.yes && !agrees(run, &namespace, &format!("scale deploy/{} to 0: every pod stops, the app is down", app_name)) {
                    return;
                }
            }
            let deploy = util::shell_single_quote(&format!("deploy/{}", app_name));
            let cmd = format!("kubectl scale --replicas={} {}{}", replicas, deploy, help::namespace_flag(&namespace));
            let (_, out) = util::exec_kube(&cmd, &run.target, true, false);
            util::print(out);
        }

        PodsAction::Logs(since) => {
            let since = since.as_deref().unwrap_or("60m");
            let mut exclude_flags = String::new();
            for exc in &run.log_excludes {
                let converted = convert_like_to_regex(exc);
                if !converted.is_empty() {
                    exclude_flags.push_str(&format!(" -e {}", util::shell_single_quote(&converted)));
                }
            }

            let hide_app_dt_sed = if run.hide_app_datetime {
                " s/ [0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]+ ([+-][0-9]{2}:[0-9]{2}|Z) / /g;"
            } else {
                ""
            };

            let esc = "\x1b";
            let sed_script = format!(
                "s/{}-([a-zA-Z0-9-]+)/\\1/g; s/ ({}\\[[0-9;]*m)*{}({}\\[[0-9;]*m)*//g; s/ ›.*$//g;{} s/([0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}})T([0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}})\\.[0-9]+([+-][0-9]{{2}}:[0-9]{{2}}|Z)/{}\\[34m\\1 \\2 \\3{}\\[0m/g",
                app_name, esc, app_name, esc, hide_app_dt_sed, esc, esc
            );
            let stern_cmd = format!(
                "stern --color always{} {} -c {} -l {} -t --since {}{} 2>&1 | sed -E -u {}",
                help::namespace_flag(&run.namespace),
                util::shell_single_quote(app_name),
                util::shell_single_quote(app_name),
                util::shell_single_quote(&format!("app={}", app_name)),
                util::shell_single_quote(since),
                exclude_flags,
                util::shell_single_quote(&sed_script)
            );
            util::exec_kube_stream(&stern_cmd, &run.target, false);
        }

        PodsAction::Events { watch: false } => exec_pods_events(&run.namespace, app_name, &run.target),

        PodsAction::Events { watch: true } => {
            let mut sq_cmd = vec![format!("unbuffer {} kube action --yml dep", util::current_sq_bin())];
            sq_cmd.push(format!("--app {}", util::shell_single_quote(app_name)));
            if !run.namespace.is_empty() {
                sq_cmd.push(format!("--namespace {}", util::shell_single_quote(&run.namespace)));
            }
            sq_cmd.extend(target::options_of(&run.target));
            sq_cmd.push("pods events".to_string());
            run_watch(&["-c", "-t", "-n", "1", &sq_cmd.join(" ")]);
        }
    }
}

/// The namespace of a command that asks first. The question has to name one, so the default of the context is looked up when
/// none was typed; the command then gets exactly that one.
fn namespace_to_work_in(run: &Run) -> String {
    if run.yes || !run.namespace.is_empty() {
        return run.namespace.clone();
    }
    target::default_namespace(&run.target).unwrap_or_else(|e| help::fail(&e))
}

fn agrees(run: &Run, namespace: &str, action: &str) -> bool {
    confirm::go_on(&confirm::Question { target: &run.target, namespace, app: &run.app, action })
}

/// `sq kube pods` once per second. `watch` starts a new `sq` every time; the context goes along with it, so that the
/// screen does not jump to another cluster when the active context changes.
pub(super) fn watch_pods(namespace: &str, deploy_names: &[String], target: &KubeTarget) {
    let mut sq_cmd = vec![format!("{} kube pods{}", util::current_sq_bin(), help::namespace_flag(namespace))];
    sq_cmd.extend(target::options_of(target));
    sq_cmd.extend(deploy_names.iter().map(|name| util::shell_single_quote(name)));
    run_watch(&["-t", "-n", "1", &sq_cmd.join(" ")]);
}

fn run_watch(args: &[&str]) {
    // `watch` hands sq a pipe instead of the terminal: without this the colors would be gone
    if let Err(e) = std::process::Command::new("watch").args(args).env("SQ_COLOR", "always").status() {
        help::fail(&format!("cannot start 'watch': {} (see 'sq prereq --check')", e));
    }
}

/// Deletes a pod and reports what became of it. kubectl itself waits for the whole grace period of the pod; the timeout that
/// ends every kubectl call of sq would then turn a pod that needs a minute to stop into a failure.
fn delete_pod(pod_name: &str, namespace: &str, target: &KubeTarget) -> Result<String, String> {
    let (name, ns_flag) = (util::shell_single_quote(pod_name), help::namespace_flag(namespace));
    let (err, out) = util::exec_kube(&format!("kubectl delete pods {}{} --wait=false", name, ns_flag), target, false, false);
    if err {
        return Err(out.trim_end().to_string());
    }

    let fields = "{.kind} {.metadata.deletionTimestamp} {.metadata.deletionGracePeriodSeconds}";
    // Nothing is printed once the pod is gone; `echo` keeps a warning on stderr from being taken for the answer
    let query = format!("kubectl get pods {}{} --ignore-not-found -o jsonpath='{}' && echo", name, ns_flag, fields);
    let started = Instant::now();
    let mut is_announced = false;
    loop {
        let (err, out) = util::exec_kube(&query, target, false, false);
        let state = if err { PodState::Unknown(out.trim().to_string()) } else { pod_state(&out) };
        if state == PodState::Gone || started.elapsed() >= POD_DELETE_WAIT {
            return Ok(state.message(pod_name));
        }
        if !is_announced {
            eprintln!("{}", color::gray(&format!("pod \"{}\" is stopping, waiting up to {} s", pod_name, POD_DELETE_WAIT.as_secs())));
            is_announced = true;
        }
        thread::sleep(Duration::from_secs(1));
    }
}

#[derive(Debug, PartialEq)]
enum PodState {
    Gone,
    /// Still there, with the grace period it was given, in seconds.
    Stopping(String),
    Unknown(String),
}

/// Reads `<kind> <deletion time> <grace period>`, or nothing when there is no such pod.
fn pod_state(out: &str) -> PodState {
    match out.split_whitespace().collect::<Vec<_>>()[..] {
        [] => PodState::Gone,
        // Not being deleted: the new pod of a StatefulSet, which has the name of the old one
        [_kind] => PodState::Gone,
        [_kind, _deleted_at, grace] => PodState::Stopping(grace.to_string()),
        _ => PodState::Unknown(out.trim().to_string()),
    }
}

impl PodState {
    fn message(&self, pod_name: &str) -> String {
        match self {
            PodState::Gone => format!("pod \"{}\" deleted", pod_name),
            PodState::Stopping(grace) => format!(
                "pod \"{}\" is still terminating: it has {} s to stop by itself (grace period), then it is removed; see 'pods ls'",
                pod_name, grace
            ),
            PodState::Unknown(answer) => {
                format!("pod \"{}\": the cluster accepted the deletion, but cannot tell whether the pod is gone: {}", pod_name, answer)
            }
        }
    }
}

pub(super) fn exec_kube_pods(namespace: &str, deploy_names: &[String], target: &KubeTarget) -> String {
    let mut results = Vec::new();
    let mut handles = Vec::new();

    for app_name in deploy_names {
        let ns = namespace.to_string();
        let app = app_name.to_string();
        let target = target.clone();
        handles.push(thread::spawn(move || get_info_pods(&ns, &app, &target)));
    }

    for h in handles {
        if let Ok(out) = h.join() {
            results.push(out);
        }
    }

    results.join("\n\n\n\n")
}

/// `<app>-<pod>` for a pod that was named, else the first pod of the app.
fn get_target_pod_name(namespace: &str, app_name: &str, pod: Option<&str>, target: &KubeTarget) -> String {
    if let Some(pod) = pod {
        let pod_name = format!("{}-{}", app_name, pod);
        help::validate_kube_ident("pod name", &pod_name);
        return pod_name;
    }

    let cmd = format!("kubectl get pod{} -l app={}", help::namespace_flag(namespace), app_name);
    let (err, out) = util::exec_kube(&cmd, target, false, false);
    if err {
        if !out.trim().is_empty() {
            eprintln!("{}", color::red(out.trim()));
        }
        std::process::exit(1);
    }

    let hdrs = vec!["NAME", "READY", "STATUS", "RESTARTS", "AGE"];
    let first = util::table_loader(&out, &hdrs).first().and_then(|row| row.get("NAME").cloned()).unwrap_or_default();
    if first.is_empty() {
        let place = if namespace.is_empty() { String::new() } else { format!(" in the namespace {}", namespace) };
        help::fail(&format!("there is no pod with the label app={}{}", app_name, place));
    }
    help::validate_kube_ident("pod name", &first);
    first
}

fn exec_pods_events(namespace: &str, app_name: &str, target: &KubeTarget) {
    let cmd = if namespace.is_empty() {
        format!("kubectl get pod -l app={}", app_name)
    } else {
        format!("kubectl get pod -n {} -l app={}", namespace, app_name)
    };

    let (err, out) = util::exec_kube(&cmd, target, false, false);
    if err {
        if !out.trim().is_empty() {
            eprintln!("{}", color::red(out.trim()));
        }
        std::process::exit(1);
    }
    if out.is_empty() {
        return;
    }

    let hdrs = vec!["NAME", "READY", "STATUS", "RESTARTS", "AGE"];
    let loaded = util::table_loader(&out, &hdrs);

    let mut pod_names: Vec<String> = loaded.iter().filter_map(|row| row.get("NAME").cloned()).collect();
    pod_names.sort();

    let mut handles = Vec::new();

    for pod_name in pod_names {
        let ns = namespace.to_string();
        let target = target.clone();
        handles.push(thread::spawn(move || {
            let desc_cmd = if ns.is_empty() {
                format!("kubectl describe pods {}", util::shell_single_quote(&pod_name))
            } else {
                format!("kubectl describe pods -n {} {}", util::shell_single_quote(&ns), util::shell_single_quote(&pod_name))
            };

            let (desc_err, desc_out) = util::exec_kube(&desc_cmd, &target, false, false);
            if desc_err {
                let mut header = color::bold_green(&pod_name);
                if !desc_out.trim().is_empty() {
                    header.push_str(&format!("\n{}", color::red(desc_out.trim())));
                }
                return header;
            }
            let lines: Vec<&str> = desc_out.lines().collect();

            let mut last_state = String::new();
            let mut event_lines = Vec::new();
            let mut in_events = false;

            for (idx, line) in lines.iter().enumerate() {
                let trimmed = line.trim();
                let lower = trimmed.to_lowercase();

                if lower.starts_with("last state:") {
                    let base_indent = line.len() - line.trim_start().len();
                    let state_val = trimmed.split_once(':').map(|(_, v)| v.trim()).unwrap_or("");
                    let mut reason = String::new();
                    let mut exit_code = String::new();

                    for next_line in lines.iter().skip(idx + 1) {
                        let next_trimmed = next_line.trim();
                        if next_trimmed.is_empty() {
                            continue;
                        }
                        let next_indent = next_line.len() - next_line.trim_start().len();
                        if next_indent <= base_indent {
                            break;
                        }
                        let next_lower = next_trimmed.to_lowercase();
                        if next_lower.starts_with("reason:") {
                            reason = next_trimmed.split_once(':').map(|(_, v)| v.trim().to_string()).unwrap_or_default();
                        } else if next_lower.starts_with("exit code:") {
                            exit_code = next_trimmed.split_once(':').map(|(_, v)| v.trim().to_string()).unwrap_or_default();
                        }
                    }

                    last_state = format!("Last State: {}", state_val);
                    if !exit_code.is_empty() && !reason.is_empty() {
                        last_state.push_str(&format!(", [{}] {}", exit_code, reason));
                    } else if !reason.is_empty() {
                        last_state.push_str(&format!(", {}", reason));
                    } else if !exit_code.is_empty() {
                        last_state.push_str(&format!(", [{}]", exit_code));
                    }
                }

                if in_events {
                    if line.starts_with("  ") {
                        event_lines.push(trimmed.to_string());
                        continue;
                    } else {
                        break;
                    }
                }

                if trimmed == "Events:" {
                    in_events = true;
                }
            }

            let mut header = color::bold_green(&pod_name);
            if !last_state.is_empty() {
                header.push_str(&format!("\n{}", last_state));
            }
            if !event_lines.is_empty() {
                header.push_str(&format!("\n{}", event_lines.join("\n")));
            }
            header
        }));
    }

    let mut outputs = Vec::new();
    for h in handles {
        if let Ok(out) = h.join() {
            outputs.push(out);
        }
    }

    util::print(outputs.join("\n\n"));
}

fn get_info_pods(namespace: &str, app_name: &str, target: &KubeTarget) -> String {
    let hpa_res = Arc::new(Mutex::new((Vec::<String>::new(), Vec::<Vec<String>>::new())));
    let pod_items_res = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
    let pod_err_res = Arc::new(Mutex::new(String::new()));
    let top_items_res = Arc::new(Mutex::new(HashMap::<String, (String, String)>::new()));
    let img_items_res = Arc::new(Mutex::new(HashMap::<String, (String, String)>::new()));

    let mut handles = Vec::new();

    // Task 1: HPA
    {
        let ns = namespace.to_string();
        let app = app_name.to_string();
        let target = target.clone();
        let hpa_res_clone = Arc::clone(&hpa_res);
        handles.push(thread::spawn(move || {
            let cmd = if ns.is_empty() { format!("kubectl get hpa {}", app) } else { format!("kubectl get hpa -n {} {}", ns, app) };
            let (err, out) = util::exec_kube(&cmd, &target, false, false);
            if !err && !out.is_empty() {
                let hdrs = vec!["NAME", "TARGETS", "MINPODS", "MAXPODS", "REPLICAS"];
                let loaded = util::table_loader(&out, &hdrs);
                let items: Vec<Vec<String>> = loaded
                    .iter()
                    .map(|row| {
                        let target = row.get("TARGETS").cloned().unwrap_or_default().replace("memory", "mem");
                        vec![
                            row.get("NAME").cloned().unwrap_or_default(),
                            target,
                            row.get("MINPODS").cloned().unwrap_or_default(),
                            row.get("MAXPODS").cloned().unwrap_or_default(),
                            row.get("REPLICAS").cloned().unwrap_or_default(),
                        ]
                    })
                    .collect();
                let mut guard = hpa_res_clone.lock().unwrap();
                *guard = (vec!["NAME".to_string(), "TARGETS".to_string(), "MIN".to_string(), "MAX".to_string(), "REP".to_string()], items);
            }
        }));
    }

    // Task 2: PODS
    {
        let ns = namespace.to_string();
        let app = app_name.to_string();
        let target = target.clone();
        let pod_items_clone = Arc::clone(&pod_items_res);
        let pod_err_clone = Arc::clone(&pod_err_res);
        handles.push(thread::spawn(move || {
            let cmd =
                if ns.is_empty() { format!("kubectl get pod -l app={}", app) } else { format!("kubectl get pod -n {} -l app={}", ns, app) };
            let (err, out) = util::exec_kube(&cmd, &target, false, false);
            if err {
                if !out.to_lowercase().contains("no resources found") && !out.trim().is_empty() {
                    let mut guard = pod_err_clone.lock().unwrap();
                    *guard = out.trim().to_string();
                }
            } else if !out.is_empty() {
                let hdrs = vec!["NAME", "READY", "STATUS", "RESTARTS", "AGE"];
                let loaded = util::table_loader(&out, &hdrs);
                let items = util::table_to_items(&loaded, &hdrs);
                let mut guard = pod_items_clone.lock().unwrap();
                *guard = items;
            }
        }));
    }

    // Task 3: TOP PODS
    {
        let ns = namespace.to_string();
        let app = app_name.to_string();
        let target = target.clone();
        let top_items_clone = Arc::clone(&top_items_res);
        handles.push(thread::spawn(move || {
            let cmd =
                if ns.is_empty() { format!("kubectl top pod -l app={}", app) } else { format!("kubectl top pod -n {} -l app={}", ns, app) };
            let (err, out) = util::exec_kube(&cmd, &target, false, false);
            if !err && !out.is_empty() {
                let hdrs = vec!["NAME", "CPU(cores)", "MEMORY(bytes)"];
                let loaded = util::table_loader(&out, &hdrs);
                let mut map = HashMap::new();
                for row in loaded {
                    let name = row.get("NAME").cloned().unwrap_or_default();
                    let cpu = row.get("CPU(cores)").cloned().unwrap_or_default();
                    let mem = row.get("MEMORY(bytes)").cloned().unwrap_or_default();
                    map.insert(name, (cpu, mem));
                }
                let mut guard = top_items_clone.lock().unwrap();
                *guard = map;
            }
        }));
    }

    // Task 4: POD IMAGES & CREATION
    {
        let ns = namespace.to_string();
        let app = app_name.to_string();
        let target = target.clone();
        let img_items_clone = Arc::clone(&img_items_res);
        handles.push(thread::spawn(move || {
            let cmd = if ns.is_empty() {
                format!("kubectl get pods -o custom-columns='NAME:.metadata.name,IMAGES:.spec.containers[*].image,CREATION:.metadata.creationTimestamp' -l app={}", app)
            } else {
                format!("kubectl get pods -o custom-columns='NAME:.metadata.name,IMAGES:.spec.containers[*].image,CREATION:.metadata.creationTimestamp' -n {} -l app={}", ns, app)
            };
            let (err, out) = util::exec_kube(&cmd, &target, false, false);
            if !err && !out.is_empty() {
                let hdrs = vec!["NAME", "IMAGES", "CREATION"];
                let loaded = util::table_loader(&out, &hdrs);
                let mut map = HashMap::new();
                for row in loaded {
                    let name = row.get("NAME").cloned().unwrap_or_default();
                    let raw_img = row.get("IMAGES").cloned().unwrap_or_default();
                    let creation = row.get("CREATION").cloned().unwrap_or_default();
                    let tag = match raw_img.rsplit(':').next() {
                        Some(t) => t.to_string(),
                        None => raw_img,
                    };
                    map.insert(name, (tag, creation));
                }
                let mut guard = img_items_clone.lock().unwrap();
                *guard = map;
            }
        }));
    }

    for h in handles {
        let _ = h.join();
    }

    let (hpa_headers, hpa_rows) = Arc::try_unwrap(hpa_res).unwrap().into_inner().unwrap();
    let pod_rows = Arc::try_unwrap(pod_items_res).unwrap().into_inner().unwrap();
    let pod_err = Arc::try_unwrap(pod_err_res).unwrap().into_inner().unwrap();
    let top_map = Arc::try_unwrap(top_items_res).unwrap().into_inner().unwrap();
    let img_map = Arc::try_unwrap(img_items_res).unwrap().into_inner().unwrap();

    if pod_rows.is_empty() && !pod_err.is_empty() {
        return color::red(&pod_err);
    }

    let mut combined: Vec<(String, Vec<String>)> = Vec::new();
    let prefix = format!("{}-", app_name);

    for (idx, pod) in pod_rows.iter().enumerate() {
        if pod.len() < 5 {
            continue;
        }
        let pod_name = &pod[0];
        let ready = &pod[1];
        let status = &pod[2];
        let restarts = &pod[3];
        let age = &pod[4];

        let (cpu, mem) = top_map.get(pod_name).cloned().unwrap_or(("-".to_string(), "-".to_string()));
        let (img, creation) = img_map.get(pod_name).cloned().unwrap_or(("-".to_string(), String::new()));

        let short_name = pod_name.strip_prefix(&prefix).unwrap_or(pod_name).to_string();
        let row_idx = (idx + 1).to_string();

        let row = vec![row_idx, short_name, ready.clone(), status.clone(), cpu, mem, age.clone(), img, restarts.clone()];
        combined.push((creation, row));
    }

    combined.sort_by(|a, b| b.0.cmp(&a.0));

    let headers = vec!["", "NAME", "READY", "STATUS", "CPU", "MEM", "AGE", "IMG", "RES"];
    let final_items: Vec<Vec<String>> = combined
        .into_iter()
        .enumerate()
        .map(|(i, (_, mut row))| {
            row[0] = (i + 1).to_string();
            row
        })
        .collect();

    let mut output = util::table_print(&headers, &final_items);

    if !hpa_headers.is_empty() && !hpa_rows.is_empty() {
        let idx_width = final_items.len().to_string().len().max(1);
        let pad_col = " ".repeat(idx_width);

        let mut full_hpa_headers = vec![pad_col.clone()];
        full_hpa_headers.extend(hpa_headers);

        let mut full_hpa_rows = Vec::new();
        for r in hpa_rows {
            let mut row = vec![pad_col.clone()];
            row.extend(r);
            full_hpa_rows.push(row);
        }

        let hpa_table = util::table_print(&full_hpa_headers, &full_hpa_rows);
        output = format!("{}\n\n{}", hpa_table, output);
    }

    output
}

fn convert_like_to_regex(pattern: &str) -> String {
    if !pattern.contains('%') {
        return pattern.to_string();
    }

    let starts_with_pct = pattern.starts_with('%');
    let ends_with_pct = pattern.ends_with('%');

    let mut core = pattern;
    if starts_with_pct {
        core = &core[1..];
    }
    if ends_with_pct && !core.is_empty() {
        core = &core[..core.len() - 1];
    }

    let mut regex = String::new();
    if !starts_with_pct {
        regex.push('^');
    }

    for c in core.chars() {
        match c {
            '%' => regex.push_str(".*"),
            '.' | '[' | ']' | '(' | ')' | '?' | '+' | '*' | '^' | '$' | '\\' | '|' => {
                regex.push('\\');
                regex.push(c);
            }
            _ => regex.push(c),
        }
    }

    if !ends_with_pct {
        regex.push('$');
    }

    regex
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_a_pod_that_is_stopping_is_not_a_failure() {
        assert_eq!(pod_state(""), PodState::Gone);
        assert_eq!(pod_state("Pod  "), PodState::Gone, "the next pod of a StatefulSet has the same name");
        let stopping = pod_state("Pod 2026-12-24T10:00:00Z 60");
        assert_eq!(stopping, PodState::Stopping("60".to_string()));
        assert!(stopping.message("demo-api-x").contains("still terminating: it has 60 s"));
        assert!(matches!(pod_state("Error from server: something else"), PodState::Unknown(_)));
    }
}

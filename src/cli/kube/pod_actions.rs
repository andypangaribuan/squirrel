/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (andypangaribuan@treasury.id)
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

use super::{help, var};
use crate::{color, util};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::thread;

pub(super) fn cli_kube_action_pods(
    namespace: &str,
    app_name: &str,
    args: &[String],
    log_excludes: &[String],
    hide_app_datetime: bool,
    cloud_sdk_container: &str,
) {
    let more_info = "run 'sq kube action pods --help' for more information";

    if args.is_empty() {
        let commands_hdr = color::bold_green("commands:");
        let mut items = Vec::new();
        for (c, d) in var::COMMAND_ACTION_PODS {
            items.push((*c, d.to_string()));
        }
        let max_len = items.iter().map(|(c, _)| c.len()).max().unwrap_or(0);
        util::print(format!("{}\n{}", commands_hdr, help::print_two_center(&items, max_len)));
        return;
    }

    match args[0].as_str() {
        "ls" => {
            let out = exec_kube_pods(namespace, &[app_name.to_string()], cloud_sdk_container);
            util::print(out);
        }

        "watch" => {
            let mut inner_parts = vec!["sq".to_string(), "kube".to_string(), "pods".to_string()];
            if !namespace.is_empty() {
                inner_parts.push("-n".to_string());
                inner_parts.push(util::shell_single_quote(namespace));
            }
            if !cloud_sdk_container.is_empty() {
                inner_parts.push("--cloud-sdk-container".to_string());
                inner_parts.push(util::shell_single_quote(cloud_sdk_container));
            }
            inner_parts.push(util::shell_single_quote(app_name));
            let inner_cmd = inner_parts.join(" ");
            let _ = std::process::Command::new("watch")
                .args(["-t", "-n", "1", &inner_cmd])
                .stdin(std::process::Stdio::inherit())
                .stdout(std::process::Stdio::inherit())
                .stderr(std::process::Stdio::inherit())
                .status();
        }

        "rollout" => {
            let mut cmd = format!("kubectl rollout restart deploy {}", util::shell_single_quote(app_name));
            if !namespace.is_empty() {
                cmd.push_str(&format!(" -n {}", util::shell_single_quote(namespace)));
            }
            let (_, out) = util::exec_kube(&cmd, cloud_sdk_container, true, false);
            util::print(out);
        }

        "delete" => {
            let pod_arg = args.get(1).map(|s| s.as_str()).unwrap_or("");
            let pod_name = get_target_pod_name(namespace, app_name, pod_arg, cloud_sdk_container);
            if !pod_name.is_empty() {
                super::help::validate_kube_ident("pod name", &pod_name);
                let mut cmd = format!("kubectl delete pods {}", util::shell_single_quote(&pod_name));
                if !namespace.is_empty() {
                    cmd.push_str(&format!(" -n {}", util::shell_single_quote(namespace)));
                }
                let (_, out) = util::exec_kube(&cmd, cloud_sdk_container, true, false);
                util::print(out);
            }
        }

        "exec" => {
            let pod_arg = args.get(1).map(|s| s.as_str()).unwrap_or("");
            let pod_name = get_target_pod_name(namespace, app_name, pod_arg, cloud_sdk_container);
            if !pod_name.is_empty() {
                super::help::validate_kube_ident("pod name", &pod_name);
                let mut shell = "sh";
                let ns_flag = if namespace.is_empty() { String::new() } else { format!(" -n {}", util::shell_single_quote(namespace)) };
                let check_bash = format!(
                    "kubectl exec {} -c {}{} -- bash -c exit",
                    util::shell_single_quote(&pod_name),
                    util::shell_single_quote(app_name),
                    ns_flag
                );
                let (err, _) = util::exec_kube(&check_bash, cloud_sdk_container, false, false);
                if !err {
                    shell = "bash";
                }

                let exec_cmd = format!(
                    "kubectl exec -it {} -c {}{} -- {}",
                    util::shell_single_quote(&pod_name),
                    util::shell_single_quote(app_name),
                    ns_flag,
                    shell
                );
                util::exec_kube_tty(&exec_cmd, cloud_sdk_container, false);
            }
        }

        "scale" => {
            let Some(scale_num) = args.get(1).and_then(|s| s.parse::<usize>().ok()) else {
                eprintln!("{}", more_info);
                std::process::exit(1);
            };
            let mut cmd = format!("kubectl scale --replicas={} {}", scale_num, util::shell_single_quote(&format!("deploy/{}", app_name)));
            if !namespace.is_empty() {
                cmd.push_str(&format!(" -n {}", util::shell_single_quote(namespace)));
            }
            let (_, out) = util::exec_kube(&cmd, cloud_sdk_container, true, false);
            util::print(out);
        }

        "logs" => {
            let mut all_excludes: Vec<String> = log_excludes.to_vec();
            let mut since = "60m".to_string();
            let mut hide_app_dt = hide_app_datetime;

            let mut idx = 1;
            while idx < args.len() {
                let a = &args[idx];
                if a == "--hide-app-datetime" {
                    hide_app_dt = true;
                    idx += 1;
                } else if a == "--log-exclude" {
                    if idx + 1 < args.len() {
                        all_excludes.push(args[idx + 1].clone());
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                } else if let Some(val) = a.strip_prefix("--log-exclude=") {
                    all_excludes.push(val.to_string());
                    idx += 1;
                } else if !a.starts_with('-') {
                    since = a.clone();
                    idx += 1;
                } else {
                    idx += 1;
                }
            }

            let mut exclude_flags = String::new();
            for exc in &all_excludes {
                let converted = convert_like_to_regex(exc);
                if !converted.is_empty() {
                    exclude_flags.push_str(&format!(" -e {}", util::shell_single_quote(&converted)));
                }
            }

            let hide_app_dt_sed = if hide_app_dt {
                " s/ [0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]+ ([+-][0-9]{2}:[0-9]{2}|Z) / /g;"
            } else {
                ""
            };

            let ns_flag = if namespace.is_empty() { String::new() } else { format!("-n {} ", util::shell_single_quote(namespace)) };
            let esc = "\x1b";
            let sed_script = format!(
                "s/{}-([a-zA-Z0-9-]+)/\\1/g; s/ ({}\\[[0-9;]*m)*{}({}\\[[0-9;]*m)*//g; s/ ›.*$//g;{} s/([0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}})T([0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}})\\.[0-9]+([+-][0-9]{{2}}:[0-9]{{2}}|Z)/{}\\[34m\\1 \\2 \\3{}\\[0m/g",
                app_name, esc, app_name, esc, hide_app_dt_sed, esc, esc
            );
            let stern_cmd = format!(
                "stern --color always {}{} -c {} -l {} -t --since {}{} 2>&1 | sed -E -u {}",
                ns_flag,
                util::shell_single_quote(app_name),
                util::shell_single_quote(app_name),
                util::shell_single_quote(&format!("app={}", app_name)),
                util::shell_single_quote(&since),
                exclude_flags,
                util::shell_single_quote(&sed_script)
            );
            util::exec_kube_stream(&stern_cmd, cloud_sdk_container, false);
        }

        "events" => {
            let is_watch = args.iter().any(|a| a == "--watch");
            if is_watch {
                let mut sq_cmd = format!("unbuffer sq kube action --app {} --yml dep", util::shell_single_quote(app_name));
                if !namespace.is_empty() {
                    sq_cmd.push_str(&format!(" --namespace {}", util::shell_single_quote(namespace)));
                }
                if !cloud_sdk_container.is_empty() {
                    sq_cmd.push_str(&format!(" --cloud-sdk-container {}", util::shell_single_quote(cloud_sdk_container)));
                }
                sq_cmd.push_str(" pods events");
                let _ = std::process::Command::new("watch")
                    .args(["-c", "-t", "-n", "1", &sq_cmd])
                    .stdin(std::process::Stdio::inherit())
                    .stdout(std::process::Stdio::inherit())
                    .stderr(std::process::Stdio::inherit())
                    .status();
            } else {
                exec_pods_events(namespace, app_name, cloud_sdk_container);
            }
        }

        unknown => {
            eprintln!("Unknown pods command: {}\n{}", unknown, more_info);
            std::process::exit(1);
        }
    }
}

pub(super) fn exec_kube_pods(namespace: &str, deploy_names: &[String], cloud_sdk_container: &str) -> String {
    let mut results = Vec::new();
    let mut handles = Vec::new();

    for app_name in deploy_names {
        let ns = namespace.to_string();
        let app = app_name.to_string();
        let container = cloud_sdk_container.to_string();
        handles.push(thread::spawn(move || get_info_pods(&ns, &app, &container)));
    }

    for h in handles {
        if let Ok(out) = h.join() {
            results.push(out);
        }
    }

    results.join("\n\n\n\n")
}

fn get_target_pod_name(namespace: &str, app_name: &str, pod_arg: &str, cloud_sdk_container: &str) -> String {
    if !pod_arg.is_empty() {
        return format!("{}-{}", app_name, pod_arg);
    }

    let cmd = if namespace.is_empty() {
        format!("kubectl get pod -l app={}", app_name)
    } else {
        format!("kubectl get pod -n {} -l app={}", namespace, app_name)
    };

    let (err, out) = util::exec_kube(&cmd, cloud_sdk_container, false, false);
    if err {
        if !out.trim().is_empty() {
            eprintln!("{}", color::red(out.trim()));
        }
        std::process::exit(1);
    }
    if out.is_empty() {
        return String::new();
    }

    let hdrs = vec!["NAME", "READY", "STATUS", "RESTARTS", "AGE"];
    let loaded = util::table_loader(&out, &hdrs);
    if loaded.is_empty() {
        return String::new();
    }

    loaded[0].get("NAME").cloned().unwrap_or_default()
}

fn exec_pods_events(namespace: &str, app_name: &str, cloud_sdk_container: &str) {
    let cmd = if namespace.is_empty() {
        format!("kubectl get pod -l app={}", app_name)
    } else {
        format!("kubectl get pod -n {} -l app={}", namespace, app_name)
    };

    let (err, out) = util::exec_kube(&cmd, cloud_sdk_container, false, false);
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
        let container = cloud_sdk_container.to_string();
        handles.push(thread::spawn(move || {
            let desc_cmd = if ns.is_empty() {
                format!("kubectl describe pods {}", util::shell_single_quote(&pod_name))
            } else {
                format!("kubectl describe pods -n {} {}", util::shell_single_quote(&ns), util::shell_single_quote(&pod_name))
            };

            let (desc_err, desc_out) = util::exec_kube(&desc_cmd, &container, false, false);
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

fn get_info_pods(namespace: &str, app_name: &str, cloud_sdk_container: &str) -> String {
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
        let container = cloud_sdk_container.to_string();
        let hpa_res_clone = Arc::clone(&hpa_res);
        handles.push(thread::spawn(move || {
            let cmd = if ns.is_empty() { format!("kubectl get hpa {}", app) } else { format!("kubectl get hpa -n {} {}", ns, app) };
            let (err, out) = util::exec_kube(&cmd, &container, false, false);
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
        let container = cloud_sdk_container.to_string();
        let pod_items_clone = Arc::clone(&pod_items_res);
        let pod_err_clone = Arc::clone(&pod_err_res);
        handles.push(thread::spawn(move || {
            let cmd =
                if ns.is_empty() { format!("kubectl get pod -l app={}", app) } else { format!("kubectl get pod -n {} -l app={}", ns, app) };
            let (err, out) = util::exec_kube(&cmd, &container, false, false);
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
        let container = cloud_sdk_container.to_string();
        let top_items_clone = Arc::clone(&top_items_res);
        handles.push(thread::spawn(move || {
            let cmd =
                if ns.is_empty() { format!("kubectl top pod -l app={}", app) } else { format!("kubectl top pod -n {} -l app={}", ns, app) };
            let (err, out) = util::exec_kube(&cmd, &container, false, false);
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
        let container = cloud_sdk_container.to_string();
        let img_items_clone = Arc::clone(&img_items_res);
        handles.push(thread::spawn(move || {
            let cmd = if ns.is_empty() {
                format!("kubectl get pods -o custom-columns='NAME:.metadata.name,IMAGES:.spec.containers[*].image,CREATION:.metadata.creationTimestamp' -l app={}", app)
            } else {
                format!("kubectl get pods -o custom-columns='NAME:.metadata.name,IMAGES:.spec.containers[*].image,CREATION:.metadata.creationTimestamp' -n {} -l app={}", ns, app)
            };
            let (err, out) = util::exec_kube(&cmd, &container, false, false);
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

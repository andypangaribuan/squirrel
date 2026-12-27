/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (andypangaribuan@treasury.id)
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

use super::args::{self, Action, ActionArgs, PodsAction};
use super::values::{self, Values};
use super::{actions, confirm, help, pod_actions, secret_crypto, target, var};
use crate::{color, util};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    thread,
};

/// One `sq kube action`: what was typed, with every value looked up.
pub(super) struct Run {
    pub(super) app: String,
    /// The app that `.env` or the environment names. Empty: none. Another one than `app` when that was typed.
    pub(super) app_of_env: String,
    /// Empty: not given. Then the manifest decides, or the context.
    pub(super) namespace: String,
    pub(super) target: util::KubeTarget,
    pub(super) yes: bool,
    pub(super) ymls: Vec<String>,
    pub(super) yml_templates: Vec<String>,
    pub(super) yml_version: String,
    pub(super) log_excludes: Vec<String>,
    pub(super) hide_app_datetime: bool,
    pub(super) values: Values,
    /// Shown before manifests are used: which values of `.env` were replaced by typed ones.
    pub(super) notes: Vec<String>,
}

// command: task (from "sq kube action")
pub(super) fn cli_kube_action(args: &[String]) {
    if args::wants_help(args) {
        help::print_action_help();
        return;
    }
    let typed =
        args::parse_action_args(args).unwrap_or_else(|e| help::fail(&format!("{}\nrun 'sq kube action --help' for more information", e)));

    let action = typed.action.clone();
    match action {
        Action::Overview => return exec_kube_action_show(typed.verbose, &typed.ymls),
        Action::Pods(PodsAction::Overview) => return pod_actions::show_commands(),
        Action::Delete(_) => confirm::require_terminal_or_yes("delete", typed.yes),
        Action::Pods(PodsAction::Delete(_)) => confirm::require_terminal_or_yes("pods delete", typed.yes),
        Action::Pods(PodsAction::Scale(0)) => confirm::require_terminal_or_yes("pods scale 0", typed.yes),
        _ => {}
    }

    let mut run = prepare(typed).unwrap_or_else(|e| help::fail(&e));
    match action {
        Action::Apply(ymls) => actions::exec_kube_action_apply(&mut run, &ymls),
        Action::Yml(ymls) => actions::exec_kube_action_yml(&mut run, &ymls),
        Action::Diff(ymls) => actions::exec_kube_action_diff(&mut run, &ymls),
        Action::Delete(ymls) => actions::exec_kube_action_delete(&mut run, &ymls),
        Action::Conf => exec_kube_action_conf(&run),
        Action::Secret => exec_kube_action_secret(&run),
        Action::ToggleSecretFile => toggle_secret_file(),
        Action::Pods(pods) => pod_actions::cli_kube_action_pods(&run, &pods),
        Action::Overview => {}
    }
}

/// Looks up every value that was typed as the name of a `KYML_` variable, and the cluster to work on.
fn prepare(typed: ActionArgs) -> Result<Run, String> {
    let mut values = Values::load(&help::get_working_directory())?;

    let app = values.typed("--app", &typed.app)?;
    let namespace = values.typed("--namespace", &typed.namespace)?;
    help::validate_kube_ident("app name", &app);
    if !namespace.is_empty() {
        help::validate_kube_ident("namespace", &namespace);
    }

    // These two have a default, so a variable that is not set is fine
    let or_default = |given: &str| values.look_up(given).map(|v| v.trim().to_string()).unwrap_or_default();
    let container = or_default(&typed.container);
    let kubeconfig_path = or_default(&typed.kubeconfig_path);
    let context = if typed.context.is_empty() { String::new() } else { values.typed("--context", std::slice::from_ref(&typed.context))? };
    let cluster_name = typed.cluster_name.as_deref().map(or_default).unwrap_or_default();
    if let Some(given) = typed.cluster_name.as_deref().filter(|_| cluster_name.is_empty()) {
        let what = if given.is_empty() { "is empty".to_string() } else { format!("'{}' is not set in .env or environment", given) };
        eprintln!("{}", color::yellow(&format!("Warning: --cluster-name {}; skipping cluster context check", what)));
    }

    if let Some(timeout_val) = values.get("KYML_KUBE_TIMEOUT")
        && std::env::var("KYML_KUBE_TIMEOUT").is_err()
    {
        // SAFETY: no thread has been started yet that could read the environment at the same time.
        unsafe {
            std::env::set_var("KYML_KUBE_TIMEOUT", timeout_val);
        }
    }

    // `yml` and `secret -x` work on local files: they look at the cluster only for the check of --cluster-name
    let is_local = matches!(typed.action, Action::Yml(_) | Action::ToggleSecretFile);
    target::check_container_name(&container)?;
    let target = if is_local && cluster_name.is_empty() {
        util::KubeTarget::default()
    } else {
        target::resolve(&target::Wanted {
            container: &container,
            kubeconfig_path: &kubeconfig_path,
            cluster_name: &cluster_name,
            context: &context,
        })?
    };

    let app_of_env = values.get(values::KEY_APP).cloned().unwrap_or_default();
    let mut notes = Vec::new();
    for (option, key, given, value) in
        [("--namespace", values::KEY_NAMESPACE, &typed.namespace, &namespace), ("--app", values::KEY_APP, &typed.app, &app)]
    {
        if let Some(before) = values.follow_typed(key, given, value) {
            notes.push(format!(
                "note: {} {} is used instead of {}={}, every other value stays as it is in .env",
                option, value, key, before
            ));
        }
    }

    Ok(Run {
        app,
        app_of_env,
        namespace,
        target,
        yes: typed.yes,
        ymls: typed.ymls,
        yml_templates: typed.yml_templates,
        yml_version: typed.yml_version,
        log_excludes: typed.log_excludes,
        hide_app_datetime: typed.hide_app_datetime,
        values,
        notes,
    })
}

/// `secret -x`: only .secret.yml or .secret.yaml in CWD (never climb parent dirs or fetch remote templates).
fn toggle_secret_file() {
    let working_dir = help::get_working_directory();
    let files = [".secret.yml", ".secret.yaml"].map(|name| format!("{}/{}", working_dir, name));
    let Some(target_file) = files.iter().find(|f| std::path::Path::new(f).exists()) else {
        help::fail(".secret.yml or .secret.yaml not found in current directory");
    };
    match secret_crypto::toggle_encrypt_decrypt_file(target_file) {
        Ok(msg) => util::print(msg),
        Err(e) => help::fail(&e),
    }
}

fn exec_kube_action_show(is_verbose: bool, ymls: &[String]) {
    let ys = color::yellow(&ymls.join(", "));
    let commands_hdr = color::bold_green("commands:");
    let pods_subcommand_hdr = format!("{} {} {}", color::yellow("["), color::bold_red("pods"), color::yellow("]"));

    let mut command1_items = Vec::new();
    let mut command2_items = Vec::new();
    let mut command3_items = Vec::new();

    if is_verbose {
        command1_items.push(("apply", format!("apply yml configuration   : {}", ys)));
        command1_items.push(("yml", format!("show content of yml file  : {}", ys)));
        command1_items.push(("diff", format!("compare yml configuration : {}", ys)));
        command1_items.push(("delete", format!("delete yml configuration  : {}", ys)));
    }

    command2_items.push(("conf", "show all configurations".to_string()));

    if ymls.contains(&"secret".to_string()) {
        command2_items.push(("secret", "show all decoded secret, [-x] encrypt/decrypt".to_string()));
    }

    if ymls.contains(&"dep".to_string()) {
        command2_items.push(("pods", "execute pods cli".to_string()));
        for (cmd, desc) in var::COMMAND_ACTION_PODS {
            command3_items.push((*cmd, desc.to_string()));
        }
    }

    let mut all_items = Vec::new();
    all_items.extend(command1_items.clone());
    all_items.extend(command2_items.clone());
    all_items.extend(command3_items.clone());

    let max_cmd_len = all_items.iter().map(|(c, _)| c.len()).max().unwrap_or(0);

    let mut msg = String::new();
    if !command1_items.is_empty() {
        msg.push_str(&format!("\n{}\n", commands_hdr));
        msg.push_str(&help::print_two_center(&command1_items, max_cmd_len));
        msg.push('\n');
    } else {
        msg.push_str(&format!("\n{}\n", commands_hdr));
        msg.push_str(&format!("  apply, yml, diff, delete  {}  {}\n", color::bold_red("▶︎"), ys));
    }

    msg.push_str(&format!("\n{}\n", help::print_two_center(&command2_items, max_cmd_len)));

    if !command3_items.is_empty() {
        msg.push_str(&format!("\n{} {}\n", pods_subcommand_hdr, color::bold_green("subcommands:")));
        msg.push_str(&help::print_two_center(&command3_items, max_cmd_len));
    }

    util::print(msg);
}

/// True only for kubectl's "this resource / resource type does not exist" answers. A bare "not found" is
/// NOT enough: `context "x" not found`, a missing kubeconfig and similar errors must surface as errors
/// instead of rendering every resource as <NIL>.
fn is_kube_not_found(out: &str) -> bool {
    let lower = out.to_lowercase();
    lower.contains("no resources found")
        || lower.contains("(notfound)")
        || lower.contains("doesn't have a resource type")
        || lower.contains("could not find the requested resource")
}

fn exec_kube_action_conf(run: &Run) {
    let ymls = &run.ymls;
    // The names in .env belong to the app of .env, not to another one that was typed
    let is_app_of_env = run.app_of_env.is_empty() || run.app_of_env == run.app;
    let own_name = |key: &str| run.values.get(key).filter(|_| is_app_of_env).cloned().unwrap_or_default();
    let (pv_name, pvc_name) = (own_name(var::KEY_KYML_PV_NAME), own_name(var::KEY_KYML_PVC_NAME));

    let nil_message = color::cyan("<NIL>");

    let resource_keys = [
        ("sa", "sa", "SERVICE ACCOUNT"),
        ("cm", "cm", "CONFIG MAP"),
        ("secret", "secret", "SECRET"),
        ("dep", "deploy", "DEPLOYMENT"),
        ("pdb", "pdb", "POD DISRUPTION BUDGET"),
        ("hpa", "hpa", "HORIZONTAL POD AUTOSCALER"),
        ("svc", "svc", "SERVICES"),
        ("ing", "ing", "INGRESS"),
        ("net", "net", "NETWORK"),
        ("gate", "gate", "GATEWAY"),
        ("stateful", "statefulset", "STATEFUL SET"),
        ("pv", "pv", "PERSISTENT VOLUME"),
        ("pvc", "pvc", "PERSISTENT VOLUME CLAIM"),
    ];

    let mut handles = Vec::new();
    let results = Arc::new(Mutex::new(HashMap::<String, (bool, String, String)>::new()));

    for (yml_code, kube_key, _) in resource_keys {
        if !ymls.contains(&yml_code.to_string()) {
            continue;
        }

        let ns = run.namespace.clone();
        let app = run.app.clone();
        let key = kube_key.to_string();
        let (pv_name, pvc_name) = (pv_name.clone(), pvc_name.clone());
        let target = run.target.clone();
        let res_clone = Arc::clone(&results);

        handles.push(thread::spawn(move || {
            let nil_msg = color::cyan("<NIL>");
            let mut script = if ns.is_empty() || key == "pv" {
                format!("kubectl get {} --field-selector metadata.name={}", key, app)
            } else {
                format!("kubectl get {} --field-selector metadata.name={} -n {}", key, app, ns)
            };

            if key == "net" {
                script = if ns.is_empty() {
                    format!("kubectl get gcpbackendpolicy --field-selector metadata.name={}", app)
                } else {
                    format!("kubectl get gcpbackendpolicy --field-selector metadata.name={} -n {}", app, ns)
                };
            }

            if key == "gate" {
                script = if ns.is_empty() {
                    format!("kubectl get httproute {}-redirect {} --ignore-not-found", app, app)
                } else {
                    format!("kubectl get httproute {}-redirect {} -n {} --ignore-not-found", app, app, ns)
                };
            }

            if key == "pv" {
                script = format!("kubectl get pv --field-selector metadata.name={}", app);
            }

            let (err, mut out1) = util::exec_kube(&script, &target, false, false);
            let mut has_err = false;
            if err {
                if is_kube_not_found(&out1) {
                    out1 = String::new();
                } else {
                    has_err = true;
                    out1 = color::red(out1.trim());
                }
            } else if is_kube_not_found(&out1) {
                out1 = String::new();
            }

            let mut out2 = String::new();

            if !has_err && key == "svc" && !out1.is_empty() {
                let mut endpoint = String::new();
                let hdrs = vec!["NAME", "TYPE", "CLUSTER-IP", "EXTERNAL-IP", "PORT(S)", "AGE"];
                let loaded = util::table_loader(&out1, &hdrs);
                if !loaded.is_empty() {
                    let cluster_ip = loaded[0].get("CLUSTER-IP").cloned().unwrap_or_default();
                    if cluster_ip.to_lowercase() == "none" {
                        let ep_script = if ns.is_empty() {
                            format!("kubectl get ep --field-selector metadata.name={}", app)
                        } else {
                            format!("kubectl get ep --field-selector metadata.name={} -n {}", app, ns)
                        };
                        let (ep_err, ep_out) = util::exec_kube(&ep_script, &target, false, false);
                        if !ep_err && !ep_out.is_empty() {
                            let ep_hdrs = vec!["NAME", "ENDPOINTS", "AGE"];
                            let ep_loaded = util::table_loader(&ep_out, &ep_hdrs);
                            let endpoints: Vec<String> = ep_loaded.iter().filter_map(|r| r.get("ENDPOINTS").cloned()).collect();
                            endpoint = endpoints.join(", ");
                        }
                    }
                }

                out1 = out1.trim().to_string();
                if !endpoint.is_empty() {
                    out1.push_str(&format!("\n{} {}", color::cyan("ep"), color::yellow(&endpoint)));
                }

                if !ns.is_empty() && !app.is_empty() {
                    let port = color::cyan("{port}");
                    let arrow = color::cyan(if endpoint.is_empty() { "→ " } else { " → " });
                    out1.push_str(&format!(
                        "\n{}{}:{}\n{}{}.svc.cluster.local:{}",
                        arrow,
                        color::yellow(&format!("{}.{}", app, ns)),
                        port,
                        arrow,
                        color::yellow(&format!("{}.{}", app, ns)),
                        port
                    ));
                }
            }

            if !has_err && key == "ing" {
                let ing_script = if ns.is_empty() {
                    format!("kubectl get ing --field-selector metadata.name={}-grpc", app)
                } else {
                    format!("kubectl get ing --field-selector metadata.name={}-grpc -n {}", app, ns)
                };
                let (ing_err, ing_out) = util::exec_kube(&ing_script, &target, false, false);
                if !ing_err && !is_kube_not_found(&ing_out) {
                    out2 = ing_out.trim().to_string();
                }
            }

            if !has_err && key == "net" {
                let mut entries: Vec<(String, String, String)> = Vec::new();
                let hdrs = vec!["NAME", "AGE"];

                if !out1.is_empty() {
                    let loaded = util::table_loader(&out1, &hdrs);
                    for row in loaded {
                        let name = row.get("NAME").cloned().unwrap_or_default();
                        let age = row.get("AGE").cloned().unwrap_or_default();
                        if !name.is_empty() {
                            entries.push(("GCPBackendPolicy".to_string(), name, age));
                        }
                    }
                }

                let hc_script = if ns.is_empty() {
                    format!("kubectl get healthcheckpolicy --field-selector metadata.name={}", app)
                } else {
                    format!("kubectl get healthcheckpolicy --field-selector metadata.name={} -n {}", app, ns)
                };
                let (hc_err, hc_out) = util::exec_kube(&hc_script, &target, false, false);
                if !hc_err && !is_kube_not_found(&hc_out) && !hc_out.trim().is_empty() {
                    let loaded = util::table_loader(&hc_out, &hdrs);
                    for row in loaded {
                        let name = row.get("NAME").cloned().unwrap_or_default();
                        let age = row.get("AGE").cloned().unwrap_or_default();
                        if !name.is_empty() {
                            entries.push(("HealthCheckPolicy".to_string(), name, age));
                        }
                    }
                }

                if entries.is_empty() {
                    out1 = String::new();
                    out2 = String::new();
                } else {
                    let mut max_kind = 4;
                    let mut max_name = 4;
                    for (k, n, _) in &entries {
                        if k.len() > max_kind {
                            max_kind = k.len();
                        }
                        if n.len() > max_name {
                            max_name = n.len();
                        }
                    }

                    let mut table_lines = Vec::new();
                    table_lines.push(format!("{:<width_k$}   {:<width_n$}   AGE", "KIND", "NAME", width_k = max_kind, width_n = max_name));
                    for (k, n, a) in &entries {
                        table_lines.push(format!("{:<width_k$}   {:<width_n$}   {}", k, n, a, width_k = max_kind, width_n = max_name));
                    }

                    out1 = table_lines.join("\n");
                    out2 = String::new();
                }
            }

            if !has_err && key == "gate" && !out1.is_empty() {
                out1 = format!("{}\n{}", color::cyan("HTTPRoute"), out1.trim());
            }

            if !has_err && key == "pv" && out1.is_empty() {
                let script2 = format!("kubectl get pv --field-selector metadata.name={}-pv", app);
                let (e2, o2) = util::exec_kube(&script2, &target, false, false);
                if !e2 && !is_kube_not_found(&o2) {
                    out1 = o2;
                }

                if out1.is_empty() && help::is_valid_kube_ident(&pv_name) {
                    let script3 = format!("kubectl get pv --field-selector metadata.name={}", util::shell_single_quote(&pv_name));
                    let (e3, o3) = util::exec_kube(&script3, &target, false, false);
                    if !e3 && !is_kube_not_found(&o3) {
                        out1 = o3;
                    }
                }
            }

            if !has_err && key == "pvc" && out1.is_empty() {
                let script2 = if ns.is_empty() {
                    format!("kubectl get pvc --field-selector metadata.name={}-pvc", app)
                } else {
                    format!("kubectl get pvc --field-selector metadata.name={}-pvc -n {}", app, ns)
                };
                let (e2, o2) = util::exec_kube(&script2, &target, false, false);
                if !e2 && !is_kube_not_found(&o2) {
                    out1 = o2;
                }

                if out1.is_empty() && help::is_valid_kube_ident(&pvc_name) {
                    let script3 = if ns.is_empty() {
                        format!("kubectl get pvc --field-selector metadata.name={}", util::shell_single_quote(&pvc_name))
                    } else {
                        format!("kubectl get pvc --field-selector metadata.name={} -n {}", util::shell_single_quote(&pvc_name), ns)
                    };
                    let (e3, o3) = util::exec_kube(&script3, &target, false, false);
                    if !e3 && !is_kube_not_found(&o3) {
                        out1 = o3;
                    }
                }
            }

            if out1.is_empty() {
                out1 = nil_msg.clone();
            }

            let mut guard = res_clone.lock().unwrap_or_else(|e| e.into_inner());
            guard.insert(key, (has_err, out1, out2));
        }));
    }

    for h in handles {
        let _ = h.join();
    }

    let map_res = results.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let mut output_blocks = Vec::new();

    for yml_code in ymls {
        if let Some((_, kube_key, title)) = resource_keys.iter().find(|(c, _, _)| c == yml_code) {
            let (has_err, out1, out2) = map_res.get(*kube_key).cloned().unwrap_or((false, nil_message.clone(), String::new()));

            let title_colored = if has_err || (out1 == nil_message && (out2 == nil_message || out2.is_empty())) {
                color::bold_red(title)
            } else {
                color::bold_green(title)
            };

            let body = match (!out1.is_empty() && out1 != nil_message, !out2.is_empty() && out2 != nil_message) {
                (true, true) => format!("{}\n{}", out1, out2),
                (true, false) => out1,
                (false, true) => out2,
                (false, false) => nil_message.clone(),
            };

            output_blocks.push(format!("{}\n{}", title_colored, body));
        } else {
            output_blocks.push(format!("{}\n'conf' does not know this type", color::bold_red(&yml_code.to_uppercase())));
        }
    }

    util::print(output_blocks.join("\n\n"));
}

fn exec_kube_action_secret(run: &Run) {
    let script = format!("kubectl get secret {} -o json{}", util::shell_single_quote(&run.app), help::namespace_flag(&run.namespace));
    let (err, out) = util::exec_kube(&script, &run.target, false, false);
    if err {
        util::print(out);
        std::process::exit(1);
    }

    let data_map = help::secret_values(&out).unwrap_or_else(|e| help::fail(&e));
    if data_map.is_empty() {
        util::print("No secret data found");
        return;
    }

    let mut blocks = Vec::new();
    for (key, decoded) in data_map {
        let mut lines: Vec<String> = Vec::new();
        for line in help::value_lines(&decoded) {
            let line = line.as_str();
            let trimmed = line.trim();
            if trimmed.starts_with('#') {
                lines.push(color::cyan(line));
            } else if let Some((k, v)) = line.split_once('=') {
                if k.chars().all(|c| c.is_alphanumeric() || c == '_') {
                    let val_colored = if !v.is_empty() && v.chars().all(|c| c.is_numeric()) { color::red(v) } else { v.to_string() };
                    lines.push(format!("{}{}{}", color::green(k), color::yellow("="), val_colored));
                } else {
                    lines.push(line.to_string());
                }
            } else {
                lines.push(line.to_string());
            }
        }

        blocks.push(format!("{}\n{}", color::bold_red(&key), lines.join("\n")));
    }

    util::print(blocks.join("\n\n\n"));
}

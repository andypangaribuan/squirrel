/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (andypangaribuan@treasury.id)
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

use super::{secret_crypto, var};
use crate::{color, util};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use std::collections::HashMap;
use std::process::Command;

pub(super) fn print_help() {
    let commands = color::bold_green("commands:");
    util::print(format!(
        r#"
info : execute kubectl cli
usage: sq kube

{commands}
  pods     show pods information
  action   comprehensive kubectl execution"#
    ));
}

pub(super) fn print_action_help() {
    let req_options = color::bold_green("required-options:");
    let options = color::bold_green("options:");
    let ymls = color::yellow("sa, cm, secret, dep, pdb, hpa, svc, ing, net, gate, stateful, pv, pvc");
    let kyml = color::yellow("KYML_");
    let template_dir = color::yellow("'SQ_CLI_TEMPLATE_DIR'");
    let export_cmd = color::cyan("export SQ_CLI_TEMPLATE_DIR=/path/to/your/template/directory");
    let yml_template = color::yellow("--yml-template");
    let csv = color::yellow("csv");
    let sa1 = color::bold_red("sa");
    let sa2 = color::bold_red("sa.yml");
    let svc1 = color::bold_red("svc-rest");
    let svc2 = color::bold_red("svc-rest.yml");
    let github_repo = color::bold_green("https://github.com/andypangaribuan/squirrel/tree/main/template");

    util::print(format!(
        r#"
info : comprehensive kubectl execution
usage: sq kube action

{req_options}
  --app            [+value] application name, when value start with {kyml} then get from .env file
  --yml            [+value|{csv}] execution of yaml file
                   values: {ymls}

{options}
  --namespace      [+value] application namespace, when value start with {kyml} then get from .env file
  --yml-template   [+value|{csv}] last yml file used when --yml not found
                   e.q. {yml_template}={sa1},{svc1}
                   try-1: search from current directory up to 4 level above
                   try-2: search from os environment {template_dir} (directory path)
                          [os env] {export_cmd}
                   yml file inside directory: {sa2}, {svc2}
                   try-3: search to github repo {github_repo}
  --log-exclude    [+value] exclude log matching pattern (repeatable)
  --hide-app-datetime hide application log datetime body
  --cloud-sdk-container [+value] container name of cloud-sdk for executing kubectl
  --cluster-name   [+value] expected cluster name of active context
  --kubeconfig-path [+value] path to kubeconfig file (e.g. /path/to/config.yml)
  --verbose        show full message on action"#
    ));
}

pub(super) fn print_two_center(items: &[(&str, String)], max_cmd_len: usize) -> String {
    let mut lines = Vec::new();
    for (cmd, desc) in items {
        lines.push(format!("  {:<max_cmd_len$}   {}", cmd, desc, max_cmd_len = max_cmd_len));
    }
    lines.join("\n")
}

pub(super) fn is_valid_kube_ident(s: &str) -> bool {
    !s.is_empty() && !s.starts_with('-') && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

pub(super) fn validate_kube_ident(label: &str, value: &str) {
    if !is_valid_kube_ident(value) {
        eprintln!("{}", color::bold_red(&format!("Error: invalid {} '{}'", label, value)));
        std::process::exit(1);
    }
}

fn is_valid_template_segment(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && !s.contains("..")
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

pub(super) fn get_working_directory() -> String {
    match std::env::current_dir() {
        Ok(p) => p.to_string_lossy().to_string(),
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Error reading current working directory: {}", e)));
            std::process::exit(1);
        }
    }
}

fn find_file_in_dir(dir: &str, file_name: &str) -> Option<String> {
    let path = std::path::Path::new(dir).join(file_name);
    if let Ok(content) = std::fs::read_to_string(&path) {
        return Some(content);
    }
    let alt_file_name =
        if file_name.ends_with(".yml") { format!("{}yaml", &file_name[..file_name.len() - 3]) } else { file_name.to_string() };
    let alt_path = std::path::Path::new(dir).join(&alt_file_name);
    if let Ok(content) = std::fs::read_to_string(&alt_path) {
        return Some(content);
    }
    None
}

fn format_kyml_data(content: &str) -> String {
    let mut formatted = String::from("\n");
    for line in content.lines() {
        if line.is_empty() {
            formatted.push('\n');
        } else {
            formatted.push_str("  ");
            formatted.push_str(line);
            formatted.push('\n');
        }
    }
    formatted
}

fn unquote_env_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"')) || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        return trimmed[1..trimmed.len() - 1].to_string();
    }
    trimmed.to_string()
}

pub(super) fn get_envs(working_dir: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let env_file = format!("{}/.env", working_dir);
    if let Ok(content) = std::fs::read_to_string(env_file) {
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                let key = k.trim().to_string();
                if key.is_empty() {
                    continue;
                }
                let val = unquote_env_value(v);
                map.insert(key, val);
            }
        }
    }

    for (k, v) in std::env::vars() {
        if k.starts_with("KYML_") {
            map.insert(k, v);
        }
    }

    if !map.contains_key("KYML_CM_DATA")
        && let Some(content) = find_file_in_dir(working_dir, ".cm.yml")
    {
        map.insert("KYML_CM_DATA".to_string(), format_kyml_data(&content));
    }

    if !map.contains_key("KYML_SECRET_DATA")
        && let Some(content) = find_file_in_dir(working_dir, ".secret.yml")
    {
        map.insert("KYML_SECRET_DATA".to_string(), content);
    }

    map
}

fn get_kyml_os_envs() -> HashMap<String, String> {
    let mut map = HashMap::new();
    for (k, v) in std::env::vars() {
        if k.starts_with("KYML_") {
            map.insert(k, v);
        }
    }

    let working_dir = get_working_directory();

    if !map.contains_key("KYML_CM_DATA")
        && let Some(content) = find_file_in_dir(&working_dir, ".cm.yml")
    {
        map.insert("KYML_CM_DATA".to_string(), format_kyml_data(&content));
    }

    if !map.contains_key("KYML_SECRET_DATA")
        && let Some(content) = find_file_in_dir(&working_dir, ".secret.yml")
    {
        map.insert("KYML_SECRET_DATA".to_string(), content);
    }

    map
}

fn resolve_template_fallback(yml_templates: &[String], yml_version: &str, opt_val: &str) -> (String, String) {
    // Prefer exact match before `<opt_val>-` prefix so e.g. `pv` does not collide with `pvc`
    let prefix = format!("{}-", opt_val);
    let yml_template = yml_templates
        .iter()
        .find(|t| t.as_str() == opt_val)
        .or_else(|| yml_templates.iter().find(|t| t.starts_with(&prefix)))
        .cloned()
        .unwrap_or_default();

    if yml_template.is_empty() || !is_valid_template_segment(&yml_template) {
        return (String::new(), String::new());
    }
    if !yml_version.is_empty() && !is_valid_template_segment(yml_version) {
        return (String::new(), String::new());
    }

    // Check SQ_CLI_TEMPLATE_DIR first if configured
    if let Ok(tpl_dir) = std::env::var("SQ_CLI_TEMPLATE_DIR")
        && !tpl_dir.trim().is_empty()
    {
        let base = std::path::Path::new(tpl_dir.trim());
        let local_tpl = if yml_version.is_empty() {
            base.join(format!("{}.yml", yml_template))
        } else {
            base.join(yml_version).join(format!("{}.yml", yml_template))
        };
        if local_tpl.is_file() {
            return (local_tpl.to_string_lossy().to_string(), String::new());
        }
    }

    let base_urls = [var::GITHUB_TEMPLATE_DIRECTORY, var::GITHUB_TEMPLATE_DIRECTORY_MAIN];
    for base_url in base_urls {
        let url = if yml_version.is_empty() {
            format!("{}{}.yml", base_url, yml_template)
        } else {
            format!("{}{}/{}.yml", base_url, yml_version, yml_template)
        };

        if let Ok(output) = Command::new("curl").args(["-fsSL", "--connect-timeout", "5", "--max-time", "15", "--", &url]).output()
            && output.status.success()
        {
            let out = String::from_utf8_lossy(&output.stdout).to_string();
            if !out.trim().is_empty() {
                return (String::new(), out);
            }
        }
    }

    (String::new(), String::new())
}

pub(super) fn get_yml_file_path(
    yml_templates: &[String],
    yml_version: &str,
    working_dir: &str,
    opt_val: &str,
    level: usize,
) -> (String, String) {
    if level > var::SEARCH_FILE_MAX_LEVEL_ABOVE {
        return resolve_template_fallback(yml_templates, yml_version, opt_val);
    }

    let file_path = format!("{}/{}.yml", working_dir, opt_val);
    if std::path::Path::new(&file_path).exists() {
        return (file_path, String::new());
    }

    if opt_val == "dep" {
        let dep1 = format!("{}/deploy.yml", working_dir);
        if std::path::Path::new(&dep1).exists() {
            return (dep1, String::new());
        }

        let dep2 = format!("{}/deployment.yml", working_dir);
        if std::path::Path::new(&dep2).exists() {
            return (dep2, String::new());
        }
    }

    let parent_dir = match std::path::Path::new(working_dir).parent() {
        Some(p) => p.to_string_lossy().to_string(),
        None => return resolve_template_fallback(yml_templates, yml_version, opt_val),
    };

    get_yml_file_path(yml_templates, yml_version, &parent_dir, opt_val, level + 1)
}

fn replace_env_vars_in_text(lines: String, envs: &HashMap<String, String>) -> String {
    if envs.is_empty() || !lines.contains('$') {
        return lines;
    }

    let bytes = lines.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut cached_secret: Option<String> = None;
    let mut i = 0;

    while i < len {
        if bytes[i] == b'$' {
            // 1. ${KEY} form
            if i + 1 < len && bytes[i + 1] == b'{' {
                if let Some(rel_end) = lines[i + 2..].find('}') {
                    let key = &lines[i + 2..i + 2 + rel_end];
                    if !key.is_empty()
                        && !key.contains('\n')
                        && let Some(val) = envs.get(key)
                    {
                        if key == "KYML_SECRET_DATA" {
                            let resolved = cached_secret.get_or_insert_with(|| {
                                if secret_crypto::is_encrypted(val) {
                                    let decrypted = secret_crypto::prompt_and_decrypt(val, ".secret.yml");
                                    format_kyml_data(&decrypted)
                                } else {
                                    format_kyml_data(val)
                                }
                            });
                            out.push_str(resolved);
                        } else {
                            out.push_str(val);
                        }
                        i = i + 2 + rel_end + 1;
                        continue;
                    }
                }
            }
            // 2. $KEY form (maximal ASCII identifier so $APP never clobbers $APP_PORT)
            else if i + 1 < len && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_') {
                let mut end = i + 2;
                while end < len && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                    end += 1;
                }
                let key = &lines[i + 1..end];
                if let Some(val) = envs.get(key) {
                    if key == "KYML_SECRET_DATA" {
                        let resolved = cached_secret.get_or_insert_with(|| {
                            if secret_crypto::is_encrypted(val) {
                                let decrypted = secret_crypto::prompt_and_decrypt(val, ".secret.yml");
                                format_kyml_data(&decrypted)
                            } else {
                                format_kyml_data(val)
                            }
                        });
                        out.push_str(resolved);
                    } else {
                        out.push_str(val);
                    }
                    i = end;
                    continue;
                }
            }
        }

        let ch = lines[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

pub(super) fn replace_with_env(lines: String) -> String {
    let envs = get_envs(&get_working_directory());
    replace_env_vars_in_text(lines, &envs)
}

pub(super) fn replace_with_kyml_os_envs(lines: String) -> String {
    let kyml_envs = get_kyml_os_envs();
    replace_env_vars_in_text(lines, &kyml_envs)
}

pub(super) fn parse_secret_data(json: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Ok(val) = serde_json::from_str::<serde_json::Value>(json) else {
        return map;
    };
    if let Some(obj) = val.get("data").and_then(|d| d.as_object()) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                map.insert(k.clone(), s.to_string());
            }
        }
    }
    map
}

pub(super) fn base64_decode(input: &str) -> Vec<u8> {
    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    BASE64.decode(&compact).unwrap_or_default()
}

struct Directive {
    var_name: String,
    default_val: Option<String>,
    action: Option<String>,
}

pub(super) fn process_block_directives(content: &str, envs: &HashMap<String, String>) -> String {
    let raw_lines: Vec<&str> = content.lines().collect();
    let mut result_lines: Vec<String> = Vec::new();

    let mut i = 0;
    while i < raw_lines.len() {
        let line = raw_lines[i];

        if let Some((start_idx, end_idx)) = find_directive_bounds(line) {
            let directive_str = &line[start_idx..end_idx];
            if let Some(dir) = parse_directive(directive_str) {
                let env_val = envs.get(&dir.var_name).cloned();
                let effective_val = env_val.or(dir.default_val);

                match dir.action.as_deref() {
                    Some("DELETE_LINE") => {
                        if let Some(val) = effective_val
                            && !val.trim().is_empty()
                        {
                            let clean_line = format!("{}{}{}", &line[..start_idx], val, &line[end_idx..]);
                            result_lines.push(clean_line);
                        }
                        i += 1;
                        continue;
                    }

                    Some("DELETE_BLOCK") => {
                        let is_true = if let Some(val) = effective_val {
                            let v = val.trim().to_lowercase();
                            v == "true" || v == "1" || v == "yes"
                        } else {
                            false
                        };

                        if is_true {
                            let prefix = line[..start_idx].trim_end();
                            if !prefix.trim().is_empty() {
                                result_lines.push(prefix.to_string());
                            }
                            i += 1;
                        } else {
                            let base_indent = get_indent(line);
                            i += 1;

                            while i < raw_lines.len() {
                                let next_line = raw_lines[i];
                                if next_line.trim().is_empty() || get_indent(next_line) > base_indent {
                                    i += 1;
                                } else {
                                    break;
                                }
                            }
                        }
                        continue;
                    }

                    _ => {
                        if let Some(val) = effective_val {
                            let clean_line = format!("{}{}{}", &line[..start_idx], val, &line[end_idx..]);
                            result_lines.push(clean_line);
                        } else {
                            let clean_line = format!("{}{}", &line[..start_idx], &line[end_idx..]);
                            result_lines.push(clean_line);
                        }
                        i += 1;
                        continue;
                    }
                }
            }
        }

        result_lines.push(line.to_string());
        i += 1;
    }

    let mut output = result_lines.join("\n");
    if content.ends_with('\n') {
        output.push('\n');
    }
    output
}

fn find_directive_bounds(line: &str) -> Option<(usize, usize)> {
    let start = line.find("#{$").or_else(|| line.find("{$"))?;
    let end_rel = line[start..].find('}')?;
    Some((start, start + end_rel + 1))
}

fn parse_directive(directive_str: &str) -> Option<Directive> {
    let inner = directive_str.strip_prefix("#{$").or_else(|| directive_str.strip_prefix("{$"))?.strip_suffix('}')?;

    let parts: Vec<&str> = inner.split(',').collect();
    if parts.is_empty() {
        return None;
    }

    let var_name = parts[0].trim().trim_start_matches('$').to_string();
    let mut default_val = None;
    let mut action = None;

    for part in &parts[1..] {
        let p = part.trim();
        if let Some(d) = p.strip_prefix("DEFAULT:") {
            default_val = Some(d.trim().to_string());
        } else if p == "DELETE_LINE" || p == "DELETE_BLOCK" {
            action = Some(p.to_string());
        }
    }

    Some(Directive { var_name, default_val, action })
}

fn get_indent(line: &str) -> usize {
    let mut count = 0;
    for c in line.chars() {
        if c == ' ' {
            count += 1;
        } else if c == '\t' {
            count += 4;
        } else {
            break;
        }
    }
    count
}

fn strip_indent_cols(line: &str, target_cols: usize) -> &str {
    let mut cols = 0usize;
    for (byte_idx, ch) in line.char_indices() {
        if cols >= target_cols {
            return &line[byte_idx..];
        }
        match ch {
            ' ' => cols += 1,
            '\t' => cols += 4,
            _ => return &line[byte_idx..],
        }
    }
    ""
}

pub(super) fn exec_kube_secret_diff(local_yaml: &str, cli_app_name: &str, cli_namespace: &str, cloud_sdk_container: &str) {
    let local_map = parse_yaml_secret_map(local_yaml);

    let mut app_name = cli_app_name.to_string();
    let mut namespace = cli_namespace.to_string();

    if app_name.is_empty() || namespace.is_empty() {
        let envs = get_envs(&get_working_directory());
        if app_name.is_empty()
            && let Some(app) = envs.get("KYML_APP_NAME")
        {
            app_name = app.clone();
        }
        if namespace.is_empty()
            && let Some(ns) = envs.get("KYML_NAMESPACE")
        {
            namespace = ns.clone();
        }
    }

    if app_name.is_empty() || namespace.is_empty() {
        let mut in_metadata = false;
        for line in local_yaml.lines() {
            let t = line.trim();
            if t == "metadata:" {
                in_metadata = true;
                continue;
            }
            if in_metadata && !t.is_empty() && !line.starts_with(' ') && !line.starts_with('\t') {
                in_metadata = false;
            }
            if in_metadata {
                if t.starts_with("name:") && app_name.is_empty() {
                    app_name = t.split_once(':').map(|(_, v)| unquote_env_value(v)).unwrap_or_default();
                } else if t.starts_with("namespace:") && namespace.is_empty() {
                    namespace = t.split_once(':').map(|(_, v)| unquote_env_value(v)).unwrap_or_default();
                }
            }
        }
    }

    validate_kube_ident("secret name", &app_name);
    if !namespace.is_empty() {
        validate_kube_ident("namespace", &namespace);
    }

    let script = if namespace.is_empty() {
        format!("kubectl get secret {} -o json", util::shell_single_quote(&app_name))
    } else {
        format!("kubectl get secret {} -n {} -o json", util::shell_single_quote(&app_name), util::shell_single_quote(&namespace))
    };

    let (err, out) = util::exec_kube(&script, cloud_sdk_container, false, false);
    if err && !out.contains("(NotFound)") && !out.to_lowercase().contains("not found") {
        if !out.trim().is_empty() {
            eprintln!("{}", color::red(out.trim()));
        }
        std::process::exit(1);
    }
    let cluster_raw_map = if !err && !out.contains("(NotFound)") && !out.is_empty() { parse_secret_data(&out) } else { HashMap::new() };

    let mut cluster_map = HashMap::new();
    for (k, v) in cluster_raw_map {
        let decoded_bytes = base64_decode(&v);
        let decoded_text = String::from_utf8_lossy(&decoded_bytes).to_string();
        cluster_map.insert(k, decoded_text);
    }

    let mut all_keys: Vec<String> = local_map.keys().chain(cluster_map.keys()).cloned().collect();
    all_keys.sort();
    all_keys.dedup();

    let mut diff_blocks = Vec::new();

    for key in all_keys {
        let in_cluster = cluster_map.contains_key(&key);
        let in_local = local_map.contains_key(&key);

        if in_cluster && !in_local {
            let cluster_text = &cluster_map[&key];
            let mut lines = vec![color::bold_red(&key)];
            for line in cluster_text.lines() {
                lines.push(color::red(&format!("-  {}", line)));
            }
            diff_blocks.push(lines.join("\n"));
        } else if !in_cluster && in_local {
            let local_text = &local_map[&key];
            let mut lines = vec![color::bold_green(&key)];
            for line in local_text.lines() {
                lines.push(color::green(&format!("+  {}", line)));
            }
            diff_blocks.push(lines.join("\n"));
        } else {
            let cluster_text = &cluster_map[&key];
            let local_text = &local_map[&key];

            if cluster_text != local_text {
                let c_lines: Vec<&str> = cluster_text.lines().collect();
                let l_lines: Vec<&str> = local_text.lines().collect();
                let ops = compute_line_diff(&c_lines, &l_lines);
                let has_diff = ops.iter().any(|op| !matches!(op, DiffOp::Equal(_)));
                if !has_diff {
                    continue;
                }

                let mut lines = vec![color::bold_red(&key)];
                for op in ops {
                    match op {
                        DiffOp::Equal(l) => lines.push(format!("   {}", l)),
                        DiffOp::Delete(l) => lines.push(color::red(&format!("-  {}", l))),
                        DiffOp::Insert(l) => lines.push(color::green(&format!("+  {}", l))),
                    }
                }
                diff_blocks.push(lines.join("\n"));
            }
        }
    }

    if diff_blocks.is_empty() {
        util::print(color::green("no changes in secret"));
    } else {
        util::print(diff_blocks.join("\n\n"));
    }
}

/// Joins the (indent-stripped) lines of a YAML folded block scalar (`>` / `>-`): line breaks between
/// ordinary lines become spaces, a blank line becomes a newline, and more-indented lines keep their breaks.
fn fold_yaml_block(lines: &[&str]) -> String {
    let mut out = String::new();
    let mut prev_text = false;
    for line in lines {
        if line.is_empty() {
            out.push('\n');
            prev_text = false;
            continue;
        }
        let more_indented = line.starts_with(' ') || line.starts_with('\t');
        if prev_text && !more_indented {
            out.push(' ');
        } else if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(line);
        prev_text = !more_indented;
    }
    out
}

pub(super) fn parse_yaml_secret_map(yaml_content: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let lines: Vec<&str> = yaml_content.lines().collect();

    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();

        if trimmed == "stringData:" || trimmed.starts_with("stringData:") {
            let base_indent = get_indent(line);
            i += 1;

            while i < lines.len() {
                let curr_line = lines[i];
                let curr_trim = curr_line.trim();

                if curr_trim.is_empty() || curr_trim.starts_with('#') {
                    i += 1;
                    continue;
                }

                let curr_indent = get_indent(curr_line);
                if curr_indent <= base_indent {
                    break;
                }

                if let Some((k, v)) = curr_trim.split_once(':') {
                    let key = unquote_env_value(k);
                    let val_str = v.trim();

                    if val_str == "|" || val_str == "|-" || val_str == ">" || val_str == ">-" {
                        let key_indent = curr_indent;
                        let strip_trailing_nl = val_str.ends_with('-');
                        let is_folded = val_str.starts_with('>');
                        i += 1;
                        let mut block_lines = Vec::new();
                        let mut block_indent = None;

                        while i < lines.len() {
                            let b_line = lines[i];
                            if b_line.trim().is_empty() {
                                block_lines.push("");
                                i += 1;
                                continue;
                            }
                            let b_indent = get_indent(b_line);
                            if b_indent <= key_indent {
                                break;
                            }
                            if block_indent.is_none() {
                                block_indent = Some(b_indent);
                            }
                            let b_indent_val = block_indent.unwrap();
                            let content_line = strip_indent_cols(b_line, b_indent_val);
                            block_lines.push(content_line);
                            i += 1;
                        }

                        // Trim trailing blank lines for standard YAML clip/strip chomping
                        while block_lines.last().is_some_and(|l| l.is_empty()) {
                            block_lines.pop();
                        }
                        let mut text = if is_folded { fold_yaml_block(&block_lines) } else { block_lines.join("\n") };
                        if !strip_trailing_nl && !text.is_empty() {
                            text.push('\n');
                        }
                        map.insert(key, text);
                        continue;
                    } else {
                        let clean_val = unquote_env_value(val_str);
                        map.insert(key, clean_val);
                        i += 1;
                        continue;
                    }
                }

                i += 1;
            }
            continue;
        }

        if trimmed == "data:" || trimmed.starts_with("data:") {
            let base_indent = get_indent(line);
            i += 1;

            while i < lines.len() {
                let curr_line = lines[i];
                let curr_trim = curr_line.trim();

                if curr_trim.is_empty() || curr_trim.starts_with('#') {
                    i += 1;
                    continue;
                }

                let curr_indent = get_indent(curr_line);
                if curr_indent <= base_indent {
                    break;
                }

                if let Some((k, v)) = curr_trim.split_once(':') {
                    let key = k.trim().trim_matches('"').trim_matches('\'').to_string();
                    let val_str = v.trim().trim_matches('"').trim_matches('\'');
                    let decoded_bytes = base64_decode(val_str);
                    let text = String::from_utf8_lossy(&decoded_bytes).to_string();
                    map.insert(key, text);
                }

                i += 1;
            }
            continue;
        }

        i += 1;
    }

    map
}

enum DiffOp<'a> {
    Equal(&'a str),
    Delete(&'a str),
    Insert(&'a str),
}

fn compute_line_diff<'a>(before: &[&'a str], after: &[&'a str]) -> Vec<DiffOp<'a>> {
    let m = before.len();
    let n = after.len();
    let mut dp = vec![vec![0usize; n + 1]; m + 1];

    for i in 1..=m {
        for j in 1..=n {
            if before[i - 1] == after[j - 1] {
                dp[i][j] = dp[i - 1][j - 1] + 1;
            } else {
                dp[i][j] = dp[i - 1][j].max(dp[i][j - 1]);
            }
        }
    }

    let mut i = m;
    let mut j = n;
    let mut ops = Vec::new();

    while i > 0 || j > 0 {
        if i > 0 && j > 0 && before[i - 1] == after[j - 1] {
            ops.push(DiffOp::Equal(before[i - 1]));
            i -= 1;
            j -= 1;
        } else if j > 0 && (i == 0 || dp[i][j - 1] >= dp[i - 1][j]) {
            ops.push(DiffOp::Insert(after[j - 1]));
            j -= 1;
        } else if i > 0 && (j == 0 || dp[i][j - 1] < dp[i - 1][j]) {
            ops.push(DiffOp::Delete(before[i - 1]));
            i -= 1;
        }
    }

    ops.reverse();
    ops
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_replace_env_vars_single_pass_no_secret_corruption() {
        let mut envs = HashMap::new();
        envs.insert("APP".to_string(), "billing".to_string());
        envs.insert("SECRET".to_string(), "p@ss$APP/123".to_string());
        envs.insert("KYML_NAMESPACE".to_string(), "prod".to_string());

        let template = "name: ${APP}\nns: $KYML_NAMESPACE\nkeep_bare: APP\nkeep_longer: $APP_PORT\nval: $SECRET\nutf8: café\n";
        let rendered = replace_env_vars_in_text(template.to_string(), &envs);
        assert_eq!(rendered, "name: billing\nns: prod\nkeep_bare: APP\nkeep_longer: $APP_PORT\nval: p@ss$APP/123\nutf8: café\n");
    }

    #[test]
    fn test_parse_secret_data_ignores_last_applied_annotation() {
        let json = r#"{
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {
                "name": "my-app",
                "annotations": {
                    "kubectl.kubernetes.io/last-applied-configuration": "{\"data\":{\"STALE\":\"c3RhbGU=\"}}"
                }
            },
            "data": {
                "DB_PASS": "c2VjcmV0",
                "API_KEY": "a2V5MTIz"
            }
        }"#;
        let data = parse_secret_data(json);
        assert_eq!(data.len(), 2);
        assert_eq!(data.get("DB_PASS").map(String::as_str), Some("c2VjcmV0"));
        assert_eq!(data.get("API_KEY").map(String::as_str), Some("a2V5MTIz"));
        assert!(!data.contains_key("STALE"));
    }

    #[test]
    fn test_parse_yaml_secret_map_utf8_tabs_and_chomping() {
        let yaml = "apiVersion: v1\nkind: Secret\nstringData:\n\tUTF8_KEY: \"café-🔑\"\n  BLOCK_KEEP: |\n\t\tline1-é\n\t\tline2\n  BLOCK_STRIP: |-\n    exact-no-nl\n";
        let map = parse_yaml_secret_map(yaml);
        assert_eq!(map.get("UTF8_KEY").map(String::as_str), Some("café-🔑"));
        assert_eq!(map.get("BLOCK_KEEP").map(String::as_str), Some("line1-é\nline2\n"));
        assert_eq!(map.get("BLOCK_STRIP").map(String::as_str), Some("exact-no-nl"));
    }

    #[test]
    fn test_parse_yaml_secret_map_folded_blocks() {
        let yaml = "stringData:\n  FOLD: >\n    one\n    two\n\n    three\n  FOLD_STRIP: >-\n    a\n    b\n  FOLD_INDENT: >\n    text\n      kept as is\n    more\n";
        let map = parse_yaml_secret_map(yaml);
        assert_eq!(map.get("FOLD").map(String::as_str), Some("one two\nthree\n"));
        assert_eq!(map.get("FOLD_STRIP").map(String::as_str), Some("a b"));
        assert_eq!(map.get("FOLD_INDENT").map(String::as_str), Some("text\n  kept as is\nmore\n"));
    }

    #[test]
    fn test_kube_ident_and_template_segment_validation() {
        assert!(is_valid_kube_ident("my-app_01.prod"));
        assert!(!is_valid_kube_ident(""));
        assert!(!is_valid_kube_ident("-evil"));
        assert!(!is_valid_kube_ident("app;rm -rf /"));
        assert!(!is_valid_kube_ident("app$(id)"));

        assert!(is_valid_template_segment("svc-rest"));
        assert!(!is_valid_template_segment("../etc/passwd"));
        assert!(!is_valid_template_segment("a/b"));
        assert!(!is_valid_template_segment("-flag"));
    }
}

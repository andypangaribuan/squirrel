/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (andypangaribuan@treasury.id)
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

use super::var;
use crate::cli::update::sha256_hex;
use crate::{color, util};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use std::collections::{BTreeMap, BTreeSet};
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
  -n, --namespace  [+value] application namespace, when value start with {kyml} then get from .env file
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
  --context        [+value] use this context instead of the active one, when value start with {kyml} then get from .env file
  --kubeconfig-path [+value] path to kubeconfig file (e.g. /path/to/config.yml)
  -y, --yes        do not ask before delete, pods delete, pods rollout and pods scale 0
  --verbose        show full message on action

an option given twice: the last one counts. --app and --namespace also win over {kyml} values of .env inside the yml files"#
    ));
}

pub(super) fn print_two_center(items: &[(&str, String)], max_cmd_len: usize) -> String {
    let mut lines = Vec::new();
    for (cmd, desc) in items {
        lines.push(format!("  {:<max_cmd_len$}   {}", cmd, desc, max_cmd_len = max_cmd_len));
    }
    lines.join("\n")
}

/// Ends the run: nothing after it is done.
pub(super) fn fail(message: &str) -> ! {
    eprintln!("{} {}", color::bold_red("Error:"), message);
    std::process::exit(1);
}

/// ` -n '<namespace>'`, or nothing when none was named.
pub(super) fn namespace_flag(namespace: &str) -> String {
    if namespace.is_empty() { String::new() } else { format!(" -n {}", util::shell_single_quote(namespace)) }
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

pub(super) fn unquote_env_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"')) || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        return trimmed[1..trimmed.len() - 1].to_string();
    }
    trimmed.to_string()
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
    // The current folder is level 1
    if level > var::SEARCH_FILE_MAX_LEVEL_ABOVE + 1 {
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

/// Gives the value of a `$NAME`: `None` when there is no such value, an error when there should be one but it is unusable.
pub(super) type Lookup<'a> = &'a mut dyn FnMut(&str) -> Result<Option<String>, String>;

pub(super) fn replace_env_vars_in_text(lines: &str, value_of: Lookup) -> Result<String, String> {
    let bytes = lines.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;

    while i < len {
        if bytes[i] == b'$' {
            // 1. ${KEY} form
            if i + 1 < len && bytes[i + 1] == b'{' {
                if let Some(rel_end) = lines[i + 2..].find('}') {
                    let key = &lines[i + 2..i + 2 + rel_end];
                    if !key.is_empty()
                        && !key.contains('\n')
                        && let Some(val) = value_of(key)?
                    {
                        out.push_str(&val);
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
                if let Some(val) = value_of(&lines[i + 1..end])? {
                    out.push_str(&val);
                    i = end;
                    continue;
                }
            }
        }

        let ch = lines[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    Ok(out)
}

/// The decoded values of a Secret that kubectl printed with `-o json`: one from the cluster, or a manifest. There
/// `stringData` wins over `data`, as it does in the cluster.
pub(super) fn secret_values(json: &str) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let secret = serde_json::from_str::<serde_json::Value>(json).map_err(|_| {
        let first: String = json.trim().lines().next().unwrap_or_default().chars().take(200).collect();
        format!("kubectl did not answer with a Secret but with: {}", if first.is_empty() { "nothing" } else { &first })
    })?;
    let entries = |field: &str| secret.get(field).and_then(|v| v.as_object()).into_iter().flatten();
    let mut values = BTreeMap::new();
    for (key, value) in entries("data") {
        let compact: String = text_of(key, value)?.chars().filter(|c| !c.is_whitespace()).collect();
        let bytes = BASE64.decode(&compact).map_err(|_| format!("the value of '{}' is not valid base64", key))?;
        values.insert(key.clone(), bytes);
    }
    for (key, value) in entries("stringData") {
        values.insert(key.clone(), text_of(key, value)?.as_bytes().to_vec());
    }
    Ok(values)
}

/// A value without quotes can be something else than a text for YAML (`PORT: 5432`), and the cluster takes no such Secret.
fn text_of<'a>(key: &str, value: &'a serde_json::Value) -> Result<&'a str, String> {
    use serde_json::Value;
    let what = match value {
        Value::String(text) => return Ok(text),
        Value::Null => return Ok(""),
        Value::Number(_) => "a number",
        Value::Bool(_) => "true or false",
        Value::Array(_) | Value::Object(_) => "a list or a map",
    };
    Err(format!("the value of '{}' is {}, not a text: put it in quotes, or the cluster refuses the whole Secret", key, what))
}

/// A value of a Secret as lines to print. A file that is no text is told by its size and checksum.
pub(super) fn value_lines(value: &[u8]) -> Vec<String> {
    match std::str::from_utf8(value) {
        Ok(text) => text.lines().map(str::to_string).collect(),
        Err(_) => vec![format!("(no text: {} bytes, sha256 {})", value.len(), &sha256_hex(value)[..16])],
    }
}

struct Directive {
    var_name: String,
    default_val: Option<String>,
    action: Option<String>,
}

pub(super) fn process_block_directives(content: &str, value_of: Lookup) -> Result<String, String> {
    let mut result: Vec<String> = Vec::new();
    let mut lines = content.lines().peekable();
    while let Some(line) = lines.next() {
        match fill_in_directives(line, value_of)? {
            Filled::Line(line) => result.push(line),
            Filled::NoLine => {}
            Filled::NoBlock => {
                let indent = get_indent(line);
                while lines.next_if(|next| next.trim().is_empty() || get_indent(next) > indent).is_some() {}
            }
        }
    }

    let mut output = result.join("\n");
    if content.ends_with('\n') {
        output.push('\n');
    }
    Ok(output)
}

/// What is left of a line when its directives are filled in.
enum Filled {
    Line(String),
    NoLine,
    /// The line goes, and everything below it that is indented further
    NoBlock,
}

fn fill_in_directives(line: &str, value_of: Lookup) -> Result<Filled, String> {
    let mut text = String::new();
    let mut rest = line;
    while let Some((start, end)) = find_directive_bounds(rest) {
        let Some(directive) = parse_directive(&rest[start..end]) else { break };
        text.push_str(&rest[..start]);
        rest = &rest[end..];
        let value = value_of(&directive.var_name)?.or(directive.default_val);
        match directive.action.as_deref() {
            Some("DELETE_LINE") => match value.filter(|value| !value.trim().is_empty()) {
                Some(value) => text.push_str(&value),
                None => return Ok(Filled::NoLine),
            },
            Some("DELETE_BLOCK") => {
                let is_wanted = value.is_some_and(|value| matches!(value.trim().to_lowercase().as_str(), "true" | "1" | "yes"));
                let before = text.trim_end();
                return Ok(match (is_wanted, before.is_empty()) {
                    (false, _) => Filled::NoBlock,
                    (true, true) => Filled::NoLine,
                    (true, false) => Filled::Line(before.to_string()),
                });
            }
            _ => match value {
                Some(value) => text.push_str(&value),
                // Leaving it blank, as for any other variable, would apply an empty Secret
                None if directive.var_name == "KYML_SECRET_DATA" => {
                    return Err("KYML_SECRET_DATA has no value: there is no .secret.yml in the current directory".to_string());
                }
                None => {}
            },
        }
    }
    text.push_str(rest);
    Ok(Filled::Line(text))
}

/// The first `{$...}` of a line. A `#` right before it belongs to it: that way an editor takes it for a comment.
fn find_directive_bounds(line: &str) -> Option<(usize, usize)> {
    let start = line.find("{$")?;
    let end = start + line[start..].find('}')? + 1;
    Some((if line[..start].ends_with('#') { start - 1 } else { start }, end))
}

fn parse_directive(directive_str: &str) -> Option<Directive> {
    let inner = directive_str.strip_prefix("#{$").or_else(|| directive_str.strip_prefix("{$"))?.strip_suffix('}')?;

    let mut parts = inner.split(',');
    let var_name = parts.next()?.trim().trim_start_matches('$').to_string();
    let mut default_val: Option<String> = None;
    let mut action = None;
    for part in parts {
        let word = part.trim();
        if word == "DELETE_LINE" || word == "DELETE_BLOCK" {
            action = Some(word.to_string());
        } else if let (None, Some(value)) = (&default_val, part.trim_start().strip_prefix("DEFAULT:")) {
            default_val = Some(value.to_string());
        } else if let (Some(value), None) = (&mut default_val, &action) {
            // A comma that belongs to the value
            value.push(',');
            value.push_str(part);
        }
    }

    Some(Directive { var_name, default_val: default_val.map(|value| value.trim().to_string()), action })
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

/// True only when the cluster says that exactly this Secret does not exist. Every other "not found" (the context, the
/// namespace, the resource type, kubectl itself) is an error: taken for "no Secret yet", it would show every value as new.
fn is_secret_missing(out: &str, name: &str) -> bool {
    out.contains("(NotFound)") && out.contains(&format!("secrets \"{}\" not found", name))
}

/// Compares the decoded values of one Secret manifest with the live Secret. Returns the text to show.
pub(super) fn secret_diff(local_yaml: &str, name: &str, namespace: &str, target: &util::KubeTarget) -> Result<String, String> {
    // kubectl reads the manifest, as it does for `apply`: YAML has many ways to write the same value. Nothing is created.
    let command = format!("kubectl create --dry-run=client -o json{} -f -", namespace_flag(namespace));
    let manifest = util::exec_kube_stdin(&command, local_yaml, target);
    if manifest.is_err {
        return Err(without_secret_values(manifest.text.trim()));
    }
    let local = secret_values(&manifest.text)?;

    let script = format!("kubectl get secret {} -o json{}", util::shell_single_quote(name), namespace_flag(namespace));
    let (err, out) = util::exec_kube(&script, target, false, false);
    let cluster = if !err {
        secret_values(&out)?
    } else if is_secret_missing(&out, name) {
        BTreeMap::new()
    } else {
        return Err(out.trim().to_string());
    };
    Ok(compare_values(&cluster, &local))
}

fn compare_values(cluster: &BTreeMap<String, Vec<u8>>, local: &BTreeMap<String, Vec<u8>>) -> String {
    let removed = |line: &String| color::red(&format!("-  {}", line));
    let added = |line: &String| color::green(&format!("+  {}", line));
    let mut blocks = Vec::new();
    for key in cluster.keys().chain(local.keys()).collect::<BTreeSet<_>>() {
        let mut lines = Vec::new();
        match (cluster.get(key), local.get(key)) {
            (Some(old), Some(new)) if old == new => continue,
            (Some(old), Some(new)) => {
                let (old_lines, new_lines) = (value_lines(old), value_lines(new));
                lines.push(color::bold_red(key));
                if old_lines == new_lines {
                    lines.push(color::yellow(&format!("!  {}", line_break_difference(old, new))));
                } else {
                    let old_lines: Vec<&str> = old_lines.iter().map(String::as_str).collect();
                    let new_lines: Vec<&str> = new_lines.iter().map(String::as_str).collect();
                    lines.extend(compute_line_diff(&old_lines, &new_lines).into_iter().map(|op| match op {
                        DiffOp::Equal(line) => format!("   {}", line),
                        DiffOp::Delete(line) => removed(&line.to_string()),
                        DiffOp::Insert(line) => added(&line.to_string()),
                    }));
                }
            }
            (Some(old), None) => {
                lines.push(color::bold_red(key));
                lines.extend(value_lines(old).iter().map(removed));
            }
            (None, new) => {
                lines.push(color::bold_green(key));
                lines.extend(new.map(|new| value_lines(new)).unwrap_or_default().iter().map(added));
            }
        }
        blocks.push(lines.join("\n"));
    }
    if blocks.is_empty() { color::green("no changes in secret") } else { blocks.join("\n\n") }
}

/// Two values with the same lines that are not the same all the same: a program can stumble over that.
fn line_break_difference(cluster: &[u8], local: &[u8]) -> String {
    let has_crlf = |value: &[u8]| value.windows(2).any(|pair| pair == b"\r\n");
    let what = match (has_crlf(cluster), has_crlf(local), cluster.ends_with(b"\n"), local.ends_with(b"\n")) {
        (true, false, ..) => "Windows line breaks (CRLF) in the cluster, not in the manifest",
        (false, true, ..) => "Windows line breaks (CRLF) in the manifest, not in the cluster",
        (.., true, false) => "a line break at the end in the cluster, not in the manifest",
        (.., false, true) => "a line break at the end in the manifest, not in the cluster",
        _ => "their number or kind",
    };
    format!("only line breaks differ: {}", what)
}

/// kubectl puts the whole patch into its message when the cluster refuses a change, and old clusters answer with a piece
/// of what they could not read. For a Secret that is its content, and messages end up in logs.
pub(super) fn without_secret_values(message: &str) -> String {
    const PATCH: &str = "applying patch:";
    const PIECE: &str = "error found in #";
    let mut text = String::new();
    let mut rest = message;
    while let Some(at) = rest.find(PATCH) {
        let (before, after) = rest.split_at(at + PATCH.len());
        // Behind `to:` stands which object it was for
        let (patch, next) = after.split_at(after.find("\nto:\n").unwrap_or(after.len()));
        let object = next.split("\nfor:").next().unwrap_or_default();
        text.push_str(before);
        text.push_str(if object.contains("Kind=") && !object.contains("Kind=Secret\"") {
            patch
        } else {
            "\n(left out: values of the Secret)"
        });
        rest = next;
    }
    text.push_str(rest);

    let mut lines: Vec<String> = text.split('\n').map(str::to_string).collect();
    for line in lines.iter_mut().filter(|line| line.contains("as a Secret:")) {
        if let Some(at) = line.find(PIECE) {
            line.truncate(at);
            line.push_str("(left out: values of the Secret)");
        }
    }
    lines.join("\n")
}

enum DiffOp<'a> {
    Equal(&'a str),
    Delete(&'a str),
    Insert(&'a str),
}

/// More than this many comparisons (a megabyte of short lines on both sides) would need too much memory
const MAX_COMPARISONS: usize = 4_000_000;

fn compute_line_diff<'a>(before: &[&'a str], after: &[&'a str]) -> Vec<DiffOp<'a>> {
    let start = before.iter().zip(after).take_while(|(a, b)| a == b).count();
    let end = before[start..].iter().rev().zip(after[start..].iter().rev()).take_while(|(a, b)| a == b).count();
    let (head, tail) = (&before[..start], &before[before.len() - end..]);
    let (before, after) = (&before[start..before.len() - end], &after[start..after.len() - end]);

    let changed = if before.len() * after.len() > MAX_COMPARISONS {
        before.iter().map(|line| DiffOp::Delete(line)).chain(after.iter().map(|line| DiffOp::Insert(line))).collect()
    } else {
        compare_lines(before, after)
    };
    let equal = |lines: &[&'a str]| lines.iter().map(|line| DiffOp::Equal(line)).collect::<Vec<_>>();
    equal(head).into_iter().chain(changed).chain(equal(tail)).collect()
}

fn compare_lines<'a>(before: &[&'a str], after: &[&'a str]) -> Vec<DiffOp<'a>> {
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
    use std::collections::HashMap;

    fn values(list: &[(&str, &str)]) -> BTreeMap<String, Vec<u8>> {
        list.iter().map(|(key, value)| (key.to_string(), value.as_bytes().to_vec())).collect()
    }

    #[test]
    fn test_replace_env_vars_single_pass_no_secret_corruption() {
        let mut envs = HashMap::new();
        envs.insert("APP".to_string(), "billing".to_string());
        envs.insert("SECRET".to_string(), "p@ss$APP/123".to_string());
        envs.insert("KYML_NAMESPACE".to_string(), "prod".to_string());

        let template = "name: ${APP}\nns: $KYML_NAMESPACE\nkeep_bare: APP\nkeep_longer: $APP_PORT\nval: $SECRET\nutf8: café\n";
        let rendered = replace_env_vars_in_text(template, &mut |key| Ok(envs.get(key).cloned())).unwrap();
        assert_eq!(rendered, "name: billing\nns: prod\nkeep_bare: APP\nkeep_longer: $APP_PORT\nval: p@ss$APP/123\nutf8: café\n");
    }

    #[test]
    fn test_secret_values() {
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
        assert_eq!(secret_values(json).unwrap(), values(&[("API_KEY", "key123"), ("DB_PASS", "secret")]));

        // A manifest: what is in `stringData` wins, and an empty value stays a value
        let json = r#"{"data": {"A": "b2xk", "B": "bGl\n2ZQ==", "C": null}, "stringData": {"A": "new\n"}}"#;
        assert_eq!(secret_values(json).unwrap(), values(&[("A", "new\n"), ("B", "live"), ("C", "")]));
    }

    #[test]
    fn test_an_answer_that_is_not_a_secret_is_an_error() {
        assert!(secret_values("<html>sign in</html>\n").unwrap_err().contains("<html>sign in</html>"));
        assert!(secret_values("").unwrap_err().contains("nothing"));
        assert!(secret_values(r#"{"data":{"KEY":"%%%"}}"#).unwrap_err().contains("'KEY'"));
        // `PORT: 5432` without quotes: `apply` would not empty it, but fail. The value is not in the message.
        for (value, what) in [("5432", "a number"), ("true", "true or false"), ("[1]", "a list"), (r#"{"a": "b"}"#, "a list or a map")] {
            for field in ["data", "stringData"] {
                let error = secret_values(&format!(r#"{{"{field}": {{"A": "eA==", "PORT": {value}}}}}"#)).unwrap_err();
                assert!(error.contains("'PORT' is") && error.contains(what) && error.contains("in quotes"), "{error}");
                assert!(!error.contains("5432"), "{error}");
            }
        }
        assert!(secret_values(r#"{"kind":"Secret"}"#).unwrap().is_empty(), "a Secret without any value");
    }

    #[test]
    fn test_only_this_missing_secret_counts_as_missing() {
        assert!(is_secret_missing("Error from server (NotFound): secrets \"demo-api\" not found\n", "demo-api"));
        for other in [
            "Error from server (NotFound): secrets \"other\" not found",
            "Error from server (NotFound): namespaces \"rc\" not found",
            "Error from server (NotFound): the server could not find the requested resource",
            "error: context \"demo\" does not exist",
            "sh: 1: kubectl: not found",
        ] {
            assert!(!is_secret_missing(other, "demo-api"), "{}", other);
        }
    }

    /// The colors stand for removed and added, so they are left out here.
    fn compared(cluster: &[(&str, &str)], local: &[(&str, &str)]) -> String {
        let text = compare_values(&values(cluster), &values(local));
        let parts = text.split('\x1b').enumerate().map(|(i, t)| if i == 0 { t } else { t.split_once('m').map_or(t, |(_, rest)| rest) });
        parts.collect()
    }

    #[test]
    fn test_compare_values_shows_every_difference() {
        assert_eq!(compared(&[("A", "1")], &[("A", "1")]), "no changes in secret");
        assert_eq!(compared(&[("A", "1"), ("OLD", "x\ny")], &[("A", "2"), ("NEW", "z")]), "A\n-  1\n+  2\n\nNEW\n+  z\n\nOLD\n-  x\n-  y");
        assert_eq!(compared(&[("A", "one\ntwo\nthree")], &[("A", "one\n2\nthree")]), "A\n   one\n-  two\n+  2\n   three");

        // The same lines, but `apply` changes the value
        assert_eq!(
            compared(&[("A", "x\n")], &[("A", "x")]),
            "A\n!  only line breaks differ: a line break at the end in the cluster, not in the manifest"
        );
        assert!(compared(&[("A", "x")], &[("A", "x\n")]).ends_with("a line break at the end in the manifest, not in the cluster"));
        assert!(compared(&[("A", "x\r\ny")], &[("A", "x\ny")]).ends_with("Windows line breaks (CRLF) in the cluster, not in the manifest"));

        // Two files that are no text
        let file = |byte: u8| BTreeMap::from([("KEYSTORE".to_string(), vec![0xff, byte])]);
        let text = compare_values(&file(1), &file(2));
        assert_eq!(text.matches("(no text: 2 bytes, sha256 ").count(), 2, "{}", text);
        assert!(compare_values(&file(1), &file(1)).contains("no changes"));
    }

    #[test]
    fn test_compare_long_values() {
        let lines = |from: usize| (from..from + 3000).map(|n| n.to_string()).collect::<Vec<_>>().join("\n");
        let text = compared(&[("A", &lines(0))], &[("A", &lines(5000))]);
        assert_eq!((text.matches("-  ").count(), text.matches("+  ").count()), (3000, 3000));
        // One changed line in a long value is one change
        let changed = lines(0).replace("\n1500\n", "\nnew\n");
        let text = compared(&[("A", &lines(0))], &[("A", &changed)]);
        assert_eq!((text.matches("-  ").count(), text.matches("+  ").count()), (1, 1));
    }

    #[test]
    fn test_messages_do_not_show_the_values_of_a_secret() {
        let refused = |kind: &str| {
            format!(
                "Error from server (Invalid): error when applying patch:\n{{\"stringData\":{{\"DB_PASS\":\"hunter2\"}}}}\nto:\n\
                 Resource: \"/v1, Resource=x\", GroupVersionKind: \"/v1, Kind={}\"\nName: \"demo\", Namespace: \"prod\"\n\
                 for: \"STDIN\": error when patching \"STDIN\": \"demo\" is invalid: data: Forbidden: field is immutable\n",
                kind
            )
        };
        let shown = without_secret_values(&refused("Secret"));
        assert!(!shown.contains("hunter2") && shown.contains("applying patch:\n(left out: values of the Secret)\nto:\n"), "{}", shown);
        assert!(shown.contains("field is immutable"), "{}", shown);
        // Anything else is shown in full, and in a list each object by itself
        assert_eq!(without_secret_values(&refused("ConfigMap")), refused("ConfigMap"));
        let both = format!("{}{}{}", refused("ConfigMap"), refused("Secret"), refused("SealedSecret"));
        assert_eq!(without_secret_values(&both).matches("hunter2").count(), 2);
        // Cut off in the middle
        assert!(!without_secret_values("error when applying patch:\n{\"DB_PASS\":\"hunter2\"").contains("hunter2"));

        let old_cluster = "Error from server (BadRequest): Secret in version \"v1\" cannot be handled as a Secret: v1.Secret.StringData: \
                           ReadString: expects \" or n, but found 5, error found in #10 byte of ...|hunter2|...\nnext";
        let shown = without_secret_values(old_cluster);
        assert!(!shown.contains("hunter2") && shown.contains("expects \" or n") && shown.ends_with("\nnext"), "{}", shown);
    }

    fn filled(text: &str) -> String {
        let known = [("KYML_A", "a"), ("KYML_B", "b"), ("KYML_ON", "true"), ("KYML_EMPTY", "")];
        let mut value_of = |key: &str| Ok(known.iter().find(|(name, _)| *name == key).map(|(_, value)| value.to_string()));
        process_block_directives(text, &mut value_of).unwrap()
    }

    #[test]
    fn test_directives() {
        assert_eq!(filled("name: {$KYML_A}\nport: \"{$KYML_X, DEFAULT: 80}\" # note\n"), "name: a\nport: \"80\" # note\n");
        assert_eq!(filled("one: 1\ntwo: {$KYML_X, DELETE_LINE}\nthree: {$KYML_EMPTY,DELETE_LINE}\nfour: 4"), "one: 1\nfour: 4");
        let block = |name: &str| filled(&format!("a: #{{${},DELETE_BLOCK}}\n  b: 1\n\n  c:\n    d: 2\ne: 3\n", name));
        assert_eq!(block("KYML_ON"), "a:\n  b: 1\n\n  c:\n    d: 2\ne: 3\n");
        assert_eq!(block("KYML_X"), "e: 3\n");
        assert_eq!(filled("#{$KYML_ON,DELETE_BLOCK}\n  b: 1\n"), "  b: 1\n");
    }

    #[test]
    fn test_several_directives_in_a_line_and_commas_in_a_default() {
        assert_eq!(filled("host: {$KYML_A}-{$KYML_B, DEFAULT:x}.{$KYML_X, DEFAULT:y}"), "host: a-b.y");
        assert_eq!(filled("a: {$KYML_X}{$KYML_A}|{$KYML_X}|"), "a: a||");
        assert_eq!(filled("a: {$KYML_A} {$KYML_X, DELETE_LINE}\nb: 1"), "b: 1");
        assert_eq!(filled("hosts: {$KYML_X, DEFAULT:a.example,b.example}"), "hosts: a.example,b.example");
        assert_eq!(filled("hosts: {$KYML_X, DEFAULT:a.example, b.example , DELETE_LINE}"), "hosts: a.example, b.example");
        assert_eq!(filled("a: {$KYML_X, DELETE_LINE, DEFAULT:1,2}"), "a: 1");
        // Not one of ours, or not closed
        assert_eq!(filled("a: {$KYML_A} {KYML_B} {$KYML_B"), "a: a {KYML_B} {$KYML_B");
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

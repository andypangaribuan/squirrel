/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (andypangaribuan@treasury.id)
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

use super::gate::Run;
use super::manifest::{self, Object};
use super::{confirm, help, secret_crypto, target, var};
use crate::{color, util};

/// Warnings of the cluster are one sentence; anything longer is cut
const MAX_WARNING: usize = 1000;

/// A manifest that is found, opened, filled in and checked: ready to be sent.
struct Manifest {
    yml: String,
    text: String,
    objects: Vec<Object>,
}

// command: task apply (from "sq kube action")
pub(super) fn exec_kube_action_apply(run: &mut Run, ymls: &[String]) {
    let manifests = render_all(run, ymls);
    send_all(run, "apply", &manifests, &run.namespace);
}

// command: task yml (from "sq kube action")
pub(super) fn exec_kube_action_yml(run: &mut Run, ymls: &[String]) {
    for manifest in render_all(run, ymls) {
        util::print(color::colorize_yaml(&manifest.text));
    }
}

// command: task diff (from "sq kube action")
pub(super) fn exec_kube_action_diff(run: &mut Run, ymls: &[String]) {
    for manifest in render_all(run, ymls) {
        let shown = if manifest.yml == "secret" { diff_secret(run, &manifest) } else { diff_text(run, &manifest.yml, &manifest.text) };
        match shown {
            Ok(text) => util::print(text),
            Err(e) => {
                eprintln!(
                    "{}",
                    color::red(&format!("cannot compare {}: {}", manifest.yml, if e.is_empty() { "kubectl failed" } else { &e }))
                );
                std::process::exit(1);
            }
        }
    }
}

// command: task delete (from "sq kube action")
pub(super) fn exec_kube_action_delete(run: &mut Run, ymls: &[String]) {
    let manifests = render_all(run, ymls);
    let mut namespace = run.namespace.clone();
    if !run.yes {
        let objects: Vec<&Object> = manifests.iter().flat_map(|m| &m.objects).collect();
        let shown = if namespace.is_empty() {
            let own_default = || target::default_namespace(&run.target).unwrap_or_else(|e| help::fail(&e));
            let (shown, to_use) = namespaces_of(&objects, own_default);
            namespace = to_use;
            shown
        } else {
            namespace.clone()
        };
        let labels: Vec<String> = objects.iter().map(|o| o.label()).collect();
        let what = if labels.is_empty() { format!("what is in {}", ymls.join(", ")) } else { labels.join(", ") };
        let action = format!("delete {}", what);
        if !confirm::go_on(&confirm::Question { target: &run.target, namespace: &shown, app: &run.app, action: &action }) {
            return;
        }
    }
    send_all(run, "delete", &manifests, &namespace);
}

/// For a run without `--namespace`: the namespaces the objects are in, as shown in the question, and the one to give to
/// kubectl. That is the default one when no manifest names any, so that what was shown is what is used.
fn namespaces_of(objects: &[&Object], default: impl Fn() -> String) -> (String, String) {
    let mut named: Vec<String> = objects.iter().map(|o| o.namespace.clone()).filter(|n| !n.is_empty()).collect();
    let all_named = named.len() == objects.len();
    named.sort();
    named.dedup();
    if named.is_empty() {
        let default = default();
        return (default.clone(), default);
    }
    if !all_named {
        named.push(format!("{} (where none is given)", default()));
    }
    (named.join(", "), String::new())
}

/// Finds, opens, fills in and checks all manifests before the first one is used. Done one by one, a missing file or a damaged
/// secret in the last one would show up when the others are applied already.
fn render_all(run: &mut Run, ymls: &[String]) -> Vec<Manifest> {
    for note in &run.notes {
        eprintln!("{}", color::yellow(note));
    }

    let mut problems = Vec::new();
    let mut sources = Vec::new();
    for yml in ymls {
        match find_yml(run, yml) {
            Ok(source) => sources.push(source),
            Err(e) => problems.push(e),
        }
    }
    stop_if_any(&problems, "");

    let mut manifests = Vec::new();
    let mut is_other_target = false;
    for (yml, (file_name, content)) in ymls.iter().zip(sources) {
        let rendered = secret_crypto::open_text(&content, &file_name).and_then(|text| run.values.render(yml, &text));
        match rendered {
            Ok(text) => {
                let objects = manifest::objects(&text);
                let wanted = manifest::Wanted { namespace: &run.namespace, app: &run.app, app_of_env: &run.app_of_env };
                let found = manifest::disagreements(yml, &objects, &wanted);
                is_other_target |= !found.is_empty();
                problems.extend(found);
                manifests.push(Manifest { yml: yml.clone(), text, objects });
            }
            Err(e) => problems.push(format!("{}.yml: {}", yml, e)),
        }
    }
    let advice =
        "write $KYML_NAMESPACE / $KYML_APP_NAME in the manifest instead of a fixed value, or give the --namespace / --app it is for";
    stop_if_any(&problems, if is_other_target { advice } else { "" });
    manifests
}

fn stop_if_any(problems: &[String], advice: &str) {
    if problems.is_empty() {
        return;
    }
    let mut message = "nothing was sent to the cluster".to_string();
    for line in problems.iter().map(String::as_str).chain(std::iter::once(advice).filter(|a| !a.is_empty())) {
        message.push_str(&format!("\n  {}", line));
    }
    help::fail(&message);
}

/// The file name (for messages) and the content of a manifest or its template.
fn find_yml(run: &Run, yml_name: &str) -> Result<(String, String), String> {
    let working_dir = help::get_working_directory();
    let (yml_file, content) = help::get_yml_file_path(&run.yml_templates, &run.yml_version, &working_dir, yml_name, 1);
    if yml_file.is_empty() {
        if content.is_empty() {
            return Err(format!("cannot find {}.yml file (up to {} level above)", yml_name, var::SEARCH_FILE_MAX_LEVEL_ABOVE));
        }
        return Ok((format!("{}.yml", yml_name), content));
    }
    let content = std::fs::read_to_string(&yml_file).map_err(|e| format!("cannot read {}: {}", yml_file, e))?;
    let file_name = std::path::Path::new(&yml_file).file_name().map(|n| n.to_string_lossy().to_string());
    Ok((file_name.unwrap_or(yml_file), content))
}

/// Applies or deletes the manifests one after the other. Stops at the first failure and says what that leaves behind.
fn send_all(run: &Run, verb: &str, manifests: &[Manifest], namespace: &str) {
    // The namespace also goes to kubectl: it then refuses an object of another one, whatever sq could not read.
    // A load balancer can take minutes to go; waiting for it would end in the timeout, with the rest still in place.
    let no_wait = if verb == "delete" { " --wait=false" } else { "" };
    let command = format!("kubectl {}{}{} -f -", verb, help::namespace_flag(namespace), no_wait);
    let ymls: Vec<&str> = manifests.iter().map(|m| m.yml.as_str()).collect();
    for (at, manifest) in manifests.iter().enumerate() {
        let answer = util::exec_kube_stdin(&command, &manifest.text, &run.target);
        if answer.is_err {
            eprintln!("{}", help::without_secret_values(answer.text.trim_end()));
            help::fail(&what_is_left(verb, &ymls, at, &answer.text));
        }
        util::print(answer.text);
        for warning in answer.warnings.lines().filter(|line| !line.trim().is_empty()) {
            eprintln!("{}", color::yellow(&util::printable_line(warning, MAX_WARNING)));
        }
    }
}

/// What a failed `apply` / `delete` did and did not do.
fn what_is_left(verb: &str, ymls: &[&str], failed_at: usize, out: &str) -> String {
    let done = if verb == "apply" { "applied" } else { "deleted" };
    // kubectl goes on with the next object of the same file after one that fails
    let is_done = |line: &str| match verb {
        "apply" => [" created", " configured", " unchanged"].iter().any(|state| line.trim_end().ends_with(state)),
        _ => line.contains("\" deleted"),
    };
    // The timeout of sq, and what kubectl says about its own: the request may have arrived
    let is_unanswered = ["timed out after", "Client.Timeout exceeded", "context deadline exceeded"].iter().any(|t| out.contains(t));
    let remark = if is_unanswered {
        format!(" (no answer in time: it may be {} all the same)", done)
    } else if out.lines().any(is_done) {
        format!(" (a part of it is {}, see above)", done)
    } else {
        String::new()
    };

    let mut message = format!("{} failed at {}{}", verb, ymls[failed_at], remark);
    if ymls.len() > 1 {
        let list = |ymls: &[&str]| if ymls.is_empty() { "nothing".to_string() } else { ymls.join(", ") };
        message.push_str(&format!("\n  {}: {}", done, list(&ymls[..failed_at])));
        message.push_str(&format!("\n  not {}: {}", done, list(&ymls[failed_at + 1..])));
    }
    message
}

fn diff_text(run: &Run, yml: &str, text: &str) -> Result<String, String> {
    let command = format!("kubectl diff{} -f -", help::namespace_flag(&run.namespace));
    let util::KubeAnswer { is_err, text: out, .. } = util::exec_kube_stdin(&command, text, &run.target);
    if is_err && !out.contains("diff -u -N ") && !out.starts_with("--- ") {
        return Err(help::without_secret_values(out.trim()));
    }

    let ignore_prefixes = ["diff -u -N /", "--- /", "+++ /", "@@ "];
    let filtered_lines: Vec<&str> = out.lines().filter(|line| !ignore_prefixes.iter().any(|prefix| line.starts_with(prefix))).collect();

    if is_err && !filtered_lines.is_empty() { Ok(filtered_lines.join("\n")) } else { Ok(color::green(&format!("no changes in {}", yml))) }
}

/// Compares every Secret of the manifest by its decoded values, anything else in the file as usual.
fn diff_secret(run: &Run, manifest: &Manifest) -> Result<String, String> {
    let documents = manifest::documents(&manifest.text);
    if documents.is_empty() {
        return diff_text(run, &manifest.yml, &manifest.text);
    }
    let mut blocks = Vec::new();
    for document in &documents {
        let objects = manifest::objects_of(document);
        let label = objects.iter().map(Object::label).collect::<Vec<_>>().join(", ");
        let block = match objects.as_slice() {
            [secret] if secret.kind == "Secret" && help::is_valid_kube_ident(&secret.name) => {
                let namespace = if run.namespace.is_empty() { &secret.namespace } else { &run.namespace };
                help::secret_diff(document, &secret.name, namespace, &run.target)?
            }
            _ => diff_text(run, &manifest.yml, document)?,
        };
        blocks.push(if documents.len() > 1 { format!("{}\n{}", color::cyan(&label), block) } else { block });
    }
    Ok(blocks.join("\n\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_what_is_left_after_a_failure() {
        let ymls = ["sa", "secret", "dep", "hpa", "svc"];
        let refused = "Error from server (Forbidden): deployments is forbidden";
        assert_eq!(what_is_left("apply", &ymls, 2, refused), "apply failed at dep\n  applied: sa, secret\n  not applied: hpa, svc");
        assert_eq!(
            what_is_left("apply", &ymls, 0, refused),
            "apply failed at sa\n  applied: nothing\n  not applied: secret, dep, hpa, svc"
        );
        assert_eq!(
            what_is_left("delete", &ymls, 4, refused),
            "delete failed at svc\n  deleted: sa, secret, dep, hpa\n  not deleted: nothing"
        );
        assert_eq!(what_is_left("apply", &["dep"], 0, refused), "apply failed at dep");
    }

    #[test]
    fn test_a_manifest_that_was_partly_used_is_marked() {
        let partly = "service/demo-api configured\nError from server (Invalid): Endpoints is invalid";
        assert_eq!(what_is_left("apply", &["svc"], 0, partly), "apply failed at svc (a part of it is applied, see above)");
        let partly = "service \"demo-api\" deleted from prod namespace\nError from server (NotFound): endpoints \"demo-api\" not found";
        assert_eq!(what_is_left("delete", &["svc"], 0, partly), "delete failed at svc (a part of it is deleted, see above)");
        for timeout in [
            "service/demo-api configured\nError: command timed out after 19s: kubectl apply -f -",
            "Unable to connect to the server: net/http: request canceled (Client.Timeout exceeded while awaiting headers)",
        ] {
            assert_eq!(
                what_is_left("apply", &["svc"], 0, timeout),
                "apply failed at svc (no answer in time: it may be applied all the same)"
            );
        }
    }

    #[test]
    fn test_the_question_names_the_namespace_that_will_be_used() {
        let object = |namespace: &str| Object { namespace: namespace.to_string(), ..Object::default() };
        let (prod, rc, none) = (object("prod"), object("rc"), object(""));
        let of = |objects: &[&Object]| namespaces_of(objects, || "team-a".to_string());
        assert_eq!(of(&[&prod, &prod]), ("prod".to_string(), String::new()));
        assert_eq!(of(&[&rc, &prod]), ("prod, rc".to_string(), String::new()));
        assert_eq!(of(&[&none, &none]), ("team-a".to_string(), "team-a".to_string()));
        assert_eq!(of(&[&none, &prod]), ("prod, team-a (where none is given)".to_string(), String::new()));
    }
}

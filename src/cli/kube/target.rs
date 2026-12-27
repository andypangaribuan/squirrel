/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (andypangaribuan@treasury.id)
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Which cluster a run talks to: looked up once, then named in every call (`util::KubeTarget`).

use crate::util::{self, KubeTarget};

/// What was typed about the cluster. Empty: not given.
#[derive(Default)]
pub(super) struct Wanted<'a> {
    pub(super) container: &'a str,
    pub(super) kubeconfig_path: &'a str,
    pub(super) cluster_name: &'a str,
    pub(super) context: &'a str,
}

pub(super) fn check_container_name(name: &str) -> Result<(), String> {
    if name.is_empty() || util::is_valid_container_name(name) { Ok(()) } else { Err(format!("invalid --cloud-sdk-container '{}'", name)) }
}

pub(super) fn resolve(wanted: &Wanted) -> Result<KubeTarget, String> {
    check_container_name(wanted.container)?;
    let mut target = KubeTarget { container: wanted.container.to_string(), ..KubeTarget::default() };

    if !wanted.kubeconfig_path.is_empty() {
        if target.container.is_empty() {
            use_local_kubeconfig(wanted.kubeconfig_path)?;
        } else {
            target.container_kubeconfig = kubeconfig_in_container(&target, wanted.kubeconfig_path)?;
        }
    }

    target.context = if wanted.context.is_empty() { active_context(&target)? } else { wanted.context.to_string() };

    if !wanted.cluster_name.is_empty() && target.context != wanted.cluster_name {
        let (which, name) =
            if wanted.context.is_empty() { ("active context", target.context.as_str()) } else { ("--context", wanted.context) };
        return Err(format!(
            "Cluster name mismatch: {} is '{}', but expected '{}'\n{}",
            which,
            if name.is_empty() { "none" } else { name },
            wanted.cluster_name,
            "switch to it with 'kubectl config use-context', or add --context to use it for this command only"
        ));
    }
    Ok(target)
}

/// kubectl, stern and the `sq` that `watch` starts all take the file from the environment of this process.
fn use_local_kubeconfig(path: &str) -> Result<(), String> {
    // Without this check kubectl skips a file that is not there and says something about localhost:8080
    if !std::env::split_paths(path).any(|p| std::fs::File::open(p).is_ok()) {
        return Err(format!("cannot read --kubeconfig-path '{}'", path));
    }
    // SAFETY: no thread has been started yet that could read the environment at the same time.
    unsafe {
        std::env::set_var("KUBECONFIG", path);
    }
    Ok(())
}

/// The active context, empty when none is set: that is normal inside a cluster, where kubectl uses the pod's service account.
fn active_context(target: &KubeTarget) -> Result<String, String> {
    if target.container.is_empty()
        && let Some(context) = read_local_context()
    {
        return Ok(context);
    }
    let (err, out) = util::exec_kube("kubectl config current-context", target, false, false);
    match out.trim() {
        context if !err => Ok(context.to_string()),
        message if message.contains("current-context is not set") => Ok(String::new()),
        message => Err(format!("cannot find out the active context: {}", message)),
    }
}

/// Reads the active context without starting kubectl. `None`: let kubectl find it (several files, no file, unusual YAML).
fn read_local_context() -> Option<String> {
    let path = match std::env::var("KUBECONFIG") {
        Ok(paths) if !paths.trim().is_empty() => paths.trim().to_string(),
        _ => format!("{}/.kube/config", std::env::var("HOME").ok()?),
    };
    if path.contains(':') {
        return None;
    }
    context_in_kubeconfig(&std::fs::read_to_string(path).ok()?)
}

fn context_in_kubeconfig(content: &str) -> Option<String> {
    let value = content.lines().find_map(|l| l.strip_prefix("current-context:"))?;
    let value = value.split(" #").next().unwrap_or_default().trim();
    let bare = ['"', '\''].iter().find_map(|q| value.strip_prefix(*q)?.strip_suffix(*q)).unwrap_or(value);
    let is_simple = !bare.is_empty() && bare.chars().all(|c| c.is_ascii_alphanumeric() || "_.:@/-".contains(c));
    (is_simple && bare != "null").then(|| bare.to_string())
}

/// `--kubeconfig-path` together with `--cloud-sdk-container`: the file as the container sees it. The path is tried as it is,
/// then translated through the directories that are mounted into the container. It is never dropped: the container's own
/// kubeconfig can point to another cluster.
fn kubeconfig_in_container(target: &KubeTarget, path: &str) -> Result<String, String> {
    if is_readable_in_container(target, path)? {
        return Ok(path.to_string());
    }
    let inspect =
        format!("docker inspect --type container --format '{{{{json .Mounts}}}}' {}", util::shell_single_quote(&target.container));
    let (err, mounts) = util::exec_kube(&inspect, &KubeTarget::default(), false, false);
    if !err {
        let real_path = std::fs::canonicalize(path).map(|p| p.to_string_lossy().to_string()).unwrap_or_default();
        for host_path in [path, real_path.as_str()] {
            if let Some(inside) = path_through_mounts(&mounts, host_path)
                && is_readable_in_container(target, &inside)?
            {
                return Ok(inside);
            }
        }
    }
    Err(format!(
        "--kubeconfig-path '{}' cannot be read inside the container '{}'\n\
         mount the file into the container, or give the path it has there. To use the kubeconfig of the container itself, leave \
         --kubeconfig-path (or the variable it names) empty",
        path, target.container
    ))
}

fn is_readable_in_container(target: &KubeTarget, path: &str) -> Result<bool, String> {
    let check = format!("if [ -f {0} ] && [ -r {0} ]; then echo yes; else echo no; fi", util::shell_single_quote(path));
    let (err, out) = util::exec_kube(&check, target, false, false);
    match out.trim() {
        "yes" if !err => Ok(true),
        "no" if !err => Ok(false),
        message => Err(format!("cannot look into the container '{}': {}", target.container, message)),
    }
}

/// Where the container finds a file of this machine, from the mounts that `docker inspect` lists.
fn path_through_mounts(mounts_json: &str, host_path: &str) -> Option<String> {
    let mounts: Vec<serde_json::Value> = serde_json::from_str(mounts_json.trim()).ok()?;
    mounts
        .iter()
        .filter_map(|mount| {
            let source = mount["Source"].as_str()?;
            // Docker Desktop shows the directories of a Mac under /host_mnt
            let source = source.strip_prefix("/host_mnt").unwrap_or(source).trim_end_matches('/');
            let rest = host_path.strip_prefix(source).filter(|rest| rest.is_empty() || rest.starts_with('/'))?;
            Some((source.len(), format!("{}{}", mount["Destination"].as_str()?.trim_end_matches('/'), rest)))
        })
        // A mount inside another mount hides that part of it
        .max_by_key(|(length, _)| *length)
        .map(|(_, path)| path)
}

/// The namespace kubectl works in when none is named: the one of the context, or `default`. Empty when no context is set.
pub(super) fn default_namespace(target: &KubeTarget) -> Result<String, String> {
    if target.context.is_empty() {
        return Ok(String::new());
    }
    // The answer is nothing at all when the context names none. `echo` then still gives a line, else `exec_kube` would return
    // what is on stderr: a warning of a login plugin, taken for the namespace.
    let query = "kubectl config view --minify -o jsonpath='{.contexts[0].context.namespace}' && echo";
    let (err, out) = util::exec_kube(query, target, false, false);
    match out.trim() {
        message if err => Err(format!("cannot find out the namespace of the context '{}': {}", target.context, message)),
        "" => Ok("default".to_string()),
        namespace => Ok(namespace.to_string()),
    }
}

/// The options that make an `sq` started by `watch` use the same target.
pub(super) fn options_of(target: &KubeTarget) -> Vec<String> {
    let mut options = Vec::new();
    for (name, value) in
        [("--cloud-sdk-container", &target.container), ("--context", &target.context), ("--kubeconfig-path", &target.container_kubeconfig)]
    {
        if !value.is_empty() {
            options.push(format!("{} {}", name, util::shell_single_quote(value)));
        }
    }
    options
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_context_in_kubeconfig() {
        let context = |line: &str| {
            context_in_kubeconfig(&format!("apiVersion: v1\ncontexts:\n- name: x\n  current-context: no\n{}\nkind: Config\n", line))
        };
        assert_eq!(context("current-context: gke_demo_eu-1_main").as_deref(), Some("gke_demo_eu-1_main"));
        assert_eq!(context("current-context: \"arn:aws:eks:x:1:cluster/demo\" # mine").as_deref(), Some("arn:aws:eks:x:1:cluster/demo"));
        assert_eq!(context("current-context: 'admin@demo'").as_deref(), Some("admin@demo"));
        // Not certain what kubectl makes of these: ask kubectl
        for line in [
            "current-context: \"\"",
            "current-context:",
            "current-context: null",
            "current-context: \"a\\tb\"",
            "current-context: my demo",
            "",
        ] {
            assert_eq!(context(line), None, "{:?}", line);
        }
    }

    #[test]
    fn test_path_through_mounts() {
        let mounts = r#"[
            {"Type":"bind","Source":"/home/me/kube","Destination":"/root/.kube"},
            {"Type":"bind","Source":"/home/me","Destination":"/work/"},
            {"Type":"bind","Source":"/host_mnt/Users/me/eu.yml","Destination":"/eu.yml"},
            {"Type":"volume","Name":"x","Source":"/var/lib/docker/volumes/x/_data","Destination":"/data"}
        ]"#;
        let inside = |path: &str| path_through_mounts(mounts, path);
        assert_eq!(inside("/home/me/kube/eu.yml").as_deref(), Some("/root/.kube/eu.yml"), "the innermost mount wins");
        assert_eq!(inside("/home/me/eu.yml").as_deref(), Some("/work/eu.yml"));
        assert_eq!(inside("/Users/me/eu.yml").as_deref(), Some("/eu.yml"));
        assert_eq!(inside("/home/me2/eu.yml"), None);
        assert_eq!(inside("/etc/kube.yml"), None);
        assert_eq!(
            path_through_mounts("[{\"Type\":\"bind\",\"Source\":\"/\",\"Destination\":\"/host\"}]", "/a/b").as_deref(),
            Some("/host/a/b")
        );
        assert_eq!(path_through_mounts("Error: No such container", "/a"), None);
    }

    #[test]
    fn test_options_of() {
        assert!(options_of(&KubeTarget::default()).is_empty());
        let target = KubeTarget { container: "sdk".to_string(), container_kubeconfig: "/k y.yml".to_string(), context: "a/b".to_string() };
        assert_eq!(options_of(&target), ["--cloud-sdk-container 'sdk'", "--context 'a/b'", "--kubeconfig-path '/k y.yml'"]);
    }

    #[test]
    fn test_context_and_cluster_name_must_agree() {
        // --context alone needs no kubectl; --cluster-name still guards it
        let target = resolve(&Wanted { context: "demo", cluster_name: "demo", ..Wanted::default() }).unwrap();
        assert_eq!(target.context, "demo");
        let error = resolve(&Wanted { context: "other", cluster_name: "demo", ..Wanted::default() }).unwrap_err();
        assert!(error.starts_with("Cluster name mismatch: --context is 'other', but expected 'demo'"), "{}", error);
        assert!(resolve(&Wanted { container: "a;b", ..Wanted::default() }).unwrap_err().contains("--cloud-sdk-container"));
        assert!(resolve(&Wanted { kubeconfig_path: "/nonexistent/kube.yml", context: "demo", ..Wanted::default() }).is_err());
    }
}

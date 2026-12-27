/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (andypangaribuan@treasury.id)
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Which objects a rendered manifest contains, and whether they are the ones that were asked for.
//!
//! This is not a YAML parser: it reads `kind`, `metadata.name` and `metadata.namespace` where manifests have them. What it
//! cannot read stays empty and is not held against the manifest; kubectl gets the namespace too (`-n`) and refuses an object
//! of another namespace on its own.

/// One Kubernetes object. An empty field: not given, or written in a way sq does not read.
#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct Object {
    pub(super) kind: String,
    pub(super) name: String,
    pub(super) namespace: String,
}

impl Object {
    pub(super) fn label(&self) -> String {
        let or_unknown = |s: &str| if s.is_empty() { "?".to_string() } else { s.to_string() };
        format!("{}/{}", or_unknown(&self.kind), or_unknown(&self.name))
    }
}

/// Cuts a manifest where kubectl does, at every line that starts with `---`. Documents without content are left out.
pub(super) fn documents(text: &str) -> Vec<String> {
    let mut docs = vec![String::new()];
    for line in text.trim_start_matches('\u{feff}').lines() {
        if line.starts_with("---") {
            docs.push(String::new());
        } else if let Some(doc) = docs.last_mut() {
            doc.push_str(line);
            doc.push('\n');
        }
    }
    docs.retain(|doc| doc.lines().any(is_content));
    docs
}

fn is_content(line: &str) -> bool {
    let trimmed = line.trim();
    !trimmed.is_empty() && !trimmed.starts_with('#')
}

/// The objects of a whole manifest.
pub(super) fn objects(text: &str) -> Vec<Object> {
    documents(text).iter().flat_map(|doc| objects_of(doc)).collect()
}

/// The objects of one document: one, or several when it is a `List`.
pub(super) fn objects_of(doc: &str) -> Vec<Object> {
    let first = doc.lines().find(|l| is_content(l)).unwrap_or_default().trim_start();
    if first.starts_with('{') {
        return serde_json::from_str(doc).map_or_else(|_| vec![Object::default()], |json| objects_in_json(&json));
    }
    let mut found = objects_in_block(&doc.lines().map(str::to_string).collect::<Vec<_>>());
    for object in &mut found {
        for field in [&mut object.name, &mut object.namespace] {
            *field = follow_alias(field, doc);
        }
    }
    found
}

fn objects_in_json(json: &serde_json::Value) -> Vec<Object> {
    let text = |value: &serde_json::Value| value.as_str().unwrap_or_default().to_string();
    let kind = text(&json["kind"]);
    if kind.ends_with("List")
        && let Some(items) = json["items"].as_array()
    {
        return items.iter().flat_map(objects_in_json).collect();
    }
    vec![Object { kind, name: text(&json["metadata"]["name"]), namespace: text(&json["metadata"]["namespace"]) }]
}

/// Which top-level key the lines being read belong to.
#[derive(PartialEq)]
enum Section {
    Metadata,
    Items,
    Other,
}

fn objects_in_block(lines: &[String]) -> Vec<Object> {
    let mut object = Object::default();
    let mut section = Section::Other;
    let mut root_indent = None;
    // Indentation of the keys right under `metadata:`: a `name:` that is deeper belongs to a label or an annotation
    let mut child_indent = None;
    let mut items: Vec<Vec<String>> = Vec::new();
    let mut item_indent = None;

    for line in lines.iter().filter(|l| is_content(l)) {
        let text = line.trim();
        let indent = line.len() - line.trim_start_matches(' ').len();
        let is_item = text == "-" || text.starts_with("- ");

        if indent == *root_indent.get_or_insert(indent) && !is_item {
            section = Section::Other;
            child_indent = None;
            match key_and_value(text) {
                Some(("kind", value)) => object.kind = scalar(value),
                Some(("metadata", value)) if value.trim_start().starts_with('{') => {
                    for (key, value) in flow_pairs(value) {
                        set_metadata(&mut object, &key, scalar(&value));
                    }
                }
                Some(("metadata", _)) => section = Section::Metadata,
                Some(("items", _)) => section = Section::Items,
                _ => {}
            }
        } else if section == Section::Metadata {
            if indent == *child_indent.get_or_insert(indent)
                && let Some((key, value)) = key_and_value(text)
            {
                set_metadata(&mut object, key, scalar(value));
            }
        } else if section == Section::Items {
            if is_item && indent == *item_indent.get_or_insert(indent) {
                items.push(vec![line.replacen('-', " ", 1)]);
            } else if let Some(item) = items.last_mut() {
                item.push(line.clone());
            }
        }
    }

    if object.kind.ends_with("List") && !items.is_empty() {
        return items.iter().flat_map(|item| objects_in_block(item)).collect();
    }
    vec![object]
}

fn set_metadata(object: &mut Object, key: &str, value: String) {
    match key {
        "name" => object.name = value,
        "namespace" => object.namespace = value,
        _ => {}
    }
}

/// `key: value` → its two sides; the key may be quoted. `None` for anything else (`a:b` is one word in YAML).
fn key_and_value(text: &str) -> Option<(&str, &str)> {
    let quote = text.chars().next().filter(|c| matches!(c, '"' | '\''));
    let (key, rest) = match quote {
        Some(quote) => text[1..].split_once(quote)?,
        None => text.split_at(text.find(':')?),
    };
    let value = rest.trim_start().strip_prefix(':')?;
    (value.is_empty() || value.starts_with([' ', '\t'])).then_some((key.trim(), value))
}

/// The value as the cluster gets it: without quotes, comment, tag (`!!str`) or anchor (`&ns`). Null is empty.
fn scalar(raw: &str) -> String {
    let mut value = raw.trim();
    while value.starts_with(['&', '!']) {
        value = value.split_once([' ', '\t']).map_or("", |(_, rest)| rest.trim_start());
    }
    if let Some(quote) = value.chars().next().filter(|c| matches!(c, '"' | '\'')) {
        return value[1..].split(quote).next().unwrap_or_default().to_string();
    }
    let end = if value.starts_with('#') { 0 } else { value.find(" #").or_else(|| value.find("\t#")).unwrap_or(value.len()) };
    match value[..end].trim_end() {
        "~" | "null" | "Null" | "NULL" => String::new(),
        value => value.to_string(),
    }
}

/// `*ns` → what `&ns` stands in front of, in the same document.
fn follow_alias(value: &str, doc: &str) -> String {
    let Some(alias) = value.strip_prefix('*') else { return value.to_string() };
    let anchor = format!("&{} ", alias.trim());
    doc.lines().filter(|l| is_content(l)).find_map(|l| l.split_once(anchor.as_str())).map_or(String::new(), |(_, rest)| scalar(rest))
}

/// The pairs of a one-line `{name: x, labels: {app: x}}`. Nested values stay as they are.
fn flow_pairs(raw: &str) -> Vec<(String, String)> {
    let Some(inner) = raw.trim().strip_prefix('{') else { return Vec::new() };
    let mut parts = vec![String::new()];
    let (mut depth, mut quote) = (0, None);
    for c in inner.chars() {
        match (quote, c) {
            (Some(q), _) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '"' | '\'') => quote = Some(c),
            (None, '{' | '[') => depth += 1,
            (None, '}' | ']') if depth == 0 => break,
            (None, '}' | ']') => depth -= 1,
            (None, ',') if depth == 0 => {
                parts.push(String::new());
                continue;
            }
            _ => {}
        }
        if let Some(part) = parts.last_mut() {
            part.push(c);
        }
    }
    parts.iter().filter_map(|p| key_and_value(p.trim())).map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

/// What `--namespace` and `--app` ask for.
pub(super) struct Wanted<'a> {
    /// Empty: no namespace was named, the manifest decides.
    pub(super) namespace: &'a str,
    pub(super) app: &'a str,
    /// The app that `.env` (or the environment) names. Not the same as `app` when another one was typed.
    pub(super) app_of_env: &'a str,
}

/// Kinds that live outside of any namespace; a `metadata.namespace` on them means nothing.
const WITHOUT_NAMESPACE: &[&str] = &[
    "ClusterRole",
    "ClusterRoleBinding",
    "CustomResourceDefinition",
    "GatewayClass",
    "IngressClass",
    "PersistentVolume",
    "PriorityClass",
    "StorageClass",
];

/// Everything in `<yml>.yml` that is not what was asked for, one line each. Empty: it is safe to send.
pub(super) fn disagreements(yml: &str, objects: &[Object], wanted: &Wanted) -> Vec<String> {
    let mut found = Vec::new();

    for object in objects {
        let namespace = if object.kind == "Namespace" { &object.name } else { &object.namespace };
        let is_elsewhere = !wanted.namespace.is_empty() && !namespace.is_empty() && namespace != wanted.namespace;
        if is_elsewhere && !WITHOUT_NAMESPACE.contains(&object.kind.as_str()) {
            found.push(format!("{}.yml: {} is for the namespace '{}', not '{}'", yml, object.label(), namespace, wanted.namespace));
        }
    }

    let other_app = if wanted.app_of_env.is_empty() || wanted.app_of_env == wanted.app { None } else { Some(wanted.app_of_env) };
    let (mut named_after_app, mut named_after_other) = (0, 0);
    for object in objects {
        match other_app {
            // `demo-api-v2` contains both `demo-api` and `demo-api-v2`: the longer name is the one it is made of
            Some(other)
                if contains_name(&object.name, other) && !(contains_name(&object.name, wanted.app) && wanted.app.len() > other.len()) =>
            {
                named_after_other += 1;
                found.push(format!("{}.yml: {} belongs to the app '{}', not '{}'", yml, object.label(), other, wanted.app));
            }
            _ if contains_name(&object.name, wanted.app) || object.name.is_empty() => named_after_app += 1,
            _ => {}
        }
    }

    // A volume often has a name of its own (KYML_PV_NAME). That one comes from .env, so it is fine for the app of .env only.
    let has_own_name = matches!(yml, "pv" | "pvc") && other_app.is_none();
    if named_after_app + named_after_other == 0 && !objects.is_empty() && !has_own_name {
        let labels: Vec<String> = objects.iter().map(Object::label).collect();
        found.push(format!("{}.yml: nothing in it is named after the app '{}', it has {}", yml, wanted.app, labels.join(", ")));
    }
    found
}

/// Whether `name` is `app` or contains it as whole words: `demo-api-grpc` contains `demo-api`, `demo-apis` does not.
fn contains_name(name: &str, app: &str) -> bool {
    let is_edge = |c: Option<char>| c.is_none_or(|c| matches!(c, '-' | '.'));
    !app.is_empty()
        && name.match_indices(app).any(|(at, _)| is_edge(name[..at].chars().next_back()) && is_edge(name[at + app.len()..].chars().next()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(kind: &str, name: &str, namespace: &str) -> Object {
        Object { kind: kind.to_string(), name: name.to_string(), namespace: namespace.to_string() }
    }

    #[test]
    fn test_objects_of_ordinary_manifests() {
        let text = "\u{feff}# a comment\n---\nkind: Service\napiVersion: v1\nmetadata:\n  name: demo-api\n  namespace: prod\n  labels:\n    name: not-this\n    namespace: nor-this\nspec:\n  name: nor-this\n--- # second\r\napiVersion: apps/v1\r\nkind: \"Deployment\" # quoted\r\nmetadata:\r\n    annotations:\r\n        note: |\r\n            name: nor-this\r\n    namespace: 'prod'   # why\r\n    name: demo-api-grpc\r\n---\n# nothing here\n---\n";
        assert_eq!(objects(text), [object("Service", "demo-api", "prod"), object("Deployment", "demo-api-grpc", "prod")]);
        assert_eq!(objects("kind: Secret\nmetadata:\n  name: x\n  namespace:\nstringData:\n  kind: y\n"), [object("Secret", "x", "")]);
        assert_eq!(objects("\n# only comments\n"), []);
    }

    #[test]
    fn test_objects_in_other_notations() {
        let json = r#"{"kind":"List","items":[{"kind":"Service","metadata":{"name":"a","namespace":"prod"}},{"kind":"Pod","metadata":{"name":"b"}}]}"#;
        assert_eq!(objects(json), [object("Service", "a", "prod"), object("Pod", "b", "")]);

        let list = "kind: List\nitems:\n- kind: Service\n  metadata:\n    name: a\n    namespace: prod\n  spec:\n    ports:\n    - name: http\n- metadata: {\"name\": \"b\", labels: {name: x, y: [1, 2]}, namespace: rc}\n  kind: Pod\nmetadata: {}\n";
        assert_eq!(objects(list), [object("Service", "a", "prod"), object("Pod", "b", "rc")]);
        let indented = "kind: ServiceList\nitems:\n  - kind: Service\n    metadata:\n      name: a\n  -\n    kind: Service\n    metadata:\n      name: b\n";
        assert_eq!(objects(indented), [object("Service", "a", ""), object("Service", "b", "")]);

        let anchors =
            "kind: Pod\nmetadata:\n  name: &app demo-api\n  namespace: *ns\n  labels:\n    app: *app\nspec:\n  x: &ns !!str 'prod'\n";
        assert_eq!(objects(anchors), [object("Pod", "demo-api", "prod")]);

        // Not readable: an unknown object, so that nobody takes the manifest for empty
        assert_eq!(objects("{kind: Pod}"), [Object::default()]);
        assert_eq!(objects("kind: Pod\nmetadata: *shared\n")[0].label(), "Pod/?");
    }

    fn check(yml: &str, objects: &[Object], namespace: &str, app: &str, app_of_env: &str) -> Vec<String> {
        disagreements(yml, objects, &Wanted { namespace, app, app_of_env })
    }

    #[test]
    fn test_namespace_must_be_the_typed_one() {
        let dep = [object("Deployment", "demo-api", "prod")];
        assert_eq!(check("dep", &dep, "prod", "demo-api", "demo-api"), Vec::<String>::new());
        assert_eq!(
            check("dep", &dep, "rc", "demo-api", "demo-api"),
            ["dep.yml: Deployment/demo-api is for the namespace 'prod', not 'rc'"]
        );
        assert!(check("dep", &dep, "", "demo-api", "demo-api").is_empty(), "no namespace was named");
        assert!(check("dep", &[object("Deployment", "demo-api", "")], "rc", "demo-api", "demo-api").is_empty(), "kubectl gets -n rc");

        assert!(check("pv", &[object("PersistentVolume", "disk", "x")], "rc", "demo-api", "demo-api").is_empty());
        // Deleting the wrong one of these takes everything in it along
        assert_eq!(check("dep", &[object("Namespace", "prod", ""), dep[0].clone()], "prod", "demo-api", "").len(), 0);
        assert_eq!(check("dep", &[object("Namespace", "prod", "")], "rc", "prod", "").len(), 1);
    }

    #[test]
    fn test_objects_must_belong_to_the_typed_app() {
        let named = |name: &str| [object("Deployment", name, "")];
        // (object, typed app, app of .env) => accepted
        for (name, app, app_of_env, accepted) in [
            ("demo-api", "demo-api", "demo-api", true),
            ("demo-api-grpc", "demo-api", "demo-api", true),
            ("cm-demo-api", "demo-api", "", true),
            ("billing", "demo-api", "demo-api", false),
            ("demo-apis", "demo-api", "demo-api", false),
            ("demo-api", "other-api", "demo-api", false),
            ("other-api", "other-api", "demo-api", true),
            ("demo-api-v2", "demo-api-v2", "demo-api", true),
            ("demo-api", "demo-api-v2", "demo-api", false),
            ("demo-api-v2", "demo-api", "demo-api-v2", false),
            ("demo-api", "api", "demo-api", false),
            ("", "demo-api", "demo-api", true),
        ] {
            let found = check("dep", &named(name), "", app, app_of_env);
            assert_eq!(found.is_empty(), accepted, "{} for --app {} with {} in .env: {:?}", name, app, app_of_env, found);
            assert!(found.len() <= 1, "one problem, one line: {:?}", found);
        }

        // One object named after the app is enough, unless another one belongs to the app of .env
        let two = [object("Service", "other-api", ""), object("Service", "shared", "")];
        assert!(check("svc", &two, "", "other-api", "demo-api").is_empty());
        let mixed = [object("Service", "other-api", ""), object("Service", "demo-api-grpc", "")];
        assert_eq!(
            check("svc", &mixed, "", "other-api", "demo-api"),
            ["svc.yml: Service/demo-api-grpc belongs to the app 'demo-api', not 'other-api'"]
        );
    }

    #[test]
    fn test_a_volume_may_have_its_own_name() {
        let disk = [object("PersistentVolumeClaim", "shared-disk", "")];
        assert!(check("pvc", &disk, "", "demo-api", "demo-api").is_empty());
        assert_eq!(check("pvc", &disk, "", "other-api", "demo-api").len(), 1, "the name comes from .env, so from the other app");
        assert_eq!(check("cm", &disk, "", "demo-api", "demo-api").len(), 1);
    }
}

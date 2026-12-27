/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (andypangaribuan@treasury.id)
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! What `$NAME` stands for in a manifest: `.env`, then `KYML_*` of the environment, then `--namespace` / `--app` as typed.
//! Read once per run, so that every manifest, every check and the kubectl calls agree.

use super::{help, secret_crypto};
use std::{collections::HashMap, io::ErrorKind, path::Path};

pub(super) const KEY_NAMESPACE: &str = "KYML_NAMESPACE";
pub(super) const KEY_APP: &str = "KYML_APP_NAME";
const KEY_CM_DATA: &str = "KYML_CM_DATA";
const KEY_SECRET_DATA: &str = "KYML_SECRET_DATA";

/// Text for `KYML_CM_DATA` / `KYML_SECRET_DATA`, and where it came from (for messages and the password question).
struct Data {
    source: String,
    text: String,
}

pub(super) struct Values {
    /// Everything: `.env`, the environment, what was typed.
    all: HashMap<String, String>,
    /// The same without `.env`. A second pass with it fills in `$KYML_*` inside values that came from `.env`.
    outside_env_file: HashMap<String, String>,
    cm: Option<Result<Data, String>>,
    secret: Option<Result<Data, String>>,
    /// The secret data as it goes into a manifest. Kept, so that the password is asked once per run.
    opened_secret: Option<String>,
}

impl Values {
    pub(super) fn load(working_dir: &str) -> Result<Self, String> {
        let mut environment = HashMap::new();
        // Not `vars()`: that ends the program when any variable, also one of somebody else, is not UTF-8
        for (key, value) in std::env::vars_os() {
            let Some(key) = key.to_str().filter(|key| key.starts_with("KYML_")) else { continue };
            let value = value.into_string().map_err(|_| format!("the value of {} in the environment is not UTF-8 text", key))?;
            environment.insert(key.to_string(), value);
        }
        let mut values = Self::new(read_env_file(working_dir)?, environment);

        if values.cm.is_none() {
            values.cm = read_data_file(working_dir, ".cm.yml").map(|r| r.map(|d| Data { text: format_kyml_data(&d.text), ..d }));
        }
        if values.secret.is_none() {
            values.secret = read_data_file(working_dir, ".secret.yml");
        }
        Ok(values)
    }

    fn new(env_file: HashMap<String, String>, environment: HashMap<String, String>) -> Self {
        let mut all = env_file;
        all.extend(environment.clone());

        let given = |key: &str| all.get(key).map(|text| Ok(Data { source: key.to_string(), text: text.clone() }));
        let (cm, secret) = (given(KEY_CM_DATA), given(KEY_SECRET_DATA));
        Self { all, outside_env_file: environment, cm, secret, opened_secret: None }
    }

    pub(super) fn get(&self, key: &str) -> Option<&String> {
        self.all.get(key)
    }

    /// The value behind an option that takes either a value or the name of a `KYML_` variable. `None`: no such variable, or
    /// it is empty.
    pub(super) fn look_up<'a>(&'a self, typed: &'a str) -> Option<&'a str> {
        if !typed.starts_with("KYML_") {
            return Some(typed);
        }
        self.all.get(typed).map(|v| v.trim()).filter(|v| !v.is_empty())
    }

    /// The value of `--namespace` / `--app`; the last one typed counts. Empty: the option was not given.
    pub(super) fn typed(&self, option: &str, given: &[String]) -> Result<String, String> {
        let Some(last) = given.last() else { return Ok(String::new()) };
        match self.look_up(last) {
            Some(value) => Ok(value.to_string()),
            None => Err(format!("{} {}: this variable is not set in .env or in the environment", option, last)),
        }
    }

    /// Makes the manifests follow what was typed, exactly as if `key` were set to it in the environment. Without this,
    /// `--namespace rc apply dep` renders the namespace of `.env` and applies to that one. Every `KYML_` variable that an
    /// earlier occurrence of the option named is set as well. Returns the value that was replaced.
    pub(super) fn follow_typed(&mut self, key: &str, given: &[String], value: &str) -> Option<String> {
        if value.is_empty() {
            return None;
        }
        let before = self.all.get(key).cloned();
        for name in std::iter::once(key).chain(given.iter().map(String::as_str).filter(|g| g.starts_with("KYML_"))) {
            // The second pass must not change when nothing was replaced
            if self.all.get(name).is_none_or(|v| v != value) {
                self.all.insert(name.to_string(), value.to_string());
                self.outside_env_file.insert(name.to_string(), value.to_string());
            }
        }
        before.filter(|b| b != value && !b.is_empty())
    }

    /// Fills in a manifest: the `{$NAME, ...}` directives, then `$NAME` / `${NAME}`.
    pub(super) fn render(&mut self, yml_name: &str, text: &str) -> Result<String, String> {
        let text = help::process_block_directives(text, &mut |key| self.value(key, false))?;
        let text = help::replace_env_vars_in_text(&text, &mut |key| self.value(key, false))?;
        let mut text = help::replace_env_vars_in_text(&text, &mut |key| self.value(key, true))?;
        // The content of .cm.yml and .secret.yml may use variables of its own
        if yml_name == "cm" || yml_name == "secret" {
            text = help::replace_env_vars_in_text(&text, &mut |key| self.value(key, false))?;
        }
        Ok(text)
    }

    fn value(&mut self, key: &str, without_env_file: bool) -> Result<Option<String>, String> {
        match key {
            KEY_CM_DATA => self.cm_data(),
            KEY_SECRET_DATA => self.secret_data(),
            _ if without_env_file => Ok(self.outside_env_file.get(key).cloned()),
            _ => Ok(self.all.get(key).cloned()),
        }
    }

    fn cm_data(&self) -> Result<Option<String>, String> {
        let cm = match &self.cm {
            None => return Ok(None),
            Some(Err(e)) => return Err(e.clone()),
            Some(Ok(data)) => data,
        };
        if secret_crypto::has_encrypted_header(&cm.text) {
            return Err(format!("'{}' is encrypted, sq only decrypts .secret.yml: decrypt it first, or move it there", cm.source));
        }
        Ok(Some(cm.text.clone()))
    }

    fn secret_data(&mut self) -> Result<Option<String>, String> {
        if self.opened_secret.is_none() {
            let data = match &self.secret {
                None => return Ok(None),
                Some(Err(e)) => return Err(e.clone()),
                Some(Ok(data)) => data,
            };
            let text = secret_crypto::open_text(&data.text, &data.source)?;
            if has_no_value(&text) {
                return Err(format!(
                    "'{}' holds no value at all, the Secret would become empty: restore it, for example from git (or write {{}} in it when an empty Secret is what you want)",
                    data.source
                ));
            }
            self.opened_secret = Some(format_kyml_data(&text));
        }
        Ok(self.opened_secret.clone())
    }
}

/// Only blank lines, comments and document markers: YAML reads that as "nothing", and kubectl would empty the Secret.
fn has_no_value(text: &str) -> bool {
    text.trim_start_matches('\u{feff}').lines().map(str::trim).all(|l| l.is_empty() || l.starts_with('#') || l == "---")
}

/// `.cm.yml` / `.secret.yml`, or the same name with `.yaml`. `None`: neither is there. A file that is there but cannot be read
/// is an error for the manifest that needs it, not the same as no file.
fn read_data_file(dir: &str, name: &str) -> Option<Result<Data, String>> {
    for source in [name.to_string(), name.replace(".yml", ".yaml")] {
        match std::fs::read_to_string(Path::new(dir).join(&source)) {
            Ok(text) => return Some(Ok(Data { source, text })),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Some(Err(format!("cannot read '{}': {}", source, e))),
        }
    }
    None
}

/// The values of `.env`. Only a missing file is no file: with one that cannot be read, the defaults of the manifests would
/// go to the cluster in place of its values. A folder with this name is a Python environment.
fn read_env_file(dir: &str) -> Result<HashMap<String, String>, String> {
    match std::fs::read(Path::new(dir).join(".env")) {
        Ok(content) => parse_env_file(&content),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::IsADirectory) => Ok(HashMap::new()),
        Err(e) => Err(format!("cannot read .env: {}", e)),
    }
}

/// `NAME=value` lines, also with `export` in front as for a shell.
fn parse_env_file(content: &[u8]) -> Result<HashMap<String, String>, String> {
    let mut map = HashMap::new();
    let content = content.strip_prefix(b"\xef\xbb\xbf").unwrap_or(content);
    for (i, line) in content.split(|b| *b == b'\n').enumerate() {
        let line = line.trim_ascii();
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        let line = std::str::from_utf8(line).map_err(|_| format!("cannot read .env: line {} is not UTF-8 text", i + 1))?;
        let Some((name, value)) = line.split_once('=') else { continue };
        let name = name.trim();
        let name = name.strip_prefix("export").filter(|rest| rest.starts_with(char::is_whitespace)).map_or(name, str::trim_start);
        if !name.is_empty() {
            map.insert(name.to_string(), help::unquote_env_value(value));
        }
    }
    Ok(map)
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

#[cfg(test)]
mod tests {
    use super::*;

    const ENV_FILE: &str =
        "KYML_NAMESPACE=prod\nKYML_APP_NAME='demo-api'\n# comment\n\nKYML_HOST=$KYML_APP_NAME.example.test\nPLAIN = \"x y\"\n";

    fn from_file(env_file: &str) -> Values {
        Values::new(parse_env_file(env_file.as_bytes()).unwrap(), HashMap::new())
    }

    fn values(environment: &[(&str, &str)]) -> Values {
        let environment = environment.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        Values::new(parse_env_file(ENV_FILE.as_bytes()).unwrap(), environment)
    }

    fn list(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    fn with_secret(text: &str) -> Values {
        let mut values = values(&[]);
        values.secret = Some(Ok(Data { source: ".secret.yml".to_string(), text: text.to_string() }));
        values
    }

    #[test]
    fn test_env_file_is_read_completely_or_not_at_all() {
        let read = |text: &[u8]| parse_env_file(text).map(|map| std::collections::BTreeMap::from_iter(map).into_iter().collect::<Vec<_>>());
        let pair = |name: &str, value: &str| (name.to_string(), value.to_string());
        let text = b"\xef\xbb\xbfKYML_A=1\r\n# caf\xe9\nexport KYML_B = 'two'\nexport\tKYML_C=\"x=y\"\nexported=3\nno value\n=4\n";
        assert_eq!(read(text).unwrap(), [pair("KYML_A", "1"), pair("KYML_B", "two"), pair("KYML_C", "x=y"), pair("exported", "3")]);
        assert_eq!(read(b"KYML_A=1\nKYML_B=caf\xe9\n").unwrap_err(), "cannot read .env: line 2 is not UTF-8 text");
        assert_eq!(read(b"").unwrap(), []);
    }

    #[test]
    fn test_what_was_typed_wins_over_the_environment_and_env_file() {
        let template = "name: $KYML_APP_NAME\nnamespace: ${KYML_NAMESPACE}\nns: {$KYML_NAMESPACE}\n";

        let mut from_file = values(&[]);
        assert_eq!(from_file.render("dep", template).unwrap(), "name: demo-api\nnamespace: prod\nns: prod\n");
        let mut from_environment = values(&[("KYML_NAMESPACE", "staging")]);
        assert_eq!(from_environment.render("dep", template).unwrap(), "name: demo-api\nnamespace: staging\nns: staging\n");

        // A wrapper script gives its own settings first, then what the user typed
        let given = list(&["KYML_NAMESPACE", "rc"]);
        for mut values in [from_file, from_environment] {
            let typed = values.typed("--namespace", &given).unwrap();
            assert_eq!(typed, "rc");
            assert!(values.follow_typed(KEY_NAMESPACE, &given, &typed).is_some());
            assert_eq!(values.render("dep", template).unwrap(), "name: demo-api\nnamespace: rc\nns: rc\n");
        }
    }

    #[test]
    fn test_the_variable_of_the_wrapper_follows_too() {
        let mut values = from_file("KYML_NS=prod\n");
        let given = list(&["KYML_NS", "rc"]);
        assert_eq!(values.follow_typed(KEY_NAMESPACE, &given, "rc"), None, "KYML_NAMESPACE was not set before");
        assert_eq!(values.render("dep", "a: $KYML_NS\nb: $KYML_NAMESPACE\n").unwrap(), "a: rc\nb: rc\n");
    }

    #[test]
    fn test_nothing_changes_when_the_typed_value_is_the_one_of_env_file() {
        let template = "name: $KYML_APP_NAME\nhost: $KYML_HOST\n";
        let mut untouched = values(&[]);
        let mut same = values(&[]);
        let given = list(&["KYML_APP_NAME"]);
        let typed = same.typed("--app", &given).unwrap();
        assert_eq!((typed.as_str(), same.follow_typed(KEY_APP, &given, &typed)), ("demo-api", None));
        assert_eq!(same.render("dep", template), untouched.render("dep", template));

        // A variable inside a value of .env follows the typed name, as it follows the environment
        let mut other = values(&[]);
        assert_eq!(other.follow_typed(KEY_APP, &list(&["other-api"]), "other-api").as_deref(), Some("demo-api"));
        assert_eq!(other.render("dep", template).unwrap(), "name: other-api\nhost: other-api.example.test\n");
        let mut environment = values(&[("KYML_APP_NAME", "other-api")]);
        assert_eq!(environment.render("dep", template), other.render("dep", template));
    }

    #[test]
    fn test_a_variable_that_is_not_set_is_an_error() {
        let values = values(&[("KYML_EMPTY", " ")]);
        for name in ["KYML_TYPO", "KYML_EMPTY"] {
            let error = values.typed("--namespace", &list(&[name])).unwrap_err();
            assert!(error.contains(&format!("--namespace {}", name)), "{}", error);
        }
        assert_eq!(values.typed("--namespace", &[]).as_deref(), Ok(""));
        assert_eq!(values.typed("--namespace", &list(&["KYML_TYPO", "rc"])).as_deref(), Ok("rc"));
    }

    #[test]
    fn test_secret_data_is_never_silently_empty() {
        let template = "stringData: $KYML_SECRET_DATA\n";
        assert_eq!(with_secret("DB: x\nAPI: y\n").render("secret", template).unwrap(), "stringData: \n  DB: x\n  API: y\n\n");
        assert_eq!(with_secret("{}\n").render("secret", template).unwrap(), "stringData: \n  {}\n\n", "empty on purpose");

        for (content, message) in [
            ("", "holds no value"),
            ("\n# TODO\n---\n", "holds no value"),
            ("# SQUIRREL:ENCRYPTED:v1:AAAA:BBBB:CC", "damaged"),
            ("# SQUIRREL:ENCRYPTED:v1:AAAA:BBBB:CC\nEXTRA: x\n", "damaged"),
        ] {
            for template in [template, "stringData: ${KYML_SECRET_DATA}\n", "stringData: {$KYML_SECRET_DATA}\n"] {
                let error = with_secret(content).render("secret", template).unwrap_err();
                assert!(error.contains(message) && error.contains(".secret.yml"), "{:?} in {:?}: {}", content, template, error);
            }
        }

        // The other manifests do not use it: a damaged secret does not stand in their way
        assert!(with_secret("").render("dep", "name: $KYML_APP_NAME\n").is_ok());
    }

    #[test]
    fn test_secret_data_in_a_directive_is_the_same_as_in_a_variable() {
        // `{$NAME}` used to put the raw file there: an encrypted one became a comment, a plain one lost its indentation
        let mut values = with_secret("DB: x\nAPI: y\n");
        assert_eq!(values.render("secret", "stringData: {$KYML_SECRET_DATA}\n").unwrap(), "stringData: \n  DB: x\n  API: y\n\n");

        let mut none = from_file("");
        assert!(none.render("secret", "stringData: {$KYML_SECRET_DATA}\n").unwrap_err().contains("KYML_SECRET_DATA"));
        assert_eq!(none.render("secret", "a: 1\nstringData: {$KYML_SECRET_DATA, DELETE_LINE}\n").unwrap(), "a: 1\n");
    }

    #[test]
    fn test_an_encrypted_config_map_is_an_error() {
        let mut values = values(&[("KYML_CM_DATA", "# SQUIRREL:ENCRYPTED:v1:AAAA:BBBB:CCCC")]);
        assert!(values.render("cm", "data: $KYML_CM_DATA\n").unwrap_err().contains("encrypted"));
        assert!(values.render("dep", "name: $KYML_APP_NAME\n").is_ok());
    }
}

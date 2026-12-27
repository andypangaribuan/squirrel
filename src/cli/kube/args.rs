/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (andypangaribuan@treasury.id)
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! What was typed after `sq kube action` / `sq kube pods`. Everything is judged here, before kubectl or docker is called:
//! an argument is either used or named in an error. One that is skipped without a word can hit the wrong cluster or
//! namespace: `pods scale 0 -n rc` used to stop the pods of the namespace in `.env`.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Opt {
    Verbose,
    Yes,
    HideAppDatetime,
    App,
    Yml,
    Namespace,
    YmlTemplate,
    YmlVersion,
    LogExclude,
    Container,
    ClusterName,
    Context,
    KubeconfigPath,
    Watch,
}

struct Spec {
    opt: Opt,
    long: &'static str,
    short: &'static str,
    has_value: bool,
}

const SPECS: &[Spec] = &[
    Spec { opt: Opt::Verbose, long: "--verbose", short: "", has_value: false },
    Spec { opt: Opt::Yes, long: "--yes", short: "-y", has_value: false },
    Spec { opt: Opt::HideAppDatetime, long: "--hide-app-datetime", short: "", has_value: false },
    Spec { opt: Opt::App, long: "--app", short: "", has_value: true },
    Spec { opt: Opt::Yml, long: "--yml", short: "", has_value: true },
    Spec { opt: Opt::Namespace, long: "--namespace", short: "-n", has_value: true },
    Spec { opt: Opt::YmlTemplate, long: "--yml-template", short: "", has_value: true },
    Spec { opt: Opt::YmlVersion, long: "--yml-version", short: "", has_value: true },
    Spec { opt: Opt::LogExclude, long: "--log-exclude", short: "", has_value: true },
    Spec { opt: Opt::Container, long: "--cloud-sdk-container", short: "", has_value: true },
    Spec { opt: Opt::ClusterName, long: "--cluster-name", short: "", has_value: true },
    Spec { opt: Opt::Context, long: "--context", short: "", has_value: true },
    Spec { opt: Opt::KubeconfigPath, long: "--kubeconfig-path", short: "", has_value: true },
    Spec { opt: Opt::Watch, long: "--watch", short: "-w", has_value: false },
];

/// The options `sq kube action` takes before or after its command.
const ACTION_OPTIONS: &[Opt] = &[
    Opt::Verbose,
    Opt::Yes,
    Opt::HideAppDatetime,
    Opt::App,
    Opt::Yml,
    Opt::Namespace,
    Opt::YmlTemplate,
    Opt::YmlVersion,
    Opt::LogExclude,
    Opt::Container,
    Opt::ClusterName,
    Opt::Context,
    Opt::KubeconfigPath,
];

const PODS_OPTIONS: &[Opt] = &[Opt::Namespace, Opt::Watch, Opt::Container, Opt::Context, Opt::KubeconfigPath];

/// An option that was found: what it is, how it was spelled, its value (empty for a switch).
struct Found {
    opt: Opt,
    name: &'static str,
    value: String,
}

/// `-n rc`, `-nrc`, `-n=rc`, `--namespace rc`, `--namespace=rc`: the spellings kubectl takes. The second value is the part
/// that is glued to the name.
fn match_name<'a>(spec: &Spec, arg: &'a str) -> Option<(&'static str, Option<&'a str>)> {
    if arg == spec.long {
        return Some((spec.long, None));
    }
    if let Some(value) = arg.strip_prefix(spec.long).and_then(|rest| rest.strip_prefix('=')) {
        return Some((spec.long, Some(value)));
    }
    if spec.short.is_empty() {
        return None;
    }
    if arg == spec.short {
        return Some((spec.short, None));
    }
    if spec.has_value
        && let Some(rest) = arg.strip_prefix(spec.short)
    {
        return Some((spec.short, Some(rest.strip_prefix('=').unwrap_or(rest))));
    }
    None
}

/// Reads one of the `known` options at `args[*i]` and moves past it. `None`: something else is there, `i` has not moved.
fn take_option(args: &[String], i: &mut usize, known: &[Opt]) -> Result<Option<Found>, String> {
    let arg = args[*i].as_str();
    for spec in SPECS.iter().filter(|s| known.contains(&s.opt)) {
        let Some((name, glued)) = match_name(spec, arg) else { continue };
        if !spec.has_value {
            if glued.is_some() {
                return Err(format!("{} takes no value: '{}'", name, arg));
            }
            *i += 1;
            return Ok(Some(Found { opt: spec.opt, name, value: String::new() }));
        }

        let value = match glued {
            Some(v) => v.to_string(),
            None => {
                *i += 1;
                // A pattern may start with a dash. For anything else that is the next option: the value was forgotten.
                match args.get(*i).filter(|v| spec.opt == Opt::LogExclude || !v.starts_with('-')) {
                    Some(v) => v.clone(),
                    None => return Err(format!("{} needs a value", name)),
                }
            }
        };
        // Empty is how a script passes an unset variable. That is fine for settings with a default, but not for the ones
        // that say what the command works on: without them it would silently work on something else.
        if value.is_empty() && matches!(spec.opt, Opt::Namespace | Opt::App | Opt::Yml | Opt::Context) {
            return Err(format!("{} needs a value, got an empty one", name));
        }
        *i += 1;
        return Ok(Some(Found { opt: spec.opt, name, value }));
    }
    Ok(None)
}

fn split_csv(value: &str) -> Vec<String> {
    value.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
}

/// True when `-h` / `--help` is anywhere: then nothing runs, whatever else was typed.
pub(super) fn wants_help(args: &[String]) -> bool {
    args.iter().any(|a| a == "--help" || a == "-h")
}

/// The command of `sq kube action`, with its own arguments.
#[derive(Debug, Clone, Default, PartialEq)]
pub(super) enum Action {
    /// No command: list them.
    #[default]
    Overview,
    Apply(Vec<String>),
    Yml(Vec<String>),
    Diff(Vec<String>),
    Delete(Vec<String>),
    Conf,
    Secret,
    ToggleSecretFile,
    Pods(PodsAction),
}

#[derive(Debug, Clone, PartialEq)]
pub(super) enum PodsAction {
    /// No pods command: list them.
    Overview,
    Ls,
    Watch,
    Rollout,
    Delete(Option<String>),
    Exec(Option<String>),
    Scale(u32),
    Logs(Option<String>),
    Events {
        watch: bool,
    },
}

/// `sq kube action` as typed. For an option given more than once the last one counts: a wrapper script puts its own
/// settings first and hands over what the user typed after them.
#[derive(Debug, Default, PartialEq)]
pub(super) struct ActionArgs {
    pub(super) action: Action,
    pub(super) verbose: bool,
    pub(super) yes: bool,
    pub(super) hide_app_datetime: bool,
    /// Every value given, in order. The earlier ones matter too: `--app KYML_APP_NAME --app x` tells that `KYML_APP_NAME` is
    /// where the manifests take the name from.
    pub(super) app: Vec<String>,
    pub(super) namespace: Vec<String>,
    pub(super) ymls: Vec<String>,
    pub(super) yml_templates: Vec<String>,
    pub(super) yml_version: String,
    pub(super) log_excludes: Vec<String>,
    pub(super) container: String,
    pub(super) cluster_name: Option<String>,
    pub(super) context: String,
    pub(super) kubeconfig_path: String,
}

pub(super) fn parse_action_args(args: &[String]) -> Result<ActionArgs, String> {
    let mut parsed = ActionArgs::default();
    let mut words: Vec<String> = Vec::new();
    let mut after_command: Vec<(Opt, &'static str)> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let Some(found) = take_option(args, &mut i, ACTION_OPTIONS)? else {
            if words.is_empty() && args[i].starts_with('-') {
                return Err(format!("unknown option: '{}'", args[i]));
            }
            words.push(args[i].clone());
            i += 1;
            continue;
        };
        if !words.is_empty() {
            after_command.push((found.opt, found.name));
        }
        match found.opt {
            Opt::Verbose => parsed.verbose = true,
            Opt::Yes => parsed.yes = true,
            Opt::HideAppDatetime => parsed.hide_app_datetime = true,
            Opt::App => parsed.app.push(found.value),
            Opt::Namespace => parsed.namespace.push(found.value),
            Opt::Yml => parsed.ymls = split_csv(&found.value),
            Opt::YmlTemplate => parsed.yml_templates = split_csv(&found.value),
            Opt::YmlVersion => parsed.yml_version = found.value,
            Opt::LogExclude => parsed.log_excludes.push(found.value),
            Opt::Container => parsed.container = found.value,
            Opt::ClusterName => parsed.cluster_name = Some(found.value),
            Opt::Context => parsed.context = found.value,
            Opt::KubeconfigPath => parsed.kubeconfig_path = found.value,
            Opt::Watch => {}
        }
    }

    parsed.action = parse_command(&words, &parsed.ymls)?;
    if parsed.action == Action::Overview {
        return Ok(parsed);
    }
    for (opt, name) in after_command {
        if !uses(&parsed.action, opt) {
            let command = command_name(&words);
            return Err(format!("'{}' does not use {}: a setting shared by all commands goes before the command", command, name));
        }
    }
    if parsed.app.is_empty() {
        return Err("--app is missing".to_string());
    }
    if parsed.ymls.is_empty() {
        return Err("--yml is missing".to_string());
    }
    Ok(parsed)
}

/// `pods scale` for `pods scale 0`, `apply` for `apply dep svc`: how messages name the command.
fn command_name(words: &[String]) -> String {
    match words {
        [group, action, ..] if group == "pods" || action == "-x" || action == "--secret-x" => format!("{} {}", group, action),
        [command, ..] => command.clone(),
        [] => String::new(),
    }
}

/// Whether an option means something to this command. Asked only for options typed after the command: those are meant for
/// it. The ones in front are the settings of a project, the same for every command.
fn uses(action: &Action, opt: Opt) -> bool {
    match opt {
        Opt::App | Opt::Yml | Opt::Yes => true,
        Opt::Namespace | Opt::Container | Opt::ClusterName | Opt::Context | Opt::KubeconfigPath => *action != Action::ToggleSecretFile,
        Opt::YmlTemplate | Opt::YmlVersion => {
            matches!(action, Action::Apply(_) | Action::Yml(_) | Action::Diff(_) | Action::Delete(_))
        }
        Opt::LogExclude | Opt::HideAppDatetime => matches!(action, Action::Pods(PodsAction::Logs(_))),
        Opt::Verbose | Opt::Watch => false,
    }
}

fn parse_command(words: &[String], ymls: &[String]) -> Result<Action, String> {
    let Some((command, rest)) = words.split_first() else { return Ok(Action::Overview) };
    match command.as_str() {
        "apply" => Ok(Action::Apply(parse_targets(command, rest, ymls)?)),
        "yml" => Ok(Action::Yml(parse_targets(command, rest, ymls)?)),
        "diff" => Ok(Action::Diff(parse_targets(command, rest, ymls)?)),
        "delete" => Ok(Action::Delete(parse_targets(command, rest, ymls)?)),
        "conf" => nothing_more(rest, "conf").map(|_| Action::Conf),
        "secret" => match rest.iter().find(|w| *w != "-x" && *w != "--secret-x") {
            Some(word) => Err(not_understood(word, "secret [-x]")),
            None if rest.is_empty() => Ok(Action::Secret),
            None => Ok(Action::ToggleSecretFile),
        },
        "pods" => parse_pods(rest).map(Action::Pods),
        unknown => Err(format!("Unknown action command: {}", unknown)),
    }
}

fn parse_targets(command: &str, words: &[String], ymls: &[String]) -> Result<Vec<String>, String> {
    let known = ymls.join(", ");
    let mut targets: Vec<String> = Vec::new();
    for word in words {
        let named = if word == "*" || word == "all" {
            ymls
        } else if let Some(yml) = ymls.iter().find(|y| *y == word) {
            std::slice::from_ref(yml)
        } else if word.starts_with('-') {
            return Err(format!("'{}' does not know the option '{}'", command, word));
        } else {
            return Err(format!("'{}' is not one of the --yml values ({}); 'all' takes every one", word, known));
        };
        for yml in named {
            if !targets.contains(yml) {
                targets.push(yml.clone());
            }
        }
    }
    if targets.is_empty() {
        return Err(format!("'{}' needs to know what: 'all' or some of {}", command, known));
    }
    Ok(targets)
}

fn parse_pods(words: &[String]) -> Result<PodsAction, String> {
    let Some((command, rest)) = words.split_first() else { return Ok(PodsAction::Overview) };
    match command.as_str() {
        "ls" => nothing_more(rest, "pods ls").map(|_| PodsAction::Ls),
        "watch" => nothing_more(rest, "pods watch").map(|_| PodsAction::Watch),
        "rollout" => nothing_more(rest, "pods rollout [-y]").map(|_| PodsAction::Rollout),
        "delete" => at_most_one(rest, "pods delete [pod] [-y]").map(PodsAction::Delete),
        "exec" => at_most_one(rest, "pods exec [pod]").map(PodsAction::Exec),
        "scale" => parse_scale(rest).map(PodsAction::Scale),
        "logs" => parse_logs(rest).map(PodsAction::Logs),
        "events" => match rest.iter().find(|w| *w != "--watch" && *w != "-w") {
            Some(word) => Err(not_understood(word, "pods events [--watch]")),
            None => Ok(PodsAction::Events { watch: !rest.is_empty() }),
        },
        unknown => Err(format!("Unknown pods command: {}", unknown)),
    }
}

fn not_understood(word: &str, usage: &str) -> String {
    format!("'{}' is not understood here, the usage is: {}", word, usage)
}

fn nothing_more(words: &[String], usage: &str) -> Result<(), String> {
    words.first().map_or(Ok(()), |word| Err(not_understood(word, usage)))
}

fn at_most_one(words: &[String], usage: &str) -> Result<Option<String>, String> {
    if let Some(option) = words.iter().find(|w| w.starts_with('-')) {
        return Err(not_understood(option, usage));
    }
    nothing_more(words.get(1..).unwrap_or_default(), usage)?;
    // An empty word is an unset variable of a script: taking the first pod instead would be a guess
    match words.first() {
        Some(word) if word.is_empty() => Err(not_understood(word, usage)),
        word => Ok(word.cloned()),
    }
}

fn parse_scale(words: &[String]) -> Result<u32, String> {
    let usage = "pods scale <number> [-y]";
    let Some((number, rest)) = words.split_first() else { return Err(format!("a number is missing, the usage is: {}", usage)) };
    nothing_more(rest, usage)?;
    // `+1` parses as a number, but whoever types it wants one more pod, not one pod
    if !number.is_empty()
        && number.chars().all(|c| c.is_ascii_digit())
        && let Ok(replicas) = number.parse()
    {
        return Ok(replicas);
    }
    Err(not_understood(number, usage))
}

fn parse_logs(words: &[String]) -> Result<Option<String>, String> {
    let usage = "pods logs [since] [--log-exclude <pattern>] [--hide-app-datetime]";
    let mut since: Option<String> = None;
    let mut i = 0;
    while i < words.len() {
        let word = words[i].as_str();
        let value = if word == "--since" {
            i += 1;
            words.get(i).map(String::as_str).unwrap_or_default()
        } else {
            word.strip_prefix("--since=").unwrap_or(word)
        };
        if value.is_empty() {
            return Err("--since needs a value, for example 30m".to_string());
        }
        if value.starts_with('-') || since.is_some() {
            return Err(not_understood(value, usage));
        }
        since = Some(value.to_string());
        i += 1;
    }
    Ok(since)
}

/// `sq kube pods` as typed.
#[derive(Debug, Default, PartialEq)]
pub(super) struct PodsArgs {
    pub(super) watch: bool,
    pub(super) namespace: String,
    pub(super) container: String,
    pub(super) context: String,
    pub(super) kubeconfig_path: String,
    pub(super) deploy_names: Vec<String>,
}

pub(super) fn parse_pods_args(args: &[String]) -> Result<PodsArgs, String> {
    let mut parsed = PodsArgs::default();
    let mut i = 0;
    while i < args.len() {
        let Some(found) = take_option(args, &mut i, PODS_OPTIONS)? else {
            match args[i].as_str() {
                "watch" => parsed.watch = true,
                option if option.starts_with('-') => return Err(format!("unknown option: {}", option)),
                name => parsed.deploy_names.push(name.to_string()),
            }
            i += 1;
            continue;
        };
        match found.opt {
            Opt::Namespace => parsed.namespace = found.value,
            Opt::Container => parsed.container = found.value,
            Opt::Context => parsed.context = found.value,
            Opt::KubeconfigPath => parsed.kubeconfig_path = found.value,
            _ => parsed.watch = true,
        }
    }
    if parsed.deploy_names.is_empty() {
        return Err("the name of a deployment is missing".to_string());
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_string).collect()
    }

    /// Like a wrapper script: the project's settings first, then what was typed.
    fn task(typed: &str) -> Result<ActionArgs, String> {
        parse_action_args(&words(&format!(
            "--namespace KYML_NAMESPACE --app KYML_APP_NAME --yml sa,secret,dep --log-exclude /health --hide-app-datetime {}",
            typed
        )))
    }

    #[test]
    fn test_namespace_is_understood_in_every_spelling_and_place() {
        for typed in [
            "-n rc pods scale 0",
            "pods -n rc scale 0",
            "pods scale -n rc 0",
            "pods scale 0 -n rc",
            "pods scale 0 -nrc",
            "pods scale 0 -n=rc",
            "pods scale 0 --namespace rc",
            "pods scale 0 --namespace=rc",
        ] {
            let args = task(typed).unwrap();
            assert_eq!(args.namespace, ["KYML_NAMESPACE", "rc"], "{}", typed);
            assert_eq!(args.action, Action::Pods(PodsAction::Scale(0)), "{}", typed);
        }
        for typed in ["-n rc demo-api", "-nrc demo-api", "-n=rc demo-api", "demo-api --namespace=rc", "demo-api --namespace rc"] {
            let args = parse_pods_args(&words(typed)).unwrap();
            assert_eq!((args.namespace.as_str(), args.deploy_names), ("rc", words("demo-api")), "{}", typed);
        }
    }

    #[test]
    fn test_nothing_typed_is_ignored() {
        // typed after the settings => what the error must name
        for (typed, named) in [
            ("pods ls whatever", "'whatever'"),
            ("pods ls --wide", "'--wide'"),
            ("pods watch 5", "'5'"),
            ("pods rollout now", "'now'"),
            ("pods rollout --dry-run", "'--dry-run'"),
            ("pods delete abcde other-pod", "'other-pod'"),
            ("pods delete --all", "'--all'"),
            ("pods exec abcde ls", "'ls'"),
            ("pods scale", "number"),
            ("pods scale 1 2", "'2'"),
            ("pods scale +1", "'+1'"),
            ("pods scale two", "'two'"),
            ("pods scale 99999999999", "'99999999999'"),
            ("pods scale 0 --dry-run", "'--dry-run'"),
            ("pods logs --tail 5", "'--tail'"),
            ("pods logs 10m 20m", "'20m'"),
            ("pods logs 10m --since 5m", "'5m'"),
            ("pods logs --since", "--since"),
            ("pods logs --since=", "--since"),
            ("pods events watch", "'watch'"),
            ("pods restart", "restart"),
            ("conf nonsense", "'nonsense'"),
            ("secret whatever", "'whatever'"),
            ("secret -x other.yml", "'other.yml'"),
            ("apply", "'apply'"),
            ("apply dep --dry-run", "'--dry-run'"),
            ("apply dep hpa", "'hpa'"),
            ("delete dep.yml", "'dep.yml'"),
            ("destroy", "destroy"),
            ("--dry-run apply dep", "'--dry-run'"),
            ("pods ls -n", "-n"),
            ("pods ls -n -y", "-n"),
            ("pods ls -n=", "-n"),
            ("pods ls --namespace=", "--namespace"),
            ("pods ls --context", "--context"),
            ("pods ls --yes=no", "'--yes=no'"),
        ] {
            let error = task(typed).expect_err(typed);
            assert!(error.contains(named), "{}: {}", typed, error);
        }

        for (typed, named) in [("-x demo-api", "-x"), ("demo-api -y", "-y"), ("demo-api -n", "-n"), ("-n rc", "deployment")] {
            let error = parse_pods_args(&words(typed)).expect_err(typed);
            assert!(error.contains(named), "{}: {}", typed, error);
        }
    }

    #[test]
    fn test_an_empty_word_is_an_error_too() {
        // `pods delete "$POD"` with an unset variable must not fall back to the first pod
        let mut args = words("--app demo-api --yml dep pods delete");
        args.push(String::new());
        assert!(parse_action_args(&args).is_err());
        let args = ["--app", "demo-api", "--yml", "dep", "--namespace", "", "pods", "ls"].map(str::to_string);
        assert!(parse_action_args(&args).unwrap_err().contains("--namespace"));
    }

    #[test]
    fn test_options_after_the_command_must_mean_something_to_it() {
        // In front of the command they are the settings of the project, `task` above gives them to every command
        for typed in ["pods ls", "conf", "apply dep", "secret -x"] {
            assert!(task(typed).is_ok(), "{}", typed);
        }
        for (typed, named) in [
            ("pods ls --log-exclude /x", "--log-exclude"),
            ("pods ls --hide-app-datetime", "--hide-app-datetime"),
            ("apply dep --verbose", "--verbose"),
            ("conf --yml-version v2r", "--yml-version"),
            ("secret -x -n rc", "-n"),
        ] {
            let error = task(typed).expect_err(typed);
            assert!(error.contains(&format!("does not use {}:", named)), "{}: {}", typed, error);
        }
        assert!(task("apply dep --yml-version v2r -n rc -y").is_ok());

        let logs = task("pods logs --log-exclude -debug 5m --hide-app-datetime").unwrap();
        assert_eq!(logs.log_excludes, ["/health", "-debug"]);
        assert_eq!(logs.action, Action::Pods(PodsAction::Logs(Some("5m".to_string()))));
    }

    #[test]
    fn test_commands() {
        let action = |typed: &str| task(typed).unwrap().action;
        assert_eq!(action(""), Action::Overview);
        assert_eq!(action("apply dep sa dep"), Action::Apply(words("dep sa")));
        assert_eq!(action("yml all"), Action::Yml(words("sa secret dep")));
        assert_eq!(action("diff dep *"), Action::Diff(words("dep sa secret")));
        assert_eq!(action("delete dep"), Action::Delete(words("dep")));
        assert_eq!(action("conf"), Action::Conf);
        assert_eq!(action("secret"), Action::Secret);
        assert_eq!(action("secret --secret-x"), Action::ToggleSecretFile);
        assert_eq!(action("pods"), Action::Pods(PodsAction::Overview));
        assert_eq!(action("pods delete"), Action::Pods(PodsAction::Delete(None)));
        assert_eq!(action("pods exec abcde"), Action::Pods(PodsAction::Exec(Some("abcde".to_string()))));
        assert_eq!(action("pods scale 3 -y"), Action::Pods(PodsAction::Scale(3)));
        assert_eq!(action("pods logs"), Action::Pods(PodsAction::Logs(None)));
        assert_eq!(action("pods logs --since=5m"), Action::Pods(PodsAction::Logs(Some("5m".to_string()))));
        assert_eq!(action("pods events -w"), Action::Pods(PodsAction::Events { watch: true }));
        assert_eq!(action("pods events"), Action::Pods(PodsAction::Events { watch: false }));
        assert!(task("pods delete abcde --yes").unwrap().yes);
    }

    #[test]
    fn test_the_last_value_of_a_repeated_option_counts() {
        let args = task("apply job --yml job --app other --context b --context=a --cluster-name x").unwrap();
        assert_eq!(args.action, Action::Apply(words("job")));
        assert_eq!(args.app, ["KYML_APP_NAME", "other"]);
        assert_eq!((args.context.as_str(), args.cluster_name.as_deref()), ("a", Some("x")));
    }

    #[test]
    fn test_what_is_missing_is_named() {
        assert!(parse_action_args(&words("--yml dep pods ls")).unwrap_err().contains("--app"));
        assert!(parse_action_args(&words("--app demo-api pods ls")).unwrap_err().contains("--yml"));
        assert!(wants_help(&words("pods scale 0 --help")));
        assert!(!wants_help(&words("pods scale 0")));
    }
}

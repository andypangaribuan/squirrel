/*
 * End-to-end tests of what keeps `sq kube` away from the wrong cluster, namespace or app.
 *
 * kubectl, stern, docker and watch are small scripts here: they write down how they were called and answer with canned text.
 * No test can reach a real cluster or container: the environment is made up from nothing, HOME and KUBECONFIG are scratch
 * files without any server in them, the scripts come first in PATH, and DOCKER_HOST points nowhere.
 */
#![cfg(unix)]

use std::fs::{self, File};
use std::io::Write;
use std::os::fd::FromRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicU32, Ordering};

const KUBECTL: &str = r#"#!/bin/sh
echo "${WHERE:-host} kubectl $*" >> "$LAB/calls"
case " $* " in
  *" config current-context "*) sed -n 's/^current-context: //p' "$KUBECONFIG" ;;
  *" config view "*) printf '%s' "$FAKE_NAMESPACE" ;;
  *" create --dry-run=client "*)
    cat > /dev/null
    if [ -z "$FAKE_MANIFEST" ]; then FAKE_MANIFEST='{"kind":"Secret","stringData":{"DB_PASS":"made-up-value"}}'; fi
    printf '%s\n' "$FAKE_MANIFEST" ;;
  *" -f - "*)
    cat > "$LAB/stdin"
    cat "$LAB/stdin" >> "$LAB/sent"
    if [ -n "$FAKE_REFUSE" ] && grep -q "$FAKE_REFUSE" "$LAB/stdin"; then
      if grep -q "kind: Secret" "$LAB/stdin"; then
        printf 'Error from server (Invalid): error when applying patch:\n{"stringData":{"DB_PASS":"made-up-value"}}\nto:\n' >&2
        printf 'Resource: "/v1, Resource=secrets", GroupVersionKind: "/v1, Kind=Secret"\nfor: "STDIN": immutable\n' >&2
      else
        echo "Error from server (Forbidden): the made-up server refused" >&2
      fi
      exit 1
    fi
    if [ -n "$FAKE_WARNING" ]; then echo "$FAKE_WARNING" >&2; fi
    echo "object configured" ;;
  *" get secret "*)
    if [ -n "$FAKE_SECRET_ERROR" ]; then echo "$FAKE_SECRET_ERROR" >&2; exit 1; fi
    echo '{"kind":"Secret","data":{"OLD_KEY":"bGl2ZQ=="}}' ;;
  *" --ignore-not-found "*) ;;
  *" get pod "*) printf 'NAME             READY   STATUS    RESTARTS   AGE\ndemo-api-abcde   1/1     Running   0          3d\n' ;;
  *) echo "done" ;;
esac
# Another terminal runs `kubectl config use-context` in between
if [ -n "$FAKE_SWITCH" ]; then echo "current-context: other-cluster" > "$KUBECONFIG"; fi
"#;

const STERN: &str = r#"#!/bin/sh
echo "${WHERE:-host} stern $*" >> "$LAB/calls"
"#;

/// Runs `docker exec ... sdk <command>` right here, and lists the mounts of the test for `docker inspect`.
const DOCKER: &str = r#"#!/bin/sh
if [ "$1" = inspect ]; then printf '%s\n' "$FAKE_MOUNTS"; exit 0; fi
[ "$1" = exec ] || exit 1
shift
WHERE=container
KUBECONFIG="$LAB/container-kubeconfig"
export WHERE KUBECONFIG
while :; do
  case "$1" in
    -i | -it) shift ;;
    -e) export "$2"; shift 2 ;;
    *) break ;;
  esac
done
if [ "$1" != sdk ]; then echo "Error response from daemon: No such container: $1" >&2; exit 1; fi
shift
exec "$@"
"#;

/// Refreshes twice, then ends.
const WATCH: &str = r#"#!/bin/sh
for command; do :; done
sh -c "$command"
sh -c "$command"
"#;

const UNBUFFER: &str = "#!/bin/sh\nexec \"$@\"\n";

/// Like the wrapper script of a project: its settings first, then what the user types.
const PROJECT: &str = "kube action --namespace KYML_NAMESPACE --app KYML_APP_NAME --yml sa,secret,dep,svc";

struct Lab {
    root: PathBuf,
}

/// What one `sq` did.
struct Answer {
    typed: String,
    code: i32,
    out: String,
    err: String,
    /// `host kubectl ...` / `container kubectl ...`, one per call.
    calls: Vec<String>,
    /// Every manifest that went to kubectl.
    sent: String,
}

impl Answer {
    fn assert_refused(&self, because: &str) {
        assert_eq!(self.code, 1, "{}", self);
        assert!(self.err.contains(because), "'{}' is not named: {}", because, self);
        assert!(self.calls.is_empty(), "the cluster must not be contacted: {}", self);
    }

    fn assert_done(&self) {
        assert_eq!(self.code, 0, "{}", self);
        assert!(!self.calls.is_empty(), "kubectl was not called: {}", self);
    }
}

impl std::fmt::Display for Answer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "sq {}\nexit {}\nstdout: {}\nstderr: {}\ncalls: {:#?}", self.typed, self.code, self.out, self.err, self.calls)
    }
}

impl Lab {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let name = format!("sq-kube-{}-{}-{}", label, std::process::id(), COUNTER.fetch_add(1, Ordering::Relaxed));
        let lab = Self { root: std::env::temp_dir().join(name) };
        for dir in ["bin", "home", "work"] {
            fs::create_dir_all(lab.root.join(dir)).unwrap();
        }
        for (name, script) in [("kubectl", KUBECTL), ("stern", STERN), ("docker", DOCKER), ("watch", WATCH), ("unbuffer", UNBUFFER)] {
            let path = lab.root.join("bin").join(name);
            fs::write(&path, script).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            let mut find = Command::new("sh");
            let found = lab.clean(&mut find).args(["-c", &format!("command -v {}", name)]).output().unwrap();
            assert_eq!(Path::new(String::from_utf8_lossy(&found.stdout).trim()), path, "the made-up {} is not the one in use", name);
        }

        lab.write(".env", "KYML_NAMESPACE=prod\nKYML_APP_NAME=demo-api\n");
        lab.write(".secret.yml", "DB_PASS: made-up-value\n");
        for (yml, kind) in [("sa", "ServiceAccount"), ("dep", "Deployment"), ("svc", "Service")] {
            lab.write(&format!("{}.yml", yml), &manifest(kind, "$KYML_APP_NAME", "$KYML_NAMESPACE"));
        }
        lab.write("secret.yml", &format!("{}stringData: $KYML_SECRET_DATA\n", manifest("Secret", "$KYML_APP_NAME", "$KYML_NAMESPACE")));
        lab
    }

    fn write(&self, name: &str, content: &str) {
        fs::write(self.root.join("work").join(name), content).unwrap();
    }

    /// Nothing of the environment of whoever runs the tests goes along.
    fn clean<'a>(&self, command: &'a mut Command) -> &'a mut Command {
        let bin = self.root.join("bin");
        command
            .env_clear()
            .current_dir(self.root.join("work"))
            .env("HOME", self.root.join("home"))
            .env("KUBECONFIG", self.root.join("kubeconfig"))
            .env("SQ_KUBECTL_BIN", bin.join("kubectl"))
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .env("DOCKER_HOST", "unix:///nonexistent/docker.sock")
            .env("LAB", &self.root)
    }

    fn sq(&self, typed: &str, env: &[(&str, &str)], stdin: Stdio) -> Answer {
        for log in ["calls", "sent"] {
            let _ = fs::remove_file(self.root.join(log));
        }
        fs::write(self.root.join("kubeconfig"), "current-context: demo-cluster\n").unwrap();
        fs::write(self.root.join("container-kubeconfig"), "current-context: demo-in-container\n").unwrap();

        let mut command = Command::new(env!("CARGO_BIN_EXE_sq"));
        self.clean(&mut command).envs(env.iter().copied()).args(typed.split_whitespace()).stdin(stdin);
        let done = command.output().unwrap();
        let read = |log: &str| fs::read_to_string(self.root.join(log)).unwrap_or_default();
        Answer {
            typed: typed.to_string(),
            code: done.status.code().unwrap_or(-1),
            out: String::from_utf8_lossy(&done.stdout).to_string(),
            err: String::from_utf8_lossy(&done.stderr).to_string(),
            calls: read("calls").lines().map(str::to_string).collect(),
            sent: read("sent"),
        }
    }

    /// Like a script: nobody is there to answer.
    fn task(&self, typed: &str) -> Answer {
        self.task_with(&[], typed)
    }

    fn task_with(&self, env: &[(&str, &str)], typed: &str) -> Answer {
        self.sq(&format!("{} {}", PROJECT, typed), env, Stdio::null())
    }

    /// Like a user on a terminal who types `answer`.
    fn task_on_terminal(&self, answer: &str, typed: &str) -> Answer {
        let (mut master, mut slave) = (0, 0);
        // SAFETY: openpty only writes the two descriptors, the other arguments may be null.
        let made = unsafe { libc::openpty(&mut master, &mut slave, null_mut(), null_mut(), null_mut()) };
        assert_eq!(made, 0, "no terminal could be made");
        // SAFETY: both were just opened and nothing else owns them.
        let (mut master, slave) = unsafe { (File::from_raw_fd(master), File::from_raw_fd(slave)) };
        master.write_all(answer.as_bytes()).unwrap();
        self.sq(&format!("{} {}", PROJECT, typed), &[], Stdio::from(slave))
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn manifest(kind: &str, name: &str, namespace: &str) -> String {
    format!("apiVersion: v1\nkind: {}\nmetadata:\n  name: {}\n  namespace: {}\n", kind, name, namespace)
}

#[test]
fn test_a_typed_namespace_wins_in_every_spelling_and_place() {
    let lab = Lab::new("namespace");
    for typed in [
        "pods scale 2 -n rc",
        "pods scale 2 -nrc",
        "pods scale 2 -n=rc",
        "pods scale 2 --namespace=rc",
        "pods scale --namespace rc 2",
        "pods -n rc scale 2",
        "-n rc pods scale 2",
    ] {
        let answer = lab.task(typed);
        assert_eq!(
            answer.calls,
            ["host kubectl --context=demo-cluster --request-timeout=15s scale --replicas=2 deploy/demo-api -n rc"],
            "{}",
            answer
        );
    }
    for typed in ["-n rc demo-api", "-nrc demo-api", "demo-api -n=rc", "demo-api --namespace=rc"] {
        let answer = lab.sq(&format!("kube pods {}", typed), &[], Stdio::null());
        answer.assert_done();
        assert!(answer.calls.iter().all(|c| c.contains(" -n rc")), "{}", answer);
    }
}

#[test]
fn test_an_argument_without_a_meaning_stops_the_command() {
    let lab = Lab::new("unknown");
    for (typed, named) in [
        ("pods scale 0 --dry-run -y", "'--dry-run'"),
        ("pods rollout now", "'now'"),
        ("pods delete abcde other-pod -y", "'other-pod'"),
        ("pods logs --tail 5", "'--tail'"),
        ("pods ls --yml-version v2r", "--yml-version"),
        ("conf nonsense", "'nonsense'"),
        ("apply dep --dry-run", "'--dry-run'"),
        ("delete dep hpa -y", "'hpa'"),
        ("apply dep -n", "-n needs a value"),
        ("--namespace KYML_TYPO apply dep", "KYML_TYPO"),
    ] {
        lab.task(typed).assert_refused(named);
    }
    lab.sq("kube pods demo-api --wide", &[], Stdio::null()).assert_refused("--wide");
}

#[test]
fn test_manifests_follow_what_was_typed() {
    let lab = Lab::new("follow");
    for (typed, call) in [
        ("--namespace=rc --app other-api apply dep", "apply -n rc -f -"),
        ("apply dep -n rc --app=other-api", "apply -n rc -f -"),
        ("diff dep -n rc --app other-api", "diff -n rc -f -"),
        // Without --wait=false, a load balancer that takes minutes to go would end it in a timeout
        ("delete dep -n rc --app other-api -y", "delete -n rc --wait=false -f -"),
    ] {
        let answer = lab.task(typed);
        assert_eq!(answer.calls, [format!("host kubectl --context=demo-cluster --request-timeout=15s {}", call)], "{}", answer);
        assert_eq!(answer.sent, manifest("Deployment", "other-api", "rc"), "{}", answer);
        assert!(answer.err.contains("KYML_NAMESPACE=prod"), "the difference to .env is not mentioned: {}", answer);
    }

    let shown = lab.task("yml dep -n rc");
    assert!(shown.code == 0 && shown.out.contains("rc") && !shown.out.contains("prod"), "{}", shown);

    let nothing_typed = lab.task("apply dep");
    assert_eq!(nothing_typed.sent, manifest("Deployment", "demo-api", "prod"), "{}", nothing_typed);
    assert!(!nothing_typed.err.contains("note:"), "{}", nothing_typed);
}

#[test]
fn test_a_manifest_for_something_else_is_refused() {
    let lab = Lab::new("something-else");
    lab.write("dep.yml", &manifest("Deployment", "$KYML_APP_NAME", "prod"));
    for typed in ["apply all", "diff svc dep", "delete svc dep -y", "yml dep"] {
        let answer = lab.task(&format!("--namespace=rc {}", typed));
        answer.assert_refused("dep.yml: Deployment/demo-api is for the namespace 'prod', not 'rc'");
    }

    lab.write("dep.yml", &manifest("Deployment", "demo-api", "$KYML_NAMESPACE"));
    lab.task("--app other-api apply all").assert_refused("dep.yml: Deployment/demo-api belongs to the app 'demo-api', not 'other-api'");
    lab.task("apply dep").assert_done();
}

#[test]
fn test_a_run_stays_on_the_cluster_it_started_with() {
    let lab = Lab::new("cluster");
    let switched = [("FAKE_SWITCH", "yes")];
    for (typed, at_least) in [
        ("--cluster-name demo-cluster apply all", 4),
        ("delete dep svc -y", 2),
        ("pods delete -y", 3),
        ("pods ls", 4),
        ("pods watch", 8),
        ("pods events --watch", 4),
        ("pods exec abcde", 1),
        ("pods logs", 1),
    ] {
        let answer = lab.task_with(&switched, typed);
        assert!(answer.calls.len() >= at_least, "{}", answer);
        assert!(answer.calls.iter().all(|c| c.contains(" --context=demo-cluster ")), "{}", answer);
    }

    let answer = lab.task_with(&switched, "--cloud-sdk-container sdk apply svc dep");
    let apply = "container kubectl --context=demo-in-container --request-timeout=15s apply -n prod -f -";
    assert_eq!(answer.calls, ["container kubectl config current-context", apply, apply], "{}", answer);

    let answer = lab.task_with(&switched, "--cloud-sdk-container sdk pods watch");
    assert!(answer.calls.len() >= 9, "{}", answer);
    assert!(answer.calls[1..].iter().all(|c| c.starts_with("container kubectl --context=demo-in-container ")), "{}", answer);

    lab.task("--cluster-name prod-cluster apply dep").assert_refused("Cluster name mismatch");
    let chosen = lab.task("--context prod-cluster --cluster-name prod-cluster apply dep");
    assert!(chosen.calls.len() == 1 && chosen.calls[0].contains(" --context=prod-cluster "), "{}", chosen);
}

#[test]
fn test_what_stops_pods_asks_first() {
    let lab = Lab::new("question");
    for typed in ["delete dep", "pods delete abcde", "pods scale 0"] {
        lab.task(typed).assert_refused("add -y");
        lab.task(&format!("{} -y", typed)).assert_done();
    }
    let pod = lab.task("pods delete abcde -y");
    assert!(pod.calls[0].ends_with(" delete pods demo-api-abcde -n prod --wait=false"), "{}", pod);
    assert!(pod.out.contains("pod \"demo-api-abcde\" deleted"), "{}", pod);

    // Scripts restart deployments, there it goes on without a question
    lab.task("pods rollout").assert_done();

    for (typed, action) in [
        ("delete dep svc", "delete Deployment/demo-api, Service/demo-api"),
        ("pods delete abcde", "delete the pod demo-api-abcde"),
        ("pods scale 0", "scale deploy/demo-api to 0"),
        ("pods rollout", "restart the pods of deploy/demo-api"),
    ] {
        let no = lab.task_on_terminal("\n", typed);
        for shown in ["cluster    demo-cluster", "namespace  prod", "app        demo-api", action, "[y/N]", "nothing changed"] {
            assert!(no.err.contains(shown), "'{}' is not shown: {}", shown, no);
        }
        assert!(no.code == 0 && no.calls.is_empty(), "{}", no);
        lab.task_on_terminal("y\n", typed).assert_done();
    }
    for typed in ["apply dep", "diff dep", "pods scale 2", "pods ls", "delete dep -y"] {
        lab.task_on_terminal("n\n", typed).assert_done();
    }
}

#[test]
fn test_a_kubeconfig_path_reaches_the_container() {
    let lab = Lab::new("container-kubeconfig");
    let inside = lab.root.join("inside");
    fs::create_dir_all(&inside).unwrap();
    fs::write(inside.join("eu.yml"), "current-context: demo-eu\n").unwrap();
    let mounts = format!(r#"[{{"Type":"bind","Source":"/nonexistent/on-host","Destination":"{}"}}]"#, inside.display());
    let scale = "container kubectl --context=demo-eu --request-timeout=15s scale --replicas=2 deploy/demo-api -n prod";

    let as_the_container_sees_it = format!("--cloud-sdk-container sdk --kubeconfig-path {}/eu.yml pods scale 2", inside.display());
    let as_this_machine_sees_it = "--cloud-sdk-container sdk --kubeconfig-path /nonexistent/on-host/eu.yml pods scale 2";
    for typed in [as_the_container_sees_it.as_str(), as_this_machine_sees_it] {
        let answer = lab.task_with(&[("FAKE_MOUNTS", &mounts)], typed);
        assert_eq!(answer.calls, ["container kubectl config current-context", scale], "{}", answer);
    }

    lab.task_with(&[("FAKE_MOUNTS", "[]")], as_this_machine_sees_it).assert_refused("cannot be read inside the container 'sdk'");
    lab.task("--kubeconfig-path /nonexistent/eu.yml pods scale 2").assert_refused("cannot read --kubeconfig-path");
}

#[test]
fn test_a_damaged_secret_is_never_applied_as_an_empty_one() {
    let lab = Lab::new("secret");
    let cut_off = "# SQUIRREL:ENCRYPTED:v1:Wp3RYILFmZ3zDI2YFO1B1Q==:nk2vZUgvJoVEybiH:B5yL\n";
    for data in ["$KYML_SECRET_DATA", "${KYML_SECRET_DATA}", "{$KYML_SECRET_DATA}"] {
        lab.write("secret.yml", &format!("{}stringData: {}\n", manifest("Secret", "$KYML_APP_NAME", "$KYML_NAMESPACE"), data));
        lab.write(".secret.yml", "DB_PASS: made-up-value\n");
        let intact = lab.task("apply secret");
        assert!(intact.code == 0 && intact.sent.contains("stringData: \n  DB_PASS: made-up-value\n"), "{}\n{}", intact, intact.sent);

        for (content, reason) in [(cut_off, "is damaged"), ("", "holds no value at all"), ("# nothing here\n", "holds no value at all")] {
            lab.write(".secret.yml", content);
            lab.task("apply secret").assert_refused(reason);
            lab.task("apply all").assert_refused(reason);
        }
    }
    lab.task("apply dep svc").assert_done();
}

#[test]
fn test_apply_all_does_not_stop_halfway_without_a_word() {
    let lab = Lab::new("halfway");
    let answer = lab.task_with(&[("FAKE_REFUSE", "kind: Deployment")], "apply all");
    assert!(answer.code == 1 && answer.calls.len() == 3, "{}", answer);
    assert!(answer.err.contains("the made-up server refused"), "{}", answer);
    assert!(answer.err.contains("apply failed at dep\n  applied: sa, secret\n  not applied: svc"), "{}", answer);

    // What can be seen beforehand stops it before the first one is applied
    fs::remove_file(lab.root.join("work/svc.yml")).unwrap();
    lab.task("apply all").assert_refused("cannot find svc.yml");
}

#[test]
fn test_a_refused_secret_does_not_show_its_values() {
    let lab = Lab::new("refused-secret");
    let answer = lab.task_with(&[("FAKE_REFUSE", "kind: Secret")], "apply secret");
    assert!(answer.code == 1 && answer.err.contains("(left out: values of the Secret)"), "{}", answer);
    assert!(answer.err.contains("immutable") && !answer.err.contains("made-up-value"), "{}", answer);
}

#[test]
fn test_warnings_of_the_cluster_are_shown() {
    let lab = Lab::new("warning");
    let warning = "Warning: spec.template.spec.containers[0].env[1]: hides previous definition of \"DB_HOST\"";
    for typed in ["apply dep", "delete dep -y"] {
        let answer = lab.task_with(&[("FAKE_WARNING", warning)], typed);
        assert!(answer.code == 0 && answer.out.contains("object configured") && answer.err.contains(warning), "{}", answer);
    }
}

#[test]
fn test_an_env_file_that_cannot_be_read_stops_everything() {
    let lab = Lab::new("env-file");
    let text = b"# caf\xe9\nKYML_NAMESPACE=prod\nexport KYML_APP_NAME=demo-api\n";
    fs::write(lab.root.join("work/.env"), text).unwrap();
    let answer = lab.task("apply dep");
    assert_eq!(answer.sent, manifest("Deployment", "demo-api", "prod"), "a comment does no harm: {}", answer);

    let broken = b"KYML_NAMESPACE=prod\nKYML_APP_NAME=demo-api\nKYML_REPLICAS=\xe9\n";
    fs::write(lab.root.join("work/.env"), broken).unwrap();
    lab.task("--namespace rc --app demo-api apply dep").assert_refused("cannot read .env: line 3");
    // A Python environment is no .env file
    fs::remove_file(lab.root.join("work/.env")).unwrap();
    fs::create_dir(lab.root.join("work/.env")).unwrap();
    lab.sq("kube action --namespace rc --app demo-api --yml dep apply dep", &[], Stdio::null()).assert_done();

    // A variable of somebody else that is not UTF-8
    use std::os::unix::ffi::OsStrExt;
    let mut command = Command::new(env!("CARGO_BIN_EXE_sq"));
    lab.clean(&mut command).env("OTHER", std::ffi::OsStr::from_bytes(b"caf\xe9"));
    let done = command.args(["kube", "action", "--namespace", "rc", "--app", "demo-api", "--yml", "dep", "yml", "dep"]).output().unwrap();
    assert!(done.status.success(), "{}", String::from_utf8_lossy(&done.stderr));
}

#[test]
fn test_a_manifest_is_found_four_folders_up() {
    let lab = Lab::new("levels");
    let mut folder = lab.root.join("work");
    for level in 1..=5 {
        folder = folder.join("deeper");
        fs::create_dir(&folder).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_sq"));
        lab.clean(&mut command).current_dir(&folder).args([
            "kube",
            "action",
            "--namespace",
            "rc",
            "--app",
            "demo-api",
            "--yml",
            "dep",
            "yml",
            "dep",
        ]);
        let done = command.output().unwrap();
        assert_eq!(done.status.success(), level <= 4, "{} up: {}", level, String::from_utf8_lossy(&done.stderr));
    }
}

#[test]
fn test_diff_secret_shows_errors_as_errors() {
    let lab = Lab::new("diff-secret");
    for error in [
        "error: context \"demo-cluster\" does not exist",
        "Error from server (Forbidden): secrets \"demo-api\" is forbidden",
        "Error from server (NotFound): namespaces \"prod\" not found",
    ] {
        let answer = lab.task_with(&[("FAKE_SECRET_ERROR", error)], "diff secret");
        assert!(answer.code == 1 && answer.err.contains(error), "{}", answer);
        assert!(!answer.out.contains("made-up-value"), "an error must not look like a new Secret: {}", answer);
    }

    let missing = lab.task_with(&[("FAKE_SECRET_ERROR", "Error from server (NotFound): secrets \"demo-api\" not found")], "diff secret");
    assert!(missing.code == 0 && missing.out.contains("+  made-up-value"), "{}", missing);
    let live = lab.task("diff secret");
    assert!(live.code == 0 && live.out.contains("-  live") && live.out.contains("+  made-up-value"), "{}", live);

    // `echo ... | base64` puts a line break behind the value
    let line_break = lab.task_with(&[("FAKE_MANIFEST", r#"{"kind":"Secret","stringData":{"OLD_KEY":"live\n"}}"#)], "diff secret");
    assert!(line_break.code == 0 && line_break.out.contains("only line breaks differ"), "{}", line_break);
    let same = lab.task_with(&[("FAKE_MANIFEST", r#"{"kind":"Secret","stringData":{"OLD_KEY":"live"}}"#)], "diff secret");
    assert!(same.code == 0 && same.out.contains("no changes in secret"), "{}", same);
}

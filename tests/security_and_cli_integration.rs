/*
 * Comprehensive end-to-end security, correctness, and CLI integration tests for Squirrel (`sq`).
 * Every test runs in an isolated temporary directory and never touches the host user's `$HOME`.
 */

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!("sq-it-{}-{}-{}-{}", label, std::process::id(), nanos, seq));
        fs::create_dir_all(&path).expect("failed to create temp test directory");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn sq_bin() -> &'static str {
    env!("CARGO_BIN_EXE_sq")
}

fn sq_cmd(home: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(sq_bin());
    without_own_settings(cmd.current_dir(cwd), home).env("NO_COLOR", "1");
    cmd
}

/// What the person who runs the tests has set stays out: git settings that sign every commit, a cluster, colors.
fn without_own_settings<'a>(cmd: &'a mut Command, home: &Path) -> &'a mut Command {
    let kept = ["PATH", "TMPDIR"].into_iter().filter_map(|name| Some((name, std::env::var_os(name)?)));
    cmd.env_clear().envs(kept).env("HOME", home).env("XDG_CONFIG_HOME", home.join(".config")).env("GIT_CONFIG_NOSYSTEM", "1")
}

fn run_sq_with_stdin(home: &Path, cwd: &Path, args: &[&str], stdin_bytes: &[u8]) -> Output {
    let mut child = sq_cmd(home, cwd)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn sq");

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(stdin_bytes);
    }
    child.wait_with_output().expect("failed to wait for sq")
}

fn run_git(cwd: &Path, args: &[&str]) -> Output {
    let out = without_own_settings(&mut Command::new("git"), &cwd.join("no-home"))
        .current_dir(cwd)
        .env("GIT_AUTHOR_NAME", "Test User")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test User")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .args(args)
        .output()
        .expect("failed to run git");
    assert!(
        out.status.success(),
        "git {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

#[test]
fn test_y_secret_cli_catches_all_bypasses_and_validates_flags() {
    let tmp = TempDir::new("y-secret");
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(repo.join(".k8s")).unwrap();
    fs::create_dir_all(repo.join("upper")).unwrap();
    fs::create_dir_all(repo.join("spoof")).unwrap();
    fs::create_dir_all(repo.join("bin")).unwrap();
    fs::create_dir_all(repo.join("link")).unwrap();
    fs::create_dir_all(repo.join(".git")).unwrap();

    // 1. Plaintext inside hidden dir
    fs::write(repo.join(".k8s/.secret.yml"), "DB_PASS: plain\n").unwrap();
    // 2. Case-variant filename
    fs::write(repo.join("upper/.Secret.YML"), "TOKEN: plain\n").unwrap();
    // 3. Spoofed header + trailing plaintext line
    fs::write(
        repo.join("spoof/.secret.yml"),
        "# SQUIRREL:ENCRYPTED:v1:AAAAAAAAAAAAAAAAAAAAAA==:AAAAAAAAAAAAAAAA:AAAAAAAAAAAAAAAAAAAAAA==\nLEAKED: true\n",
    )
    .unwrap();
    // 4. Non-UTF-8 secret file (must fail closed)
    fs::write(repo.join("bin/.secret.yml"), [0xFF, 0xFE, b'A', 0, b'B', 0]).unwrap();
    // 5. Ignored .git directory
    fs::write(repo.join(".git/.secret.yml"), "IGNORED: true\n").unwrap();

    #[cfg(unix)]
    {
        let external = tmp.path().join("external.txt");
        fs::write(&external, "OUTSIDE: true\n").unwrap();
        std::os::unix::fs::symlink(&external, repo.join("link/.secret.yml")).unwrap();
    }

    let out = sq_cmd(&home, &repo).args(["y-secret", repo.to_str().unwrap()]).output().unwrap();
    assert!(!out.status.success(), "sq y-secret must exit non-zero when unencrypted secrets exist");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains(".k8s/.secret.yml"), "missed hidden dir secret: {}", stderr);
    assert!(stderr.contains("upper/.Secret.YML"), "missed case-variant secret: {}", stderr);
    assert!(stderr.contains("spoof/.secret.yml"), "missed spoofed header secret: {}", stderr);
    assert!(stderr.contains("bin/.secret.yml"), "missed non-UTF-8 secret: {}", stderr);
    #[cfg(unix)]
    assert!(stderr.contains("link/.secret.yml"), "missed symlinked secret: {}", stderr);
    assert!(!stderr.contains(".git/.secret.yml"), ".git secret should be ignored: {}", stderr);

    // Unknown flags must fail closed
    let bad_flag = sq_cmd(&home, &repo).args(["y-secret", "--definitely-invalid"]).output().unwrap();
    assert!(!bad_flag.status.success(), "unknown flag must fail");

    // Clean directory with only valid structurally encrypted secret (valid base64 salt/nonce/ct lengths)
    let clean = tmp.path().join("clean");
    fs::create_dir_all(&clean).unwrap();
    fs::write(clean.join(".secret.yml"), "# SQUIRREL:ENCRYPTED:v1:AAAAAAAAAAAAAAAAAAAAAA==:AAAAAAAAAAAAAAAA:AAAAAAAAAAAAAAAAAAAAAA==\n")
        .unwrap();
    let ok = sq_cmd(&home, &clean).args(["y-secret", clean.to_str().unwrap()]).output().unwrap();
    assert!(ok.status.success(), "valid encrypted envelope should pass y-secret, stderr: {}", String::from_utf8_lossy(&ok.stderr));
}

#[test]
fn test_git_account_credential_helper_blocks_cross_host_and_http_downgrade() {
    let tmp = TempDir::new("git-cred-scope");
    let home = tmp.path().join("home");
    let acc_dir = home.join(".squirrel").join("git-account");
    fs::create_dir_all(&acc_dir).unwrap();

    // Write a syntactically valid account file (token will never even be decrypted on host/protocol mismatch)
    let account_json = r##"{
  "name": "github-x",
  "username": "alice",
  "display_name": "Alice Doe",
  "email": "alice@example.com",
  "token_encrypted": "# SQUIRREL:ENCRYPTED:v1:AAAAAAAAAAAAAAAAAAAAAA==:AAAAAAAAAAAAAAAA:AAAAAAAAAAAAAAAAAAAAAA==\n"
}"##;
    fs::write(acc_dir.join("github-x"), account_json).unwrap();

    // 1. Cross-host request (evil.example.com instead of github.com) -> MUST NOT output any credentials
    let cross_host = run_sq_with_stdin(
        &home,
        tmp.path(),
        &["git", "account", "_credential", "--account", "github-x", "--protocol", "https", "--host", "github.com", "get"],
        b"protocol=https\nhost=evil.example.com\n\n",
    );
    assert!(
        cross_host.stdout.is_empty(),
        "cross-host request must never emit credentials! got: {}",
        String::from_utf8_lossy(&cross_host.stdout)
    );

    // 2. Protocol downgrade (http instead of https) -> MUST NOT output any credentials
    let http_downgrade = run_sq_with_stdin(
        &home,
        tmp.path(),
        &["git", "account", "_credential", "--account", "github-x", "--protocol", "https", "--host", "github.com", "get"],
        b"protocol=http\nhost=github.com\n\n",
    );
    assert!(
        http_downgrade.stdout.is_empty(),
        "HTTP protocol downgrade must never emit credentials! got: {}",
        String::from_utf8_lossy(&http_downgrade.stdout)
    );

    // 3. Missing host on stdin -> MUST NOT output any credentials
    let missing_host = run_sq_with_stdin(
        &home,
        tmp.path(),
        &["git", "account", "_credential", "--account", "github-x", "--protocol", "https", "--host", "github.com", "get"],
        b"protocol=https\n\n",
    );
    assert!(missing_host.stdout.is_empty(), "missing host must never emit credentials");

    // 4. Path-traversal / leading-dash account name -> MUST fail and emit nothing
    let traversal = run_sq_with_stdin(
        &home,
        tmp.path(),
        &["git", "account", "_credential", "--account", "../etc/passwd", "--protocol", "https", "--host", "github.com", "get"],
        b"protocol=https\nhost=github.com\n\n",
    );
    assert!(traversal.stdout.is_empty(), "invalid account name must never emit credentials");

    // 5. Legacy hidden bridge `sq git-account _credential` still guards cross-host requests for previously cloned repos
    let legacy_cross_host = run_sq_with_stdin(
        &home,
        tmp.path(),
        &["git-account", "_credential", "--account", "github-x", "--protocol", "https", "--host", "github.com", "get"],
        b"protocol=https\nhost=evil.example.com\n\n",
    );
    assert!(legacy_cross_host.stdout.is_empty(), "legacy credential helper bridge must never leak cross-host");
}

#[test]
fn test_git_account_ls_lock_rm_and_unset_home_fail_closed() {
    let tmp = TempDir::new("git-acc-cli");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    // Unset HOME must fail closed instead of falling back to /tmp
    let no_home = Command::new(sq_bin()).current_dir(tmp.path()).env_remove("HOME").args(["git", "account", "ls"]).output().unwrap();
    assert!(!no_home.status.success(), "git account ls must fail when HOME is unset");

    // Empty isolated HOME -> clean empty message
    let ls_empty = sq_cmd(&home, tmp.path()).args(["git", "account", "ls"]).output().unwrap();
    assert!(ls_empty.status.success());
    assert!(String::from_utf8_lossy(&ls_empty.stdout).contains("No git accounts configured"));

    // Locking an unknown account fails cleanly and must not create .cache/ directory
    let lock_unknown = sq_cmd(&home, tmp.path()).args(["git", "account", "lock", "does-not-exist"]).output().unwrap();
    assert!(!lock_unknown.status.success(), "lock on unknown account must fail closed");
    assert!(!home.join(".squirrel/git-account/.cache").exists(), "lock on unknown account must not create .cache");

    // rm --help prints help cleanly
    let rm_help = sq_cmd(&home, tmp.path()).args(["git", "account", "rm", "--help"]).output().unwrap();
    assert!(rm_help.status.success());
    assert!(String::from_utf8_lossy(&rm_help.stdout).contains("sq git account"));

    // git clone with missing repo URL when flags are given fails cleanly
    let clone_no_url = sq_cmd(&home, tmp.path()).args(["git", "clone", "--depth", "1"]).output().unwrap();
    assert!(!clone_no_url.status.success());

    // Interactive filters for `sq git` and `sq git account` work cleanly
    let git_filter = sq_cmd(&home, tmp.path()).args(["git", "_filter"]).output().unwrap();
    assert!(git_filter.status.success());
    let gf_out = String::from_utf8_lossy(&git_filter.stdout);
    assert!(gf_out.contains("\t-z") && gf_out.contains("\taccount") && gf_out.contains("\tresolve"), "{}", gf_out);

    let acc_filter = sq_cmd(&home, tmp.path()).args(["git", "account", "_filter"]).output().unwrap();
    assert!(acc_filter.status.success());
    let af_out = String::from_utf8_lossy(&acc_filter.stdout);
    assert!(af_out.contains("\tls") && af_out.contains("\tadd") && af_out.contains("\tedit") && af_out.contains("\trm"), "{}", af_out);
}

#[test]
fn test_git_helpers_redact_secrets_and_guard_destructive_states() {
    let tmp = TempDir::new("git-helpers");
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();

    run_git(&repo, &["init", "-b", "main"]);
    run_git(&repo, &["config", "user.name", "Andy Pangaribuan"]);
    run_git(&repo, &["config", "user.email", "andy@example.com"]);
    run_git(&repo, &["remote", "add", "origin", "https://alice:ghp_SUPERSECRET999@example.invalid/alice/demo.git"]);

    fs::write(repo.join("hello.txt"), "line 1\nline 2\n").unwrap();
    run_git(&repo, &["add", "hello.txt"]);
    run_git(&repo, &["commit", "-m", "initial commit"]);

    // Modify tracked file + add UTF-8 untracked file
    fs::write(repo.join("hello.txt"), "line 1\nline 2 updated\n").unwrap();
    fs::write(repo.join("café.txt"), "bonjour\n").unwrap();

    // 1. sq git -z --no-fetch shows user identity and NEVER leaks embedded PAT from remote URL
    let gitz = sq_cmd(&home, &repo).args(["git", "-z", "--no-fetch"]).output().unwrap();
    assert!(gitz.status.success(), "git -z failed: {}", String::from_utf8_lossy(&gitz.stderr));
    let gitz_out = format!("{}{}", String::from_utf8_lossy(&gitz.stdout), String::from_utf8_lossy(&gitz.stderr));
    assert!(gitz_out.contains("Andy Pangaribuan <andy@example.com>"), "missing identity in git -z:\n{}", gitz_out);
    assert!(gitz_out.contains("https://example.invalid/alice/demo.git"), "missing sanitized remote in git -z:\n{}", gitz_out);
    assert!(!gitz_out.contains("ghp_SUPERSECRET999"), "CRITICAL: git -z leaked PAT from remote URL!\n{}", gitz_out);

    // 2. sq git -d displays diff cleanly without pager/panic
    let gitd = sq_cmd(&home, &repo).args(["git", "-d"]).output().unwrap();
    assert!(gitd.status.success());
    let gitd_out = String::from_utf8_lossy(&gitd.stdout);
    assert!(gitd_out.contains("hello.txt") && gitd_out.contains("line 2 updated"), "unexpected git -d output:\n{}", gitd_out);

    // 3. sq git -l validates count strictly
    let gitl_ok = sq_cmd(&home, &repo).args(["git", "-l", "5"]).output().unwrap();
    assert!(gitl_ok.status.success());
    let gitl_zero = sq_cmd(&home, &repo).args(["git", "-l", "0"]).output().unwrap();
    assert!(!gitl_zero.status.success(), "git -l 0 must be rejected");
    let gitl_bad = sq_cmd(&home, &repo).args(["git", "-l", "--bogus"]).output().unwrap();
    assert!(!gitl_bad.status.success(), "git -l --bogus must be rejected");

    // 4. sq git -b rejects leading-dash branch names (flag injection)
    let gitb_flag = sq_cmd(&home, &repo).args(["git", "-b", "--orphan"]).output().unwrap();
    assert!(!gitb_flag.status.success(), "git -b must reject leading-dash target");

    // 5. sq git -s blocks commit when unencrypted .secret.yml is present
    fs::write(repo.join(".secret.yml"), "PASSWORD: plain\n").unwrap();
    let gits_secret = sq_cmd(&home, &repo).args(["git", "-s", "should-fail"]).output().unwrap();
    assert!(!gits_secret.status.success(), "git -s must abort when unencrypted .secret.yml exists");
    fs::remove_file(repo.join(".secret.yml")).unwrap();

    // 6. sq git -s aborts cleanly on detached HEAD before staging or committing
    let head_sha = String::from_utf8_lossy(&run_git(&repo, &["rev-parse", "HEAD"]).stdout).trim().to_string();
    run_git(&repo, &["checkout", "--detach", &head_sha]);
    let gits_detached = sq_cmd(&home, &repo).args(["git", "-s", "detached-msg"]).output().unwrap();
    assert!(!gits_detached.status.success(), "git -s must abort on detached HEAD");
    // Verify HEAD did not move (no orphan commit created!)
    let head_after = String::from_utf8_lossy(&run_git(&repo, &["rev-parse", "HEAD"]).stdout).trim().to_string();
    assert_eq!(head_sha, head_after, "git -s must not create a commit on detached HEAD");
}

#[test]
fn test_taskfile_execute_blocks_shell_commands_and_preserves_empty_args() {
    let tmp = TempDir::new("taskfile");
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&work).unwrap();

    fs::write(
        work.join(".taskfile"),
        r#"#!/usr/bin/env bash
function greet() {
    echo "COUNT=$#"
    echo "ARGS=<$1>|<$2>|<$3>"
}
"#,
    )
    .unwrap();

    fs::write(
        work.join("alt.taskfile"),
        r#"#!/usr/bin/env bash
alt_fn() {
    echo "ALT_OK:$1"
}
"#,
    )
    .unwrap();

    // 1. Valid function preserves empty positional arguments
    let ok = sq_cmd(&home, &work).args(["taskfile", "--execute", "greet", "", "hello world", ""]).output().unwrap();
    assert!(ok.status.success(), "taskfile greet failed: {}", String::from_utf8_lossy(&ok.stderr));
    let out = String::from_utf8_lossy(&ok.stdout);
    assert!(out.contains("COUNT=3"), "expected 3 args preserved, got:\n{}", out);
    assert!(out.contains("ARGS=<>|<hello world>|<>"), "expected empty args preserved, got:\n{}", out);

    // 2. --file is honored together with --execute
    let alt = sq_cmd(&home, &work).args(["taskfile", "--file", "alt.taskfile", "--execute", "alt_fn", "42"]).output().unwrap();
    assert!(alt.status.success(), "taskfile --file alt.taskfile failed: {}", String::from_utf8_lossy(&alt.stderr));
    assert!(String::from_utf8_lossy(&alt.stdout).contains("ALT_OK:42"));

    // 3. Builtins and PATH executables MUST be rejected (only functions in taskfile may run!)
    for forbidden in [&["eval", "echo PWNED"][..], &["echo", "PWNED"][..], &["sh", "-c", "echo PWNED"][..]] {
        let mut args = vec!["taskfile", "--execute"];
        args.extend_from_slice(forbidden);
        let res = sq_cmd(&home, &work).args(&args).output().unwrap();
        assert!(!res.status.success(), "taskfile --execute {:?} must be rejected", forbidden);
        assert!(
            !String::from_utf8_lossy(&res.stdout).contains("PWNED"),
            "forbidden command {:?} executed! stdout: {}",
            forbidden,
            String::from_utf8_lossy(&res.stdout)
        );
    }

    // 4. Directory with no .taskfile exits non-zero
    let empty_dir = tmp.path().join("empty");
    fs::create_dir_all(&empty_dir).unwrap();
    let missing = sq_cmd(&home, &empty_dir).args(["taskfile"]).output().unwrap();
    assert!(!missing.status.success(), "missing .taskfile must exit non-zero");
}

#[test]
fn test_ls_symlink_dir_size_and_ansi_sanitization() {
    let tmp = TempDir::new("ls");
    let home = tmp.path().join("home");
    let real_dir = tmp.path().join("real_dir");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(real_dir.join("nested")).unwrap();
    fs::write(real_dir.join("alpha.txt"), "hello world").unwrap();
    fs::write(real_dir.join("nested/beta.txt"), vec![b'x'; 2048]).unwrap();

    #[cfg(unix)]
    {
        // Symlink pointing to directory (like /tmp -> private/tmp on macOS)
        let dir_link = tmp.path().join("dir_link");
        std::os::unix::fs::symlink(&real_dir, &dir_link).unwrap();

        let out = sq_cmd(&home, tmp.path()).args(["ls", dir_link.to_str().unwrap()]).output().unwrap();
        assert!(out.status.success(), "sq ls <symlink-to-dir> failed: {}", String::from_utf8_lossy(&out.stderr));
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("alpha.txt") && stdout.contains("nested"), "symlink target dir was not listed:\n{}", stdout);

        // Filename containing ANSI escape sequence must be sanitized (no raw ESC byte emitted in filename)
        let ansi_dir = tmp.path().join("ansi_dir");
        fs::create_dir_all(&ansi_dir).unwrap();
        let _ = fs::write(ansi_dir.join("evil\x1b[31mRED.txt"), "x");
        let ansi_out = sq_cmd(&home, tmp.path()).args(["ls", ansi_dir.to_str().unwrap()]).output().unwrap();
        assert!(ansi_out.status.success());
        let ansi_stdout = String::from_utf8_lossy(&ansi_out.stdout);
        assert!(!ansi_stdout.contains("\x1b[31mRED"), "raw ANSI escape sequence leaked from filename: {:?}", ansi_stdout);
    }

    // --size on nested tree works cleanly
    let sz = sq_cmd(&home, tmp.path()).args(["ls", "--size", real_dir.to_str().unwrap()]).output().unwrap();
    assert!(sz.status.success());
    assert!(String::from_utf8_lossy(&sz.stdout).contains("nested"));

    // Nonexistent path exits non-zero
    let missing = sq_cmd(&home, tmp.path()).args(["ls", "/nonexistent/sq_test_path_999"]).output().unwrap();
    assert!(!missing.status.success(), "sq ls on nonexistent path must exit non-zero");
}

#[test]
fn test_tmux_non_ascii_and_help_never_panic() {
    let tmp = TempDir::new("tmux");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    // Non-ASCII `--é` previously panicked with UTF-8 char-boundary slicing
    let utf8_arg = sq_cmd(&home, tmp.path()).args(["tmux", "--é"]).output().unwrap();
    let stderr = String::from_utf8_lossy(&utf8_arg.stderr);
    assert!(!stderr.contains("panicked at"), "sq tmux --é panicked! stderr: {}", stderr);

    // Bare `++` prints help cleanly instead of passing literal `++` to tmux
    let plus_plus = sq_cmd(&home, tmp.path()).args(["tmux", "++"]).output().unwrap();
    assert!(plus_plus.status.success());
    assert!(String::from_utf8_lossy(&plus_plus.stdout).contains("sq tmux"));

    let help = sq_cmd(&home, tmp.path()).args(["tmux", "-h"]).output().unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("sq tmux"));
}

#[test]
fn test_kube_security_guards_and_real_template_rendering() {
    let tmp = TempDir::new("kube-guards");
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&work).unwrap();

    // 1. --cluster-name mismatch with kubeconfig fails hard
    let kubeconfig = tmp.path().join("kubeconfig.yml");
    fs::write(&kubeconfig, "apiVersion: v1\nkind: Config\ncurrent-context: dev-cluster\n").unwrap();
    let mismatch = sq_cmd(&home, &work)
        .args([
            "kube",
            "action",
            "--app",
            "my-app",
            "--yml",
            "cm",
            "--kubeconfig-path",
            kubeconfig.to_str().unwrap(),
            "--cluster-name",
            "prod-cluster",
            "yml",
            "cm",
        ])
        .output()
        .unwrap();
    assert!(!mismatch.status.success(), "mismatched --cluster-name must fail hard");
    assert!(
        String::from_utf8_lossy(&mismatch.stderr).contains("Cluster name mismatch"),
        "expected mismatch error, got: {}",
        String::from_utf8_lossy(&mismatch.stderr)
    );

    // 2. Shell metacharacters in --app must be rejected
    let bad_app = sq_cmd(&home, &work).args(["kube", "action", "--app", "app;id", "--yml", "cm", "yml", "cm"]).output().unwrap();
    assert!(!bad_app.status.success(), "invalid --app identifier must be rejected");

    // 3. Shell metacharacters in --cloud-sdk-container must be rejected
    let bad_container = sq_cmd(&home, &work)
        .args(["kube", "action", "--app", "my-app", "--yml", "cm", "--cloud-sdk-container", "sdk;id", "yml", "cm"])
        .output()
        .unwrap();
    assert!(!bad_container.status.success(), "invalid --cloud-sdk-container must be rejected");

    // 4. secret -x outside current directory (e.g., /etc/hosts) must be rejected
    let outside_secret =
        sq_cmd(&home, &work).args(["kube", "action", "--app", "my-app", "--yml", "secret", "secret", "-x", "/etc/hosts"]).output().unwrap();
    assert!(!outside_secret.status.success(), "secret -x must refuse files outside CWD");

    // 5. Happy-path real template rendering using repo's ./template directory + optional KYML_* flags
    let tpl_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("template");
    fs::write(
        work.join(".env"),
        "KYML_APP_NAME=orders-api\nKYML_NAMESPACE=staging\nKYML_HTTP_PORT_NAME=http\nKYML_HTTP_PORT_NUMBER=8080\n",
    )
    .unwrap();
    fs::write(work.join(".cm.yml"), "APP_ENV: staging\nLOG_LEVEL: info\n").unwrap();

    // Shared .taskfile style: optional KYML_CLOUD_SDK_CONTAINER / KYML_KUBECONFIG_PATH / KYML_CLUSTER_NAME unset in .env
    let rendered = sq_cmd(&home, &work)
        .env("SQ_CLI_TEMPLATE_DIR", &tpl_dir)
        .args([
            "kube",
            "action",
            "--app",
            "KYML_APP_NAME",
            "--namespace",
            "KYML_NAMESPACE",
            "--cloud-sdk-container",
            "KYML_CLOUD_SDK_CONTAINER",
            "--kubeconfig-path",
            "KYML_KUBECONFIG_PATH",
            "--cluster-name",
            "KYML_CLUSTER_NAME",
            "--yml",
            "sa,cm,svc",
            "--yml-template",
            "sa,cm,svc-http",
            "yml",
            "all",
        ])
        .output()
        .unwrap();
    assert!(
        rendered.status.success(),
        "real kube template render failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&rendered.stdout),
        String::from_utf8_lossy(&rendered.stderr)
    );
    let yaml_out = String::from_utf8_lossy(&rendered.stdout);
    let warn_err = String::from_utf8_lossy(&rendered.stderr);
    assert!(warn_err.contains("skipping cluster context check"), "expected warning for unset KYML_CLUSTER_NAME, got: {}", warn_err);
    assert!(yaml_out.contains("name: orders-api"), "missing substituted app name:\n{}", yaml_out);
    assert!(yaml_out.contains("namespace: staging"), "missing substituted namespace:\n{}", yaml_out);
    assert!(yaml_out.contains("APP_ENV: staging"), "missing .cm.yml injection:\n{}", yaml_out);
    assert!(yaml_out.contains("port: 8080"), "missing svc-http port:\n{}", yaml_out);
    assert!(!yaml_out.contains("$KYML_APP_NAME"), "unexpanded $KYML_APP_NAME remained:\n{}", yaml_out);

    // 6. Matching --cluster-name with --kubeconfig-path succeeds without warning
    let matched = sq_cmd(&home, &work)
        .env("SQ_CLI_TEMPLATE_DIR", &tpl_dir)
        .args([
            "kube",
            "action",
            "--app",
            "KYML_APP_NAME",
            "--namespace",
            "KYML_NAMESPACE",
            "--kubeconfig-path",
            kubeconfig.to_str().unwrap(),
            "--cluster-name",
            "dev-cluster",
            "--yml",
            "sa",
            "--yml-template",
            "sa",
            "yml",
            "sa",
        ])
        .output()
        .unwrap();
    assert!(matched.status.success(), "matching --cluster-name should succeed: {}", String::from_utf8_lossy(&matched.stderr));
}

#[test]
fn test_git_full_happy_path_workflow_end_to_end() {
    let tmp = TempDir::new("git-e2e");
    let home = tmp.path().join("home");
    let remote = tmp.path().join("remote.git");
    let repo_a = tmp.path().join("repo_a");
    let repo_b = tmp.path().join("repo_b");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&remote).unwrap();
    fs::create_dir_all(&repo_a).unwrap();

    run_git(&remote, &["init", "--bare", "-b", "main"]);
    run_git(&repo_a, &["init", "-b", "main"]);
    run_git(&repo_a, &["config", "user.name", "Alice"]);
    run_git(&repo_a, &["config", "user.email", "alice@example.com"]);
    run_git(&repo_a, &["remote", "add", "origin", remote.to_str().unwrap()]);

    // 1. sq git -s on unborn branch commits & pushes with -u origin main
    fs::write(repo_a.join("README.md"), "hello v1\n").unwrap();
    let gits1 = sq_cmd(&home, &repo_a).args(["git", "-s", "initial", "commit"]).output().unwrap();
    assert!(
        gits1.status.success(),
        "sq git -s initial push failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&gits1.stdout),
        String::from_utf8_lossy(&gits1.stderr)
    );

    // 2. Clone into repo_b, push a 2nd commit from repo_a, then pull with sq git -p in repo_b
    run_git(tmp.path(), &["clone", remote.to_str().unwrap(), repo_b.to_str().unwrap()]);
    run_git(&repo_b, &["config", "user.name", "Bob"]);
    run_git(&repo_b, &["config", "user.email", "bob@example.com"]);

    fs::write(repo_a.join("README.md"), "hello v2\n").unwrap();
    let gits2 = sq_cmd(&home, &repo_a).args(["git", "-s", "update to v2"]).output().unwrap();
    assert!(gits2.status.success(), "sq git -s second push failed: {}", String::from_utf8_lossy(&gits2.stderr));

    let gitp = sq_cmd(&home, &repo_b).args(["git", "-p"]).output().unwrap();
    assert!(gitp.status.success(), "sq git -p failed: {}", String::from_utf8_lossy(&gitp.stderr));
    assert_eq!(fs::read_to_string(repo_b.join("README.md")).unwrap(), "hello v2\n");

    // 3. sq git -z shows clean & synced status
    let gitz = sq_cmd(&home, &repo_b).args(["git", "-z"]).output().unwrap();
    assert!(gitz.status.success(), "sq git -z failed: {}", String::from_utf8_lossy(&gitz.stderr));
    let gitz_out = String::from_utf8_lossy(&gitz.stdout);
    assert!(gitz_out.contains("main") && gitz_out.contains("up to date"), "unexpected git -z:\n{}", gitz_out);

    // 4. sq git -b switches branches directly
    run_git(&repo_b, &["checkout", "-b", "feat-test"]);
    let gitb = sq_cmd(&home, &repo_b).args(["git", "-b", "main"]).output().unwrap();
    assert!(gitb.status.success(), "sq git -b main failed: {}", String::from_utf8_lossy(&gitb.stderr));
    let cur_branch = String::from_utf8_lossy(&run_git(&repo_b, &["branch", "--show-current"]).stdout).trim().to_string();
    assert_eq!(cur_branch, "main");

    // 5. sq git -r -y resets dirty modifications & cleans untracked files
    fs::write(repo_b.join("README.md"), "dirty edit\n").unwrap();
    fs::write(repo_b.join("untracked.tmp"), "junk\n").unwrap();
    let gitr = sq_cmd(&home, &repo_b).args(["git", "-r", "-y"]).output().unwrap();
    assert!(gitr.status.success(), "sq git -r -y failed: {}", String::from_utf8_lossy(&gitr.stderr));
    assert_eq!(fs::read_to_string(repo_b.join("README.md")).unwrap(), "hello v2\n");
    assert!(!repo_b.join("untracked.tmp").exists(), "sq git -r -y should clean untracked files");
}

#[test]
fn test_choose_ssh_filter_taskfile_aliases_tunnel_ls_and_ls_tree() {
    let tmp = TempDir::new("happy-misc");
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(work.join("a/b/c")).unwrap();
    fs::write(work.join("a/file1.txt"), "one").unwrap();
    fs::write(work.join("a/b/file2.txt"), "two").unwrap();
    fs::write(work.join("a/b/c/deep.txt"), "three").unwrap();

    // 1. sq choose direct mode returns immediately without fzf
    let choose = sq_cmd(&home, &work).args(["choose", "release", "pick: ", "check   run checks", "", "release  build"]).output().unwrap();
    assert!(choose.status.success());
    assert_eq!(String::from_utf8_lossy(&choose.stdout).trim(), "release");

    // 2. sq _filter-cmd returns grouped interactive entries
    let filter_cmd = sq_cmd(&home, &work).args(["_filter-cmd", "git"]).output().unwrap();
    assert!(filter_cmd.status.success());
    let f_out = String::from_utf8_lossy(&filter_cmd.stdout);
    assert!(f_out.contains("I\t") && f_out.contains("\tgit"), "unexpected _filter-cmd:\n{}", f_out);

    // 3. sq ssh _filter parses ~/.ssh/config and ~/.ssh/config.d/*
    fs::create_dir_all(home.join(".ssh/config.d")).unwrap();
    fs::write(home.join(".ssh/config"), "Host bastion-dev *\n  User dev\n").unwrap();
    fs::write(home.join(".ssh/config.d/prod"), "Host api-prod-01\n  HostName 10.0.0.1\n").unwrap();
    let ssh_f = sq_cmd(&home, &work).args(["ssh", "_filter", "prod"]).output().unwrap();
    assert!(ssh_f.status.success());
    let ssh_out = String::from_utf8_lossy(&ssh_f.stdout);
    assert!(ssh_out.contains("api-prod-01") && !ssh_out.contains("bastion-dev"), "unexpected ssh _filter:\n{}", ssh_out);

    // 4. sq taskfile listing + execute with .taskfile.env + TASKFILE_EXECUTOR=1 + ~/.bash_aliases
    fs::write(home.join(".bash_aliases"), "alias my_test_alias='echo ALIAS_OK'\n").unwrap();
    fs::write(work.join(".taskfile.env"), "FROM_ENV=env_val_99\n").unwrap();
    fs::write(
        work.join(".taskfile"),
        r#"#!/usr/bin/env bash
#: run demo task #: [opt] --fast
function demo() {
    echo "EXEC=$TASKFILE_EXECUTOR ENV=$FROM_ENV ARG=$1"
    my_test_alias
}
"#,
    )
    .unwrap();
    let tf_ls = sq_cmd(&home, &work).args(["taskfile"]).output().unwrap();
    assert!(tf_ls.status.success());
    let tf_ls_out = String::from_utf8_lossy(&tf_ls.stdout);
    assert!(tf_ls_out.contains("demo") && tf_ls_out.contains("run demo task") && tf_ls_out.contains("--fast"), "{}", tf_ls_out);

    let tf_exec = sq_cmd(&home, &work).args(["taskfile", "--execute", "demo", "hi"]).output().unwrap();
    assert!(tf_exec.status.success(), "taskfile demo failed: {}", String::from_utf8_lossy(&tf_exec.stderr));
    let tf_exec_out = String::from_utf8_lossy(&tf_exec.stdout);
    assert!(tf_exec_out.contains("EXEC=1 ENV=env_val_99 ARG=hi"), "missing env/executor: {}", tf_exec_out);
    assert!(tf_exec_out.contains("ALIAS_OK"), "missing ~/.bash_aliases expansion: {}", tf_exec_out);

    // 5. sq tunnel ls renders items.json cleanly
    let tunnel_dir = home.join(".squirrel/tunnel");
    fs::create_dir_all(&tunnel_dir).unwrap();
    fs::write(
        tunnel_dir.join("items.json"),
        r#"[
  {"id":"db-ssh","type":"ssh-tunnel","name":"db prod","host":"bastion","local-port":5432,"remote-bind":"10.0.0.5","remote-port":5432},
  {"id":"db-sql","type":"cloud-sql-proxy","name":"cloudsql","project":"prj","zone":"asia-southeast2","instance":"inst","local-port":5433}
]"#,
    )
    .unwrap();
    let t_ls = sq_cmd(&home, &work).args(["tunnel", "ls"]).output().unwrap();
    assert!(t_ls.status.success(), "sq tunnel ls failed: {}", String::from_utf8_lossy(&t_ls.stderr));
    let t_out = String::from_utf8_lossy(&t_ls.stdout);
    assert!(t_out.contains("db-ssh") && t_out.contains("db-sql") && t_out.contains("5432") && t_out.contains("5433"), "{}", t_out);

    // 6. sq ls --d2 --size renders 2 levels and stops before depth 3
    let ls_tree = sq_cmd(&home, &work).args(["ls", "--d2", "--size", work.to_str().unwrap()]).output().unwrap();
    assert!(ls_tree.status.success());
    let ls_out = String::from_utf8_lossy(&ls_tree.stdout);
    assert!(ls_out.contains("file1.txt"), "depth 2 file missing:\n{}", ls_out);
    assert!(!ls_out.contains("deep.txt"), "depth 4 file should not appear at --d2:\n{}", ls_out);
}

#[cfg(unix)]
#[test]
fn test_git_account_ram_cache_is_memory_only_and_lock_evicts_daemon() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new("lk");
    let home = tmp.path().join("h");
    let sq_dir = home.join(".squirrel");
    let acc_dir = sq_dir.join("git-account");
    let cache_dir = acc_dir.join(".cache");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&sq_dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&acc_dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&cache_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let sock = cache_dir.join("gx.sock");
    if sock.to_string_lossy().len() > 96 {
        // Skip only on environments with exceptionally long TMPDIR paths
        return;
    }

    let account_json = r##"{
  "name": "gx",
  "username": "alice",
  "display_name": "Alice Doe",
  "email": "alice@example.com",
  "token_encrypted": "# SQUIRREL:ENCRYPTED:v1:AAAAAAAAAAAAAAAAAAAAAA==:AAAAAAAAAAAAAAAA:AAAAAAAAAAAAAAAAAAAAAA==\n"
}"##;
    fs::write(acc_dir.join("gx"), account_json).unwrap();
    fs::set_permissions(acc_dir.join("gx"), fs::Permissions::from_mode(0o600)).unwrap();

    // Prime git credential-cache daemon in RAM
    let sock_arg = format!("--socket={}", sock.display());
    let mut store = Command::new("git")
        .args(["credential-cache", "--timeout=3600", &sock_arg, "store"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn git credential-cache store");
    store.stdin.take().unwrap().write_all(b"protocol=https\nhost=github.com\nusername=alice\npassword=ghp_RAM_ONLY_SECRET_42\n\n").unwrap();
    let store_out = store.wait_with_output().unwrap();
    assert!(store_out.status.success(), "git credential-cache store failed: {}", String::from_utf8_lossy(&store_out.stderr));

    // Verify RAM cache serves the credential and ZERO disk files under HOME contain the plaintext PAT
    let mut get1 = Command::new("git")
        .args(["credential-cache", &sock_arg, "get"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    get1.stdin.take().unwrap().write_all(b"protocol=https\nhost=github.com\n\n").unwrap();
    let get1_out = get1.wait_with_output().unwrap();
    assert!(
        String::from_utf8_lossy(&get1_out.stdout).contains("password=ghp_RAM_ONLY_SECRET_42"),
        "RAM cache did not serve stored credential"
    );

    // Ensure no regular file under HOME contains the plaintext secret
    let mut stack = vec![home.clone()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap().flatten() {
            let ft = entry.file_type().unwrap();
            if ft.is_dir() {
                stack.push(entry.path());
            } else if ft.is_file() {
                let bytes = fs::read(entry.path()).unwrap_or_default();
                let txt = String::from_utf8_lossy(&bytes);
                assert!(!txt.contains("ghp_RAM_ONLY_SECRET_42"), "plaintext PAT persisted on disk at {:?}", entry.path());
            }
        }
    }

    // Now lock the account via `sq git account lock gx` and confirm cache daemon is evicted
    let lock_out = sq_cmd(&home, tmp.path()).args(["git", "account", "lock", "gx"]).output().unwrap();
    assert!(lock_out.status.success(), "sq git account lock gx failed: {}", String::from_utf8_lossy(&lock_out.stderr));
    assert!(!sock.exists(), "socket should be removed after lock");

    let mut get2 = Command::new("git")
        .args(["credential-cache", &sock_arg, "get"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    get2.stdin.take().unwrap().write_all(b"protocol=https\nhost=github.com\n\n").unwrap();
    let get2_out = get2.wait_with_output().unwrap();
    assert!(!String::from_utf8_lossy(&get2_out.stdout).contains("ghp_RAM_ONLY_SECRET_42"), "RAM cache still served credential after lock!");
}

#[test]
fn test_docker_flags_tunnel_unset_home_and_prereq() {
    let tmp = TempDir::new("misc-cli");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    // Docker missing flag value & unknown flag fail cleanly
    let docker_missing_o = sq_cmd(&home, tmp.path()).args(["docker", "images", "-o"]).output().unwrap();
    assert!(!docker_missing_o.status.success(), "docker images -o without value must fail");

    let docker_bad_flag = sq_cmd(&home, tmp.path()).args(["docker", "images", "--not-a-real-flag"]).output().unwrap();
    assert!(!docker_bad_flag.status.success(), "docker images unknown flag must fail");

    // Docker push help & flag validation
    let docker_push_help = sq_cmd(&home, tmp.path()).args(["docker", "push", "--help"]).output().unwrap();
    assert!(docker_push_help.status.success());
    let dp_help_out = String::from_utf8_lossy(&docker_push_help.stdout);
    assert!(dp_help_out.contains("sq docker push") && dp_help_out.contains("single-use"), "{}", dp_help_out);

    let docker_push_missing_acc = sq_cmd(&home, tmp.path()).args(["docker", "push", "ghcr.io/u/app:1", "-a"]).output().unwrap();
    assert!(!docker_push_missing_acc.status.success(), "docker push -a without value must fail");

    let docker_push_bad_reg = sq_cmd(&home, tmp.path()).args(["docker", "push", "ghcr.io/u/app:1", "-r", "bad/registry"]).output().unwrap();
    assert!(!docker_push_bad_reg.status.success(), "docker push with invalid registry host must fail");

    // Tunnel status with HOME unset fails closed instead of using /tmp/.squirrel
    let tunnel_no_home = Command::new(sq_bin()).current_dir(tmp.path()).env_remove("HOME").args(["tunnel", "status"]).output().unwrap();
    assert!(!tunnel_no_home.status.success(), "sq tunnel status must fail when HOME is unset");

    // sq prereq runs cleanly and checks fzf + kubectl
    let prereq = sq_cmd(&home, tmp.path()).args(["prereq"]).output().unwrap();
    assert!(prereq.status.success(), "sq prereq failed: {}", String::from_utf8_lossy(&prereq.stderr));
    let prereq_out = String::from_utf8_lossy(&prereq.stdout);
    assert!(prereq_out.contains("fzf") && prereq_out.contains("kubectl"), "unexpected prereq output:\n{}", prereq_out);
}

#[test]
fn test_port_lists_and_searches_listening_ports() {
    let tmp = TempDir::new("port");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let sq = |args: &[&str]| sq_cmd(&home, tmp.path()).arg("port").args(args).output().unwrap();
    let text = |o: &Output| String::from_utf8_lossy(&o.stdout).into_owned();

    let help = sq(&[]);
    assert!(help.status.success() && text(&help).contains("sq port <command>"));
    for bad in [&["show", "nope"][..], &["nope"], &["0"], &["65536"], &["80", "81"], &["show", "local", "x"]] {
        assert_eq!(sq(bad).status.code(), Some(1), "sq port {:?} must be refused", bad);
    }

    // the rest needs ss or lsof
    if !["ss", "lsof"].iter().any(|bin| Command::new(bin).arg("-v").output().is_ok()) {
        return;
    }
    let local = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let public = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let (tcp, udp) = (local.local_addr().unwrap().port().to_string(), public.local_addr().unwrap().port().to_string());
    let pid = std::process::id().to_string();
    let has = |out: &str, scope: &str, port: &str, proto: &str| {
        out.lines().any(|l| {
            let cols: Vec<&str> = l.split_whitespace().collect();
            cols.starts_with(&[scope, port, proto]) && cols.contains(&pid.as_str())
        })
    };

    let all = text(&sq(&["show"]));
    assert!(has(&all, "local", &tcp, "tcp") && has(&all, "public", &udp, "udp"), "{}", all);
    let only_local = text(&sq(&["show", "local"]));
    assert!(has(&only_local, "local", &tcp, "tcp") && !has(&only_local, "public", &udp, "udp"));
    let only_public = text(&sq(&["show", "public"]));
    assert!(has(&only_public, "public", &udp, "udp") && !has(&only_public, "local", &tcp, "tcp"));

    assert!(has(&text(&sq(&[&tcp])), "local", &tcp, "tcp"));
    assert!(has(&text(&sq(&[&format!("{}%", &tcp[..3])])), "local", &tcp, "tcp"));
    drop(local);
    assert_eq!(sq(&[&tcp]).status.code(), Some(1), "a free port is exit code 1");
}

/// A typo in a script must not look like success, and an odd argument must not end in a crash.
#[test]
fn test_unknown_command_and_odd_arguments() {
    use std::os::unix::ffi::OsStrExt;
    let tmp = TempDir::new("unknown");
    let sq = |args: &[&std::ffi::OsStr]| {
        let out = sq_cmd(tmp.path(), tmp.path()).args(args).output().unwrap();
        (out.status.code(), String::from_utf8_lossy(&out.stdout).to_string(), String::from_utf8_lossy(&out.stderr).to_string())
    };
    let (code, stdout, stderr) = sq(&["y-secrets".as_ref()]);
    assert_eq!((code, stdout.as_str()), (Some(1), ""), "{}", stderr);
    assert!(stderr.contains("unknown command: y-secrets") && stderr.contains("sq y-secret"), "{}", stderr);
    let (code, _, stderr) = sq(&["linux".as_ref(), "firewal".as_ref()]);
    assert!(code == Some(1) && stderr.contains("sq linux firewall"), "{}", stderr);
    let (code, _, stderr) = sq(&["ls".as_ref(), std::ffi::OsStr::from_bytes(b"caf\xe9")]);
    assert!(code == Some(1) && stderr.contains("argument 2 is not valid UTF-8"), "{}", stderr);
    for help in [&[][..], &["help".as_ref()], &["--help".as_ref()]] {
        let (code, stdout, _) = sq(help);
        assert!(code == Some(0) && stdout.contains("usage:"));
    }
}

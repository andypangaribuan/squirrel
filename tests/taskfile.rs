/*
 * Tests for `.taskfile`: what it deletes, what it refuses, and which binaries it would publish.
 * Every test works on a copy of the file in a temporary folder with a `$HOME` of its own. Nothing runs in this repository,
 * and nothing is sent anywhere: `upload` only runs with `--dry-run`, against a GitHub that exists in the test.
 */

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

const VERSION_LINE: &str = "const VERSION: &str = ";

/// A folder with `home/`, `bin/` (stand-ins for programs) and `repo/`, a small repository with this `.taskfile`.
struct Lab(PathBuf);

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Lab {
    /// `None` when this machine has no bash or no git: the test is skipped.
    fn new() -> Option<Lab> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        for tool in ["bash", "git"] {
            if Command::new(tool).arg("--version").output().is_err() {
                eprintln!("skipped: {} is not installed here", tool);
                return None;
            }
        }
        let dir = std::env::temp_dir().join(format!("sq-taskfile-{}-{}", std::process::id(), COUNTER.fetch_add(1, Ordering::Relaxed)));
        fs::create_dir(&dir).unwrap();
        // on macOS the temporary folder is behind a link
        let lab = Lab(dir.canonicalize().unwrap());
        fs::create_dir(lab.path("home")).unwrap();
        lab.write("repo/Cargo.toml", "[package]\nname = \"squirrel\"\n");
        lab.write("repo/Cargo.lock", "");
        lab.write("repo/src/main.rs", &format!("{}\"{}\";\n", VERSION_LINE, sq_version()));
        lab.write("repo/src/old.rs", "");
        lab.write("repo/src/release_key.pub", "# no key\n");
        lab.write("repo/AGENTS.md", &format!("- **`sq` (`squirrel`):** `{}`\n", sq_version()));
        lab.write("repo/.gitignore", ".releases/*\ntarget/*\n");
        fs::copy(concat!(env!("CARGO_MANIFEST_DIR"), "/.taskfile"), lab.path("repo/.taskfile")).unwrap();
        lab.bash_ok(
            "repo",
            "git init -q --bare ../origin.git && git init -q && git add -A && git commit -q -m one \
             && git remote add origin ../origin.git && git push -q -u origin HEAD",
        );
        Some(lab)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn write(&self, name: &str, content: &str) {
        let file = self.path(name);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, content).unwrap();
    }

    /// bash with these arguments, started in the folder `cwd` of the lab.
    fn bash(&self, cwd: &str, args: &[&str]) -> Output {
        let mut cmd = Command::new("bash");
        // a git hook or a devbox shell around these tests must not lead them to the real repository
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().starts_with("GIT") {
                cmd.env_remove(name);
            }
        }
        for name in ["DEVBOX_SHELL_ENABLED", "SQ_RELEASE_KEY", "TASKFILE_ONLY_FUNCTIONS", "XDG_CONFIG_HOME"] {
            cmd.env_remove(name);
        }
        for (name, value) in [("GIT_AUTHOR_NAME", "test"), ("GIT_COMMITTER_NAME", "test"), ("GIT_CONFIG_NOSYSTEM", "1")] {
            cmd.env(name, value);
        }
        for name in ["GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL"] {
            cmd.env(name, "test@example.com");
        }
        let path = format!("{}:{}", self.path("bin").display(), std::env::var("PATH").unwrap());
        cmd.env("HOME", self.path("home")).env("PATH", path).env("LAB", &self.0).env("SQ", env!("CARGO_BIN_EXE_sq"));
        cmd.args(args).current_dir(self.path(cwd)).stdin(std::process::Stdio::null()).output().unwrap()
    }

    fn bash_ok(&self, cwd: &str, script: &str) -> String {
        let out = self.bash(cwd, &["-c", script]);
        assert!(out.status.success(), "{}\n{}", script, text(&out));
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    /// Run `script` in the repository with the functions of `.taskfile`.
    fn functions(&self, script: &str) -> Output {
        self.bash("repo", &["-c", &format!("TASKFILE_ONLY_FUNCTIONS=1; . ./.taskfile; {}", script)])
    }

    /// Every file and folder below `name`, sorted.
    fn tree(&self, name: &str) -> String {
        self.bash_ok(name, "find . -path ./.git -prune -o -print | LC_ALL=C sort")
    }
}

fn text(out: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

/// What the sq of this test run prints as its version.
fn sq_version() -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_sq")).arg("version").output().unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

#[test]
fn test_unknown_task_fails_and_lists_the_tasks() {
    let Some(lab) = Lab::new() else { return };
    let out = lab.bash("repo", &["./.taskfile", "nonsense"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    for part in ["unknown task: nonsense", "\n  check ", "\n  release-linux ", "\n  upload "] {
        assert!(text(&out).contains(part), "{}", text(&out));
    }

    let out = lab.bash("repo", &["./.taskfile", "--help"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(text(&out).contains("\n  check ") && !text(&out).contains("unknown"), "{}", text(&out));
}

#[test]
fn test_new_version_in_the_docs_leaves_history_alone() {
    let Some(lab) = Lab::new() else { return };
    let (old, new) = (sq_version(), "9.8.7");
    let doc = |v: &str, kept: &str| {
        format!(
            "Prints `{v}`, v{v}, {v}\n1{v} and {v}1 are other numbers\nWorkers of {kept} and older\n(sq `{kept}` and older). They stay\n"
        )
    };
    lab.write("repo/md/01.md", &doc(&old, &old));
    lab.write("repo/README.md", &format!("toolkit (`v{}`)\n", old));
    // `docs` itself builds the PDF, which this test does not
    let out = lab.functions(&format!("main() {{ echo \"task $1\"; }}; __sync_docs {}", new));
    assert!(out.status.success() && text(&out).contains("task docs"), "{}", text(&out));
    let read = |name: &str| fs::read_to_string(lab.path(name)).unwrap();
    let expected = doc(new, &old).replace(&format!("1{new} and {new}1"), &format!("1{old} and {old}1"));
    assert_eq!(read("repo/md/01.md"), expected);
    assert_eq!(read("repo/README.md"), format!("toolkit (`v{}`)\n", new));
    assert_eq!(read("repo/AGENTS.md"), format!("- **`sq` (`squirrel`):** `{}`\n", new));
}

#[test]
fn test_rmd_only_deletes_in_the_repository() {
    let Some(lab) = Lab::new() else { return };
    // the home folder has the same names in it: ~/.devbox is the toolchain of every project
    for file in [".cargo/bin/cargo", ".devbox/global/rust/devbox.json", ".rustup/settings.toml", "target/keep"] {
        lab.write(&format!("home/{}", file), "keep");
        lab.write(&format!("repo/{}", file), "delete");
    }
    let (home, repo) = (lab.tree("home"), lab.tree("repo"));
    let refused = |file: &str, why: &str| {
        let out = lab.bash("home", &[file, "rmd"]);
        assert_eq!(out.status.code(), Some(1), "{}", text(&out));
        assert!(text(&out).contains(why), "{}", text(&out));
    };

    refused("../repo/.taskfile", "run this task in");
    assert_eq!((lab.tree("home"), lab.tree("repo")), (home.clone(), repo.clone()));
    lab.bash_ok("home", "ln -s ../repo/.taskfile .taskfile");
    refused("./.taskfile", "run this task in");
    lab.bash_ok("home", "rm .taskfile && cp ../repo/.taskfile .taskfile");
    refused("./.taskfile", "is not the squirrel repository");
    // not even when the home folder is a repository itself
    lab.bash_ok("home", "git init -q && cp -R ../repo/src ../repo/Cargo.toml .");
    refused("./.taskfile", "is not the squirrel repository");
    lab.bash_ok("home", "rm -rf .taskfile .git src Cargo.toml");
    assert_eq!((lab.tree("home"), lab.tree("repo")), (home.clone(), repo.clone()));

    // in the repository, also in a folder of it: says what it deletes, and deletes only that
    let out = lab.bash("repo/src", &["../.taskfile", "rmd"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let listed: Vec<String> = [".cargo", ".devbox", ".rustup", "target"].map(|d| lab.path("repo").join(d).display().to_string()).into();
    assert_eq!(text(&out), format!("deleting:\n  {}\n", listed.join("\n  ")));
    assert!(listed.iter().all(|d| !PathBuf::from(d).exists()));
    assert!(lab.path("repo/src/main.rs").exists());
    assert_eq!(lab.tree("home"), home);
}

/// The two ways an old or a wrong binary could be published: `.releases` was only compared by date, and a build that failed
/// its checks was left there.
#[test]
fn test_upload_only_takes_binaries_built_from_this_code() {
    let Some(lab) = Lab::new() else { return };
    if !cfg!(any(target_os = "linux", all(target_os = "macos", target_arch = "aarch64"))) {
        return eprintln!("skipped: there is no release binary for this machine");
    }
    // the sq of this test run stands in for what cargo or cross would build
    let build = |instead_of_a_build: &str| {
        lab.functions(&format!(
            "__run_devbox() {{ mkdir -p \"${{built%/*}}\" && cp \"$SQ\" \"$built\"; {}; }}; __verify_macos_portable() {{ :; }}; \
             __build_release \"$(__native_asset)\"",
            instead_of_a_build
        ))
    };
    let reason = |version: &str| {
        let out = lab.functions(&format!("__stale_reason \"$(__native_asset)\" {} \"$(__source_id)\"", version));
        text(&out).trim().to_string()
    };
    let binary = lab.path("repo/.releases").join(text(&lab.functions("__native_asset")).trim());
    let version = sq_version();

    assert!(reason(&version).ends_with("is missing"));
    let out = build(":");
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(reason(&version), "");
    assert!(reason("999.0.0").ends_with(&format!("is version {}, not 999.0.0", version)));

    // code that changed, with a date from before the build; a deleted file; and back again
    lab.bash_ok("repo", "echo '// changed' >> src/main.rs && touch -t 200001010000 src/main.rs");
    assert!(reason(&version).ends_with("was built from other code"));
    lab.bash_ok("repo", "git checkout -q src/main.rs && rm src/old.rs");
    assert!(reason(&version).ends_with("was built from other code"));
    lab.bash_ok("repo", "git checkout -q src/old.rs");
    assert_eq!(reason(&version), "");

    // a binary that was replaced, or that nobody knows the origin of
    let note = binary.with_extension("build");
    assert!(note.exists());
    fs::write(&binary, [fs::read(&binary).unwrap(), b"x".to_vec()].concat()).unwrap();
    assert!(reason(&version).ends_with("was changed after it was built"));
    fs::remove_file(&note).unwrap();
    assert!(reason(&version).starts_with("nothing says what"));

    // a build that is not what it has to be never gets into .releases
    let refused = |out: Output, why: &str| {
        assert!(!out.status.success() && text(&out).contains(why), "{}", text(&out));
        assert!(!binary.exists() && !note.exists());
    };
    refused(build("echo '// changed' >> src/main.rs"), "the source code changed while");
    lab.write("repo/src/main.rs", &format!("{}\"999.0.0\";\n", VERSION_LINE));
    refused(build(":"), &format!("is version {}, not 999.0.0", version));
    refused(build("echo text > \"$built\""), "is a program for an unknown system");
    refused(build("return 1"), "");
}

#[test]
fn test_upload_dry_run_checks_and_tests_first() {
    let Some(lab) = Lab::new() else { return };
    // devbox writes down what it is asked to run. The others only have to be there: nothing here may reach the network
    lab.write("bin/devbox", "#!/bin/sh\necho \"$*\" >> \"$LAB/log\"\ncase \"$*\" in *\"$FAIL\"*) exit 1 ;; esac\n");
    for tool in ["curl", "jq", "plutil", "ssh-keygen"] {
        lab.write(&format!("bin/{}", tool), "#!/bin/sh\necho \"$0 was called\" >&2\nexit 1\n");
    }
    lab.bash_ok("bin", "chmod +x *");
    // `latest` is what GitHub says is the latest release
    let dry_run = |latest: &str, fail: &str| {
        let _ = fs::remove_file(lab.path("log"));
        let out = lab.functions(&format!(
            "export FAIL='{}' GITHUB_TOKEN=none; __json() {{ [[ \"$1\" != tag_name ]] || echo {}; }}; \
             __gh_call() {{ __GH_STATUS=200; [[ \"$2\" != */git/ref/tags/* ]] || __GH_STATUS=404; }}; \
             printf '\\n' | __upload --dry-run",
            fail, latest
        ));
        (out, fs::read_to_string(lab.path("log")).unwrap())
    };
    lab.bash_ok("repo", "git tag v0.0.1 && git push -q origin v0.0.1");

    let (out, log) = dry_run("v0.0.1", "nothing fails");
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains(&format!("plan for v{}", sq_version())), "{}", text(&out));
    let order: Vec<_> = ["cargo check", "cargo clippy", "cargo fmt --check", "cargo test"].map(|c| log.find(c)).into();
    assert!(order.iter().all(Option::is_some) && order.is_sorted(), "{}", log);
    assert!(!text(&out).contains("was called"), "{}", text(&out));

    for (fail, tests_ran) in [("cargo clippy", false), ("cargo test", true)] {
        let (out, log) = dry_run("v0.0.1", fail);
        assert!(!out.status.success());
        assert!(text(&out).contains("the code did not pass") && !text(&out).contains("plan for"), "{}", text(&out));
        assert_eq!(log.contains("cargo test"), tests_ran, "{}", log);
    }
    // nothing was written, committed or created
    assert_eq!(lab.bash_ok("repo", "git status --porcelain --ignored && git rev-list --count --all"), "1");
    assert_eq!(lab.tree("home"), ".");

    // the last release has a key that is gone now: whoever installed it could not update any more
    fs::remove_file(lab.path("bin/ssh-keygen")).unwrap();
    if Command::new("ssh-keygen").args(["-l", "-f", "/dev/null"]).output().is_err() {
        return eprintln!("skipped: ssh-keygen is not installed here");
    }
    lab.write("repo/src/release_key.pub", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFxczBojc5OedjNSR5MzNSpuMOqg0RdilB9RRBZdtlXH lost\n");
    lab.bash_ok(
        "repo",
        "git commit -q -a -m two && git tag v0.0.2 && git checkout -q v0.0.1 src/release_key.pub && git commit -q -a -m three",
    );
    lab.bash_ok("repo", "git push -q origin HEAD v0.0.2");
    let warning = "every installed sq v0.0.2 only accepts a release signed with SHA256:+vyluWDW9Hh9CnOzXIBYylVEfv8XgmOE8E2MggIenXI";
    let (out, _) = dry_run("v0.0.2", "nothing fails");
    assert!(out.status.success() && text(&out).contains("create the key"), "{}", text(&out));
    assert!(text(&out).contains(warning), "{}", text(&out));
    let (out, _) = dry_run("v0.0.1", "nothing fails");
    assert!(out.status.success() && !text(&out).contains("every installed sq"), "{}", text(&out));
    assert_eq!(lab.tree("home"), ".");
}

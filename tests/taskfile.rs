/*
 * Tests for `.taskfile`: what it deletes, what it refuses, and which binaries it would publish.
 * Every test works on a copy of the file in a temporary folder with a `$HOME` of its own. Nothing runs in this repository,
 * and nothing is sent anywhere: `upload` pushes to a repository in that folder, and the GitHub it talks to is a function
 * of the test.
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
        for name in ["DEVBOX_SHELL_ENABLED", "TASKFILE_ONLY_FUNCTIONS", "XDG_CONFIG_HOME"] {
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

/// The name of the release binary for this machine. `None` when there is none, as for an Intel Mac: the test is skipped.
fn native_asset(lab: &Lab) -> Option<String> {
    let name = text(&lab.functions("__native_asset")).trim().to_string();
    if name.is_empty() || cfg!(all(target_os = "macos", not(target_arch = "aarch64"))) {
        eprintln!("skipped: there is no release binary for this machine");
        return None;
    }
    Some(name)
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
    let Some(native) = native_asset(&lab) else { return };
    // the sq of this test run stands in for what cargo or cross would build
    let build = |instead_of_a_build: &str| {
        lab.functions(&format!(
            "__run_devbox() {{ mkdir -p \"${{built%/*}}\" && cp \"$SQ\" \"$built\"; {}; }}; __verify_macos_portable() {{ :; }}; \
             codesign() {{ :; }}; __build_release \"$(__native_asset)\"",
            instead_of_a_build
        ))
    };
    let reason = |version: &str| {
        let out = lab.functions(&format!("__stale_reason \"$(__native_asset)\" {} \"$(__source_id)\"", version));
        text(&out).trim().to_string()
    };
    let binary = lab.path("repo/.releases").join(native);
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
    for tool in ["curl", "jq", "plutil"] {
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
}

/// The binaries of a release: name, first bytes of the file. Real ones are only there for this machine.
const BINARIES: [(&str, &[u8]); 3] = [
    ("sq-darwin-arm64", b"\xcf\xfa\xed\xfe\x0c\0\0\x01"),
    ("sq-linux-x86_64", b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0\x03\0\x3e\0"),
    ("sq-linux-aarch64", b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0\x03\0\xb7\0"),
];

/// From the question to the published release, on any machine that can push: nothing but the repository, the binaries and
/// the GitHub token is needed.
#[test]
fn test_upload_publishes_the_three_binaries() {
    let Some(lab) = Lab::new() else { return };
    let Some(native) = native_asset(&lab) else { return };
    // the docs task gives a new PDF, the others have nothing to do
    lab.write("bin/devbox", "#!/bin/sh\ncase \"$*\" in *docs/guide*) echo new > docs/squirrel-guide.pdf ;; esac\n");
    for tool in ["curl", "jq", "plutil"] {
        lab.write(&format!("bin/{}", tool), "#!/bin/sh\necho \"$0 was called\" >&2\nexit 1\n");
    }
    lab.bash_ok("bin", "chmod +x *");
    for file in ["README.md", "md/01.md", "docs/squirrel-guide.pdf"] {
        lab.write(&format!("repo/{}", file), "old\n");
    }
    lab.bash_ok("repo", "git add -A && git commit -q -m docs && git push -q");

    // GitHub: writes down what it is asked for, and gives the checksum of a file it got (`$SPOILT`: a wrong one)
    let github = r#"
        __gh_call() {
          echo "$1 ${2##*/}" >> "$LAB/calls"
          __GH_STATUS=200 DIGEST=""
          case "$1 $2" in
            GET*/git/ref/tags/*) __GH_STATUS=404 ;;
            POST*) __GH_STATUS=201 ;;
            DELETE*) __GH_STATUS=204 ;;
          esac
          if [[ "$2" == *name=* ]]; then
            for file in "$@"; do :; done
            DIGEST="sha256:$(__sha256_of "${file#@}")"
            [[ "$2" == *"name=$SPOILT" ]] && DIGEST="sha256:0"
          fi
        }
        __json() {
          case "$1" in
            tag_name) echo v0.0.1 ;;
            id) echo 7 ;;
            upload_url) echo "https://example.com/assets{?name,label}" ;;
            digest) echo "$DIGEST" ;;
            html_url) echo "https://example.com/v" ;;
          esac
        }"#;
    let upload = |answer: &str, spoilt: &str| {
        let _ = fs::remove_file(lab.path("calls"));
        let script = format!("export GITHUB_TOKEN=none SPOILT='{}'; {}; printf '\\n{}\\n' | __upload", spoilt, github, answer);
        let out = lab.functions(&script);
        assert!(!text(&out).contains("was called"), "{}", text(&out));
        (out, fs::read_to_string(lab.path("calls")).unwrap())
    };
    let commits = || lab.bash_ok("repo", "git log --format=%s origin/HEAD..HEAD; git status --porcelain; git log --format=%s -2 @{u}");
    lab.bash_ok("repo", "git remote set-head origin -a");

    // where it was built from is noted next to each file, as `release` and `release-linux` do it
    let version = sq_version();
    let put = |name: &str, head: &[u8]| {
        let file = lab.path("repo/.releases").join(name);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        if name == native {
            fs::copy(env!("CARGO_BIN_EXE_sq"), &file).unwrap();
        } else {
            fs::write(&file, [head, version.as_bytes()].concat()).unwrap();
        }
        let note = r#"printf 'source %s\nsha256 %s\n' "$(__source_id)" "$(__sha256_of "$f")" > "$f.build""#;
        assert!(lab.functions(&format!("f=.releases/{}; {}", name, note)).status.success());
    };

    // only a yes starts it: Enter alone changes nothing
    let (out, calls) = upload("", "");
    assert!(out.status.success() && text(&out).contains("cancelled: nothing changed"), "{}", text(&out));
    assert!(calls.lines().all(|c| c.starts_with("GET ")), "{}", calls);
    assert_eq!(commits(), "docs\none");

    // not on a Mac, and nobody brought its binary: everything up to the push is done, nothing is released
    let (mac, linux) = (BINARIES[0], &BINARIES[1..]);
    linux.iter().for_each(|(name, head)| put(name, head));
    let released = format!("release v{}\ndocs", version);
    if cfg!(target_os = "linux") {
        let (out, calls) = upload("y", "");
        assert_eq!(out.status.code(), Some(1), "{}", text(&out));
        for part in ["pause: sq-darwin-arm64", "not an error", "git pull && ./.taskfile upload"] {
            assert!(text(&out).contains(part), "{}", text(&out));
        }
        assert!(calls.lines().all(|c| c.starts_with("GET ")), "{}", calls);
        assert_eq!(commits(), released);
    }

    // an upload that goes wrong leaves no release behind
    put(mac.0, mac.1);
    let start = format!("GET squirrel\nGET latest\nGET v{}\nPOST releases\nPOST assets?name=sq-darwin-arm64\n", version);
    let (out, calls) = upload("y", "sq-linux-x86_64");
    assert!(!out.status.success() && text(&out).contains("upload of sq-linux-x86_64 failed"), "{}", text(&out));
    assert_eq!(calls, format!("{}POST assets?name=sq-linux-x86_64\nDELETE 7\n", start));

    // all three are there: published, in the end and not before
    let (out, calls) = upload("y", "");
    assert!(out.status.success() && text(&out).contains(&format!("published v{}", version)), "{}", text(&out));
    assert_eq!(calls, format!("{}POST assets?name=sq-linux-x86_64\nPOST assets?name=sq-linux-aarch64\nPATCH 7\n", start));
    assert_eq!(commits(), released);
    assert_eq!(lab.tree("home"), ".");
}

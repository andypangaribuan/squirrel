/*
 * What `sq git` and `sq y-secret` must never do: commit, push, delete or approve something the user was not shown.
 * Every test works in throwaway repositories with a local bare repository as the remote, and with its own `$HOME`.
 */

use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

const ENCRYPTED: &str = "# SQUIRREL:ENCRYPTED:v1:AAAAAAAAAAAAAAAAAAAAAA==:AAAAAAAAAAAAAAAA:AAAAAAAAAAAAAAAAAAAAAA==\n";
const PLAIN: &str = "DB_PASS: made-up\n";

/// A clone (`repo`) of a bare repository (`remote.git`) with a few files, all pushed.
struct Lab {
    root: PathBuf,
    repo: PathBuf,
}

impl Lab {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let name = format!("sq-safety-{}-{}-{}", label, std::process::id(), COUNTER.fetch_add(1, Ordering::Relaxed));
        let root = std::env::temp_dir().join(name);
        fs::create_dir_all(root.join("home")).unwrap();
        let root = fs::canonicalize(root).unwrap();
        fs::write(root.join("home/.gitconfig"), "[user]\nname = Test\nemail = test@example.com\n[init]\ndefaultBranch = main\n").unwrap();
        let lab = Lab { repo: root.join("repo"), root };
        lab.git_in(&lab.root, &["init", "-q", "--bare", "remote.git"]);
        lab.git_in(&lab.root, &["init", "-q", "repo"]);
        lab.git(&["remote", "add", "origin", lab.root.join("remote.git").to_str().unwrap()]);
        for file in ["config.yml", "README.md", "docs/guide.md"] {
            lab.write(file, "first\n");
        }
        lab.git(&["add", "-A"]);
        lab.git(&["commit", "-qm", "initial"]);
        lab.git(&["push", "-qu", "origin", "main"]);
        lab
    }

    fn command(&self, program: &str, folder: &Path) -> Command {
        let home = self.root.join("home");
        let mut cmd = Command::new(program);
        cmd.current_dir(folder).env("HOME", &home).env("XDG_CONFIG_HOME", home.join(".config"));
        cmd.env("GIT_CONFIG_GLOBAL", home.join(".gitconfig")).env("GIT_CONFIG_NOSYSTEM", "1");
        cmd.env("GIT_TERMINAL_PROMPT", "0").env("GIT_EDITOR", "true").env_remove("GIT_DIR").env_remove("GIT_INDEX_FILE");
        cmd
    }

    fn try_git(&self, folder: &Path, args: &[&str]) -> (bool, String) {
        let out = self.command("git", folder).args(["-c", "protocol.file.allow=always"]).args(args).output().unwrap();
        (out.status.success(), format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
    }

    fn git_in(&self, folder: &Path, args: &[&str]) -> String {
        let (ok, text) = self.try_git(folder, args);
        assert!(ok, "git {:?} failed: {}", args, text);
        text
    }

    fn git(&self, args: &[&str]) -> String {
        self.git_in(&self.repo, args)
    }

    /// Runs sq in a folder and returns its exit code and everything it printed, without the colors.
    fn sq_in(&self, folder: &Path, args: &[impl AsRef<OsStr>], answer: &str) -> (i32, String) {
        let mut cmd = self.command(env!("CARGO_BIN_EXE_sq"), folder);
        let mut child = cmd.args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        // sq may end without reading the answer
        let _ = child.stdin.take().unwrap().write_all(answer.as_bytes());
        let out = child.wait_with_output().unwrap();
        let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        let without_color =
            text.split('\x1b').enumerate().map(|(i, t)| if i == 0 { t } else { t.split_once('m').map_or(t, |(_, rest)| rest) });
        (out.status.code().unwrap_or(-1), without_color.collect())
    }

    fn sq(&self, args: &[&str]) -> (i32, String) {
        self.sq_in(&self.repo, args, "")
    }

    fn write(&self, path: &str, text: &str) {
        let path = self.repo.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn read(&self, path: &str) -> String {
        fs::read_to_string(self.repo.join(path)).unwrap_or_default()
    }

    /// Somebody else commits and pushes these files.
    fn upstream(&self, files: &[(&str, &str)]) {
        let other = self.root.join("other");
        if !other.exists() {
            self.git_in(&self.root, &["clone", "-q", "remote.git", "other"]);
        }
        self.git_in(&other, &["pull", "-q"]);
        for (path, text) in files {
            fs::create_dir_all(other.join(path).parent().unwrap()).unwrap();
            fs::write(other.join(path), text).unwrap();
        }
        self.git_in(&other, &["add", "-A", "-f"]);
        self.git_in(&other, &["commit", "-qm", "from somebody else"]);
        self.git_in(&other, &["push", "-q"]);
    }

    /// Subject and files of the newest commit on the remote.
    fn pushed(&self) -> Vec<String> {
        let args = ["-c", "core.quotePath=false", "show", "--format=%s", "--name-only", "--no-renames", "main"];
        let text = self.git_in(&self.root.join("remote.git"), &args);
        text.lines().filter(|l| !l.is_empty()).map(str::to_string).collect()
    }

    fn status(&self) -> String {
        self.git(&["status", "--porcelain", "--untracked-files=all"])
    }

    /// Checks that sq stopped with an error that has these texts, and that nothing was committed, staged or pushed.
    fn refuses(&self, args: &[&str], texts: &[&str]) -> String {
        let state = || (self.pushed(), self.git(&["rev-parse", "HEAD"]), self.status());
        let before = state();
        let (code, output) = self.sq(args);
        assert_eq!(code, 1, "sq {:?} must fail: {}", args, output);
        for text in texts {
            assert!(output.contains(text), "sq {:?} does not say {:?}: {}", args, text, output);
        }
        assert_eq!(state(), before, "sq {:?} changed something: {}", args, output);
        output
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn test_save_stops_for_a_name_that_matches_no_changed_file() {
    let lab = Lab::new("typo");
    lab.write("config.yml", "second\n");
    lab.write("README.md", "second\n");
    lab.write("private-notes.txt", "private\n");

    lab.refuses(&["git", "-s", "fix port", "confg.yml"], &["confg.yml", "did you mean config.yml?"]);
    lab.refuses(&["git", "-s", "fix", "port", "confg.yml"], &["did you mean config.yml?"]);
    lab.refuses(&["git", "-s", "fix port", "--", "config.yml", "wat"], &["wat  matches no changed file"]);
    lab.refuses(&["git", "-s", "fix port", "docs/guide.md"], &["docs/guide.md  has no changes"]);
    lab.refuses(&["git", "-s", "fix port", "src/*.rs"], &["src/*.rs  matches no changed file"]);
    lab.refuses(&["git", "-s", "fix port", ""], &["is empty"]);
    lab.refuses(&["git", "-s", "--dry-run", "fix port"], &["Unknown option: --dry-run"]);

    let (code, output) = lab.sq(&["git", "-s", "fix port", "config.yml"]);
    assert_eq!(code, 0, "{}", output);
    assert!(output.contains("M  config.yml") && output.contains("not committed: 2 other changed files"), "{}", output);
    assert_eq!(lab.pushed(), ["fix port", "config.yml"]);
    assert_eq!(lab.status(), " M README.md\n?? private-notes.txt\n");

    let (code, output) = lab.sq(&["git", "-s", "everything", "else"]);
    assert_eq!(code, 0, "{}", output);
    assert_eq!(lab.pushed(), ["everything else", "README.md", "private-notes.txt"]);
}

#[test]
fn test_save_takes_names_as_they_are() {
    let lab = Lab::new("names");
    let names = ["my file.txt", "it's \"q\".txt", "a[1].txt", "-dash.txt", "Größe 日本.md", "two\nlines.txt", ":colon.txt"];
    for name in names.iter().chain(&["a1.txt", "other.txt"]) {
        lab.write(name, "new\n");
    }
    for name in names {
        let (code, output) = lab.sq(&["git", "-s", "add it", "--", name]);
        assert_eq!(code, 0, "{:?}: {}", name, output);
        let files = lab.git_in(&lab.root.join("remote.git"), &["show", "--format=", "--name-only", "-z", "main"]);
        assert_eq!(files.trim_end_matches('\0'), name);
    }
    assert_eq!(lab.status(), "?? a1.txt\n?? other.txt\n");

    // From a subfolder: relative names, folders and patterns
    lab.write("docs/guide.md", "second\n");
    lab.write("docs/new/one.md", "new\n");
    lab.write("docs/new/two.txt", "new\n");
    let docs = lab.repo.join("docs");
    assert_eq!(lab.sq_in(&docs, &["git", "-s", "one", "new/*.md", "../a1.txt"], "").0, 0);
    assert_eq!(lab.pushed(), ["one", "a1.txt", "docs/new/one.md"]);
    assert_eq!(lab.sq_in(&docs, &["git", "-s", "rest of docs", "."], "").0, 0);
    assert_eq!(lab.pushed(), ["rest of docs", "docs/guide.md", "docs/new/two.txt"]);
    assert_eq!(lab.status(), "?? other.txt\n");

    // A file that is gone, and one that is only gone from git
    lab.git(&["rm", "-q", "docs/guide.md"]);
    assert_eq!(lab.sq(&["git", "-s", "drop the guide", "docs/guide.md"]).0, 0);
    assert_eq!(lab.pushed(), ["drop the guide", "docs/guide.md"]);
    lab.write(".gitignore", "config.yml\n");
    lab.git(&["rm", "-q", "--cached", "config.yml"]);
    assert_eq!(lab.sq(&["git", "-s", "keep it local", "config.yml", ".gitignore"]).0, 0);
    assert_eq!(lab.pushed(), ["keep it local", ".gitignore", "config.yml"]);
    assert_eq!(lab.read("config.yml"), "first\n");
}

#[test]
fn test_unknown_arguments_are_errors_in_every_mode() {
    let lab = Lab::new("options");
    lab.write("config.yml", "second\n");
    for args in [
        "-z --nofetch",
        "-d --stat",
        "-s --amend",
        "-p --bogus",
        "-r --soft",
        "-b --bogus",
        "-l --bogus",
        "account ls --bogus",
        "account add --bogus",
        "account rm --bogus",
        "account lock --bogus",
        "edit --bogus",
        "resolve --bogus",
    ] {
        let args: Vec<&str> = ["git"].into_iter().chain(args.split(' ')).collect();
        lab.refuses(&args, &[args[args.len() - 1]]);
    }
    for args in ["-z extra", "-p extra", "-b main extra", "account ls extra", "account add extra", "account rm a extra", "edit a extra"] {
        let args: Vec<&str> = ["git"].into_iter().chain(args.split(' ')).collect();
        lab.refuses(&args, &["Unexpected extra argument: extra"]);
    }
    lab.refuses(&["git", "-l", "5", "10"], &["Invalid argument: '10'"]);
    lab.refuses(&["git", "-l", "10", "-n", "5"], &["Invalid argument: '-n'"]);
    lab.refuses(&["git", "-r", "-y", "config.yml"], &["takes no file names", "git restore --staged --worktree -- 'config.yml'"]);
    lab.refuses(&["git", "-d", "confg.yml"], &["No such file or folder: 'confg.yml', did you mean config.yml?"]);
    assert!(lab.sq(&["git", "-d", "config.yml"]).1.contains("second"));
}

#[test]
fn test_reset_lists_everything_it_touches_and_touches_nothing_else() {
    let lab = Lab::new("reset");
    let settings = "[status]\nshowUntrackedFiles = no\nrelativePaths = false\n[core]\nquotePath = true\n[submodule]\nrecurse = true\n";
    fs::write(lab.root.join("home/.gitconfig"), format!("{}[user]\nname = Test\nemail = test@example.com\n", settings)).unwrap();
    lab.write("config.yml", "second\n");
    lab.write("drafts/one.md", "work\n");
    lab.write("drafts/deep/two.md", "work\n");
    lab.write("grün.txt", "work\n");
    // Ignored only by a file that the reset deletes itself
    lab.write(".gitignore", ".env\n");
    lab.write(".env", "TOKEN=made-up\n");
    // Another repository in here, and an empty folder
    lab.git(&["init", "-q", "tool"]);
    lab.write("tool/work.txt", "work\n");
    fs::create_dir(lab.repo.join("empty")).unwrap();

    let (code, output) = lab.sq_in(&lab.repo, &["git", "-r"], "n\n");
    assert_eq!(code, 0);
    let listed = ["M  config.yml", "?  drafts/  (2 files)", "?  grün.txt", "?  .gitignore", "tool/  (another git repository)", "cancelled"];
    for text in listed.iter().chain(&["undo 1 modified/staged file, delete 4 untracked files"]) {
        assert!(output.contains(text), "{:?} is missing: {}", text, output);
    }
    assert_eq!((lab.read("config.yml"), lab.read("drafts/one.md")), ("second\n".into(), "work\n".into()));

    let (code, output) = lab.sq(&["git", "-r", "-y"]);
    assert_eq!(code, 0, "{}", output);
    assert!(output.contains("?  drafts/  (2 files)") && output.contains("deleted 4 untracked files"), "{}", output);
    for gone in ["drafts", "grün.txt", ".gitignore"] {
        assert!(!lab.repo.join(gone).exists(), "{} is still there", gone);
    }
    assert_eq!((lab.read("config.yml"), lab.read(".env")), ("first\n".into(), "TOKEN=made-up\n".into()));
    assert!(lab.repo.join("tool/work.txt").exists() && lab.repo.join("tool/.git").exists() && lab.repo.join("empty").exists());
}

#[test]
fn test_reset_shows_ignored_files_that_it_replaces() {
    let lab = Lab::new("replace");
    fs::write(lab.repo.join(".git/info/exclude"), "local.cfg\ncache\n").unwrap();
    lab.write("local.cfg", "my settings\n");
    lab.write("cache/one", "x\n");
    lab.write("cache/two", "x\n");
    lab.upstream(&[("local.cfg", "theirs\n"), ("cache", "a file\n")]);
    let (_, output) = lab.sq_in(&lab.repo, &["git", "-r"], "n\n");
    assert!(output.contains("!  local.cfg") && output.contains("!  cache/  (2 files)"), "{}", output);
    assert!(output.contains("replace 3 ignored files"), "{}", output);
    assert_eq!(lab.read("local.cfg"), "my settings\n");
    assert_eq!(lab.sq(&["git", "-r", "-y"]).0, 0);
    assert_eq!((lab.read("local.cfg"), lab.read("cache")), ("theirs\n".into(), "a file\n".into()));

    // Dropping the commit that took a file out of git brings the old one back
    fs::write(lab.repo.join(".git/info/exclude"), "config.yml\n").unwrap();
    lab.git(&["rm", "-q", "--cached", "config.yml"]);
    lab.git(&["commit", "-qm", "keep it local"]);
    lab.write("config.yml", "my settings\n");
    let (_, output) = lab.sq_in(&lab.repo, &["git", "-r"], "n\n");
    assert!(output.contains("drop 1 unpushed commit, replace 1 ignored file") && output.contains("!  config.yml"), "{}", output);
    assert_eq!(lab.read("config.yml"), "my settings\n");
    assert_eq!(lab.sq(&["git", "-r", "-y"]).0, 0);

    // Never into another repository
    lab.git(&["init", "-q", "tool"]);
    lab.write("tool/work.txt", "work\n");
    lab.upstream(&[("tool/work.txt", "theirs\n")]);
    lab.refuses(&["git", "-r", "-y"], &["nothing was reset", "tool/ is another git repository"]);
    assert_eq!(lab.read("tool/work.txt"), "work\n");
}

#[test]
fn test_reset_never_deletes_a_clone_that_replaced_a_tracked_file() {
    for (label, staged, marked) in [("clone", false, false), ("clone-staged", true, false), ("clone-marked", false, true)] {
        let lab = Lab::new(label);
        symlink("/nowhere", lab.repo.join("lib")).unwrap();
        lab.git(&["add", "-A"]);
        lab.git(&["commit", "-qm", "a link"]);
        lab.git(&["push", "-q"]);
        if marked {
            lab.git(&["update-index", "--assume-unchanged", "lib"]);
        }
        // Somebody works in a clone in its place, with a commit that is nowhere else
        fs::remove_file(lab.repo.join("lib")).unwrap();
        lab.git(&["clone", "-q", "../remote.git", "lib"]);
        lab.git_in(&lab.repo.join("lib"), &["commit", "-q", "--allow-empty", "-m", "only here"]);
        lab.write("config.yml", "second\n");
        if staged {
            lab.git(&["add", "lib"]);
        }
        lab.refuses(&["git", "-r", "-y"], &["nothing was reset", "lib/ is another git repository"]);
        assert!(lab.git_in(&lab.repo.join("lib"), &["log", "--format=%s"]).contains("only here"), "{}", label);
        assert_eq!(lab.read("config.yml"), "second\n");
    }

    // A clone in the place of a tracked folder
    let lab = Lab::new("clone-folder");
    fs::remove_dir_all(lab.repo.join("docs")).unwrap();
    lab.git(&["clone", "-q", "../remote.git", "docs"]);
    lab.write("docs/work.txt", "work\n");
    lab.refuses(&["git", "-r", "-y"], &["nothing was reset", "docs/ is another git repository"]);
    assert!(lab.repo.join("docs/.git").exists() && lab.read("docs/work.txt") == "work\n");

    // A real submodule is no obstacle, and neither is a clone that git was only told about
    let lab = Lab::new("submodule");
    lab.git(&["submodule", "add", "-q", "../remote.git", "lib"]);
    lab.git(&["commit", "-qam", "a submodule"]);
    lab.git(&["push", "-q"]);
    lab.git_in(&lab.repo.join("lib"), &["commit", "-q", "--allow-empty", "-m", "only here"]);
    lab.git(&["clone", "-q", "../remote.git", "new"]);
    lab.git(&["add", "new"]);
    lab.write("config.yml", "second\n");
    let (code, output) = lab.sq(&["git", "-r", "-y"]);
    assert!(code == 0 && output.contains("lib  (the submodule stays on its commit"), "{}", output);
    assert!(lab.git_in(&lab.repo.join("lib"), &["log", "--format=%s"]).contains("only here"));
    assert!(lab.repo.join("new/.git").exists() && lab.read("config.yml") == "first\n");
}

#[test]
fn test_reset_shows_what_it_replaces_without_incoming_commits() {
    let listed = |lab: &Lab, texts: &[&str]| {
        let (code, output) = lab.sq_in(&lab.repo, &["git", "-r"], "n\n");
        assert_eq!(code, 0, "{}", output);
        for text in texts {
            assert!(output.contains(text), "{:?} is missing: {}", text, output);
        }
    };

    // A folder with ignored files where the repository has a link, also when the link is marked
    for marked in [false, true] {
        let lab = Lab::new("link");
        symlink("/nowhere", lab.repo.join("storage")).unwrap();
        lab.git(&["add", "-A"]);
        lab.git(&["commit", "-qm", "a link"]);
        lab.git(&["push", "-q"]);
        fs::write(lab.repo.join(".git/info/exclude"), "*.log\n").unwrap();
        if marked {
            lab.git(&["update-index", "--assume-unchanged", "storage"]);
        }
        fs::remove_file(lab.repo.join("storage")).unwrap();
        lab.write("storage/app.log", "data\n");
        lab.write("storage/old/app.log", "data\n");
        listed(&lab, &["!  storage/  (2 files)", "replace 2 ignored files", "ignored files to replace with the ones from origin/main"]);
        assert_eq!(lab.read("storage/old/app.log"), "data\n");
        assert_eq!(fs::read_dir(lab.repo.join(".git")).unwrap().filter(|f| f.as_ref().unwrap().path().ends_with("index")).count(), 1);
    }

    // An ignored file where the repository has a folder
    let lab = Lab::new("folder");
    fs::write(lab.repo.join(".git/info/exclude"), "docs\n").unwrap();
    fs::remove_dir_all(lab.repo.join("docs")).unwrap();
    lab.write("docs", "my notes\n");
    listed(&lab, &["D  docs/guide.md", "!  docs", "replace 1 ignored file"]);
    assert_eq!(lab.read("docs"), "my notes\n");

    // A file that was taken out of git and is ignored now
    let lab = Lab::new("local");
    fs::write(lab.repo.join(".git/info/exclude"), "config.yml\n").unwrap();
    lab.git(&["rm", "-q", "--cached", "config.yml"]);
    lab.write("config.yml", "my settings\n");
    listed(&lab, &["D  config.yml", "!  config.yml", "replace 1 ignored file"]);
    assert_eq!(lab.read("config.yml"), "my settings\n");
    assert_eq!(lab.sq(&["git", "-r", "-y"]).0, 0);
    assert_eq!(lab.read("config.yml"), "first\n");
}

#[test]
fn test_settings_do_not_hide_changes() {
    let lab = Lab::new("settings");
    lab.git_in(&lab.root, &["init", "-q", "lib"]);
    for number in ["one", "two"] {
        fs::write(lab.root.join("lib/file"), number).unwrap();
        lab.git_in(&lab.root.join("lib"), &["add", "-A"]);
        lab.git_in(&lab.root.join("lib"), &["commit", "-qm", number]);
    }
    lab.git(&["submodule", "--quiet", "add", lab.root.join("lib").to_str().unwrap(), "lib"]);
    lab.git(&["commit", "-qm", "add lib"]);
    lab.git(&["push", "-q"]);
    for (key, value) in [("status.showUntrackedFiles", "no"), ("diff.ignoreSubmodules", "all"), ("submodule.recurse", "true")] {
        lab.git(&["config", key, value]);
    }
    let lib = lab.repo.join("lib");
    lab.git_in(&lib, &["checkout", "-q", "HEAD~1"]);
    lab.write("lib/new.txt", "work\n");
    lab.write("notes.txt", "new\n");

    let (_, output) = lab.sq(&["git", "-z", "--no-fetch"]);
    for text in ["modified (1):\n  M  lib", "untracked (1):\n  ?  notes.txt", "submodules with changes inside (1):\n  M  lib"] {
        assert!(output.contains(text), "{:?} is missing: {}", text, output);
    }
    let (code, output) = lab.sq(&["git", "-s", "older lib"]);
    assert_eq!(code, 0, "{}", output);
    assert!(output.contains("changes inside the submodule lib"), "{}", output);
    assert_eq!(lab.pushed(), ["older lib", "lib", "notes.txt"]);

    // The work inside the submodule survives a reset
    lab.write("notes.txt", "second\n");
    let (code, output) = lab.sq(&["git", "-r", "-y"]);
    assert_eq!(code, 0, "{}", output);
    assert!(output.contains("lib  (changes inside a submodule)"), "{}", output);
    assert_eq!((lab.read("notes.txt"), lab.read("lib/new.txt")), ("new\n".into(), "work\n".into()));

    // So does the commit it is on, and then nothing was undone
    lab.git_in(&lib, &["checkout", "-q", "-"]);
    let (code, output) = lab.sq(&["git", "-r", "-y"]);
    assert_eq!(code, 0, "{}", output);
    assert!(output.contains("nothing to reset") && output.contains("lib  (the submodule stays on its commit"), "{}", output);
    assert_eq!(lab.read("lib/file"), "two");
}

#[test]
fn test_save_checks_every_commit_it_would_push() {
    let lab = Lab::new("commits");
    let blocked = ["unencrypted secret file(s) in commits that are not pushed yet", "secret in here", "git reset --soft"];

    // The newest commit, then an older one; encrypting the file does not help
    lab.write("k8s/.secret.yml", PLAIN);
    lab.git(&["add", "-A"]);
    lab.git(&["commit", "-qm", "secret in here"]);
    lab.write("k8s/.secret.yml", ENCRYPTED);
    lab.refuses(&["git", "-s", "encrypt"], &blocked);
    lab.git(&["commit", "-qam", "encrypt"]);
    lab.refuses(&["git", "-s"], &blocked);
    // Neither does deleting it
    lab.git(&["rm", "-q", "k8s/.secret.yml"]);
    lab.git(&["commit", "-qm", "delete"]);
    let output = lab.refuses(&["git", "-s"], &blocked);

    // The printed command helps
    let undo = output.lines().find(|l| l.trim().starts_with("git reset --soft")).unwrap().trim();
    lab.git(&undo.split(' ').skip(1).collect::<Vec<_>>());
    lab.write("k8s/.secret.yml", ENCRYPTED);
    let (code, output) = lab.sq(&["git", "-s", "encrypted"]);
    assert_eq!(code, 0, "{}", output);
    assert_eq!(lab.pushed(), ["encrypted", "k8s/.secret.yml"]);

    // Only in the result of a merge, in none of the merged branches
    lab.git(&["switch", "-qc", "side"]);
    lab.git(&["commit", "-q", "--allow-empty", "-m", "side"]);
    lab.git(&["switch", "-q", "main"]);
    lab.git(&["merge", "-q", "--no-ff", "--no-commit", "side"]);
    lab.write("k8s/.secret.yml", PLAIN);
    lab.git(&["commit", "-qam", "secret in here"]);
    lab.write("k8s/.secret.yml", ENCRYPTED);
    lab.refuses(&["git", "-s"], &blocked[..2]);
    lab.git(&["reset", "-q", "--hard", "origin/main"]);

    // Another branch that this push would send too
    lab.git(&["switch", "-qC", "side"]);
    lab.git(&["push", "-qu", "origin", "side"]);
    lab.write("k8s/.secret.yml", PLAIN);
    lab.git(&["commit", "-qam", "secret in here"]);
    lab.git(&["switch", "-q", "main"]);
    lab.write("README.md", "second\n");
    lab.git(&["config", "push.default", "matching"]);
    lab.refuses(&["git", "-s"], &blocked[..2]);
    lab.git(&["config", "push.default", "simple"]);

    // A backup of `git filter-branch`, when everything below refs/ is pushed
    lab.git(&["update-ref", "refs/original/refs/heads/side", "side"]);
    lab.git(&["branch", "-qD", "side"]);
    lab.git(&["config", "remote.origin.push", "refs/*:refs/*"]);
    lab.refuses(&["git", "-s"], &blocked[..2]);
    lab.git(&["config", "--unset", "remote.origin.push"]);
    assert_eq!(lab.sq(&["git", "-s", "only main"]).0, 0);

    // Added by a hook, after the first check
    let hook = lab.repo.join(".git/hooks/pre-commit");
    fs::write(&hook, format!("#!/bin/sh\nprintf '{}' > x.yml\nmkdir -p x && mv x.yml x/.secret.yml && git add x\n", PLAIN.trim_end()))
        .unwrap();
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
    lab.write("README.md", "third\n");
    let (code, output) = lab.sq(&["git", "-s", "secret in here"]);
    assert_eq!(code, 1);
    assert!(output.contains("committed, but NOT pushed") && output.contains("x/.secret.yml"), "{}", output);
    assert_eq!(lab.pushed()[0], "only main");
    assert_eq!(lab.sq(&["git", "-s", "--allow-secret"]).0, 0);
}

#[test]
fn test_save_asks_the_server_what_it_has() {
    let lab = Lab::new("server");
    let bare = |name: &str| {
        lab.git_in(&lab.root, &["init", "-q", "--bare", name]);
        lab.root.join(name).to_str().unwrap().to_string()
    };
    let refs = |name: &str| lab.git_in(&lab.root.join(name), &["for-each-ref"]);
    lab.write(".secret.yml", PLAIN);
    lab.git(&["add", "-A"]);
    lab.git(&["commit", "-qm", "secret in here"]);
    lab.write(".secret.yml", ENCRYPTED);
    lab.git(&["commit", "-qam", "encrypted"]);
    assert_eq!(lab.sq(&["git", "-s", "--allow-secret"]).0, 0);

    // The server has the old commit already: nothing new leaks. A file with the name of a commit changes nothing.
    lab.write("HEAD", "second\n");
    let (code, output) = lab.sq(&["git", "-s", "second"]);
    assert_eq!((code, lab.pushed()), (0, vec!["second".to_string(), "HEAD".to_string()]), "{}", output);

    // Pushes go to another server, which has nothing of it
    let blocked = ["unencrypted secret file(s) in commits that are not pushed yet", ".secret.yml  in commit", "filter-repo"];
    lab.git(&["remote", "set-url", "--push", "origin", &bare("public.git")]);
    lab.write("README.md", "third\n");
    let output = lab.refuses(&["git", "-s", "third"], &blocked);
    assert!(!output.contains("git reset --soft"), "it was pushed before: {}", output);
    // The remote has another address now
    lab.git(&["config", "--unset", "remote.origin.pushurl"]);
    lab.git(&["remote", "set-url", "origin", &bare("moved.git")]);
    lab.refuses(&["git", "-s", "third"], &blocked);
    // One of two servers has it
    let old = lab.root.join("remote.git").to_str().unwrap().to_string();
    lab.git(&["config", "remote.origin.pushurl", &old]);
    lab.git(&["config", "--add", "remote.origin.pushurl", "../moved.git"]);
    lab.refuses(&["git", "-s", "third"], &blocked);
    assert!(refs("public.git").is_empty() && refs("moved.git").is_empty());

    // A server that has everything is no problem, even if this clone never heard of its branches
    lab.git_in(&lab.root.join("remote.git"), &["push", "-q", "--mirror", "../moved.git"]);
    lab.git(&["config", "--unset-all", "remote.origin.pushurl"]);
    lab.git(&["remote", "set-url", "origin", &old]);
    lab.git(&["remote", "add", "moved", "../moved.git"]);
    lab.git(&["config", "branch.main.pushRemote", "moved"]);
    let (code, output) = lab.sq(&["git", "-s", "third"]);
    assert_eq!(code, 0, "{}", output);
    assert!(refs("moved.git").contains(lab.git(&["rev-parse", "HEAD"]).trim()));
    lab.git(&["config", "--unset", "branch.main.pushRemote"]);

    // The server does not answer: the commit is made, but not pushed
    fs::rename(lab.root.join("remote.git"), lab.root.join("away.git")).unwrap();
    lab.write("README.md", "fourth\n");
    let (code, output) = lab.sq(&["git", "-s", "fourth"]);
    assert!(code == 1 && output.contains("committed, but NOT pushed: could not check the commits for secrets"), "{}", output);
    assert_eq!(lab.git(&["log", "-1", "--format=%s"]).trim(), "fourth");
    fs::rename(lab.root.join("away.git"), lab.root.join("remote.git")).unwrap();
    assert_eq!(lab.sq(&["git", "-s"]).0, 0);
    assert_eq!(lab.pushed()[0], "fourth");
}

/// A commit is not new because this clone has not heard of the branch that has it.
#[test]
fn test_save_gets_what_only_the_server_has() {
    let lab = Lab::new("behind");
    let remote = lab.root.join("remote.git");
    lab.write(".secret.yml", PLAIN);
    lab.git(&["add", "-A"]);
    lab.git(&["commit", "-qm", "secret in here"]);
    lab.write(".secret.yml", ENCRYPTED);
    lab.git(&["commit", "-qam", "encrypted"]);
    assert_eq!(lab.sq(&["git", "-s", "--allow-secret"]).0, 0);
    // These settings make a fetch change more than it is asked to
    lab.git(&["config", "fetch.prune", "true"]);
    lab.git(&["config", "fetch.pruneTags", "true"]);
    lab.git(&["tag", "only-here"]);

    // Somebody else pushed since
    lab.upstream(&[("theirs.txt", "theirs\n")]);
    lab.git_in(&lab.root.join("other"), &["tag", "theirs"]);
    lab.git_in(&lab.root.join("other"), &["push", "-q", "origin", "theirs"]);
    let refs = lab.git(&["for-each-ref"]);
    let fetched = lab.repo.join(".git/FETCH_HEAD");
    let before = fs::read(&fetched).ok();
    lab.git(&["switch", "-qc", "feature"]);
    lab.write("README.md", "mine\n");
    let (code, output) = lab.sq(&["git", "-s", "mine"]);
    assert!(code == 0 && output.contains("getting new commits from the server") && output.contains("✓ pushed"), "{}", output);
    let after = lab.git(&["for-each-ref"]);
    let others: Vec<&str> = after.lines().filter(|line| !line.ends_with("/feature")).collect();
    assert_eq!((others, fs::read(&fetched).ok()), (refs.lines().collect(), before), "nothing but commits comes in");

    // Only a tag has the old commit, and one that is really new is still found
    lab.git_in(&remote, &["tag", "old", "main"]);
    lab.git_in(&remote, &["update-ref", "-d", "refs/heads/feature"]);
    lab.git_in(&lab.root.join("other"), &["switch", "-q", "--orphan", "empty"]);
    lab.git_in(&lab.root.join("other"), &["commit", "-q", "--allow-empty", "-m", "empty"]);
    lab.git_in(&lab.root.join("other"), &["push", "-qf", "origin", "empty:main"]);
    lab.git(&["reflog", "expire", "--expire=now", "--all"]);
    lab.git(&["gc", "-q", "--prune=now"]);
    lab.write("README.md", "mine again\n");
    let (code, output) = lab.sq(&["git", "-s", "mine again"]);
    assert!(code == 0 && output.matches("getting new commits").count() == 2, "{}", output);
    lab.write("new/.secret.yml", PLAIN);
    lab.git(&["add", "-A"]);
    lab.git(&["commit", "-qm", "secret in here"]);
    lab.write("new/.secret.yml", ENCRYPTED);
    let output = lab.refuses(&["git", "-s"], &["not pushed yet", "new/.secret.yml  in commit"]);
    assert_eq!(output.matches("in commit").count(), 2, "one line, and the title: {}", output);
    lab.git(&["reset", "-q", "--hard", "HEAD^"]);

    // The server cannot send them: then it is not said that the old commits are new
    lab.git_in(&remote, &["update-ref", "-d", "refs/heads/feature"]);
    lab.git_in(&remote, &["tag", "-d", "old", "theirs"]);
    lab.git_in(&lab.root.join("other"), &["switch", "-q", "main"]);
    lab.git_in(&lab.root.join("other"), &["push", "-qf", "origin", "main"]);
    lab.upstream(&[("theirs.txt", "again\n")]);
    let tree = lab.git_in(&remote, &["rev-parse", "main^{tree}"]);
    fs::remove_file(remote.join("objects").join(&tree[..2]).join(tree[2..].trim())).unwrap();
    lab.write("README.md", "third\n");
    let (code, output) = lab.sq(&["git", "-s", "third"]);
    assert!(code == 1 && output.contains("committed, but NOT pushed: could not check the commits for secrets"), "{}", output);
    assert!(output.contains("the server did not say if it has that commit") && !output.contains("filter-repo"), "{}", output);
}

#[test]
fn test_save_pushes_where_git_is_set_up_to_push() {
    let lab = Lab::new("fork");
    let settings: [&[&str]; 3] = [
        &["config", "remote.pushDefault", "fork"],
        &["config", "branch.feature.pushRemote", "fork"],
        // The branch had an upstream, which was deleted after the merge
        &["config", "branch.feature.remote", "fork"],
    ];
    for (i, setting) in settings.iter().enumerate() {
        let fork = format!("fork{}.git", i);
        lab.git_in(&lab.root, &["init", "-q", "--bare", &fork]);
        lab.git(&["remote", "add", "fork", &format!("../{}", fork)]);
        lab.git(&["switch", "-qc", "feature"]);
        lab.git(setting);
        lab.write("README.md", &format!("change {}\n", i));
        let (code, output) = lab.sq(&["git", "-s", "for the fork"]);
        assert_eq!(code, 0, "{}", output);
        assert!(lab.git_in(&lab.root.join(&fork), &["for-each-ref"]).contains("refs/heads/feature"), "{:?}", setting);
        assert!(!lab.git_in(&lab.root.join("remote.git"), &["for-each-ref"]).contains("feature"), "{:?}", setting);
        lab.git(&["switch", "-q", "main"]);
        lab.git(&["branch", "-qD", "feature"]);
        lab.git(&["remote", "remove", "fork"]);
        let _ = lab.try_git(&lab.repo, &["config", "--unset", "remote.pushDefault"]);
    }
}

/// `git push` ends with exit code 0 also when its settings name everything but this branch.
#[test]
fn test_save_says_pushed_only_when_a_server_has_it() {
    let lab = Lab::new("arrived");
    let server = |branch: &str| {
        let (ok, id) = lab.try_git(&lab.root.join("remote.git"), &["rev-parse", "--verify", "--quiet", &format!("refs/heads/{}", branch)]);
        ok.then(|| id.trim().to_string())
    };
    let head = || lab.git(&["rev-parse", "HEAD"]).trim().to_string();

    // Made from a local branch that was merged and deleted since
    lab.git(&["switch", "-qc", "develop"]);
    lab.git(&["switch", "-qc", "feature", "--track", "develop"]);
    lab.git(&["branch", "-qD", "develop"]);
    assert_eq!(lab.git(&["config", "branch.feature.remote"]).trim(), ".");
    lab.write("README.md", "one\n");
    let (code, output) = lab.sq(&["git", "-s", "one"]);
    assert!(code == 0 && output.contains("✓ pushed successfully") && output.contains("set up to track 'origin/feature'"), "{}", output);
    assert_eq!(server("feature"), Some(head()));

    // It follows a local branch: up to date with it says nothing about a server
    lab.git(&["branch", "-q", "--set-upstream-to=main"]);
    lab.git(&["switch", "-qc", "other", "--track", "main"]);
    let (code, output) = lab.sq(&["git", "-s"]);
    assert!(code == 0 && output.contains("nothing pushed: other follows main") && !output.contains('✓'), "{}", output);
    assert!(output.contains("To send it: git push -u origin other"), "{}", output);
    assert!(lab.sq(&["git", "-z", "--no-fetch"]).1.contains("⚠ main is a branch of this repository, not of a server"));
    for (default, there) in [("current", "other"), ("upstream", "main")] {
        lab.git(&["config", "push.default", default]);
        lab.write("README.md", default);
        let (code, output) = lab.sq(&["git", "-s", "two"]);
        assert!(code == 1 && output.contains("✓ committed") && output.contains("✗ NOT pushed: git sent nothing of other"), "{}", output);
        assert!(output.contains(&format!("to push it to {} in this repository", there)) && !output.contains("✓ pushed"), "{}", output);
    }
    assert_eq!(server("other"), None);

    // The settings name other branches: the printed command helps
    lab.git(&["branch", "-q", "--unset-upstream"]);
    lab.git(&["push", "-q", "origin", "main:develop"]);
    lab.git(&["branch", "-q", "--set-upstream-to=origin/develop"]);
    for setting in [["push.default", "matching"], ["remote.origin.push", "refs/heads/main:refs/heads/main"]] {
        lab.git(&["config", setting[0], setting[1]]);
        lab.write("README.md", setting[1]);
        let (code, output) = lab.sq(&["git", "-s", "three"]);
        assert!(code == 1 && output.contains("✗ NOT pushed") && output.contains("name other branches"), "{}", output);
        let command = output.lines().find_map(|l| l.strip_prefix("To send it: git ")).unwrap_or_default().to_string();
        assert_eq!(command, "push origin other:develop", "{}", output);
        lab.git(&command.split(' ').collect::<Vec<_>>());
        assert_eq!(server("develop"), Some(head()));
    }

    // The reason of a refusal
    lab.git(&["config", "--unset", "remote.origin.push"]);
    lab.git(&["config", "push.default", "simple"]);
    lab.git(&["switch", "-qC", "main", "origin/main"]);
    lab.upstream(&[("config.yml", "theirs\n")]);
    lab.write("README.md", "mine\n");
    let (code, output) = lab.sq(&["git", "-s", "mine"]);
    assert!(code == 1 && output.contains("refs/heads/main -> main: [rejected] (fetch first)") && output.contains("hint:"), "{}", output);
}

#[test]
fn test_save_checks_folders_whatever_they_are_called() {
    let lab = Lab::new("folders");
    for path in ["target/.secret.yml", "node_modules/x/.secret.yaml"] {
        lab.write(path, PLAIN);
        lab.refuses(&["git", "-s", "build"], &["unencrypted secret file(s) detected", path]);
        // What git ignores is not pushed, unless it is in the index already
        lab.write(".git/info/exclude", "target\nnode_modules\n");
        lab.git(&["add", "-f", path]);
        lab.refuses(&["git", "-s", "build"], &["unencrypted secret file(s) detected", path]);
        lab.git(&["rm", "-q", "--cached", path]);
        lab.write(".git/info/exclude", "");
        fs::remove_file(lab.repo.join(path)).unwrap();
    }
    lab.write("target/.secret.yml", PLAIN);
    lab.write(".gitignore", "target\n");
    assert_eq!(lab.sq(&["git", "-s", "ignore target"]).0, 0);
    assert_eq!(lab.pushed(), ["ignore target", ".gitignore"]);
}

#[test]
fn test_a_failing_git_status_is_not_a_clean_repository() {
    let lab = Lab::new("broken");
    lab.write("config.yml", "second\n");
    fs::write(lab.repo.join(".git/index"), "garbage").unwrap();
    for args in [&["git", "-z", "--no-fetch"][..], &["git", "-s", "x"], &["git", "-r", "-y"], &["git", "-d", "config.yml"]] {
        let (code, output) = lab.sq(args);
        assert_eq!(code, 1, "sq {:?}: {}", args, output);
        assert!(output.contains("index file smaller than expected"), "sq {:?}: {}", args, output);
        assert!(!output.contains("clean") && !output.contains("✓ no"), "sq {:?}: {}", args, output);
    }
    assert_eq!(lab.read("config.yml"), "second\n");
}

#[test]
fn test_pull_reports_local_changes_that_conflict() {
    let lab = Lab::new("pull");
    lab.upstream(&[("config.yml", "theirs\n")]);
    lab.write("README.md", "mine\n");
    let (code, output) = lab.sq(&["git", "-p"]);
    assert_eq!(code, 0, "{}", output);
    assert!(output.contains("✓ pulled successfully"), "{}", output);
    assert_eq!((lab.read("config.yml"), lab.read("README.md")), ("theirs\n".into(), "mine\n".into()));

    lab.upstream(&[("README.md", "theirs\n")]);
    let (code, output) = lab.sq(&["git", "-p"]);
    assert_eq!(code, 1, "{}", output);
    assert!(output.contains("your local changes conflict") && output.contains("U  README.md"), "{}", output);
    assert!(output.contains("git stash drop") && !output.contains('✓'), "{}", output);
    lab.refuses(&["git", "-p"], &["resolve the open conflicts first"]);
}

#[test]
fn test_ignored_files_are_never_replaced_by_a_pull_or_another_branch() {
    let lab = Lab::new("ignored");
    fs::write(lab.repo.join(".git/info/exclude"), "local.cfg\ncache\n").unwrap();
    lab.write("local.cfg", "my settings\n");
    lab.write("cache/one", "x\n");
    lab.upstream(&[("local.cfg", "theirs\n"), ("cache", "a file\n")]);
    lab.write("README.md", "second\n");
    lab.refuses(&["git", "-p"], &["not pulled: origin/main has files of its own", "!  local.cfg", "!  cache/  (1 file)"]);
    assert_eq!((lab.read("local.cfg"), lab.read("cache/one")), ("my settings\n".into(), "x\n".into()));

    fs::remove_dir_all(lab.repo.join("cache")).unwrap();
    fs::rename(lab.repo.join("local.cfg"), lab.repo.join("mine")).unwrap();
    let (code, output) = lab.sq(&["git", "-p"]);
    assert!(code == 0 && output.contains("pulled successfully"), "{}", output);
    assert_eq!((lab.read("local.cfg"), lab.read("README.md")), ("theirs\n".into(), "second\n".into()));
    let (code, output) = lab.sq(&["git", "-p"]);
    assert!(code == 0 && output.contains("already up to date"), "{}", output);

    // A branch where the file is not in git, and back
    lab.git(&["switch", "-qC", "before", "HEAD~1"]);
    lab.write("local.cfg", "my settings\n");
    lab.refuses(&["git", "-b", "main"], &["would be overwritten", "local.cfg"]);
    assert_eq!(lab.read("local.cfg"), "my settings\n");
    fs::remove_file(lab.repo.join("local.cfg")).unwrap();
    assert_eq!(lab.sq(&["git", "-b", "main"]).0, 0);
    assert_eq!(lab.read("local.cfg"), "theirs\n");
}

#[test]
fn test_foreign_text_is_shown_without_control_characters() {
    let lab = Lab::new("text");
    lab.git(&["commit", "-q", "--allow-empty", "-m", "a\x1b]52;c;ZWNobw==\x07b"]);
    lab.write("README.md", "a\x1b[2Kb\tc\n");
    for args in [&["git", "-z"][..], &["git", "-d"], &["git", "-r"]] {
        let out = lab.command(env!("CARGO_BIN_EXE_sq"), &lab.repo).args(args).stdin(Stdio::null()).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(!text.contains("\x1b]52") && !text.contains('\x07') && !text.contains("\x1b[2K"), "{:?}: {:?}", args, text);
        let shown = if args[1] == "-d" { "a\\u{1b}[2Kb\tc" } else { "a\\u{1b}]52;c;ZWNobw==" };
        assert!(text.contains(shown), "{:?}: {:?}", args, text);
    }
}

#[test]
fn test_reset_never_leaves_a_running_operation_behind() {
    let lab = Lab::new("unfinished");
    lab.git(&["switch", "-qc", "side"]);
    for text in ["side one\n", "side two\n"] {
        lab.write("config.yml", text);
        lab.git(&["commit", "-qam", text.trim()]);
    }
    lab.git(&["switch", "-q", "main"]);
    lab.write("config.yml", "main\n");
    lab.git(&["commit", "-qam", "main"]);

    let rebase = ["rebase", "side"];
    let picks = ["cherry-pick", "side~1", "side"];
    for (start, name, cancel) in [
        (&rebase[..], "a rebase", "git rebase --abort"),
        (&picks[..], "a cherry-pick of several commits", "git cherry-pick --abort"),
        (&["bisect", "start", "side", "main"][..], "a bisect", "git bisect reset"),
    ] {
        lab.try_git(&lab.repo, start);
        lab.refuses(&["git", "-r", "-y"], &[name, cancel]);
        assert!(lab.sq(&["git", "-z", "--no-fetch"]).1.contains(&format!("{} is not finished", name)));
        lab.git(&cancel.split(' ').skip(1).collect::<Vec<_>>());
        lab.git(&["switch", "-q", "main"]);
    }

    // Git ends these itself with a hard reset
    for (start, name, file) in
        [(["merge", "side"], "end a merge", "MERGE_HEAD"), (["cherry-pick", "side"], "end a cherry-pick", "CHERRY_PICK_HEAD")]
    {
        assert!(!lab.try_git(&lab.repo, &start).0);
        assert!(lab.repo.join(".git").join(file).exists());
        let (code, output) = lab.sq(&["git", "-r", "-y"]);
        assert_eq!(code, 0, "{}", output);
        assert!(output.contains(name) && !lab.repo.join(".git").join(file).exists(), "{}", output);
    }
}

#[test]
fn test_y_secret_is_only_green_when_everything_was_checked() {
    let lab = Lab::new("scan");
    lab.write("app/.secret.yml", ENCRYPTED);
    let scan = |path: &str| lab.sq(&["y-secret", path]);
    assert_eq!(scan("."), (0, "all .secret.yml files are encrypted\n".to_string()));

    // A linked folder is checked if it is inside, and listed if it is not
    symlink("app", lab.repo.join("same")).unwrap();
    assert_eq!(scan(".").0, 0);
    fs::create_dir(lab.root.join("outside")).unwrap();
    symlink(lab.root.join("outside"), lab.repo.join("far")).unwrap();
    let (code, output) = scan(".");
    assert_eq!(code, 2, "{}", output);
    assert!(output.contains("not checked:\n  ./far  link to a folder outside") && !output.contains("all .secret.yml"), "{}", output);
    // A finding is more important than something that was skipped, and a linked start folder is followed
    fs::write(lab.root.join("outside/.secret.yml"), PLAIN).unwrap();
    assert_eq!((scan("far").0, scan("app").0), (1, 0));
    lab.write("target/.secret.yml", PLAIN);
    let (code, output) = scan(".");
    assert!(code == 1 && output.contains("target/.secret.yml") && output.contains("far  link"), "{}", output);
    fs::remove_file(lab.repo.join("target/.secret.yml")).unwrap();
    fs::remove_file(lab.repo.join("far")).unwrap();

    // Root can read everything
    if fs::metadata("/proc/self").is_ok_and(|m| std::os::unix::fs::MetadataExt::uid(&m) != 0) {
        let locked = lab.repo.join("locked");
        fs::create_dir(&locked).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        let (code, output) = scan(".");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(code, 2, "{}", output);
        assert!(output.contains("locked  permission denied"), "{}", output);
    }
    for wrong in [&["y-secret", "--bogus"][..], &["y-secret", "missing"], &["y-secret", "app", "docs"], &["y-secret", ""]] {
        assert_eq!(lab.sq(wrong).0, 1, "{:?}", wrong);
    }
}

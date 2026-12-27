/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! The secret guard of `sq git -s`: no plaintext `.secret.yml` leaves this machine. It looks at the files git would
//! commit and at every commit the push would send, because encrypting a file later does not change older commits.

use super::status::{GitPath, show};
use super::{RETRY_DELAY_SECS, RETRY_MAX_ATTEMPTS, git_account, git_command, is_transient_git_error, run_git};
use crate::cli::kube::secret_crypto;
use crate::cli::y_secret;
use crate::color;
use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

/// Names of secret files, wherever they are (see `y_secret::is_secret_filename`)
const SECRET_FILES: [&str; 2] = [":(top,glob,icase)**/.secret.yml", ":(top,glob,icase)**/.secret.yaml"];

/// A plaintext secret file in a commit that is not on the remote yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leak {
    /// The submodule the commit belongs to, empty for the repository itself
    pub submodule: GitPath,
    pub commit: String,
    pub path: GitPath,
}

/// Plaintext secret files in the folder of the repository. Git is asked which files it would commit, so no folder is
/// left out because of its name.
pub fn in_working_tree(root: &Path) -> Result<BTreeSet<PathBuf>, String> {
    let mut found: BTreeSet<PathBuf> = y_secret::find_unencrypted_secrets(root).into_iter().collect();
    let (files, _) = run_git(git_command(&["ls-files", "-z", "--cached", "--others", "--exclude-standard"]).current_dir(root), &[])?;
    for file in files.split(|b| *b == 0).filter(|f| has_secret_name(f)) {
        let path = root.join(OsStr::from_bytes(file));
        // A deleted file has nothing left to commit, and a folder is another repository
        if std::fs::symlink_metadata(&path).is_ok_and(|m| !m.is_dir()) && y_secret::is_unencrypted_secret_file(&path) {
            found.insert(path);
        }
    }
    Ok(found)
}

/// Looks at the commits a `git push` would send. It runs before the commit and again before the push, and remembers
/// what it found out.
#[derive(Default)]
pub struct CommitCheck {
    /// Commits without a plaintext secret file
    clean: HashSet<String>,
    /// What each server has, by repository and address
    servers: HashMap<(PathBuf, String), Server>,
}

/// The branches and tags of a server.
struct Server {
    /// Id and name (`refs/heads/main`)
    names: Vec<(String, String)>,
    /// The ids of commits and tags that are in this clone too
    here: BTreeSet<String>,
}

impl CommitCheck {
    /// Plaintext secret files in the commits that a push to `remote` would send, oldest first. Without an answer from
    /// the server, the branches this clone knows of it have to do; with `before_push` it is an error.
    pub fn leaks(&mut self, repo: &Path, remote: &str, before_push: bool) -> Result<Vec<Leak>, String> {
        let config = read_config(repo)?;
        let mut leaks = self.leaks_in(repo, remote, &config, before_push)?;
        if config.pushes_submodules() {
            for submodule in submodules(repo)? {
                let folder = repo.join(OsStr::from_bytes(&submodule));
                // Not checked out: it has no commits here that could be pushed
                if !std::fs::symlink_metadata(&folder).is_ok_and(|m| m.is_dir()) || !folder.join(".git").exists() {
                    continue;
                }
                // Git pushes a submodule to the remote of the same name
                for leak in self.leaks(&folder, remote, before_push)? {
                    let nested =
                        [&submodule[..], &leak.submodule[..]].into_iter().filter(|p| !p.is_empty()).collect::<Vec<_>>().join(&b'/');
                    leaks.push(Leak { submodule: nested, ..leak });
                }
            }
        }
        Ok(leaks)
    }

    fn leaks_in(&mut self, repo: &Path, remote: &str, config: &PushConfig, before_push: bool) -> Result<Vec<Leak>, String> {
        let has_head = run_git(&mut object_command(repo, &["rev-parse", "--verify", "--quiet", "HEAD"]), &[]).is_ok();
        let refs: Vec<&str> = has_head.then_some("HEAD").into_iter().chain(config.other_refs(remote).iter().copied()).collect();
        if refs.is_empty() {
            return Ok(Vec::new());
        }

        // The whole history, not only what is new for the branches of the remote: those can be wrong about the server.
        // Most repositories never had such a file, and then nobody has to be asked.
        let commits = rev_list(repo, &refs, &BTreeSet::new())?;
        let commits: Vec<String> = commits.into_iter().filter(|commit| !self.clean.contains(commit)).collect();
        let mut leaks = plaintext_files(repo, &commits)?;
        let found: HashSet<&str> = leaks.iter().map(|leak| leak.commit.as_str()).collect();
        self.clean.extend(commits.iter().filter(|commit| !found.contains(commit.as_str())).cloned());
        if leaks.is_empty() {
            return Ok(leaks);
        }

        let mut pushed: HashSet<String> = HashSet::new();
        for address in push_addresses(repo, remote) {
            let new = match self.new_on_server(repo, &address, &refs, &leaks, before_push) {
                Ok(new) => new,
                Err(e) if before_push => {
                    let why = "an old commit has an unencrypted secret file, and the server did not say if it has that commit";
                    return Err(format!("{}: {}", why, e));
                }
                Err(_) => rev_list(repo, &[&refs[..], &["--not", &format!("--remotes={}", remote)]].concat(), &BTreeSet::new())?,
            };
            pushed.extend(new);
        }
        leaks.retain(|leak| pushed.contains(&leak.commit));
        Ok(leaks)
    }

    /// The commits that a push of `refs` would send to this server. A branch that somebody else pushed to since the last
    /// fetch is not known here, and it can be the only one with an old commit in it: as long as one of the `leaks` looks
    /// new, sq gets what is missing and looks again.
    fn new_on_server(&mut self, repo: &Path, address: &str, refs: &[&str], leaks: &[Leak], patient: bool) -> Result<Vec<String>, String> {
        let server = match self.servers.entry((repo.to_path_buf(), address.to_string())) {
            Entry::Occupied(known) => known.into_mut(),
            Entry::Vacant(place) => place.insert(Server::ask(repo, address, patient)?),
        };
        let leaks: HashSet<&str> = leaks.iter().map(|leak| leak.commit.as_str()).collect();
        let mut new = rev_list(repo, refs, &server.here)?;
        for kind in ["refs/heads/", "refs/tags/"] {
            if new.iter().any(|commit| leaks.contains(commit.as_str())) && server.get_missing(repo, address, kind, patient)? {
                new = rev_list(repo, refs, &server.here)?;
            }
        }
        Ok(new)
    }
}

impl Server {
    fn ask(repo: &Path, address: &str, patient: bool) -> Result<Self, String> {
        let output = ask_server(repo, &["ls-remote", "--", address], "", patient)?;
        // `<id>\t<name>` for every branch and tag
        let output = String::from_utf8_lossy(&output);
        let names = output.lines().filter_map(|line| line.split_once('\t')).map(|(id, name)| (id.to_string(), name.to_string()));
        let mut server = Server { names: names.collect(), here: BTreeSet::new() };
        server.look(repo)?;
        Ok(server)
    }

    /// Looks which of its ids this clone has.
    fn look(&mut self, repo: &Path) -> Result<(), String> {
        let ids: BTreeSet<&str> = self.names.iter().map(|(id, _)| id.as_str()).collect();
        let mut cmd = object_command(repo, &["cat-file", "--batch-check"]);
        // a partial clone would get each missing one by itself
        let (kinds, _) = run_git(cmd.env("GIT_NO_LAZY_FETCH", "1"), lines(&ids).as_bytes())?;
        let kinds = String::from_utf8_lossy(&kinds);
        // `<id> commit <size>`, or `<id> missing` for what somebody else pushed
        let here = kinds
            .lines()
            .filter_map(|line| line.split_once(' '))
            .filter(|(_, kind)| kind.starts_with("commit ") || kind.starts_with("tag "));
        self.here = here.map(|(id, _)| id.to_string()).collect();
        Ok(())
    }

    /// Its branches or tags that are not in this clone. `<name>^{}` is the commit that a tag points to.
    fn missing(&self, kind: &str) -> Vec<&str> {
        let is_missing = |(id, name): &&(String, String)| name.starts_with(kind) && !name.ends_with("^{}") && !self.here.contains(id);
        self.names.iter().filter(is_missing).map(|(_, name)| name.as_str()).collect()
    }

    /// Gets the commits of the branches, or of the tags, that are not here. No branch, no tag and no setting of this clone
    /// changes. `false`: there was nothing to get.
    fn get_missing(&mut self, repo: &Path, address: &str, kind: &str, patient: bool) -> Result<bool, String> {
        let names = self.missing(kind);
        if names.is_empty() {
            return Ok(false);
        }
        println!("{}", color::gray("getting new commits from the server, to see what it has..."));
        let mut args = vec!["-c", "gc.auto=0", "-c", "maintenance.auto=false", "fetch", "--quiet", "--no-tags", "--no-prune"];
        args.extend(["--no-prune-tags", "--no-recurse-submodules", "--no-write-fetch-head", "--stdin", "--", address]);
        ask_server(repo, &args, &lines(names), patient)?;
        self.look(repo)?;
        match self.missing(kind).first() {
            Some(name) => Err(format!("{} changed at this moment", show(name.as_bytes()))),
            None => Ok(true),
        }
    }
}

/// Runs a git command that talks to a server. `patient`: up to three times, when the line is bad.
fn ask_server(repo: &Path, args: &[&str], input: &str, patient: bool) -> Result<Vec<u8>, String> {
    let mut attempt = 1;
    loop {
        match run_git(git_command(args).current_dir(repo), input.as_bytes()) {
            Ok((output, _)) => return Ok(output),
            Err(e) if patient && attempt < RETRY_MAX_ATTEMPTS && is_transient_git_error(&e) => attempt += 1,
            Err(e) => return Err(git_account::redact_url_creds_in_text(&e)),
        }
        thread::sleep(Duration::from_secs(RETRY_DELAY_SECS));
    }
}

/// The addresses a push to this remote goes to. A remote without a name in the settings is an address itself.
fn push_addresses(repo: &Path, remote: &str) -> Vec<String> {
    let found = run_git(git_command(&["remote", "get-url", "--push", "--all", "--", remote]).current_dir(repo), &[]);
    let output = found.map_or(String::new(), |(output, _)| String::from_utf8_lossy(&output).into_owned());
    let addresses: Vec<String> = output.lines().filter(|line| !line.is_empty()).map(str::to_string).collect();
    if addresses.is_empty() { vec![remote.to_string()] } else { addresses }
}

/// The commits below `refs` (names, or git's options for them), oldest first, without those that are below `known` too.
fn rev_list(repo: &Path, refs: &[&str], known: &BTreeSet<String>) -> Result<Vec<String>, String> {
    let args = [&["rev-list", "--reverse", "--topo-order"][..], refs, &["--stdin", "--"]].concat();
    let known = lines(known.iter().map(|id| format!("^{}", id)));
    let (output, _) = run_git(&mut object_command(repo, &args), known.as_bytes())?;
    Ok(String::from_utf8_lossy(&output).lines().map(str::to_string).collect())
}

/// Plaintext secret files that these commits added or changed.
fn plaintext_files(repo: &Path, commits: &[String]) -> Result<Vec<Leak>, String> {
    if commits.is_empty() {
        return Ok(Vec::new());
    }
    // For a merge, `-c` lists the files whose result is in none of the merged commits
    let mut args = vec!["diff-tree", "--stdin", "-r", "-c", "--root", "--no-renames", "--raw", "--no-abbrev", "-z"];
    args.extend(["--ignore-submodules=none", "--always", "--"]);
    args.extend(SECRET_FILES);
    let (output, _) = run_git(&mut object_command(repo, &args), lines(commits).as_bytes())?;
    let (seen, files) = parse_commit_files(&output)?;
    // Git passes over an id it does not understand without a word
    if let Some(missing) = commits.iter().find(|commit| !seen.contains(*commit)) {
        return Err(format!("git did not show commit {}", missing));
    }
    let blobs: BTreeSet<&str> = files.iter().filter(|f| !f.is_link).map(|f| f.blob.as_str()).collect();
    let plain = plaintext_blobs(repo, &blobs)?;
    let leaks = files.iter().filter(|f| f.is_link || plain.contains(&f.blob));
    Ok(leaks.map(|f| Leak { submodule: Vec::new(), commit: f.commit.clone(), path: f.path.clone() }).collect())
}

/// Input for a git command that reads ids from stdin. The last one needs its line break too: `git diff-tree --stdin`
/// ignores a line without it.
fn lines(ids: impl IntoIterator<Item = impl AsRef<str>>) -> String {
    ids.into_iter().map(|id| format!("{}\n", id.as_ref())).collect()
}

/// Looks at the objects as they are: `git replace` changes what is shown here, not what is pushed.
fn object_command(repo: &Path, args: &[&str]) -> std::process::Command {
    let mut cmd = git_command(args);
    cmd.current_dir(repo).env("GIT_NO_REPLACE_OBJECTS", "1");
    cmd
}

/// The git settings that make a plain `git push` send more than the current branch.
#[derive(Debug, Default)]
struct PushConfig(HashMap<String, Vec<String>>);

impl PushConfig {
    fn last(&self, key: &str) -> &str {
        self.0.get(key).and_then(|v| v.last()).map_or("", |v| v.as_str())
    }

    fn is_on(&self, key: &str) -> bool {
        matches!(self.last(key).to_lowercase().as_str(), "true" | "yes" | "on" | "1")
    }

    fn other_refs(&self, remote: &str) -> &'static [&'static str] {
        let refspecs = self.0.get(&format!("remote.{}.push", remote)).map_or(&[][..], |specs| specs);
        // `refs/*` also sends the backups that `git filter-branch` keeps of the old commits
        let is_beyond_branches = |spec: &String| {
            let source = spec.trim_start_matches('+');
            source.starts_with("refs/") && !source.starts_with("refs/heads/") && !source.starts_with("refs/tags/")
        };
        if self.is_on(&format!("remote.{}.mirror", remote)) || refspecs.iter().any(is_beyond_branches) {
            // Git never pushes the stash
            return &["--exclude=refs/stash", "--all"];
        }
        if self.last("push.default") == "matching" || !refspecs.is_empty() {
            return &["--branches", "--tags"];
        }
        &[]
    }

    fn pushes_submodules(&self) -> bool {
        matches!(self.last("push.recursesubmodules"), "on-demand" | "only") || self.is_on("submodule.recurse")
    }
}

fn read_config(repo: &Path) -> Result<PushConfig, String> {
    let (output, _) = run_git(git_command(&["config", "--list", "-z"]).current_dir(repo), &[])?;
    Ok(parse_config(&output))
}

/// Parses `git config --list -z`: `key\nvalue` records; a key without a value means `true`.
fn parse_config(output: &[u8]) -> PushConfig {
    let mut config = PushConfig::default();
    for record in String::from_utf8_lossy(output).split('\0').filter(|r| !r.is_empty()) {
        let (key, value) = record.split_once('\n').unwrap_or((record, "true"));
        config.0.entry(key.to_string()).or_default().push(value.to_string());
    }
    config
}

fn submodules(root: &Path) -> Result<Vec<GitPath>, String> {
    let (output, _) = run_git(git_command(&["ls-files", "-z", "--stage"]).current_dir(root), &[])?;
    let links = output.split(|b| *b == 0).filter(|r| r.starts_with(b"160000 "));
    Ok(links.filter_map(|r| r.iter().position(|b| *b == b'\t').map(|tab| r[tab + 1..].to_vec())).collect())
}

fn has_secret_name(path: &[u8]) -> bool {
    let name = path.rsplit(|b| *b == b'/').next().unwrap_or(path);
    std::str::from_utf8(name).is_ok_and(y_secret::is_secret_filename)
}

/// A secret file as one commit left it.
#[derive(Debug, PartialEq, Eq)]
struct CommitFile {
    commit: String,
    path: GitPath,
    blob: String,
    is_link: bool,
}

/// Parses `git diff-tree --stdin --raw -z` into the commits it shows and their files with the name of a secret file.
/// Each commit is its id followed by pairs of a record and a path. The record is `:<mode>... <id>... <letters>`, with
/// one mode and id for every parent (a merge has several, and as many colons) and one for the result.
fn parse_commit_files(output: &[u8]) -> Result<(BTreeSet<String>, Vec<CommitFile>), String> {
    let mut seen = BTreeSet::new();
    let mut files = Vec::new();
    let mut commit = String::new();
    let mut parts = output.split(|b| *b == 0).filter(|p| !p.is_empty());
    while let Some(part) = parts.next() {
        let text = String::from_utf8_lossy(part);
        if !text.starts_with(':') {
            commit = text.to_string();
            seen.insert(commit.clone());
            continue;
        }
        let versions = text.bytes().take_while(|b| *b == b':').count() + 1;
        let fields: Vec<&str> = text.trim_start_matches(':').split(' ').collect();
        let (Some(path), true) = (parts.next(), fields.len() == versions * 2 + 1 && !commit.is_empty()) else {
            return Err(format!("cannot read the output of git diff-tree: {}", show(part)));
        };
        let (mode, blob) = (fields[versions - 1], fields[versions * 2 - 1]);
        // Mode 0 is a deletion, 16xxxx a submodule: no content in either
        if has_secret_name(path) && (mode.starts_with("10") || mode.starts_with("12")) {
            let is_link = mode.starts_with("12");
            files.push(CommitFile { commit: commit.clone(), path: path.to_vec(), blob: blob.to_string(), is_link });
        }
    }
    Ok((seen, files))
}

/// Which of these file contents are not encrypted.
fn plaintext_blobs(repo: &Path, blobs: &BTreeSet<&str>) -> Result<BTreeSet<String>, String> {
    if blobs.is_empty() {
        return Ok(BTreeSet::new());
    }
    let (output, _) = run_git(&mut object_command(repo, &["cat-file", "--batch"]), lines(blobs).as_bytes())?;
    let contents = parse_blobs(&output)?;
    let mut plain = BTreeSet::new();
    for blob in blobs {
        let content = contents.get(*blob).ok_or_else(|| format!("git has no content for {}", blob))?;
        if !std::str::from_utf8(content).is_ok_and(secret_crypto::is_encrypted) {
            plain.insert(blob.to_string());
        }
    }
    Ok(plain)
}

/// Parses `git cat-file --batch`: `<id> blob <size>\n<content>\n` for each file.
fn parse_blobs(mut output: &[u8]) -> Result<HashMap<String, Vec<u8>>, String> {
    let mut blobs = HashMap::new();
    while !output.is_empty() {
        let end = output.iter().position(|b| *b == b'\n').unwrap_or(output.len());
        let header = String::from_utf8_lossy(&output[..end]).to_string();
        let fields: Vec<&str> = header.split(' ').collect();
        let size = match fields[..] {
            [_, "blob", size] => size.parse::<usize>().ok(),
            _ => None,
        };
        let content = size.and_then(|size| output.get(end + 1..end + 1 + size)).ok_or_else(|| format!("git cannot read {}", header))?;
        blobs.insert(fields[0].to_string(), content.to_vec());
        output = output.get(end + 2 + content.len()..).unwrap_or(&[]);
    }
    Ok(blobs)
}

/// The found files for the user, one line per commit.
pub fn describe(root: &Path, leaks: &[Leak]) -> Vec<String> {
    let mut commits: Vec<(&Leak, Vec<String>)> = Vec::new();
    for leak in leaks {
        let path = if leak.submodule.is_empty() { show(&leak.path) } else { format!("{}/{}", show(&leak.submodule), show(&leak.path)) };
        match commits.last_mut() {
            Some((last, paths)) if (&last.submodule, &last.commit) == (&leak.submodule, &leak.commit) => paths.push(path),
            _ => commits.push((leak, vec![path])),
        }
    }
    let title = |leak: &Leak| {
        let repo = root.join(OsStr::from_bytes(&leak.submodule));
        let title = run_git(&mut object_command(&repo, &["show", "--no-patch", "--format=%h  %s", &leak.commit]), &[]);
        title.map_or(leak.commit.clone(), |(text, _)| show(text.trim_ascii()))
    };
    commits.iter().map(|(leak, paths)| format!("{}  in commit {}", paths.join(", "), title(leak))).collect()
}

/// The command that turns the commits with a secret back into uncommitted changes. `None` when that is not one simple
/// step: the commit is on another branch or in a submodule, it was pushed somewhere before, or there is a merge in
/// between.
pub fn undo_command(root: &Path, leaks: &[Leak]) -> Option<String> {
    let git =
        |args: &[&str]| run_git(&mut object_command(root, args), &[]).ok().map(|(out, _)| String::from_utf8_lossy(&out).trim().to_string());
    let first = &leaks.first()?.commit;
    for leak in leaks {
        if !leak.submodule.is_empty() {
            return None;
        }
        git(&["merge-base", "--is-ancestor", &leak.commit, "HEAD"])?;
    }
    if !git(&["for-each-ref", "--count=1", "--contains", first, "refs/remotes"])?.is_empty() {
        return None;
    }
    let is_merge = git(&["rev-parse", "--verify", "--quiet", &format!("{}^2", first)]).is_some();
    if is_merge || !git(&["rev-list", "--merges", "--max-count=1", &format!("{}..HEAD", first)])?.is_empty() {
        return None;
    }
    // The very first commit has nothing before it to go back to
    let parent = git(&["rev-parse", "--verify", "--quiet", "--short", &format!("{}^", first)]);
    Some(parent.map_or("git update-ref -d HEAD".to_string(), |parent| format!("git reset --soft {}", parent)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "b0560b1181f415aacddfc2075999e537a2a34cfc";
    const B: &str = "3e31b7ca0f32e17b5946f60fe29d4636ebd25815";
    const C: &str = "9bfe61d177e6b1bbb500d591daeb3e18d58f4ce0";
    const NONE: &str = "0000000000000000000000000000000000000000";

    #[test]
    fn test_parse_commit_files() {
        let sample = [
            // Added, next to a file with another name
            format!("c1\0:000000 100644 {NONE} {A} A\0k8s/.secret.yml\0:000000 100644 {NONE} {B} A\0k8s/app.yml\0"),
            // A merge with a result of its own: one mode and id per parent
            format!("c2\0::100644 100644 100644 {A} {B} {C} MM\0.Secret.YAML\0"),
            // Deleted, turned into a link, and a submodule with that name
            format!("c3\0:100644 000000 {C} {NONE} D\0.secret.yml\0"),
            format!("c4\0:100644 120000 {C} {A} T\0x/.secret.yml\0:000000 160000 {NONE} {A} A\0y/.secret.yml\0"),
            // Without any change
            "c5\0".to_string(),
        ]
        .concat();
        let (seen, files) = parse_commit_files(sample.as_bytes()).unwrap();
        assert_eq!(seen.into_iter().collect::<Vec<_>>(), ["c1", "c2", "c3", "c4", "c5"]);
        let short: Vec<_> = files.iter().map(|f| (f.commit.as_str(), show(&f.path), f.blob.as_str(), f.is_link)).collect();
        assert_eq!(
            short,
            [
                ("c1", "k8s/.secret.yml".to_string(), A, false),
                ("c2", ".Secret.YAML".to_string(), C, false),
                ("c4", "x/.secret.yml".to_string(), A, true)
            ]
        );
        assert!(parse_commit_files(b"").unwrap().0.is_empty());
        // Never pass over something that cannot be read
        assert!(parse_commit_files(b"c1\0:100644 abc\0.secret.yml\0").is_err());
        assert!(parse_commit_files(format!("c1\0:000000 100644 {NONE} {A} A\0").as_bytes()).is_err());
    }

    #[test]
    fn test_lines_end_with_a_line_break() {
        assert_eq!(lines([A, B]), format!("{A}\n{B}\n"));
        assert_eq!(lines([] as [&str; 0]), "");
    }

    #[test]
    fn test_parse_blobs() {
        let sample = format!("{A} blob 6\nA: 1\n\n\n{B} blob 0\n\n{C} blob 3\nx y\n");
        let blobs = parse_blobs(sample.as_bytes()).unwrap();
        assert_eq!((blobs[A].as_slice(), blobs[B].as_slice(), blobs[C].as_slice()), (&b"A: 1\n\n"[..], &b""[..], &b"x y"[..]));
        assert!(parse_blobs(format!("{A} missing\n").as_bytes()).is_err());
        assert!(parse_blobs(format!("{A} blob 100\nshort\n").as_bytes()).is_err());
    }

    #[test]
    fn test_push_config() {
        let refs = |config: &str| parse_config(config.as_bytes()).other_refs("origin").to_vec();
        assert!(refs("user.name\nA\0push.default\nsimple\0").is_empty());
        assert_eq!(refs("push.default\nsimple\0push.default\nmatching\0"), ["--branches", "--tags"]);
        assert_eq!(refs("remote.origin.push\nrefs/heads/*:refs/heads/*\0"), ["--branches", "--tags"]);
        assert!(refs("remote.other.push\nx\0remote.other.mirror\0").is_empty());
        let everything = ["--exclude=refs/stash", "--all"];
        assert_eq!(refs("remote.origin.mirror\0"), everything);
        assert_eq!(refs("remote.origin.push\nrefs/heads/main\0remote.origin.push\n+refs/*:refs/*\0"), everything);
        assert_eq!(refs("remote.origin.push\nrefs/tags/*\0remote.origin.push\nmain\0"), ["--branches", "--tags"]);

        let submodules = |config: &str| parse_config(config.as_bytes()).pushes_submodules();
        assert!(submodules("submodule.recurse\ntrue\0") && submodules("push.recursesubmodules\non-demand\0"));
        assert!(!submodules("submodule.recurse\ntrue\0submodule.recurse\nfalse\0") && !submodules("push.recursesubmodules\ncheck\0"));
    }

    #[test]
    fn test_has_secret_name() {
        assert!(has_secret_name(b".secret.yml") && has_secret_name(b"target/x/.Secret.YAML") && has_secret_name(b"caf\xe9/.secret.yml"));
        assert!(!has_secret_name(b"my.secret.yml") && !has_secret_name(b".secret.yml/x") && !has_secret_name(b".secret.yml\xe9"));
    }
}

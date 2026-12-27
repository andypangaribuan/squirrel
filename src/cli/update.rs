/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! `sq update` — replace the running `sq` with the latest GitHub release.
//!
//! The release is read from the GitHub API (tag, asset URLs, SHA-256 digests). The binary is downloaded with `curl` into
//! a private temporary folder and checked there, but never run there: `/tmp` can be mounted `noexec`. Its checksum has to
//! be the one in the signed `SHA256SUMS` of the release (see `release_key.rs`); while no release key is built in, the one
//! GitHub gives. Then it is copied next to the installed binary, run once (`version`), and renamed over it: a rename
//! never leaves a half-written `sq`, the running process keeps its old inode, and macOS doesn't kill a re-signed binary
//! whose inode changed in place. `sudo` is used only when the directory is not writable.

use super::release_key::{self, Key};
use crate::temp::{TempDir, Unfinished};
use crate::util::fail;
use crate::{color, util};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

const REPO: &str = "andypangaribuan/squirrel";

/// The checksums of a release, and the signature over them: two more files next to the binaries.
const SUMS: &str = "SHA256SUMS";
const SUMS_SIG: &str = "SHA256SUMS.sig";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asset {
    pub name: String,
    pub url: String,
    /// Lowercase hex SHA-256 from the asset's `digest` (`sha256:…`), when GitHub publishes one.
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub tag: String,
    pub assets: Vec<Asset>,
}

/// Parse `GET /repos/{repo}/releases/latest`.
pub fn parse_release(json: &str) -> Result<Release, String> {
    let v: Value = serde_json::from_str(json.trim()).map_err(|e| format!("unexpected reply from GitHub: {}", e))?;
    let Some(tag) = v.get("tag_name").and_then(Value::as_str) else {
        let msg = v.get("message").and_then(Value::as_str).unwrap_or("no tag_name");
        return Err(format!("GitHub: {}", msg));
    };
    let assets = v
        .get("assets")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(|a| {
                    Some(Asset {
                        name: a.get("name")?.as_str()?.to_string(),
                        url: a.get("browser_download_url")?.as_str()?.to_string(),
                        sha256: a
                            .get("digest")
                            .and_then(Value::as_str)
                            .and_then(|d| d.strip_prefix("sha256:"))
                            .map(|d| d.to_ascii_lowercase()),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(Release { tag: tag.to_string(), assets })
}

/// Release asset for an OS / arch as Rust names them (`std::env::consts`): `sq-linux-x86_64`, `sq-linux-aarch64`,
/// `sq-darwin-arm64`.
pub fn asset_name(os: &str, arch: &str) -> String {
    let os = if os == "macos" { "darwin" } else { os };
    let arch = if os == "darwin" && arch == "aarch64" { "arm64" } else { arch };
    format!("sq-{}-{}", os, arch)
}

/// `v2.1.24` / `2.1.24` → [2, 1, 24]; a suffix such as `-rc1` is ignored.
fn version_parts(v: &str) -> Option<Vec<u64>> {
    let v = v.trim().trim_start_matches('v');
    let core = v.split(['-', '+']).next().unwrap_or(v);
    core.split('.').map(|p| p.parse::<u64>().ok()).collect()
}

/// Compare two versions numerically (`2.1.9` < `2.1.10`); `None` when one doesn't parse.
pub fn compare_versions(a: &str, b: &str) -> Option<Ordering> {
    let (mut a, mut b) = (version_parts(a)?, version_parts(b)?);
    let len = a.len().max(b.len());
    a.resize(len, 0);
    b.resize(len, 0);
    Some(a.cmp(&b))
}

/// The latest release of a GitHub repo (`owner/name`), read with curl from the GitHub API.
pub fn latest_release(repo: &str) -> Result<Release, String> {
    let api = format!("https://api.github.com/repos/{}/releases/latest", repo);
    let (is_err, out) = util::exec(
        &format!("curl -fsSL --proto '=https' --max-time 30 -H 'Accept: application/vnd.github+json' {}", util::shell_single_quote(&api)),
        false,
        false,
    );
    if is_err {
        return Err(format!(
            "could not read the latest {} release from GitHub: {} (the GitHub API allows 60 requests per hour per IP address)",
            repo,
            out.trim()
        ));
    }
    parse_release(&out)
}

/// Download `url` to `file` with curl: https only, also after a redirect.
pub fn download(url: &str, file: &Path) -> Result<(), String> {
    let cmd = format!("curl -fsSL --proto '=https' --max-time 300 -o {} {}", quoted(file), util::shell_single_quote(url));
    let (is_err, out) = util::exec(&cmd, false, false);
    if is_err { Err(format!("download failed: {}", out.trim())) } else { Ok(()) }
}

fn quoted(path: &Path) -> String {
    util::shell_single_quote(&path.to_string_lossy())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// The `<sha256>  <file>` lines of a checksum file, as sha256sum and shasum write them: (file, lowercase SHA-256).
fn checksum_lines(text: &str) -> impl Iterator<Item = (&str, String)> {
    text.lines().filter_map(|l| {
        let mut words = l.split_whitespace();
        let hash = words.next().filter(|h| is_sha256(h))?;
        Some((words.next()?.trim_start_matches('*'), hash.to_ascii_lowercase()))
    })
}

/// The SHA-256 of `name` in a checksum file.
pub fn parse_checksums(text: &str, name: &str) -> Option<String> {
    checksum_lines(text).find(|(file, _)| *file == name).map(|(_, hash)| hash)
}

// ---------- temporary files ----------

// ---------- signed checksums ----------

/// A `SHA256SUMS` whose signature is right.
#[derive(Debug)]
struct SignedSums {
    /// The release it belongs to, from its first line (`# sq 2.1.24`). It is signed too: otherwise an old release, with
    /// holes that were closed since, could be published again under a new number.
    version: String,
    text: String,
    /// Fingerprint of the key that signed it.
    key: String,
}

fn read_signed_sums(keys: &[Key], sums: &[u8], signature: &[u8]) -> Result<SignedSums, String> {
    let key = release_key::verify(keys, sums, &String::from_utf8_lossy(signature))?.fingerprint();
    let text = String::from_utf8_lossy(sums).to_string();
    let version = text.lines().next().and_then(|l| l.strip_prefix("# sq ")).unwrap_or_default().trim().to_string();
    if version.is_empty() {
        return Err(format!("{} does not say which version it is for", SUMS));
    }
    Ok(SignedSums { version, text, key })
}

type Fetch<'a> = &'a dyn Fn(&str, &Path) -> Result<(), String>;

/// The SHA-256 that `asset` has to have; `None` only with `--no-checksum`.
fn expected_sha256(
    release: &Release,
    asset: &Asset,
    keys: &[Key],
    no_checksum: bool,
    tmp: &Path,
    fetch: Fetch,
) -> Result<Option<String>, String> {
    let find = |name: &str| release.assets.iter().find(|a| a.name == name);

    // no release key in this sq: all there is, is what GitHub says about the file
    if keys.is_empty() {
        let note = if find(SUMS_SIG).is_some() {
            "this release is signed, but this sq was built before there was a release key and can't check it: the next update will"
        } else {
            "releases of sq are not signed yet: the checksum comes from the same place as the file"
        };
        println!("{} {}", color::yellow("⚠"), note);
        return match &asset.sha256 {
            Some(hash) => Ok(Some(hash.clone())),
            None if no_checksum => {
                println!("{} GitHub gives no checksum for this file: going on without one (--no-checksum)", color::yellow("⚠"));
                Ok(None)
            }
            None => Err(format!(
                "GitHub gives no checksum for {}, so sq can't tell whether the download is complete and unchanged. \
                 Try again later, or go on without one: sq update --no-checksum",
                asset.name
            )),
        };
    }

    let untrusted = |why: String| format!("{}\n       find out who published it before you install it in another way", why);
    let (Some(sums), Some(signature)) = (find(SUMS), find(SUMS_SIG)) else {
        return Err(untrusted(format!(
            "release {} is not signed ({} or {} is missing), and this sq only installs signed releases",
            release.tag, SUMS, SUMS_SIG
        )));
    };
    let read = |a: &Asset| {
        let file = tmp.join(&a.name);
        fetch(&a.url, &file).and_then(|()| std::fs::read(&file).map_err(|e| e.to_string())).map_err(|e| format!("{}: {}", a.name, e))
    };
    let signed = read_signed_sums(keys, &read(sums)?, &read(signature)?)
        .map_err(|why| untrusted(format!("release {} can't be trusted: {}", release.tag, why)))?;
    if signed.version != release.tag.trim_start_matches('v') {
        return Err(untrusted(format!(
            "release {} can't be trusted: it holds the signed files of sq {}, published again under another number",
            release.tag, signed.version
        )));
    }
    let hash = parse_checksums(&signed.text, &asset.name)
        .ok_or_else(|| format!("{} of release {} does not name {}", SUMS, release.tag, asset.name))?;
    println!("{} signed with the release key {}", color::green("✓"), color::gray(&signed.key));
    Ok(Some(hash))
}

/// `sq update --verify FOLDER`: are the files in it a release that is signed with a key of this sq, and unchanged?
fn verify_folder(dir: &Path, keys: &[Key]) -> Result<(), String> {
    if keys.is_empty() {
        return Err("no release key is built into this sq: it can't check a signature".to_string());
    }
    let read = |name: &str| std::fs::read(dir.join(name)).map_err(|e| format!("cannot read {}: {}", dir.join(name).display(), e));
    let signed = read_signed_sums(keys, &read(SUMS)?, &read(SUMS_SIG)?)?;
    println!("{} sq {}, signed with the release key {}", color::green("✓"), signed.version, color::gray(&signed.key));
    let mut checked = 0;
    for (name, want) in checksum_lines(&signed.text) {
        match std::fs::read(dir.join(name)) {
            Ok(bytes) if sha256_hex(&bytes) == want => {
                println!("{} {}", color::green("✓"), name);
                checked += 1;
            }
            Ok(_) => return Err(format!("{} is not the file that was signed: its checksum is another one", name)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                println!("{} {} {}", color::gray("-"), name, color::gray("not in this folder"))
            }
            Err(e) => return Err(format!("cannot read {}: {}", dir.join(name).display(), e)),
        }
    }
    if checked == 0 { Err(format!("none of the files in {} is in this folder: nothing was checked", SUMS)) } else { Ok(()) }
}

// ---------- the command ----------

fn print_help() {
    let keys = match release_key::embedded() {
        Ok(keys) if keys.is_empty() => {
            "This sq was built before releases were signed: the checksum is the one GitHub gives for the file.".to_string()
        }
        Ok(keys) => {
            let keys: Vec<String> = keys.iter().map(|k| format!("  {}", k.fingerprint())).collect();
            format!("The checksum comes from {}, which has to be signed with a release key built into this sq:\n{}", SUMS, keys.join("\n"))
        }
        Err(e) => e,
    };
    util::print(format!(
        r#"
info : update sq to the latest GitHub release ({repo})
usage: sq update [--check] [--force] [--no-checksum]
       sq update --verify <folder>

{options}
  --check            only show the installed and the latest version
  --force            install the latest release even when this sq is the same or newer
  --no-checksum      go on when GitHub gives no checksum for the file (its API may leave it out). A
                     wrong checksum still stops the update, and once releases are signed so does a
                     missing or wrong signature
  --verify <folder>  only check the files of a release in a folder, e.g. downloaded by hand: the
                     signature of {sums} and the checksum of every file next to it
  -h, --help         show this help message

The binary for this OS / CPU is downloaded with curl, checked, copied next to the running sq, tried
out there, and only then put in its place (with sudo when the directory, e.g. /usr/local/bin, isn't
writable). When anything is wrong, the installed sq stays as it is.

{keys}
"#,
        repo = REPO,
        sums = SUMS,
        options = color::bold_green("options:"),
    ));
}

pub fn run(args: &[String], current: &str) {
    let (mut check, mut force, mut no_checksum, mut verify) = (false, false, false, None);
    let mut args = args.iter();
    while let Some(a) = args.next() {
        match a.as_str() {
            "--check" => check = true,
            "--force" => force = true,
            "--no-checksum" => no_checksum = true,
            "--verify" => {
                let dir = args.next().unwrap_or_else(|| fail("--verify needs the folder with the files of the release"));
                verify = Some(Path::new(dir));
            }
            "-h" | "--help" => return print_help(),
            other => fail(&format!("unknown option: {} (see sq update --help)", other)),
        }
    }
    if let Some(dir) = verify {
        return release_key::embedded().and_then(|keys| verify_folder(dir, &keys)).unwrap_or_else(|e| fail(&e));
    }

    if util::exec("command -v curl", false, false).0 {
        fail("curl is required: install it first (Debian / Ubuntu: sudo apt-get install -y curl)");
    }

    let release = latest_release(REPO).unwrap_or_else(|e| fail(&e));
    let latest = release.tag.trim_start_matches('v').to_string();
    let order = compare_versions(current, &latest);

    println!("{}  installed {} · latest release {}", color::bold_green("sq"), color::cyan(current), color::cyan(&release.tag));
    let newer_available = order == Some(Ordering::Less);
    if check {
        if newer_available {
            println!("{} update available: run {}", color::yellow("⚠"), color::yellow("sq update"));
        } else {
            println!("{} up to date", color::green("✓"));
        }
        return;
    }
    if !newer_available && !force {
        match order {
            Some(Ordering::Greater) => {
                println!("{} this sq is newer than the latest release (--force installs the release)", color::green("✓"))
            }
            _ => println!("{} already up to date", color::green("✓")),
        }
        return;
    }

    let name = asset_name(std::env::consts::OS, std::env::consts::ARCH);
    let Some(asset) = release.assets.iter().find(|a| a.name.eq_ignore_ascii_case(&name)) else {
        fail(&format!("release {} has no {} binary for this machine", release.tag, name));
    };

    let target =
        std::env::current_exe().and_then(|p| p.canonicalize()).unwrap_or_else(|e| fail(&format!("cannot find the running sq: {}", e)));
    let target_str = target.to_string_lossy().to_string();
    if target_str.contains("/target/debug/") || target_str.contains("/target/release/") {
        fail(&format!("{} is a cargo build: install sq first (see README.md), then run sq update", target_str));
    }

    let keys = release_key::embedded().unwrap_or_else(|e| fail(&e));
    if let Err(e) = install_release(&release, asset, &keys, no_checksum, &target, &download) {
        fail(&format!("{}\n       nothing changed: {} is still sq {}", e, target_str, current));
    }
    let verb = if newer_available { "updated" } else { "reinstalled" };
    println!("{} sq {} {} → {} ({})", color::green("✓"), verb, current, latest, target_str);
}

/// Download `asset`, check it, and put it in the place of `target`. On any error `target` is what it was.
fn install_release(release: &Release, asset: &Asset, keys: &[Key], no_checksum: bool, target: &Path, fetch: Fetch) -> Result<(), String> {
    let tmp = TempDir::new()?;
    // the signature first: nothing big is downloaded from a release that can't be trusted
    let want = expected_sha256(release, asset, keys, no_checksum, tmp.path(), fetch)?;

    println!("{} {}", color::gray("downloading"), color::gray(&asset.url));
    let file = tmp.path().join(&asset.name);
    fetch(&asset.url, &file)?;
    if let Some(want) = want {
        let got = sha256_hex(&std::fs::read(&file).map_err(|e| format!("cannot read the download: {}", e))?);
        if got != want {
            return Err(format!("checksum mismatch for {}: expected sha256 {}, got {}", asset.name, want, got));
        }
        println!("{} sha256 {}", color::green("✓"), color::gray(&want));
    }

    let latest = release.tag.trim_start_matches('v');
    place_binary(&file, target, &|new| {
        let (is_err, out) = util::exec(&format!("{} version", quoted(new)), false, false);
        let reported = out.trim();
        if is_err {
            let why = if reported.is_empty() { "no message" } else { reported };
            return Err(format!("the downloaded sq does not run on this machine ({})", why));
        }
        if compare_versions(reported, latest) != Some(Ordering::Equal) {
            println!("{} the release binary reports version {} (tag {})", color::yellow("⚠"), reported, latest);
        }
        Ok(())
    })
}

/// Put the file `src` at `target` in one step: a copy next to `target`, tried out there with `check`, then renamed over
/// it, with `sudo` when the directory isn't writable. When `check` fails, `target` stays as it is. A rename never leaves
/// a half-written binary, a running copy keeps its old inode, and macOS doesn't kill a re-signed binary whose inode
/// changed in place. A file that is replaced keeps its permissions and, where root does the work, its owner; a new one
/// gets mode 0755. Also used by `sq prereq --install`.
pub fn place_binary(src: &Path, target: &Path, check: &dyn Fn(&Path) -> Result<(), String>) -> Result<(), String> {
    let (Some(dir), Some(name)) = (target.parent(), target.file_name()) else {
        return Err(format!("cannot write {}", target.display()));
    };
    if target.is_dir() {
        return Err(format!("cannot write {}: it is a folder", target.display()));
    }
    let new = dir.join(format!(".{}.sq-{:016x}", name.to_string_lossy(), rand::random::<u64>()));
    let sudo = !dir_writable(dir);
    // SAFETY: geteuid() takes no arguments and can't fail.
    let by_root = sudo || unsafe { libc::geteuid() } == 0;
    let old = std::fs::symlink_metadata(target).ok().filter(|m| m.is_file());
    // never the set-uid bits: they were given to the old program, not to this one
    let mode = old.as_ref().map(|m| m.mode() & 0o777).filter(|m| m & 0o100 != 0).unwrap_or(0o755);
    let chown = match &old {
        Some(m) if by_root => format!("chown {}:{} {} && ", m.uid(), m.gid(), quoted(&new)),
        _ => String::new(),
    };

    let run = |script: &str| {
        let (is_err, out) = if sudo {
            util::exec(&format!("sudo sh -c {}", util::shell_single_quote(script)), false, true)
        } else {
            util::exec(script, false, false)
        };
        let why = if sudo { "sudo failed?" } else { out.trim() };
        if is_err { Err(format!("cannot write {}: {}", target.display(), why)) } else { Ok(()) }
    };
    if sudo {
        println!("{}", color::gray(&format!("{} is not writable: using sudo", dir.display())));
    }
    let _unfinished = Unfinished::new(new.clone());
    let result = run(&format!("umask 077 && cp {} {n} && {chown}chmod {:o} {n}", quoted(src), mode, n = quoted(&new)))
        .and_then(|()| check(&new))
        .and_then(|()| run(&format!("mv -f {} {}", quoted(&new), quoted(target))));
    if result.is_err() && sudo && new.exists() {
        let _ = run(&format!("rm -f {}", quoted(&new)));
    }
    result
}

pub fn dir_writable(dir: &Path) -> bool {
    let Ok(c) = CString::new(dir.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: valid NUL-terminated path; access() only reads it.
    unsafe { libc::access(c.as_ptr(), libc::W_OK) == 0 }
}

#[cfg(test)]
mod tests {
    use super::super::release_key::testing::{self, Signer};
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn test_parse_release() {
        let json = r#"{"tag_name":"v2.1.22","assets":[
            {"name":"sq-darwin-arm64","browser_download_url":"https://github.com/x/releases/download/v2.1.22/sq-darwin-arm64","digest":"sha256:CC0D5E"},
            {"name":"sq-linux-x86_64","browser_download_url":"https://github.com/x/releases/download/v2.1.22/sq-linux-x86_64","digest":null},
            {"name":"broken"}]}"#;
        let r = parse_release(json).unwrap();
        assert_eq!(r.tag, "v2.1.22");
        assert_eq!(r.assets.len(), 2);
        assert_eq!(r.assets[0].sha256.as_deref(), Some("cc0d5e"));
        assert_eq!(r.assets[1].sha256, None);
        assert_eq!(parse_release(r#"{"message":"API rate limit exceeded"}"#), Err("GitHub: API rate limit exceeded".to_string()));
        assert!(parse_release("<html>").is_err());
    }

    #[test]
    fn test_asset_name() {
        assert_eq!(asset_name("linux", "x86_64"), "sq-linux-x86_64");
        assert_eq!(asset_name("linux", "aarch64"), "sq-linux-aarch64");
        assert_eq!(asset_name("macos", "aarch64"), "sq-darwin-arm64");
        assert_eq!(asset_name("macos", "x86_64"), "sq-darwin-x86_64");
    }

    #[test]
    fn test_compare_versions() {
        assert_eq!(compare_versions("2.1.23", "v2.1.22"), Some(Ordering::Greater));
        assert_eq!(compare_versions("2.1.9", "2.1.10"), Some(Ordering::Less));
        assert_eq!(compare_versions("2.1", "v2.1.0"), Some(Ordering::Equal));
        assert_eq!(compare_versions("2.1.24-rc1", "2.1.24"), Some(Ordering::Equal));
        assert_eq!(compare_versions("dev", "2.1.24"), None);
    }

    #[test]
    fn test_sha256_hex() {
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn test_parse_checksums() {
        let h = "a".repeat(64);
        let text = format!("# sq 3.0.0\n{}  stern_1.35.0_linux_amd64.tar.gz\n{} *other.tar.gz\nbad line\n", h, "B".repeat(64));
        assert_eq!(parse_checksums(&text, "stern_1.35.0_linux_amd64.tar.gz"), Some(h.clone()));
        assert_eq!(parse_checksums(&text, "other.tar.gz"), Some("b".repeat(64)));
        assert_eq!(parse_checksums(&text, "missing.tar.gz"), None);
        assert!(is_sha256(&h) && !is_sha256("abc") && !is_sha256(&"g".repeat(64)));
    }

    /// An installed "sq", and a release of another one. Both are shell scripts that write down from where they are run.
    struct Fixture {
        dir: TempDir,
        release: Release,
        /// url → content
        web: Vec<(String, Vec<u8>)>,
    }

    impl Fixture {
        fn new(script: &str) -> Fixture {
            let dir = TempDir::new().unwrap();
            std::fs::create_dir(dir.path().join("bin")).unwrap();
            let fixture = Fixture { dir, release: Release { tag: "v3.0.0".to_string(), assets: Vec::new() }, web: Vec::new() };
            std::fs::write(fixture.target(), "#!/bin/sh\necho 2.0.0\n").unwrap();
            fixture.chmod(0o750);
            let script = script.replace("LOG", &quoted(&fixture.dir.path().join("log")));
            let sha256 = sha256_hex(script.as_bytes());
            fixture.publish("sq-linux-x86_64", script.as_bytes(), Some(sha256))
        }

        /// A release that works.
        fn good() -> Fixture {
            Fixture::new("#!/bin/sh\necho \"$0 $1\" >> LOG\necho 3.0.0\n")
        }

        fn publish(mut self, name: &str, content: &[u8], sha256: Option<String>) -> Fixture {
            let url = format!("https://example.com/{}", name);
            self.release.assets.retain(|a| a.name != name);
            self.release.assets.push(Asset { name: name.to_string(), url: url.clone(), sha256 });
            self.web.retain(|(u, _)| *u != url);
            self.web.push((url, content.to_vec()));
            self
        }

        /// Add a `SHA256SUMS` for sq `version`, signed by `signer`.
        fn signed(self, signer: &Signer, version: &str) -> Fixture {
            let hash = self.release.assets[0].sha256.clone().unwrap();
            let sums = format!("# sq {}\n{}  sq-linux-x86_64\n", version, hash);
            let signature = signer.sign(sums.as_bytes());
            self.publish(SUMS, sums.as_bytes(), None).publish(SUMS_SIG, signature.as_bytes(), None)
        }

        fn target(&self) -> PathBuf {
            self.dir.path().join("bin/sq")
        }

        fn chmod(&self, mode: u32) {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(self.target(), std::fs::Permissions::from_mode(mode)).unwrap();
        }

        fn install(&self, keys: &[Key], no_checksum: bool) -> Result<(), String> {
            let fetch = |url: &str, file: &Path| match self.web.iter().find(|(u, _)| u == url) {
                Some((_, content)) => std::fs::write(file, content).map_err(|e| e.to_string()),
                None => Err(format!("download failed: 404 {}", url)),
            };
            install_release(&self.release, &self.release.assets[0], keys, no_checksum, &self.target(), &fetch)
        }

        /// The update went through, nothing is left over, and the new sq was only run where it is installed.
        fn assert_updated(&self) {
            assert!(std::fs::read_to_string(self.target()).unwrap().contains("echo 3.0.0"));
            assert_eq!(std::fs::metadata(self.target()).unwrap().mode() & 0o7777, 0o750);
            assert_eq!(self.files(), ["sq"]);
            let log = std::fs::read_to_string(self.dir.path().join("log")).unwrap();
            let bin = self.dir.path().join("bin");
            assert!(log.lines().all(|l| l.starts_with(&*bin.to_string_lossy()) && l.ends_with(" version")), "{}", log);
        }

        /// The installed sq is the old one, nothing is left over, and the new one never ran.
        fn assert_refused(&self, result: Result<(), String>, why: &str) {
            let error = result.unwrap_err();
            assert!(error.contains(why), "{}", error);
            assert_eq!(std::fs::read_to_string(self.target()).unwrap(), "#!/bin/sh\necho 2.0.0\n");
            assert_eq!(std::fs::metadata(self.target()).unwrap().mode() & 0o7777, 0o750);
            assert_eq!(self.files(), ["sq"]);
            assert!(!self.dir.path().join("log").exists());
        }

        fn files(&self) -> Vec<String> {
            let dir = std::fs::read_dir(self.dir.path().join("bin")).unwrap();
            dir.map(|e| e.unwrap().file_name().to_string_lossy().to_string()).collect()
        }
    }

    #[test]
    fn test_update_without_release_key() {
        let f = Fixture::good();
        assert_eq!(f.install(&[], false), Ok(()));
        f.assert_updated();

        // a release that is signed already installs too: this sq only can't check it
        let f = Fixture::good().signed(&Signer::new(1), "3.0.0");
        assert_eq!(f.install(&[], false), Ok(()));
        f.assert_updated();
    }

    #[test]
    fn test_update_needs_a_checksum() {
        let script = b"#!/bin/sh\necho 3.0.0\n";
        let f = Fixture::good().publish("sq-linux-x86_64", script, None);
        f.assert_refused(f.install(&[], false), "sq update --no-checksum");
        assert_eq!(f.install(&[], true), Ok(()));
        assert_eq!(std::fs::read(f.target()).unwrap(), script);

        // the flag is for a checksum that is missing, not for a wrong one
        let f = Fixture::good().publish("sq-linux-x86_64", script, Some("a".repeat(64)));
        f.assert_refused(f.install(&[], true), "checksum mismatch");
    }

    #[test]
    fn test_update_with_release_key() {
        let (signer, other) = (Signer::new(1), Signer::new(2));
        let keys = [signer.key()];

        let f = Fixture::good().signed(&signer, "3.0.0");
        assert_eq!(f.install(&keys, false), Ok(()));
        f.assert_updated();
        // the signed checksum is enough: GitHub's own may be missing
        let mut f = Fixture::good().signed(&signer, "3.0.0");
        f.release.assets.iter_mut().for_each(|a| a.sha256 = None);
        assert_eq!(f.install(&keys, false), Ok(()));
        f.assert_updated();

        let f = Fixture::good();
        f.assert_refused(f.install(&keys, false), "is not signed");
        f.assert_refused(f.install(&keys, true), "is not signed");
        let f = Fixture::good().signed(&other, "3.0.0");
        f.assert_refused(f.install(&keys, false), "a key this sq does not know");
        // checksums changed after signing
        let f = Fixture::good().signed(&signer, "3.0.0");
        let sums = format!("# sq 3.0.0\n{}  sq-linux-x86_64\n", "a".repeat(64));
        let f = f.publish(SUMS, sums.as_bytes(), None);
        f.assert_refused(f.install(&keys, false), "was changed after signing");
        // an old signed release under a new number
        let f = Fixture::good().signed(&signer, "2.9.9");
        f.assert_refused(f.install(&keys, false), "it holds the signed files of sq 2.9.9");
        // the binary and GitHub's checksum changed, the signature not
        let mut f = Fixture::good().signed(&signer, "3.0.0");
        f.web[0].1 = b"#!/bin/sh\necho stolen\n".to_vec();
        f.release.assets[0].sha256 = Some(sha256_hex(&f.web[0].1));
        f.assert_refused(f.install(&keys, false), "checksum mismatch");
        // a binary the signed list does not name
        let mut f = Fixture::good().signed(&signer, "3.0.0");
        f.release.assets[0].name = "sq-linux-riscv64".to_string();
        f.assert_refused(f.install(&keys, false), "does not name sq-linux-riscv64");
    }

    #[test]
    fn test_update_keeps_the_old_sq_when_the_new_one_does_not_run() {
        let f = Fixture::new("#!/bin/sh\nexit 1\n");
        f.assert_refused(f.install(&[], false), "does not run on this machine");
        let f = Fixture::new("#!/nonexistent/interpreter\n");
        f.assert_refused(f.install(&[], false), "does not run on this machine");
        // the download fails half way
        let mut f = Fixture::good();
        f.web.clear();
        f.assert_refused(f.install(&[], false), "download failed");
    }

    #[test]
    fn test_place_binary() {
        let dir = TempDir::new().unwrap();
        let (src, target) = (dir.path().join("src"), dir.path().join("it's a tool"));
        std::fs::write(&src, "new").unwrap();
        let mode = || std::fs::metadata(&target).unwrap().mode() & 0o7777;
        let ok = |_: &Path| Ok(());

        // a new file is 0755; `check` sees the finished file under another name
        let check = |new: &Path| {
            assert_ne!(new, target);
            assert_eq!(std::fs::read_to_string(new).unwrap(), "new");
            assert!(!target.exists());
            Ok(())
        };
        assert_eq!(place_binary(&src, &target, &check), Ok(()));
        assert_eq!((std::fs::read_to_string(&target).unwrap().as_str(), mode()), ("new", 0o755));

        // an old one keeps its mode, but not a set-uid bit; one that nobody could run gets 0755
        use std::os::unix::fs::PermissionsExt;
        for (before, after) in [(0o700, 0o700), (0o4711, 0o711), (0o644, 0o755)] {
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(before)).unwrap();
            assert_eq!(place_binary(&src, &target, &ok), Ok(()));
            assert_eq!(mode(), after);
        }

        // a refused file changes nothing and leaves nothing behind
        std::fs::write(&src, "bad").unwrap();
        let refused = place_binary(&src, &target, &|_| Err("bad".to_string()));
        assert_eq!((refused, std::fs::read_to_string(&target).unwrap().as_str()), (Err("bad".to_string()), "new"));
        assert!(place_binary(&dir.path().join("missing"), &target, &ok).is_err());
        assert!(place_binary(&src, dir.path(), &ok).unwrap_err().contains("folder"));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[test]
    fn test_verify_folder() {
        let signer = Signer::new(1);
        let keys = [signer.key()];
        let dir = TempDir::new().unwrap();
        let write = |name: &str, content: &str| std::fs::write(dir.path().join(name), content).unwrap();
        let why = |keys: &[Key]| verify_folder(dir.path(), keys).unwrap_err();
        assert!(why(&keys).contains("cannot read"));

        let sums = format!("# sq 3.0.0\n{}  sq-one\n{}  sq-two\n", sha256_hex(b"one"), sha256_hex(b"two"));
        write(SUMS, &sums);
        write(SUMS_SIG, &signer.sign(sums.as_bytes()));
        assert!(why(&keys).contains("nothing was checked"));
        write("sq-one", "one");
        assert_eq!(verify_folder(dir.path(), &keys), Ok(()));
        write("sq-two", "changed");
        assert!(why(&keys).contains("sq-two is not the file that was signed"));
        write("sq-two", "two");
        assert_eq!(verify_folder(dir.path(), &keys), Ok(()));
        assert!(why(&[Signer::new(2).key()]).contains("does not know"));
        assert!(why(&[]).contains("no release key"));

        let unnamed = format!("{}  sq-one\n", sha256_hex(b"one"));
        write(SUMS, &unnamed);
        write(SUMS_SIG, &signer.sign(unnamed.as_bytes()));
        assert!(why(&keys).contains("which version"));
    }

    /// `./.taskfile upload` writes and signs what this module reads: both sides have to agree.
    #[test]
    fn test_release_signed_by_the_taskfile() {
        let dir = TempDir::new().unwrap();
        let Some(key) = testing::ssh_keygen_key(dir.path(), "key") else { return };
        let releases = dir.path().join(".releases");
        std::fs::create_dir(&releases).unwrap();
        let assets = [asset_name("macos", "aarch64"), asset_name("linux", "x86_64"), asset_name("linux", "aarch64")];
        assets.iter().for_each(|a| std::fs::write(releases.join(a), a).unwrap());

        let taskfile = concat!(env!("CARGO_MANIFEST_DIR"), "/.taskfile");
        let out = std::process::Command::new("bash")
            .args(["-c", r#". "$0" && __sign_checksums 3.0.0"#, taskfile])
            .current_dir(dir.path())
            .env("TASKFILE_ONLY_FUNCTIONS", "1")
            .env("SQ_RELEASE_KEY", dir.path().join("key"))
            .stdin(std::process::Stdio::null())
            .output();
        let out = match out {
            Ok(out) => out,
            Err(e) => return eprintln!("skipped: bash is not installed here ({})", e),
        };
        assert!(out.status.success(), "{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));

        let read = |name: &str| std::fs::read(releases.join(name)).unwrap();
        let keys = [key];
        let signed = read_signed_sums(&keys, &read(SUMS), &read(SUMS_SIG)).unwrap();
        assert_eq!(signed.version, "3.0.0");
        for a in &assets {
            assert_eq!(parse_checksums(&signed.text, a), Some(sha256_hex(a.as_bytes())), "{}", a);
        }
        assert_eq!(verify_folder(&releases, &keys), Ok(()));
        std::fs::write(releases.join(&assets[1]), "changed").unwrap();
        assert!(verify_folder(&releases, &keys).is_err());
    }
}

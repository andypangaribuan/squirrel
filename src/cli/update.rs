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
//! a private temporary folder and checked there, but never run there: `/tmp` can be mounted `noexec`. Then it is copied
//! next to the installed binary, run once (`version`), and renamed over it: a rename never leaves a half-written `sq`,
//! the running process keeps its old inode, and macOS doesn't kill a re-signed binary whose inode changed in place.
//! `sudo` is used only when the directory is not writable.

use crate::temp::{TempDir, Unfinished};
use crate::util::fail;
use crate::{color, util};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

const REPO: &str = "andypangaribuan/squirrel";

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

/// The SHA-256 of `name` in a checksum file, as sha256sum and shasum write them: `<sha256>  <file>` lines.
pub fn parse_checksums(text: &str, name: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let mut words = l.split_whitespace();
        let hash = words.next().filter(|h| is_sha256(h))?;
        (words.next()?.trim_start_matches('*') == name).then(|| hash.to_ascii_lowercase())
    })
}

type Fetch<'a> = &'a dyn Fn(&str, &Path) -> Result<(), String>;

/// The SHA-256 that `asset` has to have: the one GitHub gives. `None` only with `--no-checksum`.
fn expected_sha256(asset: &Asset, no_checksum: bool) -> Result<Option<&str>, String> {
    match &asset.sha256 {
        Some(hash) => Ok(Some(hash)),
        None if no_checksum => {
            println!("{} GitHub gives no checksum for this file: going on without one (--no-checksum)", color::yellow("⚠"));
            Ok(None)
        }
        None => Err(format!(
            "GitHub gives no checksum for {}, so sq can't tell whether the download is complete and unchanged. \
             Try again later, or go on without one: sq update --no-checksum",
            asset.name
        )),
    }
}

// ---------- the command ----------

fn print_help() {
    util::print(format!(
        r#"
info : update sq to the latest GitHub release ({repo})
usage: sq update [--check] [--force] [--no-checksum]

{options}
  --check        only show the installed and the latest version
  --force        install the latest release even when this sq is the same or newer
  --no-checksum  go on when GitHub gives no checksum for the file (its API may leave it out). A wrong
                 checksum still stops the update
  -h, --help     show this help message

The binary for this OS / CPU is downloaded with curl, checked against the SHA-256 that GitHub gives,
copied next to the running sq, tried out there, and only then put in its place (with sudo when the
directory, e.g. /usr/local/bin, isn't writable). When anything is wrong, the installed sq stays as it is.
"#,
        repo = REPO,
        options = color::bold_green("options:"),
    ));
}

pub fn run(args: &[String], current: &str) {
    let (mut check, mut force, mut no_checksum) = (false, false, false);
    for a in args {
        match a.as_str() {
            "--check" => check = true,
            "--force" => force = true,
            "--no-checksum" => no_checksum = true,
            "-h" | "--help" => return print_help(),
            other => fail(&format!("unknown option: {} (see sq update --help)", other)),
        }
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

    if let Err(e) = install_asset(asset, &latest, no_checksum, &target, &download) {
        fail(&format!("{}\n       nothing changed: {} is still sq {}", e, target_str, current));
    }
    let verb = if newer_available { "updated" } else { "reinstalled" };
    println!("{} sq {} {} → {} ({})", color::green("✓"), verb, current, latest, target_str);
}

/// Download `asset` of the release `latest`, check it, and put it in the place of `target`. On any error `target` is what
/// it was.
fn install_asset(asset: &Asset, latest: &str, no_checksum: bool, target: &Path, fetch: Fetch) -> Result<(), String> {
    let tmp = TempDir::new()?;
    // before the download: without a checksum there is no need for it
    let want = expected_sha256(asset, no_checksum)?;

    println!("{} {}", color::gray("downloading"), color::gray(&asset.url));
    let file = tmp.path().join(&asset.name);
    fetch(&asset.url, &file)?;
    if let Some(want) = want {
        let got = sha256_hex(&std::fs::read(&file).map_err(|e| format!("cannot read the download: {}", e))?);
        if got != want {
            return Err(format!("checksum mismatch for {}: expected sha256 {}, got {}", asset.name, want, got));
        }
        println!("{} sha256 {}", color::green("✓"), color::gray(want));
    }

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

    /// An installed "sq", and the one of release 3.0.0. Both are shell scripts that write down from where they are run.
    struct Fixture {
        dir: TempDir,
        asset: Asset,
        /// What the URL of `asset` gives. `None`: the download fails.
        web: Option<Vec<u8>>,
    }

    impl Fixture {
        fn new(script: &str) -> Fixture {
            let dir = TempDir::new().unwrap();
            std::fs::create_dir(dir.path().join("bin")).unwrap();
            let script = script.replace("LOG", &quoted(&dir.path().join("log")));
            let asset = Asset {
                name: "sq-linux-x86_64".to_string(),
                url: "https://example.com/sq-linux-x86_64".to_string(),
                sha256: Some(sha256_hex(script.as_bytes())),
            };
            let fixture = Fixture { dir, asset, web: Some(script.into_bytes()) };
            std::fs::write(fixture.target(), "#!/bin/sh\necho 2.0.0\n").unwrap();
            fixture.chmod(0o750);
            fixture
        }

        /// A release that works.
        fn good() -> Fixture {
            Fixture::new("#!/bin/sh\necho \"$0 $1\" >> LOG\necho 3.0.0\n")
        }

        fn target(&self) -> PathBuf {
            self.dir.path().join("bin/sq")
        }

        fn chmod(&self, mode: u32) {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(self.target(), std::fs::Permissions::from_mode(mode)).unwrap();
        }

        fn install(&self, no_checksum: bool) -> Result<(), String> {
            let fetch = |url: &str, file: &Path| match &self.web {
                Some(content) if url == self.asset.url => std::fs::write(file, content).map_err(|e| e.to_string()),
                _ => Err(format!("download failed: 404 {}", url)),
            };
            install_asset(&self.asset, "3.0.0", no_checksum, &self.target(), &fetch)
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
    fn test_update_installs_the_release() {
        let f = Fixture::good();
        assert_eq!(f.install(false), Ok(()));
        f.assert_updated();
    }

    #[test]
    fn test_update_needs_the_right_checksum() {
        // GitHub gives none: only with the flag
        let mut f = Fixture::good();
        f.asset.sha256 = None;
        f.assert_refused(f.install(false), "sq update --no-checksum");
        assert_eq!(f.install(true), Ok(()));
        f.assert_updated();

        // the flag is for a checksum that is missing, not for a wrong one
        let mut f = Fixture::good();
        f.web = Some(b"#!/bin/sh\necho 3.0.0 but changed on the way\n".to_vec());
        f.assert_refused(f.install(false), "checksum mismatch");
        f.assert_refused(f.install(true), "checksum mismatch");
    }

    #[test]
    fn test_update_keeps_the_old_sq_when_the_new_one_does_not_run() {
        for script in ["#!/bin/sh\nexit 1\n", "#!/nonexistent/interpreter\n"] {
            let f = Fixture::new(script);
            f.assert_refused(f.install(false), "does not run on this machine");
        }
        let mut f = Fixture::good();
        f.web = None;
        f.assert_refused(f.install(false), "download failed");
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
}

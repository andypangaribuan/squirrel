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
//! The release is read from the GitHub API (tag, asset URL, SHA-256 digest). The binary is downloaded with `curl` to a
//! temp file, checked against the digest, run once (`version`), then copied next to the installed binary and renamed
//! over it: a rename never leaves a half-written `sq`, the running process keeps its old inode, and macOS doesn't kill
//! a re-signed binary whose inode changed in place. `sudo` is used only when the directory is not writable.

use crate::{color, util};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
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
        &format!("curl -fsSL --max-time 30 -H 'Accept: application/vnd.github+json' {}", util::shell_single_quote(&api)),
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

pub fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn print_help() {
    util::print(format!(
        r#"
info : update sq to the latest GitHub release ({repo})
usage: sq update [--check] [--force]

{options}
  --check     only show the installed and the latest version
  --force     install the latest release even when this sq is the same or newer
  -h, --help  show this help message

The binary for this OS / CPU is downloaded with curl, checked against the SHA-256 that GitHub
publishes, run once, then swapped in place of the running sq (with sudo when its directory,
e.g. /usr/local/bin, isn't writable).
"#,
        repo = REPO,
        options = color::bold_green("options:"),
    ));
}

fn fail(msg: &str) -> ! {
    eprintln!("{} {}", color::bold_red("error:"), msg);
    std::process::exit(1);
}

pub fn run(args: &[String], current: &str) {
    let (mut check, mut force) = (false, false);
    for a in args {
        match a.as_str() {
            "--check" => check = true,
            "--force" => force = true,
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

    // download & verify in a temp file: nothing next to the installed sq changes until it is known to be good
    let tmp = std::env::temp_dir().join(format!("sq-update-{}", std::process::id()));
    let result = download_and_install(asset, &latest, &tmp, &target);
    let _ = std::fs::remove_file(&tmp);
    if let Err(e) = result {
        fail(&e);
    }
    let verb = if newer_available { "updated" } else { "reinstalled" };
    println!("{} sq {} {} → {} ({})", color::green("✓"), verb, current, latest, target_str);
}

fn download_and_install(asset: &Asset, latest: &str, tmp: &Path, target: &Path) -> Result<(), String> {
    let q = |p: &Path| util::shell_single_quote(&p.to_string_lossy());
    println!("{} {}", color::gray("downloading"), color::gray(&asset.url));
    let (is_err, out) =
        util::exec(&format!("curl -fsSL --max-time 300 -o {} {}", q(tmp), util::shell_single_quote(&asset.url)), false, false);
    if is_err {
        return Err(format!("download failed: {}", out.trim()));
    }
    let bytes = std::fs::read(tmp).map_err(|e| format!("cannot read the download: {}", e))?;
    match &asset.sha256 {
        Some(want) => {
            let got = sha256_hex(&bytes);
            if &got != want {
                return Err(format!("checksum mismatch for {}: expected sha256 {}, got {} (nothing changed)", asset.name, want, got));
            }
            println!("{} sha256 {}", color::green("✓"), color::gray(want));
        }
        None => println!("{} GitHub publishes no checksum for this file: only checking that it runs", color::yellow("⚠")),
    }

    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(tmp, std::fs::Permissions::from_mode(0o755)).map_err(|e| format!("chmod failed: {}", e))?;
    let (is_err, out) = util::exec(&format!("{} version", q(tmp)), false, false);
    if is_err {
        return Err(format!("the downloaded sq does not run on this machine: {} (nothing changed)", out.trim()));
    }
    let reported = out.trim();
    if compare_versions(reported, latest) != Some(Ordering::Equal) {
        println!("{} the release binary reports version {} (tag {})", color::yellow("⚠"), reported, latest);
    }

    place_binary(tmp, target)?;
    let (is_err, out) = util::exec(&format!("{} version", q(target)), false, false);
    if is_err {
        return Err(format!("the new {} does not start: {}", target.display(), out.trim()));
    }
    Ok(())
}

/// Put the file `src` at `target` (mode 0755) in one step: a copy next to `target`, renamed over it, with `sudo` when
/// the directory isn't writable. A rename never leaves a half-written binary, a running copy keeps its old inode, and
/// macOS doesn't kill a re-signed binary whose inode changed in place. Also used by `sq prereq --install`.
pub fn place_binary(src: &Path, target: &Path) -> Result<(), String> {
    let q = |p: &Path| util::shell_single_quote(&p.to_string_lossy());
    let (Some(dir), Some(name)) = (target.parent(), target.file_name()) else {
        return Err(format!("cannot write {}", target.display()));
    };
    let staging = dir.join(format!(".{}.sq-{}", name.to_string_lossy(), std::process::id()));
    let script = format!("cp {src} {s} && chmod 0755 {s} && mv -f {s} {t}", src = q(src), s = q(&staging), t = q(target));
    if dir_writable(dir) {
        let (is_err, out) = util::exec(&script, false, false);
        if is_err {
            let _ = std::fs::remove_file(&staging);
            return Err(format!("cannot write {}: {}", target.display(), out.trim()));
        }
    } else {
        println!("{}", color::gray(&format!("{} is not writable: using sudo", dir.display())));
        let cmd = format!("sudo sh -c {}", util::shell_single_quote(&format!("{} || {{ rm -f {}; exit 1; }}", script, q(&staging))));
        if util::exec(&cmd, false, true).0 {
            return Err(format!("cannot write {} (sudo failed?)", target.display()));
        }
    }
    Ok(())
}

pub fn dir_writable(dir: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(dir.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: valid NUL-terminated path; access() only reads it.
    unsafe { libc::access(c.as_ptr(), libc::W_OK) == 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}

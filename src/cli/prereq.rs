/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! `sq prereq` — the third-party CLIs sq uses. `--check` shows what's installed (version, path); `--install` installs
//! the ones picked in a checklist (or named on the command line):
//!
//! - fzf and stern: the latest GitHub release for this OS / CPU; kubectl: the stable release from dl.k8s.io. The file
//!   is downloaded with curl, checked against the SHA-256 the project publishes, and put in /usr/local/bin (`--dir`),
//!   with sudo when that isn't writable. Skipped when the installed one is already the latest.
//! - watch, expect, tmux, docker, ssh: the package manager (apt-get on Debian / Ubuntu, Homebrew on macOS), only when
//!   missing: upgrading them stays the package manager's job.

use super::update::{self, Asset};
use crate::{color, util};
use std::cmp::Ordering;
use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// `sq -i`, `sq git`, `sq ssh`, `sq ssh-tunnel` and `sq tmux ls` use `--highlight-line` (fzf 0.52.0).
const MIN_FZF: &str = "0.52";
const DEFAULT_DIR: &str = "/usr/local/bin";
const K8S_RELEASE: &str = "https://dl.k8s.io/release";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Os {
    Mac,
    Linux,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    /// The latest release of a GitHub repo: a `…[-_]{os}_{arch}.tar.gz` asset holding the binary.
    GitHub(&'static str),
    /// The stable kubectl from dl.k8s.io.
    Kubectl,
    /// An apt package, and a Homebrew formula (`--cask x` for a cask; `None` when it comes with macOS).
    Package { apt: &'static str, brew: Option<&'static str> },
}

#[derive(Debug)]
struct Dep {
    /// Its name in the checklist and on the command line.
    key: &'static str,
    /// The binary looked up on PATH.
    bin: &'static str,
    /// How to read the version: the program (`None`: the binary itself) and its arguments.
    version: (Option<&'static str>, &'static [&'static str]),
    /// Oldest version sq works with.
    min: Option<&'static str>,
    used_by: &'static str,
    source: Source,
}

const DEPS: &[Dep] = &[
    Dep {
        key: "fzf",
        bin: "fzf",
        version: (None, &["--version"]),
        min: Some(MIN_FZF),
        used_by: "sq -i, sq choose, sq git, sq ssh, sq ssh-tunnel, sq tmux ls",
        source: Source::GitHub("junegunn/fzf"),
    },
    Dep {
        key: "kubectl",
        bin: "kubectl",
        version: (None, &["version", "--client"]),
        min: None,
        used_by: "sq kube",
        source: Source::Kubectl,
    },
    Dep {
        key: "stern",
        bin: "stern",
        version: (None, &["--version"]),
        min: None,
        used_by: "sq kube action … pods logs",
        source: Source::GitHub("stern/stern"),
    },
    Dep {
        key: "watch",
        bin: "watch",
        version: (None, &["-v"]),
        min: None,
        used_by: "sq kube pods -w, events --watch",
        source: Source::Package { apt: "procps", brew: Some("watch") },
    },
    Dep {
        key: "expect",
        bin: "unbuffer",
        version: (Some("expect"), &["-v"]),
        min: None,
        used_by: "sq kube action … pods events --watch",
        source: Source::Package { apt: "expect", brew: Some("expect") },
    },
    Dep {
        key: "tmux",
        bin: "tmux",
        version: (None, &["-V"]),
        min: None,
        used_by: "sq tmux",
        source: Source::Package { apt: "tmux", brew: Some("tmux") },
    },
    Dep {
        key: "docker",
        bin: "docker",
        version: (None, &["--version"]),
        min: None,
        used_by: "sq docker, sq tunnel (gcloud/cloudsql), sq kube --cloud-sdk-container",
        source: Source::Package { apt: "docker.io", brew: Some("--cask docker") },
    },
    Dep {
        key: "ssh",
        bin: "ssh",
        version: (None, &["-V"]),
        min: None,
        used_by: "sq ssh, sq ssh-tunnel, sq tunnel (ssh-tunnel)",
        source: Source::Package { apt: "openssh-client", brew: None },
    },
];

/// One tool as found on this machine.
#[derive(Debug, Clone)]
struct Status {
    dep: &'static Dep,
    /// Every copy on PATH, in PATH order: the first one runs.
    paths: Vec<PathBuf>,
    /// Version of the first copy.
    version: Option<String>,
}

impl Status {
    fn installed(&self) -> bool {
        !self.paths.is_empty()
    }

    /// Older than sq needs, or a version that can't be read when sq needs one.
    fn outdated(&self) -> bool {
        match (self.dep.min, &self.version) {
            (Some(_), None) => self.installed(),
            (Some(min), Some(v)) => update::compare_versions(v, min) == Some(Ordering::Less),
            _ => false,
        }
    }

    /// Missing or outdated: what `a` in the checklist selects.
    fn wanted(&self) -> bool {
        !self.installed() || self.outdated()
    }
}

/// What this machine offers for installing.
#[derive(Debug, Clone)]
struct Ctx {
    os: Os,
    /// CPU as release files name it: `amd64` / `arm64` (`None`: no prebuilt binaries).
    arch: Option<&'static str>,
    apt: bool,
    brew: Option<PathBuf>,
    root: bool,
    /// Where downloaded binaries go.
    dir: PathBuf,
}

impl Ctx {
    fn detect(dir: PathBuf) -> Ctx {
        let os = if cfg!(target_os = "macos") { Os::Mac } else { Os::Linux };
        let brew = match os {
            Os::Mac => which_all("brew")
                .into_iter()
                .next()
                .or_else(|| ["/opt/homebrew/bin/brew", "/usr/local/bin/brew"].iter().map(PathBuf::from).find(|p| p.is_file())),
            Os::Linux => None,
        };
        Ctx {
            os,
            arch: arch_tag(env::consts::ARCH),
            apt: os == Os::Linux && !which_all("apt-get").is_empty(),
            brew,
            // SAFETY: geteuid() has no preconditions.
            root: unsafe { libc::geteuid() } == 0,
            dir,
        }
    }
}

fn arch_tag(arch: &str) -> Option<&'static str> {
    match arch {
        "x86_64" => Some("amd64"),
        "aarch64" => Some("arm64"),
        _ => None,
    }
}

fn os_tag(os: Os) -> &'static str {
    match os {
        Os::Mac => "darwin",
        Os::Linux => "linux",
    }
}

/// `macOS 15.5 · arm64`, `Debian GNU/Linux 12 (bookworm) · amd64`.
fn os_label(os: Os) -> String {
    let name = match os {
        Os::Mac => {
            let (is_err, out) = util::exec("sw_vers -productVersion", false, false);
            if is_err { "macOS".to_string() } else { format!("macOS {}", out.trim()) }
        }
        Os::Linux => std::fs::read_to_string("/etc/os-release")
            .ok()
            .and_then(|t| t.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=")).map(|v| v.trim().trim_matches('"').to_string()))
            .unwrap_or_else(|| "Linux".to_string()),
    };
    format!("{} · {}", name, arch_tag(env::consts::ARCH).unwrap_or(env::consts::ARCH))
}

// ---------- finding tools ----------

/// Every executable `bin` on PATH, in PATH order; one entry per file (`/bin` and `/usr/bin` can be the same).
fn which_all(bin: &str) -> Vec<PathBuf> {
    let Some(path_var) = env::var_os("PATH") else {
        return Vec::new();
    };
    let mut found: Vec<PathBuf> = Vec::new();
    let mut seen: Vec<PathBuf> = Vec::new();
    for dir in env::split_paths(&path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = dir.join(bin);
        if !candidate.is_file() || !is_exec(&candidate) {
            continue;
        }
        let real = candidate.canonicalize().unwrap_or_else(|_| candidate.clone());
        if !seen.contains(&real) {
            seen.push(real);
            found.push(candidate);
        }
    }
    found
}

fn is_exec(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: valid NUL-terminated path; access() only reads it.
    unsafe { libc::access(c_path.as_ptr(), libc::X_OK) == 0 }
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

/// The first version-like word: `0.75.0 (brew)` → `0.75.0`, `Client Version: v1.34.1` → `1.34.1`,
/// `OpenSSH_9.9p2, LibreSSL 3.3.6` → `9.9p2`, `tmux 3.5a` → `3.5a`.
fn extract_version(text: &str) -> Option<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let starts = chars[i].is_ascii_digit()
            && (i == 0 || {
                let p = chars[i - 1];
                p == 'v' || p == 'V' || !(p.is_ascii_alphanumeric() || p == '.')
            });
        if !starts {
            i += 1;
            continue;
        }
        let mut j = i;
        while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '.') {
            j += 1;
        }
        let word: String = chars[i..j].iter().collect();
        let word = word.trim_end_matches('.');
        let lead = word.chars().take_while(char::is_ascii_digit).count();
        if word[lead..].starts_with('.') && word[lead + 1..].starts_with(|c: char| c.is_ascii_digit()) {
            return Some(word.to_string());
        }
        i = j;
    }
    None
}

fn read_version(dep: &Dep, path: &Path) -> Option<String> {
    let program = match dep.version.0 {
        Some(p) => which_all(p).into_iter().next()?,
        None => path.to_path_buf(),
    };
    let out = Command::new(program).args(dep.version.1).stdin(Stdio::null()).output().ok()?;
    extract_version(&String::from_utf8_lossy(&out.stdout)).or_else(|| extract_version(&String::from_utf8_lossy(&out.stderr)))
}

fn probe(dep: &'static Dep) -> Status {
    let paths = which_all(dep.bin);
    let version = paths.first().and_then(|p| read_version(dep, p));
    Status { dep, paths, version }
}

fn probe_all() -> Vec<Status> {
    DEPS.iter().map(probe).collect()
}

fn tilde(path: &Path) -> String {
    let s = path.display().to_string();
    match env::var("HOME") {
        Ok(home) if !home.is_empty() && home != "/" => match s.strip_prefix(&home) {
            Some(rest) if rest.is_empty() || rest.starts_with('/') => format!("~{}", rest),
            _ => s,
        },
        _ => s,
    }
}

// ---------- --check ----------

fn render_check(label: &str, statuses: &[Status]) -> String {
    let key_w = statuses.iter().map(|s| s.dep.key.len()).max().unwrap_or(0);
    let ver = |s: &Status| match (&s.version, s.installed()) {
        (Some(v), _) => v.clone(),
        (None, true) => "?".to_string(),
        (None, false) => "missing".to_string(),
    };
    let ver_w = statuses.iter().map(|s| ver(s).chars().count()).max().unwrap_or(0);
    let path_w = statuses.iter().filter_map(|s| s.paths.first()).map(|p| tilde(p).chars().count()).max().unwrap_or(0);

    let mut lines = vec![format!("{} {}", color::bold_green("prerequisites:"), color::cyan(label)), String::new()];
    let (mut missing, mut outdated) = (0, 0);
    for s in statuses {
        let v = format!("{:<w$}", ver(s), w = ver_w);
        let path = format!("{:<w$}", s.paths.first().map(|p| tilde(p)).unwrap_or_default(), w = path_w);
        let (mark, v, note) = if !s.installed() {
            missing += 1;
            (color::red("✗"), color::red(&v), String::new())
        } else if s.outdated() {
            outdated += 1;
            let need = format!("needs ≥ {} ", s.dep.min.unwrap_or_default());
            (color::yellow("⚠"), color::yellow(&v), color::yellow(&need))
        } else {
            (color::green("✓"), v, String::new())
        };
        lines.push(format!(
            "  {} {:<kw$}  {}  {}  {}{}",
            mark,
            s.dep.key,
            v,
            color::gray(&path),
            note,
            color::gray(s.dep.used_by),
            kw = key_w
        ));
    }
    lines.push(String::new());
    if missing + outdated == 0 {
        lines.push(format!("{} all {} installed", color::green("✓"), statuses.len()));
    } else {
        let mut parts = Vec::new();
        if missing > 0 {
            parts.push(format!("{} missing", missing));
        }
        if outdated > 0 {
            parts.push(format!("{} outdated", outdated));
        }
        lines.push(format!("{} {}: {}", color::yellow("⚠"), parts.join(", "), color::yellow("sq prereq --install")));
    }
    lines.join("\n")
}

// ---------- what --install can do ----------

/// How `--install` gets it here, e.g. `github junegunn/fzf → /usr/local/bin`, `apt tmux`, `brew --cask docker`.
fn source_label(ctx: &Ctx, dep: &Dep) -> String {
    match dep.source {
        Source::GitHub(repo) => format!("github {} → {}", repo, tilde(&ctx.dir)),
        Source::Kubectl => format!("dl.k8s.io → {}", tilde(&ctx.dir)),
        Source::Package { apt, brew } => match (ctx.os, brew) {
            (Os::Linux, _) => format!("apt {}", apt),
            (Os::Mac, Some(formula)) => format!("brew {}", formula),
            (Os::Mac, None) => "comes with macOS".to_string(),
        },
    }
}

/// Why `--install` can't install it here; `None` when it can.
fn blocker(ctx: &Ctx, s: &Status) -> Option<String> {
    match s.dep.source {
        Source::GitHub(_) | Source::Kubectl => ctx.arch.is_none().then(|| format!("no prebuilt {} for {}", s.dep.key, env::consts::ARCH)),
        Source::Package { brew, .. } => match ctx.os {
            Os::Mac if brew.is_none() => Some("comes with macOS".to_string()),
            Os::Mac if s.installed() => Some("installed: upgrade it with brew".to_string()),
            Os::Mac if ctx.brew.is_none() => Some("needs Homebrew: https://brew.sh".to_string()),
            Os::Linux if s.installed() => Some("installed: upgrade it with apt-get".to_string()),
            Os::Linux if !ctx.apt => Some("needs apt-get (Debian / Ubuntu)".to_string()),
            _ => None,
        },
    }
}

/// The package-manager commands that install `deps` (the package ones), plus `extra_apt` packages on Linux.
fn package_commands(ctx: &Ctx, deps: &[&Dep], extra_apt: &[&'static str]) -> Vec<String> {
    let mut apt: Vec<&str> = if ctx.os == Os::Linux { extra_apt.to_vec() } else { Vec::new() };
    let (mut formulas, mut casks): (Vec<&str>, Vec<&str>) = (Vec::new(), Vec::new());
    for dep in deps {
        if let Source::Package { apt: a, brew } = dep.source {
            match ctx.os {
                Os::Linux if !apt.contains(&a) => apt.push(a),
                Os::Mac => match brew.map(|b| b.strip_prefix("--cask ").ok_or(b)) {
                    Some(Ok(cask)) => casks.push(cask),
                    Some(Err(formula)) => formulas.push(formula),
                    None => {}
                },
                _ => {}
            }
        }
    }
    let mut cmds = Vec::new();
    match ctx.os {
        Os::Linux if !apt.is_empty() => {
            let sudo = if ctx.root { "" } else { "sudo " };
            cmds.push(format!("{}apt-get update", sudo));
            cmds.push(format!("{}env DEBIAN_FRONTEND=noninteractive apt-get install -y {}", sudo, apt.join(" ")));
        }
        Os::Mac => {
            let brew = ctx.brew.as_deref().map(|p| util::shell_single_quote(&p.to_string_lossy())).unwrap_or_else(|| "brew".into());
            if !formulas.is_empty() {
                cmds.push(format!("{} install {}", brew, formulas.join(" ")));
            }
            if !casks.is_empty() {
                cmds.push(format!("{} install --cask {}", brew, casks.join(" ")));
            }
        }
        _ => {}
    }
    cmds
}

/// The release asset for this OS / CPU: `fzf-0.75.0-linux_amd64.tar.gz`, `stern_1.35.0_darwin_arm64.tar.gz`.
fn find_asset<'a>(assets: &'a [Asset], os: &str, arch: &str) -> Option<&'a Asset> {
    let suffix = format!("{}_{}.tar.gz", os, arch);
    assets.iter().find(|a| a.name.strip_suffix(&suffix).is_some_and(|p| p.ends_with('-') || p.ends_with('_')))
}

/// The SHA-256 of `name` in a `checksums.txt` (`<sha256>  <file>` lines).
fn parse_checksums(text: &str, name: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let mut words = l.split_whitespace();
        let hash = words.next()?;
        let file = words.next()?.trim_start_matches('*');
        (file == name && is_sha256(hash)).then(|| hash.to_ascii_lowercase())
    })
}

fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// `v1.37.4` from dl.k8s.io's stable.txt.
fn is_k8s_tag(tag: &str) -> bool {
    tag.starts_with('v')
        && tag.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        && update::compare_versions(tag, "0").is_some()
}

/// The Homebrew formula that owns a file: `/opt/homebrew/Cellar/kubernetes-cli/1.34.1/bin/kubectl` → `kubernetes-cli`.
fn cellar_formula(real: &Path) -> Option<String> {
    let parts: Vec<String> = real.components().map(|c| c.as_os_str().to_string_lossy().to_string()).collect();
    let i = parts.iter().position(|p| p == "Cellar")?;
    parts.get(i + 1).cloned()
}

/// How to remove another copy of a tool through what installed it: `brew uninstall fzf`, `sudo apt-get remove fzf`,
/// `gcloud components remove kubectl`. `None` when that's unknown: deleting a file some other tool manages breaks it.
fn removal_hint(path: &Path, bin: &str) -> Option<String> {
    let real = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    if let Some(formula) = cellar_formula(&real) {
        return Some(format!("brew uninstall {}", formula));
    }
    if real.components().any(|c| c.as_os_str() == "google-cloud-sdk") {
        return Some(format!("gcloud components remove {}", bin));
    }
    if !which_all("dpkg").is_empty() {
        let (is_err, out) = util::exec(&format!("dpkg -S {} 2>/dev/null", util::shell_single_quote(&real.to_string_lossy())), false, false);
        if let Some(pkg) = out.lines().next().and_then(|l| l.split(": ").next()).filter(|p| !is_err && !p.is_empty()) {
            return Some(format!("sudo apt-get remove {}", pkg.trim()));
        }
    }
    None
}

// ---------- --install ----------

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fetch_text(url: &str) -> Result<String, String> {
    let (is_err, out) = util::exec(&format!("curl -fsSL --max-time 30 {}", util::shell_single_quote(url)), false, false);
    if is_err { Err(format!("cannot read {}: {}", url, out.trim())) } else { Ok(out) }
}

fn ensure_dir(ctx: &Ctx, dir: &Path) -> Result<(), String> {
    if dir.is_dir() || std::fs::create_dir_all(dir).is_ok() {
        return Ok(());
    }
    if ctx.root {
        return Err(format!("cannot create {}", dir.display()));
    }
    println!("  {}", color::gray(&format!("creating {} with sudo", dir.display())));
    if util::exec(&format!("sudo mkdir -p {}", util::shell_single_quote(&dir.to_string_lossy())), false, true).0 {
        return Err(format!("cannot create {}", dir.display()));
    }
    Ok(())
}

fn find_file(dir: &Path, name: &str, depth: usize) -> Option<PathBuf> {
    let entries: Vec<PathBuf> = std::fs::read_dir(dir).ok()?.filter_map(|e| e.ok().map(|e| e.path())).collect();
    if let Some(hit) = entries.iter().find(|p| p.is_file() && p.file_name().is_some_and(|n| n == name)) {
        return Some(hit.clone());
    }
    if depth == 0 {
        return None;
    }
    entries.iter().filter(|p| p.is_dir()).find_map(|p| find_file(p, name, depth - 1))
}

/// Download, verify and place one GitHub / dl.k8s.io binary.
fn install_download(ctx: &Ctx, s: &Status, tmp: &Path) -> Result<(), String> {
    let dep = s.dep;
    let arch = ctx.arch.ok_or_else(|| format!("no prebuilt {} for {}", dep.key, env::consts::ARCH))?;
    let os = os_tag(ctx.os);
    let (tag, url, sha256, archive) = match dep.source {
        Source::GitHub(repo) => {
            let release = update::latest_release(repo)?;
            let asset =
                find_asset(&release.assets, os, arch).ok_or_else(|| format!("{} {} has no {}_{} archive", repo, release.tag, os, arch))?;
            let sha256 = match &asset.sha256 {
                Some(h) => h.clone(),
                None => {
                    let list = release
                        .assets
                        .iter()
                        .find(|a| a.name == "checksums.txt" || a.name.ends_with("_checksums.txt"))
                        .ok_or_else(|| format!("{} {} publishes no SHA-256 for {}: not installed", repo, release.tag, asset.name))?;
                    parse_checksums(&fetch_text(&list.url)?, &asset.name)
                        .ok_or_else(|| format!("{} has no SHA-256 for {}: not installed", list.name, asset.name))?
                }
            };
            (release.tag.clone(), asset.url.clone(), sha256, true)
        }
        Source::Kubectl => {
            let tag = fetch_text(&format!("{}/stable.txt", K8S_RELEASE))?.trim().to_string();
            if !is_k8s_tag(&tag) {
                return Err(format!("unexpected kubectl version from dl.k8s.io: {}", tag));
            }
            let url = format!("{}/{}/bin/{}/{}/kubectl", K8S_RELEASE, tag, os, arch);
            let sha256 = fetch_text(&format!("{}.sha256", url))?.split_whitespace().next().unwrap_or_default().to_ascii_lowercase();
            (tag, url, sha256, false)
        }
        Source::Package { .. } => return Err(format!("{} comes from the package manager", dep.key)),
    };
    if !is_sha256(&sha256) {
        return Err(format!("no usable SHA-256 published for {}: not installed", url));
    }

    let latest = tag.trim_start_matches('v');
    if let (Some(current), Some(path)) = (&s.version, s.paths.first())
        && !s.outdated()
        && matches!(update::compare_versions(current, latest), Some(Ordering::Equal | Ordering::Greater))
    {
        println!("  {} already the latest: {} {}", color::green("✓"), current, color::gray(&tilde(path)));
        return Ok(());
    }

    println!("  {}", color::gray(&format!("downloading {}", url)));
    let file_name = url.rsplit('/').next().filter(|n| !n.is_empty()).unwrap_or(dep.bin);
    let work = tmp.join(dep.key);
    std::fs::create_dir_all(&work).map_err(|e| format!("cannot create {}: {}", work.display(), e))?;
    let file = work.join(file_name);
    let q = |p: &Path| util::shell_single_quote(&p.to_string_lossy());
    let (is_err, out) = util::exec(&format!("curl -fsSL --max-time 300 -o {} {}", q(&file), util::shell_single_quote(&url)), false, false);
    if is_err {
        return Err(format!("download failed: {}", out.trim()));
    }
    let bytes = std::fs::read(&file).map_err(|e| format!("cannot read the download: {}", e))?;
    let got = update::sha256_hex(&bytes);
    if got != sha256 {
        return Err(format!("checksum mismatch for {}: expected sha256 {}, got {}: not installed", file_name, sha256, got));
    }
    println!("  {} sha256 {}", color::green("✓"), color::gray(&sha256));

    let bin = if archive {
        let out_dir = work.join("x");
        std::fs::create_dir_all(&out_dir).map_err(|e| format!("cannot create {}: {}", out_dir.display(), e))?;
        let (is_err, out) = util::exec(&format!("tar -xzf {} -C {}", q(&file), q(&out_dir)), false, false);
        if is_err {
            return Err(format!("cannot unpack {}: {}", file_name, out.trim()));
        }
        find_file(&out_dir, dep.bin, 2).ok_or_else(|| format!("{} holds no {} binary", file_name, dep.bin))?
    } else {
        file
    };

    ensure_dir(ctx, &ctx.dir)?;
    let target = ctx.dir.join(dep.bin);
    update::place_binary(&bin, &target)?;
    let version = read_version(dep, &target).ok_or_else(|| format!("{} was installed but does not run", target.display()))?;
    println!("  {} {} {} → {}", color::green("✓"), dep.key, version, tilde(&target));
    report_path(dep, &target, &s.paths);
    Ok(())
}

/// After installing to `target`: which copy the shell now runs.
fn report_path(dep: &Dep, target: &Path, before: &[PathBuf]) {
    let now = which_all(dep.bin);
    match now.first() {
        None => println!(
            "  {} {} is not on PATH: add it, or run {}",
            color::yellow("⚠"),
            tilde(target.parent().unwrap_or(target)),
            tilde(target)
        ),
        Some(first) if !same_file(first, target) => {
            let runs = read_version(dep, first).map(|v| format!(" {}", v)).unwrap_or_default();
            let dir = tilde(target.parent().unwrap_or(target));
            let fix = match removal_hint(first, dep.bin) {
                Some(cmd) => format!("{}, or put {} earlier in PATH", cmd, dir),
                None => format!("put {} earlier in PATH", dir),
            };
            println!(
                "  {} {} comes first in PATH, so `{}` still runs{} from there: {}",
                color::yellow("⚠"),
                tilde(first),
                dep.bin,
                runs,
                color::yellow(&fix)
            );
        }
        Some(_) => {
            for other in now.iter().skip(1) {
                let how = removal_hint(other, dep.bin).map(|cmd| format!(" ({} to remove it)", cmd)).unwrap_or_default();
                println!("  {}", color::gray(&format!("older copy {} is now hidden{}", tilde(other), how)));
            }
            if before.first().is_some_and(|p| !same_file(p, target)) {
                println!("  {}", color::gray("open a new shell (or run hash -r) if this one still finds the old path"));
            }
        }
    }
}

fn install(ctx: &Ctx, picked: &[Status]) -> bool {
    let (packages, binaries): (Vec<&Status>, Vec<&Status>) = picked.iter().partition(|s| matches!(s.dep.source, Source::Package { .. }));
    let mut failed: Vec<&str> = Vec::new();
    let mut ok = 0;

    // packages first: on a fresh Debian / Ubuntu the downloads need curl (and CA certificates) from apt
    let fetch_curl = !binaries.is_empty() && which_all("curl").is_empty() && ctx.os == Os::Linux && ctx.apt;
    let extra: &[&str] = if fetch_curl { &["curl", "ca-certificates"] } else { &[] };
    if !packages.is_empty() || fetch_curl {
        let deps: Vec<&Dep> = packages.iter().map(|s| s.dep).collect();
        let mut keys: Vec<&str> = deps.iter().map(|d| d.key).collect();
        if fetch_curl {
            keys.push("curl (for the downloads)");
        }
        let manager = if ctx.os == Os::Mac { "brew" } else { "apt" };
        println!("{} {}", color::bold_green(&keys.join(", ")), color::gray(manager));
        for cmd in package_commands(ctx, &deps, extra) {
            println!("  {}", color::gray(&format!("$ {}", cmd)));
            if util::exec(&cmd, false, true).0 {
                println!("  {} {} failed", color::red("✗"), cmd);
                break;
            }
        }
        for dep in deps {
            let after = probe(dep);
            match after.paths.first() {
                Some(path) => {
                    let v = after.version.as_deref().unwrap_or("?");
                    println!("  {} {} {} → {}", color::green("✓"), dep.key, v, tilde(path));
                    ok += 1;
                }
                None => {
                    println!("  {} {} is still not on PATH", color::red("✗"), dep.key);
                    failed.push(dep.key);
                }
            }
        }
    }

    if !binaries.is_empty() {
        let curl = !which_all("curl").is_empty();
        let tmp = TempDir(env::temp_dir().join(format!("sq-prereq-{}", std::process::id())));
        for s in &binaries {
            println!("{} {}", color::bold_green(s.dep.key), color::gray(&source_label(ctx, s.dep)));
            let result = if curl {
                install_download(ctx, s, &tmp.0)
            } else {
                Err("curl is required to download it (Debian / Ubuntu: sudo apt-get install -y curl)".to_string())
            };
            match result {
                Ok(()) => ok += 1,
                Err(e) => {
                    println!("  {} {}", color::red("✗"), e);
                    failed.push(s.dep.key);
                }
            }
        }
    }

    println!();
    if failed.is_empty() {
        println!("{} {} done", color::green("✓"), ok);
        true
    } else {
        println!("{} {} done, failed: {}", color::red("✗"), ok, failed.join(", "));
        false
    }
}

// ---------- checklist ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Key {
    Up,
    Down,
    Toggle,
    All,
    Enter,
    Cancel,
}

/// Checklist state, apart from drawing.
#[derive(Debug)]
struct Picker {
    keys: Vec<&'static str>,
    blockers: Vec<Option<String>>,
    wanted: Vec<bool>,
    picked: Vec<bool>,
    cursor: usize,
    msg: String,
}

impl Picker {
    fn new(ctx: &Ctx, statuses: &[Status]) -> Picker {
        let blockers: Vec<Option<String>> = statuses.iter().map(|s| blocker(ctx, s)).collect();
        let wanted: Vec<bool> = statuses.iter().map(Status::wanted).collect();
        let cursor = (0..statuses.len())
            .find(|&i| wanted[i] && blockers[i].is_none())
            .or_else(|| (0..statuses.len()).find(|&i| blockers[i].is_none()))
            .unwrap_or(0);
        Picker {
            keys: statuses.iter().map(|s| s.dep.key).collect(),
            blockers,
            wanted,
            picked: vec![false; statuses.len()],
            cursor,
            msg: String::new(),
        }
    }

    fn selected(&self) -> Vec<usize> {
        (0..self.picked.len()).filter(|&i| self.picked[i]).collect()
    }

    /// Apply a key; `Some(result)` ends the checklist (`None` inside: cancelled).
    fn key(&mut self, key: Key) -> Option<Option<Vec<usize>>> {
        let n = self.keys.len();
        self.msg.clear();
        match key {
            Key::Up => self.cursor = (self.cursor + n - 1) % n.max(1),
            Key::Down => self.cursor = (self.cursor + 1) % n.max(1),
            Key::Toggle => match &self.blockers[self.cursor] {
                Some(why) => self.msg = format!("{}: {}", self.keys[self.cursor], why),
                None => self.picked[self.cursor] = !self.picked[self.cursor],
            },
            Key::All => {
                let rows: Vec<usize> = (0..n).filter(|&i| self.wanted[i] && self.blockers[i].is_none()).collect();
                if rows.is_empty() {
                    self.msg = "nothing is missing: space selects a tool to update".to_string();
                } else {
                    let on = !rows.iter().all(|&i| self.picked[i]);
                    rows.iter().for_each(|&i| self.picked[i] = on);
                }
            }
            Key::Enter => {
                let mut chosen = self.selected();
                if chosen.is_empty() && self.blockers[self.cursor].is_none() {
                    chosen.push(self.cursor);
                }
                if !chosen.is_empty() {
                    return Some(Some(chosen));
                }
                self.msg = "nothing selected: space selects a tool".to_string();
            }
            Key::Cancel => return Some(None),
        }
        None
    }
}

fn picker_lines(ctx: &Ctx, statuses: &[Status], p: &Picker) -> Vec<ratatui::text::Line<'static>> {
    use ratatui::style::{Color, Modifier, Style};
    use ratatui::text::{Line, Span};

    let gray = Style::default().fg(Color::DarkGray);
    let key_w = statuses.iter().map(|s| s.dep.key.len()).max().unwrap_or(0);
    let state = |s: &Status| -> (String, Color) {
        match (&s.version, s.installed()) {
            (_, false) => ("✗ missing".to_string(), Color::Red),
            (v, true) if s.outdated() => (format!("⚠ {} < {}", v.as_deref().unwrap_or("?"), s.dep.min.unwrap_or_default()), Color::Yellow),
            (v, true) => (format!("✓ {}", v.as_deref().unwrap_or("installed")), Color::Green),
        }
    };
    let state_w = statuses.iter().map(|s| state(s).0.chars().count()).max().unwrap_or(0);
    let src_w = statuses.iter().map(|s| source_label(ctx, s.dep).chars().count()).max().unwrap_or(0);

    let mut lines = vec![Line::from(vec![
        Span::styled("sq prereq --install", Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)),
        Span::styled("  ↑↓ move · space select · a all missing · enter install · esc cancel", gray),
    ])];
    for (i, s) in statuses.iter().enumerate() {
        let here = i == p.cursor;
        let blocked = p.blockers[i].is_some();
        let pointer = Span::styled(if here { "▸ " } else { "  " }, Style::default().fg(Color::Cyan));
        let check = match (blocked, p.picked[i]) {
            (true, _) => Span::styled("[·] ", gray),
            (false, true) => Span::styled("[x] ", Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)),
            (false, false) => Span::raw("[ ] "),
        };
        let mut key_style = if blocked { gray } else { Style::default().fg(Color::White) };
        if here {
            key_style = key_style.add_modifier(Modifier::BOLD);
        }
        let (st, st_color) = state(s);
        let how = match &p.blockers[i] {
            Some(why) => Span::styled(format!("{:<w$}", why, w = src_w), gray),
            None => Span::styled(format!("{:<w$}", source_label(ctx, s.dep), w = src_w), Style::default().fg(Color::Cyan)),
        };
        lines.push(Line::from(vec![
            pointer,
            check,
            Span::styled(format!("{:<w$}  ", s.dep.key, w = key_w), key_style),
            Span::styled(format!("{:<w$}  ", st, w = state_w), Style::default().fg(st_color)),
            how,
            Span::styled(format!("  {}", s.dep.used_by), gray),
        ]));
    }
    lines.push(Line::raw(""));
    let mut footer = vec![Span::styled(format!("{} selected", p.selected().len()), gray)];
    if !p.msg.is_empty() {
        footer.push(Span::styled(format!("  {}", p.msg), Style::default().fg(Color::Yellow)));
    }
    lines.push(Line::from(footer));
    lines
}

/// The checklist, drawn below the prompt and erased when done. `None`: cancelled.
fn pick(ctx: &Ctx, statuses: &[Status]) -> Result<Option<Vec<usize>>, String> {
    use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
    use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
    use ratatui::backend::CrosstermBackend;
    use ratatui::widgets::Paragraph;
    use ratatui::{Terminal, TerminalOptions, Viewport};

    struct RawMode;
    impl Drop for RawMode {
        fn drop(&mut self) {
            let _ = disable_raw_mode();
        }
    }

    let mut p = Picker::new(ctx, statuses);
    let height = statuses.len() as u16 + 3;
    enable_raw_mode().map_err(|e| format!("cannot use the terminal: {}", e))?;
    let _raw = RawMode;
    let mut terminal =
        Terminal::with_options(CrosstermBackend::new(std::io::stdout()), TerminalOptions { viewport: Viewport::Inline(height) })
            .map_err(|e| format!("cannot use the terminal: {}", e))?;

    let result = loop {
        terminal
            .draw(|f| f.render_widget(Paragraph::new(picker_lines(ctx, statuses, &p)), f.area()))
            .map_err(|e| format!("cannot draw: {}", e))?;
        let Event::Key(k) = event::read().map_err(|e| format!("cannot read the keyboard: {}", e))? else {
            continue;
        };
        if k.kind != KeyEventKind::Press {
            continue;
        }
        let key = match k.code {
            KeyCode::Char('c' | 'd') if k.modifiers.contains(KeyModifiers::CONTROL) => Key::Cancel,
            KeyCode::Up | KeyCode::Char('k') => Key::Up,
            KeyCode::Down | KeyCode::Char('j') => Key::Down,
            KeyCode::Char('p') if k.modifiers.contains(KeyModifiers::CONTROL) => Key::Up,
            KeyCode::Char('n') if k.modifiers.contains(KeyModifiers::CONTROL) => Key::Down,
            KeyCode::Char(' ') | KeyCode::Tab => Key::Toggle,
            KeyCode::Char('a') => Key::All,
            KeyCode::Enter => Key::Enter,
            KeyCode::Esc | KeyCode::Char('q') => Key::Cancel,
            _ => continue,
        };
        if let Some(done) = p.key(key) {
            break done;
        }
    };

    // erase the checklist: what follows prints where it was
    let area = terminal.get_frame().area();
    let _ = terminal.clear();
    let _ = terminal.set_cursor_position((area.x, area.y));
    let _ = terminal.show_cursor();
    Ok(result)
}

// ---------- command line ----------

#[derive(Debug, PartialEq, Eq)]
enum Mode {
    Help,
    Check,
    Install { names: Vec<String>, dir: Option<String> },
}

fn parse_args(args: &[String]) -> Result<Mode, String> {
    let mut mode: Option<&str> = None;
    let mut names = Vec::new();
    let mut dir = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-h" | "--help" => return Ok(Mode::Help),
            "--check" | "--install" => {
                if mode.is_some_and(|m| m != a) {
                    return Err("use either --check or --install".to_string());
                }
                mode = Some(a);
            }
            "--dir" => dir = Some(it.next().ok_or("--dir needs a directory")?.clone()),
            s if s.starts_with("--dir=") => dir = Some(s["--dir=".len()..].to_string()),
            s if s.starts_with('-') => return Err(format!("unknown option: {} (see sq prereq --help)", s)),
            s => names.push(s.to_string()),
        }
    }
    match mode {
        Some("--install") => Ok(Mode::Install { names, dir }),
        _ if dir.is_some() => Err("--dir goes with --install".to_string()),
        _ if !names.is_empty() => Err(format!("to install them: sq prereq --install {}", names.join(" "))),
        _ => Ok(Mode::Check),
    }
}

fn fail(msg: &str) -> ! {
    eprintln!("{} {}", color::bold_red("error:"), msg);
    std::process::exit(1);
}

fn is_tty() -> bool {
    // SAFETY: isatty() only inspects the descriptors.
    unsafe { libc::isatty(0) == 1 && libc::isatty(1) == 1 }
}

pub fn run(args: &[String]) {
    if !cfg!(any(target_os = "macos", target_os = "linux")) {
        fail("sq prereq supports macOS and Linux");
    }
    match parse_args(args).unwrap_or_else(|e| fail(&e)) {
        Mode::Help => print_help(),
        Mode::Check => {
            let ctx = Ctx::detect(PathBuf::from(DEFAULT_DIR));
            util::print(render_check(&os_label(ctx.os), &probe_all()));
        }
        Mode::Install { names, dir } => run_install(&names, dir),
    }
}

fn run_install(names: &[String], dir: Option<String>) {
    let dir = match dir {
        Some(d) if d == "~" || d.starts_with("~/") => {
            PathBuf::from(env::var("HOME").unwrap_or_default()).join(d.trim_start_matches(['~', '/']))
        }
        Some(d) => PathBuf::from(d),
        None => PathBuf::from(DEFAULT_DIR),
    };
    if !dir.is_absolute() {
        fail(&format!("--dir must be an absolute path: {}", dir.display()));
    }
    let ctx = Ctx::detect(dir);
    let statuses = probe_all();

    let picked: Vec<Status> = if names.is_empty() {
        if !is_tty() {
            fail("the checklist needs a terminal: name the tools instead, e.g. sq prereq --install fzf stern");
        }
        match pick(&ctx, &statuses).unwrap_or_else(|e| fail(&e)) {
            Some(rows) => rows.into_iter().map(|i| statuses[i].clone()).collect(),
            None => {
                println!("{}", color::gray("cancelled: nothing installed"));
                return;
            }
        }
    } else {
        let mut chosen: Vec<Status> = Vec::new();
        for name in names {
            let Some(s) = statuses.iter().find(|s| s.dep.key.eq_ignore_ascii_case(name) || s.dep.bin.eq_ignore_ascii_case(name)) else {
                let known: Vec<&str> = DEPS.iter().map(|d| d.key).collect();
                fail(&format!("unknown tool: {} (one of: {})", name, known.join(", ")));
            };
            if chosen.iter().any(|c| c.dep.key == s.dep.key) {
                continue;
            }
            match blocker(&ctx, s) {
                Some(why) => println!("{} {}: {}", color::gray("-"), s.dep.key, color::gray(&why)),
                None => chosen.push(s.clone()),
            }
        }
        chosen
    };
    if picked.is_empty() {
        return;
    }
    if !install(&ctx, &picked) {
        std::process::exit(1);
    }
}

fn print_help() {
    let options = color::bold_green("options:");
    let tools = color::bold_green("tools:");
    let ctx = Ctx::detect(PathBuf::from(DEFAULT_DIR));
    let key_w = DEPS.iter().map(|d| d.key.len()).max().unwrap_or(0);
    let list: Vec<String> = DEPS.iter().map(|d| format!("  {:<w$}  {}", d.key, color::gray(&source_label(&ctx, d)), w = key_w)).collect();
    util::print(format!(
        r#"
info : check & install the third-party CLIs sq uses
usage: sq prereq [--check]
       sq prereq --install [tool...] [--dir DIR]

{options}
  --check       show each tool: version, path, what uses it (the default)
  --install     pick the tools to install in a checklist, or name them
  --dir DIR     where downloaded binaries go (default {default_dir}; sudo when not writable)
  -h, --help    show this help message

{tools}
{list}

fzf and stern come from their latest GitHub release and kubectl from dl.k8s.io, each checked
against its published SHA-256; one that's already the latest is skipped. The others come from
apt-get (Debian / Ubuntu) or Homebrew (macOS), only when missing.

checklist: ↑↓ move · space select · a all missing · enter install · esc cancel
"#,
        default_dir = DEFAULT_DIR,
        list = list.join("\n"),
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dep(key: &str) -> &'static Dep {
        DEPS.iter().find(|d| d.key == key).unwrap()
    }

    fn status(key: &str, path: Option<&str>, version: Option<&str>) -> Status {
        Status { dep: dep(key), paths: path.map(PathBuf::from).into_iter().collect(), version: version.map(String::from) }
    }

    fn ctx(os: Os) -> Ctx {
        Ctx {
            os,
            arch: Some("arm64"),
            apt: true,
            brew: Some(PathBuf::from("/opt/homebrew/bin/brew")),
            root: false,
            dir: PathBuf::from(DEFAULT_DIR),
        }
    }

    fn asset(name: &str) -> Asset {
        Asset { name: name.to_string(), url: format!("https://x/{}", name), sha256: None }
    }

    fn plain(s: &str) -> String {
        let mut out = String::new();
        let mut esc = false;
        for c in s.chars() {
            match (esc, c) {
                (false, '\x1b') => esc = true,
                (true, 'm') => esc = false,
                (true, _) => {}
                (false, c) => out.push(c),
            }
        }
        out
    }

    #[test]
    fn test_extract_version() {
        assert_eq!(extract_version("0.75.0 (brew)").as_deref(), Some("0.75.0"));
        assert_eq!(extract_version("0.42-debian").as_deref(), Some("0.42"));
        assert_eq!(extract_version("fzf 0.55.1+dfsg").as_deref(), Some("0.55.1"));
        assert_eq!(extract_version("Client Version: v1.34.1\nKustomize Version: v5.7.1").as_deref(), Some("1.34.1"));
        assert_eq!(extract_version("version: 1.35.0\ncommit: abc").as_deref(), Some("1.35.0"));
        assert_eq!(extract_version("OpenSSH_9.9p2, LibreSSL 3.3.6").as_deref(), Some("9.9p2"));
        assert_eq!(extract_version("tmux 3.5a").as_deref(), Some("3.5a"));
        assert_eq!(extract_version("Docker version 27.3.1, build ce12230").as_deref(), Some("27.3.1"));
        assert_eq!(extract_version("watch from procps-ng 4.0.2").as_deref(), Some("4.0.2"));
        assert_eq!(extract_version("expect version 5.45.4").as_deref(), Some("5.45.4"));
        assert_eq!(extract_version("no digits"), None);
        assert_eq!(extract_version("build 42 only"), None);
    }

    #[test]
    fn test_outdated_and_wanted() {
        assert!(status("fzf", Some("/usr/bin/fzf"), Some("0.42.0")).outdated());
        assert!(status("fzf", Some("/usr/bin/fzf"), None).outdated(), "unknown version of a tool with a minimum");
        assert!(!status("fzf", Some("/usr/bin/fzf"), Some("0.52.0")).outdated());
        assert!(!status("fzf", None, None).outdated());
        assert!(status("fzf", None, None).wanted());
        assert!(!status("tmux", Some("/usr/bin/tmux"), None).wanted());
    }

    #[test]
    fn test_render_check() {
        let out = plain(&render_check(
            "Debian GNU/Linux 12 (bookworm) · arm64",
            &[
                status("fzf", Some("/usr/bin/fzf"), Some("0.42.0")),
                status("stern", None, None),
                status("tmux", Some("/usr/bin/tmux"), Some("3.3a")),
            ],
        ));
        assert!(out.contains("prerequisites: Debian GNU/Linux 12 (bookworm) · arm64"), "{}", out);
        assert!(out.contains("⚠ fzf    0.42.0   /usr/bin/fzf   needs ≥ 0.52"), "{}", out);
        assert!(out.contains("✗ stern  missing"), "{}", out);
        assert!(out.contains("✓ tmux   3.3a"), "{}", out);
        assert!(out.ends_with("⚠ 1 missing, 1 outdated: sq prereq --install"), "{}", out);
        let ok = plain(&render_check("macOS", &[status("tmux", Some("/usr/bin/tmux"), Some("3.3a"))]));
        assert!(ok.ends_with("✓ all 1 installed"), "{}", ok);
    }

    #[test]
    fn test_blocker_and_source() {
        let (mac, linux) = (ctx(Os::Mac), ctx(Os::Linux));
        // downloads are always offered (update to the latest), on both systems
        assert_eq!(blocker(&mac, &status("fzf", Some("/opt/homebrew/bin/fzf"), Some("0.75.0"))), None);
        assert_eq!(blocker(&linux, &status("kubectl", None, None)), None);
        assert_eq!(source_label(&linux, dep("fzf")), "github junegunn/fzf → /usr/local/bin");
        assert_eq!(source_label(&mac, dep("kubectl")), "dl.k8s.io → /usr/local/bin");
        // packages only when missing
        assert_eq!(blocker(&linux, &status("tmux", None, None)), None);
        assert_eq!(blocker(&linux, &status("tmux", Some("/usr/bin/tmux"), None)).as_deref(), Some("installed: upgrade it with apt-get"));
        assert_eq!(blocker(&mac, &status("ssh", Some("/usr/bin/ssh"), None)).as_deref(), Some("comes with macOS"));
        assert_eq!(source_label(&mac, dep("docker")), "brew --cask docker");
        assert_eq!(source_label(&linux, dep("watch")), "apt procps");
        let no_brew = Ctx { brew: None, ..ctx(Os::Mac) };
        assert_eq!(blocker(&no_brew, &status("tmux", None, None)).as_deref(), Some("needs Homebrew: https://brew.sh"));
        let no_apt = Ctx { apt: false, ..ctx(Os::Linux) };
        assert_eq!(blocker(&no_apt, &status("tmux", None, None)).as_deref(), Some("needs apt-get (Debian / Ubuntu)"));
        let odd = Ctx { arch: None, ..ctx(Os::Linux) };
        assert!(blocker(&odd, &status("stern", None, None)).is_some());
    }

    #[test]
    fn test_package_commands() {
        let linux = ctx(Os::Linux);
        assert_eq!(
            package_commands(&linux, &[dep("tmux"), dep("expect"), dep("tmux")], &[]),
            vec!["sudo apt-get update", "sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y tmux expect"]
        );
        let root = Ctx { root: true, ..ctx(Os::Linux) };
        assert_eq!(package_commands(&root, &[dep("watch")], &[])[1], "env DEBIAN_FRONTEND=noninteractive apt-get install -y procps");
        // curl for the downloads, even with no package picked
        assert_eq!(
            package_commands(&root, &[dep("fzf")], &["curl", "ca-certificates"])[1],
            "env DEBIAN_FRONTEND=noninteractive apt-get install -y curl ca-certificates"
        );
        assert_eq!(
            package_commands(&ctx(Os::Mac), &[dep("watch"), dep("docker"), dep("expect"), dep("ssh")], &["curl"]),
            vec!["'/opt/homebrew/bin/brew' install watch expect", "'/opt/homebrew/bin/brew' install --cask docker"]
        );
        assert!(package_commands(&linux, &[dep("fzf")], &[]).is_empty());
    }

    #[test]
    fn test_find_asset() {
        let fzf = [
            asset("fzf-0.75.0-darwin_arm64.tar.gz"),
            asset("fzf-0.75.0-linux_armv7.tar.gz"),
            asset("fzf-0.75.0-linux_arm64.tar.gz"),
            asset("fzf_0.75.0_arm64.deb"),
            asset("fzf_0.75.0_checksums.txt"),
        ];
        assert_eq!(find_asset(&fzf, "linux", "arm64").map(|a| a.name.as_str()), Some("fzf-0.75.0-linux_arm64.tar.gz"));
        assert_eq!(find_asset(&fzf, "darwin", "arm64").map(|a| a.name.as_str()), Some("fzf-0.75.0-darwin_arm64.tar.gz"));
        assert_eq!(find_asset(&fzf, "linux", "amd64"), None);
        let stern = [asset("checksums.txt"), asset("stern_1.35.0_linux_amd64.tar.gz"), asset("stern_1.35.0_linux_arm.tar.gz")];
        assert_eq!(find_asset(&stern, "linux", "amd64").map(|a| a.name.as_str()), Some("stern_1.35.0_linux_amd64.tar.gz"));
        assert_eq!(find_asset(&stern, "linux", "arm64"), None);
    }

    #[test]
    fn test_checksums_and_tags() {
        let h = "a".repeat(64);
        let text = format!("{}  stern_1.35.0_linux_amd64.tar.gz\n{} *other.tar.gz\nbad line\n", h, "B".repeat(64));
        assert_eq!(parse_checksums(&text, "stern_1.35.0_linux_amd64.tar.gz"), Some(h.clone()));
        assert_eq!(parse_checksums(&text, "other.tar.gz"), Some("b".repeat(64)));
        assert_eq!(parse_checksums(&text, "missing.tar.gz"), None);
        assert!(is_sha256(&h) && !is_sha256("abc") && !is_sha256(&"g".repeat(64)));
        assert!(is_k8s_tag("v1.37.4"));
        assert!(!is_k8s_tag("1.37.4") && !is_k8s_tag("v1.37.4/../x") && !is_k8s_tag("<html>"));
    }

    #[test]
    fn test_cellar_formula() {
        assert_eq!(cellar_formula(Path::new("/opt/homebrew/Cellar/kubernetes-cli/1.34.1/bin/kubectl")).as_deref(), Some("kubernetes-cli"));
        assert_eq!(cellar_formula(Path::new("/usr/bin/fzf")), None);
    }

    #[test]
    fn test_picker_keys() {
        let statuses = vec![
            status("fzf", Some("/usr/bin/fzf"), Some("0.75.0")),
            status("stern", None, None),
            status("tmux", Some("/usr/bin/tmux"), Some("3.3a")),
            status("watch", None, None),
        ];
        let mut p = Picker::new(&ctx(Os::Linux), &statuses);
        assert_eq!(p.cursor, 1, "starts on the first missing tool");
        // tmux is installed by apt: not selectable, says why
        p.key(Key::Down);
        p.key(Key::Toggle);
        assert_eq!(p.msg, "tmux: installed: upgrade it with apt-get");
        assert!(p.selected().is_empty());
        // `a` picks every missing tool, again clears them
        p.key(Key::All);
        assert_eq!(p.selected(), vec![1, 3]);
        p.key(Key::All);
        assert!(p.selected().is_empty());
        // wraps around; space on fzf (installed, downloadable) picks it for an update
        p.key(Key::Down);
        p.key(Key::Down);
        assert_eq!(p.cursor, 0);
        p.key(Key::Toggle);
        assert_eq!(p.key(Key::Enter), Some(Some(vec![0])));
        // enter with nothing picked installs the tool under the cursor; on a blocked one it says so
        let mut q = Picker::new(&ctx(Os::Linux), &statuses);
        assert_eq!(q.key(Key::Enter), Some(Some(vec![1])));
        q.cursor = 2;
        assert_eq!(q.key(Key::Enter), None);
        assert!(q.msg.starts_with("nothing selected"));
        assert_eq!(q.key(Key::Cancel), Some(None));
    }

    #[test]
    fn test_picker_lines() {
        let statuses = vec![status("fzf", None, None), status("ssh", Some("/usr/bin/ssh"), Some("9.9p2"))];
        let mac = ctx(Os::Mac);
        let mut p = Picker::new(&mac, &statuses);
        p.key(Key::Toggle);
        let text: Vec<String> =
            picker_lines(&mac, &statuses, &p).iter().map(|l| l.spans.iter().map(|s| s.content.to_string()).collect()).collect();
        assert_eq!(text.len(), 5);
        assert!(text[1].starts_with("▸ [x] fzf  ✗ missing  github junegunn/fzf → /usr/local/bin"), "{:?}", text[1]);
        assert!(text[2].starts_with("  [·] ssh  ✓ 9.9p2    comes with macOS"), "{:?}", text[2]);
        assert_eq!(text[4], "1 selected");
    }

    #[test]
    fn test_parse_args() {
        let a = |v: &[&str]| parse_args(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(a(&[]), Ok(Mode::Check));
        assert_eq!(a(&["--check"]), Ok(Mode::Check));
        assert_eq!(a(&["--install"]), Ok(Mode::Install { names: vec![], dir: None }));
        assert_eq!(
            a(&["--install", "fzf", "--dir", "/opt/bin", "stern"]),
            Ok(Mode::Install { names: vec!["fzf".into(), "stern".into()], dir: Some("/opt/bin".into()) })
        );
        assert_eq!(a(&["--install", "--dir=~/bin"]), Ok(Mode::Install { names: vec![], dir: Some("~/bin".into()) }));
        assert_eq!(a(&["--install", "-h"]), Ok(Mode::Help));
        assert!(a(&["--check", "--install"]).is_err());
        assert!(a(&["fzf"]).unwrap_err().contains("sq prereq --install fzf"));
        assert!(a(&["--dir", "/x"]).is_err());
        assert!(a(&["--install", "--dir"]).is_err());
        assert!(a(&["--bogus"]).is_err());
    }
}

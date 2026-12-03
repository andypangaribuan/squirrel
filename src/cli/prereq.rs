/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

use crate::{color, util};
use std::env;
use std::path::Path;
use std::process::Command;

// `sq -i`, `sq ssh`, `sq ssh-tunnel`, `sq gitb`, and `sq tmux ls` use `--highlight-line` (introduced in fzf 0.52.0)
const MIN_FZF_VERSION: (u32, u32) = (0, 52);

struct PrereqItem {
    bin: &'static str,
    name: &'static str,
    used_by: &'static str,
    install_cmd: String,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetOs {
    MacOs,
    DebianLinux,
    Other,
}

pub fn run(args: &[String]) {
    if args.first().is_some_and(|a| a == "-h" || a == "--help") {
        print_help();
        return;
    }

    let os = detect_os();
    util::print(render_prereq(os));
}

fn detect_os() -> TargetOs {
    #[cfg(target_os = "macos")]
    {
        TargetOs::MacOs
    }
    #[cfg(target_os = "linux")]
    {
        TargetOs::DebianLinux
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        TargetOs::Other
    }
}

fn linux_arch_tag() -> &'static str {
    if cfg!(target_arch = "aarch64") { "arm64" } else { "amd64" }
}

fn is_installed(bin: &str) -> bool {
    let Some(path_var) = env::var_os("PATH") else {
        return false;
    };
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if candidate.is_file() && is_exec(&candidate) {
            return true;
        }
    }
    false
}

fn is_exec(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        if let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) {
            return unsafe { libc::access(c_path.as_ptr(), libc::X_OK) == 0 };
        }
        false
    }
    #[cfg(not(unix))]
    {
        path.is_file()
    }
}

fn items_for_os(os: TargetOs) -> (&'static str, &'static str, String, Vec<PrereqItem>) {
    match os {
        TargetOs::MacOs => (
            "macOS (Homebrew)",
            "brew install fzf watch expect kubernetes-cli stern tmux",
            String::new(),
            vec![
                PrereqItem {
                    bin: "fzf",
                    name: "fzf (>= 0.52)",
                    used_by: "sq -i, sq choose, sq ssh, sq ssh-tunnel, sq gitb, sq tmux ls",
                    install_cmd: "brew install fzf".into(),
                },
                PrereqItem {
                    bin: "watch",
                    name: "watch",
                    used_by: "sq kube pods -w, events --watch",
                    install_cmd: "brew install watch".into(),
                },
                PrereqItem {
                    bin: "unbuffer",
                    name: "expect (unbuffer)",
                    used_by: "sq kube action ... pods events --watch",
                    install_cmd: "brew install expect".into(),
                },
                PrereqItem { bin: "kubectl", name: "kubectl", used_by: "sq kube", install_cmd: "brew install kubernetes-cli".into() },
                PrereqItem {
                    bin: "stern",
                    name: "stern",
                    used_by: "sq kube action ... pods logs",
                    install_cmd: "brew install stern".into(),
                },
                PrereqItem { bin: "tmux", name: "tmux", used_by: "sq tmux", install_cmd: "brew install tmux".into() },
                PrereqItem {
                    bin: "docker",
                    name: "docker",
                    used_by: "sq docker, sq tunnel (gcloud/cloudsql), sq kube --cloud-sdk-container",
                    install_cmd: "brew install --cask docker  (or: brew install --cask orbstack)".into(),
                },
                PrereqItem {
                    bin: "ssh",
                    name: "ssh",
                    used_by: "sq ssh, sq ssh-tunnel, sq tunnel (ssh-tunnel)",
                    install_cmd: "built-in on macOS".into(),
                },
            ],
        ),
        TargetOs::DebianLinux => {
            let arch = linux_arch_tag();
            let fzf_guide = format!(
                concat!(
                    "# uninstall the old apt fzf (if installed)\n",
                    "  sudo apt remove -y fzf\n",
                    "  # install latest fzf directly from GitHub (requires >= 0.52)\n",
                    "  FZF_VER=$(curl -fsSL https://api.github.com/repos/junegunn/fzf/releases/latest | sed -n 's/.*\"tag_name\": \"v\\([^\"]*\\)\".*/\\1/p')\n",
                    "  curl -fsSL \"https://github.com/junegunn/fzf/releases/latest/download/fzf-${{FZF_VER}}-linux_{arch}.tar.gz\" | sudo tar -xz -C /usr/local/bin fzf\n",
                    "  # clear shell command cache & verify\n",
                    "  hash -r && fzf --version"
                ),
                arch = arch
            );
            let kubectl_cmd = format!(
                "curl -fsSLO \"https://dl.k8s.io/release/$(curl -fsSL https://dl.k8s.io/release/stable.txt)/bin/linux/{arch}/kubectl\" && sudo install -o root -g root -m 0755 kubectl /usr/local/bin/kubectl",
                arch = arch
            );
            (
                "Debian Linux (apt + GitHub)",
                "sudo apt-get update && sudo apt-get install -y procps expect tmux openssh-client docker.io",
                fzf_guide,
                vec![
                    PrereqItem {
                        bin: "fzf",
                        name: "fzf (>= 0.52)",
                        used_by: "sq -i, sq choose, sq ssh, sq ssh-tunnel, sq gitb, sq tmux ls",
                        install_cmd: "install latest from GitHub (see fzf section below; avoid old Debian apt fzf)".into(),
                    },
                    PrereqItem {
                        bin: "watch",
                        name: "watch (procps)",
                        used_by: "sq kube pods -w, events --watch",
                        install_cmd: "sudo apt-get update && sudo apt-get install -y procps".into(),
                    },
                    PrereqItem {
                        bin: "unbuffer",
                        name: "expect (unbuffer)",
                        used_by: "sq kube action ... pods events --watch",
                        install_cmd: "sudo apt-get update && sudo apt-get install -y expect".into(),
                    },
                    PrereqItem { bin: "kubectl", name: "kubectl", used_by: "sq kube", install_cmd: kubectl_cmd },
                    PrereqItem {
                        bin: "stern",
                        name: "stern",
                        used_by: "sq kube action ... pods logs",
                        install_cmd: "download from https://github.com/stern/stern/releases (or: go install github.com/stern/stern@latest)"
                            .into(),
                    },
                    PrereqItem {
                        bin: "tmux",
                        name: "tmux",
                        used_by: "sq tmux",
                        install_cmd: "sudo apt-get update && sudo apt-get install -y tmux".into(),
                    },
                    PrereqItem {
                        bin: "docker",
                        name: "docker",
                        used_by: "sq docker, sq tunnel (gcloud/cloudsql), sq kube --cloud-sdk-container",
                        install_cmd: "sudo apt-get update && sudo apt-get install -y docker.io".into(),
                    },
                    PrereqItem {
                        bin: "ssh",
                        name: "ssh (openssh-client)",
                        used_by: "sq ssh, sq ssh-tunnel, sq tunnel (ssh-tunnel)",
                        install_cmd: "sudo apt-get update && sudo apt-get install -y openssh-client".into(),
                    },
                ],
            )
        }
        TargetOs::Other => ("Unsupported OS", "", String::new(), Vec::new()),
    }
}

fn parse_leading_u32(s: &str) -> Option<u32> {
    let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() { None } else { digits.parse::<u32>().ok() }
}

fn parse_fzf_version(raw: &str) -> Option<(u32, u32)> {
    for raw_tok in raw.split_whitespace() {
        let tok = raw_tok.trim_start_matches('v');
        let mut parts = tok.split('.');
        if let (Some(maj_s), Some(min_s)) = (parts.next(), parts.next())
            && let (Some(major), Some(minor)) = (parse_leading_u32(maj_s), parse_leading_u32(min_s))
        {
            return Some((major, minor));
        }
    }
    None
}

fn detect_fzf_version() -> Option<(String, (u32, u32))> {
    let out = Command::new("fzf").arg("--version").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let parsed = parse_fzf_version(&text)?;
    let ver_str = text.split_whitespace().next().unwrap_or("unknown").to_string();
    Some((ver_str, parsed))
}

fn render_prereq(os: TargetOs) -> String {
    let (os_label, quick_install, extra_notes, items) = items_for_os(os);
    if items.is_empty() {
        return format!(
            "{}\n  Prerequisite installation instructions are currently provided for macOS and Debian Linux.",
            color::bold_red("unsupported os:")
        );
    }

    let mut lines = Vec::new();
    lines.push(format!("{} {}", color::bold_green("prerequisites:"), color::cyan(os_label)));
    lines.push(String::new());

    let name_w = items.iter().map(|i| i.name.len()).max().unwrap_or(8);

    for item in &items {
        let (status, note) = if is_installed(item.bin) {
            if item.bin == "fzf" {
                match detect_fzf_version() {
                    Some((ver_str, ver)) if ver < MIN_FZF_VERSION => (
                        color::yellow("⚠"),
                        format!(
                            " {}",
                            color::bold_red(&format!("[outdated: {}, need >= {}.{}]", ver_str, MIN_FZF_VERSION.0, MIN_FZF_VERSION.1))
                        ),
                    ),
                    Some(_) => (color::green("✓"), String::new()),
                    None => (color::yellow("⚠"), format!(" {}", color::bold_red("[unable to determine fzf version]"))),
                }
            } else {
                (color::green("✓"), String::new())
            }
        } else {
            (color::red("✗"), String::new())
        };

        lines.push(format!(
            "  {} {:<name_w$}   {}  {}{}",
            status,
            item.name,
            color::yellow(&item.install_cmd),
            color::gray(&format!("({})", item.used_by)),
            note,
            name_w = name_w
        ));
    }

    if !quick_install.is_empty() {
        lines.push(String::new());
        lines.push(color::bold_green("quick install:"));
        lines.push(format!("  {}", color::cyan(quick_install)));
    }

    if !extra_notes.is_empty() {
        lines.push(String::new());
        lines.push(color::bold_green("fzf install (latest from GitHub):"));
        lines.push(format!("  {}", color::cyan(&extra_notes)));
    }

    lines.join("\n")
}

fn print_help() {
    let options = color::bold_green("options:");
    util::print(format!(
        r#"
info : show third-party CLI prerequisites and install instructions for the current OS (macOS / Debian Linux)
usage: sq prereq

{options}
  -h, --help    show this help message"#
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_render_prereq_macos_only_shows_macos() {
        let out = render_prereq(TargetOs::MacOs);
        assert!(out.contains("macOS (Homebrew)"));
        assert!(out.contains("brew install fzf"));
        assert!(!out.contains("apt-get"));
    }

    #[test]
    fn test_render_prereq_debian_only_shows_debian() {
        let out = render_prereq(TargetOs::DebianLinux);
        assert!(out.contains("Debian Linux"));
        assert!(out.contains("github.com/junegunn/fzf/releases/latest"));
        assert!(out.contains("sudo apt remove -y fzf"));
        assert!(!out.contains("apt-get install -y fzf"));
        assert!(!out.contains("brew install"));
    }

    #[test]
    fn test_parse_fzf_version() {
        assert_eq!(parse_fzf_version("0.60.3 (brew)"), Some((0, 60)));
        assert_eq!(parse_fzf_version("0.42.0 (debian)"), Some((0, 42)));
        assert_eq!(parse_fzf_version("0.42-debian"), Some((0, 42)));
        assert_eq!(parse_fzf_version("fzf 0.55.1+dfsg"), Some((0, 55)));
        assert_eq!(parse_fzf_version("v0.55.0"), Some((0, 55)));
        assert_eq!(parse_fzf_version("invalid"), None);
    }
}

/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

use crate::cli::kube::secret_crypto;
use crate::color;
use crate::util;
use std::fs;
use std::path::{Path, PathBuf};

pub fn run(args: &[String]) {
    let mut is_help = false;
    let mut is_encrypt = false;
    let mut root_path_str: Option<&str> = None;

    for arg in args {
        if arg == "--help" || arg == "-h" {
            is_help = true;
        } else if arg == "-x" || arg == "--secret-x" {
            is_encrypt = true;
        } else if arg.starts_with('-') {
            eprintln!("{}", color::bold_red(&format!("Unknown option: {}", arg)));
            print_help();
            std::process::exit(1);
        } else if root_path_str.is_none() {
            root_path_str = Some(arg.as_str());
        } else {
            eprintln!("{}", color::bold_red(&format!("Unexpected extra argument: {}", arg)));
            std::process::exit(1);
        }
    }

    if is_help {
        print_help();
        return;
    }

    let root_path_str = root_path_str.unwrap_or(".");
    let root_path = Path::new(root_path_str);

    if fs::symlink_metadata(root_path).is_err() {
        eprintln!("{}", color::bold_red(&format!("Path not found: {}", root_path_str)));
        std::process::exit(1);
    }

    let unencrypted_files = find_unencrypted_secrets(root_path);

    if unencrypted_files.is_empty() {
        util::print(color::green("all .secret.yml files are encrypted"));
        return;
    }

    for file_path in &unencrypted_files {
        eprintln!("{}", color::bold_red(file_path));
    }

    if !is_encrypt {
        std::process::exit(1);
    }

    let mut password = match secret_crypto::read_password_confirmed("password to encrypt: ", "confirm password: ") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{}", color::bold_red(&format!("Error: {}", e)));
            std::process::exit(1);
        }
    };

    let mut had_errors = false;

    for file_path in &unencrypted_files {
        let path = Path::new(file_path);
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                eprintln!("{}", color::bold_red(&format!("Refusing to encrypt symlink: {}", file_path)));
                had_errors = true;
                continue;
            }
            Err(e) => {
                eprintln!("{}", color::bold_red(&format!("Failed to inspect {}: {}", file_path, e)));
                had_errors = true;
                continue;
            }
            Ok(_) => {}
        }

        let content = match fs::read_to_string(path) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("{}", color::bold_red(&format!("Failed to read {}: {}", file_path, e)));
                had_errors = true;
                continue;
            }
        };

        if secret_crypto::is_encrypted(&content) {
            continue;
        }

        match secret_crypto::encrypt_text(&content, &password) {
            Ok(encrypted) => {
                if let Err(e) = secret_crypto::atomic_write_file(path, encrypted.as_bytes(), Some(0o644)) {
                    eprintln!("{}", color::bold_red(&format!("Failed to write {}: {}", file_path, e)));
                    had_errors = true;
                } else {
                    util::print(format!("successfully encrypted: {}", file_path));
                }
            }
            Err(e) => {
                eprintln!("{}", color::bold_red(&format!("Failed to encrypt {}: {}", file_path, e)));
                had_errors = true;
            }
        }
    }

    secret_crypto::zeroize_string(&mut password);

    if had_errors {
        std::process::exit(1);
    }
}

pub fn is_secret_filename(file_name: &str) -> bool {
    file_name.eq_ignore_ascii_case(".secret.yml") || file_name.eq_ignore_ascii_case(".secret.yaml")
}

pub fn is_unencrypted_secret_file(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return true;
    };
    if meta.file_type().is_symlink() {
        return true;
    }
    match fs::read(path) {
        Ok(bytes) => match String::from_utf8(bytes) {
            Ok(content) => !secret_crypto::is_encrypted(&content),
            // Fail closed on non-UTF-8 secret files (e.g. UTF-16 BOM or Latin-1 plaintext)
            Err(_) => true,
        },
        // Fail closed on unreadable secret files
        Err(_) => true,
    }
}

pub fn find_unencrypted_secrets(root_path: &Path) -> Vec<String> {
    let mut unencrypted_files = Vec::new();

    match fs::symlink_metadata(root_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            if root_path.file_name().and_then(|n| n.to_str()).is_some_and(is_secret_filename) {
                unencrypted_files.push(root_path.to_string_lossy().to_string());
            }
        }
        Ok(meta) if meta.file_type().is_file() => {
            if is_unencrypted_secret_file(root_path) {
                unencrypted_files.push(root_path.to_string_lossy().to_string());
            }
        }
        Ok(meta) if meta.file_type().is_dir() => {
            scan_dir_iterative(root_path, &mut unencrypted_files);
        }
        _ => {}
    }

    unencrypted_files.sort();
    unencrypted_files
}

fn scan_dir_iterative(root: &Path, unencrypted_files: &mut Vec<String>) {
    let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => continue,
        };

        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            let path = entry.path();
            let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };

            if ft.is_symlink() {
                if is_secret_filename(file_name) {
                    unencrypted_files.push(path.to_string_lossy().to_string());
                }
                continue;
            }

            if ft.is_dir() {
                if file_name == ".git" || file_name == "target" || file_name == "node_modules" {
                    continue;
                }
                stack.push(path);
            } else if ft.is_file() && is_secret_filename(file_name) && is_unencrypted_secret_file(&path) {
                unencrypted_files.push(path.to_string_lossy().to_string());
            }
        }
    }
}

fn print_help() {
    let options = color::bold_green("options:");
    util::print(format!(
        r#"
info : scan for unencrypted .secret.yml files recursively
usage: sq y-secret [options] [path]

{options}
  -x, --secret-x   encrypt any unencrypted .secret.yml files found
  [path]           root directory or file to scan (default: current directory ".")"#
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("sq-ysecret-test-{}-{}-{}", label, std::process::id(), nanos));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_scan_catches_hidden_dir_case_variant_and_spoofed_header() {
        let root = make_temp_dir("bypasses");

        // 1. Plaintext inside hidden directory (.k8s/.secret.yml)
        fs::create_dir_all(root.join(".k8s")).unwrap();
        fs::write(root.join(".k8s/.secret.yml"), "DB_PASS: plain\n").unwrap();

        // 2. Case-variant filename (upper/.Secret.YML — separate dir for case-insensitive filesystems)
        fs::create_dir_all(root.join("upper")).unwrap();
        fs::write(root.join("upper/.Secret.YML"), "API_KEY: plain\n").unwrap();

        // 3. Spoofed header with plaintext on line 2
        let valid_enc = secret_crypto::encrypt_text("real: ok", "pass").unwrap();
        fs::create_dir_all(root.join("spoof")).unwrap();
        fs::write(root.join("spoof/.secret.yml"), format!("{}LEAKED: secret\n", valid_enc)).unwrap();

        // 4. Valid encrypted secret inside subdirectory (must NOT be flagged)
        fs::create_dir_all(root.join("ok")).unwrap();
        fs::write(root.join("ok/.secret.yaml"), &valid_enc).unwrap();

        // 5. Non-UTF-8 secret file (must fail closed)
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::write(root.join("bin/.secret.yml"), [0xFF, 0xFE, b'P', 0, b'W', 0]).unwrap();

        // 6. .git should be ignored
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::write(root.join(".git/.secret.yml"), "ignored").unwrap();

        let found = find_unencrypted_secrets(&root);
        assert_eq!(found.len(), 4, "expected 4 flagged files, got: {:?}", found);
        assert!(found.iter().any(|p| p.ends_with(".k8s/.secret.yml")));
        assert!(found.iter().any(|p| p.ends_with("upper/.Secret.YML")));
        assert!(found.iter().any(|p| p.ends_with("spoof/.secret.yml")));
        assert!(found.iter().any(|p| p.ends_with("bin/.secret.yml")));
        assert!(!found.iter().any(|p| p.ends_with("ok/.secret.yaml")));
        assert!(!found.iter().any(|p| p.contains("/.git/")));

        // Direct single-file scan catches unencrypted file and passes valid encrypted file
        assert_eq!(find_unencrypted_secrets(&root.join(".k8s/.secret.yml")).len(), 1);
        assert!(find_unencrypted_secrets(&root.join("ok/.secret.yaml")).is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn test_scan_handles_symlink_loop_without_crash() {
        let root = make_temp_dir("symlink-loop");
        let sub = root.join("sub");
        fs::create_dir_all(&sub).unwrap();
        std::os::unix::fs::symlink(&root, sub.join("loop")).unwrap();
        std::os::unix::fs::symlink(root.join("outside.txt"), root.join(".secret.yml")).unwrap();

        let found = find_unencrypted_secrets(&root);
        assert_eq!(found.len(), 1);
        assert!(found[0].ends_with(".secret.yml"));

        let _ = fs::remove_dir_all(&root);
    }
}

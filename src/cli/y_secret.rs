/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

use crate::cli::git::show_path;
use crate::cli::kube::secret_crypto;
use crate::color;
use crate::util;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Exit code when no plaintext secret was found but something could not be checked (1 = plaintext found, or an error)
const EXIT_NOT_ALL_CHECKED: i32 = 2;
/// Not walked by `sq git -s`, which asks git instead whether a file in there would be committed
const BUILD_FOLDERS: &[&str] = &["target", "node_modules"];
/// Nix keeps its packages in here, read-only. Devbox leaves links to them in the `.devbox` folder of every project.
const NIX_STORE: &str = "/nix/store";

pub fn run(args: &[String]) {
    let mut is_help = false;
    let mut is_encrypt = false;
    let mut root_path_str: Option<&str> = None;
    let mut options_end = false;

    for arg in args {
        if options_end || !arg.starts_with('-') {
            if root_path_str.is_some() {
                eprintln!("{}", color::bold_red(&format!("Unexpected extra argument: {}", arg)));
                std::process::exit(1);
            }
            root_path_str = Some(arg.as_str());
        } else if arg == "--" {
            options_end = true;
        } else if arg == "--help" || arg == "-h" {
            is_help = true;
        } else if arg == "-x" || arg == "--secret-x" {
            is_encrypt = true;
        } else {
            eprintln!("{}", color::bold_red(&format!("Unknown option: {}", arg)));
            print_help();
            std::process::exit(1);
        }
    }

    if is_help {
        print_help();
        return;
    }

    let root_path_str = root_path_str.unwrap_or(".");
    let root_path = Path::new(root_path_str);

    if let Err(e) = fs::symlink_metadata(root_path) {
        let problem = if e.kind() == io::ErrorKind::NotFound { "Path not found".to_string() } else { reason(&e) };
        eprintln!("{}", color::bold_red(&format!("{}: {}", problem, root_path_str)));
        std::process::exit(1);
    }

    let scan = scan(root_path);

    for path in &scan.unencrypted {
        eprintln!("{}", color::bold_red(&show(path)));
    }
    if !scan.skipped.is_empty() {
        eprintln!("{}", color::yellow("not checked:"));
        for (path, why) in &scan.skipped {
            eprintln!("  {}  {}", show(path), color::gray(why));
        }
    }

    if scan.unencrypted.is_empty() {
        if scan.skipped.is_empty() {
            util::print(color::green("all .secret.yml files are encrypted"));
            return;
        }
        eprintln!("{}", color::yellow("no unencrypted .secret.yml found, but not everything could be checked"));
        std::process::exit(EXIT_NOT_ALL_CHECKED);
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

    for path in &scan.unencrypted {
        let file_path = show(path);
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
    if !scan.skipped.is_empty() {
        std::process::exit(EXIT_NOT_ALL_CHECKED);
    }
}

fn show(path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    show_path(path.as_os_str().as_bytes())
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

/// What a scan found, and what it could not look into.
#[derive(Debug, Default)]
pub struct Scan {
    pub unencrypted: Vec<PathBuf>,
    /// Path and reason
    pub skipped: Vec<(PathBuf, String)>,
}

/// Checks a folder with everything in it, or a single file. Only git's own `.git` folders are not part of it.
pub fn scan(root: &Path) -> Scan {
    let mut scan = Scan::default();
    let is_link = fs::symlink_metadata(root).is_ok_and(|m| m.file_type().is_symlink());
    if is_link && root.file_name().and_then(|n| n.to_str()).is_some_and(is_secret_filename) {
        scan.unencrypted.push(root.to_path_buf());
        return scan;
    }

    // The path the user names is followed when it is a link; links found further down are not
    match fs::canonicalize(root).and_then(|real| Ok((fs::metadata(&real)?, real))) {
        Ok((meta, _)) if meta.is_dir() => return scan_folder(root, &[]),
        Ok((meta, real)) if meta.is_file() => {
            if is_unencrypted_secret_file(&real) {
                scan.unencrypted.push(root.to_path_buf());
            }
        }
        Ok(_) => scan.skipped.push((root.to_path_buf(), "not a file or folder".to_string())),
        Err(e) => scan.skipped.push((root.to_path_buf(), reason(&e))),
    }
    scan
}

/// The plaintext secret files in the folder of a git repository, without its build folders.
pub fn find_unencrypted_secrets(repo_root: &Path) -> Vec<PathBuf> {
    scan_folder(repo_root, BUILD_FOLDERS).unencrypted
}

fn scan_folder(root: &Path, leave_out: &[&str]) -> Scan {
    let mut scan = Scan::default();
    let real_root = fs::canonicalize(root).ok();
    let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            // Deleted while the scan was running
            Err(e) if e.kind() == io::ErrorKind::NotFound && dir != root => continue,
            Err(e) => {
                scan.skipped.push((dir, reason(&e)));
                continue;
            }
        };

        for entry in entries {
            let (path, name, kind) = match entry.and_then(|e| Ok((e.path(), e.file_name(), e.file_type()?))) {
                Ok(found) => found,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => {
                    scan.skipped.push((dir.clone(), format!("not read to the end: {}", reason(&e))));
                    break;
                }
            };

            if kind.is_dir() {
                if name != ".git" && !leave_out.iter().any(|n| name == *n) {
                    stack.push(path);
                }
            } else if name.to_str().is_some_and(is_secret_filename) {
                if !kind.is_file() && !kind.is_symlink() {
                    scan.skipped.push((path, "not a regular file".to_string()));
                } else if is_unencrypted_secret_file(&path) {
                    scan.unencrypted.push(path);
                }
            } else if kind.is_symlink()
                && let Some(why) = unchecked_link(&path, real_root.as_deref())
            {
                scan.skipped.push((path, why));
            }
        }
    }

    scan.unencrypted.sort();
    scan.skipped.sort();
    scan
}

/// Links are not followed: with `-x` that would encrypt files somewhere else on the machine. So a link to a folder
/// that is not part of the scan anyway has to be reported.
fn unchecked_link(link: &Path, real_root: Option<&Path>) -> Option<String> {
    match fs::canonicalize(link) {
        Ok(target) if !target.is_dir() || hides_nothing(&target, real_root) => None,
        Ok(target) => {
            let target = show(&target);
            Some(format!("link to a folder outside, check it with: sq y-secret {}", util::shell_single_quote(&target)))
        }
        // Leads nowhere, or in a circle
        Err(e) if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ELOOP) => None,
        Err(e) => Some(format!("link that cannot be followed: {}", reason(&e))),
    }
}

/// Is this folder scanned anyway, or a package? Nobody keeps the secrets of a project in the Nix store, and `-x` could
/// not change them there.
fn hides_nothing(folder: &Path, real_root: Option<&Path>) -> bool {
    folder.starts_with(NIX_STORE) || real_root.is_some_and(|root| folder.starts_with(root))
}

fn reason(error: &io::Error) -> String {
    match error.kind() {
        io::ErrorKind::PermissionDenied => "permission denied".to_string(),
        _ => error.to_string(),
    }
}

fn print_help() {
    let options = color::bold_green("options:");
    let exit_codes = color::bold_green("exit codes:");
    util::print(format!(
        r#"
info : scan for unencrypted .secret.yml files recursively (everything except .git)
usage: sq y-secret [options] [path]

{options}
  -x, --secret-x   encrypt any unencrypted .secret.yml files found
  [path]           root directory or file to scan (default: current directory ".")

{exit_codes}
  0   everything was checked and every .secret.yml is encrypted
  1   unencrypted files found, or an error
  2   nothing found, but some folders could not be checked (they are listed)"#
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

        let found = scan(&root);
        let names: Vec<_> = found.unencrypted.iter().map(|p| p.strip_prefix(&root).unwrap().to_str().unwrap()).collect();
        assert_eq!(names, [".k8s/.secret.yml", "bin/.secret.yml", "spoof/.secret.yml", "upper/.Secret.YML"]);
        assert!(found.skipped.is_empty(), "{:?}", found.skipped);

        // Direct single-file scan catches unencrypted file and passes valid encrypted file
        assert_eq!(scan(&root.join(".k8s/.secret.yml")).unencrypted.len(), 1);
        assert!(scan(&root.join("ok/.secret.yaml")).unencrypted.is_empty());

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

        let found = scan(&root);
        assert_eq!(found.unencrypted, [root.join(".secret.yml")]);
        // The loop leads back into the scanned folder, so nothing was missed
        assert!(found.skipped.is_empty(), "{:?}", found.skipped);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_scan_looks_into_build_folders_and_any_folder_name() {
        use std::os::unix::ffi::OsStrExt;
        let root = make_temp_dir("folders");
        for folder in ["target/debug", "node_modules/pkg"] {
            fs::create_dir_all(root.join(folder)).unwrap();
            fs::write(root.join(folder).join(".secret.yml"), "A: plain\n").unwrap();
        }
        assert_eq!(scan(&root).unencrypted.len(), 2);
        // `sq git -s` leaves them out here and asks git about them
        assert!(find_unencrypted_secrets(&root).is_empty());

        // A folder name that is not UTF-8 (not every file system can store one)
        let odd = root.join(std::ffi::OsStr::from_bytes(b"caf\xe9"));
        if fs::create_dir(&odd).is_ok() {
            fs::write(odd.join(".secret.yml"), "A: plain\n").unwrap();
            assert!(scan(&root).unencrypted.contains(&odd.join(".secret.yml")));
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_scan_reports_what_it_did_not_check() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let base = make_temp_dir("skipped");
        let root = base.join("root");
        let outside = base.join("outside");
        for folder in [root.join("locked"), root.join("inner"), outside.clone()] {
            fs::create_dir_all(folder).unwrap();
        }
        fs::write(outside.join(".secret.yml"), "A: plain\n").unwrap();
        fs::write(base.join("file.txt"), "x").unwrap();
        symlink(&outside, root.join("shared")).unwrap();
        // Links that hide nothing: into the scanned folder, to a file, and to nowhere
        symlink(root.join("inner"), root.join("again")).unwrap();
        symlink(base.join("file.txt"), root.join("file")).unwrap();
        symlink(base.join("missing"), root.join("nowhere")).unwrap();

        fs::set_permissions(root.join("locked"), fs::Permissions::from_mode(0o000)).unwrap();
        let is_root = fs::read_dir(root.join("locked")).is_ok();
        let found = scan(&root);
        fs::set_permissions(root.join("locked"), fs::Permissions::from_mode(0o700)).unwrap();

        assert!(found.unencrypted.is_empty(), "{:?}", found.unencrypted);
        let shared = found.skipped.iter().find(|(p, _)| p.ends_with("shared")).expect("linked folder must be reported");
        assert!(shared.1.contains("sq y-secret '") && shared.1.contains("/outside'"), "{}", shared.1);
        if !is_root {
            assert!(found.skipped.contains(&(root.join("locked"), "permission denied".to_string())), "{:?}", found.skipped);
        }
        assert_eq!(found.skipped.len(), if is_root { 1 } else { 2 });

        // A link that the user names is followed; a device is no file to check
        assert_eq!(scan(&root.join("shared")).unencrypted, [root.join("shared/.secret.yml")]);
        assert_eq!(scan(Path::new("/dev/null")).skipped.len(), 1);
        assert_eq!(scan(&root.join("nowhere")).skipped.len(), 1);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_links_that_hide_nothing() {
        let hides_nothing = |folder: &str| hides_nothing(Path::new(folder), Some(Path::new("/srv/app")));
        // `.devbox/nix/profile/default` of a project that uses Devbox
        assert!(hides_nothing("/nix/store/0a1b2c3d4f5g6h7i8j9k0l1m2n3p4q5r-profile"));
        assert!(hides_nothing("/srv/app") && hides_nothing("/srv/app/k8s"));
        for outside in ["/srv/app2", "/srv", "/nix/store-2/a", "/nix/var/nix/profiles", "/home/ann/nix/store/a"] {
            assert!(!hides_nothing(outside), "{}", outside);
        }
    }
}

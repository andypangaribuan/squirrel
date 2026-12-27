/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Files and folders that must not outlive the work on them.

use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::iterator::Signals;
use std::ffi::{CString, OsString};
use std::io;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, Once};

/// What to delete when sq is stopped in the middle (Ctrl+C, kill, closed terminal): `Drop` doesn't run then.
static UNFINISHED: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

fn unfinished() -> MutexGuard<'static, Vec<PathBuf>> {
    UNFINISHED.lock().unwrap_or_else(|e| e.into_inner())
}

/// A file or folder that must not outlive the work on it.
pub struct Unfinished(PathBuf);

impl Unfinished {
    pub fn new(path: PathBuf) -> Unfinished {
        static WATCH_SIGNALS: Once = Once::new();
        WATCH_SIGNALS.call_once(|| {
            if let Ok(mut signals) = Signals::new([SIGINT, SIGTERM, SIGHUP]) {
                std::thread::spawn(move || {
                    if let Some(signal) = signals.forever().next() {
                        unfinished().iter().for_each(|p| remove(p));
                        std::process::exit(128 + signal);
                    }
                });
            }
        });
        unfinished().push(path.clone());
        Unfinished(path)
    }
}

impl Drop for Unfinished {
    fn drop(&mut self) {
        unfinished().retain(|p| *p != self.0);
        remove(&self.0);
    }
}

fn remove(path: &Path) {
    if std::fs::remove_file(path).is_err() {
        let _ = std::fs::remove_dir_all(path);
    }
}

/// A new folder for downloads that only this user can open (mode 0700), deleted with everything in it at the end. The
/// system picks the name: with one that can be guessed, another user of this machine could create the folder first, own
/// it, and swap a file after it was checked.
pub struct TempDir(Unfinished);

impl TempDir {
    pub fn new() -> Result<TempDir, String> {
        let base = std::env::temp_dir();
        let error = |e: io::Error| format!("cannot create a temporary folder in {}: {}", base.display(), e);
        let template = CString::new(base.join("sq-XXXXXX").as_os_str().as_bytes()).map_err(|e| error(e.into()))?;
        let mut name = template.into_bytes_with_nul();
        // SAFETY: a writable, NUL-terminated buffer; mkdtemp only replaces the X's in it.
        if unsafe { libc::mkdtemp(name.as_mut_ptr().cast()) }.is_null() {
            return Err(error(io::Error::last_os_error()));
        }
        name.pop();
        Ok(TempDir(Unfinished::new(PathBuf::from(OsString::from_vec(name)))))
    }

    pub fn path(&self) -> &Path {
        &self.0.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn test_temp_dir_is_private_and_removed() {
        let (a, b) = (TempDir::new().unwrap(), TempDir::new().unwrap());
        assert_ne!(a.path(), b.path());
        for dir in [&a, &b] {
            assert_eq!(std::fs::metadata(dir.path()).unwrap().mode() & 0o7777, 0o700);
        }
        std::fs::create_dir(a.path().join("sub")).unwrap();
        std::fs::write(a.path().join("sub/file"), "x").unwrap();
        let (gone, kept) = (a.path().to_path_buf(), b.path().to_path_buf());
        drop(a);
        assert!(!gone.exists() && kept.exists());
        // what a signal would delete (other tests have entries in this list too)
        assert!(!unfinished().contains(&gone) && unfinished().contains(&kept));
    }
}

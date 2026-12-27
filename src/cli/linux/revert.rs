/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! The safety net of `ssh update` and `firewall update`, which can lock you out: a backup of the files, a revert that
//! runs unless you confirm the change (from a timer, and before sshd starts when the server is restarted meanwhile),
//! and the check that a NEW login really worked before a change is kept.

use super::sys::{self, sudo};
use super::{history, users};
use crate::{color, util};
use std::io::{self, Write};
use std::path::Path;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

pub const REVERT_DIR: &str = "/var/lib/sq/revert";
/// How long the user has to confirm a fresh SSH login before sq reverts the change.
pub const REVERT_SECS: u64 = 120;
/// The systemd timer fires a little later than the prompt times out, so sq reverts first when it can.
const REVERT_GRACE_SECS: u64 = 15;

const UNIT_DIR: &str = "/etc/systemd/system";
/// Runs an unconfirmed revert after a restart. The timer lives in memory only, and restarting the server is what people
/// do when they are locked out: without this unit the restart would make the change permanent.
const BOOT_UNIT: &str = "sq-revert-boot.service";

// ---------------------------------------------------------------------------------------------------------------------
// Backups
// ---------------------------------------------------------------------------------------------------------------------

/// Copies of files taken before a change, so a shell script can put them back (or delete files that did not exist).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileBackup {
    pub dir: String,
    pub files: Vec<String>,
}

fn backup_name(file: &str) -> String {
    file.trim_start_matches('/').replace('/', "__")
}

impl FileBackup {
    pub fn new(topic: &str, files: &[&str]) -> Self {
        Self { dir: format!("{}/{}", REVERT_DIR, topic), files: files.iter().map(|f| f.to_string()).collect() }
    }

    pub fn backup_path(&self, file: &str) -> String {
        format!("{}/{}", self.dir, backup_name(file))
    }

    /// Shell script that takes the backup, replacing an older one.
    pub fn take_script(&self) -> String {
        format!("rm -rf {} && {}", util::shell_single_quote(&self.dir), self.copy_script())
    }

    /// The mark for a file that did not exist: without it, a copy that is gone would look the same.
    fn absent_mark(&self, file: &str) -> String {
        format!("{}.absent", self.backup_path(file))
    }

    /// Shell script that adds a copy of each file, and prints a line for it: 1, or 0 when there is no such file. `-L`: a
    /// config file can be a symlink into a dotfiles or configuration repository, and a copy of the link would hold
    /// nothing.
    pub fn copy_script(&self) -> String {
        let q = util::shell_single_quote;
        let mut parts = vec![format!("mkdir -p {d} && chmod 0700 {d}", d = q(&self.dir))];
        for f in &self.files {
            parts.push(format!(
                "if [ -e {f} ]; then cp -aL {f} {b} && echo 1; else : > {absent} && echo 0; fi",
                f = q(f),
                b = q(&self.backup_path(f)),
                absent = q(&self.absent_mark(f))
            ));
        }
        parts.join(" && ")
    }

    /// Shell script that restores every file: puts the backup in place of what the path leads to (through a symlink),
    /// or removes files that did not exist before. Every file is tried; the exit code tells whether all worked. A copy
    /// that is missing is an error, never a reason to delete the file.
    pub fn restore_script(&self) -> String {
        let q = util::shell_single_quote;
        let mut parts = vec!["sq_rc=0".to_string()];
        for f in &self.files {
            parts.push(format!(
                "if [ -e {b} ]; then t=$(readlink -f {f} 2>/dev/null); [ -n \"$t\" ] || t={f}; \
                 {{ cp -a {b} \"$t.sq-revert\" && mv -f \"$t.sq-revert\" \"$t\"; }} || sq_rc=1; \
                 elif [ -e {absent} ]; then rm -f {f} || sq_rc=1; else sq_rc=1; fi",
                f = q(f),
                b = q(&self.backup_path(f)),
                absent = q(&self.absent_mark(f))
            ));
        }
        parts.push("[ $sq_rc = 0 ]".to_string());
        parts.join("; ")
    }

    pub fn take(&self) -> Result<(), String> {
        history::before_change(&self.files.iter().map(String::as_str).collect::<Vec<_>>());
        // the folder that is about to be used again says how the change before this one ended
        history::keep_results();
        let (is_err, out) = util::exec(&sudo(&format!("sh -c {}", util::shell_single_quote(&self.take_script()))), false, false);
        if is_err { Err(format!("failed to back up {}: {}", self.files.join(", "), out.trim())) } else { Ok(()) }
    }

    pub fn restore(&self) -> bool {
        !util::exec(&sudo(&format!("sh -c {}", util::shell_single_quote(&self.restore_script()))), false, false).0
    }
}

/// How to take a change back, as shell scripts (run as root).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Undo {
    /// Puts the files back.
    pub restore: String,
    /// Runs after that when the server was restarted, before sshd and ufw start: `activate` and `check` are for a running
    /// system.
    pub boot: String,
    /// Makes the running system use them again.
    pub activate: String,
    /// Exits 0 when the way in is open again (sshd listens).
    pub check: String,
}

// ---------------------------------------------------------------------------------------------------------------------
// The revert script, its timer and its boot unit
// ---------------------------------------------------------------------------------------------------------------------

/// Where the revert of one topic lives. Tests use other directories.
struct Places {
    /// `/var/lib/sq/revert/<topic>`
    dir: String,
    /// `/etc/systemd/system`
    units: String,
}

impl Places {
    fn of(topic: &str) -> Self {
        Places { dir: format!("{}/{}", REVERT_DIR, topic), units: UNIT_DIR.to_string() }
    }

    fn script(&self) -> String {
        format!("{}/revert.sh", self.dir)
    }

    /// Keep-or-revert lock: `mkdir` is atomic, so whoever creates this directory first decides.
    fn decided(&self) -> String {
        format!("{}/decided", self.dir)
    }

    /// Exists while a change waits for its confirmation: the boot unit reverts only those. (Scripts that an older sq
    /// left behind have no such mark: their change may have been in use for months.)
    fn armed(&self) -> String {
        format!("{}/armed", self.dir)
    }

    fn boot_script(&self) -> String {
        format!("{}/boot.sh", Path::new(&self.dir).parent().map(|p| p.to_string_lossy().to_string()).unwrap_or_default())
    }

    fn unit_files(&self) -> [String; 2] {
        [format!("{}/{}", self.units, BOOT_UNIT), format!("{}/multi-user.target.wants/{}", self.units, BOOT_UNIT)]
    }

    /// Shell command that takes down everything that would revert after a restart.
    fn disarm(&self) -> String {
        let [unit, wanted] = self.unit_files();
        let files = [self.armed(), wanted, unit, self.boot_script()];
        format!("rm -f {}", files.iter().map(|f| util::shell_word(f)).collect::<Vec<_>>().join(" "))
    }
}

/// The revert script. It claims the keep-or-revert decision (`mkdir` is atomic), restores the files, and makes the
/// running system use them. Every step is tried and the first failure is reported: an sshd that is down needs
/// starting even when a file could not be copied.
fn revert_script_content(topic: &str, places: &Places, undo: &Undo) -> String {
    let q = util::shell_single_quote;
    let step = |script: &str, message: &str| {
        if script.trim().is_empty() { String::new() } else { format!("( {} ) || failed=\"${{failed:-{}}}\"\n", script, message) }
    };
    format!(
        "#!/bin/sh\n\
         # written by sq: undoes the last `sq linux {topic} update` unless you confirmed it\n\
         #   revert.sh         run by the timer: does nothing when the change was kept or reverted already\n\
         #   revert.sh force   undo it now, whatever was decided before\n\
         #   revert.sh boot    after a restart, before sshd and ufw start: only puts the files back\n\
         # sq (keep) and this script (revert) both try to create the directory below: only the first one succeeds\n\
         # (if mkdir fails for another reason, e.g. a full disk, the revert still runs)\n\
         # half a revert is worse than none: neither Ctrl-C nor a closed terminal ends it\n\
         trap '' HUP INT TERM\n\
         if [ \"$1\" = force ]; then mkdir -p {decided} 2>/dev/null\n\
         elif ! mkdir {decided} 2>/dev/null && [ -d {decided} ]; then\n\
         \x20 echo 'sq: this change was already kept or reverted: nothing to do' >&2; exit 0\n\
         fi\n\
         failed=\n\
         {restore}\
         not_back=$failed\n\
         if [ \"$1\" = boot ]; then\n\
         :\n\
         {boot}\
         else\n\
         :\n\
         {activate}\
         {check}\
         fi\n\
         if [ -n \"$not_back\" ]; then\n\
         \x20 # the change is still there: the timer or the next restart has to try again\n\
         \x20 rmdir {decided} 2>/dev/null\n\
         else\n\
         \x20 echo \"${{1:-timer}} $(date +%s)\" > {result} 2>/dev/null\n\
         \x20 {disarm}\n\
         fi\n\
         if [ -n \"$failed\" ]; then echo \"sq: $failed\" >&2; exit 1; fi\n",
        topic = topic,
        decided = q(&places.decided()),
        restore = step(&undo.restore, "the previous files could not be put back"),
        boot = step(&undo.boot, "the previous files are back, but systemd did not read them"),
        activate = step(&undo.activate, "the previous files are back, but the service could not be reloaded"),
        check = step(&undo.check, "the previous files are back, but sshd does not listen"),
        result = q(&format!("{}/result", places.dir)),
        disarm = places.disarm(),
    )
}

fn boot_unit_content(places: &Places) -> String {
    let base = Path::new(&places.dir).parent().map(|p| p.to_string_lossy().to_string()).unwrap_or_default();
    format!(
        "# written by sq while an ssh or firewall change waits for its confirmation, removed right after\n\
         [Unit]\n\
         Description=sq: undo an ssh or firewall change that nobody confirmed before the restart\n\
         DefaultDependencies=no\n\
         RequiresMountsFor={base}\n\
         After=local-fs.target\n\
         Before=network-pre.target ufw.service ssh.service sshd.service ssh.socket shutdown.target\n\
         Conflicts=shutdown.target\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         TimeoutStartSec=2min\n\
         ExecStart=/bin/sh {script}\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        base = base,
        script = places.boot_script()
    )
}

fn boot_script_content(places: &Places) -> String {
    let base = Path::new(&places.dir).parent().map(|p| p.to_string_lossy().to_string()).unwrap_or_default();
    format!(
        "#!/bin/sh\n# written by sq: run by {} after a restart, before sshd and ufw start\n\
         for a in {}/*/armed; do\n  [ -e \"$a\" ] && /bin/sh \"${{a%/armed}}/revert.sh\" boot\ndone\nexit 0\n",
        BOOT_UNIT,
        util::shell_single_quote(&base)
    )
}

/// Shell script that writes the unit for a restart. Nothing is reverted yet: `arm_script` comes when the timer runs, so
/// an sq that is interrupted in between leaves nothing that would undo later changes at some restart.
fn units_script(places: &Places) -> String {
    let q = util::shell_single_quote;
    let [unit, wanted] = places.unit_files();
    let write = |path: &str, content: &str| format!("printf '%s' {} > {}", q(content), q(path));
    [
        "umask 022".to_string(),
        format!("rm -rf {} {}", q(&places.decided()), q(&format!("{}/result", places.dir))),
        write(&places.boot_script(), &boot_script_content(places)),
        write(&unit, &boot_unit_content(places)),
        format!("mkdir -p {}", q(&format!("{}/multi-user.target.wants", places.units))),
        format!("ln -sfn {} {}", q(&unit), q(&wanted)),
    ]
    .join(" && ")
}

/// From here on a restart takes the change back. `sync`: a reset from the provider's control panel must find the backup
/// and the unit on disk whenever it finds the change there.
fn arm_script(places: &Places) -> String {
    format!(": > {} && sync", util::shell_single_quote(&places.armed()))
}

/// A pending revert scheduled with `systemd-run --on-calendar`, so it still runs if this SSH session drops.
/// The script is stored as `/var/lib/sq/revert/<topic>/revert.sh` (systemd would have to re-escape an inline
/// `sh -c` script, which breaks on `daemon-reload`).
struct RevertTimer {
    unit: String,
    places: Places,
    /// Epoch seconds at which the timer fires.
    deadline: u64,
}

/// Active `sq-revert-*` units (a timer still waiting, or a revert running) left by an earlier run of any topic:
/// the ssh revert restores ufw's files too, so an ssh and a firewall revert can undo each other's changes.
fn pending_reverts() -> Vec<(String, String)> {
    let (_, out) = util::exec("systemctl list-units --all --no-legend --plain 'sq-revert-*' 2>/dev/null", false, false);
    parse_pending_units(&out)
}

/// `systemctl list-units --plain` lines (`unit load active sub description…`) → active units with their sub-state:
/// a timer is still waiting (`waiting`) or has fired (`running`, while its revert service runs).
fn parse_pending_units(out: &str) -> Vec<(String, String)> {
    out.lines()
        .filter_map(|l| {
            let cols: Vec<&str> = l.split_whitespace().collect();
            (cols.len() >= 4 && cols[0] != BOOT_UNIT && matches!(cols[2], "active" | "activating" | "reloading"))
                .then(|| (cols[0].to_string(), cols[3].to_string()))
        })
        .collect()
}

/// `sq-revert-<topic>-<pid>.timer` → topic
fn unit_topic(unit: &str) -> String {
    unit.trim_start_matches("sq-revert-").rsplit_once('-').map(|(t, _)| t.split('.').next().unwrap_or(t).to_string()).unwrap_or_default()
}

/// Start of an ssh / firewall update on a real host (not --dry-run), before reading any state:
/// the update lock (a second terminal is told another update runs, and this run plans from current state), then
/// no earlier auto-revert may be waiting (it would undo what this run changes).
pub fn begin_guarded_update() -> Option<UpdateLock> {
    let lock = take_update_lock();
    refuse_if_revert_pending();
    lock
}

/// Before the first change (after "already up to date" and the plan): the keep-or-revert prompt needs a terminal and
/// systemd-run, unless --no-revert.
pub fn require_revert_tools(no_revert: bool) {
    if no_revert {
        return;
    }
    if !sys::stdin_is_terminal() {
        eprintln!("{} the keep-or-revert confirmation needs a terminal: add --no-revert to apply without it", color::bold_red("error:"));
        std::process::exit(1);
    }
    if !sys::command_exists("systemd-run") {
        eprintln!("{} systemd-run not found: the auto-revert timer needs systemd", color::bold_red("error:"));
        eprintln!("  add {} to apply without the safety timer", color::yellow("--no-revert"));
        std::process::exit(1);
    }
}

/// Held while an ssh / firewall update runs; the kernel releases it when sq exits (or dies).
pub struct UpdateLock {
    _file: std::fs::File,
}

/// Open the lock file. Both folders it can be in are writable by everyone, so somebody else may have put something of that
/// name there first: a link is not followed, and a pipe neither blocks nor counts.
fn open_lock(path: &str) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let open = |write: bool| {
        let mut o = std::fs::OpenOptions::new();
        o.read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        if write {
            o.write(true).create(true).truncate(false).mode(0o644);
        }
        o.open(path)
    };
    let file = open(true).or_else(|_| open(false))?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::other("it is no regular file"));
    }
    // created by whoever runs first (root or a sudo user) as 0644 whatever the umask: others only need to read it
    // SAFETY: geteuid has no preconditions and cannot fail
    if meta.uid() == unsafe { libc::geteuid() } && meta.nlink() == 1 {
        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o644));
    }
    Ok(file)
}

/// A process that has the lock file open.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Holder {
    pid: u32,
    uid: u32,
    /// The program, as the kernel calls it.
    name: String,
}

/// `<pid> <uid> <name>` per line.
fn parse_holders(out: &str) -> Vec<Holder> {
    let holder = |line: &str| {
        let mut w = line.splitn(3, ' ');
        let (pid, uid) = (w.next()?.parse().ok()?, w.next()?.parse().ok()?);
        Some(Holder { pid, uid, name: util::printable(w.next().unwrap_or(""), 20) })
    };
    out.lines().filter_map(holder).collect()
}

/// The other processes that have the lock file open. The owner of `/proc/<pid>` is no answer: a process can hide behind root
/// there, not in its `status`.
fn lock_holders(path: &str) -> Vec<Holder> {
    let script = "find /proc/[0-9]*/fd -maxdepth 1 -lname \"$1\" 2>/dev/null | cut -d/ -f3 | sort -u | while read -r p; do \
                  echo \"$p $(sed -n 's/^Uid:[[:space:]]*\\([0-9]*\\).*/\\1/p' \"/proc/$p/status\") $(sed -n 's/^Name:[[:space:]]*//p' \"/proc/$p/status\")\"; \
                  done; exit 0";
    let mut holders = parse_holders(&sys::read_script(script, &[path.to_string()], 20).0);
    holders.retain(|h| h.pid != std::process::id());
    holders
}

/// Whose lock it is: somebody's who could run an update here (`Ok`), or that of an account without any right to (`Err`), which
/// only keeps the others from it.
fn who_blocks(holders: &[Holder], can_update: impl Fn(u32) -> bool) -> Result<Option<&Holder>, &Holder> {
    match holders.iter().find(|h| can_update(h.uid)) {
        Some(h) => Ok(Some(h)),
        None => holders.first().map_or(Ok(None), Err),
    }
}

/// Only one `sq linux ssh|firewall update` at a time: two terminals would back up and revert over each other.
/// `None` (with a warning) when there is no lock to take; the pending-revert check still runs.
fn take_update_lock() -> Option<UpdateLock> {
    use std::os::unix::io::AsRawFd;
    let path = if Path::new("/run/lock").is_dir() { "/run/lock/sq-linux-update.lock" } else { "/tmp/sq-linux-update.lock" };
    let file = match open_lock(path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("{}", color::yellow(&format!("⚠ could not open the update lock {} ({}): continuing without it", path, e)));
            return None;
        }
    };
    // SAFETY: flock on a file descriptor we own; LOCK_NB never blocks.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Some(UpdateLock { _file: file });
    }
    // every account can lock a file it can read, and only root sees whose lock it is
    if !sys::sudo_validate() {
        std::process::exit(1);
    }
    let holders = lock_holders(path);
    let passwd = sys::read_all_passwd();
    let name_of = |uid: u32| passwd.iter().find(|p| p.uid == uid).map_or_else(|| uid.to_string(), |p| p.name.clone());
    let admins = if holders.is_empty() { None } else { users::sudo_users() };
    // SAFETY: getuid has no preconditions and cannot fail
    let me = unsafe { libc::getuid() };
    let can_update = |uid: u32| uid == 0 || uid == me || admins.as_ref().is_none_or(|list| list.contains(&name_of(uid)));
    match who_blocks(&holders, can_update) {
        Err(h) => {
            let what = format!(
                "{} (process {}, started by {}) holds sq's update lock without any right to an update",
                h.name,
                h.pid,
                name_of(h.uid)
            );
            eprintln!("{}", color::yellow(&format!("⚠ {}: continuing without the lock", what)));
            None
        }
        Ok(holder) => {
            let who = holder.map(|h| format!(" ({} of {}, process {})", h.name, name_of(h.uid), h.pid)).unwrap_or_default();
            eprintln!(
                "{} another `sq linux ssh/firewall update` is running on this server{}: finish it first",
                color::bold_red("refused:"),
                who
            );
            std::process::exit(1);
        }
    }
}

/// Exit when an earlier ssh / firewall update is still waiting to auto-revert (or reverting): it would undo what this
/// run changes, or a rerun would print "already up to date" seconds before the old change is rolled back.
fn refuse_if_revert_pending() {
    let pending = pending_reverts();
    if pending.is_empty() {
        return;
    }
    match pending.iter().find(|(u, sub)| u.ends_with(".timer") && sub == "waiting").map(|(u, _)| u) {
        Some(timer) => {
            let topic = unit_topic(timer);
            eprintln!("{} an earlier `sq linux {} update` is still waiting to auto-revert ({})", color::bold_red("refused:"), topic, timer);
            eprintln!(
                "  wait up to {}s for it to fire (it restores the previous configuration unless that change was confirmed),",
                REVERT_SECS + REVERT_GRACE_SECS
            );
            eprintln!("  or, if you can log in, keep that change now with:");
            eprintln!("    {}", color::yellow(&keep_command(&topic, timer)));
        }
        None => eprintln!(
            "{} an earlier `sq linux {} update` is being reverted right now ({}): wait a few seconds and run again",
            color::bold_red("refused:"),
            unit_topic(&pending[0].0),
            pending[0].0
        ),
    }
    std::process::exit(1);
}

/// The command that keeps an unconfirmed change by hand: the decision first (then neither the timer nor a restart
/// reverts it), then what waits for them.
fn keep_command(topic: &str, timer: &str) -> String {
    let places = Places::of(topic);
    let script = format!("mkdir -p {}; {}; systemctl stop {}", places.decided(), places.disarm(), timer);
    sudo(&format!("sh -c {}", util::shell_single_quote(&script)))
}

impl RevertTimer {
    fn schedule(topic: &str, undo: &Undo) -> Result<Self, String> {
        if !sys::command_exists("systemd-run") {
            return Err("systemd-run not found".to_string());
        }
        let places = Places::of(topic);
        sys::write_as_root(&places.script(), &revert_script_content(topic, &places, undo), sys::Perm::Always("0700"))?;
        let no_restart = |out: &str| format!("could not prepare the revert for a restart: {}", out.trim());
        let (is_err, out) = sys::root_sh(&units_script(&places));
        if is_err {
            return Err(no_restart(&out));
        }
        let unit = format!("sq-revert-{}-{}", topic, std::process::id());
        // An absolute time (not --on-active): a monotonic timer restarts its countdown on every
        // `systemctl daemon-reload` (e.g. a package install), which could postpone the revert indefinitely.
        let deadline = sys::epoch_now() + REVERT_SECS + REVERT_GRACE_SECS;
        let at = sys::format_utc_calendar(deadline);
        let cmd = sudo(&format!(
            "systemd-run --quiet --collect --unit={} --on-calendar={} --timer-property=AccuracySec=1s /bin/sh {}",
            unit,
            util::shell_single_quote(&at),
            places.script()
        ));
        let (is_err, out) = util::exec(&cmd, false, false);
        if is_err {
            sys::root_sh(&places.disarm());
            return Err(out.trim().to_string());
        }
        let timer = Self { unit, places, deadline };
        let (is_err, out) = sys::root_sh(&arm_script(&timer.places));
        if is_err {
            timer.stop();
            sys::root_sh(&timer.places.disarm());
            return Err(no_restart(&out));
        }
        Ok(timer)
    }

    /// `false` when the timer could not be stopped (e.g. sudo failed): it is still armed.
    fn stop(&self) -> bool {
        !util::exec(&sudo(&format!("systemctl stop {}.timer", self.unit)), false, false).0
    }

    /// Seconds left to answer, keeping the grace period so sq reverts itself before the timer does.
    fn seconds_to_answer(&self) -> u64 {
        self.deadline.saturating_sub(sys::epoch_now() + REVERT_GRACE_SECS)
    }

    /// Wait (up to 30s) for a revert the timer started to finish: stopping a timer doesn't stop the service it started.
    fn wait_revert_done(&self) {
        for _ in 0..60 {
            let (_, out) = util::exec(&format!("systemctl is-active {}.service", self.unit), false, false);
            if !matches!(out.trim(), "active" | "activating" | "deactivating" | "reloading") {
                return;
            }
            thread::sleep(Duration::from_millis(500));
        }
    }

    /// Keep the change. Race-free: sq and the revert script both try to create the `decided` directory and only one
    /// can, so a timer firing at the same moment either finds it (and exits) or wins (and sq reports the revert).
    fn cancel(&self) -> CancelResult {
        let d = util::shell_single_quote(&self.places.decided());
        let script = format!(
            "if mkdir {d} 2>/dev/null; then {disarm}; sync; echo kept; elif [ -d {d} ]; then echo reverted; else echo error; fi",
            d = d,
            disarm = self.places.disarm()
        );
        match sys::root_sh(&script).1.trim() {
            "kept" => {
                if !self.stop() {
                    // Harmless: when the timer fires, the script finds the decision and exits.
                    eprintln!("{}", color::gray(&format!("note: {}.timer could not be stopped; it will fire and do nothing", self.unit)));
                }
                CancelResult::Cancelled
            }
            "reverted" => {
                self.wait_revert_done();
                CancelResult::AlreadyRan
            }
            _ => CancelResult::Failed(format!("could not cancel {}.timer (sudo failed?)", self.unit)),
        }
    }

    /// Run the revert now. When the timer got there first, let its revert finish before restoring again: two restores at
    /// once would copy the same files and reload the service concurrently. The timer goes only when this one worked:
    /// until then it is the safety net (it finds the decision and does nothing when all went well).
    fn revert_now(&self) -> Result<(), String> {
        self.wait_revert_done();
        run_revert(&format!("/bin/sh {} force", self.places.script()))?;
        self.stop();
        Ok(())
    }
}

/// Run a revert command as root; the error is what the script says went wrong. Ctrl-C ends neither the script nor sq,
/// which has to say how it went.
fn run_revert(cmd: &str) -> Result<(), String> {
    let (is_err, out) = util::uninterrupted(|| util::exec(&sudo(cmd), false, false));
    if !is_err {
        return Ok(());
    }
    let said = out.lines().rev().find_map(|l| l.trim().strip_prefix("sq: ")).unwrap_or("the revert script failed");
    Err(said.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CancelResult {
    Cancelled,
    AlreadyRan,
    Failed(String),
}

// ---------------------------------------------------------------------------------------------------------------------
// Was there a new login?
// ---------------------------------------------------------------------------------------------------------------------

/// A login sshd accepted: `Accepted publickey for andy from 203.0.113.7 port 50022 ssh2: …`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedLogin {
    pub method: String,
    pub user: String,
    pub from: String,
    pub port: u16,
}

/// The user is the client's choice of words, so it is read from the end of the fixed tail (`from <ip> port <n>`).
pub fn parse_accepted(line: &str) -> Option<AcceptedLogin> {
    let (method, rest) = line.trim().strip_prefix("Accepted ")?.split_once(" for ")?;
    let (head, tail) = rest.rsplit_once(" port ")?;
    let (user, from) = head.rsplit_once(" from ")?;
    let port = tail.split_whitespace().next()?.parse().ok()?;
    Some(AcceptedLogin { method: method.to_string(), user: user.to_string(), from: from.to_string(), port })
}

/// Logins sshd accepted since `epoch`; `None` when the journal can't answer.
fn accepted_since(epoch: u64) -> Option<Vec<AcceptedLogin>> {
    if !sys::command_exists("journalctl") {
        return None;
    }
    // sshd-session: OpenSSH 9.8 and later handle a login in a program of its own
    // _UID=0: any account can write a line that looks like sshd's
    let cmd = sudo(&format!("journalctl -q --no-pager -o cat --since @{} _UID=0 -t sshd -t sshd-session", epoch));
    let (is_err, out) = util::exec(&format!("{} 2>/dev/null", cmd), false, false);
    (!is_err).then(|| out.lines().filter_map(parse_accepted).collect())
}

/// What the log says about the login test.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Proof {
    Seen(AcceptedLogin),
    /// Nobody logged in as this user; other accounts that did.
    Missing(Vec<String>),
    /// Nothing to look at: sshd logs no logins, or there is no journal.
    Unknown,
}

fn judge_logins(logins: Option<Vec<AcceptedLogin>>, user: &str) -> Proof {
    let Some(logins) = logins else { return Proof::Unknown };
    if let Some(l) = logins.iter().find(|l| l.user == user) {
        return Proof::Seen(l.clone());
    }
    let mut others: Vec<String> = Vec::new();
    for l in logins {
        if !others.contains(&l.user) {
            others.push(l.user);
        }
    }
    Proof::Missing(others)
}

// ---------------------------------------------------------------------------------------------------------------------
// Keep or revert
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeepAnswer {
    Keep,
    Revert,
    Timeout,
}

/// Print a prompt and read one line with a deadline; reading happens on a thread so the prompt can time out.
/// `None`: no answer in time. End of input counts as an empty answer.
fn ask_line(prompt: &str, timeout_secs: u64) -> Option<String> {
    sys::stop_root_shell();
    print!("{} ", prompt);
    let _ = io::stdout().flush();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = String::new();
        let _ = tx.send(io::stdin().read_line(&mut buf).map(|_| buf).unwrap_or_default());
    });
    match rx.recv_timeout(Duration::from_secs(timeout_secs)) {
        Ok(s) => Some(s.trim().to_ascii_lowercase()),
        Err(_) => {
            println!();
            None
        }
    }
}

/// A change that could lock you out, and everything needed to take it back.
pub struct Guard<'a> {
    /// `ssh` / `firewall`
    pub topic: &'a str,
    pub undo: &'a Undo,
    /// The port a new login has to work on.
    pub port: u16,
    pub no_revert: bool,
    /// sshd writes accepted logins to its log (`LogLevel INFO` or more), so sq can check that the test really happened.
    pub logins_logged: bool,
}

impl Guard<'_> {
    /// Apply a change that could lock you out of the server:
    /// 1. arm the revert: a timer (fires after REVERT_SECS + grace even if this session dies) and a boot unit,
    /// 2. run `apply`, 3. ask you to log in again from a new terminal within REVERT_SECS, and look that login up,
    /// 4. disarm on "yes", otherwise revert right away.
    ///
    /// `no_revert` skips the timer and the confirmation. Returns `true` when the change was kept.
    pub fn apply(&self, apply: impl FnOnce() -> Result<(), String>) -> bool {
        if self.no_revert {
            // --no-revert skips the timer and the confirmation, not the clean-up of a change that failed half-way
            if let Err(e) = apply() {
                eprintln!("{} {}", color::bold_red("error:"), e);
                let script =
                    [&self.undo.restore, &self.undo.activate].map(|s| format!("( {} )", if s.is_empty() { ":" } else { s })).join("; ");
                self.report_revert(run_revert(&format!("sh -c {}", util::shell_single_quote(&script))), "the change failed");
                std::process::exit(1);
            }
            return true;
        }

        if !sys::stdin_is_terminal() {
            eprintln!(
                "{} the keep-or-revert confirmation needs a terminal: add --no-revert to apply without it",
                color::bold_red("error:")
            );
            std::process::exit(1);
        }

        // before the revert is armed: the `sync` at the end of that brings it to the disk, so that a server that loses
        // its power one second later still knows what the revert at its next start was about
        history::guarded(self.topic);
        let timer = match RevertTimer::schedule(self.topic, self.undo) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("{} could not schedule the auto-revert ({}); nothing changed.", color::bold_red("error:"), e);
                eprintln!("  add {} to apply without the safety timer", color::yellow("--no-revert"));
                std::process::exit(1);
            }
        };
        println!(
            "{} auto-revert ready: in {}s, or when the server restarts ({})",
            color::green("✓"),
            REVERT_SECS + REVERT_GRACE_SECS,
            color::gray(&timer.unit)
        );

        if let Err(e) = apply() {
            eprintln!("{} {}", color::bold_red("error:"), e);
            self.report_revert(timer.revert_now(), "the change failed");
            std::process::exit(1);
        }

        match self.wait_for_login(&timer) {
            KeepAnswer::Keep => match timer.cancel() {
                CancelResult::Cancelled => {
                    println!("{} kept: auto-revert cancelled", color::green("✓"));
                    true
                }
                CancelResult::AlreadyRan => {
                    history::taken_back("no confirmation in time");
                    println!(
                        "{} the auto-revert already ran: the previous configuration is back; run the update again",
                        color::yellow("⚠")
                    );
                    false
                }
                CancelResult::Failed(why) => {
                    eprintln!("{} {}: the auto-revert may still restore the previous configuration", color::bold_red("✗"), why);
                    eprintln!(
                        "  to keep the change, run now: {}",
                        color::yellow(&keep_command(self.topic, &format!("{}.timer", timer.unit)))
                    );
                    false
                }
            },
            answer => {
                let why = if answer == KeepAnswer::Timeout { "no confirmation" } else { "not confirmed" };
                self.report_revert(timer.revert_now(), why);
                false
            }
        }
    }

    /// Ask for the login test and believe the log more than the answer: a test that reuses an open connection
    /// (`ControlMaster` in the user's ssh config) succeeds while nobody can log in anymore.
    fn wait_for_login(&self, timer: &RevertTimer) -> KeepAnswer {
        let applied_at = sys::epoch_now();
        let user = sys::login_user();
        // The timer was set before apply: whatever apply took comes off the time to answer.
        let secs = timer.seconds_to_answer();
        if secs < 10 {
            println!("{} applying took too long to leave time for the login check", color::yellow("⚠"));
            return KeepAnswer::Timeout;
        }
        println!();
        println!("{} keep this session open. In a NEW terminal, check that you can still log in:", color::yellow("⚠"));
        println!("    {}", color::cyan(&sys::ssh_test_command(self.port)));
        println!("  {}", color::gray("(-S none: a really new connection, never one your ssh shares with this session)"));
        if let Some(hint) = sys::ssh_test_hint() {
            println!("  {}", color::gray(&format!("({})", hint)));
        }
        println!("  {}", color::gray(&format!("no answer within {}s (or this session drops) → sq reverts the change automatically", secs)));

        let mut unproven = false;
        loop {
            let secs = timer.seconds_to_answer();
            if secs < 3 {
                return KeepAnswer::Timeout;
            }
            let question = if unproven {
                format!("log in now, then answer yes (keep = keep it without proof, N = revert)  {}s left [yes/keep/N]", secs)
            } else {
                "does the new login work? keep the change? [yes/N]".to_string()
            };
            let Some(answer) = ask_line(&question, secs) else { return KeepAnswer::Timeout };
            match answer.as_str() {
                "keep" if unproven => return KeepAnswer::Keep,
                "y" | "yes" => {}
                _ => return KeepAnswer::Revert,
            }
            let proof = if self.logins_logged { judge_logins(accepted_since(applied_at), &user) } else { Proof::Unknown };
            match proof {
                Proof::Seen(l) => {
                    println!("{} sq saw it in the log: {} from {} ({})", color::green("✓"), l.user, l.from, l.method);
                    return KeepAnswer::Keep;
                }
                Proof::Unknown => {
                    println!("{}", color::gray("· the login can't be looked up in sshd's log here: taking your word for it"));
                    return KeepAnswer::Keep;
                }
                Proof::Missing(others) => {
                    let also = if others.is_empty() { String::new() } else { format!(" (only as {})", others.join(", ")) };
                    println!("{} sshd logged no new login as {} since the change{}.", color::yellow("⚠"), user, also);
                    println!("  Use the command above as it is. Tailscale SSH does not go through sshd either.");
                    unproven = true;
                }
            }
        }
    }

    /// Say how the revert went, and what to do when it did not work: this session may be the last way in.
    fn report_revert(&self, result: Result<(), String>, why: &str) {
        match result {
            Ok(()) => {
                history::taken_back(why);
                println!("{} {}: reverted, the previous configuration is back", color::yellow("↩"), why)
            }
            Err(e) => {
                eprintln!("{} {}, and the revert failed: {}", color::bold_red("✗"), why, e);
                eprintln!("  {} Do not close this session: it may be the only way in. Check and repair:", color::bold_red("!"));
                for cmd in ["sshd -t", "systemctl restart ssh", "systemctl status ssh --no-pager", "ss -tlnp"] {
                    eprintln!("    {}", color::yellow(&sudo(cmd)));
                }
                if self.topic == "firewall" {
                    eprintln!("    {}", color::yellow(&sudo("ufw status numbered")));
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Changes that nobody confirmed (for the review)
// ---------------------------------------------------------------------------------------------------------------------

/// What an earlier update left behind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Leftover {
    /// The change is active, but nobody ever confirmed that a new login works: a restart inside the two minutes, with an
    /// older sq that had no revert after a restart. Seconds since the epoch of the update.
    NeverConfirmed(i64),
    /// The server was restarted before the change was confirmed: the boot unit took it back.
    UndoneAtBoot(i64),
}

pub fn parse_leftover(out: &str) -> Option<Leftover> {
    let (kind, epoch) = out.trim().split_once(' ')?;
    let epoch = epoch.trim().parse().ok()?;
    match kind {
        "open" => Some(Leftover::NeverConfirmed(epoch)),
        "boot" => Some(Leftover::UndoneAtBoot(epoch)),
        _ => None,
    }
}

/// `None` without root, when nothing is left, or while an update is still waiting for its answer.
pub fn leftover(topic: &str) -> Option<Leftover> {
    if !Path::new(REVERT_DIR).exists() || !pending_reverts().is_empty() {
        return None;
    }
    let script = format!(
        "d={}/{}; [ -f $d/revert.sh ] || exit 0; if [ ! -d $d/decided ]; then echo \"open $(stat -c %Y $d/revert.sh)\"; \
         elif [ -f $d/result ]; then cat $d/result; fi",
        REVERT_DIR, topic
    );
    parse_leftover(&sys::exec_root_noninteractive(&script)?)
}

/// The review line for it, `None` when there is nothing worth saying. `port`: where sshd listens now.
pub fn leftover_finding(topic: &str, now: i64, port: u16) -> Option<sys::Finding> {
    let places = Places::of(topic);
    let keep = sudo(&format!("sh -c {}", util::shell_single_quote(&format!("rm -r {}; {}", places.dir, places.disarm()))));
    match leftover(topic)? {
        Leftover::NeverConfirmed(at) => Some(
            sys::warn(
                "unconfirmed-change",
                format!("the last `sq linux {} update` ({}) was never confirmed with a new login", topic, sys::ago(now - at)),
            )
            .with_details(vec![
                color::gray(&format!("log in from a new terminal ({}), then keep it: {}", sys::ssh_test_command(port), keep)),
                color::gray(&format!("or go back to the configuration before it: {}", sudo(&format!("sh {} force", places.script())))),
            ]),
        ),
        Leftover::UndoneAtBoot(at) if now - at < 14 * 86_400 => Some(sys::info(format!(
            "the last `sq linux {} update` was undone {}: the server was restarted before you confirmed it",
            topic,
            sys::ago(now - at)
        ))),
        Leftover::UndoneAtBoot(_) => None,
    }
}

/// Shell test that exits 0 once something listens on every one of these TCP ports (tries for about 5 seconds).
pub fn listening_check(ports: &[u16]) -> String {
    let list = ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(" ");
    format!(
        "command -v ss >/dev/null 2>&1 || exit 0; n=0; while [ $n -lt 10 ]; do ok=1; \
         for p in {}; do ss -Hltn \"sport = :$p\" | grep -q . || ok=0; done; \
         [ $ok = 1 ] && exit 0; n=$((n+1)); sleep 0.5; done; exit 1",
        list
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    struct Lab {
        root: std::path::PathBuf,
    }

    impl Lab {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir().join(format!("sq-revert-test-{}-{}", name, std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(root.join("units")).unwrap();
            std::fs::create_dir_all(root.join("revert/ssh")).unwrap();
            // the kernel names an open file by its real path, and the temporary folder can be behind a link
            Lab { root: root.canonicalize().unwrap() }
        }

        fn path(&self, name: &str) -> String {
            self.root.join(name).to_string_lossy().to_string()
        }

        fn places(&self) -> Places {
            Places { dir: self.path("revert/ssh"), units: self.path("units") }
        }

        fn sh(&self, script: &str) -> bool {
            Command::new("sh").arg("-c").arg(script).output().unwrap().status.success()
        }
    }

    impl Drop for Lab {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn test_what_somebody_puts_in_the_place_of_the_lock() {
        use std::os::unix::fs::PermissionsExt;
        let lab = Lab::new("lock");
        let path = lab.path("update.lock");
        let file = open_lock(&path).unwrap();
        assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o644);
        assert!(open_lock(&path).is_ok(), "a second run opens the same file");
        std::fs::remove_file(&path).unwrap();
        let started = std::time::Instant::now();
        assert!(lab.sh(&format!("mkfifo {}", path)));
        assert!(open_lock(&path).unwrap_err().to_string().contains("no regular file"));
        assert!(started.elapsed().as_secs() < 5, "a pipe has no reader: opening it would wait for one");
        std::fs::remove_file(&path).unwrap();
        std::fs::write(lab.path("secret"), "x").unwrap();
        std::os::unix::fs::symlink(lab.path("secret"), &path).unwrap();
        assert!(open_lock(&path).is_err());
    }

    #[test]
    fn test_whose_lock_it_is() {
        let holders = parse_holders("812 1001 python3\n900 1000 sq\n901 1000 Web Content\nx\n");
        assert_eq!(holders.len(), 3);
        assert_eq!(holders[2].name, "Web Content");
        assert_eq!(who_blocks(&holders, |uid| uid == 1000), Ok(Some(&holders[1])), "a real update runs");
        assert_eq!(who_blocks(&holders[..1], |uid| uid == 1000), Err(&holders[0]), "an account without sudo keeps everybody out");
        assert_eq!(who_blocks(&[], |_| true), Ok(None), "nobody to be seen: rather wait");
        #[cfg(target_os = "linux")]
        {
            let lab = Lab::new("holders");
            let path = lab.path("update.lock");
            let mut other = Command::new("sleep").arg("30").stdin(std::fs::File::create(&path).unwrap()).spawn().unwrap();
            let mine = open_lock(&path).unwrap();
            let seen = lock_holders(&path);
            let _ = other.kill();
            let _ = other.wait();
            drop(mine);
            // SAFETY: getuid has no preconditions and cannot fail
            let me = unsafe { libc::getuid() };
            assert_eq!(seen, [Holder { pid: other.id(), uid: me, name: "sleep".into() }]);
        }
    }

    #[test]
    fn test_backup_follows_symlinks_and_removes_new_files() {
        let lab = Lab::new("backup");
        let (real, link, fresh) = (lab.path("dotfiles.conf"), lab.path("link.conf"), lab.path("fresh.conf"));
        std::fs::write(&real, "old\n").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let b = FileBackup { dir: lab.path("revert/ssh"), files: vec![link.clone(), fresh.clone()] };
        assert!(lab.sh(&b.take_script()));
        std::fs::write(&link, "new\n").unwrap();
        std::fs::write(&fresh, "new\n").unwrap();
        assert!(lab.sh(&b.restore_script()));
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "old\n", "the file behind the link is what has to come back");
        assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink(), "and the link stays a link");
        assert!(!Path::new(&fresh).exists(), "a file that did not exist before is removed");
        // a file that can't be restored is reported, and the others are still restored
        std::fs::write(&fresh, "new\n").unwrap();
        let broken = FileBackup { dir: b.dir.clone(), files: vec![format!("{}/no-such-dir/x", lab.path("")), fresh.clone()] };
        std::fs::write(broken.backup_path(&broken.files[0]), "x").unwrap();
        assert!(!lab.sh(&broken.restore_script()));
        assert!(!Path::new(&fresh).exists());
        // the copy is gone (a cleaned folder): the file of now stays, and that is an error
        std::fs::write(&link, "new\n").unwrap();
        std::fs::remove_file(b.backup_path(&link)).unwrap();
        assert!(!lab.sh(&b.restore_script()));
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "new\n", "never deleted because its copy is missing");
    }

    fn undo(lab: &Lab) -> Undo {
        Undo {
            restore: format!("echo files >> {}; [ ! -e {} ]", lab.path("log"), lab.path("full")),
            boot: format!("echo reread >> {}", lab.path("log")),
            activate: format!("echo reload >> {}; exit 1", lab.path("log")),
            check: format!("echo check >> {}", lab.path("log")),
        }
    }

    #[test]
    fn test_revert_script_decides_once_and_tries_every_step() {
        let lab = Lab::new("script");
        let places = lab.places();
        std::fs::write(places.script(), revert_script_content("ssh", &places, &undo(&lab))).unwrap();
        assert!(lab.sh(&units_script(&places)), "{}", units_script(&places));
        assert!(Path::new(&places.unit_files()[1]).exists() && !Path::new(&places.armed()).exists(), "not before the timer runs");
        assert!(lab.sh(&arm_script(&places)), "{}", arm_script(&places));
        assert!(Path::new(&places.armed()).exists());

        // reload fails: the check still runs, the failure is reported, nothing is left armed
        let out = Command::new("sh").arg(places.script()).output().unwrap();
        assert!(!out.status.success());
        let said = String::from_utf8_lossy(&out.stderr).to_string();
        assert!(said.contains("sq: the previous files are back, but the service could not be reloaded"), "{}", said);
        assert_eq!(std::fs::read_to_string(lab.path("log")).unwrap(), "files\nreload\ncheck\n");
        assert!(!Path::new(&places.armed()).exists() && !Path::new(&places.unit_files()[0]).exists());

        // decided already: the timer does nothing, `force` undoes it again
        assert!(lab.sh(&format!("sh {}", places.script())));
        assert_eq!(std::fs::read_to_string(lab.path("log")).unwrap().lines().count(), 3);
        assert!(!lab.sh(&format!("sh {} force", places.script())));
        assert_eq!(std::fs::read_to_string(lab.path("log")).unwrap().lines().count(), 6);
    }

    #[test]
    fn test_a_revert_that_failed_is_tried_again() {
        let lab = Lab::new("again");
        let places = lab.places();
        std::fs::write(places.script(), revert_script_content("ssh", &places, &undo(&lab))).unwrap();
        assert!(lab.sh(&units_script(&places)) && lab.sh(&arm_script(&places)));
        // the disk is full when the timer fires: the change stays, and so does everything that takes it back
        std::fs::write(lab.path("full"), "").unwrap();
        let out = Command::new("sh").arg(places.script()).output().unwrap();
        assert!(String::from_utf8_lossy(&out.stderr).contains("sq: the previous files could not be put back"), "{:?}", out);
        assert!(!Path::new(&format!("{}/result", places.dir)).exists() && !Path::new(&places.decided()).exists());
        assert!(Path::new(&places.armed()).exists() && Path::new(&places.unit_files()[0]).exists());
        std::fs::remove_file(lab.path("full")).unwrap();
        assert!(lab.sh(&format!("sh {}", places.boot_script())));
        assert!(std::fs::read_to_string(format!("{}/result", places.dir)).unwrap().starts_with("boot "));
        assert!(!Path::new(&places.armed()).exists());
    }

    #[test]
    fn test_a_revert_is_not_interrupted() {
        let lab = Lab::new("signal");
        let places = lab.places();
        let slow = Undo { activate: "kill -INT $$; kill -HUP $$; kill -TERM $$; sleep 0.1".into(), ..undo(&lab) };
        std::fs::write(places.script(), revert_script_content("ssh", &places, &slow)).unwrap();
        assert!(lab.sh(&units_script(&places)) && lab.sh(&arm_script(&places)));
        assert!(lab.sh(&format!("sh {} force", places.script())), "Ctrl-C, a closed terminal and a kill don't end it half-way");
        assert!(Path::new(&format!("{}/result", places.dir)).exists());
    }

    #[test]
    fn test_keep_by_hand() {
        let keep = keep_command("ssh", "sq-revert-ssh-42.timer");
        for part in [
            "mkdir -p /var/lib/sq/revert/ssh/decided; rm -f /var/lib/sq/revert/ssh/armed ",
            " /etc/systemd/system/sq-revert-boot.service /var/lib/sq/revert/boot.sh; systemctl stop sq-revert-ssh-42.timer'",
        ] {
            assert!(keep.contains(part), "{} not in {}", part, keep);
        }
    }

    #[test]
    fn test_boot_reverts_only_armed_changes() {
        let lab = Lab::new("boot");
        let places = lab.places();
        std::fs::write(places.script(), revert_script_content("ssh", &places, &undo(&lab))).unwrap();
        // what an older sq left behind: a script without a decision and without the mark
        std::fs::create_dir_all(lab.path("revert/firewall")).unwrap();
        std::fs::write(lab.path("revert/firewall/revert.sh"), format!("echo old >> {}\n", lab.path("log"))).unwrap();
        assert!(lab.sh(&units_script(&places)) && lab.sh(&arm_script(&places)));
        assert!(lab.sh(&format!("sh {}", places.boot_script())));
        assert_eq!(std::fs::read_to_string(lab.path("log")).unwrap(), "files\nreread\n", "no reload, and only the armed change");
        assert!(Path::new(&places.decided()).exists());
        assert!(!Path::new(&places.boot_script()).exists() && !Path::new(&places.unit_files()[0]).exists());
        let result = std::fs::read_to_string(format!("{}/result", places.dir)).unwrap();
        assert!(matches!(parse_leftover(&result), Some(Leftover::UndoneAtBoot(t)) if t > 1_700_000_000), "{}", result);
    }

    #[test]
    fn test_boot_unit_runs_before_the_services() {
        let unit = boot_unit_content(&Places::of("ssh"));
        assert!(unit.contains("ExecStart=/bin/sh /var/lib/sq/revert/boot.sh\n"), "{}", unit);
        assert!(unit.contains("RequiresMountsFor=/var/lib/sq/revert\n"));
        for before in ["ssh.service", "ssh.socket", "ufw.service"] {
            assert!(unit.lines().any(|l| l.starts_with("Before=") && l.contains(before)), "{} missing", before);
        }
        assert!(!unit.contains('$'), "systemd would expand it");
        assert!(unit.contains("TimeoutStartSec=2min\n"), "ssh waits for it");
    }

    #[test]
    fn test_parse_pending_units() {
        let out = "sq-revert-ssh-4242.timer loaded active waiting sq-revert-ssh-4242.timer\n\
                   sq-revert-boot.service loaded active exited sq: undo\n\
                   sq-revert-firewall-1.service loaded failed failed x\n";
        assert_eq!(parse_pending_units(out), vec![("sq-revert-ssh-4242.timer".to_string(), "waiting".to_string())]);
        assert!(parse_pending_units("").is_empty());
        assert_eq!(unit_topic("sq-revert-ssh-4242.timer"), "ssh");
    }

    #[test]
    fn test_login_proof() {
        let line = "Accepted publickey for andy from 203.0.113.7 port 50022 ssh2: ED25519 SHA256:abc";
        let login = parse_accepted(line).unwrap();
        assert_eq!(
            (login.user.as_str(), login.from.as_str(), login.port, login.method.as_str()),
            ("andy", "203.0.113.7", 50022, "publickey")
        );
        assert_eq!(parse_accepted("Accepted password for andy from 2001:db8::1 port 1 ssh2").unwrap().from, "2001:db8::1");
        assert_eq!(parse_accepted("Failed password for andy from 203.0.113.7 port 50022 ssh2"), None);
        assert_eq!(parse_accepted("Connection closed by 1.2.3.4 port 5"), None);

        assert_eq!(judge_logins(None, "andy"), Proof::Unknown);
        assert!(matches!(judge_logins(Some(vec![login.clone()]), "andy"), Proof::Seen(_)));
        assert_eq!(
            judge_logins(Some(vec![login]), "root"),
            Proof::Missing(vec!["andy".to_string()]),
            "a login of somebody else proves nothing"
        );
        assert_eq!(judge_logins(Some(Vec::new()), "andy"), Proof::Missing(Vec::new()));
    }

    #[test]
    fn test_leftovers() {
        assert_eq!(parse_leftover("open 1700000000\n"), Some(Leftover::NeverConfirmed(1_700_000_000)));
        assert_eq!(parse_leftover("boot 1700000000"), Some(Leftover::UndoneAtBoot(1_700_000_000)));
        assert_eq!(parse_leftover("force 1700000000"), None, "sq reverted it itself: nothing to tell");
        assert_eq!(parse_leftover(""), None);
    }
}

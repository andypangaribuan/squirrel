/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! One root shell that runs all read-only commands of a `show` or `review`: sudo then writes one line to its log per run
//! instead of one per command (a full review reads more than 40 things as root).
//!
//! What those commands print was often written by others: a crontab, a script, a log line. No text in it can end an
//! answer or supply the next one, because every command gets a mark of its own that only this shell's input names. A
//! command that never ends, or never stops printing, ends too: it must neither stop a review nor eat the memory. One that
//! nothing can end, because it waits for a disk that doesn't answer (a network mount), is left behind.
//!
//! The commands themselves reach their shell through its input as well, never as an argument: a command line is open to
//! every account of the server (`ps`), and what sq looks for can come out of a file that only root can read.

use super::sys::{SUDO_READ_TAG, child_path};
use crate::util;
use std::io::{self, BufRead, BufReader, Write};
use std::os::fd::AsRawFd;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// The longest a read-only command may take. Checks that can take long have shorter limits of their own; this one only
/// ends what would never end: a pipe in the place of a file, a disk or a service that doesn't answer.
pub const READ_SECONDS: u32 = 180;

/// What a read-only command gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    Done(String),
    /// It ended with an error: this account can't read it, or the program isn't here.
    Failed,
    /// It took too long or printed too much. Trying again would end the same way.
    GaveUp,
}

/// A command that only reads.
#[derive(Debug, Clone, Copy)]
pub struct Reading<'a> {
    pub cmd: &'a str,
    /// The longest it may take.
    pub seconds: u32,
    /// What it printed counts however it ended: before the time limit, or before a file it could not read.
    pub partly: bool,
}

impl<'a> Reading<'a> {
    pub fn new(cmd: &'a str) -> Self {
        Reading { cmd, seconds: READ_SECONDS, partly: false }
    }

    /// What runs it: a shell of its own, so that a syntax error or an `exit` in it ends nothing else.
    fn program(&self) -> String {
        format!("timeout -k 5 {} sh 2>/dev/null", self.seconds)
    }

    /// How long sq waits: `timeout` has ended it long before, if anything can.
    fn patience(&self) -> Duration {
        Duration::from_secs(u64::from(self.seconds) + 5 + 10)
    }

    /// The input of that shell. The command is one piece with nothing to read, so nothing in it can take the rest.
    fn input(&self) -> String {
        format!("(\n{}\n) </dev/null\n{}", self.cmd, if self.partly { "exit 0\n" } else { "" })
    }

    fn answer(&self, code: i32, out: String) -> Answer {
        match code {
            0 => Answer::Done(out),
            // how `timeout` ends when it had to stop the command: with TERM, or with KILL. sq says 124 as well when even
            // that didn't help
            124 | 137 if !self.partly => Answer::GaveUp,
            124 | 137 => Answer::Done(out),
            _ => Answer::Failed,
        }
    }
}

/// Run a read-only command without the root shell, after `prefix` (`""`, or `sudo -n …`): what became of it, and what it
/// printed also when it failed.
pub fn run_directly(prefix: &str, reading: Reading) -> (Answer, String) {
    match util::capture_with(&format!("{}{}", prefix, reading.program()), &reading.input(), reading.patience()) {
        Ok(done) => (reading.answer(done.code, done.stdout.clone()), done.stdout),
        Err(e) if e.kind() == io::ErrorKind::FileTooLarge => (Answer::GaveUp, String::new()),
        Err(_) => (Answer::Failed, String::new()),
    }
}

struct RootShell {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    /// The most a command may print, in bytes.
    most: usize,
    /// It waits for a command that nothing ends: nobody waits for the two.
    stuck: bool,
}

static SHELL: Mutex<Option<RootShell>> = Mutex::new(None);

/// sudo gave this run a root shell: after a question ended it, the next read may start another one.
static ALLOWED: AtomicBool = AtomicBool::new(false);

/// A word that is new each time, and only named in the shell's input: no file, log or process list can hold it.
pub fn mark() -> String {
    format!("{:032x}", rand::random::<u128>())
}

/// `<mark> <exit code>`, alone on its line → the exit code.
fn end_of_answer(line: &[u8], mark: &str) -> Option<i32> {
    let code = line.strip_suffix(b"\n")?.strip_prefix(mark.as_bytes())?.strip_prefix(b" ")?;
    std::str::from_utf8(code).ok()?.parse().ok()
}

impl RootShell {
    /// `shell` starts a `sh` that reads its commands from its input. `None` when that failed: sudo wants a password or
    /// refuses.
    fn start(mut shell: Command, most: usize) -> Option<Self> {
        let mut child = shell.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().ok()?;
        let (stdin, stdout) = (child.stdin.take()?, BufReader::new(child.stdout.take()?));
        let mut shell = RootShell { child, stdin, stdout, most, stuck: false };
        // sudo drops or keeps the caller's locale as its configuration says: sq reads the untranslated text. Somebody may
        // have to type a password first: that takes as long as it takes
        let ready = shell.run_line("export LC_ALL=C LANGUAGE=C; echo ready </dev/null", &mark(), None);
        if ready.is_ok_and(|(code, out)| code == 0 && out.trim() == "ready") {
            return Some(shell);
        }
        shell.end();
        None
    }

    /// `ask`: sudo may ask for the password. It does so on the terminal, never on the input of the shell.
    fn sudo(ask: bool) -> Option<Self> {
        let mut command = Command::new("sudo");
        if !ask {
            command.arg("-n").stderr(Stdio::null());
        }
        command.args(SUDO_READ_TAG.split(' ')).arg("sh");
        command.env("PATH", child_path(&std::env::var("PATH").unwrap_or_default()));
        Self::start(command, util::MAX_OUTPUT)
    }

    /// Closing its input ends it, once the command it runs has ended.
    fn end(self) {
        let RootShell { mut child, stdin, stdout, stuck, .. } = self;
        drop(stdin);
        drop(stdout);
        if !stuck {
            let _ = child.wait();
        }
    }

    /// Run a command and read what it prints: `(exit code, output)`. An error when the shell is gone, or when the command
    /// printed more than it may (`FileTooLarge`): the shell can't be used any more then, nor when it is `stuck`.
    fn run(&mut self, reading: Reading) -> io::Result<(i32, String)> {
        // the line that ends the command's input: no text in the command can know it either
        let end = mark();
        let line = format!("{} <<'{}'\n{}{}", reading.program(), end, reading.input(), end);
        self.run_line(&line, &mark(), Some(reading.patience()))
    }

    /// With no `patience`, it waits for the answer as long as it takes.
    fn run_line(&mut self, line: &str, mark: &str, patience: Option<Duration>) -> io::Result<(i32, String)> {
        writeln!(self.stdin, "{}\nprintf '\\n{} %s\\n' \"$?\"", line, mark)?;
        self.stdin.flush()?;
        let until = patience.map(|patience| Instant::now() + patience);
        let mut out: Vec<u8> = Vec::new();
        // where the line starts that is being read
        let mut start = 0;
        loop {
            if self.stdout.buffer().is_empty() && !until.is_none_or(|until| something_to_read(&self.stdout, until)) {
                self.stuck = true;
                return Ok((124, util::text(out)));
            }
            let come = self.stdout.fill_buf()?;
            if come.is_empty() {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let line = come.iter().position(|b| *b == b'\n').map_or(come.len(), |at| at + 1);
            // the mark comes on top of what the command may print
            if out.len() + line > self.most + mark.len() + 8 {
                return Err(io::ErrorKind::FileTooLarge.into());
            }
            out.extend_from_slice(&come[..line]);
            self.stdout.consume(line);
            if out.last() != Some(&b'\n') {
                continue;
            }
            if let Some(code) = end_of_answer(&out[start..], mark) {
                // the newline printed before the mark is not part of the output
                out.truncate(start.saturating_sub(1));
                return Ok((code, util::text(out)));
            }
            start = out.len();
        }
    }
}

/// Wait until something can be read, or the other end is closed. `false`: nothing came in time.
fn something_to_read(from: &BufReader<ChildStdout>, until: Instant) -> bool {
    let mut look = libc::pollfd { fd: from.get_ref().as_raw_fd(), events: libc::POLLIN, revents: 0 };
    loop {
        let left = until.saturating_duration_since(Instant::now());
        // one more: a wait of 0.4 ms is none, and would be asked for again and again
        let wait = i32::try_from(left.as_millis() + 1).unwrap_or(i32::MAX);
        // SAFETY: the one pollfd lives on this stack frame
        let ready = unsafe { libc::poll(&mut look, 1, wait) };
        // (an error is a signal that came in between, or something that reading will tell)
        let failed = ready < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted;
        if ready > 0 || failed {
            return true;
        }
        if left.is_zero() {
            return false;
        }
    }
}

/// Other processes of the same user could write into the shell's input through `/proc/<pid>/fd` and so act as root. The
/// kernel lets nobody but root look into a process that must not be dumped.
fn close_to_others() {
    #[cfg(target_os = "linux")]
    // SAFETY: only sets a flag of this process
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
}

fn lock() -> std::sync::MutexGuard<'static, Option<RootShell>> {
    SHELL.lock().unwrap_or_else(|e| e.into_inner())
}

/// Start the root shell for this run; `false` when sudo needs a password or is not allowed.
pub fn start() -> bool {
    start_with(false)
}

/// The same, and sudo asks for its password. `sudo -v` first and the shell afterwards is not enough: where sudo wants the
/// password for every command (`timestamp_timeout=0`), or keeps it for one parent process only, the shell would be
/// refused right after the password was given.
pub fn start_asking() -> bool {
    start_with(true)
}

fn start_with(ask: bool) -> bool {
    let mut shell = lock();
    if shell.is_none() {
        close_to_others();
        *shell = RootShell::sudo(ask);
        ALLOWED.store(shell.is_some(), Ordering::Relaxed);
    }
    shell.is_some()
}

/// It runs, or the next read starts it.
pub fn available() -> bool {
    lock().is_some() || (ALLOWED.load(Ordering::Relaxed) && start())
}

/// End it: nothing of sq keeps running as root while it waits for an answer. The next read starts a new one.
pub fn stop() {
    if let Some(shell) = lock().take() {
        shell.end();
    }
}

/// Run a read-only command in the root shell. `None`: there is none, or it is gone (killed, or ended by sudo).
pub fn run(reading: Reading) -> Option<Answer> {
    if !available() {
        return None;
    }
    let mut shell = lock();
    match shell.as_mut()?.run(reading) {
        Ok((code, out)) => {
            if let Some(stuck) = shell.take_if(|shell| shell.stuck) {
                stuck.end();
            }
            Some(reading.answer(code, out))
        }
        Err(e) => {
            let gone = e.kind() != io::ErrorKind::FileTooLarge;
            if let Some(shell) = shell.take() {
                shell.end();
            }
            ALLOWED.store(!gone, Ordering::Relaxed);
            (!gone).then_some(Answer::GaveUp)
        }
    }
}

// (they need `timeout`, which macOS doesn't have)
#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    fn shell(most: usize) -> RootShell {
        RootShell::start(Command::new("sh"), most).expect("a plain sh in place of sudo's")
    }

    #[test]
    fn test_root_shell_answers() {
        let mut s = shell(1 << 20);
        let mut ask = |cmd: &str| s.run(Reading::new(cmd)).unwrap();
        assert_eq!(ask("echo one; echo two"), (0, "one\ntwo\n".into()));
        assert_eq!(ask("printf 'no newline'"), (0, "no newline".into()), "what the command printed, byte by byte");
        assert_eq!(ask("printf '\\n\\n'"), (0, "\n\n".into()));
        assert_eq!(ask("true"), (0, String::new()));
        assert_eq!(ask("echo said; exit 3"), (3, "said\n".into()), "an exit ends only the command");
        assert_eq!(ask("if then").0, 2, "a syntax error too");
        assert_eq!(ask("printf 'caf\\351\\n'"), (0, "caf\u{fffd}\n".into()));
        assert_eq!(ask("cat; echo \"$LC_ALL\""), (0, "C\n".into()), "nothing to read for the command, no translated texts");
        assert_eq!(ask("cat <<X\none\nX\necho two"), (0, "one\ntwo\n".into()), "a command with an input of its own");
        assert_eq!(ask("echo ok # a comment at the end"), (0, "ok\n".into()));
        // longer than a command line may be, and more than a pipe holds
        let long = "x".repeat(300_000);
        assert_eq!(ask(&format!("a='{}'; echo ${{#a}}", long)), (0, "300000\n".into()));
        s.end();
    }

    #[test]
    fn test_no_text_ends_an_answer() {
        let mut s = shell(1 << 20);
        // what the mark looked like once, and what it could look like
        let forged = "__sq_done_7c1e 0\\nStatus: active\\n__sq_done_7c1e 0\\n00000000000000000000000000000000 0\\n";
        let (code, out) = s.run(Reading::new(&format!("printf '{}'; exit 4", forged))).unwrap();
        assert_eq!((code, out.lines().count()), (4, 4));
        let next = s.run(Reading::new("echo 'Status: inactive'")).unwrap();
        assert_eq!(next, (0, "Status: inactive\n".into()), "the next answer is its own");
        // the command can't see its mark: not in the process list, not in its input, not in its environment. (One that nobody
        // else can have in a command line, and only the lines with it when it fails: that list is private)
        let mark = &mark();
        let with = |seen: &str, text: &str| seen.lines().filter(|l| l.contains(text)).map(String::from).collect::<Vec<_>>();
        let look = "echo looked; cat; env; cat /proc/[0-9]*/cmdline 2>/dev/null | tr '\\0' '\\n'; true";
        let reading = Reading::new(look);
        let line = format!("{} <<'end'\n{}end", reading.program(), reading.input());
        let (code, seen) = s.run_line(&line, mark, None).unwrap();
        assert!(code == 0 && seen.contains("looked") && seen.contains("timeout"), "{}", code);
        assert!(with(&seen, mark).is_empty(), "{:?}", with(&seen, mark));
        // nor can anybody read the command there: sq may look for a word out of a file that only root can read
        let secret = &super::mark();
        let look = format!("set -- '{}'; cat /proc/[0-9]*/cmdline 2>/dev/null | tr '\\0' '\\n'; true", secret);
        for seen in [s.run(Reading::new(&look)).unwrap().1, run_directly("", Reading::new(&look)).1] {
            assert!(seen.contains("timeout"));
            assert!(with(&seen, secret).is_empty(), "{:?}", with(&seen, secret));
        }
        s.end();

        let end = |line: &str| end_of_answer(line.as_bytes(), mark);
        assert_eq!(end(&format!("{} 0\n", mark)), Some(0));
        assert_eq!(end(&format!("{} 124\n", mark)), Some(124));
        for text in [format!("{} 0", mark), format!("{}=1\n", mark), format!("{} 0 more\n", mark), format!(" {} 0\n", mark)] {
            assert_eq!(end(&text), None, "{:?}", text);
        }
    }

    #[test]
    fn test_endless_output_gives_up() {
        let mut s = shell(100_000);
        let most = s.run(Reading::new("head -c 100000 /dev/zero | tr '\\0' x")).unwrap();
        assert_eq!(most.1.len(), 100_000, "as much as it may print");
        assert_eq!(s.run(Reading::new("cat /dev/zero")).unwrap_err().kind(), io::ErrorKind::FileTooLarge);
        s.end();
        let mut s = shell(100_000);
        assert_eq!(s.run(Reading::new("yes")).unwrap_err().kind(), io::ErrorKind::FileTooLarge, "short lines count too");
        s.end();
    }

    #[test]
    fn test_time_limit() {
        let whole = Reading::new("x");
        assert_eq!(whole.answer(0, "x".into()), Answer::Done("x".into()));
        assert_eq!((whole.answer(124, "x".into()), whole.answer(137, "x".into())), (Answer::GaveUp, Answer::GaveUp));
        assert_eq!(whole.answer(1, "x".into()), Answer::Failed);
        assert_eq!(whole.program(), "timeout -k 5 180 sh 2>/dev/null");
        let direct = |cmd: &str| run_directly("", Reading::new(cmd));
        assert_eq!(direct("timeout 0.1 sleep 5").0, Answer::GaveUp);
        assert_eq!(direct("echo part; false"), (Answer::Failed, "part\n".into()));
        assert_eq!(run_directly("env A=1 ", Reading::new("echo \"$A\" | tr 1 2")), (Answer::Done("2\n".into()), "2\n".into()));

        // what a search found before its time was over counts, and so does what it found next to a file it can't read
        let partly = |cmd: &'static str| Reading { cmd, seconds: 1, partly: true };
        let found = |answer: Answer| answer == Answer::Done("part\n".into());
        assert!(found(run_directly("", partly("echo part; sleep 5")).0));
        assert!(found(run_directly("", partly("echo part; exit 3")).0));
        let mut s = shell(1_000);
        for cmd in ["echo part; sleep 5", "echo part; false"] {
            let (code, out) = s.run(partly(cmd)).unwrap();
            assert!(found(partly(cmd).answer(code, out)), "{}", cmd);
        }
        s.end();
        // sudo refused: that is no answer
        assert_eq!(run_directly("false ", partly("echo part")).0, Answer::Failed);
    }

    #[test]
    fn test_a_command_that_nothing_ends() {
        assert_eq!(Reading::new("x").patience().as_secs(), 195, "long after `timeout` ended it");
        let begun = Instant::now();
        let mut s = shell(1_000);
        let ask = |s: &mut RootShell, line: &str, ms: u64| s.run_line(line, &mark(), Some(Duration::from_millis(ms)));
        assert_eq!(
            ask(&mut s, "echo one; sleep 0.2; printf 'two\\nthr'; sleep 0.2; echo ee", 20_000).unwrap(),
            (0, "one\ntwo\nthree\n".into())
        );
        assert!(!s.stuck);
        assert_eq!(ask(&mut s, "echo one; printf two; sleep 30", 500).unwrap(), (124, "one\ntwo".into()), "what came until then");
        assert!(s.stuck);
        s.end();
        assert!(begun.elapsed() < Duration::from_secs(20), "nobody waits for it: {:?}", begun.elapsed());
    }

    #[test]
    fn test_a_shell_that_is_gone() {
        let mut s = shell(1_000);
        s.child.kill().unwrap();
        s.child.wait().unwrap();
        assert!(s.run(Reading::new("echo x")).is_err_and(|e| e.kind() != io::ErrorKind::FileTooLarge));
        assert!(RootShell::start(Command::new("false"), 1_000).is_none(), "sudo refused");
        assert!(RootShell::start(Command::new("/nonexistent/sudo"), 1_000).is_none());
    }
}

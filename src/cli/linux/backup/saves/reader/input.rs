/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! What shells and programs get to read: the text behind `<<EOF`, what another command prints, a file. The shell around a
//! text has put in its variables before another one gets it. And a shell that reads its commands there shares them with
//! the programs it starts: one that reads on takes the rest of them away.

use super::super::super::super::jobs::base;
use super::super::super::super::shell::{Command, DOLLAR, Language, OUTPUT, Part, as_given, is_redirection};
use super::super::ways::BAD;
use super::super::{At, ELSEWHERE, is_one_of, letters, tool_of};
use super::{Dialect, OF_SHELL, PACKERS, Reader, TALKERS, enclosed, name_len};

/// Stands around the name of a variable that the shell around a text has put a value in for: `bash -c "exit $?"`. Nobody
/// has this character on the keyboard.
pub const FILLED_IN: char = '\u{e002}';

/// A shell that reads its commands from its input: `bash <<EOF`.
#[derive(Debug, Clone, Copy)]
pub(super) struct Shared {
    /// So deep in others are its own commands.
    pub depth: usize,
    /// A program that it has started may have read on there.
    pub read: bool,
}

/// A text the way another shell gets it, or `eval`, or a trap. In double quotes and behind `<<EOF`, the shell around it has
/// put in the values of its variables by then: the ones that sq does not know are marked. What stands in single quotes is
/// still to come.
pub(super) fn handed_on(text: &str) -> String {
    let mut rest = as_given(text);
    let mut out = String::with_capacity(rest.len());
    while let Some(at) = rest.find(['$', DOLLAR]) {
        let quoted = rest[at..].starts_with(DOLLAR);
        out.push_str(&rest[..at]);
        out.push('$');
        rest = &rest[at + if quoted { DOLLAR.len_utf8() } else { 1 }..];
        if quoted {
            continue;
        }
        if let Some((name, len)) = variable_at(rest) {
            out.push(FILLED_IN);
            out.push_str(name.trim_start_matches('$'));
            out.push(FILLED_IN);
            rest = &rest[len..];
        } else if rest.starts_with(['{', '(']) {
            // no shell gets past brackets without an end
            break;
        }
    }
    out + rest
}

/// What stands behind a `$`: the name of a variable, or none for a command or a sum in brackets, and how long all of it is.
fn variable_at(text: &str) -> Option<(&str, usize)> {
    let name = |text: &str| if text.starts_with(|c: char| c.is_ascii_digit() || "?#@*!$-".contains(c)) { 1 } else { name_len(text) };
    if text.starts_with('{') {
        let (inner, len) = enclosed(text, ['{', '}'])?;
        let inner = inner.trim_start_matches(['#', '!']);
        return Some((&inner[..name(inner)], len));
    }
    if text.starts_with('(') {
        return enclosed(text, ['(', ')']).map(|(_, len)| ("", len));
    }
    Some(name(text)).filter(|len| *len > 0).map(|len| (&text[..len], len))
}

/// Where a redirection takes the input from: `list` of `<list` and `0<list`, `<EOF` of `<<EOF`. `None`: it does not.
fn input_from(word: &str) -> Option<&str> {
    word.strip_prefix('0').unwrap_or(word).strip_prefix('<')
}

/// Can one of these redirections fail? `> /srv/x` does when the folder is not there; `2>&1` and `> /dev/null` don't.
pub(super) fn opens_file(words: &[String]) -> bool {
    const ALWAYS_THERE: &str = "/dev/null /dev/stdin /dev/stdout /dev/stderr";
    let fails = |word: &String| {
        let from = &word[word.find(['<', '>', '&']).unwrap_or(0)..];
        let file = from.trim_start_matches(['<', '>', '&', '|']);
        let how = &from[..from.len() - file.len()];
        // (`>&3`: nobody may have opened that)
        let is_open = how.ends_with('&') && matches!(file, "-" | "0" | "1" | "2" | "1-" | "2-");
        !(how.starts_with("<<") || is_open || is_one_of(ALWAYS_THERE, file) || file == OUTPUT)
    };
    words.iter().filter(|w| is_redirection(w)).any(fails)
}

/// `sudo -s`, `sudo -u postgres -i`: a shell that runs what it gets to read.
fn opens_shell(cmd: &Command) -> bool {
    cmd.program().is_some_and(|(name, args)| name == "bash" && args == ["-s"])
}

/// Does what stands behind these words get the input of the command? `docker exec` keeps it for itself without `-i`.
pub(super) fn hands_on_input(front: &[&str]) -> bool {
    // the options of these are for a program in the container: `docker exec db env -i sh`
    const INSIDE: &str = "env sudo nice ionice timeout stdbuf setsid nohup chroot su runuser gosu su-exec";
    let Some(at) = front.iter().position(|w| is_one_of("docker podman nerdctl kubectl k3s", base(w))) else {
        return true;
    };
    // the letters before one that takes a value: `-iu postgres`
    let has_letter = |w: &str| w.split(|c: char| !"itdPT".contains(c)).next().is_some_and(|letters| letters.contains('i'));
    let asks = |w: &&str| {
        matches!(*w, "compose" | "--interactive" | "--interactive=true" | "--stdin" | "--stdin=true" | "-i=true")
            || w.strip_prefix('-').is_some_and(has_letter)
    };
    front[at + 1..].iter().take_while(|w| !is_one_of(INSIDE, base(w))).any(asks)
}

/// The place of the host among the arguments of `ssh`: the first word that is no option.
pub(super) fn ssh_host(args: &[&str]) -> Option<usize> {
    const WITH_VALUE: &str = "-b -c -D -E -e -F -I -i -J -L -l -m -O -o -p -Q -R -S -W -w";
    (0..args.len()).find(|at| !args[*at].starts_with('-') && !(*at > 0 && is_one_of(WITH_VALUE, args[*at - 1])))
}

/// `ssh -f db1 a`, `ssh -nT db1 a`: is one of these letters among its own options?
pub(super) fn ssh_has(args: &[&str], wanted: &str) -> bool {
    letters("ssh", &args[..ssh_host(args).unwrap_or(args.len())]).iter().any(|(letter, _)| wanted.contains(*letter))
}

/// Does this program read what the shell around it gets to read? `None`: sq does not know it.
fn reads_on(name: &str, args: &[&str]) -> Option<bool> {
    const ALWAYS: &str = "tee xargs parallel mail mailx mutt sendmail msmtp at batch sftp telnet nc ncat netcat tr select read \
        mapfile readarray docker-compose lxc-attach machinectl";
    // … these only when no file is named, and when nothing but a pattern is
    const WITHOUT_FILE: &str = "cat tac nl rev wc sort uniq head tail cut paste fold base64 base32 xxd od hexdump pv iconv zcat bzcat \
        xzcat zstdcat md5sum sha1sum sha224sum sha256sum sha384sum sha512sum b2sum cksum";
    const WITH_PATTERN: &str = "grep egrep fgrep zgrep sed awk gawk mawk jq yq";
    const NEVER: &str = "cp rsync scp tar zip unzip find du df sync aws s3cmd s5cmd mc gsutil gcloud az b2 chgrp setfacl mktemp \
        basename dirname readlink realpath hostname uname whoami id seq false pg_isready pg_ctlcluster createdb dropdb vacuumdb \
        reindexdb journalctl supervisorctl mount umount mountpoint lvcreate lvremove fsfreeze zfs btrfs free uptime tput clear \
        mysqladmin mariadb-admin mysqlcheck exec flock";
    let short = |wanted: &str| args.iter().any(|a| a.starts_with('-') && !a.starts_with("--") && a.contains(|c| wanted.contains(c)));
    let long = |names: &str| args.iter().any(|a| is_one_of(names, a.split('=').next().unwrap_or(a)));
    let has_value = |at: usize| matches!(name, "head" | "tail" | "cut" | "sort" | "fold") && is_one_of("-n -c -d -f -k -t -w", args[at]);
    let named = (0..args.len()).filter(|at| !args[*at].starts_with('-') && !(*at > 0 && has_value(*at - 1))).count();
    let runs = || args.iter().any(|a| matches!(*a, "exec" | "run"));
    Some(match name {
        "ssh" => !ssh_has(args, "nf"),
        "docker" | "podman" | "nerdctl" | "kubectl" | "k3s" => runs() && hands_on_input(&[&[name], args].concat()),
        "lxc" | "incus" => runs(),
        "su" | "runuser" | "sg" => !(short("c") || long("--command")),
        "psql" => !(short("cfl") || long("--command --file --list")),
        "mysql" | "mariadb" => !(short("e") || long("--execute")),
        "mongosh" | "mongo" => !(long("--eval") || args.iter().any(|a| a.ends_with(".js"))),
        "redis-cli" | "valkey-cli" | "keydb-cli" => args.is_empty() || short("xX") || long("--pipe"),
        "sqlite3" => named < 2,
        "dd" => !args.iter().any(|a| a.starts_with("if=")),
        _ if is_one_of(ALWAYS, name) => true,
        _ if is_one_of(WITHOUT_FILE, name) || is_one_of(PACKERS, name) => named == 0,
        _ if is_one_of(WITH_PATTERN, name) => named < 2,
        _ if Language::of(name).is_some_and(|language| language.runs_input(args)) => true,
        _ if [NEVER, OF_SHELL, TALKERS].iter().any(|list| is_one_of(list, name)) || tool_of(name, At::Start).is_some() => false,
        _ => return None,
    })
}

impl Reader<'_> {
    /// What a command gets to read, as far as sq knows it: `<<EOF`, `<<< text`, `< x.sh`. Of several, the last one counts.
    pub(super) fn input(&self, cmd: &Command) -> Option<String> {
        let filled_in = |text: &str| Some(handed_on(&self.expand(text)));
        match cmd.words.iter().rev().find_map(|w| input_from(w)) {
            // it comes through a pipe
            None if cmd.input.is_empty() => None,
            None => filled_in(&cmd.input),
            Some(from) => match from.strip_prefix("<<") {
                Some(text) => filled_in(text),
                None if from.starts_with('<') => filled_in(&cmd.input),
                None => self.known_script(&self.expand(from)).map(|script| script.text.clone()),
            },
        }
    }

    /// `echo 'pg_dumpall > x' | sh`, `cat <<EOF | sudo -u postgres bash`: the second one, with what the first one prints as
    /// its input. And how many words of the shell stand in front of it.
    pub(super) fn with_text(&mut self, from: &Part, to: &Part) -> Option<(Command, usize)> {
        let (Part::One(from, _), Part::One(to, skip)) = (from, to) else {
            return None;
        };
        let is_shell = |w: &String| Language::of(as_given(w)) == Some(Language::Shell) || matches!(base(w), "su" | "runuser");
        if !(to.words.iter().any(is_shell) || opens_shell(to)) {
            return None;
        }
        // `cat <<EOF > x.sh | sh`, `echo a >&2 | sh`: nothing of it gets there. And `< file` behind the shell wins
        let elsewhere = |w: &String| {
            let to = w.strip_prefix('1').unwrap_or(w);
            to.starts_with(['>', '&']) && is_redirection(to) && to != ">&1"
        };
        if from.words.iter().any(elsewhere) || !to.input.is_empty() || to.words.iter().any(|w| input_from(w).is_some()) {
            return None;
        }
        let input = from.prints(Some(self.dialect() == Dialect::Dash))?;
        self.missed |= self.dialect() == Dialect::Either && from.prints(Some(true)).as_ref() != Some(&input);
        (!input.is_empty()).then(|| (Command { input, ..(*to).clone() }, *skip))
    }

    /// Something with redirections of its own, `{ a; } >> log`, `done < list`: it only runs when these files can be opened.
    pub(super) fn redirected(&mut self, words: &[String], run: impl FnOnce(&mut Self)) {
        let without = opens_file(words).then(|| {
            let with = self.ways.clone();
            self.ways.step(BAD, |_| false);
            if !self.quiet {
                self.unanswered(self.shell.on_error.clone());
            }
            (std::mem::replace(&mut self.ways, with), self.shell.clone())
        });
        self.with_input(words.iter().any(|w| input_from(w).is_some()), run);
        if let Some((ways, shell)) = without {
            self.join(ways, &shell);
        }
    }

    /// `own`: it gets something else to read than the shell around it.
    pub(super) fn with_input(&mut self, own: bool, run: impl FnOnce(&mut Self)) {
        let shared = self.shared;
        if own {
            self.shared = None;
        }
        run(self);
        if own {
            self.shared = shared;
        }
    }

    /// Does this command read something of its own?
    pub(super) fn has_input(cmd: &Command) -> bool {
        !cmd.input.is_empty() || cmd.words.iter().any(|w| input_from(w).is_some())
    }

    /// This program runs. `unknown`: sq has not found out what it does.
    pub(super) fn may_read(&mut self, name: &str, args: &[&str], unknown: bool) {
        if let Some(shared) = self.shared.as_mut().filter(|shared| !shared.read) {
            shared.read = reads_on(name, args).unwrap_or(unknown);
        }
    }

    /// Does the program get the input of the shell around it when it runs in another system?
    pub(super) fn is_cut_off(front: &[&str]) -> bool {
        front.iter().any(|w| is_one_of(ELSEWHERE, base(w))) && !hands_on_input(front)
    }
}

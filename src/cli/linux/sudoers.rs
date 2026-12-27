/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Who may become root with sudo: the rules of `/etc/sudoers` and the files it includes, read like sudo reads them
//! (comments at the end of a line, user numbers, aliases of every kind, a run-as list and tags per command).

use super::sys::{self, GroupEntry, PasswdEntry};
use crate::util;
use std::collections::BTreeMap;

/// Commands that hand out a root shell or write root's files when sudo runs them with any argument: a rule for one of
/// them "only" is a rule for everything.
const ROOT_TOOLS: &str = "sh bash dash zsh ksh fish su sudo env visudo vi vim vim.basic vim.tiny nano ed emacs python python3 \
    perl ruby node php lua find awk gawk mawk sed less more man git make docker podman nerdctl ctr nsenter chroot unshare \
    systemctl systemd-run journalctl service crontab tee dd cp mv chown chmod install rsync tar curl wget ssh mount apt \
    apt-get dpkg snap pip pip3 npm passwd useradd usermod";

/// Editors and pagers open a shell from inside (`:!sh`), whichever file they were started with.
const SHELL_INSIDE: &str = "vi vim vim.basic vim.tiny vim.nox nvim view ed emacs nano joe mcedit less more most man";

/// Words in front of a command that a colon ends: tags (`NOPASSWD:`) and checksums (`sha256:…`). Every other colon starts
/// the next list of hosts.
const COLON_WORDS: &str = "EXEC NOEXEC FOLLOW NOFOLLOW INTERCEPT NOINTERCEPT LOG_INPUT NOLOG_INPUT LOG_OUTPUT NOLOG_OUTPUT MAIL \
    NOMAIL PASSWD NOPASSWD SETENV NOSETENV sha224 sha256 sha384 sha512";

/// Folders whose programs include all of the above.
const PROGRAM_FOLDERS: &[&str] = &["/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/local/bin/", "/usr/local/sbin/", "/snap/bin/"];

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Sudoers {
    /// Users with a rule for every command as root (`ALL=(ALL) ALL`), named directly or through a `User_Alias`.
    pub users: Vec<String>,
    /// Groups with such a rule (`%sudo` → `sudo`, `%#1001` → `#1001`).
    pub groups: Vec<String>,
    /// Users and groups (`%name`) whose rules cover some commands only, or another account than root: they can't
    /// administer the server with sudo.
    pub limited: Vec<String>,
    /// (principal, file) of rules that run anything as root without a password (`NOPASSWD: ALL`).
    pub nopasswd: Vec<(String, String)>,
    /// (principal, file, what) of NOPASSWD rules for some commands only, or as another account than root.
    pub nopasswd_limited: Vec<(String, String, String)>,
    /// (principal, file, command) of NOPASSWD rules for a command that is as good as a root shell.
    pub nopasswd_shell: Vec<(String, String, String)>,
    /// (who, file) of `Defaults !authenticate`: sudo never asks them for a password. `everyone`, or a user / group.
    pub no_auth: Vec<(String, String)>,
    /// The file of a rule for `ALL` users: every account has sudo.
    pub everyone: Option<String>,
    /// `Defaults targetpw`, `rootpw` or `runaspw`: sudo asks for the password of another account than the caller's.
    pub other_password: bool,
}

/// A line without its comment. `#` starts one, except in front of digits (`#1001` is the user with that number, `%#27`
/// a group), inside quotes or after a backslash.
fn strip_comment(line: &str) -> &str {
    let (mut quoted, mut escaped) = (false, false);
    for (i, c) in line.char_indices() {
        match c {
            '\\' if !escaped => {
                escaped = true;
                continue;
            }
            '"' if !escaped => quoted = !quoted,
            '#' if !escaped && !quoted => {
                let rest = line[i + 1..].strip_prefix('-').unwrap_or(&line[i + 1..]);
                if !rest.starts_with(|c: char| c.is_ascii_digit()) {
                    return &line[..i];
                }
            }
            _ => {}
        }
        escaped = false;
    }
    line
}

/// Split at `sep` outside parentheses, quotes and escapes: `(a, b) x, y\,z` at `,` → `(a, b) x`, `y\,z`.
fn split_top(text: &str, sep: char) -> Vec<&str> {
    let (mut depth, mut quoted, mut escaped, mut start) = (0i32, false, false, 0);
    let mut out = Vec::new();
    for (i, c) in text.char_indices() {
        match c {
            '\\' if !escaped => {
                escaped = true;
                continue;
            }
            '"' if !escaped => quoted = !quoted,
            '(' if !escaped && !quoted => depth += 1,
            ')' if !escaped && !quoted => depth -= 1,
            c if c == sep && !escaped && !quoted && depth <= 0 => {
                out.push(&text[start..i]);
                start = i + c.len_utf8();
            }
            _ => {}
        }
        escaped = false;
    }
    out.push(&text[start..]);
    out
}

/// The same at the first `sep` only.
fn split_once_top(text: &str, sep: char) -> Option<(&str, &str)> {
    let first = split_top(text, sep)[0];
    text[first.len()..].strip_prefix(sep).map(|rest| (first, rest))
}

/// The first word, and what follows it. Spaces inside quotes or after a backslash belong to the word.
fn split_word(text: &str) -> (&str, &str) {
    let (mut quoted, mut escaped) = (false, false);
    for (i, c) in text.char_indices() {
        match c {
            '\\' if !escaped => {
                escaped = true;
                continue;
            }
            '"' if !escaped => quoted = !quoted,
            c if c.is_whitespace() && !escaped && !quoted => return (&text[..i], text[i..].trim_start()),
            _ => {}
        }
        escaped = false;
    }
    (text, "")
}

/// The user list at the start of a rule, and what follows it: `andy, %ops ALL` → `andy,%ops` and `ALL` (spaces around the
/// commas are allowed).
fn first_list(text: &str) -> (String, &str) {
    let mut list = String::new();
    let mut rest = text.trim_start();
    while !rest.is_empty() {
        let (word, after) = split_word(rest);
        if !(list.is_empty() || list.ends_with(',') || word.starts_with(',')) {
            break;
        }
        list.push_str(word);
        rest = after;
    }
    (list, rest)
}

/// The definitions of an alias line, or the lists of hosts of a rule, each with its commands: `ALL = NOPASSWD: /bin/a : db =
/// ALL` → `ALL = NOPASSWD: /bin/a` and `db = ALL`.
fn definitions(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut open = false;
    for part in split_top(text, ':') {
        match out.last_mut() {
            Some(last) if open => {
                last.push(':');
                last.push_str(part);
            }
            _ => out.push(part.to_string()),
        }
        // the colon after a tag or a checksum belongs to it, not the one after a command that ends with such a word.
        // `%:name` is a group that only a directory knows
        let last = out.last().map_or("", String::as_str);
        let item = split_once_top(last, '=').and_then(|(_, commands)| split_top(commands, ',').pop()).unwrap_or("");
        let left = Item::of(item).command.trim_end();
        open = last.ends_with('%') || COLON_WORDS.split_whitespace().any(|word| word == left);
    }
    out
}

/// A name as the account has it: `"domain admins"`, `domain\ admins` and `domain\x20admins` are all `domain admins`.
fn bare_name(name: &str) -> String {
    let mut out = String::new();
    let mut rest = name.chars();
    while let Some(c) = rest.next() {
        match c {
            '"' => {}
            '\\' => {
                let code = rest.as_str().strip_prefix('x').and_then(|r| r.get(..2)).and_then(|hex| u8::from_str_radix(hex, 16).ok());
                match code {
                    Some(code) => {
                        out.push(code as char);
                        rest = rest.as_str()[3..].chars();
                    }
                    None => out.extend(rest.next()),
                }
            }
            c => out.push(c),
        }
    }
    out
}

type Aliases = BTreeMap<String, Vec<String>>;

/// The members of a list with every alias replaced by what it stands for. A negated member (`!name`) is left out.
fn expand(list: &str, aliases: &Aliases) -> Vec<String> {
    fn add(item: &str, aliases: &Aliases, depth: usize, out: &mut Vec<String>) {
        let item = item.trim();
        if item.is_empty() || item.starts_with('!') {
            return;
        }
        match aliases.get(item) {
            Some(members) if depth < 8 => members.iter().for_each(|m| add(m, aliases, depth + 1, out)),
            _ if !out.iter().any(|x| x == item) => out.push(item.to_string()),
            _ => {}
        }
    }
    let mut out = Vec::new();
    split_top(list, ',').into_iter().for_each(|item| add(item, aliases, 0, &mut out));
    out
}

/// The accounts and groups (`%name`) of a list, as `/etc/passwd` and `/etc/group` call them.
fn names(list: &str, aliases: &Aliases) -> Vec<String> {
    expand(list, aliases).iter().map(|name| bare_name(name)).collect()
}

/// One command a rule allows.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Allowed {
    /// The servers it is for, as the rule names them.
    hosts: String,
    command: String,
    as_root: bool,
    runas: String,
    /// As any account: `(ALL)`.
    as_anyone: bool,
    /// Without a password.
    free: bool,
}

impl Allowed {
    /// This one comes later and asks for the password of everybody who could do without for `other`: of all that fit, sudo
    /// takes the last one.
    fn overrules(&self, other: &Allowed) -> bool {
        let runas = self.as_anyone || (self.as_root && other.as_root) || self.runas == other.runas;
        !self.free && self.command == "ALL" && runas && (self.hosts == "ALL" || self.hosts == other.hosts)
    }
}

/// A line with a rule: for whom, and what it allows.
struct Rule {
    file: String,
    who: Vec<String>,
    allowed: Vec<Allowed>,
}

/// Whether a run-as list has root in it: the last entry that fits decides, so `ALL, !root` has not.
fn has_root(list: &str, aliases: &Aliases) -> bool {
    fn last<'a>(items: impl Iterator<Item = &'a str>, aliases: &Aliases, depth: usize) -> Option<bool> {
        let mut found = None;
        for item in items {
            let name = item.trim().trim_start_matches(['!', ' ']);
            let negated = item.trim()[..item.trim().len() - name.len()].matches('!').count() % 2 == 1;
            let fits = match aliases.get(name) {
                Some(members) if depth < 8 => last(members.iter().map(String::as_str), aliases, depth + 1),
                _ => matches!(bare_name(name).as_str(), "ALL" | "root" | "#0").then_some(true),
            };
            found = fits.map(|yes| yes != negated).or(found);
        }
        found
    }
    last(split_top(list, ',').into_iter(), aliases, 0) == Some(true)
}

/// One item of a command list: `(root) CWD="/srv/a b" NOPASSWD: /bin/a`.
#[derive(Debug, Default, PartialEq, Eq)]
struct Item<'a> {
    runas: Option<&'a str>,
    /// `NOPASSWD:` or `PASSWD:`.
    free: Option<bool>,
    command: &'a str,
}

impl<'a> Item<'a> {
    fn of(text: &'a str) -> Self {
        let mut item = Item { command: text.trim(), ..Default::default() };
        if let Some((list, after)) = item.command.strip_prefix('(').and_then(|r| r.split_once(')')) {
            item.runas = Some(list);
            item.command = after.trim_start();
        }
        loop {
            // tags (`NOPASSWD:`, `SETENV:`), checksums (`sha256:…`) and options (`TIMEOUT=10m`)
            let end = item.command.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(item.command.len());
            let (word, after) = item.command.split_at(end);
            let after = after.trim_start();
            if word.is_empty() {
                return item;
            }
            if let Some(after) = after.strip_prefix(':') {
                match word {
                    "NOPASSWD" => item.free = Some(true),
                    "PASSWD" => item.free = Some(false),
                    _ => {}
                }
                let after = after.trim_start();
                item.command = if word.starts_with("sha") { split_word(after).1 } else { after };
            } else if let Some(value) = after.strip_prefix('=') {
                item.command = split_word(value.trim_start()).1;
            } else {
                return item;
            }
        }
    }
}

/// `(root) NOPASSWD: /bin/a, PASSWD: /bin/b, (www) ALL` → each command; the run-as list and the tags stay in force for
/// the commands after them.
fn allowed_commands(hosts: &str, spec: &str, runas_aliases: &Aliases, command_aliases: &Aliases) -> Vec<Allowed> {
    let (mut as_root, mut as_anyone, mut runas, mut free) = (true, false, "root".to_string(), false);
    let mut out = Vec::new();
    for item in split_top(spec, ',').into_iter().map(Item::of) {
        if let Some(list) = item.runas {
            let users = split_top(list, ':')[0].trim();
            as_root = has_root(users, runas_aliases);
            as_anyone = users == "ALL";
            runas = users.to_string();
        }
        free = item.free.unwrap_or(free);
        for command in expand(item.command, command_aliases) {
            out.push(Allowed { hosts: hosts.trim().to_string(), command, as_root, runas: runas.clone(), as_anyone, free });
        }
    }
    out
}

/// A command that is as good as a root shell: an editor or pager, one of `ROOT_TOOLS` with arguments of one's choice, or a
/// whole folder of programs.
fn is_root_tool(command: &str) -> bool {
    let mut words = command.split_whitespace();
    let path = words.next().unwrap_or("");
    let args: Vec<&str> = words.collect();
    let Some((_, name)) = path.rsplit_once('/').filter(|_| path.starts_with('/')) else {
        return false;
    };
    // `/usr/bin/` allows every program of the folder, `/usr/bin/*` as well
    if matches!(name, "" | "*") {
        return PROGRAM_FOLDERS.contains(&path.trim_end_matches('*'));
    }
    let is_in = |list: &str| list.split_whitespace().any(|tool| tool == name);
    let verb = args.first().copied().unwrap_or("*");
    // a `*` in the arguments stands for anything, also for spaces and more options. `systemctl restart app*` stays a restart
    let chosen = match name {
        "systemctl" if verb == "edit" => true,
        "systemctl" | "service" | "journalctl" if !matches!(verb, "enable" | "link") => verb.contains('*'),
        _ => args.is_empty() || args.iter().any(|a| a.contains('*')),
    };
    is_in(SHELL_INSIDE) || (chosen && is_in(ROOT_TOOLS))
}

/// Lines without comments, continuations joined: a line ending in a backslash goes on on the next one. A comment ends
/// with its own line, whatever its last character is (a rule could hide behind it otherwise).
fn logical_lines(text: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut open = false;
    for raw in text.lines() {
        let marker = raw.trim_start().starts_with("### FILE ");
        let raw = if marker { raw } else { strip_comment(raw) };
        let (body, more) = match raw.trim_end().strip_suffix('\\') {
            Some(b) if !marker => (b, true),
            _ => (raw, false),
        };
        match lines.last_mut() {
            Some(last) if open && !marker => last.push_str(body),
            _ => lines.push(body.to_string()),
        }
        open = more;
    }
    lines
}

/// The files in the order sudo reads them: what a line includes stands in its place, because of several rules that fit the
/// last one decides. `text` holds each file once, the main one first.
fn in_order(text: &str) -> String {
    type File<'a> = (&'a str, Vec<&'a str>);
    fn add(files: &[File], at: usize, open: &mut Vec<usize>, out: &mut String) {
        let (path, lines) = &files[at];
        let folder = path.rsplit_once('/').map_or("", |(folder, _)| folder);
        let marker = format!("### FILE {}\n", path);
        out.push_str(&marker);
        open.push(at);
        for line in lines {
            out.push_str(line);
            out.push('\n');
            let Some(target) = included(line, folder).map(on_this_host) else { continue };
            let fits = |path: &str| path == target || path.rsplit_once('/').is_some_and(|(folder, _)| folder == target);
            for i in (0..files.len()).filter(|i| fits(files[*i].0)) {
                if !open.contains(&i) {
                    add(files, i, open, out);
                    out.push_str(&marker);
                }
            }
        }
        open.pop();
    }
    let mut files: Vec<File> = Vec::new();
    for line in text.lines() {
        match line.strip_prefix("### FILE ") {
            Some(path) => files.push((path, Vec::new())),
            None => files.last_mut().into_iter().for_each(|(_, lines)| lines.push(line)),
        }
    }
    let mut out = String::new();
    if !files.is_empty() {
        add(&files, 0, &mut Vec::new(), &mut out);
    }
    out
}

/// Parse concatenated sudoers files, each introduced by a `### FILE <path>` marker line.
pub fn parse_sudoers(text: &str) -> Sudoers {
    let mut s = Sudoers::default();
    // (file, line without comment); a rule may use an alias before the line that defines it
    let mut lines: Vec<(String, String)> = Vec::new();
    let mut file = String::new();
    for line in logical_lines(text) {
        let t = line.trim();
        if let Some(path) = t.strip_prefix("### FILE ") {
            file = path.to_string();
            continue;
        }
        if !t.is_empty() && !t.starts_with('@') {
            lines.push((file.clone(), t.to_string()));
        }
    }
    let (mut user_aliases, mut runas_aliases, mut command_aliases) = (Aliases::new(), Aliases::new(), Aliases::new());
    for (_, t) in &lines {
        let Some((kind, defs)) = t.split_once(char::is_whitespace) else { continue };
        let aliases = match kind {
            "User_Alias" => &mut user_aliases,
            "Runas_Alias" => &mut runas_aliases,
            "Cmnd_Alias" | "Cmd_Alias" => &mut command_aliases,
            _ => continue,
        };
        // `User_Alias ADMINS = andy, %ops : DEPLOY = carl`
        for def in definitions(defs) {
            if let Some((name, members)) = def.split_once('=') {
                let members = split_top(members, ',').into_iter().map(|m| m.trim().to_string()).filter(|m| !m.is_empty()).collect();
                aliases.insert(name.trim().to_string(), members);
            }
        }
    }

    let mut rules: Vec<Rule> = Vec::new();
    for (file, t) in &lines {
        if let Some(rest) = t.strip_prefix("Defaults").filter(|r| r.starts_with(|c: char| c.is_whitespace() || ":@>!".contains(c))) {
            // `Defaults !authenticate`, `Defaults:andy !authenticate`: no password, whatever the rules say.
            // (`Defaults@host`, `Defaults>runas`, `Defaults!command` are narrower: left out.)
            let (who, settings) = match rest.strip_prefix(':') {
                Some(rest) => {
                    let (list, settings) = first_list(rest);
                    (names(&list, &user_aliases), settings)
                }
                None if rest.starts_with(char::is_whitespace) => (vec!["everyone".to_string()], rest),
                None => (Vec::new(), ""),
            };
            let is_off = |setting: &&str| setting.trim().strip_prefix('!').is_some_and(|name| name.trim() == "authenticate");
            if split_top(settings, ',').iter().any(is_off) {
                s.no_auth.extend(who.into_iter().map(|w| (w, file.clone())));
            }
            s.other_password |= split_top(settings, ',').iter().any(|x| matches!(x.trim(), "targetpw" | "rootpw" | "runaspw"));
            continue;
        }
        if split_word(t).0.ends_with("_Alias") {
            continue;
        }
        // `User_List Host_List = [(Runas)] [TAG:] Cmnd_List [: Host_List = …]`. For which hosts a part is does not matter
        // here: the names in it can be anything.
        let Some((head, _)) = split_once_top(t, '=') else {
            continue;
        };
        let (who, first_hosts) = first_list(head);
        let mut allowed = Vec::new();
        for (i, part) in definitions(t).iter().enumerate() {
            if let Some((hosts, commands)) = split_once_top(part, '=') {
                allowed.extend(allowed_commands(if i == 0 { first_hosts } else { hosts }, commands, &runas_aliases, &command_aliases));
            }
        }
        rules.push(Rule { file: file.clone(), who: names(&who, &user_aliases), allowed });
    }

    for (i, Rule { file, who, allowed }) in rules.iter().enumerate() {
        let everything = |a: &&Allowed| a.as_root && a.command == "ALL";
        // every command, as root: the rule that makes an administrator (with or without a password)
        let full = allowed.iter().any(|a| everything(&a));
        for p in who.iter().cloned() {
            if !full {
                if !s.limited.contains(&p) {
                    s.limited.push(p.clone());
                }
            } else if p == "ALL" {
                s.everyone.get_or_insert_with(|| file.clone());
            } else if let Some(g) = p.strip_prefix('%') {
                if !s.groups.iter().any(|x| x == g) {
                    s.groups.push(g.to_string());
                }
            } else if !s.users.contains(&p) {
                s.users.push(p.clone());
            }
            let later: Vec<&Allowed> =
                rules[i + 1..].iter().filter(|r| r.who.iter().any(|w| *w == p || w == "ALL")).flat_map(|r| &r.allowed).collect();
            let asks_again = |at: usize| allowed[at + 1..].iter().chain(later.iter().copied()).any(|a| a.overrules(&allowed[at]));
            let free: Vec<&Allowed> = allowed.iter().enumerate().filter(|(at, a)| a.free && !asks_again(*at)).map(|(_, a)| a).collect();
            if free.iter().any(everything) {
                s.nopasswd.push((p, file.clone()));
                continue;
            }
            if let Some(shell) = free.iter().find(|a| a.as_root && is_root_tool(&a.command)) {
                s.nopasswd_shell.push((p.clone(), file.clone(), shell.command.clone()));
            }
            // the commands grouped by the account they run as
            let mut by_account: Vec<(Option<&str>, Vec<&str>)> = Vec::new();
            for a in &free {
                let account = (!a.as_root).then_some(a.runas.as_str());
                match by_account.iter_mut().find(|(who, _)| *who == account) {
                    Some((_, list)) => list.push(&a.command),
                    None => by_account.push((account, vec![&a.command])),
                }
            }
            for (account, commands) in by_account {
                let mut what = commands.join(", ");
                if what.chars().count() > 90 {
                    what = format!("{}…", what.chars().take(90).collect::<String>());
                }
                if let Some(account) = account {
                    what = format!("{} as {}", what, if account.is_empty() { "the same user" } else { account });
                }
                s.nopasswd_limited.push((p.clone(), file.clone(), what));
            }
        }
    }
    // a full rule elsewhere wins: what stays here has limited rules only
    let (users, groups, everyone) = (s.users.clone(), s.groups.clone(), s.everyone.is_some());
    s.limited.retain(|p| match p.strip_prefix('%') {
        Some(g) => !groups.iter().any(|x| x == g),
        None => !everyone && p != "ALL" && !users.contains(p),
    });
    s
}

impl Sudoers {
    /// Rules can name accounts and groups by number (`#1001`, `%#27`): replace those with the names they stand for.
    pub fn with_names(mut self, passwd: &[PasswdEntry], groups: &[GroupEntry]) -> Self {
        let name = |p: &str| -> String {
            if let Some(gid) = p.strip_prefix("%#") {
                return groups.iter().find(|g| g.gid.to_string() == gid).map(|g| format!("%{}", g.name)).unwrap_or_else(|| p.to_string());
            }
            match p.strip_prefix('#') {
                Some(uid) => passwd.iter().find(|e| e.uid.to_string() == uid).map(|e| e.name.clone()).unwrap_or_else(|| p.to_string()),
                None => p.to_string(),
            }
        };
        let replace = |list: &mut Vec<String>, prefix: &str| {
            for p in list.iter_mut() {
                *p = name(&format!("{}{}", prefix, p)).trim_start_matches(prefix).to_string();
            }
            let mut seen: Vec<String> = Vec::new();
            list.retain(|p| {
                if seen.contains(p) {
                    false
                } else {
                    seen.push(p.clone());
                    true
                }
            });
        };
        replace(&mut self.users, "");
        replace(&mut self.groups, "%");
        replace(&mut self.limited, "");
        self.nopasswd.iter_mut().for_each(|x| x.0 = name(&x.0));
        self.nopasswd_limited.iter_mut().for_each(|x| x.0 = name(&x.0));
        self.nopasswd_shell.iter_mut().for_each(|x| x.0 = name(&x.0));
        self.no_auth.iter_mut().for_each(|x| x.0 = name(&x.0));
        self
    }
}

/// The file or folder a line includes: `@includedir /var/google-sudoers.d`, `#include sudoers.local`. A name without a
/// folder is in the one of the file with that line.
fn included(line: &str, folder: &str) -> Option<String> {
    let rest = line.trim().strip_prefix(['@', '#'])?;
    let path = rest.strip_prefix("includedir").or_else(|| rest.strip_prefix("include"))?;
    if !path.starts_with(char::is_whitespace) {
        return None;
    }
    let path = bare_name(split_word(path.trim()).0);
    let path = path.trim_end_matches('/');
    if path.is_empty() {
        return None;
    }
    Some(if path.starts_with('/') { path.to_string() } else { format!("{}/{}", folder, path) })
}

/// `%h` in a path is the server's name.
fn on_this_host(path: String) -> String {
    if !path.contains("%h") {
        return path;
    }
    path.replace("%h", util::exec("uname -n", false, false).1.trim().split('.').next().unwrap_or_default())
}

/// Everything these rules include, each file of `text` after its `### FILE <path>` marker.
pub fn includes(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut folder = "/etc";
    for line in text.lines() {
        if let Some(file) = line.strip_prefix("### FILE ") {
            folder = file.rsplit_once('/').map_or("", |(folder, _)| folder);
        } else if let Some(path) = included(line, folder).filter(|path| !out.contains(path)) {
            out.push(path);
        }
    }
    out
}

/// sudo-rs, the rewrite that Ubuntu uses since 25.10.
pub fn is_sudo_rs() -> bool {
    util::exec("sudo --version 2>/dev/null", false, false).1.starts_with("sudo-rs")
}

/// Where the rules start. sudo-rs takes a file of its own when there is one.
fn main_file() -> &'static str {
    const RS: &str = "/etc/sudoers-rs";
    if std::path::Path::new(RS).exists() && is_sudo_rs() { RS } else { "/etc/sudoers" }
}

/// The sudoers files under these paths (a file, or every file of a directory), each after a `### FILE` marker.
fn read_paths(paths: &[String]) -> Option<String> {
    // sudo ignores files in an include directory whose name contains '.' or ends with '~'
    let script = r#"for p in "$@"; do if [ -d "$p" ]; then for f in "$p"/*; do case "${f##*/}" in *.*|*~) continue;; esac; [ -f "$f" ] && printf '### FILE %s\n' "$f" && cat "$f" && echo; done; elif [ -f "$p" ]; then printf '### FILE %s\n' "$p"; cat "$p"; echo; fi; done; exit 0"#;
    let args = paths.iter().map(|p| util::shell_single_quote(p)).collect::<Vec<_>>().join(" ");
    sys::exec_root_noninteractive(&format!("sh -c {} sh {}", util::shell_single_quote(script), args))
}

/// Every rule in force; `None` when the files can't be read (they need root).
pub fn read_sudoers(passwd: &[PasswdEntry], groups: &[GroupEntry]) -> Option<Sudoers> {
    let mut done = vec![main_file().to_string()];
    let mut fresh = read_paths(&done)?;
    let mut text = fresh.clone();
    // what the rules include: `/etc/sudoers.d` nearly always, sometimes more (Google OS Login keeps its own), which can
    // include something again
    for _ in 0..5 {
        let more: Vec<String> = includes(&fresh).into_iter().map(on_this_host).filter(|path| !done.contains(path)).collect();
        if more.is_empty() {
            break;
        }
        fresh = read_paths(&more)?;
        text.push_str(&fresh);
        done.extend(more);
    }
    Some(parse_sudoers(&in_order(&text)).with_names(passwd, groups))
}

/// PAM modules that let nobody in without the account's own password.
const PASSWORD_MODULES: &str = "pam_unix pam_deny pam_permit pam_cap pam_env pam_faildelay pam_faillock pam_tally2 pam_nologin \
    pam_group pam_umask pam_limits pam_shells pam_securetty pam_lastlog";

/// The login steps of a PAM service, `None` when a file can't be read or something else than a password can be the answer: a
/// security key, an agent, a directory.
fn takes_passwords_only(name: &str, read: &dyn Fn(&str) -> Option<String>, depth: usize) -> Option<()> {
    let content = read(name).filter(|_| depth < 5)?;
    for line in logical_lines(&content) {
        let words: Vec<&str> = line.split_whitespace().collect();
        match words.as_slice() {
            ["@include", file, ..] => takes_passwords_only(file, read, depth + 1)?,
            ["auth" | "-auth", "include" | "substack", file, ..] => takes_passwords_only(file, read, depth + 1)?,
            ["auth" | "-auth", rest @ ..] => {
                // the control can be a list in brackets: `[success=1 default=ignore]`
                let at = if rest.first()?.starts_with('[') { rest.iter().position(|w| w.ends_with(']'))? + 1 } else { 1 };
                let module = rest.get(at)?.rsplit('/').next()?.trim_end_matches(".so");
                let opens = module == "pam_permit" && rest[0] == "sufficient";
                PASSWORD_MODULES.split_whitespace().find(|known| *known == module && !opens)?;
            }
            _ => {}
        }
    }
    Some(())
}

/// Whoever sudo asks has to know a password: PAM has no other way for it here.
pub fn asks_for_a_password() -> bool {
    takes_passwords_only("sudo", &|name| sys::read_text(format!("/etc/pam.d/{}", name)).ok(), 0).is_some()
}

/// The accounts behind the principals of limited rules: the users named, and the members of the groups (`%name`,
/// `%#gid`).
pub fn limited_accounts(limited: &[String], groups: &[GroupEntry], passwd: &[PasswdEntry]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for p in limited {
        let members = match p.strip_prefix('%') {
            Some(g) => groups
                .iter()
                .filter(|x| x.name == g || g.strip_prefix('#').is_some_and(|id| id == x.gid.to_string()))
                .flat_map(|x| x.all_members(passwd))
                .collect(),
            None => vec![p.clone()],
        };
        for m in members {
            if !out.contains(&m) {
                out.push(m);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(text: &str) -> Sudoers {
        parse_sudoers(&format!("### FILE /etc/sudoers.d/x\n{}\n", text))
    }

    fn file() -> String {
        "/etc/sudoers.d/x".to_string()
    }

    #[test]
    fn test_rules_and_groups() {
        let su = parse_sudoers(
            "### FILE /etc/sudoers\nDefaults env_reset\nroot ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n\
             ### FILE /etc/sudoers.d/90-cloud-init-users\n# Created by cloud-init\ndebian ALL=(ALL) NOPASSWD:ALL\n",
        );
        assert_eq!(su.users, ["root", "debian"]);
        assert_eq!(su.groups, ["sudo"]);
        assert_eq!(su.nopasswd, [("debian".to_string(), "/etc/sudoers.d/90-cloud-init-users".to_string())]);

        let su = rules("andy, %ops ALL=(ALL) NOPASSWD: ALL\n!bob,carl ALL=(ALL) ALL");
        assert_eq!((su.users.clone(), su.groups.clone()), (vec!["andy".to_string(), "carl".to_string()], vec!["ops".to_string()]));
        assert_eq!(su.nopasswd.len(), 2);
    }

    #[test]
    fn test_comments_and_numbers() {
        // a comment behind the rule is not a command
        let su = rules("amy ALL=(ALL) NOPASSWD: ALL # ansible");
        assert_eq!(su.nopasswd, [("amy".to_string(), file())]);
        assert!(su.nopasswd_limited.is_empty());
        // `#1001` is a user number, not a comment
        let su = rules("#1001 ALL=(ALL) NOPASSWD: ALL\n%#27 ALL=(ALL) ALL\n# 5 people use this\n#include /etc/x\n#1002 ALL=(#0) /bin/a");
        assert_eq!(
            (su.users.clone(), su.groups.clone(), su.limited.clone()),
            (vec!["#1001".into()], vec!["#27".into()], vec!["#1002".into()])
        );
        let passwd = sys::parse_passwd("root:x:0:0::/root:/bin/sh\ntom:x:1001:1001::/home/tom:/bin/sh\n");
        let groups = sys::parse_group("sudo:x:27:andy\n");
        let named = su.with_names(&passwd, &groups);
        assert_eq!((named.users.clone(), named.groups.clone()), (vec!["tom".to_string()], vec!["sudo".to_string()]));
        assert_eq!(named.nopasswd[0].0, "tom");
        assert_eq!(named.limited, ["#1002"], "nobody has that number");
        // a comment does not go on on the next line: the rule below it counts
        assert_eq!(rules("# old rule \\\nmallory ALL=(ALL) NOPASSWD: ALL").nopasswd, [("mallory".to_string(), file())]);
        assert_eq!(strip_comment(r##"Defaults badpass="no #1", x # y"##), r##"Defaults badpass="no #1", x "##);
        assert_eq!(strip_comment(r"andy ALL = /bin/a \# b"), r"andy ALL = /bin/a \# b");
    }

    #[test]
    fn test_aliases_of_every_kind() {
        let su = rules(
            "User_Alias ADMINS = andy, OPS : DEPLOY = carl\nUser_Alias OPS = %ops, dora\nRunas_Alias SUPER = root, app\n\
             Cmnd_Alias ANY = ALL\nCmnd_Alias RESTART = /usr/bin/systemctl restart app, /usr/bin/journalctl -u app\n\
             ADMINS ALL = (SUPER) NOPASSWD: ANY\nDEPLOY ALL = (root) NOPASSWD: RESTART\nDefaults:DEPLOY !authenticate",
        );
        assert_eq!((su.users.clone(), su.groups.clone()), (vec!["andy".to_string(), "dora".to_string()], vec!["ops".to_string()]));
        assert_eq!(su.nopasswd.iter().map(|(who, _)| who.as_str()).collect::<Vec<_>>(), ["andy", "%ops", "dora"]);
        assert_eq!(su.limited, ["carl"]);
        assert_eq!(su.nopasswd_limited[0].2, "/usr/bin/systemctl restart app, /usr/bin/journalctl -u app");
        assert_eq!(su.no_auth, [("carl".to_string(), file())]);
        // an alias that names itself ends somewhere
        assert_eq!(rules("User_Alias A = A, b\nA ALL=(ALL) ALL").users, ["A", "b"]);
    }

    #[test]
    fn test_run_as_and_tags_per_command() {
        let su = rules("web ALL = (www) NOPASSWD: ALL, (root) /bin/a, PASSWD: ALL");
        assert_eq!(su.users, ["web"], "everything as root, with a password");
        assert!(su.nopasswd.is_empty());
        let limited: Vec<&str> = su.nopasswd_limited.iter().map(|(_, _, what)| what.as_str()).collect();
        assert_eq!(limited, ["ALL as www"], "the last one that fits decides: /bin/a asks for the password as well");
        assert_eq!(rules("bob ALL = CWD=/srv TIMEOUT=10m NOPASSWD:SETENV: ALL").nopasswd.len(), 1);
        assert_eq!(rules("eve ALL = () NOPASSWD: ALL").nopasswd_limited[0].2, "ALL as the same user");
        // a rule for one program that opens a root shell is a rule for everything
        let su = rules(
            "ci ALL = NOPASSWD: /usr/bin/docker, /usr/bin/systemctl restart app\nbk ALL = NOPASSWD: /usr/bin/docker ps\nx ALL = NOPASSWD: /usr/bin/",
        );
        assert_eq!(
            su.nopasswd_shell,
            [("ci".to_string(), file(), "/usr/bin/docker".to_string()), ("x".to_string(), file(), "/usr/bin/".to_string())]
        );
    }

    #[test]
    fn test_commands_that_are_a_root_shell() {
        for yes in [
            "/usr/bin/docker",
            "/usr/bin/docker *",
            "/usr/bin/vim /etc/nginx/nginx.conf",
            "/usr/bin/less /var/log/syslog",
            "/usr/bin/man ls",
            "/usr/bin/tar czf /srv/backup/*",
            "/usr/bin/find /var/log -name *",
            "/usr/bin/systemctl",
            "/usr/bin/systemctl * nginx",
            "/usr/bin/systemctl edit nginx",
            "/usr/bin/systemctl enable app*",
            "/usr/bin/",
            "/usr/local/sbin/*",
        ] {
            assert!(is_root_tool(yes), "{}", yes);
        }
        for no in [
            "/usr/bin/docker ps",
            "/usr/bin/find /var/log -name old",
            "/usr/bin/systemctl restart nginx",
            "/usr/bin/systemctl restart app-*",
            "/usr/bin/systemctl enable nginx",
            "/usr/bin/journalctl -u app",
            "/usr/sbin/service nginx restart",
            "/usr/local/bin/deploy *",
            "/usr/lib/nagios/plugins/",
            "/usr/lib/nagios/plugins/*",
            "sudoedit /etc/hosts",
            "ALL",
        ] {
            assert!(!is_root_tool(no), "{}", no);
        }
    }

    #[test]
    fn test_defaults_everyone_and_limited() {
        let text = "### FILE /etc/sudoers\nDefaults env_reset, !authenticate\nUser_Alias ADMINS = andy, %ops : DEPLOY = carl\n\
             ADMINS ALL=(ALL:ALL) ALL\nDEPLOY ALL=(root) NOPASSWD: /usr/bin/systemctl restart app, \\\n    /usr/bin/journalctl -u app\n\
             ### FILE /etc/sudoers.d/extra\nDefaults:backup !authenticate\nDefaults!/usr/bin/top !authenticate\n\
             web ALL=(www-data) NOPASSWD: ALL\nbob ALL = NOPASSWD:SETENV: ALL\neve  ,  mallory ALL=(ALL) NOPASSWD: /bin/a, PASSWD: ALL\n\
             %lxd ALL=(ALL) /usr/bin/lxc\n%ops ALL=(root) /usr/bin/true\nALL ALL=(ALL) ALL\n";
        let su = parse_sudoers(text);
        // every command as root makes a sudo user: alias members (not the alias name), no stray words; carl (two
        // commands) and web (everything, but as www-data) are not
        assert_eq!(su.users, ["andy", "bob", "eve", "mallory"]);
        assert_eq!(su.groups, ["ops"]);
        assert_eq!(su.everyone.as_deref(), Some("/etc/sudoers.d/extra"));
        assert_eq!(su.limited, ["%lxd"], "the rule for ALL users gives every account the full set");
        // without that rule: who is left with some commands only (ops has a full rule too, so it is not)
        let some = parse_sudoers(&text.replace("ALL ALL=(ALL) ALL\n", ""));
        assert_eq!((some.everyone.clone(), some.limited.clone()), (None, vec!["carl".to_string(), "web".to_string(), "%lxd".to_string()]));
        let groups = sys::parse_group("lxd:x:110:lena\nops:x:1500:dave\nstaff:x:50:\n");
        assert_eq!(limited_accounts(&some.limited, &groups, &[]), ["carl", "web", "lena"]);
        assert_eq!(limited_accounts(&["%#110".to_string()], &groups, &[]), ["lena"]);
        // a rule for some commands for ALL users is no sudo for everyone
        let tool = parse_sudoers("### FILE /etc/sudoers.d/tool\nALL ALL=(root) NOPASSWD: /usr/bin/tool\n");
        assert_eq!((tool.everyone.clone(), tool.users.len(), tool.limited.len()), (None, 0, 0));
        assert_eq!(
            su.no_auth,
            [("everyone".to_string(), "/etc/sudoers".to_string()), ("backup".to_string(), "/etc/sudoers.d/extra".to_string())]
        );
        // everything as root without a password
        assert_eq!(some.nopasswd, [("bob".to_string(), "/etc/sudoers.d/extra".to_string())]);
        assert!(su.nopasswd.is_empty() && su.nopasswd_limited.is_empty(), "the last rule asks everybody for the password");
        // some commands only (a continued line is one rule), or not as root
        let limited: Vec<(&str, &str)> = some.nopasswd_limited.iter().map(|(who, _, what)| (who.as_str(), what.as_str())).collect();
        assert_eq!(limited, [("carl", "/usr/bin/systemctl restart app, /usr/bin/journalctl -u app"), ("web", "ALL as www-data"),]);
    }

    #[test]
    fn test_the_last_rule_that_fits_decides() {
        let free = |text: &str| -> Vec<String> { rules(text).nopasswd.into_iter().map(|(who, _)| who).collect() };
        // the admin's own rule after the one of the cloud image
        assert!(free("ubuntu ALL=(ALL) NOPASSWD:ALL\nubuntu ALL=(ALL) ALL").is_empty());
        assert!(free("ubuntu ALL=(ALL) NOPASSWD:ALL\nALL ALL=(ALL:ALL) ALL").is_empty());
        assert_eq!(free("ubuntu ALL=(ALL) ALL\nubuntu ALL=(ALL) NOPASSWD:ALL"), ["ubuntu"]);
        // for somebody else, some commands, another account or another server
        assert_eq!(free("ubuntu ALL=(ALL) NOPASSWD:ALL\nandy ALL=(ALL) ALL\n%sudo ALL=(ALL) ALL"), ["ubuntu"]);
        assert_eq!(free("ubuntu ALL=(ALL) NOPASSWD:ALL\nubuntu ALL=(ALL) /bin/a\nubuntu ALL=(www) ALL\nubuntu db=(ALL) ALL"), ["ubuntu"]);
        let shells = |text: &str| rules(text).nopasswd_shell.len() + rules(text).nopasswd_limited.len();
        assert_eq!((shells("ci ALL=NOPASSWD: /usr/bin/docker"), shells("ci ALL=NOPASSWD: /usr/bin/docker\nci ALL=(ALL) ALL")), (2, 0));
        assert_eq!(shells("ci ALL=(www) NOPASSWD: ALL\nci ALL=(root) ALL"), 1, "as www it still asks for nothing");
        assert_eq!(shells("ci ALL=(www) NOPASSWD: ALL\nci ALL=(ALL) ALL"), 0);

        // what is included stands where the line is
        let main = "### FILE /etc/sudoers\n@includedir /etc/sudoers.d\nubuntu ALL=(ALL) ALL\n\
                    ### FILE /etc/sudoers.d/90-cloud\nubuntu ALL=(ALL) NOPASSWD:ALL\n@include /srv/more\n\
                    ### FILE /srv/more\n@include /etc/sudoers.d/90-cloud\nx ALL=ALL\n";
        let ordered = in_order(main);
        assert!(ordered.find("NOPASSWD").unwrap() < ordered.find("ubuntu ALL=(ALL) ALL").unwrap(), "{}", ordered);
        assert_eq!(ordered.matches("NOPASSWD").count(), 1, "a file that includes itself ends somewhere: {}", ordered);
        let su = parse_sudoers(&ordered);
        assert_eq!((su.nopasswd.len(), su.users.as_slice()), (0, ["ubuntu".to_string(), "x".to_string()].as_slice()));
        assert_eq!(in_order(""), "");
    }

    #[test]
    fn test_run_as_lists_without_root() {
        for (list, yes) in [
            ("ALL", true),
            ("ALL, !root", false),
            ("!root, ALL", true),
            ("ALL, !#0", false),
            ("ALL, ! root", false),
            ("www, #0", true),
            ("", false),
        ] {
            assert_eq!(has_root(list, &Aliases::new()), yes, "{}", list);
        }
        let su =
            rules("Runas_Alias NOT = ALL, !root\nRunas_Alias OK = !NOT\na ALL=(NOT) ALL\nb ALL=(OK) ALL\nc ALL=(ALL, !root) NOPASSWD: ALL");
        assert_eq!(
            (su.users.as_slice(), su.limited.as_slice()),
            (["b".to_string()].as_slice(), ["a".to_string(), "c".to_string()].as_slice())
        );
        assert!(su.nopasswd.is_empty());
    }

    #[test]
    fn test_what_sudo_takes_for_an_answer() {
        let common = "auth\t[success=1 default=ignore]\tpam_unix.so nullok\nauth\trequisite\tpam_deny.so\nauth required pam_permit.so\nauth optional pam_cap.so\n";
        let only = |sudo: &str| {
            let read = |name: &str| match name {
                "sudo" => Some(sudo.to_string()),
                "common-auth" => Some(common.to_string()),
                "common-session" => Some("session optional pam_systemd.so\n".to_string()),
                _ => None,
            };
            takes_passwords_only("sudo", &read, 0).is_some()
        };
        assert!(only("#%PAM-1.0\nsession required pam_limits.so\n@include common-auth\n@include common-session\n"));
        assert!(only("auth include common-auth\n"));
        for other in [
            "auth sufficient pam_ssh_agent_auth.so file=/etc/keys\n@include common-auth\n",
            "auth [success=done default=ignore] /usr/lib/security/pam_u2f.so cue\n@include common-auth\n",
            "auth sufficient pam_permit.so\n",
            "@include something-else\n",
            "@include sudo\n",
        ] {
            assert!(!only(other), "{}", other);
        }
        assert!(rules("Defaults targetpw").other_password && !rules("Defaults !targetpw, env_reset").other_password);
    }

    #[test]
    fn test_included_files() {
        assert_eq!(
            includes(
                "#includedir /etc/sudoers.d\n@includedir /var/google-sudoers.d/\n#include /etc/sudoers.local\n# include me\n#included\n@include\n"
            ),
            ["/etc/sudoers.d", "/var/google-sudoers.d", "/etc/sudoers.local"]
        );
        // a name without a folder is in the folder of the file that names it; spaces are quoted or escaped
        assert_eq!(
            includes(
                "### FILE /etc/sudoers\n@include sudoers.%h # the server's own\n### FILE /etc/sudoers.d/ops\n@include more\n\
                 @include \"/srv/a b\"\n@include /srv/c\\ d\n@include /srv/c\\ d\n"
            ),
            ["/etc/sudoers.%h", "/etc/sudoers.d/more", "/srv/a b", "/srv/c d"]
        );
    }

    #[test]
    fn test_several_lists_of_hosts() {
        // every list counts, each starts anew: as root, and with a password
        assert_eq!(rules("mallory ALL = (root) ALL : db = ALL").users, ["mallory"]);
        let su = rules("mallory web = /bin/ls : ALL = (ALL) NOPASSWD: ALL");
        assert_eq!((su.users.clone(), su.nopasswd.clone()), (vec!["mallory".into()], vec![("mallory".into(), file())]));
        assert!(su.limited.is_empty());
        let su = rules("ops web = (www) NOPASSWD: /bin/a : db = /bin/b : mail = ALL");
        assert_eq!((su.users.clone(), su.nopasswd.len()), (vec!["ops".to_string()], 0));
        assert_eq!(su.nopasswd_limited.iter().map(|(_, _, what)| what.as_str()).collect::<Vec<_>>(), ["/bin/a as www"]);
        // the colons of tags, of a run-as list, of a checksum, of an address and of a command are not those of a list
        let su =
            rules("bk 2001:db8::1 = (root:adm) NOPASSWD :SETENV: sha256:aGk=, sha512:/x+y= /bin/a, NOMAIL:/bin/b x\\:y=z : db = /bin/c");
        assert_eq!(su.nopasswd_limited.iter().map(|(_, _, what)| what.as_str()).collect::<Vec<_>>(), ["/bin/a, /bin/b x\\:y=z"]);
        assert_eq!(su.limited, ["bk"]);
        assert_eq!(rules("x ALL = /bin/echo NOPASSWD : ALL = ALL").users, ["x"], "the word ends a command, not a tag");
        assert_eq!(rules("Cmnd_Alias A = sha224:abc /bin/a : B = ALL\nx ALL = NOPASSWD: B").nopasswd.len(), 1);
    }

    #[test]
    fn test_names_with_spaces() {
        for rule in ["\"%domain admins\" ALL=(ALL) ALL", "%domain\\ admins ALL=(ALL) ALL", "\"%domain admins\" , bob ALL=(ALL) ALL"] {
            assert_eq!(rules(rule).groups, ["domain admins"], "{}", rule);
        }
        assert_eq!(rules("%domain\\x20admins ALL=(ALL) ALL\nCORP\\\\lena ALL=(ALL) ALL").groups, ["domain admins"]);
        assert_eq!(rules("CORP\\\\lena ALL=(\"root\") ALL").users, ["CORP\\lena"]);
        assert_eq!(rules("User_Alias ADMINS = %:Domain\\ Admins, bob : X = carl\nADMINS ALL=(ALL) ALL").groups, [":Domain Admins"]);
        assert_eq!(rules("bob ALL = CWD=\"/srv/a b\" CHROOT = /srv NOPASSWD: ALL").nopasswd, [("bob".to_string(), file())]);
        let su =
            rules("Defaults: bob , \"%domain admins\" env_reset, ! authenticate\nDefaults:carl authenticate\nDefaultsuser ALL=(ALL) ALL");
        assert_eq!(su.no_auth.iter().map(|(who, _)| who.as_str()).collect::<Vec<_>>(), ["bob", "%domain admins"]);
        assert_eq!(su.users, ["Defaultsuser"]);
    }
}

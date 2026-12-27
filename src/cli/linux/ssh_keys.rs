/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Which keys in `authorized_keys` really let an account in. Counting lines is not enough before passwords go off: a
//! file the account can't read, an expired key, a key for one command or for other addresses all look like a key.
//!
//! What a line says is up to sshd, and it reads them in a way of its own (`parts`): a key that sq doesn't see is one that
//! nobody hears about.

use super::revert::parse_accepted;
use super::sys::{self, GroupEntry, PasswdEntry, wildcard_match};
use super::{auth_log, net};
use crate::util::{self, printable};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as BASE64, STANDARD_NO_PAD as BASE64_SHORT};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::net::IpAddr;

/// One `authorized_keys` line: `[options] type base64 [comment]`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct KeyLine {
    /// Lowercase name and value of each option: `command`, `from`, `expiry-time`, `cert-authority`, `no-pty`, …
    pub options: Vec<(String, String)>,
    /// What sshd does not understand in the options: it refuses the key then.
    pub bad_option: Option<String>,
    pub kind: String,
    /// See `Parts::key`.
    pub key: Option<Vec<u8>>,
    pub comment: String,
}

/// What sshd finds in one line of `authorized_keys`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Parts<'a> {
    /// As they stand in front of the key: `from="10.0.0.0/8",no-pty`.
    pub options: &'a str,
    /// The type of the key, always under its first name: see `plain_type`.
    pub kind: Cow<'a, str>,
    /// The key in the form that sshd writes itself, and makes the fingerprint of. `None`: there is none that it can read.
    pub key: Option<Vec<u8>>,
    pub comment: &'a str,
}

/// The key types a line can hold.
const KEY_TYPES: &[&str] = &[
    "ssh-ed25519",
    "sk-ssh-ed25519@openssh.com",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "ssh-rsa",
    "ssh-dss",
];

/// Options without a value; most can be turned around with `no-`.
const FLAG_OPTIONS: &[&str] =
    &["port-forwarding", "agent-forwarding", "x11-forwarding", "touch-required", "verify-required", "pty", "user-rc"];

/// Options with a value in double quotes; the first three may be there only once.
const VALUE_OPTIONS: &[&str] = &["command", "principals", "from", "expiry-time", "environment", "permitopen", "permitlisten", "tunnel"];

/// What sshd can make of a value: with one it can't read, it refuses the key.
fn is_value(option: &str, value: &str) -> bool {
    // `80`, `*`, or a name from /etc/services
    let is_name = |p: &str| p.starts_with(|c: char| c.is_ascii_alphabetic()) && !p.contains(':');
    let is_port = |p: &str| p == "*" || p.parse::<u16>().is_ok_and(|n| n > 0) || is_name(p);
    // `host:port`, `[2001:db8::1]:port`
    let is_place = |place: &str| {
        let port = match place.strip_prefix('[') {
            Some(rest) => rest.split_once(']').and_then(|(_, after)| after.strip_prefix([':', '/'])),
            None => place.split_once([':', '/']).map(|(_, port)| port),
        };
        port.is_some_and(is_port)
    };
    match option {
        "permitopen" => is_place(value),
        "permitlisten" if !value.contains(':') => is_port(value),
        "permitlisten" => is_place(value),
        "environment" => {
            value.split_once('=').is_some_and(|(name, _)| !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
        }
        "tunnel" => value.eq_ignore_ascii_case("any") || value.parse::<u32>().is_ok_and(|n| n < 0x7fff_fffe),
        _ => true,
    }
}

fn is_key_type(word: &str) -> bool {
    const STARTS: &[&str] = &["ssh-", "ecdsa-sha2-", "sk-ssh-", "sk-ecdsa-sha2-", "rsa-sha2-", "webauthn-sk-"];
    KEY_TYPES.contains(&word) || STARTS.iter().any(|start| word.starts_with(start))
}

/// sshd also takes the names of signatures for the type of a key: `rsa-sha2-512` for an RSA key, and
/// `webauthn-sk-ecdsa-…` for one of a security key.
fn plain_type(name: &str) -> Cow<'_, str> {
    match ["rsa-sha2-256", "rsa-sha2-512"].iter().find_map(|signature| name.strip_prefix(signature)) {
        Some(rest) => Cow::Owned(format!("ssh-rsa{}", rest)),
        None => Cow::Borrowed(name.strip_prefix("webauthn-").unwrap_or(name)),
    }
}

fn is_blank(c: char) -> bool {
    c == ' ' || c == '\t'
}

/// Split the options at the start of a line from the key: they end at the first space outside double quotes. Inside and
/// outside of them, only `\"` is special, also behind another `\`.
fn split_options(line: &str) -> (&str, &str) {
    let (mut quoted, mut escaped) = (false, false);
    for (i, c) in line.char_indices() {
        match c {
            '"' if escaped => {}
            '"' => quoted = !quoted,
            c if is_blank(c) && !quoted => return (&line[..i], line[i..].trim_start_matches(is_blank)),
            _ => {}
        }
        escaped = c == '\\';
    }
    (line, "")
}

/// What sshd finds in a line, found the way it does that; `None` for an empty line or a comment. It tries to read a key
/// right at the start. When there is none, whatever stands there are options, and the key has to come behind them. All the
/// rest is a comment, whatever it looks like.
pub fn parts(line: &str) -> Option<Parts<'_>> {
    // in C, a text ends at a NUL
    let line = line.split('\0').next().unwrap_or_default().trim_start_matches(is_blank);
    if line.trim().is_empty() || line.starts_with('#') {
        return None;
    }
    let at_start = key_parts("", line);
    if at_start.key.is_some() {
        return Some(at_start);
    }
    let (options, rest) = split_options(line);
    let behind = key_parts(options, rest);
    // no key at all: then what somebody took the line for
    let was_meant = is_key_type(&at_start.kind) || behind.kind.is_empty();
    Some(if behind.key.is_none() && was_meant { at_start } else { behind })
}

/// `type base64 [comment]`, with any number of blanks in between.
fn key_parts<'a>(options: &'a str, text: &'a str) -> Parts<'a> {
    let first = |text: &'a str| {
        let (word, rest) = text.split_once(is_blank).unwrap_or((text, ""));
        (word, rest.trim_start_matches(is_blank))
    };
    let (kind, rest) = first(text);
    let (base64, comment) = first(rest);
    Parts { options, kind: plain_type(kind), key: read_key(kind, base64), comment }
}

/// The key of this type in a base64 text. The type is written in there once more, and the two have to agree.
fn read_key(kind: &str, base64: &str) -> Option<Vec<u8>> {
    if !is_key_type(kind) {
        return None;
    }
    let is_skipped = |c: char| matches!(c, '\n' | '\r' | '\u{b}' | '\u{c}');
    let raw = BASE64.decode(base64.replace(is_skipped, "")).ok()?;
    let fields = blob_fields(&raw)?;
    let (name, values) = fields.split_first()?;
    let kind = plain_type(kind);
    if plain_type(std::str::from_utf8(name).ok()?) != kind || !has_shape(&kind, values) {
        return None;
    }
    let mut key = Vec::with_capacity(raw.len() + values.len());
    let mut put = |field: &[u8]| {
        key.extend((field.len() as u32).to_be_bytes());
        key.extend(field);
    };
    put(kind.as_bytes());
    for value in values {
        if matches!(&*kind, "ssh-rsa" | "ssh-dss") { put(&number(value)) } else { put(value) }
    }
    Some(key)
}

/// A key of this type has these parts. sshd refuses one with a part too many, too few, or of another size: that is what a
/// key looks like that was cut off or put together by hand.
fn has_shape(kind: &str, values: &[&[u8]]) -> bool {
    let is_number = |n: &&[u8]| n.first().is_none_or(|b| b & 0x80 == 0);
    let is_point = |curve: &[u8], point: &[u8]| {
        let size = match curve {
            b"nistp256" => 65,
            b"nistp384" => 97,
            b"nistp521" => 133,
            _ => return false,
        };
        point.len() == size && point[0] == 4
    };
    match (kind, values) {
        ("ssh-rsa", [e, n]) => is_number(e) && is_number(n),
        ("ssh-dss", [_, _, _, _]) => values.iter().all(is_number),
        ("ssh-ed25519", [key]) | ("sk-ssh-ed25519@openssh.com", [key, _]) => key.len() == 32,
        ("ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521", [curve, point]) => {
            kind.as_bytes().ends_with(curve) && is_point(curve, point)
        }
        ("sk-ecdsa-sha2-nistp256@openssh.com", [curve, point, _]) => curve == b"nistp256" && is_point(curve, point),
        // (a type that sq doesn't know)
        _ => !KEY_TYPES.contains(&kind) && !values.is_empty(),
    }
}

/// A number as sshd writes it: without zeros in front, except for one where it would look negative.
fn number(field: &[u8]) -> Cow<'_, [u8]> {
    let digits = &field[field.iter().take_while(|b| **b == 0).count()..];
    if digits.first().is_some_and(|b| b & 0x80 != 0) { Cow::Owned([&[0], digits].concat()) } else { Cow::Borrowed(digits) }
}

/// `SHA256:…` as sshd logs it and `ssh-keygen -l` prints it, of a key from `Parts` or `KeyLine`.
pub fn fingerprint(key: &[u8]) -> String {
    format!("SHA256:{}", BASE64_SHORT.encode(Sha256::digest(key)))
}

/// `from="10.0.0.0/8,!10.0.0.5",no-pty,command="echo \"hi\""` → name and value of each option, or what is wrong with them:
/// sshd refuses a key with an option it does not know, as it can't tell what the option should have forbidden.
pub fn parse_options(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let end = rest.find([',', '=']).unwrap_or(rest.len());
        let name = rest[..end].to_ascii_lowercase();
        let shown = printable(&rest[..end], 40);
        rest = &rest[end..];
        if FLAG_OPTIONS.contains(&name.strip_prefix("no-").unwrap_or(&name)) || name == "restrict" || name == "cert-authority" {
            if rest.starts_with('=') {
                return Err(format!("the option {} takes no value", shown));
            }
            out.push((name, String::new()));
        } else if VALUE_OPTIONS.contains(&name.as_str()) {
            let Some(quoted) = rest.strip_prefix("=\"") else { return Err(format!("the value of {} is not in double quotes", shown)) };
            let mut value = String::new();
            let mut chars = quoted.char_indices().peekable();
            loop {
                match chars.next() {
                    Some((_, '\\')) if chars.peek().is_some_and(|(_, c)| *c == '"') => {
                        chars.next();
                        value.push('"');
                    }
                    Some((i, '"')) => {
                        rest = &quoted[i + 1..];
                        break;
                    }
                    Some((_, c)) => value.push(c),
                    None => return Err(format!("the value of {} has no closing quote", shown)),
                }
            }
            if ["command", "principals", "from"].contains(&name.as_str()) && out.iter().any(|(n, _)| *n == name) {
                return Err(format!("the option {} is there twice", shown));
            }
            if !is_value(&name, &value) {
                return Err(format!("sshd can't read {}=\"{}\"", shown, printable(&value, 40)));
            }
            out.push((name, value));
        } else {
            return Err(format!("sshd knows no option {}", shown));
        }
        match rest.strip_prefix(',') {
            Some(more) => rest = more,
            None if rest.is_empty() => {}
            None => return Err(format!("no comma after the option {}", shown)),
        }
    }
    Ok(out)
}

/// `None` for an empty line or a comment.
pub fn parse_key_line(line: &str) -> Option<KeyLine> {
    let parts = parts(line)?;
    let parsed = parse_options(parts.options);
    Some(KeyLine {
        bad_option: parsed.as_ref().err().cloned(),
        options: parsed.unwrap_or_default(),
        kind: parts.kind.into_owned(),
        key: parts.key,
        // the account owns this text: it must not write to the terminal of the admin who reads it
        comment: printable(parts.comment, 200),
    })
}

/// The length-prefixed fields of a key's binary form.
fn blob_fields(blob: &[u8]) -> Option<Vec<&[u8]>> {
    let (mut out, mut rest) = (Vec::new(), blob);
    while !rest.is_empty() {
        let len = u32::from_be_bytes(rest.get(..4)?.try_into().ok()?) as usize;
        out.push(rest.get(4..4usize.checked_add(len)?)?);
        rest = &rest[4 + len..];
    }
    Some(out)
}

/// `20261231`, `202612312359`, `20261231235959`, for a newer sshd (`utc`) also with `Z` or `UTC` behind it → seconds since
/// the epoch. Without that, sshd reads the server's local time; the difference (hours) does not matter for "expired".
fn parse_expiry(raw: &str, utc: bool) -> Option<i64> {
    let upper = raw.to_ascii_uppercase();
    let digits = upper.strip_suffix('Z').or_else(|| upper.strip_suffix("UTC")).filter(|_| utc).unwrap_or(&upper);
    if !digits.chars().all(|c| c.is_ascii_digit()) || !matches!(digits.len(), 8 | 12 | 14) {
        return None;
    }
    let num = |r: std::ops::Range<usize>| digits.get(r).map_or(Some(0), |s| s.parse::<i64>().ok());
    let day = sys::days_from_civil(num(0..4)?, num(4..6)? as u32, num(6..8)? as u32);
    Some(day * 86_400 + num(8..10)? * 3_600 + num(10..12)? * 60 + num(12..14)?)
}

/// Facts a key is judged with.
#[derive(Debug, Clone, Copy)]
pub struct KeyContext<'a> {
    pub now: i64,
    /// The address this session comes from, when it came over SSH.
    pub client: Option<IpAddr>,
    /// `RequiredRSASize` of sshd.
    pub min_rsa_bits: u32,
    /// `PubkeyAcceptedAlgorithms` of sshd, as `sshd -T` prints it (`""`: not known).
    pub algorithms: &'a str,
    /// sshd reads `expiry-time="20261231Z"`, as it does from OpenSSH 9.1 on. An older one refuses the key.
    pub utc_expiry: bool,
}

impl KeyContext<'_> {
    /// sshd accepts signatures of this key type. Without the whole list (`+ssh-rsa` in a file changes the built-in one)
    /// nothing is known.
    fn accepts(&self, kind: &str) -> bool {
        if self.algorithms.is_empty() || self.algorithms.starts_with(['+', '-', '^']) {
            return true;
        }
        // an RSA key signs in three ways, two of them under other names
        let names: &[&str] = if kind == "ssh-rsa" { &["ssh-rsa", "rsa-sha2-256", "rsa-sha2-512"] } else { &[kind] };
        self.algorithms.split(',').any(|pattern| names.iter().any(|n| wildcard_match(pattern, n)))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyUse {
    /// Opens a normal session.
    Full,
    /// Works, but not as a way in for you: one command only, other addresses only.
    Limited(String),
    /// sshd does not accept it.
    Broken(String),
    /// Not a key but a certificate authority (`cert-authority`): lets in whoever has a certificate signed by it.
    Authority,
}

fn key_label(k: &KeyLine) -> String {
    printable(if k.comment.is_empty() { &k.kind } else { &k.comment }, 40)
}

pub fn judge_key(k: &KeyLine, ctx: KeyContext) -> KeyUse {
    let option = |name: &str| k.options.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str());
    let label = key_label(k);
    let broken = |why: String| KeyUse::Broken(format!("{}: {}", label, why));
    if !is_key_type(&k.kind) {
        return broken("not a key sshd can read".to_string());
    }
    if let Some(why) = &k.bad_option {
        return broken(format!("{}, so sshd refuses the key", why));
    }
    if k.kind.contains("-cert-v0") {
        return broken("a certificate: this file takes the key itself (the .pub file without -cert in its name)".to_string());
    }
    if !KEY_TYPES.contains(&k.kind.as_str()) && !ctx.algorithms.split(',').any(|a| a == k.kind) {
        return broken(format!("sshd knows no key type {}", printable(&k.kind, 40)));
    }
    if k.kind == "ssh-dss" {
        return broken("a DSA key, which OpenSSH no longer accepts".to_string());
    }
    let Some(fields) = k.key.as_deref().and_then(blob_fields) else {
        return broken("the key is damaged (cut off or changed)".to_string());
    };
    if k.kind == "ssh-rsa" {
        let modulus = fields.last().copied().unwrap_or_default();
        let digits = modulus.iter().skip_while(|b| **b == 0).count() as u32 * 8;
        let zeros = modulus.iter().find(|b| **b != 0).map_or(0, |b| b.leading_zeros());
        if digits - zeros.min(digits) < ctx.min_rsa_bits {
            return broken(format!("an RSA key of {} bits, sshd wants {} or more", digits - zeros.min(digits), ctx.min_rsa_bits));
        }
    }
    if !ctx.accepts(&k.kind) {
        return broken(format!("sshd is told not to accept {} keys (PubkeyAcceptedAlgorithms)", k.kind));
    }
    // (it may be there more than once: the earliest counts)
    let mut expires: Option<i64> = None;
    for (_, until) in k.options.iter().filter(|(name, _)| name == "expiry-time") {
        let Some(at) = parse_expiry(until, ctx.utc_expiry) else {
            let newer = if parse_expiry(until, true).is_some() { ": Z and UTC need OpenSSH 9.1" } else { "" };
            return broken(format!("expiry-time \"{}\" is not a date sshd reads{}", printable(until, 40), newer));
        };
        expires = Some(expires.map_or(at, |first| first.min(at)));
    }
    if let Some(at) = expires.filter(|at| *at <= ctx.now) {
        return broken(format!("expired on {}", sys::format_date(at.div_euclid(86_400))));
    }
    if option("cert-authority").is_some() {
        return KeyUse::Authority;
    }
    if option("principals").is_some() {
        return broken("principals= belongs to a certificate authority, sshd refuses it on a key".to_string());
    }
    if let Some(entry) = option("from").and_then(net::refused_list) {
        return broken(format!("from= holds {}: sshd refuses the key", entry));
    }
    if option("command").is_some() {
        return KeyUse::Limited(format!("{}: runs one fixed command only", label));
    }
    if let Some(list) = option("from") {
        let mut shown = printable(list, 80);
        if list.split(',').any(|entry| entry.contains(is_blank)) {
            shown.push_str(" (an entry with a space in it never matches: write the list without)");
        }
        match ctx.client.map(|ip| net::pattern_list_allows(list, ip)) {
            Some(Some(true)) => {}
            Some(Some(false)) => return KeyUse::Limited(format!("{}: only from {}, which is not where you are now", label, shown)),
            _ => return KeyUse::Limited(format!("{}: only from {}", label, shown)),
        }
    }
    KeyUse::Full
}

/// Owner, group and permissions of a file or folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathStat {
    pub path: String,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    /// When its content, its owner or its permissions last changed (epoch).
    pub changed: i64,
}

/// One file named by `AuthorizedKeysFile`, with the folders above it (nearest first).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct KeyFile {
    pub path: String,
    pub file: Option<PathStat>,
    pub folders: Vec<PathStat>,
    pub content: String,
    /// It does not exist: when the nearest folder of its path last changed. It may have been there until then.
    pub missing_since: i64,
    /// It, or a folder above it, can't be read without root, it is too large, or its name can't be told apart from the
    /// others (a line break in it): nothing is known about the keys in it.
    pub unreadable: bool,
    /// A pipe, a device or a folder has its name: sshd reads only regular files.
    pub not_a_file: bool,
}

/// The account a key file belongs to, and what sshd's checks need to know about it.
pub struct Account<'a> {
    pub entry: &'a PasswdEntry,
    pub passwd: &'a [PasswdEntry],
    pub groups: &'a [GroupEntry],
    /// `StrictModes`: sshd ignores a key file that others could change.
    pub strict: bool,
}

impl Account<'_> {
    fn in_group(&self, gid: u32) -> bool {
        self.entry.gid == gid || self.groups.iter().any(|g| g.gid == gid && g.members.iter().any(|m| m == &self.entry.name))
    }

    /// The account passes the permission bits of `s` for `bit` (4 read, 1 enter a folder).
    fn can(&self, s: &PathStat, bit: u32) -> bool {
        if self.entry.uid == 0 {
            return true;
        }
        let shift = if s.uid == self.entry.uid {
            6
        } else if self.in_group(s.gid) {
            3
        } else {
            0
        };
        s.mode >> shift & bit != 0
    }

    /// Nobody but the account and root can change it. Debian and Ubuntu's sshd also accepts "writable by the group"
    /// when the group has no other member (every user has a group of their own there).
    fn is_safe(&self, s: &PathStat) -> bool {
        let own_group = || {
            let members: Vec<String> = self.groups.iter().find(|g| g.gid == s.gid).map(|g| g.all_members(self.passwd)).unwrap_or_default();
            !members.is_empty() && members.iter().all(|m| m == &self.entry.name)
        };
        (s.uid == 0 || s.uid == self.entry.uid) && s.mode & 0o002 == 0 && (s.mode & 0o020 == 0 || own_group())
    }

    /// The file or folder that makes sshd ignore this key file for the account, and why; `None` when sshd reads it.
    fn file_problem<'f>(&self, f: &'f KeyFile) -> Option<(&'f PathStat, String)> {
        let file = f.file.as_ref()?;
        // the account chooses these names: they must not write to the terminal of the admin who reads them
        let shown = |path: &str| printable(path, 200);
        let closed = f.folders.iter().find(|d| !self.can(d, 1));
        if !self.can(file, 4) || closed.is_some() {
            let what = closed.map(|d| d.path.as_str()).unwrap_or(&f.path);
            return Some((
                closed.unwrap_or(file),
                format!("{} can't read {} (check its owner and permissions)", self.entry.name, shown(what)),
            ));
        }
        if !self.strict {
            return None;
        }
        // the folders up to the home directory count, or up to / for a file outside of it
        let home = self.entry.home.trim_end_matches('/');
        let mut checked = vec![file];
        for d in &f.folders {
            checked.push(d);
            if d.path == home {
                break;
            }
        }
        checked.into_iter().find(|s| !self.is_safe(s)).map(|s| {
            let why = "can be changed by others (owner or write permission, StrictModes)";
            (s, format!("sshd ignores {}: {} {}", shown(&f.path), shown(&s.path), why))
        })
    }
}

/// How many there are, and why, in words for the first ones: an account can fill its file with lines nobody can use.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Reasons {
    pub count: usize,
    pub first: Vec<String>,
}

impl Reasons {
    /// More than any list that is shown.
    const KEPT: usize = 10;

    fn add(&mut self, why: String) {
        self.count += 1;
        if self.first.len() < Self::KEPT {
            self.first.push(why);
        }
    }
}

impl From<Vec<String>> for Reasons {
    fn from(reasons: Vec<String>) -> Self {
        let mut out = Reasons::default();
        reasons.into_iter().for_each(|why| out.add(why));
        out
    }
}

/// What the keys of one account are worth.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct KeyReport {
    /// Keys that open a normal session.
    pub usable: usize,
    /// Keys that work with a limit, with the limit.
    pub limited: Reasons,
    /// Keys sshd does not accept and files it does not read, with the reason.
    pub broken: Reasons,
    pub authorities: usize,
    /// The last change of what this was judged by (epoch): the files, and the folder that makes sshd ignore one.
    pub changed: i64,
}

impl KeyReport {
    pub fn total(&self) -> usize {
        self.working() + self.broken.count
    }

    /// Keys that let somebody in, with or without a limit.
    pub fn working(&self) -> usize {
        self.usable + self.limited.count + self.authorities
    }

    /// Keys that are there and don't open a normal session.
    pub fn refused(&self) -> usize {
        self.broken.count + self.limited.count
    }

    /// Why they don't, for the lines under a finding: the first ones.
    pub fn problems(&self, most: usize) -> Vec<String> {
        self.broken.first.iter().chain(&self.limited.first).take(most).cloned().collect()
    }
}

pub fn judge_files(files: &[KeyFile], account: &Account, ctx: KeyContext) -> KeyReport {
    let mut report = KeyReport::default();
    for f in files {
        let Some(stat) = &f.file else { continue };
        report.changed = report.changed.max(stat.changed);
        if f.not_a_file {
            report.broken.add(format!("{} is not a regular file: sshd ignores it", printable(&f.path, 200)));
            continue;
        }
        let mut keys = f.content.lines().filter_map(parse_key_line).peekable();
        if keys.peek().is_none() {
            continue;
        }
        if let Some((cause, problem)) = account.file_problem(f) {
            report.changed = report.changed.max(cause.changed);
            report.broken.add(problem);
            continue;
        }
        for k in keys {
            match judge_key(&k, ctx) {
                KeyUse::Full => report.usable += 1,
                KeyUse::Limited(why) => report.limited.add(why),
                KeyUse::Broken(why) => report.broken.add(why),
                KeyUse::Authority => report.authorities += 1,
            }
        }
    }
    if report.total() == 0 {
        // one that is not there may have been deleted
        report.changed = files.iter().map(|f| f.missing_since).fold(report.changed, i64::max);
    }
    report
}

/// The files `AuthorizedKeysFile` names for an account: relative to the home directory, `%h`, `%u` and `%U` replaced.
pub fn key_paths(entry: &PasswdEntry, authorized_keys_file: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for token in authorized_keys_file.split_whitespace().filter(|t| *t != "none") {
        let uid = entry.uid.to_string();
        let path = token.replace("%h", &entry.home).replace("%u", &entry.name).replace("%U", &uid).replace("%%", "%");
        let path = if path.starts_with('/') { path } else { format!("{}/{}", entry.home.trim_end_matches('/'), path) };
        if !out.contains(&path) {
            out.push(path);
        }
    }
    out
}

/// Why the keys of an account can stay unknown although root looked.
pub const UNREAD: &str = "a key file is larger than 4 MB, has a line break in its name, is on a disk that does not answer, or in a \
                          folder that not even root may open";

/// Prints for each file: `F <path>`, then `S <uid> <gid> <mode> <changed> <path>` for the file and every folder above it
/// (all links followed, as sshd does), then the content with `|` before each line. `U` means it is there but can't be read,
/// or not all of it, or that nobody can tell: a folder on the way is closed, for root too when it is on another server;
/// `N` that it is no regular file; `M <changed>` that there is none, and the last change of the folder nearest to it. The
/// accounts own these files, so root reads them with care: a pipe, a device or a link to `/proc/kmsg` would never end, and
/// a line break in the name of a folder would pass for lines of this answer.
const READ_SCRIPT: &str = r#"nl=$(printf '\nx'); nl=${nl%x}
for f in "$@"; do
  printf 'F %s\n' "$f"
  # (a command substitution drops the line breaks at the end of a name)
  r=$(readlink -f "$f" 2>/dev/null && echo x) || r=
  r=${r%?x}
  case $r in *"$nl"*) echo U; continue;; esac
  if [ -z "$r" ] || [ ! -e "$r" ]; then
    case $(LC_ALL=C find -L "$f" -maxdepth 0 2>&1) in
      *': No such file or directory'|*': Not a directory'|*': Too many levels of symbolic links'|*': File name too long') ;;
      *) echo U; continue;;
    esac
    d=$(dirname "$f")
    while [ ! -e "$d" ] && [ "$d" != / ]; do d=$(dirname "$d"); done
    stat -L -c 'M %Z' "$d" 2>/dev/null
    continue
  fi
  p=$r
  while :; do
    stat -c 'S %u %g %a %Z %n' "$p" 2>/dev/null || echo U
    [ "$p" = / ] && break
    p=$(dirname "$p")
  done
  if [ ! -f "$r" ]; then echo N
  elif [ ! -r "$r" ] || [ "$(stat -c %s "$r")" -gt 4194304 ]; then echo U
  else timeout 2 head -c 4194304 "$r" | sed 's/^/|/'; echo; fi
done
exit 0"#;

pub fn parse_key_files(out: &str) -> Vec<KeyFile> {
    let mut files: Vec<KeyFile> = Vec::new();
    for line in out.lines() {
        if let Some(path) = line.strip_prefix("F ") {
            files.push(KeyFile { path: path.to_string(), ..Default::default() });
            continue;
        }
        let Some(f) = files.last_mut() else { continue };
        if line == "U" {
            f.unreadable = true;
        } else if line == "N" {
            f.not_a_file = true;
        } else if let Some(text) = line.strip_prefix('|') {
            f.content.push_str(text);
            f.content.push('\n');
        } else if let Some(changed) = line.strip_prefix("M ") {
            f.missing_since = changed.parse().unwrap_or(0);
        } else if let Some(stat) = line.strip_prefix("S ").and_then(parse_stat) {
            if f.file.is_none() {
                f.file = Some(stat);
            } else {
                f.folders.push(stat);
            }
        }
    }
    files
}

/// `1000 1000 600 1766650000 /home/andy/.ssh/authorized_keys`
fn parse_stat(line: &str) -> Option<PathStat> {
    let mut w = line.splitn(5, ' ');
    let mut num = |radix| u32::from_str_radix(w.next()?, radix).ok();
    let (uid, gid, mode) = (num(10)?, num(10)?, num(8)?);
    let changed = w.next()?.parse().ok()?;
    Some(PathStat { path: w.next()?.to_string(), uid, gid, mode, changed })
}

/// Read the key files of these accounts, as root when possible; `None` for an account whose files can't be read. One
/// command for many accounts: a server can have dozens.
pub fn read_key_files(accounts: &[PasswdEntry], authorized_keys_file: &str) -> Vec<Option<Vec<KeyFile>>> {
    let mut out = Vec::new();
    for chunk in accounts.chunks(100) {
        let paths: Vec<Vec<String>> = chunk.iter().map(|e| key_paths(e, authorized_keys_file)).collect();
        let all: Vec<String> = paths.iter().flatten().cloned().collect();
        if all.is_empty() {
            out.extend(chunk.iter().map(|_| Some(Vec::new())));
            continue;
        }
        let mut files = parse_key_files(&sys::read_script(READ_SCRIPT, &all, 60).0).into_iter();
        for wanted in &paths {
            let own: Vec<KeyFile> = files.by_ref().take(wanted.len()).collect();
            let complete = own.len() == wanted.len() && own.iter().zip(wanted).all(|(f, p)| &f.path == p && !f.unreadable);
            out.push(complete.then_some(own));
        }
    }
    out
}

/// Address and port this SSH session comes from.
pub fn session_client() -> Option<(IpAddr, u16)> {
    let connection = std::env::var("SSH_CONNECTION").ok()?;
    let mut words = connection.split_whitespace();
    Some((net::parse_ip(words.next()?)?, words.next()?.parse().ok()?))
}

/// The message is the one sshd logged for the login from this address and port with a key.
fn is_key_login(message: &str, user: &str, ip: IpAddr, port: u16) -> bool {
    parse_accepted(message)
        .is_some_and(|l| l.method == "publickey" && l.user == user && l.port == port && net::parse_ip(&l.from) == Some(ip))
}

/// When this very session logged in with a key, by sshd's log. As long as nothing changed since, nothing proves better that
/// a key works, whatever its file looks like.
pub fn session_key_login(user: &str) -> Option<i64> {
    let (ip, port) = session_client()?;
    let last_in = |log: &str| {
        let lines = log.lines().rev().filter_map(auth_log::moment_and_message);
        lines.into_iter().find(|(_, message)| is_key_login(message, user, ip, port)).map(|(at, _)| at)
    };
    let pattern = util::shell_single_quote(&format!("^Accepted publickey for .* port {} ", port));
    // _UID=0: any account can write a line that looks like sshd's
    let journal = sys::read_journal(&format!("-o short-iso _UID=0 -t sshd -t sshd-session -g {}", pattern));
    journal.and_then(|(out, _)| last_in(&out)).or_else(|| {
        // the journal of a busy server may not reach back to this login; rsyslog keeps files of its own
        let script = format!(
            "grep -hF ': Accepted publickey for ' /var/log/auth.log.1 /var/log/auth.log 2>/dev/null | grep -F ' port {} '; true",
            port
        );
        last_in(&sys::exec_root_or_user(&script))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blob(fields: &[&[u8]]) -> String {
        BASE64.encode(fields.iter().flat_map(|f| [&(f.len() as u32).to_be_bytes()[..], f].concat()).collect::<Vec<u8>>())
    }

    /// A key line whose binary form has the parts of a real one, the main one of `size` bytes.
    fn key(kind: &str, size: usize) -> String {
        let main = vec![0xff; size];
        let fields: &[&[u8]] = match kind {
            "ssh-rsa" => &[kind.as_bytes(), &[1, 0, 1], &[&[0], &main[..]].concat()],
            "sk-ssh-ed25519@openssh.com" => &[kind.as_bytes(), &main, b"ssh:"],
            _ => &[kind.as_bytes(), &main],
        };
        format!("{} {}", kind, blob(fields))
    }

    fn ctx() -> KeyContext<'static> {
        let now = sys::parse_date_days("2026-12-24").unwrap() * 86_400;
        KeyContext { now, client: net::parse_ip("203.0.113.7"), min_rsa_bits: 1024, algorithms: "", utc_expiry: true }
    }

    fn judge(line: &str) -> KeyUse {
        judge_key(&parse_key_line(line).unwrap(), ctx())
    }

    #[test]
    fn test_parse_key_lines() {
        assert_eq!(parse_key_line("  # comment"), None);
        assert_eq!(parse_key_line(""), None);
        let k = parse_key_line("ssh-ed25519 AAAA andy at home").unwrap();
        assert_eq!((k.kind.as_str(), k.key, k.comment.as_str()), ("ssh-ed25519", None, "andy at home"));
        let k = parse_key_line(r#"no-pty,from="10.0.0.0/8,!10.0.0.5",command="echo \"a, b\" c" ssh-rsa BBBB x"#).unwrap();
        assert_eq!(
            k.options,
            vec![
                ("no-pty".to_string(), String::new()),
                ("from".to_string(), "10.0.0.0/8,!10.0.0.5".to_string()),
                ("command".to_string(), "echo \"a, b\" c".to_string())
            ]
        );
        assert_eq!((k.kind.as_str(), k.key, k.comment.as_str()), ("ssh-rsa", None, "x"));
        // no terminal sequences out of another account's file
        assert_eq!(parse_key_line("ssh-ed25519 AAAA me\u{1b}[2J\u{7}").unwrap().comment, "me");
        assert!(matches!(judge("no-pty b\u{1b}[2Jc"), KeyUse::Broken(w) if w == "bc: not a key sshd can read"));
        assert!(matches!(judge("hello"), KeyUse::Broken(w) if w == "hello: not a key sshd can read"));
    }

    /// `ssh-keygen -lf` of OpenSSH 10.0 reads keys with the same function as sshd: these are its answers, except for the
    /// line with a line feed (`\r`) in it, which it cuts there and sshd doesn't.
    #[test]
    fn test_lines_are_read_the_way_sshd_does() {
        let big: Vec<u8> = [0, 0xc3].into_iter().chain((0..126u32).map(|i| (i * 37 + 11) as u8)).chain([1]).collect();
        let rsa = blob(&[b"ssh-rsa", &[1, 0, 1], &big]);
        let ed = "AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";
        const RSA: &str = "SHA256:0aNj8HSk4NbD3vzUHJAL++ugLdoL223d93Yc3tEjIcE";
        const ED: &str = "SHA256:ZkAslGjFiUHdGf/WUL8rQvkib4PTvQatUV0OUQSncCA";
        let read =
            |line: &str| parts(line).and_then(|p| Some((fingerprint(p.key.as_deref()?), p.options.to_string(), p.comment.to_string())));
        for (line, print, options, comment) in [
            (format!("ssh-ed25519 {ed} me at home"), ED, "", "me at home"),
            (format!("ssh-rsa {rsa}"), RSA, "", ""),
            // two other names for the same key, outside and inside
            (format!("rsa-sha2-512 {rsa} x"), RSA, "", "x"),
            (format!("no-pty rsa-sha2-256 {rsa} x"), RSA, "no-pty", "x"),
            (format!("rsa-sha2-256 {} x", blob(&[b"rsa-sha2-512", &[1, 0, 1], &big])), RSA, "", "x"),
            (format!("ssh-rsa {} x", blob(&[b"ssh-rsa", &[0, 0, 1, 0, 1], &[&[0, 0], &big[..]].concat()])), RSA, "", "x"),
            // blanks and tabs in between, and what C takes for white space in the text
            (format!(" \tssh-ed25519 \t  {ed}\t me"), ED, "", "me"),
            (format!("no-pty\tssh-ed25519  {ed}"), ED, "no-pty", ""),
            (format!("ssh-ed25519 {}\u{b}\u{c}\r{} x", &ed[..20], &ed[20..]), ED, "", "x"),
            (format!("ssh-ed25519 {ed}\r"), ED, "", ""),
            // it ends at a NUL
            (format!("ssh-ed25519 {ed}\0 x"), ED, "", ""),
            // the first key counts, and what looks like options or a key behind it is a comment
            (
                format!("rsa-sha2-512 {rsa} command=\"/usr/bin/gitea serv key-1\" ssh-ed25519 {ed}"),
                RSA,
                "",
                &format!("command=\"/usr/bin/gitea serv key-1\" ssh-ed25519 {ed}"),
            ),
            // a quote behind any backslash is part of the value
            (format!(r#"command="echo \"",no-pty ssh-ed25519 {ed}"#), ED, r#"command="echo \"",no-pty"#, ""),
            (format!(r#"command="a \\" b" ssh-ed25519 {ed}"#), ED, r#"command="a \\" b""#, ""),
        ] {
            assert_eq!(read(&line), Some((print.to_string(), options.to_string(), comment.to_string())), "{line:?}");
        }
        let sk = blob(&[b"webauthn-sk-ecdsa-sha2-nistp256@openssh.com", b"nistp256", &[4; 65], b"ssh:"]);
        let sk = parts(&format!("sk-ecdsa-sha2-nistp256@openssh.com {sk}")).map(|p| (p.kind.into_owned(), p.key.unwrap()));
        let plain = blob(&[b"sk-ecdsa-sha2-nistp256@openssh.com", b"nistp256", &[4; 65], b"ssh:"]);
        assert_eq!(sk, Some(("sk-ecdsa-sha2-nistp256@openssh.com".to_string(), BASE64.decode(plain).unwrap())));

        // none of these lets anybody in
        for line in [
            format!("SSH-ED25519 {ed} x"),
            format!("rsa {rsa} x"),
            format!("ssh-ed25519 {rsa} x"),
            format!("ssh-ed25519-cert-v01@openssh.com {ed} x"),
            format!("rsa-sha2-256-cert-v01@openssh.com {rsa} x"),
            format!("ssh-rsa {} x", blob(&[b"rsa", &[1, 0, 1], &big])),
            format!("ssh-rsa {}= x", rsa.trim_end_matches('=')),
            format!("ssh-ed25519 {}\u{a0}{} x", &ed[..20], &ed[20..]),
            format!("ssh-ed25519 {ed}AAAA x"),
            format!("\u{b}ssh-ed25519 {ed} x"),
            format!("no-pty\" ssh-ed25519 {ed} x"),
            format!(r#"environment="A=\\" ssh-ed25519 {ed} x"#),
            format!("ssh-ed25519\r {ed} x"),
            format!("no-pty no-pty ssh-ed25519 {ed} x"),
            "ssh-ed25519".to_string(),
            // cut off between two parts, one too many, a number that looks negative, another curve
            format!("ssh-ed25519 {} x", blob(&[b"ssh-ed25519"])),
            format!("ssh-ed25519 {} x", blob(&[b"ssh-ed25519", &[7; 31]])),
            format!("ssh-rsa {} x", blob(&[b"ssh-rsa", &[1, 0, 1]])),
            format!("ssh-rsa {} x", blob(&[b"ssh-rsa", &[1, 0, 1], &big, b"x"])),
            format!("ssh-rsa {} x", blob(&[b"ssh-rsa", &[1, 0, 1], &big[1..]])),
            format!("ecdsa-sha2-nistp256 {} x", blob(&[b"ecdsa-sha2-nistp256", b"nistp384", &[4; 97]])),
            format!("ecdsa-sha2-nistp256 {} x", blob(&[b"ecdsa-sha2-nistp256", b"nistp256", &[4; 64]])),
        ] {
            assert!(parts(&line).is_some_and(|p| p.key.is_none()), "{line:?}");
        }
        for nothing in ["", " \t", "\r", "# ssh-rsa AAAA", " \t# x", "\0ssh-rsa AAAA"] {
            assert_eq!(parts(nothing), None, "{nothing:?}");
        }
    }

    #[test]
    fn test_only_keys_that_open_a_session_count() {
        let ed = key("ssh-ed25519", 32);
        assert_eq!(judge(&format!("{} andy", ed)), KeyUse::Full);
        assert_eq!(judge(&key("sk-ssh-ed25519@openssh.com", 32)), KeyUse::Full);
        assert_eq!(judge(&key("ssh-rsa", 256)), KeyUse::Full);
        for (line, why) in [
            (key("ssh-rsa", 96), "768 bits"),
            (key("ssh-dss", 128), "DSA"),
            ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIcutoff laptop".to_string(), "damaged"),
            ("hello world".to_string(), "not a key"),
            (format!("expiry-time=\"20261101\" {}", ed), "expired on 2026-11-01"),
            (format!("expiry-time=\"soon\" {}", ed), "not a date"),
            (format!("expiry-time=\"20301231\",expiry-time=\"20261101\" {}", ed), "expired on 2026-11-01"),
            (format!("expiry-time=\"20261101\",expiry-time=\"20301231\" {}", ed), "expired on 2026-11-01"),
            (format!("expiry-time=\"20301231\",expiry-time=\"x\" {}", ed), "not a date"),
        ] {
            assert!(matches!(judge(&line), KeyUse::Broken(w) if w.contains(why)), "{} → {:?}", line, judge(&line));
        }
        assert_eq!(judge(&format!("expiry-time=\"20270101\" {}", ed)), KeyUse::Full);
        // OpenSSH 8.4 and 8.9 (Debian 11, Ubuntu 22.04)
        let old = |until: &str| {
            let line = parse_key_line(&format!("expiry-time=\"{}\" {} old", until, ed)).unwrap();
            judge_key(&line, KeyContext { utc_expiry: false, ..ctx() })
        };
        assert_eq!(old("20301231"), KeyUse::Full);
        for until in ["20301231Z", "203012312359utc"] {
            let why = format!("old: expiry-time \"{}\" is not a date sshd reads: Z and UTC need OpenSSH 9.1", until);
            assert_eq!(old(until), KeyUse::Broken(why));
        }
        // the cloud images' root key: it only prints "please login as ..."
        let root = format!(r#"no-port-forwarding,command="echo 'Please login as the user \"ubuntu\"'" {} cloud"#, ed);
        assert!(matches!(judge(&root), KeyUse::Limited(w) if w == "cloud: runs one fixed command only"));
        assert!(matches!(judge(&format!("from=\"10.0.0.0/8\" {}", ed)), KeyUse::Limited(w) if w.contains("not where you are now")));
        assert_eq!(judge(&format!("from=\"203.0.113.0/24\" {}", ed)), KeyUse::Full, "this session's address is in the list");
        assert_eq!(judge(&format!("cert-authority {}", ed)), KeyUse::Authority);
    }

    #[test]
    fn test_keys_sshd_refuses() {
        let ed = key("ssh-ed25519", 32);
        let cert = key("ssh-ed25519-cert-v01@openssh.com", 32);
        for (line, why) in [
            (format!("from=203.0.113.7 {}", ed), "the value of from is not in double quotes"),
            (format!("no-port-fowarding {}", ed), "sshd knows no option no-port-fowarding"),
            (format!("permit-pty {}", ed), "sshd knows no option permit-pty"),
            (format!("no-pty=\"x\" {}", ed), "takes no value"),
            (format!("from=\"203.0.113.7\",from=\"10.0.0.0/8\" {}", ed), "the option from is there twice"),
            (format!("command=\"a\"no-pty {}", ed), "no comma after the option command"),
            (format!("from=\"203.0.113.7/24\" {}", ed), "from= holds 203.0.113.7/24, which is no network"),
            (format!("principals=\"andy\" {}", ed), "belongs to a certificate authority"),
            (cert, "a certificate"),
            (key("ssh-foo", 32), "sshd knows no key type ssh-foo"),
            (format!("command=\"no end {}", ed), "not a key"),
            (format!("from=\"203.0.113.7,\" {}", ed), "from= holds an empty entry: sshd refuses the key"),
            (format!("from=\"\" {}", ed), "from= holds an empty entry"),
            (format!("permitopen=\"db.example\" {}", ed), "sshd can't read permitopen=\"db.example\", so sshd refuses the key"),
            (format!("permitopen=\"localhost:99999\" {}", ed), "sshd can't read permitopen"),
            (format!("permitopen=\"2001:db8::1:80\" {}", ed), "sshd can't read permitopen"),
            (format!("permitlisten=\"0\" {}", ed), "sshd can't read permitlisten"),
            (format!("environment=\"FOO\" {}", ed), "sshd can't read environment"),
            (format!("environment=\"A-B=c\" {}", ed), "sshd can't read environment"),
            (format!("tunnel=\"x\" {}", ed), "sshd can't read tunnel"),
        ] {
            assert!(matches!(judge(&line), KeyUse::Broken(w) if w.contains(why)), "{} → {:?}", line, judge(&line));
        }
        // valid, though unusual
        let (kind, blob) = ed.split_once(' ').unwrap();
        for line in [
            format!("{}  \t{}  laptop", kind, blob),
            format!("expiry-time=\"20300101UTC\" {}", ed),
            format!("expiry-time=\"20300101Z\",restrict,PTY,No-User-RC {}", ed),
            format!("no-pty,  {}", ed),
            format!("environment=\"A=b\",environment=\"C=d\" {}", ed),
            format!("from=\"203.0.113.0/24,!203.0.113.9,vpn.example\" {}", ed),
            format!("permitopen=\"127.0.0.1:5432\",permitopen=\"[2001:db8::1]:*\",permitopen=\"db:postgresql\" {}", ed),
            format!("permitlisten=\"8080\",permitlisten=\"localhost:0x\",tunnel=\"0\" {}", ed).replace("0x", "9090"),
            format!("tunnel=\"ANY\",environment=\"LANG=C=D\" {}", ed),
        ] {
            assert_eq!(judge(&line), KeyUse::Full, "{}", line);
        }
        let k = parse_key_line(&format!("{}  \t{}  laptop", kind, blob)).unwrap();
        assert_eq!((k.key, k.comment.as_str()), (BASE64.decode(blob).ok(), "laptop"));
        let spaced = judge(&format!("from=\"10.0.0.0/8, 203.0.113.7\" {}", ed));
        assert!(
            matches!(&spaced, KeyUse::Limited(w) if w.contains("write the list without") && w.ends_with("not where you are now")),
            "{:?}",
            spaced
        );

        // what `PubkeyAcceptedAlgorithms` leaves out
        let with = |algorithms: &str, line: &str| judge_key(&parse_key_line(line).unwrap(), KeyContext { algorithms, ..ctx() });
        let rsa = key("ssh-rsa", 256);
        assert_eq!(judge(&rsa.replacen("ssh-rsa", "rsa-sha2-512", 1)), KeyUse::Full, "or is listed under it");
        assert_eq!(with("ssh-ed25519,rsa-sha2-512", &rsa), KeyUse::Full, "an RSA key signs under this name");
        assert!(
            matches!(with("ssh-ed25519,ssh-ed25519-cert-v01@openssh.com", &rsa), KeyUse::Broken(w) if w.contains("PubkeyAcceptedAlgorithms"))
        );
        assert!(matches!(with("rsa-sha2-512", &ed), KeyUse::Broken(_)));
        assert_eq!((with("*ed25519*", &ed), with("-ssh-ed25519", &ed)), (KeyUse::Full, KeyUse::Full), "a part of a list says nothing");
        assert_eq!(with("ssh-new@openssh.com", &key("ssh-new@openssh.com", 32)), KeyUse::Full, "a type this sshd knows");
    }

    fn entry(name: &str, uid: u32) -> PasswdEntry {
        PasswdEntry { name: name.into(), uid, gid: uid, home: format!("/home/{}", name), shell: "/bin/bash".into() }
    }

    fn file(uid: u32, mode: u32, folder_mode: u32) -> KeyFile {
        let stat = |path: &str, uid, mode| PathStat { path: path.into(), uid, gid: uid, mode, changed: 100 };
        KeyFile {
            path: "/home/andy/.ssh/authorized_keys".into(),
            file: Some(stat("/home/andy/.ssh/authorized_keys", uid, mode)),
            folders: vec![
                stat("/home/andy/.ssh", uid, folder_mode),
                stat("/home/andy", 1000, 0o750),
                stat("/home", 0, 0o755),
                stat("/", 0, 0o755),
            ],
            content: format!("{} andy\n", key("ssh-ed25519", 32)),
            ..Default::default()
        }
    }

    #[test]
    fn test_file_owner_and_permissions_like_sshd() {
        let passwd = vec![entry("root", 0), entry("andy", 1000), entry("bob", 1001)];
        let groups = vec![
            GroupEntry { name: "andy".into(), gid: 1000, members: Vec::new() },
            GroupEntry { name: "staff".into(), gid: 50, members: vec!["andy".into(), "bob".into()] },
        ];
        let account = Account { entry: &passwd[1], passwd: &passwd, groups: &groups, strict: true };
        let report = |f: KeyFile| judge_files(&[f], &account, ctx());
        assert_eq!(report(file(1000, 0o600, 0o700)).usable, 1);
        // written by `sudo tee`: root owns it and andy can't read it, so sshd can't either
        let r = report(file(0, 0o600, 0o700));
        assert!(r.usable == 0 && r.broken.first[0].starts_with("andy can't read /home/andy/.ssh"), "{:?}", r);
        assert_eq!(report(file(0, 0o644, 0o755)).usable, 1, "owned by root and readable is fine");
        let r = report(file(1000, 0o666, 0o700));
        assert!(r.usable == 0 && r.broken.first[0].contains("can be changed by others"), "{:?}", r);
        assert_eq!(report(file(1000, 0o664, 0o775)).usable, 1, "writable by a group of their own: Debian's sshd accepts it");
        let mut shared = file(1000, 0o664, 0o700);
        shared.file.as_mut().unwrap().gid = 50;
        assert_eq!(report(shared.clone()).usable, 0, "the group has other members");
        let lax = Account { strict: false, ..account };
        assert_eq!(judge_files(&[shared], &lax, ctx()).usable, 1, "StrictModes no");
        let missing = KeyFile { path: "/home/andy/.ssh/authorized_keys2".into(), ..Default::default() };
        assert_eq!(judge_files(&[missing], &lax, ctx()), KeyReport::default());
        let pipe = KeyFile { content: String::new(), not_a_file: true, ..file(1000, 0o600, 0o700) };
        assert!(judge_files(&[pipe], &lax, ctx()).broken.first[0].ends_with("is not a regular file: sshd ignores it"));
    }

    #[test]
    fn test_reports_stay_small_and_know_the_last_change() {
        let passwd = vec![entry("root", 0), entry("andy", 1000)];
        let account = Account { entry: &passwd[1], passwd: &passwd, groups: &[], strict: true };
        let report = |files: &[KeyFile]| judge_files(files, &account, ctx());
        let many = KeyFile { content: "x\n".repeat(50_000), ..file(1000, 0o600, 0o700) };
        let r = report(&[many]);
        assert_eq!((r.total(), r.refused(), r.working(), r.broken.first.len(), r.problems(5).len()), (50_000, 50_000, 0, Reasons::KEPT, 5));
        // the account names its folders: nothing of that reaches the terminal as it is
        let mut odd = file(1000, 0o600, 0o777);
        odd.folders[0].path = "/home/andy/\u{1b}[2Jx".into();
        odd.folders[0].changed = 300;
        let r = report(&[odd]);
        assert_eq!(
            r.broken.first,
            [
                "sshd ignores /home/andy/.ssh/authorized_keys: /home/andy/x can be changed by others (owner or write permission, StrictModes)"
            ]
        );
        assert_eq!(r.changed, 300, "the folder was opened to others after the login");
        // the folder of a file that is not there says something only when no key is left anywhere
        let missing = KeyFile { path: "/home/andy/.ssh/authorized_keys2".into(), missing_since: 400, ..Default::default() };
        assert_eq!(report(&[file(1000, 0o600, 0o700), missing.clone()]).changed, 100);
        assert_eq!(report(&[KeyFile { content: String::new(), ..file(1000, 0o600, 0o700) }, missing]).changed, 400);
    }

    #[test]
    fn test_this_sessions_own_login() {
        let ip = net::parse_ip("203.0.113.7").unwrap();
        let line = "Accepted publickey for andy from 203.0.113.7 port 50022 ssh2: ED25519 SHA256:abc";
        assert!(is_key_login(line, "andy", ip, 50022));
        assert!(!is_key_login(line, "bob", ip, 50022) && !is_key_login(line, "andy", ip, 50023));
        assert!(!is_key_login("Accepted password for andy from 203.0.113.7 port 50022 ssh2", "andy", ip, 50022));
        // a client chooses the name it tries: it can't write a login into the log
        assert!(!is_key_login(&format!("Invalid user {} from 198.51.100.9 port 50022", line), "andy", ip, 50022));
    }

    #[test]
    fn test_key_paths() {
        let andy = entry("andy", 1000);
        assert_eq!(
            key_paths(&andy, ".ssh/authorized_keys /etc/ssh/keys/%u %h/k-%U none"),
            ["/home/andy/.ssh/authorized_keys", "/etc/ssh/keys/andy", "/home/andy/k-1000"]
        );
    }

    #[test]
    fn test_read_script_and_parser() {
        let dir = std::env::temp_dir().join(format!("sq-keys-{}", std::process::id()));
        std::fs::create_dir_all(dir.join(".ssh")).unwrap();
        let path = dir.join(".ssh/authorized_keys");
        std::fs::write(&path, "# mine\nssh-ed25519 AAAA a b").unwrap();
        let real = std::fs::canonicalize(&path).unwrap();
        let out = std::process::Command::new("sh")
            .args(["-c", READ_SCRIPT, "sh", &path.to_string_lossy(), &format!("{}2", path.display())])
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        // GNU stat only: on macOS the script has nothing to run on
        if cfg!(target_os = "linux") {
            let files = parse_key_files(&text);
            assert_eq!(files.len(), 2, "{}", text);
            assert_eq!(files[0].file.as_ref().unwrap().path, real.to_string_lossy());
            assert_eq!(files[0].folders.last().unwrap().path, "/");
            assert_eq!(files[0].content, "# mine\nssh-ed25519 AAAA a b\n");
            assert!(files[1].file.is_none(), "the second file does not exist");
            let now = sys::epoch_now() as i64;
            let recent = |at: i64| (now - 600..=now + 5).contains(&at);
            assert!(recent(files[0].file.as_ref().unwrap().changed) && recent(files[1].missing_since), "{:?}", files);
        }
        // what an account can put there to stop a review or to eat the memory of the server
        if cfg!(target_os = "linux") {
            let odd = |make: &str| {
                std::fs::remove_file(&path).unwrap();
                let q = util::shell_single_quote(&path.to_string_lossy());
                assert!(!util::exec(&format!("{} {}", make, q), false, false).0, "{}", make);
                parse_key_files(&sys::read_script(READ_SCRIPT, &[path.to_string_lossy().to_string()], 20).0).remove(0)
            };
            let started = std::time::Instant::now();
            for make in ["mkfifo", "ln -s /dev/zero", "ln -s /dev/tty", "ln -s /"] {
                let f = odd(make);
                assert!(f.not_a_file && f.file.is_some() && f.content.is_empty(), "{}: {:?}", make, f);
            }
            let big = odd("truncate -s 5M");
            assert!(big.unreadable && big.content.is_empty(), "more than any account needs");
            assert!(started.elapsed().as_secs() < 5);

            // a link to a name with a line break: sshd follows it, and the answer would be read as something else
            for name in ["keys\n", "x\nF y"] {
                let real = dir.join(name);
                std::fs::write(&real, "ssh-ed25519 AAAA a\n").unwrap();
                std::fs::remove_file(&path).unwrap();
                std::os::unix::fs::symlink(&real, &path).unwrap();
                let args = [path.to_string_lossy().to_string(), dir.join("other").to_string_lossy().to_string()];
                let files = parse_key_files(&sys::read_script(READ_SCRIPT, &args, 20).0);
                assert_eq!(files.len(), 2, "{:?}", files);
                assert!(files[0].unreadable && files[0].file.is_none() && !files[1].unreadable, "{:?}", files);
            }

            // a home folder that sq may not open: nobody knows what is in there. What is not there is not there
            use std::os::unix::fs::PermissionsExt;
            let home = dir.join("closed");
            std::fs::create_dir_all(home.join(".ssh")).unwrap();
            std::fs::write(home.join("file"), "x").unwrap();
            std::os::unix::fs::symlink("loop", home.join("loop")).unwrap();
            let names = [".ssh/authorized_keys", "none/authorized_keys", "file/authorized_keys", "loop/authorized_keys"];
            let args = names.map(|n| util::shell_single_quote(&home.join(n).to_string_lossy())).join(" ");
            // (not as root, who may open it)
            let read = || util::exec(&format!("set -- {}\n{}", args, READ_SCRIPT), false, false).1;
            let unknown = || parse_key_files(&read()).iter().map(|f| f.unreadable).collect::<Vec<_>>();
            assert_eq!(unknown(), [false; 4]);
            std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o000)).unwrap();
            // (the folder of the tests can be root's own)
            if std::fs::read_dir(&home).is_err() {
                assert_eq!(unknown(), [true; 4]);
            }
            std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(parse_key_files("F /x\nU\n")[0].unreadable);
        assert_eq!(parse_key_files("F /x\n"), vec![KeyFile { path: "/x".into(), ..Default::default() }]);
    }
}

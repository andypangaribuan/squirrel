/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! `sq linux certs` — TLS certificates that run out, before the visitors notice (review only).
//!
//! The day a certificate ends is known for months, and it still takes sites down: the renewal stopped working and
//! nobody saw it, or it worked and the web server was never told to load the new file. So two things are compared:
//! - what is on disk: Let's Encrypt's folder, the files named in the nginx, Apache, HAProxy, Postfix and Dovecot
//!   configuration, and the storage of Caddy, Traefik and Apache's mod_md; for programs in containers too;
//! - what is really served: the ports that speak TLS are asked for their certificate, from this server itself
//!   (`openssl s_client` to a local address, a few at a time). Nothing goes to the internet.
//!
//! Certificates are read with the small parser below, so the files can be judged without openssl. Private keys often
//! sit in the same file (HAProxy, Traefik's acme.json): the root shell prints only the certificates of a file, so a key
//! never reaches sq.
//!
//! A program in a container is read through `/proc/<pid>/root`, the files as that container sees them. Nothing is run
//! inside it. A link with an absolute target means a path inside the container, so links are followed by hand.
//!
//! How long is long enough? Let's Encrypt's 90-day certificates are renewed 30 days before the end, the 6-day ones after
//! about half of their life. Both limits are therefore a share of the lifetime, with 21 and 7 days as the most.

use super::docker;
use super::firewall::{self, Listener};
use super::jobs::{Programs, jobs_that_call};
use super::net;
use super::proc::{container_id, container_name, in_guest_system, read_files, service_of};
use super::sys::{self, Finding, read_script};
use crate::color;
use crate::util::{self, printable, shell_word};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const CMD: &str = "sq linux certs";
const DAY: i64 = 86_400;
/// Ports asked in one run, and questions in total: this is a look, not a scan.
const MAX_PORTS: usize = 20;
const MAX_ASKS: usize = 120;
/// Questions on their way at the same time.
const PARALLEL: usize = 4;
/// Seconds a port may take to answer.
const ASK_SECS: u32 = 5;
/// No new question after this long: a row of silent ports must not hold up the review.
const ASK_BUDGET: Duration = Duration::from_secs(10);
/// A renewed certificate that is not served yet is no news on the first day: some servers reload once a night.
const RELOAD_GRACE: i64 = DAY;
/// So long after its end, a certificate in the storage of Caddy, Traefik or mod_md may still be the one that is served.
/// Later it is one of a site that is gone (Caddy deletes it after two weeks).
const STORED_AFTER_END: i64 = 30 * DAY;
const LIVE_DIR: &str = "/etc/letsencrypt/live";
const LINEAGES: &str = "/etc/letsencrypt/live/*/fullchain.pem";

/// Ports that speak TLS by convention: asked first, and also when only this server can reach them.
const TLS_PORTS: &[u16] = &[443, 465, 636, 853, 990, 993, 995, 2376, 4443, 5061, 5349, 5671, 6443, 8443, 8883, 9443, 10443];
/// Mail ports where the connection starts in plain text and switches to TLS: (port, openssl's name for it).
const STARTTLS_PORTS: &[(u16, &str)] = &[(25, "smtp"), (110, "pop3"), (143, "imap"), (587, "smtp")];
/// Ports that carry TLS from the first byte wherever they are used. A server that gives no answer there is worth a line.
const WEB_AND_MAIL_PORTS: &[u16] = &[443, 465, 993, 995];
/// Ports of protocols without a web certificate. A question they don't understand counts as a failed connection there
/// (MySQL locks an address out after enough of them).
const OTHER_PORTS: &[u16] = &[
    21, 22, 23, 53, 80, 111, 139, 445, 873, 1433, 1521, 2049, 2181, 2375, 3306, 3389, 4369, 5432, 5672, 5900, 6379, 8080, 9042, 9092,
    11211, 26379, 27017, 27018, 27019, 33060, // the cluster ports of Docker Swarm and etcd: their certificates renew themselves
    2377, 2379, 2380, 7946,
];
/// Programs that are never asked: sshd and databases count the failed connection, and a tunnel would pass the question
/// on to another machine.
const NOT_ASKED: &[&str] = &[
    "sshd",
    "sshd-session",
    "ssh",
    "autossh",
    "socat",
    "kubectl",
    "cloudflared",
    "cloud-sql-proxy",
    "cloud_sql_proxy",
    "postgres",
    "postmaster",
    "mysqld",
    "mariadbd",
    "mongod",
    "mongos",
    "redis-server",
    "valkey-server",
    "memcached",
    "systemd-resolve",
    "dnsmasq",
    "named",
    "unbound",
    "rpcbind",
    "rpc.statd",
    "rpc.mountd",
    "smbd",
    "nmbd",
    "epmd",
    "chronyd",
    "sq",
];
/// The same for containers, by a word in the name or the image.
const TUNNEL_IMAGES: &[&str] =
    &["autossh", "openssh", "sshd", "tunnel", "socat", "cloudflared", "cloud-sql-proxy", "cloud_sql_proxy", "cloud-sdk", "kubectl"];

// ---------------------------------------------------------------------------------------------------------------------
// Certificates
// ---------------------------------------------------------------------------------------------------------------------

/// How much of its life a certificate has left.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stage {
    Fine,
    /// It should have been renewed by now.
    Soon,
    /// Days, or for a short-lived certificate hours, before the end.
    Critical,
    Expired,
}

/// A certificate, as far as sq needs it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Cert {
    /// SHA-256 of the certificate: two files with the same one hold the same certificate.
    pub id: String,
    /// The common name, or the organisation when it has none.
    pub subject: String,
    /// Who signed it, by organisation (`Let's Encrypt`).
    pub issuer: String,
    /// The host names and addresses it is valid for.
    pub names: Vec<String>,
    /// Unix time.
    pub not_before: i64,
    pub not_after: i64,
    /// Signed by itself: browsers warn about it, your own programs may be fine with it.
    pub self_signed: bool,
}

/// The first DER element of `input`: `(tag, content, what follows)`.
fn der(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (first as usize, rest)
    } else {
        // the length itself takes 1 to 4 bytes; more than that is no certificate
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let (bytes, rest) = rest.split_at(n);
        (bytes.iter().fold(0usize, |v, b| v << 8 | *b as usize), rest)
    };
    (rest.len() >= len).then(|| (tag, &rest[..len], &rest[len..]))
}

/// The elements inside a DER sequence or set.
fn der_items(mut content: &[u8]) -> Vec<(u8, &[u8])> {
    let mut items = Vec::new();
    while let Some((tag, inner, rest)) = der(content) {
        items.push((tag, inner));
        content = rest;
    }
    items
}

/// `UTCTime` (`261224135354Z`) or `GeneralizedTime` (`20261224135354Z`) → Unix time.
fn der_time(tag: u8, raw: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(raw).ok()?.strip_suffix('Z')?;
    let (year, rest) = match tag {
        0x17 => {
            let y: i64 = text.get(..2)?.parse().ok()?;
            (if y >= 50 { 1900 + y } else { 2000 + y }, text.get(2..)?)
        }
        0x18 => (text.get(..4)?.parse().ok()?, text.get(4..)?),
        _ => return None,
    };
    let num = |at: usize| rest.get(at..at + 2)?.parse::<u32>().ok();
    let (month, day, hour, minute, second) = (num(0)?, num(2)?, num(4)?, num(6)?, num(8).unwrap_or(0));
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    Some(sys::days_from_civil(year, month, day) * DAY + (hour * 3_600 + minute * 60 + second) as i64)
}

/// Host names in one certificate; Let's Encrypt gives out 100 at most.
const MAX_NAMES: usize = 2_000;
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const OID_ORGANISATION: &[u8] = &[0x55, 0x04, 0x0a];
const OID_ALT_NAMES: &[u8] = &[0x55, 0x1d, 0x11];

/// One part of a distinguished name (`CN`, `O`); the last one when there are several.
fn name_part(name: &[u8], oid: &[u8]) -> Option<String> {
    let mut found = None;
    for (_, set) in der_items(name) {
        for (_, pair) in der_items(set) {
            if let [(0x06, id), (tag, value), ..] = der_items(pair)[..]
                && id == oid
            {
                found = Some(if tag == 0x1e {
                    // BMPString: two bytes per character
                    let units: Vec<u16> = value.as_chunks::<2>().0.iter().map(|b| u16::from_be_bytes(*b)).collect();
                    String::from_utf16_lossy(&units)
                } else {
                    String::from_utf8_lossy(value).to_string()
                });
            }
        }
    }
    found.map(|s| printable(&s, 80)).filter(|s| !s.is_empty())
}

/// The host names and addresses in the "subject alternative name" extension.
fn alt_names(extensions: &[u8]) -> Vec<String> {
    let Some((_, list, _)) = der(extensions) else {
        return Vec::new();
    };
    let Some(value) = der_items(list).into_iter().find_map(|(_, ext)| {
        let parts = der_items(ext);
        (parts.first() == Some(&(0x06, OID_ALT_NAMES))).then(|| parts.last().map(|(_, v)| *v)).flatten()
    }) else {
        return Vec::new();
    };
    let Some((_, names, _)) = der(value) else {
        return Vec::new();
    };
    der_items(names)
        .into_iter()
        .take(MAX_NAMES)
        .filter_map(|(tag, raw)| match (tag, raw.len()) {
            (0x82, _) => Some(printable(&String::from_utf8_lossy(raw), 253).to_ascii_lowercase()),
            (0x87, 4) => Some(std::net::Ipv4Addr::from(<[u8; 4]>::try_from(raw).ok()?).to_string()),
            (0x87, 16) => Some(std::net::Ipv6Addr::from(<[u8; 16]>::try_from(raw).ok()?).to_string()),
            _ => None,
        })
        .filter(|n| !n.is_empty())
        .collect()
}

pub fn parse_der(raw: &[u8]) -> Option<Cert> {
    let (_, certificate, _) = der(raw)?;
    let (_, body, _) = der(certificate)?;
    let mut fields = der_items(body);
    // [0] version comes first, except in a version 1 certificate
    if fields.first()?.0 == 0xa0 {
        fields.remove(0);
    }
    let [_serial, _algorithm, (0x30, issuer), (0x30, validity), (0x30, subject), ..] = fields[..] else {
        return None;
    };
    let [(from_tag, from), (to_tag, to)] = der_items(validity)[..] else {
        return None;
    };
    let extensions = fields.iter().find(|(tag, _)| *tag == 0xa3).map(|(_, e)| *e).unwrap_or_default();
    Some(Cert {
        id: format!("{:x}", Sha256::digest(raw)),
        subject: name_part(subject, OID_COMMON_NAME).or_else(|| name_part(subject, OID_ORGANISATION)).unwrap_or_default(),
        issuer: name_part(issuer, OID_ORGANISATION).or_else(|| name_part(issuer, OID_COMMON_NAME)).unwrap_or_default(),
        names: alt_names(extensions),
        not_before: der_time(from_tag, from)?,
        not_after: der_time(to_tag, to)?,
        self_signed: issuer == subject,
    })
}

/// The first certificate of a PEM text: the server's own. The ones after it are its issuers.
pub fn parse_pem(text: &str) -> Option<Cert> {
    let body = text.split("-----BEGIN CERTIFICATE-----").nth(1)?.split("-----END CERTIFICATE-----").next()?;
    let packed: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    parse_der(&BASE64.decode(packed).ok()?)
}

/// A name with at least one dot that a visitor could type: not `localhost`, not a wildcard.
fn is_host_name(name: &str) -> bool {
    name.contains('.')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || "-._".contains(c))
        && !name.starts_with(['-', '.'])
        && name.parse::<std::net::IpAddr>().is_err()
}

/// What stands before the domain in a question for a wildcard.
const MADE_UP: &str = "sq+check.";

/// A name below a wildcard (`*.example.com`). It is made up, so it has a `+`, which no authority accepts in a name: a
/// server that gets certificates on demand (Caddy) must not take the question for a reason to order one.
fn below_wildcard(name: &str) -> Option<String> {
    name.strip_prefix("*.").filter(|rest| is_host_name(rest)).map(|rest| format!("{}{}", MADE_UP, rest))
}

/// The names to ask a server for, out of the ones in a configuration or a certificate: the host names, then one below each
/// wildcard.
fn names_to_ask<'a>(names: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let (mut hosts, mut below) = (Vec::new(), Vec::new());
    for name in names {
        if is_host_name(name) {
            hosts.push(name.to_string());
        } else {
            below.extend(below_wildcard(name));
        }
    }
    hosts.extend(below);
    hosts
}

/// The name as somebody knows it: `sq+check.example.com` stands for `*.example.com`.
fn known_as(name: &str) -> String {
    name.strip_prefix(MADE_UP).map_or_else(|| name.to_string(), |rest| format!("*.{}", rest))
}

/// Does a name in a certificate (`example.com`, `*.example.com`) stand for this host?
fn name_covers(pattern: &str, host: &str) -> bool {
    match pattern.strip_prefix("*.") {
        // a wildcard stands for exactly one label
        Some(rest) => host.split_once('.').is_some_and(|(_, parent)| parent.eq_ignore_ascii_case(rest)),
        None => pattern.eq_ignore_ascii_case(host),
    }
}

impl Cert {
    /// The name people know it by: the common name when it is one of the host names, else the first host name.
    pub fn label(&self) -> String {
        if self.names.is_empty() || self.names.contains(&self.subject) { self.subject.clone() } else { self.names[0].clone() }
    }

    pub fn stage(&self, now: i64) -> Stage {
        let (life, left) = ((self.not_after - self.not_before).max(1), self.not_after - now);
        // of a 90-day certificate: 21 and 7 days
        if left <= 0 {
            Stage::Expired
        } else if left < (7 * DAY).min(life * 7 / 90) {
            Stage::Critical
        } else if left < (21 * DAY).min(life * 7 / 30) {
            Stage::Soon
        } else {
            Stage::Fine
        }
    }

    fn covers(&self, host: &str) -> bool {
        self.names.iter().any(|n| name_covers(n, host)) || (self.names.is_empty() && self.subject.eq_ignore_ascii_case(host))
    }

    /// The names and wildcards that say which site it is for: `localhost` and addresses don't.
    fn site_names(&self) -> impl Iterator<Item = &str> {
        self.names.iter().map(String::as_str).filter(|n| is_host_name(n.trim_start_matches("*.")))
    }

    /// Both are for the same site: they share a host name.
    fn shares_name(&self, other: &Cert) -> bool {
        // each of them can have two thousand
        let names: HashSet<&str> = other.site_names().collect();
        self.site_names().any(|n| names.contains(n))
    }

    /// A name to ask a server for this certificate with: one of its own, or one below its wildcard.
    fn ask_name(&self) -> Option<String> {
        let own = self.names.iter().find(|n| is_host_name(n)).cloned();
        own.or_else(|| self.names.iter().find_map(|n| below_wildcard(n)))
    }

    fn ask_names(&self) -> Vec<String> {
        names_to_ask(self.names.iter().map(String::as_str))
    }

    /// `expired 3 days ago (2026-12-21)`, `runs out in 14 hours (2026-12-25 03:12 UTC)`
    fn when(&self, now: i64) -> String {
        let left = self.not_after - now;
        let date = match left {
            // hours matter here
            l if (0..2 * DAY).contains(&l) => format!("{} UTC", &sys::format_utc_calendar(self.not_after as u64)[..16]),
            _ => sys::format_date(self.not_after.div_euclid(DAY)),
        };
        if left <= 0 { format!("expired {} ({})", sys::ago(-left), date) } else { format!("runs out in {} ({})", span(left), date) }
    }
}

/// `12 days`, `14 hours`, `35 minutes`
fn span(secs: i64) -> String {
    match secs {
        s if s >= 2 * DAY => format!("{} days", s / DAY),
        s if s >= 7_200 => format!("{} hours", s / 3_600),
        s => format!("{} minutes", (s / 60).max(1)),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Configurations that name other files
// ---------------------------------------------------------------------------------------------------------------------

/// `path` as the configuration in the folder `base` means it.
fn absolute(base: &str, path: &str) -> String {
    if path.starts_with('/') { path.to_string() } else { format!("{}/{}", base.trim_end_matches('/'), path) }
}

fn parent_dir(path: &str) -> String {
    Path::new(path).parent().map(|p| p.to_string_lossy().to_string()).unwrap_or_default()
}

/// The most sq takes of one program's configuration, in bytes: of its text, and of the parts sq keeps of it. That text
/// can be somebody else's (a container's), and one that includes itself, or builds a name out of itself again and
/// again, would take all the memory there is. A server with two thousand sites stays far below.
const MAX_TEXT: usize = 8 << 20;
const MAX_KEPT: usize = 32 << 20;
const MAX_SITES: usize = 5_000;
/// One word of it, with its variables filled in.
const MAX_WORD: usize = 4_096;

/// Counts down what may still be kept.
#[derive(Debug)]
pub struct Budget {
    left: usize,
    /// Something had to be left out.
    cut: bool,
    /// Certificates whose file only the running program knows, as they are written: `/etc/ssl/$ssl_server_name.pem`.
    open: BTreeSet<String>,
}

impl Budget {
    fn new(left: usize) -> Self {
        Self { left, cut: false, open: BTreeSet::new() }
    }

    /// Is there room for so many bytes more?
    fn take(&mut self, bytes: usize) -> bool {
        let fits = bytes <= self.left;
        self.left = if fits { self.left - bytes } else { 0 };
        self.cut |= !fits;
        fits
    }

    /// The same for words: each one costs about 40 bytes on top of its text.
    fn take_words(&mut self, words: &[String]) -> bool {
        self.take(64 + words.iter().map(|w| w.len() + 40).sum::<usize>())
    }

    /// Add a site when there is room for it.
    fn add(&mut self, sites: &mut Vec<Site>, site: Site) -> bool {
        let fits = sites.len() < MAX_SITES
            && self.take_words(&site.names)
            && self.take_words(&site.certs)
            && self.take(size_of_val(site.ports.as_slice()) + size_of_val(site.addresses.as_slice()));
        self.cut |= !fits;
        if fits {
            sites.push(site);
        }
        fits
    }
}

/// Read a configuration with everything it includes, a few levels deep: `includes` finds the patterns in a file. The
/// texts by pattern, and whether some were left out.
fn read_config(root: &str, main: &str, includes: &dyn Fn(&str) -> Vec<String>) -> (BTreeMap<String, Vec<String>>, bool) {
    let mut files: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut wanted = vec![main.to_string()];
    let (mut size, mut cut) = (0, false);
    for _ in 0..6 {
        if wanted.is_empty() {
            break;
        }
        let found = read_files(root, "text", &wanted);
        cut |= found.cut;
        for w in wanted {
            files.entry(w).or_default();
        }
        let mut next = BTreeSet::new();
        for f in found.list {
            size += f.content.len();
            if size > MAX_TEXT {
                return (files, true);
            }
            next.extend(includes(&f.content));
            files.entry(f.pattern).or_default().push(f.content);
        }
        wanted = next.into_iter().filter(|p| !files.contains_key(p)).collect();
    }
    cut |= !wanted.is_empty();
    (files, cut)
}

// ---------------------------------------------------------------------------------------------------------------------
// Web and mail server configuration
// ---------------------------------------------------------------------------------------------------------------------

/// What a program serves: host names, the ports it does that on, and the certificate files it uses for it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Site {
    /// The names to ask it for (`names_to_ask`).
    pub names: Vec<String>,
    pub ports: Vec<u16>,
    /// Empty when only the running program knows the file: it has a variable in its name.
    pub certs: Vec<String>,
    /// The addresses it answers at, when those are certain ones; empty: all of them.
    pub addresses: Vec<IpAddr>,
}

/// What the configuration of a program says.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Config {
    pub sites: Vec<Site>,
    /// Some of it was left out: there is more than sq reads.
    pub cut: bool,
    /// Another instance of the program runs next to this one, with sites and ports of its own.
    pub shared: bool,
    /// Why the program may use certificates that are not in `sites`.
    pub unread: Vec<String>,
}

impl Config {
    /// `budgets`: what was used to read it.
    fn new(sites: Vec<Site>, cut: bool, budgets: &[&Budget]) -> Self {
        let open: BTreeSet<&String> = budgets.iter().flat_map(|b| &b.open).collect();
        Self {
            sites,
            cut: cut || budgets.iter().any(|b| b.cut),
            unread: open.into_iter().map(|c| format!("only the running program knows which file \"{}\" is", c)).collect(),
            ..Self::default()
        }
    }

    /// There is none where it should be. Without root that says nothing. `cut`: there was no time to look everywhere.
    fn missing(places: &[String], cut: bool) -> Self {
        let place = printable(places.first().map(String::as_str).unwrap_or("configuration file"), 100);
        let unread = if sys::root_reads_available() && !cut { vec![format!("there is no {}", place)] } else { Vec::new() };
        Self { cut, unread, ..Self::default() }
    }

    /// The ports the program speaks TLS on, when its configuration names all of them.
    fn ports(&self) -> Option<Vec<u16>> {
        let known = !self.sites.is_empty() && !self.cut && !self.shared;
        known.then(|| self.sites.iter().flat_map(|s| s.ports.iter().copied()).collect())
    }
}

/// Files inside files, and blocks inside blocks. Deeper than this is no real configuration.
const MAX_DEPTH: usize = 8;
const MAX_BLOCKS: usize = 40;

/// The parts of an nginx configuration that say something about TLS, and the blocks they stand in. The rest is not kept.
const NGINX_BLOCKS: &[&str] = &["http", "stream", "mail", "server"];
const NGINX_LINES: &[&str] = &["include", "listen", "server_name", "ssl_certificate", "ssl"];

/// One nginx directive; `block` is what follows in braces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directive {
    words: Vec<String>,
    block: Option<Vec<Directive>>,
}

impl Directive {
    fn name(&self) -> &str {
        self.words.first().map(String::as_str).unwrap_or("")
    }

    fn args(&self) -> &[String] {
        self.words.get(1..).unwrap_or_default()
    }
}

/// Skip a program in another language up to the brace that closes it. A quote ends on its line at the latest, which also
/// ends the apostrophe in a comment.
fn skip_lua(chars: &mut std::iter::Peekable<std::str::Chars>) {
    let (mut depth, mut quote) = (1, None);
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q || c == '\n' => quote = None,
            (Some(_), '\\') => {
                chars.next();
            }
            (Some(_), _) => {}
            (None, '"' | '\'') => quote = Some(c),
            (None, '{') => depth += 1,
            (None, '}') if depth == 1 => return,
            (None, '}') => depth -= 1,
            _ => {}
        }
    }
}

/// Parse nginx's configuration language: words, `;`, blocks in braces, quotes and comments. Only what is of use here
/// comes back.
pub fn nginx_parse(text: &str, budget: &mut Budget) -> Vec<Directive> {
    let is_one_of = |list: &[&str], words: &[String]| words.first().is_some_and(|w| list.contains(&w.as_str()));
    // the open blocks: their words, what is in them so far, and whether that is of use
    let mut open: Vec<(Vec<String>, Vec<Directive>, bool)> = vec![(Vec::new(), Vec::new(), true)];
    let mut words: Vec<String> = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            c if c.is_whitespace() => {}
            '#' => while chars.next_if(|x| *x != '\n').is_some() {},
            ';' => {
                if let Some((_, list, true)) = open.last_mut()
                    && is_one_of(NGINX_LINES, &words)
                    && budget.take_words(&words)
                {
                    list.push(Directive { words: std::mem::take(&mut words), block: None });
                }
                words.clear();
            }
            '{' if words.last().is_some_and(|w| w.ends_with("_by_lua_block")) => {
                skip_lua(&mut chars);
                words.clear();
            }
            '{' if open.len() > MAX_BLOCKS => break,
            '{' => {
                let of_use = open.last().is_some_and(|(_, _, of_use)| *of_use) && is_one_of(NGINX_BLOCKS, &words);
                open.push((std::mem::take(&mut words), Vec::new(), of_use));
            }
            '}' => {
                words.clear();
                if open.len() > 1 {
                    close_block(&mut open, budget);
                }
            }
            '"' | '\'' => {
                let mut word = String::new();
                while let Some(x) = chars.next() {
                    match x {
                        '\\' => word.extend(chars.next()),
                        x if x == c => break,
                        x => word.push(x),
                    }
                }
                words.push(word);
            }
            c => {
                let mut word = String::from(c);
                // `${name}` is a variable, any other brace opens a block
                while let Some(x) = chars.next_if(|x| !x.is_whitespace() && *x != ';' && (*x != '{' || word.ends_with('$'))) {
                    word.push(x);
                }
                words.push(word);
            }
        }
    }
    // a file that ends inside a block: keep what was read
    while open.len() > 1 {
        close_block(&mut open, budget);
    }
    open.pop().map(|(_, list, _)| list).unwrap_or_default()
}

/// The innermost open block ends: it becomes a part of the one around it, when it is of use.
fn close_block(open: &mut Vec<(Vec<String>, Vec<Directive>, bool)>, budget: &mut Budget) {
    if let Some((name, block, true)) = open.pop()
        && let Some((_, list, _)) = open.last_mut()
        && budget.take_words(&name)
    {
        list.push(Directive { words: name, block: Some(block) });
    }
}

fn nginx_includes(list: &[Directive], base: &str, out: &mut Vec<String>) {
    for d in list {
        if d.name() == "include" {
            out.extend(d.args().first().map(|p| absolute(base, p)));
        }
        nginx_includes(d.block.as_deref().unwrap_or_default(), base, out);
    }
}

/// The directives with every `include` replaced by what is in the files.
fn nginx_expand(
    list: &[Directive],
    files: &BTreeMap<String, Vec<Directive>>,
    base: &str,
    depth: usize,
    budget: &mut Budget,
) -> Vec<Directive> {
    let mut out = Vec::new();
    for d in list {
        // an `include` costs something too: files that name each other come to an end
        if !budget.take_words(&d.words) {
            break;
        }
        if d.name() == "include" {
            if let Some(inner) = d.args().first().and_then(|p| files.get(&absolute(base, p))).filter(|_| depth < MAX_DEPTH) {
                out.extend(nginx_expand(inner, files, base, depth + 1, budget));
            }
        } else {
            let block = d.block.as_ref().map(|b| nginx_expand(b, files, base, depth, budget));
            out.push(Directive { words: d.words.clone(), block });
        }
    }
    out
}

/// Certificates without a plain file that sq names; a few are enough to know what is meant.
const MAX_OPEN: usize = 3;

/// A certificate named in a configuration, when it is a plain file. Another one is noted in `budget`: one with a variable
/// in its name, or in a key store.
fn cert_path(base: &str, value: &str, budget: &mut Budget) -> Option<String> {
    let special = value.contains('$') || ["data:", "engine:", "store:", "pkcs11:"].iter().any(|p| value.starts_with(p));
    if special && budget.open.len() < MAX_OPEN {
        budget.open.insert(printable(value, 100));
    }
    (!special && !value.is_empty()).then(|| absolute(base, value))
}

/// The addresses in `10.0.0.1:443`, `[2001:db8::1]:443`, `10.0.0.1`. Empty when one of them means every address.
fn listen_ips<'a>(values: impl Iterator<Item = &'a str>) -> Vec<IpAddr> {
    let ip = |value: &str| net::parse_ip(value).or_else(|| net::parse_ip(value.rsplit_once(':')?.0)).filter(|ip| !ip.is_unspecified());
    let mut list = values.map(ip).collect::<Option<Vec<IpAddr>>>().unwrap_or_default();
    list.sort();
    list.dedup();
    list
}

/// `443`, `*:443`, `[::]:443`, `10.0.0.1:443`, `10.0.0.1` (port 80) → the port.
fn listen_port(value: &str) -> Option<u16> {
    if value.starts_with("unix:") || value.starts_with('/') {
        return None;
    }
    let port = match value.rsplit_once(':') {
        Some((_, port)) if !port.contains(']') => port,
        _ => value,
    };
    // `8000-8010`: a range
    port.split('-').next().and_then(|p| p.parse().ok()).or((port == value).then_some(80))
}

/// The TLS sites of an nginx configuration whose includes are resolved.
pub fn nginx_sites(tree: &[Directive], base: &str, budget: &mut Budget) -> Vec<Site> {
    // the files, and whether there is a certificate at all
    let certs = |block: &[Directive], budget: &mut Budget| -> (Vec<String>, bool) {
        let named: Vec<&String> = block.iter().filter(|d| d.name() == "ssl_certificate").filter_map(|d| d.args().first()).collect();
        (named.iter().filter_map(|v| cert_path(base, v, budget)).collect(), !named.is_empty())
    };
    let ssl_on = |block: &[Directive]| block.iter().any(|d| d.name() == "ssl" && d.args().first().is_some_and(|v| v == "on"));
    let mut sites = Vec::new();
    for top in tree.iter().filter(|d| matches!(d.name(), "http" | "stream" | "mail")) {
        let block = top.block.as_deref().unwrap_or_default();
        let inherited = certs(block, budget);
        for server in block.iter().filter(|d| d.name() == "server").filter_map(|d| d.block.as_deref()) {
            let all_tls = ssl_on(server) || ssl_on(block);
            // `quic` is HTTP/3: UDP, on a port that is listed for TCP as well
            let listens: Vec<&String> = server
                .iter()
                .filter(|d| d.name() == "listen" && !d.args().iter().any(|a| a == "quic"))
                .filter(|d| all_tls || d.args().iter().any(|a| a == "ssl"))
                .filter_map(|d| d.args().first())
                .collect();
            let ports: BTreeSet<u16> = listens.iter().filter_map(|l| listen_port(l)).collect();
            if ports.is_empty() {
                continue;
            }
            let (own, has_own) = certs(server, budget);
            let names = server.iter().filter(|d| d.name() == "server_name").flat_map(|d| d.args());
            // `.example.com` is the domain and everything below it
            let names: Vec<String> = names.map(|n| n.trim_start_matches('.').to_ascii_lowercase()).collect();
            let site = Site {
                names: names_to_ask(names.iter().map(String::as_str)),
                ports: ports.into_iter().collect(),
                certs: if has_own { own } else { inherited.0.clone() },
                addresses: listen_ips(listens.iter().map(|l| l.as_str())),
            };
            if (has_own || inherited.1) && !budget.add(&mut sites, site) {
                return sites;
            }
        }
    }
    sites
}

/// The texts of a configuration by pattern, and whether some were left out.
type Texts = (BTreeMap<String, Vec<String>>, bool);

/// The first of these configurations that is there, with everything it includes. Else: whether one was not read completely.
fn first_config(places: &[String], read: &dyn Fn(&str) -> Texts) -> Result<(String, Texts), bool> {
    let mut unsure = false;
    for main in places {
        let (texts, cut) = read(main);
        if texts.get(main).is_some_and(|t| !t.is_empty()) {
            return Ok((main.clone(), (texts, cut)));
        }
        unsure |= cut;
    }
    Err(unsure)
}

fn load_nginx(root: &str, places: &[String]) -> Config {
    let read = |main: &str| {
        let base = parent_dir(main);
        read_config(root, main, &|text| {
            let mut out = Vec::new();
            nginx_includes(&nginx_parse(text, &mut Budget::new(MAX_KEPT)), &base, &mut out);
            out
        })
    };
    let (main, (texts, cut)) = match first_config(places, &read) {
        Ok(found) => found,
        Err(cut) => return Config::missing(places, cut),
    };
    let base = parent_dir(&main);
    let mut parsed = Budget::new(MAX_KEPT);
    let files: BTreeMap<String, Vec<Directive>> =
        texts.into_iter().map(|(pattern, texts)| (pattern, texts.iter().flat_map(|t| nginx_parse(t, &mut parsed)).collect())).collect();
    let mut budget = Budget::new(MAX_KEPT);
    let tree = nginx_expand(files.get(&main).map(Vec::as_slice).unwrap_or_default(), &files, &base, 0, &mut budget);
    let sites = nginx_sites(&tree, &base, &mut budget);
    Config::new(sites, cut, &[&parsed, &budget])
}

/// Words of a configuration line; quotes keep words together.
fn config_words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    for c in line.chars() {
        match (c, quote) {
            (c, Some(q)) if c == q => quote = None,
            (c, Some(_)) => word.push(c),
            ('"' | '\'', None) => quote = Some(c),
            (c, None) if c.is_whitespace() => {
                if !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
            }
            (c, None) => word.push(c),
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    words
}

/// The include patterns of an Apache file. A folder means every file in it, so both forms are looked up.
fn apache_includes(text: &str, base: &str) -> Vec<String> {
    text.lines()
        .map(config_words)
        .filter(|w| w.len() > 1 && (w[0].eq_ignore_ascii_case("Include") || w[0].eq_ignore_ascii_case("IncludeOptional")))
        .flat_map(|w| {
            let path = absolute(base, w[1].trim_end_matches('/'));
            [format!("{}/*", path), path]
        })
        .collect()
}

/// The lines of an Apache configuration that say something about TLS.
const APACHE_LINES: &[&str] = &["define", "undefine", "<virtualhost", "</virtualhost>", "servername", "serveralias", "sslcertificatefile"];

/// Those lines in the order Apache reads them, `\` at the end of a line joined.
fn apache_lines(pattern: &str, files: &BTreeMap<String, Vec<String>>, base: &str, depth: usize, budget: &mut Budget) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    for text in files.get(pattern).into_iter().flatten().filter(|_| depth < MAX_DEPTH) {
        for line in text.replace("\\\n", " ").lines() {
            // also for a line that is not kept: files that include each other come to an end
            if !budget.take(line.len() + 16) {
                return out;
            }
            let first = line.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
            if first == "include" || first == "includeoptional" {
                for pattern in apache_includes(line, base) {
                    out.extend(apache_lines(&pattern, files, base, depth + 1, budget));
                }
            } else if APACHE_LINES.contains(&first.as_str()) {
                let words = config_words(line);
                if !budget.take_words(&words) {
                    return out;
                }
                out.push(words);
            }
        }
    }
    out
}

/// A word with every `${name}` filled in, the way Apache does it: a value is not looked at again, and a name nobody
/// defined stays as it is.
fn apache_word(word: &str, defines: &BTreeMap<String, String>, budget: &mut Budget) -> String {
    let (mut out, mut rest) = (String::new(), word);
    while let Some((before, after)) = rest.split_once("${")
        && let Some((name, after)) = after.split_once('}')
        && out.len() <= MAX_WORD
    {
        out.push_str(before);
        match defines.get(&name.to_ascii_lowercase()) {
            Some(value) => out.push_str(value),
            None => out.push_str(&format!("${{{}}}", name)),
        }
        rest = after;
    }
    if out.len() + rest.len() > MAX_WORD {
        // no path and no host name is that long
        budget.cut = true;
        return String::new();
    }
    out + rest
}

/// The TLS sites of an Apache configuration (`<VirtualHost *:443>` … `</VirtualHost>`).
pub fn apache_sites(lines: &[Vec<String>], base: &str, budget: &mut Budget) -> Vec<Site> {
    let mut defines: BTreeMap<String, String> = BTreeMap::new();
    let mut general = Site::default();
    let mut current: Option<Site> = None;
    let mut sites = Vec::new();
    // a certificate whose file is not known is one all the same: for the whole server, for this site
    let (mut generally, mut here) = (false, false);
    for words in lines {
        let mut args: Vec<String> = Vec::new();
        for word in &words[1..] {
            let word = apache_word(word, &defines, budget);
            if !budget.take(word.len() + 40) {
                return sites;
            }
            args.push(word);
        }
        match (words[0].to_ascii_lowercase().as_str(), args.first()) {
            // the last one counts: many servers have a `Define DOMAIN …` at the top of the file of each site
            ("define", Some(name)) => {
                if let Some(value) = args.get(1) {
                    defines.insert(name.to_ascii_lowercase(), value.clone());
                }
            }
            ("undefine", Some(name)) => {
                defines.remove(&name.to_ascii_lowercase());
            }
            ("<virtualhost", _) => {
                let listens: Vec<&str> = args.iter().map(|a| a.trim_end_matches('>')).filter(|a| !a.is_empty()).collect();
                let ports: BTreeSet<u16> = listens.iter().filter_map(|l| listen_port(l)).collect();
                here = false;
                let addresses = listen_ips(listens.into_iter());
                current = Some(Site { ports: ports.into_iter().collect(), addresses, ..Site::default() });
            }
            ("</virtualhost>", _) => {
                if let Some(mut site) = current.take() {
                    if !here {
                        site.certs = general.certs.clone();
                    }
                    site.names = names_to_ask(site.names.iter().map(String::as_str));
                    // a virtual host on port 80 without a certificate of its own is plain HTTP
                    if (here || generally) && site.ports != [80] && !budget.add(&mut sites, site) {
                        return sites;
                    }
                }
            }
            ("servername" | "serveralias", _) => {
                let site = current.as_mut().unwrap_or(&mut general);
                // `ServerName https://www.example.com:443`
                site.names
                    .extend(args.iter().map(|a| a.rsplit("://").next().unwrap_or(a).split(':').next().unwrap_or("").to_ascii_lowercase()));
            }
            ("sslcertificatefile", Some(path)) => {
                let path = cert_path(base, path, budget);
                match current.as_mut() {
                    Some(site) => {
                        here = true;
                        site.certs.extend(path);
                    }
                    None => {
                        generally = true;
                        general.certs.extend(path);
                    }
                }
            }
            _ => {}
        }
    }
    sites
}

fn load_apache(root: &str, places: &[String]) -> Config {
    // the image `httpd` keeps its configuration in conf/, and paths start one level above
    let base_of = |main: &str| if main.ends_with("/conf/httpd.conf") { parent_dir(&parent_dir(main)) } else { parent_dir(main) };
    let read = |main: &str| {
        let base = base_of(main);
        read_config(root, main, &|text| apache_includes(text, &base))
    };
    let (main, (files, cut)) = match first_config(places, &read) {
        Ok(found) => found,
        Err(cut) => return Config::missing(places, cut),
    };
    let base = base_of(&main);
    let mut read = Budget::new(MAX_KEPT);
    let lines = apache_lines(&main, &files, &base, 0, &mut read);
    let mut budget = Budget::new(MAX_KEPT);
    let sites = apache_sites(&lines, &base, &mut budget);
    Config::new(sites, cut, &[&read, &budget])
}

/// The TLS sites of HAProxy (`bind :443 ssl crt /etc/haproxy/certs/`), and its `crt-list` files with their ports.
/// HAProxy takes the host names from the certificates.
pub fn haproxy_sites(text: &str, budget: &mut Budget) -> (Vec<Site>, Vec<(String, Vec<u16>)>) {
    let (mut sites, mut lists) = (Vec::new(), Vec::new());
    let mut base = String::from("/etc/haproxy");
    for line in text.lines() {
        let words = config_words(line.split(" #").next().unwrap_or(line));
        match words.first().map(String::as_str) {
            Some("crt-base") if words.len() > 1 => base = words[1].clone(),
            Some("bind") if words.len() > 2 => {
                let ports: Vec<u16> = words[1].split(',').filter_map(listen_port).collect();
                let addresses = listen_ips(words[1].split(',').map(|a| a.trim_start_matches("ipv4@").trim_start_matches("ipv6@")));
                let after = |key: &str| -> Vec<&String> { words.windows(2).filter(|w| w[0] == key).map(|w| &w[1]).collect() };
                // a folder means every file in it
                let named = after("crt");
                let certs: Vec<String> = named
                    .iter()
                    .filter_map(|c| cert_path(&base, c.trim_end_matches('/'), budget))
                    .flat_map(|c| [format!("{}/*", c), c])
                    .collect();
                if !named.is_empty() && !budget.add(&mut sites, Site { ports: ports.clone(), certs, addresses, ..Site::default() }) {
                    return (sites, lists);
                }
                for list in after("crt-list") {
                    if !budget.take(list.len() + 64 + size_of_val(ports.as_slice())) {
                        return (sites, lists);
                    }
                    lists.push((absolute("/etc/haproxy", list), ports.clone()));
                }
            }
            _ => {}
        }
    }
    (sites, lists)
}

/// A HAProxy `crt-list`: `site.pem [options] name other-name`, one certificate per line.
pub fn haproxy_list(text: &str, ports: &[u16], budget: &mut Budget) -> Vec<Site> {
    let mut sites = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let (path, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
        let names = rest.rsplit(']').next().unwrap_or("").to_ascii_lowercase();
        let site = Site {
            names: names_to_ask(names.split_whitespace()),
            ports: ports.to_vec(),
            certs: cert_path("/etc/haproxy", path, budget).into_iter().collect(),
            ..Site::default()
        };
        if !budget.add(&mut sites, site) {
            break;
        }
    }
    sites
}

/// The files HAProxy was started with (`-f`, also a folder, more than once), else where its packages and images put them.
fn haproxy_files(cmdline: &str) -> Vec<String> {
    let given = options(cmdline, &["-f"]);
    if given.is_empty() {
        return ["/etc/haproxy/haproxy.cfg", "/etc/haproxy/conf.d/*.cfg", "/usr/local/etc/haproxy/haproxy.cfg"].map(String::from).to_vec();
    }
    let base = options(cmdline, &["-C"]).pop().unwrap_or_else(|| "/etc/haproxy".to_string());
    given.iter().map(|f| absolute(&base, f.trim_end_matches('/'))).flat_map(|f| [format!("{}/*.cfg", f), f]).collect()
}

fn load_haproxy(root: &str, places: &[String]) -> Config {
    let mut budget = Budget::new(MAX_KEPT);
    let mut sites = Vec::new();
    // one list can stand in many lines: it is read once, for all of their ports
    let mut lists: BTreeMap<String, BTreeSet<u16>> = BTreeMap::new();
    let main = read_files(root, "text", places);
    if main.list.is_empty() {
        return Config::missing(places, main.cut);
    }
    for f in main.list {
        let (s, l) = haproxy_sites(&f.content, &mut budget);
        sites.extend(s);
        for (path, ports) in l {
            lists.entry(path).or_default().extend(ports);
        }
    }
    let found = read_files(root, "text", &lists.keys().cloned().collect::<Vec<_>>());
    for f in found.list {
        let ports: Vec<u16> = lists.get(&f.pattern).into_iter().flatten().copied().collect();
        sites.extend(haproxy_list(&f.content, &ports, &mut budget));
    }
    Config::new(sites, main.cut || found.cut, &[&budget])
}

/// The settings in Postfix's `main.cf`: of one that stands there twice the last counts. Lines that start with a space
/// continue the one before.
fn postfix_settings(text: &str) -> BTreeMap<String, String> {
    let joined: String = text
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .map(|l| if l.starts_with([' ', '\t']) { format!(" {}", l.trim()) } else { format!("\n{}", l) })
        .collect();
    joined.lines().filter_map(|l| l.split_once('=')).map(|(key, value)| (key.trim().to_string(), value.trim().to_string())).collect()
}

/// The certificate files in Postfix's `main.cf`; the ones named with a variable are noted in `budget`.
pub fn postfix_certs(text: &str, budget: &mut Budget) -> Vec<String> {
    let settings = postfix_settings(text);
    let value = |key: &str| settings.get(key).filter(|value| !value.is_empty());
    let files: Vec<&String> = match value("smtpd_tls_chain_files") {
        // with this one Postfix ignores the other two
        Some(chains) => vec![chains],
        // the default of the second one is `$smtpd_tls_cert_file`'s own file, or none
        None => ["smtpd_tls_cert_file", "smtpd_tls_eccert_file"].into_iter().filter_map(value).collect(),
    };
    let words = files.into_iter().flat_map(|value| value.split([',', ' ']));
    words.filter(|w| w.contains('/')).filter_map(|w| cert_path("/", w, budget)).collect()
}

/// Where Postfix has the certificates of the other names it answers to (`tls_server_sni_maps = hash:/etc/postfix/sni`):
/// the files next to its tables, which name them, and what sq has no way to read (a database).
pub fn postfix_maps(text: &str) -> (Vec<String>, Vec<String>) {
    let (mut files, mut others) = (Vec::new(), Vec::new());
    let settings = postfix_settings(text);
    let maps = settings.get("tls_server_sni_maps").into_iter().flat_map(|value| value.split([',', ' ']));
    for map in maps.filter(|m| !m.is_empty()) {
        match map.split_once(':') {
            Some(("hash" | "btree" | "lmdb" | "cdb" | "dbm" | "texthash", path)) if path.starts_with('/') => files.push(path.to_string()),
            _ => others.push(printable(map, 60)),
        }
    }
    (files, others)
}

/// The absolute paths in a text: `mail.example.com /etc/ssl/key.pem, /etc/ssl/chain.pem`.
fn plain_paths(text: &str) -> Vec<String> {
    text.split([',', ' ', '\t']).filter(|w| w.starts_with('/') && !w.contains('$')).map(String::from).collect()
}

fn load_postfix(root: &str) -> Config {
    let places = ["/etc/postfix/main.cf".to_string()];
    let main = read_files(root, "text", &places);
    let Some(text) = main.list.first().map(|f| &f.content) else {
        return Config::missing(&places, main.cut);
    };
    let mut budget = Budget::new(MAX_KEPT);
    let mut certs = postfix_certs(text, &mut budget);
    let (files, others) = postfix_maps(text);
    let maps = read_files(root, "text", &files);
    let lines = maps.list.iter().flat_map(|f| f.content.lines()).filter(|l| !l.trim_start().starts_with('#'));
    certs.extend(lines.flat_map(plain_paths));
    let mut config = Config::new(mail_site(certs, &[25, 465, 587]), main.cut || maps.cut, &[&budget]);
    let missing = files.iter().filter(|path| !maps.list.iter().any(|f| f.pattern == **path));
    config.unread.extend(missing.chain(&others).map(|map| format!("tls_server_sni_maps ({}) is no file sq can read", printable(map, 100))));
    config
}

/// A mail server has one certificate for everybody, or picks it by the name in it.
fn mail_site(certs: Vec<String>, ports: &[u16]) -> Vec<Site> {
    if certs.is_empty() { Vec::new() } else { vec![Site { ports: ports.to_vec(), certs, ..Site::default() }] }
}

fn load_dovecot(root: &str) -> Config {
    let places = ["/etc/dovecot/dovecot.conf", "/etc/dovecot/local.conf", "/etc/dovecot/conf.d/*.conf"].map(String::from);
    let files = read_files(root, "text", &places);
    if files.list.is_empty() {
        return Config::missing(&places, files.cut);
    }
    let certs = files.list.iter().flat_map(|f| dovecot_certs(&f.content)).collect();
    Config::new(mail_site(certs, &[110, 143, 993, 995]), files.cut, &[])
}

/// The certificate files in Dovecot's configuration: `ssl_cert = </path` (2.3), `ssl_server_cert_file = /path` (2.4).
pub fn dovecot_certs(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| l.split_once('='))
        .filter(|(key, _)| matches!(key.trim(), "ssl_cert" | "ssl_alt_cert" | "ssl_server_cert_file" | "ssl_server_alt_cert_file"))
        .flat_map(|(_, value)| plain_paths(value.trim().trim_start_matches('<')))
        .collect()
}

/// Where Traefik keeps its certificates, from its command line or configuration (`storage = "/letsencrypt/acme.json"`).
pub fn traefik_storage(text: &str) -> Vec<String> {
    text.split("storage")
        .skip(1)
        .filter_map(|rest| {
            let value = rest.trim_start_matches([' ', ':', '=', '"', '\'']);
            let path: String = value.chars().take_while(|c| !c.is_whitespace() && !c.is_control() && !"\"'#,".contains(*c)).collect();
            path.ends_with(".json").then(|| absolute("/", &path))
        })
        .collect()
}

/// The certificates in Traefik's `acme.json`: base64 of a PEM text each.
pub fn acme_certs(text: &str) -> Vec<Cert> {
    text.lines()
        .filter_map(|l| l.trim().strip_suffix('"')?.rsplit('"').next())
        .filter_map(|packed| BASE64.decode(packed).ok())
        .filter_map(|raw| parse_pem(&String::from_utf8_lossy(&raw)))
        .collect()
}

// ---------------------------------------------------------------------------------------------------------------------
// Programs that hold certificates
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Nginx,
    Apache,
    Haproxy,
    Caddy,
    Traefik,
    Postfix,
    Dovecot,
}

impl Kind {
    fn from_comm(comm: &str, cmdline: &str) -> Option<Self> {
        Some(match comm {
            // OpenResty is an nginx, and its images start it under its own name
            "nginx" | "openresty" => Kind::Nginx,
            "apache2" | "httpd" => Kind::Apache,
            "haproxy" => Kind::Haproxy,
            "caddy" => Kind::Caddy,
            "traefik" => Kind::Traefik,
            // Postfix's main process has a very common name
            "master" if cmdline.contains("postfix") => Kind::Postfix,
            "dovecot" => Kind::Dovecot,
            _ => return None,
        })
    }

    fn name(self) -> &'static str {
        match self {
            Kind::Nginx => "nginx",
            Kind::Apache => "apache",
            Kind::Haproxy => "haproxy",
            Kind::Caddy => "caddy",
            Kind::Traefik => "traefik",
            Kind::Postfix => "postfix",
            Kind::Dovecot => "dovecot",
        }
    }

    /// It orders and renews its certificates itself, and loads them without a reload.
    fn renews_itself(self) -> bool {
        matches!(self, Kind::Caddy | Kind::Traefik)
    }
}

/// A running program that holds certificates.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Program {
    kind: Kind,
    pid: u32,
    /// The name of its container, or the start of its id; empty: on this server itself.
    container: String,
    cmdline: String,
    service: Option<String>,
}

impl Program {
    /// Where its files start.
    fn root(&self) -> String {
        if self.container.is_empty() { String::new() } else { format!("/proc/{}/root", self.pid) }
    }
}

/// `/proc` is readable for everybody, so this needs no root. The first process of each kind is the main one; on this
/// server itself a service or root's process comes before one that an account runs under the same name.
fn running_programs(containers: &[docker::Container]) -> (Vec<Program>, Vec<Program>) {
    let mut pids: Vec<u32> = std::fs::read_dir("/proc")
        .map(|dir| dir.flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect())
        .unwrap_or_default();
    pids.sort_unstable();
    let mut programs: Vec<(u8, Program)> = Vec::new();
    for pid in pids {
        let read = |file: &str| std::fs::read(format!("/proc/{}/{}", pid, file)).map(|b| String::from_utf8_lossy(&b).to_string());
        let Ok(comm) = read("comm") else {
            continue;
        };
        if !matches!(comm.trim(), "nginx" | "openresty" | "apache2" | "httpd" | "haproxy" | "caddy" | "traefik" | "master" | "dovecot") {
            continue;
        }
        let cmdline = read("cmdline").unwrap_or_default().replace('\0', " ");
        let cgroup = read("cgroup").unwrap_or_default();
        let Some(kind) = Kind::from_comm(comm.trim(), &cmdline).filter(|_| !in_guest_system(&cgroup)) else {
            continue;
        };
        let container = container_id(&cgroup).map(|id| container_name(id, containers)).unwrap_or_default();
        let service = service_of(&cgroup);
        let by_root = || std::fs::metadata(format!("/proc/{}", pid)).is_ok_and(|m| m.uid() == 0);
        let rank = if !container.is_empty() || service.is_some() || by_root() { 0 } else { 1 };
        programs.push((rank, Program { kind, pid, container, cmdline, service }));
    }
    main_programs(programs)
}

/// The best one of each kind in each container, and on this server itself: the lowest rank, then the first process. And
/// the other instances of them, which have a configuration of their own (`nginx -c /etc/nginx-shop/nginx.conf`).
fn main_programs(mut found: Vec<(u8, Program)>) -> (Vec<Program>, Vec<Program>) {
    found.sort_by_key(|(rank, p)| (*rank, p.pid));
    let (mut programs, mut more): (Vec<Program>, Vec<Program>) = (Vec::new(), Vec::new());
    for (_, p) in found {
        let same = |x: &&Program| x.kind == p.kind && x.container == p.container;
        match programs.iter().find(same) {
            None => programs.push(p),
            Some(first) => {
                let mut known = std::iter::once(first).chain(more.iter().filter(same));
                if instance(&p).is_some_and(|i| known.all(|x| instance(x).as_ref() != Some(&i))) {
                    more.push(p);
                }
            }
        }
    }
    (programs, more)
}

/// The values of these options on a command line: `-f /etc/a.cfg`, `--config=/etc/b.json`.
fn options(cmdline: &str, names: &[&str]) -> Vec<String> {
    let words: Vec<&str> = cmdline.split_whitespace().collect();
    let next = words.windows(2).filter(|w| names.contains(&w[0])).map(|w| w[1]);
    let joined = words.iter().filter_map(|w| w.split_once('=')).filter(|(name, _)| names.contains(name)).map(|(_, value)| value);
    next.chain(joined).map(String::from).collect()
}

/// What tells one instance of a program from another: which program it is, and the configuration it was started with.
/// `None`: a helper process of an instance.
fn instance(p: &Program) -> Option<String> {
    let names: &[&str] = match p.kind {
        // `nginx: master process /usr/sbin/nginx -g daemon on;`, and its `nginx: worker process`
        Kind::Nginx => return p.cmdline.split_once("master process").map(|(_, rest)| rest.trim().to_string()),
        // two of them look the same: the configuration is in a variable
        Kind::Postfix => return Some(p.pid.to_string()),
        Kind::Apache => &["-f", "-d"],
        Kind::Haproxy => &["-f"],
        Kind::Dovecot => &["-c"],
        Kind::Caddy => &["--config", "-config"],
        Kind::Traefik => &["--configFile", "--configfile"],
    };
    let program = p.cmdline.split_whitespace().next().unwrap_or("");
    Some(std::iter::once(program.to_string()).chain(options(&p.cmdline, names)).collect::<Vec<_>>().join(" "))
}

/// Where an nginx has its configuration, the likely places first: what its command line says (`-c`, `-p`), next to the
/// program (OpenResty, one built by hand), or where the packages put it.
pub fn nginx_places(cmdline: &str) -> Vec<String> {
    let given = |name: &str| options(cmdline, &[name]).pop();
    let program = cmdline.split_once("process ").map_or(cmdline, |(_, rest)| rest).split_whitespace().next().unwrap_or("");
    let beside = match program.strip_suffix("/sbin/nginx") {
        // the one of the packages, which have their configuration in /etc
        Some("/usr") => None,
        Some(home) => Some(home.to_string()),
        None => program.ends_with("openresty").then(|| "/usr/local/openresty/nginx".to_string()),
    };
    let homes: Vec<String> = [given("-p").filter(|p| p.starts_with('/')), beside].into_iter().flatten().collect();
    match given("-c") {
        Some(file) if file.starts_with('/') => vec![file],
        // a name without a folder is one below the folder nginx was built for
        Some(file) => homes.iter().map(String::as_str).chain(["/usr/share/nginx", "/etc/nginx"]).map(|h| absolute(h, &file)).collect(),
        None => {
            let usual = ["/etc/nginx/nginx.conf", "/usr/local/nginx/conf/nginx.conf", "/usr/local/openresty/nginx/conf/nginx.conf"];
            homes.iter().map(|h| absolute(h, "conf/nginx.conf")).chain(usual.map(String::from)).collect()
        }
    }
}

/// The same for Apache: `-d` is the folder of an instance (`/etc/apache2-shop`), `-f` its file.
pub fn apache_places(cmdline: &str) -> Vec<String> {
    let given = |name: &str| options(cmdline, &[name]).pop();
    let folder = given("-d").filter(|d| d.starts_with('/'));
    match (given("-f"), folder) {
        (Some(file), folder) => vec![absolute(folder.as_deref().unwrap_or("/etc/apache2"), &file)],
        (None, Some(folder)) => ["apache2.conf", "conf/httpd.conf", "httpd.conf"].iter().map(|f| absolute(&folder, f)).collect(),
        (None, None) => {
            ["/etc/apache2/apache2.conf", "/usr/local/apache2/conf/httpd.conf", "/etc/httpd/conf/httpd.conf"].map(String::from).to_vec()
        }
    }
}

fn load_config(p: &Program) -> Config {
    let root = p.root();
    match p.kind {
        Kind::Nginx => load_nginx(&root, &nginx_places(&p.cmdline)),
        Kind::Apache => load_apache(&root, &apache_places(&p.cmdline)),
        Kind::Haproxy => load_haproxy(&root, &haproxy_files(&p.cmdline)),
        Kind::Postfix => load_postfix(&root),
        Kind::Dovecot => load_dovecot(&root),
        Kind::Caddy | Kind::Traefik => Config::default(),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Certificates on disk
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum Place {
    /// `/etc/letsencrypt/live/<name>`: certbot renews it under this name.
    Lineage(String),
    /// A file somebody put there.
    #[default]
    File,
    /// The storage of a program that orders certificates itself. It keeps the ones of removed sites for a while.
    Storage(Kind),
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DiskCert {
    /// The file, and others that hold the same certificate (`fullchain.pem` and `cert.pem`).
    pub paths: Vec<String>,
    /// The container whose file this is; empty: this server.
    pub container: String,
    pub place: Place,
    /// Programs whose configuration names the file.
    pub used_by: Vec<String>,
    pub cert: Cert,
    /// Ids of the versions certbot replaced (`archive/`).
    pub older: Vec<String>,
}

impl DiskCert {
    /// `/etc/ssl/site.pem`, `web:/etc/nginx/site.pem` for a file inside a container, which can have any name.
    fn shown_path(&self) -> String {
        let path = printable(self.paths.first().map(String::as_str).unwrap_or(""), 300);
        if self.container.is_empty() { path } else { format!("{}:{}", self.container, path) }
    }

    fn is_stored(&self) -> bool {
        matches!(self.place, Place::Storage(_))
    }
}

/// `/etc/letsencrypt/live/example.com/fullchain.pem` → `example.com`
fn lineage_of(path: &str) -> Option<&str> {
    path.strip_prefix(LIVE_DIR)?.trim_start_matches('/').split('/').next().filter(|n| !n.is_empty())
}

/// `nginx`, or `web (nginx)` for one in a container.
fn program_label(p: &Program) -> String {
    if p.container.is_empty() { p.kind.name().to_string() } else { format!("{} in container {}", p.kind.name(), p.container) }
}

fn storage_patterns(p: &Program, root: &str) -> Vec<String> {
    let mut patterns: Vec<String> = match p.kind {
        Kind::Caddy => ["/var/lib/caddy/.local/share", "/root/.local/share", "/data"]
            .iter()
            .map(|d| format!("{}/caddy/certificates/*/*/*.crt", d))
            .collect(),
        Kind::Traefik => {
            let config = ["/etc/traefik/traefik.yml", "/etc/traefik/traefik.yaml", "/etc/traefik/traefik.toml"].map(String::from);
            let mut found = traefik_storage(&p.cmdline);
            found.extend(read_files(root, "text", &config).list.iter().flat_map(|f| traefik_storage(&f.content)));
            if found.is_empty() {
                found =
                    ["/acme.json", "/letsencrypt/acme.json", "/etc/traefik/acme.json", "/etc/traefik/acme/acme.json", "/data/acme.json"]
                        .map(String::from)
                        .to_vec();
            }
            found
        }
        _ => Vec::new(),
    };
    patterns.sort();
    patterns.dedup();
    patterns
}

/// The certificate files the programs name, Let's Encrypt's folder, and the storage of the programs that order their
/// certificates themselves. Whatever is not read completely is added to `cut`.
fn load_disk(programs: &[Program], configs: &[Config], cut: &mut Vec<String>) -> Vec<DiskCert> {
    let lineages = read_files("", "cert", &[LINEAGES.to_string()]);
    if lineages.cut {
        cut.push(format!("the certificates in {}", LIVE_DIR));
    }
    let mut disk: Vec<DiskCert> = lineages
        .list
        .into_iter()
        .filter_map(|f| {
            let name = lineage_of(&f.path)?.to_string();
            Some(DiskCert { place: Place::Lineage(name), cert: parse_pem(&f.content)?, paths: vec![f.path], ..DiskCert::default() })
        })
        .collect();
    for (p, config) in programs.iter().zip(configs) {
        let root = p.root();
        let user = program_label(p);
        let patterns: BTreeSet<String> = config.sites.iter().flat_map(|s| s.certs.iter().cloned()).collect();
        let named = read_files(&root, "cert", &patterns.into_iter().collect::<Vec<_>>());
        let mut incomplete = named.cut;
        for f in named.list {
            let Some(cert) = parse_pem(&f.content) else {
                continue;
            };
            match disk.iter_mut().find(|d| d.container == p.container && d.cert.id == cert.id) {
                Some(known) => {
                    if !known.paths.contains(&f.path) {
                        known.paths.push(f.path);
                    }
                    if !known.used_by.contains(&user) {
                        known.used_by.push(user.clone());
                    }
                }
                None => disk.push(DiskCert {
                    paths: vec![f.path],
                    container: p.container.clone(),
                    used_by: vec![user.clone()],
                    cert,
                    ..DiskCert::default()
                }),
            }
        }
        let mode = if p.kind == Kind::Traefik { "acme" } else { "cert" };
        let mut storage = storage_patterns(p, &root);
        if p.kind == Kind::Apache {
            storage.push("/etc/apache2/md/domains/*/pubcert.pem".to_string());
        }
        let stored = read_files(&root, mode, &storage);
        incomplete |= stored.cut;
        for f in stored.list {
            let certs = if mode == "acme" { acme_certs(&f.content) } else { parse_pem(&f.content).into_iter().collect() };
            disk.extend(certs.into_iter().map(|cert| DiskCert {
                paths: vec![f.path.clone()],
                container: p.container.clone(),
                place: Place::Storage(p.kind),
                used_by: vec![user.clone()],
                cert,
                older: Vec::new(),
            }));
        }
        if incomplete {
            cut.push(format!("the certificates of {}", user));
        }
    }
    disk
}

/// For a served certificate that is not on disk any more: was it an earlier version of one of certbot's?
fn load_older_versions(disk: &mut [DiskCert], answers: &[Answer]) {
    let gone = answers.iter().filter_map(Answer::cert).filter(|c| !disk.iter().any(|d| d.cert.id == c.id));
    let names: HashSet<&str> = gone.flat_map(Cert::site_names).collect();
    let wanted: Vec<String> = disk
        .iter()
        .filter(|d| d.cert.site_names().any(|n| names.contains(n)))
        .filter_map(
            |d| if let Place::Lineage(name) = &d.place { Some(format!("/etc/letsencrypt/archive/{}/cert*.pem", name)) } else { None },
        )
        .collect();
    for f in read_files("", "cert", &wanted).list {
        let Some(cert) = parse_pem(&f.content) else {
            continue;
        };
        let name = f.path.strip_prefix("/etc/letsencrypt/archive/").and_then(|p| p.split('/').next()).unwrap_or("");
        let of_it = |d: &DiskCert| matches!(&d.place, Place::Lineage(n) if n == name);
        if let Some(d) = disk.iter_mut().find(|d| of_it(d) && d.cert.id != cert.id) {
            d.older.push(cert.id);
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// What the ports serve
// ---------------------------------------------------------------------------------------------------------------------

/// A port worth asking for its certificate.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Port {
    pub port: u16,
    /// Where sq connects to: always an address of this server.
    pub address: String,
    /// The other addresses it listens on.
    pub others: Vec<String>,
    /// `nginx`, or the name of the container.
    pub program: String,
    pub container: bool,
    pub kind: Option<Kind>,
    /// Only programs on this server or in a private network reach it.
    pub internal: bool,
    /// openssl's name of the mail protocol that switches to TLS; empty: TLS from the start.
    pub starttls: &'static str,
    /// The port inside the container, which is the one its configuration knows.
    pub inner: u16,
    /// The command that makes the program load a renewed certificate; empty: not known.
    pub reload: String,
    /// The command that tells whether the configuration has a mistake; empty: not known.
    pub check: String,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum Reply {
    Served(Cert),
    /// It speaks TLS, but shows a certificate only to somebody who asks for a host name it knows.
    Refused,
    /// It answered, but not in TLS.
    Plain,
    /// No answer in time, or the connection was closed without a word.
    #[default]
    Nothing,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Answer {
    pub port: Port,
    /// The host name that was asked for; empty: none.
    pub name: String,
    /// Certificates on disk (ids) that the program's configuration names for this question.
    pub expected: Vec<String>,
    /// The configuration says that visitors of this host name get one of those. Else the name is out of a certificate, and
    /// its site can be gone.
    pub promised: bool,
    pub reply: Reply,
}

impl Port {
    /// Known to speak TLS, or meant to: not just a port that might.
    fn likely(&self) -> bool {
        !self.starttls.is_empty() || self.kind.is_some() || TLS_PORTS.contains(&self.port) || TLS_PORTS.contains(&self.inner)
    }

    /// The same port of the same program, whatever else is known about it.
    fn is(&self, other: &Port) -> bool {
        self.port == other.port && self.program == other.program
    }
}

impl Answer {
    fn cert(&self) -> Option<&Cert> {
        if let Reply::Served(cert) = &self.reply { Some(cert) } else { None }
    }
}

/// What `openssl s_client` printed → the answer of the port.
pub fn parse_reply(out: &str) -> Reply {
    match parse_pem(out) {
        Some(cert) => Reply::Served(cert),
        // an alert is a sentence in the TLS protocol: no other program answers with one
        None if out.contains("SSL alert number") => Reply::Refused,
        // what openssl makes of a greeting or an error page
        None if ["wrong version number", "packet length too long", "unknown protocol"].iter().any(|e| out.contains(e)) => Reply::Plain,
        None => Reply::Nothing,
    }
}

fn ask(port: &Port, name: &str) -> Reply {
    let q = util::shell_single_quote;
    let mut cmd = format!("timeout {} openssl s_client -connect {}", ASK_SECS, q(&port.address));
    if !name.is_empty() {
        cmd.push_str(&format!(" -servername {}", q(name)));
    }
    if !port.starttls.is_empty() {
        cmd.push_str(&format!(" -starttls {}", port.starttls));
    }
    parse_reply(&util::exec(&format!("{} </dev/null 2>&1", cmd), false, false).1)
}

/// Ask all, a few at a time. `None`: there was no time left for this one, counted from `start`.
fn ask_all(questions: &[(Port, String)], start: Instant) -> Vec<Option<Reply>> {
    let next = AtomicUsize::new(0);
    let replies = Mutex::new(vec![None; questions.len()]);
    std::thread::scope(|scope| {
        for _ in 0..PARALLEL.min(questions.len()) {
            scope.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some((port, name)) = questions.get(i).filter(|_| start.elapsed() < ASK_BUDGET) else {
                        break;
                    };
                    let reply = ask(port, name);
                    if let Ok(mut replies) = replies.lock() {
                        replies[i] = Some(reply);
                    }
                }
            });
        }
    });
    replies.into_inner().unwrap_or_default()
}

/// The address to reach a listener from this server; `None` for a link-local one, which needs its interface.
fn local_address(ip: &str, port: u16) -> Option<String> {
    match ip {
        "0.0.0.0" | "*" | "" => Some(format!("127.0.0.1:{}", port)),
        "::" => Some(format!("[::1]:{}", port)),
        _ if ip.starts_with("fe80:") => None,
        _ if ip.contains(':') => Some(format!("[{}]:{}", ip, port)),
        _ => Some(format!("{}:{}", ip, port)),
    }
}

/// Is this port asked, and how? `Some("")`: TLS from the start, `Some("smtp")`: through the mail protocol. `inner` is
/// the port inside a container, the same as `port` elsewhere. `configured`: the ports the program's own configuration
/// names for TLS, when sq could read it.
fn how_to_ask(process: &str, port: u16, inner: u16, loopback: bool, configured: Option<&[u16]>) -> Option<&'static str> {
    if NOT_ASKED.contains(&process) {
        return None;
    }
    if let Some((_, protocol)) = STARTTLS_PORTS.iter().find(|(p, _)| *p == inner) {
        // nobody looks at the certificate of a mail server that serves this machine only
        return (!loopback).then_some(*protocol);
    }
    if let Some(ports) = configured {
        return ports.contains(&inner).then_some("");
    }
    let by_convention = TLS_PORTS.contains(&port) || TLS_PORTS.contains(&inner);
    // a name is needed for a guess: without root it could be a database or a tunnel
    let guess = !loopback && !process.is_empty() && !OTHER_PORTS.contains(&port) && !OTHER_PORTS.contains(&inner);
    (by_convention || guess).then_some("")
}

/// One listening address: of a program on this server (`container` empty), or a port a container publishes.
struct Socket<'a> {
    addr: &'a str,
    port: u16,
    inner: u16,
    process: &'a str,
    container: &'a str,
    pid: u32,
}

/// The program behind a socket: by its process, else the one whose configuration names the port.
fn program_of(socket: &Socket, programs: &[Program], configs: &[Config]) -> Option<usize> {
    let configured = |i: usize| configs[i].sites.iter().any(|s| s.ports.contains(&socket.inner));
    let mine: Vec<usize> = (0..programs.len()).filter(|i| programs[*i].container == socket.container).collect();
    let by_process = || {
        mine.iter().copied().find(|i| {
            let p = &programs[*i];
            p.pid == socket.pid || Kind::from_comm(socket.process, &p.cmdline) == Some(p.kind)
        })
    };
    let unnamed = socket.process.is_empty() || !socket.container.is_empty();
    by_process()
        .or_else(|| mine.iter().copied().find(|i| unnamed && configured(*i)))
        .or_else(|| mine.iter().copied().find(|_| !socket.container.is_empty()))
}

/// The ports to ask, the likely ones first. A program is asked once per port, whatever addresses it listens on.
fn tls_ports(sockets: &[Socket], programs: &[Program], configs: &[Config]) -> Vec<Port> {
    // a program whose configuration sq reads says itself which of its ports speak TLS
    let known: Vec<Option<Vec<u16>>> = programs
        .iter()
        .zip(configs)
        .map(|(p, config)| config.ports().filter(|_| matches!(p.kind, Kind::Nginx | Kind::Apache | Kind::Haproxy)))
        .collect();
    let mut ports: Vec<Port> = Vec::new();
    for socket in sockets {
        let program = program_of(socket, programs, configs);
        let kind = program.map(|i| programs[i].kind);
        let configured = program.and_then(|i| known[i].as_deref());
        let ip = socket.addr.split('%').next().unwrap_or("").trim_matches(['[', ']']);
        let loopback = ip.starts_with("127.") || ip == "::1" || ip.starts_with("::ffff:127.");
        let internal = loopback || sys::is_private_address(ip);
        let Some(starttls) = how_to_ask(socket.process, socket.port, socket.inner, loopback, configured) else {
            continue;
        };
        let Some(address) = local_address(ip, socket.port) else {
            continue;
        };
        let label = match (socket.container, kind) {
            ("", Some(kind)) => kind.name(),
            ("", None) => socket.process,
            (name, _) => name,
        };
        match ports.iter_mut().find(|p| p.port == socket.port && p.program == label) {
            Some(p) => {
                // reachable from outside on one of its addresses is what counts
                p.internal &= internal;
                if p.address != address && !p.others.contains(&address) {
                    p.others.push(address);
                }
            }
            None => ports.push(Port {
                port: socket.port,
                address,
                program: label.to_string(),
                container: !socket.container.is_empty(),
                kind,
                internal,
                starttls,
                inner: socket.inner,
                ..Port::default()
            }),
        }
    }
    ports.sort_by_key(|p| (!p.likely(), p.port));
    ports
}

/// A container that only passes connections on to another machine.
fn is_tunnel(c: &docker::Container) -> bool {
    // stunnel is the opposite: it is there to hold the certificate
    TUNNEL_IMAGES.iter().any(|w| (c.image.contains(w) || c.name.contains(w)) && !c.image.contains("stunnel"))
}

/// Everything that accepts TCP connections here. `in_container` names the container of a process that uses the
/// server's own network.
fn sockets<'a>(listeners: &'a [Listener], in_container: &'a [String], containers: &'a [docker::Container]) -> Vec<Socket<'a>> {
    let published = |port: u16| containers.iter().any(|c| c.running && c.ports.iter().any(|b| b.proto == "tcp" && b.host_port == port));
    let mut list: Vec<Socket> = listeners
        .iter()
        .zip(in_container)
        // Docker's own process holds the port of a container: the container is what matters
        .filter(|(l, _)| l.proto == "tcp" && !(matches!(l.process.as_str(), "docker-proxy" | "dockerd" | "") && published(l.port)))
        .map(|(l, name)| Socket { addr: &l.addr, port: l.port, inner: l.port, process: &l.process, container: name, pid: l.pid })
        .collect();
    for c in containers.iter().filter(|c| c.running && !is_tunnel(c)) {
        list.extend(c.ports.iter().filter(|b| b.proto == "tcp").map(|b| Socket {
            addr: &b.host_ip,
            port: b.host_port,
            inner: b.container_port,
            process: "container",
            container: &c.name,
            pid: 0,
        }));
    }
    list
}

/// A question to a port.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Question {
    port: Port,
    /// The host name to ask for; empty: none.
    name: String,
    /// The certificates on disk (ids) that should come back.
    expected: Vec<String>,
    /// As in `Answer`.
    promised: bool,
}

/// How many certificates, and names in them, sq looks at to find its questions. A server with hundreds of sites needs some
/// thousands; the configuration of a container can name the same folder again and again.
const MAX_LOOKS: usize = 4_000_000;

/// The certificates a site has on disk. A folder (`/etc/haproxy/certs/*`) holds the ones of many sites: `name` picks its own.
fn certs_of<'a>(site: &Site, name: Option<&str>, by_path: &BTreeMap<&str, &'a DiskCert>, looks: &mut usize) -> Vec<&'a DiskCert> {
    let mut certs = Vec::new();
    for file in &site.certs {
        let folder = file.contains('*');
        let names = |d: &&DiskCert| if name.is_some() { d.cert.names.len() } else { 0 };
        *looks = looks.saturating_sub(if folder { by_path.values().map(|d| 1 + names(d)).sum() } else { 1 });
        if *looks == 0 {
            break;
        }
        if folder {
            let inside = by_path.iter().filter(|(path, d)| name.is_none_or(|n| d.cert.covers(n)) && sys::glob_path_match(file, path));
            certs.extend(inside.map(|(_, d)| *d));
        } else {
            certs.extend(by_path.get(file.as_str()));
        }
    }
    certs
}

/// What to ask a port, and how many questions more there would be. One host name per certificate is enough. Without a
/// configuration to go by: one question without a name. The ones that matter most come first, because there may be no
/// time for all of them: certificates that are due, then the ones that were renewed last, which the program may not have
/// loaded yet. `looks`: what is left of `MAX_LOOKS`.
fn questions_for(port: &Port, program: Option<(&Program, &Config)>, s: &CertsState, looks: &mut usize) -> (Vec<Question>, usize) {
    struct Plan<'a> {
        name: String,
        certs: Vec<&'a DiskCert>,
        promised: bool,
        addresses: Vec<IpAddr>,
    }
    let nameless = |certs| Plan { name: String::new(), certs, promised: false, addresses: Vec::new() };
    let Some((program, config)) = program else {
        return (vec![Question { port: port.clone(), ..Question::default() }], 0);
    };
    let user = program_label(program);
    let mine: Vec<&DiskCert> = s.disk.iter().filter(|d| d.container == program.container && d.used_by.contains(&user)).collect();
    let by_path: BTreeMap<&str, &DiskCert> = mine.iter().flat_map(|d| d.paths.iter().map(|p| (p.as_str(), *d))).collect();
    let sites: Vec<&Site> = config.sites.iter().filter(|s| s.ports.contains(&port.inner)).collect();
    // the same name can stand in more than one site, each at an address of its own
    let mut by_name: BTreeMap<&str, Vec<&Site>> = BTreeMap::new();
    for site in &sites {
        for name in &site.names {
            by_name.entry(name).or_default().push(site);
        }
    }

    let mut plans: Vec<Plan> = Vec::new();
    // most mail servers don't say which name they want
    if !port.starttls.is_empty() {
        plans.push(nameless(mine.clone()));
    }
    // one that ran out long ago is of a site that is gone
    for d in mine.iter().filter(|d| d.is_stored() && d.cert.not_after > s.now - STORED_AFTER_END) {
        plans.extend(d.cert.ask_name().map(|name| Plan { name, certs: vec![*d], promised: false, addresses: Vec::new() }));
    }
    // where the configuration has no names, they are in the certificates (HAProxy, mail)
    let mut unnamed: BTreeMap<&str, (&DiskCert, &Site)> = BTreeMap::new();
    let mut asked: BTreeSet<&[String]> = BTreeSet::new();
    let (mut everybody, mut more) = (false, 0);
    for (i, site) in sites.iter().enumerate().filter(|(_, site)| asked.insert(&site.certs)) {
        let name = site.names.first();
        let same = name.and_then(|n| by_name.get(n.as_str())).map(Vec::as_slice).unwrap_or(std::slice::from_ref(site));
        let mut certs: Vec<&DiskCert> = same.iter().flat_map(|x| certs_of(x, name.map(String::as_str), &by_path, looks)).collect();
        if *looks == 0 {
            // what was found for this one may not be all of it
            more = sites.len() - i;
            break;
        }
        match name {
            Some(name) => {
                // one of them answers at every address
                let anywhere = same.iter().any(|x| x.addresses.is_empty());
                let addresses = if anywhere { Vec::new() } else { same.iter().flat_map(|x| x.addresses.iter().copied()).take(8).collect() };
                // for one name: two kinds of keys, and an old one
                certs.truncate(20);
                plans.push(Plan { name: name.clone(), certs, promised: true, addresses });
            }
            None => {
                // nginx's default server answers everybody
                everybody |= certs.is_empty();
                for d in certs {
                    unnamed.entry(&d.cert.id).or_insert((d, site));
                }
            }
        }
    }
    // a mail server with one certificate shows it to everybody
    let one_for_all = !port.starttls.is_empty() && mine.len() < 2;
    for (d, site) in unnamed.into_values().filter(|_| !one_for_all) {
        // HAProxy takes the names from the certificates, so this is what its configuration says
        let promised = program.kind == Kind::Haproxy;
        plans.push(Plan { name: d.cert.ask_name().unwrap_or_default(), certs: vec![d], promised, addresses: site.addresses.clone() });
    }
    if (everybody || plans.is_empty()) && port.starttls.is_empty() {
        plans.push(nameless(Vec::new()));
    }
    plans.sort_by_cached_key(|p| {
        let due = p.certs.iter().any(|d| d.cert.stage(s.now) != Stage::Fine);
        (!due, std::cmp::Reverse(p.certs.iter().map(|d| d.cert.not_before).max()))
    });
    more += plans.len().saturating_sub(MAX_ASKS);
    plans.truncate(MAX_ASKS);
    let usual = port.address.parse::<SocketAddr>().map(|a| a.ip()).ok();
    // at an address that some sites have for themselves, nginx and Apache know no other ones: `listen 127.0.0.1:443`
    let taken: BTreeSet<IpAddr> = sites.iter().flat_map(|x| x.addresses.iter().copied()).filter(|_| !port.container).collect();
    let free = |ip: &&IpAddr| !taken.contains(ip) && usual.is_some_and(|usual| usual.is_ipv4() == ip.is_ipv4());
    let question = |p: Plan| {
        let mut port = port.clone();
        // a site with an address of its own is asked there: at another one its port shows another site
        let here = match (p.addresses.is_empty(), usual) {
            (true, Some(ip)) if taken.contains(&ip) => s.own.iter().find(free).copied(),
            (true, _) => usual,
            // the addresses inside a container are not the ones of this server
            (false, _) => p.addresses.iter().find(|ip| !port.container && (ip.is_loopback() || s.own.contains(ip))).copied(),
        };
        if let Some(address) = here.and_then(|ip| local_address(&ip.to_string(), port.port)).filter(|a| *a != port.address) {
            port.others.retain(|a| *a != address);
            port.others.push(std::mem::replace(&mut port.address, address));
        }
        let promised = p.promised && !p.name.is_empty() && here.is_some();
        Question { port, name: p.name, expected: p.certs.iter().map(|d| d.cert.id.clone()).collect(), promised }
    };
    (plans.into_iter().map(question).collect(), more)
}

/// The command that makes a program load its certificates again. A reload keeps the connections; where there is none,
/// a restart interrupts the service for a moment.
fn reload_command(kind: Option<Kind>, container: &str, service: Option<&str>, can_reload: bool) -> String {
    if !container.is_empty() {
        let name = shell_word(container);
        return sys::sudo(&match kind {
            Some(Kind::Nginx) => format!("docker exec {} nginx -s reload", name),
            Some(Kind::Apache) => format!("docker exec {} apachectl graceful", name),
            Some(Kind::Haproxy) => format!("docker kill -s HUP {}", name),
            _ => format!("docker restart {}", name),
        });
    }
    match (kind, service) {
        // its processes run in an instance (`postfix@-.service`), the reload belongs to the service above it
        (Some(Kind::Postfix), _) => sys::sudo("systemctl reload postfix"),
        (_, Some(unit)) => sys::sudo(&format!("systemctl {} {}", if can_reload { "reload" } else { "restart" }, shell_word(unit))),
        // started by hand, or a system without systemd
        (Some(Kind::Nginx), None) => sys::sudo("nginx -s reload"),
        (Some(Kind::Apache), None) => sys::sudo("apachectl graceful"),
        _ => String::new(),
    }
}

/// The command that tells whether a configuration has a mistake. Only for the usual one: the command looks at that.
fn check_command(p: &Program) -> String {
    let check = match p.kind {
        Kind::Nginx if nginx_places(&p.cmdline)[0] == "/etc/nginx/nginx.conf" => "nginx -t",
        Kind::Apache if apache_places(&p.cmdline).len() > 1 => "apachectl configtest",
        _ => return String::new(),
    };
    sys::sudo(&if p.container.is_empty() { check.to_string() } else { format!("docker exec {} {}", shell_word(&p.container), check) })
}

/// Fill in the commands for a port that shows another certificate than the one on disk.
fn with_reload(port: &mut Port, programs: &[Program], listeners: &[Listener]) {
    let container = if port.container { port.program.as_str() } else { "" };
    let program = programs.iter().find(|p| p.container == container && Some(p.kind) == port.kind);
    port.check = program.map(check_command).unwrap_or_default();
    if port.container {
        port.reload = reload_command(port.kind, &port.program, None, false);
        return;
    }
    // of two instances of a program, the one that holds the port
    let holder = || {
        let pid = listeners.iter().find(|l| l.port == port.port && l.proto == "tcp" && l.pid > 0)?.pid;
        service_of(&std::fs::read_to_string(format!("/proc/{}/cgroup", pid)).ok()?)
    };
    let service = holder().or_else(|| program?.service.clone());
    let can_reload = service.as_ref().is_some_and(|unit| {
        util::exec(&format!("systemctl show -p CanReload --value {} 2>/dev/null", util::shell_single_quote(unit)), false, false).1.trim()
            == "yes"
    });
    port.reload = reload_command(port.kind, "", service.as_deref(), can_reload);
}

// ---------------------------------------------------------------------------------------------------------------------
// Renewal (certbot)
// ---------------------------------------------------------------------------------------------------------------------

/// A certificate that certbot could not renew.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Failure {
    pub name: String,
    pub why: String,
    /// When it was tried, local time.
    pub time: String,
}

/// A run of `certbot renew`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RenewRun {
    /// Local time, `2026-12-24 13:53`.
    pub time: String,
    /// The certificates it looked at: all of them, or the one it was told to (`--cert-name`).
    pub looked_at: Vec<String>,
    pub failed: Vec<Failure>,
}

/// The last run, with what the runs before it say about the certificates that none after them looked at: somebody who
/// renews one certificate by hand has not repaired the others.
fn last_results(runs: Vec<RenewRun>) -> Option<RenewRun> {
    runs.into_iter().reduce(|before, mut run| {
        let mut failed = before.failed;
        failed.retain(|f| !run.looked_at.contains(&f.name) && !run.failed.iter().any(|x| x.name == f.name));
        failed.append(&mut run.failed);
        run.failed = failed;
        run
    })
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Renewal {
    /// Certificates certbot has a renewal configuration for: `(name, somebody has to do it by hand)`.
    pub lineages: Vec<(String, bool)>,
    /// What starts the renewal: `certbot.timer`, `/etc/cron.d/renew`, `container certbot`.
    pub jobs: Vec<String>,
    /// A renewal timer that is installed but switched off.
    pub timer_off: Option<String>,
    /// Cron files that would renew them, and why they are never started.
    pub never: Vec<String>,
    /// Jobs that sq could not read to the end.
    pub unread: Vec<String>,
    /// The last run, see `last_results`.
    pub last: Option<RenewRun>,
    /// certbot's service and its `Result`, when its last run did not end well.
    pub service_failed: Option<(String, String)>,
    /// The days (since 1970) on which its log has a run, oldest first.
    pub days: Vec<i64>,
}

/// Programs that renew certificates of Let's Encrypt …
const RENEWERS: &[&str] = &["certbot", "certbot-auto", "letsencrypt", "letsencrypt-auto", "acme.sh", "dehydrated", "getssl", "lego"];
/// … and words in the name or the image of a container that does.
const RENEWER_IMAGES: &[&str] = &["certbot", "letsencrypt", "acme-companion", "acme.sh"];
/// After this many days without a run in certbot's log, sq can't say that the renewal works.
const QUIET_DAYS: i64 = 35;

fn is_renewer(c: &docker::Container) -> bool {
    // `swag` is an image for it, `swagger` is something else
    let swag = |text: &str| text.split(|x: char| !x.is_ascii_alphanumeric()).any(|word| word == "swag");
    [&c.image, &c.name].iter().any(|text| RENEWER_IMAGES.iter().any(|w| text.contains(w)) || swag(text))
}

/// Do the runs in its log come at regular times, up to now? Then something starts them, even if sq can't see what: a
/// job of another server, a control panel. A person at the keyboard makes no rhythm.
fn is_regular(days: &[i64], today: i64) -> bool {
    let (Some(first), Some(last)) = (days.first(), days.last()) else {
        return false;
    };
    let gap = (last - first) / (days.len() as i64 - 1).max(1);
    days.len() >= 3 && today - last <= 2 * gap + 1
}

/// The runs of `certbot renew` in its log, oldest first (certbot 1.12 to 4 write the same lines). A test (`--dry-run`)
/// and other certbot commands don't count.
pub fn parse_renew_log(log: &str) -> Vec<RenewRun> {
    let mut runs: Vec<(RenewRun, bool, bool)> = Vec::new();
    for line in log.lines() {
        if line.contains("certbot version:") {
            let time = line.get(..16).filter(|t| t.as_bytes()[4] == b'-' && t.as_bytes()[13] == b':').unwrap_or("");
            runs.push((RenewRun { time: time.to_string(), ..RenewRun::default() }, false, false));
            continue;
        }
        let Some((run, renews, test)) = runs.last_mut() else {
            continue;
        };
        if let Some((_, file)) = line.split_once("Processing /etc/letsencrypt/renewal/") {
            *renews = true;
            run.looked_at.push(file.trim_end().trim_end_matches(".conf").to_string());
        }
        *test |= line.contains("Arguments:") && (line.contains("'--dry-run'") || line.contains("'--staging'"));
        let found = if let Some((_, text)) = line.split_once("Failed to renew certificate ") {
            text.split_once(" with error: ").map(|(name, why)| (name.to_string(), printable(why, 200)))
        } else if let Some(path) = line.strip_suffix(" (parsefail)").and_then(|l| l.rsplit(' ').next()) {
            let name = path.rsplit('/').next().unwrap_or(path).trim_end_matches(".conf");
            Some((name.to_string(), format!("certbot can't read {}", path)))
        } else {
            // the list at the end of a run repeats the names, in case the line above is missing
            line.strip_suffix(" (failure)").and_then(|l| lineage_of(l.rsplit(' ').next()?)).map(|name| (name.to_string(), String::new()))
        };
        if let Some((name, why)) = found
            && !run.failed.iter().any(|f| f.name == name)
        {
            run.failed.push(Failure { name, why, time: run.time.clone() });
        }
    }
    runs.into_iter().filter(|(_, renews, test)| *renews && !test).map(|(run, ..)| run).collect()
}

/// What certbot is told to renew, and the lines of its log that matter (the last few runs: certbot of a snap writes one
/// file per run, Debian's one file per week).
const RENEWAL_SCRIPT: &str = r#"for f in /etc/letsencrypt/renewal/*.conf; do
  [ -f "$f" ] || continue
  by=$(sed -n 's/^ *authenticator *= *//p' "$f" | head -n 1)
  [ "$by" = manual ] && grep -q '^ *manual_auth_hook *= *[^ ]' "$f" && by=hook
  n=${f##*/}; printf 'lineage\t%s\t%s\n' "${n%.conf}" "$by"
done
cd /var/log/letsencrypt 2>/dev/null || exit 0
for f in $(ls -tr | grep '^letsencrypt\.log' | tail -n 8); do
  case $f in *.gz) gzip -dc "$f" ;; *) cat "$f" ;; esac | tail -c 4000000 | grep -E \
    'certbot version:|main:Arguments:|Processing /etc/letsencrypt/renewal/|Failed to renew certificate|\((failure|parsefail)\)$' |
    sed 's/^/log\t/'
done"#;

pub fn parse_renewal(out: &str) -> Renewal {
    let mut r = Renewal::default();
    let mut log = String::new();
    for line in out.lines() {
        match line.split_once('\t') {
            Some(("lineage", rest)) => {
                let (name, by) = rest.split_once('\t').unwrap_or((rest, ""));
                r.lineages.push((name.to_string(), by == "manual"));
            }
            Some(("log", text)) => {
                log.push_str(text);
                log.push('\n');
            }
            _ => {}
        }
    }
    let runs = parse_renew_log(&log);
    r.days = runs.iter().filter_map(|run| sys::parse_date_days(run.time.get(..10)?)).collect();
    r.days.sort_unstable();
    r.days.dedup();
    r.last = last_results(runs);
    if let Some(run) = &mut r.last {
        // certbot was told to forget the others since then
        run.failed.retain(|f| r.lineages.iter().any(|(name, _)| *name == f.name));
    }
    r
}

const TIMERS: &[&str] = &["certbot.timer", "snap.certbot.renew.timer", "certbot-renew.timer"];
const SERVICES: &[&str] = &["certbot.service", "snap.certbot.renew.service", "certbot-renew.service"];

/// `systemctl show` of the units above: which timer runs, which one is off, and how the last run ended.
pub fn read_units(r: &mut Renewal, show: &str) {
    for block in show.split("\n\n") {
        let value = |key: &str| block.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix('=')).unwrap_or("");
        let id = value("Id");
        if value("LoadState") != "loaded" {
            continue;
        }
        if id.ends_with(".timer") {
            if value("ActiveState") == "active" {
                r.jobs.insert(0, id.to_string());
            } else {
                r.timer_off = Some(id.to_string());
            }
        } else if !matches!(value("Result"), "" | "success") {
            r.service_failed = Some((id.to_string(), value("Result").to_string()));
        }
    }
}

fn load_renewal(containers: &[docker::Container]) -> Renewal {
    let mut r = parse_renewal(&read_script(RENEWAL_SCRIPT, &[], 10).0);
    if r.lineages.is_empty() {
        return r;
    }
    if sys::command_exists("systemctl") {
        let units: Vec<&str> = TIMERS.iter().chain(SERVICES).copied().collect();
        let cmd = format!("systemctl show {} -p Id,LoadState,ActiveState,Result 2>/dev/null", units.join(" "));
        read_units(&mut r, &util::exec(&cmd, false, false).1);
    }
    r.jobs.extend(containers.iter().filter(|c| c.running && is_renewer(c)).map(|c| format!("container {}", c.name)));
    if r.jobs.is_empty() {
        // the folder of the certificates has the old name of certbot
        let callers = jobs_that_call(Programs { names: RENEWERS, folders: &["letsencrypt"] });
        (r.jobs, r.never, r.unread) = (callers.jobs, callers.never, callers.unread);
    }
    if r.jobs.is_empty() && is_regular(&r.days, sys::today_days()) {
        r.jobs.push("something sq can't see: its log has regular runs".to_string());
    }
    r
}

// ---------------------------------------------------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Default)]
pub struct CertsState {
    pub now: i64,
    pub root: bool,
    pub openssl: bool,
    /// `ss` is there, which lists the ports.
    pub ss: bool,
    /// The addresses of this server, without the loopback.
    pub own: Vec<IpAddr>,
    pub disk: Vec<DiskCert>,
    /// The ports sq would ask, whether or not it could.
    pub ports: Vec<Port>,
    pub answers: Vec<Answer>,
    /// The questions that were left out, because there were too many or no time: the port, and how many.
    pub left_out: Vec<(Port, usize)>,
    /// What was too much to be read completely: `the configuration of nginx in container web`.
    pub cut: Vec<String>,
    /// Programs that may use certificates sq does not know of, with the reason.
    pub unread: Vec<String>,
    pub renewal: Renewal,
}

/// Add to the questions that were left out.
fn count_out(list: &mut Vec<(Port, usize)>, port: &Port, n: usize) {
    match list.iter_mut().find(|(p, _)| p.is(port)) {
        Some((_, count)) => *count += n,
        None => list.push((port.clone(), n)),
    }
}

impl CertsState {
    /// Something could not be asked or read, so a program that uses a certificate may have been missed.
    fn incomplete(&self) -> bool {
        let unknown = !self.left_out.is_empty() || !self.cut.is_empty() || !self.unread.is_empty();
        !self.root || !self.openssl || !self.ss || unknown || !self.silent().is_empty()
    }

    fn asked(&self, port: &Port) -> bool {
        self.answers.iter().any(|a| a.port.is(port))
    }

    /// Ports that should speak TLS and gave no answer to any question.
    fn silent(&self) -> Vec<&Port> {
        let mut list: Vec<&Port> = Vec::new();
        // a VPN that uses the port of the web to get through other people's firewalls
        let vpn = |p: &Port| p.program == "openvpn";
        let should = |p: &&Port| (p.kind.is_some() || WEB_AND_MAIL_PORTS.contains(&p.port)) && !vpn(p);
        for port in self.answers.iter().map(|a| &a.port).filter(should) {
            if !list.iter().any(|p| p.is(port)) && self.answers.iter().filter(|a| a.port.is(port)).all(|a| a.reply == Reply::Nothing) {
                list.push(port);
            }
        }
        list
    }

    /// Questions without an answer at ports that did answer others: `(port, how many)`.
    fn unanswered(&self) -> Vec<(&Port, usize)> {
        let silent = self.silent();
        let nothing = self.answers.iter().filter(|a| a.reply == Reply::Nothing).map(|a| (&a.port, 1));
        let mut list: Vec<(&Port, usize)> = Vec::new();
        for (port, more) in nothing.chain(self.left_out.iter().map(|(p, n)| (p, *n))) {
            match list.iter_mut().find(|(p, _)| p.is(port)) {
                Some((_, n)) => *n += more,
                None => list.push((port, more)),
            }
        }
        list.retain(|(p, _)| self.asked(p) && !silent.iter().any(|s| s.is(p)));
        // one question to a port that only might speak TLS says nothing when it gets no answer
        list.retain(|(p, _)| self.answers.iter().any(|a| a.port.is(p) && matches!(a.reply, Reply::Served(_) | Reply::Refused)));
        list
    }
}

/// Why a program may use certificates sq does not know of. `others`: the processes of its other instances.
fn not_known(p: &Program, others: &[u32], config: &Config) -> Option<String> {
    let mut why = config.unread.clone();
    if !others.is_empty() {
        let list: Vec<String> = others.iter().take(5).map(u32::to_string).collect();
        why.insert(0, format!("another {} runs with a configuration of its own (process {})", p.kind.name(), list.join(", ")));
    }
    (!why.is_empty()).then(|| format!("not all certificates of {} are known here: {}", program_label(p), why.join("; ")))
}

pub fn load_state() -> CertsState {
    let containers = if docker::installed() { docker::list_containers().unwrap_or_default() } else { Vec::new() };
    let (programs, others) = running_programs(&containers);
    let (mut cut, mut unread) = (Vec::new(), Vec::new());
    let mut configs: Vec<Config> = Vec::new();
    for p in &programs {
        let mut config = load_config(p);
        if config.cut {
            cut.push(format!("the configuration of {}", program_label(p)));
        }
        let next_to_it: Vec<u32> = others.iter().filter(|o| o.kind == p.kind && o.container == p.container).map(|o| o.pid).collect();
        config.shared = !next_to_it.is_empty();
        unread.extend(not_known(p, &next_to_it, &config));
        configs.push(config);
    }
    let listeners = firewall::listening_sockets();
    let container_of = |l: &Listener| {
        let cgroup = std::fs::read_to_string(format!("/proc/{}/cgroup", l.pid)).unwrap_or_default();
        container_id(&cgroup).map(|id| container_name(id, &containers)).unwrap_or_default()
    };
    let in_container: Vec<String> = listeners.iter().map(container_of).collect();
    let mut s = CertsState {
        now: sys::epoch_now() as i64,
        root: sys::root_reads_available(),
        openssl: sys::command_exists("openssl"),
        ss: sys::command_exists("ss"),
        own: net::read_interfaces().iter().flat_map(|i| i.nets.iter().map(|n| n.addr)).collect(),
        disk: load_disk(&programs, &configs, &mut cut),
        ports: tls_ports(&sockets(&listeners, &in_container, &containers), &programs, &configs),
        unread,
        renewal: load_renewal(&containers),
        ..CertsState::default()
    };
    s.cut = cut;
    if s.openssl {
        ask_ports(&mut s, &programs, &configs, &ask_all);
        load_older_versions(&mut s.disk, &s.answers);
        let mut done: Vec<Port> = Vec::new();
        for i in 0..s.answers.len() {
            let a = &s.answers[i];
            if replacement(&s, a).is_none() && !is_wrong(&s, a) {
                continue;
            }
            let known = done.iter().find(|p| p.is(&a.port)).cloned();
            let port = known.unwrap_or_else(|| {
                let mut port = a.port.clone();
                with_reload(&mut port, &programs, &listeners);
                done.push(port.clone());
                port
            });
            (s.answers[i].port.reload, s.answers[i].port.check) = (port.reload, port.check);
        }
    }
    s
}

/// The questions of this run, and how many of each port are too many: first one question for every port, then the next one,
/// and so on.
fn plan_questions(s: &CertsState, programs: &[Program], configs: &[Config]) -> (Vec<Question>, Vec<(Port, usize)>) {
    let mut planned: Vec<(usize, Question)> = Vec::new();
    let mut left_out: Vec<(Port, usize)> = s.ports.iter().skip(MAX_PORTS).map(|p| (p.clone(), 1)).collect();
    let mut looks = MAX_LOOKS;
    for port in s.ports.iter().take(MAX_PORTS) {
        let container = if port.container { port.program.as_str() } else { "" };
        let program = programs.iter().position(|p| Some(p.kind) == port.kind && p.container == container);
        let (questions, more) = questions_for(port, program.map(|i| (&programs[i], &configs[i])), s, &mut looks);
        planned.extend(questions.into_iter().enumerate());
        if more > 0 {
            left_out.push((port.clone(), more));
        }
    }
    planned.sort_by_key(|(turn, _)| *turn);
    for (_, q) in planned.split_off(planned.len().min(MAX_ASKS)) {
        count_out(&mut left_out, &q.port, 1);
    }
    (planned.into_iter().map(|(_, q)| q).collect(), left_out)
}

/// Asks ports for a host name each, with no new question long after the start. `ask_all`, except in the tests.
type Ask<'a> = &'a dyn Fn(&[(Port, String)], Instant) -> Vec<Option<Reply>>;

fn ask_ports(s: &mut CertsState, programs: &[Program], configs: &[Config], ask: Ask) {
    let (questions, left_out) = plan_questions(s, programs, configs);
    s.left_out = left_out;
    let replies = ask(&questions.iter().map(|q| (q.port.clone(), q.name.clone())).collect::<Vec<_>>(), Instant::now());
    let mut room = MAX_ASKS - questions.len();
    for (q, reply) in questions.into_iter().zip(replies) {
        match reply {
            Some(reply) => {
                s.answers.push(Answer { port: q.port, name: q.name, expected: q.expected, promised: q.promised, reply });
            }
            None => count_out(&mut s.left_out, &q.port, 1),
        }
    }
    let second = Instant::now();
    ask_elsewhere(s, &mut room, second, ask);
    ask_for_unused(s, room, second, ask);
}

/// A port that seems to show the wrong certificate is asked at its other addresses too, before that is reported: a site can
/// be there for one of them only.
fn ask_elsewhere(s: &mut CertsState, room: &mut usize, start: Instant, ask: Ask) {
    let mut questions: Vec<(usize, Port)> = Vec::new();
    for (i, a) in s.answers.iter().enumerate().filter(|(_, a)| is_wrong(s, a)) {
        questions.extend(a.port.others.iter().map(|address| (i, Port { address: address.clone(), ..a.port.clone() })));
    }
    let left = questions.split_off(questions.len().min(*room));
    *room -= questions.len();
    let mut unknown: BTreeSet<usize> = left.into_iter().map(|(i, _)| i).collect();
    let replies = ask(&questions.iter().map(|(i, p)| (p.clone(), s.answers[*i].name.clone())).collect::<Vec<_>>(), start);
    for ((i, port), reply) in questions.into_iter().zip(replies) {
        match reply {
            Some(reply @ Reply::Served(_)) => {
                let there = Answer { port, reply, ..s.answers[i].clone() };
                if !is_wrong(s, &there) {
                    s.answers[i] = there;
                }
            }
            Some(Reply::Refused | Reply::Plain) => {}
            _ => {
                unknown.insert(i);
            }
        }
    }
    for i in unknown {
        if is_wrong(s, &s.answers[i]) {
            s.answers[i].promised = false;
            count_out(&mut s.left_out, &s.answers[i].port, 1);
        }
    }
}

/// Certificates of certbot that no configuration names and no port has shown. The program that uses one can have its
/// configuration anywhere, or be one sq has no reader for. So before sq calls it unused, every port that speaks TLS is
/// asked for each of its names.
fn ask_for_unused(s: &mut CertsState, room: usize, start: Instant, ask: Ask) {
    let known: BTreeSet<&str> = {
        let used = s.disk.iter().filter(|d| !d.used_by.is_empty()).map(|d| d.cert.id.as_str());
        used.chain(s.answers.iter().filter_map(Answer::cert).map(|c| c.id.as_str())).collect()
    };
    let unseen = s.disk.iter().filter(|d| matches!(d.place, Place::Lineage(_)) && !known.contains(d.cert.id.as_str()));
    let names: Vec<Vec<String>> = unseen.map(|d| d.cert.ask_names()).collect();

    let mut ports: Vec<Port> = Vec::new();
    for port in s.answers.iter().map(|a| &a.port) {
        let mut replies = s.answers.iter().filter(|a| a.port.is(port)).map(|a| &a.reply);
        // one that closes the connection without a word may do that only when nobody says a name
        let wordless = || port.starttls.is_empty() && port.likely() && replies.clone().all(|r| *r == Reply::Nothing);
        let speaks = wordless() || replies.any(|r| matches!(r, Reply::Served(_) | Reply::Refused));
        if speaks && !ports.iter().any(|p| p.is(port)) {
            ports.push(port.clone());
            // of the addresses that mean all of them, one is enough
            let single = port.others.iter().filter(|a| !a.starts_with("127.0.0.1:") && !a.starts_with("[::1]:"));
            ports.extend(single.map(|address| Port { address: address.clone(), ..port.clone() }));
        }
    }

    let mut asked: BTreeSet<(String, String)> = s.answers.iter().map(|a| (a.port.address.clone(), a.name.clone())).collect();
    let mut questions: Vec<(Port, String)> = Vec::new();
    let most = names.iter().map(Vec::len).max().unwrap_or(0);
    // the first name of each certificate, then the second one
    'all: for name in (0..most).flat_map(|turn| names.iter().filter_map(move |list| list.get(turn))) {
        for port in &ports {
            if !asked.insert((port.address.clone(), name.clone())) {
                continue;
            }
            if questions.len() == room {
                ports.iter().for_each(|p| count_out(&mut s.left_out, p, 1));
                break 'all;
            }
            questions.push((port.clone(), name.clone()));
        }
    }
    let replies = ask(&questions, start);
    for ((port, name), reply) in questions.into_iter().zip(replies) {
        match reply {
            Some(Reply::Served(cert)) if cert.covers(&name) => {
                s.answers.push(Answer { port, name, reply: Reply::Served(cert), ..Answer::default() });
            }
            // it has something else to show, or nothing
            Some(Reply::Served(_) | Reply::Refused | Reply::Plain) => {}
            _ => count_out(&mut s.left_out, &port, 1),
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Review
// ---------------------------------------------------------------------------------------------------------------------

/// The renewed certificate a port should serve instead of the one it serves. Only when that is certain: the served one
/// is an earlier version of it (certbot keeps those), or the program's configuration names the newer file.
fn replacement<'a>(s: &'a CertsState, a: &Answer) -> Option<&'a DiskCert> {
    let served = a.cert()?;
    if s.disk.iter().any(|d| d.cert.id == served.id) {
        return None;
    }
    let newer = |d: &&DiskCert| d.cert.not_before > served.not_before;
    let same_site = |d: &DiskCert| d.cert.shares_name(served) || (!a.name.is_empty() && d.cert.covers(&a.name) && served.covers(&a.name));
    let named = |d: &&DiskCert| a.expected.contains(&d.cert.id) && same_site(d);
    s.disk
        .iter()
        .filter(newer)
        .find(|d| d.older.contains(&served.id))
        .or_else(|| s.disk.iter().filter(newer).filter(named).max_by_key(|d| d.cert.not_before))
}

/// The configuration promises a certificate for this host name, and visitors get one that is not for it, or none.
fn is_wrong(s: &CertsState, a: &Answer) -> bool {
    let other = match &a.reply {
        Reply::Served(cert) => !a.expected.contains(&cert.id) && !cert.covers(&a.name),
        Reply::Refused => true,
        _ => false,
    };
    let right = |d: &DiskCert| a.expected.contains(&d.cert.id) && d.cert.covers(&a.name);
    a.promised && other && s.disk.iter().any(right) && replacement(s, a).is_none()
}

/// One certificate with every place it was seen in.
struct Seen<'a> {
    cert: &'a Cert,
    files: Vec<&'a DiskCert>,
    answers: Vec<&'a Answer>,
}

impl Seen<'_> {
    fn lineage(&self) -> Option<&str> {
        self.files.iter().find_map(|d| if let Place::Lineage(name) = &d.place { Some(name.as_str()) } else { None })
    }

    /// The part of the finding's name that says which certificate: the same in every run, also after a renewal.
    fn key(&self) -> String {
        let file = self.files.iter().find(|d| d.place == Place::File).map(|d| d.shown_path());
        let port = || self.answers.first().map(|a| format!("port-{}", a.port.port)).unwrap_or_default();
        self.lineage().map(String::from).or(file).or(Some(self.cert.label()).filter(|l| !l.is_empty())).unwrap_or_else(port)
    }

    fn label(&self) -> String {
        match self.cert.label() {
            l if l.is_empty() => "a certificate without a name".to_string(),
            l => l,
        }
    }

    /// Nothing sq knows of uses it.
    fn unused(&self) -> bool {
        self.answers.is_empty() && self.files.iter().all(|d| d.used_by.is_empty())
    }

    /// Only in the storage of a program that orders certificates itself, and no port shows it.
    fn only_stored(&self) -> bool {
        self.answers.is_empty() && self.files.iter().all(|d| d.is_stored())
    }

    /// The same, and it is certain: the program was asked for it and did not show it, or it ran out long ago. That is a
    /// site that is gone.
    fn left_over(&self, s: &CertsState) -> bool {
        let said_no = |a: &Answer| a.reply != Reply::Nothing && a.expected.contains(&self.cert.id);
        self.only_stored() && (self.cert.not_after <= s.now - STORED_AFTER_END || s.answers.iter().any(said_no))
    }

    /// The program that orders this certificate itself, and the container it runs in (empty: this server).
    fn ordered_by(&self) -> Option<(Kind, &str)> {
        let stored =
            self.files.iter().find_map(|d| if let Place::Storage(kind) = d.place { Some((kind, d.container.as_str())) } else { None });
        stored.or_else(|| {
            let port = &self.answers.iter().find(|a| a.port.kind.is_some_and(Kind::renews_itself))?.port;
            Some((port.kind?, if port.container { port.program.as_str() } else { "" }))
        })
    }
}

fn all_seen(s: &CertsState) -> Vec<Seen<'_>> {
    let mut list: Vec<Seen> = Vec::new();
    let mut known: BTreeMap<&str, usize> = BTreeMap::new();
    for d in &s.disk {
        let i = *known.entry(&d.cert.id).or_insert(list.len());
        if i == list.len() {
            list.push(Seen { cert: &d.cert, files: Vec::new(), answers: Vec::new() });
        }
        list[i].files.push(d);
    }
    for a in &s.answers {
        let Some(cert) = a.cert() else {
            continue;
        };
        let i = *known.entry(&cert.id).or_insert(list.len());
        if i == list.len() {
            list.push(Seen { cert, files: Vec::new(), answers: Vec::new() });
        }
        list[i].answers.push(a);
    }
    list
}

/// `port 443 (nginx)`, `ports 443 (nginx), 993 (dovecot)`: each once, and whether it is only one.
fn port_list(ports: &[&Port]) -> (String, bool) {
    let mut list: Vec<String> = Vec::new();
    for p in ports {
        let text = match (p.program.is_empty(), p.container) {
            (true, _) => p.port.to_string(),
            (false, true) => format!("{} (container {})", p.port, p.program),
            (false, false) => format!("{} ({})", p.port, p.program),
        };
        if !list.contains(&text) {
            list.push(text);
        }
    }
    (format!("{} {}", if list.len() == 1 { "port" } else { "ports" }, list.join(", ")), list.len() == 1)
}

fn port_text(ports: &[&Port]) -> String {
    port_list(ports).0
}

/// `port 443 (nginx) serves`, `ports 443 (nginx), 993 (dovecot) serve`
fn ports_that(ports: &[&Port], verb: &str) -> String {
    let (text, one) = port_list(ports);
    format!("{} {}{}", text, verb, if one { "s" } else { "" })
}

fn review_reload(s: &CertsState, f: &mut Vec<Finding>) {
    let mut by_port: BTreeMap<u16, Vec<(&Answer, &Cert, &DiskCert)>> = BTreeMap::new();
    for a in &s.answers {
        if let (Some(served), Some(new)) = (a.cert(), replacement(s, a)) {
            by_port.entry(a.port.port).or_default().push((a, served, new));
        }
    }
    for (port, list) in by_port {
        // the one that ends first decides
        let Some((a, served, new)) = list.iter().min_by_key(|(_, served, _)| served.not_after) else {
            continue;
        };
        let program = if a.port.program.is_empty() { "the program" } else { a.port.program.as_str() };
        let mut sites: Vec<String> = list.iter().map(|(_, served, _)| served.label()).collect();
        sites.sort();
        sites.dedup();
        let more = if sites.len() > 1 { format!(" and {} more", sites.len() - 1) } else { String::new() };
        let text = format!(
            "{} still serves the old certificate of {}{}, which {}: the renewed one is on disk (until {}), but {} has not loaded it",
            port_text(&[&a.port]),
            served.label(),
            more,
            served.when(s.now),
            sys::format_date(new.cert.not_after.div_euclid(DAY)),
            program,
        );
        let stage = served.stage(s.now);
        if stage == Stage::Fine && s.now - new.cert.not_before < RELOAD_GRACE {
            f.push(sys::info(format!("{}: renewed within the last day, a nightly reload may still come", text)));
            continue;
        }
        let key = format!("not-reloaded:{}", port);
        let mut finding = if stage >= Stage::Critical { sys::fail(key, text) } else { sys::warn(key, text) };
        if !a.port.reload.is_empty() {
            finding = finding.with_fix(&a.port.reload);
        }
        let hook = "to have that done after every renewal, put a script with this command into /etc/letsencrypt/renewal-hooks/deploy/";
        if matches!(new.place, Place::Lineage(_)) && !a.port.reload.is_empty() {
            finding = finding.with_details(vec![color::gray(hook)]);
        }
        f.push(finding);
    }
}

/// `b.example.com`, `b.example.com and 2 more`
fn some_names(list: &[&Answer]) -> String {
    let names: BTreeSet<String> = list.iter().map(|a| known_as(&a.name)).collect();
    let more = if names.len() > 1 { format!(" and {} more", names.len() - 1) } else { String::new() };
    format!("{}{}", names.first().map(String::as_str).unwrap_or(""), more)
}

/// Host names whose visitors get the certificate of another site, or none. `wrong`: the answers that say so.
fn review_wrong(s: &CertsState, wrong: &[&Answer], f: &mut Vec<Finding>) {
    let mut by_port: BTreeMap<(u16, &str), Vec<&Answer>> = BTreeMap::new();
    for a in wrong {
        by_port.entry((a.port.port, &a.port.program)).or_default().push(a);
    }
    // accepted for these sites, not for the ones that come later
    let about = |list: &[&Answer]| list.iter().map(|a| a.name.as_str()).collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>().join(" ");
    for ((number, _), list) in by_port {
        let port = &list[0].port;
        let text = match list[0].cert() {
            Some(cert) => format!(
                "{} the certificate of {} to visitors of {}: they get a security warning",
                ports_that(&[port], "show"),
                cert.label(),
                some_names(&list)
            ),
            None => format!("{} visitors of {}, although their certificate is on disk", ports_that(&[port], "refuse"), some_names(&list)),
        };
        let mut why = "its configuration names another certificate for them: it was changed and not loaded, or that failed".to_string();
        if !port.check.is_empty() {
            why.push_str(&format!(" (what is wrong with it: {})", port.check));
        }
        let mut finding =
            sys::warn(format!("wrong-certificate:{}", number), text).about(&about(&list)).with_details(vec![color::gray(&why)]);
        if !port.reload.is_empty() {
            finding = finding.with_fix(&port.reload);
        }
        f.push(finding);
    }

    // Traefik has a certificate of its own for every name it does not know. When it shows that one for all the names in its
    // storage, it does not use the storage; for some of them, their sites are gone.
    let own = |c: &Cert| c.names.iter().any(|n| n.ends_with(".traefik.default"));
    let mut stored: BTreeMap<&str, Vec<&Answer>> = BTreeMap::new();
    for a in s.answers.iter().filter(|a| a.port.kind == Some(Kind::Traefik) && !a.expected.is_empty()) {
        stored.entry(&a.port.program).or_default().push(a);
    }
    for list in stored.into_values().filter(|list| list.iter().all(|a| a.cert().is_some_and(own))) {
        let ports: Vec<&Port> = list.iter().map(|a| &a.port).collect();
        let container = if ports[0].container { ports[0].program.as_str() } else { "" };
        let text = format!(
            "{} Traefik's own certificate to visitors of {}, not the ones in its storage: they get a security warning",
            ports_that(&ports, "show"),
            some_names(&list)
        );
        let details = [
            "mostly the storage file has other rights than 600 (then Traefik's log has \"permissions … are too open\"), or the certificate \
             resolver has another name now",
            "a site that is gone leaves its certificate in the storage: then there is nothing to do",
        ];
        f.push(
            sys::warn(format!("wrong-certificate:{}", ports[0].port), text)
                .about(&about(&list))
                .with_fix(&log_command(Kind::Traefik, container))
                .with_details(details.iter().map(|d| color::gray(d)).collect()),
        );
    }
}

/// Ordered with `certbot --manual`: certbot can't renew it alone.
fn by_hand(s: &CertsState, x: &Seen) -> bool {
    x.lineage().is_some_and(|name| s.renewal.lineages.iter().any(|(n, hand)| n == name && *hand))
}

/// What to say about a certificate nothing seems to use. sq does not ask databases, chat and FTP servers, so renewing it
/// comes first; the command that deletes it only when every other port was asked.
fn unused_hint(s: &CertsState, x: &Seen) -> Vec<String> {
    let certbot = |what: &str| sys::sudo(&format!("certbot {} --cert-name {}", what, shell_word(x.lineage().unwrap_or(""))));
    let but = if s.incomplete() {
        ", but it could not look everywhere (sq linux certs review says where)"
    } else {
        " (it can't tell for a database, a chat or an FTP server)"
    };
    let mut lines = vec![format!("sq found no program here that uses it{}", but)];
    if !by_hand(s, x) {
        lines.push(format!("still needed: {}", certbot("renew")));
    }
    if !s.incomplete() {
        lines.push(format!("the site is gone: {}", certbot("delete")));
    }
    lines
}

/// For each name of a site the certificate on disk that is good for the longest time.
type Newest<'a> = HashMap<&'a str, &'a DiskCert>;

/// Everything sq knows about why a certificate was not renewed, and what to do.
fn expiry_details(s: &CertsState, x: &Seen, newest: &Newest) -> Vec<String> {
    let mut lines = Vec::new();
    let files: Vec<String> = x.files.iter().map(|d| d.shown_path()).collect();
    if !files.is_empty() {
        lines.push(format!("file: {}", files.join(", ")));
    }
    let failed = x.lineage().and_then(|name| s.renewal.last.as_ref()?.failed.iter().find(|f| f.name == name));
    if let Some(f) = failed {
        let why = if f.why.is_empty() { String::new() } else { format!(": {}", f.why) };
        lines.push(format!("the last renewal ({}) failed{}", f.time, why));
    }
    let newer = x.cert.site_names().filter_map(|n| newest.get(n)).find(|d| d.cert.not_after > x.cert.not_after);
    let own = x.ordered_by();
    if x.only_stored() {
        lines.push("it can also be the certificate of a site that is gone: those stay there for a while".to_string());
    }
    if x.unused() {
        lines.extend(unused_hint(s, x));
    } else if by_hand(s, x) {
        lines.push("it was ordered by hand (certbot --manual), so certbot can't renew it alone: order it again the same way".to_string());
    } else if let Some(d) = newer {
        lines.push(format!("a newer one for the same name is in {}: the program uses a copy", d.shown_path()));
    } else if let Some((kind, _)) = own {
        lines.push(format!("{} renews its certificates itself: its log says why it did not", kind.name()));
    } else if x.lineage().is_none() && !x.cert.issuer.is_empty() && s.root {
        lines.push(format!("issued by {}: get a new one there, replace the file, then reload the program", x.cert.issuer));
    }
    lines.iter().map(|l| color::gray(l)).collect()
}

fn expiry_fix(s: &CertsState, x: &Seen) -> Option<String> {
    if x.unused() || by_hand(s, x) {
        return None;
    }
    if let Some(name) = x.lineage() {
        return Some(sys::sudo(&format!("certbot renew --cert-name {}", shell_word(name))));
    }
    let (kind, container) = x.ordered_by()?;
    Some(log_command(kind, container))
}

/// The command that shows what a program logged in the last two days.
fn log_command(kind: Kind, container: &str) -> String {
    sys::sudo(&match (container, kind) {
        // mod_md writes to the error log of Apache
        ("", Kind::Apache) => "tail -n 100 /var/log/apache2/error.log".to_string(),
        ("", _) => format!("journalctl -u {} --since -2d --no-pager", kind.name()),
        _ => format!("docker logs --since 48h {}", shell_word(container)),
    })
}

fn review_expiry(s: &CertsState, seen: &[Seen], f: &mut Vec<Finding>) {
    let mut newest: Newest = HashMap::new();
    for d in s.disk.iter().filter(|d| d.cert.stage(s.now) == Stage::Fine) {
        for name in d.cert.site_names() {
            let best = newest.entry(name).or_insert(d);
            if d.cert.not_after > best.cert.not_after {
                *best = d;
            }
        }
    }
    let mut due: Vec<&Seen> = seen.iter().filter(|x| !x.left_over(s)).collect();
    due.sort_by_key(|x| x.cert.not_after);
    for x in due {
        let stage = x.cert.stage(s.now);
        if stage == Stage::Fine || x.cert.self_signed {
            continue;
        }
        let ports: Vec<&Port> = x.answers.iter().map(|a| &a.port).collect();
        let served = match (ports.is_empty(), stage) {
            (true, _) if x.unused() => String::new(),
            (true, _) if x.only_stored() => {
                format!(", in the storage of {}, which gave no answer to whether it still uses it", used_by(x).join(", "))
            }
            (true, _) => format!(", used by {}", used_by(x).join(", ")),
            (false, Stage::Expired) => format!(", and {} it: visitors get a security warning", ports_that(&ports, "still serve")),
            (false, _) => format!(", served by {}", port_text(&ports)),
        };
        let due = stage != Stage::Expired && x.lineage().is_some() && !by_hand(s, x);
        let renewal = if due { ": certbot should have renewed it by now" } else { "" };
        let text = format!("{}: the certificate {}{}{}", x.label(), x.cert.when(s.now), served, renewal);
        let key = format!("expires:{}", x.key());
        let in_use = !x.unused() && !x.only_stored();
        let mut finding = if stage >= Stage::Critical && in_use { sys::fail(key, text) } else { sys::warn(key, text) };
        if let Some(fix) = expiry_fix(s, x) {
            finding = finding.with_fix(&fix);
        }
        f.push(finding.with_details(expiry_details(s, x, &newest)));
    }
}

fn used_by(x: &Seen) -> Vec<String> {
    let mut list: Vec<String> = x.files.iter().flat_map(|d| d.used_by.iter().cloned()).collect();
    list.dedup();
    list
}

/// Nobody but your own programs should look at a certificate that signed itself: worth knowing, not a problem, unless it
/// has run out on a port others reach.
fn review_self_signed(s: &CertsState, seen: &[Seen], f: &mut Vec<Finding>) {
    // what a server shows to somebody who asks for a site it no longer has says nothing about the sites it has
    let meant = |x: &Seen, a: &Answer| a.expected.is_empty() || a.expected.contains(&x.cert.id) || x.cert.covers(&a.name);
    for x in seen.iter().filter(|x| x.cert.self_signed && !x.left_over(s)) {
        let ports: Vec<&Port> = x.answers.iter().filter(|a| meant(x, a)).map(|a| &a.port).collect();
        // a file that no port shows is the certificate a package made at installation
        if ports.is_empty() {
            continue;
        }
        let public = ports.iter().any(|p| !p.internal);
        let text = format!("{} a self-signed certificate ({})", ports_that(&ports, "serve"), x.label());
        if public && x.cert.stage(s.now) == Stage::Expired {
            f.push(
                sys::warn(format!("expires:{}", x.key()), format!("{}, and it {}", text, x.cert.when(s.now)))
                    .with_details(vec![color::gray("programs that were told to trust it refuse the connection now")]),
            );
        } else if public {
            f.push(sys::info(format!("{}: browsers warn about it; fine behind a proxy such as Cloudflare or for your own programs", text)));
        } else {
            f.push(sys::info(format!("{}: fine for your own programs", text)));
        }
    }
}

fn review_renewal(s: &CertsState, seen: &[Seen], f: &mut Vec<Finding>) {
    let r = &s.renewal;
    let automatic: Vec<&str> = r.lineages.iter().filter(|(_, by_hand)| !by_hand).map(|(n, _)| n.as_str()).collect();
    let names = automatic.join(", ");
    let nothing_seen = !automatic.is_empty() && r.jobs.is_empty();
    if nothing_seen && !s.root {
        // a crontab can't be read, nor certbot's log
        f.push(sys::unchecked(format!("only root can see whether a cron job renews the Let's Encrypt certificates ({})", names)));
    } else if nothing_seen {
        let why = "no certbot timer is running, and no cron job, service or container calls certbot";
        let why = if r.never.is_empty() { why.to_string() } else { r.never.join(", ") };
        let mut finding = sys::warn("no-renewal", format!("nothing renews the Let's Encrypt certificates ({}): {}", names, why));
        if !r.unread.is_empty() {
            let detail = format!("sq did not get through all of the jobs: {}", r.unread.join(", "));
            finding = finding.with_details(vec![color::gray(&detail)]);
        }
        if let Some(timer) = &r.timer_off {
            finding = finding.with_fix(&sys::sudo(&format!("systemctl enable --now {}", timer)));
        }
        f.push(finding);
    }
    let mut failed = 0;
    for Failure { name, why, time } in r.last.iter().flat_map(|run| &run.failed) {
        // deleted since that run
        let Some((_, by_hand)) = r.lineages.iter().find(|(n, _)| n == name) else {
            continue;
        };
        let cert = seen.iter().find(|x| x.lineage() == Some(name));
        // ordered again since then, by a command other than `renew`
        let tried = time.get(..10).and_then(sys::parse_date_days);
        if cert.zip(tried).is_some_and(|(x, day)| x.cert.not_before.div_euclid(DAY) > day) {
            continue;
        }
        failed += 1;
        // about to run out: the failure is part of that finding
        if cert.is_some_and(|x| x.cert.stage(s.now) != Stage::Fine) {
            continue;
        }
        let end = cert.map(|x| sys::format_date(x.cert.not_after.div_euclid(DAY)));
        if *by_hand {
            let end = end.map(|day| format!(" before {}", day)).unwrap_or_default();
            let text =
                format!("{}: certbot can't renew it, because it was ordered by hand (certbot --manual): order it again{}", name, end);
            let detail = "until then, every automatic run of certbot ends with an error";
            f.push(sys::warn(format!("renewal-failed:{}", name), text).with_details(vec![color::gray(detail)]));
            continue;
        }
        let until = end.map(|day| format!("; it is valid until {}", day)).unwrap_or_default();
        let why = if why.is_empty() { "see /var/log/letsencrypt/letsencrypt.log".to_string() } else { why.clone() };
        let mut finding = sys::warn(
            format!("renewal-failed:{}", name),
            format!("{}: certbot could not renew the certificate (last try {}{})", name, time, until),
        )
        .with_fix(&sys::sudo(&format!("certbot renew --dry-run --cert-name {}", shell_word(name))));
        finding.details = vec![color::gray(&why)];
        if let Some(x) = cert.filter(|x| x.unused()) {
            finding.details.extend(unused_hint(s, x).iter().map(|l| color::gray(l)));
        }
        f.push(finding);
    }
    if failed == 0 && !automatic.is_empty() {
        match (&r.service_failed, &r.last) {
            // the services review has the same finding, with what systemd knows about it
            (Some((unit, result)), _) => f.push(
                sys::fail(format!("failed-unit:{}", unit), format!("the last run of certbot failed ({}: {})", unit, result))
                    .owned_by("services")
                    .with_fix(&sys::sudo("tail -n 40 /var/log/letsencrypt/letsencrypt.log")),
            ),
            // the log of a renewal that is written elsewhere, in a container or on another server
            (None, Some(run)) if !r.jobs.is_empty() && r.days.last().is_some_and(|d| s.now.div_euclid(DAY) - d > QUIET_DAYS) => {
                f.push(sys::unchecked(format!(
                    "whether the renewal works: started by {}, but the last run in /var/log/letsencrypt is from {}",
                    r.jobs.join(", "),
                    run.time.get(..10).unwrap_or("")
                )));
            }
            (None, Some(run)) if !r.jobs.is_empty() => {
                f.push(sys::ok(format!("certbot renews by itself ({}), the last run ({}) had no error", r.jobs.join(", "), run.time)));
            }
            _ => {}
        }
    }
}

pub fn review(s: &CertsState) -> Vec<Finding> {
    let mut f = Vec::new();
    // a certificate that only waits to be replaced by the one on disk has its own finding, with the command for it
    let replaced: Vec<&str> =
        s.answers.iter().filter(|a| replacement(s, a).is_some()).filter_map(|a| Some(a.cert()?.id.as_str())).collect();
    let seen: Vec<Seen> = all_seen(s).into_iter().filter(|x| !replaced.contains(&x.cert.id.as_str())).collect();
    review_expiry(s, &seen, &mut f);
    review_reload(s, &mut f);
    let wrong: Vec<&Answer> = s.answers.iter().filter(|a| is_wrong(s, a)).collect();
    let is_wrong_at = |p: &Port| wrong.iter().any(|a| a.port.is(p));
    review_wrong(s, &wrong, &mut f);
    review_renewal(s, &seen, &mut f);

    // a clock that is behind would show the same, so this says "now", not "broken"
    for x in seen.iter().filter(|x| !x.answers.is_empty() && x.cert.not_before > s.now + 3_600) {
        let from = sys::format_utc_calendar(x.cert.not_before as u64);
        f.push(sys::warn(
            format!("not-yet-valid:{}", x.key()),
            format!("{}: the certificate counts only from {}: is the clock of this server right? (sq linux time)", x.label(), from),
        ));
    }

    let fine: Vec<&Seen> = seen.iter().filter(|x| !x.left_over(s) && !x.cert.self_signed && x.cert.stage(s.now) == Stage::Fine).collect();
    // one that lives for hours only (Caddy's own authority) is always the next one, and says nothing
    let short = |x: &Seen| x.cert.not_after - x.cert.not_before < 2 * DAY;
    if let Some(next) = fine.iter().min_by_key(|x| (short(x), x.cert.not_after)) {
        let n = fine.len();
        let subject = if n == 1 { "1 certificate is".to_string() } else { format!("{} certificates are", n) };
        let which = if n == 1 { "it" } else { "the next one" };
        f.push(sys::ok(format!("{} valid long enough: {} {}, {}", subject, which, next.cert.when(s.now), next.label())));
    }
    // of a port that also showed a certificate sq can't find on disk, or another one than it should, or left a question
    // open, this can't be said
    let right = |a: &Answer, c: &Cert| {
        let meant = a.expected.is_empty() || a.expected.contains(&c.id) || c.covers(&a.name);
        meant && s.disk.iter().any(|d| d.cert.id == c.id)
    };
    let good = |p: &Port| {
        let mut shown = s.answers.iter().filter(|a| a.port.is(p)).filter_map(|a| Some((a, a.cert()?))).peekable();
        shown.peek().is_some() && shown.all(|(a, c)| right(a, c)) && !is_wrong_at(p)
    };
    let unanswered = s.unanswered();
    let complete = |p: &Port| !unanswered.iter().any(|(u, _)| u.is(p));
    let on_disk: Vec<&Port> = s.answers.iter().map(|a| &a.port).filter(|p| complete(p) && good(p)).collect();
    if !on_disk.is_empty() && !s.answers.iter().any(|a| replacement(s, a).is_some()) {
        f.push(sys::ok(format!("{} the certificate that is on disk", ports_that(&on_disk, "serve"))));
    }
    review_self_signed(s, &seen, &mut f);

    let shows_one = |p: &Port| s.answers.iter().any(|b| b.port.is(p) && b.cert().is_some());
    let closed = s.answers.iter().filter(|a| a.reply == Reply::Refused).map(|a| &a.port);
    let closed: Vec<&Port> = closed.filter(|p| !shows_one(p) && !is_wrong_at(p)).collect();
    if !closed.is_empty() {
        f.push(sys::info(format!(
            "{} TLS only with somebody who asks for the right host name, which sq does not know",
            ports_that(&closed, "speak")
        )));
    }
    if !s.ss {
        f.push(sys::unchecked("which ports speak TLS: ss is not installed").with_fix(&sys::apt_install_cmd(&["iproute2"])));
    }
    let likely: Vec<&Port> = s.ports.iter().filter(|p| p.likely()).collect();
    if !s.openssl && !likely.is_empty() {
        f.push(
            sys::unchecked(format!("which certificate {} really: openssl is not installed", ports_that(&likely, "serve")))
                .with_fix(&sys::apt_install_cmd(&["openssl"])),
        );
    }
    let silent = s.silent();
    if !silent.is_empty() {
        f.push(sys::unchecked(format!(
            "{} gave no answer in TLS within {} seconds, so the certificate is not known (a port that expects the PROXY protocol of a load balancer gives none)",
            port_text(&silent),
            ASK_SECS
        )));
    }
    for (port, n) in unanswered {
        f.push(sys::unchecked(format!(
            "{}: {} more site{} not asked for the certificate, or gave no answer in time (limits: {} questions, {} seconds)",
            port_text(&[port]),
            n,
            if n == 1 { " was" } else { "s were" },
            MAX_ASKS,
            ASK_BUDGET.as_secs()
        )));
    }
    let ports = s.left_out.iter().filter(|(p, _)| !s.asked(p)).count();
    if ports > 0 {
        f.push(sys::unchecked(format!(
            "{} more port{} not asked for a certificate (limits: {} ports, {} seconds)",
            ports,
            if ports == 1 { " was" } else { "s were" },
            MAX_PORTS,
            ASK_BUDGET.as_secs()
        )));
    }
    if !s.cut.is_empty() {
        f.push(sys::unchecked(format!(
            "not all of {} was read: there is more than sq reads, so some certificates may be missing here",
            s.cut.join(", ")
        )));
    }
    f.extend(s.unread.iter().map(sys::unchecked));
    if !s.root {
        f.push(sys::unchecked(
            "only root can read Let's Encrypt's folder and see which program holds a port: some certificates may be missing",
        ));
    }
    if f.is_empty() {
        let n = seen.iter().filter(|x| !x.files.is_empty()).count();
        f.push(sys::info(match n {
            0 => "no certificates here: none on disk, and no port of this server speaks TLS".to_string(),
            1 => "1 certificate on disk, and no port of this server shows it".to_string(),
            n => format!("{} certificates on disk, and no port of this server shows one of them", n),
        }));
    }
    f
}

// ---------------------------------------------------------------------------------------------------------------------
// Show
// ---------------------------------------------------------------------------------------------------------------------

fn colored_when(cert: &Cert, now: i64) -> String {
    let text = cert.when(now);
    match cert.stage(now) {
        Stage::Fine => text,
        Stage::Soon => color::yellow(&text),
        Stage::Critical | Stage::Expired => color::red(&text),
    }
}

pub fn render_show(s: &CertsState) -> String {
    let seen = all_seen(s);
    let mut lines =
        vec![format!("{} {}", color::bold_green("certs"), color::gray("the TLS certificates of this server, and what the ports serve"))];
    if seen.is_empty() && s.answers.iter().all(|a| matches!(a.reply, Reply::Nothing | Reply::Plain)) {
        let ports = if s.ss { ", and no port of this server speaks TLS" } else { "" };
        lines.push(String::new());
        lines.push(format!("  {}", color::gray(&format!("no certificates on disk{}", ports))));
    }

    let mut on_disk: Vec<&Seen> = seen.iter().filter(|x| !x.files.is_empty()).collect();
    on_disk.sort_by_key(|x| x.cert.not_after);
    if !on_disk.is_empty() {
        lines.push(String::new());
        lines.push(color::cyan("on disk"));
        for x in on_disk {
            let more = if x.cert.names.len() > 1 { color::gray(&format!(" (+{} names)", x.cert.names.len() - 1)) } else { String::new() };
            lines.push(format!("  {}{}  {}", x.label(), more, colored_when(x.cert, s.now)));
            let by = if x.cert.self_signed { "self-signed".to_string() } else { format!("issued by {}", x.cert.issuer) };
            let users = used_by(x);
            let users = if users.is_empty() { String::new() } else { format!(" · used by {}", users.join(", ")) };
            lines.push(format!("    {}", color::gray(&format!("{}{}", by, users))));
            lines.extend(x.files.iter().map(|d| format!("    {}", color::gray(&d.shown_path()))));
        }
    }

    let speaks = |a: &Answer| matches!(a.reply, Reply::Served(_) | Reply::Refused);
    let speaking: Vec<&Answer> = s.answers.iter().filter(|a| speaks(a)).collect();
    if !speaking.is_empty() {
        lines.push(String::new());
        lines.push(color::cyan("served"));
        let rows: Vec<Vec<String>> = speaking
            .iter()
            .map(|a| {
                let what = match &a.reply {
                    Reply::Served(cert) if replacement(s, a).is_some() => {
                        format!("{} {}", color::yellow("an old certificate:"), colored_when(cert, s.now))
                    }
                    Reply::Served(cert) if is_wrong(s, a) => {
                        format!("{} {}: {}", color::yellow("of another site:"), cert.label(), colored_when(cert, s.now))
                    }
                    Reply::Served(cert) => format!("{}: {}", cert.label(), colored_when(cert, s.now)),
                    _ if is_wrong(s, a) => color::yellow("refused, although its certificate is on disk"),
                    _ if a.name.is_empty() => color::gray("needs a host name sq does not know"),
                    _ => color::gray("none for this name"),
                };
                let port =
                    if a.port.starttls.is_empty() { a.port.port.to_string() } else { format!("{} ({})", a.port.port, a.port.starttls) };
                vec![port, a.port.program.clone(), if a.name.is_empty() { "-".to_string() } else { known_as(&a.name) }, what]
            })
            .collect();
        lines.extend(sys::table(&["port", "program", "asked for", "certificate"], &rows));
    }
    let mut silent: Vec<String> = s.answers.iter().filter(|a| !speaks(a)).map(|a| a.port.port.to_string()).collect();
    silent.dedup();
    if !silent.is_empty() {
        lines.push(format!("  {}", color::gray(&format!("no answer in TLS: {}", silent.join(", ")))));
    }
    if !s.ss {
        lines.push(format!("  {}", color::gray("ss is not installed: the ports are not known")));
    } else if !s.openssl && !s.ports.is_empty() {
        lines.push(format!("  {}", color::gray("openssl is not installed: the ports were not asked")));
    }

    let r = &s.renewal;
    if !r.lineages.is_empty() {
        lines.push(String::new());
        lines.push(color::cyan("renewal (certbot)"));
        let started_by = match r.jobs.is_empty() {
            true if s.root => color::yellow("nothing"),
            true => color::gray("not known without root"),
            false => r.jobs.join(", "),
        };
        lines.push(sys::row("started by", started_by));
        if let Some(run) = &r.last {
            let failed: Vec<&str> = run.failed.iter().map(|f| f.name.as_str()).collect();
            let result =
                if failed.is_empty() { "no error".to_string() } else { color::yellow(&format!("failed for {}", failed.join(", "))) };
            lines.push(sys::row("last run", format!("{}, {}", run.time, result)));
        }
    }
    if !s.root {
        lines.push(String::new());
        lines.push(color::gray("  without root: Let's Encrypt's folder and the names of most programs can't be read"));
    }
    lines.join("\n")
}

// ---------------------------------------------------------------------------------------------------------------------
// Actions
// ---------------------------------------------------------------------------------------------------------------------

pub fn collect_review() -> Vec<Finding> {
    review(&load_state())
}

pub fn run(args: &[String]) {
    match args.first().map(String::as_str) {
        None => run_show(&[]),
        Some("-h" | "--help" | "help") => print_help(),
        Some("show") => run_show(&args[1..]),
        Some("review") => run_review(&args[1..]),
        Some(a) if a.starts_with('-') => run_show(args),
        Some(other) => sys::unknown_action(CMD, other),
    }
}

fn run_show(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &[], &["--no-sudo"]);
    if opts.help {
        return print_help();
    }
    sys::require_linux(false);
    sys::prepare_root_reads(opts.has("--no-sudo"));
    util::print(render_show(&load_state()));
}

fn run_review(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &[], sys::REVIEW_FLAGS);
    if opts.help {
        return print_help();
    }
    sys::require_linux(false);
    sys::prepare_root_reads(opts.has("--no-sudo"));
    sys::finish_topic_review("certs", collect_review(), &opts);
}

pub fn print_help() {
    let actions = color::bold_green("actions:");
    let common = color::bold_green("common options:");
    let examples = color::bold_green("examples:");
    util::print(format!(
        r#"
info : TLS certificates that run out, before the visitors notice
usage: sq linux certs [show|review] [options]

{actions}
  show      (default) every certificate on disk (until when, who issued it, who uses it), the certificate
            each port really serves, and how certbot renews them
  review    certificates that ran out or soon will; certificates that were renewed on disk while a
            program still serves the old one; ports that show the certificate of another site;
            renewals that failed, or that nothing starts

{common}
  --no-sudo          never ask for the sudo password (Let's Encrypt's folder can't be read then)
  -h, --help         show this help message

where : /etc/letsencrypt/live, the files named in the nginx, Apache, HAProxy, Postfix and Dovecot
        configuration (the one the program was started with), the storage of Caddy, Traefik and
        mod_md, also of running containers
limits: ✗ under 7 days, ⚠ under 21 days. A certificate made for less than 90 days gets the same share
        of its life: a 6-day one is ⚠ in its last day and a half
ports : asked from this server itself, a few at a time, 20 ports and 120 questions at most. Nothing goes to
        the internet. sshd, databases and tunnels are never asked. A port that speaks no TLS may log one
        bad request

{examples}
  sq linux certs
  sq linux certs review
  sq linux review certs services"#
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use sys::Level;

    /// Signed by itself, 2026-09-30 to 2026-12-29, for two names and 192.0.2.10.
    const SELF_SIGNED: &str = "-----BEGIN CERTIFICATE-----
MIIB3TCCAYSgAwIBAgIUH4diNbsBNuALZf1VqwqHQSVISEEwCgYIKoZIzj0EAwIw
KDEMMAoGA1UECgwDTGFiMRgwFgYDVQQDDA9vbmUuZXhhbXBsZS5jb20wHhcNMjYw
OTMwMTM1NjIxWhcNMjYxMjI5MTM1NjIxWjAoMQwwCgYDVQQKDANMYWIxGDAWBgNV
BAMMD29uZS5leGFtcGxlLmNvbTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABEFE
VXpLXfewN/Pg3p18S9T5+cyhb5aOljBpj/Qf7+N74g/fTNIxKwiZxAzhlDtjs763
3i10IpBYfjFjf1qaSnujgYswgYgwHQYDVR0OBBYEFAI1SLrWfWnCbMGz7bXyzrDW
QK66MB8GA1UdIwQYMBaAFAI1SLrWfWnCbMGz7bXyzrDWQK66MA8GA1UdEwEB/wQF
MAMBAf8wNQYDVR0RBC4wLIIPb25lLmV4YW1wbGUuY29tghN3d3cub25lLmV4YW1w
bGUuY29thwTAAAIKMAoGCCqGSM49BAMCA0cAMEQCIGAZYpMa+I2GXsQ/TH5aA5HO
tvTgBPjj9bqXKPolghqqAiB4KvdnVxRU3x8Tm4qwr/jmmslmxhL5gkW7FkpXb5Kk
Ww==
-----END CERTIFICATE-----";

    /// Signed by an authority, 2026-11-15 to 2027-02-13.
    const SIGNED: &str = "-----BEGIN CERTIFICATE-----
MIICBDCCAamgAwIBAgIUQKyu/HflOulGZJ/g5BJHpSXzbDwwCgYIKoZIzj0EAwIw
MzELMAkGA1UEBhMCVVMxFjAUBgNVBAoMDUV4YW1wbGUgVHJ1c3QxDDAKBgNVBAMM
A0U0MjAeFw0yNjExMTUwMzEyNDVaFw0yNzAyMTMwMzEyNDRaMBYxFDASBgNVBAMM
C2V4YW1wbGUuY29tMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEOFybZK3uY3t0
RNLIYsQkcZf4W0gJ186E8WmhR4RVCGgxM+gwKSF6jWFueTLJwJAfkiTSp9g1V4oc
p9hsQPqbZqOBtzCBtDAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUH
AwEwTQYDVR0RBEYwRIIPd3d3LmV4YW1wbGUuY29tggtleGFtcGxlLmNvbYISKi5z
aG9wLmV4YW1wbGUuY29thxAgAQ24AAAAAAAAAAAAAAAHMB0GA1UdDgQWBBRGS5B8
fkFV4pgFOgaFPfMtXC/hNTAfBgNVHSMEGDAWgBR4cg1xaN6JEZdk1MNVhSgoPM7l
VDAKBggqhkjOPQQDAgNJADBGAiEA16zaP+h88+7y+HhYZNag7pIlauttcO7RRjag
sCwa+20CIQCO5S6vMK5uoO5XlQxGDwrlvfRdcF+cNQFbC2Zq3loG8w==
-----END CERTIFICATE-----";

    /// No host names, no common name, and an end after 2050, which is written in another format.
    const DEVICE: &str = "-----BEGIN CERTIFICATE-----
MIIBhDCCASmgAwIBAgIUZVTl45BysFTrO/QhLLYHk69ElfIwCgYIKoZIzj0EAwIw
FjEUMBIGA1UECgwLQWNtZSBSb3V0ZXIwIBcNMjAwMTAxMDAwMDAwWhgPMjA1NTEy
MzEyMzU5NTlaMBYxFDASBgNVBAoMC0FjbWUgUm91dGVyMFkwEwYHKoZIzj0CAQYI
KoZIzj0DAQcDQgAEwe5LSian/rwZAXPGlmlaqtbZTFcfdgFHD4DP6WUrIwiTAy3u
CFyaRm/jmo04pdpoPEA68VmZzBmFZofe/4iIsKNTMFEwHQYDVR0OBBYEFMofkrj4
baq6TOCOmXeLxle6hwC2MB8GA1UdIwQYMBaAFMofkrj4baq6TOCOmXeLxle6hwC2
MA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSQAwRgIhAJqUBePRyHmEIio9
eCNS5+Vi6ysUeMYKDWAVrx/zEfQ4AiEA80jhucawiJttviTuqb9a9KuGAd153O3i
sjCjVBLGBBA=
-----END CERTIFICATE-----";

    fn at(date: &str) -> i64 {
        sys::parse_iso_epoch(date).unwrap()
    }

    /// 2026-12-24 12:00 UTC, the "now" of the tests.
    fn now() -> i64 {
        at("2026-12-24T12:00:00Z")
    }

    /// A 90-day certificate with this many days left.
    fn cert(id: &str, names: &[&str], days_left: i64) -> Cert {
        let not_after = now() + days_left * DAY + 3_600;
        Cert {
            id: id.to_string(),
            subject: names[0].to_string(),
            issuer: "Let's Encrypt".to_string(),
            names: names.iter().map(|n| n.to_string()).collect(),
            not_before: not_after - 90 * DAY,
            not_after,
            self_signed: false,
        }
    }

    fn lineage(name: &str, cert: Cert, used_by: &[&str]) -> DiskCert {
        DiskCert {
            paths: vec![format!("{}/{}/fullchain.pem", LIVE_DIR, name)],
            place: Place::Lineage(name.to_string()),
            used_by: used_by.iter().map(|u| u.to_string()).collect(),
            cert,
            ..DiskCert::default()
        }
    }

    fn port(port: u16, program: &str, kind: Option<Kind>) -> Port {
        Port { port, inner: port, address: format!("127.0.0.1:{}", port), program: program.to_string(), kind, ..Port::default() }
    }

    fn served(p: Port, name: &str, expected: &[&str], cert: Cert) -> Answer {
        let expected = expected.iter().map(|e| e.to_string()).collect();
        Answer { port: p, name: name.to_string(), expected, promised: true, reply: Reply::Served(cert) }
    }

    fn program(kind: Kind, pid: u32, container: &str, cmdline: &str) -> Program {
        Program { kind, pid, container: container.into(), cmdline: cmdline.into(), service: None }
    }

    /// The names a program answers to on one port, and the file of its certificate.
    fn site(names: &[&str], port: u16, cert: &str) -> Site {
        Site { names: names_to_ask(names.iter().copied()), ports: vec![port], certs: vec![cert.to_string()], ..Site::default() }
    }

    fn config(sites: Vec<Site>) -> Config {
        Config { sites, ..Config::default() }
    }

    fn state() -> CertsState {
        CertsState { now: now(), root: true, openssl: true, ss: true, ..CertsState::default() }
    }

    fn levels(f: &[Finding]) -> Vec<(Level, &str)> {
        f.iter().map(|f| (f.level, f.key.as_str())).collect()
    }

    #[test]
    fn test_parse_certificates() {
        let c = parse_pem(SIGNED).unwrap();
        assert_eq!(c.id, "e5fd7d7c8d5a3b4b7464c067333468013a4d7b80de42a8bff81c5743eb1c55a9");
        assert_eq!((c.subject.as_str(), c.issuer.as_str()), ("example.com", "Example Trust"));
        assert_eq!(c.names, ["www.example.com", "example.com", "*.shop.example.com", "2001:db8::7"]);
        assert_eq!((c.not_before, c.not_after), (at("2026-11-15T03:12:45Z"), at("2027-02-13T03:12:44Z")));
        assert!(!c.self_signed);
        assert_eq!(c.label(), "example.com");

        // the first certificate is the server's own, whatever stands around it
        let chain = format!("some text\n-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n{}\n{}", SELF_SIGNED, SIGNED);
        let c = parse_pem(&chain).unwrap();
        assert!(c.self_signed);
        assert_eq!(c.names, ["one.example.com", "www.one.example.com", "192.0.2.10"]);

        let c = parse_pem(DEVICE).unwrap();
        assert_eq!((c.label().as_str(), c.names.len(), c.not_after), ("Acme Router", 0, at("2055-12-31T23:59:59Z")));

        for broken in ["", "no certificate", "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----", &SIGNED[..400]] {
            assert_eq!(parse_pem(broken), None);
        }
        // cut off anywhere: no panic, and no half-read certificate
        let raw = BASE64.decode(SIGNED.lines().filter(|l| !l.starts_with('-')).collect::<String>()).unwrap();
        assert!((0..raw.len()).all(|n| parse_der(&raw[..n]).is_none()));
    }

    #[test]
    fn test_stage_is_a_share_of_the_lifetime() {
        let stage =
            |life: i64, left: i64| Cert { not_before: now() + left - life, not_after: now() + left, ..Cert::default() }.stage(now());
        // 90 days: renewed 30 days before the end
        assert_eq!(stage(90 * DAY, 29 * DAY), Stage::Fine);
        assert_eq!(stage(90 * DAY, 21 * DAY), Stage::Fine);
        assert_eq!(stage(90 * DAY, 20 * DAY), Stage::Soon);
        assert_eq!(stage(90 * DAY, 6 * DAY), Stage::Critical);
        assert_eq!(stage(90 * DAY, 0), Stage::Expired);
        // 160 hours, renewed after half of it
        assert_eq!(stage(160 * 3_600, 80 * 3_600), Stage::Fine);
        assert_eq!(stage(160 * 3_600, 36 * 3_600), Stage::Soon);
        assert_eq!(stage(160 * 3_600, 12 * 3_600), Stage::Critical);
        // a year: 21 and 7 days are enough
        assert_eq!(stage(365 * DAY, 22 * DAY), Stage::Fine);
        assert_eq!(stage(365 * DAY, 20 * DAY), Stage::Soon);
    }

    #[test]
    fn test_names_and_dates() {
        assert!(name_covers("*.example.com", "www.example.com"));
        assert!(!name_covers("*.example.com", "a.b.example.com"));
        assert!(!name_covers("*.example.com", "example.com"));
        // for a wildcard a name below it that nobody can order a certificate for
        assert_eq!(cert("a", &["*.example.com"], 50).ask_name().as_deref(), Some("sq+check.example.com"));
        assert!(cert("a", &["*.example.com"], 50).covers("sq+check.example.com") && !is_host_name("sq+check.example.com"));
        assert_eq!(cert("a", &["*.example.com", "example.com"], 50).ask_name().as_deref(), Some("example.com"));
        assert_eq!(cert("a", &["*.lan", "localhost"], 50).ask_name(), None);
        // two programs with a certificate for `localhost` have nothing in common
        assert!(!cert("a", &["localhost"], 50).shares_name(&cert("b", &["localhost"], 50)));
        assert!(cert("a", &["*.example.com"], 50).shares_name(&cert("b", &["*.example.com"], 5)));

        assert_eq!(cert("a", &["x.org"], 45).when(now()), "runs out in 45 days (2027-02-07)");
        assert_eq!(cert("a", &["x.org"], 0).when(now()), "runs out in 60 minutes (2026-12-24 13:00 UTC)");
        assert_eq!(cert("a", &["x.org"], -3).when(now()), "expired 2 days ago (2026-12-21)");
    }

    fn parse(text: &str) -> Vec<Directive> {
        nginx_parse(text, &mut Budget::new(MAX_KEPT))
    }

    /// The sites of an Apache configuration, and whether something was left out.
    fn apache(files: &[(&str, &str)]) -> (Vec<Site>, bool) {
        let files: BTreeMap<String, Vec<String>> = files.iter().map(|(name, text)| (name.to_string(), vec![text.to_string()])).collect();
        let mut budget = Budget::new(MAX_KEPT);
        let lines = apache_lines("/etc/apache2/apache2.conf", &files, "/etc/apache2", 0, &mut budget);
        let sites = apache_sites(&lines, "/etc/apache2", &mut budget);
        (sites, budget.cut)
    }

    #[test]
    fn test_nginx_sites() {
        let main = "user www-data; # who\nevents { worker_connections 768; }\nhttp {\n  log_format main '$remote_addr; \"$request\"';\n  \
                    include /etc/nginx/mime.types;\n  include sites-enabled/*;\n}\nstream {\n  server { listen 853 ssl; proxy_pass 127.0.0.1:53; \
                    ssl_certificate /etc/ssl/dns.pem; }\n}\n";
        let sites = "server {\n  listen 80 default_server;\n  server_name example.com;\n  return 301 https://$host$request_uri;\n}\n\
                     server {\n  listen 443 ssl http2;\n  listen [::]:443 ssl;\n  listen 443 quic reuseport;\n  server_name www.example.com \
                     example.com ~^x\\d+\\.example\\.com$ *.example.com;\n  ssl_certificate \"/etc/letsencrypt/live/example.com/fullchain.pem\"; \
                     # managed by Certbot\n  location / { content_by_lua_block { local s = '{' .. \"don't\" ngx.say(s) } }\n  \
                     location ~ \\.php$ { fastcgi_pass unix:/run/php.sock; }\n}\n\
                     server { listen 8443 ssl; server_name _; ssl_certificate ssl/other.pem; }\n\
                     server { listen 9000 ssl; server_name v.example.com; ssl_certificate /etc/ssl/$ssl_server_name.pem; }\n\
                     server { listen 7000; server_name plain.example.com; ssl_certificate /etc/ssl/unused.pem; }\n";
        let base = "/etc/nginx";
        let mut wanted = Vec::new();
        nginx_includes(&parse(main), base, &mut wanted);
        assert_eq!(wanted, ["/etc/nginx/mime.types", "/etc/nginx/sites-enabled/*"]);

        let files = BTreeMap::from([("/etc/nginx/sites-enabled/*".to_string(), parse(sites))]);
        let tree = nginx_expand(&parse(main), &files, base, 0, &mut Budget::new(MAX_KEPT));
        let mut budget = Budget::new(MAX_KEPT);
        let found = nginx_sites(&tree, base, &mut budget);
        assert_eq!(
            found,
            vec![
                site(&["www.example.com", "example.com", "*.example.com"], 443, "/etc/letsencrypt/live/example.com/fullchain.pem"),
                site(&[], 8443, "/etc/nginx/ssl/other.pem"),
                // a site all the same, whatever its certificate is
                Site { certs: Vec::new(), ..site(&["v.example.com"], 9000, "") },
                site(&[], 853, "/etc/ssl/dns.pem"),
            ]
        );
        assert_eq!(found[0].names, ["www.example.com", "example.com", "sq+check.example.com"]);
        let config = Config::new(found, false, &[&budget]);
        assert_eq!(config.unread, ["only the running program knows which file \"/etc/ssl/$ssl_server_name.pem\" is"]);
        assert_eq!(config.ports(), Some(vec![443, 8443, 9000, 853]));
        assert_eq!(Config { shared: true, ..config }.ports(), None);

        // a certificate for the whole http block, and the old way to switch TLS on
        let shared = parse("http { ssl_certificate a.pem; server { listen 10.0.0.5:443; ssl on; server_name .shop.example.com; } }");
        let there = Site { addresses: vec!["10.0.0.5".parse().unwrap()], ..site(&["shop.example.com"], 443, "/etc/nginx/a.pem") };
        assert_eq!(nginx_sites(&shared, base, &mut Budget::new(MAX_KEPT)), vec![there]);
        // what a proxy passes on to is no site, and a `location` has nothing to say about TLS
        let other = "http { upstream api { server 10.0.0.1:443; } server { location / { include proxy.conf; } listen 80; } }";
        assert_eq!(nginx_sites(&parse(other), base, &mut Budget::new(MAX_KEPT)), Vec::new());
        let mut wanted = Vec::new();
        nginx_includes(&parse(other), base, &mut wanted);
        assert!(wanted.is_empty());

        // files that include each other end, a file that stops inside a block is read as far as it goes, and a pile of
        // braces is no reason to crash
        let many = "include x; ".repeat(50) + "server { listen 1 ssl;";
        let loops = BTreeMap::from([("/etc/nginx/x".to_string(), parse(&many))]);
        let mut budget = Budget::new(500_000);
        assert!(nginx_expand(&parse("include x;"), &loops, base, 0, &mut budget).len() < 5_000);
        assert!(budget.cut && budget.left == 0);
        assert_eq!(nginx_sites(&parse(&"http { ".repeat(200_000)), base, &mut Budget::new(MAX_KEPT)), Vec::new());

        assert_eq!(listen_port("[::1]"), Some(80));
        assert_eq!(listen_port("unix:/run/nginx.sock"), None);
        let ips = |list: &str| listen_ips(list.split_whitespace()).iter().map(IpAddr::to_string).collect::<Vec<_>>();
        assert_eq!(ips("10.0.0.5:443 [2001:db8::5]:443 10.0.0.5:8443"), ["10.0.0.5", "2001:db8::5"]);
        for everywhere in ["443", "10.0.0.5:443 443", "[::]:443", "*:443 10.0.0.5:443", "0.0.0.0:443", "_default_:443"] {
            assert!(ips(everywhere).is_empty(), "{}", everywhere);
        }
    }

    #[test]
    fn test_where_a_program_has_its_configuration() {
        let first = |cmdline: &str| nginx_places(cmdline).swap_remove(0);
        assert_eq!(first("nginx: master process /usr/sbin/nginx -g daemon on; master_process on;"), "/etc/nginx/nginx.conf");
        assert_eq!(nginx_places("nginx: master process nginx -c /srv/nginx.conf"), ["/srv/nginx.conf"]);
        assert_eq!(
            first("nginx: master process /opt/gitlab/embedded/sbin/nginx -p /var/opt/gitlab/nginx"),
            "/var/opt/gitlab/nginx/conf/nginx.conf"
        );
        assert_eq!(first("nginx: master process nginx -p /srv/web -c conf/shop.conf"), "/srv/web/conf/shop.conf");
        let openresty = "/usr/local/openresty/nginx/conf/nginx.conf";
        assert_eq!(first("nginx: master process /usr/local/openresty/nginx/sbin/nginx -g daemon on;"), openresty);
        assert_eq!(first("nginx: master process /usr/bin/openresty -g daemon off;"), openresty);
        assert_eq!(Kind::from_comm("openresty", ""), Some(Kind::Nginx));

        assert_eq!(apache_places("/usr/sbin/apache2 -k start")[0], "/etc/apache2/apache2.conf");
        assert_eq!(apache_places("/usr/sbin/apache2 -d /etc/apache2-shop -k start")[0], "/etc/apache2-shop/apache2.conf");
        assert_eq!(apache_places("httpd -f conf/shop.conf -d /srv/httpd"), ["/srv/httpd/conf/shop.conf"]);
        assert_eq!(haproxy_files("haproxy -W -db")[0], "/etc/haproxy/haproxy.cfg");
        assert_eq!(
            haproxy_files("/usr/sbin/haproxy -Ws -f /srv/a.cfg -f more/ -C /srv/lb -p /run/haproxy.pid"),
            ["/srv/a.cfg/*.cfg", "/srv/a.cfg", "/srv/lb/more/*.cfg", "/srv/lb/more"]
        );
        // a configuration sq did not find: the ports are asked all the same, and nothing is called unused for good
        assert_eq!(Config::missing(&["/etc/x.conf".into()], true), Config { cut: true, ..Config::default() });
    }

    #[test]
    fn test_apache_sites() {
        let main =
            "ServerRoot \"/etc/apache2\"\nDefine CERTS /etc/ssl/site\nIncludeOptional sites-enabled/*.conf\nInclude /etc/apache2/extra/\n";
        assert_eq!(
            apache_includes(main, "/etc/apache2"),
            ["/etc/apache2/sites-enabled/*.conf/*", "/etc/apache2/sites-enabled/*.conf", "/etc/apache2/extra/*", "/etc/apache2/extra"]
        );
        let sites = "<VirtualHost *:80>\n  ServerName example.com\n</VirtualHost>\n<IfModule mod_ssl.c>\n<VirtualHost _default_:443 [::]:443>\n  \
                     ServerName https://example.com:443\n  ServerAlias www.example.com \\\n    *.example.com\n  SSLEngine on\n  \
                     SSLCertificateFile ${CERTS}/fullchain.pem\n  #SSLCertificateFile /old.pem\n</VirtualHost>\n</IfModule>\n";
        let files = [("/etc/apache2/apache2.conf", main), ("/etc/apache2/sites-enabled/*.conf", sites)];
        let expected = site(&["example.com", "www.example.com", "*.example.com"], 443, "/etc/ssl/site/fullchain.pem");
        assert_eq!(apache(&files), (vec![expected], false));

        // the same name for every site, in a file of its own each
        let site = |d: &str| {
            format!(
                "Define DOMAIN {}\n<VirtualHost *:443>\n  ServerName ${{domain}}\n  SSLCertificateFile /etc/ssl/${{DOMAIN}}/${{DOMAIN}}.crt\n\
                 </VirtualHost>\nUnDefine DOMAIN\n",
                d
            )
        };
        let all = ["a.example.com", "b.example.com"].map(site).concat()
            + "<VirtualHost *:443>\nSSLCertificateFile /x/${DOMAIN}.crt\n</VirtualHost>\n";
        let (sites, _) = apache(&[("/etc/apache2/apache2.conf", &all)]);
        let certs: Vec<&str> = sites.iter().flat_map(|s| s.certs.iter().map(String::as_str)).collect();
        // the third one uses a name that is not defined any more
        assert_eq!(certs, ["/etc/ssl/a.example.com/a.example.com.crt", "/etc/ssl/b.example.com/b.example.com.crt"]);
        assert_eq!((sites.len(), sites[1].names.as_slice()), (3, ["b.example.com".to_string()].as_slice()));

        // the sites of a macro: how it is used is not looked at, but that there are such sites is known
        let text = "<Macro VHost $domain>\n<VirtualHost *:443>\n ServerName $domain\n SSLCertificateFile /etc/letsencrypt/live/$domain/fullchain.pem\n\
                    </VirtualHost>\n</Macro>\nUse VHost a.example.com\n";
        let files = BTreeMap::from([("/a".to_string(), vec![text.to_string()])]);
        let mut budget = Budget::new(MAX_KEPT);
        let sites = apache_sites(&apache_lines("/a", &files, "/", 0, &mut budget), "/", &mut budget);
        assert_eq!((sites.len(), sites[0].ports.as_slice(), sites[0].certs.len(), budget.open.len()), (1, [443].as_slice(), 0, 1));
    }

    /// The configuration of a container is somebody else's text: a few lines must not take all the memory.
    #[test]
    fn test_configurations_that_grow_without_end() {
        let text = |s: &(Vec<Site>, bool)| s.0.iter().flat_map(|x| x.certs.iter().chain(&x.names)).map(String::len).sum::<usize>();
        let site = "SSLCertificateFile /a/${d}\n<VirtualHost *:443>\n</VirtualHost>\n";
        // every line doubles the one before
        let doubled = "Define d 0123456789\n".to_string() + &"Define d ${d}${d}\n".repeat(60) + site;
        let sites = apache(&[("/etc/apache2/apache2.conf", &doubled)]);
        assert!(sites.1 && text(&sites) < 2 * MAX_WORD, "{} bytes", text(&sites));
        let itself = "Define d https://${d}:443/${d}\n".repeat(100_000) + site;
        assert!(apache(&[("/etc/apache2/apache2.conf", &itself)]).1);
        // one long line, included again and again
        let long = format!("ServerAlias {}", "a.b ".repeat(65_000));
        let main = "Include x\n".repeat(26_000);
        assert!(apache(&[("/etc/apache2/apache2.conf", &main), ("/etc/apache2/x", &long)]).1);
        // many words that each become long
        let words = format!("Define a {}\nServerAlias {}\n", "x".repeat(4_000), "${a} ".repeat(50_000));
        assert!(apache(&[("/etc/apache2/apache2.conf", &words)]).1);

        let nginx = |main: &str, included: &str| {
            let files = BTreeMap::from([("/e/a".to_string(), parse(included))]);
            let mut budget = Budget::new(MAX_KEPT);
            let tree = nginx_expand(&parse(main), &files, "/e", 0, &mut budget);
            (nginx_sites(&tree, "/e", &mut budget), budget.cut)
        };
        assert!(nginx(&"include a;".repeat(26_000), &format!("server_name {};", "y".repeat(262_000))).1);
        // one certificate for the whole block, taken over by every server in it
        let inherited = format!("http {{ {} {} }}", "ssl_certificate /x.pem;".repeat(3_000), "server { listen 1 ssl; }".repeat(6_000));
        assert!(nginx(&inherited, "").1);
        // directives that say nothing about TLS cost nothing
        let mut budget = Budget::new(1_000);
        assert!(nginx_parse(&"a;".repeat(1_000_000), &mut budget).is_empty() && !budget.cut);

        // every line and every certificate of a list has all of these ports
        let mut budget = Budget::new(1 << 20);
        let ports = (1..60_000).map(|p| format!(":{}", p)).collect::<Vec<_>>().join(",");
        let (sites, _) = haproxy_sites(&format!("bind {} ssl crt a\n", ports).repeat(20), &mut budget);
        assert!(budget.cut && (1..10).contains(&sites.len()));
        let mut budget = Budget::new(MAX_KEPT);
        assert!(haproxy_list(&"a\n".repeat(100_000), &[443], &mut budget).len() == MAX_SITES && budget.cut);
    }

    #[test]
    fn test_other_server_configurations() {
        let haproxy = "global\n  crt-base /etc/ssl/private\nfrontend web\n  bind *:80\n  bind :443,:8443 ssl crt /etc/haproxy/certs/ crt site.pem alpn h2 # all\n  \
                       bind [::]:9443 ssl crt-list /etc/haproxy/list.txt\n  bind ipv4@10.0.0.6:443 ssl crt \"${CERTS}/b.pem\"\n";
        let budget = &mut Budget::new(MAX_KEPT);
        let (sites, lists) = haproxy_sites(haproxy, budget);
        assert_eq!(sites.len(), 2);
        assert_eq!((sites[0].ports.as_slice(), sites[0].addresses.len()), ([443, 8443].as_slice(), 0));
        assert_eq!((sites[1].certs.len(), sites[1].addresses.as_slice()), (0, ["10.0.0.6".parse().unwrap()].as_slice()));
        assert_eq!(budget.open.iter().collect::<Vec<_>>(), ["${CERTS}/b.pem"]);
        assert_eq!(
            sites[0].certs,
            ["/etc/haproxy/certs/*", "/etc/haproxy/certs", "/etc/ssl/private/site.pem/*", "/etc/ssl/private/site.pem"]
        );
        assert_eq!(lists, [("/etc/haproxy/list.txt".to_string(), vec![9443])]);
        let list = "# comment\n/etc/ssl/a.pem [alpn h2 ssl-min-ver TLSv1.2] a.example.com !b.example.com\nc.pem\nd.pem *.d.example.com\n";
        let listed = haproxy_list(list, &[9443], budget);
        assert_eq!(listed[0], site(&["a.example.com"], 9443, "/etc/ssl/a.pem"));
        assert_eq!(listed[1].certs, ["/etc/haproxy/c.pem"]);
        assert_eq!(listed[2].names, ["sq+check.d.example.com"]);

        let main_cf = "# smtpd_tls_cert_file = /old.pem\nsmtpd_tls_cert_file=/etc/ssl/certs/ssl-cert-snakeoil.pem\nsmtpd_tls_key_file=/etc/ssl/k.key\n\
                       smtpd_tls_eccert_file = $smtpd_tls_cert_file\n";
        let mut noted = Budget::new(MAX_KEPT);
        assert_eq!(postfix_certs(main_cf, &mut noted), ["/etc/ssl/certs/ssl-cert-snakeoil.pem"]);
        // the last one counts, and with this other setting neither of them does
        let twice = format!("{}smtpd_tls_cert_file = /etc/ssl/mail.pem\n", main_cf);
        assert_eq!(postfix_certs(&twice, &mut noted), ["/etc/ssl/mail.pem"]);
        let chains = format!("{}smtpd_tls_chain_files =\n    /etc/ssl/k.pem,\n    /etc/ssl/c.pem\n", twice);
        assert_eq!(postfix_certs(&chains, &mut noted), ["/etc/ssl/k.pem", "/etc/ssl/c.pem"]);
        assert!(noted.open.is_empty());
        assert!(postfix_certs("smtpd_tls_cert_file = ${config_directory}/mail.pem\n", &mut noted).is_empty());
        assert_eq!(noted.open.len(), 1);
        // the certificates of the other names a mail server answers to stand in a table
        let maps = "tls_server_sni_maps = hash:/etc/postfix/sni, texthash:/etc/postfix/more\n  mysql:/etc/postfix/sni.cf\n";
        let (files, others) = postfix_maps(maps);
        assert_eq!((files.join(" "), others.join(" ")), ("/etc/postfix/sni /etc/postfix/more".into(), "mysql:/etc/postfix/sni.cf".into()));
        assert_eq!(plain_paths("shop.example.com /etc/ssl/shop.key, /etc/ssl/shop.pem"), ["/etc/ssl/shop.key", "/etc/ssl/shop.pem"]);
        let dovecot = "ssl = required\nssl_cert = </etc/dovecot/private/dovecot.pem\n#ssl_cert = </x.pem\nssl_key = </etc/dovecot/private/dovecot.key\n\
                       local_name a.example.com {\n  ssl_cert = </etc/a.pem\n}\nssl_server_cert_file = /etc/b.pem\n";
        assert_eq!(dovecot_certs(dovecot), ["/etc/dovecot/private/dovecot.pem", "/etc/a.pem", "/etc/b.pem"]);

        assert_eq!(
            traefik_storage("traefik --certificatesresolvers.le.acme.storage=/letsencrypt/acme.json --log"),
            ["/letsencrypt/acme.json"]
        );
        assert_eq!(traefik_storage("      storage: acme.json\n"), ["/acme.json"]);
        assert_eq!(traefik_storage("  storage = \"/data/le.json\"\n  storageKind = 1"), ["/data/le.json"]);
        assert!(acme_certs("\"certificate\": \"bm90aGluZw==\"\n\"certificate\": \"%\"").is_empty());
        assert_eq!(acme_certs(&format!("\"certificate\": \"{}\"\n", BASE64.encode(SIGNED)))[0].label(), "example.com");
    }

    #[test]
    fn test_which_ports_are_asked() {
        // sshd and databases count a question they don't understand, a tunnel hands it to another machine
        for (process, port) in [("sshd", 443), ("postgres", 5432), ("mysqld", 8443), ("ssh", 8443), ("systemd-resolve", 5355)] {
            assert_eq!(how_to_ask(process, port, port, false, None), None, "{}", process);
        }
        assert_eq!(how_to_ask("node", 3000, 3000, false, None), Some(""));
        assert_eq!(how_to_ask("node", 3000, 3000, true, None), None);
        assert_eq!(how_to_ask("node", 8443, 8443, true, None), Some(""));
        assert_eq!(how_to_ask("node", 80, 80, false, None), None);
        // without root nobody knows what listens there
        assert_eq!(how_to_ask("", 3000, 3000, false, None), None);
        assert_eq!(how_to_ask("", 443, 443, false, None), Some(""));
        // the database of a container, whatever port it is published on
        assert_eq!(how_to_ask("container", 15432, 5432, false, None), None);
        assert_eq!(how_to_ask("container", 443, 8080, false, None), Some(""));
        // the configuration says which ports speak TLS: no garbage in the access log of the others
        assert_eq!(how_to_ask("nginx", 8081, 8081, false, Some(&[443, 9000])), None);
        assert_eq!(how_to_ask("nginx", 9000, 9000, false, Some(&[443, 9000])), Some(""));
        // mail, but not Debian's mail server for this machine only
        assert_eq!(how_to_ask("master", 25, 25, false, None), Some("smtp"));
        assert_eq!(how_to_ask("exim4", 25, 25, true, None), None);

        assert_eq!(local_address("0.0.0.0", 443).as_deref(), Some("127.0.0.1:443"));
        assert_eq!(local_address("::", 443).as_deref(), Some("[::1]:443"));
        assert_eq!(local_address("2001:db8::1", 443).as_deref(), Some("[2001:db8::1]:443"));
        assert_eq!(local_address("fe80::1", 443), None);
    }

    fn container(name: &str, image: &str, ports: &[(&str, u16, u16)]) -> docker::Container {
        docker::Container {
            id: format!("{:0<64}", name.bytes().map(|b| format!("{:x}", b)).collect::<String>()),
            name: name.to_string(),
            image: image.to_string(),
            running: true,
            ports: ports
                .iter()
                .map(|(ip, host, inner)| docker::PortBinding {
                    host_ip: ip.to_string(),
                    host_port: *host,
                    container_port: *inner,
                    proto: "tcp".into(),
                })
                .collect(),
            ..Default::default()
        }
    }

    #[test]
    fn test_ports_of_programs_and_containers() {
        let ss = "tcp LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:((\"nginx\",pid=469,fd=5))\n\
                  tcp LISTEN 0 511 [::]:443 [::]:* users:((\"nginx\",pid=469,fd=6))\n\
                  tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:((\"nginx\",pid=469,fd=7))\n\
                  tcp LISTEN 0 4096 0.0.0.0:8443 0.0.0.0:* users:((\"docker-proxy\",pid=900,fd=4))\n\
                  tcp LISTEN 0 4096 0.0.0.0:9191 0.0.0.0:* users:((\"docker-proxy\",pid=901,fd=4))\n\
                  tcp LISTEN 0 128 127.0.0.1:6010 0.0.0.0:* users:((\"sshd-session\",pid=2,fd=9))\n\
                  tcp LISTEN 0 100 10.0.0.5:993 0.0.0.0:* users:((\"dovecot\",pid=77,fd=9))\n\
                  udp UNCONN 0 0 0.0.0.0:443 0.0.0.0:* users:((\"nginx\",pid=469,fd=8))\n";
        let listeners = firewall::parse_ss(ss);
        let containers =
            [container("web", "caddy:2", &[("0.0.0.0", 8443, 443)]), container("db-tunnel", "alpine", &[("0.0.0.0", 9191, 443)])];
        let none: Vec<String> = listeners.iter().map(|_| String::new()).collect();
        let programs = [program(Kind::Nginx, 469, "", ""), program(Kind::Caddy, 1200, "web", "")];
        let configs = [config(vec![site(&["example.com"], 443, "/x.pem")]), Config::default()];
        let ports = tls_ports(&sockets(&listeners, &none, &containers), &programs, &configs);
        let list: Vec<(u16, &str, &str, bool, bool)> =
            ports.iter().map(|p| (p.port, p.program.as_str(), p.address.as_str(), p.container, p.internal)).collect();
        assert_eq!(
            list,
            [
                (443, "nginx", "127.0.0.1:443", false, false),
                (993, "dovecot", "10.0.0.5:993", false, true),
                (8443, "web", "127.0.0.1:8443", true, false),
            ]
        );
        assert_eq!(ports[2].kind, Some(Kind::Caddy));
        assert_eq!(ports[2].inner, 443);
        assert_eq!(ports[0].others, ["[::1]:443"]);

        // a second nginx has ports the configuration of the first one doesn't name
        let more = firewall::parse_ss(&format!("{}tcp LISTEN 0 511 0.0.0.0:9443 0.0.0.0:* users:((\"nginx\",pid=812,fd=5))\n", ss));
        let none: Vec<String> = more.iter().map(|_| String::new()).collect();
        let shared = [Config { shared: true, ..configs[0].clone() }, Config::default()];
        let asked = |configs: &[Config]| tls_ports(&sockets(&more, &none, &[]), &programs, configs).iter().any(|p| p.port == 9443);
        assert!(!asked(&configs) && asked(&shared));

        // without root the configuration still tells whose port it is
        let unnamed = firewall::parse_ss("tcp LISTEN 0 511 0.0.0.0:443 0.0.0.0:*\n");
        let ports = tls_ports(&sockets(&unnamed, &[String::new()], &[]), &programs, &configs);
        assert_eq!(ports[0].kind, Some(Kind::Nginx));
    }

    #[test]
    fn test_questions_for_a_port() {
        let nginx = program(Kind::Nginx, 1, "", "");
        let live = |name: &str| format!("{}/{}/fullchain.pem", LIVE_DIR, name);
        let s = CertsState {
            disk: vec![
                lineage("a.example.com", cert("a", &["a.example.com"], 50), &["nginx"]),
                lineage("b.org", cert("b", &["b.org"], 50), &["nginx"]),
            ],
            own: vec!["10.0.0.5".parse().unwrap()],
            ..state()
        };
        let ask =
            |port: &Port, program: Option<(&Program, &Config)>, s: &CertsState| questions_for(port, program, s, &mut MAX_LOOKS.clone());
        let short = |(list, more): (Vec<Question>, usize)| -> Vec<(String, String, bool)> {
            assert_eq!(more, 0);
            list.into_iter().map(|q| (q.name, q.expected.join(" "), q.promised)).collect()
        };
        let q = |name: &str, expected: &str, promised: bool| (name.to_string(), expected.to_string(), promised);
        let sites = config(vec![
            site(&["a.example.com"], 443, &live("a.example.com")),
            site(&["www.a.example.com"], 443, &live("a.example.com")),
            site(&[], 443, &live("b.org")),
            site(&["other.org"], 9443, "/etc/ssl/other.pem"),
        ]);
        // one name per certificate, and the names of a certificate where the configuration has none
        let p = port(443, "nginx", Some(Kind::Nginx));
        assert_eq!(short(ask(&p, Some((&nginx, &sites)), &s)), [q("a.example.com", "a", true), q("b.org", "b", false)]);
        // the file could not be read: still worth a question
        let other = port(9443, "nginx", Some(Kind::Nginx));
        assert_eq!(short(ask(&other, Some((&nginx, &sites)), &s)), [q("other.org", "", true)]);
        assert_eq!(short(ask(&port(3000, "node", None), None, &s)), [q("", "", false)]);

        // one name in two sites: either certificate is right. A site with an address of its own is asked there
        let at = |ip: &str, site: Site| Site { addresses: vec![ip.parse().unwrap()], ..site };
        let two = config(vec![
            at("10.0.0.5", site(&["a.example.com"], 443, &live("a.example.com"))),
            at("10.0.0.9", site(&["a.example.com"], 443, &live("b.org"))),
        ]);
        let (list, _) = ask(&Port { others: vec!["10.0.0.5:443".into()], ..p.clone() }, Some((&nginx, &two)), &s);
        assert_eq!((list[0].expected.join(" "), list[0].promised, list[0].port.address.as_str()), ("a b".into(), true, "10.0.0.5:443"));
        assert_eq!(list[0].port.others, ["127.0.0.1:443"]);
        // an address this server does not have now: whatever its port shows elsewhere is no mistake
        let away = config(vec![at("10.0.0.9", site(&["a.example.com"], 443, &live("a.example.com")))]);
        assert_eq!(short(ask(&p, Some((&nginx, &away)), &s)), [q("a.example.com", "a", false)]);
        // `listen 127.0.0.1:443` of another site: there nginx knows only that one, so the others are asked elsewhere
        let local =
            config(vec![at("127.0.0.1", site(&["b.org"], 443, &live("b.org"))), site(&["a.example.com"], 443, &live("a.example.com"))]);
        let asked = |s: &CertsState, p: &Port| {
            let (list, _) = ask(p, Some((&nginx, &local)), s);
            let mut list: Vec<(String, String, bool)> = list.into_iter().map(|q| (q.name, q.port.address, q.promised)).collect();
            list.sort();
            list
        };
        assert_eq!(asked(&s, &p), [q("a.example.com", "10.0.0.5:443", true), q("b.org", "127.0.0.1:443", true)]);
        // without another address nothing is promised, and in a container these addresses mean something else
        let alone = CertsState { own: vec!["2001:db8::1".parse().unwrap()], disk: s.disk.clone(), ..state() };
        assert_eq!(asked(&alone, &p), [q("a.example.com", "127.0.0.1:443", false), q("b.org", "127.0.0.1:443", true)]);
        let inside = Port { container: true, ..p.clone() };
        assert_eq!(asked(&s, &inside), [q("a.example.com", "127.0.0.1:443", true), q("b.org", "127.0.0.1:443", false)]);

        // a mail server shows one certificate to everybody, or picks one of them by name
        let postfix = program(Kind::Postfix, 1, "", "");
        let mail = config(mail_site(vec!["/a.pem".into(), "/b.pem".into()], &[25]));
        let file =
            |path: &str, cert: Cert| DiskCert { paths: vec![path.into()], used_by: vec!["postfix".into()], cert, ..DiskCert::default() };
        let mut s = CertsState { disk: vec![file("/a.pem", cert("a", &["mail.a.org"], 50))], ..state() };
        let smtp = Port { starttls: "smtp", ..port(25, "postfix", Some(Kind::Postfix)) };
        assert_eq!(short(ask(&smtp, Some((&postfix, &mail)), &s)), [q("", "a", false)]);
        s.disk.push(file("/b.pem", cert("b", &["mail.b.org"], 40)));
        assert_eq!(
            short(ask(&smtp, Some((&postfix, &mail)), &s)),
            [q("", "a b", false), q("mail.a.org", "a", false), q("mail.b.org", "b", false)]
        );

        // Caddy keeps the certificates of removed sites until some time after their end
        let caddy = program(Kind::Caddy, 1, "web", "");
        let stored = |c: Cert| DiskCert {
            place: Place::Storage(Kind::Caddy),
            container: "web".into(),
            used_by: vec!["caddy in container web".into()],
            cert: c,
            ..DiskCert::default()
        };
        let disk = vec![
            stored(cert("new", &["new.org"], 60)),
            stored(cert("old", &["old.org"], -5)),
            stored(cert("gone", &["gone.org"], -40)),
            stored(cert("w", &["*.w.org"], 9)),
        ];
        let p = Port { container: true, ..port(443, "web", Some(Kind::Caddy)) };
        let asked = short(ask(&p, Some((&caddy, &Config::default())), &CertsState { disk, ..state() }));
        assert_eq!(asked, [q("sq+check.w.org", "w", false), q("old.org", "old", false), q("new.org", "new", false)]);
    }

    /// Few lines of a configuration can name the same folder with many certificates again and again.
    #[test]
    fn test_questions_without_end() {
        let haproxy = program(Kind::Haproxy, 1, "lb", "");
        let name = |i: usize| format!("c{}.example.com", i);
        let disk = (0..2_000).map(|i| DiskCert {
            paths: vec![format!("/certs/{}.pem", i)],
            container: "lb".into(),
            used_by: vec!["haproxy in container lb".into()],
            cert: cert(&format!("id{}", i), &[&name(i)], if i == 1_234 { 3 } else { 60 }),
            ..DiskCert::default()
        });
        let s = CertsState { disk: disk.collect(), ..state() };
        let p = Port { container: true, ..port(443, "lb", Some(Kind::Haproxy)) };
        // a folder: one question for each certificate, the ones that are due first, and only so many are kept
        let folder = |more: String| Site { certs: vec!["/certs/*".into(), "/certs".into(), more], ..site(&[], 443, "") };
        let (list, more) = questions_for(&p, Some((&haproxy, &config(vec![folder(String::new())]))), &s, &mut MAX_LOOKS.clone());
        assert_eq!((list.len(), more), (MAX_ASKS, 2_000 - MAX_ASKS));
        assert_eq!((list[0].name.as_str(), list[0].promised), ("c1234.example.com", true));
        // thousands of lines with this folder: there is an end to it, and that is said
        let lines = config((0..5_000).map(|i| folder(format!("/other/{}.pem", i))).collect());
        let start = Instant::now();
        let mut looks = MAX_LOOKS;
        let (list, more) = questions_for(&p, Some((&haproxy, &lines)), &s, &mut looks);
        assert!(list.len() == MAX_ASKS && more > 2_000 && looks == 0 && start.elapsed().as_secs() < 30, "{} {:?}", more, start.elapsed());
        // a name picks its own certificate out of the folder
        let named = config(vec![Site { names: vec![name(7)], ..folder(String::new()) }]);
        let (list, _) = questions_for(&p, Some((&haproxy, &named)), &s, &mut MAX_LOOKS.clone());
        assert_eq!((list.len(), list[0].expected.as_slice()), (1, ["id7".to_string()].as_slice()));
    }

    /// Anybody who runs a program called `traefik` decides what is in its storage: hundreds of certificates with two
    /// thousand names each fit into it.
    #[test]
    fn test_certificates_with_many_names() {
        let names = |from: usize| (from..from + MAX_NAMES).map(|i| format!("n{}.example.com", i)).collect::<Vec<String>>();
        let stored = |i: usize, names: &[String], days: i64| DiskCert {
            paths: vec![format!("/data/{}.json", i)],
            place: Place::Storage(Kind::Traefik),
            used_by: vec!["traefik".into()],
            cert: Cert { names: names.to_vec(), ..cert(&format!("id{}", i), &["x"], days) },
            ..DiskCert::default()
        };
        // half of them run out soon, and share no name with the others
        let (due, fine) = (names(0), names(MAX_NAMES));
        let mut disk: Vec<DiskCert> = (0..100).map(|i| if i % 2 == 0 { stored(i, &due, 5) } else { stored(i, &fine, 60) }).collect();
        // … but for one name, in the last of them
        disk[99].cert.names[MAX_NAMES - 1].clone_from(&due[7]);
        let old = Cert { not_before: 0, ..stored(100, &due, 5).cert };
        let expected: Vec<String> = disk.iter().map(|d| d.cert.id.clone()).collect();
        let smtp = Port { starttls: "smtp", ..port(25, "traefik", Some(Kind::Traefik)) };
        let answer = Answer { port: smtp, name: String::new(), expected, promised: false, reply: Reply::Served(old) };
        let start = Instant::now();
        let f = review(&CertsState { disk: disk.clone(), ..state() });
        assert!(f.iter().any(|f| f.details.iter().any(|d| d.contains("a newer one for the same name is in /data/99.json"))), "{:?}", f);
        // a port that shows an old version of one of them
        let f = review(&CertsState { disk, answers: vec![answer; 5], ..state() });
        assert_eq!(levels(&f), [(Level::Fail, "not-reloaded:25")]);
        assert!(start.elapsed().as_secs() < 60, "{:?}", start.elapsed());
    }

    #[test]
    fn test_parse_reply() {
        let answer = format!(
            "CONNECTED(00000003)\n---\nCertificate chain\n 0 s:CN=example.com\n---\nServer certificate\n{}\nsubject=CN=example.com\n",
            SIGNED
        );
        assert!(matches!(parse_reply(&answer), Reply::Served(c) if c.label() == "example.com"));
        // OpenSSL 3 and 1.1.1
        let refused = "4077BB2EB57F0000:error:0A000458:SSL routines:ssl3_read_bytes:tlsv1 unrecognized name:../ssl/record/rec_layer_s3.c:918:\
                       SSL alert number 112\nCONNECTED(00000003)\n---\nno peer certificate available\n";
        assert_eq!(parse_reply(refused), Reply::Refused);
        let refused = "140163:error:14094438:SSL routines:ssl3_read_bytes:tlsv1 alert internal error:../ssl/record/rec_layer_s3.c:1543:SSL alert number 80\n";
        assert_eq!(parse_reply(refused), Reply::Refused);
        let http = "401769F8B37F0000:error:0A00010B:SSL routines:tls_validate_record_header:wrong version number:../ssl/record/methods/tlsany_meth.c:77:\n";
        assert_eq!(parse_reply(http), Reply::Plain);
        assert_eq!(parse_reply("connect:errno=111\n"), Reply::Nothing);
        assert_eq!(parse_reply(""), Reply::Nothing);
    }

    /// certbot 4.0 with one certificate that is due and one that is not, then a run without a failure.
    const RENEW_LOG: &str = "\
2026-12-24 01:53:54,637:DEBUG:certbot._internal.main:certbot version: 4.0.0
2026-12-24 01:53:54,637:DEBUG:certbot._internal.main:Arguments: ['-q', '--no-random-sleep-on-renew']
2026-12-24 01:53:54,640:DEBUG:certbot._internal.display.obj:Notifying user: Processing /etc/letsencrypt/renewal/due.example.com.conf
2026-12-24 01:53:54,645:ERROR:certbot._internal.renewal:Failed to renew certificate due.example.com with error: Some challenges have failed.
2026-12-24 01:53:54,646:DEBUG:certbot._internal.display.obj:Notifying user: Processing /etc/letsencrypt/renewal/fine.example.com.conf
2026-12-24 01:53:54,648:ERROR:certbot._internal.renewal:  /etc/letsencrypt/live/due.example.com/fullchain.pem (failure)
2026-12-24 01:53:54,649:DEBUG:certbot.display.util:Notifying user:   /etc/letsencrypt/renewal/broken.example.com.conf (parsefail)
";

    #[test]
    fn test_parse_renew_log() {
        let runs = parse_renew_log(RENEW_LOG);
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].time, "2026-12-24 01:53");
        assert_eq!(
            runs[0].failed,
            [
                failure("due.example.com", "Some challenges have failed."),
                failure("broken.example.com", "certbot can't read /etc/letsencrypt/renewal/broken.example.com.conf"),
            ]
        );
        assert_eq!(runs[0].looked_at, ["due.example.com", "fine.example.com"]);
        // a test that works and a list of the certificates say nothing about the renewal; a later run that works does
        let more = "2026-12-24 09:00:00,000:DEBUG:certbot._internal.main:certbot version: 4.0.0\n\
                    2026-12-24 09:00:00,000:DEBUG:certbot._internal.main:Arguments: ['--dry-run']\n\
                    2026-12-24 09:00:00,000:DEBUG:x:Notifying user: Processing /etc/letsencrypt/renewal/due.example.com.conf\n\
                    2026-12-24 09:05:00,000:DEBUG:certbot._internal.main:certbot version: 4.0.0\n\
                    2026-12-24 09:05:00,000:DEBUG:certbot._internal.main:Arguments: []\n";
        assert_eq!(parse_renew_log(&format!("{}{}", RENEW_LOG, more)).last().unwrap().time, "2026-12-24 01:53");
        let later = "2026-12-24 13:10:00,000:DEBUG:certbot._internal.main:certbot version: 4.0.0\n\
                     2026-12-24 13:10:01,000:DEBUG:x:Notifying user: Processing /etc/letsencrypt/renewal/due.example.com.conf\n";
        let runs = parse_renew_log(&format!("{}{}", RENEW_LOG, later));
        assert!(runs.last().unwrap().failed.is_empty());
        // that run looked at one certificate only: the other one is still broken
        let last = last_results(runs).unwrap();
        assert_eq!((last.time.as_str(), last.failed.len()), ("2026-12-24 13:10", 1));
        assert_eq!((last.failed[0].name.as_str(), last.failed[0].time.as_str()), ("broken.example.com", "2026-12-24 01:53"));
        assert!(parse_renew_log("").is_empty() && last_results(Vec::new()).is_none());
    }

    fn failure(name: &str, why: &str) -> Failure {
        Failure { name: name.into(), why: why.into(), time: "2026-12-24 01:53".into() }
    }

    #[test]
    fn test_parse_renewal() {
        let out = format!(
            "lineage\tdue.example.com\twebroot\nlineage\thand.example.com\tmanual\n{}",
            RENEW_LOG.lines().map(|l| format!("log\t{}\n", l)).collect::<String>()
        );
        let mut r = parse_renewal(&out);
        assert_eq!(r.lineages, [("due.example.com".to_string(), false), ("hand.example.com".to_string(), true)]);
        // certbot has no configuration for the other one any more
        assert_eq!(r.last.as_ref().unwrap().failed, [failure("due.example.com", "Some challenges have failed.")]);
        assert_eq!(r.days, [sys::parse_date_days("2026-12-24").unwrap()]);

        let show = "Id=certbot.timer\nLoadState=loaded\nActiveState=active\n\nId=snap.certbot.renew.timer\nLoadState=not-found\nActiveState=inactive\n\n\
                    Result=exit-code\nId=certbot.service\nLoadState=loaded\nActiveState=failed\n";
        read_units(&mut r, show);
        assert_eq!(r.jobs, ["certbot.timer"]);
        assert_eq!((r.timer_off.clone(), r.service_failed.clone()), (None, Some(("certbot.service".into(), "exit-code".into()))));
        read_units(&mut r, "Id=certbot.timer\nLoadState=loaded\nActiveState=inactive\n");
        assert_eq!(r.timer_off.as_deref(), Some("certbot.timer"));

        assert!(is_renewer(&container("web", "lscr.io/linuxserver/swag:latest", &[])));
        assert!(is_renewer(&container("nginx-proxy-acme", "nginxproxy/acme-companion", &[])));
        assert!(!is_renewer(&container("swagger", "swaggerapi/swagger-ui", &[])));

        // every day until yesterday, every week, twice by hand, every day until the timer was switched off last week
        assert!(is_regular(&[93, 94, 95, 96, 97, 98, 99], 100));
        assert!(is_regular(&[80, 87, 94], 100));
        assert!(!is_regular(&[60, 99], 100));
        assert!(!is_regular(&[86, 87, 88, 89, 90, 91, 92, 93], 100));
        assert!(!is_regular(&[], 100));
    }

    fn renewing(name: &str) -> Renewal {
        Renewal {
            lineages: vec![(name.to_string(), false)],
            jobs: vec!["certbot.timer".into()],
            last: Some(RenewRun { time: "2026-12-24 01:53".into(), ..RenewRun::default() }),
            ..Renewal::default()
        }
    }

    #[test]
    fn test_review_of_a_healthy_server() {
        let good = cert("a", &["example.com", "www.example.com"], 45);
        let s = CertsState {
            disk: vec![lineage("example.com", good.clone(), &["nginx"])],
            answers: vec![served(port(443, "nginx", Some(Kind::Nginx)), "example.com", &["a"], good)],
            renewal: renewing("example.com"),
            ..state()
        };
        let f = review(&s);
        assert!(f.iter().all(|f| f.level == Level::Ok), "{:?}", f);
        assert!(f.iter().any(|f| f.message.contains("runs out in 45 days (2027-02-07), example.com")));
        assert!(f.iter().any(|f| f.message == "port 443 (nginx) serves the certificate that is on disk"));
        assert!(f.iter().any(|f| f.message.contains("certbot.timer")));

        // nothing at all: one line
        let f = review(&state());
        assert_eq!((f.len(), f[0].level), (1, Level::Info));

        // the port also shows a certificate sq does not find on disk (no root): nothing is said about this port
        let mut s = s;
        let other = served(port(443, "nginx", Some(Kind::Nginx)), "shop.org", &[], cert("b", &["shop.org"], 30));
        s.answers.push(other);
        assert!(!review(&s).iter().any(|f| f.message.contains("the certificate that is on disk")));

        // certbot writes its log elsewhere: the last run in this one says nothing about today
        s.renewal.days = vec![now() / DAY - 200, now() / DAY - 100];
        let f = review(&s);
        assert!(!f.iter().any(|f| f.message.contains("renews by itself")));
        assert!(f.iter().any(|f| f.unchecked && f.message.starts_with("whether the renewal works: started by certbot.timer")), "{:?}", f);
        s.renewal.days = vec![now() / DAY - 31];
        assert!(review(&s).iter().any(|f| f.level == Level::Ok && f.message.contains("renews by itself")));
    }

    #[test]
    fn test_review_of_certificates_that_run_out() {
        let renewal = Renewal {
            last: Some(RenewRun {
                time: "2026-12-24 01:53".into(),
                failed: vec![failure("example.com", "Some challenges have failed.")],
                ..RenewRun::default()
            }),
            ..renewing("example.com")
        };
        let state_with = |days: i64, serve: bool| {
            let c = cert("a", &["example.com"], days);
            CertsState {
                disk: vec![lineage("example.com", c.clone(), if serve { &["nginx"] } else { &[] })],
                answers: if serve { vec![served(port(443, "nginx", Some(Kind::Nginx)), "example.com", &["a"], c)] } else { Vec::new() },
                renewal: renewal.clone(),
                ..state()
            }
        };
        // one finding per certificate, with why the renewal failed
        for (days, level) in [(15, Level::Warn), (4, Level::Fail), (-3, Level::Fail)] {
            let f = review(&state_with(days, true));
            let open: Vec<&Finding> = f.iter().filter(|f| f.is_open()).collect();
            assert_eq!(open.len(), 1, "{:?}", f);
            assert_eq!((open[0].level, open[0].key.as_str()), (level, "expires:example.com"));
            assert!(open[0].details.iter().any(|d| d.contains("Some challenges have failed.")));
            assert!(open[0].fix.as_deref().unwrap().ends_with("certbot renew --cert-name example.com"));
        }
        let f = review(&state_with(-3, true));
        assert!(f[0].message.contains("port 443 (nginx) still serves it"), "{}", f[0].message);

        // an old certificate nobody uses any more is no emergency, and deleting it is not a fix to paste
        let f = review(&state_with(-3, false));
        assert_eq!(levels(&f)[0], (Level::Warn, "expires:example.com"));
        let says = |f: &Finding, what: &str| f.details.iter().any(|d| d.contains(what));
        assert!(f[0].fix.is_none() && says(&f[0], "certbot renew --cert-name example.com"));
        assert!(says(&f[0], "certbot delete --cert-name example.com"));
        // … and no word of deleting it while something sq could not ask or read may still use it
        let silent = Answer { port: port(443, "nginx", Some(Kind::Nginx)), ..Answer::default() };
        for s in [
            CertsState { openssl: false, ..state_with(-3, false) },
            CertsState { left_out: vec![(port(9443, "app", None), 1)], ..state_with(-3, false) },
            CertsState { answers: vec![silent], ..state_with(-3, false) },
            CertsState { cut: vec!["the configuration of nginx".into()], ..state_with(-3, false) },
            CertsState { unread: vec!["not all certificates of nginx are known here: …".into()], ..state_with(-3, false) },
        ] {
            let f = review(&s);
            assert!(!says(&f[0], "certbot delete") && says(&f[0], "certbot renew --cert-name example.com"), "{:?}", f[0]);
        }

        // ordered by hand: certbot can't do it, so there is no command for it
        let mut s = state_with(4, true);
        s.renewal = Renewal { lineages: vec![("example.com".into(), true)], ..Renewal::default() };
        let f = review(&s);
        assert_eq!(levels(&f)[0], (Level::Fail, "expires:example.com"));
        assert!(f[0].fix.is_none() && !f[0].message.contains("should have renewed"), "{:?}", f[0]);
        assert!(f[0].details.iter().any(|d| d.contains("order it again the same way")));
        // the same one earlier: certbot's automatic run fails because of it
        let mut s = state_with(28, true);
        s.renewal.lineages[0].1 = true;
        let f = review(&s);
        assert_eq!(levels(&f)[0], (Level::Warn, "renewal-failed:example.com"));
        assert!(f[0].fix.is_none() && f[0].message.ends_with("order it again before 2027-01-21"), "{:?}", f[0]);
        // deleted since that run
        s.renewal.lineages[0].0 = "other.example.com".into();
        assert!(!review(&s).iter().any(Finding::is_open));

        // enough time left: the failure is the finding
        let mut s = state_with(29, true);
        let f = review(&s);
        assert_eq!(levels(&f)[0], (Level::Warn, "renewal-failed:example.com"));
        assert!(f[0].message.contains("valid until 2027-01-22"));
        // ordered again since that run, by hand: no failure any more
        s.renewal.last.as_mut().unwrap().failed[0].time = "2026-12-20 01:53".into();
        s.disk[0].cert.not_before = now() - DAY;
        s.answers[0].reply = Reply::Served(s.disk[0].cert.clone());
        assert!(review(&s).iter().all(|f| !f.is_open()));
    }

    /// Caddy with these certificates in its storage. It shows each one to whoever asks for its name, unless its site is gone.
    fn caddy(stored: &[(&str, i64)], gone: &[&str]) -> CertsState {
        let caddy = program(Kind::Caddy, 1, "", "caddy run");
        let disk: Vec<DiskCert> = stored
            .iter()
            .map(|(name, days)| DiskCert {
                paths: vec![format!("/var/lib/caddy/.local/share/caddy/certificates/acme/{}/{}.crt", name, name)],
                place: Place::Storage(Kind::Caddy),
                used_by: vec!["caddy".into()],
                cert: cert(name, &[name], *days),
                ..DiskCert::default()
            })
            .collect();
        let mut s = CertsState { disk, ports: vec![port(443, "caddy", Some(Kind::Caddy))], ..state() };
        let certs: Vec<Cert> = s.disk.iter().map(|d| d.cert.clone()).filter(|c| !gone.contains(&c.id.as_str())).collect();
        ask_ports(&mut s, &[caddy], &[Config::default()], &server(|_, name| certs.iter().find(|c| c.covers(name)).cloned()));
        assert!(s.left_out.is_empty());
        s
    }

    /// Answers questions like a server that has a certificate for some names, and refuses the others.
    fn server(cert_for: impl Fn(&Port, &str) -> Option<Cert>) -> impl Fn(&[(Port, String)], Instant) -> Vec<Option<Reply>> {
        move |questions, _| questions.iter().map(|(port, name)| Some(cert_for(port, name).map_or(Reply::Refused, Reply::Served))).collect()
    }

    #[test]
    fn test_certificates_a_program_orders_itself() {
        // still served after its end, also when it only stands for a wildcard
        for name in ["shop.example.com", "*.example.com"] {
            for (days, level) in [(10, Level::Warn), (3, Level::Fail), (-5, Level::Fail)] {
                let f = review(&caddy(&[(name, days), ("blog.example.org", 60)], &[]));
                let open: Vec<&Finding> = f.iter().filter(|f| f.is_open()).collect();
                assert_eq!((open.len(), open[0].level, open[0].message.contains(name)), (1, level, true), "{} {}: {:?}", name, days, f);
                assert!(open[0].fix.as_deref().unwrap().contains("journalctl -u caddy"));
            }
        }
        // the site is gone: Caddy was asked for it, and has nothing to show
        let f = review(&caddy(&[("shop.example.com", -5), ("blog.example.org", 60)], &["shop.example.com"]));
        assert!(f.iter().all(|f| f.level == Level::Ok), "{:?}", f);
        // so long after its end it isn't even asked for
        let s = caddy(&[("shop.example.com", -40), ("blog.example.org", 60)], &[]);
        assert_eq!(s.answers.len(), 1);
        assert!(review(&s).iter().all(|f| f.level == Level::Ok));

        // Caddy gave no answer: its date is all there is to go by
        let mut s = caddy(&[("shop.example.com", -5)], &[]);
        s.answers[0].reply = Reply::Nothing;
        let f = review(&s);
        assert_eq!(levels(&f)[0], (Level::Warn, "expires:shop.example.com"));
        assert!(f[0].message.contains("in the storage of caddy") && f.iter().any(|f| f.unchecked), "{:?}", f);

        // the certificate a server shows for a site it does not have is not one of its sites
        let mut s = caddy(&[("shop.example.com", 50)], &[]);
        let fallback = Cert { self_signed: true, ..cert("default", &["traefik.default"], 300) };
        s.answers[0].reply = Reply::Served(fallback);
        assert!(!review(&s).iter().any(|f| f.message.contains("self-signed")));
    }

    /// A state with these certificates of certbot, asked for by the real questions. `shows`: what a port answers.
    fn asked(
        lineages: &[(&Cert, &[&str])],
        ports: Vec<Port>,
        program: &Program,
        config: Config,
        shows: impl Fn(&Port, &str) -> Option<Cert>,
    ) -> CertsState {
        let disk = lineages.iter().map(|(c, used_by)| lineage(&c.id, (*c).clone(), used_by)).collect();
        let mut s = CertsState { disk, ports, ..state() };
        ask_ports(&mut s, std::slice::from_ref(program), &[config], &server(shows));
        s
    }

    fn live(name: &str) -> String {
        format!("{}/{}/fullchain.pem", LIVE_DIR, name)
    }

    #[test]
    fn test_a_certificate_in_use_is_not_called_unused() {
        let nginx = program(Kind::Nginx, 1, "", "nginx: master process nginx");
        let (a, b) = (cert("a", &["a.example.com"], 60), cert("b", &["old.example.com", "b.example.com"], 5));
        let (c, gone) = (cert("c", &["*.c.example.com"], -2), cert("gone", &["gone.example.com"], -3));
        let all: [(&Cert, &[&str]); 4] = [(&a, &[]), (&b, &[]), (&c, &[]), (&gone, &[])];
        // the first site answers everybody who asks for a name nobody knows, and `old.example.com` is one of those now
        let by_name = |_: &Port, name: &str| {
            let known = [&b, &c].into_iter().find(|x| x.covers(name) && name != "old.example.com");
            Some(known.unwrap_or(&a).clone())
        };
        let port443 = || vec![port(443, "nginx", Some(Kind::Nginx))];
        // where its configuration is, sq does not know: without a name the port shows only one of its certificates
        let mut s = asked(&all, port443(), &nginx, Config::default(), by_name);
        let f = review(&s);
        assert_eq!(
            levels(&f)[..3],
            [(Level::Fail, "expires:gone"), (Level::Fail, "expires:c"), (Level::Fail, "expires:b")].map(|(l, k)| match k {
                "expires:gone" => (Level::Warn, k),
                _ => (l, k),
            }),
            "{:?}",
            f
        );
        let of = |f: &[Finding], key: &str| f.iter().find(|x| x.key == key).cloned().unwrap();
        assert!(of(&f, "expires:b").message.contains("served by port 443 (nginx)"));
        assert!(of(&f, "expires:c").message.contains("port 443 (nginx) still serves it"));
        let says = |f: &Finding, what: &str| f.details.iter().any(|d| d.contains(what));
        assert!(says(&of(&f, "expires:gone"), "certbot delete --cert-name gone"));
        // a program is there that may have it, and its configuration can't be read
        let missing = Config { unread: vec!["there is no /etc/nginx/nginx.conf".into()], ..Config::default() };
        s.unread = not_known(&nginx, &[812, 90], &missing).into_iter().collect();
        assert_eq!(
            s.unread,
            [
                "not all certificates of nginx are known here: another nginx runs with a configuration of its own (process 812, 90); there is no /etc/nginx/nginx.conf"
            ]
        );
        assert_eq!(not_known(&nginx, &[], &Config::default()), None);
        let f = review(&s);
        let hint = of(&f, "expires:gone");
        assert!(!says(&hint, "certbot delete") && says(&hint, "certbot renew") && says(&hint, "could not look everywhere"), "{:?}", hint);
        assert!(f.iter().any(|x| x.unchecked && x.message.starts_with("not all certificates of nginx are known here: another nginx")));

        // a mail server, and one that says nothing to somebody without a name
        let smtp = Port { starttls: "smtp", ..port(25, "exim4", None) };
        let quiet = port(8443, "lighttpd", None);
        let replies = |questions: &[(Port, String)], _: Instant| -> Vec<Option<Reply>> {
            let answer = |(p, name): &(Port, String)| match (p.port, name.as_str()) {
                (25, "b.example.com") => Reply::Served(b.clone()),
                (25, _) => Reply::Served(a.clone()),
                (_, "gone.example.com") => Reply::Served(gone.clone()),
                _ => Reply::Nothing,
            };
            questions.iter().map(|q| Some(answer(q))).collect()
        };
        let disk = all.iter().map(|(c, _)| lineage(&c.id, (*c).clone(), &[])).collect();
        let mut s = CertsState { disk, ports: vec![smtp, quiet], ..state() };
        ask_ports(&mut s, &[], &[], &replies);
        let shown: BTreeSet<&str> = s.answers.iter().filter_map(Answer::cert).map(|c| c.id.as_str()).collect();
        assert_eq!(shown, BTreeSet::from(["a", "b", "gone"]));
        // 8443 kept quiet when it was asked for the others: it may have them
        assert!(s.incomplete() && !s.left_out.is_empty());

        // more names than questions: then nothing is certain
        let many: Vec<String> = (0..MAX_ASKS).map(|i| format!("n{}.example.org", i)).collect();
        let names: Vec<&str> = many.iter().map(String::as_str).collect();
        let big = cert("big", &names, 50);
        let s = asked(&[(&big, &[])], port443(), &nginx, Config::default(), |_, _| Some(a.clone()));
        assert!(s.incomplete() && s.answers.len() == 1, "{:?}", s.left_out);
        let s = asked(&[(&big, &[])], port443(), &nginx, Config::default(), |_, name| {
            Some(if name == "n118.example.org" { big.clone() } else { a.clone() })
        });
        assert_eq!(s.answers.len(), 2);
    }

    #[test]
    fn test_another_certificate_than_the_configured_one() {
        let nginx = program(Kind::Nginx, 1, "", "nginx: master process /usr/sbin/nginx");
        let [a, b, c] = ["a", "b", "c"].map(|id| cert(id, &[&format!("{}.example.com", id)], 60));
        let all: [(&Cert, &[&str]); 3] = [(&a, &["nginx"]), (&b, &["nginx"]), (&c, &["nginx"])];
        let sites = || config(["a", "b", "c"].iter().map(|id| site(&[&format!("{}.example.com", id)], 443, &live(id))).collect());
        let port443 = || Port { others: vec!["[::1]:443".into()], ..port(443, "nginx", Some(Kind::Nginx)) };
        let by_name = |name: &str| [&a, &b, &c].into_iter().find(|x| x.covers(name)).cloned();
        let on_disk = |f: &[Finding]| f.iter().any(|f| f.message == "port 443 (nginx) serves the certificate that is on disk");

        // two sites were added, and nobody told nginx
        let mut s = asked(&all, vec![port443()], &nginx, sites(), |_, _| Some(a.clone()));
        for a in &mut s.answers {
            (a.port.reload, a.port.check) = ("sudo systemctl reload nginx".into(), check_command(&nginx));
        }
        let f = review(&s);
        let open: Vec<&Finding> = f.iter().filter(|f| f.is_open()).collect();
        assert_eq!((open.len(), open[0].level, open[0].fix.as_deref()), (1, Level::Warn, Some("sudo systemctl reload nginx")), "{:?}", f);
        assert_eq!(
            open[0].message,
            "port 443 (nginx) shows the certificate of a.example.com to visitors of b.example.com and 1 more: they get a security warning"
        );
        assert!(open[0].details[0].contains(&sys::sudo("nginx -t")) && !on_disk(&f));
        // accepted for these two sites, and not for others
        let one = asked(&all, vec![port443()], &nginx, sites(), |_, name| by_name(name).filter(|x| x.id != "c").or(Some(a.clone())));
        let key = |s: &CertsState| review(s).into_iter().find(|f| f.is_open()).unwrap().key;
        assert!(key(&s).starts_with("wrong-certificate:443@") && key(&s) != key(&one), "{} {}", key(&s), key(&one));
        let shown = super::super::finding::plain(&render_show(&s));
        assert!(shown.contains("b.example.com  of another site: a.example.com: runs out"), "{}", shown);

        // nginx knows them all
        let s = asked(&all, vec![port443()], &nginx, sites(), |_, name| by_name(name));
        let f = review(&s);
        assert!(f.iter().all(|f| f.level == Level::Ok) && on_disk(&f), "{:?}", f);
        // … at its other address
        let s = asked(
            &all,
            vec![port443()],
            &nginx,
            sites(),
            |p, name| {
                if p.address.starts_with("127.") { Some(a.clone()) } else { by_name(name) }
            },
        );
        assert!(!review(&s).iter().any(Finding::is_open));
        assert!(s.answers.iter().any(|x| x.port.address == "[::1]:443" && x.cert().is_some_and(|c| c.id == "c")));
        // that one gave no answer: it can't be told
        let half = |questions: &[(Port, String)], _: Instant| -> Vec<Option<Reply>> {
            questions
                .iter()
                .map(|(p, _)| Some(if p.address.starts_with("127.") { Reply::Served(a.clone()) } else { Reply::Nothing }))
                .collect()
        };
        let mut s = CertsState { answers: Vec::new(), left_out: Vec::new(), ..s };
        ask_ports(&mut s, std::slice::from_ref(&nginx), &[sites()], &half);
        let f = review(&s);
        assert!(!f.iter().any(Finding::is_open) && !on_disk(&f), "{:?}", f);
        assert!(f.iter().any(|f| f.unchecked && f.message.starts_with("port 443 (nginx): 2 more sites were not asked")), "{:?}", f);

        // the visitors of one site are turned away
        let s = asked(&all, vec![port443()], &nginx, sites(), |_, name| by_name(name).filter(|x| x.id != "b"));
        let f = review(&s);
        let open: Vec<&Finding> = f.iter().filter(|f| f.is_open()).collect();
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].message, "port 443 (nginx) refuses visitors of b.example.com, although their certificate is on disk");

        // the name of a default server's certificate is no promise, but its certificate was not seen either
        let default = Config { sites: vec![site(&["a.example.com"], 443, &live("a")), site(&[], 443, &live("b"))], ..Config::default() };
        let s = asked(&all[..2], vec![port443()], &nginx, default, |_, _| Some(a.clone()));
        let f = review(&s);
        assert!(!f.iter().any(Finding::is_open) && !on_disk(&f), "{:?}", f);
        // renewed under the same name with one host name more: that is the old one, not another site's
        let more = cert("a2", &["a.example.com", "new.example.com"], 85);
        let config = config(vec![site(&["new.example.com", "a.example.com"], 443, &live("a2"))]);
        let mut s = asked(&[(&more, &["nginx"])], vec![port443()], &nginx, config, |_, _| Some(a.clone()));
        s.disk[0].older = vec!["a".into()];
        let f = review(&s);
        assert_eq!(f.iter().filter(|f| f.is_open()).map(|f| f.key.as_str()).collect::<Vec<_>>(), ["not-reloaded:443"], "{:?}", f);
    }

    #[test]
    fn test_traefik_that_does_not_use_its_storage() {
        let traefik = program(Kind::Traefik, 1, "traefik", "traefik");
        let own = Cert { self_signed: true, not_before: now() - DAY, ..cert("own", &["0a1b.2c3d.traefik.default"], 300) };
        let [a, b] = ["a", "b"].map(|id| cert(id, &[&format!("{}.example.com", id)], 60));
        let state_with = |known: &[&Cert]| {
            let stored = [&a, &b].map(|c| DiskCert {
                paths: vec!["/letsencrypt/acme.json".into()],
                container: "traefik".into(),
                place: Place::Storage(Kind::Traefik),
                used_by: vec!["traefik in container traefik".into()],
                cert: c.clone(),
                ..DiskCert::default()
            });
            let p = Port { container: true, ..port(443, "traefik", Some(Kind::Traefik)) };
            let mut s = CertsState { disk: stored.to_vec(), ports: vec![p], ..state() };
            let shows = |_: &Port, name: &str| Some(known.iter().find(|c| c.covers(name)).map_or(own.clone(), |c| (*c).clone()));
            ask_ports(&mut s, std::slice::from_ref(&traefik), &[Config::default()], &server(shows));
            s
        };
        let f = review(&state_with(&[]));
        assert_eq!((f.len(), f[0].level, f[0].key.starts_with("wrong-certificate:443@")), (1, Level::Warn, true), "{:?}", f);
        assert_eq!(
            f[0].message,
            "port 443 (container traefik) shows Traefik's own certificate to visitors of a.example.com and 1 more, not the ones in its \
             storage: they get a security warning"
        );
        assert_eq!(f[0].fix, Some(sys::sudo("docker logs --since 48h traefik")));
        // it uses it: the other site is gone, and Traefik keeps its certificate for a while
        let f = review(&state_with(&[&a]));
        assert!(f.iter().all(|f| f.level == Level::Ok), "{:?}", f);
        assert!(!f.iter().any(|f| f.message.contains("the certificate that is on disk")));
    }

    #[test]
    fn test_more_sites_than_questions() {
        let nginx = program(Kind::Nginx, 1, "", "");
        let name = |i: usize| format!("site{:03}.example.com", i);
        let path = |i: usize| format!("{}/{}/fullchain.pem", LIVE_DIR, name(i));
        let sites = config((0..200).map(|i| site(&[&name(i)], 443, &path(i))).collect());
        // site 150 was renewed last, and site 170 is about to run out
        let days = |i: usize| match i {
            150 => 80,
            170 => 5,
            _ => 60,
        };
        let disk = (0..200).map(|i| lineage(&name(i), cert(&format!("c{}", i), &[&name(i)], days(i)), &["nginx"])).collect();
        let mut s = CertsState { disk, ports: vec![port(443, "nginx", Some(Kind::Nginx)), port(8443, "app", None)], ..state() };
        let (questions, left_out) = plan_questions(&s, &[nginx], &[sites]);
        let asked: Vec<&str> = questions.iter().map(|q| q.name.as_str()).collect();
        // one for every port, then the ones that matter most
        assert_eq!(asked[..3], [name(170).as_str(), "", name(150).as_str()]);
        assert_eq!((questions.len(), left_out.len(), left_out[0].1), (MAX_ASKS, 1, 201 - MAX_ASKS));

        // nginx was not told to load the renewed certificate of site 150
        s.left_out = left_out;
        s.answers = questions
            .into_iter()
            .filter(|q| q.port.port == 443)
            .map(|q| {
                let on_disk = &s.disk.iter().find(|d| d.cert.id == q.expected[0]).unwrap().cert;
                let shown = if q.name == name(150) { cert("old", &[&q.name], 10) } else { on_disk.clone() };
                Answer { port: q.port, name: q.name, expected: q.expected, promised: q.promised, reply: Reply::Served(shown) }
            })
            .collect();
        let f = review(&s);
        assert!(f.iter().any(|f| f.key == "not-reloaded:443"), "{:?}", f);
        assert!(f.iter().any(|f| f.unchecked && f.message.starts_with("port 443 (nginx): 81 more sites were not asked")), "{:?}", f);
        // even when all that were asked are fine, nothing is said about the port as a whole
        s.answers.retain(|a| a.name != name(150));
        assert!(!review(&s).iter().any(|f| f.message.contains("the certificate that is on disk")));
    }

    #[test]
    fn test_ports_that_give_no_answer() {
        let c = cert("a", &["example.com"], 50);
        let silent = |p: Port| Answer { port: p, name: "example.com".into(), ..Answer::default() };
        let with = |answers: Vec<Answer>| CertsState { disk: vec![lineage("example.com", c.clone(), &["nginx"])], answers, ..state() };
        let nginx = port(443, "nginx", Some(Kind::Nginx));
        let f = review(&with(vec![silent(nginx.clone())]));
        assert!(f.iter().any(|f| f.unchecked && f.message.starts_with("port 443 (nginx) gave no answer in TLS")), "{:?}", f);
        assert!(!f.iter().any(|f| f.message.contains("the certificate that is on disk")));
        // a program that speaks something else, a guess, a VPN on the port of the web
        let plain = Answer { reply: Reply::Plain, ..silent(port(443, "app", None)) };
        for a in [plain, silent(port(9000, "app", None)), silent(port(443, "openvpn", None))] {
            assert!(review(&with(vec![a.clone()])).iter().all(|f| !f.unchecked), "{:?}", a);
        }
        // one of its sites did not answer in time
        let f = review(&with(vec![served(nginx.clone(), "example.com", &["a"], c.clone()), silent(nginx)]));
        assert!(f.iter().any(|f| f.unchecked && f.message.starts_with("port 443 (nginx): 1 more site was not asked")), "{:?}", f);
        assert!(!f.iter().any(|f| f.message.contains("the certificate that is on disk")));
    }

    #[test]
    fn test_names_from_a_container_are_cleaned() {
        let conf = "http { server { listen 443 ssl; ssl_certificate \"/etc/ssl/a\u{1b}]0;owned\u{7}.pem\"; } }";
        let sites = nginx_sites(&parse(conf), "/etc/nginx", &mut Budget::new(MAX_KEPT));
        let d = DiskCert {
            paths: sites[0].certs.clone(),
            container: "web".into(),
            used_by: vec!["nginx in container web".into()],
            cert: cert("a", &["x.org"], 3),
            ..DiskCert::default()
        };
        assert_eq!(d.shown_path(), "web:/etc/ssl/a]0;owned.pem");
        let s = CertsState { disk: vec![d], ..state() };
        let shown = render_show(&s) + &review(&s).iter().flat_map(|f| f.details.clone()).collect::<String>();
        assert!(shown.contains("]0;owned") && !shown.contains("\u{1b}]") && !shown.contains('\u{7}'));
    }

    #[test]
    fn test_the_main_program_of_each_kind() {
        let master = "nginx: master process /usr/sbin/nginx -g daemon on;";
        let nginx = |pid: u32, container: &str, cmdline: &str| program(Kind::Nginx, pid, container, cmdline);
        let pids = |list: &[Program]| list.iter().map(|p| p.pid).collect::<Vec<_>>();
        // an account started something under the same name before the server's own nginx was started
        let worker = "nginx: worker process";
        let own = nginx(400, "", "nginx: master process ./nginx -c /home/a/x.conf");
        let list = [(1, own.clone()), (0, nginx(900, "", master)), (0, nginx(950, "", worker)), (0, nginx(700, "web", master))];
        let (main, more) = main_programs(list.to_vec());
        assert_eq!((pids(&main), pids(&more)), (vec![700, 900], vec![400]));
        assert_eq!(main_programs(vec![(1, own)]).0.len(), 1);

        // the others of its kind that have a configuration of their own, each once
        let others = |kind: Kind, cmdlines: &[&str]| {
            let list = cmdlines.iter().enumerate().map(|(i, c)| (0, program(kind, i as u32 + 1, "", c))).collect();
            pids(&main_programs(list).1)
        };
        let shop = "nginx: master process /usr/sbin/nginx -c /etc/nginx-shop/nginx.conf";
        assert_eq!(others(Kind::Nginx, &[master, worker, shop, worker, master]), [3]);
        let apache = "/usr/sbin/apache2 -k start";
        assert_eq!(others(Kind::Apache, &[apache, apache, "/usr/sbin/apache2 -d /etc/apache2-shop -k start", apache]), [3]);
        let haproxy = [
            "/usr/sbin/haproxy -Ws -f /etc/haproxy/haproxy.cfg -p /run/haproxy.pid",
            "/usr/sbin/haproxy -sf 12 -Ws -f /etc/haproxy/haproxy.cfg",
        ];
        assert!(others(Kind::Haproxy, &haproxy).is_empty());
        assert_eq!(others(Kind::Postfix, &["/usr/lib/postfix/sbin/master -w", "/usr/lib/postfix/sbin/master -w"]), [2]);
        assert_eq!(others(Kind::Caddy, &["caddy run --config /etc/caddy/Caddyfile", "caddy run --config=/srv/Caddyfile"]), [2]);
    }

    #[test]
    fn test_review_of_a_renewal_nobody_loaded() {
        let (old, new) = (cert("old", &["example.com"], 25), cert("new", &["example.com"], 85));
        let reload = "sudo systemctl reload nginx.service";
        let nginx = |reload: &str| Port { reload: reload.into(), ..port(443, "nginx", Some(Kind::Nginx)) };
        let mut s = CertsState {
            disk: vec![lineage("example.com", new.clone(), &["nginx"])],
            answers: vec![served(nginx(reload), "example.com", &["new"], old.clone())],
            renewal: renewing("example.com"),
            ..state()
        };
        let f = review(&s);
        let open: Vec<&Finding> = f.iter().filter(|f| f.is_open()).collect();
        assert_eq!(open.len(), 1, "{:?}", f);
        assert_eq!((open[0].level, open[0].key.as_str(), open[0].fix.as_deref()), (Level::Warn, "not-reloaded:443", Some(reload)));
        assert!(open[0].message.contains("example.com, which runs out in 25 days"));
        assert!(!f.iter().any(|f| f.message.contains("the certificate that is on disk")));

        // already expired for the visitors: act now, once
        s.answers[0].reply = Reply::Served(cert("old", &["example.com"], -1));
        let f = review(&s);
        assert_eq!(
            f.iter().filter(|f| f.is_open()).map(|f| (f.level, f.key.as_str())).collect::<Vec<_>>(),
            [(Level::Fail, "not-reloaded:443")]
        );

        // renewed this night, and the old one is still good for weeks: maybe the reload is a nightly job
        s.disk[0].cert.not_before = now() - 3 * 3_600;
        s.answers[0].reply = Reply::Served(old.clone());
        assert!(review(&s).iter().all(|f| !f.is_open()));

        // another program with a certificate of its own for the same name: that is no old version of this one
        s.disk[0].cert = new;
        s.answers = vec![served(port(465, "mail", None), "", &[], old)];
        assert!(review(&s).iter().all(|f| !f.is_open()));
        // … unless it is one certbot replaced
        s.disk[0].older = vec!["old".into()];
        assert_eq!(levels(&review(&s))[0], (Level::Warn, "not-reloaded:465"));
    }

    #[test]
    fn test_review_of_special_certificates() {
        // signed by itself: a remark, and only when a port shows it
        let own = |days: i64| Cert { self_signed: true, issuer: "x".into(), ..cert("s", &["localhost"], days) };
        let snakeoil = DiskCert {
            paths: vec!["/etc/ssl/certs/ssl-cert-snakeoil.pem".into()],
            used_by: vec!["postfix".into()],
            cert: own(3),
            ..DiskCert::default()
        };
        let f = review(&CertsState { disk: vec![snakeoil], ..state() });
        assert_eq!((f.len(), f[0].message.as_str()), (1, "1 certificate on disk, and no port of this server shows it"));
        let on = |internal: bool, days: i64| CertsState {
            answers: vec![served(Port { internal, ..port(8443, "app", None) }, "", &[], own(days))],
            ..state()
        };
        assert_eq!(levels(&review(&on(true, -5))), [(Level::Info, "")]);
        assert_eq!(levels(&review(&on(false, 50))), [(Level::Info, "")]);
        assert_eq!(levels(&review(&on(false, -5))), [(Level::Warn, "expires:localhost")]);

        // a file in the configuration: its path is the name of the finding
        let file = DiskCert {
            paths: vec!["/etc/ssl/shop.pem".into()],
            used_by: vec!["apache".into()],
            cert: cert("f", &["shop.org"], 5),
            ..DiskCert::default()
        };
        let f = review(&CertsState { disk: vec![file], ..state() });
        assert_eq!(levels(&f), [(Level::Fail, "expires:/etc/ssl/shop.pem")]);
        assert!(f[0].message.contains("used by apache"));
        assert!(f[0].details.iter().any(|d| d.contains("issued by Let's Encrypt")));
    }

    #[test]
    fn test_review_says_what_was_not_checked() {
        let unchecked = |s: &CertsState| review(s).iter().filter(|f| f.unchecked).count();
        assert_eq!(unchecked(&CertsState { root: false, ..state() }), 1);
        assert_eq!(unchecked(&CertsState { openssl: false, ports: vec![port(443, "nginx", Some(Kind::Nginx))], ..state() }), 1);
        // no port that should speak TLS: openssl is not missed
        assert_eq!(unchecked(&CertsState { openssl: false, ports: vec![port(3000, "node", None)], ..state() }), 0);
        assert_eq!(unchecked(&CertsState { left_out: vec![(port(443, "nginx", None), 1), (port(8443, "app", None), 1)], ..state() }), 1);
        assert_eq!(unchecked(&CertsState { cut: vec!["the configuration of nginx".into()], ..state() }), 1);
        assert_eq!(unchecked(&CertsState { unread: vec!["not all certificates of nginx are known here: …".into()], ..state() }), 1);
        // no list of the ports: that is not "no port speaks TLS"
        let blind = CertsState { ss: false, ..state() };
        assert_eq!((review(&blind).len(), unchecked(&blind)), (1, 1));
        assert!(!render_show(&blind).contains("no port of this server"));
    }

    #[test]
    fn test_review_of_missing_renewal() {
        let c = cert("a", &["example.com"], 70);
        let s = CertsState {
            disk: vec![lineage("example.com", c, &["nginx"])],
            renewal: Renewal {
                lineages: vec![("example.com".into(), false)],
                timer_off: Some("certbot.timer".into()),
                ..Renewal::default()
            },
            ..state()
        };
        let f = review(&s);
        assert_eq!(levels(&f)[0], (Level::Warn, "no-renewal"));
        assert!(f[0].fix.as_deref().unwrap().ends_with("systemctl enable --now certbot.timer"));
        // a script for it, with a name cron skips
        let mut skipped = s.renewal.clone();
        skipped.never = vec!["/etc/cron.daily/renew.sh is never started: it has a dot".into()];
        let f = review(&CertsState { root: true, now: s.now, renewal: skipped, ..CertsState::default() });
        assert!(f[0].message.ends_with("(example.com): /etc/cron.daily/renew.sh is never started: it has a dot"), "{:?}", f);
        // without root the crontabs can't be read: no claim
        let s = CertsState { root: false, ..s };
        let f = review(&s);
        assert!(f.iter().all(|f| !f.is_open()) && f[0].unchecked && f[0].message.contains("(example.com)"), "{:?}", f);
        assert!(super::super::finding::plain(&render_show(&s)).contains("not known without root"));
        // ordered by hand: nothing to start
        let by_hand = Renewal { lineages: vec![("example.com".into(), true)], ..Renewal::default() };
        assert!(review(&CertsState { renewal: by_hand, ..s }).iter().all(|f| !f.is_open()));
    }

    #[test]
    fn test_reload_command() {
        let sudo = |cmd: &str| sys::sudo(cmd);
        assert_eq!(reload_command(Some(Kind::Nginx), "", Some("nginx.service"), true), sudo("systemctl reload nginx.service"));
        assert_eq!(reload_command(None, "", Some("api.service"), false), sudo("systemctl restart api.service"));
        assert_eq!(reload_command(Some(Kind::Postfix), "", Some("postfix@-.service"), false), sudo("systemctl reload postfix"));
        assert_eq!(reload_command(Some(Kind::Nginx), "web", None, false), sudo("docker exec web nginx -s reload"));
        assert_eq!(reload_command(None, "app", None, false), sudo("docker restart app"));
        assert_eq!(reload_command(Some(Kind::Nginx), "", None, false), sudo("nginx -s reload"));
        assert_eq!(reload_command(None, "", None, false), "");
    }

    #[test]
    fn test_render_show() {
        let c = cert("a", &["example.com", "www.example.com"], 45);
        let s = CertsState {
            disk: vec![lineage("example.com", c.clone(), &["nginx"])],
            answers: vec![
                served(port(443, "nginx", Some(Kind::Nginx)), "example.com", &["a"], c),
                Answer { port: port(3000, "node", None), ..Answer::default() },
            ],
            renewal: renewing("example.com"),
            ..state()
        };
        let text = super::super::finding::plain(&render_show(&s));
        assert!(text.contains("example.com (+1 names)  runs out in 45 days (2027-02-07)"), "{}", text);
        assert!(text.contains("issued by Let's Encrypt · used by nginx"));
        assert!(text.contains("no answer in TLS: 3000"));
        assert!(text.contains("2026-12-24 01:53, no error"));
        assert!(render_show(&state()).contains("no certificates on disk"));
    }
}

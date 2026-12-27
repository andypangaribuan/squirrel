/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! What a backup job does, command by command: which databases it saves, how much of them, whether every run gets that
//! far, and whether anybody would notice when it fails. "The last run ended without an error" proves a backup only when
//! all of that is right: a script that goes on after a dump that failed ends well too.
//!
//! `reader` follows the commands the way a shell does, `ways` keeps the ways a run can take through them.

mod reader;
mod ways;

use super::Kind::{Mongodb, Mysql, Postgres, Redis};
use super::jobs::{Here, Script, Source, base, join, words};
use super::net::{Interface, parse_ip};
use super::proc::read_marked;
use super::shell::assignment;
use super::sys::wildcard_match;
use super::{Database, Kind, docker, host_name, is_remote_target, usual_port, within};
use reader::{FILLED_IN, Reader, variables};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashMap, HashSet};

/// A program that makes backups: its name, the databases it is made for (none: files of any kind), and whether it can
/// write to another machine.
type Tool = (&'static str, &'static [Kind], bool);

pub const TOOLS: &[Tool] = &[
    ("pg_dump", &[Postgres], false),
    ("pg_dumpall", &[Postgres], false),
    ("pg_basebackup", &[Postgres], false),
    ("pg_backupcluster", &[Postgres], false),
    ("pg_receivewal", &[Postgres], false),
    ("pg_probackup", &[Postgres], true),
    ("autopostgresqlbackup", &[Postgres], false),
    ("archive_command", &[Postgres], true),
    ("pgbackrest", &[Postgres], true),
    ("barman", &[Postgres], true),
    ("wal-g", &[Postgres, Mysql], true),
    ("wal-e", &[Postgres], true),
    ("mysqldump", &[Mysql], false),
    ("mariadb-dump", &[Mysql], false),
    ("mysqlpump", &[Mysql], false),
    ("mysqlbackup", &[Mysql], false),
    ("mariabackup", &[Mysql], false),
    ("mariadb-backup", &[Mysql], false),
    ("xtrabackup", &[Mysql], false),
    ("mydumper", &[Mysql], false),
    ("automysqlbackup", &[Mysql], false),
    // with `util dump-instance`, and with `db export`
    ("mysqlsh", &[Mysql], false),
    ("wp", &[Mysql], false),
    ("mongodump", &[Mongodb], false),
    ("pbm-agent", &[Mongodb], true),
    // with --rdb
    ("redis-cli", &[Redis], false),
    ("valkey-cli", &[Redis], false),
    ("keydb-cli", &[Redis], false),
    ("restic", &[], true),
    ("rustic", &[], true),
    ("resticprofile", &[], true),
    ("autorestic", &[], true),
    ("borg", &[], true),
    ("borgmatic", &[], true),
    ("duplicity", &[], true),
    ("duply", &[], true),
    ("duplicati", &[], true),
    ("duplicati-server", &[], true),
    ("kopia", &[], true),
    ("tarsnap", &[], true),
    ("rsnapshot", &[], false),
    ("rdiff-backup", &[], true),
    ("syncoid", &[], true),
    ("sanoid", &[], false),
    ("zrepl", &[], true),
    ("btrbk", &[], true),
    // the client programs of backup servers: their work is planned on that server
    ("bacula-fd", &[], true),
    ("bareos-fd", &[], true),
    ("burp", &[], true),
    ("veeamservice", &[], true),
    ("proxmox-backup-client", &[], true),
    // programs that copy anything: a backup only for what is on their command line
    (RSYNC, &[], false),
    (RCLONE, &[], true),
    (TAR, &[], false),
    (CP, &[], false),
];
pub const RSYNC: &str = "rsync";
pub const RCLONE: &str = "rclone";
const TAR: &str = "tar";
const CP: &str = "cp";

/// Programs that do many things, by the word behind their name.
const WITH_VERBS: &str = "pg_backupcluster pg_probackup pgbackrest barman wal-g wal-e mariabackup mariadb-backup xtrabackup \
    mysqlbackup restic rustic resticprofile autorestic borg borgmatic duplicity duply kopia rdiff-backup rsnapshot btrbk sanoid zrepl \
    proxmox-backup-client";
/// What makes a backup …
const SAVES: &str = "backup create full incremental incr backup-push --backup dump basebackup";
/// … and what does not: `restic forget`, `pgbackrest check`.
const OTHER_WORK: &str = "check forget prune compact list ls snapshots info stats status verify expire delete cleanup restore mount \
    umount unlock init diff find key tag migrate repo recover archive-push archive-get stanza-create wal-push wal-fetch backup-list \
    list-backup list-backups show-backup list-server list-servers show-server cron remove-older-than remove-all-but-n-full \
    remove-all-inc-of-but-n-full collection-status list-current-files expiredumps expirebasebackups createdb receivewal compresswal \
    archivecleanup self-update generate --prepare --copy-back --move-back --apply-log";
/// Programs that run a command in another system: a script it names is not a file of this one.
const ELSEWHERE: &str = "docker podman nerdctl docker-compose kubectl k3s lxc incus lxc-attach pct machinectl systemd-nspawn chroot ssh";
/// The ones whose containers are on this server.
const DOCKER: &str = "docker podman nerdctl docker-compose";
/// Clients of MySQL that find their server like all the others do …
const MYSQL_CLIENTS: &str = "mysqldump mariadb-dump mysqlpump mydumper";
/// … and programs that copy the files of the server they run on.
const LOCAL: &str = "mysqlbackup mariabackup mariadb-backup xtrabackup pg_backupcluster";
/// Their settings, which sq does not read, say what they save.
const WITH_SETTINGS: &str = "barman pbm-agent archive_command pgbackrest pg_probackup autopostgresqlbackup automysqlbackup";

fn is_one_of(list: &str, word: &str) -> bool {
    list.split_whitespace().any(|w| w == word)
}

/// Where a word stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum At {
    /// First, so it is what gets started: `/opt/restic/restic`.
    Start,
    /// Behind `docker run` and the like: it can be an image.
    Container,
    Other,
}

/// The backup program that a word starts: `/usr/bin/pg_dump`, `restic`, the image `restic/restic:0.18`. Not
/// `/srv/restic` or `store:/restic`, which are folders, nor `borg@store`.
fn tool_of(word: &str, at: At) -> Option<&'static Tool> {
    let (folder, name) = word.split_at(word.rfind('/').map_or(0, |slash| slash + 1));
    let image = at == At::Container && !folder.starts_with(['/', '.', '~']) && !folder.contains('@') && !folder.contains(":/");
    let in_bin = folder.ends_with("/bin/") || folder.ends_with("/sbin/");
    if !folder.is_empty() && at != At::Start && !image && !in_bin {
        return None;
    }
    let name = if image || at == At::Start { name.split("@sha256:").next()?.split(':').next()? } else { name };
    TOOLS.iter().find(|(tool, ..)| *tool == name)
}

/// Is that what it is told to do?
fn is_backup(tool: &str, args: &[&str]) -> bool {
    let has = |list: &str| args.iter().any(|a| is_one_of(list, a));
    if has("--version --help -V") {
        return false;
    }
    match tool {
        RCLONE => has("copy copyto sync bisync move moveto rcat"),
        "redis-cli" | "valkey-cli" | "keydb-cli" => has("--rdb"),
        "wp" => has("db") && has("export dump"),
        "mysqlsh" => args.iter().any(|a| ["dump-instance", "dump-schemas", "dumpInstance", "dumpSchemas"].iter().any(|d| a.contains(d))),
        _ if is_one_of(WITH_VERBS, tool) => has(SAVES) || !has(OTHER_WORK),
        _ => true,
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// What stands on the command line
// ---------------------------------------------------------------------------------------------------------------------

/// The options of one letter, each with its value where it has one: `-vFc`, `-h db`, `-p5433`.
fn letters<'a>(tool: &str, args: &[&'a str]) -> Vec<(char, &'a str)> {
    // the letters that take a value, and the ones that take one only when it stands right behind them
    let (with_value, attached) = match tool {
        "pg_dump" => ("fFjnNtTeEdhpUZS", ""),
        "pg_dumpall" => ("fEdlhpUS", ""),
        "pg_basebackup" => ("DFrtTXZclSdhpsUi", ""),
        "pg_receivewal" => ("DEsSZdhpU", ""),
        "mydumper" => ("hupPSBTxoOLstFrlvi", ""),
        _ if is_one_of(MYSQL_CLIENTS, tool) => ("hPSuTrw", "p#"),
        "mongodump" => ("hupdcqoj", "v"),
        "redis-cli" | "valkey-cli" | "keydb-cli" => ("hptsaurinXdD", ""),
        _ => ("", ""),
    };
    let mut out = Vec::new();
    let mut args = args.iter().copied();
    while let Some(a) = args.next() {
        let Some(cluster) = a.strip_prefix('-').filter(|c| !c.starts_with('-')) else {
            continue;
        };
        for (at, letter) in cluster.char_indices() {
            let rest = &cluster[at + letter.len_utf8()..];
            if with_value.contains(letter) {
                out.push((letter, if rest.is_empty() { args.next().unwrap_or("") } else { rest }));
                break;
            } else if attached.contains(letter) {
                out.push((letter, rest));
                break;
            }
            out.push((letter, ""));
        }
    }
    out
}

/// The value of an option: `--host=db`, `--host db`.
fn long<'a>(args: &[&'a str], name: &str) -> Option<&'a str> {
    args.iter().enumerate().find_map(|(at, a)| match a.strip_prefix(name)? {
        "" => Some(args.get(at + 1).copied().unwrap_or("")),
        rest => rest.strip_prefix('='),
    })
}

/// Is one of these options there?
fn has_long(args: &[&str], names: &str) -> bool {
    args.iter().any(|a| is_one_of(names, a.split('=').next().unwrap_or(a)))
}

/// The host in `shop:pw@db:5432/shop`, and its port.
fn host_and_port(address: &str) -> (&str, Option<&str>) {
    let host = address.split(['/', '?']).next().unwrap_or("");
    let host = host.rsplit('@').next().unwrap_or(host).split(',').next().unwrap_or("");
    let port = host.rsplit_once(':').map(|(_, port)| port).filter(|p| !p.is_empty() && !p.contains(']'));
    let host = if host.starts_with('[') { host.split(']').next() } else { host.split(':').next() };
    (host.unwrap_or(""), port)
}

/// The value of a name in `host=db port=5432 dbname=shop`.
fn in_text<'a>(args: &[&'a str], names: &[&str]) -> Option<&'a str> {
    args.iter().filter(|a| !a.starts_with("--") || a.contains("dbname=")).flat_map(|a| a.split_whitespace()).find_map(|w| {
        let w = w.strip_prefix("--dbname=").unwrap_or(w);
        names.iter().find_map(|name| w.strip_prefix(name)?.strip_prefix('=')).map(|v| v.trim_matches('\''))
    })
}

/// The host a dump program is told to connect to: `-h db`, `--host=db`, `postgresql://shop:pw@db:5432/shop`.
fn host_of(tool: &str, args: &[&str]) -> Option<String> {
    let address = args.iter().find_map(|a| a.split_once("://")).map(|(_, rest)| host_and_port(rest).0);
    let given = || letters(tool, args).into_iter().find(|(c, _)| *c == 'h').map(|(_, h)| h).or_else(|| long(args, "--host"));
    // `rs0/db1,db2`: a replica set of MongoDB
    let named =
        |h: &'_ str| if h.starts_with('/') { h.to_string() } else { host_and_port(h.rsplit('/').next().unwrap_or(h)).0.to_string() };
    let uri = || long(args, "--uri").filter(|u| u.contains('$'));
    address.or_else(|| in_text(args, &["host", "hostaddr"])).or_else(uri).map(String::from).or_else(|| given().map(named))
}

fn port_of(tool: &str, args: &[&str]) -> Option<String> {
    let address = args.iter().find_map(|a| a.split_once("://")).and_then(|(_, rest)| host_and_port(rest).1);
    // `-p` is the password for the programs of MySQL and MongoDB
    let letter = match tool {
        "mongodump" => None,
        _ if is_one_of(MYSQL_CLIENTS, tool) => Some('P'),
        _ => Some('p'),
    };
    let given = || letters(tool, args).into_iter().find(|(c, _)| Some(*c) == letter).map(|(_, p)| p).or_else(|| long(args, "--port"));
    let beside = || long(args, "--host").filter(|_| tool == "mongodump").and_then(|h| host_and_port(h.rsplit('/').next()?).1);
    address.or_else(|| in_text(args, &["port"])).or_else(given).or_else(beside).map(String::from)
}

/// Can a word whose value sq does not know name another server? `"$@"`, `$OPTS`, `$DATABASE_URL`. `$DB` is just the name
/// of a database.
fn is_open_word(word: &str) -> bool {
    const PARTS: &[&str] = &["URL", "URI", "DSN", "CONN", "OPT", "ARG", "PARAM", "FLAG"];
    let any = |name: &str| PARTS.iter().any(|p| name.to_ascii_uppercase().contains(p));
    let word = word.replace(FILLED_IN, "");
    word.contains("$@") || word.contains("$*") || (!word.contains('/') && variables(&word).any(any))
}

/// The file or folder a dump program writes to by itself. `None`: it prints the dump.
fn file_of<'a>(tool: &str, args: &[&'a str]) -> Option<&'a str> {
    let letter = |wanted: char| letters(tool, args).into_iter().find(|(c, _)| *c == wanted).map(|(_, value)| value);
    let file = match tool {
        "pg_dump" | "pg_dumpall" => letter('f').or_else(|| long(args, "--file")),
        "pg_basebackup" => letter('D').or_else(|| long(args, "--pgdata")),
        "mysqldump" | "mariadb-dump" | "mysqlpump" => {
            letter('r').or_else(|| long(args, "--result-file")).or_else(|| letter('T')).or_else(|| long(args, "--tab"))
        }
        "mongodump" => match args.iter().find_map(|a| a.strip_prefix("--archive")) {
            Some(file) => file.strip_prefix('='),
            None => Some("dump"),
        },
        "mysqlbackup" | "mariabackup" | "mariadb-backup" | "xtrabackup" => (!has_long(args, "--stream")).then_some("."),
        "redis-cli" | "valkey-cli" | "keydb-cli" => long(args, "--rdb"),
        _ => Some("."),
    };
    file.filter(|f| !matches!(*f, "-" | "/dev/stdout"))
}

/// Is the dump that it prints a text? A terminal does no harm to one.
fn prints_text(tool: &str, args: &[&str]) -> bool {
    let format = |f: &str| !f.starts_with('p');
    let packs = |level: &str| !matches!(level, "0" | "none");
    match tool {
        "pg_dump" => {
            !letters(tool, args).into_iter().any(|(c, value)| (c == 'F' && format(value)) || (c == 'Z' && packs(value)))
                && !long(args, "--format").is_some_and(format)
                && !long(args, "--compress").is_some_and(packs)
        }
        "pg_dumpall" | "mysqldump" | "mariadb-dump" | "mysqlpump" => true,
        _ => false,
    }
}

/// `docker exec -t`: what runs in there writes to a terminal.
fn has_terminal(front: &[&str]) -> bool {
    let letters = |w: &str| w.strip_prefix('-').is_some_and(|o| o.contains('t') && o.chars().all(|c| "itdPq".contains(c)));
    let mut words = front.iter().skip_while(|w| !is_one_of(DOCKER, base(w))).skip_while(|w| !matches!(**w, "exec" | "run"));
    words.any(|w| letters(w) || matches!(*w, "--tty" | "--tty=true"))
}

/// What becomes of the dump that a program prints.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Output {
    #[default]
    Kept,
    /// `| gzip`: it is no text any more.
    Packed,
    /// `> /dev/null`, `| wc -c`
    Nowhere,
    /// `docker exec -t`: a terminal adds bytes to it.
    Garbled,
}

impl Output {
    /// Where the redirections of a command send it. `None`: there is none.
    fn redirected(words: &[String]) -> Option<Self> {
        let to = |w: &String| Some(w.strip_prefix(['1', '&']).unwrap_or(w).strip_prefix('>')?.trim_start_matches(['>', '|']).to_string());
        // `>&2` only gives it to somebody else
        let file = words.iter().filter_map(to).rfind(|to| !to.starts_with('&'))?;
        Some(if file == "/dev/null" { Output::Nowhere } else { Output::Kept })
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// How much of a database server
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum Scope {
    Whole,
    /// `pg_dump saves one database …`
    Part(String),
    /// Its files, while it runs.
    Files,
    #[default]
    Unclear,
}

fn scope_of(tool: &str, args: &[&str]) -> Scope {
    let given = letters(tool, args);
    let short = |wanted: &str| given.iter().any(|(c, _)| wanted.contains(*c));
    let part = |text: String| Scope::Part(text);
    let structure = || part(format!("{} saves only the structure here, no data", tool));
    let increment = || part(format!("{} saves only what changed here: the whole copy before it has to go with it", tool));
    let value = |letter: char, name: &str| long(args, name).or_else(|| given.iter().find(|(c, _)| *c == letter).map(|(_, v)| *v));
    match tool {
        "pg_basebackup" if has_long(args, "--incremental") || short("i") => increment(),
        "pg_basebackup" if value('X', "--wal-method").is_some_and(|how| how.starts_with('n')) => {
            part("pg_basebackup leaves the log of changes out here (-X none): the copy can't be used without it".to_string())
        }
        "pg_basebackup" if value('t', "--target") == Some("blackhole") => part("pg_basebackup throws the copy away here".to_string()),
        "mariabackup" | "mariadb-backup" | "xtrabackup" if args.iter().any(|a| a.starts_with("--incremental")) => increment(),
        "pg_dumpall" if has_long(args, "--globals-only --roles-only --tablespaces-only") || short("grt") => {
            part("pg_dumpall saves only the accounts here, no data".to_string())
        }
        "pg_dump" | "pg_dumpall" if has_long(args, "--schema-only --no-data --statistics-only") || short("s") => structure(),
        "pg_dumpall" if has_long(args, "--data-only --no-schema") || short("a") => {
            part("pg_dumpall saves only the data here, without the structure".to_string())
        }
        "pg_dumpall" if has_long(args, "--exclude-database --filter") => {
            part("pg_dumpall leaves databases out here (--exclude-database, --filter)".to_string())
        }
        "pg_dump" => {
            part("pg_dump saves one database: not the others of this server, and not its accounts. pg_dumpall saves all of it".to_string())
        }
        "pg_receivewal" => part("pg_receivewal saves only the log of changes: a pg_basebackup has to go with it".to_string()),
        "mysqldump" | "mariadb-dump" | "mysqlpump" => match () {
            _ if has_long(args, "--no-data") || short("d") => structure(),
            _ if has_long(args, "--no-create-info") || short("t") => {
                part(format!("{} saves only the data here, without the structure", tool))
            }
            _ if has_long(args, "--where") || short("w") => part(format!("{} saves only some rows here (--where)", tool)),
            _ if has_long(args, "--ignore-database --exclude-databases --include-databases") => {
                part(format!("{} leaves databases out here", tool))
            }
            _ if has_long(args, "--all-databases") || short("A") => Scope::Whole,
            _ => part(format!("{} saves only the databases it names: --all-databases saves all of them", tool)),
        },
        "mydumper" if has_long(args, "--no-data") || short("d") => structure(),
        "mydumper" if has_long(args, "--database --tables-list --regex --omit-from-file") || short("BTxO") => {
            part("mydumper saves only what it names here".to_string())
        }
        "mongodump" => {
            let address = args.iter().find_map(|a| a.split_once("://")).map_or("", |(_, rest)| rest);
            let named = address.split_once('/').is_some_and(|(_, db)| !db.split('?').next().unwrap_or("").is_empty());
            if named || has_long(args, "--db --collection") || short("dc") {
                part("mongodump saves one database here: without --db it saves all of them".to_string())
            } else {
                Scope::Whole
            }
        }
        "mariabackup" | "mariadb-backup" | "xtrabackup"
            if has_long(args, "--databases --databases-file --databases-exclude --tables --tables-file --tables-exclude") =>
        {
            part(format!("{} saves only what it names here", tool))
        }
        "wp" => part("wp saves the database of one site, not the others of this server".to_string()),
        "mysqlsh" if args.iter().any(|a| a.contains("chemas")) => part("mysqlsh saves only the databases it names".to_string()),
        "wal-g" | "wal-e" if !args.iter().any(|a| a.starts_with('/')) => Scope::Unclear,
        _ if is_one_of(WITH_SETTINGS, tool) => Scope::Unclear,
        _ => Scope::Whole,
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Settings in files
// ---------------------------------------------------------------------------------------------------------------------

/// Files with settings that the jobs name: `PGHOST=db1` in the `EnvironmentFile=` of a unit. sq learns from the jobs which
/// ones matter, reads them, and then looks at the jobs again.
#[derive(Debug, Default)]
pub struct Settings {
    /// What is in them, as far as it can matter here. Empty: there is no such file.
    known: HashMap<String, String>,
    /// The ones a job asked for, those of ordinary accounts last.
    wanted: RefCell<BTreeSet<(bool, String)>>,
}

/// Only lines that set something, and none with a password. A file that is not there is empty. `$1`: the mark in front of
/// each one.
const READ_SETTINGS: &str = r#"mark=$1; shift
for f in "$@"; do
  if [ ! -e "$f" ]; then
    { [ "$(id -u)" = 0 ] || [ -x "${f%/*}/" ]; } && printf '\n%s file %s\t%s\n' "$mark" "$f" "$f"
    continue
  fi
  [ -f "$f" ] && [ -r "$f" ] || continue
  printf '\n%s file %s\t%s\n' "$mark" "$f" "$f"
  [ -s "$f" ] && head -c 65536 "$f" | tr -d '\0' | grep -aE '^[[:space:]]*(\[|(export[[:space:]]+)?[A-Za-z_][A-Za-z0-9_.-]*[[:space:]]*[=:])' |
    grep -aviE '^[^=:]*(pass|pwd|secret|token|key)'
done"#;

impl Settings {
    const MOST: usize = 100;

    /// The lines of a file. `None`: sq has not read it, or can't.
    fn get(&self, path: &str, of_account: bool) -> Option<&str> {
        let known = self.known.get(path);
        let is_file = path.starts_with('/') && !["/dev/", "/proc/", "/sys/"].iter().any(|s| path.starts_with(s));
        if known.is_none() && is_file && !path.contains(['\n', '\t']) {
            self.wanted.borrow_mut().insert((of_account, path.to_string()));
        }
        known.map(String::as_str)
    }

    /// Reads what the jobs have asked for. `false`: nothing new.
    pub fn read(&mut self) -> bool {
        let wanted: Vec<String> = std::mem::take(self.wanted.get_mut()).into_iter().map(|(_, path)| path).take(Self::MOST).collect();
        if wanted.is_empty() {
            return false;
        }
        self.add(read_marked(READ_SETTINGS, &wanted, 10).0.into_iter().map(|f| (f.path, f.content)))
    }

    fn add(&mut self, files: impl Iterator<Item = (String, String)>) -> bool {
        let before = self.known.len();
        self.known.extend(files);
        self.known.len() > before
    }
}

/// `host = db1` in the settings of MySQL's programs. What stands in `[mysqld]` is for the server.
fn mysql_setting(text: &str, name: &str) -> Option<String> {
    // `[mysqld-8.4]` and `[mariadb-11.8]` are the server too, `[mysqldump]` and `[mariadb-client]` are not
    let is_server = |section: &str| {
        let of = |server: &str| section.strip_prefix(server).map(|rest| rest.trim_start_matches(['-', '_']));
        let version = |rest: &str| rest.is_empty() || rest.starts_with(|c: char| c.is_ascii_digit());
        matches!(section, "server" | "embedded" | "mysqld_safe" | "mysqld_multi")
            || ["mysqld", "mariadbd", "mariadb"].iter().any(|server| of(server).is_some_and(version))
    };
    let mut of_server = false;
    let mut found = None;
    for line in text.lines().map(str::trim) {
        if let Some(section) = line.strip_prefix('[').and_then(|l| l.split(']').next()) {
            of_server = is_server(section);
        } else if let Some((key, value)) = line.split_once('=').filter(|(key, _)| !of_server && key.trim() == name) {
            found = Some((key, value.trim().trim_matches(['"', '\'']).to_string()));
        }
    }
    found.map(|(_, value)| value)
}

// ---------------------------------------------------------------------------------------------------------------------
// Which one
// ---------------------------------------------------------------------------------------------------------------------

/// What sq knows about this server that helps to read a command.
#[derive(Debug, Default)]
pub struct Server<'a> {
    pub databases: &'a [Database],
    pub interfaces: &'a [Interface],
    pub hostname: &'a str,
    pub settings: Settings,
    /// How many words sq has looked at in the jobs of ordinary accounts.
    pub used: Cell<usize>,
}

/// The most for all of these jobs together.
const MOST_OF_ACCOUNTS: usize = 1_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Place {
    /// `localhost`, a socket: the system that the command runs in.
    Same,
    /// This server, by an address or name of it.
    Here,
    /// A container with this database.
    Of(String),
    Elsewhere,
    Unknown,
}

/// How sure a word is about a database.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Means {
    No,
    Perhaps,
    Yes,
}

/// The compose project a command works on, as far as it says so: by its name, or by paths in its folder.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Project {
    name: String,
    paths: Vec<String>,
}

impl Project {
    /// Is this database one of it? `None`: the command does not say.
    fn has(&self, db: &Database) -> Option<bool> {
        if !self.name.is_empty() {
            return (!self.name.contains('$')).then(|| self.name == db.project);
        }
        let known: Vec<&String> = self.paths.iter().filter(|p| !p.contains('$')).collect();
        (!db.project_dir.is_empty() && !known.is_empty()).then(|| known.iter().any(|p| within(p, &db.project_dir)))
    }
}

/// `shop_pgdata:/data`, `--network=container:shop-db-1`: the names in the words of a command.
fn pieces<'a>(words: &[&'a str]) -> Vec<&'a str> {
    words.iter().flat_map(|w| w.split(|c: char| c.is_whitespace() || "=:,".contains(c))).filter(|w| !w.is_empty()).collect()
}

/// The container behind each `exec`: `db` of `docker compose exec -T -u postgres db pg_dump -U postgres shop`.
fn exec_targets<'a>(words: &[&'a str]) -> Vec<&'a str> {
    const VALUES: &str = "-e --env --env-file -u --user -w --workdir --index --detach-keys -n --namespace -c --container";
    let starts = words.iter().enumerate().filter(|(_, w)| **w == "exec").map(|(at, _)| at + 1);
    starts
        .filter_map(|mut at| {
            while let Some(option) = words.get(at).filter(|w| w.starts_with('-')) {
                at += 1 + usize::from(is_one_of(VALUES, option));
            }
            words.get(at).copied()
        })
        .collect()
}

/// Databases by their names: the ones that are certainly meant, or else the ones that may be.
type Meant = (Vec<String>, Vec<String>);

impl Server<'_> {
    /// Where a host name or address leads.
    fn place(&self, host: &str) -> Place {
        let host = host.trim_matches(['[', ']']);
        if host.starts_with('/') || host == "localhost" || host.starts_with("127.") || host == "::1" {
            return Place::Same;
        }
        if matches!(host, "host.docker.internal" | "host.containers.internal") {
            return Place::Here;
        }
        if let Some(db) = self.databases.iter().find(|d| d.container && (d.name == host || d.addresses.iter().any(|a| a == host))) {
            return Place::Of(db.name.clone());
        }
        if let Some(ip) = parse_ip(host) {
            let any = |fits: &dyn Fn(&Interface) -> bool| self.interfaces.iter().any(fits);
            return if any(&|i| i.nets.iter().any(|n| n.addr == ip)) {
                Place::Here
            } else if any(&|i| i.is_for_guests() && i.nets.iter().any(|n| n.contains(ip))) {
                // a container, but none that sq knows a database in
                Place::Unknown
            } else {
                Place::Elsewhere
            };
        }
        let label = |name: &str| name.split('.').next().unwrap_or("").to_ascii_lowercase();
        if host.is_empty() || host.contains(['$', '(']) {
            Place::Unknown
        } else if label(host) == label(self.hostname) {
            Place::Here
        } else if host.contains('.') {
            Place::Elsewhere
        } else {
            // a service of a compose project, or a name from /etc/hosts
            Place::Unknown
        }
    }

    /// The databases these words mean.
    fn meant(&self, words: &[&str], project: &Project) -> Meant {
        // `postgres` is also an account, `db` also a database: such a name counts only where a container is meant
        const COMMON: &str = "postgres postgresql mysql mariadb mongo mongodb redis valkey db database data";
        const BEFORE: &str = "-h --host --link --network -v --volume --volumes-from source src";
        let boxes: HashSet<&str> = exec_targets(words).into_iter().collect();
        let mut said: HashSet<&str> = HashSet::new();
        let mut before = "";
        for word in pieces(words) {
            if !is_one_of(COMMON, word) || boxes.contains(word) || is_one_of(BEFORE, before) {
                said.insert(word);
            }
            before = word;
        }
        let is = |name: &String| !name.is_empty() && said.contains(name.as_str());
        let means = |db: &Database| {
            if is(&db.name) || db.volumes.iter().any(is) {
                return Means::Yes;
            } else if !is(&db.service) {
                return Means::No;
            }
            // every compose project may have a service with this name
            let shared = self.databases.iter().filter(|d| d.service == db.service).count() > 1;
            match project.has(db) {
                Some(true) => Means::Yes,
                Some(false) if !project.name.is_empty() => Means::No,
                None if !shared => Means::Yes,
                // a folder can have a second name
                _ => Means::Perhaps,
            }
        };
        let all: Vec<(&Database, Means)> = self.databases.iter().filter(|d| d.container).map(|d| (d, means(d))).collect();
        let with = |wanted: Means| all.iter().filter(|(_, m)| *m == wanted).map(|(d, _)| d.name.clone()).collect::<Vec<_>>();
        let sure = with(Means::Yes);
        if sure.is_empty() { (sure, with(Means::Perhaps)) } else { (sure, Vec::new()) }
    }

    /// The server that a program on this one reaches at a port, or by its socket. Neither: there is none that sq knows.
    fn behind(&self, kinds: &[Kind], host: Option<&str>, port: Option<&str>) -> Meant {
        let Ok(number) = port.map_or(Ok(kinds.first().map_or(0, |k| usual_port(*k))), str::parse) else {
            return Meant::default();
        };
        let all: Vec<&Database> = self.databases.iter().filter(|d| d.kinds.iter().any(|k| kinds.contains(k))).collect();
        // for MySQL's programs `localhost` is the socket, and old ones don't look at the port then
        let mysql = kinds.contains(&Mysql);
        let socket = host.is_none_or(|h| h.starts_with('/') || (mysql && h == "localhost")) && kinds != [Mongodb] && kinds != [Redis];
        let mut found: Vec<&Database> =
            all.iter().filter(|d| d.ports.contains(&number) && !(d.container && socket && port.is_none())).copied().collect();
        // the only server of its kind can have another port
        if socket && (mysql || (port.is_none() && found.is_empty())) {
            found.extend(all.iter().filter(|d| !d.container && !found.contains(*d)).copied().collect::<Vec<_>>());
        }
        let names: Vec<String> = found.iter().map(|d| d.name.clone()).collect();
        if names.len() == 1 { (names, Vec::new()) } else { (Vec::new(), names) }
    }
}

/// The system that a command runs in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Inside<'a> {
    /// This server.
    Server,
    /// A container, by the word behind `exec`.
    Container(&'a str),
    /// `docker run`: a new one.
    New,
    /// One that sq knows nothing about: `kubectl`, `lxc`, `docker --context prod`.
    Unknown,
}

// ---------------------------------------------------------------------------------------------------------------------
// Which files
// ---------------------------------------------------------------------------------------------------------------------

/// The files that a program copies, and the ones it is told to leave out.
#[derive(Debug, Default, PartialEq, Eq)]
struct Files {
    takes: Vec<String>,
    leaves: Vec<String>,
    /// There is more to it, in a file or a variable that sq does not know.
    open: bool,
    /// It writes to another machine.
    sends: bool,
    /// `tar`: it packs, instead of taking something out.
    packs: bool,
}

/// What a copy does with a folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Held {
    No,
    LeavesOut,
    Perhaps,
    Yes,
}

/// Does this path, with the wildcards that a shell or a backup program knows, lead to `folder`, or to one it is in?
fn covers(pattern: &str, folder: &str) -> bool {
    let parts = |path: &'_ str| path.split('/').filter(|p| !p.is_empty() && *p != ".").map(String::from).collect::<Vec<_>>();
    let folder = parts(folder);
    // how many parts of the folder can be used up so far
    let mut at = vec![false; folder.len() + 1];
    at[0] = true;
    for part in parts(pattern) {
        if part == "**" {
            let mut any = false;
            at.iter_mut().for_each(|here| {
                any |= *here;
                *here = any;
            });
        } else {
            for i in (0..folder.len()).rev() {
                at[i + 1] = at[i] && wildcard_match(&part, &folder[i]);
            }
            at[0] = false;
        }
    }
    at.contains(&true)
}

impl Files {
    fn read(tool: &str, args: &[&str], here: &Here) -> Self {
        const LISTS: &str = "--exclude-file --iexclude-file --exclude-from --include-from --files-from --files-from-verbatim \
            --files-from-raw --patterns-from --pattern --filter --include --exclude-if-present";
        const VALUES: &str = "--repo --repository-file --password-file --password-command --cache-dir --log-file --link-dest \
            --backup-dir --temp-dir --tempdir --partial-dir --archive-dir --config --file --suffix";
        let mut f = Files::default();
        let mut folder = here.folder.clone();
        let mut named: Vec<(String, String)> = Vec::new();
        let (tar, restic) = (matches!(tool, TAR | "tarsnap"), matches!(tool, "restic" | "rustic"));
        let args: Vec<String> = args.iter().flat_map(|a| braces(a)).collect();
        let mut args = args.iter().map(String::as_str);
        let (mut first, mut target_first) = (true, false);
        while let Some(a) = args.next() {
            let (name, value) = a.split_once('=').filter(|(n, _)| n.starts_with("--")).map_or((a, None), |(n, v)| (n, Some(v)));
            let letters = std::mem::take(&mut first) && !a.starts_with("--");
            match name {
                "--exclude" | "--iexclude" => f.leaves.extend(value.or_else(|| args.next()).map(String::from)),
                "-e" if restic || tool == "borg" => f.leaves.extend(args.next().map(String::from)),
                "-t" | "--target-directory" if tool == CP => {
                    target_first = true;
                    if value.is_none() {
                        args.next();
                    }
                }
                "--directory" | "-C" if tar => {
                    let to = value.or_else(|| args.next()).unwrap_or("");
                    folder = if to.starts_with('/') { to.to_string() } else { join(&folder, to) };
                }
                "-X" | "-T" if tar => {
                    args.next();
                    f.open = true;
                }
                "--create" | "--append" | "--update" if tar => f.packs = true,
                _ if is_one_of(LISTS, name) => {
                    if value.is_none() {
                        args.next();
                    }
                    f.open = true;
                }
                _ if value.is_none() && (is_one_of(VALUES, name) || (restic && matches!(name, "-r" | "-p" | "-o" | "-H"))) => {
                    args.next();
                }
                _ if a.starts_with("--") => {}
                // `czf x.tgz`, `-czf x.tgz`: the name of the archive stands behind the letters
                _ if tar && (letters || a.starts_with('-')) => {
                    f.packs |= a.contains(['c', 'r', 'u']);
                    if a.contains('f') {
                        args.next();
                    }
                }
                _ if a.starts_with('-') && a.len() > 1 => {}
                _ => named.push((folder.clone(), a.to_string())),
            }
        }
        if matches!(tool, RSYNC | RCLONE) || (tool == CP && !target_first) {
            // the last one is where it goes
            named.drain(..usize::from(tool == RCLONE).min(named.len()));
            f.sends = named.pop().is_some_and(|(_, to)| is_remote_target(&to));
        }
        for (folder, name) in named {
            let home = name.strip_prefix('~').filter(|rest| rest.is_empty() || rest.starts_with('/'));
            if name.contains('$') {
                f.open = true;
            } else if name.starts_with('/') {
                f.takes.push(name);
            } else if let Some(rest) = home {
                f.takes.push(join(&here.home, rest));
            } else if !is_remote_target(&name) && !name.contains("://") {
                f.takes.push(join(&folder, &name));
            }
        }
        f.takes.retain(|p| !p.is_empty());
        // everything, or a language of patterns that sq does not speak
        let (known, odd): (Vec<String>, Vec<String>) = f.leaves.into_iter().map(|e| trimmed(&e)).partition(|e| {
            !e.contains('$') && !e.starts_with("re:") && !e.starts_with(['!', '+']) && !matches!(e.as_str(), "" | "*" | "**")
        });
        f.leaves = known;
        f.open |= !odd.is_empty();
        f
    }

    fn holds(&self, folder: &str) -> Held {
        let all = |p: &str| p.trim_matches('/').is_empty();
        let leaves = |e: &str| {
            if !e.starts_with('/') {
                // a name counts at any depth
                return covers(&format!("**/{}", e), folder);
            }
            // rsync counts from the folder that it copies
            covers(e, folder) || self.takes.iter().any(|p| covers(&join(p, e), folder))
        };
        if self.leaves.iter().any(|e| leaves(e)) {
            Held::LeavesOut
        } else if self.takes.iter().any(|p| !all(p) && (covers(p, folder) || within(p, folder))) {
            if self.open { Held::Perhaps } else { Held::Yes }
        } else if self.takes.iter().any(|p| all(p)) {
            Held::Perhaps
        } else {
            Held::No
        }
    }
}

/// `--exclude={/proc,/sys}` → `--exclude=/proc`, `--exclude=/sys`, the way bash does it.
fn braces(word: &str) -> Vec<String> {
    let parts = word.split_once('{').and_then(|(front, rest)| Some((front, rest.split_once('}')?)));
    match parts.filter(|(front, (list, _))| list.contains(',') && !front.ends_with('$') && word.len() < 1_024) {
        Some((front, (list, back))) => list.split(',').map(|item| format!("{}{}{}", front, item, back)).collect(),
        None => vec![word.to_string()],
    }
}

/// An exclude pattern without borg's prefix, and without what only means "and everything in it".
fn trimmed(pattern: &str) -> String {
    let p = ["pp:", "pf:", "sh:", "fm:"].iter().find_map(|start| pattern.strip_prefix(start)).unwrap_or(pattern);
    let mut p = p;
    while let Some(shorter) = ["/***", "/**", "/*", "/"].iter().find_map(|end| p.strip_suffix(end)) {
        p = shorter;
    }
    // `/*`: everything
    if p.is_empty() && !pattern.is_empty() { "*".to_string() } else { p.to_string() }
}

// ---------------------------------------------------------------------------------------------------------------------
// Would anybody notice
// ---------------------------------------------------------------------------------------------------------------------

/// Why a run ends well although an action of it failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Loss {
    /// `pg_dump … | gzip > x`
    Pipe,
    /// The script goes on.
    GoesOn,
    /// `pg_dump … && gzip x`, in the middle of a script with `set -e`.
    Chained,
    /// `pg_dump … || echo failed`
    Swallowed,
    /// `if pg_dump …; then echo ok; fi`
    Tested,
    /// `ExecStart=-/usr/bin/pg_dump …`
    Ignored,
    /// `SuccessExitStatus=1`
    Accepted,
    /// `[[ $? -eq 0 ]] || exit 1` in a script for `sh`.
    NotInSh(&'static str),
    /// `bash -c "pg_dump … ; exit $?"`
    TooEarly,
    /// `slot=$((day % 7))`, on the 8th of a month.
    Miscalculated,
    /// `if ! { pg_dump …; } >> log; then exit 1; fi`, where bash can't open `log`.
    Unopened,
}

/// What becomes of a run in which an action fails.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Fate {
    /// It ends with an error.
    Fails,
    #[default]
    Unclear,
    Lost(Loss),
}

impl Fate {
    /// Why a run without an error proves nothing. `None`: it does.
    fn doubt(self, tool: &str) -> Option<String> {
        let why = match self {
            Fate::Fails => return None,
            Fate::Unclear => return Some(format!("sq can't tell whether the run would end with an error if {} failed", tool)),
            Fate::Lost(loss) => match loss {
                Loss::Pipe => "a shell only looks at the last program of a pipe. In bash, set -o pipefail changes that",
                Loss::GoesOn => "the script goes on after it, and ends the way its last command does. set -e at its start changes that",
                Loss::Chained => "set -e does not look at a command in front of &&. A line of its own changes that",
                Loss::Swallowed => "what stands behind || hides it. An exit 1 there changes that",
                Loss::Tested => "the script asks for the result and goes on. An exit 1 there changes that",
                Loss::Ignored => "the unit is told to ignore it (ExecStart=-)",
                Loss::Accepted => "the unit takes the exit code of an error for a good one (SuccessExitStatus=)",
                Loss::TooEarly => {
                    return Some(format!(
                        "it would even if {} had failed: in double quotes and behind <<EOF, the shell around it puts in the value of $? \
                         before {} runs. In single quotes or behind <<'EOF' it is the right one",
                        tool, tool
                    ));
                }
                Loss::Miscalculated => {
                    return Some(format!(
                        "it can end like that without {}: when a calculation fails, bash leaves out the rest of the function or block around it. That \
                         happens with a 08 (10#$day is right), with a name that is not set there, and when it divides by 0",
                        tool
                    ));
                }
                Loss::Unopened => {
                    return Some(format!(
                        "it can end like that without {}: where bash can't open the file behind a block, as in ! {{ …; }} >> log, it leaves out \
                         the block, and the ! too. {{ …; }} >> log || exit 1 ends with an error",
                        tool
                    ));
                }
                Loss::NotInSh(what) => {
                    return Some(format!(
                        "it would even if {} had failed: sh runs it, and only bash knows {}. Run by bash, it would end with an error",
                        tool, what
                    ));
                }
            },
        };
        Some(format!("it would even if {} had failed: {}", tool, why))
    }

    /// The one that leaves more doubt.
    fn or_worse(self, other: Fate) -> Fate {
        let rank = |fate: Fate| match fate {
            Fate::Fails => 0,
            Fate::Unclear => 1,
            Fate::Lost(_) => 2,
        };
        if rank(other) > rank(self) { other } else { self }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Reading a job
// ---------------------------------------------------------------------------------------------------------------------

/// One thing a job saves.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Action {
    /// The program; `None`: only a name says "backup".
    pub tool: Option<&'static str>,
    /// The databases it is certainly for.
    pub names: Vec<String>,
    /// It is for one of these, or may hold them.
    pub perhaps: Vec<String>,
    /// It is told to leave their files out.
    pub leaves_out: Vec<String>,
    /// It saves something else: a database on another server, or other files.
    pub other: bool,
    /// sq can't tell which server it asks: that can be one on another machine.
    pub open: bool,
    pub scope: Scope,
    pub output: Output,
    pub fate: Fate,
    /// A run can end well that never got to it.
    pub skips: bool,
}

impl Action {
    pub fn made_for(&self, kind: Kind) -> bool {
        TOOLS.iter().any(|(name, kinds, _)| Some(*name) == self.tool && kinds.contains(&kind))
    }

    /// Made for databases, not for files of any kind.
    pub fn dumps(&self) -> bool {
        [Postgres, Mysql, Mongodb, Redis].into_iter().any(|k| self.made_for(k))
    }

    /// Why a run without an error does not prove that this was done, or that it is of any use.
    pub fn doubts(&self) -> Vec<String> {
        let Some(tool) = self.tool else {
            return Vec::new();
        };
        let output = match self.output {
            Output::Nowhere => Some(format!("nothing keeps what {} prints here", tool)),
            Output::Garbled => Some(format!(
                "docker exec -t adds bytes to what {} prints, and then it can't be read any more. Without the -t it is good",
                tool
            )),
            _ => None,
        };
        let skips = self.skips.then(|| format!("sq can't see whether the run got to {}: the script can end well without it", tool));
        output.into_iter().chain(self.fate.doubt(tool)).chain(skips).collect()
    }
}

/// What a command says about the server it asks.
#[derive(Debug, Default)]
struct Address {
    host: Option<String>,
    port: Option<String>,
    /// There is more to it that sq does not know.
    open: bool,
}

impl Reader<'_> {
    /// The compose project that a command works on.
    fn project(&self, words: &[&str]) -> Project {
        if let Some(own) = &self.project {
            return own.clone();
        }
        let Some(at) = words.iter().position(|w| matches!(base(w), "compose" | "docker-compose")) else {
            return Project::default();
        };
        let mut project = Project::default();
        let mut args = words[at + 1..].iter().copied();
        while let Some(a) = args.next() {
            let (name, value) = a.split_once('=').map_or((a, None), |(n, v)| (n, Some(v)));
            let mut value = || value.or_else(|| args.next()).unwrap_or("").to_string();
            let path = |p: String| if p.starts_with(['/', '$']) { p } else { join(&self.here().folder, &p) };
            match name {
                "-p" | "--project-name" => project.name = value(),
                "-f" | "--file" | "--project-directory" => project.paths.push(path(value())),
                _ if a.starts_with('-') => {}
                // `exec`: what follows is for the command in the container
                _ => break,
            }
        }
        if project.name.is_empty() {
            project.name = self.env("COMPOSE_PROJECT_NAME").flatten().unwrap_or("").to_string();
        }
        if project.paths.is_empty() {
            project.paths.extend(Some(self.here().folder.clone()).filter(|f| !f.is_empty()));
        }
        project
    }

    /// The system in which a program runs that has these words in front of it.
    fn inside<'w>(&self, front: &[&'w str]) -> Inside<'w> {
        let Some(at) = front.iter().position(|w| is_one_of(ELSEWHERE, base(w))) else {
            return if self.project.is_some() { Inside::New } else { Inside::Server };
        };
        if !is_one_of(DOCKER, base(front[at])) {
            return Inside::Unknown;
        }
        // `docker -H tcp://db1:2376 exec …`: the Docker of another machine
        let far = |host: &str| !host.is_empty() && !host.starts_with("unix:");
        let named = |context: &str| !matches!(context, "" | "default");
        let end = front[at + 1..].iter().position(|w| matches!(*w, "exec" | "run" | "compose")).map_or(front.len(), |n| at + 1 + n);
        let options = &front[at + 1..end];
        let option = |names: &[&str]| names.iter().find_map(|name| long(options, name));
        let set = |name: &str| self.env(name).map(|v| v.unwrap_or("$").to_string());
        let compose = base(front[at]) == "docker-compose";
        if option(&["-H", "--host"]).is_some_and(far)
            || option(&["-c", "--context"]).is_some_and(|c| !compose && named(c))
            || set("DOCKER_HOST").is_some_and(|h| far(&h))
            || set("DOCKER_CONTEXT").is_some_and(|c| named(&c))
        {
            return Inside::Unknown;
        }
        exec_targets(&front[at..]).first().map_or(Inside::New, |name| Inside::Container(name))
    }

    /// Where a dump program is told to connect to: by its arguments, its settings, or its environment.
    fn address(&self, tool: &str, kinds: &[Kind], front: &[&str], args: &[&str], inside: Inside) -> Address {
        if is_one_of(LOCAL, tool) {
            return Address::default();
        }
        // `docker exec -e PGHOST=db1`, `env PGHOST=db1`
        let given = |name: &str| {
            let word = |w: &'_ str| w.strip_prefix("--env=").or_else(|| w.strip_prefix("-e")).unwrap_or(w).to_string();
            front.iter().rev().find_map(|w| assignment(&word(w)).filter(|(n, _)| *n == name).map(|(_, value)| value.to_string()))
        };
        // the environment of this server ends at the door of a container
        let own = |name: &str| match self.env(name) {
            Some(value) => Some(value.map_or(format!("${}", name), String::from)),
            None => self.is_open().then(|| format!("${}", name)),
        };
        let env = |name: &str| given(name).or_else(|| own(name).filter(|_| inside == Inside::Server)).filter(|v| !v.is_empty());
        let mut to = Address { host: host_of(tool, args), port: port_of(tool, args), open: args.iter().any(|a| is_open_word(a)) };
        if kinds == [Postgres] {
            // a name in pg_service.conf stands for all of it
            to.open |= in_text(args, &["service"]).is_some() || (to.host.is_none() && env("PGSERVICE").is_some());
            to.host = to.host.or_else(|| env("PGHOSTADDR")).or_else(|| env("PGHOST"));
            to.port = to.port.or_else(|| env("PGPORT"));
        } else if is_one_of(MYSQL_CLIENTS, tool) {
            let named: Vec<&str> = ["--defaults-file", "--defaults-extra-file"].iter().filter_map(|name| long(args, name)).collect();
            let usual =
                ["~/.my.cnf", "/etc/my.cnf", "/etc/mysql/my.cnf"].into_iter().filter(|_| !has_long(args, "--defaults-file --no-defaults"));
            for (file, is_named) in named.iter().map(|f| (*f, true)).chain(usual.map(|f| (f, false))).filter(|_| inside == Inside::Server) {
                match self.setting(file) {
                    Some(text) => {
                        to.host = to.host.or_else(|| mysql_setting(text, "host"));
                        to.port = to.port.or_else(|| mysql_setting(text, "port"));
                    }
                    None => to.open |= is_named && to.host.is_none(),
                }
            }
            to.open |= has_long(args, "--login-path") && to.host.is_none();
            to.port = to.port.or_else(|| env("MYSQL_TCP_PORT"));
        } else if matches!(tool, "wp" | "mysqlsh") {
            // the server stands in wp-config.php, or in a form of its own
            to.open = true;
        } else if let Some(file) = long(args, "--config").filter(|_| tool == "mongodump" && to.host.is_none()) {
            let uri = self.setting(file).map(|text| text.lines().find_map(|l| l.trim().strip_prefix("uri:")).unwrap_or(""));
            match uri {
                Some(uri) => {
                    let (host, port) = uri.split_once("://").map_or(("", None), |(_, rest)| host_and_port(rest));
                    to.host = Some(host.to_string()).filter(|h| !h.is_empty());
                    to.port = port.map(String::from);
                }
                None => to.open = true,
            }
        }
        to
    }

    /// What a dump program saves. `front`: the words in front of it.
    fn dump(&self, tool: &'static str, kinds: &[Kind], front: &[&str], args: &[&str], output: Output) -> Action {
        let around: Vec<&str> = self.around.iter().map(String::as_str).collect();
        let front: Vec<&str> = around.iter().chain(front).copied().collect();
        let mut action = Action { tool: Some(tool), scope: scope_of(tool, args), ..Action::default() };
        action.output = match file_of(tool, args) {
            Some("/dev/null") => Output::Nowhere,
            Some(_) => Output::Kept,
            None if output == Output::Nowhere => output,
            // packed in the container, or no text from the start
            None if output == Output::Packed && has_terminal(&around) => Output::Garbled,
            None if !prints_text(tool, args) && has_terminal(&front) => Output::Garbled,
            None => Output::Kept,
        };
        if self.away {
            action.other = true;
            return action;
        }
        let (server, project, inside) = (self.server, self.project(&front), self.inside(&front));
        if inside == Inside::Unknown {
            let (names, perhaps) = server.meant(&front, &project);
            (action.perhaps, action.open) = ([names, perhaps].concat(), true);
            return action;
        }
        // `wal-g backup-push /var/lib/postgresql/17/main`
        if let Some(folder) = args.iter().find(|a| a.starts_with('/')).filter(|_| matches!(tool, "wal-g" | "wal-e")) {
            let of = |d: &&Database| d.data.iter().filter_map(super::Data::folder).any(|f| within(f, folder));
            action.names.extend(server.databases.iter().filter(of).map(|d| d.name.clone()));
            action.open = action.names.is_empty();
            return action;
        }
        let Address { host, port, open } = self.address(tool, kinds, &front, args, inside);
        let place = host.as_deref().map_or(Place::Same, |h| server.place(h));
        // `pg_dumpall --cluster 17/shop`, Debian's way to name one of several
        let cluster = long(args, "--cluster").or_else(|| self.env("PGCLUSTER").flatten()).filter(|_| kinds == [Postgres] && host.is_none());
        let host_network = front.windows(2).any(|w| matches!(w[0], "--network" | "--net") && w[1] == "host")
            || front.iter().any(|w| matches!(*w, "--network=host" | "--net=host"));
        let (names, perhaps) = match (inside, &place) {
            (_, Place::Elsewhere) => {
                action.other = true;
                return action;
            }
            (_, Place::Of(name)) => (vec![name.clone()], Vec::new()),
            // the name of a service
            (_, Place::Unknown) => server.meant(&["--host", host.as_deref().unwrap_or("")], &project),
            (Inside::Container(_), Place::Same) => server.meant(&front, &project),
            // `docker run --network container:shop-db-1`
            (Inside::New, Place::Same) if !host_network => server.meant(&front, &project),
            _ if cluster.is_some() => {
                let name = host_name(Postgres, "postgres", &format!("/var/lib/postgresql/{}", cluster.unwrap_or("")));
                (server.databases.iter().filter(|d| !d.container && d.name == name).map(|d| d.name.clone()).collect(), Vec::new())
            }
            _ => server.behind(kinds, host.as_deref(), port.as_deref()),
        };
        action.open = open;
        if names.is_empty() && perhaps.is_empty() {
            // nobody here. A container behind a variable can still be the only one there is
            let hidden = matches!((inside, &place), (Inside::Container(name), Place::Same) if name.contains('$'));
            action.other = !project.name.is_empty()
                && !project.name.contains('$')
                && server.databases.iter().all(|d| d.project != project.name)
                && self.project.is_none();
            action.open |= !hidden && !action.other;
        }
        (action.names, action.perhaps) = if action.open { (Vec::new(), [names, perhaps].concat()) } else { (names, perhaps) };
        action
    }

    /// What a program copies. `all`: with its name, and what stands in front of it.
    fn copy(&self, tool: &'static str, args: &[&str], all: &[&str]) -> Option<Action> {
        let files = Files::read(tool, args, self.here());
        let mut action = Action { tool: Some(tool), scope: Scope::Files, ..Action::default() };
        let words: Vec<&str> = self.around.iter().map(String::as_str).chain(all.iter().copied()).collect();
        (action.names, action.perhaps) = self.server.meant(&words, &self.project(&words));
        // `docker run -v /var/lib/docker/volumes/x/_data:/data alpine tar …`: the folders stand in front
        let front = all.len() - args.len();
        let mounted: Vec<&str> = pieces(&all[..front]).into_iter().filter(|w| w.starts_with('/')).collect();
        for db in self.server.databases.iter().filter(|d| !self.away && !action.names.contains(&d.name)).collect::<Vec<_>>() {
            for folder in db.data.iter().filter_map(super::Data::folder) {
                let held = files.holds(folder);
                if held == Held::Yes || mounted.iter().any(|m| m.len() > 1 && covers(m, folder)) {
                    action.names.push(db.name.clone());
                    break;
                }
                match held {
                    Held::Perhaps => action.perhaps.push(db.name.clone()),
                    Held::LeavesOut => action.leaves_out.push(db.name.clone()),
                    _ => {}
                }
            }
        }
        action.perhaps.retain(|n| !action.names.contains(n));
        let none = action.names.is_empty() && action.perhaps.is_empty();
        // what these save is on their command line: without a variable there, sq knows that it is something else
        action.other = self.away || (none && !files.open && matches!(tool, RSYNC | RCLONE | TAR | CP));
        let counts = match tool {
            TAR => files.packs && !none,
            RSYNC => files.sends || !none,
            CP => !none,
            _ => true,
        };
        counts.then_some(action)
    }
}

/// The databases that a job speaks about, whatever it does with them: certainly in its own commands, or else perhaps.
pub fn named(source: &Source, scripts: &[&Script], server: &Server) -> Meant {
    let folder = Some(source.here.folder.clone()).filter(|f| !f.is_empty() && *f != source.here.home);
    let project = Project { name: String::new(), paths: folder.into_iter().collect() };
    let (names, mut perhaps) = server.meant(&words(&source.text), &project);
    if names.is_empty() {
        // `docker exec shop-db-1 psql -c vacuum`: a script speaks about more than the one it saves
        let all: Vec<&str> = scripts.iter().flat_map(|s| words(&s.text)).collect();
        let (sure, more) = server.meant(&all, &project);
        perhaps.extend(sure.into_iter().chain(more).filter(|n| !perhaps.contains(n)).collect::<Vec<_>>());
    }
    (names, perhaps)
}

/// What a job of cron or systemd saves, itself or in the scripts it starts.
pub fn actions(source: &Source, scripts: &[&Script], server: &Server) -> Vec<Action> {
    let Told { mut list, foreign, odd } = read_job(source, scripts, server, As::Itself);
    let lost = |a: &Action| matches!(a.fate, Fate::Lost(_));
    let proves = |a: &Action| a.fate == Fate::Fails && !a.skips;
    // is this why nobody would notice it?
    let mut explain = |by: As, loss: Loss, doubted: &dyn Fn(&Action) -> bool, good: &dyn Fn(&Action) -> bool| {
        if !list.iter().any(doubted) {
            return;
        }
        let without = read_job(source, scripts, server, by).list;
        for action in list.iter_mut().filter(|a| doubted(a)) {
            let same = |a: &&Action| a.tool == action.tool && a.names == action.names && a.perhaps == action.perhaps;
            let mut others = without.iter().filter(same).peekable();
            if others.peek().is_some() && others.all(good) {
                (action.fate, action.skips) = (Fate::Lost(loss), action.skips && matches!(loss, Loss::NotInSh(_)));
            }
        }
    };
    for by in odd {
        let loss = if by == As::Turning { Loss::Unopened } else { Loss::Miscalculated };
        explain(by, loss, &|a| !proves(a), &proves);
    }
    if let Some(what) = foreign {
        explain(As::InBash, Loss::NotInSh(what), &lost, &|a| a.fate == Fate::Fails);
    }
    list
}

/// How a job is read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum As {
    Itself,
    /// As if bash ran all of it.
    InBash,
    /// As if no calculation in it could fail.
    Calculating,
    /// As if every `!` turned the result round.
    Turning,
}

/// What it says.
struct Told {
    list: Vec<Action>,
    /// Something that only bash knows, although dash has to run it.
    foreign: Option<&'static str>,
    /// What else hardly anybody knows about: how to read it as if there was no such thing.
    odd: Vec<As>,
}

fn read_job(source: &Source, scripts: &[&Script], server: &Server, how: As) -> Told {
    let mut reader = Reader::new(server, scripts, source);
    reader.how = how;
    // what the unit does not mind, and why
    let mut hidden: Vec<(std::ops::Range<usize>, Loss)> = Vec::new();
    if source.here.script.is_empty() {
        // each line of a crontab or a unit is a command of its own
        for (n, line) in source.text.lines().enumerate() {
            let from = reader.seen_until_now();
            reader.line(line);
            let of_line = from..reader.seen_until_now();
            if source.ignored.contains(&n) {
                hidden.push((of_line, Loss::Ignored));
            } else if source.accepted.contains(&n) {
                hidden.push((of_line, Loss::Accepted));
            }
        }
    } else {
        reader.script(&Script { path: format!("{}/job", source.here.script), text: source.text.clone() });
    }
    let texts: Vec<&str> = [source.text.as_str()].into_iter().chain(scripts.iter().map(|s| s.text.as_str())).collect();
    let (foreign, odd) = (reader.foreign, std::mem::take(&mut reader.odd));
    let mut list: Vec<Action> = Vec::new();
    for (n, mut action) in reader.found(&texts).into_iter().enumerate() {
        if let Some((_, why)) = hidden.iter().find(|(lines, _)| lines.contains(&n)).filter(|_| action.fate == Fate::Fails) {
            action.fate = Fate::Lost(*why);
        }
        // a loop over several databases of one server: each of them has to be saved, and the last one says nothing about
        // the others. Of a whole server, one good dump is enough
        let same = |a: &&mut Action| {
            let known = Action { fate: action.fate, skips: action.skips, ..(**a).clone() };
            matches!(action.scope, Scope::Part(_)) && known == action
        };
        match list.iter_mut().find(same) {
            Some(known) => (known.fate, known.skips) = (known.fate.or_worse(action.fate), known.skips || action.skips),
            None => list.push(action),
        }
    }
    Told { list, foreign, odd }
}

/// What a container made for backups saves.
pub fn container_actions(c: &docker::Container, server: &Server) -> Vec<Action> {
    let mut reader = Reader::new(server, &[], &Source::default());
    reader.project = Some(Project { name: c.project.clone(), paths: Vec::new() });
    let image = c.image.split('@').next().unwrap_or("").to_string();
    reader.container([image].into_iter().chain(c.cmdline.iter().cloned()).collect());
    reader.found(&[])
}

#[cfg(test)]
mod tests {
    use super::super::super::jobs::tests::{cron_source, no_scripts, unit, with_scripts};
    use super::super::jobs::{Read, Started};
    use super::super::net::Network;
    use super::super::proc::parse_found;
    use super::super::tests::{container_db, host_db};
    use super::*;

    /// A server with its own PostgreSQL, and one in a container of the project `shop`.
    struct Lab {
        databases: Vec<Database>,
        interfaces: Vec<Interface>,
        settings: Vec<(&'static str, &'static str)>,
    }

    impl Lab {
        fn new(databases: Vec<Database>) -> Self {
            let net = |addr: &str, prefix: u8| Network { addr: addr.parse().unwrap(), prefix };
            let interface =
                |name: &str, net: Network| Interface { name: name.into(), nets: vec![net], outside: name == "eth0", ..Default::default() };
            let interfaces = vec![
                interface("eth0", net("203.0.113.9", 24)),
                interface("br-1a2b", net("172.18.0.1", 16)),
                interface("eth1", net("10.0.0.2", 24)),
            ];
            Lab { databases, interfaces, settings: Vec::new() }
        }

        fn server(&self) -> Server<'_> {
            Server { databases: &self.databases, interfaces: &self.interfaces, hostname: "web1", ..Server::default() }
        }

        fn read(&self, source: &Source, read: Read) -> Vec<Action> {
            let started = Started::read(std::slice::from_ref(source), read);
            let mut server = self.server();
            let first = actions(source, &started.by(source), &server);
            let wanted = std::mem::take(server.settings.wanted.get_mut());
            // like the script that reads them: a file that is not there is empty, and one can be unreadable
            let files = wanted.into_iter().map(|(_, path)| path).filter(|path| !path.contains("unreadable"));
            let text = |path: &String| self.settings.iter().find(|(p, _)| p == path).map(|(_, t)| t.to_string()).unwrap_or_default();
            if !server.settings.add(files.map(|path| (path.clone(), text(&path)))) {
                return first;
            }
            actions(source, &started.by(source), &server)
        }

        fn cron(&self, command: &str) -> Vec<Action> {
            self.read(&cron_source("/etc/cron.d/jobs", &format!("17 3 * * * root {}", command)), &no_scripts)
        }

        /// What the script of a timer does.
        /// One for bash, when its first line says nothing else.
        fn script(&self, text: &str) -> Vec<Action> {
            let text = if text.starts_with("#!") { text.to_string() } else { format!("#!/bin/bash\n{}", text) };
            self.read(&unit("/opt/dump.sh", ""), &with_scripts(&[("/opt/dump.sh", &text)]))
        }

        fn names(&self, command: &str) -> Vec<String> {
            self.cron(command).into_iter().flat_map(|a| a.names).collect()
        }
    }

    fn shop() -> Database {
        Database { addresses: vec!["172.18.0.5".into()], ports: vec![5433], ..container_db("shop-db-1", Postgres, "db", "shop_pgdata") }
    }

    fn blog() -> Database {
        container_db("blog-db-1", Postgres, "db", "blog_pgdata")
    }

    fn lab() -> Lab {
        Lab::new(vec![host_db("postgres", Postgres, "/var/lib/postgresql/17/main"), shop()])
    }

    /// The first dump in a script.
    fn dump_in(text: &str) -> Action {
        lab().script(text).into_iter().find(|a| a.tool == Some("pg_dumpall")).unwrap_or_else(|| panic!("no dump: {}", text))
    }

    fn fate(text: &str) -> Fate {
        dump_in(text).fate
    }

    #[test]
    fn test_programs() {
        let lab = lab();
        let tools = |command: &str| lab.cron(command).iter().filter_map(|a| a.tool).collect::<Vec<_>>();
        for (command, expected) in [
            ("PGPASSWORD=x /usr/bin/pg_dump -h localhost shop | gzip > /srv/x.gz", &["pg_dump"][..]),
            ("restic backup /srv && restic forget --prune", &["restic"]),
            ("borgmatic --verbosity 0", &["borgmatic"]),
            ("borg create ::{now} /srv; borg prune; borg check", &["borg"]),
            ("nice -n 19 ionice -c3 /opt/restic/restic -r /mnt/r backup /srv", &["restic"]),
            ("docker run --rm -v /srv:/data restic/restic:0.18 backup /data", &["restic"]),
            ("docker run --rm -v /srv:/data registry.example.com:5000/x/restic@sha256:ab backup /data", &["restic"]),
            ("rclone sync /srv remote:x", &["rclone"]),
            ("rclone mount remote:x /mnt", &[]),
            ("rsync -a /srv/www backup@203.0.113.7:/srv", &["rsync"]),
            ("rsync -a \"$SRC\" \"${HOST}:/srv\"", &["rsync"]),
            ("rsync -a /srv/a /srv/b", &[]),
            ("rsync -a /var/lib/postgresql/ /mnt/disk2/", &["rsync"]),
            ("tar czf /mnt/pg.tgz /var/lib/postgresql/17", &["tar"]),
            ("tar czf /mnt/etc.tgz /etc", &[]),
            // taking something out of an archive saves nothing
            ("tar xzf /mnt/pg.tgz -C /var/lib/postgresql/17", &[]),
            // what a program does besides
            ("pgbackrest --stanza=main check", &[]),
            ("pgbackrest --stanza=main --type=full backup", &["pgbackrest"]),
            ("restic forget --path /var/lib/postgresql", &[]),
            ("test -x /usr/bin/barman && /usr/bin/barman -q cron", &[]),
            ("barman backup main", &["barman"]),
            // only spoken about, or a folder with such a name
            ("which pg_dump; echo pg_dump failed; command -v restic; test -x /usr/bin/borg", &[]),
            ("rsync -a /srv/www store:/backup/restic", &["rsync"]),
            ("rsync -a /srv/www borg@store:www", &["rsync"]),
            ("chown -R borg /srv/borg", &[]),
            ("pg_dump --version", &[]),
        ] {
            assert_eq!(tools(command), expected, "{}", command);
        }
    }

    #[test]
    fn test_which_database() {
        let lab = lab();
        for (command, expected) in [
            ("docker exec shop-db-1 pg_dump -U postgres shop", "shop-db-1"),
            ("docker exec -i -u postgres shop-db-1 sh -c 'pg_dump shop | gzip' > /srv/x.gz", "shop-db-1"),
            ("docker compose -f /opt/shop/compose.yml exec -T db pg_dump -U postgres", "shop-db-1"),
            ("cd /opt/shop && docker compose exec -T -u postgres db pg_dumpall", "shop-db-1"),
            ("docker run --rm --network container:shop-db-1 postgres:17 pg_dumpall", "shop-db-1"),
            ("docker run --rm -e PGPASSWORD=x postgres:17 pg_dumpall -h 172.18.0.5", "shop-db-1"),
            // the port decides on this server
            ("pg_dumpall -h 127.0.0.1 -p 5433 -U postgres", "shop-db-1"),
            ("pg_dump postgresql://shop:pw@localhost:5433/shop", "shop-db-1"),
            ("PGHOST=203.0.113.9 PGPORT=5433 pg_dumpall", "shop-db-1"),
            // `db` and `postgres` here are a database and an account: the server without a container
            ("pg_dump -U postgres db", "postgres"),
            ("su - postgres -c pg_dumpall > /srv/x", "postgres"),
            ("sudo -u postgres pg_dumpall -h /var/run/postgresql", "postgres"),
            ("pg_dumpall -h web1.example.com", "postgres"),
            // folders
            ("restic backup /var/lib/docker/volumes/shop_pgdata", "shop-db-1"),
            ("restic backup /var/lib/docker/volumes", "shop-db-1"),
            ("restic backup /var/lib", "postgres shop-db-1"),
            ("restic backup '/var/lib/*/volumes'", "shop-db-1"),
            ("cd /var/lib && tar czf /mnt/x.tgz postgresql", "postgres"),
            ("tar czf /mnt/x.tgz -C /var/lib/docker volumes", "shop-db-1"),
            ("docker run --rm -v shop_pgdata:/data -v /mnt:/b alpine tar czf /b/x.tgz /data", "shop-db-1"),
            ("docker run --rm -v /var/lib/postgresql:/data:ro alpine tar czf /b/x.tgz /data", "postgres"),
            ("restic backup /var/lib/docker/volumes/shop_pg", ""),
            ("cd / && restic backup etc home", ""),
            ("tar czf /mnt/x.tgz -C / etc", ""),
        ] {
            assert_eq!(lab.names(command).join(" "), expected, "{}", command);
        }
        // by a variable, or in a loop
        let script = |text: &str| lab.script(text).into_iter().flat_map(|a| a.names).collect::<Vec<_>>();
        assert_eq!(script("C=shop-db-1\ndocker exec $C pg_dumpall > /srv/x"), ["shop-db-1"]);
        assert_eq!(script("docker exec \"$1\" pg_dumpall > /srv/x\n# shop-db-1 is the first word\n"), Vec::<String>::new());
        assert_eq!(script("for c in web shop-db-1; do docker exec $c pg_dumpall > /srv/$c; done"), ["shop-db-1"]);
        assert_eq!(script("DATA=/var/lib/postgresql\nfor d in $DATA; do rsync -a $d /mnt; done"), ["postgres"]);
        // two servers on two ports: nobody can tell
        let mut two = lab.databases.clone();
        two.push(host_db("postgres-shop", Postgres, "/var/lib/postgresql/17/shop"));
        let list = Lab::new(two).cron("pg_dumpall");
        assert!(list[0].names.is_empty() && !list[0].other, "{:?}", list);
    }

    #[test]
    fn test_a_service_name_in_two_projects() {
        let lab = Lab::new(vec![shop(), blog()]);
        let of = |command: &str| lab.cron(command).into_iter().map(|a| (a.names, a.perhaps)).next().unwrap();
        let named = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        let blog = (named(&["blog-db-1"]), named(&[]));
        assert_eq!(of("docker compose -f /opt/blog/compose.yml exec -T db pg_dump -U postgres"), blog);
        assert_eq!(of("cd /opt/blog/ && docker compose exec -T db pg_dump -U postgres"), blog);
        assert_eq!(of("docker compose -p blog exec -T db pg_dump -U postgres"), blog);
        assert_eq!(of("docker compose --project-directory=/opt/blog exec -T db pg_dump -U postgres"), blog);
        assert!(lab.cron("docker-compose -p other exec -T db pg_dump -U postgres")[0].other);
        // nobody said which one
        let both = (named(&[]), named(&["shop-db-1", "blog-db-1"]));
        assert_eq!(of("docker compose -f $FILE exec -T db pg_dump -U postgres"), both);
        // the unit's own folder says it
        let source = unit("/usr/bin/docker compose exec -T db pg_dumpall", "WorkingDirectory=/opt/shop\n");
        assert_eq!(lab.read(&source, &no_scripts)[0].names, ["shop-db-1"]);
    }

    #[test]
    fn test_what_is_left_out() {
        let lab = lab();
        let of = |command: &str| {
            let a = lab.cron(command).remove(0);
            let part =
                |what: &str, names: Vec<String>| if names.is_empty() { String::new() } else { format!("{}: {}. ", what, names.join(" ")) };
            (part("names", a.names) + &part("perhaps", a.perhaps) + &part("not", a.leaves_out)).trim().to_string()
        };
        for (command, expected) in [
            ("restic backup / --exclude /var/lib/docker --exclude /var/lib/postgresql", "not: postgres shop-db-1."),
            ("restic backup / --exclude=/var/lib/docker", "perhaps: postgres. not: shop-db-1."),
            ("restic backup / -e /var/lib/docker/**", "perhaps: postgres. not: shop-db-1."),
            ("restic backup /etc /home --exclude /var/lib/docker", "not: shop-db-1."),
            ("restic backup /var/lib --exclude-file /etc/x", "perhaps: postgres shop-db-1."),
            ("restic backup --files-from /etc/list /var/lib", "perhaps: postgres shop-db-1."),
            ("borg create -e pp:/var/lib/docker r::{now} /var", "names: postgres. not: shop-db-1."),
            ("borg create --exclude 'sh:/var/lib/docker/**' r::{now} /var", "names: postgres. not: shop-db-1."),
            ("rsync -a --exclude docker /var/lib/ store:/x", "names: postgres. not: shop-db-1."),
            ("rsync -a --exclude=/docker/ /var/lib/ store:/x", "names: postgres. not: shop-db-1."),
            ("rsync -a --exclude={/proc/*,/sys/*,/var/lib/docker/*} / store:/x", "perhaps: postgres. not: shop-db-1."),
            ("rsync -a -f 'merge /etc/x' --filter '- /x' /var/lib/ store:/x", "perhaps: postgres shop-db-1."),
            ("tar czf /mnt/x.tgz --exclude=docker /var/lib", "names: postgres. not: shop-db-1."),
            ("tar czf /mnt/x.tgz --exclude '*.sock' /var/lib", "names: postgres shop-db-1."),
            ("restic backup /", "perhaps: postgres shop-db-1."),
            ("restic backup $FOLDERS", ""),
        ] {
            assert_eq!(of(command), expected, "{}", command);
        }
        assert!(lab.cron("tar czf x.tgz / --exclude /var/lib").is_empty());
    }

    #[test]
    fn test_something_else_is_saved() {
        let lab = lab();
        let other = |command: &str| lab.cron(command)[0].other;
        for command in [
            "pg_dump -h db.example.com shop",
            "pg_dump --host=db.example.com shop",
            "pg_dump postgresql://user:pw@db.example.com:5432/shop",
            "pg_dumpall -h 10.0.0.5",
            "pg_dumpall -d 'host=10.0.0.5 user=x'",
            "PGHOST=10.0.0.5 pg_dumpall",
            "mongodump --host rs0/10.0.0.5:27017,10.0.0.6",
            "ssh db1 pg_dumpall > /srv/db1.sql",
            "ssh -i /root/key -p 2222 root@db1 'pg_dumpall | gzip' > /srv/db1.gz",
            "rsync -a /srv/www store.example.com:/srv",
            "rclone sync /srv/www remote:www",
        ] {
            assert!(other(command), "{}", command);
        }
        for command in [
            "pg_dump -h 127.0.0.1 shop",
            "pg_dump -h 10.0.0.2 shop",
            "pg_dump -h $DB_HOST shop",
            "pg_dump -h db shop",
            "pg_dump -h 172.18.0.77 shop",
            "rsync -a /var/lib/ store.example.com:/srv",
            "rsync -a $FOLDERS store.example.com:/srv",
            "restic backup /srv/www",
        ] {
            assert!(!other(command), "{}", command);
        }
        // both of them
        let two = lab.cron("pg_dump shop && pg_dump -h db.example.com shop");
        assert_eq!(two.iter().map(|a| a.other).collect::<Vec<_>>(), [false, true]);
    }

    #[test]
    fn test_how_much() {
        let lab = lab();
        let scope = |command: &str| lab.cron(command)[0].scope.clone();
        for command in [
            "pg_dumpall -U postgres --clean -f /x",
            "pg_basebackup -D /srv/b -Ft -z",
            "mysqldump --all-databases -uroot -psecretd",
            "mysqldump -A",
            "mongodump --gzip --archive=/x",
            "mongodump --uri mongodb://root:pw@localhost:27017/?authSource=admin",
            "mydumper -o /srv/b",
        ] {
            assert_eq!(scope(command), Scope::Whole, "{}", command);
        }
        for (command, why) in [
            ("pg_dump shop", "saves one database"),
            ("pg_dump -s shop", "only the structure"),
            ("pg_dumpall --globals-only", "only the accounts"),
            ("pg_dumpall -g", "only the accounts"),
            ("pg_dumpall --exclude-database=x", "leaves databases out"),
            ("pg_dumpall --filter /etc/pg.filter -f /x", "leaves databases out"),
            ("pg_dumpall --no-data", "only the structure"),
            ("pg_dumpall --statistics-only", "only the structure"),
            ("pg_dumpall --no-schema", "only the data"),
            ("mysqldump --all-databases --ignore-database=shop", "leaves databases out"),
            ("mysqldump --all-databases --where=1=0", "only some rows"),
            ("mysqldump -A -t", "only the data"),
            ("xtrabackup --backup --databases-exclude=shop --target-dir=/x", "only what it names"),
            ("xtrabackup --backup --target-dir=/x --incremental-basedir=/full", "only what changed"),
            ("pg_basebackup -D /x --incremental=/full/backup_manifest", "only what changed"),
            ("pg_basebackup -i /full/backup_manifest -D /x", "only what changed"),
            ("pg_basebackup -D /x -X none", "the log of changes out"),
            ("pg_basebackup -t blackhole -X fetch", "throws the copy away"),
            ("mysqldump shop", "only the databases it names"),
            ("mysqldump --databases shop blog", "only the databases it names"),
            ("mysqldump --no-data --all-databases", "only the structure"),
            ("mongodump -d shop", "one database"),
            ("mongodump --uri=mongodb://localhost/shop", "one database"),
            ("pg_receivewal -D /srv/wal", "log of changes"),
        ] {
            assert!(matches!(scope(command), Scope::Part(text) if text.contains(why)), "{}: {:?}", command, scope(command));
        }
        assert_eq!(scope("restic backup /var/lib/postgresql"), Scope::Files);
        // what these save is in their settings
        for command in ["barman backup main", "pgbackrest --stanza=main backup", "autopostgresqlbackup", "wal-g backup-push"] {
            assert_eq!(scope(command), Scope::Unclear, "{}", command);
        }
        assert_eq!(scope("wal-g backup-push /var/lib/postgresql/17/main"), Scope::Whole);
    }

    /// Does a run in which the dump fails end with an error?
    #[test]
    fn test_would_anybody_notice() {
        use Loss::{Chained, GoesOn, Pipe, Swallowed, Tested};
        for text in [
            "pg_dumpall > /srv/x",
            "pg_dumpall > /srv/x && gzip /srv/x",
            "pg_dumpall > /srv/x\nexit $?",
            "pg_dumpall > /srv/x || exit 1\nfind /srv -delete",
            "pg_dumpall > /srv/x || { echo failed; exit 1; }\nfind /srv -delete",
            "die() { echo \"$1\"; exit 1; }\npg_dumpall > /srv/x || die no\nfind /srv -delete",
            "set -e\npg_dumpall > /srv/x\nfind /srv -delete",
            "#!/bin/bash -e\npg_dumpall > /srv/x\nfind /srv -delete",
            "set -e\nif [ -d /srv ]; then\n  pg_dumpall > /srv/x\nfi\nls",
            "set -e\npg_dumpall > /srv/x || (echo failed; exit 1)\nls",
            "set -o pipefail\npg_dumpall | gzip > /srv/x",
            "set -euo pipefail\npg_dumpall | gzip > /srv/x\nfind /srv -delete",
            "#!/bin/bash\nset -e -o pipefail\ndump() {\n  pg_dumpall | gzip > /srv/x\n}\ndump\nls",
            "if ! pg_dumpall > /srv/x; then\n  echo failed\n  exit 1\nfi\nls",
            "if pg_dumpall > /srv/x; then echo ok; else exit 1; fi",
            "dump() { pg_dumpall > /srv/x || return 1; echo ok; }\ndump || exit 1\nls",
            "dump() { pg_dumpall > /srv/x || return 1; echo ok; }\ndump",
            "bash -c 'set -o pipefail; pg_dumpall | gzip > /srv/x'",
            "out=$(pg_dumpall)",
            "bash -e -c 'pg_dumpall > /srv/x; ls'",
            "{ pg_dumpall > /srv/x; } || exit 1\nls",
            "set -e\n(\n  pg_dumpall > /srv/x\n  ls\n)\nls",
            // the script keeps the result for later
            "pg_dumpall > /srv/x\nif [ $? -ne 0 ]; then echo failed; exit 1; fi\nls",
            "pg_dumpall > /srv/x\nrc=$?\nls\n[ $rc -eq 0 ] || exit $rc\nls",
            "pg_dumpall > /srv/x\nrc=$?\nrm -f /run/x.lock\nexit $rc",
            "FAILED=0\nfor i in 1 2; do\n  pg_dumpall > /srv/$i || FAILED=1\ndone\nexit $FAILED",
            "errors=0\nwhile read -r i; do\n  pg_dumpall > /srv/$i || ((errors++))\ndone < /etc/list\n[ $errors -eq 0 ] || exit 1",
            "errors=0\npg_dumpall > /srv/x || errors=$((errors + 1))\nls\nif [ \"$errors\" -gt 0 ]; then exit 1; fi",
            "ok=true\npg_dumpall > /srv/x || ok=false\nls\n$ok || exit 1",
            "dump() { local rc=0; pg_dumpall > /srv/x || rc=$?; ls; return $rc; }\ndump || exit 1\nls",
            // who cleans up at the end does not change it
            "set -e\ntrap 'rm -f /run/x.lock' EXIT\npg_dumpall > /srv/x\nls",
            "end() { rc=$?; rm -f /run/x.lock; exit $rc; }\ntrap end EXIT\nset -e\npg_dumpall > /srv/x\nls",
            "trap 'echo failed; exit 1' ERR\npg_dumpall > /srv/x\nls",
            "set -Eeuo pipefail\nbad() { rc=$?; echo \"$rc\"; exit $rc; }\ntrap bad ERR\ndump() { pg_dumpall | gzip > /srv/x; ls; }\ndump",
            // a trap that a function sets stays behind it
            "watch_out() { trap 'exit 1' ERR; }\nwatch_out\npg_dumpall > /srv/x\nls",
            // loops with braces, and numbers and lists as only bash writes them
            "for i in a b; { pg_dumpall > /srv/$i || exit 1; }\nls",
            "for ((i = 0; i < 2; i++)) { pg_dumpall > /srv/$i || exit 1; }\nls",
            "n=$[ (1 + 2) * 3 ]\npg_dumpall > /srv/x || exit 1\nls",
            "declare -A sizes\nsizes[a b]=1\nsizes[c]+=2\npg_dumpall > /srv/x || exit 1\nls",
        ] {
            assert_eq!(fate(text), Fate::Fails, "{}", text);
        }
        for (text, loss) in [
            ("pg_dumpall | gzip > /srv/x", Pipe),
            ("set -e\npg_dumpall | gzip > /srv/x", Pipe),
            ("set -e\ndocker exec shop-db-1 pg_dumpall -U postgres \\\n  | zstd > /srv/x || exit 1", Pipe),
            ("sh -c 'pg_dumpall | gpg -e -r me | gzip > /srv/x'", Pipe),
            ("{ pg_dumpall; } | gzip > /srv/x", Pipe),
            ("pg_dumpall > /srv/x\nfind /srv -delete", GoesOn),
            ("pg_dumpall > /srv/x; echo done", GoesOn),
            ("set -o pipefail\npg_dumpall | gzip > /srv/x\nls", GoesOn),
            ("dump() { pg_dumpall > /srv/x; }\ndump\nls", GoesOn),
            // `return 1` only ends the function
            ("dump() { pg_dumpall > /srv/x || return 1; echo ok; }\ndump\nls", GoesOn),
            // … and `( … )` is a shell of its own
            ("pg_dumpall > /srv/x || (echo failed; exit 1)\nls", GoesOn),
            ("for c in a b; do pg_dumpall -h $c > /srv/$c; done", GoesOn),
            ("sh -c 'pg_dumpall > /srv/x'\nls", GoesOn),
            ("set -e\npg_dumpall > /srv/x && gzip /srv/x\nls", Chained),
            ("pg_dumpall > /srv/x || echo failed", Swallowed),
            ("pg_dumpall > /srv/x || true", Swallowed),
            ("say() { curl https://example.com; }\npg_dumpall > /srv/x || say failed\nls", Swallowed),
            ("if pg_dumpall > /srv/x; then echo ok; else echo failed; fi", Tested),
            // `set -e` rests where somebody asks for the result, however far in
            ("( set -e; pg_dumpall > /srv/x; ls ) || exit 1", GoesOn),
            ("dump() { set -e; pg_dumpall > /srv/x; ls; }\nif dump; then ls; fi", GoesOn),
            // … and in `$( … )`; the options of the first line only count when the script is started by itself
            ("set -e\nout=$(pg_dumpall > /srv/x; ls)\nls", GoesOn),
            // a shell of its own
            ("set -eo pipefail\nbash -c 'pg_dumpall | gzip > /srv/x'\nls", Pipe),
            ("{ set -e; pg_dumpall > /srv/x; ls; } | tee /var/log/x", Pipe),
            ("echo a | while read -r i; do pg_dumpall > /srv/x; done | cat", Pipe),
            ("pg_dumpall > /srv/x\nset -e\nls", GoesOn),
            ("pg_dumpall > /srv/x\nrc=$?\nrc=0\nexit $rc", GoesOn),
            ("FAILED=0\nfor i in $LIST; do\n  FAILED=0\n  pg_dumpall > /srv/$i || FAILED=1\ndone\nexit $FAILED", Swallowed),
            ("pg_dumpall > /srv/x || (FAILED=1)\nexit ${FAILED:-0}", Swallowed),
            // … but it comes too late for the call of this function
            ("dump() { trap 'exit 1' ERR; [ -d /srv ]; }\npg_dumpall > /srv/x\ndump\nls", GoesOn),
            // functions and shells further in don't have it without `set -E`
            ("trap 'exit 1' ERR\ndump() { pg_dumpall > /srv/x; ls; }\ndump", GoesOn),
        ] {
            assert_eq!(fate(text), Fate::Lost(loss), "{}", text);
        }
        for text in [
            "pg_dumpall | gzip > /srv/x\n[ ${PIPESTATUS[0]} -eq 0 ] || exit 1",
            "pg_dumpall > /srv/x\n[ -s /srv/x ] || exit 1",
            "pg_dumpall > /srv/x &\nwait",
            "pg_dumpall > /srv/x && ls &\nwait",
            "case $1 in\n  dump) pg_dumpall > /srv/x ;;\n  *) exit 2 ;;\nesac",
            "echo \"$(pg_dumpall)\"",
            "while ! pg_dumpall > /srv/x; do sleep 1; done",
            "pg_dumpall > /srv/x || errors+=(x)\n[ ${#errors[@]} -eq 0 ] || exit 1",
            "end() { rm -f /run/x.lock; exit $?; }\ntrap end EXIT\nset -e\npg_dumpall > /srv/x",
            "trap '[ -t 1 ] || exit 1' ERR\npg_dumpall > /srv/x\nls",
            // on some ways only: a trap, `set -E`, and another trap on each of two ways
            "[ -t 1 ] || trap 'exit 1' ERR\npg_dumpall > /srv/x\nls",
            "while read -r i; do trap 'exit 1' ERR; done < /etc/list\npg_dumpall > /srv/x\nls",
            "[ -t 1 ] && set -E\ntrap 'exit 1' ERR\ndump() { pg_dumpall > /srv/x; ls; }\ndump",
            "if [ -t 1 ]; then trap 'echo no' ERR; else trap 'exit 1' ERR; fi\npg_dumpall > /srv/x\nls",
            // a function without braces, a bracket that closes nothing, and a number that dash takes for a here-document
            "f() for i in a; do pg_dumpall > /srv/$i || exit 1; done\nf",
            "pg_dumpall > /srv/x || exit 1\nls )\nls",
            "#!/bin/sh\n((n = 1 << 2))\npg_dumpall > /srv/x || exit 1\nls",
        ] {
            assert_eq!(fate(text), Fate::Unclear, "{}", text);
        }
        let itself = |command: &str| {
            let text = "#!/bin/bash -e\npg_dumpall > /srv/x\nls";
            lab().read(&unit(command, ""), &with_scripts(&[("/opt/dump.sh", text)]))[0].fate
        };
        assert_eq!((itself("/opt/dump.sh"), itself("/bin/bash /opt/dump.sh")), (Fate::Fails, Fate::Lost(GoesOn)));
        // the unit itself
        let of = |source: Source| lab().read(&source, &no_scripts)[0].fate;
        assert_eq!(of(unit("/usr/bin/pg_dumpall -f /srv/x", "")), Fate::Fails);
        assert_eq!(of(unit("/bin/sh -c pg_dumpall | gzip > /srv/x", "")), Fate::Lost(Pipe));
        let dump = || unit("/usr/bin/pg_dumpall -f /srv/x", "");
        assert_eq!(of(Source { ignored: vec![0], ..dump() }), Fate::Lost(Loss::Ignored));
        assert_eq!(of(Source { accepted: vec![0], ..dump() }), Fate::Lost(Loss::Accepted));
        // the folder can be there already, and that is all the unit ignores
        let two = Source { ignored: vec![0], text: "/usr/bin/mkdir /srv/b\n/usr/bin/pg_dumpall -f /srv/b/x".into(), ..dump() };
        assert_eq!(of(two), Fate::Fails);
        assert!(Fate::Fails.doubt("x").is_none() && Fate::Unclear.doubt("x").is_some());
    }

    /// `sh` is dash: what only bash knows is a program there that it can't find, and the script goes on.
    #[test]
    fn test_scripts_for_bash_that_sh_runs() {
        use Loss::{GoesOn, NotInSh};
        // as it is, also without a first line that names a shell
        let as_is = |text: &str| {
            let list = lab().read(&unit("/opt/dump.sh", ""), &with_scripts(&[("/opt/dump.sh", text)]));
            list.into_iter().find(|a| a.tool == Some("pg_dumpall")).unwrap().fate
        };
        for (text, word) in [
            ("pg_dumpall > /srv/x\nif [[ $? -ne 0 ]]; then echo failed; exit 1; fi\nls", "[[ … ]]"),
            ("pg_dumpall > /srv/x\nrc=$?\n[[ $rc != 0 ]] && exit $rc\nls", "[[ … ]]"),
            ("failed=0\npg_dumpall > /srv/x || failed=1\n[ $failed == 1 ] && exit 1\nls", "== in [ … ]"),
            ("failed=0\npg_dumpall > /srv/x || ((failed++))\nls\n[ $failed -eq 0 ] || exit 1", "(( … ))"),
            ("failed=0\npg_dumpall > /srv/x || ((failed=1))\nls\n[ $failed -eq 0 ] || exit 1", "(( … ))"),
            ("failed=0\npg_dumpall > /srv/x || let failed+=1\nls\n[ $failed -eq 0 ] || exit 1", "let"),
            ("pg_dumpall > /srv/x\nif (( $? != 0 )); then exit 1; fi\nls", "(( … ))"),
            ("trap 'echo failed; exit 1' ERR\npg_dumpall > /srv/x\nls", "trap … ERR"),
            // it takes `&` for the end of the command, and nobody waits for that
            ("set -e\npg_dumpall -f /srv/x &>> /var/log/x\nls", "&>"),
            ("pg_dumpall -f /srv/x &> /var/log/x", "&>"),
            ("dump() { pg_dumpall > /srv/x; }\nif ! dump || [[ ! -s /srv/x ]]; then exit 1; fi\nls", ""),
        ] {
            assert_eq!(fate(&format!("#!/bin/bash\n{}", text)), Fate::Fails, "{}", text);
            for first in ["#!/bin/sh", "#! /bin/dash", "#!/usr/bin/env sh", "# none"] {
                let expected = if word.is_empty() { Fate::Fails } else { Fate::Lost(NotInSh(word)) };
                assert_eq!(as_is(&format!("{}\n{}", first, text)), expected, "{}\n{}", first, text);
            }
        }
        // the ones that don't matter for the dump, and scripts that sh understands
        for text in [
            "set -e\npg_dumpall > /srv/x\nls",
            "[[ $1 == -v ]] && echo on\nset -e\npg_dumpall > /srv/x\nls",
            "if [ \"$1\" == \"-v\" ]; then set -x; fi\npg_dumpall > /srv/x || exit 1\nls",
            "pg_dumpall > /srv/x 2>&1 || exit 1\nls >/dev/null 2>&1",
        ] {
            assert_eq!(fate(&format!("#!/bin/sh\n{}", text)), Fate::Fails, "{}", text);
        }
        // `return` outside of a function ends dash. bash complains, and goes on with an error that `set -e` sees
        let returns = "pg_dumpall > /srv/x || return 1\nls";
        assert_eq!((fate(&format!("#!/bin/sh\n{}", returns)), fate(returns)), (Fate::Fails, Fate::Lost(GoesOn)));
        assert_eq!(fate("pg_dumpall > /srv/x || return 1"), Fate::Fails);
        assert_eq!(fate("set -e\npg_dumpall > /srv/x || return 1\nls"), Fate::Fails);
        assert_eq!(fate("save() { pg_dumpall > /srv/x || return 1; ls; }\nsave"), Fate::Fails);
        assert_eq!(fate("save() { (pg_dumpall > /srv/x || return 1; ls) || exit 1; }\nsave\nls"), Fate::Fails);
        assert_eq!(fate("save() { ls; }\nsave\npg_dumpall > /srv/x || return 1\nls"), Fate::Lost(GoesOn));
        // the variable stays as it was
        let adds = "failed=\npg_dumpall > /srv/x || failed+=x\nls\n[ -z \"$failed\" ] || exit 1";
        assert_eq!((as_is(&format!("#!/bin/sh\n{}", adds)), fate(adds)), (Fate::Lost(GoesOn), Fate::Unclear));
        // dash does not know this word, and runs what stands in there at once
        let named = "function save {\n  pg_dumpall > /srv/x || exit 1\n}\nsave";
        assert_eq!((fate(&format!("#!/bin/sh\n{}", named)), fate(named)), (Fate::Unclear, Fate::Fails));
        assert_eq!(fate(&format!("#!/bin/sh\n{}\nls &> /dev/null", named)), Fate::Unclear);
        // that ends every run before the dump
        assert_eq!(fate("#!/bin/sh\nset -e\ntrap 'exit 1' ERR\npg_dumpall > /srv/x\nls"), Fate::Unclear);
        assert_eq!(fate("#!/bin/sh\npg_dumpall > /srv/x\n[[ $? -ne 0 ]] && echo failed\nls"), Fate::Lost(GoesOn));
        // a variable that is empty there
        assert_ne!(fate("#!/bin/sh\npg_dumpall | gzip > /srv/x\n[ $PIPESTATUS -ne 0 ] && exit 1\nls"), Fate::Fails);
        // the trap for the end is behind the word that stops dash
        let end = "end() { rm -f /run/x.lock; exit 0; }\ntrap end SIGINT EXIT\npg_dumpall > /srv/x || exit 1\nls";
        assert_eq!((fate(&format!("#!/bin/sh\n{}", end)), fate(end) == Fate::Fails), (Fate::Fails, false));

        // who runs it says which shell that is
        const CHECK: &str = "pg_dumpall > /srv/x; [[ $? -ne 0 ]] && exit 1; ls";
        let of = |command: &str| {
            let files = [("/opt/a.sh", format!("#!/bin/bash\n{}", CHECK)), ("/opt/b.sh", format!("#!/bin/sh\n{}", CHECK))];
            let files: Vec<(&str, &str)> = files.iter().map(|(path, text)| (*path, text.as_str())).collect();
            let source = Source { text: command.replace("CHECK", CHECK), ..unit("x", "") };
            let list = lab().read(&source, &with_scripts(&files));
            list.first().unwrap_or_else(|| panic!("nothing found: {}", command)).fate
        };
        let unnoticed = Fate::Lost(NotInSh("[[ … ]]"));
        for (command, expected) in [
            ("/bin/sh -c 'CHECK'", unnoticed),
            ("/bin/bash -c 'CHECK'", Fate::Fails),
            ("/opt/a.sh", Fate::Fails),
            ("/opt/b.sh", unnoticed),
            ("/bin/sh /opt/a.sh", unnoticed),
            ("/bin/bash /opt/b.sh", Fate::Fails),
            ("/bin/bash -c '/opt/b.sh'", unnoticed),
            ("/bin/sh -c '. /opt/a.sh'", unnoticed),
            // the login shell of the account
            ("su - postgres -c 'CHECK'", Fate::Fails),
            ("su - app -c 'CHECK'", Fate::Unclear),
            ("su -s /bin/sh app -c 'CHECK'", unnoticed),
            ("su -s /bin/bash app -c 'CHECK'", Fate::Fails),
            ("docker exec shop-db-1 bash -c 'CHECK'", Fate::Fails),
            ("docker exec shop-db-1 sh -c 'CHECK'", Fate::Unclear),
        ] {
            assert_eq!(of(command), expected, "{}", command);
        }
        let cron = |shell: &str| {
            let source = cron_source("/etc/cron.d/dump", &format!("{}\n5 3 * * * root {}", shell, CHECK));
            lab().read(&source, &no_scripts)[0].fate
        };
        assert_eq!((cron("SHELL=/bin/bash"), cron("MAILTO=x"), cron("SHELL=/bin/sh")), (Fate::Fails, unnoticed, unnoticed));
        let why = unnoticed.doubt("pg_dumpall").unwrap();
        assert!(why.contains("only bash knows [[ … ]]") && why.starts_with("it would even if pg_dumpall had failed"), "{}", why);
    }

    /// Where the shells do something else than one would think. bash and dash ran each of these, with a dump that fails.
    /// `Fails`, or what hides that, and `skips` where a run can end well without the dump. Nothing: it never runs.
    #[test]
    fn test_what_the_shells_really_do() {
        let of = |action: &Action| {
            let fate = match action.fate {
                Fate::Lost(loss) => format!("{:?}", loss),
                fate => format!("{:?}", fate),
            };
            fate + if action.skips { " skips" } else { "" }
        };
        let said = |text: &str| {
            let mut all: Vec<String> = lab().script(text).iter().filter(|a| a.tool == Some("pg_dumpall")).map(of).collect();
            all.dedup();
            all.join(", ")
        };
        for (text, expected) in [
            // a function, or a word of the shell, behind a program that looks for a file
            ("dump() { pg_dumpall > /srv/x || exit 1; }\ntimeout 5 dump\nls", ""),
            ("dump() { pg_dumpall > /srv/x || exit 1; }\nflock /srv/x.lock dump\nls", ""),
            ("dump() { pg_dumpall > /srv/x || exit 1; }\ncommand dump\nls", ""),
            ("#!/bin/sh\ndump() { pg_dumpall > /srv/x || exit 1; }\ntime dump\nls", ""),
            ("dump() { pg_dumpall > /srv/x || exit 1; }\ntime dump\nls", "Fails"),
            ("dump() { pg_dumpall > /srv/x || exit 1; }\nexport -f dump\ntimeout 5 bash -c 'dump; ls'", "Fails"),
            ("dump() { pg_dumpall > /srv/x || exit 1; }\nexport -f dump\nsh -c 'dump; ls'", ""),
            ("dump() { pg_dumpall > /srv/x || exit 1; }\nexport -f dump\nenv -i PATH=\"$PATH\" MARK=\"$MARK\" bash -c 'dump; ls'", ""),
            ("pg_dumpall > /srv/x || timeout 5 exit 1\nls", "GoesOn"),
            ("pg_dumpall > /srv/x || command exit 1\nls", "Fails"),
            ("nice set -e\npg_dumpall > /srv/x\nls", "GoesOn"),
            ("pg_dumpall > /srv/x || exec false\nls", "Fails"),
            ("env -S 'pg_dumpall -a -b -c -d -f /srv/x' || exit 1\nls", "Fails"),
            ("setsid -f pg_dumpall > /srv/x || exit 1\nls", "Unclear"),
            ("setsid -w pg_dumpall > /srv/x || exit 1\nls", "Fails"),
            ("exec 9>/srv/x.lock\nflock -n 9 || exit 0\npg_dumpall > /srv/x", "Fails skips"),
            ("exec 9>/srv/x.lock\nflock -n 9 || exit 1\npg_dumpall > /srv/x", "Fails"),
            ("exec {fd}>/srv/x.lock\nflock -n $fd || { echo busy; exit 0; }\npg_dumpall > /srv/x", "Fails skips"),
            ("exec 9>/none/x || exit 0\npg_dumpall > /srv/x", "Fails skips"),
            ("export -n -f nothing 2>/dev/null\ndump() { pg_dumpall > /srv/x || exit 1; }\nbash -c 'dump; ls'", ""),
            ("[ -t 1 ] && dump() { pg_dumpall > /srv/x || exit 1; }\n[ -t 1 ] && export -f dump\nbash -c 'dump; ls'", "Fails skips"),
            // what the shell around a text puts in, before anything in it runs
            ("bash -c \"pg_dumpall > /srv/x; exit $?\"", "TooEarly"),
            ("bash -c 'pg_dumpall > /srv/x; exit $?'", "Fails"),
            ("bash -c \"pg_dumpall > /srv/x; exit \\$?\"", "Fails"),
            ("bash <<EOF\npg_dumpall > /srv/x\n[ $? -eq 0 ] || exit 1\nls\nEOF", "TooEarly"),
            ("bash <<'EOF'\npg_dumpall > /srv/x\n[ $? -eq 0 ] || exit 1\nls\nEOF", "Fails"),
            ("sudo bash -c \"pg_dumpall > /srv/x; rc=$?; ls; exit \\$rc\"", "Unclear"),
            ("pg_dumpall > /srv/x\nrc=$?\nbash -c \"ls; exit $rc\"", "Unclear"),
            ("eval \"pg_dumpall > /srv/x; [ $? = 0 ] || exit 1\"\nls", "TooEarly"),
            ("trap \"exit $?\" EXIT\npg_dumpall > /srv/x || exit 1", "Unclear"),
            ("pg_dumpall > /srv/x\ntrap \"exit $?\" EXIT", "Unclear"),
            // programs that read what a shell was given to run
            ("bash <<'EOF'\ndocker exec -i db cat\npg_dumpall > /srv/x\nEOF", "Fails skips"),
            ("bash <<'EOF'\ndocker exec db cat\npg_dumpall > /srv/x\nEOF", "Fails"),
            ("bash <<'EOF'\nssh nas true\npg_dumpall > /srv/x\nEOF", "Fails skips"),
            ("bash <<'EOF'\nssh -n nas true\npg_dumpall > /srv/x\nEOF", "Fails"),
            ("bash <<'EOF'\nssh nas true < /dev/null\npg_dumpall > /srv/x\nEOF", "Fails"),
            ("bash <<'EOF'\nread -r answer\npg_dumpall > /srv/x\nEOF", "Fails skips"),
            ("bash <<'EOF'\necho done | mail root\npg_dumpall > /srv/x\nEOF", "Fails"),
            ("bash <<'EOF'\ncat > /srv/copy\npg_dumpall > /srv/x\nEOF", "Fails skips"),
            ("bash -c 'cat > /srv/copy\npg_dumpall > /srv/x'", "Fails"),
            // files that can not be opened
            ("{ pg_dumpall > /srv/x; } > /none/log || exit 0", "Swallowed skips"),
            ("{ pg_dumpall > /srv/x; } 2>> /none/log || exit 1\nls", "Fails"),
            ("if ! { pg_dumpall > /srv/x; } 2>> /none/log; then exit 1; fi\nls", "Unopened"),
            ("while ! (pg_dumpall > /srv/x) < /none/list; do exit 1; done\nls", "Unopened"),
            ("! for i in 1; do pg_dumpall > /srv/x || exit 1; done >&7 && exit 1\nls", "Unopened"),
            ("#!/bin/sh\nif ! { pg_dumpall > /srv/x; } 2>> /none/log; then exit 1; fi\nls", "Fails"),
            ("if ! { pg_dumpall > /srv/x; } 2>&1; then exit 1; fi\nls", "Fails"),
            ("if ! { pg_dumpall > /srv/x 2>> /none/log; }; then exit 1; fi\nls", "Fails"),
            ("dump() { pg_dumpall > /srv/x; }\nif ! dump 2>> /none/log; then exit 1; fi\nls", "Fails"),
            ("if ! true | { pg_dumpall > /srv/x; } 2>> /none/log; then exit 1; fi\nls", "Fails"),
            ("set -e\n{ pg_dumpall > /srv/x; } >> /srv/log 2>&1\nls", "Fails"),
            ("touch /none/x || exit 0\npg_dumpall > /srv/x", "Fails skips"),
            ("echo a > /none/x || exit 0\npg_dumpall > /srv/x", "Fails skips"),
            ("echo a > /dev/null || exit 0\npg_dumpall > /srv/x", "Fails"),
            ("echo a >&2 || exit 0\npg_dumpall > /srv/x", "Fails"),
            ("echo a >&7 || exit 0\npg_dumpall > /srv/x", "Fails skips"),
            ("trap 'exit 0' ERR\nfor i in 1; do pg_dumpall > /srv/x || exit 1; done < /none/list\nexit 1", "Fails skips"),
            ("printf '%d\\n' \"$1\" || exit 0\npg_dumpall > /srv/x", "Fails skips"),
            ("printf '%s\\n' \"$1\" || exit 0\npg_dumpall > /srv/x", "Fails"),
            // what a round leaves for the next one
            (
                "seen=0\nwhile read -r i; do\n  [ $seen = 1 ] && exit 0\n  seen=1\n  pg_dumpall > /srv/x || exit 1\ndone <<< $'a\\nb'",
                "Fails skips",
            ),
            ("for i in $(seq 3); do\n  pg_dumpall > /srv/x || rc=1\n  rc=0\ndone\nexit $rc", "Swallowed skips"),
            ("rc=0\nfor i in $(seq 3); do\n  pg_dumpall > /srv/x || rc=1\ndone\nexit $rc", "Fails skips"),
            ("set -e\nfor i in $(seq 3); do\n  pg_dumpall > /srv/x\n  set +e\ndone\nls", "GoesOn skips"),
            ("for i in $(seq 3); do\n  save > /dev/null 2>&1 || :\n  save() { pg_dumpall > /srv/x || exit 1; }\ndone\nls", "Fails skips"),
            ("n=0\nuntil pg_dumpall > /srv/x; do\n  n=$((n + 1))\n  [ $n -ge 3 ] && exit 1\ndone", "Unclear"),
            ("for i in $(seq 3); do\n  cd /none 2>/dev/null\n  trap 'exit 0' EXIT\n  pg_dumpall > /srv/x || exit 1\ndone", "Unclear skips"),
            // a script that starts itself again
            ("[ \"$FLOCKER\" != \"$0\" ] && exec env FLOCKER=\"$0\" flock -en \"$0\" \"$0\" \"$@\" || :\npg_dumpall > /srv/x", "Fails"),
            ("if [ -z \"$AGAIN\" ]; then AGAIN=1 exec \"$0\" \"$@\"; fi\npg_dumpall > /srv/x || exit 1\nls", "Fails"),
            (
                "if [ -z \"$AGAIN\" ]; then AGAIN=1 \"$0\" \"$@\"; exit 0; fi\npg_dumpall > /srv/x || exit 1\nls",
                "GoesOn skips, Fails skips",
            ),
            ("if [ -z \"$AGAIN\" ]; then AGAIN=1 \"$0\" \"$@\"; exit; fi\npg_dumpall > /srv/x || exit 1\nls", "Fails skips"),
            ("if [ \"$1\" != run ]; then \"$0\" run | cat; exit; fi\npg_dumpall > /srv/x || exit 1", "Pipe skips, Fails skips"),
            ("[ \"$1\" = run ] || { bash \"$0\" run || exit 1; echo ok; exit 0; }\npg_dumpall > /srv/x", "Fails skips"),
            // calculations that fail
            ("set -e\nmain() {\n  day=08\n  pg_dumpall > /srv/x-$((day % 7))\n}\nmain\nls", "Miscalculated"),
            ("set -e\nmain() {\n  n=$((08 % 7))\n  pg_dumpall > /srv/x\n}\nmain\nls", "Miscalculated"),
            ("set -e\nmain() {\n  n=$((08 % 7))\n  pg_dumpall > /srv/x\n}\nmain", "Fails"),
            ("set -e\nn=$((08 % 7))\npg_dumpall > /srv/x\nls", "Fails"),
            ("set -e\nmain() {\n  n=$((10#08 % 7))\n  pg_dumpall > /srv/x\n}\nmain\nls", "Fails"),
            ("#!/bin/sh\nset -e\nmain() {\n  n=$((08 % 7))\n  pg_dumpall > /srv/x\n}\nmain\nls", "Fails"),
            ("main() {\n  pg_dumpall > /srv/x; rc=$?\n  echo \"$((7 / 0))\"\n  exit $rc\n}\nmain\nls", "Miscalculated"),
            ("set -e\n(\n  n=$((08 % 7))\n  pg_dumpall > /srv/x\n)\nls", "Fails"),
            ("set -e\nmain() {\n  all=0\n  echo \"$((all > 0 ? 100 / all : 0))\"\n  pg_dumpall > /srv/x\n}\nmain\nls", "Fails"),
            // numbers that are kept, and names for them
            ("failed=-1\npg_dumpall > /srv/x || failed=$((failed + 1))\nexit $failed", "Unclear"),
            ("failed=0\ntrap 'failed=0' USR1\npg_dumpall > /srv/x || failed=1\nexit $failed", "Unclear"),
            ("f() { local rc=1; }\nrc=0\npg_dumpall > /srv/x || :\nf\nexit $rc", "Swallowed"),
            ("#!/bin/sh\nfailed=0\npg_dumpall > /srv/x || failed=1\nfailed=0 :\nexit $failed", "Unclear"),
            ("failed=0\npg_dumpall > /srv/x || failed=1\nfailed=0 :\nexit $failed", "Unclear"),
            ("save() { pg_dumpall > \"$1\" || return 1; }\nall() { save \"$@\" || exit 1; }\nall /srv/x\nls", "Fails"),
            // and more
            ("select i in a b; do pg_dumpall > /srv/x || exit 1; break; done <<< 1", "Fails skips"),
            ("#!/bin/sh\nf() { pg_dumpall > /srv/x || exit 1; }\nfailed=0 f\nls", "Fails"),
            ("set -n\npg_dumpall > /srv/x", "Unclear skips"),
            ("bash -n -c 'pg_dumpall > /srv/x'", ""),
            ("#!/bin/sh\npg_dumpall -f /srv/x &> /srv/log || exit 1\nls", "NotInSh(\"&>\")"),
            ("pg_dumpall > /srv/x || ! shift\nls", "Swallowed"),
        ] {
            assert_eq!(said(text), expected, "{}", text);
        }
        let doubts = |text: &str| dump_in(text).doubts().join("|");
        assert!(doubts("bash -c \"pg_dumpall > /srv/x; exit $?\"").contains("puts in the value of $? before pg_dumpall runs"));
        let calculates = doubts("save() {\n  slot=$((08 % 7))\n  pg_dumpall > /srv/x\n}\nset -e\nsave\nls");
        assert!(calculates.starts_with("it can end like that without pg_dumpall: when a calculation fails"), "{}", calculates);
        let opens = doubts("if ! { pg_dumpall > /srv/x; } 2>> /srv/log; then exit 1; fi");
        assert!(opens.starts_with("it can end like that without pg_dumpall: where bash can't open the file behind a block"), "{}", opens);
    }

    /// `$((day % 7))`: `date` writes the 8th as `08`, and that is no number for a shell.
    #[test]
    fn test_days_with_a_zero_in_front() {
        let script = |day: &str, slot: &str| {
            format!("set -e\nmain() {{\n  day=$({})\n  slot=$(({}))\n  pg_dumpall > /srv/$slot\n}}\nmain\nls", day, slot)
        };
        for (day, slot, good) in [
            ("date +%d", "day % 7", false),
            ("date '+%d'", "$day % 7", false),
            ("TZ=UTC date +%m", "${day} + 1", false),
            ("date +%H%M", "day - 1", false),
            ("date +%N", "day / 1000000", false),
            ("date -d yesterday +%j", "day * 2", false),
            ("date +%d", "10#$day % 7", true),
            ("date +%d", "10#${day} % 7", true),
            ("date +%d", "1$day - 100", true),
            ("date +%d", "${day#0} % 7", true),
            ("date +%-d", "day % 7", true),
            ("date +%u", "day % 7", true),
            ("date +%s", "day / 86400", true),
            ("date +%s%N", "day / 1000000", true),
            ("date +%Y%m%d", "day - 1", true),
            // sq takes what other programs print for a good number
            ("cat /srv/day", "day % 7", true),
        ] {
            let expected = if good { Fate::Fails } else { Fate::Lost(Loss::Miscalculated) };
            let dump = dump_in(&script(day, slot));
            assert_eq!((dump.fate, dump.skips), (expected, false), "{} {}", day, slot);
        }
        for (text, expected) in [
            ("local day=$(date +%d) && echo $((day % 7))", false),
            ("echo $(( $(date +%d) % 7 ))", false),
            ("echo $(( 10#$(date +%d) % 7 ))", true),
            // the value is no part of a path
            ("day=$(date +%d)\nls /srv/$day", true),
        ] {
            let text = format!("set -e\nmain() {{\n{}\npg_dumpall > /srv/x\n}}\nmain\nls", text);
            assert_eq!(fate(&text) == Fate::Fails, expected, "{}", text);
        }
        // with all that a shell can't calculate, and with what it can. Each was tried in bash
        for (sum, good) in [
            ("7 / z", false),
            ("7 % $z", false),
            ("$z % 7", false),
            ("10#$z % 7", false),
            ("$1 * 2", false),
            ("7 / w", false),
            ("7 / e", false),
            ("v + 1", false),
            ("1.5 * 2", false),
            ("1e3 + 1", false),
            ("5 (2)", false),
            ("5 * * 3", false),
            ("(5 +)", false),
            ("$z + 1", true),
            ("$z", true),
            ("", true),
            ("z++ * 2", true),
            ("7 - z--", true),
            ("n---1", true),
            ("2 ** 3", true),
            ("2 * -n", true),
            ("7 / n", true),
            ("7 / ${z:-1}", true),
            ("7 / ${#w}", true),
            ("z ? 7 / z : 1", true),
            ("z && 7 / z", true),
            ("z = 3, 7 / z", true),
            ("w + 1", true),
            ("p * 2", true),
            ("RANDOM % 7 + 1", true),
            ("$# + 1", true),
            ("((n + 1) * 2) % 3", true),
            ("(n % 3 == 1) << 2", true),
            ("0x1f + 010", true),
        ] {
            let text = format!("set -e\nn=4 w=abc e= v='1 2' p='3 + 4'\nmain() {{\n  x=$(({}))\n  pg_dumpall > /srv/x\n}}\nmain\nls", sum);
            let expected = if good { Fate::Fails } else { Fate::Lost(Loss::Miscalculated) };
            assert_eq!(fate(&text), expected, "{}", sum);
        }
        // in double quotes, the shell around the text calculates, and it does not know this `day`
        for (sum, good) in [("$((7 * $day))", false), ("$((day * 7))", true), ("\\$((7 * day))", true)] {
            let text = format!("bash -c \"day=5; n={}; pg_dumpall > /srv/x\" || exit 1\nls", sum);
            assert_eq!(fate(&text) == Fate::Fails, good, "{}", sum);
        }
        // in a line of its own only this line is lost, and dash ends there with an error
        assert_eq!(fate("set -e\nday=$(date +%d)\nslot=$((day % 7))\npg_dumpall > /srv/x\nls"), Fate::Fails);
        assert_eq!(fate(&format!("#!/bin/sh\n{}", script("date +%d", "day % 7"))), Fate::Fails);
    }

    /// Can a run end well that never made the dump?
    #[test]
    fn test_ways_around_a_dump() {
        for text in [
            "[ -d /srv ] || exit 0\npg_dumpall > /srv/x",
            "[ -e /run/x.lock ] && exit 0\npg_dumpall > /srv/x",
            "if [ -e /run/x.lock ]; then echo running; exit; fi\npg_dumpall > /srv/x",
            // `exit` without a number hands on what `echo` said
            "mountpoint -q /srv || { echo 'no disk'; exit; }\npg_dumpall > /srv/x",
            "command -v docker >/dev/null || exit 0\npg_dumpall > /srv/x",
            "[ -d /srv ] && pg_dumpall > /srv/x\nls",
            "if [ -d /srv ]; then pg_dumpall > /srv/x; fi",
            "case $1 in\n  dump) pg_dumpall > /srv/x ;;\nesac",
            "for i in $(ls /etc/list); do pg_dumpall > /srv/$i; done",
            "while read -r i; do pg_dumpall > /srv/$i; done < /etc/list",
            "dump() { [ -d /srv ] || return 0; pg_dumpall > /srv/x; }\ndump",
            "flock -n -E 0 /run/x.lock pg_dumpall > /srv/x",
            "[ -d /srv ] || exec true\npg_dumpall > /srv/x",
            "ok=true\n[ -d /srv ] || ok=false\nif $ok; then pg_dumpall > /srv/x; fi",
        ] {
            assert!(dump_in(text).skips, "{}", text);
        }
        for text in [
            "[ -d /srv ] || exit 1\npg_dumpall > /srv/x",
            "[ -d /srv ] || mkdir /srv\ncd /srv || exit 1\npg_dumpall > /srv/x",
            "if [ -e /run/x.lock ]; then echo running; exit 1; fi\npg_dumpall > /srv/x",
            "set -e\nmountpoint -q /srv\npg_dumpall > /srv/x",
            "[ -d /srv ] && pg_dumpall > /srv/x",
            "for i in a b; do pg_dumpall > /srv/$i; done",
            "flock -n /run/x.lock pg_dumpall > /srv/x",
            "exec > /var/log/x 2>&1\npg_dumpall > /srv/x",
            "ok=true\n[ -d /srv ] || ok=false\n$ok || exit 1\npg_dumpall > /srv/x",
        ] {
            assert!(!dump_in(text).skips, "{}", text);
        }
    }

    /// Is there a backup in the end?
    #[test]
    fn test_what_becomes_of_the_output() {
        let lab = lab();
        let output = |command: &str| lab.cron(command)[0].output;
        for (command, expected) in [
            ("pg_dumpall > /srv/x", Output::Kept),
            ("pg_dumpall | gzip | gpg -e -r me > /srv/x", Output::Kept),
            ("pg_dumpall > /dev/null", Output::Nowhere),
            ("pg_dumpall -f /dev/null 2>/dev/null", Output::Nowhere),
            ("pg_dumpall | gzip > /dev/null", Output::Nowhere),
            ("pg_dumpall | wc -l", Output::Nowhere),
            // with `-t` every line end gets a byte more: a text survives that, and nothing else does
            ("docker exec -t shop-db-1 pg_dumpall > /srv/x", Output::Kept),
            ("docker exec -it shop-db-1 pg_dump -Fc shop > /srv/x", Output::Garbled),
            ("docker exec -t shop-db-1 sh -c 'pg_dumpall | gzip' > /srv/x", Output::Garbled),
            ("docker exec -t shop-db-1 pg_dumpall | gzip > /srv/x", Output::Kept),
            ("docker exec -t shop-db-1 pg_dump -Fc -f /b/x shop", Output::Kept),
        ] {
            assert_eq!(output(command), expected, "{}", command);
        }
        let doubts = lab.cron("pg_dumpall > /dev/null")[0].doubts();
        assert_eq!(doubts, ["nothing keeps what pg_dumpall prints here"]);
    }

    /// Which server a dump asks, in all the ways to say so.
    #[test]
    fn test_who_is_asked() {
        let mut lab = lab();
        lab.settings = vec![
            ("/etc/db.env", "PGHOST=10.0.0.5\n"),
            ("/etc/local.env", "PGPORT=5433\nPGHOST=localhost\n"),
            ("/root/far.cnf", "[client]\nhost = 10.0.0.5\n"),
        ];
        let of = |list: Vec<Action>| {
            let a = &list[0];
            let word = |yes: bool, word: &str| if yes { word.to_string() } else { String::new() };
            let all = [a.names.join(" "), word(!a.perhaps.is_empty(), "perhaps"), word(a.other, "other"), word(a.open, "open")];
            all.iter().filter(|w| !w.is_empty()).cloned().collect::<Vec<_>>().join(" ")
        };
        for (text, expected) in [
            // a port of this server where sq sees no database: a tunnel, or another program
            ("pg_dumpall -h localhost -p 15432", "open"),
            ("pg_dump -d service=prod", "perhaps open"),
            ("pg_dump \"$URL\"", "perhaps open"),
            ("mongodump --uri \"$MONGO_URI\"", "open"),
            ("env PGHOST=10.0.0.5 pg_dumpall", "other"),
            ("sudo PGHOST=10.0.0.5 pg_dumpall", "other"),
            ("sudo -u postgres env PGHOST=10.0.0.5 pg_dumpall", "other"),
            ("export PGHOST=10.0.0.5\npg_dumpall", "other"),
            ("set -a\nPGHOST=10.0.0.5\nset +a\npg_dumpall", "other"),
            // a variable that is not exported is none for the program
            ("PGHOST=10.0.0.5\npg_dumpall", "postgres"),
            ("PGHOST=10.0.0.5\nbash -c 'pg_dumpall'", "postgres"),
            ("HOST=10.0.0.5\npg_dumpall -h $HOST", "other"),
            // settings that sq has read, and one that it can't
            ("set -a; . /etc/db.env; set +a\npg_dumpall", "other"),
            ("export $(grep -v '^#' /etc/db.env | xargs)\npg_dumpall", "other"),
            ("export $(xargs < /etc/local.env)\npg_dumpall", "shop-db-1"),
            (". /etc/unreadable.env\npg_dumpall", "open"),
            ("mysqldump --defaults-file=/root/far.cnf -A", "other"),
            // into another system
            ("kubectl exec db-0 -- pg_dumpall", "open"),
            ("lxc exec db -- pg_dumpall", "perhaps open"),
            ("docker --context prod exec shop-db-1 pg_dumpall", "perhaps open"),
            ("DOCKER_HOST=tcp://10.0.0.5:2376 docker exec shop-db-1 pg_dumpall", "perhaps open"),
            ("docker run --rm -e PGHOST=10.0.0.5 postgres:17 pg_dumpall", "other"),
            // the variables of this server end at its door
            ("export PGHOST=10.0.0.5\ndocker exec shop-db-1 pg_dumpall", "shop-db-1"),
            ("export PGHOST=10.0.0.5\ndocker exec shop-db-1 sh -c 'pg_dumpall'", "shop-db-1"),
            // by a variable
            ("C=$(docker ps -q -f name=db)\ndocker exec $C pg_dumpall", ""),
        ] {
            assert_eq!(of(lab.script(text)), expected, "{}", text);
        }
        // what the unit gives to its program
        let unit = |more: &str| of(lab.read(&unit("/usr/bin/pg_dumpall", more), &no_scripts));
        assert_eq!(unit("Environment=PGHOST=10.0.0.5 X=1\n"), "other");
        assert_eq!(unit("EnvironmentFiles=/etc/db.env (ignore_errors=no)\n"), "other");
        assert_eq!(unit("EnvironmentFiles=/etc/unreadable.env (ignore_errors=no)\n"), "open");
        // … and fills in on its command line
        let unit = |command: &str, more: &str| of(lab.read(&super::super::super::jobs::tests::unit(command, more), &no_scripts));
        assert_eq!(unit("/usr/bin/pg_dumpall -h ${DB}", "Environment=DB=10.0.0.5\n"), "other");
        assert_eq!(unit("/usr/bin/pg_dumpall $MORE", "Environment=\"MORE=-h localhost -p 5433\"\n"), "shop-db-1");
        assert_eq!(unit("/usr/bin/pg_dumpall -h ${DB}", ""), "open");
        assert_eq!(unit("/usr/bin/pg_dumpall $OPTS", ""), "perhaps open");
    }

    #[test]
    fn test_settings_of_mysql() {
        let text = "[mysqld]\nport = 3307\nhost=wrong\n[client]\n# host = old\nhost = \"10.0.0.5\"\nport=3308\n[mysqldump]\nquick\nport = '3309'\n[server]\nport=1\n";
        assert_eq!((mysql_setting(text, "host"), mysql_setting(text, "port")), (Some("10.0.0.5".into()), Some("3309".into())));
        assert_eq!((mysql_setting(text, "socket"), mysql_setting("", "host")), (None, None));
        for (section, expected) in [
            ("mysqld", false),
            ("mysqld-8.4", false),
            ("mysqld1", false),
            ("mariadb", false),
            ("mariadb-11.8", false),
            ("mariadb-dump", true),
        ] {
            assert_eq!(mysql_setting(&format!("[{}]\nhost=x\n", section), "host").is_some(), expected, "{}", section);
        }
    }

    /// What sq reads of a file with settings: no line with a password, and nothing of a file that only one account may read.
    #[cfg(unix)]
    #[test]
    fn test_reading_settings() {
        use std::os::unix::fs::PermissionsExt;
        let folder = std::env::temp_dir().join(format!("sq-settings-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let path = |name: &str| folder.join(name).to_string_lossy().into_owned();
        let text = "# PGHOST=old\nPGHOST=db1\nPGPASSWORD=hunter2\nexport API_TOKEN=hunter2\n  export PGPORT=5433\n\nA_KEY=hunter2\nnoise hunter2\n[client]\n\
                    host = 10.0.0.5\npassword=hunter2\nuser: x\n";
        std::fs::write(path("a b.env"), text).unwrap();
        std::fs::write(path("empty"), "").unwrap();
        std::fs::write(path("closed"), "PGHOST=db1\n").unwrap();
        std::fs::set_permissions(path("closed"), std::fs::Permissions::from_mode(0o000)).unwrap();
        let names = ["a b.env", "empty", "closed", "missing"];
        let out = std::process::Command::new("sh").args(["-c", READ_SETTINGS, "sh", "MARK"]).args(names.map(path)).output().unwrap();
        let found = parse_found(&String::from_utf8_lossy(&out.stdout), "MARK").0;
        std::fs::remove_dir_all(&folder).unwrap();
        let lines: Vec<(String, String)> = found.into_iter().map(|f| (f.path, f.content.trim().to_string())).collect();
        // root reads it all the same
        let is_root = lines.iter().any(|(name, _)| *name == path("closed"));
        let expected = ["PGHOST=db1", "  export PGPORT=5433", "[client]", "host = 10.0.0.5", "user: x"].join("\n");
        assert_eq!(lines[0], (path("a b.env"), expected));
        assert_eq!(lines.len(), if is_root { 4 } else { 3 }, "a file that is not there is known to be empty: {:?}", lines);
        assert!(lines.contains(&(path("empty"), String::new())) && lines.contains(&(path("missing"), String::new())));
    }

    /// The same dump, started in every way people start one.
    #[test]
    fn test_ways_to_start_a_dump() {
        for text in [
            "runuser -l postgres -c 'pg_dumpall > /srv/x'",
            "runuser -u postgres -- pg_dumpall > /srv/x",
            "su - postgres -c \"pg_dumpall > /srv/x\"",
            "sudo -u postgres bash -c 'pg_dumpall > /srv/x'",
            "flock -n /run/x.lock -c 'pg_dumpall > /srv/x'",
            "DUMP=/usr/bin/pg_dumpall\n$DUMP > /srv/x",
            "DUMP='nice pg_dumpall --clean'\n$DUMP > /srv/x",
            "cmd=(pg_dumpall --clean)\n\"${cmd[@]}\" > /srv/x",
            "$(which pg_dumpall) > /srv/x",
            "eval \"pg_dumpall > /srv/x\"",
            "CMD='pg_dumpall > $OUT'\nOUT=/srv/x\neval \"$CMD\"",
            "export DUMP=pg_dumpall\nbash -c '$DUMP > /srv/x'",
            "bash <<'EOF'\npg_dumpall > /srv/x\nEOF",
            "dump() { pg_dumpall > /srv/x; }\nexport -f dump\nbash -c dump",
            "exec pg_dumpall > /srv/x",
        ] {
            let dump = dump_in(text);
            assert_eq!((dump.names.join(" ").as_str(), dump.fate, dump.skips), ("postgres", Fate::Fails, false), "{}", text);
        }
        assert_eq!(fate("runuser -l postgres -c 'pg_dumpall | gzip > /srv/x'"), Fate::Lost(Loss::Pipe));
        // the name comes from outside: sq says no more than that the program is in there
        let list = lab().script("dump() { pg_dumpall > /srv/x; }\n\"$1\"\n");
        assert_eq!((list[0].tool, list[0].fate, list[0].skips), (Some("pg_dumpall"), Fate::Unclear, true));
        // Redis writes its data to a file with this option only
        let redis = Lab::new(vec![host_db("redis", Redis, "/var/lib/redis")]);
        let of = |command: &str| redis.cron(command).into_iter().map(|a| (a.names.join(" "), a.scope)).collect::<Vec<_>>();
        assert_eq!(of("redis-cli --rdb /srv/x.rdb"), [("redis".to_string(), Scope::Whole)]);
        assert!(of("redis-cli info").is_empty());
        // programs that do something else most of the time, and find their server in a way of their own
        let mysql = Lab::new(vec![host_db("mysql", Mysql, "/var/lib/mysql")]);
        for (command, whole) in [
            ("cd /var/www && wp db export /srv/x.sql --allow-root", false),
            ("mysqlsh root@localhost -- util dump-instance /srv/x", true),
            ("mysqlsh -e \"util.dumpInstance('/srv/x')\"", true),
            ("mysqlsh root@localhost -- util dump-schemas shop --output-url=/srv/x", false),
        ] {
            let found = mysql.cron(command);
            assert_eq!((found.len(), found[0].open, found[0].scope == Scope::Whole), (1, true, whole), "{}", command);
        }
        assert!(mysql.cron("wp cron event run --due-now").is_empty() && mysql.cron("mysqlsh -e 'select 1'").is_empty());
    }

    /// The commands do not stand in the script itself: a program prints them, and a shell reads them from its input.
    #[test]
    fn test_texts_that_a_shell_reads() {
        for text in [
            "echo 'pg_dumpall > /srv/x' | bash",
            "echo 'pg_dumpall > /srv/x' | sudo -u postgres sh",
            "printf '%s\\n' 'set -e' 'pg_dumpall > /srv/x' 'ls' | sh",
            "cat <<E | bash\nset -e\npg_dumpall > /srv/x\nls\nE",
            "bash <<< 'pg_dumpall > /srv/x'",
            "su - postgres <<E\nset -e\npg_dumpall > /srv/x\nls\nE",
            "echo 'pg_dumpall > /srv/x' | su postgres",
            "su -lc 'pg_dumpall > /srv/x' postgres",
            "bash -c \"$(cat <<'E'\npg_dumpall > /srv/x\nE\n)\"",
            "CODE=$(cat <<'E'\nset -e\npg_dumpall > /srv/x\nls\nE\n)\nbash -c \"$CODE\"",
            "TO=/srv/x\necho \"pg_dumpall > $TO\" | bash",
            "env -S 'pg_dumpall -f /srv/x'",
        ] {
            let dump = dump_in(text);
            assert_eq!((dump.names.join(" ").as_str(), dump.fate, dump.skips), ("postgres", Fate::Fails, false), "{}", text);
        }
        assert_eq!(fate("echo 'pg_dumpall > /srv/x; ls' | bash"), Fate::Lost(Loss::GoesOn));
        // dash's own `echo` prints the `-e` too, and the shell behind it looks for a program of that name
        let told = "echo -e 'set -e\\npg_dumpall > /srv/x\\nls' | bash";
        assert_eq!((fate(told), fate(&format!("#!/bin/sh\n{}", told))), (Fate::Fails, Fate::Lost(Loss::GoesOn)));
        // only a run can tell what the shell reads: that is no dump, not even with the name in a text next to it
        for text in ["echo 'pg_dumpall > /srv/x' | bash < /opt/other", "code() { printf 'pg_dumpall > %s\\n' \"$1\"; }\ncode /srv/x | bash"]
        {
            assert!(lab().script(text).is_empty(), "{}", text);
        }
        // … and what it reads can call this one
        let perhaps = dump_in("dump() { pg_dumpall > /srv/x; }\nexport -f dump\ncat \"$1\" | bash");
        assert_eq!((perhaps.fate, perhaps.skips), (Fate::Unclear, true));
        // without `-i` a container gets nothing to read: the shell in it ends at once, and well
        let names = |front: &str| {
            let list = lab().script(&format!("{} bash <<E\npg_dumpall -U postgres > /b/x\nE", front));
            list.into_iter().flat_map(|a| a.names).collect::<Vec<_>>()
        };
        for front in ["docker exec shop-db-1", "docker exec -u postgres shop-db-1", "docker exec --interactive=false shop-db-1"] {
            assert!(names(front).is_empty(), "{}", front);
        }
        for front in [
            "docker exec -i shop-db-1",
            "docker exec -iu postgres shop-db-1",
            "docker exec --interactive shop-db-1",
            "sudo docker exec -i shop-db-1",
            // this one always hands it on
            "docker compose -p shop exec -T db",
        ] {
            assert_eq!(names(front), ["shop-db-1"], "{}", front);
        }
    }

    #[test]
    fn test_scripts_of_every_kind() {
        let lab = lab();
        let tools = |text: &str| lab.script(text).iter().filter_map(|a| a.tool).collect::<Vec<_>>();
        // only the text of the here-document runs in the container
        assert_eq!(lab.script("docker exec -i shop-db-1 bash <<EOF\npg_dumpall > /b/x\nEOF\n")[0].names, ["shop-db-1"]);
        assert_eq!(tools("cat <<EOF > /etc/motd\npg_dumpall runs at night\nEOF\nls"), Vec::<&str>::new());
        assert_eq!(tools("#!/usr/bin/env python3\nsubprocess.run([\"pg_dump\", \"-Fc\", db])\n"), ["pg_dump"]);
        // a quote that is never closed: sq says no more than that the program is in there
        let list = lab.script("echo 'half a text\npg_dumpall > /srv/x\n");
        assert_eq!((list[0].tool, list[0].fate, list[0].scope.clone()), (Some("pg_dumpall"), Fate::Unclear, Scope::Unclear));
        // one that calls itself
        assert_eq!(tools("/opt/dump.sh\npg_dumpall > /srv/x\n").first(), Some(&"pg_dumpall"));
        // two scripts with one name
        let read = with_scripts(&[("/opt/a/run.sh", "docker exec shop-db-1 pg_dumpall"), ("/opt/b/run.sh", "sudo -u postgres pg_dumpall")]);
        let source = |text: &str| cron_source("/etc/cron.d/x", &format!("1 2 * * * root {}", text));
        let names = |text: &str| lab.read(&source(text), &read).into_iter().flat_map(|a| a.names).collect::<Vec<_>>();
        assert_eq!(names("/opt/a/run.sh; /opt/b/run.sh"), ["shop-db-1", "postgres"]);
        assert_eq!(names("/opt/b/run.sh; /opt/a/run.sh"), ["postgres", "shop-db-1"]);
    }

    /// An account can put anything into its crontab.
    #[test]
    fn test_a_script_made_to_waste_time() {
        let lab = lab();
        let big = |text: &str, times: usize| text.repeat(times);
        for text in [
            "f() { f; f; }\nf\n".to_string(),
            format!("a=xxxxxxxxxxxxxxxx\n{}echo $a\n", big("a=$a$a\n", 200)),
            format!("a={}\necho {}\n", "x".repeat(1_000), big("$a", 40_000)),
            format!("f() {{ g() {{ {} }}; }}\n{}", big("a b c;", 10_000), big("f;", 20_000)),
            format!("{}pg_dumpall\n", big("sh -c 'a=1; b'\n", 6_000)),
            big("/opt/dump.sh\n", 9_000),
            big("pg_dumpall && ", 4_000) + "ls",
            big("if ", 30_000),
            format!("restic backup {}", big("/var/lib/*/*/*/*/*/* ", 5_000)),
            format!("trap '{}' ERR\n{}pg_dumpall\n", big("a; ", 5_000), big("b\n", 20_000)),
            format!("{}{}", big("a=0\nb=0\nc=1\npg_dumpall || a=$?\n", 1_500), "exit $a"),
            big("for i in $x; do pg_dumpall || failed=1; ", 35) + &big("done; ", 35),
            format!("{}f() {{ pg_dumpall; }}\n{}", big("export a$RANDOM=1\n", 2_500), big("export -f f; bash -c f\n", 1_500)),
            format!("f() {{ {} }}\n{}", big("local x=1; ", 3_000), big("f\n", 3_000)),
            big("x=(a b c)\n", 20_000) + &big("((x++))\n", 20_000),
            big("cat <<E\n$(a)\nE\n", 10_000),
            // a million times a million rounds
            big("for x in 0 1 2 3 4 5 6 7 8 9; do ", 12) + &big("done; ", 12),
            big("[[ a; ", 20_000) + "]]",
            format!("rc=0\npg_dumpall || rc=1\necho {}", big("${", 60_000)),
            format!("rc=0\npg_dumpall || rc=1\necho {}{}", big("${x:-", 20_000), big("}", 20_000)),
        ] {
            let started = std::time::Instant::now();
            lab.script(&text);
            println!("{:?}: {}", started.elapsed(), &text[..text.len().min(60)]);
            assert!(started.elapsed().as_secs() < 30, "{:?}: {}", started.elapsed(), &text[..text.len().min(60)]);
        }
    }

    #[test]
    fn test_containers_made_for_backups() {
        let lab = Lab::new(vec![shop(), blog()]);
        let server = lab.server();
        let of = |image: &str, cmdline: &[&str]| {
            let cmdline = cmdline.iter().map(|w| w.to_string()).collect();
            container_actions(&docker::Container { image: image.into(), project: "blog".into(), cmdline, ..Default::default() }, &server)
        };
        let dump =
            of("postgres:17", &["docker-entrypoint.sh", "sh", "-c", "while true; do pg_dumpall -h db | gzip > /b/x; sleep 1d; done"]);
        assert_eq!((dump[0].tool, &dump[0].names[..]), (Some("pg_dumpall"), &["blog-db-1".to_string()][..]));
        assert_eq!(of("restic/restic:0.18", &["/usr/bin/restic", "backup", "/data"]).len(), 1);
        assert!(of("postgres:17", &["docker-entrypoint.sh", "postgres"]).is_empty());
        assert!(of("nginx", &[]).is_empty());
        assert!(of("x", &["pg_dumpall", "-h", "db.example.com"])[0].other);
    }
}

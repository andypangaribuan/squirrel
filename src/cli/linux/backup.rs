/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! `sq linux backup` — databases that nothing backs up, and backups that stopped.
//!
//! The database nobody backs up is noticed on the day it is gone. sq can't prove that a backup is good, but it can see
//! when there is no sign of one:
//! - the database servers that run here, on the host and in containers, and where each one keeps its data;
//! - the jobs that look like a backup: cron, systemd timers and services, and containers that call a known backup
//!   program (`pg_dump`, `restic`, `borg`, …) or are named after one. `saves` reads what they do: which database, how
//!   much of it, and whether a failure would show;
//! - `files`: what the backups write, when the owner names it (`sq linux backup update --path /srv/backup`): the newest
//!   file must be young enough, not empty, not cut off, and not suddenly much smaller than the ones before it.
//!
//! What it can't see is said in every review: another server that fetches the data, snapshots by the provider, and
//! whether a backup can be restored. `update` records what the owner knows (`notes`), in `/etc/sq/backup.conf`.
//!
//! Of backup files, names, sizes and dates are read, and the first and last lines of a dump (is it complete?). Command lines
//! often hold passwords: they are searched for the names of programs, and only those names are ever printed.

mod files;
mod notes;
mod saves;

use super::docker;
use super::jobs::{self, NeverRun, Run, Source, Started, base, read_scripts, words};
use super::proc::{self, container_id, in_guest_system, proc_lines};
use super::services::Effect;
use super::sys::{self, ActionArgs, Finding, PromptSpec, ValueKind, read_script};
use super::{firewall, net, shell};
use crate::color;
use crate::util::{self, printable, shell_word};
use files::{BackupFile, Holds, Watched, What};
use notes::Conf;
use saves::{Action, Scope, Server};
use std::collections::{BTreeMap, HashMap};

const CMD: &str = "sq linux backup";
const CONF: &str = "/etc/sq/backup.conf";
/// A daily job plus two hours: one that starts a little later than yesterday is no alarm.
const DEFAULT_MAX_AGE: &str = "26h";
const DAY: i64 = 86_400;
/// A run longer ago says nothing about now, also when the job runs once a month.
const OLD_RUN_DAYS: i64 = 35;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Postgres,
    Mysql,
    Mongodb,
    Redis,
}

use Kind::{Mongodb, Mysql, Postgres, Redis};

/// Process names of the database servers, the kind, and the name people know it by.
const SERVERS: &[(&str, Kind, &str)] = &[
    ("postgres", Postgres, "postgres"),
    ("postmaster", Postgres, "postgres"),
    ("mysqld", Mysql, "mysql"),
    ("mariadbd", Mysql, "mariadb"),
    ("mongod", Mongodb, "mongodb"),
    ("redis-server", Redis, "redis"),
    ("valkey-server", Redis, "valkey"),
    ("keydb-server", Redis, "keydb"),
];

/// They send a file somewhere else: no backup by themselves, but the copy of one leaves the server.
const UPLOADS: &[&str] = &["aws", "gsutil", "gcloud", "s3cmd", "s5cmd", "azcopy", "b2", "scp", "sftp", "lftp", saves::RCLONE];
/// Debian's daily copies of its own package and account lists: no backup of yours.
const SYSTEM_JOBS: &[&str] = &["dpkg-db-backup.timer", "/etc/cron.daily/dpkg", "/etc/cron.daily/passwd"];

/// `35 minutes`, `3 hours`, `12 days`
fn span(secs: i64) -> String {
    match secs.max(0) {
        s if s < 7_200 => format!("{} minutes", s / 60),
        s if s < 2 * DAY => format!("{} hours", s / 3_600),
        s => format!("{} days", s / DAY),
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Databases
// ---------------------------------------------------------------------------------------------------------------------

/// Where a database keeps its data.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum Data {
    /// A Docker volume with a name, and its folder on this server.
    Volume(String, String),
    /// A volume Docker made up a name for: `docker compose down -v` deletes it, and so does a prune.
    Anonymous(String),
    /// A folder on this server.
    Folder(String),
    /// In the container itself: removing the container removes it.
    Inside,
    /// In RAM.
    Memory,
    #[default]
    Unknown,
}

impl Data {
    /// The folder on this server, when there is one.
    fn folder(&self) -> Option<&str> {
        match self {
            Data::Volume(_, path) | Data::Anonymous(path) | Data::Folder(path) => Some(path.as_str()).filter(|p| !p.is_empty()),
            _ => None,
        }
    }

    fn shown(&self) -> String {
        match self {
            Data::Volume(name, _) => format!("volume {}", printable(name, 80)),
            Data::Anonymous(_) => "a volume without a name".to_string(),
            // any account can run a program called `postgres`, in a folder with any name
            Data::Folder(path) => printable(path, 160),
            Data::Inside => "inside the container".to_string(),
            Data::Memory => "in RAM".to_string(),
            Data::Unknown => "not known".to_string(),
        }
    }
}

/// Is the data meant to stay? Redis is a cache for most programs that use it.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Keeps {
    /// A cache, a test database that is gone when it stops, or data in RAM.
    No,
    /// Redis with its usual snapshots on disk: only the owner knows whether it is more than a cache.
    Maybe,
    #[default]
    Yes,
}

/// A running database server.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Database {
    /// `postgres` on this server, or the name of its container: also its name in findings and in backup.conf.
    pub name: String,
    pub kinds: Vec<Kind>,
    /// `postgres`, `mariadb`, …
    pub servers: Vec<&'static str>,
    pub container: bool,
    /// Docker gave no answer: this is not the name of its container, and nothing more is known.
    pub unnamed: bool,
    /// Its service in the compose file (every project can have a `db`), and that project: name and folder.
    pub service: String,
    pub project: String,
    pub project_dir: String,
    pub volumes: Vec<String>,
    /// What is in it, as far as its variables say that: `POSTGRES_DB=app`.
    pub databases: Vec<String>,
    /// Where a program on this server reaches it: its addresses in Docker's networks, and the ports it is published on.
    pub addresses: Vec<String>,
    pub ports: Vec<u16>,
    pub data: Vec<Data>,
    pub keeps: Keeps,
    /// PostgreSQL that receives everything from another server.
    pub replica: bool,
    /// PostgreSQL hands its log of changes to `archive_command`: `Some(false)` when the last try failed.
    pub archive: Option<bool>,
}

/// `path` is `folder`, or in it.
fn within(path: &str, folder: &str) -> bool {
    let folder = folder.trim_end_matches('/');
    path.strip_prefix(folder).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

impl Database {
    /// `shop-db (postgres)`; on the server itself the name already says what it is.
    fn label(&self) -> String {
        if self.servers == [self.name.as_str()] { self.name.clone() } else { format!("{} ({})", self.name, self.servers.join(", ")) }
    }

    /// Words for it that a backup file can have in its name.
    fn names(&self) -> impl Iterator<Item = &String> {
        (!self.unnamed).then_some(&self.name).into_iter().chain(Some(&self.service)).chain(&self.volumes)
    }
}

/// A process of a database server.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Process {
    pub pid: u32,
    pub comm: String,
    pub cmdline: String,
    /// Id of its container; empty: on this server.
    pub container: String,
    /// The data folder, as the process sees it.
    pub folder: String,
    /// Redis: what is in that folder. `None`: not readable.
    pub stored: Option<Keeps>,
    /// The ports it listens on, as far as sq can see.
    pub ports: Vec<u16>,
}

impl Process {
    /// The title of one of PostgreSQL's helpers, `postgres: 16/main: walreceiver streaming 0/3000148` →
    /// (`16/main`, `walreceiver streaming 0/3000148`). `None`: the server itself.
    fn helper(&self) -> Option<(String, String)> {
        let title = self.cmdline.strip_prefix("postgres: ")?;
        // up to version 12: `wal receiver process   streaming …`
        let title = title.split_whitespace().collect::<Vec<_>>().join(" ").replace("wal receiver", "walreceiver").replace(" process", "");
        Some(match title.split_once(": ") {
            Some((cluster, what)) if !cluster.contains(' ') => (cluster.to_string(), what.to_string()),
            _ => (String::new(), title),
        })
    }
}

/// Where the official images keep their data.
fn usual_folder(kind: Kind) -> &'static str {
    match kind {
        Postgres => "/var/lib/postgresql/data",
        Mysql => "/var/lib/mysql",
        Mongodb => "/data/db",
        Redis => "/data",
    }
}

/// Where clients look for it when nobody names a port.
fn usual_port(kind: Kind) -> u16 {
    match kind {
        Postgres => 5432,
        Mysql => 3306,
        Mongodb => 27017,
        Redis => 6379,
    }
}

/// The volume or folder that holds `folder` of a container.
fn data_of(c: &docker::Container, folder: &str) -> Data {
    let Some(m) = c.mounts.iter().filter(|m| within(folder, &m.target)).max_by_key(|m| m.target.len()) else {
        return Data::Inside;
    };
    match m.kind.as_str() {
        "tmpfs" => Data::Memory,
        "volume" if m.unnamed => Data::Anonymous(m.source.clone()),
        "volume" => Data::Volume(m.name.clone(), m.source.clone()),
        _ => Data::Folder(m.source.clone()),
    }
}

/// Name of a server without a container. Debian runs several PostgreSQL clusters next to each other
/// (`/var/lib/postgresql/16/main`): the usual one is just `postgres`, and the version is no part of the name.
fn host_name(kind: Kind, server: &str, folder: &str) -> String {
    match folder.strip_prefix("/var/lib/postgresql/").and_then(|p| p.split('/').nth(1)) {
        Some(cluster) if kind == Postgres && cluster != "main" => format!("{}-{}", server, cluster),
        _ => server.to_string(),
    }
}

/// The database servers behind the processes. Several with one name (two clusters during an upgrade) are one entry.
pub fn databases(processes: &[Process], containers: &[docker::Container]) -> Vec<Database> {
    let mut list: Vec<Database> = Vec::new();
    for p in processes.iter().filter(|p| p.helper().is_none()) {
        let Some(&(_, kind, server)) = SERVERS.iter().find(|(comm, ..)| *comm == p.comm) else {
            continue;
        };
        let mut db = Database { kinds: vec![kind], servers: vec![server], container: !p.container.is_empty(), ..Database::default() };
        let mut temporary = false;
        let data = if p.container.is_empty() {
            db.name = host_name(kind, server, &p.folder);
            db.ports = if p.ports.is_empty() { vec![usual_port(kind)] } else { p.ports.clone() };
            if p.folder.starts_with('/') { Data::Folder(p.folder.clone()) } else { Data::Unknown }
        } else if let Some(c) = containers.iter().find(|c| c.id == p.container) {
            db.name = c.key_name().to_string();
            db.service = c.compose.as_ref().map(|(_, service)| service.clone()).unwrap_or_default();
            (db.project, db.project_dir) = (c.project.clone(), c.project_dir.clone());
            db.databases = c.databases.clone();
            db.addresses = c.attached.iter().map(|(_, ip)| ip.clone()).filter(|ip| !ip.is_empty()).collect();
            db.ports = c.ports.iter().map(|p| p.host_port).collect();
            let set = Some(c.pgdata.as_str()).filter(|f| kind == Postgres && f.starts_with('/'));
            let data = match set.unwrap_or(usual_folder(kind)) {
                _ if p.folder.starts_with('/') => data_of(c, &p.folder),
                // without root the folder is a guess: a volume there is the one, no volume says nothing
                folder => Some(data_of(c, folder)).filter(|d| *d != Data::Inside).unwrap_or_default(),
            };
            temporary = c.auto_remove
                && match &data {
                    Data::Volume(..) | Data::Folder(_) => false,
                    Data::Unknown => c.mounts.iter().all(|m| m.kind == "tmpfs" || m.unnamed),
                    _ => true,
                };
            data
        } else {
            // a container Docker does not tell about (another runtime, or no access): its id changes with every start
            db.name = format!("{}-in-container", server);
            db.unnamed = true;
            Data::Unknown
        };
        if let Data::Volume(name, _) = &data {
            db.volumes.push(name.clone());
        }
        db.keeps = match (&data, kind) {
            (Data::Memory, _) => Keeps::No,
            // `docker run --rm`, and nobody named a place for the data
            _ if temporary => Keeps::No,
            // nobody named a place for it, and it was not told to keep everything: a cache
            (Data::Anonymous(_) | Data::Inside, Redis) if p.stored != Some(Keeps::Yes) => Keeps::No,
            (_, Redis) => p.stored.unwrap_or(Keeps::Maybe),
            _ => Keeps::Yes,
        };
        for (cluster, what) in processes.iter().filter(|h| kind == Postgres && h.container == p.container).filter_map(Process::helper) {
            if !cluster.is_empty() && p.folder.starts_with("/var/lib/postgresql/") && !p.folder.ends_with(&cluster) {
                continue;
            }
            db.replica |= what == "walreceiver" || what.starts_with("walreceiver streaming");
            if what == "archiver" || what.starts_with("archiver last was ") || what.starts_with("archiver archiving ") {
                db.archive = Some(true);
            } else if what.starts_with("archiver failed on ") {
                db.archive = Some(false);
            }
        }
        db.data.push(data);
        match list.iter_mut().find(|d| d.name == db.name) {
            Some(known) => {
                // GitLab's image has a PostgreSQL and a Redis: the one that matters decides
                known.keeps = known.keeps.max(db.keeps);
                known.replica &= db.replica;
                known.archive = if known.archive == Some(false) { known.archive } else { db.archive.or(known.archive) };
                known.kinds.extend(db.kinds.into_iter().filter(|k| !known.kinds.contains(k)).collect::<Vec<_>>());
                known.servers.extend(db.servers.into_iter().filter(|k| !known.servers.contains(k)).collect::<Vec<_>>());
                known.data.extend(db.data.into_iter().filter(|d| !known.data.contains(d)).collect::<Vec<_>>());
                known.ports.extend(db.ports.into_iter().filter(|p| !known.ports.contains(p)).collect::<Vec<_>>());
            }
            None => list.push(db),
        }
    }
    // the order of the process ids changes with every restart
    list.sort_by(|a, b| a.name.cmp(&b.name));
    list
}

// ---------------------------------------------------------------------------------------------------------------------
// Jobs that look like a backup
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Job {
    pub place: String,
    /// What it saves; empty: nothing that sq can see.
    pub actions: Vec<Action>,
    /// A copy can leave this server.
    pub remote: bool,
    pub last: Option<Run>,
    /// Its timer went off after that, and systemd did not start it.
    pub skipped: Option<Run>,
    /// It is at work right now.
    pub running: bool,
}

impl Job {
    /// The backup programs it calls, each once; empty: only a name says "backup".
    fn tools(&self) -> Vec<&'static str> {
        let mut tools: Vec<&'static str> = Vec::new();
        for tool in self.actions.iter().filter_map(|a| a.tool) {
            if !tools.contains(&tool) {
                tools.push(tool);
            }
        }
        tools
    }

    /// `pg_dump, restic (/etc/cron.d/backup)`
    fn label(&self) -> String {
        let tools = self.tools();
        if tools.is_empty() { self.place.clone() } else { format!("{} ({})", tools.join(", "), self.place) }
    }
}

/// `db-backup.sh`, `backup:run`, `postgres-backup-local`: a name somebody gave to a backup.
fn named_backup(word: &str) -> bool {
    let name = base(word).to_ascii_lowercase();
    ["backup", "bkup", "bkp", "dbdump", "db-dump", "db_dump", "postgresus", "databasus", "pgbackweb"].iter().any(|w| name.contains(w))
}

/// Does a command call a backup by its name? A folder on the command line does not count: `find /srv/backup -delete`
/// only cleans up.
fn calls_backup(text: &str) -> bool {
    const BEFORE: &[&str] = &["sudo", "nice", "ionice", "timeout", "flock", "env", "sh", "bash", "exec", "test", "[", "cd"];
    text.lines().any(|line| {
        let program = line
            .split_whitespace()
            .map(|w| w.trim_matches(['"', '\'']))
            .find(|w| !w.starts_with('-') && !w.contains('=') && !w.chars().all(|c| c.is_ascii_digit()) && !BEFORE.contains(&base(w)));
        // `BACKUP_DIR` is a variable
        let is_call = |w: &str| !w.starts_with(['/', '~', '.', '-', '$']) && w.chars().any(|c| c.is_ascii_lowercase());
        program.is_some_and(named_backup) || words(line).iter().any(|w| is_call(w) && named_backup(w))
    })
}

/// `backup@203.0.113.7:/srv`, `store::module`, `rsync://store/x`, and what is left of `${HOST}:/srv`: another machine.
fn is_remote_target(word: &str) -> bool {
    word.starts_with("rsync://")
        || word
            .split_once(':')
            .is_some_and(|(host, path)| !path.is_empty() && !host.contains('/') && !host.starts_with('-') && host.len() != 1)
}

/// Can what it saves leave this server? `rsync` counts when it names another machine.
fn is_sent(texts: &[&str], actions: &[Action]) -> bool {
    let far = |tool: &str| saves::TOOLS.iter().any(|(name, _, far)| *far && *name == tool);
    actions.iter().filter_map(|a| a.tool).any(far)
        || texts.iter().any(|text| {
            let words = words(text);
            let calls = |name: &str| words.iter().any(|w| base(w) == name);
            UPLOADS.iter().any(|u| calls(u)) || (calls(saves::RSYNC) && words.iter().any(|w| is_remote_target(w)))
        })
}

/// Everything that starts by itself and looks like a backup. `started`: the scripts behind the sources.
fn find_jobs(sources: &[Source], started: &Started, server: &Server) -> Vec<Job> {
    server.used.set(0);
    let jobs = sources.iter().filter(|s| !SYSTEM_JOBS.contains(&s.place.as_str())).filter_map(|s| {
        let scripts = started.by(s);
        let mut actions = saves::actions(s, &scripts, server);
        if actions.is_empty() {
            let unit = s.last.as_ref().map(|r| r.unit.as_str()).unwrap_or("");
            // `docker exec shop-db /backup.sh`: a script inside the container
            let (names, perhaps) = saves::named(s, &scripts, server);
            let in_container = !names.is_empty() && words(&s.text).iter().any(|w| named_backup(w));
            let named = named_backup(&s.place)
                || named_backup(unit)
                || calls_backup(&s.text)
                || in_container
                || scripts.iter().any(|script| named_backup(&script.path));
            if !named {
                return None;
            }
            actions.push(Action { names, perhaps, ..Action::default() });
        }
        let texts: Vec<&str> = [s.text.as_str()].into_iter().chain(scripts.iter().map(|s| s.text.as_str())).collect();
        let remote = is_sent(&texts, &actions);
        Some(Job { place: s.place.clone(), actions, remote, last: s.last.clone(), skipped: s.skipped.clone(), running: s.running })
    });
    jobs.collect()
}

/// Containers made for backups, by their image, name or command.
fn container_jobs(containers: &[docker::Container], server: &Server) -> Vec<Job> {
    let databases = server.databases;
    // a database called `backup-db` is no backup
    let others = containers.iter().filter(|c| c.running && !databases.iter().any(|d| d.container && d.name == c.key_name()));
    let jobs = others.filter_map(|c| {
        let image = c.image.split('@').next().unwrap_or("");
        let image = image.rsplit_once(':').map(|(name, _)| name).filter(|name| !name.is_empty()).unwrap_or(image);
        let service = c.compose.as_ref().map_or("", |(_, service)| service);
        let command = c.cmdline.join("\n");
        let named = named_backup(image) || named_backup(&c.name) || named_backup(service) || calls_backup(&command);
        let mut actions = saves::container_actions(c, server);
        if actions.is_empty() && !named {
            return None;
        }
        // `prodrigestivill/postgres-backup-local`: the image says for which database it is made
        if named && !actions.iter().any(Action::dumps) {
            let made_for =
                [("postgres", "pg_dump"), ("pg-", "pg_dump"), ("mysql", "mysqldump"), ("mariadb", "mysqldump"), ("mongo", "mongodump")];
            let tool = made_for.iter().find(|(word, _)| image.contains(word)).map(|(_, tool)| *tool);
            if tool.is_some() || actions.is_empty() {
                actions.push(Action { tool, ..Action::default() });
            }
        }
        for action in actions.iter_mut().filter(|a| !a.other) {
            let fits = |d: &&Database| !action.dumps() || d.kinds.iter().any(|k| action.made_for(*k));
            // it sees the database's volume: that is what it saves
            let sees = |d: &&Database| d.data.iter().filter_map(Data::folder).any(|f| c.mounts.iter().any(|m| within(f, &m.source)));
            let mut found: Vec<String> = databases.iter().filter(fits).filter(sees).map(|d| d.name.clone()).collect();
            // or the only one it can be made for in its own project
            let beside: Vec<&Database> =
                databases.iter().filter(fits).filter(|d| action.dumps() && !c.project.is_empty() && d.project == c.project).collect();
            if found.is_empty() && action.names.is_empty() && beside.len() == 1 {
                found.push(beside[0].name.clone());
            }
            found.retain(|name| !action.names.contains(name));
            action.names.extend(found);
            if !action.names.is_empty() {
                action.perhaps.clear();
                action.open = false;
            }
        }
        Some(Job { place: format!("container {}", c.key_name()), remote: is_sent(&[&command], &actions), actions, ..Job::default() })
    });
    jobs.collect()
}

/// PostgreSQL that hands its log of changes to a program of the owner (`archive_command`).
fn archive_jobs(databases: &[Database]) -> Vec<Job> {
    let archives = databases.iter().filter(|d| d.archive.is_some());
    archives
        .map(|d| Job {
            place: format!("postgresql.conf of {}", d.name),
            actions: vec![Action { tool: Some("archive_command"), names: vec![d.name.clone()], ..Action::default() }],
            remote: true,
            ..Job::default()
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BackupState {
    pub now: i64,
    pub root: bool,
    /// The processes of other accounts can't be seen (`hidepid`), and there is no root to ask.
    pub hidden: bool,
    /// The name of this server, which backups often have in theirs.
    pub hostname: String,
    pub databases: Vec<Database>,
    pub jobs: Vec<Job>,
    /// Cron files that look like a backup but are never started, and why.
    pub never_run: Vec<(String, NeverRun)>,
    /// Jobs whose scripts were not all read.
    pub unread: Vec<String>,
    /// Docker gives no answer, so nothing is known about its containers.
    pub silent: bool,
    pub conf: Conf,
    pub watched: Vec<Watched>,
    /// Device number of each data folder.
    pub devices: BTreeMap<String, u64>,
}

/// Command line and cgroup of the processes in `$@`: one line each, `/proc/1/cmdline:…`.
const READ_PROCESSES: &str = r#"for p in "$@"; do set -- "$@" "/proc/$p/cmdline" "/proc/$p/cgroup"; shift; done; grep -aH '' "$@""#;

/// Where they keep their data. PostgreSQL, MySQL and Redis work in that folder; MongoDB holds a file open there.
/// `$1`: ids, `$2`: ids of MongoDB, `$3`: ids of Redis.
const READ_FOLDERS: &str = r#"for p in $1; do printf '/proc/%s/cwd:%s\n' "$p" "$(readlink -n "/proc/$p/cwd" | tr '\n' '?')"; done
for p in $2; do find "/proc/$p/fd" -lname '*/mongod.lock' -printf "/proc/$p/cwd:%l\0" | tr '\n\0' '?\n'; done
for p in $3; do
  c=/proc/$p/cwd; ls "$c/" >/dev/null || continue
  k=nothing
  for f in "$c"/*.rdb; do [ -s "$f" ] && k=snapshot; done
  for f in "$c/appendonlydir" "$c"/*.aof; do [ -e "$f" ] && k=all; done
  printf '/proc/%s/stored:%s\n' "$p" "$k"
done"#;

/// Everything that runs, as (process id, name). `None`: this account sees only its own processes.
fn process_names() -> Option<Vec<(u32, String)>> {
    if std::fs::read("/proc/1/comm").is_ok() {
        let names = std::fs::read_dir("/proc").ok()?.flatten().filter_map(|entry| {
            let pid = entry.file_name().to_str()?.parse().ok()?;
            Some((pid, std::fs::read_to_string(format!("/proc/{}/comm", pid)).ok()?.trim().to_string()))
        });
        return Some(names.collect());
    }
    let (out, root) = read_script("grep -H '' /proc/[0-9]*/comm", &[], 10);
    root.then(|| proc_lines(&out).map(|(pid, _, name)| (pid, name.to_string())).collect())
}

fn load_processes(names: &[(u32, String)]) -> Vec<Process> {
    let mut list: Vec<Process> = names
        .iter()
        .filter(|(_, comm)| SERVERS.iter().any(|(name, ..)| name == comm))
        .map(|(pid, comm)| Process { pid: *pid, comm: comm.clone(), ..Process::default() })
        .collect();
    if list.is_empty() {
        return list;
    }
    list.sort_by_key(|p| p.pid);
    let pids: Vec<String> = list.iter().map(|p| p.pid.to_string()).collect();
    let mut elsewhere: Vec<u32> = Vec::new();
    for (pid, file, value) in proc_lines(&read_script(READ_PROCESSES, &pids, 10).0) {
        let Some(p) = list.iter_mut().find(|p| p.pid == pid) else {
            continue;
        };
        if file == "cmdline" {
            p.cmdline = value.replace('\0', " ").trim().to_string();
        } else {
            if in_guest_system(value) {
                elsewhere.push(pid);
            }
            if let Some(id) = container_id(value) {
                p.container = id.to_string();
            }
        }
    }
    // a database in an LXC container or a VM is the business of that system
    list.retain(|p| !elsewhere.contains(&p.pid));
    let ids = |keep: &dyn Fn(&Process) -> bool| list.iter().filter(|p| keep(p)).map(|p| p.pid.to_string()).collect::<Vec<_>>().join(" ");
    let kind = |p: &Process| SERVERS.iter().find(|(name, ..)| *name == p.comm).map(|(_, kind, _)| *kind);
    let args = [ids(&|p| p.helper().is_none()), ids(&|p| kind(p) == Some(Mongodb)), ids(&|p| kind(p) == Some(Redis))];
    let folders = read_script(READ_FOLDERS, &args, 10).0;
    for (pid, what, value) in proc_lines(&folders) {
        let Some(p) = list.iter_mut().find(|p| p.pid == pid) else {
            continue;
        };
        match what {
            "cwd" => p.folder = value.strip_suffix("/mongod.lock").unwrap_or(value).to_string(),
            _ => {
                p.stored = Some(if value == "all" {
                    Keeps::Yes
                } else if value == "snapshot" {
                    Keeps::Maybe
                } else {
                    Keeps::No
                })
            }
        }
    }
    for p in &mut list {
        // MongoDB works in `/`, and without root the folder can't be seen: the command line may name it
        if p.folder.is_empty() || p.folder == "/" {
            p.folder = option(&p.cmdline, &["-D", "--datadir", "--dbpath"]).filter(|f| f.starts_with('/')).unwrap_or_default().to_string();
        }
    }
    if list.iter().any(|p| p.container.is_empty() && p.helper().is_none()) {
        for socket in firewall::listening_sockets().iter().filter(|l| l.proto == "tcp" && l.pid > 0) {
            for p in list.iter_mut().filter(|p| p.pid == socket.pid && !p.ports.contains(&socket.port)) {
                p.ports.push(socket.port);
            }
        }
    }
    list
}

/// The value of an option on a command line: `-D /x`, `--datadir=/x`.
fn option<'a>(cmdline: &'a str, names: &[&str]) -> Option<&'a str> {
    let mut words = cmdline.split_whitespace();
    while let Some(w) = words.next() {
        let (name, value) = w.split_once('=').map(|(name, value)| (name, Some(value))).unwrap_or((w, None));
        if names.contains(&name) {
            return value.or_else(|| words.next());
        }
    }
    None
}

pub fn load_state() -> BackupState {
    let names = process_names();
    let processes = load_processes(names.as_deref().unwrap_or_default());
    let containers = docker::list_containers().unwrap_or_default();
    let databases = databases(&processes, &containers);
    let hostname = std::fs::read_to_string("/etc/hostname").unwrap_or_default().trim().to_string();
    let mut server = Server { databases: &databases, interfaces: &net::read_interfaces(), hostname: &hostname, ..Server::default() };
    let sources = jobs::load_sources();
    let started = Started::read(&sources.list, &read_scripts);
    let mut found = find_jobs(&sources.list, &started, &server);
    if server.settings.read() {
        // now with what is in the settings they name
        found = find_jobs(&sources.list, &started, &server);
    }
    let mut jobs = archive_jobs(&databases);
    jobs.extend(found);
    jobs.extend(container_jobs(&containers, &server));
    let looks_like_one = |source: &Source| {
        let source = std::slice::from_ref(source);
        !find_jobs(source, &Started::read(source, &read_scripts), &server).is_empty()
    };
    let never_run =
        sources.never.into_iter().filter(|(source, _)| looks_like_one(source)).map(|(source, why)| (source.place, why)).collect();
    let conf = sys::read_file_maybe_root(CONF).map(|c| notes::parse(&c)).unwrap_or_default();
    let watched = files::load(&conf);
    let folders: Vec<String> = databases.iter().flat_map(|d| d.data.iter().filter_map(Data::folder)).map(String::from).collect();
    let devices = if folders.is_empty() || watched.is_empty() {
        BTreeMap::new()
    } else {
        let out = read_script("stat -L -c '%d %n' \"$@\"", &folders, 5).0;
        out.lines().filter_map(|l| l.split_once(' ')).filter_map(|(d, path)| Some((path.to_string(), d.parse().ok()?))).collect()
    };
    BackupState {
        now: sys::epoch_now() as i64,
        root: sys::root_reads_available(),
        hidden: names.is_none(),
        hostname: hostname.clone(),
        jobs,
        never_run,
        unread: sources.unread.into_iter().chain(started.unread).collect(),
        silent: docker::is_silent(),
        conf,
        watched,
        devices,
        databases,
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Review
// ---------------------------------------------------------------------------------------------------------------------

/// What is known about the backup of one database.
#[derive(Debug, PartialEq, Eq)]
enum Cover<'a> {
    None,
    /// A backup of files, or of one of several databases: sq can't see whether this one is part of it.
    Maybe(Vec<&'a Job>),
    /// A job made for this database, and what it does with it.
    Yes(Vec<(&'a Job, &'a Action)>),
}

impl BackupState {
    fn ignored(&self, db: &Database) -> bool {
        self.conf.ignored.iter().any(|(name, _)| *name == db.name)
    }

    /// Databases somebody would miss, and that nobody took off the list.
    fn to_judge(&self) -> impl Iterator<Item = &Database> {
        self.databases.iter().filter(|d| d.keeps != Keeps::No && !self.ignored(d))
    }

    /// The only database of its kind needs no name in the job.
    fn only_one(&self, kind: Kind) -> bool {
        self.to_judge().filter(|d| d.keeps == Keeps::Yes && d.kinds.contains(&kind)).count() == 1
    }

    /// Does this action save this database? `None`: sq can't see that.
    fn saves(&self, action: &Action, db: &Database) -> Option<bool> {
        if action.other || action.leaves_out.contains(&db.name) {
            return Some(false);
        }
        let kind = db.kinds.iter().copied().find(|k| action.made_for(*k));
        if action.dumps() && kind.is_none() {
            return Some(false);
        }
        if action.names.contains(&db.name) {
            return Some(true);
        }
        if !action.names.is_empty() || (action.dumps() && !action.open && action.perhaps.iter().any(|n| *n != db.name)) {
            return if action.perhaps.contains(&db.name) { None } else { Some(false) };
        }
        // it names none, or only this one: that is enough when it can be no server on another machine
        let certain = !action.open && kind.is_some_and(|k| self.only_one(k)) && action.perhaps.iter().all(|n| *n == db.name);
        if certain { Some(true) } else { None }
    }

    fn cover(&self, db: &Database) -> Cover<'_> {
        let mut sure = Vec::new();
        let mut perhaps: Vec<&Job> = Vec::new();
        for job in &self.jobs {
            let found: Vec<(&Action, Option<bool>)> = job.actions.iter().map(|a| (a, self.saves(a, db))).collect();
            sure.extend(found.iter().filter(|(_, saves)| *saves == Some(true)).map(|(a, _)| (job, *a)));
            // what leaves its files out, or saves another database, says no about the rest of the job too
            if found.iter().any(|(_, saves)| saves.is_none()) {
                perhaps.push(job);
            }
        }
        if !sure.is_empty() {
            Cover::Yes(sure)
        } else if perhaps.is_empty() {
            Cover::None
        } else {
            Cover::Maybe(perhaps)
        }
    }

    /// The database whose name a backup file has: `shop-db-1-2026-12-24.sql.gz`. The longest name counts: `shop-db` is no
    /// backup of `shop`. One that several databases have says nothing, and then `mysql-all.sql` is the one MySQL server.
    /// The name of a compose project is that of its database as well, on a dump: `shop-2026-12-24.sql.gz`.
    fn owner(&self, w: &Watched, file: &BackupFile) -> Option<(&Database, Claim)> {
        let text = w.telling(&file.path).to_ascii_lowercase();
        let own = text.rfind('/').map_or(0, |at| at + 1);
        // the watched folder itself can have any name: `/mnt/nas`
        let folder = base(&w.path).len();
        let below = !w.path.contains(['*', '?', '[']) && text.as_bytes().get(folder) == Some(&b'/');
        let folder = if below { folder + 1 } else { 0 };
        // in the name of its folder only, a dump: `shop/uploads.tar.gz` holds the files of a program
        let of_files = matches!(file.what, What::Archive | What::Store(_) | What::Other);
        let from = if of_files { own } else { 0 };
        let in_word = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric());
        // where this name starts and ends
        let find = |name: &str, whole: bool| {
            let found = text.rmatch_indices(name).filter(|(at, _)| *at >= from).map(|(at, _)| (at, at + name.len()));
            let mut found = found.filter(|(start, _)| !in_word(text[..*start].chars().next_back()));
            found.find(|(_, end)| !(whole && in_word(text[*end..].chars().next())))
        };
        let claim = |db: &Database, start: usize, end: usize, of_server: bool| {
            // a copy of Redis' only file is as good as a dump
            let of_redis = db.kinds.iter().all(|k| *k == Redis);
            let whole = file.is_dump() || (file.what == What::Archive && of_redis);
            let folder = folder.min(start);
            if !whole || !holds_all(db, &self.hostname, &text[..folder], &text[folder..start], &text[end..]) {
                Claim::Perhaps
            } else if of_server {
                Claim::OfServer(match w.holds(file) {
                    Holds::Unknown if of_redis || says_all(&text[folder..]) => Holds::All,
                    holds => holds,
                })
            } else {
                Claim::Sure
            }
        };
        // the dump of Redis is none of the PostgreSQL next to it
        let fits = |kind: Kind| file.kind.is_none_or(|of| of == kind);
        let longest = |d: &Database| {
            // the name of its project, or of what is in it: only on a dump
            let on_dumps = d.databases.iter().chain(Some(&d.project)).filter(|_| file.is_dump() || file.what == What::List);
            // `db` is part of too many names, and `postgres` of the ones of every server
            let on_dumps = on_dumps.filter(|n| !is_usual(&n.to_ascii_lowercase()));
            let names = d.names().chain(on_dumps).filter(|n| n.len() > 2).map(|n| n.to_ascii_lowercase());
            names.filter_map(|n| find(&n, true)).max_by_key(|(start, end)| end - start)
        };
        let fitting = self.databases.iter().filter(|d| d.kinds.iter().any(|k| fits(*k)));
        let named: Vec<((usize, usize), &Database)> = fitting.filter_map(|d| Some((longest(d)?, d))).collect();
        if let Some(most) = named.iter().map(|((start, end), _)| end - start).max() {
            let best: Vec<&((usize, usize), &Database)> = named.iter().filter(|((start, end), _)| end - start == most).collect();
            // next to the cache of the same project, the dump is the one of the database
            let real: Vec<&((usize, usize), &Database)> = best.iter().filter(|(_, d)| d.keeps == Keeps::Yes).copied().collect();
            return match (best.as_slice(), real.as_slice()) {
                ([((start, end), d)], _) | (_, [((start, end), d)]) => {
                    // `postgres-2026-12-24.sql.gz` can be all of it, or only the database that every server has
                    let of_server = !d.container || d.unnamed || is_usual(&text[*start..*end]);
                    Some((d, claim(d, *start, *end, of_server)))
                }
                _ => None,
            };
        }
        if of_files {
            return None;
        }
        let kind_words = |k: Kind| -> &[&str] {
            match k {
                Postgres => &["postgres", "pgsql", "pgdump", "pg_", "pg-"],
                Mysql => &["mysql", "mariadb"],
                Mongodb => &["mongo"],
                Redis => &["redis", "valkey"],
            }
        };
        self.to_judge().find_map(|d| {
            let start = d.kinds.iter().filter(|k| fits(**k) && self.only_one(**k)).find_map(|k| {
                let word = kind_words(*k).iter().find_map(|w| find(w, false)).map(|(start, _)| start);
                // a folder that mongodump has written needs no such word
                word.or((file.kind == Some(*k)).then_some(own))
            })?;
            Some((d, claim(d, start, start, true)))
        })
    }

    /// The backup files of each database, and the paths where any of them can be.
    fn files(&self) -> Files<'_> {
        let mut out = Files::default();
        for w in &self.watched {
            let owners: Vec<Option<(&Database, Claim)>> = w.files.iter().map(|f| self.owner(w, f)).collect();
            let nobody = |f: &&BackupFile| self.owner(w, f).is_none();
            let itself = BackupFile::new(&w.path, 0, 0, 0);
            let mut open: Vec<Option<Kind>> = match w.files.is_empty() {
                true => Some(&itself).filter(nobody).map(|f| f.kind).into_iter().collect(),
                false => w.files.iter().zip(&owners).filter(|(_, owner)| owner.is_none()).map(|(f, _)| f.kind).collect(),
            };
            // sq has not seen all of them
            open.extend(w.incomplete.then_some(None));
            if !open.is_empty() {
                out.unnamed.push((&w.path, open.into_iter().collect::<Option<Vec<Kind>>>().unwrap_or_default()));
            }
            for db in &self.databases {
                let newest = |fits: &dyn Fn(Claim) -> bool| {
                    let of = w.files.iter().zip(&owners).filter(|(_, o)| o.is_some_and(|(d, claim)| d.name == db.name && fits(claim)));
                    w.newest_of(of.map(|(file, _)| file), self.now)
                };
                // `mysql.sql.gz` is not all of the server as long as the dump of another database there fails
                let others = |f: &BackupFile| self.owner(w, f).is_none_or(|(d, _)| d.name == db.name);
                let claim = |file: &BackupFile| self.owner(w, file).map_or(Claim::Perhaps, |(_, claim)| claim);
                let part =
                    |file: &BackupFile| claim(file) == Claim::OfServer(Holds::All) && w.fails(&|f| !f.is_like(file) && others(f), self.now);
                let sure = newest(&|claim| matches!(claim, Claim::Sure | Claim::OfServer(Holds::All)));
                let failing = sure.is_some_and(part);
                let any = newest(&|_| true).filter(|any| failing || sure.is_none_or(|sure| sure.path != any.path));
                let list = out.of.entry(db.name.as_str()).or_default();
                list.extend(sure.filter(|_| !failing).map(|file| Named { w, file, claim: claim(file), doubt: None }));
                list.extend(any.map(|file| {
                    let claim = claim(file);
                    Named { w, file, claim, doubt: Some(why_not_all(file, claim, failing)) }
                }));
            }
        }
        out.of.values_mut().for_each(|list| list.sort_by_key(|n| (n.doubt.is_some(), -n.file.time)));
        out
    }
}

/// Is a file with the name of a database a backup of all of it?
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Claim {
    Sure,
    /// It has the name of the server (`mysql-2026-12-24.sql.gz`), which can have more databases than one: are they in it?
    OfServer(Holds),
    Perhaps,
}

/// The newest file with the name of a database in one watched path.
#[derive(Debug, Clone, Copy)]
struct Named<'a> {
    w: &'a Watched,
    file: &'a BackupFile,
    claim: Claim,
    /// Why it may not be a backup of all of it.
    doubt: Option<&'static str>,
}

impl Named<'_> {
    /// `is 9 hours old (shop-2026-12-24.sql.gz in /srv/backup)`
    fn age(&self, now: i64) -> String {
        format!("is {} old ({} in {})", span(now - self.file.time), self.w.shown(self.file), self.w.path)
    }

    fn is_good(&self, now: i64) -> bool {
        self.w.is_good(self.file, now)
    }
}

#[derive(Debug, Default)]
struct Files<'a> {
    /// By the name of the database: the ones without a doubt first, and the newest first.
    of: HashMap<&'a str, Vec<Named<'a>>>,
    /// Watched paths with files that name no database: any one of these kinds can be in there. None: of any kind.
    unnamed: Vec<(&'a str, Vec<Kind>)>,
}

impl<'a> Files<'a> {
    fn of(&self, db: &Database) -> &[Named<'a>] {
        self.of.get(db.name.as_str()).map_or(&[], Vec::as_slice)
    }
}

/// `failing`: its name says nothing against it, but other dumps next to it fail.
fn why_not_all(file: &BackupFile, claim: Claim, failing: bool) -> &'static str {
    match (file.what, claim) {
        (What::List, _) => "but that is only a list of accounts or tables",
        (What::Piece, _) => "but it is only good together with a whole one",
        (What::Archive | What::Store(_) | What::Other, _) => "but sq can't tell which files are in it",
        (_, Claim::OfServer(Holds::One)) => "but it was made for one database (or some), not for the whole server",
        (_, Claim::OfServer(Holds::First)) => {
            "but it begins with the dump of one database, and it is too large to look whether the others follow"
        }
        (_, Claim::OfServer(Holds::Unknown)) => "but sq can't see whether all databases of that server are in it",
        _ if failing => "but other dumps there are not right",
        _ => "but its name says that it may be only a part, or something else",
    }
}

/// Does the name of a dump say that all databases of a server are in it? `mysql-all-2026-12-24.sql.gz.gpg`
fn says_all(name: &str) -> bool {
    const WORDS: &[&str] = &["all", "alldb", "alldbs", "alldatabases", "dumpall", "full", "complete", "whole", "cluster", "basebackup"];
    let mut words = name.split(|c: char| !c.is_ascii_alphanumeric());
    words.any(|word| WORDS.contains(&word) || word.ends_with("dumpall"))
}

const KINDS: &[&str] = &["postgresql", "postgres", "pgsql", "pg", "mysql", "mariadb", "mongodb", "mongo", "redis", "valkey", "keydb"];

/// Words in the names of backup files that say nothing about what is in them, among them the servers and their tools.
fn is_usual(word: &str) -> bool {
    const COUNTED: &[&str] = &["week", "month", "day", "hour"];
    const WORDS: &[&str] = &[
        "db",
        "dbs",
        "database",
        "databases",
        "dump",
        "dumps",
        "dumpall",
        "backup",
        "backups",
        "bak",
        "bkp",
        "full",
        "all",
        "complete",
        "whole",
        "daily",
        "weekly",
        "monthly",
        "yearly",
        "hourly",
        "nightly",
        "latest",
        "last",
        "current",
        "newest",
        "auto",
        "automatic",
        "scheduled",
        "cron",
        "prod",
        "production",
        "live",
        "main",
        "localhost",
        "docker",
        "container",
        "containers",
        "compose",
        "snapshot",
        "snapshots",
        "server",
        "cluster",
        "instance",
        "base",
        "basebackup",
        "custom",
        "plain",
        "jan",
        "feb",
        "mar",
        "apr",
        "may",
        "jun",
        "jul",
        "aug",
        "sep",
        "oct",
        "nov",
        "dec",
        "january",
        "february",
        "march",
        "april",
        "june",
        "july",
        "august",
        "september",
        "october",
        "november",
        "december",
        "sql",
        "psql",
        "dmp",
        "rdb",
        "bson",
        "archive",
        "tar",
        "tgz",
        "tbz",
        "tbz2",
        "txz",
        "tzst",
        "zip",
        "7z",
        "gz",
        "zst",
        "xz",
        "bz2",
        "lz4",
        "gpg",
        "enc",
        "age",
    ];
    // `pg17`, `week52`, `mysqldump`
    let bare = word.trim_end_matches(|c: char| c.is_ascii_digit());
    let mut rest = KINDS.iter().filter_map(|kind| bare.strip_prefix(kind));
    WORDS.contains(&word) || COUNTED.contains(&bare) || rest.any(|rest| rest.is_empty() || WORDS.contains(&rest))
}

/// Does the rest of its name let a file be a backup of all of this database? `shop-test-2026-12-24.sql.gz` is another one,
/// `shop-eu-2026-12-24.sql.gz` a part of it at most, `nextcloud-postgres-2026-12-24.sql.gz` one database of that server, and
/// `web2/shop-2026-12-24.sql.gz` comes from another machine. `before`, `behind`: around its name. `folder`: the watched one.
fn holds_all(db: &Database, host: &str, folder: &str, before: &str, behind: &str) -> bool {
    /// In the copy of a whole system.
    const FOLDERS: &[&str] = &["var", "srv", "opt", "mnt", "data", "home", "root", "lib", "local"];
    /// With a number behind it, this is one of several.
    const SERVERS: &[&str] = &["db", "database", "server", "prod", "production", "live", "main", "instance", "cluster", "docker"];
    const OTHERS: &[&str] = &[
        "test",
        "tests",
        "testing",
        "staging",
        "stage",
        "dev",
        "devel",
        "development",
        "old",
        "copy",
        "tmp",
        "temp",
        "etc",
        "conf",
        "config",
        "configs",
        "schema",
        "demo",
        "sandbox",
        "sample",
        "example",
    ];
    fn words(text: &str) -> impl Iterator<Item = &str> {
        text.split(|c: char| !c.is_ascii_alphanumeric()).filter(|w| !w.is_empty())
    }
    let own = [&db.name, &db.service, &db.project].into_iter().chain(&db.databases).chain(&db.volumes);
    let own: Vec<String> = own.map(|n| n.to_ascii_lowercase()).collect();
    let is_own = |word: &str| own.iter().any(|name| words(name).any(|w| w == word));
    if words(folder).any(|word| OTHERS.contains(&word) && !is_own(word)) {
        return false;
    }
    let is_digits = |word: &str| word.bytes().all(|c| c.is_ascii_digit());
    let before = files::series(&without_host(before, host));
    // `db-2/shop-2026-12-24.sql.gz`: the second one of several machines. `backup-2/` and `mysql-8/` say nothing like that
    let of_machine = |pair: &[&str]| {
        let (name, number) = (pair[0], pair[1]);
        let one_of_several = SERVERS.contains(&name) || (KINDS.contains(&name) && number.parse().is_ok_and(|n: u16| n < 4));
        one_of_several && matches!(number.len(), 1..=3) && is_digits(number) && !is_own(number)
    };
    if before.split('/').any(|part| part.split(['-', '_', '.']).collect::<Vec<_>>().windows(2).any(of_machine)) {
        return false;
    }
    // `10.0.0.7-shop-2026-12-24.sql.gz`
    let address = |part: &str| part.trim_matches('.').parse::<std::net::Ipv4Addr>().is_ok();
    let known = |word: &str| (is_digits(word) && word.len() <= 4) || is_usual(word) || is_own(word) || FOLDERS.contains(&word);
    if before.split(|c: char| !(c.is_ascii_digit() || c == '.')).any(address) || !words(&before).all(known) {
        return false;
    }
    let mut dated = false;
    for (n, part) in files::series(&without_host(behind, host)).split('#').enumerate() {
        // behind the date, a number or two letters say nothing: `shop-2026-12-24-42.sql.gz`
        dated |= n > 0;
        for word in words(part) {
            let number = is_digits(word);
            // `202612`: a month, or a week
            dated |= number && word.starts_with("20") && matches!(word.len(), 4 | 6);
            if !(dated && (number || word.len() <= 2) || is_usual(word) || is_own(word)) {
                return false;
            }
        }
    }
    true
}

/// `web1/shop-` → `    /shop-`: the name of this server says nothing about which of its databases is in a file.
fn without_host(text: &str, host: &str) -> String {
    let mut text = text.to_string();
    let host = host.to_ascii_lowercase();
    let in_word = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric());
    for name in [host.as_str(), host.split('.').next().unwrap_or("")].into_iter().filter(|name| !name.is_empty()) {
        let found: Vec<usize> = text.match_indices(name).map(|(at, _)| at).collect();
        for at in found {
            let end = at + name.len();
            if !in_word(text[..at].chars().next_back()) && !in_word(text[end..].chars().next()) {
                text.replace_range(at..end, &" ".repeat(name.len()));
            }
        }
    }
    text
}

/// The jobs, each once.
fn job_list<'a>(jobs: impl Iterator<Item = &'a Job>) -> String {
    let mut labels: Vec<String> = Vec::new();
    for label in jobs.map(Job::label) {
        if !labels.contains(&label) {
            labels.push(label);
        }
    }
    labels.join(", ")
}

/// Why a run that ended without an error does not prove that this database is saved.
fn doubts(db: &Database, job: &Job, action: &Action, run: &Run, now: i64) -> Vec<String> {
    let mut out = Vec::new();
    out.extend(job.skipped.as_ref().map(|r| format!("its timer went off again on {}, and nothing ran", r.when)));
    if run.stays {
        out.push("it still counts as running (RemainAfterExit=yes), so its timer does not start it again".to_string());
    }
    let days = sys::parse_date_days(run.when.split(' ').next().unwrap_or("")).map(|day| now.div_euclid(DAY) - day);
    out.extend(days.filter(|d| *d > OLD_RUN_DAYS).map(|d| format!("that was {} days ago, and nothing since", d)));
    match &action.scope {
        Scope::Part(what) => out.push(what.clone()),
        // Redis writes a new file, and then puts it in the place of the old one: a copy is always whole
        Scope::Files if db.kinds.iter().any(|k| *k != Redis) => out.push(
            "it copies the files of a running server, and such a copy often can't be used: only a dump, or a copy while the \
             server is stopped, is sure to be good"
                .to_string(),
        ),
        Scope::Unclear => out.push("sq can't see what it saves".to_string()),
        _ => {}
    }
    out.extend(action.doubts());
    out
}

fn review_run(s: &BackupState, db: &Database, sure: &[(&Job, &Action)], files: &[Named]) -> Option<Finding> {
    let name = db.label();
    let runs: Vec<(&Job, &Action, &Run)> = sure.iter().filter_map(|(job, action)| Some((*job, *action, job.last.as_ref()?))).collect();
    // the last ones first
    let mut worked: Vec<(&Job, &Run, Vec<String>)> =
        runs.iter().filter(|(.., run)| run.worked).map(|(job, action, run)| (*job, *run, doubts(db, job, action, run, s.now))).collect();
    worked.sort_by(|a, b| (a.2.is_empty(), &a.1.when).cmp(&(b.2.is_empty(), &b.1.when)).reverse());
    let Some((job, run, why)) = worked.into_iter().next() else {
        // the failed run has a finding of its own
        let failed = || runs.iter().map(|(job, ..)| *job);
        return (!runs.is_empty()).then(|| sys::info(format!("{}: {}, but the last run failed", name, job_list(failed()))));
    };
    let text = format!("{}: {}, the last run ({}) ended without an error", name, job.label(), run.when);
    if why.is_empty() {
        return Some(sys::ok(text));
    }
    let mut details = why;
    match files.iter().find(|n| n.is_good(s.now)) {
        Some(n) => details.push(format!("a file with its name {}, {}", n.age(s.now), n.doubt.unwrap_or_default())),
        None if files.is_empty() => {
            details.push("the files say more than the run: sq linux backup update lets sq check their age and size".to_string());
        }
        None => {}
    }
    Some(sys::info(text).with_details(details.iter().map(|d| color::gray(d)).collect()))
}

fn review_database(s: &BackupState, db: &Database, all: &Files) -> Finding {
    let name = db.label();
    let files = all.of(db);
    let good = files.iter().find(|n| n.is_good(s.now));
    if let Some(n) = good.filter(|n| n.doubt.is_none()) {
        return sys::ok(format!("{}: its newest backup {}", name, n.age(s.now)));
    }
    let cover = s.cover(db);
    if let Cover::Yes(sure) = &cover
        && let Some(finding) = review_run(s, db, sure, files)
    {
        return finding;
    }
    // files that came again and again, and stopped: one old dump made by hand says nothing. Where sq has not seen all of them
    // there can be a newer one
    let of_it = |n: &&Named| n.doubt.is_none() || matches!(n.claim, Claim::OfServer(_));
    for n in files.iter().filter(of_it).filter(|n| !n.w.incomplete && !n.is_good(s.now)) {
        let (w, file) = (n.w, n.file);
        if w.tells(file, s.now) {
            return sys::info(format!("{}: its newest backup is the one in {} that is not right", name, w.path));
        }
        if files::before(&w.files, file).len() < 2 {
            continue;
        }
        let what = if w.is_late(file, s.now) {
            format!("is {} old ({}, limit {})", span(s.now - file.time), w.shown(file), w.max_age)
        } else {
            format!("is empty or much smaller than the ones before it ({}, {})", w.shown(file), sys::format_size(file.size))
        };
        return sys::warn(format!("old-backup:{}", db.name), format!("{}: its newest backup in {} {}", name, w.path, what))
            .with_details(vec![color::gray("other backups there go on: look at the log of the job that makes this one")]);
    }
    let perhaps = good.map(|n| format!("a file with its name {}, {}", n.age(s.now), n.doubt.unwrap_or_default()));
    if let Cover::Yes(sure) = &cover {
        let jobs = job_list(sure.iter().map(|(job, _)| *job));
        let text = match sure.iter().any(|(job, _)| job.running) {
            true => format!("{}: {} is at work right now", name, jobs),
            false => format!("{}: {}. sq can't see whether it works", name, jobs),
        };
        return sys::info(text).with_details(perhaps.iter().map(|p| color::gray(p)).collect());
    }
    if let Some(perhaps) = perhaps {
        return sys::info(format!("{}: {}", name, perhaps));
    }
    if let Cover::Maybe(jobs) = &cover {
        return sys::info(format!("{}: {} may include it, sq can't see that", name, job_list(jobs.iter().copied())));
    }
    let may_be_in = |kinds: &[Kind]| kinds.is_empty() || kinds.iter().any(|k| db.kinds.contains(k));
    let unnamed: Vec<&str> = all.unnamed.iter().filter(|(_, kinds)| may_be_in(kinds)).map(|(path, _)| *path).collect();
    if !unnamed.is_empty() {
        return sys::info(format!("{}: sq can't see whether it is part of the backups in {}", name, unnamed.join(", ")));
    }
    if db.replica {
        return sys::info(format!("{}: a copy of another server (replica): its backup belongs to that one", name));
    }
    if db.keeps == Keeps::Maybe {
        return sys::info(format!("{}: it keeps its data on disk, and sq sees nothing that backs it up. That is fine for a cache", name));
    }
    if s.conf.snapshots == Some(true) {
        let limits = "they are gone with the account, and bring back the whole server, not one table";
        return sys::info(format!("{}: only the provider's snapshots back it up: {}", name, limits));
    }
    if db.unnamed && s.silent {
        return sys::unchecked(format!(
            "{} in a container: Docker gives no answer, so sq can't tell which one, and what backs it up",
            db.servers.join(", ")
        ));
    }
    if !s.root {
        return sys::unchecked(format!("{}: no backup found, but the crontabs can only be read as root", name));
    }
    let left_out: Vec<&Job> = s.jobs.iter().filter(|j| j.actions.iter().any(|a| a.leaves_out.contains(&db.name))).collect();
    let data: Vec<String> = db.data.iter().filter(|d| **d != Data::Unknown).map(Data::shown).collect();
    let mut details = if data.is_empty() { vec![] } else { vec![format!("its data: {}", data.join(", "))] };
    if !left_out.is_empty() {
        details.push(format!("{} is told to leave that folder out", job_list(left_out.into_iter())));
    }
    if db.data.iter().any(|d| matches!(d, Data::Anonymous(_))) {
        details.push("`docker compose down -v` deletes such a volume, and so does a prune once the container is gone".to_string());
    }
    if db.data.contains(&Data::Inside) {
        details.push("updating or removing the container deletes it".to_string());
    }
    details.extend(files.first().map(|n| format!("the newest file with its name {}", n.age(s.now))));
    details.push("sq looked for cron jobs, timers and containers that call pg_dump, mysqldump, restic, borg and the like".to_string());
    details.push(format!(
        "backed up in another way, or not worth it? sq linux backup update --ignore {} --reason \"...\"",
        shell_word(&db.name)
    ));
    sys::warn(format!("no-backup:{}", db.name), format!("{}: sq sees nothing that backs it up", name))
        .with_details(details.iter().map(|d| color::gray(d)).collect())
}

/// Copies on the disk of the original, or none that leaves the server.
fn review_place(s: &BackupState) -> Option<Finding> {
    if s.conf.snapshots == Some(true) || s.jobs.iter().any(|j| j.remote) || s.to_judge().next().is_none() {
        return None;
    }
    let data: Vec<u64> = s.to_judge().flat_map(|d| d.data.iter().filter_map(|x| s.devices.get(x.folder()?).copied())).collect();
    let copies: Vec<(&str, u64)> = s.watched.iter().filter_map(|w| Some((w.path.as_str(), w.files.first()?.device))).collect();
    if copies.is_empty() || !copies.iter().all(|(_, device)| data.contains(device)) {
        return None;
    }
    let paths: Vec<&str> = copies.iter().map(|(p, _)| *p).collect();
    Some(sys::info(format!(
        "{}: on the same disk as the data, and sq sees no copy elsewhere: a broken disk or a deleted server takes both",
        paths.join(", ")
    )))
}

pub fn review(s: &BackupState) -> Vec<Finding> {
    let mut f: Vec<Finding> = s.watched.iter().flat_map(|w| files::review(w, s.now, s.root)).collect();
    if !s.conf.problems.is_empty() {
        let lines = s.conf.problems.iter().map(|p| color::gray(p)).collect();
        let what = format!("sq can't follow every line of {}, so something you meant to be watched may not be", CONF);
        f.push(sys::warn("unclear-notes", what).with_details(lines).with_fix(&sys::sudo(&format!("nano {}", CONF))));
    }
    for j in &s.jobs {
        if let Some(run) = j.last.as_ref().filter(|r| !r.worked) {
            let tools = j.tools();
            let what = if tools.is_empty() { String::new() } else { format!(" ({})", tools.join(", ")) };
            // a failed service: the services review knows it by the same name, and says more about it
            let failed =
                sys::fail(format!("failed-unit:{}", run.unit), format!("{}{}: the last backup failed ({})", run.unit, what, run.when));
            let log = sys::sudo(&format!("journalctl -u {} -n 30 --no-pager", shell_word(&run.unit)));
            f.push(failed.owned_by("services").with_fix(&log));
        }
        if let Some(run) = &j.skipped {
            let tools = j.tools();
            let what = if tools.is_empty() { String::new() } else { format!(" ({})", tools.join(", ")) };
            let text = format!("{}{}: its timer went off on {}, but systemd did not run the backup", run.unit, what, run.when);
            let why = "a condition of the unit was not met, or a disk that it needs was not there: the log says which one";
            f.push(
                sys::warn(format!("skipped-backup:{}", run.unit), text)
                    .with_details(vec![color::gray(why)])
                    .with_fix(&sys::sudo(&format!("journalctl -u {} -n 30 --no-pager", shell_word(&run.unit)))),
            );
        }
    }
    let off: Vec<&str> = s.never_run.iter().filter(|(_, why)| matches!(why, NeverRun::NoCron { .. })).map(|(p, _)| p.as_str()).collect();
    for (path, why) in &s.never_run {
        let fix = match why {
            // one cause, one finding
            NeverRun::NoCron { .. } if off.first() != Some(&path.as_str()) => continue,
            NeverRun::NoCron { installed } => {
                let what = if off.len() == 1 {
                    "looks like a backup, but nothing starts it"
                } else {
                    "look like backups, but nothing starts them"
                };
                let text = format!("{} {}", off.join(", "), what);
                f.push(if *installed {
                    // the services review warns about it
                    sys::info(format!("{}: {} (sq linux services)", text, why.reason()))
                } else {
                    sys::warn("cron-missing", format!("{}: {}", text, why.reason()))
                        .owned_by("services")
                        .with_fix(&sys::apt_install_cmd(&["cron"]))
                });
                continue;
            }
            NeverRun::Name => {
                let name: String =
                    base(path).split('.').next().unwrap_or("").chars().filter(|c| c.is_ascii_alphanumeric() || "_-".contains(*c)).collect();
                let folder = path.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("");
                let name = if name.is_empty() { "backup".to_string() } else { name };
                format!("mv -n {} {}", shell_word(path), shell_word(&format!("{}/{}", folder, name)))
            }
            NeverRun::NotExecutable => format!("chmod +x {}", shell_word(path)),
            // the services review has the same finding
            NeverRun::PassedOver(x) => {
                let text = if x.effect == Effect::NoneRuns {
                    format!("{} looks like a backup, but it is never started: {}", path, x.why)
                } else {
                    format!("a job in {} looks like a backup, but it is never started: {}", path, x.why)
                };
                f.push(sys::warn(x.key(), text).owned_by("services").with_details(vec![x.way_out_line()]));
                continue;
            }
        };
        f.push(
            sys::warn(
                format!("cron-never-runs:{}", path),
                format!("{} looks like a backup, but it is never started: {}", path, why.reason()),
            )
            .owned_by("services")
            .with_fix(&sys::sudo(&fix)),
        );
    }
    for db in s.to_judge().filter(|d| d.archive == Some(false)) {
        f.push(
            sys::warn(
                format!("archive-failed:{}", db.name),
                format!(
                    "{}: archive_command failed at its last try. PostgreSQL keeps every file until it works, and they fill the disk",
                    db.label()
                ),
            )
            .with_details(vec![color::gray("the reason is in PostgreSQL's log")]),
        );
    }
    let files = s.files();
    f.extend(s.to_judge().map(|db| review_database(s, db, &files)));
    if !s.unread.is_empty() {
        let more = s.unread.len().saturating_sub(3);
        let more = if more > 0 { format!(" and {} more", more) } else { String::new() };
        let shown: Vec<&str> = s.unread.iter().take(3).map(String::as_str).collect();
        f.push(sys::unchecked(format!("not everything was read: {}{}. A backup in there is not in this list", shown.join(", "), more)));
    }

    let ignored: Vec<String> = s.databases.iter().filter(|d| s.ignored(d)).map(|d| d.name.clone()).collect();
    if !ignored.is_empty() {
        f.push(sys::info(format!("no backup needed, by your choice ({}): {}", CONF, ignored.join(", "))));
    }
    f.extend(review_place(s));
    if s.hidden {
        f.push(sys::unchecked("this server hides the processes of other accounts (hidepid): only root can see which databases run"));
    } else if s.to_judge().next().is_some() {
        let mut limits = "sq sees only this server: not a backup another machine fetches, not the provider's snapshots, and not whether \
                          a backup can be restored"
            .to_string();
        if s.conf.paths.is_empty() {
            limits.push_str(". Name the files your backups write (sq linux backup update), and it checks their age and size");
        }
        f.push(sys::info(limits));
    } else if s.databases.is_empty() && f.is_empty() {
        f.push(sys::info("no database server runs here (sq looks for postgres, mysql / mariadb, mongodb and redis)"));
    } else if f.is_empty() {
        let names: Vec<String> = s.databases.iter().map(Database::label).collect();
        f.push(sys::info(format!("nothing to back up: {} (a cache, in RAM, or gone when it stops)", names.join(", "))));
    }
    f
}

// ---------------------------------------------------------------------------------------------------------------------
// Show
// ---------------------------------------------------------------------------------------------------------------------

fn backup_cell(s: &BackupState, db: &Database, files: &Files) -> String {
    if let Some((_, reason)) = s.conf.ignored.iter().find(|(name, _)| *name == db.name) {
        return color::gray(&format!("not needed: {}", printable(reason, 60)));
    }
    if db.keeps == Keeps::No {
        return color::gray("nothing to keep");
    }
    let of_db = files.of(db);
    if let Some(n) = of_db.iter().find(|n| n.is_good(s.now)).or(of_db.first()) {
        let note = match n.doubt {
            _ if !n.is_good(s.now) => format!(" {}", color::yellow("(see the review)")),
            Some(_) => format!(" {}", color::gray("(maybe)")),
            None => String::new(),
        };
        return format!("{}, {} old{}", printable(&n.file.path, 80), span(s.now - n.file.time), note);
    }
    match s.cover(db) {
        Cover::Yes(sure) => job_list(sure.iter().map(|(job, _)| *job)),
        Cover::Maybe(jobs) => format!("{} {}", job_list(jobs.into_iter()), color::gray("(maybe)")),
        Cover::None if db.replica => color::gray("a copy of another server"),
        Cover::None => color::yellow("none seen"),
    }
}

pub fn render_show(s: &BackupState) -> String {
    let mut lines =
        vec![format!("{} {}", color::bold_green("backup"), color::gray("the databases of this server, and what backs them up"))];
    lines.push(String::new());
    lines.push(color::cyan("databases"));
    if s.databases.is_empty() {
        lines.push(format!("  {}", color::gray("none found (postgres, mysql / mariadb, mongodb, redis)")));
    } else {
        let files = s.files();
        let row = |d: &Database| {
            let data: Vec<String> = d.data.iter().map(Data::shown).collect();
            vec![d.name.clone(), d.servers.join(", "), data.join(", "), backup_cell(s, d, &files)]
        };
        lines.extend(sys::table(&["name", "kind", "data", "backup"], &s.databases.iter().map(row).collect::<Vec<_>>()));
    }
    if !s.jobs.is_empty() {
        lines.push(String::new());
        lines.push(color::cyan("jobs that look like a backup"));
        let row = |j: &Job| {
            let last = match &j.last {
                Some(run) if run.worked => format!("{} {}", run.when, color::green("ok")),
                Some(run) => format!("{} {}", run.when, color::red("failed")),
                None => color::gray(if j.running { "running now" } else { "not known" }),
            };
            let skipped = j.skipped.as_ref().map(|run| format!(", {}", color::yellow(&format!("{} skipped", run.when))));
            let last = last + &skipped.unwrap_or_default();
            let tools = j.tools();
            let tools = if tools.is_empty() { color::gray("by its name") } else { tools.join(", ") };
            vec![j.place.clone(), tools, last]
        };
        lines.extend(sys::table(&["started by", "program", "last run"], &s.jobs.iter().map(row).collect::<Vec<_>>()));
    }
    lines.push(String::new());
    lines.push(color::cyan(&format!("your notes ({})", CONF)));
    if s.conf == Conf::default() {
        lines.push(format!("  {}", color::gray("none: tell sq which files your backups write with sq linux backup update")));
    }
    for w in &s.watched {
        let newest = match w.newest(s.now) {
            Some(x) if matches!(x.what, What::Store(_)) => format!("last written {} ago ({})", span(s.now - x.time), w.shown(x)),
            Some(x) => format!("newest {} old, {} ({})", span(s.now - x.time), sys::format_size(x.size), w.shown(x)),
            None if w.incomplete => color::gray("not looked through in time"),
            None => color::yellow("no file there"),
        };
        lines.push(format!("  watch    {}   {}   {}", w.path, newest, color::gray(&format!("limit {}", w.max_age))));
    }
    lines.extend(s.conf.ignored.iter().map(|(name, reason)| format!("  ignore   {}   {}", name, color::gray(&printable(reason, 80)))));
    if let Some(yes) = s.conf.snapshots {
        lines.push(format!("  provider snapshots: {}", if yes { "yes" } else { "no" }));
    }
    if !s.root {
        lines.push(String::new());
        lines.push(color::gray("  without root: the crontabs and the data folders can't be read"));
    }
    lines.join("\n")
}

// ---------------------------------------------------------------------------------------------------------------------
// Update: what the owner knows
// ---------------------------------------------------------------------------------------------------------------------

/// A path to watch: from the root, on one line. A final `/` says nothing.
pub fn check_path(raw: &str) -> Result<String, String> {
    let path = raw.trim();
    if !path.starts_with('/') || path.chars().any(char::is_control) {
        return Err(format!(
            "'{}' is not a full path: it starts with a slash, e.g. /srv/backup or /srv/backup/db-*.sql.gz",
            printable(path, 80)
        ));
    }
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("the whole server is no place for backups: name the folder, e.g. /srv/backup".to_string());
    }
    Ok(trimmed.to_string())
}

fn check_text(raw: &str, what: &str) -> Result<String, String> {
    let text = raw.trim();
    if text.is_empty() || text.chars().any(char::is_control) { Err(format!("{} is empty", what)) } else { Ok(text.to_string()) }
}

fn set_path(conf: &mut Conf, path: String, age: String) {
    match conf.paths.iter_mut().find(|(p, _)| *p == path) {
        Some(known) => known.1 = age,
        None => conf.paths.push((path, age)),
    }
}

fn set_ignored(conf: &mut Conf, name: String, reason: String) {
    match conf.ignored.iter_mut().find(|(n, _)| *n == name) {
        Some(known) => known.1 = reason,
        None => conf.ignored.push((name, reason)),
    }
}

/// The notes after the options of one call. An error says which option is wrong.
pub fn apply_flags(conf: &Conf, opts: &ActionArgs) -> Result<Conf, String> {
    let mut new = conf.clone();
    let value = |flag: &str| opts.value(flag).map(String::as_str);
    if let Some(what) = value("--remove").map(str::trim) {
        let path = check_path(what).unwrap_or_else(|_| what.to_string());
        new.paths.retain(|(p, _)| *p != path);
        new.ignored.retain(|(n, _)| n != what);
        if new == *conf {
            let known: Vec<&str> = conf.paths.iter().chain(&conf.ignored).map(|(what, _)| what.as_str()).collect();
            let known = if known.is_empty() { "nothing is recorded".to_string() } else { format!("recorded: {}", known.join(", ")) };
            return Err(format!("--remove: '{}' is not in {} ({})", printable(what, 80), CONF, known));
        }
    }
    let age = value("--max-age").map(sys::normalize_time_input).transpose().map_err(|e| format!("--max-age: {}", e))?;
    match (value("--path"), age) {
        (Some(path), age) => {
            let path = check_path(path).map_err(|e| format!("--path: {}", e))?;
            let before = new.paths.iter().find(|(p, _)| *p == path).map(|(_, a)| a.clone());
            set_path(&mut new, path, age.or(before).unwrap_or_else(|| DEFAULT_MAX_AGE.to_string()));
        }
        (None, Some(_)) => return Err("--max-age belongs to --path: name the file or folder too".to_string()),
        (None, None) => {}
    }
    match (value("--ignore"), value("--reason")) {
        (Some(name), Some(reason)) => set_ignored(&mut new, check_text(name, "--ignore")?, check_text(reason, "--reason")?),
        (Some(_), None) => return Err("--ignore needs --reason: say why, for whoever reads it in a year".to_string()),
        (None, Some(_)) => return Err("--reason belongs to --ignore: name the database too".to_string()),
        (None, None) => {}
    }
    if let Some(answer) = value("--provider-snapshots") {
        new.snapshots = Some(sys::normalize_choice(answer, sys::YES_NO).map_err(|e| format!("--provider-snapshots: {}", e))? == "yes");
    }
    Ok(new)
}

/// Ask for a line of text, explained like the other questions. `None`: cancelled. `-`: none.
fn ask_text(spec: &PromptSpec, check: &dyn Fn(&str) -> Result<String, String>) -> Option<String> {
    println!();
    for line in sys::render_question(spec, &sys::question_number(spec.flag)) {
        println!("{}", line);
    }
    loop {
        let answer = sys::ask_line(&format!("  {} [{}]: ", spec.ask, color::yellow(&spec.default)))?;
        let input = if answer.is_empty() { spec.default.as_str() } else { answer.as_str() };
        match if input == "-" && spec.optional { Ok("-".to_string()) } else { check(input) } {
            Ok(answer) => {
                sys::record_answer(spec.label, &spec.now, &answer);
                return Some(answer);
            }
            Err(e) => eprintln!("  {}", color::red(&e)),
        }
    }
}

/// The questions of `update` without options. `None`: cancelled.
fn ask(s: &BackupState, opts: &ActionArgs) -> Option<Conf> {
    let mut new = s.conf.clone();
    let open = without_backup(s);
    let keys: Vec<String> = open.iter().map(|d| format!("db:{}", d.name)).collect();
    let mut counted = vec!["--path"];
    counted.extend(keys.iter().map(String::as_str));
    counted.push("--provider-snapshots");
    sys::begin_questions(opts, &counted);

    let known: Vec<&str> = s.conf.paths.iter().map(|(p, _)| p.as_str()).collect();
    let path = ask_text(
        &PromptSpec {
            flag: "--path",
            label: "Backup files",
            about: "watches the place where your backups land: the newest file there must be young enough, not empty, not cut \
                    off, and not suddenly much smaller than the ones before it",
            hint: "/srv/backup   /srv/backup/db-*.sql.gz   ('-' = nothing to add)",
            default: "-".to_string(),
            kind: ValueKind::Time,
            optional: true,
            now: if known.is_empty() { "nothing is watched".to_string() } else { known.join(", ") },
            why: "a job can run every night and write nothing: only the file shows that it worked",
            breaks: "nothing: sq reads names, sizes and dates, and the first and last lines of a dump (is it complete?). It \
                     shows none of those lines",
            advice: "one pattern per database (shop-*.sql.gz) says more than the folder with everything in it",
            ask: "file, folder or pattern to watch?",
        },
        &check_path,
    )?;
    if path != "-" {
        let age = sys::resolve_value(
            opts,
            &PromptSpec {
                flag: "--max-age",
                label: "Newest file",
                about: "how old the newest file may be before the review complains",
                hint: "26h for a daily job, 8d for a weekly one",
                default: DEFAULT_MAX_AGE.to_string(),
                kind: ValueKind::Time,
                why: "a little more than the time between two runs: a job that starts later than yesterday is no alarm",
                advice: "26h for a daily backup",
                ask: "maximum age?",
                ..PromptSpec::default()
            },
        )?;
        set_path(&mut new, path, age);
    }
    for (db, key) in open.iter().zip(&keys) {
        let label = db.label();
        let needed = sys::resolve_value(
            opts,
            &PromptSpec {
                flag: key,
                label: &label,
                about: "says whether this database has to be backed up from this server",
                default: "yes".to_string(),
                why: "sq sees nothing here that backs it up",
                breaks: "with no, the review does not mention it again",
                advice: "no only for test data, for a copy of another database, or when another machine fetches the backup",
                ask: "does it need a backup from here?",
                ..PromptSpec::default()
            },
        )?;
        if needed == "no" {
            let reason = ask_text(
                &PromptSpec {
                    flag: "--reason",
                    label: "Why not",
                    about: "a few words for whoever reads this in a year",
                    hint: "only test data   fetched every night by the backup server",
                    default: "not needed".to_string(),
                    kind: ValueKind::Time,
                    ask: "reason?",
                    ..PromptSpec::default()
                },
                &|text| check_text(text, "the reason"),
            )?;
            set_ignored(&mut new, db.name.clone(), reason);
        }
    }
    let answer = sys::resolve_value(
        opts,
        &PromptSpec {
            flag: "--provider-snapshots",
            label: "Provider snapshots",
            about: "says whether your provider makes regular snapshots of the whole server (its control panel shows them)",
            default: if s.conf.snapshots == Some(true) { "yes" } else { "no" }.to_string(),
            now: s.conf.snapshots.map(|yes| if yes { "yes" } else { "no" }.to_string()).unwrap_or_default(),
            why: "they can't be seen from inside the server",
            breaks: "with yes, a database without any other backup is a remark, not a warning",
            advice: "a snapshot is a good second line: it is gone with the account, and brings back the whole server or nothing",
            ask: "are there regular snapshots?",
            ..PromptSpec::default()
        },
    )?;
    if s.conf.snapshots.is_some() || answer == "yes" {
        new.snapshots = Some(answer == "yes");
    }
    Some(new)
}

/// The databases the review warns about.
fn without_backup(s: &BackupState) -> Vec<&Database> {
    let files = s.files();
    s.to_judge().filter(|d| review_database(s, d, &files).key.starts_with("no-backup:")).collect()
}

const VALUE_FLAGS: &[&str] = &["--path", "--max-age", "--ignore", "--reason", "--provider-snapshots", "--remove"];

fn run_update(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, VALUE_FLAGS, &[]);
    if opts.help {
        return print_help();
    }
    let real = sys::require_linux(opts.dry_run);
    let given = VALUE_FLAGS.iter().any(|f| opts.value(f).is_some());
    if !given && opts.yes {
        println!("nothing to record: with -y, say what you know, e.g. --path /srv/backup or --provider-snapshots yes");
        return;
    }
    let s = if real {
        sys::prepare_root_reads(false);
        load_state()
    } else {
        BackupState::default()
    };
    let text = sys::read_file_maybe_root(CONF).unwrap_or_default();
    if real && text.is_empty() && std::fs::metadata(CONF).is_ok_and(|m| m.len() > 0) {
        // writing now would lose what is in it
        eprintln!("{} {} can't be read", color::bold_red("error:"), CONF);
        std::process::exit(1);
    }
    let new = if given {
        apply_flags(&s.conf, &opts).unwrap_or_else(|e| {
            eprintln!("{} {}", color::bold_red("error:"), e);
            std::process::exit(1);
        })
    } else {
        if !sys::stdin_is_terminal() {
            eprintln!("{} stdin is not a terminal: use the options (sq linux backup --help)", color::bold_red("error:"));
            std::process::exit(1);
        }
        println!("{} database(s) here, {} without a sign of a backup", s.databases.len(), without_backup(&s).len());
        let Some(new) = ask(&s, &opts) else {
            return sys::cancelled();
        };
        sys::print_answers();
        new
    };
    if let Some(name) = opts.value("--ignore").map(|n| n.trim())
        && !s.databases.iter().any(|d| d.name == name)
    {
        let known: Vec<&str> = s.databases.iter().map(|d| d.name.as_str()).collect();
        let known = if known.is_empty() { "none".to_string() } else { known.join(", ") };
        println!("{} no database named {} runs here now (found: {})", color::yellow("⚠"), printable(name, 80), known);
    }
    if new == s.conf {
        println!("{} nothing new to record ({})", color::green("✓"), CONF);
        return;
    }
    let text = notes::update(&text, &new).unwrap_or_else(|e| {
        eprintln!("{} {}", color::bold_red("error:"), e);
        std::process::exit(1);
    });
    if real {
        preview(&s, &new);
    }
    println!();
    println!("will write {}:", color::cyan(CONF));
    let entries = notes::entries(&new);
    println!("{}", color::gray(&sys::indent(if entries.is_empty() { "(no entries)".to_string() } else { entries.join("\n") }.as_str())));
    if !sys::confirm_apply(&opts, "write this file now?") {
        return;
    }
    if !sys::sudo_validate() {
        std::process::exit(1);
    }
    if let Err(e) = sys::write_root_file(CONF, &text) {
        eprintln!("{} {}", color::bold_red("error:"), e);
        std::process::exit(1);
    }
    println!("{} recorded. What the review says now: {}", color::green("✓"), color::yellow("sq linux backup review"));
}

/// What is there now, for every path that is new: a wrong path shows before it is written.
fn preview(s: &BackupState, new: &Conf) {
    let added = Conf { paths: new.paths.iter().filter(|p| !s.conf.paths.contains(p)).cloned().collect(), ..Conf::default() };
    let watched = files::load(&added);
    if watched.is_empty() {
        return;
    }
    println!();
    println!("what is there now:");
    for f in watched.iter().flat_map(|w| files::review(w, s.now, s.root)) {
        println!("  {} {}", f.level.mark(), f.message);
    }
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
        Some("update") => run_update(&args[1..]),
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
    sys::finish_topic_review("backup", collect_review(), &opts);
}

pub fn print_help() {
    let actions = color::bold_green("actions:");
    let update = color::bold_green("update options:");
    let common = color::bold_green("common options:");
    let examples = color::bold_green("examples:");
    util::print(format!(
        r#"
info : databases that nothing backs up, and backups that stopped
usage: sq linux backup [show|review|update] [options]

{actions}
  show      (default) the database servers here and in the containers, where their data is, the jobs that
            look like a backup, and your notes
  review    databases without any sign of a backup, backup jobs whose last run failed, was left out or that
            never start, and watched files that are too old, empty, never finished, cut off, or suddenly much
            smaller than the ones before
  update    record what sq can't find out by itself, in {conf}

{update}
  --path <path>                 watch the files a backup writes: a file, a folder, or a pattern with *
  --max-age <time>              how old the newest file there may be (default {age})
  --ignore <name>               this database needs no backup from here (needs --reason)
  --reason <text>               why not
  --provider-snapshots yes|no   the provider makes snapshots of the whole server
  --remove <path|name>          forget a watched path or an ignored database
  -y, --yes                     don't ask for the confirmation
  --dry-run                     show what would be written

{common}
  --no-sudo          show/review: never ask for the sudo password (the crontabs can't be read then)
  -h, --help         show this help message

found : postgres, mysql / mariadb and mongodb, and redis when it keeps its data on disk. Left out: what is
        gone when its container stops (docker run --rm), and what lives in RAM
jobs  : cron, systemd timers and containers that call a backup program (pg_dump, pgbackrest, mysqldump,
        mysqlsh, mariabackup, mongodump, wp db export, restic, borg, rclone, duplicity, kopia, rsync to
        another host, ...) or have "backup" in their name; the scripts they start are searched too
files : every kind of file in a watched folder is judged (shop-*.sql.gz), not only the newest one. A file
        belongs to the database whose container, compose project or POSTGRES_DB / MYSQL_DATABASE is in its name.
        The store of restic counts by its newest snapshot; of borg and kopia only they can tell
marks : a ✓ needs watched files (--path) that are young and full enough, or a timer that dumped the whole
        server without an error and would have shown one. Everything less is a · with the reason: one database
        of several, a copy of the files of a running server, a script that hides the error of its dump, a file
        whose name says that it is a test, from another server, a list of accounts or only a part
note  : sq can't see a backup that another machine fetches, nor whether a backup can be restored: try that
        once in a while. It reads names, sizes and dates of backup files, and searches the newest dumps (packed
        ones up to 64 MB) for the lines a dump begins and ends with, but shows nothing of what is in them:
        without its closing line, a dump of pg_dump or mysqldump broke off

{examples}
  sq linux backup
  sq linux backup review
  sq linux backup update --path '/srv/backup/shop-*.sql.gz' --max-age 26h
  sq linux backup update --ignore test-db --reason "only test data"
  sq linux backup update --provider-snapshots yes"#,
        conf = CONF,
        age = DEFAULT_MAX_AGE,
    ));
}

#[cfg(test)]
mod tests {
    use super::super::finding::{Level, plain};
    use super::super::jobs::tests::{UNITS, cron_source, home, no_scripts, unit, with_scripts};
    use super::super::services::CronIgnored;
    use super::docker::{Container, Mount};
    use super::files::tests::{daily, file, holding, watched};
    use super::*;

    pub const H: i64 = 3_600;
    /// 2026-12-24 12:00 UTC
    pub const NOW: i64 = 1_798_113_600;

    fn messages(findings: &[Finding]) -> Vec<String> {
        findings.iter().map(|f| format!("{} {} {}", f.level.name(), f.key, plain(&f.message))).collect()
    }

    fn process(comm: &str, cmdline: &str, folder: &str) -> Process {
        Process { pid: 700, comm: comm.into(), cmdline: cmdline.into(), folder: folder.into(), ..Process::default() }
    }

    pub fn host_db(name: &str, kind: Kind, folder: &str) -> Database {
        let server = SERVERS.iter().find(|(_, k, _)| *k == kind).unwrap().2;
        Database {
            name: name.into(),
            kinds: vec![kind],
            servers: vec![server],
            ports: vec![usual_port(kind)],
            data: vec![Data::Folder(folder.into())],
            ..Database::default()
        }
    }

    /// `shop-db-1` is the service `db` of the compose project `shop` in `/opt/shop`.
    pub fn container_db(name: &str, kind: Kind, service: &str, volume: &str) -> Database {
        let path = format!("/var/lib/docker/volumes/{}/_data", volume);
        let project = if service.is_empty() { "" } else { name.split('-').next().unwrap() };
        Database {
            container: true,
            service: service.into(),
            project: project.into(),
            project_dir: if project.is_empty() { String::new() } else { format!("/opt/{}", project) },
            volumes: Some(volume.to_string()).filter(|v| !v.is_empty()).into_iter().collect(),
            data: vec![Data::Volume(volume.into(), path)],
            ports: vec![],
            ..host_db(name, kind, "")
        }
    }

    fn shop() -> Database {
        container_db("shop-db-1", Postgres, "db", "shop_pgdata")
    }

    fn blog() -> Database {
        container_db("blog-db-1", Postgres, "db", "blog_pgdata")
    }

    fn state(databases: Vec<Database>) -> BackupState {
        BackupState { now: NOW, root: true, databases, ..BackupState::default() }
    }

    fn cron(command: &str) -> Source {
        cron_source("/etc/cron.d/jobs", &format!("17 3 * * * root {}", command))
    }

    fn server(databases: &[Database]) -> Server<'_> {
        Server { databases, hostname: "web1", ..Server::default() }
    }

    fn jobs_of(sources: &[Source], databases: &[Database], read: jobs::Read) -> Vec<Job> {
        find_jobs(sources, &Started::read(sources, read), &server(databases))
    }

    fn job(command: &str, databases: &[Database]) -> Option<Job> {
        jobs_of(&[cron(command)], databases, &no_scripts).pop()
    }

    /// The job of a timer whose last run worked.
    fn timer(command: &str, databases: &[Database]) -> Job {
        jobs_of(&[unit(command, "")], databases, &no_scripts).pop().unwrap()
    }

    fn with_jobs(databases: Vec<Database>, jobs: Vec<Job>) -> BackupState {
        BackupState { jobs, ..state(databases) }
    }

    #[test]
    fn test_update_flags() {
        let opts =
            |args: &[&str]| sys::parse_action_args(&args.iter().map(|a| a.to_string()).collect::<Vec<_>>(), VALUE_FLAGS, &[]).unwrap();
        let conf = Conf { paths: vec![("/srv/a".into(), "8d".into())], ..Conf::default() };
        let new =
            apply_flags(&conf, &opts(&["--path", "/srv/b/", "--ignore", "x", "--reason", "test", "--provider-snapshots", "YES"])).unwrap();
        assert_eq!(new.paths, [("/srv/a".to_string(), "8d".to_string()), ("/srv/b".to_string(), "26h".to_string())]);
        assert_eq!((new.ignored, new.snapshots), (vec![("x".to_string(), "test".to_string())], Some(true)));
        // the age of a known path stays unless it is given
        assert_eq!(apply_flags(&conf, &opts(&["--path", "/srv/a"])).unwrap(), conf);
        assert_eq!(apply_flags(&conf, &opts(&["--path", "/srv/a", "--max-age", "2d"])).unwrap().paths[0].1, "2d");
        assert_eq!(apply_flags(&conf, &opts(&["--remove", "/srv/a/"])).unwrap(), Conf::default());
        for wrong in [
            &["--path", "srv/b"][..],
            &["--path", "/"],
            &["--max-age", "2d"],
            &["--path", "/x", "--max-age", "soon"],
            &["--ignore", "x"],
            &["--reason", "x"],
            &["--ignore", "x", "--reason", " "],
            &["--provider-snapshots", "maybe"],
            &["--remove", "/srv/unknown"],
        ] {
            assert!(apply_flags(&conf, &opts(wrong)).is_err(), "{:?}", wrong);
        }
    }

    #[test]
    fn test_databases_on_the_server() {
        let list = databases(
            &[
                process(
                    "postgres",
                    "/usr/lib/postgresql/17/bin/postgres -D /var/lib/postgresql/17/main -c config_file=/x",
                    "/var/lib/postgresql/17/main",
                ),
                process("postgres", "postgres: 17/main: checkpointer", ""),
                process("postgres", "/usr/lib/postgresql/17/bin/postgres -D /var/lib/postgresql/17/shop", "/var/lib/postgresql/17/shop"),
                process("postgres", "postgres: 17/shop: walreceiver streaming 0/3000148", ""),
                process("mariadbd", "/usr/sbin/mariadbd", "/var/lib/mysql"),
                process("mongod", "/usr/bin/mongod --config /etc/mongod.conf", "/var/lib/mongodb"),
                Process { stored: Some(Keeps::Maybe), ..process("redis-server", "/usr/bin/redis-server 127.0.0.1:6379", "/var/lib/redis") },
            ],
            &[],
        );
        let names: Vec<(&str, Keeps, bool)> = list.iter().map(|d| (d.name.as_str(), d.keeps, d.replica)).collect();
        assert_eq!(
            names,
            [
                ("mariadb", Keeps::Yes, false),
                ("mongodb", Keeps::Yes, false),
                ("postgres", Keeps::Yes, false),
                ("postgres-shop", Keeps::Yes, true),
                ("redis", Keeps::Maybe, false)
            ]
        );
        assert_eq!(list[0].label(), "mariadb");
        assert_eq!(list[3].label(), "postgres-shop (postgres)");
        assert_eq!(list[3].data, [Data::Folder("/var/lib/postgresql/17/shop".into())]);
        // where clients reach them: the ports that are seen, or else the usual one
        let with = |ports: &[u16]| Process { ports: ports.to_vec(), ..process("mongod", "mongod", "/var/lib/mongodb") };
        assert_eq!(databases(&[with(&[27018])], &[])[0].ports, [27018]);
        assert_eq!(databases(&[with(&[])], &[])[0].ports, [27017]);
        // two clusters with one name, during an upgrade
        let of = |version: &str, port: u16| Process {
            ports: vec![port],
            ..process("postgres", "postgres", &format!("/var/lib/postgresql/{}/main", version))
        };
        assert_eq!(databases(&[of("16", 5432), of("17", 5433)], &[])[0].ports, [5432, 5433]);
    }

    #[test]
    fn test_archive_command_from_the_process_titles() {
        let archive = |title: &str| {
            let main = process("postgres", "postgres -c archive_mode=on", "/var/lib/postgresql/17/main");
            databases(&[main, process("postgres", title, "")], &[])[0].archive
        };
        assert_eq!(archive("postgres: archiver last was 000000010000000000000002"), Some(true));
        assert_eq!(archive("postgres: archiver failed on 000000010000000000000003"), Some(false));
        assert_eq!(archive("postgres: archiver process   last was 000000010000000000000002"), Some(true));
        assert_eq!(archive("postgres: 17/main: archiver"), Some(true));
        assert_eq!(archive("postgres: checkpointer"), None);
        // a connection of an account called archiver
        assert_eq!(archive("postgres: archiver shop [local] idle"), None);
    }

    fn volume(name: &str, inside: &str) -> Mount {
        Mount {
            kind: "volume".into(),
            source: format!("/var/lib/docker/volumes/{}/_data", name),
            target: inside.into(),
            rw: true,
            name: name.into(),
            unnamed: name.len() == 64,
        }
    }

    fn container(name: &str, image: &str, cmdline: &[&str], mounts: Vec<Mount>) -> Container {
        let cmdline = cmdline.iter().map(|w| w.to_string()).collect();
        Container { name: name.into(), image: image.into(), running: true, cmdline, mounts, ..Container::default() }
    }

    // a compose project, one with a volume nobody named, `docker run --rm`, and a Swarm task
    fn containers() -> Vec<Container> {
        let id = |c: &str| c.repeat(64);
        let pg = "/var/lib/postgresql/data";
        vec![
            Container {
                id: id("a"),
                compose: Some(("/opt/shop/compose.yml".into(), "db".into())),
                project: "shop".into(),
                project_dir: "/opt/shop".into(),
                attached: vec![("shop_default".into(), "172.18.0.5".into())],
                ports: vec![docker::PortBinding {
                    host_ip: "127.0.0.1".into(),
                    host_port: 5433,
                    container_port: 5432,
                    proto: "tcp".into(),
                }],
                ..container("shop-db-1", "postgres:17", &["docker-entrypoint.sh", "postgres"], vec![volume("shop_pgdata", pg)])
            },
            Container { id: id("b"), ..container("blog-db-1", "mariadb:11", &["mariadbd"], vec![volume(&id("e"), "/var/lib/mysql")]) },
            Container { id: id("c"), auto_remove: true, ..container("test-pg", "postgres:17", &["postgres"], vec![volume(&id("f"), pg)]) },
            Container {
                id: id("d"),
                service: "stack_db".into(),
                ..container("stack_db.1.k2jc9y0zq1l8m3n4o5p6q7r8s", "postgres:17", &["postgres"], vec![])
            },
        ]
    }

    fn in_container(c: &str, comm: &str, folder: &str) -> Process {
        Process { container: c.repeat(64), ..process(comm, comm, folder) }
    }

    #[test]
    fn test_databases_in_containers() {
        let list = databases(
            &[
                in_container("a", "postgres", "/var/lib/postgresql/data"),
                in_container("b", "mariadbd", "/var/lib/mysql"),
                in_container("c", "postgres", "/var/lib/postgresql/data"),
                in_container("d", "postgres", "/var/lib/postgresql/data"),
                in_container("9", "mysqld", "/var/lib/mysql"),
            ],
            &containers(),
        );
        let seen: Vec<(String, String, Keeps)> = list.iter().map(|d| (d.label(), d.data[0].shown(), d.keeps)).collect();
        let expected = [
            ("blog-db-1 (mariadb)", "a volume without a name", Keeps::Yes),
            ("mysql-in-container (mysql)", "not known", Keeps::Yes),
            ("shop-db-1 (postgres)", "volume shop_pgdata", Keeps::Yes),
            // the name of a Swarm task changes with every start
            ("stack_db (postgres)", "inside the container", Keeps::Yes),
            ("test-pg (postgres)", "a volume without a name", Keeps::No),
        ];
        assert_eq!(seen, expected.map(|(a, b, c)| (a.to_string(), b.to_string(), c)));
        let expected = Database {
            addresses: vec!["172.18.0.5".into()],
            ports: vec![5433],
            data: vec![Data::Volume("shop_pgdata".into(), "/var/lib/docker/volumes/shop_pgdata/_data".into())],
            ..shop()
        };
        assert_eq!(list[2], expected);
        assert!(list[1].unnamed && !list[2].unnamed);
        // without root the folder is not known: the volume is found all the same
        let list = databases(
            &[in_container("a", "postgres", ""), in_container("c", "postgres", ""), in_container("d", "postgres", "")],
            &containers(),
        );
        let seen: Vec<(String, Keeps)> = list.iter().map(|d| (d.data[0].shown(), d.keeps)).collect();
        assert_eq!(
            seen,
            [
                ("volume shop_pgdata".to_string(), Keeps::Yes),
                ("not known".to_string(), Keeps::Yes),
                ("a volume without a name".to_string(), Keeps::No)
            ]
        );
        // an image that was told to use another folder
        let mut c = containers().remove(0);
        (c.pgdata, c.mounts[0].target) = ("/data/pg".into(), "/data".into());
        assert_eq!(databases(&[in_container("a", "postgres", "")], &[c])[0].data[0].shown(), "volume shop_pgdata");
    }

    #[test]
    fn test_redis_is_a_cache_unless_it_keeps_its_data() {
        let with = |kind: &str, name: &str| {
            let mount = Mount { kind: kind.into(), source: "/srv/x".into(), ..volume(name, "/data") };
            Container { id: "a".repeat(64), ..container("cache", "redis:7", &["redis-server"], vec![mount]) }
        };
        let keeps = |c: &Container, stored: Option<Keeps>| {
            databases(&[Process { stored, ..in_container("a", "redis-server", "/data") }], std::slice::from_ref(c))[0].keeps
        };
        let anonymous = "0".repeat(64);
        assert_eq!(keeps(&with("volume", &anonymous), Some(Keeps::Maybe)), Keeps::No);
        assert_eq!(keeps(&with("volume", &anonymous), Some(Keeps::Yes)), Keeps::Yes);
        assert_eq!(keeps(&with("volume", "redis_data"), Some(Keeps::Maybe)), Keeps::Maybe);
        assert_eq!(keeps(&with("volume", "redis_data"), Some(Keeps::No)), Keeps::No);
        assert_eq!(keeps(&with("bind", ""), None), Keeps::Maybe);
        assert_eq!(keeps(&with("tmpfs", ""), Some(Keeps::Yes)), Keeps::No);
    }

    #[test]
    fn test_what_counts_as_a_job() {
        let dbs = [host_db("postgres", Postgres, "/var/lib/postgresql/17/main"), shop()];
        let tools = |command: &str| job(command, &dbs).map(|j| j.tools());
        assert_eq!(tools("PGPASSWORD=secret /usr/bin/pg_dump -h localhost shop | gzip > /srv/x.gz"), Some(vec!["pg_dump"]));
        assert_eq!(tools("restic backup /srv && restic forget"), Some(vec!["restic"]));
        assert_eq!(tools("rsync -a /srv/a /srv/b"), None);
        // names
        assert_eq!(tools("/opt/tools/db-backup"), Some(vec![]));
        assert_eq!(tools("cd /opt/shop && docker compose run --rm backup"), Some(vec![]));
        assert_eq!(tools("php /opt/shop/artisan backup:run"), Some(vec![]));
        assert_eq!(tools("docker exec shop-db-1 /backup.sh"), Some(vec![]));
        assert_eq!(job("docker exec shop-db-1 /backup.sh", &dbs).unwrap().actions[0].names, ["shop-db-1"]);
        assert_eq!(tools("find /srv/backup -mtime +30 -delete"), None);
        assert_eq!(tools("BACKUP_DIR=/srv/b; find $BACKUP_DIR -mtime +30 -delete"), None);
        assert_eq!(tools("apt-get -y upgrade"), None);
        // the account `backup` in front of the command is no backup
        assert!(jobs_of(&[cron_source("/etc/cron.d/x", "1 2 * * * backup /usr/bin/true")], &dbs, &no_scripts).is_empty());
        // Debian's copy of its package database
        assert!(jobs_of(&[cron_source("/etc/cron.daily/dpkg", "#!/bin/sh\npg_dumpall\n")], &dbs, &no_scripts).is_empty());
        // can a copy leave the server?
        let remote = |command: &str| job(command, &dbs).unwrap().remote;
        assert!(remote("restic backup /srv") && remote("pg_dumpall | gzip | aws s3 cp - s3://x/y"));
        assert!(remote("rsync -a /srv/www backup@203.0.113.7:/srv"));
        assert!(!remote("pg_dumpall > /srv/x") && !remote("rsync -a /var/lib/postgresql/ /mnt/disk2/"));
    }

    #[test]
    fn test_scripts_a_job_calls() {
        let read = with_scripts(&[
            ("/opt/app/nightly.sh", "#!/bin/sh\n# pg_dumpall is too slow\n. /opt/app/lib.sh\ndump_all\n"),
            ("/opt/app/lib.sh", "dump_all() { docker exec shop-db-1 pg_dump -U shop | gzip | aws s3 cp - s3://x/y; }\n"),
        ]);
        let jobs = jobs_of(&[cron("cd /opt/app && ./nightly.sh"), cron("/opt/app/other.sh")], &[shop(), blog()], &read);
        assert_eq!(jobs.len(), 1);
        assert_eq!((jobs[0].label(), jobs[0].remote), ("pg_dump (/etc/cron.d/jobs)".to_string(), true));
        assert_eq!(jobs[0].actions[0].names, ["shop-db-1"]);
    }

    #[test]
    fn test_jobs_of_systemd() {
        let dbs = [host_db("postgres", Postgres, "/var/lib/postgresql/17/main")];
        let jobs = jobs_of(&jobs::unit_sources(UNITS, &home), &dbs, &no_scripts);
        assert_eq!(jobs.iter().map(Job::label).collect::<Vec<_>>(), ["restic (restic.timer)", "pg-backup.timer"]);
        let review = messages(&review(&with_jobs(dbs.to_vec(), jobs)));
        assert_eq!(review[0], "fail failed-unit:pg-backup.service pg-backup.service: the last backup failed (2026-12-23 02:00)");
        assert!(review[1].contains("postgres: restic (restic.timer), pg-backup.timer may include it"), "{:?}", review);
    }

    #[test]
    fn test_jobs_in_containers() {
        let dbs = [shop(), blog(), container_db("backup-db", Mysql, "", "b")];
        let of_shop = |c: Container| Container { project: "shop".into(), ..c };
        let list = [
            of_shop(container("shop-dump-1", "prodrigestivill/postgres-backup-local:17", &["/init.sh"], vec![])),
            container("vol", "offen/docker-volume-backup:v2", &[], vec![volume("shop_pgdata", "/backup/x")]),
            container("backup-db", "mysql:8", &["mysqld"], vec![]),
            container("web", "registry.example.com:5000/shop:1", &["node", "server.js"], vec![]),
            container("cron", "alpine", &["sh", "-c", "while sleep 1d; do mysqldump --all-databases > /b/x; done"], vec![]),
            Container { running: false, ..container("old", "restic/restic", &["restic", "backup", "/srv"], vec![]) },
            container("own", "backup:1", &["restic", "backup", "/data"], vec![volume("blog_pgdata", "/data")]),
        ];
        let jobs = container_jobs(&list, &server(&dbs));
        let seen: Vec<(String, Vec<String>)> = jobs.iter().map(|j| (j.label(), j.actions[0].names.clone())).collect();
        let named = |label: &str, names: &[&str]| (label.to_string(), names.iter().map(|n| n.to_string()).collect::<Vec<_>>());
        assert_eq!(
            seen,
            [
                // the only PostgreSQL of its own project
                named("pg_dump (container shop-dump-1)", &["shop-db-1"]),
                named("container vol", &["shop-db-1"]),
                named("mysqldump (container cron)", &[]),
                named("restic (container own)", &["blog-db-1"]),
            ]
        );
    }

    #[test]
    fn test_a_database_without_a_backup() {
        let s = state(vec![shop(), blog()]);
        let f = review(&s);
        assert_eq!(
            messages(&f)[..2],
            [
                "warn no-backup:shop-db-1 shop-db-1 (postgres): sq sees nothing that backs it up",
                "warn no-backup:blog-db-1 blog-db-1 (postgres): sq sees nothing that backs it up"
            ]
        );
        assert!(f[0].details.iter().any(|d| d.contains("volume shop_pgdata")));
        assert!(messages(&f)[2].starts_with("info  sq sees only this server"));
        assert_eq!(f.len(), 3);

        // a job that names one of them says nothing about the other
        let with = |command: &str| BackupState { jobs: vec![job(command, &s.databases).unwrap()], ..s.clone() };
        let levels = |s: &BackupState| review(s).iter().map(|f| f.level).collect::<Vec<_>>();
        use sys::Level::{Info, Ok, Warn};
        assert_eq!(levels(&with("docker exec shop-db-1 pg_dumpall -U postgres")), [Info, Warn, Info]);
        // also when both projects call their service `db`
        assert_eq!(levels(&with("cd /opt/blog && docker compose exec -T db pg_dumpall -U postgres")), [Warn, Info, Info]);
        assert_eq!(levels(&with("docker compose -f /opt/blog/compose.yml exec -T db pg_dumpall -U postgres")), [Warn, Info, Info]);
        // one that names none of two may be for either
        let with_job = with("docker exec $DB pg_dumpall -U postgres");
        assert_eq!(levels(&with_job), [Info, Info, Info]);
        assert!(messages(&review(&with_job))[0].contains("may include it"));
        // for a server with one database it is the one
        let conf = Conf { ignored: vec![("blog-db-1".into(), "test".into())], ..Conf::default() };
        let one = messages(&review(&BackupState { conf, ..with_job.clone() }));
        assert!(one[0].contains("pg_dumpall (/etc/cron.d/jobs). sq can't see whether it works"), "{:?}", one);
        let mut run = with_job.clone();
        run.databases.pop();
        run.jobs[0].last = Some(Run { unit: "x.service".into(), worked: true, when: "2026-12-24 03:10".into(), stays: false });
        assert_eq!(levels(&run), [Ok, Info]);
        // MySQL's tool does not save PostgreSQL
        assert_eq!(levels(&with("mysqldump --all-databases"))[..2], [Warn, Warn]);
        // without root the crontabs are not known
        let f = review(&BackupState { root: false, ..s.clone() });
        assert!(f[0].unchecked && f[0].key.is_empty());
        let conf = Conf { snapshots: Some(true), ..Conf::default() };
        assert_eq!(levels(&BackupState { conf, ..s }), [Info, Info, Info]);
    }

    #[test]
    fn test_a_run_that_worked_can_prove_nothing() {
        let host = || host_db("postgres", Postgres, "/var/lib/postgresql/17/main");
        let about = |command: &str| {
            let s = with_jobs(vec![host()], vec![timer(command, &[host()])]);
            review(&s).into_iter().find(|f| f.message.contains("ended without an error")).unwrap()
        };
        let good = about("/usr/bin/pg_dumpall -f /srv/b/all.sql");
        assert_eq!(messages(&[good]), ["ok  postgres: pg_dumpall (dump.timer), the last run (2026-12-24 03:10) ended without an error"]);
        for (command, why) in [
            ("/bin/sh -c pg_dumpall | gzip > /srv/b/all.gz", "it would even if pg_dumpall had failed: a shell only looks at the last"),
            ("/bin/sh -c pg_dumpall > /srv/b/x; find /srv/b -delete", "the script goes on after it"),
            ("/usr/bin/pg_dump -f /srv/b/shop.sql shop", "pg_dump saves one database"),
            ("/usr/bin/pg_dumpall --globals-only -f /srv/b/x", "only the accounts"),
            ("/usr/bin/restic backup /var/lib/postgresql", "it copies the files of a running server"),
            ("/usr/bin/barman backup main", "sq can't see what it saves"),
        ] {
            let f = about(command);
            assert!(f.level == Level::Info && f.details[0].contains(why), "{}: {:?}", command, f);
            assert!(f.details.last().unwrap().contains("sq linux backup update"), "{:?}", f);
        }
        // a copy of Redis' file is a good one
        let redis = || Database { keeps: Keeps::Yes, ..host_db("redis", Redis, "/var/lib/redis") };
        let s = with_jobs(vec![redis()], vec![timer("/usr/bin/restic backup /var/lib/redis", &[redis()])]);
        assert_eq!(review(&s)[0].level, Level::Ok);
        // an old run, and one of several jobs that is good
        let mut old = with_jobs(vec![host()], vec![timer("/usr/bin/pg_dumpall -f /x", &[host()])]);
        old.jobs[0].last.as_mut().unwrap().when = "2026-06-01 03:10".into();
        let f = review(&old);
        assert!(f[0].level == Level::Info && f[0].details[0].contains("that was 206 days ago"), "{:?}", f[0]);
        old.jobs.push(timer("/usr/bin/pg_dumpall -f /srv/b/all.sql", &[host()]));
        assert_eq!(review(&old)[0].level, Level::Ok);
        // the files say more
        let mut s = with_jobs(vec![host()], vec![timer("/bin/sh -c pg_dumpall | gzip > /srv/backup/x.gz", &[host()])]);
        s.watched = vec![watched(holding(Holds::All, daily("postgres", 3, 900)))];
        assert!(messages(&review(&s)).iter().any(|m| m.starts_with("ok  postgres: its newest backup is 9 hours old")));
        // a run that failed has a finding of its own
        s.watched.clear();
        s.jobs[0].last.as_mut().unwrap().worked = false;
        let m = messages(&review(&s));
        assert!(m[0].starts_with("fail failed-unit:dump.service") && m[1].ends_with("but the last run failed"), "{:?}", m);
    }

    /// `restic backup / --exclude /var/lib/docker` saves everything but the database.
    #[test]
    fn test_a_folder_that_is_left_out() {
        let s = |command: &str| with_jobs(vec![shop()], vec![timer(command, &[shop()])]);
        let f = review(&s("/usr/bin/restic backup / --exclude /var/lib/docker"));
        assert_eq!(f[0].key, "no-backup:shop-db-1");
        assert!(f[0].details.iter().any(|d| d.contains("restic (dump.timer) is told to leave that folder out")), "{:?}", f[0].details);
        assert!(messages(&review(&s("/usr/bin/restic backup /")))[0].contains("may include it"));
        assert!(messages(&review(&s("/usr/bin/restic backup /etc /home")))[0].contains("may include it"));
        // one that saves something else is no backup of it
        assert_eq!(review(&s("/usr/bin/pg_dumpall -h db.example.com"))[0].key, "no-backup:shop-db-1");
    }

    #[test]
    fn test_what_was_not_read() {
        let mut s = BackupState { unread: ["a", "b", "c", "d"].map(String::from).to_vec(), ..state(vec![shop()]) };
        let f = review(&s);
        // it says so, and still tells what it did not find
        assert_eq!(f[0].key, "no-backup:shop-db-1");
        assert!(f[1].unchecked && f[1].message.contains("a, b, c and 1 more"), "{:?}", f[1]);
        // a container of a Docker that hangs can have any name
        s.unread.clear();
        s.databases = vec![Database { unnamed: true, ..container_db("postgres-in-container", Postgres, "", "") }];
        assert_eq!(review(&s)[0].key, "no-backup:postgres-in-container");
        s.silent = true;
        assert!(review(&s)[0].unchecked && review(&s)[0].message.contains("Docker gives no answer"));
    }

    #[test]
    fn test_notes_that_sq_can_not_follow() {
        let conf = notes::parse("path = /srv/backup   max-age = soon\n");
        let s = BackupState { watched: vec![watched(daily("shop", 3, 900))], conf, ..state(vec![]) };
        let f = review(&s);
        let odd = f.iter().find(|f| f.key == "unclear-notes").unwrap();
        assert!(odd.level == Level::Warn && odd.details[0].contains("line 1: max-age = soon"), "{:?}", odd);
        assert!(review(&BackupState { conf: Conf::default(), ..s }).iter().all(|f| f.key != "unclear-notes"));
    }

    #[test]
    fn test_quiet_without_a_database() {
        let f = review(&state(vec![]));
        assert_eq!(messages(&f), ["info  no database server runs here (sq looks for postgres, mysql / mariadb, mongodb and redis)"]);
        let cache = Database { keeps: Keeps::No, ..container_db("cache", Redis, "", "") };
        assert_eq!(
            messages(&review(&state(vec![cache]))),
            ["info  nothing to back up: cache (redis) (a cache, in RAM, or gone when it stops)"]
        );
        let hidden = review(&BackupState { hidden: true, ..state(vec![]) });
        assert!(hidden.len() == 1 && hidden[0].unchecked);
        let redis = Database { keeps: Keeps::Maybe, ..host_db("redis", Redis, "/var/lib/redis") };
        assert!(review(&state(vec![redis])).iter().all(|f| !f.is_open()));
        let replica = Database { replica: true, ..host_db("postgres", Postgres, "/var/lib/postgresql/17/main") };
        assert!(review(&state(vec![replica])).iter().all(|f| !f.is_open()));
    }

    #[test]
    fn test_never_started_and_failed_archive() {
        let db = Database { archive: Some(false), ..host_db("postgres", Postgres, "/var/lib/postgresql/17/main") };
        let never_run = vec![
            ("/etc/cron.daily/pg-backup.sh".to_string(), NeverRun::Name),
            ("/etc/cron.daily/dump".to_string(), NeverRun::NotExecutable),
        ];
        let f = review(&BackupState { never_run, jobs: archive_jobs(std::slice::from_ref(&db)), ..state(vec![db]) });
        let keys: Vec<&str> = f.iter().map(|f| f.key.as_str()).filter(|k| !k.is_empty()).collect();
        assert_eq!(
            keys,
            ["cron-never-runs:/etc/cron.daily/pg-backup.sh", "cron-never-runs:/etc/cron.daily/dump", "archive-failed:postgres"]
        );
        assert!(f[0].fix.as_deref().unwrap().ends_with("mv -n /etc/cron.daily/pg-backup.sh /etc/cron.daily/pg-backup"));

        // cron passes over the file or over the job: the finding of the services review, in the words of this one
        let passed = |effect: Effect| {
            let way_out = ("to let it run: x".to_string(), None);
            let x = CronIgnored { path: "/etc/cron.d/dump".into(), effect, why: "line 2 …".into(), way_out, ..Default::default() };
            let never_run = vec![("/etc/cron.d/dump".to_string(), NeverRun::PassedOver(x))];
            let f = review(&BackupState { never_run, ..state(vec![]) }).remove(0);
            assert!(f.owner == "services" && f.details.len() == 1);
            format!("{} {}", f.key, f.message)
        };
        assert_eq!(
            passed(Effect::NoneRuns),
            "cron-never-runs:/etc/cron.d/dump /etc/cron.d/dump looks like a backup, but it is never started: line 2 …"
        );
        assert_eq!(
            passed(Effect::Never(vec![2])),
            "cron-job-time:/etc/cron.d/dump a job in /etc/cron.d/dump looks like a backup, but it is never started: line 2 …"
        );

        // no cron: one finding for all of its jobs. Switched off, it is a finding of the services review
        let without = |installed: bool| {
            let why = NeverRun::NoCron { installed };
            let never_run = vec![("/etc/cron.d/dump".to_string(), why.clone()), ("crontab of root".to_string(), why)];
            messages(&review(&BackupState { never_run, ..state(vec![]) }))
        };
        let text = "/etc/cron.d/dump, crontab of root look like backups, but nothing starts them: cron";
        assert_eq!(without(false), [format!("warn cron-missing {} is not installed", text)]);
        assert_eq!(without(true), [format!("info  {} does not run (sq linux services)", text)]);
    }

    #[test]
    fn test_a_file_with_the_name_of_the_database() {
        let mut s = state(vec![shop(), blog()]);
        s.watched = vec![watched([daily("shop-db-1", 3, 900), daily("blog-db-1", 9, 900).split_off(5)].concat())];
        let m = messages(&review(&s));
        assert!(
            m.iter()
                .any(|m| m == "ok  shop-db-1 (postgres): its newest backup is 9 hours old (shop-db-1-2026-12-24.sql.gz in /srv/backup)"),
            "{:?}",
            m
        );
        let old = "warn old-backup:blog-db-1 blog-db-1 (postgres): its newest backup in /srv/backup is 5 days old (blog-db-1-2026-12-19.sql.gz, limit 26h)";
        assert!(m.iter().any(|m| m == old), "{:?}", m);
        // a folder with the backups of others does not cover this one
        s.watched = vec![watched(daily("shop-db-1", 3, 900))];
        assert!(messages(&review(&s)).iter().any(|m| m.starts_with("warn no-backup:blog-db-1")));
        // a fresh file that names no database proves nothing about one
        s.databases.truncate(1);
        s.watched = vec![watched(daily("www", 3, 900))];
        let m = messages(&review(&s));
        assert!(
            m.iter().any(|m| m == "info  shop-db-1 (postgres): sq can't see whether it is part of the backups in /srv/backup"),
            "{:?}",
            m
        );
    }

    #[test]
    fn test_whose_backup_a_file_is() {
        let named = |name: &str, service: &str| container_db(name, Postgres, service, "");
        let owner = |dbs: &[Database], watched: &str, path: &str| {
            let w = Watched { path: watched.into(), ..Watched::default() };
            state(dbs.to_vec()).owner(&w, &file(path, 1, 900)).map(|(d, _)| d.name.clone()).unwrap_or_default()
        };
        // both projects have a service called `postgres`
        let two = [named("shop-postgres-1", "postgres"), named("blog-postgres-1", "postgres")];
        assert_eq!(owner(&two, "/srv/b", "/srv/b/blog-postgres-1-2026-12-24.sql.gz"), "blog-postgres-1");
        assert_eq!(owner(&two, "/srv/b", "/srv/b/postgres-2026-12-24.sql.gz"), "");
        // the name of the project, for the only database in it; its other files have that name too
        let of = |name: &str, kind: Kind, project: &str, keeps: Keeps| Database {
            project: project.into(),
            keeps,
            ..container_db(name, kind, "", "")
        };
        let mut both = vec![of("shop-db-1", Postgres, "shop", Keeps::Yes), of("shop-cache-1", Redis, "shop", Keeps::Maybe)];
        both.push(of("blog-db-1", Postgres, "blog", Keeps::Yes));
        assert_eq!(owner(&both, "/srv/b", "/srv/b/shop-2026-12-24.sql.gz"), "shop-db-1");
        assert_eq!(owner(&both, "/srv/b", "/srv/b/shop/2026-12-24.sql.gz"), "shop-db-1");
        assert_eq!(owner(&both, "/srv/b", "/srv/b/shop-uploads-2026-12-24.tar.gz"), "");
        assert_eq!(owner(&both, "/srv/b", "/srv/b/shop-cache-1-2026-12-24.rdb"), "shop-cache-1");
        // a copy of the cache is none of the PostgreSQL of that project
        assert_eq!(owner(&both, "/srv/b", "/srv/b/shop-2026-12-24.rdb"), "shop-cache-1");
        assert_eq!(owner(&both, "/srv/b", "/srv/b/shop/2026-12-24/dump.rdb"), "shop-cache-1");
        assert_eq!(owner(&both, "/srv/b", "/srv/b/blog-2026-12-24.rdb"), "");
        both.push(of("shop-stats-1", Postgres, "shop", Keeps::Yes));
        assert_eq!(owner(&both, "/srv/b", "/srv/b/shop-2026-12-24.sql.gz"), "", "two databases in that project");
        // files of the shop in its home folder are no dump of its database
        let shop = [named("shop", "")];
        assert_eq!(owner(&shop, "/home/shop/backup", "/home/shop/backup/uploads-2026-12-24.tar.gz"), "");
        assert_eq!(owner(&shop, "/srv/b", "/srv/b/shop/uploads-2026-12-24.tar.gz"), "");
        assert_eq!(owner(&shop, "/srv/b", "/srv/b/shop/2026-12-24.sql.gz"), "shop");
        assert_eq!(owner(&shop, "/srv/b/shop", "/srv/b/shop/2026-12-24.sql.gz"), "shop");
        assert_eq!(owner(&shop, "/srv/b", "/srv/b/workshop-2026-12-24.sql.gz"), "shop".repeat(0));
        // the longest name counts
        let dbs = [named("shop", ""), named("shop-db", "")];
        assert_eq!(owner(&dbs, "/srv/b", "/srv/b/shop-db-2026-12-24.sql.gz"), "shop-db");
        assert_eq!(owner(&dbs, "/srv/b", "/srv/b/Shop_2026-12-24.sql.gz"), "shop");
        // the only server of its kind
        let dbs = [host_db("mysql", Mysql, "/var/lib/mysql"), named("x1", "db")];
        assert_eq!(owner(&dbs, "/srv/b", "/srv/b/mysql-all.sql"), "mysql");
        assert_eq!(owner(&dbs, "/srv/b", "/srv/b/pg_all-2026-12-24.sql"), "x1");
        assert_eq!(owner(&dbs, "/srv/b", "/srv/b/db-2026-12-24.sql"), "");
    }

    /// Is a file with the name of a database a backup of all of it?
    #[test]
    fn test_what_a_file_name_proves() {
        let shop = || Database { databases: vec!["storefront".into()], ..shop() };
        let host = |name: &str, kind: Kind, folder: &str| host_db(name, kind, folder);
        let claim = |db: Database, path: &str| {
            let w = watched(vec![]);
            let s = BackupState { hostname: "Web1.example.com".into(), ..state(vec![db]) };
            let found = s.owner(&w, &file(&format!("/srv/backup/{}", path), 1, 900)).map(|(_, claim)| claim);
            found.map_or("none".to_string(), |claim| format!("{:?}", claim))
        };
        for (path, expected) in [
            ("shop-db-1-2026-12-24.sql.gz", "Sure"),
            ("shop-2026-12-24.sql.gz", "Sure"),
            ("shop-202612.sql.gz", "Sure"),
            ("shop-2026-12-24-42.sql.gz", "Sure"),
            ("daily/shop_production_full.dump", "Sure"),
            ("prod/shop/2026-12-24_db.sql.gz", "Sure"),
            // `POSTGRES_DB=storefront`, and the volume
            ("storefront_2026-12-24.dump", "Sure"),
            ("shop_pgdata-2026-12-24.sql.gz", "Sure"),
            // another one, or a part
            ("shop-test-2026-12-24.sql.gz", "Perhaps"),
            ("staging/shop-2026-12-24.sql.gz", "Perhaps"),
            ("shop-eu-2026-12-24.sql.gz", "Perhaps"),
            ("shop-orders-2026-12-24.sql.gz", "Perhaps"),
            ("shop-2-2026-12-24.sql.gz", "Perhaps"),
            ("shop-schema-2026-12-24.sql.gz", "Perhaps"),
            ("shop-inc-2026-12-24.sql.gz", "none"),
            ("shop-db-1-inc-2026-12-24.sql.gz", "Perhaps"),
            ("shop-db-1-2026-12-24.tar.gz", "Perhaps"),
            ("shop-uploads-2026-12-24.tar.gz", "none"),
            // the only PostgreSQL here
            ("pg_dumpall-2026-12-24.sql.gz", "OfServer(All)"),
            ("pgsql-2026-12-24.sql.gz", "OfServer(Unknown)"),
            ("postgres_globals_2026-12-24.sql.gz", "Perhaps"),
            ("postgres-blog-2026-12-24.sql.gz", "Perhaps"),
            ("etc-postgresql-2026-12-24.tar.gz", "none"),
            ("mysql-2026-12-24.sql.gz", "none"),
            // from another machine, of another program, or put aside
            ("web2/shop-2026-12-24.sql.gz", "Perhaps"),
            ("web2-shop-2026-12-24.sql.gz", "Perhaps"),
            ("2026-12-24-web2/shop.sql.gz", "Perhaps"),
            ("10.0.0.7-shop-2026-12-24.sql.gz", "Perhaps"),
            ("customer20260001/shop-2026-12-24.sql.gz", "Perhaps"),
            ("orders-shop-2026-12-24.sql.gz", "Perhaps"),
            ("failed/shop-2026-12-24.sql.gz", "Perhaps"),
            ("before-migration/shop-2026-12-24.sql.gz", "Perhaps"),
            // from this one, or a folder of the job
            ("web1/shop-2026-12-24.sql.gz", "Sure"),
            ("web1.example.com-shop-2026-12-24.sql.gz", "Sure"),
            ("shop-web1-2026-12-24.sql.gz", "Sure"),
            ("daily.0/localhost/var/backups/shop-2026-12-24.sql.gz", "Sure"),
            ("2026/12/24/0310/shop.sql.gz", "Sure"),
            ("pgsql_shop_shop-db-1_20261224-030000.sql.zst", "Sure"),
            ("docker/shop/daily-2026-12-24.sql.gz", "Sure"),
            // … and not from one that is called nearly the same
            ("web1.example.org/shop-2026-12-24.sql.gz", "Perhaps"),
            ("web11/shop-2026-12-24.sql.gz", "Perhaps"),
            // the second one of several machines, and no such number
            ("db-2/shop-2026-12-24.sql.gz", "Perhaps"),
            ("server-2/shop-2026-12-24.sql.gz", "Perhaps"),
            ("prod_2-shop-2026-12-24.sql.gz", "Perhaps"),
            ("mysql-2/shop-2026-12-24.sql.gz", "Perhaps"),
            ("db-1/shop-2026-12-24.sql.gz", "Sure"),
            ("backup-2/shop-2026-12-24.sql.gz", "Sure"),
            ("postgres-17/shop-2026-12-24.sql.gz", "Sure"),
            ("db/2026-12-24/shop.sql.gz", "Sure"),
        ] {
            assert_eq!(claim(shop(), path), expected, "{}", path);
        }
        let postgres = || host("postgres", Postgres, "/var/lib/postgresql/17/main");
        let mysql = || host("mysql", Mysql, "/var/lib/mysql");
        let redis = || host("redis", Redis, "/var/lib/redis");
        for (db, path, expected) in [
            (postgres(), "postgres-2026-12-24.sql.gz", "OfServer(Unknown)"),
            // (sq can't look into it, and its name says enough)
            (postgres(), "postgres-full-2026-12-24.sql.gz.gpg", "OfServer(All)"),
            (postgres(), "postgresql-17-2026-12-24.sql.gz", "Perhaps"),
            (postgres(), "main.sql.gz", "none"),
            (postgres(), "web1-postgres-2026-12-24.sql.gz", "OfServer(Unknown)"),
            // one of its databases
            (postgres(), "nextcloud-postgres-2026-12-24.sql.gz", "Perhaps"),
            (postgres(), "nextcloud/postgres-2026-12-24.sql.gz", "Perhaps"),
            (postgres(), "nextcloud-2026-12-24.pgdump", "Perhaps"),
            (postgres(), "web2/pg_dumpall-2026-12-24.sql.gz", "Perhaps"),
            (mysql(), "wordpress/mysql.sql.gz", "Perhaps"),
            (host("mongodb", Mongodb, "/var/lib/mongodb"), "rocketchat-mongodb-2026-12-24.archive.gz", "Perhaps"),
            (mysql(), "mysql-all-databases-2026-12-24.sql.gz", "OfServer(All)"),
            (mysql(), "mysqldump_2026-12-24.sql", "OfServer(Unknown)"),
            (mysql(), "mysql-config-2026-12-24.sql.gz", "Perhaps"),
            (mysql(), "mysql-2026-12-24.tar.gz", "Perhaps"),
            (host("mongodb", Mongodb, "/var/lib/mongodb"), "mongodb-2026-12-24.archive.gz", "OfServer(Unknown)"),
            // the kind of file says enough
            (redis(), "dump.rdb", "OfServer(All)"),
            (redis(), "redis-2026-12-24.tar.gz", "OfServer(All)"),
            (postgres(), "postgres-2026-12-24.rdb", "none"),
            (redis(), "dump-2026-12-24.sql", "none"),
            // a container that is called like its server
            (container_db("postgres", Postgres, "", ""), "postgres-2026-12-24.sql.gz", "OfServer(Unknown)"),
        ] {
            assert_eq!(claim(db, path), expected, "{}", path);
        }
        // the watched folder can have any name, but not every one
        let of = |watched_path: &str, folder: &str, db: Database| {
            let w = Watched { path: watched_path.into(), ..watched(vec![]) };
            state(vec![db]).owner(&w, &file(&format!("{}/postgres-2026-12-24.sql.gz", folder), 1, 900)).map(|(_, claim)| claim)
        };
        assert_eq!(of("/mnt/nas", "/mnt/nas", postgres()), Some(Claim::OfServer(Holds::Unknown)));
        assert_eq!(of("/srv/*/daily", "/srv/web2/daily", postgres()), Some(Claim::Perhaps));
        assert_eq!(of("/srv/staging", "/srv/staging", postgres()), Some(Claim::Perhaps));
        let staging = Database { project: "staging".into(), ..container_db("staging-postgres-1", Postgres, "postgres", "") };
        assert_eq!(of("/srv/staging", "/srv/staging", staging), Some(Claim::OfServer(Holds::Unknown)));
        // a folder of mongodump has no name but its date
        let mut folder = file("/srv/backup/2026-12-24", 1, 900);
        (folder.what, folder.kind, folder.holds) = (What::Dump, Some(Mongodb), Holds::All);
        let s = state(vec![host("mongodb", Mongodb, "/var/lib/mongodb"), shop()]);
        assert_eq!(
            s.owner(&watched(vec![]), &folder).map(|(d, claim)| (d.name.as_str(), claim)),
            Some(("mongodb", Claim::OfServer(Holds::All)))
        );
    }

    /// A file that may be only a part is a remark with the reason: no ✓, and no warning.
    #[test]
    fn test_a_file_that_may_be_only_a_part() {
        let mysql = || host_db("mysql", Mysql, "/var/lib/mysql");
        let with = |files: Vec<BackupFile>| BackupState { watched: vec![watched(files)], ..state(vec![mysql()]) };
        let of_mysql = |s: &BackupState| messages(&review(s)).into_iter().find(|m| m.contains(" mysql: ")).unwrap();
        let cell = |s: &BackupState| plain(&backup_cell(s, &s.databases[0], &s.files()));
        let whole = holding(Holds::All, daily("mysql", 14, 900_000));
        assert_eq!(of_mysql(&with(whole.clone())), "ok  mysql: its newest backup is 9 hours old (mysql-2026-12-24.sql.gz in /srv/backup)");
        // autopostgresqlbackup and others write a file for each database: `mysql` is the one with the accounts
        let mut broken = daily("app", 14, 5_000_000);
        broken[..3].iter_mut().for_each(|f| f.size = 20);
        let s = with([whole.clone(), broken.clone()].concat());
        let why = "but other dumps there are not right";
        assert_eq!(
            of_mysql(&s),
            format!("info  mysql: a file with its name is 9 hours old (mysql-2026-12-24.sql.gz in /srv/backup), {}", why)
        );
        assert_eq!(cell(&s), "/srv/backup/mysql-2026-12-24.sql.gz, 9 hours old (maybe)");
        // … but the broken dump of another database that runs here says nothing about this one
        let app = container_db("app", Postgres, "", "");
        let s = BackupState { databases: vec![mysql(), app], ..s };
        assert!(of_mysql(&s).starts_with("ok  mysql: its newest backup"), "{}", of_mysql(&s));
        // a part of it, next to a job that worked: the reason is told there
        let part = with(daily("mysql-shop", 14, 900_000));
        let why = "but its name says that it may be only a part, or something else";
        assert_eq!(
            of_mysql(&part),
            format!("info  mysql: a file with its name is 9 hours old (mysql-shop-2026-12-24.sql.gz in /srv/backup), {}", why)
        );
        let jobs = vec![timer("/usr/bin/mysqldump -r /srv/backup/x.sql shop", &[mysql()])];
        let f = review(&BackupState { jobs, ..part.clone() });
        let f = f.iter().find(|f| f.message.starts_with("mysql: ")).unwrap();
        assert!(f.level == Level::Info && f.details.last().unwrap().contains(why), "{:?}", f);
        // the name of the server, and in it one of its databases: that is true for the runs before it, too
        for (holds, why) in [
            (Holds::One, "but it was made for one database (or some), not for the whole server"),
            (Holds::First, "but it begins with the dump of one database, and it is too large to look whether the others follow"),
            (Holds::Unknown, "but sq can't see whether all databases of that server are in it"),
        ] {
            let mut nights = daily("mysql", 14, 900_000);
            nights[0].holds = holds;
            assert_eq!(
                of_mysql(&with(nights.clone())),
                format!("info  mysql: a file with its name is 9 hours old (mysql-2026-12-24.sql.gz in /srv/backup), {}", why)
            );
            // when they stop, that is worth a warning all the same
            let old = with([nights.split_off(5), daily("www", 14, 900_000)].concat());
            assert!(of_mysql(&old).starts_with("warn old-backup:mysql mysql: its newest backup in /srv/backup is 5 days old"), "{holds:?}");
        }
        // … a container with the name of its database has what it needs
        let shop = container_db("shop", Mysql, "", "");
        let s = BackupState { watched: vec![watched(holding(Holds::One, daily("shop", 1, 900_000)))], ..state(vec![shop]) };
        assert!(messages(&review(&s)).iter().any(|m| m.starts_with("ok  shop (mysql): its newest backup is 9 hours old")));
        // the whole one counts, and not the newer part
        let mut both = [whole.clone(), daily("mysql-shop", 14, 900_000)].concat();
        both[14..].iter_mut().for_each(|f| f.time += H);
        assert!(of_mysql(&with(both)).starts_with("ok  mysql: its newest backup is 9 hours old (mysql-2026-12-24"));
        // whole ones that stopped, and a part that goes on
        let s = with([whole[6..].to_vec(), daily("mysql-shop", 14, 900_000)].concat());
        assert!(
            of_mysql(&s).starts_with("warn old-backup:mysql mysql: its newest backup in /srv/backup is 6 days old"),
            "{}",
            of_mysql(&s)
        );
        // a list of accounts, and a log of changes
        assert!(of_mysql(&with(daily("mysql-grants", 3, 900))).ends_with("but that is only a list of accounts or tables"));
        assert!(of_mysql(&with(daily("mysql-binlog", 3, 900))).ends_with("but it is only good together with a whole one"));
        // an empty one is no backup of any kind
        let s = with(daily("mysql-shop", 14, 20));
        assert!(of_mysql(&s).starts_with("warn no-backup:mysql "), "{}", of_mysql(&s));
        assert_eq!(cell(&s), "/srv/backup/mysql-shop-2026-12-24.sql.gz, 9 hours old (see the review)");
    }

    /// The cache of a project is copied every night, and the dump of its database has stopped.
    #[test]
    fn test_a_copy_of_another_kind_of_server() {
        let of = |name: &str, kind: Kind, keeps: Keeps| Database { project: "shop".into(), keeps, ..container_db(name, kind, "", "") };
        let both = vec![of("shop-db-1", Postgres, Keeps::Yes), of("shop-redis-1", Redis, Keeps::Maybe)];
        let nights = |ends: &str| {
            let of = |f: BackupFile| file(&f.path.replace(".sql.gz", ends), (NOW - f.time) / H, f.size);
            daily("shop", 14, 900_000).into_iter().map(of).collect::<Vec<_>>()
        };
        let with = |files: Vec<BackupFile>, databases: &[Database]| {
            let s = BackupState { watched: vec![watched(files)], ..state(databases.to_vec()) };
            messages(&review(&s)).into_iter().find(|m| m.contains("shop-db-1 (postgres): ")).unwrap()
        };
        assert!(
            with([nights(".sql.gz"), nights(".rdb")].concat(), &both)
                .starts_with("ok  shop-db-1 (postgres): its newest backup is 9 hours old")
        );
        let old = with([nights(".sql.gz").split_off(5), nights(".rdb")].concat(), &both);
        assert!(old.starts_with("warn old-backup:shop-db-1 shop-db-1 (postgres): its newest backup in /srv/backup is 5 days old"), "{old}");
        // only the copies of a cache that is gone: it can't be in there. In any other file it could be
        assert!(with(nights(".rdb"), &both[..1]).starts_with("warn no-backup:shop-db-1"));
        let all = [nights(".rdb"), daily("all", 3, 900)].concat();
        assert!(with(all, &both[..1]).ends_with("sq can't see whether it is part of the backups in /srv/backup"));
        // and what sq has not seen
        let s = BackupState { watched: vec![Watched { incomplete: true, ..watched(nights(".sql.gz").split_off(5)) }], ..state(both) };
        let m = messages(&review(&s));
        assert!(
            m.iter().any(|m| m.ends_with("shop-db-1 (postgres): sq can't see whether it is part of the backups in /srv/backup")),
            "{m:?}"
        );
    }

    /// systemd skips a unit whose condition is not met, and its last run still says that all is well.
    #[test]
    fn test_a_run_that_was_skipped() {
        let db = host_db("postgres", Postgres, "/var/lib/postgresql/17/main");
        let mut s = with_jobs(vec![db.clone()], vec![timer("/usr/bin/pg_dumpall -f /mnt/usb/all.sql", &[db])]);
        assert_eq!(review(&s)[0].level, Level::Ok);
        let run = s.jobs[0].last.clone().unwrap();
        s.jobs[0].skipped = Some(Run { when: "2026-12-24 04:10".into(), ..run });
        let f = review(&s);
        assert_eq!(
            messages(&f)[..2],
            [
                "warn skipped-backup:dump.service dump.service (pg_dumpall): its timer went off on 2026-12-24 04:10, but systemd did not run the backup",
                "info  postgres: pg_dumpall (dump.timer), the last run (2026-12-24 03:10) ended without an error"
            ]
        );
        assert!(f[0].fix.as_deref().unwrap().contains("journalctl -u dump.service"));
        assert!(f[1].details[0].contains("its timer went off again on 2026-12-24 04:10, and nothing ran"), "{:?}", f[1]);
        assert!(plain(&render_show(&s)).contains("2026-12-24 03:10 ok, 2026-12-24 04:10 skipped"));
    }

    /// Its timer starts it once after the boot, and never again.
    #[test]
    fn test_a_unit_that_stays_on() {
        let db = host_db("postgres", Postgres, "/var/lib/postgresql/17/main");
        let mut s = with_jobs(vec![db.clone()], vec![timer("/usr/bin/pg_dumpall -f /mnt/usb/all.sql", &[db])]);
        s.jobs[0].last.as_mut().unwrap().stays = true;
        let f = review(&s).remove(0);
        assert_eq!(f.level, Level::Info);
        assert!(f.details[0].contains("still counts as running (RemainAfterExit=yes), so its timer does not start it again"), "{:?}", f);
    }

    #[test]
    fn test_copies_on_the_same_disk() {
        let mut s = state(vec![host_db("postgres", Postgres, "/var/lib/postgresql/17/main")]);
        s.watched = vec![watched(daily("postgres", 3, 900))];
        s.devices.insert("/var/lib/postgresql/17/main".into(), 1);
        let same = |s: &BackupState| messages(&review(s)).iter().any(|m| m.contains("on the same disk as the data"));
        assert!(same(&s));
        assert!(!same(&BackupState { jobs: vec![job("restic backup /srv", &s.databases).unwrap()], ..s.clone() }));
        s.devices.insert("/var/lib/postgresql/17/main".into(), 2);
        assert!(!same(&s));
    }

    #[test]
    fn test_no_password_is_ever_printed() {
        let dbs = vec![container_db("shop-db-1", Mysql, "db", "shop_data")];
        let sources = [
            cron("mysqldump -h db -uroot -phunter2 --all-databases | gzip > /srv/x.gz"),
            cron_source(
                "/etc/cron.daily/backup",
                "#!/bin/sh\nexport RESTIC_PASSWORD=hunter2\nrestic -r s3:https://key:hunter2@s3.example.com/x backup /srv\n",
            ),
        ];
        let command = ["sh", "-c", "mongodump --uri mongodb://root:hunter2@mongo"];
        let mut s = with_jobs(dbs.clone(), jobs_of(&sources, &dbs, &no_scripts));
        s.jobs.extend(container_jobs(&[container("dump", "mongo", &command, vec![])], &server(&dbs)));
        assert_eq!(s.jobs.len(), 3);
        for stays in [false, true] {
            let run = Run { unit: "x.service".into(), worked: true, when: "2026-12-24 03:10".into(), stays };
            s.jobs.iter_mut().for_each(|j| j.last = Some(run.clone()));
            let shown = format!("{}\n{}", render_show(&s), review(&s).iter().map(|f| format!("{:?}", f)).collect::<String>());
            assert!(!shown.contains("hunter2"));
            assert!(shown.contains("mysqldump") && shown.contains("restic") && shown.contains("mongodump"));
        }
    }

    #[test]
    fn test_names_can_not_paint_the_terminal() {
        let evil = "x\u{1b}[2Jy";
        let folder = host_db("postgres", Postgres, &format!("/tmp/{}", evil));
        let mut s = state(vec![folder]);
        s.watched = vec![watched(vec![file(&format!("/srv/backup/{}.sql", evil), 3, 900)])];
        let shown =
            format!("{}\n{}", render_show(&s), review(&s).iter().map(|f| f.message.clone() + &f.details.join("")).collect::<String>());
        assert!(!shown.contains("\u{1b}[2J") && !shown.replace("\u{1b}[", "").contains('\u{1b}'));
    }

    #[test]
    fn test_show() {
        let mut s = state(vec![shop(), Database { keeps: Keeps::No, ..container_db("cache", Redis, "", "c") }]);
        s.conf = notes::parse("path = /srv/backup\nignore = cache reason = a cache\nprovider-snapshots = no");
        s.watched = vec![watched(vec![])];
        let shown = plain(&render_show(&s));
        for part in ["shop-db-1", "volume shop_pgdata", "none seen", "not needed: a cache", "no file there", "provider snapshots: no"] {
            assert!(shown.contains(part), "{}: {}", part, shown);
        }
    }

    #[test]
    fn test_small_helpers() {
        assert_eq!(option("/usr/lib/postgresql/17/bin/postgres -D /var/lib/x -c a=b", &["-D"]), Some("/var/lib/x"));
        assert_eq!(option("mysqld --basedir=/usr --datadir=/srv/db", &["-D", "--datadir"]), Some("/srv/db"));
        assert_eq!(option("mysqld", &["--datadir"]), None);
        assert_eq!(shell_word("shop-db-1"), "shop-db-1");
        assert_eq!(shell_word("/srv/db-*.gz"), "'/srv/db-*.gz'");
        assert_eq!([span(90 * 60), span(30 * H), span(5 * DAY)], ["90 minutes", "30 hours", "5 days"]);
        assert!(within("/a/b", "/a") && within("/a", "/a/") && within("/a", "/") && !within("/ab", "/a"));
        let lines = "/proc/71/cmdline:postgres\0-D\0/x\n/proc/71/cgroup:0::/system.slice/x.service\nnoise\n";
        let seen: Vec<_> = proc_lines(lines).collect();
        assert_eq!(seen, [(71, "cmdline", "postgres\0-D\0/x"), (71, "cgroup", "0::/system.slice/x.service")]);
    }
}

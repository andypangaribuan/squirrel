/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! The files the backups write: is there a young one, is there anything in it, and is it what the ones before it let
//! expect? A folder can hold the dumps of many databases, so the newest file of each of them is looked at. Names, sizes and
//! dates are read, and the newest dumps are searched for the lines a dump begins and ends with: is it all there? Nothing of
//! that is ever shown.

use super::jobs::base;
use super::notes::Conf;
use super::sys::{self, Finding, read_script};
use super::{DAY, Kind, span};
use crate::color;
use crate::util::{printable, shell_word};
use std::collections::{HashMap, HashSet};

/// A file that changed this recently may still be written: judge the one before it.
const WRITING_SECS: i64 = 600;
/// A file with the name of an unfinished one that is older than this is left over.
const LEFT_OVER_SECS: i64 = 7_200;
/// The clocks of two machines differ a little; a file from further ahead has a wrong date.
const CLOCK_SECS: i64 = 3_600;
/// A backup that stopped longer ago than this was given up.
const GIVEN_UP_DAYS: i64 = 90;

/// What a file is, by its name.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum What {
    /// The dump of a database: `shop.sql.gz`, or a folder that `mongodump` has written.
    Dump,
    /// Packed, and the name says nothing more: `2026-12-24.gz`.
    Packed,
    /// An archive with files of any kind.
    Archive,
    /// Accounts, rights, or tables without their rows.
    List,
    /// An increment, a log of changes, one of several volumes, a file of restic or borg: only good together with others.
    Piece,
    /// All of the store of a backup program: its folder.
    Store(Program),
    #[default]
    Other,
}

/// A program that keeps its backups in a store of many files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Program {
    /// It writes a snapshot when all of a backup is there.
    Restic,
    /// It writes to its store also when a backup fails, and when it only tidies up.
    Borg,
    /// The same, and a log of every command.
    Kopia,
}

/// What is wrong with a backup file, the worst last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Bad {
    /// So little that it is an error text, or a database without tables.
    Tiny,
    /// Much smaller than the ones before it, which had up to this size.
    Small(u64),
    /// It begins like a dump, and the line that a dump ends with is missing.
    CutOff,
    /// It can't be unpacked to its end.
    Damaged,
    Empty,
}

/// Is it all there? Most files don't say.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum End {
    /// Not looked at, or it is of a kind that says nothing.
    #[default]
    Unknown,
    /// The line that a dump ends with is there.
    Whole,
    /// It can be unpacked to its end, and more is not known.
    Unpacks,
    CutOff,
    Damaged,
}

/// For which databases of its server a dump was made.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Holds {
    /// sq has not looked, or it does not say.
    #[default]
    Unknown,
    /// One, or some.
    One,
    /// It begins with one, and it is too large to look whether others follow.
    First,
    /// All of them, or several, one dump after the other.
    All,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BackupFile {
    /// Unix time of the last change, or of the day in its name when that is much older (`renewed`).
    pub time: i64,
    /// A copy made without the old dates (`cp -r`) looks new every time.
    renewed: bool,
    pub size: u64,
    pub device: u64,
    pub path: String,
    pub what: What,
    /// The server that it comes from, where that is plain from the kind of file.
    pub kind: Option<Kind>,
    /// A folder that is one dump: its files are counted together.
    folder: bool,
    /// What `ENDS` found.
    end: End,
    pub holds: Holds,
    /// Its name says that it is packed, and `ENDS` has seen that it is not.
    plain: bool,
    /// The path without what changes from run to run, see `series`.
    series: String,
}

impl BackupFile {
    pub fn new(path: &str, time: i64, size: u64, device: u64) -> Self {
        let series = series(path);
        let name = base(&series).to_ascii_lowercase();
        let of = |ends: &[&str]| ends.iter().any(|e| unpacked(&name).ends_with(e));
        let kind = if of(&[".pgdump", ".psql"]) {
            Some(Kind::Postgres)
        } else if of(&[".bson"]) {
            Some(Kind::Mongodb)
        } else {
            of(&[".rdb"]).then_some(Kind::Redis)
        };
        // Redis has one file for all of them, and so has pg_basebackup -Ft
        let all = kind == Some(Kind::Redis) || unpacked(&name) == "base.tar";
        let holds = if all { Holds::All } else { Holds::Unknown };
        BackupFile { time, size, device, path: path.to_string(), what: what_is(&name), kind, holds, series, ..BackupFile::default() }
    }

    /// Another run of the same job.
    pub fn is_like(&self, other: &BackupFile) -> bool {
        self.series == other.series
    }

    fn name(&self) -> String {
        base(&self.path).to_ascii_lowercase()
    }

    /// Its time says when something was written, and not whether that was a backup.
    fn is_opaque(&self) -> bool {
        matches!(self.what, What::Store(Program::Borg | Program::Kopia))
    }

    /// By its name this can be the dump of a database.
    pub fn is_dump(&self) -> bool {
        matches!(self.what, What::Dump | What::Packed)
    }

    /// Complete in itself. The sizes of anything else differ from day to day and say nothing.
    fn is_whole(&self) -> bool {
        self.is_dump() || self.what == What::Archive
    }

    /// Nothing is in it. A packed file is never empty: nothing at all makes 20 bytes as .gz, 32 as .xz and 45 as .tar.gz,
    /// and up to 100 when it is encrypted with a passphrase.
    fn is_empty(&self) -> bool {
        let name = self.name();
        let ends = |list: &[&str]| list.iter().any(|e| name.ends_with(e));
        let least = if ends(ENCRYPTED) {
            120
        } else if ends(&[".tar.xz", ".txz"]) {
            128
        } else if ends(PACKED) || ends(&[".tgz", ".tbz", ".tbz2", ".tzst", ".zip", ".7z"]) {
            64
        } else {
            1
        };
        // MongoDB writes an empty file for an empty collection; an increment without a change is small and right
        let right = self.folder || unpacked(&name).ends_with(".bson") || (self.size > 0 && self.what == What::Piece);
        !right && self.size < least
    }

    /// Less than a dump without any tables: 310 bytes packed, 491 and more as text. A key adds up to 600.
    fn is_tiny(&self) -> bool {
        const TEXTS: &[&str] = &[".sql", ".psql", ".dump", ".dmp", ".pgdump"];
        let name = self.name();
        let encrypted = ENCRYPTED.iter().any(|e| name.ends_with(e));
        // pg_dump has one line for each address of a server that is not there: 322 bytes
        let least = if !self.plain && PACKED.iter().any(|e| name.ends_with(e)) { 250 } else { 480 };
        let of_accounts = words_in(&name).any(|w| ["user", "users", "account", "accounts"].contains(&w));
        match self.what {
            _ if self.folder || of_accounts => false,
            What::Dump | What::Archive if encrypted => self.size < 700,
            What::Dump => self.size < least && TEXTS.iter().any(|e| unpacked(&name).ends_with(e)),
            _ => false,
        }
    }

    /// What is wrong with it. `before`: the older files of its series.
    fn wrong(&self, before: &[&BackupFile]) -> Option<Bad> {
        match self.end {
            _ if self.is_empty() => Some(Bad::Empty),
            End::Damaged => Some(Bad::Damaged),
            End::CutOff => Some(Bad::CutOff),
            _ => suddenly_small(self, before).map(Bad::Small),
        }
    }

    /// Can `ENDS` tell something about it?
    fn can_tell(&self) -> bool {
        let name = self.name();
        let ends = |list: &[&str]| list.iter().any(|e| name.ends_with(e));
        let packed = || ends(PACKED) || ends(&[".tgz", ".tbz", ".tbz2", ".txz", ".tzst"]);
        match self.what {
            _ if self.folder => self.kind == Some(Kind::Postgres),
            _ if self.size == 0 || ends(ENCRYPTED) => false,
            What::Dump | What::Packed => true,
            // no more than whether it can be unpacked
            What::Archive => packed() && self.size <= UNPACK_FILE,
            _ => false,
        }
    }

    /// `20B, a packed file with nothing in it`
    fn size_shown(&self) -> String {
        let size = sys::format_size(self.size);
        let hollow = match self.name() {
            _ if self.size == 0 || !self.is_empty() => "",
            name if ENCRYPTED.iter().any(|e| name.ends_with(e)) => ": an encrypted file with nothing in it",
            _ => ": a packed file with nothing in it",
        };
        size + hollow
    }
}

/// A path from backup.conf and what is there now.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Watched {
    pub path: String,
    pub max_age: String,
    /// Newest first.
    pub files: Vec<BackupFile>,
    /// `shop.sql.gz.in_progress`: not finished, or left over. They have the series of the finished file.
    pub unfinished: Vec<BackupFile>,
    /// The search did not end in time, or did not get to it: there may be newer files.
    pub incomplete: bool,
    /// A store of restic there has no snapshot.
    pub no_snapshot: bool,
}

/// Names, sizes and dates below each pattern, newest first. Without the packs of restic: they are sent before the snapshot, and
/// also when there will be none. Files that only a store of restic, borg or kopia has come first, whatever their age.
///
/// When the time is up, `find` is in the middle of a file: that one gets a mark at its end. And a path that has no `@@end` was
/// not looked at to its end, whatever stopped the script.
const WATCH: &str = r#"for p in "$@"; do
  printf '@@path\t%s\n' "$p"
  ( IFS=; set -- $p
    { timeout -k 1 8 find -L "$@" -type f -regextype posix-extended ! -regex '.*/(data/[0-9a-f]{2}|index|locks)/[0-9a-f]{64}' \
        \( -regex '.*/((hints|index)\.[0-9]+|kopia\.repository(\.f)?|keys/[0-9a-f]{64})' \
          -printf '99999999998\t0\t%D\t@@store %T@ %p\0' , -printf '%T@\t%s\t%D\t%p\0' \)
      case $? in 124 | 126 | 137) printf '\t@@broken\00099999999999\t0\t0\t@@incomplete\0' ;; esac
    } | tr '\n\0' '?\n'
  ) | sort -rn | head -n 3000
  echo @@end
done"#;

/// More files of one path are not looked at, the newest ones first.
const MOST_FILES: usize = 3_000;

/// A packed file is unpacked to its end when it is not larger than this. (`ENDS` has the same number, and four times as much
/// for all of them.)
const UNPACK_FILE: u64 = 64 << 20;
const ENDS_READ: usize = 40;

/// Which of these files are cut off? The programs that write a dump as text begin it with a line of comment and end it with
/// another one (or leave out both). When `pg_dump shop | gzip > x.gz` breaks off, only the second one is missing. All of a
/// file is searched, because `for db in a b; do mysqldump $db; done > x.sql` has more than one dump in it, and a good end
/// says nothing about the ones before it. That is too much for a large text (`UNPACK_FILE`): there the first and the last
/// lines have to do, and only `pg_dumpall` never writes its last one when a database failed.
///
/// And for which databases were they made? The first lines say that too, whatever the size: `one`, `all`, or `first` where
/// sq has not looked for others behind it. `accounts`: `pg_dumpall -g` has none of them.
///
/// How a file is packed is asked of the file, and not of its name: `pg_dump -Fc > shop.sql.gz` is good. Exit codes: 126 and
/// more is no answer (not installed, or killed at the time limit), 2 a warning of gzip and xz. A line without an end would
/// fill the memory with grep, so it has a limit.
///
/// `pg_dump -Fd` writes a folder, and `toc.dat` first. That names a file for each table, which then come one after the other:
/// each has to be there, and the ones written last have to go on to their end.
const ENDS: &str = r#"begins='^-- (PostgreSQL database (cluster )?dump[[:space:]]*$|MySQL dump |MariaDB dump )'
ends='^-- (PostgreSQL database (cluster )?dump complete|Dump completed)'
name='^-- Host: .*Database: [^[:space:]]?'
unpack() {
  case $how in
    cat) nice -n 19 cat "$1" ;;
    zstd)
      # `zstd --long=31`: that takes 2 GB of memory to unpack, and zstd refuses it unless it is told to
      ! head -c 1000 "$1" | zstd -dc 2>&1 >/dev/null | grep -q 'too much memory' || return 126
      nice -n 19 zstd -dc < "$1"
      ;;
    *) nice -n 19 "$how" -dc < "$1" ;;
  esac 2>/dev/null
}
count() {
  { unpack "$f"; printf '\n@@%s\n' "$?"; } |
    (ulimit -v 262144; LC_ALL=C grep -aobE "$begins|$ends|$name|^PGDMP|^@@[0-9]+\$") |
    awk -v how="$how" -v archive="$archive" '
      { at = $0 + 0; sub(/^[0-9]+:/, "") }
      /^@@/ { code = substr($0, 3) + 0; read = 1; next }
      /^PGDMP/ { if (at == 0) custom = 1; next }
      /omplete/ { ends++; next }
      !seen++ { other = at > 4000 || archive }
      /cluster/ { clusters++; next }
      /SQL database/ { postgres++; named = 1; next }
      # the third line of mysqldump: the first one can stand behind a line that broke off
      /^-- Host/ { hosts++; if (/Database: [^ ]/) named = 1; next }
      { mysql++ }
      END {
        if (!read || code > 125) exit
        dumps = postgres + (hosts > mysql ? hosts : mysql)
        if (code == 2 && how ~ /^(gzip|xz|zstd)$/) code = 0
        if (code) { if (how != "cat") print "damaged"; exit }
        known = clusters + dumps && !other
        if (known && ends < clusters + dumps) { print "cut"; exit }
        if (known) print "whole"
        else if (how != "cat") print "unpacks"
        if (custom || (known && dumps == 1 && named)) print "one"
        else if (known) print dumps ? "all" : "accounts"
      }'
}
start() {
  unpack "$f" | head -c 4000 | LC_ALL=C grep -aobE "$begins|$name|^PGDMP" | awk '
    /^0:PGDMP/ { print "one"; exit }
    /cluster/ { print "all"; exit }
    /SQL database/ { print "first"; exit }
    /-- Host/ { print /Database: [^ ]/ ? "first" : "all"; exit }'
}
folder() (
  cd "$f" 2>/dev/null && [ -r toc.dat ] || exit 0
  # (another program can have a file of that name)
  [ "$(head -c 5 toc.dat)" = PGDMP ] || { ls | grep -qE '^[0-9]+\.dat(\.(gz|lz4|zst))?$' && echo cut; exit 0; }
  echo one
  [ "$(stat -L -c %s toc.dat)" -le 16777216 ] && ! find -L . -maxdepth 1 -type f ! -readable | grep -q . || exit 0
  list=$({
    # a name stands behind the end of another list (-1), and behind its own length
    tr '\n' '\1' < toc.dat |
      LC_ALL=C grep -aoP '\x01\x01\x00\x00\x00\x00.\x00\x00\x00\K([0-9]+\.dat|blobs(_[0-9]+)?\.toc)(?=\x00|$)'
    cat blobs.toc blobs_*.toc 2>/dev/null | awk '{ print $2 }'
    echo @@
    find -L . -maxdepth 1 -type f -printf '%Ts %s %f\n' | sort -rn
  } | awk '
    $0 == "@@" { listed = 1; next }
    !listed { if (!($1 in names)) missing++; names[$1]; next }
    { file = $3; sub(/\.(gz|lz4|zst)$/, "", file); large = file ~ /^blob_[0-9]+\.dat$/; table = file ~ /^[0-9]+\.dat$/ }
    file in names { if (!(file in there)) missing--; there[file]; if ($2 == 0 && !large) bad = 1 }
    # a large object is named when it is complete. (One that is older than the others is left from another dump.)
    large && !(file in names) && $1 >= newest { bad = 1 }
    (table || large) && file in names && $1 > newest { newest = $1 }
    (table || (large && file != $3)) && file in names {
      if ((size += $2) > 67108864 || ++n > 3000) rest = 1
      else todo[n] = (file == $3 ? "dat" : substr($3, length(file) + 2)) " " $3
    }
    END {
      for (x in names) any = 1
      if (!any) exit
      if (missing || bad) { print "cut"; exit }
      print rest ? "some" : "all"
      for (i = 1; i <= n; i++) if (i in todo) print todo[i]
    }')
  case $list in '') exit 0 ;; cut) echo cut; exit 0 ;; all*) found=whole ;; *) found= ;; esac
  for how in gz zst lz4 dat; do
    set -- $(printf '%s\n' "$list" | sed -n "s/^$how //p")
    [ $# -gt 0 ] || continue
    case $how in
      gz) nice -n 19 gzip -t "$@" ;;
      zst) nice -n 19 zstd -tq "$@" ;;
      lz4) nice -n 19 lz4 -tq "$@" ;;
      dat) [ "$(tail -q -c 2 "$@" | tr -d '\n' | wc -c)" -eq 0 ] ;;
    esac 2>/dev/null
    case $? in 0 | 2) ;; 126 | 127) found= ;; *) echo cut; exit 0 ;; esac
  done
  echo $found
)
left=268435456
for f in "$@"; do
  if [ -d "$f" ]; then
    for what in $(folder); do printf '%s\t%s\n' "$what" "$f"; done
    continue
  fi
  name_of=$(printf %s "${f##*/}" | tr '[:upper:]' '[:lower:]') archive= packed= found=
  case $name_of in *.gz | *.tgz | *.zst | *.tzst | *.xz | *.txz | *.bz2 | *.tbz | *.tbz2 | *.lz4) packed=1 ;; esac
  # the files in an archive say nothing about the archive
  case $name_of in *.tar | *.tar.* | *.tgz | *.tzst | *.txz | *.tbz | *.tbz2) archive=1 ;; esac
  # nothing: sq may not read it, or its name is not UTF-8, and sq has another one
  case $(head -c 4 "$f" 2>/dev/null | od -An -tx1 | tr -d ' \n') in
    '') continue ;;
    1f8b*) how=gzip ;;
    28b52ffd) how=zstd ;;
    fd377a58) how=xz ;;
    425a68*) how=bzip2 ;;
    04224d18) how=lz4 ;;
    # what a crash of the server leaves
    00000000) [ -z "$packed" ] || printf 'damaged\t%s\n' "$f"; continue ;;
    # pg_dump -Fc: always one database
    5047444d) printf 'one\t%s\n' "$f"; continue ;;
    *) how=cat; [ -z "$packed" ] || printf 'plain\t%s\n' "$f" ;;
  esac
  size=$(stat -L -c %s "$f")
  if [ "$how" = cat ]; then
    first=$(head -c 4000 "$f" | LC_ALL=C grep -aoE -m 1 "$begins")
    [ -n "$first" ] && [ -z "$archive" ] || continue
  fi
  if [ "$size" -le 67108864 ] && [ "$size" -le "$left" ]; then
    left=$((left - size)) found=$(count)
  elif [ -z "$archive" ]; then
    found=$(start)
    if [ "$how" = cat ]; then
      last=$(tail -c 4000 "$f" | LC_ALL=C grep -aoE "$ends")
      case $first:$last in
        *cluster*:*'cluster dump complete'*) found="$found whole" ;;
        *cluster*:* | *:) if [ "$size" -le 1073741824 ]; then found=$(count); elif [ -z "$last" ]; then found="$found cut"; fi ;;
      esac
    fi
  fi
  for what in $found; do printf '%s\t%s\n' "$what" "$f"; done
done"#;

pub fn load(conf: &Conf) -> Vec<Watched> {
    if conf.paths.is_empty() {
        return Vec::new();
    }
    let paths: Vec<String> = conf.paths.iter().map(|(p, _)| p.clone()).collect();
    let mut list = parse(&read_script(WATCH, &paths, 30).0, conf);
    let ends = ends_to_read(&list, sys::epoch_now() as i64);
    if !ends.is_empty() {
        add_ends(&mut list, &read_script(ENDS, &ends, 20).0);
    }
    list
}

/// The newest file of each series that goes on. When it is still being written, the one before it counts.
fn ends_to_read(list: &[Watched], now: i64) -> Vec<String> {
    let mut paths: Vec<String> = Vec::new();
    for w in list {
        for files in w.by_series(now).iter().filter(|files| w.is_judged(files[0]) && w.goes_on(files, now)) {
            let young = now - files[0].time < WRITING_SECS;
            for file in files.iter().take(if young { 2 } else { 1 }).filter(|f| f.can_tell()) {
                if paths.len() < ENDS_READ && !paths.contains(&file.path) {
                    paths.push(file.path.clone());
                }
            }
        }
    }
    paths
}

fn add_ends(list: &mut [Watched], out: &str) {
    for (what, path) in out.lines().filter_map(|l| l.split_once('\t')) {
        for files in list.iter_mut().map(|w| &mut w.files) {
            let Some(at) = files.iter().position(|f| f.path == path) else {
                continue;
            };
            let file = &mut files[at];
            match what {
                "whole" => file.end = End::Whole,
                "unpacks" => file.end = End::Unpacks,
                "cut" => file.end = End::CutOff,
                "damaged" => file.end = End::Damaged,
                "plain" => file.plain = true,
                "one" => file.holds = Holds::One,
                "first" => file.holds = Holds::First,
                "all" => file.holds = Holds::All,
                "accounts" => {
                    // the ones of the nights before are no more than that
                    let series = file.series.clone();
                    files.iter_mut().filter(|f| f.series == series).for_each(|f| f.what = What::List);
                }
                _ => {}
            }
        }
    }
}

/// A file that only the store of a backup program has.
struct Mark<'a> {
    time: i64,
    device: u64,
    path: &'a str,
}

/// What `WATCH` says about a path besides its files.
#[derive(Default)]
struct Search<'a> {
    marks: Vec<Mark<'a>>,
    lines: usize,
    ended: bool,
}

fn parse(out: &str, conf: &Conf) -> Vec<Watched> {
    let seconds = |time: &str| time.split('.').next().and_then(|t| t.parse().ok()).unwrap_or(0);
    let mut list: Vec<Watched> = Vec::new();
    let mut searches: Vec<Search> = Vec::new();
    for line in out.lines() {
        if let Some(path) = line.strip_prefix("@@path\t") {
            // a file name with a line break in it could look like another path
            if let Some((path, max_age)) = conf.paths.iter().find(|(p, _)| p == path) {
                list.push(Watched { path: path.clone(), max_age: max_age.clone(), ..Watched::default() });
                searches.push(Search::default());
            }
            continue;
        }
        let (Some(w), Some(search)) = (list.last_mut(), searches.last_mut()) else {
            continue;
        };
        if line == "@@end" {
            search.ended = true;
            continue;
        }
        search.lines += 1;
        let cols: Vec<&str> = line.splitn(4, '\t').collect();
        let [time, size, device, path] = &cols[..] else {
            continue;
        };
        let device = device.parse().unwrap_or(0);
        if let Some((time, path)) = path.strip_prefix("@@store ").and_then(|mark| mark.split_once(' ')) {
            search.marks.push(Mark { time: seconds(time), device, path });
            continue;
        }
        if *path == "@@incomplete" {
            w.incomplete = true;
            continue;
        }
        if is_note(path) || path.ends_with("\t@@broken") {
            continue;
        }
        let file = |path: &str| BackupFile::new(path, seconds(time), size.parse().unwrap_or(0), device);
        if let Some(finished) = finished(path) {
            w.unfinished.push(BackupFile { path: path.to_string(), ..file(finished) });
            continue;
        }
        let mut file = file(path);
        let folders = w.telling(path).rsplit_once('/').map_or("", |(folders, _)| folders).to_ascii_lowercase();
        if words_in(&folders).any(|word| ["wal", "wals", "binlog", "binlogs", "oplog"].contains(&word) || word.starts_with("incr")) {
            file.what = What::Piece;
        }
        w.files.push(file);
    }
    for (w, search) in list.iter_mut().zip(&searches) {
        w.incomplete |= !search.ended;
        take_stores(w, &search.marks);
        if search.lines < MOST_FILES {
            take_half_folders(w);
        }
        w.files = folded(std::mem::take(&mut w.files));
        let mut files = std::mem::take(&mut w.files);
        let mut unfinished = std::mem::take(&mut w.unfinished);
        files.iter_mut().chain(&mut unfinished).for_each(|file| w.count_from_its_name(file));
        files.sort_by_key(|f| std::cmp::Reverse(f.time));
        (w.files, w.unfinished) = (files, unfinished);
    }
    // the time was up before their turn
    for (path, max_age) in &conf.paths {
        if !list.iter().any(|w| w.path == *path) {
            list.push(Watched { path: path.clone(), max_age: max_age.clone(), incomplete: true, ..Watched::default() });
        }
    }
    list
}

fn folder(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(folder, _)| folder)
}

/// The store of a backup program is one entry, with the time that says most: of the newest snapshot of restic, or of the last
/// change in the others.
fn take_stores(w: &mut Watched, marks: &[Mark]) {
    let has = |root: &str, start: &str| marks.iter().any(|m| folder(m.path) == root && base(m.path).starts_with(start));
    let mut stores: Vec<(Program, &str, &Mark)> = Vec::new();
    for mark in marks {
        let (up, name) = (folder(mark.path), base(mark.path));
        let of_restic =
            |root: &str| w.files.iter().any(|f| f.path.strip_prefix(root).is_some_and(|p| p == "/config" || p.starts_with("/snapshots/")));
        let (program, root) = if name.starts_with("kopia.") {
            (Program::Kopia, up)
        } else if name.starts_with("hints.") && has(up, "index.") {
            (Program::Borg, up)
        } else if base(up) == "keys" && of_restic(folder(up)) {
            (Program::Restic, folder(up))
        } else {
            continue;
        };
        if !stores.iter().any(|(_, known, _)| *known == root) {
            stores.push((program, root, mark));
        }
    }
    for (program, root, mark) in stores {
        let inside = |f: &BackupFile| f.path.strip_prefix(root).is_some_and(|rest| rest.starts_with('/'));
        let (of_it, others): (Vec<BackupFile>, Vec<BackupFile>) = std::mem::take(&mut w.files).into_iter().partition(inside);
        w.files = others;
        w.unfinished.retain(|f| !inside(f));
        let newest = match program {
            Program::Restic => of_it.iter().filter(|f| base(folder(&f.path)) == "snapshots").map(|f| f.time).max(),
            _ => of_it.iter().map(|f| f.time).chain(Some(mark.time)).max(),
        };
        w.no_snapshot |= newest.is_none();
        w.files.extend(newest.map(|time| BackupFile { what: What::Store(program), ..BackupFile::new(root, time, 1, mark.device) }));
    }
}

/// `mydumper` and MySQL Shell write a certain file last. A folder without it broke off, and none of its files is a backup.
/// The same goes for the tables of `pg_dump -Fd` without `toc.dat`: by its name it is the last one of a copy. (When the dump
/// itself breaks off it is there: see `ENDS`.)
fn take_half_folders(w: &mut Watched) {
    let table = |name: &str| {
        let number = name.split('.').next().unwrap_or("");
        let digits = !number.is_empty() && number.bytes().all(|c| c.is_ascii_digit());
        digits && matches!(&name[number.len()..], ".dat" | ".dat.gz" | ".dat.lz4" | ".dat.zst")
    };
    let partial: HashSet<&str> = w.unfinished.iter().filter(|f| base(&f.path) == "metadata.partial").map(|f| folder(&f.path)).collect();
    let mut folders: HashMap<&str, Vec<&BackupFile>> = HashMap::new();
    for file in &w.files {
        folders.entry(folder(&file.path)).or_default().push(file);
    }
    let half = |path: &str, files: &[&BackupFile]| {
        let any = |fits: &dyn Fn(&str) -> bool| files.iter().any(|f| fits(base(&f.path)));
        let of_mydumper = partial.contains(path) && any(&|name| name.contains("-schema"));
        let of_mysql = of_mydumper || (any(&|name| name == "@.json") && !any(&|name| name == "@.done.json"));
        let placed = series(path).contains('#') || path.matches('/').count() == w.path.matches('/').count() + 1;
        of_mysql || (placed && any(&table) && !any(&|name| !table(name) && !name.starts_with("blob")))
    };
    let half: Vec<BackupFile> = folders
        .iter()
        .filter(|(path, files)| half(path, files))
        .map(|(path, files)| {
            let (time, size) = (files.iter().map(|f| f.time).max().unwrap_or(0), files.iter().map(|f| f.size).sum());
            BackupFile { what: What::Dump, folder: true, ..BackupFile::new(path, time, size, files[0].device) }
        })
        .collect();
    if half.is_empty() {
        return;
    }
    let of_half = |f: &BackupFile| half.iter().any(|x| folder(&f.path) == x.path);
    w.files.retain(|f| !of_half(f));
    w.unfinished.retain(|f| !of_half(f));
    w.unfinished.extend(half);
}

/// `mongodump`, `mydumper` and others write a folder with many files, one for each table: that is one dump.
fn folded(files: Vec<BackupFile>) -> Vec<BackupFile> {
    let schemas: HashSet<&str> = files.iter().filter(|f| base(&f.path).contains("-schema")).map(|f| folder(&f.path)).collect();
    let kind = |file: &BackupFile| match base(&file.path) {
        // pg_dump -Fd
        "toc.dat" => Some((Kind::Postgres, Holds::One)),
        // mydumper, and MySQL Shell
        "metadata" if schemas.contains(folder(&file.path)) => Some((Kind::Mysql, Holds::Unknown)),
        "@.json" => Some((Kind::Mysql, Holds::Unknown)),
        // the copies of xtrabackup and mariabackup
        "xtrabackup_checkpoints" | "mariadb_backup_checkpoints" => Some((Kind::Mysql, Holds::All)),
        name if name.ends_with(".metadata.json") || name.ends_with(".metadata.json.gz") => Some((Kind::Mongodb, Holds::One)),
        _ => None,
    };
    let marked = files.iter().filter_map(|f| Some((folder(&f.path), kind(f)?))).filter(|(folder, _)| !folder.is_empty());
    let dumps: HashMap<&str, (Kind, Holds)> = marked.collect();
    if dumps.is_empty() {
        return files;
    }
    // the whole server: a folder for each database, `admin` among them
    let admin = dumps.iter().filter(|(f, (kind, _))| base(f) == "admin" && *kind == Kind::Mongodb);
    let servers: HashSet<&str> = admin.map(|(f, _)| folder(f)).filter(|f| !f.is_empty()).collect();
    type Dumps<'a> = HashMap<&'a str, (Kind, Holds)>;
    fn dump_of<'a>(path: &'a str, dumps: &Dumps, servers: &HashSet<&str>) -> Option<(&'a str, (Kind, Holds))> {
        let up = folder(path);
        if servers.contains(up) && base(path).starts_with("oplog.bson") {
            return Some((up, (Kind::Mongodb, Holds::All)));
        }
        let (inside, of) = path.match_indices('/').find_map(|(at, _)| Some((&path[..at], *dumps.get(&path[..at])?)))?;
        match folder(inside) {
            server if servers.contains(server) => Some((server, (of.0, Holds::All))),
            _ => Some((inside, of)),
        }
    }
    let mut out: Vec<BackupFile> = Vec::new();
    let mut at: HashMap<&str, usize> = HashMap::new();
    for file in &files {
        let Some((folder, (kind, holds))) = dump_of(&file.path, &dumps, &servers) else {
            out.push(file.clone());
            continue;
        };
        // the newest file comes first: its date is the one of the dump
        let at = *at.entry(folder).or_insert_with(|| {
            let of = BackupFile::new(folder, file.time, 0, file.device);
            out.push(BackupFile { what: What::Dump, kind: Some(kind), holds, folder: true, ..of });
            out.len() - 1
        });
        out[at].size += file.size;
    }
    out
}

// ---------------------------------------------------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------------------------------------------------

/// A date at the start of `s` with the time behind it: its length, and the day since 1970. `20261224`, `2026-12-24_0310`,
/// `2026/12/24`, `24-12-2026`, `12-24-2026`, or seconds since 1970. `05-12-2026` can be two days: the later one.
fn date_at(s: &str) -> Option<(usize, i64)> {
    let b = s.as_bytes();
    let digits = b.iter().take_while(|c| c.is_ascii_digit()).count();
    let num = |from: usize, len: usize| s.get(from..from + len).filter(|t| t.bytes().all(|c| c.is_ascii_digit()))?.parse::<i64>().ok();
    let day = |year: (usize, usize), month: usize, day: usize| {
        let (y, m, d) = (num(year.0, year.1)?, num(month, 2)?, num(day, 2)?);
        (2000..2100).contains(&y).then(|| sys::parse_date_days(&format!("{}-{}-{}", y, m, d)))?
    };
    let sep = |i: usize, j: usize| b.get(i).is_some_and(|c| b"-_./".contains(c)) && b.get(i) == b.get(j);
    let (len, day) = match digits {
        8 | 12 | 14 => (8, day((0, 4), 4, 6)?),
        4 if sep(4, 7) => (10, day((0, 4), 5, 8)?),
        2 if sep(2, 5) => (10, day((6, 4), 3, 0).max(day((6, 4), 0, 3))?),
        // (`1798081200_2026_12_24`: no time follows)
        10 if b[0] == b'1' || b[0] == b'2' => return Some((10, num(0, 10)?.div_euclid(DAY))),
        13 if b[0] == b'1' => return Some((13, num(0, 10)?.div_euclid(DAY))),
        _ => return None,
    };
    Some((len + time_len(&s[len..]), day))
}

/// Length of what belongs together at the start of `s`: digits, letters, or one other character.
fn word_len(s: &str) -> usize {
    let Some(c) = s.chars().next() else {
        return 0;
    };
    let same = |x: char| if c.is_ascii_digit() { x.is_ascii_digit() } else { c.is_ascii_alphabetic() && x.is_ascii_alphabetic() };
    s.find(|x: char| !same(x)).unwrap_or(s.len()).max(c.len_utf8())
}

/// The days that a path names, and where each of them ends in it.
fn named_days(path: &str) -> Vec<(usize, i64)> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < path.len() {
        let rest = &path[at..];
        match date_at(rest) {
            Some((len, day)) => {
                at += len;
                out.push((at, day));
            }
            None => at += word_len(rest),
        }
    }
    out
}

/// Length of a time behind a date: `_0310`, `T031000Z`, `-03-10-00`, `_03h10m`, `031000`.
fn time_len(s: &str) -> usize {
    let b = s.as_bytes();
    let two = |i: usize, max: u8| match (b.get(i), b.get(i + 1)) {
        (Some(x), Some(y)) if x.is_ascii_digit() && y.is_ascii_digit() => (x - b'0') * 10 + (y - b'0') <= max,
        _ => false,
    };
    let skip = |i: usize, chars: &[u8]| i + usize::from(b.get(i).is_some_and(|c| chars.contains(c)));
    let hour = skip(0, b"-_T.: ");
    let minute = skip(hour + 2, b"-_.:h");
    if !two(hour, 23) || !two(minute, 59) {
        return 0;
    }
    let second = skip(minute + 2, b"-_.:m");
    let end = if two(second, 59) { skip(second + 2, b"sZ") } else { skip(minute + 2, b"mZ") };
    // `-1024123` is a number, not a time
    if b.get(end).is_some_and(|c| c.is_ascii_digit()) { 0 } else { end }
}

/// The name of a file without the parts that change from run to run: `/b/db1-2026-12-24_0310.sql.gz` →
/// `/b/db1-#.sql.gz`. Only dates, weekdays and the number of a rotated file (`db.sql.gz.3`) change: any other number may
/// be the name of another database, whose size says nothing about this one.
pub fn series(path: &str) -> String {
    const WEEKDAYS: &[&str] =
        &["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday", "mon", "tue", "wed", "thu", "fri", "sat", "sun"];
    let mut out = String::new();
    let mut rest = path;
    while let Some(c) = rest.chars().next() {
        let len = word_len(rest);
        if let Some((date, _)) = date_at(rest) {
            out.push('#');
            rest = &rest[date..];
            continue;
        }
        let (word, after) = rest.split_at(len);
        let rotated = c.is_ascii_digit() && len <= 2 && out.ends_with('.') && matches!(after, "" | ".gz" | ".zst" | ".xz" | ".bz2");
        out.push_str(if rotated || WEEKDAYS.iter().any(|n| word.eq_ignore_ascii_case(n)) { "#" } else { word });
        rest = after;
    }
    out.trim_end_matches(".#").replace(".#.", ".")
}

const PACKED: &[&str] = &[".gz", ".zst", ".xz", ".bz2", ".lz4"];
const ENCRYPTED: &[&str] = &[".gpg", ".enc", ".age"];
/// One dump of a database.
const DUMPS: &[&str] = &[".sql", ".dump", ".dmp", ".pgdump", ".psql", ".rdb", ".bson", ".archive", ".bak", ".backup"];
/// An archive with files of any kind.
const ARCHIVES: &[&str] = &[".tar", ".tgz", ".tbz", ".tbz2", ".txz", ".tzst", ".zip", ".7z"];

/// `shop.sql.gz.gpg` → `shop.sql`
fn unpacked(name: &str) -> &str {
    let mut name = name;
    while let Some(shorter) = PACKED.iter().chain(ENCRYPTED).find_map(|e| name.strip_suffix(e)) {
        name = shorter;
    }
    name
}

/// `shop-db_1.sql` → `shop`, `db`, `sql`
fn words_in(name: &str) -> impl Iterator<Item = &str> {
    name.split(|c: char| !c.is_ascii_alphabetic()).filter(|w| !w.is_empty())
}

/// A log, a lock or a checksum next to a backup is not the backup.
fn is_note(path: &str) -> bool {
    const NOTES: &[&str] = &[".lock", ".pid", ".md5", ".sha1", ".sha256", ".sha512", ".md5sum", ".sha256sum", ".log"];
    let name = base(path).to_ascii_lowercase();
    let series = series(&name);
    // `x.log.1`, `x.log.gz`, `x.log-20261224`
    let log = unpacked(&series).trim_end_matches(['#', '.', '-', '_']).ends_with(".log");
    // the first file of mongodump, with nothing but its version
    name.starts_with('.') || log || name.starts_with("prelude.json") || NOTES.iter().any(|e| name.ends_with(e))
}

/// `shop.sql.gz.in_progress` → `shop.sql.gz`. `None`: the name does not say that it is unfinished.
fn finished(path: &str) -> Option<&str> {
    const HALF: &[&str] =
        &[".tmp", ".temp", ".part", ".partial", ".in_progress", ".inprogress", ".in-progress", ".incomplete", ".unfinished"];
    let half = HALF.iter().find(|e| path.len() > e.len() && path.as_bytes()[path.len() - e.len()..].eq_ignore_ascii_case(e.as_bytes()))?;
    Some(&path[..path.len() - half.len()])
}

/// `000000010000000000000001`, and the names in the store of restic.
fn is_hash(word: &str) -> bool {
    word.len() >= 24 && word.bytes().all(|c| c.is_ascii_hexdigit())
}

/// `name`: of its series, in small letters.
fn what_is(name: &str) -> What {
    const LISTS: &[&str] = &["globals", "roles", "grants", "privileges", "tablespaces", "structure", "ddl"];
    let inner = unpacked(name);
    let ends = |list: &[&str]| list.iter().any(|e| inner.ends_with(e));
    let has = |word: &dyn Fn(&str) -> bool| words_in(inner).any(word);
    let piece = |w: &str| {
        ["inc", "wal", "vol", "part", "diff", "difftar", "differential"].contains(&w)
            || w.starts_with("incr")
            || w.contains("binlog")
            || w.contains("oplog")
    };
    let extension =
        inner.rsplit_once('.').is_some_and(|(_, e)| e.starts_with(|c: char| c.is_ascii_alphabetic()) && !e.contains(['#', '-', '_']));
    if has(&piece) {
        What::Piece
    } else if ends(DUMPS) {
        if has(&|w| LISTS.contains(&w) || w.contains("schema")) { What::List } else { What::Dump }
    } else if inner == "base.tar" {
        // pg_basebackup -Ft: all of the server
        What::Dump
    } else if ends(ARCHIVES) {
        What::Archive
    } else if inner.split(|c: char| !c.is_ascii_alphanumeric()).any(is_hash) {
        What::Piece
    } else if inner.len() < name.len() && (!extension || inner.contains('#')) {
        What::Packed
    } else {
        What::Other
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The newest ones
// ---------------------------------------------------------------------------------------------------------------------

/// Files older than `of` with the same name pattern, newest first.
pub fn before<'a>(files: &'a [BackupFile], of: &BackupFile) -> Vec<&'a BackupFile> {
    files.iter().filter(|f| f.time < of.time && f.series == of.series).collect()
}

/// Much smaller than the ones before it: a dump that broke off, or one of an empty database. Gives back what they had.
fn suddenly_small(file: &BackupFile, before: &[&BackupFile]) -> Option<u64> {
    let mut sizes: Vec<u64> = before.iter().map(|f| f.size).collect();
    sizes.sort_unstable();
    let (median, largest) = (*sizes.get(sizes.len() / 2)?, *sizes.last()?);
    // the second rule still holds when the small ones have become the majority
    let small = (sizes.len() >= 3 && file.size < median / 4) || (file.size < 4_096 && largest > 40_960);
    (file.is_whole() && small).then_some(largest)
}

/// All files with one name pattern, newest first. None of them is dated in the future.
type Series<'a> = Vec<&'a BackupFile>;

impl Watched {
    fn limit(&self) -> i64 {
        sys::parse_timespan(&self.max_age).unwrap_or(26 * 3_600) as i64
    }

    pub fn is_late(&self, file: &BackupFile, now: i64) -> bool {
        now - file.time > self.limit()
    }

    /// The part of a file's path that can say whose backup it is: what is below the watched folder, and the name of that
    /// folder. `/home/shop/backup` holds no backup of `shop`.
    pub fn telling<'a>(&self, path: &'a str) -> &'a str {
        let fixed = self.path.split(['*', '?', '[']).next().unwrap_or("");
        let start = fixed.rfind('/').map_or(0, |at| at + 1);
        if path.starts_with(&fixed[..start]) { &path[start..] } else { path }
    }

    /// The path of a file as findings show it, without the watched folder.
    pub fn shown(&self, file: &BackupFile) -> String {
        let below = file.path.strip_prefix(&self.path).and_then(|rest| rest.strip_prefix('/')).filter(|rest| !rest.is_empty());
        printable(below.unwrap_or_else(|| self.telling(&file.path)), 100)
    }

    /// A copy made without the old dates (`cp -r`, `scp -r`, `rsync` without `-t`) looks new every time. When the day in its
    /// name is much older, that one counts. A folder can have the date of a week, or of the first of several increments.
    fn count_from_its_name(&self, file: &mut BackupFile) {
        if matches!(file.what, What::Other | What::Store(_)) {
            return;
        }
        // 2015-01-01: a number that would be an older day is rather that of a customer
        const FIRST: i64 = 16_436;
        let below = file.path.strip_prefix(&self.path).unwrap_or_else(|| self.telling(&file.path)).to_ascii_lowercase();
        // digits in the middle of such a name are no date
        if below.split(|c: char| !c.is_ascii_alphanumeric()).any(is_hash) {
            return;
        }
        let days = named_days(&below);
        let own = below.rfind('/').map_or(0, |at| at + 1);
        let latest = |from: usize| days.iter().filter(|(end, day)| *end > from && *day >= FIRST).map(|(_, day)| *day).max();
        let increments = words_in(&below).any(|w| w.starts_with("inc") || w.starts_with("diff") || w.starts_with("wal"));
        let (day, leeway) = match (latest(own), latest(0)) {
            (Some(day), _) => (day, 2),
            (None, Some(day)) if !increments => (day, 8),
            _ => return,
        };
        let end = (day + 1) * DAY;
        if file.time - end > leeway * DAY {
            (file.time, file.renewed) = (end, true);
        }
    }

    /// Right in the watched folder. Further down can be copies of all kinds of files.
    fn is_direct(&self, file: &BackupFile) -> bool {
        let depth = |path: &str| path.matches('/').count();
        depth(&file.path) <= depth(&self.path) + 1
    }

    /// A job that makes backups put it there: it lies right in the watched folder, or its path has a date.
    fn is_placed(&self, file: &BackupFile) -> bool {
        file.series.contains('#') || self.is_direct(file)
    }

    /// Does this file count for itself, also when another one is newer?
    fn is_judged(&self, file: &BackupFile) -> bool {
        match file.what {
            What::Dump | What::Archive | What::List => true,
            // each table is such a file in the store of pgBackRest
            What::Packed => base(&file.series).contains('#') || self.is_direct(file),
            What::Piece | What::Store(_) | What::Other => false,
        }
    }

    /// The newest of these files, unless it is being written right now, or is an empty marker (`SUCCESS`) next to the
    /// backups. One with a date in the future says nothing.
    pub fn newest_of<'a>(&'a self, files: impl Iterator<Item = &'a BackupFile>, now: i64) -> Option<&'a BackupFile> {
        let files: Vec<&BackupFile> = files.filter(|f| f.time <= now + CLOCK_SECS).collect();
        let marker = |f: &BackupFile| f.size == 0 && !self.is_judged(f) && files.iter().any(|x| x.size > 0);
        let mut real = files.iter().copied().filter(|f| !marker(f));
        let newest = real.next()?;
        let writing = now - newest.time < WRITING_SECS && newest.wrong(&before(&self.files, newest)).is_some();
        Some(if writing { real.next().unwrap_or(newest) } else { newest })
    }

    /// The newest dump or archive, whatever its age.
    fn newest_whole(&self, now: i64) -> Option<&BackupFile> {
        self.newest_of(self.files.iter().filter(|f| f.is_whole() && self.is_judged(f) && self.is_placed(f)), now)
    }

    /// The file that says how old the backups there are: a dump or an archive when there is a young one, and otherwise the
    /// newest file of another kind, like an increment. Next to old dumps, a young list of accounts is no backup. The store of
    /// borg says less than anything else.
    pub fn newest(&self, now: i64) -> Option<&BackupFile> {
        let whole = self.newest_whole(now);
        if let Some(whole) = whole.filter(|whole| !self.is_late(whole, now)) {
            return Some(whole);
        }
        let files = || self.files.iter().filter(|f| whole.is_none() || f.what != What::List);
        let known = self.newest_of(files().filter(|f| !f.is_opaque()), now);
        known.filter(|file| !self.is_late(file, now)).or_else(|| self.newest_of(files(), now))
    }

    /// Does the review of this path already say that this file is not right?
    pub fn tells(&self, file: &BackupFile, now: i64) -> bool {
        self.newest(now).is_some_and(|newest| {
            self.is_late(newest, now) || self.bad(&self.by_series(now), newest, now).iter().any(|(f, _)| f.path == file.path)
        })
    }

    /// For which databases it was made, as far as its first lines say that, or the ones of another run.
    pub fn holds(&self, file: &BackupFile) -> Holds {
        let known = |f: &&BackupFile| f.holds != Holds::Unknown;
        let like = || self.files.iter().filter(known).find(|f| f.is_like(file));
        Some(file).filter(known).or_else(like).map_or(Holds::Unknown, |f| f.holds)
    }

    /// Young enough, not empty, not suddenly small.
    pub fn is_good(&self, file: &BackupFile, now: i64) -> bool {
        !self.is_late(file, now) && !file.is_tiny() && file.wrong(&before(&self.files, file)).is_none()
    }

    /// The files by their name patterns, the ones with the newest file first.
    fn by_series(&self, now: i64) -> Vec<Series<'_>> {
        let mut at: HashMap<&str, usize> = HashMap::new();
        let mut list: Vec<Series> = Vec::new();
        for file in self.files.iter().filter(|f| f.time <= now + CLOCK_SECS) {
            let at = *at.entry(&file.series).or_insert_with(|| {
                list.push(Vec::new());
                list.len() - 1
            });
            list[at].push(file);
        }
        list
    }

    /// Is the next file of this series still to come? A weekly copy is not late after a day: the usual time between its
    /// files counts.
    fn goes_on(&self, files: &Series, now: i64) -> bool {
        let gap = files.last().map_or(0, |oldest| (files[0].time - oldest.time) / (files.len() as i64 - 1).max(1));
        now - files[0].time <= self.limit().max(2 * gap + DAY)
    }

    /// The newest file of each series that goes on, where it is not right, the worst first. `newest`: this one counts
    /// whatever its name is.
    fn bad<'a>(&self, all: &[Series<'a>], newest: &BackupFile, now: i64) -> Vec<(&'a BackupFile, Bad)> {
        let of_series = |files: &Series<'a>| {
            let writing = now - files[0].time < WRITING_SECS && files[0].wrong(&files[1..]).is_some();
            let (file, before) = files.get(usize::from(writing)..)?.split_first()?;
            let counts = match self.is_judged(file) {
                true => file.path == newest.path || self.goes_on(files, now),
                false => file.path == newest.path && file.size == 0,
            };
            let tiny = || (file.is_tiny() && self.is_placed(file)).then_some(Bad::Tiny);
            Some((*file, file.wrong(before).or_else(tiny).filter(|_| counts)?))
        };
        let mut bad: Vec<(&BackupFile, Bad)> = all.iter().filter_map(of_series).collect();
        bad.sort_by_key(|(_, bad)| std::cmp::Reverse(*bad));
        bad
    }

    /// The last file of each series that stopped, next to one that goes on: one of several databases whose dump fails.
    fn stopped<'a>(&self, all: &[Series<'a>], now: i64) -> Vec<&'a BackupFile> {
        let ended = |files: &&Series<'a>| {
            files.len() >= 3 && self.is_judged(files[0]) && !self.goes_on(files, now) && now - files[0].time < GIVEN_UP_DAYS * DAY
        };
        all.iter().filter(ended).map(|files| files[0]).collect()
    }

    /// Files that a job began and never finished, and nothing came after them.
    fn left_over(&self, all: &[Series], now: i64) -> Vec<&BackupFile> {
        let finished: HashMap<&str, i64> = all.iter().map(|files| (files[0].series.as_str(), files[0].time)).collect();
        let later = |x: &BackupFile| finished.get(x.series.as_str()).is_some_and(|time| *time >= x.time);
        let counts = |x: &&BackupFile| self.is_judged(x) && now - x.time > LEFT_OVER_SECS && !self.is_late(x, now) && !later(x);
        self.unfinished.iter().filter(counts).collect()
    }

    /// Does one of these dumps fail? It is empty, much smaller than before, never finished, or did not come any more.
    pub fn fails(&self, fits: &dyn Fn(&BackupFile) -> bool, now: i64) -> bool {
        let Some(newest) = self.newest(now) else {
            return false;
        };
        let all = self.by_series(now);
        let bad = self.bad(&all, newest, now).into_iter().map(|(f, _)| f);
        bad.chain(self.stopped(&all, now)).chain(self.left_over(&all, now)).any(|f| f.is_dump() && fits(f))
    }
}

/// The newest files that are not right, as one finding.
fn review_bad(w: &Watched, bad: &[(&BackupFile, Bad)], newest: &BackupFile) -> Option<Finding> {
    let ((file, worst), others) = bad.split_first()?;
    let size = |f: &BackupFile| sys::format_size(f.size);
    // which one, when there are newer files
    let which = if file.path == newest.path {
        "the newest backup".to_string()
    } else {
        format!("the newest {}", printable(&base(&file.series).replace('#', "*"), 80))
    };
    let (key, what, why) = match worst {
        Bad::Empty => (
            "empty-backup",
            format!("is empty ({}, {})", w.shown(file), file.size_shown()),
            "the job ran, but the program that makes the dump failed: run it by hand and read the error",
        ),
        Bad::CutOff if file.folder => (
            "cut-off-backup",
            format!("is incomplete ({}, {})", w.shown(file), size(file)),
            "its list (toc.dat) names files that are missing, or one of them ends too early: pg_dump broke off, or the copy to \
             this place did. Run the job by hand and read the error",
        ),
        Bad::CutOff => (
            "cut-off-backup",
            format!("ends in the middle of the dump ({}, {})", w.shown(file), size(file)),
            "its closing line is missing: the program that makes the dump broke off, and a pipe (… | gzip) hides that. Run the \
             job by hand and read the error",
        ),
        Bad::Damaged => (
            "damaged-backup",
            format!("can't be unpacked to its end ({}, {})", w.shown(file), size(file)),
            "the disk was full, or the copy to this place broke off: look at the free space, and run the job by hand",
        ),
        Bad::Small(usual) => (
            "small-backup",
            format!("is only {} ({}), earlier ones had up to {}", size(file), w.shown(file), sys::format_size(*usual)),
            "the dump probably broke off: run the job by hand and read the error",
        ),
        Bad::Tiny => (
            "tiny-backup",
            format!("holds nearly nothing ({}, {})", w.shown(file), size(file)),
            "that is an error text instead of a dump, or a database without tables: look into the file",
        ),
    };
    let mut details = vec![color::gray(why)];
    if !others.is_empty() {
        let shown = others.iter().take(3).map(|(f, bad)| match bad {
            Bad::Small(usual) => format!("{} ({}, before up to {})", w.shown(f), size(f), sys::format_size(*usual)),
            _ => format!("{} ({})", w.shown(f), size(f)),
        });
        let more = if others.len() > 3 { format!(" and {} more", others.len() - 3) } else { String::new() };
        details.insert(0, color::gray(&format!("not right either: {}{}", shown.collect::<Vec<_>>().join(", "), more)));
    }
    let text = format!("{}: {} {}", w.path, which, what);
    let key = format!("{}:{}", key, w.path);
    let finding = if *worst == Bad::Tiny { sys::warn(key, text) } else { sys::fail(key, text) };
    // accepted for these files, and not for the next one that breaks
    let mut series: Vec<&str> = bad.iter().map(|(f, _)| f.series.as_str()).collect();
    series.sort_unstable();
    Some(finding.about(&series.join("\n")).with_details(details))
}

/// What the time of the stores of borg and kopia does not say, and stores that nothing writes to any more, next to others.
fn review_stores(w: &Watched, now: i64) -> Vec<Finding> {
    let shown = |list: &[&BackupFile]| {
        let more = if list.len() > 3 { format!(" and {} more", list.len() - 3) } else { String::new() };
        format!("{}{}", list.iter().take(3).map(|x| w.shown(x)).collect::<Vec<_>>().join(", "), more)
    };
    let stores = |fits: &dyn Fn(&BackupFile) -> bool| {
        let list = w.files.iter().filter(|f| matches!(f.what, What::Store(_)) && f.time <= now + CLOCK_SECS && fits(f));
        list.collect::<Vec<_>>()
    };
    let mut f = Vec::new();
    for (program, name) in [(Program::Borg, "borg"), (Program::Kopia, "kopia")] {
        let list = stores(&|f| f.what == What::Store(program) && !w.is_late(f, now));
        let Some(newest) = list.first() else {
            continue;
        };
        let ask = match program {
            Program::Borg => format!("borg list --last 1 {}", shell_word(&newest.path)),
            _ => "kopia snapshot list --all".to_string(),
        };
        let which = match list.len() {
            1 => format!("a store of {}, last written {} ago", name, span(now - newest.time)),
            n => format!("{} stores of {} ({}), last written {} ago", n, name, shown(&list), span(now - newest.time)),
        };
        f.push(sys::info(format!("{}: {}. Only {} knows whether that was a backup: {}", w.path, which, name, ask)));
    }
    let quiet = stores(&|f| w.is_late(f, now) && now - f.time < GIVEN_UP_DAYS * DAY);
    if !quiet.is_empty() && w.newest(now).is_some_and(|newest| !w.is_late(newest, now)) {
        f.push(sys::info(format!("{}: nothing writes to some stores there any more, while others go on: {}", w.path, shown(&quiet))));
    }
    f
}

/// The files in one watched path.
pub fn review(w: &Watched, now: i64, root: bool) -> Vec<Finding> {
    let mut f = review_files(w, now, root);
    f.extend(review_stores(w, now));
    f
}

fn review_files(w: &Watched, now: i64, root: bool) -> Vec<Finding> {
    let forget = color::gray(&format!("no longer right? sq linux backup update --remove {}", shell_word(&w.path)));
    let day = |f: &BackupFile| sys::format_date(f.time.div_euclid(DAY));
    let old = |f: &BackupFile| span(now - f.time);
    let all = w.by_series(now);
    // (what was never finished, or stopped, can have gone on among the files that it has not seen)
    let left: Vec<&BackupFile> = if w.incomplete { Vec::new() } else { w.left_over(&all, now) };
    let left_over = |x: &BackupFile| format!("{} ({}, {} old)", w.shown(x), sys::format_size(x.size), old(x));
    let Some(file) = w.newest(now) else {
        let too_many = "sq could not look through it in time (too many files, or a disk that does not answer): watch a smaller \
                        folder or a pattern";
        let mut details = vec![forget];
        details.extend(left.first().map(|x| color::gray(&format!("there is one that was never finished: {}", left_over(x)))));
        return vec![match w.files.first() {
            _ if w.incomplete => sys::unchecked(format!("{}: {}", w.path, too_many)),
            Some(ahead) => sys::unchecked(format!(
                "{}: the files there are dated in the future ({}: {}), so sq can't tell how old they are",
                w.path,
                w.shown(ahead),
                day(ahead)
            )),
            None if !root => sys::unchecked(format!("{}: nothing to see there without root", w.path)),
            None if w.no_snapshot => {
                sys::fail(format!("missing-backup:{}", w.path), format!("{}: the store of restic there has no snapshot", w.path))
                    .with_details(details)
            }
            None => sys::fail(format!("missing-backup:{}", w.path), format!("{}: there is no backup file (is the disk mounted?)", w.path))
                .with_details(details),
        }];
    };
    let what = match file.what {
        What::Store(Program::Restic) => "the newest snapshot of restic",
        What::Store(_) => "the last change in the store",
        _ => "the newest backup",
    };
    let bad = w.bad(&all, file, now);
    if w.incomplete && (w.is_late(file, now) || !bad.is_empty()) {
        return vec![sys::unchecked(format!(
            "{}: too many files to look through in time, the newest one seen is {} old",
            w.path,
            old(file)
        ))];
    }
    if w.is_late(file, now) {
        let mut details = vec![color::gray("the job that writes it does not run, or it fails: look at its log"), forget];
        if let Some(ahead) = w.files.first().filter(|f| f.time > now + CLOCK_SECS) {
            details.insert(0, color::gray(&format!("{} is dated in the future ({}): it does not count", w.shown(ahead), day(ahead))));
        }
        if let Some(list) = w.newest_of(w.files.iter().filter(|f| f.what == What::List), now).filter(|f| !w.is_late(f, now)) {
            details.insert(0, color::gray(&format!("{} is {} old, but it is only a list of accounts or tables", w.shown(list), old(list))));
        }
        details.extend(left.first().map(|x| color::gray(&format!("there is one that was never finished: {}", left_over(x)))));
        let key = format!("stale-backup:{}", w.path);
        if !file.renewed {
            let text = format!("{}: {} is {} old ({}, limit {})", w.path, what, old(file), w.shown(file), w.max_age);
            return vec![sys::fail(key, text).with_details(details)];
        }
        let copied = "the file was written later: a copy made without the old dates (cp -r, scp -r, rsync without -t) looks new every \
                      time. With cp -a, scp -p or rsync -a it keeps its date";
        details.insert(0, color::gray(copied));
        let text = format!("{}: {} is {} old by the date in its name ({}, limit {})", w.path, what, old(file), w.shown(file), w.max_age);
        return vec![sys::warn(key, text).with_details(details)];
    }
    let stopped = if w.incomplete { Vec::new() } else { w.stopped(&all, now) };
    let last = |list: &[&BackupFile]| {
        let more = if list.len() > 3 { format!(" and {} more", list.len() - 3) } else { String::new() };
        format!("{}{}", list.iter().take(3).map(|x| format!("{} ({})", w.shown(x), day(x))).collect::<Vec<_>>().join(", "), more)
    };
    // what is young there is no dump and no archive, and the ones there were are old
    let whole = w.newest_whole(now).filter(|_| !file.is_whole());
    let no_whole = whole.is_some() && stopped.iter().any(|f| f.is_whole());
    let mut f = Vec::new();
    if let Some(finding) = review_bad(w, &bad, file) {
        f.push(finding);
    } else if now - file.time < WRITING_SECS && file.wrong(&before(&w.files, file)).is_some() {
        f.push(sys::info(format!("{}: the first backup there is being written right now ({})", w.path, w.shown(file))));
    } else if no_whole {
        let text = format!("{}: the backups there stopped, and only other files go on ({}, {} old)", w.path, w.shown(file), old(file));
        let mut series: Vec<&str> = stopped.iter().map(|f| f.series.as_str()).collect();
        series.sort_unstable();
        f.push(sys::warn(format!("stopped-backup:{}", w.path), text).about(&series.join("\n")).with_details(vec![
            color::gray(&format!("their last files: {}", last(&stopped))),
            color::gray("an increment or a log of changes is no use without a whole backup: look at the log of the job that makes it"),
        ]));
    } else if let Some(whole) = whole.filter(|_| file.what == What::Other) {
        f.push(sys::info(format!(
            "{}: the newest file is {} old ({}), but the newest dump or archive there is {} old ({})",
            w.path,
            old(file),
            w.shown(file),
            old(whole),
            w.shown(whole)
        )));
    } else if file.what == What::Store(Program::Restic) {
        f.push(sys::ok(format!("{}: {} is {} old ({})", w.path, what, old(file), w.shown(file))));
    } else if !file.is_opaque() {
        // (nothing is said when sq could not look: a ✓ for the age must not look like one for what is in the file)
        let all_there = match file.end {
            End::Whole => " and complete",
            End::Unpacks => " and unpacks without an error",
            _ => "",
        };
        let size = sys::format_size(file.size);
        f.push(sys::ok(format!("{}: the newest backup is {} old, {}{} ({})", w.path, old(file), size, all_there, w.shown(file))));
    }
    if let Some(first) = left.first() {
        let more = if left.len() > 1 { format!(" and {} more", left.len() - 1) } else { String::new() };
        let mut series: Vec<&str> = left.iter().map(|x| x.series.as_str()).collect();
        series.sort_unstable();
        f.push(
            sys::warn(format!("unfinished-backup:{}", w.path), format!("{}: never finished: {}{}", w.path, left_over(first), more))
                .about(&series.join("\n"))
                .with_details(vec![color::gray(
                    "the program that makes the dump failed, or the job was stopped: run it by hand and read the error",
                )]),
        );
    }
    if !stopped.is_empty() && !no_whole {
        f.push(sys::info(format!("{}: some backups there stopped while others go on. Their last files: {}", w.path, last(&stopped))));
    }
    f
}

#[cfg(test)]
pub mod tests {
    use super::super::super::finding::{Level, plain};
    use super::super::tests::{H, NOW};
    use super::*;

    pub fn file(path: &str, hours: i64, size: u64) -> BackupFile {
        BackupFile::new(path, NOW - hours * H, size, 1)
    }

    pub fn watched(mut files: Vec<BackupFile>) -> Watched {
        files.sort_by_key(|f| -f.time);
        Watched { path: "/srv/backup".into(), max_age: "26h".into(), files, ..Watched::default() }
    }

    fn day(ago: i64) -> String {
        sys::format_date((NOW - ago * DAY) / DAY)
    }

    /// One file a day, from `newest` days ago back to `oldest`: `#` in `pattern` is the date.
    pub fn each_day(pattern: &str, days: std::ops::Range<i64>, size: u64) -> Vec<BackupFile> {
        days.map(|d| file(&pattern.replace('#', &day(d)), 9 + d * 24, size)).collect()
    }

    /// `days` daily dumps, the newest first.
    pub fn daily(name: &str, days: i64, size: u64) -> Vec<BackupFile> {
        each_day(&format!("/srv/backup/{}-#.sql.gz", name), 0..days, size)
    }

    /// What their first lines say.
    pub fn holding(holds: Holds, files: Vec<BackupFile>) -> Vec<BackupFile> {
        files.into_iter().map(|f| BackupFile { holds, ..f }).collect()
    }

    /// The finding ids of a review without the mark of the files, and the text of the ones that have none.
    fn told(w: &Watched) -> Vec<String> {
        let id = |f: &Finding| match f.key.split('@').next() {
            Some("") | None => f.level.name().to_string(),
            Some(key) => key.to_string(),
        };
        review(w, NOW, true).iter().map(id).collect()
    }

    fn verdict(files: Vec<BackupFile>) -> String {
        told(&watched(files)).remove(0)
    }

    fn texts(w: &Watched) -> Vec<String> {
        review(w, NOW, true).iter().map(|f| plain(&f.message)).collect()
    }

    #[test]
    fn test_watched_files() {
        assert_eq!(verdict(daily("shop", 7, 5_000_000)), "ok");
        assert_eq!(verdict(vec![file("/srv/backup/shop.sql.gz", 30, 500)]), "stale-backup:/srv/backup");
        assert_eq!(verdict(vec![]), "missing-backup:/srv/backup");
        assert_eq!(verdict(vec![file("/srv/backup/shop.sql.gz", 3, 0)]), "empty-backup:/srv/backup");
        // suddenly tiny
        let mut files = daily("shop", 7, 5_000_000);
        files[0].size = 1_000_000;
        assert_eq!(verdict(files.clone()), "small-backup:/srv/backup");
        files[0].size = 2_000_000;
        assert_eq!(verdict(files.clone()), "ok");
        // one that is written right now says nothing yet: the one before it counts
        files.iter_mut().for_each(|f| f.time += 9 * H - 60);
        files[0].size = 20;
        assert_eq!(verdict(files.clone()), "ok");
        files[0].time = NOW - 1_200;
        assert_eq!(verdict(files.clone()), "empty-backup:/srv/backup");
        files[0].size = 90_000;
        assert_eq!(verdict(files), "small-backup:/srv/backup");
        // the first one of all
        let first = watched(vec![BackupFile { time: NOW - 60, ..file("/srv/backup/shop.sql.gz", 0, 20) }]);
        assert_eq!(texts(&first), ["/srv/backup: the first backup there is being written right now (shop.sql.gz)"]);
        // an empty marker next to the dumps, and an increment, are no failed dump
        let mut files = daily("shop", 7, 5_000_000);
        files.push(file("/srv/backup/SUCCESS", 8, 0));
        assert_eq!(verdict(files), "ok");
        let sizes = [10, 900_000, 800_000, 900_000, 700_000];
        let inc = sizes
            .iter()
            .enumerate()
            .map(|(i, size)| file(&format!("/srv/backup/shop-inc-2026-12-{}.tar.gz", 24 - i), i as i64 * 24, *size))
            .collect();
        assert_eq!(verdict(inc), "ok");
        // unfinished searches prove nothing: a newer one can be among the files it has not seen
        let cut_short = |files: Vec<BackupFile>| Watched { incomplete: true, ..watched(files) };
        let empty = file("/srv/backup/shop.sql.gz", 9, 0);
        for w in [cut_short(vec![file("/srv/backup/x.sql", 90, 5)]), cut_short(vec![empty]), cut_short(vec![])] {
            let f = review(&w, NOW, true);
            assert!(f.len() == 1 && f[0].unchecked && f[0].message.contains(" in time"), "{:?}", f);
        }
        let stopped = [daily("shop", 5, 900_000), daily("blog", 9, 900_000).split_off(4)].concat();
        assert_eq!((told(&watched(stopped.clone())), told(&cut_short(stopped))), (vec!["ok".into(), "info".into()], vec!["ok".into()]));
        assert!(review(&watched(vec![]), NOW, false)[0].unchecked);
    }

    /// A dump that broke off, read as it is on the disk, by the `sh` of this system.
    #[test]
    #[cfg(target_os = "linux")]
    fn test_the_end_of_a_dump() {
        use std::process::{Command, Stdio};
        fn words(out: &str, path: &str) -> String {
            let words = out.lines().filter_map(|l| l.strip_suffix(path)?.strip_suffix('\t'));
            words.collect::<Vec<_>>().join(" ")
        }
        let dir = std::env::temp_dir().join(format!("sq-backup-ends-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let rows = "INSERT INTO `t` VALUES (1,'a');\n".repeat(400);
        let pg = |name: &str, end: &str| format!("--\n-- PostgreSQL {name}\n--\n\n\\restrict x1\n{rows}{end}");
        let my_of = |kind: &str, database: &str, end: &str| {
            let head =
                format!("-- {kind} dump 10.13  Distrib 8.0.40, for Linux (x86_64)\n--\n-- Host: localhost    Database: {database}\n");
            head + &rows + end
        };
        let my = |kind: &str, end: &str| my_of(kind, "", end);
        let my_done = "-- Dump completed on 2026-12-25  3:00:01\n";
        let done = "--\n-- PostgreSQL database dump complete\n--\n\n\\unrestrict x1\n\n";
        let all_done = "--\n-- PostgreSQL database cluster dump complete\n--\n\n";
        let texts = [
            ("pg.sql", pg("database dump", done), "whole one"),
            ("pg-cut.sql", pg("database dump", ""), "cut"),
            ("all.sql", pg("database cluster dump", &(pg("database dump", done).repeat(3) + all_done)), "whole all"),
            // pg_dumpall -g
            ("accounts.sql", pg("database cluster dump", all_done), "whole accounts"),
            // one of its databases was complete, and then it broke off
            ("all-cut.sql", pg("database cluster dump", &pg("database dump", done)), "cut"),
            // more than one in a file: the accounts and a database, and what somebody else writes behind a dump
            ("both.sql", pg("database cluster dump", all_done) + &pg("database dump", done), "whole one"),
            ("both-cut.sql", pg("database cluster dump", all_done) + &pg("database dump", ""), "cut"),
            ("more.sql", pg("database dump", done) + &rows, "whole one"),
            // `for db in a b; do mysqldump $db; done`: the last one is good, or the last one is not
            ("first-cut.sql", my_of("MySQL", "a", "") + &my_of("MySQL", "b", my_done), "cut"),
            ("last-cut.sql", my_of("MySQL", "a", my_done) + "-- MySQL dump 10.13  Distrib 8.0.40\n--\n", "cut"),
            ("mid-line.sql", my_of("MySQL", "a", "INSERT INTO `t` VAL") + &my_of("MySQL", "b", my_done), "cut"),
            ("two.sql", my_of("MySQL", "a", my_done) + &my_of("MySQL", "b", my_done), "whole all"),
            // docker exec -t
            ("terminal.sql", pg("database dump", done).replace('\n', "\r\n"), "whole one"),
            ("terminal-cut.sql", pg("database dump", "").replace('\n', "\r\n"), "cut"),
            ("my.sql", my("MySQL", my_done), "whole all"),
            ("my-shop.sql", my_of("MySQL", "shop", my_done), "whole one"),
            ("my-no-date.sql", my("MySQL", "-- Dump completed\n"), "whole all"),
            ("my-cut.sql", my("MySQL", ""), "cut"),
            ("maria-cut.sql", format!("/*M!999999\\- enable the sandbox mode */ \n{}", my("MariaDB", "")), "cut"),
            // --skip-comments leaves out both lines, and nobody knows what another program writes
            ("bare.sql", rows.clone(), ""),
            // pg_dump -Fc, and with a name that says what is not so
            ("custom.dump", "PGDMP binary".repeat(100), "one"),
            ("custom.sql.gz", "PGDMP binary".repeat(100), "one"),
            ("text.sql.gz", pg("database dump", done), "plain whole one"),
            ("text-cut.sql.gz", pg("database dump", ""), "plain cut"),
            ("salted.sql.gz", "Salted__".repeat(100), "plain"),
            // the server went down before the file was on the disk
            ("zeros.sql.gz", "\0".repeat(900), "damaged"),
            ("zeros.sql", "\0".repeat(900), ""),
        ];
        let mut paths: Vec<(String, &str)> = Vec::new();
        for (name, text, expected) in &texts {
            let path = dir.join(name);
            std::fs::write(&path, text).unwrap();
            paths.push((path.display().to_string(), expected));
        }
        let pack = |tool: &str, name: &str, text: &str, cut: bool| {
            let file = std::fs::File::create(dir.join(name)).unwrap();
            let mut words = tool.split(' ');
            let mut tool = Command::new(words.next().unwrap());
            let mut child = tool.args(words).arg("-c").stdin(Stdio::piped()).stdout(file).spawn().ok()?;
            std::io::Write::write_all(&mut child.stdin.take().unwrap(), text.as_bytes()).unwrap();
            assert!(child.wait().unwrap().success());
            let packed = std::fs::read(dir.join(name)).unwrap();
            std::fs::write(dir.join(name), &packed[..if cut { packed.len() - 20 } else { packed.len() }]).unwrap();
            Some(dir.join(name).display().to_string())
        };
        for (tool, ending) in [("gzip", "gz"), ("xz", "xz"), ("bzip2", "bz2"), ("zstd", "zst")] {
            for (name, text, cut, expected) in [
                ("whole.sql", pg("database dump", done), false, "whole one"),
                ("bare.sql", rows.clone(), false, "unpacks"),
                ("cut.sql", pg("database dump", ""), false, "cut"),
                ("first-cut.sql", my("MySQL", "") + &my("MySQL", my_done), false, "cut"),
                ("damaged.sql", pg("database dump", done), true, "damaged"),
                ("custom", "PGDMP binary".repeat(100), false, "unpacks one"),
                // an old dump that broke off is one of the files in it, and further down in a text
                ("files.tar", pg("database dump", ""), false, "unpacks"),
                ("files.tar", pg("database dump", ""), true, "damaged"),
                ("notes.sql", rows.clone() + &pg("database dump", ""), false, "unpacks"),
            ] {
                // (a tool that is not installed here says nothing)
                let name = format!("{}{name}.{ending}", if cut { "half-" } else { "" });
                paths.extend(pack(tool, &name, &text, cut).map(|path| (path, expected)));
            }
        }
        // one that takes more memory than usual to unpack is not damaged
        let long = pack("zstd -q --long=28", "long.sql.zst", &pg("database dump", done), false);
        paths.extend(long.map(|path| (path, "")));
        // its name does not say that it is packed
        paths.push((pack("gzip", "packed.sql", &pg("database dump", ""), false).unwrap(), "cut"));
        // something behind the end of a packed file is a warning
        let extra = pack("gzip", "extra.sql.gz", &pg("database dump", done), false).unwrap();
        std::fs::write(&extra, [std::fs::read(&extra).unwrap(), vec![1; 40]].concat()).unwrap();
        paths.push((extra, "whole one"));
        paths.push((dir.join("it's not there.sql.gz").display().to_string(), ""));
        // too large to read all of it: a hole takes no room on the disk
        let packed = |name: &str, text: &str| std::fs::read(pack("gzip", name, text, false).unwrap()).unwrap();
        for (name, first, last, expected) in [
            ("large.sql", pg("database dump", "").into_bytes(), done, "first"),
            ("large-cut.sql", pg("database dump", "").into_bytes(), "\n", "first cut"),
            ("large-all.sql", pg("database cluster dump", "").into_bytes(), all_done, "all whole"),
            ("large-my.sql", my("MySQL", "").into_bytes(), "\n-- Dump completed on 2026-12-25  3:00:01\n", "all"),
            // (what is behind the end of the packed part does not matter here)
            ("large.sql.gz", packed("large", &pg("database dump", done)), "\n", "first"),
            ("large-my.sql.gz", packed("large-my", &my_of("MariaDB", "shop", "")), "\n", "first"),
            ("large-all.sql.gz", packed("large-all", &my("MySQL", "")), "\n", "all"),
            ("large-custom.gz", packed("large-custom", "PGDMP binary"), "\n", "one"),
            ("large-bare.sql.gz", packed("large-bare", &rows), "\n", ""),
            ("large.tar.gz", packed("large-tar", &pg("database dump", done)), "\n", ""),
        ] {
            use std::io::{Seek, SeekFrom, Write};
            let mut file = std::fs::File::create(dir.join(name)).unwrap();
            file.write_all(&first).unwrap();
            file.seek(SeekFrom::Start(if expected.contains("cut") { 1_100 << 20 } else { 70 << 20 })).unwrap();
            file.write_all(last.as_bytes()).unwrap();
            paths.push((dir.join(name).display().to_string(), expected));
        }
        let read = |paths: &[String]| {
            let out = Command::new("/bin/sh").args(["-c", ENDS, "sh"]).args(paths).output().unwrap();
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let out = read(&paths.iter().map(|(path, _)| path.clone()).collect::<Vec<_>>());
        for (path, expected) in &paths {
            assert_eq!(&words(&out, path), expected, "{path}\n{out}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A folder of `pg_dump -Fd`: its list names a file for each table.
    #[test]
    #[cfg(target_os = "linux")]
    fn test_a_folder_of_pg_dump_that_broke_off() {
        use std::process::Command;
        let dir = std::env::temp_dir().join(format!("sq-backup-folders-{}", std::process::id()));
        // the end of a list of dependencies (-1), and the length of the name
        let toc = |names: &[&str]| {
            let named = |name: &&str| [&[1, 1, 0, 0, 0, 0, name.len() as u8, 0, 0, 0], name.as_bytes(), b"\0\x04\0\0\0"].concat();
            // a text in a function, and a table that is called like that
            let text = b"\0\x20\0\0\0select ' 77.dat 88.dat'\n\0\x06\0\0\099.dat\0".to_vec();
            [b"PGDMP\x01\x10\0".to_vec(), text.clone(), names.iter().flat_map(named).collect(), text].concat()
        };
        let packed = {
            let path = std::env::temp_dir().join(format!("sq-backup-table-{}", std::process::id()));
            std::fs::write(&path, "1\ta\n".repeat(900) + "\\.\n\n\n").unwrap();
            let out = Command::new("gzip").arg("-c").arg(&path).output().unwrap().stdout;
            std::fs::remove_file(&path).unwrap();
            out
        };
        let whole = |name: &str| match name {
            "toc.dat" => toc(&["3001.dat", "3002.dat", "123456.dat"]),
            "blobs_7.toc" => b"16 blob_16.dat\n17 blob_17.dat\n".to_vec(),
            "3001.dat" => b"1\ta\n\\.\n\n\n".to_vec(),
            "blob_16.dat" | "blob_17.dat" => b"any".to_vec(),
            _ => packed.clone(),
        };
        let tables = ["toc.dat", "3001.dat.gz", "3002.dat.gz", "123456.dat.gz"];
        let large = ["toc.dat", "3001.dat.gz", "3002.dat.gz", "123456.dat.gz", "blobs_7.toc", "blob_16.dat", "blob_17.dat"];
        let with_large = || ("toc.dat", toc(&["3001.dat", "3002.dat", "123456.dat", "blobs_7.toc"]));
        // the files, and what is in some of them instead
        type Case<'a> = (&'a str, Vec<&'a str>, Vec<(&'a str, Vec<u8>)>, &'a str);
        let cases: Vec<Case> = vec![
            ("whole", tables.to_vec(), vec![], "one whole"),
            ("plain", vec!["toc.dat", "3001.dat", "3002.dat.gz", "123456.dat.gz", "notes.txt"], vec![], "one whole"),
            ("only the list", vec!["toc.dat"], vec![], "one cut"),
            ("one missing", tables[..3].to_vec(), vec![], "one cut"),
            ("half a table", tables.to_vec(), vec![("3002.dat.gz", packed[..30].to_vec())], "one cut"),
            (
                "half a plain table",
                vec!["toc.dat", "3001.dat", "3002.dat.gz", "123456.dat.gz"],
                vec![("3001.dat", b"1\ta\n".to_vec())],
                "one cut",
            ),
            ("an empty table", tables.to_vec(), vec![("3001.dat.gz", vec![])], "one cut"),
            ("no table at all", vec!["toc.dat"], vec![("toc.dat", toc(&[]))], "one"),
            ("no list", tables.to_vec(), vec![("toc.dat", vec![])], "cut"),
            // the list of a book
            ("another program", vec!["toc.dat", "chapter1.txt"], vec![("toc.dat", b"1. Intro".to_vec())], ""),
            ("large objects", large.to_vec(), vec![with_large()], "one whole"),
            ("one of them missing", large[..6].to_vec(), vec![with_large()], "one cut"),
            // the one that it was at has no line yet
            ("at a large object", large.to_vec(), vec![with_large(), ("blobs_7.toc", b"16 blob_16.dat\n".to_vec())], "one cut"),
            ("in one second", large.to_vec(), vec![with_large(), ("blobs_7.toc", b"17 blob_17.dat\n".to_vec())], "one cut"),
        ];
        let mut paths = Vec::new();
        for (name, files, instead, _) in &cases {
            std::fs::create_dir_all(dir.join(name)).unwrap();
            paths.push(dir.join(name).display().to_string());
            for (n, file) in files.iter().enumerate() {
                let text = instead.iter().find(|(of, _)| of == file).map_or_else(|| whole(file), |(_, text)| text.clone());
                std::fs::write(dir.join(name).join(file), text).unwrap();
                let second = if *name == "in one second" { 0 } else { n as u64 };
                let at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(NOW as u64 + second);
                std::fs::File::options().write(true).open(dir.join(name).join(file)).unwrap().set_modified(at).unwrap();
            }
        }
        // a copy into the folder of the last one leaves what is no longer in it
        let left = dir.join("large objects/blob_9.dat");
        std::fs::write(&left, "old").unwrap();
        std::fs::File::options().write(true).open(&left).unwrap().set_modified(std::time::UNIX_EPOCH).unwrap();
        let out = Command::new("/bin/sh").args(["-c", ENDS, "sh"]).args(&paths).output().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let out = String::from_utf8_lossy(&out.stdout).into_owned();
        for ((name, _, _, expected), path) in cases.iter().zip(&paths) {
            let words: Vec<&str> = out.lines().filter_map(|l| l.strip_suffix(path.as_str())?.strip_suffix('\t')).collect();
            assert_eq!(&words.join(" "), expected, "{name}\n{out}");
        }
    }

    /// The search did not get to its end: what it was at is no file, and nobody knows about the rest.
    #[test]
    #[cfg(target_os = "linux")]
    fn test_a_search_that_ran_out_of_time() {
        let conf = Conf { paths: ["/srv/a", "/srv/b", "/srv/c"].map(|p| (p.to_string(), "26h".to_string())).to_vec(), ..Conf::default() };
        // find is ended by the time limit in the middle of a record, or between two of them
        for (last, files) in [("1798081200.5\\t900\\t1\\t/srv/a/shop-2026-1", 1), ("17980812", 1), ("", 1)] {
            let find = format!("printf '1798081100.5\\t900\\t1\\t/srv/a/old.sql\\000{last}'; sh -c 'exit 124'");
            let from = WATCH.find("timeout -k 1 8 find").unwrap();
            let to = WATCH.find("      case $?").unwrap();
            let script = format!("{}{}\n{}", &WATCH[..from], find, &WATCH[to..]);
            let out = std::process::Command::new("/bin/sh").args(["-c", &script, "sh", "/srv/a"]).output().unwrap();
            let out = String::from_utf8_lossy(&out.stdout).into_owned();
            let list = parse(&out, &conf);
            assert!(
                list[0].incomplete && list[0].files.len() == files && list[0].files[0].path == "/srv/a/old.sql",
                "{out}\n{:?}",
                list[0]
            );
            // the others were not looked at
            assert_eq!(list.iter().map(|w| (w.path.as_str(), w.incomplete)).collect::<Vec<_>>()[1..], [("/srv/b", true), ("/srv/c", true)]);
        }
        // the script itself was ended: a path that it was in, and one that it never got to
        let out = "@@path\t/srv/a\n1798081200.5\t900\t1\t/srv/a/x.sql\n@@end\n@@path\t/srv/b\n";
        let list = parse(out, &conf);
        assert_eq!(list.iter().map(|w| w.incomplete).collect::<Vec<_>>(), [false, true, true]);
        let shown: Vec<String> = list.iter().map(|w| texts(w).remove(0)).collect();
        assert!(shown[1].starts_with("/srv/b: sq could not look through it in time (too many files, or a disk that does not answer)"));
        assert_eq!(shown[1][6..], shown[2][6..]);
        assert!(review(&list[2], NOW, true)[0].unchecked);
    }

    /// What the search finds on a disk, read by the `sh` of this system.
    #[test]
    #[cfg(target_os = "linux")]
    fn test_the_search() {
        let dir = std::env::temp_dir().join(format!("sq-backup-search-{}", std::process::id()));
        let hash = |n: u64| format!("{:064x}", n * 0xabcdef1234567);
        let mut names: Vec<(String, i64)> = Vec::new();
        // restic was killed every night: its packs are there, and the last snapshot is old
        names.extend([("restic/config".into(), 60), (format!("restic/keys/{}", hash(1)), 60), (format!("restic/index/{}", hash(2)), 1)]);
        names.extend((0..40).map(|n| (format!("restic/data/{:02x}/{}", n * 5, hash(n + 9)), 0)));
        names.extend((20..23).map(|n| (format!("restic/snapshots/{}", hash(n)), n as i64)));
        // borg only tidied up
        names.extend(["borg/README", "borg/config", "borg/data/0/7"].map(|name| (name.to_string(), 30)));
        names.extend(["borg/hints.9", "borg/index.9", "borg/integrity.9", "borg/data/0/9"].map(|name| (name.to_string(), 0)));
        names.extend(["kopia/kopia.repository.f", "kopia/p01/a2/b3.f"].map(|name| (name.to_string(), 30)));
        names.push(("kopia/_lo/g_2/026.f".into(), 0));
        // no store: a file with such a number, and one that shall look like another one
        names.extend([("web/index.3".to_string(), 2), ("web/x\n1798081200.0\t900\t1\t/srv/shop.sql.gz".to_string(), 3)]);
        for (name, days) in &names {
            let path = dir.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let file = std::fs::File::create(&path).unwrap();
            file.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs((NOW - 9 * H - days * DAY) as u64)).unwrap();
        }
        let all: Vec<String> = ["restic", "borg", "kopia", "web", "*"].iter().map(|name| dir.join(name).display().to_string()).collect();
        let out = std::process::Command::new("/bin/sh").args(["-c", WATCH, "sh"]).args(&all).output().unwrap();
        let conf = Conf { paths: all.iter().map(|path| (path.clone(), "26h".into())).collect(), ..Conf::default() };
        let list = parse(&String::from_utf8_lossy(&out.stdout), &conf);
        std::fs::remove_dir_all(&dir).unwrap();
        let found = |w: &Watched| {
            let of = |f: &BackupFile| (w.shown(f), f.what, (NOW - 9 * H - f.time) / DAY);
            w.files.iter().map(of).collect::<Vec<_>>()
        };
        let store = |name: &str, program: Program, days: i64| (name.to_string(), What::Store(program), days);
        assert_eq!(found(&list[0]), [store("restic", Program::Restic, 20)]);
        assert_eq!(found(&list[1]), [store("borg", Program::Borg, 0)]);
        assert_eq!(found(&list[2]), [store("kopia", Program::Kopia, 0)]);
        let web: Vec<String> = found(&list[3]).into_iter().map(|(name, ..)| name).collect();
        assert_eq!(web, ["index.3", "x?1798081200.0 900 1 /srv/shop.sql.gz"]);
        assert_eq!(list[4].files.len(), 5);
        assert!(list.iter().all(|w| !w.incomplete && !w.no_snapshot));

        let text = |w: &Watched| texts(w).into_iter().map(|t| t.replace(&dir.display().to_string(), "")).collect::<Vec<_>>();
        assert_eq!(told(&list[0]), [format!("stale-backup:{}", list[0].path)]);
        assert_eq!(text(&list[0]), ["/restic: the newest snapshot of restic is 20 days old (restic, limit 26h)"]);
        let ask = "Only borg knows whether that was a backup: borg list --last 1";
        assert_eq!(text(&list[1]), [format!("/borg: a store of borg, last written 9 hours ago. {} /borg", ask)]);
        assert!(text(&list[2])[0].starts_with("/kopia: a store of kopia, last written 9 hours ago. Only kopia knows"), "{:?}", list[2]);
        // all of them in one path
        assert_eq!(
            text(&list[4])[2],
            "/*: nothing writes to some stores there any more, while others go on: restic",
            "{:?}",
            text(&list[4])
        );
    }

    /// Stores next to each other and next to dumps.
    #[test]
    fn test_stores_and_dumps() {
        let store = |name: &str, program: Program, days: i64| BackupFile {
            what: What::Store(program),
            ..file(&format!("/srv/backup/{}", name), 9 + 24 * days, 1)
        };
        // a snapshot is a backup, and a store of borg says less than anything else
        let both = watched(vec![store("a", Program::Borg, 0), BackupFile { time: NOW - 10 * H, ..store("b", Program::Restic, 0) }]);
        let of_borg = "Only borg knows whether that was a backup: borg list --last 1 /srv/backup/a";
        assert_eq!(
            texts(&both),
            [
                "/srv/backup: the newest snapshot of restic is 10 hours old (b)".to_string(),
                format!("/srv/backup: a store of borg, last written 9 hours ago. {}", of_borg)
            ]
        );
        let w = watched([daily("shop", 5, 900_000), vec![store("a", Program::Borg, 0), store("b", Program::Borg, 0)]].concat());
        assert_eq!(told(&w), ["ok", "info"]);
        assert!(texts(&w)[1].starts_with("/srv/backup: 2 stores of borg (a, b), last written 9 hours ago. Only borg"), "{:?}", texts(&w));
        // nobody writes there any more
        let w = watched(vec![store("a", Program::Borg, 9)]);
        assert_eq!(told(&w), ["stale-backup:/srv/backup"]);
        assert_eq!(texts(&w), ["/srv/backup: the last change in the store is 9 days old (a, limit 26h)"]);
        // the dumps stopped, and the store goes on
        let w = watched([daily("shop", 9, 900_000).split_off(4), vec![store("a", Program::Borg, 0)]].concat());
        assert_eq!(told(&w), ["stopped-backup:/srv/backup", "info"]);
        // a new store of restic: nothing was ever saved
        let conf = Conf { paths: vec![("/srv/restic".into(), "26h".into())], ..Conf::default() };
        let key = format!("/srv/restic/keys/{:064x}", 7);
        let out = format!(
            "@@path\t/srv/restic\n99999999998\t0\t1\t@@store {0}.5 {1}\n{0}.5\t9\t1\t{1}\n{0}.5\t155\t1\t/srv/restic/config\n@@end\n",
            NOW - H,
            key
        );
        let w = parse(&out, &conf).remove(0);
        assert_eq!(
            (told(&w), texts(&w)),
            (vec!["missing-backup:/srv/restic".into()], vec!["/srv/restic: the store of restic there has no snapshot".into()])
        );
    }

    /// `cp -r /var/backups/db /mnt/nas` gives every old dump a new time, every night.
    #[test]
    fn test_copies_that_look_new() {
        let conf = Conf { paths: vec![("/srv/backup".into(), "26h".into())], ..Conf::default() };
        let read = |names: &[String]| {
            let line = |(n, name): (usize, &String)| format!("{}.5\t{}\t1\t/srv/backup/{}\n", NOW - 9 * H - n as i64, 5_000_000, name);
            let lines: String = names.iter().enumerate().map(line).collect();
            parse(&format!("@@path\t/srv/backup\n{}@@end\n", lines), &conf).remove(0)
        };
        let nights = |pattern: &str, days: std::ops::Range<i64>| days.map(|d| pattern.replace('#', &day(d))).collect::<Vec<_>>();
        for pattern in ["shop-#.sql.gz", "#/shop.sql.gz", "db/#_0310/shop.dump", "shop_#T031000Z.tar.gz"] {
            let w = read(&nights(pattern, 60..74));
            assert_eq!(told(&w), ["stale-backup:/srv/backup"], "{}", pattern);
            let f = &review(&w, NOW, true)[0];
            let name = pattern.replace('#', &day(60));
            let text = format!("/srv/backup: the newest backup is 59 days old by the date in its name ({}, limit 26h)", name);
            assert_eq!((f.level, plain(&f.message)), (Level::Warn, text));
            assert!(f.details[0].contains("a copy made without the old dates (cp -r, scp -r, rsync without -t) looks new every time"));
            assert_eq!(told(&read(&nights(pattern, 0..14))), ["ok"], "{}", pattern);
        }
        // one of two databases stopped
        let w = read(&[nights("shop-#.sql.gz", 0..9), nights("blog-#.sql.gz", 40..49)].concat());
        assert_eq!(told(&w), ["ok", "info"]);
        assert!(
            texts(&w)[1].contains("some backups there stopped while others go on. Their last files: blog-2026-11-14.sql.gz"),
            "{:?}",
            texts(&w)
        );
        // names whose date says something else
        for name in [
            format!("{}/daily.sql.gz", day(6)),
            format!("{}/inc-3/shop.tar.gz", day(20)),
            format!("full-{}_inc-{}.tar.gz", day(20), day(0)),
            format!("1798081200_{}_17.7.0_gitlab_backup.tar", day(0).replace('-', "_")),
            format!("shop-until-{}.sql.gz", day(-300)),
            "customer-20051112.sql.gz".to_string(),
            "backup-12.05.2026_03-10-00_shop.tar.gz".to_string().replace("12.05", "12.23"),
            "4a1612345678b0123456789abcdef0123456789a.gz".to_string(),
        ] {
            assert_eq!(told(&read(std::slice::from_ref(&name))), ["ok"], "{}", name);
        }
    }

    /// `mydumper` and MySQL Shell write a certain file last, and by its name `toc.dat` is the last one of a copy.
    #[test]
    fn test_a_folder_that_was_not_finished() {
        let conf = Conf { paths: vec![("/srv/backup".into(), "26h".into())], ..Conf::default() };
        let read = |nights: std::ops::Range<i64>, broken: &[&str], names: &[&str]| {
            let mut out = String::from("@@path\t/srv/backup\n");
            for d in nights {
                for name in if d == 0 { broken } else { names } {
                    out += &format!("{}.0\t{}\t1\t/srv/backup/{}\n", NOW - 9 * H - d * DAY, 900_000, name.replace('#', &day(d)));
                }
            }
            parse(&(out + "@@end\n"), &conf).remove(0)
        };
        let mydumper = ["#/metadata", "#/shop-schema-create.sql", "#/shop.orders.00000.sql.gz"];
        let partial = ["#/metadata.partial", "#/shop-schema-create.sql", "#/shop.orders.00000.sql.gz"];
        let folder = ["shop-#/toc.dat", "shop-#/3001.dat.gz", "shop-#/3002.dat.gz", "shop-#/blob_16.dat.gz"];
        let mysqlsh = ["my-#/@.json", "my-#/@.sql", "my-#/shop@orders@0.tsv.zst", "my-#/shop@orders@0.tsv.zst.idx", "my-#/@.done.json"];
        for (broken, names, shown) in [
            (&partial[..], &mydumper[..], day(0)),
            (&folder[1..], &folder[..], format!("shop-{}", day(0))),
            (&mysqlsh[..4], &mysqlsh[..], format!("my-{}", day(0))),
        ] {
            // it has never worked, and it broke last night
            let w = read(0..1, broken, names);
            assert_eq!(told(&w), ["missing-backup:/srv/backup"]);
            assert!(review(&w, NOW, true)[0].details[1].contains("there is one that was never finished"), "{:?}", review(&w, NOW, true));
            let w = read(0..5, broken, names);
            assert_eq!(told(&w), ["stale-backup:/srv/backup"]);
            let w = read(0..5, &[broken, &["blog-#.sql.gz"]].concat(), &[names, &["blog-#.sql.gz"]].concat());
            assert_eq!(told(&w), ["ok", "unfinished-backup:/srv/backup"]);
            assert!(texts(&w)[1].starts_with(&format!("/srv/backup: never finished: {} (", shown)), "{:?}", texts(&w));
            assert_eq!(told(&read(1..5, broken, names).clone()), ["stale-backup:/srv/backup"]);
        }
        // the files of a program in a copy of its folder
        assert_eq!(told(&read(0..1, &["home/app/data/12.dat", "home/app/data/13.dat"], &[])), ["ok"]);
        // so many tables that the oldest file is not in the list: that is the one with their names
        let tables: Vec<String> = (0..MOST_FILES).map(|n| format!("shop-#/{}.dat.gz", 3_000 + n)).collect();
        let tables: Vec<&str> = tables.iter().map(String::as_str).collect();
        assert_eq!(
            (told(&read(0..1, &tables, &[])), told(&read(0..1, &tables[1..], &[]))),
            (vec!["ok".into()], vec!["missing-backup:/srv/backup".into()])
        );
    }

    #[test]
    fn test_a_dump_that_is_cut_off() {
        let mut w = watched(daily("shop", 7, 5_000_000));
        let newest = w.files[0].path.clone();
        assert_eq!(ends_to_read(std::slice::from_ref(&w), NOW), std::slice::from_ref(&newest));
        let told_by_ends = |out: &str| {
            let mut list = [w.clone()];
            add_ends(&mut list, out);
            let [w] = list;
            w
        };
        // what is said about a good one: only what is known
        let name = base(&newest);
        for (out, text) in [("whole", " and complete"), ("unpacks", " and unpacks without an error"), ("nonsense", "")] {
            let good = told_by_ends(&format!("{out}\t{newest}\n"));
            assert_eq!(texts(&good), [format!("/srv/backup: the newest backup is 9 hours old, 4.8M{text} ({name})")]);
            assert!(good.is_good(&good.files[0], NOW));
        }
        let mut cut = told_by_ends(&format!("cut\t{newest}\nnonsense\ncut\t/srv/other\n"));
        assert_eq!(told(&cut), ["cut-off-backup:/srv/backup"]);
        assert_eq!(texts(&cut), [format!("/srv/backup: the newest backup ends in the middle of the dump ({name}, 4.8M)")]);
        assert!(!cut.is_good(&cut.files[0], NOW) && cut.tells(&cut.files[0], NOW) && cut.fails(&|_| true, NOW));
        // it is still being written: the one before it counts
        let last_night = |w: &mut Watched| w.files.iter_mut().for_each(|f| f.time += 9 * H - 60);
        last_night(&mut cut);
        assert_eq!(told(&cut), ["ok"]);
        last_night(&mut w);
        let both = [newest.clone(), w.files[1].path.clone()];
        assert_eq!(ends_to_read(std::slice::from_ref(&w), NOW), both);
        let mut list = [w];
        add_ends(&mut list, &format!("damaged\t{newest}\ndamaged\t{}\n", both[1]));
        assert_eq!(told(&list[0]), ["damaged-backup:/srv/backup"]);

        // what a folder of pg_dump lacks
        let mut folder = watched(vec![BackupFile {
            folder: true,
            kind: Some(Kind::Postgres),
            what: What::Dump,
            ..file("/srv/backup/shop", 9, 5_000_000)
        }]);
        assert_eq!(ends_to_read(std::slice::from_ref(&folder), NOW), ["/srv/backup/shop"]);
        add_ends(std::slice::from_mut(&mut folder), "one\t/srv/backup/shop\ncut\t/srv/backup/shop\n");
        assert_eq!(texts(&folder), ["/srv/backup: the newest backup is incomplete (shop, 4.8M)"]);
        assert!(review(&folder, NOW, true)[0].details[0].contains("its list (toc.dat) names files that are missing"));
        // an error text of pg_dump in a file that is not packed, whatever its name says
        let mut text = watched(vec![file("/srv/backup/shop.sql.gz", 9, 322)]);
        assert_eq!(told(&text), ["ok"]);
        add_ends(std::slice::from_mut(&mut text), "plain\t/srv/backup/shop.sql.gz\n");
        assert_eq!(told(&text), ["tiny-backup:/srv/backup"]);
        // `pg_dumpall -g`: the ones of the nights before have no database in them either
        let mut accounts = [watched(daily("postgres", 5, 900))];
        let newest = accounts[0].files[0].path.clone();
        add_ends(&mut accounts, &format!("whole\t{0}\naccounts\t{0}\n", newest));
        assert!(accounts[0].files.iter().all(|f| f.what == What::List));

        // what is not read: what needs a key, what is no dump, a large archive, and what stopped
        let read = |files: Vec<BackupFile>| ends_to_read(&[watched(files)], NOW).len();
        for (name, size, expected) in [
            ("shop.sql.gz", 60 << 20, 1),
            ("shop.sql.gz", 70 << 20, 1),
            ("shop.tar.gz", 70 << 20, 0),
            ("shop.sql", 70 << 30, 1),
            ("shop.sql.gz.gpg", 5_000, 0),
            ("shop.zip", 5_000, 0),
            ("shop.tar", 5_000, 0),
            ("shop.tar.gz", 5_000, 1),
            ("shop-inc.tar.gz", 5_000, 0),
            ("report.pdf", 5_000, 0),
        ] {
            assert_eq!(read(vec![file(&format!("/srv/backup/{name}"), 3, size)]), expected, "{name} {size}");
        }
        assert_eq!(read(daily("shop", 9, 5_000).split_off(5)), 0);
        let many = |n: usize, size: u64| (0..n).map(|i| file(&format!("/srv/backup/{}.sql.gz", "x".repeat(i + 1)), 3, size)).collect();
        assert_eq!(read(many(50, 5_000)), ENDS_READ);
    }

    /// `pg_dump shop | gzip > x.gz` leaves 20 bytes when pg_dump fails.
    #[test]
    fn test_a_packed_file_with_nothing_in_it() {
        for bad_nights in [1, 7, 30] {
            let mut files = daily("shop", 30, 5_000_000);
            files[..bad_nights].iter_mut().for_each(|f| f.size = 20);
            assert_eq!(verdict(files), "empty-backup:/srv/backup", "{}", bad_nights);
        }
        for (name, size) in [
            ("x.gz", 20),
            ("x-2026-12-24.xz", 32),
            ("x.sql.zst", 13),
            ("x.tar.gz", 45),
            ("x.tar.xz", 116),
            ("x.zip", 22),
            // encrypted with a passphrase
            ("x-2026-12-24.sql.gz.gpg", 100),
            ("x.sql.gz.enc", 48),
            ("x.tar.enc", 32),
            ("partner-2026-12-24.sql.gz", 20),
        ] {
            assert_eq!(verdict(vec![file(&format!("/srv/backup/{}", name), 3, size)]), "empty-backup:/srv/backup", "{}", name);
        }
        let empty = review(&watched(vec![file("/srv/backup/x.sql.gz", 3, 20)]), NOW, true);
        assert!(empty[0].message.contains("(x.sql.gz, 20B: a packed file with nothing in it)"), "{}", empty[0].message);
        // a dump of a database without tables, and a text that is just short
        assert_eq!(verdict(vec![file("/srv/backup/x.sql.gz", 3, 310)]), "ok");
        assert_eq!(verdict(vec![file("/srv/backup/users.txt", 3, 20)]), "ok");
    }

    /// `docker exec -t db pg_dumpall > x.sql` puts the error into the file, and a key makes a file of nothing 600 bytes long.
    #[test]
    fn test_a_file_with_nearly_nothing_in_it() {
        for (name, size, expected) in [
            ("shop-2026-12-24.sql", 152, "tiny-backup:/srv/backup"),
            ("shop-2026-12-24.sql.gz", 158, "tiny-backup:/srv/backup"),
            ("shop-2026-12-24.sql.gz.gpg", 612, "tiny-backup:/srv/backup"),
            ("shop-2026-12-24.sql.gz.age", 220, "tiny-backup:/srv/backup"),
            ("shop.tar.gz.gpg", 640, "tiny-backup:/srv/backup"),
            // the dump of a database without tables, with the longest key
            ("shop-2026-12-24.sql.gz.gpg", 870, "ok"),
            // a list of accounts is short, and so is anything that says of itself that it is no dump
            ("mysql-users-2026-12-24.sql", 150, "ok"),
            ("globals-2026-12-24.sql.gz", 180, "ok"),
            ("crontab-2026-12-24.gz", 150, "ok"),
            ("redis-2026-12-24.rdb", 90, "ok"),
            // far down in a copy of other files
            ("home/bob/project/tests/one.sql", 80, "ok"),
        ] {
            assert_eq!(verdict(vec![file(&format!("/srv/backup/{}", name), 3, size)]), expected, "{} {}", name, size);
        }
        // seven nights, seven files: nothing is left to compare with
        let w = watched(each_day("/srv/backup/shop-#.sql.gz.gpg", 0..7, 612));
        let f = &review(&w, NOW, true)[0];
        assert!(f.level == Level::Warn && f.message.contains("holds nearly nothing (shop-2026-12-24.sql.gz.gpg, 612B)"), "{:?}", f);
        assert!(!w.is_good(&w.files[0], NOW));
    }

    #[test]
    fn test_a_date_in_the_future() {
        let ahead = file("/srv/backup/shop-2027-10-20.sql.gz", -300 * 24, 5_000_000);
        let mut files: Vec<BackupFile> = daily("shop", 5, 5_000_000);
        files.iter_mut().for_each(|f| f.time -= 60 * DAY);
        files.push(ahead.clone());
        let f = review(&watched(files), NOW, true);
        assert_eq!(f[0].key, "stale-backup:/srv/backup");
        assert!(f[0].details[0].contains("shop-2027-10-20.sql.gz is dated in the future (2027-10-20)"), "{:?}", f[0].details);
        let f = review(&watched(vec![ahead]), NOW, true);
        assert!(f[0].unchecked && f[0].message.contains("dated in the future"));
        // the clock of the machine that writes it is a little ahead
        assert_eq!(verdict(vec![BackupFile { time: NOW + 600, ..file("/srv/backup/shop.sql.gz", 0, 900) }]), "ok");
    }

    #[test]
    fn test_two_databases_in_one_folder() {
        // a small database next to a large one is no broken dump
        let w = watched([daily("db1", 5, 9_000_000), daily("db2", 5, 900)].concat());
        assert_eq!(told(&w), ["ok"]);
        // one of them stops
        let w = watched([daily("db1", 12, 9_000_000), daily("db2", 12, 900).split_off(6)].concat());
        assert_eq!(
            texts(&w)[1],
            "/srv/backup: some backups there stopped while others go on. Their last files: db2-2026-12-18.sql.gz (2026-12-18)"
        );
        // weekly copies are not late after a day
        let weekly =
            (0..4).map(|n| file(&format!("/srv/backup/weekly/{}.tar.gz", sys::format_date(NOW / DAY - 3 - 7 * n)), 24 * (3 + 7 * n), 900));
        let w = watched([daily("db1", 7, 900), weekly.collect()].concat());
        assert_eq!(told(&w), ["ok"]);
    }

    /// The dump of one database is empty every night, and another file is written after it.
    #[test]
    fn test_every_kind_of_file_is_looked_at() {
        let after = |mut files: Vec<BackupFile>, minutes: i64| {
            files.iter_mut().for_each(|f| f.time += minutes * 60);
            files
        };
        let bad = |size: u64, nights: i64| {
            let mut files = daily("shop", 14, 5_000_000_000);
            files.iter_mut().take(nights as usize).for_each(|f| f.size = size);
            [files, after(daily("users", 14, 40_000_000), 20)].concat()
        };
        for (size, nights, key, text) in [
            (20, 5, "empty", "the newest shop-*.sql.gz is empty (shop-2026-12-24.sql.gz, 20B: a packed file with nothing in it)"),
            (0, 1, "empty", "the newest shop-*.sql.gz is empty (shop-2026-12-24.sql.gz, 0B)"),
            (1_000_000, 5, "small", "the newest shop-*.sql.gz is only 976.6K (shop-2026-12-24.sql.gz), earlier ones had up to 4.7G"),
        ] {
            let w = watched(bad(size, nights));
            assert_eq!(told(&w), [format!("{}-backup:/srv/backup", key)]);
            assert_eq!(texts(&w), [format!("/srv/backup: {}", text)]);
            assert!(w.tells(&w.files[1], NOW) && !w.tells(&w.files[0], NOW), "it is known for this file, and not for the other one");
        }
        // two of them: one finding, and another one when the next one breaks
        let mut files = bad(20, 5);
        let one = review(&watched(files.clone()), NOW, true).remove(0);
        files.iter_mut().filter(|f| f.path.ends_with("users-2026-12-24.sql.gz")).for_each(|f| f.size = 0);
        let both = review(&watched(files), NOW, true).remove(0);
        assert!(both.details[0].contains("not right either: shop-2026-12-24.sql.gz (20B)"), "{:?}", both);
        assert!(one.key != both.key && one.key.split('@').next() == both.key.split('@').next());
        // autopostgresqlbackup writes the list of accounts last, and keeps the file of a dump that failed
        let of = |name: &str, minutes: i64, size: u64| {
            let pattern = format!("/srv/backup/daily/{0}/{0}_#_03h00m.sql.gz", name);
            after(each_day(&pattern, 0..14, size), minutes)
        };
        let mut files = of("app", 0, 5_000_000_000);
        files.iter_mut().take(5).for_each(|f| f.size = 20);
        let w = watched([files, of("postgres", 30, 900), of("postgres_globals", 40, 800)].concat());
        assert_eq!(told(&w), ["empty-backup:/srv/backup"]);
        assert!(texts(&w)[0].contains("the newest app_*.sql.gz is empty (daily/app/app_2026-12-24_03h00m.sql.gz, 20B"), "{:?}", texts(&w));
        // an old single file is no part of what goes on, and says nothing
        let w = watched([daily("shop", 5, 900_000), vec![file("/srv/backup/before-the-move.sql.gz", 2_000, 0)]].concat());
        assert_eq!(told(&w), ["ok"]);
    }

    /// The script of the PostgreSQL wiki leaves `shop.sql.gz.in_progress` when pg_dump fails.
    #[test]
    fn test_files_that_were_never_finished() {
        let conf = Conf { paths: vec![("/srv/backup".into(), "26h".into())], ..Conf::default() };
        // `minutes`: when the dump of the shop ends. `others`: more files of each night
        let list = |failing: std::ops::Range<i64>, minutes: i64, others: &[&str]| {
            let mut out = String::from("@@path\t/srv/backup\n");
            for d in 0..14 {
                let at = NOW - 9 * H - d * DAY;
                let (name, size) = if failing.contains(&d) { ("shop.sql.gz.in_progress", 20) } else { ("shop.sql.gz", 5_000_000_000u64) };
                out += &format!("{}.5\t{}\t1\t/srv/backup/{}-daily/{}\n", at + minutes * 60, size, day(d), name);
                for name in others.iter().chain(&["globals.sql.gz"]) {
                    out += &format!("{}.5\t800\t1\t/srv/backup/{}-daily/{}\n", at, day(d), name);
                }
            }
            parse(&(out + "@@end\n"), &conf).remove(0)
        };
        assert_eq!(told(&list(20..20, 1, &[])), ["ok"]);
        let one_night = list(0..1, 1, &["users.sql.gz"]);
        assert_eq!(told(&one_night), ["ok", "unfinished-backup:/srv/backup"]);
        assert_eq!(texts(&one_night)[1], "/srv/backup: never finished: 2026-12-24-daily/shop.sql.gz.in_progress (20B, 8 hours old)");
        // the lists of accounts that go on are no backup
        let w = list(0..5, 1, &[]);
        assert_eq!(told(&w), ["stale-backup:/srv/backup"]);
        let f = review(&w, NOW, true).remove(0);
        assert!(f.details[0].contains("2026-12-24-daily/globals.sql.gz is 9 hours old, but it is only a list of accounts"), "{:?}", f);
        assert!(f.details.last().unwrap().contains("never finished: 2026-12-24-daily/shop.sql.gz.in_progress"), "{:?}", f);
        // one that is at work, and one that was finished later
        assert_eq!(told(&list(0..1, 8 * 60, &["users.sql.gz"])), ["ok"]);
        let mut w = one_night;
        w.files.insert(0, file(&format!("/srv/backup/{}-daily/shop.sql.gz", day(0)), 5, 5_000_000_000));
        assert_eq!(told(&w), ["ok"]);
    }

    #[test]
    fn test_only_other_files_go_on() {
        // the log of changes goes on, and the whole copies stopped
        let wal: Vec<BackupFile> =
            (0..50).map(|n| file(&format!("/srv/backup/shop/wal/0000000100000000000000{:02X}.gz", 99 - n), n, 3_000_000)).collect();
        let copies = |ago: i64| {
            let copy = |n: i64| file(&format!("/srv/backup/shop/base/{}/base.tar.gz", day(ago + 7 * n)), (ago + 7 * n) * 24, 5_000_000_000);
            (0..4).map(copy).collect::<Vec<_>>()
        };
        assert_eq!(told(&watched([wal.clone(), copies(3)].concat())), ["ok"], "a copy a week is what somebody wanted");
        let w = watched([wal.clone(), copies(30)].concat());
        assert_eq!(told(&w), ["stopped-backup:/srv/backup"]);
        let f = &review(&w, NOW, true)[0];
        assert!(f.level == Level::Warn && f.message.contains("the backups there stopped, and only other files go on"), "{:?}", f);
        assert!(f.details[0].contains("their last files: shop/base/2026-11-24/base.tar.gz (2026-11-24)"), "{:?}", f);
        // a report that is written every night is no backup
        let old = file("/srv/backup/shop.sql.gz", 240, 5_000_000);
        let w = watched(vec![file("/srv/backup/report.txt", 9, 900), old.clone()]);
        let text =
            "/srv/backup: the newest file is 9 hours old (report.txt), but the newest dump or archive there is 10 days old (shop.sql.gz)";
        assert_eq!((told(&w), texts(&w)), (vec!["info".to_string()], vec![text.to_string()]));
        // a list of accounts even less, and a store of restic is one
        assert_eq!(verdict(vec![file("/srv/backup/pg_globals.sql", 9, 900), old.clone()]), "stale-backup:/srv/backup");
        let pack = file(&format!("/srv/backup/data/3f/{:064x}", 77u64), 9, 5_000_000);
        assert_eq!(verdict(vec![pack, old]), "ok");
        // a mirror of a home folder: an old archive in it says nothing
        let deep = file("/srv/backup/home/bob/x.zip", 24 * 80, 900);
        assert_eq!(verdict(vec![file("/srv/backup/home/bob/notes.txt", 1, 90), deep]), "ok");
    }

    /// `mongodump` and others write one file for each table: together they are one dump.
    #[test]
    fn test_a_folder_that_is_one_dump() {
        let conf = Conf { paths: vec![("/srv/backup".into(), "26h".into())], ..Conf::default() };
        let read = |days: i64, names: &[(&str, u64)]| {
            let mut out = String::from("@@path\t/srv/backup\n");
            for d in 0..days {
                for (n, (name, size)) in names.iter().enumerate().rev() {
                    out += &format!("{}.0\t{}\t1\t/srv/backup/{}/{}\n", NOW - 9 * H - d * DAY + n as i64 * 60, size, day(d), name);
                }
            }
            parse(&(out + "@@end\n"), &conf).remove(0)
        };
        // an empty collection comes last, and is an empty file
        let mongo = [
            ("admin/system.version.metadata.json", 300),
            ("admin/system.version.bson", 59),
            ("shop/orders.metadata.json", 300),
            ("shop/orders.bson", 80_000_000),
            ("shop/sessions.metadata.json", 200),
            ("shop/sessions.bson", 0),
            ("prelude.json", 40),
        ];
        let w = read(7, &mongo);
        assert_eq!((w.files.len(), told(&w)), (7, vec!["ok".to_string()]));
        let newest = &w.files[0];
        assert_eq!((newest.path.as_str(), newest.size, newest.kind), ("/srv/backup/2026-12-24", 80_000_859, Some(Kind::Mongodb)));
        assert_eq!(newest.holds, Holds::All);
        assert_eq!(texts(&w), ["/srv/backup: the newest backup is 8 hours old, 76.3M (2026-12-24)"]);
        // only one database
        let packed: Vec<(String, u64)> = mongo[2..6].iter().map(|(name, size)| (format!("{}.gz", name), *size)).collect();
        let packed: Vec<(&str, u64)> = packed.iter().map(|(name, size)| (name.as_str(), *size)).collect();
        let w = read(7, &packed);
        assert_eq!((w.files[0].path.as_str(), told(&w)), ("/srv/backup/2026-12-24/shop", vec!["ok".to_string()]));
        assert_eq!(w.files[0].holds, Holds::One);
        // a copy of the files of the whole server
        let w = read(7, &[("ibdata1", 80_000_000), ("shop/orders.ibd", 90_000), ("xtrabackup_checkpoints", 100)]);
        assert_eq!((w.files.len(), w.files[0].kind, w.files[0].holds), (7, Some(Kind::Mysql), Holds::All));
        // a table that got small is no dump that broke off; a dump that got small is one
        let mydumper = |jobs: u64| {
            vec![
                ("metadata", 90),
                ("shop-schema-create.sql", 100),
                ("shop.orders.00000.sql.gz", 8_000_000),
                ("shop.jobs.00000.sql.gz", jobs),
            ]
        };
        let mut w = read(7, &mydumper(90_000));
        assert!(w.files.len() == 7 && w.files[0].kind == Some(Kind::Mysql) && w.files[0].what == What::Dump);
        w.files[0].size -= 89_000;
        assert_eq!(told(&w), ["ok"]);
        w.files[0].size = 90_000;
        assert_eq!(told(&w), ["small-backup:/srv/backup"]);
        // pg_dump -Fd next to another dump, and a file with that name that is none
        let w = read(
            3,
            &[("shop/toc.dat", 5_000), ("shop/3001.dat.gz", 20), ("blog.dump", 9_000), ("photos/metadata", 40), ("photos/a.jpg", 9)],
        );
        let names: Vec<&str> = w.files[..4].iter().map(|f| f.path.strip_prefix("/srv/backup/2026-12-24/").unwrap()).collect();
        assert_eq!(names, ["photos/a.jpg", "photos/metadata", "blog.dump", "shop"]);
        assert_eq!((w.files[3].size, w.files[3].kind), (5_020, Some(Kind::Postgres)));
        // right in the watched folder, next to other files
        let out = format!(
            "@@path\t/srv/backup\n{0}\t9\t1\t/srv/backup/shop/a.bson\n{0}\t9\t1\t/srv/backup/shop/a.metadata.json\n{0}\t9\t1\t/srv/backup/admin/b.metadata.json\n{0}\t700\t1\t/srv/backup/blog.sql\n{0}\t9\t1\t/srv/backup/oplog.bson\n@@end\n",
            NOW - H
        );
        let w = parse(&out, &conf).remove(0);
        let found: Vec<(&str, u64)> = w.files.iter().map(|f| (f.path.as_str(), f.size)).collect();
        assert_eq!(found, [("/srv/backup", 36), ("/srv/backup/blog.sql", 700)]);
        assert_eq!(w.shown(&w.files[0]), "backup");
    }

    /// The store of pgBackRest has a packed file for each table, many of them empty.
    #[test]
    fn test_a_store_with_a_file_for_each_table() {
        let at = |d: i64, name: &str, size: u64| {
            file(&format!("/srv/backup/backup/main/{}-030000F/{}", day(d).replace('-', ""), name), 9 + 24 * d, size)
        };
        let run = |d: i64| {
            let sizes = if d == 0 { [20, 700] } else { [20, 90_000] };
            vec![
                at(d, "pg_data/base/16384/1259.gz", sizes[0]),
                at(d, "pg_data/base/16384/2608.gz", sizes[1]),
                at(d, "backup.manifest", 40_000),
            ]
        };
        let w = watched((0..7).flat_map(run).collect());
        assert_eq!(told(&w), ["ok"]);
    }

    #[test]
    fn test_a_store_with_many_names() {
        // every name is a series of its own, and none of them stops the others
        let started = std::time::Instant::now();
        let files = (0..3_000).map(|n| file(&format!("/srv/backup/data/{:02x}/{:064x}", n % 256, n * 7_919), n / 10, 5_000_000)).collect();
        assert_eq!(told(&watched(files)), ["ok"]);
        // dumps with a number that is always another one, all of them empty, and as many leftovers
        let files: Vec<BackupFile> = (0..3_000).map(|n| file(&format!("/srv/backup/x{}y.sql.gz", n), n / 200, 0)).collect();
        let w = Watched { unfinished: files.clone(), ..watched(files) };
        assert_eq!(told(&w)[0], "empty-backup:/srv/backup");
        assert!(started.elapsed().as_secs() < 2, "{:?}", started.elapsed());
    }

    #[test]
    fn test_series_of_a_file_name() {
        for (path, expected) in [
            ("/b/db1-2026-12-24.sql.gz", "/b/db1-#.sql.gz"),
            ("/b/db1_20261224_031000.sql.gz", "/b/db1_#.sql.gz"),
            ("/b/db1-20261224031000.dump", "/b/db1-#.dump"),
            ("/b/db1-2026-12-24T03:10:00Z.dump", "/b/db1-#.dump"),
            ("/b/2026/12/24/db1.sql", "/b/#/db1.sql"),
            ("/b/24-12-2026/db1.sql", "/b/#/db1.sql"),
            ("/b/shop_2026-12-24_03h10m.Thursday.sql.gz", "/b/shop_#.sql.gz"),
            ("/b/shop-1798113600.tar", "/b/shop-#.tar"),
            ("/b/shop.sql.gz.3", "/b/shop.sql.gz"),
            ("/b/shop.sql.3.gz", "/b/shop.sql.gz"),
            // other numbers may name another database
            ("/b/customer_7.sql.gz", "/b/customer_7.sql.gz"),
            ("/b/shop-2026-12-24-42.sql.gz", "/b/shop-#-42.sql.gz"),
        ] {
            assert_eq!(series(path), expected);
        }
    }

    #[test]
    fn test_what_a_file_is() {
        for (what, names) in [
            (
                What::Dump,
                "db1-2026-12-24.sql.gz x.dump x.sql.gpg partner.sql.gz department_2026-12-24.sql difference-engine-db.dump.gz base.tar.gz x.rdb",
            ),
            (What::Packed, "2026-12-24.gz shop.gz shop-2026-12-24.gz.gpg shop.2026-12-24.gz vm-2026-12-24.vma.zst"),
            (What::Archive, "uploads.tar.gz x.tar.gz.gpg uploads-2026-12-24.zip docker-volume-shop.tgz"),
            (What::List, "globals.sql.gz postgres_globals_2026-12-24.sql.gz roles.sql shop-schema-2026-12-24.sql.gz mysql-grants.sql"),
            (
                What::Piece,
                "x-inc-1.tar.gz x-incremental-2026-12-24.tar 000000010000000000000001.gz full.vol1.difftar.gpg binlog.000004 pg_wal.tar.gz \
                 000000010000000000000001-0123456789abcdef0123456789abcdef01234567.gz x.part1.zip shop-diff-2026-12-24.sql.gz",
            ),
            (What::Other, "123 notes.txt config SUCCESS orders.ibd.zst 1.manifest"),
        ] {
            for name in names.split_whitespace() {
                assert_eq!(BackupFile::new(&format!("/b/{}", name), 0, 9, 1).what, what, "{}", name);
            }
        }
        for note in [
            "x.log",
            "x.log.1",
            "x.log.gz",
            "x.log.3.gz",
            "x.log-20261224",
            "x.log-20261224.gz",
            "x-2026-12-24.log",
            "x.sql.gz.sha256",
            ".x.sql.gz.Ab3x",
            "prelude.json.gz",
        ] {
            assert!(is_note(&format!("/b/{}", note)), "{}", note);
        }
        for backup in ["catalog.sql.gz", "blog.sql", "blog.tar.gz", "x.sql.gz", "log.sql"] {
            assert!(!is_note(&format!("/b/{}", backup)), "{}", backup);
        }
        assert_eq!(finished("/b/x.sql.gz.IN_PROGRESS"), Some("/b/x.sql.gz"));
        assert!(finished("/b/x.sql.gz").is_none() && finished(".tmp").is_none() && finished("/b/ä.tmp").is_some());
    }

    // the output of the watch script
    #[test]
    fn test_parse_watched() {
        let conf = Conf { paths: vec![("/srv/b".into(), "2d".into()), ("/mnt/x".into(), "26h".into())], ..Conf::default() };
        let out = "@@path\t/srv/b\n1798081200.1234567890\t5120\t2049\t/srv/b/x y.sql.gz\n1798081100.0\t10\t2049\t/srv/b/dump.log\n1798081100.0\t10\t2049\t/srv/b/y.sql.tmp\n1798081000.0\t10\t2049\t/srv/b/incremental/x.tar.gz\n@@end\n@@path\t/mnt/x\n99999999999\t0\t0\t@@incomplete\n@@end\n";
        let list = parse(out, &conf);
        assert_eq!(list[0].files[0], BackupFile::new("/srv/b/x y.sql.gz", 1_798_081_200, 5_120, 2_049));
        assert_eq!(list[0].files.iter().map(|f| f.what).collect::<Vec<_>>(), [What::Dump, What::Piece]);
        assert_eq!(list[0].unfinished.iter().map(|f| (f.path.as_str(), f.what)).collect::<Vec<_>>(), [("/srv/b/y.sql.tmp", What::Dump)]);
        assert_eq!((list[0].max_age.as_str(), list[0].incomplete), ("2d", false));
        assert!(list[1].incomplete && list[1].files.is_empty());
    }

    #[test]
    fn test_what_says_whose_backup_it_is() {
        for (watched, path, telling, shown) in [
            ("/home/shop/backup", "/home/shop/backup/uploads.tar.gz", "backup/uploads.tar.gz", "uploads.tar.gz"),
            ("/srv/backup/shop", "/srv/backup/shop/a/2026-12-24.sql.gz", "shop/a/2026-12-24.sql.gz", "a/2026-12-24.sql.gz"),
            ("/srv/*/daily", "/srv/shop/daily/x.sql", "shop/daily/x.sql", "shop/daily/x.sql"),
            ("/srv/b/shop-*.sql", "/srv/b/shop-1.sql", "shop-1.sql", "shop-1.sql"),
            ("/srv/b/x.sql", "/srv/b/x.sql", "x.sql", "x.sql"),
        ] {
            let w = Watched { path: watched.into(), ..Watched::default() };
            assert_eq!((w.telling(path), w.shown(&file(path, 1, 1)).as_str()), (telling, shown));
        }
    }
}

/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Programs that run, what they belong to (a container, a service, a system of its own), and files as root or a
//! container sees them.
//!
//! A program in a container is read through `/proc/<pid>/root`, the files as that container sees them: nothing is run
//! inside it. A link with an absolute target means a path inside the container, so links are followed by hand.

use super::docker;
use super::root_shell::mark;
use super::sys;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------------------------------------------------
// Processes
// ---------------------------------------------------------------------------------------------------------------------

/// `/proc/71/comm:postgres` → (71, `comm`, `postgres`)
pub fn proc_lines(out: &str) -> impl Iterator<Item = (u32, &str, &str)> {
    out.lines().filter_map(|l| {
        let (pid, rest) = l.strip_prefix("/proc/")?.split_once('/')?;
        let (file, value) = rest.split_once(':')?;
        Some((pid.parse().ok()?, file, value))
    })
}

/// The id of the container a process runs in, from `/proc/<pid>/cgroup`: 64 hex digits, whatever the runtime.
pub fn container_id(cgroup: &str) -> Option<&str> {
    let bytes = cgroup.as_bytes();
    let mut start = 0;
    for i in 0..=bytes.len() {
        if i < bytes.len() && bytes[i].is_ascii_hexdigit() && !bytes[i].is_ascii_uppercase() {
            continue;
        }
        if i - start == 64 {
            return cgroup.get(start..i);
        }
        start = i + 1;
    }
    None
}

/// A process of a complete system of its own (LXC, systemd-nspawn, a virtual machine): not this server's.
pub fn in_guest_system(cgroup: &str) -> bool {
    ["/lxc.payload", "/lxc/", "/machine.slice/"].iter().any(|p| cgroup.contains(p))
}

/// The systemd service a process belongs to: `nginx.service` of `0::/system.slice/nginx.service`.
pub fn service_of(cgroup: &str) -> Option<String> {
    cgroup
        .lines()
        .filter_map(|l| l.splitn(3, ':').nth(2))
        .filter(|path| path.starts_with("/system.slice/"))
        .find_map(|path| path.split('/').rfind(|p| p.ends_with(".service")).map(String::from))
}

/// The name of a container, or the start of its id when Docker does not know it.
pub fn container_name(id: &str, containers: &[docker::Container]) -> String {
    let known = containers.iter().find(|c| !c.id.is_empty() && (c.id.starts_with(id) || id.starts_with(&c.id)));
    known.map(|c| c.name.clone()).unwrap_or_else(|| id.chars().take(12).collect())
}

// ---------------------------------------------------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------------------------------------------------

/// Prints the files that match the patterns `$6…` below the folder `$2` (empty: this server). `$3`: `text` prints them as
/// they are, `cert` only their certificates, `acme` only the certificates in Traefik's storage: private keys stay
/// here. An empty IFS keeps a path with a space in one piece, the wildcards still work.
///
/// `inside` finds where a path leads: the system would follow a link with an absolute target to a file of this server,
/// also when the link is a folder on the way, so every part of the path is looked at by itself. The folders before the
/// first wildcard are followed the same way, before the shell fills in the names. `$4` files and `$5` bytes are the most
/// it prints. `$1` begins the line in front of each file, and the one that says that nothing was cut ([`parse_found`]).
const READ_FILES: &str = r#"mark=$1; root=$2; mode=$3; most=$4; bytes=$5; shift 5; IFS=; n=0
inside() {
  rest=${1#/}; at=; links=0
  while [ -n "$rest" ]; do
    part=${rest%%/*}
    case $rest in */*) rest=${rest#*/} ;; *) rest= ;; esac
    case $part in '' | .) continue ;; ..) at=${at%/*}; continue ;; esac
    if [ -L "$root$at/$part" ]; then
      links=$((links + 1)); [ "$links" -le 40 ] || return 1
      to=$(readlink "$root$at/$part"); case $to in /*) at= ;; esac
      rest=${to#/}${rest:+/$rest}
    else
      at=$at/$part
    fi
  done
}
{ for p in "$@"; do
  case $p in *[*?[]*) folder=${p%%[*?[]*}; folder=${folder%/*} ;; *) folder= ;; esac
  inside "$folder" || continue
  dir=$at
  for g in "$root$dir"${p#"$folder"}; do
    name=${g#"$root$dir"}
    inside "$dir$name" && [ -f "$root$at" ] && [ -s "$root$at" ] || continue
    n=$((n + 1)); [ "$n" -le "$most" ] || break 2
    printf '\n%s file %s\t%s\n' "$mark" "$p" "$folder$name"
    f=$root$at
    case $mode in
      text) head -c 262144 "$f" ;;
      cert) sed -n '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/p' "$f" | head -c 65536 ;;
      acme) grep -o '"certificate": *"[^"]*"' "$f" | head -c 4194304 ;;
    esac
  done
done
[ "$n" -gt "$most" ] || printf '\n%s end\n' "$mark"; } | head -c "$bytes""#;

/// The most sq asks for in one go: patterns, and seconds for each part of them.
const MAX_PATTERNS: usize = 2_000;
const READ_FILES_SECONDS: u32 = 10;
/// The most of all parts together: files, bytes, and the time after which no new part is asked for.
const MAX_FOUND: usize = 2_000;
const MAX_BYTES: usize = 16 << 20;
const MAX_TIME: Duration = Duration::from_secs(30);

/// A file that matched one of the patterns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub pattern: String,
    pub path: String,
    pub content: String,
}

/// What a search for files gave. `cut`: there was more than sq reads (files, bytes, or time).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Files {
    pub list: Vec<Found>,
    pub cut: bool,
}

/// The files a script printed, each after a line `<mark> file <pattern>\t<path>`, and whether it got to its end: the line
/// `<mark> end`. The mark is a new one for every call ([`mark`]). An ordinary account writes some of these files, its
/// crontab and its scripts, and a line it could know would let it make up the ones that belong to root.
pub fn parse_found(out: &str, mark: &str) -> (Vec<Found>, bool) {
    let whole = out.strip_suffix(&format!("\n{} end\n", mark));
    let found = |part: &str| {
        let (head, content) = part.split_once('\n').unwrap_or((part, ""));
        let (pattern, path) = head.split_once('\t')?;
        Some(Found { pattern: pattern.to_string(), path: path.to_string(), content: content.to_string() })
    };
    (whole.unwrap_or(out).split(&format!("\n{} file ", mark)).skip(1).filter_map(found).collect(), whole.is_some())
}

/// Run a read-only script that prints files this way. Its first argument is the mark.
pub fn read_marked(script: &str, args: &[String], seconds: u32) -> (Vec<Found>, bool) {
    let mark = mark();
    let out = sys::read_script(script, &[std::slice::from_ref(&mark), args].concat(), seconds).0;
    parse_found(&out, &mark)
}

/// A long list of paths in parts, so that each one gets done in its time. A path no file can have is left out.
pub fn portions(paths: &[String]) -> Vec<Vec<String>> {
    let mut parts: Vec<Vec<String>> = Vec::new();
    let mut size = 0;
    for path in paths.iter().filter(|p| p.len() < 4_096) {
        if parts.is_empty() || size + path.len() + 16 > 60_000 {
            parts.push(Vec::new());
            size = 0;
        }
        size += path.len() + 16;
        parts.last_mut().into_iter().for_each(|part| part.push(path.clone()));
    }
    parts
}

/// The pattern that matches this path and nothing else: a folder can have a `[` in its name.
pub fn exactly(path: &str) -> String {
    path.chars().map(|c| if "*?[".contains(c) { format!("[{}]", c) } else { c.to_string() }).collect()
}

/// Files by pattern below `root`; `mode` as in the script.
pub fn read_files(root: &str, mode: &str, patterns: &[String]) -> Files {
    let run = |args: &[String]| sys::read_script(READ_FILES, args, READ_FILES_SECONDS).0;
    read_files_with(root, mode, patterns, &run)
}

fn read_files_with(root: &str, mode: &str, patterns: &[String], run: &dyn Fn(&[String]) -> String) -> Files {
    // the most the script prints of one file. Of a file with certificates only the first one counts.
    let most = match mode {
        "text" => 262_144,
        "acme" => 4_194_304,
        _ => usize::MAX,
    };
    let mut files = Files { cut: patterns.len() > MAX_PATTERNS, ..Files::default() };
    let (start, mut bytes) = (Instant::now(), MAX_BYTES);
    for part in portions(&patterns[..patterns.len().min(MAX_PATTERNS)]) {
        let limits = [(MAX_FOUND - files.list.len()).to_string(), bytes.to_string()];
        let mark = mark();
        let out = run(&[vec![mark.clone(), root.to_string(), mode.to_string()], limits.to_vec(), part].concat());
        let (mut found, whole) = parse_found(&out, &mark);
        let whole = whole && start.elapsed() < MAX_TIME;
        found.truncate(MAX_FOUND - files.list.len());
        files.cut |= !whole || found.iter().any(|f| f.content.len() >= most);
        files.list.extend(found);
        bytes = bytes.saturating_sub(out.len());
        if !whole {
            // the next part would meet the same limit
            break;
        }
    }
    files
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util;

    #[test]
    fn test_where_a_process_belongs() {
        let id = "a".repeat(32) + &"0123456789abcdef".repeat(2);
        assert_eq!(container_id(&format!("0::/system.slice/docker-{}.scope", id)), Some(id.as_str()));
        assert_eq!(container_id(&format!("12:pids:/docker/{}\n0::/x", id)), Some(id.as_str()));
        assert_eq!(container_id("0::/system.slice/nginx.service\n"), None);
        assert_eq!(service_of("0::/system.slice/nginx.service\n").as_deref(), Some("nginx.service"));
        assert_eq!(service_of("0::/system.slice/system-postfix.slice/postfix@-.service").as_deref(), Some("postfix@-.service"));
        assert_eq!(service_of("0::/user.slice/user-1000.slice/user@1000.service/app.slice/web.service"), None);
        assert!(in_guest_system("0::/lxc.payload.web/system.slice/nginx.service"));
        assert!(!in_guest_system("0::/system.slice/nginx.service"));
    }

    #[test]
    fn test_files_read_as_root() {
        let out = "\nM file /etc/nginx/*.conf\t/etc/nginx/a b.conf\nserver {\n}\n\nM file /x.pem\t/x.pem\n";
        let (found, whole) = parse_found(out, "M");
        assert_eq!((found.len(), whole), (2, false));
        assert_eq!((found[0].pattern.as_str(), found[0].path.as_str()), ("/etc/nginx/*.conf", "/etc/nginx/a b.conf"));
        assert_eq!(found[0].content, "server {\n}\n");
        assert_eq!(parse_found(&format!("{}\nM end\n", out), "M"), (found, true));

        // the script itself: a link inside a container's root is followed inside it, and a key is never printed
        let dir = std::env::temp_dir().join(format!("sq-proc-test-{}", std::process::id()));
        let root = dir.join("root");
        std::fs::create_dir_all(root.join("etc/ssl it")).unwrap();
        let cert = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        let with_key = format!("-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----\n{}", cert);
        std::fs::write(root.join("etc/ssl it/real.pem"), &with_key).unwrap();
        std::fs::write(root.join("acme.json"), "{\n \"certificate\": \"QUJD\",\n \"key\": \"SECRET\"\n}").unwrap();
        std::os::unix::fs::symlink("/etc/ssl it/real.pem", root.join("etc/link.pem")).unwrap();
        let q = util::shell_single_quote;
        let run = |args: &[String]| {
            let args: Vec<String> = args.iter().map(|a| q(a)).collect();
            util::exec(&format!("sh -c {} sh {}", q(READ_FILES), args.join(" ")), false, false).1
        };
        let files = |mode: &str, patterns: &[String]| read_files_with(root.to_str().unwrap(), mode, patterns, &run);
        let read = |mode: &str, pattern: &str| {
            let found = files(mode, &[pattern.to_string()]);
            assert!(!found.cut, "{}", pattern);
            found.list.into_iter().map(|f| (f.path, f.content)).collect::<Vec<_>>()
        };
        assert_eq!(read("cert", "/etc/link.pem"), [("/etc/link.pem".to_string(), cert.to_string())]);
        assert_eq!(read("cert", "/etc/ssl it/*.pem"), [("/etc/ssl it/real.pem".to_string(), cert.to_string())]);
        assert_eq!(read("text", "/etc/ssl it/*.pem"), [("/etc/ssl it/real.pem".to_string(), with_key)]);
        assert_eq!(read("acme", "/acme.json"), [("/acme.json".to_string(), "\"certificate\": \"QUJD\"\n".to_string())]);
        assert!(read("cert", "/nothing/*").is_empty());

        // a folder that is a link: `/conf` of the container, not of this server
        let link = |target: &str, name: &str| std::os::unix::fs::symlink(target, root.join(name)).unwrap();
        std::fs::create_dir_all(root.join("conf/sites")).unwrap();
        std::fs::write(root.join("conf/sites/a.conf"), "a").unwrap();
        std::fs::write(dir.join("outside.conf"), "of the server").unwrap();
        link("/conf", "etc/web");
        link("../conf/sites/a.conf", "etc/b.conf");
        link(dir.to_str().unwrap(), "etc/out");
        link("round.conf", "etc/round.conf");
        assert_eq!(read("text", "/etc/web/sites/*.conf"), [("/etc/web/sites/a.conf".to_string(), "a".to_string())]);
        assert_eq!(read("text", "/etc/web/sites/a.conf"), [("/etc/web/sites/a.conf".to_string(), "a".to_string())]);
        assert_eq!(read("text", "/etc/b.conf"), [("/etc/b.conf".to_string(), "a".to_string())]);
        for nothing in ["/etc/out/*.conf", "/etc/out/outside.conf", "/etc/web/../../outside.conf", "/etc/round.conf"] {
            assert!(read("text", nothing).is_empty(), "{}", nothing);
        }

        // a file that writes the line in front of another one: an account can't put words into a file of root
        let line = |mark: &str, what: &str| format!("a\n{} {}\n", mark, what);
        for forged in [line("@@sq-file", "/etc/b.conf\t/etc/b.conf"), line("", "file /etc/b.conf\t/etc/b.conf"), line("", "end")] {
            std::fs::write(root.join("conf/forged"), &forged).unwrap();
            assert_eq!(read("text", "/conf/forged"), [("/conf/forged".to_string(), forged)]);
        }
        let marks = std::cell::RefCell::new(Vec::new());
        let noted = |args: &[String]| {
            marks.borrow_mut().push(args[0].clone());
            run(args)
        };
        (0..2).for_each(|_| assert!(!read_files_with(root.to_str().unwrap(), "text", &["/etc/b.conf".to_string()], &noted).cut));
        let marks = marks.into_inner();
        assert!(marks[0] != marks[1] && marks.iter().all(|m| m.len() == 32), "{:?}", marks);

        // more than it reads, or a file that is too long: that is said
        for i in 0..2_050 {
            std::fs::write(root.join(format!("conf/{}.x", i)), "x").unwrap();
        }
        let found = files("text", &["/conf/*.x".to_string()]);
        assert_eq!((found.list.len(), found.cut), (2_000, true));
        std::fs::write(root.join("conf/long"), "x".repeat(300_000)).unwrap();
        let found = files("text", &["/conf/long".to_string(), "/etc/b.conf".to_string()]);
        assert_eq!((found.list.len(), found.cut), (2, true));
        // the limits hold for all parts together, not for each of them. The patterns are long, the paths are not: macOS
        // has no path with more than 1,023 bytes
        std::fs::create_dir(root.join("part")).unwrap();
        std::fs::write(root.join("part/big"), "y".repeat(200_000)).unwrap();
        let long = |last: &str| format!("/part/{}{}", "*".repeat(2_000), last);
        let patterns = vec![long("big"); 100];
        assert!(portions(&patterns).len() > 3);
        let found = files("text", &patterns);
        let size: usize = found.list.iter().map(|f| f.content.len()).sum();
        assert!(found.cut && (MAX_BYTES - 600_000..=MAX_BYTES).contains(&size), "{} files, {} bytes", found.list.len(), size);
        // the number of files the same way, with a stand-in for the script that finds 50 for each pattern
        let asked = std::cell::RefCell::new(Vec::new());
        let fifty_each = |args: &[String]| {
            let (mark, most) = (&args[0], args[3].parse::<usize>().unwrap());
            asked.borrow_mut().push(most);
            let all: Vec<String> = args[5..].iter().flat_map(|p| vec![format!("\n{} file {}\t/x\nx", mark, p); 50]).collect();
            all.iter().take(most).cloned().collect::<String>() + &if all.len() > most { String::new() } else { format!("\n{} end\n", mark) }
        };
        let found = read_files_with("", "text", &vec![long("x"); 60], &fifty_each);
        assert_eq!((found.list.len(), found.cut), (MAX_FOUND, true));
        assert_eq!(asked.into_inner(), [MAX_FOUND, MAX_FOUND - 29 * 50]);

        // more paths than fit into one command
        let many: Vec<String> = (0..1_999).map(|i| format!("/{}/{}", "folder".repeat(20), i)).chain(["/etc/b.conf".to_string()]).collect();
        let found = files("text", &many);
        assert_eq!((found.list.len(), found.cut), (1, false));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn test_portions_of_a_long_list() {
        assert!(portions(&[]).is_empty());
        let paths: Vec<String> = (0..5_000).map(|i| format!("/srv/{}/{}", "x".repeat(50), i)).chain(["y".repeat(5_000)]).collect();
        let parts = portions(&paths);
        assert!(parts.len() > 5 && parts.iter().all(|p| p.iter().map(|w| w.len() + 3).sum::<usize>() < 100_000));
        assert_eq!(parts.concat(), paths[..5_000]);
    }
}

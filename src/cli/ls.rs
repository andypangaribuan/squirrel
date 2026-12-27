/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

use crate::{color, util};
use std::collections::{HashMap, HashSet};
use std::fs::{self, Metadata};
use std::io::{ErrorKind, IsTerminal};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

const RESET: &str = "\x1b[0m";
const BOLD_RED: &str = "\x1b[1;91m";
const BRIGHT_RED: &str = "\x1b[91m";
const BOLD_CYAN: &str = "\x1b[1;96m";
const BRIGHT_CYAN: &str = "\x1b[96m";
const BOLD_BLUE: &str = "\x1b[1;94m";
const BRIGHT_BLUE: &str = "\x1b[94m";
const BRIGHT_GREEN: &str = "\x1b[92m";
const BRIGHT_YELLOW: &str = "\x1b[93m";
const BRIGHT_MAGENTA: &str = "\x1b[95m";
const BRIGHT_WHITE: &str = "\x1b[97m";
const BOLD_WHITE: &str = "\x1b[1;97m";
const LIGHT_GRAY: &str = "\x1b[37m";

pub fn run(args: &[String]) {
    let mut target = ".".to_string();
    let mut max_depth: usize = 1;
    let mut calc_size = false;
    let mut has_positional = false;

    for arg in args {
        if arg == "-h" || arg == "--help" {
            print_help();
            return;
        } else if arg == "--size" {
            calc_size = true;
        } else if let Some(rest) = arg.strip_prefix("--d") {
            match rest.parse::<usize>() {
                Ok(n) if n >= 1 => max_depth = n,
                _ => {
                    eprintln!("ls: invalid depth option '{}' (expected --d<number>, e.g. --d2)", arg);
                    std::process::exit(1);
                }
            }
        } else if arg.starts_with('-') {
            eprintln!("ls: unknown option '{}'\nrun 'sq ls --help' for usage", arg);
            std::process::exit(1);
        } else if !has_positional {
            target = arg.clone();
            has_positional = true;
        } else {
            eprintln!("ls: unexpected extra argument '{}'", arg);
            std::process::exit(1);
        }
    }

    let target_path = Path::new(&target);
    let target_lstat = match fs::symlink_metadata(target_path) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("ls: cannot access '{}': {}", target, e);
            std::process::exit(1);
        }
    };

    // Follow top-level symlink if it points to a directory (e.g. /tmp -> /private/tmp on macOS)
    let is_root_dir = target_path.is_dir();
    let use_color = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();

    let display_path = if is_root_dir {
        let abs = fs::canonicalize(target_path).unwrap_or_else(|_| target_path.to_path_buf());
        let abs_str = sanitize_display(&abs.to_string_lossy());
        if let Ok(home) = std::env::var("HOME") {
            let home_trimmed = home.trim_end_matches('/');
            if !home_trimmed.is_empty()
                && let Some(stripped) = abs_str.strip_prefix(home_trimmed)
                && (stripped.is_empty() || stripped.starts_with('/'))
            {
                format!("~{}", stripped)
            } else {
                abs_str
            }
        } else {
            abs_str
        }
    } else {
        sanitize_display(&target)
    };

    let mut ctx = WalkContext {
        max_depth,
        use_color,
        calc_size,
        dir_size_cache: HashMap::new(),
        rows: Vec::new(),
        dir_count: 0,
        file_count: 0,
        total: DirSize::default(),
        root_failed: false,
    };

    if is_root_dir {
        if calc_size {
            ctx.total = ctx.get_dir_size(target_path, 0);
        }
        ctx.walk_dir(target_path, 1, "");
        if ctx.root_failed {
            std::process::exit(1);
        }
        if calc_size && let Some(&cached) = ctx.dir_size_cache.get(target_path) {
            ctx.total = cached;
        }
    } else {
        ctx.file_count = 1;
        ctx.total.bytes = target_lstat.len();
        let sz_str = format_size(target_lstat.len(), use_color);
        let name = target_path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| target.clone());
        let nm_str = format_name(&name, &target_lstat, target_path, use_color);
        ctx.rows.push((sz_str, nm_str));
    }

    let d_label = if ctx.dir_count == 1 { "dir" } else { "dirs" };
    let f_label = if ctx.file_count == 1 { "file" } else { "files" };
    let mut summary = format!("{} {}, {} {}", ctx.dir_count, d_label, ctx.file_count, f_label);
    if ctx.file_count > 0 || (calc_size && ctx.dir_count > 0) || ctx.total.incomplete {
        summary.push_str(&format!(" · {}", ctx.total.in_words()));
    }

    println!("{} {}", paint(BOLD_CYAN, &display_path, use_color), paint(LIGHT_GRAY, &format!("({})", summary), use_color));

    if ctx.rows.is_empty() {
        println!("{}", paint(LIGHT_GRAY, "(empty)", use_color));
        return;
    }

    let size_hdr = format!("{:>8}", "SIZE");
    println!("{}  {}", paint(BOLD_WHITE, &size_hdr, use_color), paint(BOLD_WHITE, "NAME", use_color));
    for (sz_str, nm_str) in ctx.rows {
        println!("{}  {}", sz_str, nm_str);
    }
    if ctx.total.incomplete {
        eprintln!("ls: some folders can't be read by this user (try sudo): ? is an unknown size, ≥ is at least that much");
    }
}

/// The size of everything in a folder, as far as this user can see it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct DirSize {
    bytes: u64,
    /// Something in it can't be read: the real size is more than `bytes`, nobody knows how much.
    incomplete: bool,
}

impl DirSize {
    fn add(&mut self, other: DirSize) {
        self.bytes = self.bytes.saturating_add(other.bytes);
        self.incomplete |= other.incomplete;
    }

    /// For the column: `1.2 MB`, `≥1.2 MB`, `?`.
    fn in_column(self, use_color: bool) -> String {
        match (self.incomplete, self.bytes) {
            (false, bytes) => format_size(bytes, use_color),
            (true, 0) => paint(LIGHT_GRAY, &format!("{:>8}", "?"), use_color),
            (true, bytes) => {
                let (text, unit) = human_size_parts(bytes);
                paint(size_color(unit), &format!("{:>8}", format!("≥{}", text)), use_color)
            }
        }
    }

    fn in_words(self) -> String {
        match (self.incomplete, self.bytes) {
            (false, bytes) => human_size(bytes),
            (true, 0) => "size unknown".to_string(),
            (true, bytes) => format!("at least {}", human_size(bytes)),
        }
    }
}

struct WalkContext {
    max_depth: usize,
    use_color: bool,
    calc_size: bool,
    dir_size_cache: HashMap<PathBuf, DirSize>,
    rows: Vec<(String, String)>,
    dir_count: usize,
    file_count: usize,
    total: DirSize,
    root_failed: bool,
}

impl WalkContext {
    /// Iterative post-order directory size calculation: closes each ReadDir immediately (zero FD exhaustion)
    /// and tracks visited (dev, ino) pairs on Unix to avoid bind-mount loops and hardlink double-counting.
    fn get_dir_size(&mut self, root: &Path, root_depth: usize) -> DirSize {
        if let Some(&cached) = self.dir_size_cache.get(root) {
            return cached;
        }

        enum Frame {
            Enter(PathBuf, usize),
            Exit(PathBuf, usize, Vec<PathBuf>, DirSize),
        }

        #[cfg(unix)]
        let mut visited_dirs: HashSet<(u64, u64)> = HashSet::new();
        #[cfg(unix)]
        let mut seen_hardlinks: HashSet<(u64, u64)> = HashSet::new();

        let mut local_sizes: HashMap<PathBuf, DirSize> = HashMap::new();
        let mut stack: Vec<Frame> = vec![Frame::Enter(root.to_path_buf(), root_depth)];

        while let Some(frame) = stack.pop() {
            match frame {
                Frame::Enter(dir, depth) => {
                    if let Some(&cached) = self.dir_size_cache.get(&dir) {
                        local_sizes.insert(dir, cached);
                        continue;
                    }
                    #[cfg(unix)]
                    if let Ok(meta) = fs::metadata(&dir)
                        && !visited_dirs.insert((meta.dev(), meta.ino()))
                    {
                        local_sizes.insert(dir, DirSize::default());
                        continue;
                    }

                    let mut direct = DirSize::default();
                    let mut child_dirs: Vec<PathBuf> = Vec::new();

                    // what was deleted in the meantime has no size; anything else that can't be read has an unknown one
                    match fs::read_dir(&dir) {
                        Ok(entries) => {
                            for entry in entries {
                                let (p, meta) = match entry.and_then(|e| Ok((e.path(), fs::symlink_metadata(e.path())?))) {
                                    Ok(found) => found,
                                    Err(e) => {
                                        direct.incomplete |= e.kind() != ErrorKind::NotFound;
                                        continue;
                                    }
                                };
                                if meta.file_type().is_dir() {
                                    child_dirs.push(p);
                                } else {
                                    #[cfg(unix)]
                                    if meta.nlink() > 1 && !seen_hardlinks.insert((meta.dev(), meta.ino())) {
                                        continue;
                                    }
                                    direct.bytes = direct.bytes.saturating_add(meta.len());
                                }
                            }
                        }
                        Err(e) => direct.incomplete = e.kind() != ErrorKind::NotFound,
                    }

                    // Drop ReadDir before descending into children
                    let children_for_exit = child_dirs.clone();
                    stack.push(Frame::Exit(dir, depth, children_for_exit, direct));
                    for child in child_dirs {
                        stack.push(Frame::Enter(child, depth + 1));
                    }
                }
                Frame::Exit(dir, depth, child_dirs, direct) => {
                    let mut total = direct;
                    for child in child_dirs {
                        total.add(local_sizes.remove(&child).or_else(|| self.dir_size_cache.get(&child).copied()).unwrap_or_default());
                    }
                    if depth <= self.max_depth {
                        self.dir_size_cache.insert(dir.clone(), total);
                    }
                    local_sizes.insert(dir, total);
                }
            }
        }

        local_sizes.get(root).copied().or_else(|| self.dir_size_cache.get(root).copied()).unwrap_or_default()
    }

    /// A line in the list that is not an entry, but says why there is none.
    fn push_note(&mut self, depth: usize, prefix: &str, note: &str) {
        let connector = if depth == 1 { String::new() } else { format!("{}└── ", prefix) };
        self.rows.push((
            paint(LIGHT_GRAY, &format!("{:>8}", "-"), self.use_color),
            paint(LIGHT_GRAY, &format!("{}({})", connector, note), self.use_color),
        ));
    }

    fn walk_dir(&mut self, dir_path: &Path, depth: usize, prefix: &str) {
        let entries = match fs::read_dir(dir_path) {
            Ok(rd) => rd,
            Err(e) => {
                if depth == 1 {
                    eprintln!("ls: cannot open directory '{}': {}", dir_path.display(), e);
                    self.root_failed = true;
                    return;
                }
                self.push_note(depth, prefix, &e.kind().to_string());
                return;
            }
        };

        let mut dirs: Vec<(String, PathBuf, Metadata)> = Vec::new();
        let mut files: Vec<(String, PathBuf, Metadata)> = Vec::new();
        let mut unreadable: Vec<ErrorKind> = Vec::new();

        for entry in entries.flatten() {
            let p = entry.path();
            let meta = match fs::symlink_metadata(&p) {
                Ok(meta) => meta,
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => {
                    // a folder without the x permission: its names can be listed, but not what they are
                    unreadable.push(e.kind());
                    continue;
                }
            };
            let name = entry.file_name().to_string_lossy().to_string();
            if meta.file_type().is_dir() {
                dirs.push((name, p, meta));
            } else {
                files.push((name, p, meta));
            }
        }

        dirs.sort_by_cached_key(|(name, _, _)| (name.to_lowercase(), name.clone()));
        files.sort_by_cached_key(|(name, _, _)| (name.to_lowercase(), name.clone()));

        let mut ordered = dirs;
        ordered.extend(files);

        let total_items = ordered.len() + usize::from(!unreadable.is_empty());
        for (idx, (name, path, meta)) in ordered.into_iter().enumerate() {
            let is_last = idx + 1 == total_items;
            let is_dir = meta.file_type().is_dir();

            let sz_str = if is_dir {
                self.dir_count += 1;
                if self.calc_size {
                    self.get_dir_size(&path, depth).in_column(self.use_color)
                } else {
                    paint(LIGHT_GRAY, &format!("{:>8}", "-"), self.use_color)
                }
            } else {
                self.file_count += 1;
                self.total.add(DirSize { bytes: meta.len(), incomplete: false });
                format_size(meta.len(), self.use_color)
            };

            let (tree_prefix, child_prefix) = if depth == 1 {
                (String::new(), String::new())
            } else {
                let connector = if is_last { "└── " } else { "├── " };
                let tp = paint(LIGHT_GRAY, &format!("{}{}", prefix, connector), self.use_color);
                let cp = format!("{}{}", prefix, if is_last { "    " } else { "│   " });
                (tp, cp)
            };

            let nm_str = format_name(&name, &meta, &path, self.use_color);
            self.rows.push((sz_str, format!("{}{}", tree_prefix, nm_str)));

            if is_dir && depth < self.max_depth {
                self.walk_dir(&path, depth + 1, &child_prefix);
            }
        }
        if let Some(why) = unreadable.first() {
            let label = if unreadable.len() == 1 { "entry" } else { "entries" };
            self.push_note(depth, prefix, &format!("{} {}: {}", unreadable.len(), label, why));
        }
    }
}

fn sanitize_display(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { '?' } else { c }).collect()
}

fn paint(code: &str, text: &str, use_color: bool) -> String {
    if use_color { format!("{}{}{}", code, text, RESET) } else { text.to_string() }
}

fn human_size_parts(num: u64) -> (String, &'static str) {
    let mut val = num as f64;
    let units = ["B", "KB", "MB", "GB", "TB", "PB"];
    for (idx, &unit) in units.iter().enumerate() {
        let is_last = idx + 1 == units.len();
        if unit == "B" {
            if num < 1024 {
                return (format!("{} B", num), unit);
            }
            val /= 1024.0;
            continue;
        }
        // Promote to the next unit if rounding to integer would print "1024 <unit>"
        if val < 9.95 {
            return (format!("{:.1} {}", val, unit), unit);
        }
        if val < 1023.5 || is_last {
            return (format!("{:.0} {}", val, unit), unit);
        }
        val /= 1024.0;
    }
    (format!("{} B", num), "B")
}

fn human_size(num: u64) -> String {
    human_size_parts(num).0
}

fn size_color(unit: &str) -> &'static str {
    match unit {
        "B" => LIGHT_GRAY,
        "KB" => BRIGHT_CYAN,
        "MB" => BRIGHT_YELLOW,
        "GB" => BRIGHT_RED,
        _ => BOLD_RED,
    }
}

fn format_size(num: u64, use_color: bool) -> String {
    let (text, unit) = human_size_parts(num);
    paint(size_color(unit), &format!("{:>8}", text), use_color)
}

fn is_executable(meta: &Metadata) -> bool {
    #[cfg(unix)]
    {
        meta.file_type().is_file() && (meta.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        false
    }
}

fn format_name(name: &str, meta: &Metadata, path: &Path, use_color: bool) -> String {
    let safe_name = sanitize_display(name);
    let is_hidden = name.starts_with('.');
    let ft = meta.file_type();
    if ft.is_dir() {
        let code = if is_hidden { BRIGHT_BLUE } else { BOLD_BLUE };
        return paint(code, &format!("{}/", safe_name), use_color);
    }
    if ft.is_symlink() {
        if let Ok(target) = fs::read_link(path) {
            let safe_target = sanitize_display(&target.to_string_lossy());
            return format!(
                "{} {} {}",
                paint(BRIGHT_MAGENTA, &safe_name, use_color),
                paint(LIGHT_GRAY, "->", use_color),
                paint(BRIGHT_WHITE, &safe_target, use_color)
            );
        }
        return paint(BRIGHT_MAGENTA, &safe_name, use_color);
    }
    if is_executable(meta) {
        return paint(BRIGHT_GREEN, &safe_name, use_color);
    }
    if is_hidden {
        return paint(LIGHT_GRAY, &safe_name, use_color);
    }
    paint(BRIGHT_WHITE, &safe_name, use_color)
}

fn print_help() {
    let arguments = color::bold_green("arguments:");
    let options = color::bold_green("options:");
    let examples = color::bold_green("examples:");
    util::print(format!(
        r#"
info : show files and directories in a tree-formatted list
usage: sq ls [path] [options]

{arguments}
  path          target directory or file path (default: .)

{options}
  --d<number>   number of directory levels to display (default: 1)
  --size        calculate and display recursive directory sizes; what this user can't read is not counted:
                ? is an unknown size, ≥1.2 MB is at least 1.2 MB
  -h, --help    show this help message

{examples}
  sq ls                       list current directory (1 level)
  sq ls --d2                  list current directory 2 levels deep
  sq ls rnd/dbox              list target directory (1 level)
  sq ls rnd/dbox --d2         list target directory 2 levels deep
  sq ls --size                list current directory with directory sizes
  sq ls rnd/dbox --d2 --size  list target directory 2 levels deep with sizes"#
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_human_size_parts() {
        assert_eq!(human_size_parts(0), ("0 B".to_string(), "B"));
        assert_eq!(human_size_parts(512), ("512 B".to_string(), "B"));
        assert_eq!(human_size_parts(1024), ("1.0 KB".to_string(), "KB"));
        assert_eq!(human_size_parts(1536), ("1.5 KB".to_string(), "KB"));
        assert_eq!(human_size_parts(10 * 1024), ("10 KB".to_string(), "KB"));
        // Must promote instead of displaying "1024 KB"
        assert_eq!(human_size_parts(1_048_452), ("1.0 MB".to_string(), "MB"));
        assert_eq!(human_size_parts(5 * 1024 * 1024), ("5.0 MB".to_string(), "MB"));
        assert_eq!(human_size_parts(2 * 1024 * 1024 * 1024), ("2.0 GB".to_string(), "GB"));
    }

    /// A walk as `sq ls <dir> --size --d<depth>` does it: the total, and the rows without colors.
    fn walk(dir: &Path, max_depth: usize) -> (DirSize, Vec<String>) {
        let mut ctx = WalkContext {
            max_depth,
            use_color: false,
            calc_size: true,
            dir_size_cache: HashMap::new(),
            rows: Vec::new(),
            dir_count: 0,
            file_count: 0,
            total: DirSize::default(),
            root_failed: false,
        };
        let total = ctx.get_dir_size(dir, 0);
        ctx.walk_dir(dir, 1, "");
        (total, ctx.rows.into_iter().map(|(size, name)| format!("{} {}", size, name)).collect())
    }

    #[test]
    fn test_size_of_folders_that_cannot_be_read() {
        // SAFETY: geteuid() takes no arguments and can't fail.
        if unsafe { libc::geteuid() } == 0 {
            return eprintln!("skipped: root can read every folder");
        }
        let tmp = crate::temp::TempDir::new().unwrap();
        let root = tmp.path().join("root");
        let chmod = |dir: &str, mode: u32| fs::set_permissions(root.join(dir), fs::Permissions::from_mode(mode)).unwrap();
        for (dir, bytes) in [("open", 3 * 1024), ("closed", 5000), ("part", 7 * 1024), ("part/closed", 5000), ("names", 5000)] {
            fs::create_dir_all(root.join(dir)).unwrap();
            fs::write(root.join(dir).join("file"), vec![0; bytes]).unwrap();
        }
        let complete = walk(&root, 1);
        chmod("closed", 0o000);
        chmod("part/closed", 0o000);
        chmod("names", 0o444); // the names in it can be listed, the files not looked at
        let shallow = walk(&root, 1);
        let deep = walk(&root, 3);
        let names = walk(&root.join("names"), 1);
        ["closed", "part/closed", "names"].iter().for_each(|dir| chmod(dir, 0o755));

        assert_eq!(complete.0, DirSize { bytes: 10 * 1024 + 15000, incomplete: false });
        assert_eq!(complete.1, ["  4.9 KB closed/", "  4.9 KB names/", "  3.0 KB open/", "   12 KB part/"]);
        assert_eq!(shallow.0, DirSize { bytes: 10 * 1024, incomplete: true });
        assert_eq!(shallow.1, ["       ? closed/", "       ? names/", "  3.0 KB open/", " ≥7.0 KB part/"]);
        assert_eq!(
            deep.1,
            [
                "       ? closed/",
                "       - └── (permission denied)",
                "       ? names/",
                "       - └── (1 entry: permission denied)",
                "  3.0 KB open/",
                "  3.0 KB └── file",
                " ≥7.0 KB part/",
                "       ? ├── closed/",
                "       - │   └── (permission denied)",
                "  7.0 KB └── file",
            ]
        );
        assert_eq!(names, (DirSize { bytes: 0, incomplete: true }, vec!["       - (1 entry: permission denied)".to_string()]));
    }

    #[test]
    fn test_dir_size_in_words() {
        let size = |bytes, incomplete| DirSize { bytes, incomplete }.in_words();
        assert_eq!(size(0, false), "0 B");
        assert_eq!(size(0, true), "size unknown");
        assert_eq!(size(1536, false), "1.5 KB");
        assert_eq!(size(1536, true), "at least 1.5 KB");
        // the widest value still fits the column
        assert_eq!(DirSize { bytes: 1000 * 1024, incomplete: true }.in_column(false), "≥1000 KB");
    }

    #[test]
    fn test_sanitize_display_strips_ansi_control_chars() {
        assert_eq!(sanitize_display("evil\x1b]52;c;abc\x07.txt"), "evil?]52;c;abc?.txt");
    }
}

/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! `sq linux docker` — container log size limits (`/etc/docker/daemon.json` log-opts) and log cleanup.
//!
//! Docker's default `json-file` log driver keeps every line forever, a classic way to fill a VPS disk.
//! `update` merges `max-size` / `max-file` into daemon.json (other keys are kept). The limits only apply to
//! containers created afterwards, so review lists containers that still log without a limit.

use super::sys::{self, Finding, PromptSpec, ValueKind};
use crate::{color, util};
use serde_json::{Map, Value};
use std::path::Path;

pub const DAEMON_JSON: &str = "/etc/docker/daemon.json";
const CMD: &str = "sq linux docker";
const FIX_UPDATE: &str = "sq linux docker update";
const FIX_CLEAN: &str = "sq linux docker clean";
const DEFAULT_MAX_SIZE: &str = "10M";
const DEFAULT_MAX_FILE: &str = "3";
const DEFAULT_TRUNCATE: &str = "100M";
const YES_NO: &[&str] = &["yes", "no"];

pub fn installed() -> bool {
    sys::command_exists("dockerd") || sys::command_exists("docker")
}

/// Run a docker CLI command directly (docker group) or via passwordless sudo.
fn docker_out(args: &str) -> Option<String> {
    let (is_err, out) = util::exec(&format!("docker {} 2>/dev/null", args), false, false);
    if !is_err {
        return Some(out);
    }
    sys::exec_root_noninteractive(&format!("docker {}", args))
}

// ---------------------------------------------------------------------------------------------------------------------
// Disk usage (`docker system df`), shared with `sq linux disk`
// ---------------------------------------------------------------------------------------------------------------------

/// `docker system df` per type, except unused images (see `unused_image_bytes`). The types are kept apart because
/// a plain `docker system prune` removes less (only dangling images / build cache) than `PRUNE_CMD`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DockerUsage {
    pub total: u64,
    /// Space freed by removing the images no container uses (dangling and tagged): their layers that no other image
    /// shares. Not Docker's own "reclaimable" column, which older Docker versions overstate.
    pub images: u64,
    /// Writable layers of stopped containers.
    pub containers: u64,
    /// Build cache not in use.
    pub build_cache: u64,
    /// Volumes no container uses: holds data, so sq only reports it and never deletes it.
    pub volumes: u64,
}

/// `docker system prune -a -f`: stopped containers, unused networks, every image no container uses, all build cache.
/// Volumes are kept.
pub const PRUNE_CMD: &str = "docker system prune -a -f";

impl DockerUsage {
    /// What `PRUNE_CMD` frees (at least: images of the stopped containers it removes go too).
    pub fn prunable(&self) -> u64 {
        self.images + self.containers + self.build_cache
    }

    /// `unused images 3.5G, build cache 200.0M` (non-zero parts only).
    pub fn prunable_parts(&self) -> String {
        [("unused images", self.images), ("stopped containers", self.containers), ("build cache", self.build_cache)]
            .iter()
            .filter(|(_, v)| *v > 0)
            .map(|(k, v)| format!("{} {}", k, sys::format_size(*v)))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Docker prints decimal sizes: `0B`, `12.3kB`, `512MB`, `1.234GB`.
pub fn parse_docker_size(raw: &str) -> Option<u64> {
    let s = raw.trim();
    let idx = s.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(s.len());
    let num: f64 = s[..idx].parse().ok()?;
    let mult = match s[idx..].trim().to_ascii_lowercase().as_str() {
        "b" | "" => 1.0,
        "kb" => 1e3,
        "mb" => 1e6,
        "gb" => 1e9,
        "tb" => 1e12,
        _ => return None,
    };
    Some((num * mult).round() as u64)
}

/// Parse `docker system df --format '{{.Type}}\t{{.Size}}\t{{.Reclaimable}}'` lines (`Images\t1.2GB\t300MB (25%)`).
pub fn parse_system_df(out: &str) -> DockerUsage {
    let mut u = DockerUsage::default();
    for line in out.lines() {
        let mut cols = line.split('\t');
        let (Some(kind), Some(size), Some(recl)) = (cols.next(), cols.next(), cols.next()) else {
            continue;
        };
        u.total += parse_docker_size(size).unwrap_or(0);
        let recl = parse_docker_size(recl.split(" (").next().unwrap_or("")).unwrap_or(0);
        match kind.trim().to_ascii_lowercase().as_str() {
            "images" => u.images += recl,
            "containers" => u.containers += recl,
            "build cache" => u.build_cache += recl,
            "local volumes" => u.volumes += recl,
            _ => {}
        }
    }
    u
}

/// What removing the images no container uses frees, from `docker system df -v --format '{{json .}}'`: the sum of
/// their unique sizes. Docker < 29 reports as "reclaimable" every layer shared between images (a common base such
/// as debian or alpine), even when only images in use share it: `docker system prune -a` then frees 0B while
/// `docker system df` keeps showing GBs. A layer shared only by unused images is freed too but not counted here,
/// so this is a lower bound: it never promises space a prune can't free. Unknown counts or sizes count as in use.
pub fn unused_image_bytes(verbose_json: &str) -> u64 {
    let Ok(v) = serde_json::from_str::<Value>(verbose_json.trim()) else {
        return 0;
    };
    let field = |img: &Value, key: &str| img.get(key).and_then(Value::as_str).unwrap_or("").to_string();
    v.get("Images")
        .and_then(Value::as_array)
        .map(|images| {
            images
                .iter()
                .filter(|img| field(img, "Containers").trim() == "0")
                .filter_map(|img| parse_docker_size(&field(img, "UniqueSize")))
                .sum()
        })
        .unwrap_or(0)
}

pub fn usage() -> Option<DockerUsage> {
    let mut u = docker_out("system df --format '{{.Type}}\t{{.Size}}\t{{.Reclaimable}}'").map(|o| parse_system_df(&o))?;
    u.images = docker_out("system df -v --format '{{json .}}'").map(|o| unused_image_bytes(&o)).unwrap_or(0);
    Some(u)
}

// ---------------------------------------------------------------------------------------------------------------------
// daemon.json & containers
// ---------------------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogConfig {
    pub driver: String,
    pub max_size: Option<String>,
    pub max_file: Option<String>,
}

/// Effective daemon logging defaults from daemon.json (json-file when unset).
pub fn log_config(doc: Option<&Value>) -> LogConfig {
    let driver = doc.and_then(|d| d.get("log-driver")).and_then(Value::as_str).unwrap_or("json-file").to_string();
    let opt = |k: &str| doc.and_then(|d| d.get("log-opts")).and_then(|o| o.get(k)).and_then(Value::as_str).map(String::from);
    LogConfig { driver, max_size: opt("max-size"), max_file: opt("max-file") }
}

/// daemon.json with `log-opts.max-size` / `max-file` set (docker requires string values); other keys are kept.
pub fn merge_log_opts(doc: Option<&Value>, max_size: &str, max_file: &str) -> Result<Value, String> {
    let mut root = match doc {
        Some(Value::Object(m)) => m.clone(),
        Some(_) => return Err(format!("{} is not a JSON object", DAEMON_JSON)),
        None => Map::new(),
    };
    let mut opts = match root.get("log-opts") {
        Some(Value::Object(m)) => m.clone(),
        Some(_) => return Err("\"log-opts\" in daemon.json is not an object".to_string()),
        None => Map::new(),
    };
    opts.insert("max-size".to_string(), Value::String(max_size.to_ascii_lowercase()));
    opts.insert("max-file".to_string(), Value::String(max_file.to_string()));
    root.insert("log-opts".to_string(), Value::Object(opts));
    Ok(Value::Object(root))
}

pub fn render_json(doc: &Value) -> String {
    format!("{}\n", serde_json::to_string_pretty(doc).unwrap_or_else(|_| "{}".to_string()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerLog {
    pub name: String,
    pub driver: String,
    pub max_size: Option<String>,
    pub path: String,
    pub bytes: Option<u64>,
}

/// Parse `docker inspect --format '{{.Name}}|{{.HostConfig.LogConfig.Type}}|{{index .HostConfig.LogConfig.Config "max-size"}}|{{.LogPath}}'`.
pub fn parse_inspect(out: &str) -> Vec<ContainerLog> {
    out.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.trim().splitn(4, '|').collect();
            if f.len() < 4 {
                return None;
            }
            let max = f[2].trim();
            Some(ContainerLog {
                name: f[0].trim_start_matches('/').to_string(),
                driver: f[1].to_string(),
                max_size: (!max.is_empty() && max != "<no value>").then(|| max.to_string()),
                path: f[3].trim().to_string(),
                bytes: None,
            })
        })
        .collect()
}

/// `stat -c '%s %n'` output → size per path.
fn parse_stat_sizes(out: &str) -> Vec<(String, u64)> {
    out.lines().filter_map(|l| l.split_once(' ').and_then(|(s, p)| Some((p.to_string(), s.parse().ok()?)))).collect()
}

fn read_containers() -> Option<Vec<ContainerLog>> {
    let ids = docker_out("ps -aq")?;
    let ids: Vec<&str> = ids.split_whitespace().collect();
    if ids.is_empty() {
        return Some(Vec::new());
    }
    let format = r#"'{{.Name}}|{{.HostConfig.LogConfig.Type}}|{{index .HostConfig.LogConfig.Config "max-size"}}|{{.LogPath}}'"#;
    let mut list = parse_inspect(&docker_out(&format!("inspect --format {} {}", format, ids.join(" ")))?);
    let paths: Vec<String> = list.iter().filter(|c| !c.path.is_empty()).map(|c| util::shell_single_quote(&c.path)).collect();
    // `; exit 0`: one missing log file (deleted by hand) must not hide the sizes of all the others.
    let script = format!("stat -c '%s %n' {} 2>/dev/null; exit 0", paths.join(" "));
    if !paths.is_empty()
        && let Some(out) = sys::exec_root_noninteractive(&format!("sh -c {}", util::shell_single_quote(&script)))
    {
        let sizes = parse_stat_sizes(&out);
        for c in list.iter_mut() {
            c.bytes = sizes.iter().find(|(p, _)| *p == c.path).map(|(_, s)| *s);
        }
    }
    Some(list)
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct DockerState {
    pub installed: bool,
    pub running: bool,
    /// Parsed daemon.json; `None` when the file doesn't exist.
    pub daemon_json: Option<Value>,
    pub daemon_json_error: Option<String>,
    /// `None` when the docker CLI is not reachable (needs root or the docker group).
    pub containers: Option<Vec<ContainerLog>>,
    /// Root reads work (log files are root-only): unknown sizes then mean missing files, not missing rights.
    pub root_reads: bool,
}

impl DockerState {
    pub fn log_config(&self) -> LogConfig {
        log_config(self.daemon_json.as_ref())
    }

    fn rotating_driver(&self) -> bool {
        matches!(self.log_config().driver.as_str(), "json-file" | "local")
    }
}

pub fn load_state() -> DockerState {
    let mut s = DockerState { installed: installed(), running: sys::unit_active("docker"), ..Default::default() };
    if !s.installed {
        return s;
    }
    if Path::new(DAEMON_JSON).exists() {
        match sys::read_file_maybe_root(DAEMON_JSON).map(|c| serde_json::from_str::<Value>(&c)) {
            Some(Ok(v)) => s.daemon_json = Some(v),
            Some(Err(e)) => s.daemon_json_error = Some(format!("not valid JSON: {}", e)),
            None => s.daemon_json_error = Some("unreadable without root".to_string()),
        }
    }
    s.containers = if s.running { read_containers() } else { None };
    s.root_reads = sys::root_reads_available();
    s
}

// ---------------------------------------------------------------------------------------------------------------------
// Rendering & review (pure)
// ---------------------------------------------------------------------------------------------------------------------

fn unlimited(c: &ContainerLog) -> bool {
    c.driver == "json-file" && c.max_size.is_none()
}

pub fn review(s: &DockerState) -> Vec<Finding> {
    if !s.installed {
        return vec![sys::info("Docker is not installed (skipped)")];
    }
    let mut f = Vec::new();
    if let Some(e) = &s.daemon_json_error {
        f.push(sys::fail(format!("{} is {}", DAEMON_JSON, e)));
        return f;
    }
    let cfg = s.log_config();
    match cfg.driver.as_str() {
        "json-file" => match &cfg.max_size {
            None => f.push(sys::fail("container logs are unlimited: log driver json-file without max-size").with_fix(FIX_UPDATE)),
            Some(size) => {
                f.push(sys::ok(format!("log-opts max-size={} max-file={}", size, cfg.max_file.clone().unwrap_or_else(|| "1".into()))));
            }
        },
        "local" => f.push(sys::ok(format!(
            "log driver local (rotates: max-size {}, max-file {})",
            cfg.max_size.clone().unwrap_or("20m".into()),
            cfg.max_file.clone().unwrap_or("5".into())
        ))),
        "journald" => f.push(sys::ok("log driver journald: the journal's limits apply (sq linux journal)")),
        other => f.push(sys::info(format!("log driver {}: logs leave this host or are not kept", other))),
    }

    match &s.containers {
        Some(list) => {
            let old: Vec<&str> = list.iter().filter(|c| unlimited(c)).map(|c| c.name.as_str()).collect();
            if !old.is_empty() && cfg.max_size.is_some() {
                f.push(sys::warn(format!(
                    "{} container(s) created before the limit still log without one: {} (recreate them, e.g. docker compose up -d --force-recreate)",
                    old.len(),
                    old.join(", ")
                )));
            }
            let unknown: Vec<&str> = list.iter().filter(|c| !c.path.is_empty() && c.bytes.is_none()).map(|c| c.name.as_str()).collect();
            if !unknown.is_empty() && !s.root_reads {
                f.push(sys::info("container log sizes need root (sudo without a password prompt, or run as root)"));
            } else if !unknown.is_empty() {
                f.push(sys::info(format!("log size unknown (file missing?): {}", unknown.join(", "))));
            }
            let total: u64 = list.iter().filter_map(|c| c.bytes).sum();
            if let Some(big) = list.iter().filter(|c| c.bytes.is_some()).max_by_key(|c| c.bytes) {
                let msg = format!(
                    "container logs use {} (largest: {} {})",
                    sys::format_size(total),
                    big.name,
                    sys::format_size(big.bytes.unwrap_or(0))
                );
                if total > 1024 * 1024 * 1024 { f.push(sys::warn(msg).with_fix(FIX_CLEAN)) } else { f.push(sys::info(msg)) }
            }
        }
        None if s.running => f.push(sys::info("container details need root or the docker group (run without --no-sudo)")),
        None => f.push(sys::info("docker service is not running")),
    }
    f
}

pub fn render_show(s: &DockerState) -> String {
    let mut lines = vec![format!("{} {}", color::bold_green("docker"), color::gray("container logs"))];
    if !s.installed {
        lines.push(sys::row("docker", color::gray("not installed")));
        return lines.join("\n");
    }
    lines.push(sys::row("service", if s.running { color::green("running") } else { color::yellow("not running") }));
    match &s.daemon_json_error {
        Some(e) => lines.push(sys::row("daemon.json", color::red(e))),
        None => {
            let cfg = s.log_config();
            lines.push(sys::row(
                "daemon.json",
                if s.daemon_json.is_some() { DAEMON_JSON.to_string() } else { color::gray("not present (defaults)") },
            ));
            lines.push(sys::row("log driver", cfg.driver.clone()));
            lines.push(sys::row("max-size", cfg.max_size.clone().map(|v| color::cyan(&v)).unwrap_or_else(|| color::yellow("unlimited"))));
            lines.push(sys::row("max-file", cfg.max_file.clone().unwrap_or_else(|| color::gray("1 (default)"))));
        }
    }
    if let Some(list) = &s.containers
        && !list.is_empty()
    {
        lines.push(String::new());
        let rows: Vec<Vec<String>> = list
            .iter()
            .map(|c| {
                vec![
                    c.name.clone(),
                    c.driver.clone(),
                    c.max_size.clone().unwrap_or_else(|| if unlimited(c) { color::yellow("unlimited") } else { color::gray("-") }),
                    c.bytes.map(sys::format_size).unwrap_or_else(|| color::gray("?")),
                ]
            })
            .collect();
        lines.extend(sys::table(&["container", "driver", "max-size", "log size"], &rows));
    }
    lines.join("\n")
}

/// Review entry used by `sq linux review` (all topics).
pub fn collect_review() -> Vec<Finding> {
    review(&load_state())
}

// ---------------------------------------------------------------------------------------------------------------------
// Actions
// ---------------------------------------------------------------------------------------------------------------------

pub fn run(args: &[String]) {
    match args.first().map(String::as_str) {
        None => run_show(&[]),
        Some("-h" | "--help" | "help") => print_help(),
        Some("show") => run_show(&args[1..]),
        Some("review") => run_review(&args[1..]),
        Some("update") => run_update(&args[1..]),
        Some("clean") => run_clean(&args[1..]),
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
    let opts = sys::parse_or_exit(CMD, args, &[], &["--no-sudo"]);
    if opts.help {
        return print_help();
    }
    sys::require_linux(false);
    sys::prepare_root_reads(opts.has("--no-sudo"));
    sys::print_review("docker", &collect_review());
}

/// docker log sizes use lowercase units (`10m`); prompts use sq's size format (`10M`).
fn to_prompt_size(v: &str) -> String {
    sys::normalize_size_input(v.trim_end_matches(['b', 'B'])).unwrap_or_else(|_| DEFAULT_MAX_SIZE.to_string())
}

fn run_update(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &["--max-size", "--max-file", "--restart"], &[]);
    if opts.help {
        return print_help();
    }
    let real = sys::require_linux(opts.dry_run);
    let state = if real {
        sys::prepare_root_reads(false);
        let s = load_state();
        if !s.installed {
            eprintln!("{} Docker is not installed: nothing to configure", color::bold_red("error:"));
            std::process::exit(1);
        }
        if let Some(e) = &s.daemon_json_error {
            eprintln!("{} {} is {}: fix it first", color::bold_red("error:"), DAEMON_JSON, e);
            std::process::exit(1);
        }
        if !s.rotating_driver() {
            println!(
                "{} log driver is {}: max-size / max-file only apply to json-file and local",
                color::yellow("⚠"),
                s.log_config().driver
            );
            return;
        }
        s
    } else {
        DockerState { installed: true, ..Default::default() }
    };

    let cfg = state.log_config();
    println!(
        "{}  log driver {} · max-size {} · max-file {}",
        color::bold_green("docker"),
        cfg.driver,
        cfg.max_size.clone().unwrap_or_else(|| "unlimited".into()),
        cfg.max_file.clone().unwrap_or_else(|| "1".into())
    );

    let Some(max_size) = sys::resolve_value(
        &opts,
        &PromptSpec {
            flag: "--max-size",
            label: "max-size",
            about: "rotate a container's log file at this size",
            hint: "10M, 50M, 100M",
            default: cfg.max_size.as_deref().map(to_prompt_size).unwrap_or_else(|| DEFAULT_MAX_SIZE.into()),
            kind: ValueKind::Size,
            optional: false,
        },
    ) else {
        return sys::cancelled();
    };
    let Some(max_file) = sys::resolve_value(
        &opts,
        &PromptSpec {
            flag: "--max-file",
            label: "max-file",
            about: "log files kept per container (max disk per container = max-size × max-file)",
            hint: "3, 5",
            default: cfg.max_file.clone().unwrap_or_else(|| DEFAULT_MAX_FILE.into()),
            kind: ValueKind::Int(1, 100),
            optional: false,
        },
    ) else {
        return sys::cancelled();
    };

    let merged = match merge_log_opts(state.daemon_json.as_ref(), &max_size, &max_file) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{} {}", color::bold_red("error:"), e);
            std::process::exit(1);
        }
    };
    if real && state.daemon_json.as_ref() == Some(&merged) {
        println!();
        println!("{} already up to date ({})", color::green("✓"), DAEMON_JSON);
        return;
    }
    let live_restore = merged.get("live-restore").and_then(Value::as_bool).unwrap_or(false);
    let restart_about = if live_restore {
        "restart dockerd now to apply (live-restore is on: containers keep running)"
    } else {
        "restart dockerd now to apply (running containers restart with it)"
    };
    let Some(restart) = sys::resolve_value(
        &opts,
        &PromptSpec {
            flag: "--restart",
            label: "restart docker",
            about: restart_about,
            hint: "no (apply at the next restart), yes",
            default: "no".into(),
            kind: ValueKind::Choice(YES_NO),
            optional: false,
        },
    ) else {
        return sys::cancelled();
    };

    let content = render_json(&merged);
    println!();
    println!("will write {} {}:", color::cyan(DAEMON_JSON), color::gray("(previous copy: daemon.json.sq-bak)"));
    println!("{}", color::gray(&sys::indent(content.trim_end())));
    if restart == "yes" {
        println!("then: {}", color::yellow(&sys::sudo("systemctl restart docker")));
    }
    if !sys::confirm_apply(&opts, "apply?") {
        return;
    }
    if !sys::sudo_validate() {
        std::process::exit(1);
    }
    let backup = format!("{}.sq-bak", DAEMON_JSON);
    if state.daemon_json.is_some() && !sys::run_shown(&sys::sudo(&format!("cp -a {} {}", DAEMON_JSON, backup))) {
        std::process::exit(1);
    }
    if let Err(e) = sys::write_root_file(DAEMON_JSON, &content) {
        eprintln!("{} {}", color::bold_red("error:"), e);
        std::process::exit(1);
    }
    println!("{} wrote {}", color::green("✓"), DAEMON_JSON);

    // `dockerd --validate` exists since Docker 23; skip quietly on older versions
    let (bad, out) = sys::exec_capture(&sys::sudo(&format!("dockerd --validate --config-file {}", DAEMON_JSON)));
    if bad && !out.contains("unknown flag") {
        let restore =
            if state.daemon_json.is_some() { format!("cp -a {} {}", backup, DAEMON_JSON) } else { format!("rm -f {}", DAEMON_JSON) };
        let _ = sys::exec_capture(&sys::sudo(&restore));
        eprintln!("{} dockerd rejected the config, previous file restored:\n{}", color::bold_red("error:"), sys::indent(out.trim()));
        std::process::exit(1);
    } else if !bad {
        println!("{} dockerd --validate: config is valid", color::green("✓"));
    }

    if restart == "yes" {
        if !sys::run_shown(&sys::sudo("systemctl restart docker")) {
            eprintln!("{} docker failed to restart: check journalctl -u docker", color::bold_red("error:"));
            std::process::exit(1);
        }
        println!("{} restarted docker", color::green("✓"));
    } else {
        println!("{} applies after: {}", color::gray("·"), color::yellow(&sys::sudo("systemctl restart docker")));
    }
    println!(
        "{} existing containers keep their old log settings until recreated (docker compose up -d --force-recreate)",
        color::gray("·")
    );
}

fn run_clean(args: &[String]) {
    let opts = sys::parse_or_exit(CMD, args, &["--larger-than"], &[]);
    if opts.help {
        return print_help();
    }
    let real = sys::require_linux(opts.dry_run);
    let containers = if real {
        sys::prepare_root_reads(false);
        match load_state().containers {
            Some(c) => c,
            None => {
                eprintln!("{} cannot list containers (docker not running, or no root / docker group)", color::bold_red("error:"));
                std::process::exit(1);
            }
        }
    } else {
        Vec::new()
    };
    let with_log: Vec<&ContainerLog> = containers.iter().filter(|c| !c.path.is_empty()).collect();
    if real && with_log.iter().any(|c| c.bytes.is_none()) && !sys::root_reads_available() {
        eprintln!("{} cannot read the container log sizes (they need root)", color::bold_red("error:"));
        std::process::exit(1);
    }
    let unknown: Vec<&str> = with_log.iter().filter(|c| c.bytes.is_none()).map(|c| c.name.as_str()).collect();
    let total: u64 = containers.iter().filter_map(|c| c.bytes).sum();
    println!("{}  container logs {}", color::bold_green("docker"), color::cyan(&sys::format_size(total)));
    if !unknown.is_empty() {
        println!("{} log size unknown, skipped (file missing?): {}", color::yellow("⚠"), unknown.join(", "));
    }

    let Some(threshold) = sys::resolve_value(
        &opts,
        &PromptSpec {
            flag: "--larger-than",
            label: "truncate logs larger than",
            about: "empty the log file of every container whose log is bigger than this",
            hint: "100M, 500M, 1G",
            default: DEFAULT_TRUNCATE.into(),
            kind: ValueKind::Size,
            optional: false,
        },
    ) else {
        return sys::cancelled();
    };
    let limit = sys::parse_size(&threshold).unwrap_or(u64::MAX);
    let targets: Vec<&ContainerLog> = containers.iter().filter(|c| !c.path.is_empty() && c.bytes.is_some_and(|b| b > limit)).collect();
    if targets.is_empty() {
        println!();
        println!("{} no container log is larger than {}", color::green("✓"), threshold);
        return;
    }
    let cmd =
        sys::sudo(&format!("truncate -s 0 {}", targets.iter().map(|c| util::shell_single_quote(&c.path)).collect::<Vec<_>>().join(" ")));
    println!();
    println!("will truncate:");
    for c in &targets {
        println!("  {} {}", c.name, color::gray(&sys::format_size(c.bytes.unwrap_or(0))));
    }
    if !sys::confirm_apply(&opts, "run?") {
        return;
    }
    if !sys::sudo_validate() || !sys::run_shown(&cmd) {
        std::process::exit(1);
    }
    let freed: u64 = targets.iter().filter_map(|c| c.bytes).sum();
    println!("{} freed {}", color::green("✓"), sys::format_size(freed));
}

pub fn print_help() {
    let actions = color::bold_green("actions:");
    let update_opts = color::bold_green("update options:");
    let clean_opts = color::bold_green("clean options:");
    let common = color::bold_green("common options:");
    let examples = color::bold_green("examples:");
    util::print(format!(
        r#"
info : container log size limits (daemon.json log-opts) and log cleanup
usage: sq linux docker [show|review|update|clean] [options]

{actions}
  show      (default) log driver, max-size / max-file, and each container's log limit and size
  review    flag unlimited json-file logs, containers created before the limit, and big log totals
  update    merge log-opts max-size / max-file into {DAEMON_JSON} (other keys are kept, a copy goes
            to daemon.json.sq-bak), validate with dockerd --validate, optionally restart docker
  clean     truncate container log files larger than a size

{update_opts}
  --max-size <size>      rotate each log file at this size, e.g. 10M, 50M  (default: current or 10M)
  --max-file <1-100>     files kept per container                          (default: current or 3)
  --restart <yes|no>     restart docker now (running containers restart unless live-restore)  (default: no)

{clean_opts}
  --larger-than <size>   truncate logs bigger than this                    (default: 100M)

{common}
  -y, --yes          no prompts: use flag values or defaults and apply without confirmation
  --dry-run          preview and stop (also runs on macOS)
  --no-sudo          show/review: never ask for the sudo password
  -h, --help         show this help message

note: limits apply to containers created after the change: recreate existing ones
      (docker compose up -d --force-recreate).

{examples}
  sq linux docker
  sq linux docker review
  sq linux docker update --max-size 10M --max-file 3
  sq linux docker clean --larger-than 500M"#
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_unused_image_bytes_ignores_layers_shared_with_images_in_use() {
        // Docker 20.10: `docker system df` said "Images 99.69MB reclaimable (99%)" with every image but one in use;
        // `docker system prune -a -f` freed 20MB, the unique size of the unused image
        let out = r#"{"Images":[{"Containers":"0","ID":"sha256:575b","Repository":"sqtest-old","SharedSize":"49.69MB","Size":"69.7MB","Tag":"latest","UniqueSize":"20MB"},{"Containers":"1","ID":"sha256:b0b3","Repository":"sqtest-b","SharedSize":"79.69MB","Size":"79.7MB","Tag":"latest","UniqueSize":"2B"},{"Containers":"2","ID":"sha256:9686","Repository":"nginx","SharedSize":"49.69MB","Size":"49.69MB","Tag":"1.27-alpine","UniqueSize":"0B"}],"Containers":[],"Volumes":[],"BuildCache":[]}"#;
        assert_eq!(unused_image_bytes(out), 20_000_000);
        // Docker 29 (containerd store): 40.96MB freed
        let out = r#"{"Images":[{"Containers":"0","UniqueSize":"40.03MB"},{"Containers":"0","UniqueSize":"15kB"},{"Containers":"1","UniqueSize":"23.69kB"},{"Containers":"0","UniqueSize":"908.6kB"}]}"#;
        assert_eq!(unused_image_bytes(out), 40_953_600);
        // every image in use: nothing to free, whatever `docker system df` says
        assert_eq!(unused_image_bytes(r#"{"Images":[{"Containers":"3","UniqueSize":"1GB"}]}"#), 0);
        // unknown counts or sizes count as in use; bad output frees nothing
        assert_eq!(unused_image_bytes(r#"{"Images":[{"Containers":"N/A","UniqueSize":"1GB"},{"Containers":"0","UniqueSize":"N/A"}]}"#), 0);
        assert_eq!(unused_image_bytes("template parsing error"), 0);
    }

    #[test]
    fn test_parse_docker_size_and_system_df() {
        assert_eq!(parse_docker_size("0B"), Some(0));
        assert_eq!(parse_docker_size("12.5kB"), Some(12_500));
        assert_eq!(parse_docker_size("1.5GB"), Some(1_500_000_000));
        assert_eq!(parse_docker_size("bogus"), None);
        let u = parse_system_df(
            "Images\t4.1GB\t3.5GB (85%)\nContainers\t300MB\t0B (0%)\nLocal Volumes\t1.2GB\t1.2GB (100%)\nBuild Cache\t200MB\t200MB\nbogus line\n",
        );
        assert_eq!(u.total, 5_800_000_000);
        assert_eq!((u.images, u.containers, u.volumes, u.build_cache), (3_500_000_000, 0, 1_200_000_000, 200_000_000));
        // volumes are never part of what sq prunes
        assert_eq!(u.prunable(), 3_700_000_000);
        assert_eq!(u.prunable_parts(), "unused images 3.3G, build cache 190.7M");
        assert_eq!(DockerUsage::default().prunable_parts(), "");
    }

    #[test]
    fn test_log_config_and_merge_keeps_other_keys() {
        assert_eq!(log_config(None), LogConfig { driver: "json-file".into(), max_size: None, max_file: None });
        let doc = json!({"live-restore": true, "log-opts": {"labels": "app"}});
        let merged = merge_log_opts(Some(&doc), "50M", "5").unwrap();
        assert_eq!(merged["live-restore"], json!(true));
        assert_eq!(merged["log-opts"], json!({"labels": "app", "max-size": "50m", "max-file": "5"}));
        let cfg = log_config(Some(&merged));
        assert_eq!((cfg.max_size.as_deref(), cfg.max_file.as_deref()), (Some("50m"), Some("5")));
        assert_eq!(merge_log_opts(None, "10M", "3").unwrap(), json!({"log-opts": {"max-size": "10m", "max-file": "3"}}));
        assert!(merge_log_opts(Some(&json!([1])), "10M", "3").is_err());
        assert!(render_json(&merged).ends_with("}\n"));
    }

    #[test]
    fn test_parse_inspect() {
        let list = parse_inspect(
            "/web|json-file|<no value>|/var/lib/docker/containers/abc/abc-json.log\n/db|json-file|10m|/x/y.log\n/j|journald||\n",
        );
        assert_eq!(list.len(), 3);
        assert_eq!((list[0].name.as_str(), list[0].max_size.as_deref()), ("web", None));
        assert!(unlimited(&list[0]) && !unlimited(&list[1]) && !unlimited(&list[2]));
        assert_eq!(parse_stat_sizes("1024 /x/y.log\n"), vec![("/x/y.log".to_string(), 1024)]);
    }

    fn state(doc: Option<Value>, containers: Option<Vec<ContainerLog>>) -> DockerState {
        DockerState { installed: true, running: true, daemon_json: doc, daemon_json_error: None, containers, root_reads: true }
    }

    #[test]
    fn test_review_cases() {
        assert_eq!(review(&DockerState::default())[0].message, "Docker is not installed (skipped)");

        let f = review(&state(None, Some(vec![])));
        assert_eq!(f[0].level, sys::Level::Fail);
        assert_eq!(f[0].fix.as_deref(), Some(FIX_UPDATE));

        let big = ContainerLog { name: "web".into(), driver: "json-file".into(), max_size: None, path: "/p".into(), bytes: Some(3 << 30) };
        let f = review(&state(Some(json!({"log-opts": {"max-size": "10m", "max-file": "3"}})), Some(vec![big])));
        assert_eq!(f[0].message, "log-opts max-size=10m max-file=3");
        assert!(f.iter().any(|x| x.level == sys::Level::Warn && x.message.starts_with("1 container(s) created before the limit")));
        assert!(f.iter().any(|x| x.level == sys::Level::Warn && x.message.starts_with("container logs use 3.0G")));

        let f = review(&state(Some(json!({"log-driver": "journald"})), Some(vec![])));
        assert_eq!(sys::worst_level(&f), sys::Level::Ok);

        let mut bad = state(None, None);
        bad.daemon_json_error = Some("not valid JSON: x".into());
        assert_eq!(review(&bad)[0].level, sys::Level::Fail);
    }

    #[test]
    fn test_to_prompt_size() {
        assert_eq!(to_prompt_size("10m"), "10M");
        assert_eq!(to_prompt_size("100mb"), "100M");
        assert_eq!(to_prompt_size("weird"), DEFAULT_MAX_SIZE);
    }
}

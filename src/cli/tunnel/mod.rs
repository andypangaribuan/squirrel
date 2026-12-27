/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

pub mod boot;
pub mod config;
pub mod manager;
pub mod tui;
pub mod worker;

use crate::cli::linux::sys::{self, ActionArgs};
use crate::color;
use crate::util::{self, fail};
use config::{ActiveRecord, TunnelItem, TunnelStatus, load_items, logs_dir};
use manager::Waited;
use std::io::IsTerminal;
use std::time::Duration;

/// How long `start` and `restart` wait for a connection: gcloud alone takes 10 to 20 seconds.
const WAIT_SECS: u32 = 60;

pub fn run(args: &[String]) {
    let _ = config::ensure_dirs_and_templates();

    let Some(command) = args.first() else { return open_tui(false) };
    let rest = &args[1..];
    match command.as_str() {
        "--min" | "-m" => open_tui(true),
        "--help" | "-h" | "help" => print_help(),
        "_watch" => match rest.first() {
            Some(id) => std::process::exit(worker::run_worker(id)),
            None => fail("Missing tunnel name for _watch"),
        },
        "list" | "ls" | "status" => exec_list(),
        "start" => exec_start(parse(rest, &["--wait"], &["--no-wait"]), false),
        "restart" => exec_start(parse(rest, &["--wait"], &["--no-wait", "--all"]), true),
        "stop" => exec_stop(parse(rest, &[], &["--all"])),
        "boot" => {
            let args = parse(rest, &[], &[]);
            if args.opts.help {
                return print_help();
            }
            boot::run(args)
        }
        unknown => {
            eprintln!("Unknown tunnel command: {}", unknown);
            print_help();
            std::process::exit(1);
        }
    }
}

fn open_tui(is_min: bool) {
    if let Err(e) = tui::run(is_min) {
        eprintln!("{}", color::bold_red(&format!("Error running TUI: {}", e)));
        std::process::exit(1);
    }
}

fn print_help() {
    let commands = color::bold_green("commands:");
    let options = color::bold_green("options:");
    util::print(format!(
        r#"
info : manage ssh and gcloud tunnels
usage: sq tunnel [command] [options]

{commands}
  (empty)                      open interactive TUI tunnel manager
  list, ls                     what runs, where it leads, and what is wrong with it
  start <id|name>...           start tunnels, and wait until connections get through
  stop <id|name>... | --all    stop them
  restart <id|name>... | --all stop and start: after a change in items.json, or to use a new version of sq
  boot                         which tunnels start with this server (Linux with systemd)
  boot add <id|name>...        let them start with it; systemd also starts a killed worker again
  boot remove <id|name>...     not any more

{options}
  --min, -m         open minimal interactive TUI tunnel manager
  --wait <seconds>  start, restart: how long to wait for a connection   (default: {WAIT_SECS}, in a script: --no-wait)
  --no-wait         start, restart: don't wait, and don't look whether it works
  -y, --dry-run     boot: don't ask / only show the units

exit code of start and restart: 0 when every tunnel is connected, 1 when one is not (sq keeps trying);
without a wait: 0 when they were started
"#
    ));
}

// ---------------------------------------------------------------------------------------------------------------------
// Arguments
// ---------------------------------------------------------------------------------------------------------------------

/// Tunnels, by id or name, and options.
pub struct Args {
    pub names: Vec<String>,
    pub opts: ActionArgs,
}

fn parse(args: &[String], value_flags: &[&str], bool_flags: &[&str]) -> Args {
    let (mut names, mut options) = (Vec::new(), Vec::new());
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if !arg.starts_with('-') {
            names.push(arg.clone());
            continue;
        }
        options.push(arg.clone());
        if value_flags.contains(&arg.as_str()) {
            options.extend(args.next().cloned());
        }
    }
    Args { names, opts: sys::parse_or_exit("sq tunnel", &options, value_flags, bool_flags) }
}

/// The items with these ids or names, in this order; ends sq when one of them is not in `items.json`.
pub fn find_items(items: &[TunnelItem], names: &[String]) -> Vec<TunnelItem> {
    let mut found: Vec<TunnelItem> = Vec::new();
    for name in names {
        let Some(item) = config::find_item(items, name) else {
            let words = items.iter().flat_map(|i| [i.item_id(), &i.name]);
            fail(&format!("tunnel '{}' not found in items.json{}", name, util::did_you_mean(name, words)));
        };
        if item.item_id() != name && items.iter().filter(|i| i.name == *name).count() > 1 {
            println!("{} several tunnels are named '{}': taking {}", color::yellow("⚠"), name, item.item_id());
        }
        if !found.iter().any(|f| f.item_id() == item.item_id()) {
            found.push(item.clone());
        }
    }
    found
}

// ---------------------------------------------------------------------------------------------------------------------
// ls
// ---------------------------------------------------------------------------------------------------------------------

/// One line of the list, and what there is to say about it.
struct Row {
    status: TunnelStatus,
    /// The settings it runs with, or those of `items.json` when it does not run.
    item: TunnelItem,
    detail: String,
    notes: Vec<String>,
}

fn row(item: &TunnelItem, status: TunnelStatus, record: Option<&ActiveRecord>, known: bool) -> Row {
    let id = util::shell_single_quote(item.item_id());
    let Some(record) = record else { return Row { status, item: item.clone(), detail: String::new(), notes: Vec::new() } };
    let runs = record.item.as_deref().unwrap_or(item);
    let mut notes = Vec::new();
    if let Some(error) = &record.last_error {
        notes.push(color::red(error));
    }
    if status == TunnelStatus::Disconnected && record.retry_count > 0 {
        let log = logs_dir().join(format!("{}.log", item.safe_name()));
        notes.push(color::gray(&format!("sq tries again by itself, at the latest every 30 seconds. Log: {}", log.display())));
    }
    if !known {
        notes.push(color::yellow(&format!("not in items.json any more: sq tunnel stop {}", id)));
    } else if !runs.runs_like(item) {
        notes.push(color::yellow(&format!(
            "items.json was changed since ({} -> {}): sq tunnel restart {}",
            item.local_address(),
            item.remote_address(),
            id
        )));
    }
    let detail = [record.tunnel_pid.map(|pid| format!("pid:{}", pid)), record.unit.as_ref().map(|_| "systemd".to_string())];
    let detail: Vec<String> = detail.into_iter().flatten().collect();
    Row {
        status,
        item: TunnelItem { id: item.id.clone(), name: item.name.clone(), ..runs.clone() },
        detail: if detail.is_empty() { String::new() } else { format!(" ({})", detail.join(", ")) },
        notes,
    }
}

fn exec_list() {
    let items = load_items().unwrap_or_else(|e| fail(&e));
    let (active, running) = manager::sync_active_records();
    let mut left_over = manager::LeftOver::find(&items);

    let mut rows: Vec<Row> = Vec::new();
    let mut shown: Vec<String> = Vec::new();
    for item in &items {
        let (status, record) = manager::status_of(item, &items, &active, &running);
        shown.extend(manager::record_of(&active, &items, item).map(|(key, _)| key.clone()));
        let mut row = row(item, status, record.as_ref(), true);
        // whatever a record names is no leftover without one
        if let Some(what) = left_over.take(item)
            && record.is_none()
        {
            let id = util::shell_single_quote(item.item_id());
            row.notes
                .push(color::yellow(&format!("a killed worker left {} behind: sq tunnel stop {} ends it, start replaces it", what, id)));
        }
        rows.push(row);
    }
    for (key, record) in &active {
        if !shown.contains(key) {
            let bare = TunnelItem { id: Some(key.clone()), name: record.name.clone(), tunnel_type: "?".into(), ..Default::default() };
            rows.push(row(record.item.as_deref().unwrap_or(&bare), record.status, Some(record), false));
            left_over.ssh.retain(|p| Some(p.pid) != record.tunnel_pid);
            left_over.containers.retain(|c| *c != format!("sq-tunnel-{}", config::safe_name_for_id(key)));
        }
    }
    if rows.is_empty() {
        println!("No tunnels configured. Edit ~/.squirrel/tunnel/items.json to add one.");
    } else {
        print_rows(&rows);
    }

    for p in &left_over.ssh {
        println!("\n{} an ssh that a killed worker left behind: {}", color::yellow("⚠"), util::printable(&p.command, 300));
        println!("  end it: {}", color::yellow(&format!("kill {}", p.pid)));
    }
    for c in &left_over.containers {
        println!("\n{} a tunnel container without a worker: {}", color::yellow("⚠"), c);
        println!("  end it: {}", color::yellow(&format!("docker rm -f {}", c)));
    }
    let old: Vec<&str> = active
        .iter()
        .filter(|(_, r)| running.has_worker(r) && r.sq.as_deref() != Some(crate::VERSION))
        .map(|(id, _)| id.as_str())
        .collect();
    if !old.is_empty() {
        println!(
            "\n{}",
            color::gray(&format!("started by another version of sq: {}. sq tunnel restart <id> takes this one.", old.join(", ")))
        );
    }
}

fn print_rows(rows: &[Row]) {
    let width = |of: &dyn Fn(&TunnelItem) -> usize, least: usize| rows.iter().map(|r| of(&r.item)).max().unwrap_or(0).max(least);
    let id_w = width(&|i| i.item_id().chars().count(), 4);
    let name_w = width(&|i| i.name.chars().count(), 16);
    let type_w = width(&|i| i.tunnel_type.chars().count(), 12);
    let local_w = width(&|i| i.local_address().chars().count(), 0);
    let forward = |i: &TunnelItem| format!("{:<local_w$} -> {}", i.local_address(), i.remote_address());
    let fwd_w = width(&|i| forward(i).chars().count(), 28);
    let target_w = width(&|i| i.target().chars().count(), 16);

    println!(
        "{:<3} {:<id_w$} {:<name_w$} {:<type_w$} {:<fwd_w$} {:<target_w$} {:<12}",
        "ST", "ID", "NAME", "TYPE", "FORWARDING", "TARGET", "STATUS"
    );
    println!("{}", "-".repeat(3 + 1 + id_w + 1 + name_w + 1 + type_w + 1 + fwd_w + 1 + target_w + 1 + 12));

    for r in rows {
        let paint = match r.status {
            TunnelStatus::Inactive => color::gray,
            TunnelStatus::Connecting => color::yellow,
            TunnelStatus::Connected => color::green,
            TunnelStatus::Disconnected => color::red,
        };
        println!(
            "{}   {:<id_w$} {:<name_w$} {:<type_w$} {:<fwd_w$} {:<target_w$} {}{}",
            paint("●"),
            r.item.item_id(),
            r.item.name,
            r.item.tunnel_type,
            forward(&r.item),
            r.item.target(),
            paint(r.status.as_str()),
            r.detail
        );
        r.notes.iter().for_each(|n| println!("    ↳ {}", n));
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// start, stop, restart
// ---------------------------------------------------------------------------------------------------------------------

/// `start` and `restart`: say whether the tunnels work, not only that something was started.
fn exec_start(args: Args, again: bool) {
    if args.opts.help {
        return print_help();
    }
    if args.opts.dry_run {
        fail("--dry-run is only for sq tunnel boot");
    }
    let wait = match args.opts.value("--wait").map(|w| sys::normalize_int(w, 1, 3_600)) {
        Some(Ok(secs)) => secs.parse().unwrap_or(WAIT_SECS),
        Some(Err(e)) => fail(&format!("--wait: {}", e)),
        None => WAIT_SECS,
    };
    let items = load_items().unwrap_or_else(|e| fail(&e));
    let mut names = args.names;
    if args.opts.has("--all") {
        let (active, _) = manager::sync_active_records();
        for (key, record) in &active {
            match manager::item_of(&items, key, record) {
                Some(item) => names.push(item.item_id().to_string()),
                None => println!("{} {} is not in items.json any more: left as it is", color::yellow("⚠"), record.name),
            }
        }
        if names.is_empty() {
            println!("no tunnel is running");
            return;
        }
    }
    if names.is_empty() {
        eprintln!("Usage: sq tunnel {} <id|name>...", if again { "restart" } else { "start" });
        std::process::exit(1);
    }

    let mut ok = true;
    let mut started: Vec<TunnelItem> = Vec::new();
    for item in find_items(&items, &names) {
        match if again { manager::restart_tunnel(&item).map(|()| true) } else { manager::start_tunnel(&item) } {
            Ok(new) => {
                if !new {
                    println!("tunnel '{}' runs already", item.name);
                }
                started.push(item);
            }
            Err(e) => {
                eprintln!("{} tunnel '{}': {}", color::red("✗"), item.name, e);
                ok = false;
            }
        }
    }
    // in a script it returns at once unless it is told to wait, as it always did: a unit with `Type=oneshot` that fails after
    // a minute, because the network is late, takes the worker down with it
    let in_script = args.opts.value("--wait").is_none() && !std::io::stdout().is_terminal();
    if args.opts.has("--no-wait") || in_script {
        started.iter().for_each(|i| println!("{}", color::green(&format!("Tunnel '{}' started in background.", i.name))));
        std::process::exit(i32::from(!ok));
    }
    let until = std::time::Instant::now() + Duration::from_secs(u64::from(wait));
    for item in &started {
        ok &= report(item, until.saturating_duration_since(std::time::Instant::now()));
    }
    std::process::exit(i32::from(!ok));
}

/// Wait for a tunnel and tell how it went.
fn report(item: &TunnelItem, limit: Duration) -> bool {
    let forward = format!("{} -> {}", item.local_address(), item.remote_address());
    println!("{}", color::gray(&format!("connecting '{}' (Ctrl+C: it goes on in the background)...", item.name)));
    let waited = manager::wait_until_connected(item, limit, |why| println!("  {} {}", color::yellow("⚠"), why));
    let log = logs_dir().join(format!("{}.log", item.safe_name()));
    match waited {
        Waited::Connected => println!("{} tunnel '{}' is connected: {}", color::green("✓"), item.name, forward),
        Waited::Ended => eprintln!("{} the worker of tunnel '{}' has ended: see {}", color::red("✗"), item.name, log.display()),
        Waited::NotYet(ref why) => {
            let still = if why.is_some() { "does not work yet" } else { "is not connected yet" };
            eprintln!(
                "{} tunnel '{}' {}. sq keeps trying in the background: sq tunnel ls shows how it goes, {} has the details",
                color::red("✗"),
                item.name,
                still,
                log.display()
            );
        }
    }
    matches!(waited, Waited::Connected)
}

fn exec_stop(args: Args) {
    if args.opts.help {
        return print_help();
    }
    if args.opts.dry_run {
        fail("--dry-run is only for sq tunnel boot");
    }
    if args.opts.has("--all") {
        match manager::stop_all_tunnels() {
            Ok(0) => println!("no tunnel is running"),
            Ok(n) => println!("{}", color::yellow(&format!("{} tunnel(s) stopped.", n))),
            Err(e) => fail(&e),
        }
        return;
    }
    if args.names.is_empty() {
        eprintln!("Usage: sq tunnel stop <id|name>...");
        std::process::exit(1);
    }
    let mut ok = true;
    for name in &args.names {
        let (active, _) = manager::sync_active_records();
        let same_name: Vec<&str> = active.iter().filter(|(_, r)| r.name == *name).map(|(id, _)| id.as_str()).collect();
        if same_name.len() > 1 && !active.contains_key(name) {
            fail(&format!("{} running tunnels are named '{}'. Which one? {}", same_name.len(), name, same_name.join(", ")));
        }
        match manager::stop_tunnel(name) {
            Ok(true) => println!("{}", color::yellow(&format!("Tunnel '{}' stopped.", name))),
            Ok(false) => {
                eprintln!("{}", color::yellow(&format!("Tunnel '{}' is not currently running.", name)));
                ok = false;
            }
            Err(e) => {
                eprintln!("{}", color::bold_red(&format!("Failed to stop tunnel '{}': {}", name, e)));
                ok = false;
            }
        }
    }
    std::process::exit(i32::from(!ok));
}

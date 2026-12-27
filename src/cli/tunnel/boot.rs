/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! `sq tunnel boot` — tunnels that start with this server. Each gets a systemd unit that runs its worker as this user, so
//! systemd also starts a worker again that was killed. `sq tunnel ls`, `stop` and `restart` treat it like any other.

use super::config::{TunnelItem, get_home_dir, load_items, safe_name_for_id};
use super::{Args, find_items, manager, worker};
use crate::cli::linux::sys::{self, Perm, sudo};
use crate::color;
use crate::util::{self, fail, printable};
use std::path::{Path, PathBuf};

const DIR: &str = "/etc/systemd/system";

/// Who the workers run as, and what they need of the session that sets this up.
struct Runner {
    user: String,
    home: String,
    path: String,
    program: String,
}

impl Runner {
    fn now() -> Runner {
        // SAFETY: getuid has no preconditions and cannot fail
        let uid = unsafe { libc::getuid() };
        let user = sys::read_all_passwd().into_iter().find(|p| p.uid == uid).map(|p| p.name);
        let program = manager::own_program().and_then(|p| p.canonicalize().map_err(|e| format!("{}: {}", p.display(), e)));
        Runner {
            user: user.unwrap_or_else(|| fail(&format!("no account has the user ID {}", uid))),
            home: get_home_dir().to_string_lossy().to_string(),
            path: std::env::var("PATH").unwrap_or_default(),
            program: program.unwrap_or_else(|e| fail(&e)).to_string_lossy().to_string(),
        }
    }

    fn unit(&self, item: &TunnelItem) -> String {
        format!("{}{}.service", self.prefix(), item.safe_name())
    }

    fn prefix(&self) -> String {
        format!("sq-tunnel-{}-", safe_name_for_id(&self.user))
    }

    fn unit_text(&self, item: &TunnelItem) -> Result<String, String> {
        let unit = self.unit(item);
        let env = [("HOME", self.home.as_str()), ("PATH", &self.path), (worker::UNIT_ENV, &unit)];
        let env: Vec<String> = env.iter().map(|(k, v)| quoted(&format!("{}={}", k, v), false)).collect::<Result<_, _>>()?;
        Ok(format!(
            "# Written by `sq tunnel boot add`. `sq tunnel boot remove` takes it away again.\n\
             [Unit]\n\
             Description=sq tunnel: {name}\n\
             Wants=network-online.target\n\
             After=network-online.target docker.service\n\
             StartLimitIntervalSec=0\n\
             \n\
             [Service]\n\
             User={user}\n\
             Environment={env}\n\
             ExecStart={program} tunnel _watch {id}\n\
             # `sq tunnel stop` is no failure: it stays stopped until the next boot\n\
             Restart=on-failure\n\
             RestartSec=3\n\
             # items.json has to be changed first\n\
             RestartPreventExitStatus={config}\n\
             # the worker ends its ssh or its container itself\n\
             KillMode=mixed\n\
             TimeoutStopSec=30\n\
             \n\
             [Install]\n\
             WantedBy=multi-user.target\n",
            name = printable(&item.name, 80).replace('%', "%%"),
            user = self.user,
            env = env.join(" "),
            program = quoted(&self.program, true)?,
            id = quoted(item.item_id(), true)?,
            config = worker::EXIT_CONFIG,
        ))
    }
}

/// A word the way systemd reads it in a unit file; `$` only means something in a command.
fn quoted(word: &str, in_command: bool) -> Result<String, String> {
    if word.chars().any(char::is_control) {
        return Err(format!("{:?} has characters that cannot be in a unit file", word));
    }
    let word = word.replace('%', "%%").replace('\\', "\\\\").replace('"', "\\\"");
    let word = if in_command { word.replace('$', "$$") } else { word };
    let plain = !word.is_empty() && word.chars().all(|c| c.is_ascii_alphanumeric() || "/._-=:+%$".contains(c));
    Ok(if plain { word } else { format!("\"{}\"", word) })
}

fn is_running(unit: &str) -> bool {
    sys::unit_active(unit)
}

/// The unit files of this user's tunnels. The name alone does not tell: those of `app-staging` start like those of `app`.
fn unit_files(runner: &Runner) -> Vec<String> {
    let names = std::fs::read_dir(DIR).into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().to_string());
    let mine = |n: &String| owner(&read_unit(n)).is_none_or(|user| user == runner.user);
    let mut units: Vec<String> = names.filter(|n| n.starts_with(&runner.prefix()) && n.ends_with(".service")).filter(mine).collect();
    units.sort();
    units
}

fn read_unit(unit: &str) -> String {
    std::fs::read_to_string(path_of(unit)).unwrap_or_default()
}

/// The account a unit belongs to: its `User=`.
fn owner(text: &str) -> Option<&str> {
    text.lines().find_map(|l| l.strip_prefix("User=")).map(str::trim)
}

fn path_of(unit: &str) -> PathBuf {
    Path::new(DIR).join(unit)
}

/// The program in the `ExecStart=` of a unit, when it is not there any more.
fn missing_program(text: &str) -> Option<String> {
    let command = text.lines().find_map(|l| l.strip_prefix("ExecStart="))?;
    let program = match command.strip_prefix('"') {
        Some(rest) => rest.split('"').next()?,
        None => command.split_whitespace().next()?,
    };
    (!Path::new(program).exists()).then(|| program.to_string())
}

fn show(items: &[TunnelItem]) {
    let runner = Runner::now();
    let mut units = unit_files(&runner);
    let (active, running) = manager::sync_active_records();
    if units.is_empty() {
        println!("no tunnel starts with this server: {}", color::yellow("sq tunnel boot add <id|name>"));
        return;
    }
    println!("{}", color::bold_green("start with this server:"));
    let width = items.iter().filter(|i| units.contains(&runner.unit(i))).map(|i| i.item_id().chars().count()).max().unwrap_or(0);
    for item in items {
        let unit = runner.unit(item);
        let Some(i) = units.iter().position(|u| *u == unit) else { continue };
        units.remove(i);
        let (status, record) = manager::status_of(item, items, &active, &running);
        let by = match &record {
            Some(r) if r.unit.is_some() => ", by systemd",
            Some(_) => ", started by hand",
            None => "",
        };
        println!("  {:<width$}  {} ({}{})", item.item_id(), color::gray(&unit), status.as_str(), by);
        if let Some(program) = missing_program(&read_unit(&unit)) {
            println!("    {} {} is gone: sq tunnel boot add {}", color::red("✗"), program, util::shell_word(item.item_id()));
        }
        if !sys::unit_enabled(&unit) {
            println!("    {} it is switched off: sudo systemctl enable {}", color::yellow("⚠"), unit);
        }
    }
    for unit in units {
        println!("  {} {}: its tunnel is not in items.json any more: sq tunnel boot remove {}", color::yellow("⚠"), unit, unit);
    }
}

fn need_systemd() {
    if !sys::is_linux() || !Path::new("/run/systemd/system").is_dir() {
        fail("this needs Linux with systemd: elsewhere, start tunnels with sq tunnel start");
    }
}

fn run_all(commands: &[String]) -> bool {
    commands.iter().all(|c| sys::run_shown(&sudo(c)))
}

fn add(args: Args, items: &[TunnelItem]) {
    let runner = Runner::now();
    let chosen = find_items(items, &args.names);
    let mut files = Vec::new();
    for item in &chosen {
        if let Some(problem) = item.problem() {
            fail(&format!("{}: {} (see items.json)", item.item_id(), problem));
        }
        let unit = runner.unit(item);
        // `a` with the tunnel `b-c`, and `a-b` with the tunnel `c`
        if let Some(user) = owner(&read_unit(&unit)).filter(|user| *user != runner.user) {
            fail(&format!("{} is a tunnel of {}: give this one another id in items.json", path_of(&unit).display(), printable(user, 60)));
        }
        files.push((unit, runner.unit_text(item).unwrap_or_else(|e| fail(&e))));
    }
    if ["/tmp/", "/target/debug/", "/target/release/"].iter().any(|p| runner.program.contains(p)) {
        println!("{} the units run {}: is it still there at the next boot?", color::yellow("⚠"), runner.program);
    }
    println!("{}", color::bold_green("plan:"));
    for (unit, text) in &files {
        println!("  write {}", path_of(unit).display());
        if args.opts.dry_run {
            text.lines().for_each(|l| println!("{}", color::gray(&format!("      {}", l)).trim_end()));
        }
    }
    println!("  enable {}: from the next boot on, as {}", if files.len() == 1 { "it" } else { "them" }, runner.user);
    if !sys::confirm_apply(&args.opts, "\napply?") {
        return;
    }
    if !sys::sudo_validate() {
        std::process::exit(1);
    }
    for (unit, text) in &files {
        if let Err(e) = sys::write_as_root(&path_of(unit).to_string_lossy(), text, Perm::Always("0644")) {
            fail(&e);
        }
    }
    let names: Vec<&str> = files.iter().map(|(unit, _)| unit.as_str()).collect();
    if !run_all(&["systemctl daemon-reload".to_string(), format!("systemctl enable {}", names.join(" "))]) {
        fail("systemd did not take the units");
    }

    let (active, running) = manager::sync_active_records();
    for (item, unit) in chosen.iter().zip(&names) {
        let (_, record) = manager::status_of(item, items, &active, &running);
        let id = util::shell_word(item.item_id());
        println!("{} {} starts with this server", color::green("✓"), item.name);
        match record {
            Some(r) if r.unit.is_some() => {}
            // it goes on as it is: a tunnel that is in use is not interrupted
            Some(_) => println!(
                "  it runs already, started by hand. For systemd to look after it from now on: {}",
                color::yellow(&format!("sq tunnel stop {} && {}", id, sudo(&format!("systemctl start {}", unit))))
            ),
            None => println!("  start it now: {}", color::yellow(&sudo(&format!("systemctl start {}", unit)))),
        }
    }
}

fn remove(args: Args, items: &[TunnelItem]) {
    let runner = Runner::now();
    let there = unit_files(&runner);
    let mut units: Vec<String> = Vec::new();
    for name in &args.names {
        // a unit whose tunnel is gone from items.json is named by itself
        let unit = if there.contains(name) { name.clone() } else { runner.unit(&find_items(items, std::slice::from_ref(name))[0]) };
        if !there.contains(&unit) {
            fail(&format!("{} does not start with this server", name));
        }
        units.push(unit);
    }
    println!("{}", color::bold_green("plan:"));
    units.iter().for_each(|u| println!("  disable and delete {}", path_of(u).display()));
    if !sys::confirm_apply(&args.opts, "\napply?") {
        return;
    }
    if !sys::sudo_validate() {
        std::process::exit(1);
    }
    let on: Vec<&String> = units.iter().filter(|u| is_running(u)).collect();
    let files: Vec<String> = units.iter().map(|u| path_of(u).to_string_lossy().to_string()).collect();
    let done = run_all(&[
        format!("systemctl disable {}", units.join(" ")),
        format!("rm -f {}", files.join(" ")),
        "systemctl daemon-reload".to_string(),
    ]);
    if !done {
        fail("not everything could be removed");
    }
    println!("{} not started with this server any more", color::green("✓"));
    if !on.is_empty() {
        println!("  still running until {} or the next boot", color::yellow("sq tunnel stop <id>"));
    }
}

pub fn run(mut args: Args) {
    need_systemd();
    let items = load_items().unwrap_or_else(|e| fail(&e));
    let action = if args.names.is_empty() { "show".to_string() } else { args.names.remove(0) };
    match action.as_str() {
        "show" | "list" | "ls" => show(&items),
        "add" | "remove" if args.names.is_empty() => fail(&format!("which tunnel? sq tunnel boot {} <id|name>", action)),
        "add" => add(args, &items),
        "remove" | "rm" => remove(args, &items),
        other => fail(&format!("unknown action: {} (use add or remove)", other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runner() -> Runner {
        Runner {
            user: "deploy".into(),
            home: "/home/deploy".into(),
            path: "/usr/local/bin:/usr/bin:/bin".into(),
            program: "/usr/local/bin/sq".into(),
        }
    }

    #[test]
    fn test_unit_text() {
        let item = TunnelItem { id: Some("db_main".into()), name: "db main 100%".into(), ..Default::default() };
        let text = runner().unit_text(&item).unwrap();
        for line in [
            "Description=sq tunnel: db main 100%%",
            "User=deploy",
            "Environment=HOME=/home/deploy PATH=/usr/local/bin:/usr/bin:/bin SQ_TUNNEL_UNIT=sq-tunnel-deploy-db_main.service",
            "ExecStart=/usr/local/bin/sq tunnel _watch db_main",
            "Restart=on-failure",
            "RestartPreventExitStatus=78",
            "KillMode=mixed",
            "WantedBy=multi-user.target",
        ] {
            assert!(text.lines().any(|l| l == line), "{} is missing in:\n{}", line, text);
        }
        assert_eq!(missing_program(&text.replace("/usr/local/bin/sq", "/nowhere/sq")).as_deref(), Some("/nowhere/sq"));
        assert_eq!((owner(&text), owner("[Service]\nType=simple\n")), (Some("deploy"), None));
        assert_eq!(missing_program("ExecStart=\"/bin/sh\" tunnel _watch x\n"), None);

        // a name nobody thought of: it stays one word, and nothing in it is replaced
        let item = TunnelItem { name: "a \"b\" $HOME %h \\".into(), ..Default::default() };
        let text = runner().unit_text(&item).unwrap();
        assert!(text.contains("tunnel _watch \"a \\\"b\\\" $$HOME %%h \\\\\"\n"), "{}", text);
        assert!(runner().unit(&item).chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)));
        let bad = TunnelItem { name: "a\nExecStartPre=/bin/rm".into(), ..Default::default() };
        assert!(runner().unit_text(&bad).is_err());
    }
}

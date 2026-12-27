/*
 * End-to-end tests of `sq tunnel` with a home of their own.
 *
 * This program is also the `ssh` and the `docker` of these tests: links with those names point to it, and `main` looks at
 * the name it was called by (that is why it has no test harness). So nothing leaves this machine, no real Docker is asked,
 * and `ps` shows the processes under the names `sq` looks for.
 */

use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const TESTS: &[(&str, fn())] = &[
    ("tunnel_start_says_whether_it_works", start_says_whether_it_works),
    ("tunnel_start_tells_why_it_does_not_work", start_tells_why_it_does_not_work),
    ("tunnel_whose_far_end_is_down_is_not_connected", far_end_is_down),
    ("tunnel_tells_of_connections_that_failed_later", failed_connections_are_told),
    ("tunnel_with_a_new_id_is_the_same_tunnel", tunnel_with_a_new_id),
    ("tunnel_leftovers_of_a_killed_worker", leftovers_of_a_killed_worker),
    ("tunnel_changed_settings_need_a_restart", changed_settings_need_a_restart),
    ("tunnel_docker_takes_connections_before_it_works", docker_takes_connections_before_it_works),
    ("tunnel_docker_opens_its_port_on_the_host_only", docker_opens_its_port_on_the_host_only),
    ("tunnel_docker_of_two_accounts_with_one_id", docker_of_two_accounts_with_one_id),
    ("tunnel_unit_is_restarted_by_systemd", unit_is_restarted_by_systemd),
    ("tunnel_names_and_mistakes", names_and_mistakes),
];

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args[0].rsplit('/').next().unwrap_or_default() {
        "ssh" => return fake_ssh(&args[1..]),
        "docker" => return fake_docker(&args[1..]),
        // what `systemctl show` says about the unit of `sq tunnel boot`
        "systemctl" => return println!("{}", told("unit").unwrap_or_else(|| "LoadState=not-found\nRestart=no".to_string())),
        "container" => return container(&args[1..]),
        _ => {}
    }
    let filters: Vec<&String> = args[1..].iter().filter(|a| !a.starts_with('-')).collect();
    let chosen: Vec<_> = TESTS.iter().filter(|(name, _)| filters.is_empty() || filters.iter().any(|f| name.contains(f.as_str()))).collect();
    println!("\nrunning {} tests", chosen.len());
    let mut failed = Vec::new();
    for (name, test) in &chosen {
        let ok = std::panic::catch_unwind(test).is_ok();
        println!("test {} ... {}", name, if ok { "ok" } else { "FAILED" });
        if !ok {
            failed.push(name);
        }
    }
    let result = if failed.is_empty() { "ok" } else { "FAILED" };
    println!("\ntest result: {}. {} passed; {} failed", result, chosen.len() - failed.len(), failed.len());
    std::process::exit(i32::from(!failed.is_empty()));
}

// ---------------------------------------------------------------------------------------------------------------------
// The programs a tunnel starts
// ---------------------------------------------------------------------------------------------------------------------

/// The folder that tells the fake programs what to do, and where they leave what they saw.
fn stage() -> PathBuf {
    PathBuf::from(std::env::var("SQ_STAGE").expect("SQ_STAGE"))
}

fn told(name: &str) -> Option<String> {
    fs::read_to_string(stage().join(name)).ok()
}

fn note(name: &str, line: &str) {
    let mut file = fs::OpenOptions::new().create(true).append(true).open(stage().join(name)).unwrap();
    writeln!(file, "{}", line).unwrap();
}

fn after<'a>(args: &'a [String], option: &str) -> Option<&'a str> {
    args.iter().position(|a| a == option).and_then(|i| args.get(i + 1)).map(String::as_str)
}

/// Hand every connection on to `target` the way ssh does: when nobody answers there, hang up.
fn forward(listener: TcpListener, target: String, ready: impl Fn() -> bool) {
    for client in listener.incoming().flatten() {
        if !ready() {
            continue;
        }
        let Ok(far) = TcpStream::connect(&target) else {
            eprintln!("channel 2: open failed: connect failed: Connection refused");
            continue;
        };
        for (mut from, mut to) in [(client.try_clone().unwrap(), far.try_clone().unwrap()), (far, client)] {
            thread::spawn(move || {
                let _ = std::io::copy(&mut from, &mut to);
                let _ = to.shutdown(Shutdown::Both);
            });
        }
    }
}

fn fake_ssh(args: &[String]) {
    note("ssh.log", &args.join(" "));
    if let Some(error) = told("ssh-fails") {
        eprintln!("{}", error);
        std::process::exit(255);
    }
    let spec: Vec<&str> = after(args, "-L").expect("-L").split(':').collect();
    let Ok(listener) = TcpListener::bind(format!("{}:{}", spec[0], spec[1])) else {
        eprintln!("bind [{}]:{}: Address already in use\nCould not request local forwarding.", spec[0], spec[1]);
        std::process::exit(255);
    };
    forward(listener, format!("{}:{}", spec[2], spec[3]), || true);
}

fn fake_docker(args: &[String]) {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let file = |name: &str| stage().join(format!("container-{}", name));
    match words[..] {
        ["info", ..] => match told("docker-info") {
            Some(info) => println!("{}", info),
            None => std::process::exit(1),
        },
        ["rm", "-f", name] => {
            if let Some(pid) = fs::read_to_string(file(name)).ok().and_then(|p| p.trim().parse::<i32>().ok()) {
                unsafe { libc::kill(pid, libc::SIGKILL) };
                fs::remove_file(file(name)).unwrap();
            }
        }
        ["ps", ..] => {
            for entry in fs::read_dir(stage()).unwrap().flatten() {
                // like Docker: only the ones that run
                let pid = fs::read_to_string(entry.path()).ok().and_then(|p| p.trim().parse::<i32>().ok());
                if let Some(name) = entry.file_name().to_string_lossy().strip_prefix("container-")
                    && pid.is_some_and(|pid| unsafe { libc::kill(pid, 0) } == 0)
                {
                    println!("{}", name);
                }
            }
        }
        ["run", ..] => {
            note("docker.log", &args.join(" "));
            if words.contains(&"host") && told("no-host-network").is_some() {
                eprintln!("docker: Error response from daemon: cannot share the host's network namespace.");
                std::process::exit(125);
            }
            let name = after(args, "--name").unwrap();
            // a process of its own: it goes on when `docker run` is killed
            let exe = std::env::current_exe().unwrap();
            let mut child = Command::new(exe).arg0("container").args(args).process_group(0).spawn().unwrap();
            fs::write(file(name), child.id().to_string()).unwrap();
            let status = child.wait().unwrap();
            std::process::exit(status.code().unwrap_or(137));
        }
        _ => panic!("docker {:?}", args),
    }
}

/// The Cloud SQL proxy in its container, which needs a while to start.
fn container(args: &[String]) {
    let delay = Duration::from_millis(told("starts-after").and_then(|t| t.trim().parse().ok()).unwrap_or(0));
    let (address, port) = (after(args, "--address").unwrap(), after(args, "--port").unwrap());
    let started = Instant::now();
    let target = told("target").unwrap();
    match after(args, "-p") {
        // docker-proxy listens from the first moment and takes every connection
        Some(published) => {
            let local = published.rsplit_once(':').unwrap().0;
            forward(TcpListener::bind(local).unwrap(), target, move || started.elapsed() >= delay)
        }
        None => {
            thread::sleep(delay);
            forward(TcpListener::bind(format!("{}:{}", address, port)).unwrap(), target, || true)
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The set-up of a test
// ---------------------------------------------------------------------------------------------------------------------

struct Home {
    dir: PathBuf,
}

impl Home {
    fn new(name: &str) -> Home {
        let dir = std::env::temp_dir().join(format!("sq-tunnel-it-{}-{}", std::process::id(), name));
        let _ = fs::remove_dir_all(&dir);
        for sub in ["home/.squirrel/tunnel", "bin", "stage"] {
            fs::create_dir_all(dir.join(sub)).unwrap();
        }
        let me = std::env::current_exe().unwrap();
        for program in ["ssh", "docker", "systemctl"] {
            std::os::unix::fs::symlink(&me, dir.join("bin").join(program)).unwrap();
        }
        Home { dir }
    }

    fn stage(&self, name: &str, text: &str) {
        fs::write(self.dir.join("stage").join(name), text).unwrap();
    }

    fn unstage(&self, name: &str) {
        fs::remove_file(self.dir.join("stage").join(name)).unwrap();
    }

    fn seen(&self, name: &str) -> String {
        fs::read_to_string(self.dir.join("stage").join(name)).unwrap_or_default()
    }

    fn items(&self, items: &[String]) {
        fs::write(self.dir.join("home/.squirrel/tunnel/items.json"), format!("[{}]", items.join(","))).unwrap();
    }

    fn active(&self) -> PathBuf {
        self.dir.join("home/.squirrel/tunnel/active.json")
    }

    fn sq(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_sq"));
        // nothing that the person who runs the tests has set: colors, another Docker
        c.env_clear().envs(std::env::var_os("TMPDIR").map(|dir| ("TMPDIR", dir)));
        c.arg("tunnel").args(args).env("HOME", self.dir.join("home")).env("SQ_STAGE", self.dir.join("stage")).env("NO_COLOR", "1");
        c.env("PATH", format!("{}:/usr/bin:/bin", self.dir.join("bin").display())).stdin(Stdio::null());
        c
    }

    /// Exit code and everything it printed.
    fn run(&self, args: &[&str]) -> (i32, String) {
        let Output { status, stdout, stderr } = self.sq(args).output().unwrap();
        (status.code().unwrap_or(-1), String::from_utf8_lossy(&stdout).to_string() + &String::from_utf8_lossy(&stderr))
    }

    /// `start` or `restart`, and wait: without a terminal sq only does that when it is told to.
    fn wait(&self, args: &[&str]) -> (i32, String) {
        self.run(&[args, &["--wait", "60"]].concat())
    }

    /// The number after `"field": ` in the record of a tunnel.
    fn pid(&self, id: &str, field: &str) -> Option<i32> {
        let text = fs::read_to_string(self.active()).ok()?;
        let records: serde_json::Value = serde_json::from_str(&text).ok()?;
        records.get(id)?.get(field)?.as_i64().map(|n| n as i32)
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = self.sq(&["stop", "--all"]).output();
        for line in self.seen("ssh.log").lines() {
            let _ = Command::new("pkill").args(["-f", &format!("^ssh {}$", line.replace('[', "\\["))]).status();
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn alive(pid: i32) -> bool {
    let out = Command::new("ps").args(["-o", "stat=", "-p", &pid.to_string()]).output().unwrap();
    let stat = String::from_utf8_lossy(&out.stdout).trim().to_string();
    !stat.is_empty() && !stat.starts_with('Z')
}

fn wait_for(what: &str, secs: u64, done: impl Fn() -> bool) {
    let until = Instant::now() + Duration::from_secs(secs);
    while !done() {
        assert!(Instant::now() < until, "after {} s still not: {}", secs, what);
        thread::sleep(Duration::from_millis(50));
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// A database: takes connections, says nothing until it is asked, and counts who came.
struct Database {
    port: u16,
    visits: Arc<AtomicUsize>,
}

impl Database {
    fn new() -> Database {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let visits = Arc::new(AtomicUsize::new(0));
        let count = visits.clone();
        thread::spawn(move || {
            for mut client in listener.incoming().flatten() {
                count.fetch_add(1, Ordering::SeqCst);
                thread::spawn(move || {
                    let mut question = [0u8; 16];
                    if let Ok(n @ 1..) = client.read(&mut question) {
                        let _ = client.write_all(&question[..n]);
                    }
                });
            }
        });
        Database { port, visits }
    }

    fn visits(&self) -> usize {
        self.visits.load(Ordering::SeqCst)
    }
}

fn ask(port: u16) -> String {
    let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
    // before anything is sent: macOS refuses it once the connection is over
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c.write_all(b"hello").unwrap();
    let mut answer = String::new();
    let _ = c.read_to_string(&mut answer);
    answer
}

fn ssh_item(id: &str, name: &str, local: u16, remote: u16) -> String {
    format!(
        r#"{{"id":"{id}","type":"ssh-tunnel","name":"{name}","host":"gate","local-port":{local},"remote-bind":"127.0.0.1","remote-port":{remote}}}"#
    )
}

fn sql_item(id: &str, local: u16) -> String {
    format!(r#"{{"id":"{id}","type":"cloud-sql-proxy","name":"{id}","instance":"a:b:c","local-port":{local},"remote-port":5432}}"#)
}

fn spawn(mut c: Command) -> Child {
    c.stdout(Stdio::null()).stderr(Stdio::null()).process_group(0).spawn().unwrap()
}

// ---------------------------------------------------------------------------------------------------------------------
// The tests
// ---------------------------------------------------------------------------------------------------------------------

fn start_says_whether_it_works() {
    let (home, db, port) = (Home::new("start"), Database::new(), free_port());
    home.items(&[ssh_item("db", "main db", port, db.port), ssh_item("other", "other", free_port(), db.port)]);
    let (code, text) = home.wait(&["start", "main db"]);
    assert_eq!(code, 0, "{}", text);
    assert!(text.contains(&format!("✓ tunnel 'main db' is connected: 127.0.0.1:{} -> 127.0.0.1:{}", port, db.port)), "{}", text);
    assert_eq!(ask(port), "hello");
    thread::sleep(Duration::from_secs(2));
    assert_eq!(db.visits(), 2, "one look by sq, one by this test: the database is not asked again and again");

    let (code, text) = home.run(&["ls"]);
    assert_eq!(code, 0);
    assert!(text.lines().any(|l| l.starts_with("●   db") && l.contains("connected (pid:")), "{}", text);
    assert!(text.lines().any(|l| l.starts_with("●   other") && l.ends_with("inactive")), "{}", text);
    assert!(!text.contains('↳') && !text.contains("left behind"), "{}", text);
    let (code, text) = home.wait(&["start", "db"]);
    assert_eq!((code, text.contains("runs already")), (0, true), "{}", text);

    let (worker, ssh) = (home.pid("db", "worker_pid").unwrap(), home.pid("db", "tunnel_pid").unwrap());
    let (code, text) = home.run(&["stop", "db"]);
    assert_eq!(code, 0, "{}", text);
    assert!(!alive(worker) && !alive(ssh), "{}", text);
    assert_eq!(home.run(&["stop", "db"]).0, 1, "nothing to stop any more");
}

fn start_tells_why_it_does_not_work() {
    let (home, port) = (Home::new("why"), free_port());
    home.items(&[ssh_item("db", "db", port, 5432)]);
    home.stage("ssh-fails", "deploy@gate: Permission denied (publickey).");
    let (code, text) = home.run(&["start", "db", "--wait", "2"]);
    assert_eq!(code, 1, "{}", text);
    assert!(text.contains("⚠ deploy@gate: Permission denied (publickey). (exit status: 255)"), "{}", text);
    assert!(text.contains("✗ tunnel 'db' does not work yet. sq keeps trying"), "{}", text);
    let (_, text) = home.run(&["ls"]);
    assert!(text.contains("disconnected") && text.contains("↳ deploy@gate: Permission denied"), "{}", text);
    // it does keep trying
    let db = Database::new();
    home.items(&[ssh_item("db", "db", port, db.port)]);
    home.unstage("ssh-fails");
    let (code, text) = home.wait(&["restart", "db"]);
    assert_eq!(code, 0, "{}", text);

    // something else has the port
    home.run(&["stop", "db"]);
    let other = TcpListener::bind(("127.0.0.1", port)).unwrap();
    let (code, text) = home.run(&["start", "db", "--wait", "1"]);
    assert_eq!(code, 1, "{}", text);
    assert!(
        text.contains(&format!("local port 127.0.0.1:{} is in use by another program: sq port {} shows which", port, port)),
        "{}",
        text
    );
    drop(other);
    wait_for("the next try works", 10, || home.run(&["ls"]).1.contains(" connected"));

    // without waiting, as it was; also in a script that does not ask for it
    for args in [&["start", "db", "--no-wait"][..], &["start", "db"]] {
        home.run(&["stop", "db"]);
        let (code, text) = home.run(args);
        assert_eq!((code, text.trim()), (0, "Tunnel 'db' started in background."), "{:?}", args);
    }
}

/// The far end answers at first. Later it is switched off: a connection that is taken here does not reach it.
fn failed_connections_are_told() {
    let (home, port) = (Home::new("later"), free_port());
    let far = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = far.local_addr().unwrap();
    home.items(&[ssh_item("db", "db", port, address.port())]);
    let server = thread::spawn(move || {
        let (mut client, _) = far.accept().unwrap();
        let _ = client.read(&mut [0u8; 8]);
    });
    let (code, text) = home.wait(&["start", "db"]);
    assert_eq!(code, 0, "{}", text);
    server.join().unwrap();
    assert!(!home.run(&["ls"]).1.contains('↳'));
    let _ = TcpStream::connect(("127.0.0.1", port)).unwrap().read(&mut [0u8; 8]);
    wait_for("it is told", 20, || home.run(&["ls"]).1.contains("↳ a connection at "));
    let (_, text) = home.run(&["ls"]);
    let why = format!("did not reach {}: channel 2: open failed: connect failed: Connection refused", address);
    assert!(text.contains(&why) && text.contains(" connected (pid:"), "{}", text);
}

/// The `id` of a running tunnel was changed in items.json: it is still the same tunnel.
fn tunnel_with_a_new_id() {
    let (home, db, port) = (Home::new("new-id"), Database::new(), free_port());
    home.items(&[ssh_item("old", "main db", port, db.port)]);
    assert_eq!(home.wait(&["start", "old"]).0, 0);
    let (worker, ssh) = (home.pid("old", "worker_pid").unwrap(), home.pid("old", "tunnel_pid").unwrap());
    home.items(&[ssh_item("new", "main db", port, db.port)]);
    let (_, text) = home.run(&["ls"]);
    assert!(text.lines().any(|l| l.starts_with("●   new") && l.contains(&format!("connected (pid:{}", ssh))), "{}", text);
    assert!(text.contains("items.json was changed since") && text.contains("sq tunnel restart 'new'"), "{}", text);
    let (code, text) = home.wait(&["start", "new"]);
    assert!(code == 0 && text.contains("runs already") && alive(worker), "{}", text);

    let (code, text) = home.wait(&["restart", "--all"]);
    assert_eq!(code, 0, "{}", text);
    assert!(!alive(worker) && !alive(ssh), "only one of them may have the port: {}", text);
    assert!(home.pid("old", "worker_pid").is_none() && home.pid("new", "worker_pid").is_some());
    assert_eq!(ask(port), "hello");

    // and stop by an id that it does not have yet
    home.items(&[ssh_item("newer", "main db", port, db.port)]);
    assert_eq!(home.run(&["stop", "newer"]).0, 0);
    assert!(!home.run(&["ls"]).1.contains("pid:"));
}

fn far_end_is_down() {
    let (home, port, far) = (Home::new("far"), free_port(), free_port());
    home.items(&[ssh_item("db", "db", port, far)]);
    let (code, text) = home.run(&["start", "db", "--wait", "8"]);
    assert_eq!(code, 1, "{}", text);
    let why = format!("the tunnel is open, but 127.0.0.1:{} behind it ends every connection: channel 2: open failed", far);
    assert!(text.contains(&why), "{}", text);
    // the database comes up: nobody has to do anything
    let listener = TcpListener::bind(("127.0.0.1", far)).unwrap();
    thread::spawn(move || listener.incoming().map(|c| thread::spawn(move || c.map(|mut c| c.read(&mut [0u8; 8])))).for_each(drop));
    wait_for("connected", 10, || home.run(&["ls"]).1.contains(" connected"));
    assert!(!home.run(&["ls"]).1.contains('↳'));
}

fn leftovers_of_a_killed_worker() {
    let (home, db, port) = (Home::new("killed"), Database::new(), free_port());
    home.items(&[ssh_item("db", "db", port, db.port)]);
    let kill_worker = || {
        let (worker, ssh) = (home.pid("db", "worker_pid").unwrap(), home.pid("db", "tunnel_pid").unwrap());
        unsafe { libc::kill(worker, libc::SIGKILL) };
        wait_for("the worker is gone", 5, || !alive(worker));
        assert!(alive(ssh), "its ssh goes on");
        ssh
    };
    assert_eq!(home.wait(&["start", "db"]).0, 0);
    let ssh = kill_worker();
    let (_, text) = home.run(&["ls"]);
    assert!(text.contains(&format!("disconnected (pid:{})", ssh)) && text.contains("its worker was killed"), "{}", text);
    // start puts a new one in its place
    let (code, text) = home.wait(&["start", "db"]);
    assert_eq!(code, 0, "{}", text);
    assert!(!alive(ssh));
    assert_eq!(ask(port), "hello");

    // nobody knows of it any more: an older sq threw the record away
    let ssh = kill_worker();
    fs::write(home.active(), "{}\n").unwrap();
    let (_, text) = home.run(&["ls"]);
    assert!(text.contains("inactive") && text.contains(&format!("a killed worker left ssh, PID {} behind", ssh)), "{}", text);
    let (code, text) = home.wait(&["start", "db"]);
    assert_eq!(code, 0, "{}", text);
    assert!(!alive(ssh));

    let ssh = kill_worker();
    fs::write(home.active(), "{}\n").unwrap();
    // its settings are gone from items.json as well
    home.items(&[]);
    let (_, text) = home.run(&["ls"]);
    assert!(text.contains(&format!("end it: kill {}", ssh)), "{}", text);
    home.items(&[ssh_item("db", "db", port, db.port)]);
    assert_eq!(home.run(&["stop", "db"]).0, 0);
    assert!(!alive(ssh));

    // a running worker whose record is lost comes back, and does not end up twice
    assert_eq!(home.wait(&["start", "db"]).0, 0);
    let worker = home.pid("db", "worker_pid").unwrap();
    fs::write(home.active(), "{}\n").unwrap();
    wait_for("the record is back", 20, || home.pid("db", "worker_pid") == Some(worker));
}

fn changed_settings_need_a_restart() {
    let (home, db) = (Home::new("changed"), Database::new());
    let (old, new) = (free_port(), free_port());
    home.items(&[ssh_item("db", "db", old, db.port)]);
    assert_eq!(home.wait(&["start", "db"]).0, 0);
    home.items(&[ssh_item("db", "db", new, db.port)]);
    let (_, text) = home.run(&["ls"]);
    // the line shows what runs, the note what would run
    assert!(text.lines().any(|l| l.starts_with("●   db") && l.contains(&format!("127.0.0.1:{}", old))), "{}", text);
    assert!(
        text.contains(&format!("items.json was changed since (127.0.0.1:{} -> 127.0.0.1:{}): sq tunnel restart 'db'", new, db.port)),
        "{}",
        text
    );
    let (code, text) = home.wait(&["restart", "--all"]);
    assert_eq!(code, 0, "{}", text);
    assert_eq!(ask(new), "hello");
    assert!(TcpStream::connect(("127.0.0.1", old)).is_err());

    // gone from items.json: it still shows, and can be stopped
    home.items(&[ssh_item("other", "other", old, db.port)]);
    let (_, text) = home.run(&["ls"]);
    assert!(text.lines().any(|l| l.starts_with("●   db") && l.contains("connected (pid:")), "{}", text);
    assert!(text.contains("not in items.json any more: sq tunnel stop 'db'"), "{}", text);
    let (code, text) = home.wait(&["restart", "--all"]);
    assert_eq!(code, 0);
    assert!(text.contains("db is not in items.json any more: left as it is") && text.contains("no tunnel is running"), "{}", text);
    assert_eq!(ask(new), "hello");
    assert_eq!(home.run(&["stop", "--all"]), (0, "1 tunnel(s) stopped.\n".to_string()));
}

/// T1: Docker's proxy takes connections before anything works behind it.
fn docker_takes_connections_before_it_works() {
    let (home, db, port) = (Home::new("bridge"), Database::new(), free_port());
    home.stage("docker-info", "Docker Desktop [name=seccomp,profile=builtin]");
    home.stage("target", &format!("127.0.0.1:{}", db.port));
    home.stage("starts-after", "3000");
    home.items(&[sql_item("sql", port)]);
    let started = Instant::now();
    assert_eq!(home.run(&["start", "sql", "--no-wait"]).0, 0);
    wait_for("the port is open", 10, || TcpStream::connect(("127.0.0.1", port)).is_ok());
    let (_, text) = home.run(&["ls"]);
    assert!(text.contains("connecting"), "the port is open, but nothing works yet: {}", text);
    let (code, text) = home.wait(&["start", "sql"]);
    assert_eq!(code, 0, "{}", text);
    assert!(started.elapsed() >= Duration::from_secs(3), "{:?}", started.elapsed());
    assert_eq!(ask(port), "hello");
    let run = home.seen("docker.log");
    assert!(run.contains(&format!("-p 127.0.0.1:{}:5432", port)) && run.contains("--address 0.0.0.0 --port 5432"), "{}", run);

    // the worker and the docker command are killed: the container goes on
    for field in ["worker_pid", "tunnel_pid"] {
        unsafe { libc::kill(home.pid("sql", field).unwrap(), libc::SIGKILL) };
    }
    wait_for("both are gone", 5, || home.run(&["ls"]).1.contains("a killed worker left the container sq-tunnel-sql behind"));
    assert_eq!(home.run(&["stop", "sql"]).0, 0);
    wait_for("the container is gone", 5, || TcpStream::connect(("127.0.0.1", port)).is_err());
}

/// T4: on Linux no other container can reach the port of a tunnel.
fn docker_opens_its_port_on_the_host_only() {
    let (home, db, port) = (Home::new("host-net"), Database::new(), free_port());
    home.stage("docker-info", "Debian GNU/Linux 13 (trixie) [name=apparmor name=seccomp,profile=builtin name=cgroupns]");
    home.stage("target", &format!("127.0.0.1:{}", db.port));
    home.items(&[sql_item("sql", port)]);
    assert_eq!(home.wait(&["start", "sql"]).0, 0);
    let run = home.seen("docker.log");
    if cfg!(target_os = "linux") {
        assert!(run.contains("--network host") && !run.contains(" -p "), "{}", run);
        assert!(run.contains(&format!("--address 127.0.0.1 --port {}", port)), "{}", run);
    } else {
        assert!(!run.contains("--network"), "{}", run);
    }
    let container: i32 = home.seen("container-sq-tunnel-sql").parse().unwrap();
    assert!(alive(container));
    let (code, text) = home.run(&["stop", "sql"]);
    assert_eq!(code, 0, "{}", text);
    assert!(!alive(container));
    assert!(TcpStream::connect(("127.0.0.1", port)).is_err());

    // Docker refuses to share the network: the old way still works
    if cfg!(target_os = "linux") {
        home.stage("no-host-network", "");
        let (code, text) = home.wait(&["start", "sql"]);
        assert_eq!(code, 0, "{}", text);
        assert!(text.contains("cannot share the host's network namespace"), "{}", text);
        assert!(home.seen("docker.log").lines().last().unwrap().contains(" -p "));
    }
}

/// Containers belong to all accounts: with the same id only one tunnel can work at a time, but always one of them.
fn docker_of_two_accounts_with_one_id() {
    let (one, two, db) = (Home::new("one"), Home::new("two"), Database::new());
    // both ask the same Docker
    fs::remove_dir(two.dir.join("stage")).unwrap();
    std::os::unix::fs::symlink(one.dir.join("stage"), two.dir.join("stage")).unwrap();
    one.stage("docker-info", "Debian GNU/Linux 13 (trixie) [name=apparmor name=seccomp,profile=builtin name=cgroupns]");
    one.stage("target", &format!("127.0.0.1:{}", db.port));
    let id = format!("both{}", std::process::id());
    let ports = [free_port(), free_port()];
    for (home, port) in [&one, &two].into_iter().zip(ports) {
        home.items(&[sql_item(&id, port)]);
    }
    assert_eq!(one.wait(&["start", &id]).0, 0);
    let (code, text) = two.run(&["start", &id, "--wait", "3"]);
    assert!(code == 1 && text.contains("runs a tunnel with this id") && text.contains("is its"), "{}", text);
    assert_eq!(ask(ports[0]), "hello", "the second one leaves the container of the first alone");

    // the container ends: a dropped line, or a restart of Docker
    let container = one.seen(&format!("container-sq-tunnel-{}", id)).parse().unwrap();
    unsafe { libc::kill(container, libc::SIGKILL) };
    let is_open = |port: u16| TcpStream::connect(("127.0.0.1", port)).is_ok();
    wait_for("the container is gone", 5, || !is_open(ports[0]));
    wait_for("one of the two works again", 40, || ports.into_iter().any(is_open));
    let works = ports.into_iter().find(|port| is_open(*port)).unwrap();
    assert_eq!(ask(works), "hello");
    for home in [&two, &one] {
        assert_eq!(home.run(&["stop", &id]).0, 0);
    }
}

/// The worker of `sq tunnel boot`: a restart is left to systemd, which this test plays.
fn unit_is_restarted_by_systemd() {
    let (home, db, port) = (Home::new("unit"), Database::new(), free_port());
    home.items(&[ssh_item("db", "db", port, db.port)]);
    home.stage("unit", "Restart=on-failure\nLoadState=loaded");
    let worker = || {
        let mut c = home.sq(&["_watch", "db"]);
        c.env("SQ_TUNNEL_UNIT", "sq-tunnel-test-db.service");
        spawn(c)
    };
    let mut first = worker();
    wait_for("connected", 10, || home.run(&["ls"]).1.contains("connected (pid:"));
    assert!(home.run(&["ls"]).1.contains(", systemd)"));

    let restart = spawn(home.sq(&["restart", "db"]));
    let code = first.wait().unwrap().code();
    assert_eq!(code, Some(75), "a failure for systemd: it starts the unit again");
    let mut second = worker();
    assert_eq!(restart.wait_with_output().unwrap().status.code(), Some(0));
    assert_eq!(home.pid("db", "worker_pid"), Some(second.id() as i32));

    // no failure: it stays stopped
    let stop = spawn(home.sq(&["stop", "db"]));
    assert_eq!(second.wait().unwrap().code(), Some(0));
    assert_eq!(stop.wait_with_output().unwrap().status.code(), Some(0));

    // `sq tunnel boot remove`: systemd knows the unit no more, so nobody but sq can start the tunnel again
    let mut third = worker();
    wait_for("connected", 10, || home.run(&["ls"]).1.contains("connected (pid:"));
    home.unstage("unit");
    let restart = spawn(home.sq(&["restart", "db"]));
    assert_eq!(third.wait().unwrap().code(), Some(0), "stopped, not sent to systemd");
    assert_eq!(restart.wait_with_output().unwrap().status.code(), Some(0));
    wait_for("connected", 10, || home.run(&["ls"]).1.contains("connected (pid:"));
    assert!(!home.run(&["ls"]).1.contains("systemd"));
    assert_eq!(home.run(&["stop", "db"]).0, 0);

    // systemd is told not to try again when items.json is wrong
    let watch = |id: &str| home.sq(&["_watch", id]).output().unwrap().status.code();
    assert_eq!(watch("nothing"), Some(78));
    home.items(&[r#"{"id":"db","type":"ssh-tunnel","name":"db","host":"-oProxyCommand=x","local-port":5}"#.to_string()]);
    assert_eq!(watch("db"), Some(78));
    let (code, text) = home.wait(&["start", "db"]);
    assert_eq!(code, 1);
    assert!(text.contains("invalid SSH host '-oProxyCommand=x'"), "{}", text);
}

fn names_and_mistakes() {
    let (home, db) = (Home::new("names"), Database::new());
    let (one, two) = (free_port(), free_port());
    home.items(&[ssh_item("a", "same", one, db.port), ssh_item("b", "same", two, db.port)]);
    let (code, text) = home.wait(&["start", "a", "x"]);
    assert_eq!(code, 1);
    assert!(text.contains("tunnel 'x' not found in items.json") && !home.run(&["ls"]).1.contains("pid:"), "nothing is started: {}", text);
    let (code, text) = home.wait(&["start", "a", "b"]);
    assert_eq!(code, 0, "{}", text);
    let (code, text) = home.run(&["stop", "same"]);
    assert_eq!(code, 1);
    assert!(text.contains("2 running tunnels are named 'same'. Which one? a, b"), "{}", text);
    assert_eq!(home.run(&["stop", "a"]).0, 0);
    assert_eq!(home.run(&["stop", "same"]).0, 0, "only one is left");
    assert!(home.wait(&["start", "same"]).1.contains("several tunnels are named 'same': taking a"));

    for args in
        [&["start"][..], &["stop"], &["restart"], &["start", "a", "--wat"], &["start", "a", "--wait", "x"], &["stop", "a", "--dry-run"]]
    {
        assert_eq!(home.run(args).0, 1, "{:?}", args);
    }
    assert!(home.run(&["ls"]).1.contains("pid:"), "a mistake stops nothing");
    assert!(home.run(&["restrat", "a"]).1.contains("Unknown tunnel command: restrat"));
}

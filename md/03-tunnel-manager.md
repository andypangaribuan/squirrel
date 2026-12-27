# 03 — Tunnel Manager (`sq tunnel`)

## Overview

`sq tunnel` provides both an interactive **Terminal UI (TUI)** and **CLI subcommands** to manage persistent background port-forwarding tunnels across three backends:

1. **SSH Tunnels** (`ssh-tunnel` / `ssh`)
2. **Google Cloud IAP & Bastion SSH Tunnels** (`docker-gcloud-tunnel` / `gcloud` / `iap`)
3. **Google Cloud SQL Auth Proxy** (`cloud-sql-proxy` / `docker-cloud-sql-proxy`)

Each active tunnel runs in a detached background supervisor process (`sq tunnel _watch <item-id>`) with automatic reconnection on drop, a test connection through the tunnel, atomic state synchronization, and bounded log files.

---

## CLI Commands

```bash
sq tunnel                               # Open full interactive TUI tunnel manager
sq tunnel --min | -m                    # Open compact/minimal interactive TUI (Name, Local Forwarding, Duration)
sq tunnel list | ls | status            # What runs, where it leads, and what is wrong with it
sq tunnel start <id|name>...            # Start tunnels, and wait until connections get through
sq tunnel stop <id|name>... | --all     # Stop them and clean up their workers/containers
sq tunnel restart <id|name>... | --all  # Stop and start: after a change in items.json, or to use a new version of sq
sq tunnel boot                          # Which tunnels start with this server (Linux with systemd)
sq tunnel boot add <id|name>...         # Let them start with it (-y: don't ask, --dry-run: only show the units)
sq tunnel boot remove <id|name>...      # Not any more
sq tunnel --help | -h                   # Show usage help
```

*(Internal: `sq tunnel _watch <id>` is spawned automatically by `manager::start_tunnel` in its own Unix process group, or by the systemd unit of `sq tunnel boot`.)*

- **`start` and `restart` tell whether the tunnel works.** They wait up to 60 seconds (`--wait <seconds>`) and print why a try failed, e.g. `⚠ ssh: connect to host gate port 22: Connection refused (exit status: 255)`. Exit code 0 means that every tunnel is connected, 1 that one is not; sq then keeps trying in the background. `--no-wait` returns at once with 0, as `start` did before.
- **In a script** (the output is no terminal) they return at once too, as before, unless you give `--wait`. So a unit of your own with `Type=oneshot` and `ExecStart=sq tunnel start db` goes on working when the network comes up late: waiting there would fail after a minute, and systemd would end the worker together with the unit. `sq tunnel start db --wait 60 && pg_dump …` is what a script needs that uses the tunnel right away.
- **Settings that can never work** (no host, an image that starts with `-`, …) are refused at once: nothing is started.
- **Names:** a tunnel is found by its `id` first, then by its `name`. When several running tunnels have the same name, `stop` asks for the id. When the `id` in `items.json` is changed or added while the tunnel runs, it stays the same tunnel: `ls`, `stop` and `restart` find it by its name.

### `ls`

The table shows what really runs: a running tunnel is listed with the settings it was started with. A line below it (`↳`) says what is wrong or different:

| Line | Meaning |
| :--- | :--- |
| `ssh: … Connection refused (exit status: 255)` | Why the last try failed. sq tries again by itself. |
| `the tunnel is open, but 10.0.0.5:5432 behind it ends every connection` | The tunnel works, its target does not answer. |
| `a connection at 2026-12-24 10:15 did not reach 10.0.0.5:5432: channel 2: open failed: …` | The tunnel is connected, but a connection through it failed. The line goes away 10 minutes after the last one. |
| `another worker (PID 4711) runs a tunnel with this id, …` | Another account on this server uses the same `id` for a Docker tunnel, and its container is running. Containers are shared by all accounts, so only one of the two tunnels works at a time: when that container ends, the one that tries first gets the next. Give one of them another `id`. |
| `its worker was killed: …` | The `ssh` or `docker run` goes on without a supervisor. `start` or `restart` replaces it, `stop` ends it. |
| `a killed worker left ssh, PID 4711 behind` | The same, and `active.json` knows nothing of it. |
| `items.json was changed since (…): sq tunnel restart <id>` | The new settings are not used yet. A new `description` or display name does not count. |
| `not in items.json any more: sq tunnel stop <id>` | It runs, but cannot be started again. |

After the table come leftovers that fit no tunnel, with the command that ends them, and the tunnels that were started by another version of sq.

### `boot`

`sq tunnel boot add <id>` writes one systemd unit per tunnel, `/etc/systemd/system/sq-tunnel-<user>-<id>.service`, and enables it. The unit runs the worker as you (`User=`), not as root, with your current `PATH`; only writing it needs `sudo`.

- systemd starts the tunnel at boot, and again when its worker was killed (`Restart=on-failure`). `sq tunnel stop` is no failure: the tunnel stays stopped until the next boot.
- `ls`, the TUI, `stop` and `restart` treat it like any other tunnel, without `sudo`. `restart` leaves it with systemd: the worker gets SIGUSR1, ends with exit code 75, and systemd starts it again. Where systemd would not do that (after `boot remove`, or when the `id` was changed), sq stops the tunnel and starts it itself.
- Only units whose `User=` is you are shown and changed. A unit of another account with the same file name is never overwritten: sq asks for another `id`.
- A tunnel that is running when you add it is not interrupted; the command that hands it over to systemd is printed.
- There is no SSH agent at boot: a key with a passphrase does not work there.
- When `items.json` is wrong, the worker ends with exit code 78 and systemd does not try again: the unit is `failed`, which `sq linux services review` shows.

---

## Configuration & State Directory (`~/.squirrel/tunnel/`)

Created automatically on first run via `ensure_dirs_and_templates()`:

| File / Directory | Purpose |
| :--- | :--- |
| `~/.squirrel/tunnel/items.json` | Tunnel definitions. Supports a JSON array `[...]`, a single JSON object `{...}`, or `{ "items": [...] }`. |
| `~/.squirrel/tunnel/active.json` | Live state of running tunnel workers (`BTreeMap<id, ActiveRecord>`, sorted keys, atomic write via temp file + rename). |
| `~/.squirrel/tunnel/.active.lock` | Unix `flock` lockfile (`LOCK_EX` for writes, `LOCK_SH` for reads) preventing race conditions across concurrent workers and TUI/CLI processes. |
| `~/.squirrel/tunnel/ssh-keys.config` | Dedicated OpenSSH config (`chmod 0600`) passed via `ssh -F` for `ssh-tunnel` items. |
| `~/.squirrel/tunnel/.ssh/` | Persistent SSH key directory mounted into `docker-gcloud-tunnel` containers when no explicit `ssh-key` is configured. |
| `~/.squirrel/tunnel/logs/<safe-name>.log` | Per-tunnel supervisor & child process stdout/stderr log. Automatically trimmed from `> 10,000` lines down to the latest `5,000` lines (`MAX_LOG_LINES` / `TRIM_LOG_LINES`). |

---

## `items.json` Schema (`TunnelItem`)

| Field | JSON Aliases | Required / Default | Description |
| :--- | :--- | :--- | :--- |
| `id` | — | Optional (falls back to `name`) | Unique stable identifier used in `active.json`, container names (`sq-tunnel-<safe_name>`), and log filenames. |
| `type` | `tunnel_type`, `tunnel-type` | Required | Backend type: `ssh-tunnel`, `docker-gcloud-tunnel`, `cloud-sql-proxy` (matched case-insensitively). |
| `name` | — | Required | Human-readable display name. |
| `description` | — | Optional (`""`) | Notes shown in the full TUI table. |
| `host` | — | SSH only | Host alias defined in `~/.squirrel/tunnel/ssh-keys.config`. |
| `local-bind` | `local_bind` | Default `"127.0.0.1"` | Local interface address to bind. |
| `local-port` | `local_port` | Required (number or string) | Local listening port. |
| `remote-bind` | `remote_bind` | Default `"127.0.0.1"` | Remote target host/IP (used by SSH and GCloud bastion forwarding). |
| `remote-port` | `remote_port` | Optional (defaults to `local-port`) | Remote destination port. |
| `project` | — | GCloud / Cloud SQL | GCP project ID. |
| `zone` | — | GCloud / Cloud SQL | GCP compute zone (GCloud) or region (Cloud SQL Proxy; defaults to `asia-southeast2` if `instance` is not already `project:region:instance`). |
| `instance` | — | GCloud / Cloud SQL | GCE VM instance name (supports `user@instance`) or Cloud SQL connection name. |
| `user` | `username`, `ssh_user`, `ssh-user` | Optional (GCloud) | Explicit SSH user for bastion IAP forwarding (bypasses OS Login via `ProxyCommand gcloud compute start-iap-tunnel`). |
| `ssh-key` | `ssh_key`, `identity-file`, `identity_file`, `identity` | Optional (GCloud) | Path to SSH private key (supports `~`; auto-strips accidental `.pub` suffix). |
| `service-account-key` | `service_account_key`, `service-account`, `sa_key`, `sa-key` | Optional (GCloud / Cloud SQL) | Path to GCP Service Account JSON key mounted read-only into the Docker container. |
| `image` | — | Optional (Docker) | Custom Docker image override. Defaults: `google/cloud-sdk:alpine` (GCloud) or `gcr.io/cloud-sql-connectors/cloud-sql-proxy:2.26.0` (Cloud SQL Proxy). |
| `network` | — | Optional (Docker) | `host` or `bridge`, see [Which network a container gets](#which-network-a-container-gets). Without it sq picks one. |

---

## Tunnel Backends & Worker Supervision (`worker.rs`)

Every `ssh`, in a container or not, runs with `ServerAliveInterval=15` and `ServerAliveCountMax=3`: when the other side is gone without a word (a server that crashed, a firewall that forgot the connection), it ends after 45 to 60 seconds and the worker starts it again. `ConnectTimeout=120` does the same while there is no connection yet: a server that takes the connection and says nothing, or a `ProxyCommand` that hangs. Two minutes leave time for a login in the browser (`cloudflared access ssh`). With `ExitOnForwardFailure=yes` it also ends when it cannot open the local port.

### 1. SSH Tunnel (`ssh-tunnel`)
Runs native `ssh -F ~/.squirrel/tunnel/ssh-keys.config -N -L <local-bind>:<local-port>:<remote-bind>:<remote-port> <host>` with:
- `ExitOnForwardFailure=yes`
- `ServerAliveInterval=15`, `ServerAliveCountMax=3`
- `StrictHostKeyChecking=accept-new`, `TCPKeepAlive=yes`, `ConnectTimeout=120`

### 2. GCloud Tunnel (`docker-gcloud-tunnel`)
Runs inside `docker run --rm --log-driver none --name sq-tunnel-<safe_name>` with `CLOUDSDK_CORE_DISABLE_PROMPTS=1`. Its output is in the log of the tunnel; `--log-driver none` keeps Docker from writing a second copy that nobody trims.
- Activates service account key (if configured) and sets GCP project.
- **Direct IAP mode** (when no `user` and `remote-bind` is `127.0.0.1`/`localhost`): runs `gcloud compute start-iap-tunnel <instance> <remote-port> --local-host-port=<bind>:<local-port>`.
- **Bastion SSH forwarding mode** (when `user` is specified or `remote-bind` targets another host):
  - With `user`: runs `ssh -i <key> -o ProxyCommand="gcloud compute start-iap-tunnel ..." -N -L <bind>:<local-port>:<remote-bind>:<remote-port> <user>@<instance>`, with the same `ssh` options as above.
  - Without `user`: runs `gcloud compute ssh ... --ssh-flag="-N" --ssh-flag="-L" --ssh-flag="<bind>:<local-port>:<remote-bind>:<remote-port>"`, with the same options as `--ssh-flag`s.
- `<bind>` is `local-bind` on the host's network and `0.0.0.0` on Docker's bridge.

### 3. Cloud SQL Proxy (`cloud-sql-proxy`)
Runs `gcr.io/cloud-sql-connectors/cloud-sql-proxy:2.26.0` inside `docker run --rm --log-driver none --name sq-tunnel-<safe_name>` with `--address <local-bind> --port <local-port>` on the host's network, `--address 0.0.0.0 --port <remote-port>` on Docker's bridge, and optional `--credentials-file /secrets/key.json`.

### Which network a container gets

On Docker's bridge the program in the container has to listen on every address of the container, and Docker hands the local port on to it (`-p <local-bind>:<local-port>:…`). Every other container on that bridge can then connect to the tunnel, past `local-bind`; with `"iptables": false` in `daemon.json`, those of the other networks too.

So on Linux sq starts the container with `--network host`: the program opens `<local-bind>:<local-port>` itself, and nothing else can reach it. It also needs no IP forwarding, no NAT and no `docker-proxy` then. sq takes the bridge where the host's network cannot be shared or does not help:

- a `local-bind` that is not loopback, such as `0.0.0.0` or the address of a VPN: other machines use this tunnel. Docker lets them in past ufw, which would stop them at a port of the host. To put it behind ufw, set `"network": "host"` and allow the port there
- Docker Desktop (macOS) and rootless Docker, which have a network of their own, and Docker with user namespaces (`userns-remap`)
- a `local-port` below 1024
- when `docker run` refuses `--network host`: the next try goes over the bridge
- `"network": "bridge"` in `items.json`; `"network": "host"` always takes the host's network

### Status Lifecycle & Auto-Reconnect
- **States:** `inactive` (gray `●`), `connecting` (yellow `●`), `connected` (green `●`), `disconnected` (red `●`).
- **Test connection:** a tunnel is `connected` when a connection through it stays open for 4 seconds (a target that is switched off is only reported after about 3), or when the other side says something. That a connection is taken proves nothing: `docker-proxy` takes every one, also when nothing works behind it. sq connects twice a second in the first minute, then every 15 seconds, until one stays open; then `connected_at` is set, and sq opens no more connections (MySQL counts connections that end without a word as errors, and after 100 of them locks the sender out).
- **While connected:** `ssh` finds out by itself that the line is dead (see above). On Linux the worker also looks every 10 seconds whether something still listens on the local port, in the kernel's table (`/proc/net/tcp`); when that is not so twice in a row, it starts the tunnel again. It also reads what `ssh`, gcloud and the Cloud SQL proxy say about connections that did not get through, and keeps the last one for 10 minutes: that is how a target shows up behind a firewall that drops everything, because there a connection only fails after about two minutes.
- **Port already in use:** Before each spawn the worker checks that nothing else has `local-bind:local-port`: on Linux it tries to open the port, on macOS it connects and sees whether somebody answers, because two programs can share a port there. If something has it, it does not spawn the child; it reports `disconnected` with `last_error` "local port … is in use by another program: sq port … shows which" and retries with the same backoff.
- **One worker per tunnel:** `start` checks for a live worker, spawns the new one and records it under a single exclusive lock on `active.json`, so two quick starts cannot launch two workers. A worker that finds another live worker already owning its record exits without touching that worker's record or Docker container.
- **Worker identity:** A PID from `active.json` only counts as a live worker when `ps` shows a non-zombie process whose command line contains `tunnel _watch` and the id of this tunnel (one batched `ps` call for all records). A stale PID that the OS reused is treated as dead and is never signalled by `stop`, `stop all` or `restart all`, also when it belongs to the worker of another tunnel now, which happens after a crash with `sq tunnel boot`: systemd starts all workers at once. The same goes for the `ssh` or `docker run` of a worker: it has to be in the worker's process group.
- **One owner per container:** before a worker removes a leftover container it looks for another live worker, of any account, with the same id. When there is one it leaves the container alone and says so.
- **Killed workers:** the `ssh` or the container of a worker that was killed goes on and keeps the local port. Its record stays, so `ls` shows it, and `start`, `restart` and `stop` end it first. Without a record an `ssh` is found by its command line, and a container by its name.
- **Auto-retry:** If the child exits unexpectedly, status transitions to `disconnected`, `retry_count` increments, and the worker waits 3 seconds before it tries again, then 6, 12, 24, and 30 seconds from the fifth time on. Once connected it starts with 3 again. `last_error` keeps the reason until a connection gets through: the last line of the child's output that names a mistake.
- **Clean shutdown:** Handles `SIGTERM`, `SIGINT`, `SIGHUP`; ends the child process, runs `docker rm -f sq-tunnel-<safe_name>` for Docker backends, and removes its entry from `active.json`. `stop` waits up to 10 seconds for that before it uses `SIGKILL`.
- **Different versions of sq:** a worker keeps the version and the settings it was started with until it is restarted. After `sq update`, `sq tunnel ls` names the tunnels that still run with the old one. A TUI that was open during the update starts them with the new program. Workers of 2.1.35 and older write `active.json` without the newer fields (`item`, `sq`, `unit`), so those are optional.

---

## Interactive TUI (`tui.rs`)

Built with `ratatui` + `crossterm` (500ms event poll + auto-refresh):

### Keybindings

| Key | Mode | Action |
| :--- | :--- | :--- |
| `↑` / `k`, `↓` / `j` | Main | Move selection up / down (wraps around) |
| `Home` / `g`, `End` / `G` | Main | Jump to first / last tunnel |
| `Enter` | Main | Open Start / Stop confirmation modal for selected tunnel |
| `f` or `/` | Main | Activate live search filter (matches ID, name, description, type, host, instance, user, project, bind addresses, and ports) |
| `r` | Main | Reload `items.json` and sync active statuses |
| `p` | Main | Restart all tunnels that run; asks first |
| `o` | Main | Stop all tunnels that run; asks first |
| `q` or `Ctrl+C` | Main | Quit TUI (background tunnels continue running) |
| `Esc` | Main / Search / Modal | Clear active filter (or quit if empty) / exit search / close modal |
| `←` / `→` / `Tab`, `Enter` | Modal | Toggle Execute / Cancel button, confirm action. For all tunnels, Cancel is chosen at first |
| `y`, `n` | Modal | Yes, no |

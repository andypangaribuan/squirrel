# Squirrel (`sq`) — Documentation & Agent Knowledge Base

Welcome to **Squirrel (`sq`)**, a fast, single-binary Rust CLI toolkit (`v2.1.35`) built for daily DevOps, Kubernetes, Docker, SSH/GCP tunnel management, Linux host / VPS review & configuration (ssh, firewall, updates, disk, …), interactive taskfile execution, and local Kubernetes secret encryption.

---

## Mandatory Instructions for AI Agents

> **IMPORTANT — READ BEFORE MAKING ANY CHANGES:**
>
> 1. **Read First:** Whenever a new agent session starts on this repository, read the markdown files in `./md/` first to understand the CLI's commands, flags, architecture, file formats, and conventions.
> 2. **Always Use Global Devbox Rust (`rust-1.100`):** Never invoke local/Homebrew `cargo`, `rustc`, `clippy`, or `rustfmt` directly when `DEVBOX_SHELL_ENABLED` is not `"1"`. Always run Rust commands through `~/.devbox/global/rust-1.100/devbox.json` (see `AGENTS.md`).
> 3. **Keep `./md/`, `./docs/`, and `README.md` Synchronized:** This applies to every change, enhancement, or update, on every machine (Mac, Linux, or any other). In the same task, update the files in `./md/` that describe what changed and `README.md`, then run `./.taskfile docs` to rebuild `docs/squirrel-guide.pdf` (see `AGENTS.md`).

---

## Repository Layout

```text
squirrel/
├── AGENTS.md           # Mandatory rules & Devbox Rust 1.100 workflow for AI agents
├── Cargo.toml          # Rust 2024 edition crate manifest (binary: `sq`)
├── build.rs            # macOS linker flags (`-Wl,-dead_strip_dylibs`) for portable binaries
├── README.md           # Project overview, quick installation & usage
├── .taskfile           # Project task runner (auto-wraps Cargo with global Devbox rust-1.100)
├── rustfmt.toml        # Formatting config (max_width = 140, use_small_heuristics = "Max")
├── cspell.json         # Spell-check configuration
├── entitlements.plist  # macOS codesigning entitlements
├── docs/               # Published PDF documentation (`squirrel-guide.pdf`)
│   └── guide/          # PDF generator: `build.sh`, cover template, stylesheet, pinned tools (`devbox.json`)
├── md/                 # Detailed Markdown specifications & agent knowledge base (Single Source of Truth)
├── src/                # Rust source code
│   ├── main.rs         # CLI entry point, version constant (`2.1.35`), top-level command dispatch
│   ├── color.rs        # ANSI terminal color helpers & YAML syntax colorizer
│   ├── util.rs         # Shell/kubectl execution, timeouts, retries, docker exec wrapper, table parser/printer
│   └── cli/            # Subcommand implementations
│       ├── mod.rs      # Subcommand module exports
│       ├── choose.rs   # `sq choose` — fzf selector with `# title` group headers & separators (for .taskfile menus)
│       ├── menu.rs     # grouped fzf menu engine shared by `sq -i` and `sq choose` (headers, separators, live search); `HEIGHT` (~90%) used by every fzf menu
│       ├── docker.rs   # `sq docker` — formatted `ps` and `images`
│       ├── git.rs        # `sq git` — interactive picker & workflow shortcuts (`-z`, `-d`, `-s`, `-p`, `-r`, `-b`, `-l`)
│       ├── git_account.rs # `sq git account`, `sq git clone`, `sq git edit`, `sq git resolve` — encrypted PAT manager & repo auth
│       ├── ls.rs       # `sq ls` — colorized tree-formatted directory & size listing
│       ├── port.rs     # `sq port` — listening ports (local / public / interface) with their process, container or service; `%` search
│       ├── prereq.rs   # `sq prereq` — check (`--check`) & install (`--install` checklist) the third-party CLIs sq uses
│       ├── ssh.rs        # `sq ssh` — fzf-powered SSH host selector grouped by ~/.ssh/config & config.d
│       ├── ssh_tunnel.rs # `sq ssh-tunnel` — interactive foreground SSH port-forward tunnel with port conflict killer & auto-retry
│       ├── taskfile.rs   # `sq taskfile` — `.taskfile` task parser & bash executor
│       ├── tmux.rs       # `sq tmux` — tmux session, split & pane resize shortcuts
│       ├── update.rs     # `sq update` — self-update from the latest GitHub release (SHA-256 checked, atomic swap; helpers shared with `sq prereq`)
│       ├── y_secret.rs # `sq y-secret` — recursive unencrypted `.secret.yml` scanner & encryptor
│       ├── kube/       # `sq kube` — pods viewer, YAML template renderer, apply/diff/delete, secret crypto
│       ├── linux/      # `sq linux` — Linux host / VPS topics: ssh, firewall, users, logins, sysctl, updates, time, memory, disk, journal, docker, services
│       └── tunnel/     # `sq tunnel` — TUI & background daemon for SSH, GCloud IAP, and Cloud SQL Proxy tunnels
└── template/           # Default Kubernetes YAML manifest templates (root + `v2r/` Gateway API templates)
```

---

## Quick Start (Development)

All build and test commands use the global Devbox `rust-1.100` toolchain (`~/.devbox/global/rust-1.100/devbox.json`):

```bash
# Open an interactive Devbox shell with Rust 1.100.0
./.taskfile shell

# Run check, debug build, clippy, and rustfmt check
./.taskfile check

# Run all unit tests
./.taskfile test

# Rebuild docs/squirrel-guide.pdf from md/ (macOS and Linux)
./.taskfile docs

# Build release binary for macOS arm64 (.releases/sq-darwin-arm64); on Linux use release-linux
./.taskfile release

# Install built release binary to /usr/local/bin/sq
./.taskfile cp-release
```

---

## Documentation Index (`./md/`)

1. **[01-cli-overview-and-architecture.md](./01-cli-overview-and-architecture.md)**
   - Top-level commands, module layout, `util.rs` command execution & `kubectl` timeout/retry/container-exec architecture, `color.rs` ANSI helpers, the `sq update` self-update (GitHub release, SHA-256 check, atomic swap), `.taskfile` workflows, and build configuration.
2. **[02-kube-and-secrets.md](./02-kube-and-secrets.md)**
   - Complete specification of `sq kube pods`, `sq kube action` (`apply`, `yml`, `diff`, `delete`, `conf`, `secret`, `pods` subcommands), `KYML_*` environment & `.cm.yml`/`.secret.yml` substitution, template lookup hierarchy, block directives (`DELETE_LINE`, `DELETE_BLOCK`, `DEFAULT`), AES-256-GCM secret encryption, and `sq y-secret`.
3. **[03-tunnel-manager.md](./03-tunnel-manager.md)**
   - Complete specification of `sq tunnel`: interactive `ratatui` TUI (standard and `--min` modes, keybindings, live filtering, status indicators), CLI commands (`list`/`ls`/`status`, `start`, `stop`), `~/.squirrel/tunnel/` configuration files (`items.json`, `active.json`, `ssh-keys.config`, `logs/`), tunnel backends (`ssh-tunnel`, `docker-gcloud-tunnel`, `cloud-sql-proxy`), file locking (`flock`), and background worker supervision.
4. **[04-docker-choose-taskfile.md](./04-docker-choose-taskfile.md)**
   - Reference for `sq docker` (`ps` with compact mode & port deduplication, `compose ps` whose compact mode shows each image's tag as `VERSION`, `images` with `--contains`), `sq choose` (`fzf` selector with `# title` group headers, separators, live search that keeps headers, and direct mode), `sq taskfile` (`#: ` comment parser, `#: space`, `»` secondary notes, `--file`, `--execute`), `sq ls` (tree directory listing with `--d<N>` and `--size`), `sq ssh` (`fzf` grouped SSH host selector), `sq port` (listening ports by scope with process, PID, user and location; `%` search; what is visible without root), and `sq prereq` (`--check` status table; `--install` checklist that downloads `fzf` / `stern` from GitHub and `kubectl` from dl.k8s.io with SHA-256 checks, and installs the rest with `apt-get` / Homebrew).
5. **[05-linux.md](./05-linux.md)**
   - Complete specification of `sq linux`: topic-based review & configuration of a Linux host / VPS (Debian / Ubuntu), the overall `sq linux review` summary, guided questions (one at a time, numbered, each with what it does, why, what it can break and advice, then a `your answers:` summary) with validation, `-y` / `--dry-run` / `--no-sudo` / `--no-revert` flags, sudo handling (one password prompt up front), macOS behavior, the drop-in files sq writes, the **auto-revert timer** that undoes ssh / firewall changes unless a fresh login is confirmed (one update at a time, race-free keep-or-revert), and every topic: `ssh` (sshd drop-in `10-sq.conf`, Include parsing, `Match` blocks, values an earlier file decides, lockout guards), `firewall` (ufw vs. public listening ports, `update --allow` / `--blocked` that open or close only the ports named (a bare port = tcp and udp; `--comment` keeps the reason in the rule, and `show` prints it, like the reason after `# sq-firewall-exception:`), interface rules, databases open to everyone, SSH always kept open, Docker bypass), `users` (UID 0, empty passwords, full vs. command-limited sudo via groups, `%group` rules and aliases, Google Cloud's `google-sudoers` not flagged, NOPASSWD, groups that give root, SSH keys), `logins` (SSH logins, failed attempts per connection, sudo use and refusals from the journal; sq's own `SQ_READ=1` reads excluded), `sysctl` (hardening drop-in, applied with systemd-sysctl where procps is older than 4.0 and can't read its interface pattern lines; every setting explained with its risk, side effects and an apply / leave-out advice; the read-only AppArmor check: switched off, missing from the kernel, or on without a profile loaded), `updates` (security updates, apt / dpkg problems, reboot needed, services still running replaced code, unattended-upgrades; an end-of-life Debian release whose security source moved to `archive.debian.org` (`404 Not Found`), also explained when an upgrade fails; the `upgrade` preview with every version change and what installing it does; release support dates and the read-only `release` briefing for the upgrade to the next Debian release; clean), `time` (chrony / timesyncd / ntpsec sync, timezone, containers), `memory` (RAM, swap and its `/etc/fstab` line, OOM kills, pressure; swapfile and `vm.swappiness` drop-in), `disk` (usage, inodes, space users, guided cleanup), `journal` (journald size limit drop-in, persistent storage, lines journald skips, vacuum), and `docker` (json-file log limits in `daemon.json`, log truncation, restart policies, and exposure: ports published past ufw with the compose file line to change, the `# sq-firewall-exception` marker / label for ports public on purpose, privileged containers, Docker socket mounts, Docker API on TCP, docker group, `--bind local`; image age: running containers whose image was built more than 6 months ago, a newer image that is on the server but not in use; Docker not using AppArmor), and `services` (review only: failed units with the reason systemd recorded and their last output, restart loops, services enabled at boot that are stopped, timers that are enabled but not running, `logrotate` / `certbot` timers switched off, cron not running, cron jobs that fail and why Debian's cron needs `EXTRA_OPTS="-L 5"` to record them, containers that keep restarting, stopped with an error or fail their health check, services a VPS does not need; every finding names its own command).

---

## Published PDF Guide (`./docs/`)

- **[docs/squirrel-guide.pdf](../docs/squirrel-guide.pdf)** — Complete printable/shareable documentation covering installation, every `sq` command, configuration schemas, Kubernetes templating, secret encryption, and tunnel management. Built from the numbered files above by `./.taskfile docs`; never edited by hand.

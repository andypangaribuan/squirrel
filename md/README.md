# Squirrel (`sq`) — Documentation & Agent Knowledge Base

Welcome to **Squirrel (`sq`)**, a fast, single-binary Rust CLI toolkit (`v2.1.36`) built for daily DevOps, Kubernetes, Docker, SSH/GCP tunnel management, Linux host / VPS review & configuration (ssh, firewall, updates, certificates, backups, …), interactive taskfile execution, and local Kubernetes secret encryption.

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
├── tests/              # Integration tests: the `sq` binary, and `.taskfile`
├── src/                # Rust source code
│   ├── main.rs         # CLI entry point, version constant (`2.1.36`), top-level command dispatch
│   ├── release_key.pub # Public keys that sign releases, built into `sq` (one per line)
│   ├── color.rs        # ANSI terminal color helpers & YAML syntax colorizer
│   ├── temp.rs         # Temporary files and folders that are gone afterwards, also after Ctrl+C
│   ├── util.rs         # Shell/kubectl execution (one cluster per run), timeouts, retries, docker exec wrapper, quoting, safe printing of foreign text, table parser/printer
│   └── cli/            # Subcommand implementations
│       ├── mod.rs      # Subcommand module exports
│       ├── choose.rs   # `sq choose` — fzf selector with `# title` group headers & separators (for .taskfile menus)
│       ├── menu.rs     # grouped fzf menu engine shared by `sq -i` and `sq choose` (headers, separators, live search); `HEIGHT` (~90%) used by every fzf menu
│       ├── docker.rs   # `sq docker` — formatted `ps` and `images`
│       ├── git.rs        # `sq git` — interactive picker & workflow shortcuts (`-z`, `-d`, `-s`, `-p`, `-r`, `-b`, `-l`)
│       ├── git/          # status.rs (the one list of changes), select.rs (message or file?), save.rs (`-s`), secrets.rs (secret guard), reset.rs (`-r`)
│       ├── git_account.rs # `sq git account`, `sq git clone`, `sq git edit`, `sq git resolve` — encrypted PAT manager & repo auth
│       ├── git_account/  # verify.rs (what `resolve` tests on the server)
│       ├── ls.rs       # `sq ls` — colorized tree-formatted directory & size listing
│       ├── port.rs     # `sq port` — listening ports (local / public / interface) with their process, container or service; `%` search
│       ├── prereq.rs   # `sq prereq` — check (`--check`) & install (`--install` checklist) the third-party CLIs sq uses
│       ├── release_key.rs # The release keys & the check of an `ssh-keygen -Y sign` signature (used by `sq update`)
│       ├── ssh.rs        # `sq ssh` — fzf-powered SSH host selector grouped by ~/.ssh/config & config.d
│       ├── ssh_tunnel.rs # `sq ssh-tunnel` — interactive foreground SSH port-forward tunnel with port conflict killer & auto-retry
│       ├── taskfile.rs   # `sq taskfile` — `.taskfile` task parser & bash executor
│       ├── tmux.rs       # `sq tmux` — tmux session, split & pane resize shortcuts
│       ├── update.rs     # `sq update` — self-update from the latest GitHub release (signature & SHA-256 checked, atomic swap; helpers shared with `sq prereq`)
│       ├── y_secret.rs # `sq y-secret` — recursive unencrypted `.secret.yml` scanner & encryptor
│       ├── kube/       # `sq kube` — pods viewer, YAML template renderer, apply/diff/delete, checks of cluster / namespace / app, questions, secret crypto
│       ├── linux/      # `sq linux` — Linux host / VPS: 16 topics (one file or folder each), the overall review, accept, watch, history & undo, the auto-revert
│       └── tunnel/     # `sq tunnel` — TUI & background daemon for SSH, GCloud IAP, and Cloud SQL Proxy tunnels; units that start them at boot (`boot.rs`)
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
   - Top-level commands, module layout, `util.rs` command execution & `kubectl` timeout/retry/container-exec architecture, `color.rs` ANSI helpers, the `sq update` self-update (GitHub release, signature and SHA-256 check, atomic swap), signed releases (how they work, the first one, the second machine, a new, lost or stolen key), `.taskfile` workflows incl. publishing a release, and build configuration.
2. **[02-kube-and-secrets.md](./02-kube-and-secrets.md)**
   - Complete specification of `sq kube pods`, `sq kube action` (`apply`, `yml`, `diff`, `delete`, `conf`, `secret`, `pods` subcommands), argument rules, cluster / namespace / app checks, confirmation, `KYML_*` environment & `.cm.yml`/`.secret.yml` substitution, template lookup hierarchy, block directives (`DELETE_LINE`, `DELETE_BLOCK`, `DEFAULT`), AES-256-GCM secret encryption, and `sq y-secret`.
3. **[03-tunnel-manager.md](./03-tunnel-manager.md)**
   - Complete specification of `sq tunnel`: interactive `ratatui` TUI (standard and `--min` modes, keybindings, live filtering, status indicators), CLI commands (`list`/`ls`/`status`, `start` that waits until the tunnel works, `stop`, `restart`, `boot`), `~/.squirrel/tunnel/` configuration files (`items.json`, `active.json`, `ssh-keys.config`, `logs/`), tunnel backends (`ssh-tunnel`, `docker-gcloud-tunnel`, `cloud-sql-proxy`), file locking (`flock`), and background worker supervision.
4. **[04-docker-choose-taskfile.md](./04-docker-choose-taskfile.md)**
   - Reference for `sq docker` (`ps` with compact mode & port deduplication, `compose ps` whose compact mode shows each image's tag as `VERSION`, `images` with `--contains`), `sq choose` (`fzf` selector with `# title` group headers, separators, live search that keeps headers, and direct mode), `sq taskfile` (`#: ` comment parser, `#: space`, `»` secondary notes, `--file`, `--execute`), `sq ls` (tree directory listing with `--d<N>` and `--size`), `sq ssh` (`fzf` grouped SSH host selector), `sq port` (listening ports by scope with process, PID, user and location; `%` search; what is visible without root), and `sq prereq` (`--check` status table; `--install` checklist that downloads `fzf` / `stern` from GitHub and `kubectl` from dl.k8s.io with SHA-256 checks, and installs the rest with `apt-get` / Homebrew).
5. **[05-linux.md](./05-linux.md)**
   - Complete specification of `sq linux`, the topic-based review & configuration of a Linux host / VPS (Debian / Ubuntu):
     - **Everything at once:** `sq linux review` (levels `✓ · ⚠ ✗`, names of findings, `--json`, `--exit-code`, other servers with `--host`), `accept` (findings that are fine here), `watch` (a timer that runs the review and sends a message when something changes), `history` & `undo` (what sq changed, and the way back).
     - **How it asks and changes:** guided questions (numbered, each with what it does, why, what it can break and advice, then a `your answers:` summary) with validation, the flags `-y` / `--dry-run` / `--no-sudo` / `--no-revert`, one password prompt up front, the files sq writes, and the **auto-revert** that undoes ssh / firewall changes unless a new login was seen to work (timer, and a boot unit for the case that the server restarts in between).
     - **Security topics:** `ssh` (drop-in `10-sq.conf`, Include parsing, `Match` blocks, keys that really work, the running sshd against its files, lockout guards), `firewall` (ufw against the rules that are really loaded and the public ports, `update --allow` / `--blocked`, IPv6, Docker's bypass), `users` (UID 0, passwords, sudo rules that give root, groups, keys), `logins` (SSH logins, attacks and what came after them, sudo use), `sysctl` (hardening, forwarding that containers need, AppArmor), `certs` (certificates on disk against the ones the ports serve, renewals), `intrusion` (odd programs, preloaded libraries, SUID files, jobs that load code, and what is new since a baseline).
     - **Maintenance topics:** `updates` (security updates, apt / dpkg problems, replaced code still running, unattended-upgrades, the `upgrade` preview, the `release` briefing), `time`, `memory` (swap, OOM kills explained, crashes), `disk` (usage and when it is full, disk errors, read-only filesystems, RAID, SMART, cleanup), `journal` (how far back the log goes, its limit), `docker` (log limits, restart policies, data without a volume, image age, ports published past ufw, `# sq-firewall-exception`, containers that own the server), `services` (failed units, restart loops, timers, cron jobs that fail or never run, containers), `backup` (databases without one, backup files that are too old or too small).
     - Adding a topic, and testing (unit tests, and a virtual machine for everything that changes a server).

---

## Published PDF Guide (`./docs/`)

- **[docs/squirrel-guide.pdf](../docs/squirrel-guide.pdf)** — Complete printable/shareable documentation covering installation, every `sq` command, configuration schemas, Kubernetes templating, secret encryption, and tunnel management. Built from the numbered files above by `./.taskfile docs`; never edited by hand.

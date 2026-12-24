# Squirrel (`sq`)

`sq` (Squirrel) is a fast, single-binary Rust CLI toolkit (`v2.1.35`) for Kubernetes operations, YAML templating & local secret encryption, SSH/GCP tunnel management, Linux host / VPS review & configuration (ssh, firewall, updates, disk, …), formatted Docker output, `fzf` menu selection, and `.taskfile` execution.

## Documentation

- **PDF Guide:** [docs/squirrel-guide.pdf](./docs/squirrel-guide.pdf)
- **Markdown Knowledge Base (Single Source of Truth):** [md/README.md](./md/README.md)
  - [01 — CLI Overview & Architecture](./md/01-cli-overview-and-architecture.md)
  - [02 — Kubernetes (`sq kube`) & Secret Management (`sq y-secret`)](./md/02-kube-and-secrets.md)
  - [03 — Tunnel Manager (`sq tunnel`)](./md/03-tunnel-manager.md)
  - [04 — Docker, Choose & Taskfile](./md/04-docker-choose-taskfile.md)
  - [05 — Linux Host Configuration (`sq linux`)](./md/05-linux.md)
- **AI Agent Rules:** [AGENTS.md](./AGENTS.md)

## Installing

```sh
sudo rm -rf /usr/local/bin/sq && \
sudo curl -L https://github.com/andypangaribuan/squirrel/releases/latest/download/sq-`uname -s`-`uname -m` -o /usr/local/bin/sq && \
sudo chmod +x /usr/local/bin/sq
```

### Updating

```sh
sq update           # install the latest release if it is newer
sq update --check   # only show the installed and the latest version
```

`sq update` downloads the binary for your OS / CPU from the latest GitHub release, checks it against the SHA-256 GitHub publishes, makes sure it runs, then swaps it in place of the installed `sq` (using `sudo` when `/usr/local/bin` isn't writable).

## Usage

```sh
sq --help
sq -i        # interactive grouped command launcher (fzf)
sq --version
```

| Command | Description |
| :--- | :--- |
| `sq choose` | Interactive `fzf` selector for scripts and `.taskfile` menus, like `sq -i`: `"# title"` group headers, `""` separators, live search (headers and separators can't be selected) |
| `sq docker` | Formatted `docker ps` (`-c`), `docker images` (`-c`, `-gze`), `docker compose` (`ps`/`-c`; compact shows each image's tag as `VERSION`), and single-use `docker push` via `sq git account` |
| `sq git` | Interactive `fzf` git menu: `-z` status, `-d` diff, `-s` save/push, `-p` pull, `-r` reset, `-b` branch, `-l` log, `account` (interactive `ls`/`add`/`edit`/`rm`/`lock`), `clone`, `edit`, `resolve` |
| `sq kube` | Kubernetes pod viewer, YAML template renderer, `apply`/`diff`/`delete`/`conf`/`secret`, and pod ops |
| `sq linux` | Review & update a Debian / Ubuntu host or VPS by topic: `sq linux review` (all topics, one summary); security: `ssh` (password/root login, port, `Match` blocks, a config sshd rejects — auto-reverts unless a fresh login is confirmed), `firewall` (ufw; `update --allow` / `--blocked` open or close only the ports you name, a bare `443` meaning tcp and udp, with `--comment` for the reason, shown next to the port; databases open to everyone are flagged), `users` (review; full vs. command-limited sudo, groups that give root, Google Cloud's `google-sudoers` understood), `logins` (SSH logins, failed attempts, sudo use), `sysctl` (hardening; each setting explained: what it does, why, what it can break; AppArmor switched off or without profiles); maintenance: `updates` (security updates and unattended-upgrades; an end-of-life Debian whose security updates moved to `archive.debian.org`; `upgrade` shows every package's `old → new` version and what installing it does — restarts, reboot, new major versions — before you decide; `release` is a read-only briefing for the move to the next Debian release: support dates, what changes on this server, whether it is ready, the steps), `time` (clock sync, timezone), `memory` (swap, also after a reboot; OOM kills explained: what, where, why, how to fix; adds a swapfile), `disk` (usage + cleanup), `journal` (journald limit, journal kept on disk), `docker` (log limits; containers without a restart policy; ports published past ufw with the compose line to fix, `# sq-firewall-exception` for ports public on purpose, privileged containers, `--bind local`; running containers whose image was built more than 6 months ago; Docker not using AppArmor), `services` (review; failed services with the reason and their last output, services and containers that keep restarting, enabled services that are stopped, timers that are enabled but not running, cron jobs that fail, containers that stopped with an error or fail their health check, services a VPS does not need). `update` / `clean` ask one explained question at a time (does / why / breaks / advice, then a summary of your answers), `-y`, `--dry-run` |
| `sq ls` | Colorized tree-formatted directory & file listing (`--d<N>` depth, `--size` recursive sizes) |
| `sq port` | Shows the listening ports with the process, PID, user, and location behind each: `show` (all), `show local` (127.0.0.1), `show public` (0.0.0.0), or search a port with SQL-style wildcards (`sq port 1568%`) |
| `sq prereq` | Checks the third-party CLIs `sq` uses (`--check`: version, path) and installs the ones you pick in a checklist (`--install`): `fzf`/`stern` from GitHub releases and `kubectl` from dl.k8s.io (SHA-256 checked), the rest with `apt-get` / Homebrew |
| `sq ssh` | Interactive `fzf` SSH host selector grouped by `~/.ssh/config` and `~/.ssh/config.d` |
| `sq ssh-tunnel` | Foreground auto-retrying SSH port-forward tunnel with port conflict killer & `Ctrl+C` exit |
| `sq taskfile` | Parses and executes `#: ` documented functions in `.taskfile` |
| `sq tmux` | Ergonomic `tmux` shortcuts (`+`/`++` session, `.` detach, `-` kill, `--sb`/`--st`/`--sl`/`--sr` split, `--w`/`--h` resize) |
| `sq tunnel` | Interactive TUI (`--min`) and background daemon for SSH, GCloud IAP, and Cloud SQL Proxy tunnels |
| `sq update` | Updates `sq` itself to the latest GitHub release (`--check` to only compare versions, `--force` to reinstall) |
| `sq y-secret` | Recursively scans for unencrypted `.secret.yml` files (`-x` to encrypt with AES-256-GCM) |

## Third-Party Packages

Run `sq prereq --check` to see which tools are installed (version and path), and `sq prereq --install` to pick the ones to install in a checklist (or name them: `sq prereq --install fzf stern`). `fzf` and `stern` come from their latest GitHub release and `kubectl` from dl.k8s.io, checked against the published SHA-256 and placed in `/usr/local/bin` (`--dir` to change); the others come from `apt-get` (Debian / Ubuntu) or Homebrew (macOS).

Common optional dependencies:

- `fzf` — for `sq choose` and `sq ssh`
- `watch` — for `sq kube pods --watch` / `events --watch`
- `expect` (`unbuffer`) — for colored `sq kube` watch output
- `kubectl` — for `sq kube`
- `stern` — for `sq kube action ... pods logs`
- `docker` — for `sq docker`, `sq tunnel` (GCloud/Cloud SQL), and `sq kube --cloud-sdk-container`

## Development (Global Devbox Rust `1.100`)

This project uses Rust `1.100.0` via global Devbox (`~/.devbox/global/rust-1.100/devbox.json`). All Rust commands in `.taskfile` automatically execute inside Devbox:

```sh
./.taskfile shell       # Open Devbox shell (starts Nix daemon if needed)
./.taskfile check       # cargo check, build, clippy, and rustfmt check
./.taskfile test        # Run unit tests
./.taskfile docs        # Rebuild docs/squirrel-guide.pdf from md/ (macOS and Linux)
./.taskfile release     # Build the macOS release binary, on a Mac (.releases/sq-darwin-arm64)
./.taskfile release-linux [x86_64|aarch64]  # Static musl binaries via cross (.releases/sq-linux-<arch>, both by default)
./.taskfile cp-release  # Install this machine's release binary (macOS or Linux) to /usr/local/bin/sq
./.taskfile upload [--dry-run]  # Publish a GitHub release (version prompt, docs & PDF, build, commit, push, upload)
```

## Versioning

We use [SemVer](http://semver.org/) for versioning. For the versions available, see the [tags on this repository](https://github.com/andypangaribuan/squirrel/tags).

### Publishing a release (`./.taskfile upload`, macOS)

1. Shows the latest release on GitHub, `VERSION` in `src/main.rs`, and a recommended version (`VERSION` when it is newer than the latest release, otherwise the next patch), then asks `version [2.1.24]:`.
2. Shows the plan and asks `publish v2.1.24? [y/N]`:
   - When the version differs from `VERSION`, it is set in `src/main.rs`.
   - The docs follow: the version is updated in `AGENTS.md`, `README.md` and `md/`, and `docs/squirrel-guide.pdf` is rebuilt.
   - The 3 binaries (`sq-darwin-arm64`, `sq-linux-x86_64`, `sq-linux-aarch64`) are rebuilt when `VERSION` changes or `.releases` is missing a binary, holds one older than the source, or holds one built for another version.
   - Whatever changed (`VERSION`, docs, PDF) is committed together as `release v2.1.24`, and the branch is pushed if needed. If the docs or a build fail, nothing is committed, and the command to undo the changes is shown.
3. Creates the release as a **draft**, uploads the binaries, checks each SHA-256 against what GitHub stored, then publishes it as the latest release. If an upload fails, the draft is deleted, so `sq update` never sees a release with a missing binary.

It refuses before changing anything when there are uncommitted or untracked files, the branch is behind its upstream, the version isn't newer than the latest release, or the tag already exists. The GitHub token is `$GITHUB_TOKEN` or the one `git push` uses (`git credential fill`, e.g. the macOS keychain or `sq git`), and it is passed to curl on stdin, never on the command line. `--dry-run` stops after the plan.

## Contributions

Feel free to contribute to this project.

If you find a bug or want a feature, but don't know how to fix/implement it, please fill an [`issue`](https://github.com/andypangaribuan/squirrel/issues).  
If you fixed a bug or implemented a feature, please send a [`pull request`](https://github.com/andypangaribuan/squirrel/pulls).

## MIT License

Copyright (c) 2026 Andy Pangaribuan

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

# Squirrel (`sq`)

`sq` (Squirrel) is a fast, single-binary Rust CLI toolkit (`v2.1.36`) for Kubernetes operations, YAML templating & local secret encryption, SSH/GCP tunnel management, Linux host / VPS review & configuration (ssh, firewall, updates, certificates, backups, …), formatted Docker output, `fzf` menu selection, and `.taskfile` execution.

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

`sq update` downloads the binary for your OS / CPU from the latest GitHub release, checks its SHA-256, tries it out next to the installed `sq`, then puts it in its place in one step (using `sudo` when `/usr/local/bin` isn't writable). When anything is wrong, the installed `sq` stays as it is.

The checksums of a release are signed with a key that is not on GitHub. `sq` has the public half built in and refuses a release without the right signature, so nobody can slip in another binary through the GitHub account alone. An `sq` built before there was a release key can't check that: it uses the checksum GitHub gives, and says so. How it works, and how to check a download by hand (e.g. the first install): [Signed Releases](./md/01-cli-overview-and-architecture.md#signed-releases).

On a server that mounts `/tmp` with `noexec`, an older `sq` stops with `Permission denied`. Update it once with `TMPDIR=~ sq update`; later versions don't need that.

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
| `sq git` | Interactive `fzf` git menu: `-z` status, `-d` diff, `-s` save/push (all changes or the named files, blocks plaintext `.secret.yml` files), `-p` pull, `-r` reset (lists everything first), `-b` branch, `-l` log, `account` (interactive `ls`/`add`/`edit`/`rm`/`lock`), `clone`, `edit`, `resolve` |
| `sq kube` | Kubernetes pod viewer, YAML template renderer, `apply`/`diff`/`delete`/`conf`/`secret`, and pod ops. `-n` and `--app` win over `.env`; asks before it deletes or stops something (`-y` skips the question) |
| `sq linux` | Reviews and updates a Debian / Ubuntu host or VPS, topic by topic: security, updates, disks, containers, backups, … ([more below](#looking-after-a-server-sq-linux)) |
| `sq ls` | Colorized tree-formatted directory & file listing (`--d<N>` depth, `--size` recursive sizes; `?` and `≥` where a folder can't be read) |
| `sq port` | Shows the listening ports with the process, PID, user, and location behind each: `show` (all), `show local` (127.0.0.1), `show public` (0.0.0.0), or search a port with SQL-style wildcards (`sq port 1568%`) |
| `sq prereq` | Checks the third-party CLIs `sq` uses (`--check`: version, path) and installs the ones you pick in a checklist (`--install`): `fzf`/`stern` from GitHub releases and `kubectl` from dl.k8s.io (SHA-256 checked), the rest with `apt-get` / Homebrew |
| `sq ssh` | Interactive `fzf` SSH host selector grouped by `~/.ssh/config` and `~/.ssh/config.d` |
| `sq ssh-tunnel` | Foreground auto-retrying SSH port-forward tunnel with port conflict killer & `Ctrl+C` exit |
| `sq taskfile` | Parses and executes `#: ` documented functions in `.taskfile` |
| `sq tmux` | Ergonomic `tmux` shortcuts (`+`/`++` session, `.` detach, `-` kill, `--sb`/`--st`/`--sl`/`--sr` split, `--w`/`--h` resize) |
| `sq tunnel` | Interactive TUI (`--min`) and background daemon for SSH, GCloud IAP, and Cloud SQL Proxy tunnels: `ls`, `start` (waits until the tunnel works, and says why if not), `stop`, `restart` (one, several or `--all`), `boot` (start with the server) |
| `sq update` | Updates `sq` itself to the latest GitHub release (`--check` to only compare versions, `--force` to reinstall, `--verify <folder>` to check a release you downloaded yourself) |
| `sq y-secret` | Recursively scans for unencrypted `.secret.yml` files (`-x` to encrypt with AES-256-GCM; the password needs 8 or more characters). Exit code `0` only if everything was checked and is encrypted |

### Looking after a server: `sq linux`

```sh
sq linux review                  # every topic in one report, with the command that fixes each finding
sq linux review --host web1,web2 # the same for other servers, over SSH
sq linux ssh update              # change one topic: one explained question at a time, then a summary (-y, --dry-run)
sq linux watch update            # let the review run by itself: a message (Telegram, Slack, mail, …) when something changes
sq linux accept                  # this finding is fine here: with a reason, and until when
sq linux history undo            # take the last change back
```

`review` and `show` only read. A change of `ssh` or `firewall` is taken back by itself unless a new login was seen to work, also when the server restarts in between.

| Topic | What it looks at |
| :--- | :--- |
| `ssh` | Password and root login, `Match` blocks, keys that really work, a running sshd that does not use what the files say |
| `firewall` | ufw and the rules that are really loaded, over IPv4 and IPv6; databases open to everyone; `update --allow` / `--blocked` for single ports |
| `users`, `logins` | Accounts, sudo rules and groups that give root; SSH logins, attacks and what came after them, sudo use |
| `sysctl` | Kernel and network hardening, each setting explained; forwarding that containers and VPNs need; AppArmor |
| `certs` | TLS certificates that run out, that a program still serves although they were renewed, that belong to another site, or that nothing renews |
| `intrusion` | Signs that somebody is already in, and what is new since a baseline: keys, accounts, jobs, services |
| `updates` | Security updates, replaced code that still runs, `upgrade` with every version change shown first, a briefing for the next release |
| `time`, `memory` | Clock and time zone; swap, OOM kills explained (what, where, why, how to fix), crashes |
| `disk`, `journal` | What is full and when it will be, disk errors, RAID, SMART, guided cleanup; how many days the system log goes back |
| `docker` | Log limits, restart policies, data that is lost with its container, old images, ports published past the firewall, containers that own the server |
| `services` | Failed units, restart loops, timers and cron jobs that fail or never run, containers that crash |
| `backup` | Databases without a backup, backup files that are too old, empty, cut off or suddenly small |

All options and every check: [05 — Linux Host Configuration](./md/05-linux.md).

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
./.taskfile test        # Run all tests
./.taskfile docs        # Rebuild docs/squirrel-guide.pdf from md/ (macOS and Linux)
./.taskfile release     # Build the macOS release binary, on a Mac (.releases/sq-darwin-arm64)
./.taskfile release-linux [x86_64|aarch64]  # Static musl binaries via cross (.releases/sq-linux-<arch>, both by default)
./.taskfile cp-release  # Install this machine's release binary (macOS or Linux) to /usr/local/bin/sq
./.taskfile upload [--dry-run]  # Publish a GitHub release (tests, version prompt, docs & PDF, build, sign, commit, push, upload)
./.taskfile help        # List all tasks
```

`.taskfile` runs with the bash 3.2 and BSD tools of macOS as well as with those of Linux.

## Versioning

We use [SemVer](http://semver.org/) for versioning. For the versions available, see the [tags on this repository](https://github.com/andypangaribuan/squirrel/tags).

### Publishing a release (`./.taskfile upload`, macOS or Linux)

1. Runs `check` (with clippy and fmt) and the tests, and stops when something fails. `--dry-run` does this too.
2. Shows the latest release on GitHub, `VERSION` in `src/main.rs`, and a recommended version (`VERSION` when it is newer than the latest release, otherwise the next patch), then asks `version [2.1.24]:`.
3. Shows the plan and asks `publish v2.1.24? [y/N]`. `--dry-run` stops here.
   - The first time, it creates the key that signs releases and builds its public half into `sq`: see [Signed Releases](./md/01-cli-overview-and-architecture.md#signed-releases).
   - When the version differs from `VERSION`, it is set in `src/main.rs`.
   - The docs follow: the version is updated in `AGENTS.md`, `README.md` and `md/`, and `docs/squirrel-guide.pdf` is rebuilt.
   - The 3 binaries (`sq-darwin-arm64`, `sq-linux-x86_64`, `sq-linux-aarch64`) are rebuilt, unless `.releases` already has them, built from exactly this code (`.releases/<binary>.build` says from which). A binary with another version than `VERSION`, for another system, or changed after its build is never used.
   - The checksums of the binaries are signed (`SHA256SUMS`, `SHA256SUMS.sig`; `ssh-keygen` asks for the passphrase), and the new `sq` checks the signature the way `sq update` will.
   - Whatever changed (`VERSION`, docs, PDF, public key) is committed together as `release v2.1.24`, and the branch is pushed if needed. If the docs, a build or the signature fail, nothing is committed, and the command to undo the changes is shown.
4. Creates the release as a **draft**, uploads the binaries and the signed checksums, checks each SHA-256 against what GitHub stored, then publishes it as the latest release. If an upload fails, the draft is deleted, so `sq update` never sees a release with a missing file.

The macOS binary can only be built on a Mac. On Linux, `upload` goes as far as the push, then stops (exit code 1) and shows the two ways to go on:

- on the Mac: `git pull && ./.taskfile upload` (it needs the signing key too);
- or build it there (`git pull && ./.taskfile release`), copy `.releases/sq-darwin-arm64` and `.releases/sq-darwin-arm64.build` to the Linux machine, and run `./.taskfile upload` there again.

It refuses before changing anything when there are uncommitted or untracked files, the branch is behind its upstream, this machine doesn't have the key that `sq` expects, the version isn't newer than the latest release, or the tag already exists. The GitHub token is `$GITHUB_TOKEN` or the one `git push` uses (`git credential fill`, e.g. the macOS keychain or `sq git`), and it is passed to curl on stdin, never on the command line. Besides Devbox it needs `git`, `curl`, `ssh-keygen` (OpenSSH 8.1 or later), and on Linux `jq`.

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

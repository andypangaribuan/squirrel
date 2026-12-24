# 01 — CLI Overview & Architecture

## Overview

**Squirrel (`sq`)** is a lightweight, zero-runtime-overhead CLI written in Rust (`edition = "2024"`, Rust `1.100.0`). It compiles into a single native binary (`sq`) that wraps and enhances common developer & platform-engineering workflows:

| Command | Description | Primary Dependencies / External Tools |
| :--- | :--- | :--- |
| `sq choose` | Interactive item selector for shell scripts & `.taskfile` menus, like `sq -i`: `"# title"` group headers with item counts, `""` separators, live search that keeps headers (headers and separators can't be selected) | `fzf` (≥ 0.52) |
| `sq docker` | Clean, aligned `docker ps`, `docker images` (`-gze` encrypted export/import), `docker compose` (`ps`/`-c`), and single-use authenticated `docker push` (e.g. `ghcr.io` via `sq git account`) | `docker`, `gzip` |
| `sq git` | Interactive `fzf` git workflow menu (`-z` status, `-d` diff, `-s` save/push, `-p` pull, `-r` reset, `-b` branch, `-l` log) & encrypted PAT manager (`account`, `clone`, `edit`, `resolve`) | `git`, `fzf`, built-in (`aes-gcm`) |
| `sq kube` | Kubernetes pod dashboards, YAML templating, secret encryption/diffing, and pod operations | `kubectl`, `stern`, `watch`, `unbuffer` (`expect`), optional `docker` (`--cloud-sdk-container`) |
| `sq linux` | Reviews & updates a Linux host / VPS (Debian / Ubuntu) by topic — security: `ssh`, `firewall` (ufw), `users`, `logins`, `sysctl` (incl. whether AppArmor is on); maintenance: `updates` (incl. the `upgrade` preview with version changes and the read-only `release` briefing for the next Debian release), `time`, `memory`, `disk`, `journal`, `docker` (log limits, image age and exposure), `services` (failed and restarting services, scheduled jobs, containers; review only). `sq linux review` checks all topics; ssh / firewall changes auto-revert unless a fresh login is confirmed | `systemd` (`systemctl`, `systemd-run`, `journalctl`), `sudo`, `apt`, `sshd`, `ss`; `ufw`, `unattended-upgrades` (installed on demand), `docker`, `cron` (optional) |
| `sq ls` | Colorized tree-formatted directory and file listing with configurable depth (`--d<N>`) and recursive size calculation (`--size`) | Built-in |
| `sq port` | Listening TCP / UDP ports with scope (local, public, interface), process or Docker container, PID, user, and location. `show [local\|public]` lists them, `sq port <number>` searches one, with `%` / `_` wildcards like SQL `LIKE` | `ss` (Linux) or `lsof` (macOS); optional `docker`, `systemctl` |
| `sq prereq` | `--check` (default): each third-party CLI `sq` uses with its version and path. `--install`: a checklist to pick what to install (or `--install <tool...>`): `fzf` / `stern` from GitHub releases, `kubectl` from dl.k8s.io, the rest via `apt-get` / Homebrew | `curl`, `tar`, `ratatui` / `crossterm` (checklist) |
| `sq ssh` | Interactive `fzf` SSH host selector grouped by `~/.ssh/config` and `~/.ssh/config.d/*` with direct connect support | `ssh`, `fzf` |
| `sq ssh-tunnel` | Foreground auto-retrying SSH local port-forward tunnel (`ssh -N -L`) with `fzf` host picker, port prompts, local port conflict killer, and instant `Ctrl+C` exit | `ssh`, `fzf`, `lsof`/`ss` |
| `sq taskfile` | Parses `#: ` annotated functions in `.taskfile` and executes tasks via Bash | `bash` |
| `sq tmux` | Ergonomic `tmux` wrapper for session attach/create (`+`/`++`), kill (`-`/`--kill`), detach (`.`), pane splits (`--sb`/`--st`/`--sl`/`--sr`), and % resizing (`--w<N>`/`--h<N>`) | `tmux` |
| `sq tunnel` | Interactive TUI and background auto-reconnecting daemon for SSH, GCloud IAP, and Cloud SQL Proxy tunnels | `ssh`, `docker` (for GCloud IAP / Cloud SQL Proxy) |
| `sq update` | Updates `sq` itself to the latest GitHub release: `--check` only compares versions, `--force` reinstalls even when the installed `sq` is the same or newer | `curl`, built-in (`sha2`, `serde_json`) |
| `sq y-secret` | Recursively scans directories for unencrypted `.secret.yml`/`.secret.yaml` files and optionally encrypts them | Built-in (`aes-gcm`, `pbkdf2`, `sha2`) |
| `sq version` | Prints the current CLI version (`2.1.35`) — aliases: `--version`, `-v` | Built-in |
| `sq -i` | Opens an interactive `fzf` grouped command launcher (`--interactive`) with section headers, blank separators, and live search, up to 90% of the terminal height. Shares its menu engine (`src/cli/menu.rs`) with `sq choose` | `fzf` (≥ 0.52) |
| `sq help` | Prints categorized top-level command usage — aliases: `--help`, `-h` | Built-in |

**Menu height:** every `fzf` menu (`sq -i`, `sq choose`, `sq git`, `sq git account`, `sq ssh`, `sq ssh-tunnel`, `sq tmux ls`) opens below the prompt and takes up to 90% of the terminal height (`--height=~90%`, `menu::HEIGHT` in `src/cli/menu.rs`); a short list takes less.

---

## Crate Dependencies & Build Profiles

Defined in `Cargo.toml`:

- **Crypto & Secret Input:** `aes-gcm` (`0.10`), `pbkdf2` (`0.12`), `sha2` (`0.10`), `rand` (`0.8`), `base64` (`0.22`), `rpassword` (`7.3`)
- **Serialization:** `serde` (`1.0`, `derive`), `serde_json` (`1.0`)
- **Terminal UI (Tunnel Manager):** `ratatui` (`0.29`), `crossterm` (`0.28`)
- **Unix Process & Signal Management:** `libc` (`0.2`), `signal-hook` (`0.3`)

### Release Profile (`[profile.release]`)

Optimized for small, fast-starting binaries:

- `opt-level = "z"` (size optimization)
- `lto = true`, `codegen-units = 1`
- `panic = "abort"`
- `strip = "symbols"`
- `debug = "line-directives-only"`

---

## Core Modules

### `src/main.rs`

- Defines `const VERSION: &str = "2.1.35";`.
- Parses `std::env::args().skip(1)` manually (no heavy CLI parser crate) and routes the first argument to the matching `src/cli/*` module.

### `src/color.rs`

- Provides lightweight ANSI escape wrappers: `bold_green`, `bold_red`, `yellow`, `cyan`, `green`, `red`, `gray`.
- Implements `colorize_yaml(&str)` to syntax-highlight rendered Kubernetes YAML manifests (comments in gray, `---` and `- ` in yellow, keys in cyan, booleans/numbers in red, string values in green).

### `src/util.rs`

Centralizes shell execution, resilient `kubectl` invocation, container-proxied execution, and fixed-width CLI table parsing/printing:

1. **Direct Host `kubectl` Resolution (`resolve_host_kubectl_bin`):**
   - Respects `SQ_KUBECTL_BIN` if set.
   - If `kubectl` on `PATH` resolves to Google Cloud SDK's wrapper (`google-cloud-sdk/bin/kubectl`), automatically locates a direct versioned `kubectl.1.<minor>` binary in the same directory to avoid Python wrapper startup overhead.
2. **Adaptive Timeouts & Retries (`prepare_kube_command`, `exec_kube`, `exec_kube_stdin`):**
   - Injects `--request-timeout=<N>s` if not already present:
     - Read commands (`get`, `top`, `describe`): default `6s` request timeout (`10s` hard timeout).
     - Mutating commands (`apply`, `diff`, `delete`, `rollout`, `scale`): default `15s` request timeout (`19s` hard timeout).
     - `kubectl config ...`: `5s` hard timeout, never retried.
   - Overrideable via `SQ_KUBE_TIMEOUT` or `KYML_KUBE_TIMEOUT` (accepts integer seconds or `<N>s`).
   - Retries up to `KUBE_MAX_RETRIES = 2` times with linear backoff (`150ms`, `300ms`) on transient network/API errors (`i/o timeout`, `tls handshake timeout`, `context deadline exceeded`, `unable to connect to the server`, `connection reset by peer`, `unexpected eof`, `client connection lost`, `temporary failure in name resolution`, `client.timeout exceeded`, `request canceled`).
   - For `kubectl delete`, retries **only** on pre-flight connection failures (`i/o timeout`, `tls handshake timeout`, `unable to connect to the server`).
3. **Cloud SDK Container Execution (`--cloud-sdk-container`):**
   - `wrap_kube_tty_cmd`: Runs interactive commands (`kubectl exec -it`) via `docker exec -it <container> sh -c 'exec ...'`.
   - `wrap_kube_watched_cmd`: Binds container process lifetime to `docker exec -i` stdin using fd 3 + background `read -r _ <&3` watcher, ensuring Ctrl+C / process termination on the host immediately terminates `stern` or `kubectl` inside the container with zero orphaned processes.
   - `wrap_kube_stdin_cmd`: Streams YAML manifests over stdin into `docker exec -i <container>` with container-side `timeout -k 1 <N>s` guard.
4. **Table Utilities (`table_loader`, `table_to_items`, `table_print`):**
   - `table_loader`: Parses column-aligned tabular CLI output (`docker ps`, `docker images`, `kubectl get`, `kubectl top`) by detecting header column start offsets separated by 2+ spaces, ignoring empty lines and `WARNING:` lines.
   - `table_print`: Renders cleanly aligned tables with 3-space column padding.

---

## Self-Update (`sq update`)

Implemented in `src/cli/update.rs`. Usage: `sq update [--check] [--force]`.

1. **Latest release:** `curl -fsSL https://api.github.com/repos/andypangaribuan/squirrel/releases/latest` gives `tag_name` and each asset's `browser_download_url` and `digest` (`sha256:…`). Unauthenticated, the API allows 60 requests per hour per IP address. When it refuses, sq says so and changes nothing.
2. **Version check:** the tag (`v2.1.35`) is compared numerically with `VERSION` (`2.1.9` < `2.1.10`).
   - Older installed version: update.
   - Same version: `✓ already up to date`.
   - Newer installed version (a local build): reports it and does nothing.
   - `--force` installs the release in the last two cases too. `--check` prints both versions and `update available` / `up to date`, then stops.
3. **Asset for this build:** from `std::env::consts`: `sq-linux-x86_64`, `sq-linux-aarch64`, `sq-darwin-arm64` (case-insensitive match). A release without it is an error, so every release must upload all three binaries from `.releases/`.
4. **Download & verify:** `curl -fsSL` to a temp file, SHA-256 compared with the asset digest (a mismatch stops before anything changes; if GitHub has no digest, sq warns). The file is made executable and run once (`<tmp> version`); a binary that doesn't run on this machine stops the update. A version that doesn't match the tag only prints a warning.
5. **Swap:** the target is the running binary (`current_exe`, symlinks resolved; cargo builds under `target/` are refused). The new file is copied next to it as `.sq.sq-<pid>`, made `0755`, and renamed over it (`mv -f`). This step is `update::place_binary`, which `sq prereq --install` also uses:
   - A rename replaces `sq` in one step, so it is never half-written. The running process keeps the old file.
   - macOS doesn't kill the new ad-hoc-signed binary, which can happen when a signed file is overwritten in place.
   - When the directory isn't writable (e.g. root-owned `/usr/local/bin`), the copy and rename run in one `sudo sh -c`.
6. **Check:** runs the installed `sq version`, then prints `✓ sq updated <old> → <new> (<path>)` (`reinstalled` with `--force`).

---

## Development Workflow (`.taskfile` & Devbox `rust-1.100`)

All Rust operations in `.taskfile` route through `__run_devbox`, which checks `DEVBOX_SHELL_ENABLED=1` and otherwise executes:

```bash
DEVBOX_PROJECT_CWD="${root_dir}" devbox run --config ~/.devbox/global/rust-1.100/devbox.json -- "$@"
```

| Task | Action |
| :--- | :--- |
| `./.taskfile check` | Runs `cargo check && cargo build && cargo clippy && cargo fmt --check` via Devbox `rust-1.100` |
| `./.taskfile test` | Runs `cargo test -q -- --test-threads=1` via Devbox `rust-1.100` |
| `./.taskfile debug` | Builds debug binary (`target/debug/sq`) |
| `./.taskfile release` | macOS only (refuses on Linux: use `release-linux`). Builds portable macOS release binary (using native `/usr/bin/cc` + Apple SDK, `MACOSX_DEPLOYMENT_TARGET=11.0`, `-Wl,-dead_strip_dylibs`), verifies system-only dylibs via `otool -L`, moves to `.releases/sq-darwin-arm64`, ad-hoc signs with `codesign`, cleans `target/` |
| `./.taskfile release-linux [x86_64\|aarch64]` | Cross-compiles static musl binaries (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`; both by default) to `.releases/sq-linux-<arch>` via `cross` |
| `./.taskfile cp-release` | Installs this machine's release binary to `/usr/local/bin/sq`: `.releases/sq-darwin-arm64` (codesigned) on macOS, `.releases/sq-linux-<arch>` on Linux |
| `./.taskfile upload [--dry-run]` | Publishes a GitHub release (macOS, bash 3.2 compatible). Shows the latest release, `VERSION`, and a recommended version (`VERSION` if newer, else next patch) and prompts for the version. After one confirmation it sets `VERSION` when the version differs, replaces the version the docs describe (read from `AGENTS.md`) in `AGENTS.md`, `README.md` and `md/*.md`, rebuilds the PDF (`docs` task), rebuilds the 3 binaries when needed (`VERSION` changed; or missing, older than the tracked source, or built for another version), commits what changed as `release vX.Y.Z`, and pushes. If the docs or a build fail, nothing is committed and it prints the `git checkout` that undoes the changes. It then creates a **draft** release at the pushed commit (`generate_release_notes`), uploads `sq-darwin-arm64`, `sq-linux-x86_64`, `sq-linux-aarch64` checking each returned `digest` against the local SHA-256, and publishes it as latest. A failed upload deletes the draft. It refuses on uncommitted/untracked files, a branch behind its upstream, a version not newer than the latest, or an existing tag. Token: `$GITHUB_TOKEN` or `git credential fill` (curl reads it from stdin, `-K -`). `GITHUB_API_URL` overrides the API base |
| `./.taskfile cp-debug` | Copies `target/debug/sq` to `/usr/local/bin/sq` (codesigned on macOS) |
| `./.taskfile clean` | Runs `cargo clean` via Devbox `rust-1.100` |
| `./.taskfile rmd` | Removes local `.cargo`, `.devbox`, `.rustup`, `debug`, `target`, `test-debug` |
| `./.taskfile udeps` | Checks unused dependencies via `cargo +nightly udeps`; installs the nightly toolchain in the global Devbox on first use (the default stays `1.100.0`) |
| `./.taskfile spell` | Runs `spell-rs` against `cspell.json` / `cspell.txt` |
| `./.taskfile docs` | Rebuilds `docs/squirrel-guide.pdf` on macOS or Linux: a cover page, then every `md/NN-*.md` in order (`docs/guide/build.sh`: `pandoc` → HTML → `weasyprint`). Tools and fonts are pinned in `docs/guide/devbox.json`, separate from the Rust Devbox, and unchanged sources give an identical file |
| `./.taskfile shell [--fresh]` | Ensures Nix daemon is running and opens Devbox `rust-1.100` interactive shell. `--fresh` first deletes the global `.cargo` and `.rustup` in `~/.devbox/global/rust-1.100` (asks first: every project on this Devbox shares them), then Rust `1.100.0` is installed again |

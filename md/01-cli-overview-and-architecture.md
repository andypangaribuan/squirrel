# 01 — CLI Overview & Architecture

## Overview

**Squirrel (`sq`)** is a lightweight, zero-runtime-overhead CLI written in Rust (`edition = "2024"`, Rust `1.100.0`). It compiles into a single native binary (`sq`) that wraps and enhances common developer & platform-engineering workflows:

| Command | Description | Primary Dependencies / External Tools |
| :--- | :--- | :--- |
| `sq choose` | Interactive item selector for shell scripts & `.taskfile` menus, like `sq -i`: `"# title"` group headers with item counts, `""` separators, live search that keeps headers (headers and separators can't be selected) | `fzf` (≥ 0.52) |
| `sq docker` | Clean, aligned `docker ps`, `docker images` (`-gze` encrypted export/import), `docker compose` (`ps`/`-c`), and single-use authenticated `docker push` (e.g. `ghcr.io` via `sq git account`) | `docker`, `gzip` |
| `sq git` | Interactive `fzf` git workflow menu (`-z` status, `-d` diff, `-s` save/push (all changes or the named files, blocks plaintext secrets), `-p` pull, `-r` reset (lists everything first), `-b` branch, `-l` log) & encrypted PAT manager (`account`, `clone`, `edit`, `resolve`) | `git`, `fzf`, built-in (`aes-gcm`) |
| `sq kube` | Kubernetes pod dashboards, YAML templating, secret encryption/diffing, and pod operations. Stays on the cluster it started with, checks namespace and app of every manifest, and asks before it deletes or stops something | `kubectl`, `stern`, `watch`, `unbuffer` (`expect`), optional `docker` (`--cloud-sdk-container`) |
| `sq linux` | Reviews & updates a Linux host / VPS (Debian / Ubuntu) by topic — security: `ssh`, `firewall` (ufw), `users`, `logins`, `sysctl` (incl. whether AppArmor is on), `certs` (TLS certificates), `intrusion` (signs that somebody is already in); maintenance: `updates` (incl. the `upgrade` preview with version changes and the read-only `release` briefing for the next release), `time`, `memory`, `disk`, `journal`, `docker` (log limits, image age and exposure), `services` (failed and restarting services, scheduled jobs, containers; review only), `backup` (databases without one, backups that stopped), `watch` (the review by itself, with a message when something changes). `sq linux review` checks all topics, `--host a,b` those of other servers; `accept` keeps known findings quiet; `history undo` takes a change back; ssh / firewall changes auto-revert unless a fresh login is confirmed | `systemd` (`systemctl`, `journalctl`), `sudo`, `apt`, `sshd`, `ss`; `ufw`, `unattended-upgrades` (installed on demand), `docker`, `cron`, `openssl`, `smartctl`, `curl` (optional) |
| `sq ls` | Colorized tree-formatted directory and file listing with configurable depth (`--d<N>`) and recursive size calculation (`--size`; `?` and `≥` where a folder can't be read) | Built-in |
| `sq port` | Listening TCP / UDP ports with scope (local, public, interface), process or Docker container, PID, user, and location. `show [local\|public]` lists them, `sq port <number>` searches one, with `%` / `_` wildcards like SQL `LIKE` | `ss` (Linux) or `lsof` (macOS); optional `docker`, `systemctl` |
| `sq prereq` | `--check` (default): each third-party CLI `sq` uses with its version and path. `--install`: a checklist to pick what to install (or `--install <tool...>`): `fzf` / `stern` from GitHub releases, `kubectl` from dl.k8s.io, the rest via `apt-get` / Homebrew | `curl`, `tar`, `ratatui` / `crossterm` (checklist) |
| `sq ssh` | Interactive `fzf` SSH host selector grouped by `~/.ssh/config` and `~/.ssh/config.d/*` with direct connect support | `ssh`, `fzf` |
| `sq ssh-tunnel` | Foreground auto-retrying SSH local port-forward tunnel (`ssh -N -L`) with `fzf` host picker, port prompts, local port conflict killer, and instant `Ctrl+C` exit | `ssh`, `fzf`, `lsof`/`ss` |
| `sq taskfile` | Parses `#: ` annotated functions in `.taskfile` and executes tasks via Bash | `bash` |
| `sq tmux` | Ergonomic `tmux` wrapper for session attach/create (`+`/`++`), kill (`-`/`--kill`), detach (`.`), pane splits (`--sb`/`--st`/`--sl`/`--sr`), and % resizing (`--w<N>`/`--h<N>`) | `tmux` |
| `sq tunnel` | Interactive TUI and background auto-reconnecting daemon for SSH, GCloud IAP, and Cloud SQL Proxy tunnels: `start` waits until the tunnel works, `restart`, `stop`, and `boot` (start with the server) | `ssh`, `docker` (for GCloud IAP / Cloud SQL Proxy) |
| `sq update` | Updates `sq` itself to the latest GitHub release, whose signature it checks: `--check` only compares versions, `--force` reinstalls even when the installed `sq` is the same or newer, `--no-checksum` goes on when GitHub gives no checksum, `--verify <folder>` checks the files of a release you downloaded yourself | `curl`, built-in (`sha2`, `ed25519-compact`, `serde_json`) |
| `sq y-secret` | Recursively scans directories for unencrypted `.secret.yml`/`.secret.yaml` files and optionally encrypts them. Exit code `0` only if everything was checked and is encrypted | Built-in (`aes-gcm`, `pbkdf2`, `sha2`) |
| `sq version` | Prints the current CLI version (`2.1.36`) — aliases: `--version`, `-v` | Built-in |
| `sq -i` | Opens an interactive `fzf` grouped command launcher (`--interactive`) with section headers, blank separators, and live search, up to 90% of the terminal height. Shares its menu engine (`src/cli/menu.rs`) with `sq choose` | `fzf` (≥ 0.52) |
| `sq help` | Prints categorized top-level command usage — aliases: `--help`, `-h` | Built-in |

**Menu height:** every `fzf` menu (`sq -i`, `sq choose`, `sq git`, `sq git account`, `sq ssh`, `sq ssh-tunnel`, `sq tmux ls`) opens below the prompt and takes up to 90% of the terminal height (`--height=~90%`, `menu::HEIGHT` in `src/cli/menu.rs`); a short list takes less.

---

## Crate Dependencies & Build Profiles

Defined in `Cargo.toml`:

- **Crypto & Secret Input:** `aes-gcm` (`0.10`), `pbkdf2` (`0.12`), `sha2` (`0.10`), `rand` (`0.8`), `base64` (`0.22`), `rpassword` (`7.3`)
- **Release Signatures (`sq update`):** `ed25519-compact` (`2.6`, without default features: it then has no dependencies of its own)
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

- Defines `const VERSION: &str = "2.1.36";`.
- Parses the arguments manually (no heavy CLI parser crate) and routes the first one to the matching `src/cli/*` module.
- **A mistake is never success:** an unknown command ends with exit code 1 and names the closest one (`did you mean sq linux?`, `util::closest_word`), and so does an unknown action of a command. An argument that is not UTF-8 is refused, because it could only be handed on changed.
- `sq … | head` ends quietly (exit code 141) when the pipe closes early.

### `src/color.rs`

- Provides lightweight ANSI escape wrappers: `bold_green`, `bold_red`, `yellow`, `cyan`, `green`, `red`, `gray`.
- Implements `colorize_yaml(&str)` to syntax-highlight rendered Kubernetes YAML manifests (comments in gray, `---` and `- ` in yellow, keys in cyan, booleans/numbers in red, string values in green).

### `src/temp.rs`

Files and folders that must not outlive the work on them: `TempDir` (`mkdtemp`, mode `0700`) and `Unfinished` (a half-written file next to its target). They are deleted at the end, and also when sq is stopped in the middle (`Ctrl+C`, `kill`, a closed terminal).

### `src/util.rs`

Centralizes shell execution, resilient `kubectl` invocation, container-proxied execution, and fixed-width CLI table parsing/printing. Two small rules hold everywhere: a value goes into a shell command only through `shell_word` / `shell_single_quote`, and text that others control (a login name from a log, a container's label) is printed only through `printable`, which removes control characters.

1. **Direct Host `kubectl` Resolution (`resolve_host_kubectl_bin`):**
   - Respects `SQ_KUBECTL_BIN` if set.
   - If `kubectl` on `PATH` resolves to Google Cloud SDK's wrapper (`google-cloud-sdk/bin/kubectl`), automatically locates a direct versioned `kubectl.1.<minor>` binary in the same directory to avoid Python wrapper startup overhead.
2. **One Cluster per Run (`KubeTarget`):**
   - Every `exec_kube*` function takes a `KubeTarget`: the container (if any), the kubeconfig inside it, and the context. `src/cli/kube/target.rs` looks it up once per run.
   - `pin_context` / `prepare_kube_command` put `--context='<ctx>'` right after `kubectl` or `stern`, so a context switched by another terminal does not matter. Never call `kubectl` without a `KubeTarget`.
3. **Adaptive Timeouts & Retries (`prepare_kube_command`, `exec_kube`, `exec_kube_stdin`):**
   - Injects `--request-timeout=<N>s` if not already present:
     - Read commands (`get`, `top`, `describe`): default `6s` request timeout (`10s` hard timeout).
     - Mutating commands (`apply`, `diff`, `delete`, `rollout`, `scale`): default `15s` request timeout (`19s` hard timeout).
     - `kubectl config ...`: `5s` hard timeout, never retried.
   - Overrideable via `SQ_KUBE_TIMEOUT` or `KYML_KUBE_TIMEOUT` (accepts integer seconds or `<N>s`).
   - Retries up to `KUBE_MAX_RETRIES = 2` times with linear backoff (`150ms`, `300ms`) on transient network/API errors (`i/o timeout`, `tls handshake timeout`, `context deadline exceeded`, `unable to connect to the server`, `connection reset by peer`, `unexpected eof`, `client connection lost`, `temporary failure in name resolution`, `client.timeout exceeded`, `request canceled`).
   - For `kubectl delete`, retries **only** on pre-flight connection failures (`i/o timeout`, `tls handshake timeout`, `unable to connect to the server`).
   - A command that is ended by the hard timeout always says so in its output, also when it had printed something before.
4. **Cloud SDK Container Execution (`--cloud-sdk-container`):**
   - `docker_exec_prefix`: The common start of the three wrappers below. Adds `-e KUBECONFIG=<path>` when `--kubeconfig-path` is given, because `docker exec` hands over nothing of the host's environment.
   - `wrap_kube_tty_cmd`: Runs interactive commands (`kubectl exec -it`) via `docker exec -it <container> sh -c 'exec ...'`.
   - `wrap_kube_watched_cmd`: Binds container process lifetime to `docker exec -i` stdin using fd 3 + background `read -r _ <&3` watcher, ensuring Ctrl+C / process termination on the host immediately terminates `stern` or `kubectl` inside the container with zero orphaned processes.
   - `wrap_kube_stdin_cmd`: Streams YAML manifests over stdin into `docker exec -i <container>` with container-side `timeout -k 1 <N>s` guard.
5. **Table Utilities (`table_loader`, `table_to_items`, `table_print`):**
   - `table_loader`: Parses column-aligned tabular CLI output (`docker ps`, `docker images`, `kubectl get`, `kubectl top`) by detecting header column start offsets separated by 2+ spaces, ignoring empty lines and `WARNING:` lines.
   - `table_print`: Renders cleanly aligned tables with 3-space column padding.

---

## Self-Update (`sq update`)

Implemented in `src/cli/update.rs`. Usage: `sq update [--check] [--force] [--no-checksum]`, or `sq update --verify <folder>`.

1. **Latest release:** `curl -fsSL https://api.github.com/repos/andypangaribuan/squirrel/releases/latest` gives `tag_name` and each asset's `browser_download_url` and `digest` (`sha256:…`). Unauthenticated, the API allows 60 requests per hour per IP address. When it refuses, sq says so and changes nothing.
2. **Version check:** the tag (`v2.1.24`) is compared numerically with `VERSION` (`2.1.9` < `2.1.10`).
   - Older installed version: update.
   - Same version: `✓ already up to date`.
   - Newer installed version (a local build): reports it and does nothing.
   - `--force` installs the release in the last two cases too. `--check` prints both versions and `update available` / `up to date`, then stops.
3. **Asset for this build:** from `std::env::consts`: `sq-linux-x86_64`, `sq-linux-aarch64`, `sq-darwin-arm64` (case-insensitive match). A release without it is an error, so every release must upload all three binaries from `.releases/`.
4. **Which SHA-256 the file must have:**
   - With a release key built in (see [Signed Releases](#signed-releases)): the one in the `SHA256SUMS` of the release, after its signature was checked. A missing or wrong signature stops the update before the binary is downloaded.
   - Without one: the asset's `digest`, and sq says that this is only GitHub's own checksum. When GitHub gives none (its API may answer `"digest": null`), the update stops; `--no-checksum` goes on without one. The flag is for this case only: it never skips a wrong checksum, nor a signature.
5. **Download & verify:** `curl -fsSL`, https only, into a new folder that only this user can open (`$TMPDIR/sq-XXXXXX`, `mkdtemp`, mode `0700`), then the SHA-256 is compared. The folder is deleted at the end, also after `Ctrl+C` or `kill`. Nothing in it is run: `/tmp` can be mounted `noexec`.
6. **Try out & swap:** the target is the running binary (`current_exe`, symlinks resolved; cargo builds under `target/` are refused). `update::place_binary`, which `sq prereq --install` also uses:
   - Copies the file next to the target as `.sq.sq-<random>`. It gets the mode of the installed `sq` (`0755` when there is none) and, where root does the work, its owner.
   - Runs this copy once (`version`). When it doesn't run on this machine, it is deleted and the update stops. A version that doesn't match the tag only prints a warning.
   - Renames it over the target (`mv -f`). That replaces `sq` in one step, so it is never half-written, and the running process keeps the old file. macOS doesn't kill the new ad-hoc-signed binary, which can happen when a signed file is overwritten in place.
   - When the directory isn't writable (e.g. root-owned `/usr/local/bin`), the copy and the rename run with `sudo`; the new binary itself is tried out without it.
7. **Result:** `✓ sq updated <old> → <new> (<path>)` (`reinstalled` with `--force`). When a check, the download or the swap fails, the last line is `nothing changed: <path> is still sq <version>`.

An older `sq` still runs the download in the temporary folder and stops with `Permission denied` where `/tmp` is `noexec`. Update it once with `TMPDIR=~ sq update`.

---

## Signed Releases

A checksum from GitHub only shows that the download is complete. Somebody who gets into the GitHub account can replace a binary, and GitHub shows the checksum of the new one. So a release is also signed, with a key that is not on GitHub.

| File | What it is |
| :--- | :--- |
| `SHA256SUMS` in the release | `# sq 2.1.24` in the first line, then the SHA-256 of each binary, as `sha256sum` writes it |
| `SHA256SUMS.sig` in the release | The signature over that file, made with `ssh-keygen -Y sign -n squirrel-release` |
| `~/.config/squirrel/release-signing-key` | The private key (ed25519), with a passphrase, only on the machines that publish. `SQ_RELEASE_KEY` names another file, or several with `:` between them |
| `src/release_key.pub` | The public keys, one per line. They are built into `sq`. Without any, releases are not signed |

- `./.taskfile upload` writes both files, signs, and lets the new `sq` check the result before anything is committed.
- `sq update` checks the signature itself (`src/cli/release_key.rs`), without `ssh-keygen`. It counts when it was made with one of the built-in keys, for `squirrel-release`, and over exactly this `SHA256SUMS`. The version in the first line must be the one of the release: an old release can't be published again as a new one.
- **An installed `sq` only knows the keys it was built with.** That is why the order matters when a key changes. `upload` compares with the latest release and warns when no installed `sq` could update to the new one.

It does not protect from somebody who changes the code before you build it, or who has the key and its passphrase. It can't show that a newer release was deleted on GitHub either.

### The first signed release

1. Run `./.taskfile upload`. It finds no key, creates one (`ssh-keygen` asks for the passphrase), adds the public half to `src/release_key.pub`, builds it into `sq`, and commits it with the release. `--dry-run` shows this plan and creates nothing.
2. Save a copy of the key file and its passphrase, for example in your password manager.

An `sq` from before that release updates to it as before. From then on it only installs signed releases.

### The second machine

Copy the key and its `.pub` file over ssh, never through the repository:

```bash
ssh other-machine 'mkdir -p -m 700 ~/.config/squirrel'
scp -p ~/.config/squirrel/release-signing-key ~/.config/squirrel/release-signing-key.pub other-machine:.config/squirrel/
```

`-p` keeps the mode `0600`: `ssh-keygen` refuses a private key that others can read.

### Replacing a key

It takes two releases, so that every installed `sq` learns the new key while the old one still counts:

1. Create the new key and add its public half below the old one. Commit, and publish a release: it is still signed with the old key.

   ```bash
   ssh-keygen -t ed25519 -C squirrel-release -f ~/.config/squirrel/new-key
   cat ~/.config/squirrel/new-key.pub >> src/release_key.pub
   ```

2. Sign the next releases with both, new key first. That also serves machines that skipped the release of step 1:

   ```bash
   SQ_RELEASE_KEY=~/.config/squirrel/new-key:~/.config/squirrel/release-signing-key ./.taskfile upload
   ```

3. When all machines have a release from step 1 or later, delete the old line in `src/release_key.pub` and give the new key the default name, on every machine that publishes.

**A spare key** is worth having from the start: create a second key, add its public line, and keep the private half offline. If the first one is lost, sign with the spare (`SQ_RELEASE_KEY=…`): every `sq` released since then accepts it.

### The key is lost

Without the key, a copy or a spare, the installed `sq` refuses every new release, and there is no way around that:

1. Delete the old line in `src/release_key.pub`, commit, and run `./.taskfile upload`. It creates a new key and warns that the installed versions will refuse the release. When only the passphrase is lost, move the old key file and its `.pub` away first: otherwise `upload` takes that key again.
2. Replace `sq` on every machine by hand, like a first install.

### The key was stolen

Do the same when somebody may have the file and its passphrase. To publish, they also need the GitHub account.

1. Secure the GitHub account first: password, sessions, tokens, SSH keys. Look at the latest release: is it yours?
2. Create a new key and put its public line in `src/release_key.pub` **in place of** the old one. Commit, and publish once with both signatures: `SQ_RELEASE_KEY=<new>:<old> ./.taskfile upload`. The installed versions accept it because of the old key, and from then on only trust the new one.
3. Run `sq update` on every machine at once. Until then it still trusts the stolen key.
4. Sign with the new key only. A machine that missed the release of step 2 has to be updated by hand.

### Check a release by hand

For a first install, where no `sq` is there to do it. Download the binary, `SHA256SUMS` and `SHA256SUMS.sig` into one folder.

- With an `sq` that has a release key, on any machine: `sq update --verify <folder>`.
- With OpenSSH 8.1 or later, and `src/release_key.pub` from a copy of the repository you trust:

  ```bash
  sed -n 's/^ssh-ed25519/release ssh-ed25519/p' src/release_key.pub > allowed_keys
  ssh-keygen -Y verify -f allowed_keys -I release -n squirrel-release -s SHA256SUMS.sig < SHA256SUMS
  sha256sum -c --ignore-missing SHA256SUMS         # macOS: shasum -a 256 -c --ignore-missing SHA256SUMS
  ```

---

## Development Workflow (`.taskfile` & Devbox `rust-1.100`)

All Rust operations in `.taskfile` route through `__run_devbox`, which checks `DEVBOX_SHELL_ENABLED=1` and otherwise executes:

```bash
DEVBOX_PROJECT_CWD="${root_dir}" devbox run --config ~/.devbox/global/rust-1.100/devbox.json -- "$@"
```

- Every task works in the repository this `.taskfile` belongs to, wherever it is started.
- An unknown task prints the list of tasks and ends with exit code 1. `./.taskfile help` prints the list too.
- The file has to run with bash 3.2 and the BSD tools of macOS, and with bash 5 and the GNU tools of Linux. `tests/taskfile.rs` tests what it deletes, refuses and would publish, on a copy in a temporary folder.

| Task | Action |
| :--- | :--- |
| `./.taskfile check` | Runs `cargo check && cargo build && cargo clippy && cargo fmt --check` via Devbox `rust-1.100` |
| `./.taskfile test` | Runs `cargo test -q -- --test-threads=1` via Devbox `rust-1.100`: unit tests and `tests/*.rs` (see [Tests](#tests)) |
| `./.taskfile debug` | Builds debug binary (`target/debug/sq`) |
| `./.taskfile release` | macOS only (refuses on Linux: use `release-linux`). Builds portable macOS release binary (using native `/usr/bin/cc` + Apple SDK, `MACOSX_DEPLOYMENT_TARGET=11.0`, `-Wl,-dead_strip_dylibs`), verifies system-only dylibs via `otool -L`, ad-hoc signs with `codesign`, moves to `.releases/sq-darwin-arm64` (see [Release binaries](#release-binaries)), cleans `target/` |
| `./.taskfile release-linux [x86_64\|aarch64]` | Cross-compiles static musl binaries (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`; both by default) to `.releases/sq-linux-<arch>` via `cross`, always the same version of it (`CROSS_REV` in `.taskfile`: these binaries get signed) (see [Release binaries](#release-binaries)) |
| `./.taskfile cp-release` | Installs this machine's release binary to `/usr/local/bin/sq`: `.releases/sq-darwin-arm64` (codesigned) on macOS, `.releases/sq-linux-<arch>` on Linux |
| `./.taskfile upload [--dry-run]` | Publishes a GitHub release, from macOS or Linux: see [Publishing a release](#publishing-a-release) |
| `./.taskfile cp-debug` | Copies `target/debug/sq` to `/usr/local/bin/sq` (codesigned on macOS) |
| `./.taskfile clean` | Runs `cargo clean` via Devbox `rust-1.100` |
| `./.taskfile rmd` | Lists and deletes `.cargo`, `.devbox`, `.rustup`, `debug`, `target` and `test-debug` of this repository. Refuses when it is started outside the repository, or when its own folder isn't the squirrel repository: in the home folder, `~/.devbox` is the toolchain of every project |
| `./.taskfile udeps` | Checks unused dependencies via `cargo +nightly udeps`; installs the nightly toolchain in the global Devbox on first use (the default stays `1.100.0`) |
| `./.taskfile spell` | Runs `spell-rs` against `cspell.json` / `cspell.txt` |
| `./.taskfile docs` | Rebuilds `docs/squirrel-guide.pdf` on macOS or Linux: a cover page, then every `md/NN-*.md` in order (`docs/guide/build.sh`: `pandoc` → HTML → `weasyprint`). Tools and fonts are pinned in `docs/guide/devbox.json`, separate from the Rust Devbox, and unchanged sources give an identical file |
| `./.taskfile shell [--fresh]` | Ensures Nix daemon is running and opens Devbox `rust-1.100` interactive shell. `--fresh` first deletes the global `.cargo` and `.rustup` in `~/.devbox/global/rust-1.100` (asks first: every project on this Devbox shares them), then Rust `1.100.0` is installed again |

### Tests

| Where | What |
| :--- | :--- |
| `src/**` (`#[cfg(test)]`) | Parsers, review logic, planning and output of every module |
| `tests/security_and_cli_integration.rs` | The `sq` binary from outside: arguments, exit codes, secret files, `.taskfile` parsing |
| `tests/git_safety.rs` | What `sq git` and `sq y-secret` must never commit, push, delete or approve, in throwaway repositories |
| `tests/kube_safety_integration.rs` | What keeps `sq kube` away from the wrong cluster, namespace or app, with scripts in place of `kubectl`, `stern` and `docker` |
| `tests/taskfile.rs` | What `.taskfile` deletes, refuses and would publish |
| `tests/tunnel.rs` | `sq tunnel` from start to stop, with the test program itself in place of `ssh` and `docker` |

No test reads the real home folder, reaches a cluster, a container or the internet, or changes this machine. They run on macOS and Linux; a few that need Linux tools (`timeout`, `setsid`, `find -printf`, `/proc`) are left out on macOS.

### Release binaries

`release` and `release-linux` always build from scratch, and check the result in `target/` before it is moved to `.releases/`:

- it is a program for the right system and CPU (read from the file header);
- it prints `VERSION`. A binary that can't run on this machine must contain that version as text;
- no source file changed while it was built.

Next to the binary, `.releases/<asset>.build` notes its SHA-256 and a checksum over all the code it was built from (contents and names of `src/`, `Cargo.toml`, `Cargo.lock` and `build.rs`; dates don't count, so it is the same on every machine). `upload` only takes a binary when both still fit. Copy the `.build` file along when you copy a binary from one machine to the other.

### Publishing a release

`./.taskfile upload` needs `git`, `curl`, `devbox`, `ssh-keygen` (OpenSSH 8.1 or later) and, on Linux, `jq`.

1. **Refuses** on an unknown option, uncommitted or untracked files, a branch without an upstream or behind it, a GitHub token that doesn't work, and a machine without the signing key that `sq` expects (see [Signed Releases](#signed-releases)).
2. **Tests:** runs the tasks `check` and `test`, also with `--dry-run`. Stops when one fails.
3. **Version:** shows the latest release, `VERSION`, and a recommended version (`VERSION` if newer, else next patch), and asks for the version. It must be newer than the latest release, and its tag must not exist.
4. **Plan:** the numbered steps, and a warning when no installed `sq` could update to this release because of its key. `--dry-run` ends here; otherwise one confirmation.
5. **Prepares:** creates the signing key when there is none yet, sets `VERSION`, replaces the version the docs describe (read from `AGENTS.md`) in `AGENTS.md`, `README.md` and `md/*.md`, rebuilds the PDF (`docs` task), and builds the binaries that are missing or don't fit.
6. **Signs** the checksums of the 3 binaries (`.releases/SHA256SUMS`, `.releases/SHA256SUMS.sig`), and has the new `sq` check them with `sq update --verify .releases`.
7. **Commits** what changed as `release v2.1.24`, and pushes. It stops when any other file changed in the meantime. Until here a failure commits nothing and prints the `git checkout` that undoes the changes.
8. **Publishes:** creates a **draft** release at the pushed commit (`generate_release_notes`), uploads `sq-darwin-arm64`, `sq-linux-x86_64`, `sq-linux-aarch64`, `SHA256SUMS` and `SHA256SUMS.sig`, compares each returned `digest` with the local SHA-256, and publishes it as latest. A failed upload deletes the draft.

On Linux the macOS binary can't be built. When `.releases` has none that fits, `upload` stops after the push of step 7 with exit code 1, and shows how to go on: `git pull && ./.taskfile upload` on the Mac, or `./.taskfile release` there, copy `sq-darwin-arm64` and `sq-darwin-arm64.build` to `.releases/` here, and run `upload` again.

Token: `$GITHUB_TOKEN` or `git credential fill` (curl reads it from stdin, `-K -`). `GITHUB_API_URL` overrides the API base.

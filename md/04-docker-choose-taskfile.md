# 04 — Docker (`sq docker`), Selector (`sq choose`) & Taskfile (`sq taskfile`)

## 1. `sq docker`

Formats verbose Docker CLI output into clean, scannable tables.

### `sq docker ps`

```bash
sq docker ps [-c|--compact] [extra docker ps args...]
```

- **Default columns:** `CREATED`, `IMAGE`, `NAMES`, `STATUS`, `PORTS`
- **Compact mode (`-c` / `--compact`):** `NAMES`, `STATUS`, `PORTS`
- **Pass-through arguments:** Any unrecognized flags (e.g. `-a`, `--filter ...`) are forwarded directly to `docker ps`.
- **Smart Port Formatting (`format_ports`):**
  - Extracts `0.0.0.0:` mappings and strips `/tcp` or `/udp` protocol suffixes.
  - Collapses identical host-to-container mappings (`5432->5432` becomes `5432`).
  - Deduplicates overlapping port mappings and subsumes individual ports covered by a broader port range.

### `sq docker images`

```bash
sq docker images [-c|--contains <substring>]
sq docker images <image> -gze [-o <output-file>]
sq docker images <file.tar.gz.enc> -gze
```

- **List mode:** Automatically supports both modern Docker CLI output (`IMAGE`, `DISK USAGE`, `EXTRA`) and classic output (`REPOSITORY`, `TAG`, `SIZE`, normalized into `IMAGE` as `repo:tag`), with optional `-c`/`--contains` case-insensitive substring filter.
- **Encrypted Export (`<image> -gze`):** Verifies the image exists locally, prompts for & confirms a password (at least 8 characters, and a warning below 12: see [encryption](./02-kube-and-secrets.md#encryption-specification-srcclikubesecret_cryptors)), streams `docker save <image> | gzip` through chunked authenticated **AES-256-GCM** (PBKDF2-HMAC-SHA256, `100,000` iterations, 64 KiB chunks, `SQGZE1\0\0` magic header) into `<name>.tar.gz.enc` (customizable via `-o`/`--output`), written atomically via temp file + rename.
- **Encrypted Import (`<file.tar.gz.enc> -gze`):** Verifies the `SQGZE1` magic header, prompts for the password (up to 3 attempts), and authenticates the **entire archive** (every chunk, AEAD tag, and EOF) *before* launching `gzip -d | docker load`, guaranteeing zero unauthenticated or truncated plaintext ever reaches Docker.

### `sq docker compose`

```bash
sq docker compose [ps] [-c|--compact] [extra docker compose args...]
sq docker compose <subcommand> [args...]
```

- `sq docker compose`, `sq docker compose ps`, `sq docker compose -c`, and `sq docker compose ps -c` automatically run `docker compose ... ps -a` so all containers (including stopped ones) are shown in a clean, port-formatted table (`CREATED`, `IMAGE`, `NAME`, `STATUS`, `PORTS`, or `NAME`, `VERSION`, `STATUS`, `PORTS` in compact mode).
- In compact mode `VERSION` is the image's tag, read from the `IMAGE` column: `ghcr.io/org/app:v1.2.3` → `v1.2.3`. A registry port is not a tag (`localhost:5000/app` → `latest`); an image without a tag shows `latest` (Docker's default), and one pinned only by digest shows `sha256:` plus the first 12 digest characters.
- Supports compose global flags such as `-f <file>` and `-p <project>` before `ps` or `-c`.
- Any other compose subcommand (e.g. `up -d`, `down`, `logs -f`) is passed directly through to `docker compose`.

### `sq docker push`

```bash
sq docker push <image> [-a|--account <name>] [-c|--choose] [-r|--registry <host>] [extra docker push args...]
```

- Authenticates to a container registry (auto-inferred from `<image>`, e.g. `ghcr.io` for `ghcr.io/andypangaribuan/clog:3.0.9`, or `docker.io` when omitted) using an encrypted PAT stored in `sq git account` (`~/.squirrel/git-account/<name>`).
- Auto-detects the current repository's `squirrel.account` if present (override with `-a <name>` or force the `fzf` picker with `-c`/`--choose`), verifies the local image exists before prompting for your encryption key (unless `--all-tags` is passed), and preserves your active Docker daemon context (`DOCKER_HOST` / `docker context inspect`).
- **Single-use ephemeral authentication:** Runs `docker login --password-stdin` and `docker push` inside an isolated temporary `0700` `DOCKER_CONFIG` directory (never modifying `~/.docker/config.json` or OS keychains), zeroizes the decrypted PAT from memory immediately after login, and on completion, error, or `Ctrl+C`/`SIGTERM` runs `docker logout`, zero-overwrites the temporary `config.json`, and deletes the ephemeral directory.

---

## 2. `sq choose`

Interactive selector powered by `fzf`, designed for `.taskfile` menus and shell scripts. It looks and behaves like `sq -i`: group headers with an item count, blank separators, and live search. Both use the same menu engine (`src/cli/menu.rs`).

### Usage

```bash
sq choose <direct> <prompt> [items...]
```

- **`<direct>`:** If non-empty, prints `<direct>` immediately to stdout and exits without invoking `fzf`. Scripts can then support both interactive mode (when `$1` is empty) and direct CLI invocation (when `$1` is provided).
- **`<prompt>`:** Prompt label passed to `fzf --prompt=<prompt>`.
- **`[items...]`:** Menu entries, one per argument:

  | Item | Meaning |
  | :--- | :--- |
  | `"key  description"` | Selectable. The **first word** is printed to stdout when chosen; the whole line is shown (key in bright white, the rest in gray, its spacing kept) |
  | `"# title"` | **Group header** (`#`, a space, the title). Shown in bold cyan with the number of items in the group, e.g. `build & install (5)`. Items under a header are indented by 2 |
  | `""` (blank) | **Separator** (a blank line). A separator is added automatically before every header, so `""` is only needed for a gap without a title |

  - Headers and separators **can't be selected**: ↑/↓ (and `Ctrl+P`/`Ctrl+N`, `Ctrl+K`/`Ctrl+J`) jump over them, moving up from the first item stays on it, and Enter / double-click on them do nothing.
  - Leading, trailing, and doubled separators are dropped, and so is a header with no items.
  - `#` without a space (`"#tag  …"`) is an ordinary item key. CR/LF are removed from items and tabs become spaces.
- **Search:** typing filters the list while the **headers stay visible**. Every word you type must appear (case-insensitive) in the item line or in its group title, so typing a group title shows the whole group. Header counts follow the filter, and the matched text is highlighted in bold green.
- **Output:** the selected key on stdout; nothing when cancelled (Esc / Ctrl+C) or when the menu has no items.

### fzf invocation

`fzf --ansi --disabled --no-sort --layout=reverse --highlight-line --height=~90% --prompt=<prompt> --delimiter=\t --with-nth=5..` (the menu opens below the prompt and takes up to 90% of the terminal, less for a short list).

Each input line is `kind \t down \t up \t key \t display`:
- `kind`: `I` item, `H` header, or `S` separator.
- `down` / `up` (headers and separators only): the fzf actions that move the cursor off that line after moving down / up onto it (e.g. `down+down` over a separator and the next header). The `down`, `up`, `ctrl-n/j/p/k`, and `load` bindings run `transform:[ {1} = I ] || echo {2}` (or `{3}`), so any layout works.
- `enter` / `double-click` accept only `I` lines.
- fzf's own search is disabled (`--disabled`). `change:reload:"$SQ_BIN" _choose-filter {q}` re-renders the list for each query. The hidden `sq _choose-filter` reads the items from the `SQ_CHOOSE_ITEMS` environment variable, so no temp files are needed.

### Example (from `.taskfile`)

```bash
local options=(
  "# develop"
  "check          check the code with cargo check, build, clippy and fmt"
  "test           run tests"
  "# build & install"
  "release        build the release version of sq cli"
  "cp-release     copy the sq release version into local machine"
  "# environment"
  "shell          open devbox shell"
)
selected=$(sq choose "$1" "options: " "${options[@]}")
```

```text
options:
  develop (2)
▌   check          check the code with cargo check, build, clippy and fmt
    test           run tests

  build & install (2)
    release        build the release version of sq cli
    cp-release     copy the sq release version into local machine

  environment (1)
    shell          open devbox shell
```

Menus written for older versions (no headers, `""` separators) keep working unchanged.

---

## 3. `sq taskfile`

Lightweight documentation parser and Bash task runner for `.taskfile` scripts.

### Usage

```bash
sq taskfile [--file <path1,path2,...>]
sq taskfile --execute [task-name] [task-args...]
```

### Modes

1. **List Tasks (default):**
   - Reads `.taskfile` in the current directory (if present) plus any additional comma-separated files passed via `--file`.
   - Scans for `#: <description>` comment lines immediately preceding a Bash function definition (`function foo {`, `foo() {`, or `function foo() {`; ignores `help`).
   - Supports visual section breaks using `#: space`.
   - Supports right-hand notes separated by `#:` inside the comment, rendered with a yellow `»` divider (e.g. `#: build app #: [opt] --release` renders as `build app   » [opt] --release`).
2. **Execute Task (`--execute`):**
   - Honors `--file <path>` if provided (defaults to `./.taskfile`).
   - If no task name is provided, prints the formatted task list from the taskfile.
   - Otherwise, runs `bash` (passing the taskfile path and remaining args safely as positional parameters so empty arguments are preserved), enables `shopt -s expand_aliases`, auto-exports `.taskfile.env` (if present), sources `~/.bash_aliases` (if present) and the taskfile, sets `TASKFILE_EXECUTOR=1`, verifies `declare -F "$1"` so **only functions defined in the taskfile** can be invoked (blocking arbitrary builtins or `PATH` commands), and propagates the exit code.

---

## 4. `sq ls`

Native Rust colorized directory & file tree listing with human-readable sizes.

### Usage

```bash
sq ls [path] [options]
```

- `path`: Target directory or file path (default: `.`).
- `--d<number>`: Number of directory levels to display (default: `1`, minimum `1`).
- `--size`: Recursively computes and caches directory sizes (displayed in `SIZE` column and total summary). What this user can't read isn't counted, and the list says so: `?` is an unknown size, `≥1.2 MB` means at least that much, and the total reads `at least 1.2 MB`. A line on stderr explains the signs; `sudo sq ls --size` sees everything.
- `-h, --help`: Show usage help.

### Formatting & Behavior

- Directories are listed first, followed by files, both sorted case-insensitively.
- Respects TTY detection and `NO_COLOR`.
- Color-codes sizes by magnitude (`B` light gray, `KB` bright cyan, `MB` bright yellow, `GB` bright red, `TB`/`PB` bold red) and names by file type (directories blue, symlinks magenta with `-> target`, executables bright green, hidden files light gray).
- Displays a summary header: `<display_path> (<N> dir(s), <M> file(s) · <total_size>)`, shortening `$HOME` to `~`.
- A subfolder that can't be opened shows `(permission denied)`. One whose names can be listed, but not looked at (no `x` permission), shows `(3 entries: permission denied)`.

---

## 5. `sq ssh`

Interactive `fzf`-based SSH host selector grouped by `~/.ssh/config` and `~/.ssh/config.d/*` (sorted ascending case-insensitively).

### Usage

```bash
sq ssh [host] [-h|--help]
```

- With `[host]`: Connects directly via `ssh <host>` without launching `fzf`.
- Without arguments:
  - Parses non-wildcard `Host` entries (skipping tokens containing `*`, `?`, or `!`) from `~/.ssh/config` (section `config`) and each non-hidden regular file in `~/.ssh/config.d`.
  - Launches `fzf` with live reload powered by internal `sq ssh _filter {q}` (multi-term fuzzy subsequence matching across section name and host alias).
  - Section headers (`H`) and blank section separators (`S`) remain visible during filtering, are automatically skipped on arrow/Ctrl-N/Ctrl-P navigation, and cannot be selected.
  - Falls back to printing the grouped host list when `fzf` is not installed.

### `sq ssh-tunnel [host] [manual-port|docker-container|<remote-port>] [local-port]`

Interactive foreground SSH port-forward tunnel (`ssh -N -L <local-port>:<remote-bind>:<remote-port> <host>`):

- **Host Selection:** Uses the same `fzf` grouped picker (`~/.ssh/config` & `~/.ssh/config.d/*`) as `sq ssh`, or accepts `[host]` directly.
- **Port Source Selection:** Prompts interactively (or accepts `manual-port` / `docker-container` directly as the 2nd argument):
  - **`manual-port`:** Enter the remote server port (`1-65535`) manually, then an optional local port (defaults to the remote port).
  - **`docker-container`:** Queries `docker ps` on the remote SSH host, lists all published ports grouped by container name (with non-selectable headers, blank separators, and live `fzf` search like `sq ssh`), and then prompts for the local port (defaulting to the selected host port).
- **Local Port Conflict Detection & Process Termination:** Checks both IPv4/IPv6 loopback availability and listening processes (`lsof -nP -iTCP:<port> -sTCP:LISTEN`, with `ss` fallback on Linux). If the local port is occupied, displays the owning process(es) with PID, user, bind addresses, and full command line so you can select one (or all) to terminate (`SIGTERM` -> `SIGKILL` fallback) before connecting.
- **Synchronous Foreground Tunnel with Auto-Retry & `Ctrl+C`:** Runs `ssh -N` synchronously in the terminal with `ExitOnForwardFailure=yes`, `ServerAliveInterval=15`, `ServerAliveCountMax=3`, and `TCPKeepAlive=yes`. Retries by itself when the connection drops or fails: after 3 seconds, and after 6, 12, 24 and then every 30 seconds while it does not get through. Handles `SIGINT` (`Ctrl+C`), `SIGTERM`, and `SIGHUP` to cleanly terminate `ssh` and exit immediately.

---

## 6. `sq prereq`

Implemented in `src/cli/prereq.rs`. Checks and installs the third-party CLIs `sq` uses.

```bash
sq prereq                              # same as --check
sq prereq --check                      # each tool: version, path, what uses it
sq prereq --install                    # checklist: pick what to install
sq prereq --install fzf stern          # install these, no checklist (scripts, no terminal)
sq prereq --install fzf --dir ~/.local/bin
```

| Tool | Used by | `--install` gets it from |
| :--- | :--- | :--- |
| `fzf` (≥ 0.52) | `sq -i`, `sq choose`, `sq git`, `sq ssh`, `sq ssh-tunnel`, `sq tmux ls` | latest GitHub release (`junegunn/fzf`) |
| `kubectl` | `sq kube` | stable release from `dl.k8s.io` |
| `stern` | `sq kube action … pods logs` | latest GitHub release (`stern/stern`) |
| `watch` | `sq kube pods -w`, `events --watch` | apt `procps` / brew `watch` |
| `expect` (`unbuffer`) | `sq kube action … pods events --watch` | apt / brew `expect` |
| `tmux` | `sq tmux` | apt / brew `tmux` |
| `docker` | `sq docker`, `sq tunnel` (gcloud / Cloud SQL), `sq kube --cloud-sdk-container` | apt `docker.io` / `brew install --cask docker` |
| `ssh` | `sq ssh`, `sq ssh-tunnel`, `sq tunnel` (ssh-tunnel) | apt `openssh-client` (comes with macOS) |

### `--check`

- Shows the OS and CPU (`macOS 15.5 · arm64`, `Debian GNU/Linux 12 (bookworm) · amd64` from `/etc/os-release`).
- One line per tool: `✓` / `✗ missing` / `⚠` outdated, the version, the path that runs (the first match on `PATH`), and what uses it.
  - The version is the first version-like word of the tool's version command (`fzf --version`, `kubectl version --client`, `ssh -V`, `expect -v`, …): `Client Version: v1.34.1` gives `1.34.1`, `OpenSSH_9.9p2` gives `9.9p2`.
  - `fzf` older than `0.52` (Debian 12's apt `fzf` is `0.38`), or whose version can't be read, is `⚠ needs ≥ 0.52`: sq's menus use `--highlight-line` and `transform:` bindings.
- Last line: `✓ all 8 installed`, or `⚠ N missing, M outdated: sq prereq --install`. It always exits 0.

### `--install` checklist

Drawn below the prompt with `ratatui`'s inline viewport, and erased when it closes. A terminal is required; without one, name the tools.

- Each row shows a checkbox, the tool, `✓ version` / `✗ missing` / `⚠ 0.38.0 < 0.52`, and where `--install` gets it (`github junegunn/fzf → /usr/local/bin`, `apt tmux`, `brew --cask docker`).
- Keys: `↑`/`↓` (`k`/`j`, `Ctrl+P`/`Ctrl+N`) move, `Space`/`Tab` toggles, `a` selects every missing or outdated tool (again: clears them), `Enter` installs, `Esc`/`q`/`Ctrl+C` cancels. `Enter` with nothing selected installs the tool under the cursor.
- The cursor starts on the first missing tool.
- Rows that can't be installed are dimmed `[·]` and say why when selected:
  - a package tool that is already installed (`installed: upgrade it with apt-get` / `brew`);
  - `ssh` on macOS (`comes with macOS`);
  - no Homebrew (`needs Homebrew: https://brew.sh`) or no `apt-get`;
  - a CPU without prebuilt binaries (only `amd64` / `arm64` are downloaded).
- Downloaded tools (`fzf`, `stern`, `kubectl`) can always be selected: when installed, it updates them to the latest.

With names (`sq prereq --install fzf tmux`), each name is a tool key or its binary (`unbuffer` = `expect`), case-insensitive. Names that can't be installed print `- ssh: comes with macOS` and are skipped; an unknown name is an error.

### How tools are installed

Package tools go first, then downloads. The run ends with `✓ N done`, or `✗ N done, failed: …` and exit code 1.

- **Package tools** (only when missing: upgrading stays the package manager's job):
  - Debian / Ubuntu: `sudo apt-get update`, then `sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y <packages>` (no `sudo` as root).
  - macOS: `brew install <formulas>` and `brew install --cask docker`. Homebrew is found on `PATH`, or at `/opt/homebrew/bin/brew` / `/usr/local/bin/brew`.
  - Each command is printed (`$ …`) and its output shown. Afterwards each tool is looked up again: `✓ tmux 3.3a → /usr/bin/tmux`.
  - When a download is selected and `curl` is missing on Debian / Ubuntu, `curl` and `ca-certificates` are added to the apt install.
- **Downloads** (`fzf`, `stern`, `kubectl`):
  1. **Find the file.**
     - GitHub: the latest release from the API (`update::latest_release`), and its `…[-_]{darwin|linux}_{amd64|arm64}.tar.gz` asset (`fzf-0.75.0-linux_arm64.tar.gz`, `stern_1.35.0_darwin_arm64.tar.gz`).
     - kubectl: the tag from `https://dl.k8s.io/release/stable.txt` (must look like `v1.37.4`), then `…/release/<tag>/bin/<os>/<arch>/kubectl`.
  2. **SHA-256.**
     - GitHub: the asset's `digest`, else its line in the release's `checksums.txt` / `*_checksums.txt`.
     - kubectl: the `.sha256` file next to it.
     - No checksum published means the tool isn't installed.
  3. **Skip when current.** If the installed copy (first on `PATH`, not outdated) is already the latest: `✓ already the latest: 0.75.0`.
  4. **Download and verify.** `curl -fsSL`, https only, into a new temp directory that only this user can open (`$TMPDIR/sq-XXXXXX`, `mkdtemp`, mode `0700`; removed at the end, also after `Ctrl+C`), then the SHA-256 check. A mismatch installs nothing. Archives are unpacked with `tar -xzf`, and the binary is found inside.
  5. **Place.** The binary goes to `/usr/local/bin` (`--dir DIR`; `~/` expanded, must be absolute). The directory is created if missing (`sudo mkdir -p` when needed). The binary is placed with `update::place_binary`, the same step `sq update` uses:
     - copy to `.<name>.sq-<random>` next to the target, with the mode of the copy it replaces, or `0755`;
     - try it out there: it must run and report a version, otherwise it is deleted and an older copy stays as it is;
     - rename it over the target. `sudo` does the copy and the rename when the directory isn't writable.
  6. **Result.** `✓ fzf 0.75.0 → /usr/local/bin/fzf`.
  7. **Which copy runs now.** `PATH` is looked up again:
     - Another copy comes first, e.g. Homebrew's `/opt/homebrew/bin/fzf` on macOS: `⚠ … comes first in PATH, so fzf still runs 0.74.3 from there: brew uninstall fzf, or put /usr/local/bin earlier in PATH`.
     - The new copy hides older ones: `older copy /usr/bin/fzf is now hidden (sudo apt-get remove fzf to remove it)`, plus a reminder to open a new shell (or `hash -r`).
     - The directory isn't on `PATH`: a warning.
     - A removal command is suggested only when the owner is known: Homebrew (`…/Cellar/<formula>/…` gives `brew uninstall <formula>`), apt (`dpkg -S` gives `sudo apt-get remove <pkg>`), or the Google Cloud SDK (`gcloud components remove kubectl`). Otherwise the suggestion is to reorder `PATH`, never to delete another tool's file.

---

## 7. Git Toolkit (`sq git`)

Implemented in `src/cli/git.rs` (with `status.rs`, `select.rs`, `save.rs`, `secrets.rs` and `reset.rs` in `src/cli/git/`) and `src/cli/git_account.rs`. Running `sq git` with no arguments opens an interactive grouped `fzf` menu (styled like `sq ssh`) covering both **workflow** (`-z`, `-d`, `-s`, `-p`, `-r`, `-b`, `-l`) and **account & auth** (`account`, `clone`, `edit`, `resolve`).

**Rules for every mode:**
- **One list of changes.** `-z`, `-s` and `-r` read the changes in the same place (`status.rs`). Git settings that hide files or change the output have no effect (`status.showUntrackedFiles`, `status.relativePaths`, `core.quotePath`, `diff.ignoreSubmodules`, renames). What you see is what gets committed or reset.
- **How files are shown.** Paths start at the repository root. A renamed file is two lines: the old name (deleted) and the new one (new). A new folder is one line with its number of files: `drafts/  (3 files)`. Control characters in names are written out (`\n`).
- **A failing `git status` is an error.** sq shows git's message and stops with exit code `1`. It never looks like a clean repository.
- **Unknown options and extra arguments are errors.** Only `sq git clone` passes options on to git.

### `sq git -z [--no-fetch]`
- Runs `git fetch --prune --quiet` (unless `--no-fetch` is passed; gracefully warns if offline).
- Prints repository name, active branch, remote repository URL (sanitized of embedded HTTP credentials), active git identity (`user.name` & `user.email`), and sync status against upstream (`up to date`, `ahead` / unpushed, `behind` / incoming, or `diverged`). When the branch follows another branch of this repository (`git switch -c x --track develop`), a `⚠` says that this is no server.
- Lists up to 15 unpushed commits (`@{u}..HEAD`) and incoming remote commits (`HEAD..@{u}`) with short SHA, relative time, and subject.
- Groups working tree changes into `conflicts`, `staged`, `modified`, and `untracked`, plus stash count if any. Other git repositories inside this one and submodules with changes inside have their own groups.
- Says when a rebase, merge, cherry-pick, revert, bisect or `git am` is not finished, with the commands to go on or to cancel it.
- Warns about folders that git could not read.

### `sq git -s [message] [file...] [--allow-secret]`
- **Without file names** it commits all changed files. **With file names** it commits only those, even if others are staged.
- **Message and files:** the message comes first, the files last. Put the message in quotes: then everything after it must be a file.

  | Command | Commits |
  | :--- | :--- |
  | `sq git -s "fix login"` | all changed files |
  | `sq git -s "fix login" src/a.rs docs` | `src/a.rs` and the changed files in `docs/` |
  | `sq git -s "fix login" 'src/*.rs'` | the changed files that match the pattern |
  | `sq git -s "fix login" ':!notes.txt'` | all changed files except `notes.txt` |
  | `sq git -s src/a.rs` | `src/a.rs`, with the message `"updated"` |
  | `sq git -s "fix login" -- -odd-name.txt` | `-odd-name.txt` (`--` marks where the files start) |
  | `sq git -s docs --` | all changed files, with the message `docs` |

- **Every name must match a changed file.** Otherwise nothing is staged, committed or pushed. sq shows each wrong name, why it is wrong, and the closest changed path if there is one: `confg.yml  matches no changed file, did you mean config.yml?`
- **Messages without quotes** (`sq git -s fix login`) work too. sq stops if a word looks like a file name (`confg.yml`, `src/x`), or if one of the last words is almost the name of a changed file or folder (`kub` for `kube`). A wrong name that looks like any other word cannot be noticed there, so use quotes when you name files.
- **Secret guard, files:** stops if there is a plaintext `.secret.yml`/`.secret.yaml` in the repository folder, also if git ignores it. In folders named `target` or `node_modules` only the files count that git would commit.
- **Secret guard, commits:** also checks every commit that is not on the remote yet, before the commit and again before the push. Encrypting or deleting a file later does not change older commits. sq names the commits and prints the command that turns them back into uncommitted changes. If the push would also send other branches, tags or submodules (`push.default=matching`, `remote.<name>.push`, `push.recurseSubmodules`, ...), their commits are checked too.
- **What the remote has, only the remote knows.** The branches this clone remembers (`origin/main`) can be from another server: the address was changed, or pushes go to a `pushurl`. So when an old commit has a plaintext secret file, sq asks the address it is going to push to (`git ls-remote`) and stops if that commit is new there. If somebody else pushed since your last fetch, sq gets those commits first: no branch, tag or setting of yours changes. If the server does not answer, nothing is pushed.
- `--allow-secret` skips both checks.
- Stops before staging on a detached `HEAD`, on unresolved conflicts, and when single files are named during a merge or cherry-pick (git can only commit those as a whole).
- Prints the files of the new commit (up to 50), how many changed files were left out, and what cannot be in it (changes inside a submodule).
- If nothing changed: skips the commit and pushes any unpushed commits directly (exits cleanly if already up to date).
- Pushes with up to **3 attempts** on transient errors, sleeping **1 second** between retries. A branch without an upstream is pushed with `-u <remote> refs/heads/<branch>`. The remote is the one git is set up to push this branch to (`branch.<name>.pushRemote`, `remote.pushDefault`, `branch.<name>.remote`), otherwise `origin`, otherwise the first one.
- **`✓ pushed successfully` means that a server has this branch.** `git push` also ends without an error when its settings name only other branches (`push.default=matching`, `remote.<name>.push`), or when the branch follows a local one. Then sq prints `✗ NOT pushed`, the reason and the command that sends the branch, and exits with `1`.

### `sq git -p`
- Runs `git pull --rebase --autostash` with up to **3 attempts** and **1-second sleep** on transient network errors.
- Detects rebase conflicts immediately (without retrying) and instructs the user to resolve them.
- **Local changes that cannot be put back:** git reports success even if the changes it had put aside conflict with the new commits. sq then lists the files with conflicts, says what to do, and exits with `1`. `✓ pulled successfully` means that nothing is open.
- **Ignored files:** git writes over a file that is ignored here without a word when the new commits have one in the same place (somebody added your `local.cfg` to git). sq fetches first, and if there is such a file it lists it and stops before anything is changed.

### `sq git -r [-y|-f|--yes|--force]`
- Runs best-effort `git fetch --quiet`. The target is `@{u}`, falling back to `origin/<branch>`, then `HEAD`.
- **Shows the whole list first**, also with `-y`: the commits it drops (up to 15 by name), the changes it undoes (also in files marked `assume-unchanged`, which git does not show), the untracked files it deletes, and the ignored files it replaces because the target has a file in the same place (also one that you took out of git, or replaced by a folder). Then it asks `proceed with hard reset? [y/N]:` unless `-y`/`-f`/`--yes`/`--force` is passed.
- Runs `git reset --hard <target>` and deletes the untracked files from the list, and nothing else. If another file in git changes while the question is open, it stops. A new untracked file stays.
- **Never touched:** all other ignored files, other git repositories inside this one, and submodules (their files and the commit they are on). The repositories and the changed submodules are listed under `not touched`. If the target has files where another repository is, for example because you put a clone in the place of a folder or a link, sq stops: git would delete it with its whole history.
- **Unfinished operations:** a hard reset ends a merge, or a cherry-pick or revert of one commit, and sq lists that too. It would leave a rebase, `git am`, a bisect, or a cherry-pick or revert of several commits behind. So sq stops and prints the command that cancels it (e.g. `git rebase --abort`).
- After dropping commits it prints the command that brings them back (`git reset --hard <old commit>`).
- It takes no file names. For one file: `git restore --staged --worktree -- <file>`.

### `sq git -b [branch]`
- With `[branch]`: runs `git switch --no-overwrite-ignore -- <branch>` directly (rejects leading `-`). A local file that git ignores here and that the other branch has is never replaced: git names it and stops.
- Without arguments: launches `fzf` grouped into `local` (with active branch marked `* `) and `remote` (excluding symbolic `HEAD` and branches already present locally), separated by a non-selectable blank separator (`S`). Selecting a remote branch adds `--track`.

### `sq git -d [-s|--staged|--cached] [--] [path...]`
- Prints the full diff directly to stdout (no pager) with clean per-file headers (`<path>  +<added> -<deleted>` and `[new]`/`[deleted]`/`[renamed]`/`[binary]` badges), stripping noisy `diff --git`, `index`, `---`/`+++`, and `@@` boilerplate.
- Renders aligned old/new line numbers with colorized `+` (green), `-` (red), and context lines, separated by `⋮` between hunks.
- A path that does not exist is an error (with the closest changed path, if there is one). Untracked files have nothing to compare with; if there are no other changes, sq says how many there are.

### `sq git -l [count | -n <count>]`
- Prints a compact, colored visual commit graph log (`git log --graph --decorate --color=always`, default `20` commits) showing short SHA, refs, subject, relative time, and author.

### `sq git account` / `sq git clone` / `sq git edit` / `sq git resolve`

Implemented in `src/cli/git_account.rs`. Encrypted personal access token storage under `~/.squirrel/git-account/` (`0700` directory, `0600` per-account JSON files containing plaintext metadata `name`, `username`, optional `display_name`, optional `email`, `updated_at`, plus `token_encrypted` protected with AES-256-GCM + PBKDF2-HMAC-SHA256 `# SQUIRREL:ENCRYPTED:v1:...`).

**Zero Plaintext PAT on Disk & RAM-Only Cache:**
- No plaintext PAT is ever written into `<repo>/.git/config` or passed in `git clone` URLs. Remote URLs stay clean (`https://github.com/owner/repo.git`).
- Repositories cloned via `sq git clone` or updated via `sq git resolve` configure a host-scoped repo-local Git `credential.<protocol>://<host>.helper` chain (clearing legacy unscoped `credential.helper` entries written by earlier sq versions; a helper you configured for the repo yourself is kept):
  1. Empty `credential.<protocol>://<host>.helper = ""` to clear global/system helpers so credentials never leak to OS keychains or other accounts.
  2. Per-account RAM-only cache: `cache --timeout=3600 --socket='<sock>'`. The `git-credential-cache` daemon keeps the decrypted token in memory only, and drops it **one hour after its last use**. An editor that fetches every few minutes therefore keeps it there for good; `sq git account lock` clears it at once.
  3. On-demand decryption fallback: `!'<sq>' git account _credential --account '<name>' --protocol '<proto>' --host '<host>'` which verifies Git's stdin `protocol` and `host` match the configured target (preventing cross-host exfiltration or HTTP downgrade), prompts on `/dev/tty` for the encryption key, and decrypts `~/.squirrel/git-account/<name>` in memory.
- Works seamlessly for both direct `git` commands (`git push`, `git pull`, `git fetch`) and `sq` commands (`sq git -z`, `sq git -s`, `sq git -p`).

Subcommands:
- **`sq git account`** *(no args)*: Opens an interactive `fzf` menu (`ls`, `add`, `edit`, `rm`, `lock`).
- **`sq git account ls`:** Lists all stored accounts (`NAME`, `USERNAME`, `DISPLAY NAME`, `EMAIL`, `PATH`) without requiring decryption.
- **`sq git account add`:** Prompts for username, hidden personal access token, account name (filename, e.g. `github-x`), optional display name (for `git config user.name`), optional email (for `git config user.email`), and a 2-prompt confirmed encryption key (at least 8 characters, and a warning below 12).
- **`sq git account rm [name]`:** Removes a stored account via `fzf` (or by name) with `[y/N]` confirmation and evicts its RAM cache.
- **`sq git account lock [name]`:** Immediately clears the RAM-only credential cache for one account (or all cached accounts if omitted), forcing the next Git operation to prompt for the encryption key.
- **`sq git edit [name]`** *(alias: `sq git account edit`)*: Picks an account via `fzf`, prefills existing username/display name/email as defaults, prompts for a new PAT (or keeps the current one by decrypting it), prompts for a confirmed encryption key, atomically updates `~/.squirrel/git-account/<name>` (`0600`), and evicts the account's RAM cache.
- **`sq git clone [url] [dir] [-a <account>] [git clone flags...]`:** Prompts for URL/dir if invoked without arguments, picks a stored account via `fzf`, decrypts the PAT once to prime the account's RAM cache, clones using the clean URL (zero PAT on CLI or in `.git/config`, the host name in small letters), and configures repo-local `squirrel.account`, host-scoped `credential.<protocol>://<host>.useHttpPath = false` and `credential.<protocol>://<host>.helper` chain, and `user.name`/`user.email`.
- **`sq git resolve [account] [-c|--choose] [-r <remote>]`:** Inside a git repo whose PAT has expired (or that still has an embedded plaintext PAT), auto-detects `squirrel.account` (or opens the `fzf` account picker with `-c`), decrypts and tests the PAT *before* mutating `.git/config`, scrubs any embedded credentials from both `remote.<remote>.url` and `remote.<remote>.pushurl`, configures the host-scoped repo-local credential helper chain, and primes the RAM cache.

**What `resolve` tests** (`src/cli/git_account/verify.rs`): it asks the server for the list of branches twice, the way a fetch starts and the way a push starts. Nothing is pushed. Anyone can read a public repository, so a request that works proves nothing by itself. "Verified" means that the server asked for a login and accepted this PAT. A login from another place (another credential helper, `~/.netrc`) does not count.

| Result | Meaning |
| :--- | :--- |
| `✓ token verified for <account>: it can read and push` | the PAT was accepted for both |
| `✓ token verified for <account>: it can read, but NOT push` | the server refused the push; its message is shown |
| `✓ token verified for <account>: it can push; reading works without it` | public repository, the PAT was accepted for pushing |
| `✓ token verified for <account>: it can read; …` | the PAT was accepted for reading, and the rest of the line says why sq cannot tell about pushing (e.g. pushes go to another host) |
| `⚠ token NOT verified for <account>: …` | nothing proved that the PAT works here, and the line says what was tested: the server refused a push with it, it never asked for a login, or pushes go to another host |
| `✗ remote verification failed for <account>: …` | the server did not accept the PAT, or the repository cannot be read; nothing is changed, exit code `1` |

With `⚠` the account is still configured and the exit code is `0`. If the remote has several addresses for pushing, only the first one is tested. Rules for single branches (protected branches) are not tested: the server checks those only when something is pushed.

---

## 8. Tmux Shortcuts (`sq tmux`)

Implemented in `src/cli/tmux.rs`:

| Shortcut | Equivalent `tmux` Command | Notes |
| :--- | :--- | :--- |
| `sq tmux` | *(prints help)* | Shows shortcut guide without starting a session |
| `sq tmux ls [-CC]` | `fzf` session picker -> `attach-session` / `switch-client` | Interactive session selector (uses `switch-client` inside `$TMUX`). Asks tmux with `-u`: where `LANG` isn't set (a bare ssh command, cron, a container), tmux otherwise prints `_` for tabs and accents, and the list can't be read |
| `sq tmux -s` / `--shortcuts` | *(prints cheatsheet)* | Categorized tmux keyboard shortcuts (`Ctrl+b ...`) |
| `sq tmux ++<session>` | `tmux -CC new-session -A -s <session>` | Control mode (`-CC`) create/attach |
| `sq tmux +<session>` | `tmux new-session -A -s <session>` | Create or attach to session |
| `sq tmux -<session>` | `tmux kill-session -t <session>` | Kill specific session (`<session>` 2+ chars). `-f…`, `-L…`, `-S…` and `-T…` are also options of tmux: they kill a session when one has exactly this name, and are passed on otherwise |
| `sq tmux .` | `tmux detach-client` | Detach from current session (requires `$TMUX`) |
| `sq tmux -` / `--kill` | `tmux kill-session` | Kill current session (requires `$TMUX`) |
| `sq tmux --split-b` / `--sb` | `tmux split-window -v` | Split pane to bottom (requires `$TMUX`) |
| `sq tmux --split-t` / `--st` | `tmux split-window -v -b` | Split pane to top (requires `$TMUX`) |
| `sq tmux --split-l` / `--sl` | `tmux split-window -h -b` | Split pane to left (requires `$TMUX`) |
| `sq tmux --split-r` / `--sr` | `tmux split-window -h` | Split pane to right (requires `$TMUX`) |
| `sq tmux --w<num>` | `tmux resize-pane -x <num>%` | Resize pane width percentage (requires `$TMUX`) |
| `sq tmux --h<num>` | `tmux resize-pane -y <num>%` | Resize pane height percentage (requires `$TMUX`) |
| `sq tmux <other...>` | `tmux <other...>` | Direct pass-through to `tmux` |

---

## 9. Listening Ports (`sq port`)

Implemented in `src/cli/port.rs`. Shows which TCP and UDP ports are in use on this machine, who can reach them, and which process holds them.

```bash
sq port                  # help
sq port show             # every listening port
sq port show local       # bound to loopback only (127.0.0.1)
sq port show public      # bound to every address (0.0.0.0)
sq port 15683            # search one port
sq port 1568%            # search with wildcards, like SQL LIKE
```

### Scope

| Scope | Bound to | Who can reach it | Shown by |
| :--- | :--- | :--- | :--- |
| `local` | `127.0.0.0/8`, `::1` | This machine only | `show`, `show local`, search |
| `public` | `0.0.0.0`, `::`, `*` | Every network the machine is on, unless a firewall blocks it | `show`, `show public`, search |
| `interface` | One address of the machine (LAN, VPN such as Tailscale, Docker bridge) | That network only | `show`, search |

`show public` ends with a note that counts the `interface` ports it left out.

### Search

- A plain number matches that port only: `80` does not find `8080`.
- `%` stands for any digits (also none) and `_` for exactly one: `1568%` starts with 1568, `%80` ends with 80, `%56%` contains 56, `1_683` matches 15683.
- The search covers all scopes. The exit code is `1` when nothing matches, so a script can test whether a port is free.

### Columns

| Column | Content |
| :--- | :--- |
| `SCOPE`, `PORT`, `PROTO`, `ADDRESS` | IPv4 and IPv6 sockets of one process on the same port are one row |
| `PROCESS` | Full process name; the container name for a port published by Docker; the systemd service when the process is not visible |
| `PID` | `1616 +1` means one more process shares the port; `-` means not visible without root |
| `USER` | Owner of the process |
| `LOCATION` | The executable, and the directory it runs in when that differs: `/usr/bin/node (in ~/app)`. For a container: its image and the port inside the container. For a systemd service: the program it starts |

Rows are sorted by scope, then port. Colors are off when the output is not a terminal or `NO_COLOR` is set. Notes go to stderr, so the table can be piped.

### Sources & Privileges

- **Linux:** `ss -tulnpeH`, and `/proc/<pid>` for the executable and directory. Without root, the PID of another user's process is hidden, but its port, user, and systemd service are still shown.
- **macOS** (or a Linux without `ss`): `lsof`, once for TCP and once for UDP, plus `ps` for the executable. Without root, `lsof` lists your own processes only, and a note says so.
- `sq port` never calls `sudo` itself. Run `sudo sq port show` to see every process.
- **Containers:** `docker ps` is read only when a listed port may belong to Docker. A helper command that does not answer within 5 seconds is skipped.

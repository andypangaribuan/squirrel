# Workspace Rules — Squirrel (`sq`)

## Current Version & Release Sync

Current CLI version:

- **`sq` (`squirrel`):** `2.1.35` (defined by `const VERSION` in `src/main.rs`)
- **Cargo package:** `squirrel` (`edition = "2024"`, binary name `sq` in `Cargo.toml`)
- **Rust toolchain:** `1.100.0` via global Devbox (`~/.devbox/global/rust-1.100/devbox.json`)

## Keep the Docs in Sync: Every Change, Every Machine

The docs always describe the project as it is now. This applies to **every** change, enhancement, fix, or update in this repository (code, `.taskfile` tasks, templates, configuration, tooling, workflow), not only releases, and on **every** machine (Mac, Linux, or any other). In the same task as the change, you **MUST**:

1. **`src/main.rs`:** Update `VERSION` when cutting a new release. `./.taskfile upload` does this itself, along with the version in the docs and the PDF. It finds the current version in the `sq` line at the top of this file, so keep that line's format.
2. **Markdown Knowledge Base (`./md/`):** Update every `md/*.md` file (and `md/README.md`) that describes what changed.
3. **Root `README.md` and `AGENTS.md`:** Update them when what they describe changed (commands, installation, prerequisites, workflow, rules).
4. **PDF Documentation (`./docs/`):** After the last Markdown edit, run `./.taskfile docs` to rebuild `docs/squirrel-guide.pdf` from `md/`. Commit the PDF together with the change.

- `./.taskfile docs` works the same on macOS and Linux (tools and fonts come from `docs/guide/devbox.json`), so "it can't be built on this machine" is not a reason to skip it. If it fails, fix the cause, or tell the user plainly that the PDF is out of date.
- Never edit the PDF by hand or build it another way. Its content is `md/NN-*.md`; its cover page and styling are `docs/guide/template.html` and `docs/guide/style.css`.
- A task is not finished while the docs are out of date. If a change needs no docs update (e.g. an internal refactor), say so.

## Read Project Documentation First (`./md`)

Before designing or implementing changes in this repository, read the relevant specification and architecture documents in `./md/` (starting with `md/README.md`) to understand the CLI's command structure, Kubernetes YAML templating & encryption pipeline, tunnel manager daemon/TUI architecture, and utility conventions.

## Always Use Global Devbox Rust Toolchain (`rust-1.100`)

Do **not** invoke local/Homebrew `cargo`, `rustc`, `rustfmt`, or `clippy` directly when `DEVBOX_SHELL_ENABLED` is not `"1"`.

Whenever running any Rust or Cargo command in this repository, wrap it with `devbox run` using the global Devbox `rust-1.100` config (matching `.taskfile`). `CARGO_HOME` and `RUSTUP_HOME` are shared under `~/.devbox/global/rust-1.100/.cargo` and `~/.devbox/global/rust-1.100/.rustup` (via `set-env.sh`), and `DEVBOX_PROJECT_CWD` should be set to the **repository root**:

```bash
DEVBOX_PROJECT_CWD="$(git rev-parse --show-toplevel)" devbox run --config ~/.devbox/global/rust-1.100/devbox.json -- <command>
```

### Examples

- Check, clippy, and format check:
  ```bash
  DEVBOX_PROJECT_CWD="$(git rev-parse --show-toplevel)" devbox run --config ~/.devbox/global/rust-1.100/devbox.json -- sh -c 'cargo check && cargo clippy && cargo fmt --check'
  ```
- Run unit tests:
  ```bash
  DEVBOX_PROJECT_CWD="$(git rev-parse --show-toplevel)" devbox run --config ~/.devbox/global/rust-1.100/devbox.json -- cargo test -q -- --test-threads=1
  ```
- Build release binary:
  ```bash
  DEVBOX_PROJECT_CWD="$(git rev-parse --show-toplevel)" devbox run --config ~/.devbox/global/rust-1.100/devbox.json -- cargo build --release
  ```
- Or use `.taskfile` shortcuts (which automatically wrap Cargo commands with global Devbox `rust-1.100`):
  ```bash
  ./.taskfile check
  ./.taskfile test
  ./.taskfile debug
  ./.taskfile release
  ```

### Troubleshooting

- If `devbox run` fails because the Nix daemon is stopped, inform the user to start it once via `./.taskfile shell` (which starts the Nix daemon with `sudo`).

## Code Quality, Formatting & Security Rules

- **Formatting:** Always respect `rustfmt.toml` (`max_width = 140`, `use_small_heuristics = "Max"`). Run `cargo fmt --check` and `cargo clippy` via Devbox Rust `1.100` before finishing code changes.
- **Tests:** Run `cargo test -q -- --test-threads=1` via Devbox Rust `1.100` after any change of Rust source or `.taskfile`.
- **Secrets Hygiene:** Never commit unencrypted `.secret.yml` or `.secret.yaml` files. Encrypted secret files must begin with `# SQUIRREL:ENCRYPTED:v1:` (verified via `sq y-secret`).
- **Release Signing Key:** The private key that signs releases stays outside the repository (`~/.config/squirrel/release-signing-key`). Agents never create, read or copy it, and never put it into this repository. An installed `sq` only accepts releases signed with the keys it was built with: read "Signed Releases" in `md/01-cli-overview-and-architecture.md` before you change a line in `src/release_key.pub`.
- **`.taskfile`:** Releases are made from a Mac and from Linux. Everything in it has to work with bash 3.2 and the BSD tools of macOS, and with bash 5 and the GNU tools of Linux. Its tests are in `tests/taskfile.rs`.
- **Release Profile:** Keep `[profile.release]` optimizations (`opt-level = "z"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`, `strip = "symbols"`) intact for compact CLI binaries.

## Build After Completing Code Changes

Whenever Rust source changes for a task are finished, run a check and test pass (and `cargo build --release` when building/verifying the release binary) using the global Devbox `rust-1.100` toolchain:

```bash
ROOT="$(git rev-parse --show-toplevel)" && DEVBOX_PROJECT_CWD="$ROOT" devbox run --config ~/.devbox/global/rust-1.100/devbox.json -- sh -c 'cargo check && cargo clippy && cargo fmt --check && cargo test -q -- --test-threads=1'
```

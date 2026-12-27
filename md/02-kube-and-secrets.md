# 02 — Kubernetes (`sq kube`) & Secret Management (`sq y-secret`)

## `sq kube` Subcommands

```text
sq kube pods   <deploy-name...> [options]
sq kube action [options] <subcommand> [args...]
```

An argument that a command does not know is never skipped: sq stops with an error that names it, before `kubectl` is called.

---

## 1. `sq kube pods`

Displays a unified, real-time summary of HPA metrics, running pods, CPU/Memory usage (`kubectl top`), image tag, and restart counts for one or more deployments in parallel.

### Usage & Options

```bash
sq kube pods [-n <namespace>] [-w|--watch] [--context <ctx>] [--kubeconfig-path <path>] [--cloud-sdk-container <name>] <deploy-name...>
```

- `-n, --namespace <ns>`: Target Kubernetes namespace. `-n rc`, `-nrc`, `-n=rc`, `--namespace rc` and `--namespace=rc` all work.
- `-w, --watch` (or positional `watch`): Streams updates every 1 second via `watch -t -n 1`. The view stays on the cluster it started with.
- `--context <ctx>`: Uses this kubeconfig context instead of the active one.
- `--kubeconfig-path <path>`: Kubeconfig file to use (same rules as in `sq kube action`).
- `--cloud-sdk-container <name>`: Executes `kubectl` inside the specified Docker container.

### Output Format

For each deployment, four parallel `kubectl` queries (`get hpa`, `get pod -l app=<app>`, `top pod -l app=<app>`, and `get pods -o custom-columns=...`) are merged into:

1. **HPA Table** (if present): `NAME`, `TARGETS` (`memory` shortened to `mem`), `MIN`, `MAX`, `REP`.
2. **Pods Table** (sorted newest-first by `creationTimestamp`): `#`, `NAME` (app prefix stripped), `READY`, `STATUS`, `CPU`, `MEM`, `AGE`, `IMG` (image tag after last `:`), `RES` (restarts).

---

## 2. `sq kube action`

Comprehensive manifest management and operational toolkit for a single Kubernetes application.

### Required Options

| Flag | Description |
| :--- | :--- |
| `--app <name>` | Application name. If it starts with `KYML_`, resolved from `.env` or OS environment. |
| `--yml <csv>` | Comma-separated list of managed resource types: `sa`, `cm`, `secret`, `dep`, `pdb`, `hpa`, `svc`, `ing`, `net`, `gate`, `stateful`, `pv`, `pvc`. |

### Optional Flags

| Flag | Description |
| :--- | :--- |
| `-n, --namespace <ns>` | Target namespace (supports `KYML_` lookup). Works before and after the subcommand, as `-n rc`, `-nrc`, `-n=rc`, `--namespace rc` or `--namespace=rc`. The manifests follow it (see "Namespace & App"). |
| `--yml-template <csv>` | Fallback template names when local `<type>.yml` is not found (e.g. `sa,dep-http,svc-http`). |
| `--yml-version <ver>` | Subdirectory under GitHub `template/` (e.g. `v2r`). |
| `--log-exclude <pattern>` | Repeatable log exclusion filter for `pods logs`. Supports SQL-LIKE `%` wildcards (auto-converted to regex) or raw regex. |
| `--hide-app-datetime` | Strips embedded application datetime stamps from `pods logs`. |
| `--cloud-sdk-container <name>` | Docker container name used to execute `kubectl` / `stern` (supports `KYML_` lookup). |
| `--cluster-name <ctx>` | Safety guard: verifies that the context in use is `<ctx>` before executing any action (supports `KYML_` lookup; emits a warning if the `KYML_*` variable is unset/empty). Reads local kubeconfig directly when possible for speed. |
| `--context <ctx>` | Uses this kubeconfig context instead of the active one (supports `KYML_` lookup). |
| `--kubeconfig-path <path>` | Sets `KUBECONFIG` for the invocation (supports `KYML_` lookup; defaults to standard kubeconfig if unset). A file that cannot be read is an error. With `--cloud-sdk-container`: the path inside the container, or a path of this machine that is mounted into it (translated with `docker inspect`). If the container cannot read the file, sq stops. |
| `-y, --yes` | Skips the question before `delete`, `pods delete`, `pods rollout` and `pods scale 0`. |
| `--verbose` | Expands action help listing when invoked without a subcommand. |

### Argument Rules (`src/cli/kube/args.rs`)

- Options **before** the subcommand are the settings of a project, the same for every subcommand. Options **after** it must mean something to that subcommand: `pods ls --log-exclude x` is an error.
- An option given twice: the last one counts (`--log-exclude` adds up). A wrapper script can put its settings first and pass on what the user types:

  ```bash
  sq kube action --namespace KYML_NAMESPACE --app KYML_APP_NAME --yml sa,secret,dep,svc "$@"
  ```

- `--app`, `--namespace` and `--context` are errors when their value is empty, or a `KYML_` variable that is not set.

### Cluster (`src/cli/kube/target.rs`)

- The context is looked up once at the start (or taken from `--context`) and named in every `kubectl` and `stern` call with `--context <ctx>`: also inside `--cloud-sdk-container`, for `pods exec` and `pods logs`, and in every refresh of `watch`. When another terminal switches the active context, the run stays on its cluster.
- When no context is set at all (inside a cluster, where `kubectl` uses the pod's service account), nothing is added.

### Namespace & App (`src/cli/kube/values.rs`, `manifest.rs`)

What is typed wins over `.env` and the OS environment, for `apply`, `yml`, `diff` and `delete` too:

- The manifests are rendered as if `KYML_NAMESPACE` and `KYML_APP_NAME` were set to the typed values, and `kubectl` gets `-n <ns>`. A yellow note names each value of `.env` that is replaced. All other values stay as they are in `.env`.
- Before anything is sent, sq reads `kind`, `metadata.name` and `metadata.namespace` of every object. It refuses the whole command when one of them is for something else, and names the file, the object and both values:
  - an object with another namespace than `--namespace` (for example one written literally in the manifest);
  - an object of the app in `.env` while another `--app` was typed;
  - a manifest without any object named after the app. `pv` and `pvc` may have a name of their own.

```text
Error: nothing was sent to the cluster
  dep.yml: Deployment/demo-api is for the namespace 'prod', not 'rc'
  write $KYML_NAMESPACE / $KYML_APP_NAME in the manifest instead of a fixed value, or give the --namespace / --app it is for
```

### Confirmation (`src/cli/kube/confirm.rs`)

`delete`, `pods delete`, `pods rollout` and `pods scale 0` ask first:

```text
  cluster    demo-cluster
  namespace  prod
  app        demo-api
  action     scale deploy/demo-api to 0: every pod stops, the app is down
go on? [y/N]:
```

- Only `y` / `yes` goes on. Any other answer ends with `cancelled: nothing changed` and exit code `0`.
- `-y` skips the question.
- **Without a terminal** (scripts, CI): `delete`, `pods delete` and `pods scale 0` need `-y`, otherwise they stop with exit code `1`. `pods rollout` runs without a question.
- `apply`, `diff`, `yml` and the commands that only read never ask.

### Action Subcommands

| Subcommand | Arguments | Behavior |
| :--- | :--- | :--- |
| `apply` | `<yml...>` or `*` / `all` | Finds, renders and checks **all** manifests, then pipes them one by one to `kubectl apply -f -`. If one is missing or refused, nothing is applied. If an apply fails, sq stops there, lists what was applied and what was not, and exits with `1`. Warnings of the cluster are shown in yellow (a value that is set twice, an old API version). When the cluster refuses a Secret, kubectl's message has the values in it; sq leaves them out, because such output ends up in logs. |
| `yml` | `<yml...>` or `*` / `all` | Renders manifest(s) and prints syntax-highlighted YAML to stdout. |
| `diff` | `<yml...>` or `*` / `all` | Runs `kubectl diff -f -` (filtered output). For `secret`, performs a **decoded plaintext line-by-line diff** against the live cluster secret. `kubectl create --dry-run=client` reads the manifest for that (it creates nothing), so every way to write a value in YAML counts as for `apply`. Values that differ only in their line breaks are named as such; a binary one is shown with its size and checksum. A value that YAML takes for a number, a list, `true` or `false` (`PORT: 5432` without quotes) is an error with its key: the cluster would refuse the whole Secret. Only a Secret that does not exist yet is shown as new; any other error is printed, with exit code `1`. |
| `delete` | `<yml...>` or `*` / `all` | Renders and checks all manifests, asks, then pipes them one by one to `kubectl delete --wait=false -f -`. It does not wait until an object is really gone: a load balancer or an Ingress can take minutes. A failure is reported as for `apply`. |
| `conf` | *(none)* | Queries all configured `--yml` resources in parallel and prints color-coded status blocks (green = present, red = missing/`<NIL>` or error). For headless `svc`, resolves Endpoints and prints internal DNS (`<app>.<ns>` and `<app>.<ns>.svc.cluster.local`). For `net`, queries both `GCPBackendPolicy` and `HealthCheckPolicy`. For `gate`, queries `HTTPRoute` (`<app>-redirect` and `<app>`). A `--yml` value it has no query for is listed as unknown. |
| `secret` | *(none)* or `-x` / `--secret-x` | Without `-x`: fetches cluster secret JSON, base64-decodes each key, and prints colorized `KEY=VALUE` lines. With `-x`: toggles encryption/decryption of the local `.secret.yml` / `.secret.yaml` file in the current directory atomically (2-prompt confirmed password on encrypt, `0600` permissions when decrypted). |
| `pods` | `<subcommand>` | Pod operations (see below). |

### `pods` Subcommands

- `ls` — Shows HPA + pod table for the app.
- `watch` — Streams `sq kube pods` every 1 second.
- `rollout` — Asks on a terminal, then executes `kubectl rollout restart deploy <app>`.
- `delete [pod-suffix]` — Asks, then deletes `<app>-<pod-suffix>` (or the first pod matching `app=<app>` if omitted) and waits up to 15 seconds. A pod that needs longer is reported as `still terminating` with its grace period; that is not a failure.
- `exec [pod-suffix]` — Opens an interactive TTY shell (`bash` if available, else `sh`) into container `<app>`.
- `scale <replicas>` — Scales `deploy/<app>` to `<replicas>`. Asks when it is `0`.
- `logs [since] [--log-exclude ...] [--hide-app-datetime]` — Streams colored logs via `stern` (`since` like `30m`, also as `--since 30m`; default `60m`), stripping redundant app/container prefixes and formatting RFC3339 timestamps.
- `events [-w|--watch]` — Parallel `kubectl describe pods` extracting `Last State` (with exit code & reason) and `Events:` per pod; `--watch` refreshes every 1s via `watch -c -t -n 1 "unbuffer ..."`.

---

## 3. YAML Template Resolution & Directives

### File Lookup Order (`get_yml_file_path`)

1. **Local & Parent Directories (up to 4 levels above CWD):** Searches `<name>.yml` (plus `deploy.yml` / `deployment.yml` when `<name>` is `dep`).
2. **Environment Template Directory (`SQ_CLI_TEMPLATE_DIR`):** Searches `<template>.yml` (or `<ver>/<template>.yml` when `--yml-version` is set) inside `$SQ_CLI_TEMPLATE_DIR`.
3. **GitHub Fallback (`--yml-template` & `--yml-version`):** Fetches from:
   - `https://raw.githubusercontent.com/andypangaribuan/squirrel/refs/heads/main/template/[<ver>/]<template>.yml`
   - `https://raw.githubusercontent.com/andypangaribuan/squirrel/main/template/[<ver>/]<template>.yml`

### Environment & File Injection (`src/cli/kube/values.rs`)

1. Parses `.env` in the current working directory (`KEY=VALUE`, also with `export` in front, ignoring `#` comments and blank lines). A `.env` that is there but cannot be read (no permission, a value that is not UTF-8 text) is an error: without its values, the defaults of the manifests would go to the cluster.
2. Overlays OS environment variables prefixed with `KYML_`.
3. Overlays `--namespace` and `--app` as typed (`KYML_NAMESPACE`, `KYML_APP_NAME`, and any other `KYML_` variable that was named in the same option before).
4. Auto-loads `.cm.yml` (or `.cm.yaml`) into `KYML_CM_DATA` (indented by 2 spaces) if not already set.
5. Auto-loads `.secret.yml` (or `.secret.yaml`) into `KYML_SECRET_DATA` (indented by 2 spaces) if not already set. If encrypted (`# SQUIRREL:ENCRYPTED:v1:`), prompts interactively for the decryption password (hidden via `rpassword`) and decrypts in memory without touching disk. It asks once per run, and only when a manifest uses `KYML_SECRET_DATA`.

A Secret never becomes empty by accident. Each of these is an error for the manifest that uses `KYML_SECRET_DATA`, and then nothing is applied:

- `.secret.yml` has an encrypted header but is damaged (cut off, edited, a merge conflict). YAML would read that line as a comment.
- `.secret.yml` is empty or has only comments. Write `{}` in it when an empty Secret is what you want.
- The manifest says `{$KYML_SECRET_DATA}`, but there is no `.secret.yml`.

### Block & Inline Directives (`process_block_directives`)

Supported syntax: `#{$VAR, ...}` or `{$VAR, ...}`:

| Directive | Behavior |
| :--- | :--- |
| `{$VAR}` or `{$VAR, DEFAULT:foo}` | Replaces token with env value (or `DEFAULT` if unset, or empty string). |
| `{$VAR, DELETE_LINE}` | If `VAR` (or its `DEFAULT`) is non-empty, replaces token with value; otherwise **removes the entire line**. |
| `#{$VAR, DELETE_BLOCK}` | Evaluates `VAR` (or `DEFAULT`) as boolean (`true`, `1`, `yes`). If true, keeps the block and strips the directive comment. If false/unset, **removes the line and all following lines with greater indentation**. |

A line can have several directives (`{$KYML_A}-{$KYML_B, DEFAULT:b}`), and a `DEFAULT` can have commas in it: it ends at the next `DELETE_LINE` / `DELETE_BLOCK` or at the `}`.

---

## 4. Secret Encryption Format & `sq y-secret`

### Encryption Specification (`src/cli/kube/secret_crypto.rs`)

- **Header format:** `# SQUIRREL:ENCRYPTED:v1:<salt_b64>:<nonce_b64>:<ciphertext_b64>`
- **KDF:** PBKDF2-HMAC-SHA256, `600,000` iterations, 32-byte derived key.
- **Salt field:** 21 bytes: a 16-byte random salt, the tag `0x01`, and the iterations as a 32-bit big-endian number. The whole field goes into the KDF as salt, so changing the number in a file only makes it unreadable.
- **Older files:** a salt field of 16 bytes means `100,000` iterations (sq `2.1.35` and older). They stay readable without any action. Decrypting and encrypting such a file again (`secret -x` twice) writes the new form.
- **Older sq versions** take the new salt field for an ordinary salt, derive another key, and stop with `decryption failed`. They never read a new file as plain text. Update `sq` on every machine that opens the files (`sq update`).
- **Limits when reading:** `100,000` to `10,000,000` iterations. Any other number or length of the salt field is refused before the password is asked, so a prepared file cannot keep sq busy.
- **Cipher:** AES-256-GCM with 12-byte random nonce (`OsRng`) and volatile zeroization of passwords and derived keys in memory.
- **New passwords:** at least 8 characters; below 12 sq prints a warning. Whoever has the file can try passwords without any limit. The rule holds wherever sq asks for a password twice: `secret -x`, `sq y-secret -x`, `sq docker images <image> -gze`, and the encryption key of `sq git account`. Decrypting never checks the length.
- A file that already has an encrypted header is never encrypted a second time.
- Password prompts write directly to `/dev/tty`, clear the prompt line after input (`\x1b[1A\x1b[2K\r`), require 2-prompt confirmation when encrypting, and cap decryption retries at 5 attempts.

### `sq y-secret`

Iteratively scans a directory tree (or direct single-file path) for plaintext or malformed `.secret.yml` / `.secret.yaml` files (case-insensitive, including hidden directories such as `.k8s/` and build folders such as `target/` and `node_modules/`; leaves out only `.git`). Fails closed on spoofed headers with trailing plaintext, non-UTF-8 content, unreadable files, or symlinked secret files.

Links to folders are not followed, because `-x` would then encrypt files somewhere else. Only the path you name yourself may be a link.

```bash
sq y-secret [options] [path]
```

- Default (`path = "."`): Lists any unencrypted `.secret.yml`/`.secret.yaml` files in bold red on stderr (ideal for CI / git pre-commit hooks).
- `-x, --secret-x`: Prompts for a 2-prompt confirmed password and atomically encrypts all discovered unencrypted secret files in place (exiting `1` if any file fails).
- **Not checked:** everything it had to skip is listed with the reason: a folder it may not read, a link to a folder outside the scanned one (with the command that checks it), or a `.secret.yml` that is no regular file. Links into `/nix/store` are not listed: Devbox leaves some in every project, and the store holds only packages.

| Exit code | Meaning |
| :--- | :--- |
| `0` | everything was checked and is encrypted: green `"all .secret.yml files are encrypted"` |
| `1` | unencrypted files found, or an error (unknown option, extra argument, path not found, failed encryption) |
| `2` | nothing unencrypted found, but something could not be checked |

# 05 — Linux Host Configuration (`sq linux`)

Implemented in `src/cli/linux/`. `sq linux` shows, reviews, and updates the configuration of a **Linux host (Debian / Ubuntu)**, typically a VPS, so you don't have to remember the commands or edit files with `nano`. The configuration is organized into **topics**. Each topic has the same actions, and every topic is included in the overall `sq linux review`.

| Module | Responsibility |
| :--- | :--- |
| `mod.rs` | Argument routing, help text, the topic registry (`TOPICS`: name, group, actions, description, review collector, runner), and the overall `sq linux review` summary |
| `sys.rs` | Shared host helpers: `/etc/os-release` detection, binary lookup incl. `/usr/sbin` (not in a normal user's PATH on Debian), `sudo` execution, read-only root access for show/review (`--no-sudo`), root-owned file writes, file backups, the **auto-revert timer** (`guarded_apply`), action-flag parsing, prompts with hints, value validation (size, timespan, choice, number, port, `HH:MM`, port lists, key lists), dates, and review findings (`✓` / `·` / `⚠` / `✗`) |
| `ssh.rs` | `ssh`: sshd login settings (drop-in `sshd_config.d/10-sq.conf`) |
| `firewall.rs` | `firewall`: ufw rules vs. public listening ports |
| `users.rs` | `users`: accounts, passwords, sudo rights, SSH keys (review only) |
| `sysctl.rs` | `sysctl`: kernel / network hardening (drop-in `sysctl.d/90-sq-hardening.conf`) |
| `updates.rs` | `updates`: pending & security updates, reboot needed, unattended-upgrades, apt cleanup |
| `disk.rs` | `disk`: filesystem & inode usage, space users, guided cleanup |
| `journal.rs` | `journal`: systemd-journald disk usage, size limit, cleanup |
| `docker.rs` | `docker`: container log limits in `/etc/docker/daemon.json`, log truncation |

---

## 1. Command Shape

```bash
sq linux                         # help + topic list
sq linux review [topic ...]      # review ALL topics (or the listed ones) → one summary
sq linux <topic>                 # show (same as `<topic> show`)
sq linux <topic> review          # check against recommended values, print the fix
sq linux <topic> update          # write recommended configuration (prompts with hints)
sq linux <topic> clean           # one-off cleanup (prompts for each step)
```

| Group | Topic | Actions | Description |
| :--- | :--- | :--- | :--- |
| security | `ssh` | show · review · update | Password & root login, keyboard-interactive, MaxAuthTries, X11, port. Auto-revert. |
| security | `firewall` | show · review · update | ufw: default deny incoming, SSH always open, the ports you list. Auto-revert. |
| security | `users` | show · review | Extra UID 0 accounts, empty passwords, root password vs. sshd, no non-root sudo user, NOPASSWD rules |
| security | `sysctl` | show · review · update | 19 kernel / network hardening settings (never `ip_forward` / `rp_filter`) |
| maintenance | `updates` | show · review · update · upgrade · clean | Pending security updates, stale package lists, reboot needed, unattended-upgrades, Debian release support |
| maintenance | `disk` | show · review · clean | Filesystem & inode usage, space users (journal, apt cache, unused packages, logs, core dumps, Docker) |
| maintenance | `journal` | show · review · update · clean | journald disk usage, `SystemMaxUse`, optional `MaxRetentionSec`, vacuum |
| maintenance | `docker` | show · review · update · clean | json-file log limits (`max-size` / `max-file`), containers still unlimited, truncating big logs |

`sq linux review` prints every topic's findings and ends with `summary: 8 topics · 3 ok · 5 need attention (ssh, firewall, …)`. A topic needs attention when it has a `⚠` or `✗`. Topics that don't apply (e.g. Docker not installed) report one `·` line and count as ok.

### OS Behavior

- **Linux:** Runs normally. Reads `/etc/os-release` and prints a warning (but continues) if the distribution is not Debian-based (`ID=debian` or `debian` in `ID_LIKE`).
- **macOS / other OSes:** `show`, `review`, and `sq linux review` exit with `this command manages a Linux host`. `update` and `clean` accept `--dry-run`, which skips host detection and previews the prompts and the file/commands with default values.
- **Privileges:** `sq` runs as your normal user and calls `sudo` only for the commands that need it (no prefix when already root).
  - `update` / `clean` run `sudo -v` once before making changes, so the password prompt never appears in the middle of the output.
  - `show` / `review`: several checks need root (`sshd -T`, `ufw status`, `/etc/shadow`, sudoers, other users' `authorized_keys`, `docker` without the docker group). When sudo needs a password and stdin is a terminal, they ask for it **once** up front, then use `sudo -n`. `--no-sudo` never calls sudo; root-only checks are then reported as skipped (`·`), and the summary header says `without root: some checks skipped`. Without a terminal (cron), they never prompt.

---

## 2. Prompts & Common Flags

Each value is resolved in this order: **flag → default with `-y` → interactive prompt**. The prompt explains the setting, shows example values (hint), and puts the default in `[brackets]`. Press Enter to accept it:

```text
PasswordAuthentication: allow logging in with a password (no = SSH keys only)
  hint: no (keys only), yes
  value [no]:
```

- **Validation** (an invalid value prints a red error and asks again):
  - **Sizes** need a number plus `K`/`M`/`G`/`T` (`500m` → `500M`); a bare `200` would mean 200 bytes.
  - **Times** need a number plus a systemd unit (`s`, `min`, `h`, `d`, `w`, `month`, `y`; `1w 2d` works); a bare `7` would mean 7 seconds.
  - **Choices** (`yes`/`no`, `prohibit-password`/`no`/…) are case-insensitive. **Numbers** have a range (MaxAuthTries 1–10). **Ports** are 1–65535. **Clock times** are `HH:MM` (`4:00` → `04:00`).
  - **Port lists** are comma-separated `port/proto` (`22/tcp, 80/tcp, 51820/udp`; ranges need a protocol: `6000:6007/tcp`). **Key lists** must name known keys.
- **Defaults:** recommended values, or the value sq's own drop-in already sets, so re-running `update` keeps your earlier choices.
- **`-`** means "leave unset / none" for optional values, or "skip this step".
- **Ctrl+D** cancels with `cancelled: nothing changed`.
- **No terminal:** if stdin is not a terminal and a value has no flag, the command exits with `pass <flag> <value> or -y`, so it never hangs in scripts.

| Flag | Meaning |
| :--- | :--- |
| `-y`, `--yes` | No prompts: use flag values or defaults, and apply without the `[y/N]` confirmation (the ssh / firewall keep-or-revert check still runs) |
| `--dry-run` | Print what would be written/run and stop (also works on macOS) |
| `--no-sudo` | `show` / `review`: never call sudo |
| `--no-revert` | `ssh update` / `firewall update`: apply without the auto-revert timer and confirmation |
| `-h`, `--help` | Show help (`sq linux <topic> --help` for a topic) |

### Files sq writes

sq never edits a distribution's main config file when a drop-in directory exists. Each drop-in starts with a `managed by sq` comment, is rewritten idempotently, and deleting it reverts the change.

| Topic | File | Notes |
| :--- | :--- | :--- |
| `ssh` | `/etc/ssh/sshd_config.d/10-sq.conf` | sshd keeps the **first** value it reads, so it must sort before other drop-ins (e.g. `50-cloud-init.conf`) |
| `sysctl` | `/etc/sysctl.d/90-sq-hardening.conf` | Later files win; a later file that overrides it is reported |
| `updates` | `/etc/apt/apt.conf.d/52sq-auto-upgrades` | Read after `20auto-upgrades` and `50unattended-upgrades` |
| `journal` | `/etc/systemd/journald.conf.d/90-sq.conf` | |
| `docker` | `/etc/docker/daemon.json` (merged) | No drop-in dir exists: other keys are kept, the old file is copied to `daemon.json.sq-bak` |
| `firewall` | ufw's own rule files (via `ufw` commands) | Backed up for the auto-revert |

### Lockout safety: the auto-revert timer (`ssh`, `firewall`)

A wrong sshd or firewall setting can lock you out of a VPS. `ssh update` and `firewall update` therefore apply changes like this (`sys::guarded_apply`):

1. **One update at a time:** before reading any state, sq takes an exclusive lock (`flock` on `/run/lock/sq-linux-update.lock`, or `/tmp/…` without `/run/lock`), held until sq exits. A second `ssh update` / `firewall update` from another terminal is refused, because two runs would back up and revert over each other.
2. **No pending revert:** if an earlier `ssh` or `firewall` update still has an `sq-revert-*` timer waiting (e.g. its session dropped at the prompt), a new update is refused. That timer would undo the new change, or a rerun would print `already up to date` seconds before the old change is rolled back. sq says how long to wait (at most 135 s), or how to keep that earlier change now (`sudo systemctl stop sq-revert-….timer`).
3. **Pre-checks** refuse obviously dangerous values (see the topics below). A rerun with the same values stops with `✓ already up to date`. Only then, when the change needs the confirmation, sq checks for a terminal and `systemd-run` (see below), so an idempotent scripted run (`-y`, no terminal) still exits 0.
4. **Backup:** the files involved are copied to `/var/lib/sq/revert/<topic>/`.
5. **Timer:** a revert script (`/var/lib/sq/revert/<topic>/revert.sh`, restores the backup and reloads the service) is scheduled with `systemd-run --on-calendar=<now + 135s>`. It's an absolute time on purpose: a relative `--on-active` timer restarts its countdown on every `systemctl daemon-reload` (e.g. a package install). The script is a file rather than an inline `sh -c` because systemd re-escapes inline scripts on `daemon-reload` and breaks them.
6. **Apply** the change (on error, revert right away).
7. **Confirm:** sq prints the command to test a fresh login (`ssh -p <port> <user>@<server-ip>`, taken from `SSH_CONNECTION`) and asks `does the new login work? keep the change? [yes/N]`. The deadline is the time left before the timer fires, minus 15 s, so the 120 s window shrinks by however long applying took. With less than 10 s left, sq reverts without asking. Existing SSH sessions survive both an sshd reload and ufw (established connections stay allowed), which is why you test in a **new** terminal.
8. **`yes`** keeps the change and stops the timer. **Anything else, or no answer in time,** reverts immediately. **If your session drops** (or sq is killed), the systemd timer still reverts after 135 s.

**Keep or revert, never both.** sq's `yes` and the timer can race at the very end of the window. Whoever first creates the directory `/var/lib/sq/revert/<topic>/decided` decides (`mkdir` is atomic):
- After a `yes`, the timer's script finds the directory and exits without restoring. If the timer won, sq reports `the auto-revert already ran`.
- A revert sq starts itself (`revert.sh force`, on "no", a timeout, or a failed apply) always restores.
- If sq can't record the decision (e.g. sudo failed), it says the timer may still restore and prints the `systemctl stop` command that keeps the change.
- Run by hand after the change was kept, `revert.sh` does nothing. The backup only applies during the keep window.

`--no-revert` skips steps 5, 7, and 8 (needed when there is no terminal). Without it, sq stops before changing anything when there's no terminal or `systemd-run` is missing, and suggests `--no-revert`.

---

## 3. Topic: `ssh` (OpenSSH server)

### `sq linux ssh` / `show`

Effective values from `sshd -T` (needs root; otherwise parsed from the config files) for `PasswordAuthentication`, `KbdInteractiveAuthentication`, `PermitRootLogin`, `PubkeyAuthentication`, `PermitEmptyPasswords`, `MaxAuthTries`, `X11Forwarding`. Each value shows the file that sets it, or `(default)`. Also shows the ports, the authorized key count for your login user (`SUDO_USER` or the current user) and root, the service state, and every config file in read order.

The config parser follows sshd's rules: `Include` expands in place like sshd's `glob(3)` (`*`, `?`, `[0-9]` classes, wildcards in directory names too, dotfiles skipped, results sorted, relative paths under `/etc/ssh`), nested includes are followed, the **first** value of a keyword wins, `Port` lines **accumulate**, values inside `Match` blocks are conditional (ignored, with a `·` note), and `ChallengeResponseAuthentication` is read as `KbdInteractiveAuthentication`.

### `sq linux ssh review`

| Check | Result |
| :--- | :--- |
| `PasswordAuthentication yes` | `✗`, fix: `sq linux ssh update` |
| Login user has no authorized key | `⚠` add one first (`ssh-copy-id`) |
| `PermitRootLogin yes` | `✗`; `prohibit-password` / `no` are `✓` |
| `KbdInteractiveAuthentication yes` with `UsePAM yes` while passwords are off | `⚠` (PAM can still ask for a password) |
| `PermitEmptyPasswords yes` | `✗` |
| `MaxAuthTries` > 4 | `·` (3 or 4 is stricter) |
| `X11Forwarding yes` (Debian's default config) | `⚠` |
| Port | `·` (22 is fine: a custom port only reduces log noise) |
| A file read earlier than `10-sq.conf` overrides it | `⚠` naming that file |
| No `Include` (outside `Match`, at any nesting level) matches `sshd_config.d/10-sq.conf` | `⚠` (the drop-in would be ignored). Not reported when a config file couldn't be read: the Include may be in it |

### `sq linux ssh update [--password-auth yes|no] [--root-login prohibit-password|no|forced-commands-only|yes] [--port N] [--max-auth-tries 1-10] [--x11 yes|no] [--no-revert] [-y] [--dry-run]`

Prompts (defaults: `no`, `prohibit-password`, current port, `3`, `no`) and writes:

```text
# managed by sq: `sq linux ssh update` rewrites this file, delete it to revert
# sshd keeps the first value it reads: this file sorts before other drop-ins (e.g. 50-cloud-init.conf)
PasswordAuthentication no
KbdInteractiveAuthentication no      # only with PasswordAuthentication no
PermitRootLogin prohibit-password
MaxAuthTries 3
X11Forwarding no
Port 2222                            # only when not 22
```

**Refused (lockout guards):**
- Any update when `sshd_config` doesn't include the drop-in (every file was readable and no `Include` matches `sshd_config.d/10-sq.conf`): sshd would silently ignore it. sq prints the line to add: `Include /etc/ssh/sshd_config.d/*.conf`.
- `PasswordAuthentication no` when your login user has no key in `authorized_keys`.
- `PermitRootLogin no` (or `forced-commands-only`) when you are logged in as root.
- `prohibit-password` when you're root and root has no key.
- A new `Port` when another file already has a `Port` line: sshd listens on **every** Port line, so a drop-in can't replace it.
- A port that another process already listens on.

**Then:** writes the file → `sshd -t` (on failure the previous file is restored and nothing is reloaded) → if the port changed and ufw is enabled, `ufw allow <port>/tcp comment 'sq: ssh'` (open to everyone, like the firewall topic's SSH rule) → `systemctl reload ssh` (or `daemon-reload` + `restart ssh.socket` when socket-activated) → the keep-or-revert confirmation. With a port change under ufw, the ufw rule files are backed up as well, and the revert also runs `ufw reload`, so a revert removes the new port's rule too. A port change also reminds you to open it in your provider's cloud firewall. Re-running with the same values prints `✓ already up to date`.

---

## 4. Topic: `firewall` (ufw)

**Detection:** ufw active (`ufw status verbose`; `ufw show added` lists rules while ufw is inactive), firewalld active, or an nftables `hook input` chain with `policy drop`. Public listeners come from `ss -tulnH` (`-p` with root for process names). Loopback and link-local addresses don't count as public.

**Reading ufw's output:**
- **`ufw status`:** each rule line is split at the action word (`ALLOW`, `LIMIT`, `DENY`, `REJECT`, with optional `IN` / `OUT`). A long `To` column such as `51820,51821/udp on wg0` leaves only one space before the action, so it can't be split at double spaces. The `(v6)` marker may appear before or after `on <iface>`. App-profile rules read `22/tcp (OpenSSH)` or `80,443/tcp (Nginx Full (v6))`: their ports count as open, but sq doesn't manage (or delete) them.
- **`ufw show added`** (rules while ufw is inactive): only plain shapes are mapped to `ufw status` form: `allow|limit|deny|reject [in] [on <iface>] [from <addr>|any] [to any] [port <port>|app <name>] [proto P]`, plus the short form `ufw allow 22/tcp`. A source address goes to the From column (`from 10.0.0.0/8 to any port 5432` → `5432` from `10.0.0.0/8`). Anything else (a specific destination address, a source port, `out` rules, …) is kept as raw text and is never counted as open.
- **Restricted rules** (`… on wg0`, or from a specific address) don't make a port open to everyone. They are shown and reviewed separately.

**`show`:** backend and default policies, ufw rules (with comments), and a table of public listening ports with `allowed` / `allowed on <iface> only` / `blocked` / `exposed`, plus the SSH port and Docker presence.

**`review`:**
- `✗` no host firewall (the note mentions that a cloud firewall may still filter).
- `✗` ufw default incoming policy `allow` (`deny` and `reject` are both `✓`).
- `✗` SSH port not allowed (new logins blocked).
- `·` SSH port allowed only through rules of its own that are restricted, e.g. `from 203.0.113.5` (an admin IP) or `on interface wg0` (a VPN): logins from anywhere else are blocked. That's usually deliberate, so sq only reports it.
- `⚠` SSH port without any rule of its own, reachable only through a whole-interface rule (`ufw allow in on tailscale0`, `lxdbr0`, `docker0`): every other interface blocks new logins. It may be a VPN-only setup on purpose, or an accidental lockout through a bridge interface.
- `⚠` ports reachable from the internet when there's no firewall.
- `·` lines for what's open to everyone and what's `open only on specific interfaces`, `✓` for listeners blocked by ufw, `·` for allowed ports nothing listens on.
- `⚠` when Docker publishes ports (they bypass ufw through Docker's own iptables rules; `·` when Docker is installed but publishes nothing).

**`update [--allow <ports>|-] [--ssh allow|limit] [--no-revert] [-y] [--dry-run]`** (ufw only):
- Refuses when firewalld or an nftables ruleset is already filtering.
- Prompts for:
  - **allowed ports:** default is the current simple rules plus `80/tcp` / `443/tcp` when a web server listens publicly. The SSH port is always kept, including the port of the current session.
  - **SSH rule:** `allow`, or `limit` (blocks an IP after 6 connections in 30 s).
- Plans the commands:
  - installs ufw if missing (before the backup, so a revert restores the fresh defaults);
  - `ufw default deny incoming` unless the incoming policy already is `deny` or `reject`;
  - `ufw default allow outgoing` only when ufw is being enabled (a stricter outgoing policy you set on an active ufw is kept);
  - `ufw <allow|limit> <ssh>/tcp comment 'sq: ssh'`, unless that exact rule already exists;
  - `ufw allow <port> comment 'sq'` for ports not already open to everyone (including via multi-port or app-profile rules). A rule this same plan deletes doesn't count as keeping a port open;
  - `ufw delete <allow|limit> <port>` for simple open rules you removed from the list;
  - `ufw --force enable` when inactive.
- **SSH is always opened to everyone.** When the SSH port is currently allowed only from some addresses or on some interfaces (an admin-IP allowlist, SSH over a VPN), the update prints e.g. `⚠ SSH 22/tcp is allowed only from 203.0.113.5 now: this update also opens it to everyone (sq always keeps SSH reachable)`. If you want SSH reachable only from your IPs or through a VPN, manage ufw yourself and don't run `firewall update`.
- Rules restricted to an address or interface are listed as `kept as is`.
- Applied with the keep-or-revert confirmation. The revert restores `/etc/ufw/user*.rules`, `/etc/default/ufw`, and `/etc/ufw/ufw.conf`, then runs `ufw reload` (or `ufw --force disable` if ufw was inactive before).

---

## 5. Topic: `users` (review only)

Accounts with a login shell (plus every UID 0 account). For each: uid, sudo rights (member of `sudo` / `admin` / `wheel`, or named in sudoers), password state from `/etc/shadow` (`set`, `locked` for `!`/`*`, `EMPTY`), and authorized key count. sudoers are read from `/etc/sudoers` and `/etc/sudoers.d/*`, skipping names that sudo itself ignores (containing `.` or ending in `~`).

| Check | Result |
| :--- | :--- |
| Other accounts with UID 0 | `✗` |
| Empty password | `✗`, fix: `sudo passwd -l <user>` |
| Root has a password and sshd allows root password login | `✗`, fix: `sq linux ssh update` (`·` if sshd doesn't allow it; `✓` when locked) |
| No non-root sudo user | `⚠`, fix: `sudo adduser NAME && sudo usermod -aG sudo NAME` |
| NOPASSWD sudo rule (common on cloud images: `90-cloud-init-users`) | `⚠` (whoever holds that account's SSH key gets root), fix: `sudo visudo -f <file>` |
| Login shell but no password and no key | `·` |

---

## 6. Topic: `sysctl` (kernel & network hardening)

Recommended set (19 keys):
- `tcp_syncookies=1`
- ICMP redirects off: `accept_redirects=0` (IPv4/IPv6, all/default) and `send_redirects=0`
- `accept_source_route=0` (IPv4/IPv6)
- `icmp_echo_ignore_broadcasts=1`, `icmp_ignore_bogus_error_responses=1`
- `kernel.kptr_restrict=1`, `kernel.dmesg_restrict=1`, `kernel.yama.ptrace_scope=1`
- `fs.protected_hardlinks=1`, `fs.protected_symlinks=1`, `fs.suid_dumpable=0`

`ip_forward` and `rp_filter` are left alone because Docker, Kubernetes, and VPNs depend on them.

- **`show`:** a table of key, current value (from `/proc/sys`, no root needed), recommended value, and the file that sets it. Files are read in boot order: `sysctl.d` from `/etc` → `/run` → `/usr/local/lib` → `/usr/lib` by file name, then `/etc/sysctl.conf`. Globs and the `-key` / `a/b/c` forms are understood.
- **`review`:** `⚠ key = current → recommended: why` per difference; a key you excluded is `·` instead. `⚠` when a file later in boot order overrides sq's value. Keys missing on this kernel are skipped.
- **`update [--exclude <keys>|-]`:** prompts for keys to leave out (e.g. `kernel.yama.ptrace_scope` keeps `gdb -p` / `strace -p` working), writes the drop-in with the remaining keys this kernel has, runs `sudo sysctl -p <file>`, then verifies the values are active.

---

## 7. Topic: `updates`

- **`show`:**
  - Pending updates: `apt-get -s upgrade --with-new-pkgs` on the cached lists, no root needed. A package is "security" when its origin contains `-security`. Packages kept back are listed too.
  - Package list age, running vs. newest installed kernel, and `/run/reboot-required(.pkgs)`. Only kernels of the **same flavor** as the running one count (`6.1.0-28-amd64` → `amd64`, `6.8.0-45-generic` → `generic`), so a `-cloud-amd64` kernel installed next to `-amd64` isn't mistaken for a pending update. When a name is ambiguous (`6.12.22-686-pae`: ABI `686` with flavor `pae`, or flavor `686-pae`), any shared reading counts. Versions are compared chunk by chunk, and a reboot is needed only when a **newer** kernel of that flavor is in `/boot/vmlinuz-*`.
  - unattended-upgrades: installed, plus effective `APT::Periodic::*` from `apt-config dump`, the apt-daily timers, last run, and auto-reboot.
  - Unused packages (`apt-get -s autoremove`) and apt cache size.
- **`review`:**
  - `✗` pending security updates, `⚠` other pending updates. `⚠` package lists older than 7 days or never downloaded. Fix: `sq linux updates upgrade`.
  - `⚠` reboot required, fix: `sudo reboot`.
  - `✗` unattended-upgrades missing or disabled, `⚠` timers disabled. Fix: `sq linux updates update`.
  - `·` auto-reboot state, unused packages, apt cache over 500M.
  - Debian release support:
    - `✓` regular security support.
    - `·` in LTS; becomes `⚠` within 180 days of the LTS end.
    - `✗` end of life.

    Built-in dates: 11 bullseye LTS until 2026-08-31, 12 bookworm security until 2026-06-10 and LTS until 2028-06-30, 13 trixie security until ~2028-08 and LTS until 2030-06-30.
- **`update [--auto-reboot yes|no] [--reboot-time HH:MM]`:** installs `unattended-upgrades` if missing, writes `52sq-auto-upgrades` (`Update-Package-Lists "1"`, `Unattended-Upgrade "1"`, `Automatic-Reboot`, optional `Automatic-Reboot-Time`), enables `apt-daily.timer` / `apt-daily-upgrade.timer` if needed, and checks the effective values with `apt-config dump`.
- **`upgrade`:**
  1. Runs `sudo apt-get update`.
  2. Lists the upgrades (security / other) and asks `upgrade now?`.
  3. Runs `sudo apt-get upgrade --with-new-pkgs -y`. With `-y` it runs non-interactively and keeps your modified config files (`--force-confdef --force-confold`).
  4. Reports a needed reboot, kept-back packages, and unused packages.
- **`clean [--autoremove yes|no] [--cache yes|no]`:** `sudo apt-get autoremove --purge -y` (old kernels too) and `sudo apt-get clean`.

---

## 8. Topic: `disk`

- **`show`:**
  - Real filesystems from `df -PTk` / `df -Pi`, with size, used, free, use%, and inode use%.
  - Skipped: pseudo filesystems, container overlays except `/`, Docker/snap mounts, bind mounts of the same device (the shortest mount path is kept), and bind-mounted files.
  - Space users: journal, apt cache, unused packages, `/var/log`, rotated logs (`*.gz`, `*.[0-9]`, `*.old`), core dumps (`/var/lib/systemd/coredump`), and Docker (`docker system df` per type: total, reclaimable = unused images + stopped containers + build cache, and unused volumes listed separately).
  - **Unused images** aren't taken from Docker's `RECLAIMABLE` column. Before Docker 29, that column counts every layer that images share (a common base such as debian or alpine) as reclaimable, even when only images in use share it. `docker system prune -a` then frees 0B while `docker system df` keeps showing GBs. sq adds up the `UniqueSize` of the images no container uses (`docker system df -v --format '{{json .}}'`), which is exactly what a prune frees in the usual case. A layer shared only by unused images is freed too but not counted, so the figure is a lower bound: it never promises space a prune can't free.
- **`review`:**
  - Per filesystem: `⚠` at ≥ 80% and `✗` at ≥ 90% (same for inodes).
  - `⚠` apt cache > 500M, `⚠` core dumps > 100M, `⚠` Docker reclaimable > 1G (with the breakdown, e.g. `unused images 3.5G, build cache 200.0M`).
  - `·` Docker volumes no container uses > 100M. They hold data (databases, uploads), so sq only reports them and never deletes them.
  - `·` unused packages, rotated logs > 500M, journal > 1G.
- **`clean`:** asks only about steps that have something to free.

  | Flag | Command | Default |
  | :--- | :--- | :--- |
  | `--apt-cache` | `apt-get clean` | yes |
  | `--autoremove` | `apt-get autoremove --purge -y` | yes |
  | `--journal <size>` | `journalctl --rotate` + `--vacuum-size`. Skipped when the journal is already within the size: vacuum would free nothing, and `--rotate` starts new journal files that take space | `100M` when the journal is bigger, else `-` |
  | `--rotated-logs` | `find /var/log … -delete` | no |
  | `--coredumps` | `find /var/lib/systemd/coredump -type f -delete` | yes |
  | `--docker` | `docker system prune -a -f`: stopped containers, unused networks, all build cache, and every image no container uses (pulled or built again when needed). Volumes are kept | no |

  It then prints `freed <n>` per filesystem.

---

## 9. Topic: `journal` (systemd-journald)

The journal can grow to 10% of the filesystem (capped at 4G) by default. This topic replaces the manual workflow (`sudo journalctl --disk-usage`, `--rotate`, `--vacuum-size`, `--vacuum-time`, and editing `/etc/systemd/journald.conf` with `nano`).

### `sq linux journal` / `sq linux journal show`

Read-only. Prints:

- **disk usage:** from `journalctl --disk-usage` (as root or via `sudo -n`). Otherwise it is summed from `du -sk /var/log/journal /run/log/journal`, which works unprivileged because it only needs to read the directories.
- **storage:** the `Storage=` value. `auto` is resolved to `persistent` when `/var/log/journal` exists and to `volatile` when it doesn't.
- **SystemMaxUse / SystemKeepFree / MaxRetentionSec:** the **effective** values with the file each one comes from. When `SystemMaxUse` is unset, it shows the computed journald default (`10%` of the filesystem holding `/var/log/journal`, measured with `statvfs`, max `4G`).
- **config files:** every file that took part, in merge order.

The effective configuration comes from `systemd-analyze cat-config systemd/journald.conf`, so drop-ins that override the main file are taken into account. Later files override earlier ones, and an empty assignment (`SystemMaxUse=`) resets the key to its default. If `systemd-analyze` is missing, `sq` reads the systemd search path itself: the first main `journald.conf` found in `/etc` → `/run` → `/usr/local/lib` → `/usr/lib`, then `journald.conf.d/*.conf` drop-ins merged by filename (a file in `/etc` overrides a file with the same name in `/run`, which overrides `/usr/local/lib`, then `/usr/lib`) and sorted by name.

### `sq linux journal review`

| Check | Result |
| :--- | :--- |
| `SystemMaxUse` not set | `✗` "journal may grow up to `<default>`", fix: `sq linux journal update` |
| `SystemMaxUse` set but can't be parsed | `⚠`, fix: `sq linux journal update` |
| Limit set, usage within it | `✓` |
| Limit set, usage above it | `⚠`, fix: `sq linux journal clean` |
| No limit, usage above the recommended `200M` | `⚠`, fix: `sq linux journal clean` |
| `MaxRetentionSec` | `✓` when set; `·` (info) when not set, because it's optional |
| Storage resolves to `volatile` | `·` "logs are lost on reboot; RuntimeMaxUse applies" |
| Disk usage unknown | `·` (info) |
| `journalctl` missing (in `sq linux review`) | `·` skipped |

Fixes are deduplicated and joined into one line, e.g. `fix: sq linux journal update && sq linux journal clean`.

### `sq linux journal update [--max-use <size>] [--max-age <time>] [-y] [--dry-run]`

1. Prints a one-line summary (current usage and the `SystemMaxUse` state).
2. Asks for each value:
   - **`SystemMaxUse`** (`--max-use`): hint `200M, 500M, 1G`. The default is the current effective value, or `200M` if none is set.
   - **`MaxRetentionSec`** (`--max-age`, optional): hint `7d, 2w, 1month`. The default is the current effective value, or `-` (leave unset).
3. Builds the **drop-in** `/etc/systemd/journald.conf.d/90-sq.conf`:
   ```ini
   # managed by sq: `sq linux journal update` rewrites this file, delete it to revert to defaults
   [Journal]
   SystemMaxUse=200M
   MaxRetentionSec=7d        # only when a value other than '-' was given
   ```
4. If the file already has this exact content and the effective configuration already matches, prints `✓ already up to date` and stops.
5. Shows a preview of the file and the restart command. With `--dry-run` it stops here. Otherwise it asks `apply? [y/N]` (skipped with `-y`).
6. Runs `sudo -v`, then writes the file as root (`sudo mkdir -p`, `sudo tee`, `chmod 0644`) and runs `sudo systemctl restart systemd-journald`.
7. Reads the effective configuration again. It warns if another file overrides the drop-in (e.g. `/etc/systemd/journald.conf.d/99-other.conf` sorts after `90-sq.conf`), or if a `MaxRetentionSec` you left unset is still set elsewhere. It then prints `show` and, if usage is still above the new limit, suggests `sq linux journal clean`.

**Why a drop-in instead of editing `journald.conf`:** Debian ships `/etc/systemd/journald.conf` as a package conffile, so editing it can trigger conflict prompts during `apt upgrade`. The drop-in avoids that, is safe to rewrite any number of times, and deleting it reverts to the defaults (`sudo rm /etc/systemd/journald.conf.d/90-sq.conf && sudo systemctl restart systemd-journald`).

### `sq linux journal clean [--size <size>] [--time <time>] [-y] [--dry-run]`

1. Prints the current disk usage.
2. Asks for:
   - **vacuum size** (`--size`, `-` = skip): hint `100M, 200M, 1G`, default `100M`.
   - **vacuum time** (`--time`, `-` = skip): hint `7d, 2w, 1month`, default `7d`.
3. Previews and confirms (`run? [y/N]`, skipped with `-y`), runs `sudo -v`, then runs each command and shows its output:
   ```bash
   sudo journalctl --rotate                 # archive the active files so vacuum can remove them
   sudo journalctl --vacuum-size=100M
   sudo journalctl --vacuum-time=7d
   ```
4. Prints `usage <before> → <after> (freed <diff>)`.

---

## 10. Topic: `docker` (container logs)

Docker's default `json-file` driver keeps every log line forever, which is a classic way to fill a VPS disk.

- **`show`:** service state, `daemon.json` path (or defaults), log driver, `max-size`, `max-file`, and per container: driver, max-size (from `docker inspect`), and log size. The docker CLI is used directly when you're in the docker group, otherwise via `sudo -n`.
- **`review`:**
  - Log driver and limits:
    - `✗` json-file without `max-size`, fix: `sq linux docker update`.
    - `✓` json-file with limits, `local` (rotates by default), or `journald` (the journal's limits apply).
    - `✗` invalid `daemon.json`.
  - `⚠` containers created **before** the limit still log without one. Recreate them, e.g. `docker compose up -d --force-recreate`.
  - `⚠` container logs over 1G in total (fix: `sq linux docker clean`), otherwise `·` with the largest log.
  - `·` log sizes sq couldn't read: either `need root` (no sudo without a password prompt), or `log size unknown (file missing?)` with the container names. An unreadable log never counts as 0 B, so the review doesn't report a false all-clear.
- **`update [--max-size <size>] [--max-file 1-100] [--restart yes|no]`:**
  1. Merges `log-opts.max-size` (written lowercase, e.g. `10m`) and `max-file` (as strings, as dockerd requires) into `daemon.json`. Other keys are kept and the previous file is saved as `daemon.json.sq-bak`.
  2. Validates with `dockerd --validate` (Docker ≥ 23; skipped on older versions). If validation fails, the previous file is restored.
  3. Restarts docker only if you say so (default `no`). Without live-restore, running containers restart with it.
  - Refused for drivers other than json-file / local.
- **`clean [--larger-than <size>]`:** `truncate -s 0` on every container log bigger than the threshold (default `100M`), then reports the space freed. Logs whose size can't be read are listed as `skipped`; when that's because root reads are unavailable, `clean` stops with an error instead.

---

## 11. Adding a New Topic

1. Create `src/cli/linux/<topic>.rs` with `run(args)` (routing `show` / `review` / `update` / `clean` via `sys::unknown_action` for the rest), a pure `review(&State) -> Vec<Finding>`, a `render_show(&State)`, and `collect_review() -> Vec<Finding>`. `collect_review` must **never exit**: a topic that doesn't apply returns one `sys::info("… (skipped)")`.
2. Register it in `TOPICS` in `src/cli/linux/mod.rs` (name, group, actions, description, review collector, runner).
3. Reuse the `sys.rs` helpers:
   - Host and privileges: `require_linux`, `find_bin` / `command_exists`, `prepare_root_reads` / `exec_root_noninteractive` / `read_file_maybe_root`, `sudo` / `sudo_validate`.
   - Writes: `write_root_file`, `FileBackup`, and `guarded_apply` when a change can lock you out.
   - Flags and prompts: `parse_or_exit`, `resolve_value` + `PromptSpec` + `ValueKind`, `confirm_apply`.
   - Output: `ok` / `info` / `warn` / `fail`, `print_review`, `row` / `table`.

   Keep parsing and review logic pure so they can be unit-tested on macOS.
4. Document it here, in `md/README.md`, `README.md`, and the PDF guide.

---

## 12. Testing

- **Unit tests (any OS):**
  - **Parsers:** sshd config (first-value-wins, includes, ports, Match), `sshd -T`, `ss`, `ufw status` / `ufw show added`, shadow / group / sudoers, sysctl files, `apt-get -s` simulations, `apt-config dump`, `df`, `docker system df` (incl. `-v` unique image sizes) / `inspect`, and the journal `cat-config` / disk usage.
  - **Review logic:** findings and fixes for every topic.
  - **Guards and planning:** lockout guards, the port plan, ufw command planning, and Debian release support dates.
  - **Output:** drop-in rendering, `daemon.json` merging, value validation, dates, and the revert backup scripts.
- **On a real host:** build with `./.taskfile release-linux` (x86_64 and aarch64 musl, or pass `x86_64` / `aarch64`), copy `.releases/sq-linux-<arch>` to the server, and run `sq linux review`. For a local end-to-end check on an Apple Silicon Mac, compile in a `rust:1-bookworm` container and run the binary in a disposable Debian container booted with systemd (`--privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock`, `CMD /lib/systemd/systemd`, plus `openssh-server` and `iproute2`). Note that global `kernel.*` / `fs.*` sysctls in a privileged container change the Docker VM's kernel, so exclude them there.

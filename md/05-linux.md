# 05 — Linux Host Configuration (`sq linux`)

Implemented in `src/cli/linux/`. `sq linux` shows, reviews, and updates the configuration of a **Linux host (Debian / Ubuntu)**, typically a VPS, so you don't have to remember the commands or edit files with `nano`. The configuration is organized into **topics**. Each topic has the same actions, and every topic is included in the overall `sq linux review`.

| Module | Responsibility |
| :--- | :--- |
| `mod.rs` | Argument routing, help text, the topic registry (`TOPICS`: name, group, actions, description, review collector, runner), and the overall `sq linux review` summary |
| `sys.rs` | Shared host helpers: `/etc/os-release` detection, binary lookup incl. `/usr/sbin` (not in a normal user's PATH on Debian), `/etc/passwd` / `/etc/group` parsing, `sudo` execution, read-only root access for show/review (`--no-sudo`, tagged `sudo -n env SQ_READ=1`), journal reading (`read_journal`), root-owned file writes, file backups, the **auto-revert timer** (`guarded_apply`), action-flag parsing, prompts with hints, value validation (size, timespan, choice, number, port, `HH:MM`, port lists, key lists, timezone), dates, and review findings (`✓` / `·` / `⚠` / `✗`) |
| `ssh.rs` | `ssh`: sshd login settings (drop-in `sshd_config.d/10-sq.conf`) |
| `firewall.rs` | `firewall`: ufw rules vs. public listening ports |
| `users.rs` | `users`: accounts, passwords, sudo rights (incl. `%group` rules and Google Cloud's `google-sudoers`), SSH keys (review only) |
| `logins.rs` | `logins`: SSH logins, failed SSH attempts per address, sudo use and refusals, from the journal (review only) |
| `sysctl.rs` | `sysctl`: kernel / network hardening (drop-in `sysctl.d/90-sq-hardening.conf`) |
| `updates.rs` | `updates`: pending & security updates, reboot needed, unattended-upgrades, apt cleanup |
| `time.rs` | `time`: clock sync (chrony / systemd-timesyncd) and timezone |
| `memory.rs` | `memory`: RAM, swap, OOM kills, memory pressure; swapfile and `vm.swappiness` (drop-in `sysctl.d/90-sq-memory.conf`) |
| `disk.rs` | `disk`: filesystem & inode usage, space users, guided cleanup |
| `journal.rs` | `journal`: systemd-journald disk usage, size limit, cleanup |
| `docker.rs` | `docker`: container log limits in `/etc/docker/daemon.json`, log truncation, and exposure: ports published past ufw (matched to their compose `ports:` line; `# sq-firewall-exception`), privileged containers, Docker socket mounts, Docker API on TCP, docker group, default bind address |

---

## 1. Command Shape

```bash
sq linux                         # help + topic list
sq linux review [topic ...]      # review ALL topics (or the listed ones) → one summary
sq linux <topic>                 # show (same as `<topic> show`)
sq linux <topic> review          # check against recommended values, print the fix
sq linux <topic> update          # write recommended configuration (one explained question at a time)
sq linux <topic> clean           # one-off cleanup (one explained question per step)
```

| Group | Topic | Actions | Description |
| :--- | :--- | :--- | :--- |
| security | `ssh` | show · review · update | Password & root login, keyboard-interactive, MaxAuthTries, X11, port. Auto-revert. |
| security | `firewall` | show · review · update | ufw: default deny incoming, SSH always open, the ports you list. Auto-revert. |
| security | `users` | show · review | Extra UID 0 accounts, empty passwords, root password vs. sshd, no non-root sudo user, NOPASSWD rules (Google Cloud's `google-sudoers` rule is not flagged) |
| security | `logins` | show · review | SSH logins per user and address, password logins, failed SSH attempts per address, sudo use and refusals, who is logged in |
| security | `sysctl` | show · review · update | 19 kernel / network hardening settings (never `ip_forward` / `rp_filter`) |
| maintenance | `updates` | show · review · update · upgrade · clean | Pending security updates, stale package lists, reboot needed, unattended-upgrades, Debian release support |
| maintenance | `time` | show · review · update | Clock sync service and server, synchronized, several services at once, hardware clock in local time, timezone |
| maintenance | `memory` | show · review · update | RAM available, swap, `vm.swappiness`, OOM kills, memory pressure, largest processes; adds a swapfile |
| maintenance | `disk` | show · review · clean | Filesystem & inode usage, space users (journal, apt cache, unused packages, logs, core dumps, Docker) |
| maintenance | `journal` | show · review · update · clean | journald disk usage, `SystemMaxUse`, optional `MaxRetentionSec`, vacuum |
| maintenance | `docker` | show · review · update · clean | json-file log limits (`max-size` / `max-file`), containers still unlimited, truncating big logs; ports published on all interfaces (they bypass ufw), with the compose line to change or `# sq-firewall-exception` to mark one public on purpose, privileged containers, Docker socket mounts, Docker API on TCP, docker group, default bind (`--bind local`) |

`sq linux review` prints every topic's findings and ends with `summary: 11 topics · 5 ok · 6 need attention (ssh, firewall, …)`. A topic needs attention when it has a `⚠` or `✗`. Topics that don't apply (e.g. Docker not installed) report one `·` line and count as ok. A finding that two topics share (Docker's public ports, reviewed by both `firewall` and `docker`) is printed under the first one only. The later topic shows `· 2 more shown under firewall above` and doesn't count them toward its own attention.

### OS Behavior

- **Linux:** Runs normally. Reads `/etc/os-release` and prints a warning (but continues) if the distribution is not Debian-based (`ID=debian` or `debian` in `ID_LIKE`).
- **macOS / other OSes:** `show`, `review`, and `sq linux review` exit with `this command manages a Linux host`. `update` and `clean` accept `--dry-run`, which skips host detection and previews the prompts and the file/commands with default values.
- **Privileges:** `sq` runs as your normal user and calls `sudo` only for the commands that need it (no prefix when already root).
  - `update` / `clean` run `sudo -v` once before making changes, so the password prompt never appears in the middle of the output.
  - `show` / `review`: several checks need root (`sshd -T`, `ufw status`, `/etc/shadow`, sudoers, other users' `authorized_keys`, `docker` without the docker group). The journal (for `logins` and OOM kills) needs root too, or membership in `adm` / `systemd-journal`. When sudo needs a password and stdin is a terminal, they ask for it **once** up front, then use `sudo -n`. These read-only commands run as `sudo -n env SQ_READ=1 <cmd>`: sudo logs that prefix, so an audit trail (and `sq linux logins`) can tell sq's own checks from commands people ran. `--no-sudo` never calls sudo; root-only checks are then reported as skipped (`·`), and the summary header says `without root: some checks skipped`. Without a terminal (cron), they never prompt.

---

## 2. Prompts & Common Flags

Each value is resolved in this order: **flag → default with `-y` → interactive question**. `update` and `clean` ask **one question at a time**, numbered `[1/5]`, `[2/5]`, …, each explaining the decision before asking it:

```text
[1/5] PasswordAuthentication   now: yes
    does    allow logging in with a password; no = SSH keys only
    why     bots try passwords on every public server all day; an SSH key can't be guessed
    breaks  logging in with only a password, e.g. from a computer without your key (sq refuses no
            while your login user has no key in authorized_keys)
    advice  no, once you log in with an SSH key
  allow logging in with a password? [y/N]:
```

- **Header:** `[i/n]`, the setting, and `now:`, the value in effect (e.g. from `sshd -T`). A follow-up that only an answer brings up (the reboot time after `Automatic-Reboot yes`, `vm.swappiness` after a new swapfile) shows `↳` instead of a number.
- **`does`:** what the setting does.
- **`options` / `e.g.`:** the choices, or example values.
- **`why`:** why the suggested answer (the risk it removes, or its benefit).
- **`breaks`:** what the suggested answer can break, or the trade-off.
- **`advice`:** which answer to pick, and when another one.
- **The question:** yes/no settings are asked as `[Y/n]` / `[y/N]` (y / yes / n / no). Other values show the default in `[brackets]`. Enter takes the suggested answer in both cases.
- **`your answers:`** follows the last question, before anything is written: `✓ PasswordAuthentication  yes → no`, `· Port  22 (unchanged)`, `✓ apt cache  yes`. Then sq shows the file or commands, and a final question says what it will do: `write this file and reload sshd now? [y/N]`, `apply these ufw changes now?`, `run these commands now?`.
- Values given as flags aren't asked (and aren't counted in `[i/n]`). `-y` asks nothing.

- **Validation** (an invalid value prints a red error and asks again):
  - **Sizes** need a number plus `K`/`M`/`G`/`T` (`500m` → `500M`); a bare `200` would mean 200 bytes.
  - **Times** need a number plus a systemd unit (`s`, `min`, `h`, `d`, `w`, `month`, `y`; `1w 2d` works); a bare `7` would mean 7 seconds.
  - **Choices** (`yes`/`no`, `prohibit-password`/`no`/…) are case-insensitive. **Numbers** have a range (MaxAuthTries 1–10). **Ports** are 1–65535. **Clock times** are `HH:MM` (`4:00` → `04:00`).
  - **Port lists** are comma-separated `port/proto` (`22/tcp, 80/tcp, 51820/udp`; ranges need a protocol: `6000:6007/tcp`). **Key lists** must name known keys.
  - **Timezones** must name a zone file under `/usr/share/zoneinfo` (`UTC`, `Asia/Jakarta`); `..` and absolute paths are refused.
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
| `docker` | `/etc/docker/daemon.json` (merged: `log-opts`, `ip`) | No drop-in dir exists: other keys are kept, the old file is copied to `daemon.json.sq-bak` |
| `memory` | `/etc/sysctl.d/90-sq-memory.conf` (`vm.swappiness`); `/swapfile` and its `/etc/fstab` line | `/etc/fstab` is copied to `fstab.sq-bak` before the line is appended |
| `time` | none (`timedatectl`, `systemctl`) | |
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

**`show`:** backend and default policies, ufw rules (with comments), and a table of public listening ports with `allowed` / `allowed on <iface> only` / `blocked` / `exposed`, plus the SSH port and Docker.

- A port whose process is `docker-proxy` is a port Docker publishes (`-p 5244:5244`). With ufw it shows as `open (Docker, not filtered by ufw)`, never `blocked`.
  - Docker forwards that traffic to the container with its own iptables rules (nat `PREROUTING` DNAT, then the `FORWARD` chain). ufw's rules sit in `INPUT`, so they never see it, whatever ufw's default policy or rules say.
  - Only a cloud firewall in front of the server, or rules in the `DOCKER-USER` chain, can still block it.
- The process column names the container (`docker-proxy (alist)`). A port marked public on purpose (`# sq-firewall-exception`, see [§13](#13-topic-docker-container-logs--exposure)) shows as `open on purpose (# sq-firewall-exception)` in gray.
- The `docker` row lists those ports: `installed · 5241/tcp, 5244/tcp published to everyone, past ufw (details: …) · open on purpose: 8080/tcp`, or `installed (no ports published to everyone; …)`.

**`review`:**
- `✗` no host firewall (the note mentions that a cloud firewall may still filter).
- `✗` ufw default incoming policy `allow` (`deny` and `reject` are both `✓`).
- `✗` SSH port not allowed (new logins blocked).
- `·` SSH port allowed only through rules of its own that are restricted, e.g. `from 203.0.113.5` (an admin IP) or `on interface wg0` (a VPN): logins from anywhere else are blocked. That's usually deliberate, so sq only reports it.
- `⚠` SSH port without any rule of its own, reachable only through a whole-interface rule (`ufw allow in on tailscale0`, `lxdbr0`, `docker0`): every other interface blocks new logins. It may be a VPN-only setup on purpose, or an accidental lockout through a bridge interface.
- `⚠` ports reachable from the internet when there's no firewall.
- `·` lines for what's open to everyone and what's `open only on specific interfaces`, `✓` for listeners blocked by ufw, `·` for allowed ports nothing listens on. Docker's ports are left out of these three lines: ufw's rules don't decide them.
- Ports Docker publishes on all interfaces get the same per-container findings as `sq linux docker review` (see [§13](#13-topic-docker-container-logs--exposure)): `⚠ container alist publishes 5244/tcp to everyone (Docker's ports aren't filtered by ufw)`, with the compose file and line to change, or how to mark the port public on purpose. A `·` line `why ufw doesn't apply to Docker's ports` follows, explaining the iptables path.
  - When `docker inspect` isn't available (no docker group, no sudo), the review falls back to the `docker-proxy` listeners: `⚠ open to everyone through Docker, past ufw: 5241/tcp, 5244/tcp`, with the general options (publish on `127.0.0.1`, `sq linux docker update --bind local`, `DOCKER-USER` or the cloud firewall, the `# sq-firewall-exception` marker).

  `·` when Docker is installed but publishes nothing on all interfaces.

**`update [--allow <ports>|-] [--ssh allow|limit] [--no-revert] [-y] [--dry-run]`** (ufw only):
- Refuses when firewalld or an nftables ruleset is already filtering.
- Asks one question per port (the SSH port is always kept and not asked, including the port of the current session):
  - **`keep 80/tcp open to everyone? [Y/n]`** for each simple rule open now, and `open 80/tcp …? [Y/n]` for 80 / 443 when a web server listens there. `now:` says whether it is open and what listens (`open to everyone · caddy listens`, or `nothing listens on it now`).
  - **`open 9000/tcp to everyone? [y/N]`** for each service that listens on all interfaces but ufw blocks (`now: blocked · python3 listens on all interfaces`). Docker's ports aren't asked: ufw doesn't filter them (see `review`).
  - **other ports to open?** (comma-separated, `-` = none) for services you'll start later.
  - **SSH rule:** `allow`, or `limit` (an address that opens 6 or more connections within 30 s is blocked for a while).
  - `your answers:` lists `· 80/tcp  open (unchanged)`, `✓ 443/tcp  open → closed`, `✓ 9000/tcp  blocked → open`.
  - `--allow <ports>|-` skips the port questions and sets the whole list at once: the current simple rules plus `80/tcp` / `443/tcp` when a web server listens publicly, by default with `-y`.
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

Accounts with a login shell (plus every UID 0 account). For each: uid, sudo rights and where they come from, password state from `/etc/shadow` (`set`, `locked` for `!`/`*`, `EMPTY`), and authorized key count. sudoers are read from `/etc/sudoers` and `/etc/sudoers.d/*`, skipping names that sudo itself ignores (containing `.` or ending in `~`).

**Who has sudo.** The `sudo` column shows the source, e.g. `yes (sudo)`, `yes (google-sudoers)`, `yes (sudoers)`:
- members of `sudo`, `admin`, `wheel`, or `google-sudoers`: supplementary members from `/etc/group`, plus the users whose primary group it is;
- members of any group named in a sudoers rule (`%ops ALL=…`, or by gid `%#1500 ALL=…`);
- users named in a rule (`sudoers`). The user list is comma separated (`andy, %ops ALL=…`); negations (`!bob`) are skipped.

Without root, sudoers can't be read and only the four groups count.

**Google Cloud.** The guest agent creates an account for every SSH key in the project or instance metadata, adds it to `google-sudoers`, and writes `%google-sudoers ALL=(ALL:ALL) NOPASSWD:ALL` to `/etc/sudoers.d/google_sudoers`. It rewrites that file, so editing it by hand is pointless. sq counts those accounts as sudo users and reports the rule as `·` (`NOPASSWD sudo for %google-sudoers (<members>) comes from Google Cloud's guest agent: not flagged`) instead of a NOPASSWD warning; `show` marks it `managed by Google's guest agent`.

| Check | Result |
| :--- | :--- |
| Other accounts with UID 0 | `✗` |
| Empty password | `✗`, fix: `sudo passwd -l <user>` |
| Root has a password and sshd allows root password login | `✗`, fix: `sq linux ssh update` (`·` if sshd doesn't allow it; `✓` when locked) |
| No non-root sudo user | `⚠`, fix: `sudo adduser NAME && sudo usermod -aG sudo NAME` (`✓ sudo users: …` otherwise) |
| NOPASSWD sudo rule (common on cloud images: `90-cloud-init-users`) | `⚠` (whoever holds that account's SSH key gets root), fix: `sudo visudo -f <file>`. `%google-sudoers` is `·` |
| Login shell but no password and no key | `·` |

---

## 6. Topic: `logins` (review only)

Reads the journal: `journalctl -o short-iso --since=-<days>d -t sshd -t sshd-session -t sudo` (OpenSSH 9.8+ logs connections as `sshd-session`). Root gives the full view. Without root (or with `--no-sudo`), members of `adm` / `systemd-journal` still see everything; anyone else gets a partial view, which the review notes. `--days <1-365>` sets the window (default 7).

- **SSH logins:** `Accepted <method> for <user> from <address> port <port>`, grouped by user, address, and method, with a count and the last time.
- **Failed attempts:** one attempt is one connection (address + source port) with an authentication failure that never logged in: `Failed …`, `Invalid user …`, `Connection closed by authenticating|invalid user …`, `Disconnected from …`, `maximum authentication attempts exceeded`. OpenSSH logs several lines per connection, so counting lines would inflate the numbers. A mistyped password followed by a login on the same connection isn't a failure.
- **sudo:** commands per user (`user : TTY=… ; COMMAND=…`) and refusals: `incorrect password`, `not in sudoers`, `command not allowed`. `a password is required` (`sudo -n` without cached credentials) isn't a refusal, and sq's own read-only checks (`COMMAND=/usr/bin/env SQ_READ=1 …`) aren't counted as use. `pam_unix` lines are ignored.
- **Logged in now:** `who`.

**`show`:** logged in now; a table of SSH logins (user, from, method, count, last); failed attempts per address (the 10 busiest, with the accounts tried and the last time); sudo per user (commands, refusals, last).

**`review`:**

| Check | Result |
| :--- | :--- |
| SSH logins per user (count, addresses, last) | `·` (`no SSH logins in the last 7d` when none) |
| Password or keyboard-interactive login accepted | `⚠`, fix: `sq linux ssh update` |
| root logged in over SSH | `·` |
| No failed attempts | `✓` (`· … visible` in a partial view) |
| Failed attempts with key-only login | `·` with the top 3 addresses: harmless |
| Failed attempts while sshd accepts passwords | `⚠` (password guessing), fix: `sq linux ssh update` |
| sudo refused: not in sudoers / command not allowed | `⚠` |
| sudo wrong password, sudo use per user, logged in now | `·` |

---

## 7. Topic: `sysctl` (kernel & network hardening)

Recommended set (19 keys):
- `tcp_syncookies=1`
- ICMP redirects off: `accept_redirects=0` (IPv4/IPv6, all/default) and `send_redirects=0`
- `accept_source_route=0` (IPv4/IPv6)
- `icmp_echo_ignore_broadcasts=1`, `icmp_ignore_bogus_error_responses=1`
- `kernel.kptr_restrict=1`, `kernel.dmesg_restrict=1`, `kernel.yama.ptrace_scope=1`
- `fs.protected_hardlinks=1`, `fs.protected_symlinks=1`, `fs.suid_dumpable=0`

`ip_forward` and `rp_filter` are left alone because Docker, Kubernetes, and VPNs depend on them.

- **`show`:** a table of key, current value (from `/proc/sys`, no root needed), recommended value, and the file that sets it. Files are read in boot order: `sysctl.d` from `/etc` → `/run` → `/usr/local/lib` → `/usr/lib` by file name, then `/etc/sysctl.conf`. Globs and the `-key` / `a/b/c` forms are understood.
- **`review`:** `⚠ key = current → recommended: why` per difference, with indented `why:` (the risk) and `breaks:` (side effects) lines, once per kind of key (e.g. the `all` and `default` variants share them), plus `leave it out … if …` when there's a case for skipping it. A key you excluded is `·` instead. `⚠` when a file later in boot order overrides sq's value. Keys missing on this kernel are skipped.
- **`update [--exclude <keys>|-]`:** asks one yes/no question per setting that differs, `[1/2]`, `[2/2]`, …. Variants of one setting (`all` / `default`, IPv4 / IPv6) share a question (`change both keys from 1 to 0?`). Each question shows:
  - The keys with `current → recommended`.
  - `does`: what the setting does.
  - `why`: the risk the recommended value removes.
  - `breaks`: what it can break.
  - `advice`: `safe to apply` (green), or `apply, unless …: then leave it out` (yellow).

  ```text
  [1/2] kernel.kptr_restrict  0 → 1
    does    non-root users see kernel memory addresses in /proc (kallsyms, modules, …) as zeros; …
    …
    advice  safe to apply
  change kernel.kptr_restrict from 0 to 1? [Y/n]:
  ```

  - Enter takes the answer in capitals: yes, or no for a key you left out last time (`you left this out last time`). Anything but y / n asks again. Ctrl-D cancels without changes.
  - `your answers:` then lists `✓ key  0 → 1` or `· key  stays 0 (left out)`. sq shows the drop-in it will write (the keys you said yes to, plus the ones that already match) and asks `write this file and apply it now? [y/N]`.
  - It then runs `sudo sysctl -p <file>` and verifies the values are active. Keys you said no to keep their current value.
  - `--exclude <keys|->` or `-y` skips the questions: the explanations are still printed, and `-y` keeps the keys left out last time. Without a terminal, one of them is required.

  | Setting | Recommended | Why | Can break | Advice |
  |---|---|---|---|---|
  | `tcp_syncookies` | 1 | SYN floods fill the half-open connection queue; cookies keep real clients connecting | nothing (cookies only while the queue is full) | safe |
  | `accept_redirects` (v4/v6, all/default) | 0 | a forged ICMP redirect from the same network reroutes traffic through an attacker | nothing with one gateway (a VPS) | safe |
  | `send_redirects` (all/default) | 0 | only routers should send them; a compromised host could reroute its neighbours | nothing for Docker / a VPN on the host | skip only on a LAN gateway |
  | `accept_source_route` (v4/v6, all/default) | 0 | the sender picks the route: steers around firewalls, spoofs trusted addresses | nothing | safe |
  | `icmp_echo_ignore_broadcasts` | 1 | smurf attacks (spoofed broadcast pings) | nothing; normal pings answered | safe |
  | `icmp_ignore_bogus_error_responses` | 1 | bogus ICMP errors flood the kernel log | nothing | safe |
  | `kernel.kptr_restrict` | 1 | kernel addresses defeat KASLR for a kernel exploit from any user | nothing; root tools still see them | safe |
  | `kernel.dmesg_restrict` | 1 | the kernel log leaks addresses, hardware, firewall logs | `dmesg` needs sudo | safe |
  | `kernel.yama.ptrace_scope` | 1 | one compromised program can read every process of the same user (SSH agent keys, secrets) and inject code | `gdb -p` / `strace -p` / `py-spy --pid` on running processes need sudo | skip only if you attach to running processes without sudo |
  | `fs.protected_hardlinks` | 1 | hard links in `/tmp` trick root programs into overwriting files | nothing (systemd default) | safe |
  | `fs.protected_symlinks` | 1 | `/tmp` symlink races overwrite system files | nothing (systemd default) | safe |
  | `fs.suid_dumpable` | 0 | core dumps of setuid programs write root's memory to disk | no core dumps of crashed setuid programs | safe |

---

## 8. Topic: `updates`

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

## 9. Topic: `time` (clock sync & timezone)

TLS certificates, TOTP codes, log timestamps, and cron depend on a correct clock. Debian runs systemd-timesyncd (most images) or chrony (cloud images; Google Cloud syncs from the metadata server).

- **`show`:** local time, timezone, and hardware clock from `timedatectl show`; the running sync service (chrony, systemd-timesyncd, ntpsec, ntp, openntpd); its server and offset (`chronyc -n tracking` or `timedatectl timesync-status`); synchronized (`NTPSynchronized`).
- **`review`:**
  - `✗` no sync service runs, fix: `sq linux time update`.
  - `✓` `clock synchronized by <service> from <server>`, or `⚠` a service runs but the clock isn't synchronized (outgoing UDP 123 blocked, or just booted).
  - `⚠` several sync services at once, fix: `sudo systemctl disable --now <the others>` (chrony is kept first).
  - `⚠` hardware clock in local time, fix: `sudo timedatectl set-local-rtc 0`.
  - `·` the timezone.
  - **Containers** (`systemd-detect-virt --container`: docker, lxc, openvz): the host keeps the clock and sync services don't run there, so a missing sync service is `·` and `update` leaves sync alone.
- **`update [--timezone <tz>] [--sync yes|no]`:**
  - `timedatectl set-timezone <tz>` when it changes (default: the current timezone).
  - When no sync service runs (`--sync`, default `yes`): `systemctl enable --now chrony` if chrony is installed, otherwise `timedatectl set-ntp true` with systemd-timesyncd, which is installed first when missing.
  - `timedatectl set-local-rtc 0` when the hardware clock is in local time.
  - A running chrony / timesyncd is kept as it is.

---

## 10. Topic: `memory` (RAM, swap & OOM kills)

Without swap, a server that runs out of memory has the kernel kill a process at once, often the database. A small swapfile with a low `vm.swappiness` is a safety net: idle pages move out, and a spike slows things down instead of killing a process.

- **`show`:** RAM total and available (`/proc/meminfo`), swap devices (`/proc/swaps`), `vm.swappiness`, OOM kills since boot (`/proc/vmstat` `oom_kill`) with the time of the last one, memory pressure (`/proc/pressure/memory`, `some avg300`), the 5 largest processes by resident memory (summed per name), and a table of the last 10 OOM kills: time, process, pid, memory, why (`server out of memory` / `limit 512.0M hit`), and where, with its state now (`container db · running`, `app.service · failed: sudo systemctl restart app.service`).
- **OOM kills (`show` and `review`).** `/proc/vmstat` only counts them. The details come from the kernel's own report in the journal for this boot:
  - **Source:** `journalctl -k -o short-iso --grep 'invoked oom-killer|^oom-kill:|Killed process|^memory: usage|^Total swap = '`, which needs root, or membership in `adm` / `systemd-journal`.
  - **One kill** is put together from these lines:
    - `<task> invoked oom-killer` starts a report.
    - `memory: usage …, limit 32768kB` gives the cgroup's limit.
    - `Total swap = 0kB` gives the swap the server had then (server-wide OOM only).
    - `oom-kill:constraint=CONSTRAINT_MEMCG|CONSTRAINT_NONE,…,oom_memcg=<cgroup>,task_memcg=<cgroup>,task=…,pid=…` gives the reason and the cgroups.
    - `Killed process <pid> (<name>) … anon-rss:…kB, file-rss:…kB, shmem-rss:…kB` closes the report; the memory is the sum of the three.
  - **Reason:**
    - `CONSTRAINT_MEMCG` (or `Memory cgroup out of memory:`): a limit was hit, either Docker `--memory` / compose `mem_limit` or systemd `MemoryMax=`.
    - `CONSTRAINT_NONE`: the whole server ran out of RAM and swap.
  - **Where (the cgroup):**
    - `…/docker-<id>.scope` (or `/docker/<id>` with the cgroupfs driver) is a container. `docker inspect` gives its name, compose file / service, and state; or `removed since`.
    - `…/<unit>.service` is a systemd service, with `systemctl is-active` for its state.
    - `…/user-<uid>.slice/…` is a login session of that user.
  - Docker's own `State.OOMKilled` isn't used: it stays `false` when the killed process isn't the container's main process (e.g. a worker under a shell).
- **`review`:**

  | Check | Result |
  | :--- | :--- |
  | Available memory under 10% | `⚠` (`✓ memory: … available` otherwise) |
  | No swap, RAM up to 8G | `⚠`, fix: `sq linux memory update` (`·` with more RAM) |
  | Swap more than half used | `⚠` |
  | `vm.swappiness` (with swap) | `·`, suggesting 10 when it's above 30 |
  | OOM kills since boot | one finding per process, place and reason (newest first, at most 3; then `· N more …`): `⚠` when the last one was in the last 7 days, `·` before. `✓ no OOM kills since boot` |
  | OOM kills counted but not in the journal | `⚠` pointing to `sudo dmesg -T` (journal rotated) or `sudo journalctl -k` (no root); `·` for the older part when only some are missing |
  | Memory pressure | `⚠` from 10% of the last 5 minutes, `·` from 1% |

  Each OOM finding names the kill and explains it in indented lines. For example:

  ```
  ⚠ OOM kill 2026-12-13 08:18 (8 min ago): tail (pid 8722, using 30.4M) was killed because container e2e-oom hit its memory limit (32.0M)
      now  exited: docker start e2e-oom
      fix  raise the limit, e.g. to 64M: docker update --memory 64m --memory-swap 128m e2e-oom
           or make tail use less memory
  · OOM kill 2026-12-01 03:12 (12 days ago): the server ran out of memory and the kernel killed java (pid 4321, using 9.8G) in container app (compose: /srv/app/compose.yml, service app)
      now  running
      why  RAM was full and there was no swap then (2.0G of swap is on now)
      fix  cap container app so it can't take the whole server, e.g. at 12G (¾ of RAM): mem_limit: 12g for service app in /srv/app/compose.yml, then docker compose up -d
           (right away, until the container is recreated: docker update --memory 12g --memory-swap 24g app)
           or make java use less memory: lower the JVM heap (-Xmx, or -XX:MaxRAMPercentage)
  ```

  - **`now`:** the container's or service's state, with the command that starts it again when it's down.
  - **A limit was hit:**
    - Raise it to twice its size: `docker update --memory <2×> --memory-swap <4×> <name>`, or with compose `mem_limit` in the file plus `docker compose up -d`. A service gets `sudo systemctl set-property <unit> MemoryMax=<2×>`, which persists.
    - Or make the program use less. Hints for `java` (`-Xmx`), `node` (`--max-old-space-size`), `postgres` (`shared_buffers` / `work_mem` / `max_connections`), `mysqld` / `mariadbd` (`innodb_buffer_pool_size`), `redis-server` (`maxmemory`), `php-fpm*` (`pm.max_children`).
  - **The server ran out:**
    - `why` says whether there was swap then (`Total swap`) and now.
    - With no swap now, the fix is to add it: `sq linux memory update`, also on the `fix:` line.
    - The OOM killer picks the biggest process, so the advice caps that container or service at ¾ of RAM (same commands as above). Otherwise: find what used the memory and limit it, or add RAM.
  - Sizes are rounded up to 64M, or to whole gigabytes from 4G (`64m`, `1536m`, `12g`).
- **`review`:**

  | Check | Result |
  | :--- | :--- |
  | Available memory under 10% | `⚠` (`✓ memory: … available` otherwise) |
  | No swap, RAM up to 8G | `⚠`, fix: `sq linux memory update` (`·` with more RAM) |
  | Swap more than half used | `⚠` |
  | `vm.swappiness` (with swap) | `·`, suggesting 10 when it's above 30 |
  | OOM kills in 7 days (since boot without the journal) | `⚠` with the process names and the last time; `✓` none |
  | Memory pressure | `⚠` from 10% of the last 5 minutes, `·` from 1% |

- **`update [--swap <size>|-] [--swappiness 0-100]`:**
  - **Swapfile,** only when no swap is on (default `2G`; `-` skips):
    1. `fallocate` on ext4, `dd` on other filesystems (XFS and older kernels reject fallocated swapfiles).
    2. `chmod 600`, `mkswap`, `swapon`.
    3. `/swapfile none swap sw 0 0` appended to `/etc/fstab` (copy: `fstab.sq-bak`) unless the line is there.

    An existing `/swapfile` that isn't in use is only enabled. Refused on btrfs / zfs (a swapfile there needs special setup) and when it would leave less than 1G free on `/`.
  - **`vm.swappiness`,** asked when swap is or will be on (default 10, or the drop-in's value): written to `/etc/sysctl.d/90-sq-memory.conf` and applied with `sysctl -w`.

---

## 11. Topic: `disk`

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

## 12. Topic: `journal` (systemd-journald)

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

## 13. Topic: `docker` (container logs & exposure)

Docker's default `json-file` driver keeps every log line forever, which is a classic way to fill a VPS disk. Docker also publishes ports (`-p 5432:5432`) through its own iptables rules, ahead of ufw: a port published on all interfaces is open to the internet whatever ufw says, unless a cloud firewall blocks it.

- **`show`:**
  - Logs: service state, `daemon.json` path (or defaults), log driver, `max-size`, `max-file`, and per container: driver, max-size, and log size.
  - Exposure: the default bind (daemon.json `"ip"`; unset = all interfaces), the Docker API (unix socket, or its TCP addresses), docker group members, the number of `DOCKER-USER` rules, a table of published ports per running container (`host → container/proto`, addresses, reachable by `everyone` / `this host` / `this address`, with the service for database ports), and host access (privileged, `cap_add`, Docker socket, host network / PID).
  - Container details come from `docker inspect` (full JSON). The docker CLI is used directly when you're in the docker group, otherwise via `sudo -n`.
- **`review`:**
  - Log driver and limits:
    - `✗` json-file without `max-size`, fix: `sq linux docker update`.
    - `✓` json-file with limits, `local` (rotates by default), or `journald` (the journal's limits apply).
    - `✗` invalid `daemon.json`.
  - `⚠` containers created **before** the limit still log without one. Recreate them, e.g. `docker compose up -d --force-recreate`.
  - `⚠` container logs over 1G in total (fix: `sq linux docker clean`), otherwise `·` with the largest log.
  - `·` log sizes sq couldn't read: either `need root` (no sudo without a password prompt), or `log size unknown (file missing?)` with the container names. An unreadable log never counts as 0 B, so the review doesn't report a false all-clear.
  - Exposure (running containers only; a stopped container exposes nothing):
    - One finding per container that publishes ports on all interfaces (`0.0.0.0` / `::`), e.g. `⚠ container alist publishes 5244/tcp to everyone (Docker's ports aren't filtered by ufw)`. Indented lines say where each port is set and what to do (see [Keeping a port private, or public on purpose](#keeping-a-docker-port-private-or-public-on-purpose)).
      - `✗` when one of its ports is a database or internal service: postgres 5432, mysql 3306, redis 6379, mongodb 27017, elasticsearch 9200, rabbitmq, kafka, etcd, nfs 2049, rpcbind 111, the Docker API 2375, … The container port is checked first, so `15432:5432` is still postgres. It's `⚠` instead when the `DOCKER-USER` chain has rules, which sq can't evaluate (a `·` line then says how many).
      - `⚠` for any other port.
    - `·` web ports 80 / 443 (`web ports open to everyone: caddy 80 443`) and ports public on purpose (`public on purpose (sq-firewall-exception): alist 5244`). `✓` when no running container publishes on all interfaces.
    - Fix `sq linux docker update --bind local` when the flagged ports were published without an address (they follow the default bind). It isn't offered when a web port or a port public on purpose also follows the default bind, because `--bind local` would take it off the internet. That update also asks for the log limits, so the fix line names one command.
    - `⚠` privileged containers, or `cap_add` ALL / SYS_ADMIN.
    - `⚠` the Docker socket mounted in a container that is reachable from the internet (a flaw in it means root on the host); `·` when that container isn't published.
    - `·` host network (its ports follow the host firewall), host PID namespace.
    - `✗` Docker API on TCP without TLS (daemon.json `hosts` with `tcp://…`, or a `dockerd` TCP listener); `⚠` with `tlsverify`; `·` on loopback.
    - `·` docker group members (root without a password); `⚠` members who aren't sudo users, fix: `sudo gpasswd -d <user> docker`.
- **`update [--max-size <size>] [--max-file 1-100] [--bind all|local] [--restart yes|no]`:**
  1. Merges `log-opts.max-size` (written lowercase, e.g. `10m`) and `max-file` (as strings, as dockerd requires) into `daemon.json`. Other keys are kept and the previous file is saved as `daemon.json.sq-bak`.
     - `--bind local` sets `"ip": "127.0.0.1"`; `all` removes it (Docker's default: every interface). Default: the current setting. Ports published without an address then bind to loopback when a container (re)starts: after `systemctl restart docker`, `docker start` rebinds `-p 5432:80` to `127.0.0.1:5432`. Ports published with an address (`"0.0.0.0:443:443"`, `"127.0.0.1:5432:5432"`) keep it.
     - Before writing, sq lists the running containers whose ports would become reachable from this host only, so you can publish the public ones explicitly first. Web ports and ports public on purpose among them get their own line: publish them as `0.0.0.0:<port>:<port>` first.
     - A non-loopback address already in `"ip"` was set on purpose: it's kept and not asked.
  2. Validates with `dockerd --validate` (Docker ≥ 23; skipped on older versions). If validation fails, the previous file is restored.
  3. Restarts docker only if you say so (default `no`). Without live-restore, running containers restart with it.
  - Refused for drivers other than json-file / local.
- **`clean [--larger-than <size>]`:** `truncate -s 0` on every container log bigger than the threshold (default `100M`), then reports the space freed. Logs whose size can't be read are listed as `skipped`; when that's because root reads are unavailable, `clean` stops with an error instead.

---


### Keeping a Docker port private, or public on purpose

Publishing a port on all interfaces (`- 5244:5244`, `-p 5244:5244`) opens it to the internet, past ufw. sq matches each such port to its entry in the compose file (from the `com.docker.compose.project.config_files` and `com.docker.compose.service` labels; root-only files are read with `sudo -n`) and prints the line with both ways out:

```text
⚠ container alist publishes 5244/tcp to everyone (Docker's ports aren't filtered by ufw)
    /srv/alist/compose.yml line 6: - 5244:5244
    keep it on this server → - "127.0.0.1:5244:5244"  then: docker compose up -d
    public on purpose? silence this warning → - 5244:5244 # sq-firewall-exception
```

- **Only used on this server** (behind a reverse proxy, or through an SSH tunnel): put `127.0.0.1:` in front, then `docker compose up -d`.

  ```yaml
  services:
    alist:
      ports:
        - "127.0.0.1:5244:5244"
  ```

  Long syntax: add `host_ip: 127.0.0.1` to the entry. `docker run`: `-p 127.0.0.1:5244:5244`.
- **Public on purpose:** end the line with the marker. The warning becomes a `·` note (`public on purpose (sq-firewall-exception): alist 5244`), so it stays visible, and the reason lives next to the port in the repository.

  ```yaml
      ports:
        - 5244:5244 # sq-firewall-exception
        - "8443:443"  # sq-firewall-exception: client API
  ```

  - A comment already on the line can stay: sq suggests `# sq-firewall-exception: <your comment>`.
  - Long syntax: the marker can be on any line of the entry. A flow list (`ports: ["80:80", "443:443"]`): the marker on that line covers the whole list.
  - Containers started with `docker run` have no compose line, so they take a label instead: `--label sq-firewall-exception=5244` (host ports separated by commas, or `all`). A compose service can use the same label under `labels:`.
- The compose file is scanned line by line, not parsed as YAML, because a YAML parser drops the comments. The scanner finds `services:` → the service → `ports:`, then the block-list entries (with long-syntax continuation lines) or a flow list. It understands `[ip:]host:container[/proto]`, IPv6 `[::]:…`, ranges, and `${VAR:-default}`. A port is matched by host port and protocol (ranges included), or by container port when the entry has no host port. When no entry matches (the file moved, a variable without a default, an override file sq can't read), the details name the compose file and service and give the generic `"127.0.0.1:<port>:<port>"` form.
- Ports 80 and 443 stay a `·` note without the marker: a public reverse proxy is the usual case.

## 14. Adding a New Topic

1. Create `src/cli/linux/<topic>.rs` with `run(args)` (routing `show` / `review` / `update` / `clean` via `sys::unknown_action` for the rest), a pure `review(&State) -> Vec<Finding>`, a `render_show(&State)`, and `collect_review() -> Vec<Finding>`. A `Finding` is a level and a one-line message. `.with_fix(cmd)` adds a command: commands are deduplicated and joined into one `fix:` line, so use it only for a command that is safe to run as is. `.with_details(lines)` adds lines indented under the message, for explanations and commands that need a value chosen first. `collect_review` must **never exit**: a topic that doesn't apply returns one `sys::info("… (skipped)")`.
2. Register it in `TOPICS` in `src/cli/linux/mod.rs` (name, group, actions, description, review collector, runner).
3. Reuse the `sys.rs` helpers:
   - Host and privileges: `require_linux`, `find_bin` / `command_exists`, `prepare_root_reads` / `exec_root_noninteractive` / `read_file_maybe_root`, `sudo` / `sudo_validate`, `read_passwd` / `read_group` / `group_members`.
   - Journal: `read_journal` (root, else the user with a `complete` flag; use `-t` / `-u` filters, since `--grep` exits 1 when nothing matches) and `parse_journal_line` for `-o short-iso`.
   - Writes: `write_root_file`, `FileBackup`, and `guarded_apply` when a change can lock you out.
   - Flags and questions: `parse_or_exit`, `resolve_value` + `PromptSpec` (with `now` / `why` / `breaks` / `advice` / `ask`, rendered by `render_question`) + `ValueKind`, `begin_questions` (the `[i/n]` numbering) and `print_answers` (the `your answers:` summary), `confirm_apply`.
   - Output: `ok` / `info` / `warn` / `fail`, `print_review`, `row` / `table`.

   Keep parsing and review logic pure so they can be unit-tested on macOS.
4. Document it here, in `md/README.md`, `README.md`, and the PDF guide.

---

## 15. Testing

- **Unit tests (any OS):**
  - **Parsers:** sshd config (first-value-wins, includes, ports, Match), `sshd -T`, `ss`, `ufw status` / `ufw show added`, shadow / passwd / group / sudoers (`%group`, user lists, `google-sudoers`), sysctl files, `apt-get -s` simulations, `apt-config dump`, `df`, `docker system df` (incl. `-v` unique image sizes) / full `docker inspect` JSON / `iptables -S DOCKER-USER` / compose `ports:` entries (short & long syntax, flow lists, IPv6, ranges, `${VAR:-default}`, the `# sq-firewall-exception` marker), the journal `cat-config` / disk usage, sshd / sudo journal lines, `who`, `timedatectl` / `chronyc tracking` / `timesync-status`, `/proc/meminfo` / `swaps` / `vmstat` / `pressure`, OOM kill reports (kernel 6.x lines captured from real container and service OOMs, plus a server-wide one) and cgroup paths, and `ps`.
  - **Review logic:** findings and fixes for every topic.
  - **Guards and planning:** lockout guards, the port plan, ufw command planning, and Debian release support dates.
  - **Output:** drop-in rendering, `daemon.json` merging (log limits, default bind), the swapfile plan and `/etc/fstab` line, value validation (incl. timezones), dates, and the revert backup scripts.
- **On a real host:** build with `./.taskfile release-linux` (x86_64 and aarch64 musl, or pass `x86_64` / `aarch64`), copy `.releases/sq-linux-<arch>` to the server, and run `sq linux review`. For a local end-to-end check on an Apple Silicon Mac, compile in a `rust:1-bookworm` container and run the binary in a disposable Debian container booted with systemd (`--privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock`, `CMD /lib/systemd/systemd`, plus `openssh-server` and `iproute2`). Note that global `kernel.*` / `fs.*` sysctls in a privileged container change the Docker VM's kernel, so exclude them there.
